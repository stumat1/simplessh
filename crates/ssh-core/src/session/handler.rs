//! russh client handler: the host-key trust decision, which runs inside the
//! handshake. A known key passes silently; otherwise the session asks the user
//! through its event stream and waits for `answer_host_key`.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use russh::client;
use russh::keys::PublicKeyOrCertificate;
use tokio::sync::{oneshot, watch};

use super::Ctx;
use crate::trust::{self, HostKeyCheck};
use crate::types::{HostKeyPrompt, HostKeyStatus, SessionEvent, SessionState};

pub struct ClientHandler {
    pub ctx: Arc<Ctx>,
    pub host: String,
    pub port: u16,
    /// True while the prompt waits on the user, so the handshake stall
    /// timeout (auth.rs) doesn't count that time.
    pub prompt_open: watch::Sender<bool>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // A host certificate is judged by its underlying key; there is no
        // certificate-authority trust in this app.
        let key = server_key.public_key().clone();
        let services = &self.ctx.services;

        let (check, store_warning) = services.trust.lock().unwrap().check(&self.host, self.port, &key);
        let (status, known_algorithm, known_fingerprint, known_location) = match check {
            HostKeyCheck::Match => return Ok(true),
            HostKeyCheck::Revoked { location } => {
                *self.ctx.failure.lock().unwrap() = Some(format!(
                    "The host key for {}:{} is marked @revoked in {}.",
                    self.host,
                    self.port,
                    location.display()
                ));
                return Ok(false);
            }
            HostKeyCheck::Unknown => (HostKeyStatus::Unknown, None, None, None),
            HostKeyCheck::Changed { known_fingerprint, location } => (
                HostKeyStatus::Changed,
                Some(key.algorithm().as_str().to_string()),
                Some(known_fingerprint),
                Some(location.display().to_string()),
            ),
            HostKeyCheck::NewKeyType { known_algorithm, known_fingerprint, location } => (
                HostKeyStatus::NewKeyType,
                Some(known_algorithm),
                Some(known_fingerprint),
                Some(location.display().to_string()),
            ),
        };

        let (tx, rx) = oneshot::channel();
        *self.ctx.host_key.lock().unwrap() = Some(tx);
        self.prompt_open.send_replace(true);
        self.ctx.state(SessionState::AwaitingHostKey);
        self.ctx.sink.event(SessionEvent::HostKey {
            prompt: HostKeyPrompt {
                host: self.host.clone(),
                port: self.port,
                algorithm: key.algorithm().as_str().to_string(),
                fingerprint: trust::fingerprint(&key),
                status,
                known_algorithm,
                known_fingerprint,
                known_location,
                store_warning,
            },
        });

        // Timeout, or the answer channel dropped with the session: reject.
        let accepted = matches!(tokio::time::timeout(services.timeouts.host_key_prompt, rx).await, Ok(Ok(true)));
        self.ctx.host_key.lock().unwrap().take();
        self.prompt_open.send_replace(false);

        if !accepted {
            self.ctx.host_key_rejected.store(true, Ordering::Release);
            return Ok(false);
        }
        // The user decided; a failed write shouldn't undo that mid-handshake.
        if let Err(e) = services.trust.lock().unwrap().trust(&self.host, self.port, &key) {
            log::warn!("failed to save trusted key for {}:{}: {e}", self.host, self.port);
            self.ctx.sink.event(SessionEvent::Notice {
                message: format!("The host key could not be saved, so you'll be asked again next time: {e}"),
            });
        }
        Ok(true)
    }
}
