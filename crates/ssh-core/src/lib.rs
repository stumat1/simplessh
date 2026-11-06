//! simplessh's engine: SSH sessions, host-key trust, saved hosts and saved
//! passwords. No UI framework here. The app crate turns `Core` calls into
//! Tauri commands, and the integration tests drive it against an in-process
//! SSH server.

mod error;
mod hosts;
pub mod migrate;
pub mod secrets;
mod session;
mod store;
pub mod trust;
pub mod types;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub use error::{Error, Result};
pub use session::{EventSink, Timeouts};

use hosts::HostStore;
use secrets::{password_id, SecretStore};
use session::SessionManager;
use trust::TrustStore;
use types::{ConnectRequest, HostEntry, Target, TerminalSize};

pub struct CoreConfig {
    /// Holds `hosts.json` and `known_hosts`.
    pub data_dir: PathBuf,
    /// known_hosts files consulted but never written (normally `~/.ssh/known_hosts`).
    pub read_only_known_hosts: Vec<PathBuf>,
    pub timeouts: Timeouts,
}

/// What sessions need beyond their own connection.
pub(crate) struct Services {
    pub trust: Mutex<TrustStore>,
    pub secrets: Arc<dyn SecretStore>,
    pub timeouts: Timeouts,
}

pub struct Core {
    hosts: Mutex<HostStore>,
    services: Arc<Services>,
    sessions: SessionManager,
    runtime: tokio::runtime::Handle,
    first_run: bool,
}

impl Core {
    /// `runtime` runs the session tasks.
    pub fn open(config: CoreConfig, secrets: Arc<dyn SecretStore>, runtime: tokio::runtime::Handle) -> Self {
        let hosts_file = config.data_dir.join("hosts.json");
        let known_hosts_file = config.data_dir.join("known_hosts");
        let first_run = !hosts_file.exists() && !known_hosts_file.exists();
        Self {
            hosts: Mutex::new(HostStore::open(hosts_file)),
            services: Arc::new(Services {
                trust: Mutex::new(TrustStore::new(known_hosts_file, config.read_only_known_hosts)),
                secrets,
                timeouts: config.timeouts,
            }),
            sessions: SessionManager::default(),
            runtime,
            first_run,
        }
    }

    /// No data from this version existed when the core was opened.
    pub fn is_first_run(&self) -> bool {
        self.first_run
    }

    /// Problems found while loading saved data, for the UI to show once.
    pub fn warnings(&self) -> Vec<String> {
        self.hosts.lock().unwrap().warning().map(str::to_owned).into_iter().collect()
    }

    // --- Sessions -----------------------------------------------------------

    /// Start a session and return its id. Progress, prompts and output arrive
    /// on `sink`, ending with exactly one `closed` state.
    pub fn connect(&self, mut req: ConnectRequest, size: Option<TerminalSize>, sink: Arc<dyn EventSink>) -> Result<String> {
        req.target.validate()?;
        // The saved password is filled in here, so it never reaches the UI.
        let mut uses_saved_password = false;
        if req.password.is_none() {
            if let Some(saved) = self.services.secrets.get(&password_id(&req.target)) {
                req.password = Some(saved);
                req.save_password = false;
                uses_saved_password = true;
            }
        }
        Ok(self.sessions.open(&self.runtime, self.services.clone(), req, uses_saved_password, size, sink))
    }

    pub fn send_input(&self, session_id: &str, data: &[u8]) {
        self.sessions.write(session_id, data);
    }

    pub fn resize(&self, session_id: &str, cols: u32, rows: u32) {
        self.sessions.resize(session_id, cols, rows);
    }

    pub fn answer_host_key(&self, session_id: &str, accept: bool) {
        self.sessions.answer_host_key(session_id, accept);
    }

    pub fn disconnect(&self, session_id: &str) {
        self.sessions.disconnect(session_id);
    }

    pub fn disconnect_all(&self) {
        self.sessions.disconnect_all();
    }

    pub fn live_sessions(&self) -> usize {
        self.sessions.len()
    }

    // --- Saved passwords ----------------------------------------------------

    pub fn has_password(&self, target: &Target) -> bool {
        self.services.secrets.has(&password_id(target))
    }

    pub fn forget_password(&self, target: &Target) {
        self.services.secrets.delete(&password_id(target));
    }

    // --- Saved hosts --------------------------------------------------------

    pub fn list_hosts(&self) -> Vec<HostEntry> {
        self.hosts.lock().unwrap().list().to_vec()
    }

    pub fn save_host(&self, entry: HostEntry) -> Result<HostEntry> {
        self.hosts.lock().unwrap().save(entry)
    }

    /// Delete a saved host, and its saved password unless another saved host
    /// still uses the same user@host:port.
    pub fn delete_host(&self, id: &str) -> Result<()> {
        let mut hosts = self.hosts.lock().unwrap();
        if let Some(removed) = hosts.delete(id)? {
            if !hosts.list().iter().any(|h| h.target == removed.target) {
                self.services.secrets.delete(&password_id(&removed.target));
            }
        }
        Ok(())
    }
}
