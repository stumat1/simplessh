//! Connect + authenticate: password auth, with a silent fallback for servers
//! that route password auth through keyboard-interactive (PAM). Anything that
//! looks like real multi-factor auth fails with a clear message.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::MethodKind;
use tokio::time::Instant;

use super::handler::ClientHandler;
use super::Ctx;
use crate::types::{ConnectRequest, SessionState};

type Result<T> = std::result::Result<T, String>;

/// The connect form ticks "Save password" when one is saved, so a typed
/// replacement is saved once it works.
const SAVED_PASSWORD_REJECTED: &str =
    "Authentication failed with the saved password. If it changed, type the current one; it will replace the saved one.";

/// Returns the authenticated session and a second handle on its socket, so
/// teardown can cut the connection even if russh is stuck writing to it.
pub async fn connect_and_auth(
    ctx: &Arc<Ctx>,
    req: &ConnectRequest,
    config: Arc<russh::client::Config>,
) -> Result<(Handle<ClientHandler>, std::net::TcpStream)> {
    let timeouts = &ctx.services.timeouts;
    let target = &req.target;
    let (prompt_tx, mut prompt_rx) = tokio::sync::watch::channel(false);
    let handler = ClientHandler {
        ctx: ctx.clone(),
        host: target.host.clone(),
        port: target.port,
        prompt_open: prompt_tx,
    };

    let stream = tokio::time::timeout(
        timeouts.connect,
        tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| "Timed out while connecting".to_string())?
    .map_err(|e| format!("Cannot connect to {}:{}: {e}", target.host, target.port))?;
    let (stream, socket) = split_socket(stream).map_err(|e| format!("Cannot use the connection: {e}"))?;

    // A server that goes silent during banner/kex must not pin the tab on
    // "Connecting" forever. The host-key prompt runs inside this future and
    // may legitimately wait on the user, so the stall clock stops while it
    // is open and restarts once it is answered.
    let handshake = russh::client::connect_stream(config, stream, handler);
    tokio::pin!(handshake);
    let mut deadline = Instant::now() + timeouts.handshake_stall;
    let mut prompt_open = false;
    let mut watch_prompt = true;
    let mut handle = loop {
        tokio::select! {
            result = &mut handshake => break result.map_err(|e| handshake_error(ctx, e))?,
            changed = prompt_rx.changed(), if watch_prompt => {
                if changed.is_err() {
                    watch_prompt = false; // handler dropped: the handshake is finishing anyway
                } else {
                    prompt_open = *prompt_rx.borrow_and_update();
                    if !prompt_open {
                        deadline = Instant::now() + timeouts.handshake_stall;
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline), if !prompt_open => {
                return Err("The server did not complete the SSH handshake in time".into());
            }
        }
    };

    ctx.state(SessionState::Authenticating);
    let password = req.password.as_deref().unwrap_or("");
    let auth = async {
        match handle
            .authenticate_password(&target.username, password)
            .await
            .map_err(|e| e.to_string())?
        {
            AuthResult::Success => return Ok(true),
            // Password accepted, but the server wants a second factor.
            AuthResult::Failure { partial_success: true, .. } => return Ok(false),
            // Retry via keyboard-interactive only when offered, so a wrong
            // password costs one failed attempt (fail2ban, lockouts), not two.
            AuthResult::Failure { remaining_methods, .. }
                if remaining_methods.contains(&MethodKind::KeyboardInteractive) => {}
            AuthResult::Failure { .. } => return Ok(false),
        }
        keyboard_interactive_password(&mut handle, &target.username, password).await
    };
    let authenticated = tokio::time::timeout(timeouts.auth, auth)
        .await
        .map_err(|_| "Timed out while authenticating".to_string())??;
    if authenticated {
        Ok((handle, socket))
    } else if ctx.uses_saved_password {
        Err(SAVED_PASSWORD_REJECTED.into())
    } else {
        Err("Authentication failed. If this server requires multi-factor auth, that isn't supported.".into())
    }
}

/// The stream for russh plus a duplicate handle on the same socket.
fn split_socket(stream: tokio::net::TcpStream) -> std::io::Result<(tokio::net::TcpStream, std::net::TcpStream)> {
    // `into_std` leaves the socket non-blocking, as `from_std` requires.
    let std_stream = stream.into_std()?;
    let duplicate = std_stream.try_clone()?;
    Ok((tokio::net::TcpStream::from_std(std_stream)?, duplicate))
}

/// russh reports a rejected key as a generic error; say what actually happened.
fn handshake_error(ctx: &Ctx, error: russh::Error) -> String {
    if let Some(message) = ctx.failure.lock().unwrap().take() {
        return message;
    }
    if ctx.host_key_rejected.load(Ordering::Acquire) {
        return "The host key was not trusted, so the connection was closed.".into();
    }
    error.to_string()
}

/// Many OpenSSH servers implement password auth via keyboard-interactive
/// (PAM). One hidden prompt is answered with the password; anything else
/// (several prompts, a visible prompt, a second round) is treated as MFA.
async fn keyboard_interactive_password(
    handle: &mut Handle<ClientHandler>,
    username: &str,
    password: &str,
) -> Result<bool> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await
        .map_err(|e| e.to_string())?;
    let mut answered = false;
    loop {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = if !answered && prompts.len() == 1 && !prompts[0].echo {
                    answered = true;
                    vec![password.to_string()]
                } else if prompts.is_empty() {
                    Vec::new() // informational round
                } else {
                    return Ok(false);
                };
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
    }
}
