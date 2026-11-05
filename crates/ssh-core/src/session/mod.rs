//! Live sessions. Each session is one task that owns its connection and is the
//! only writer of its event stream, so the stream is ordered and always ends
//! with exactly one `closed` state.

mod auth;
mod handler;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

use crate::secrets::password_id;
use crate::types::{ConnectRequest, SessionEvent, SessionState, TerminalSize};
use crate::Services;

/// Where a session's output and events go (the app: a Tauri channel; tests: a queue).
pub trait EventSink: Send + Sync + 'static {
    /// Raw terminal bytes, never re-encoded, so UTF-8 split across chunks survives.
    fn output(&self, bytes: &[u8]);
    fn event(&self, event: SessionEvent);
}

#[derive(Debug, Clone)]
pub struct Timeouts {
    pub connect: Duration,
    /// Banner/kex making no progress (paused while the host-key prompt is open).
    pub handshake_stall: Duration,
    pub auth: Duration,
    pub open_shell: Duration,
    pub host_key_prompt: Duration,
    /// Dead-peer detection: after 3 unanswered keepalives the session closes.
    pub keepalive: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(20),
            handshake_stall: Duration::from_secs(30),
            auth: Duration::from_secs(45),
            open_shell: Duration::from_secs(30),
            host_key_prompt: Duration::from_secs(300),
            keepalive: Duration::from_secs(15),
        }
    }
}

/// Input is bounded by message count (one per keystroke) and by queued bytes
/// (a paste is one large message). Either is only reached when the remote has
/// stopped reading.
const COMMAND_QUEUE_CAPACITY: usize = 1024;
const MAX_QUEUED_INPUT_BYTES: usize = 8 * 1024 * 1024;
const OVERFLOW_MESSAGE: &str = "Too much terminal input queued; session closed";

enum Cmd {
    Write(Vec<u8>),
    Resize { cols: u32, rows: u32 },
}

/// Kept apart from the command queue so a full queue can't block teardown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signal {
    None,
    Disconnect,
    InputOverflow,
}

type HostKeyAnswer = Arc<Mutex<Option<oneshot::Sender<bool>>>>;

struct SessionHandle {
    cmd_tx: mpsc::Sender<Cmd>,
    signal_tx: watch::Sender<Signal>,
    queued_input: Arc<AtomicUsize>,
    host_key: HostKeyAnswer,
}

/// Per-session state shared by the task and its russh handler.
pub(crate) struct Ctx {
    sink: Arc<dyn EventSink>,
    services: Arc<Services>,
    host_key: HostKeyAnswer,
    host_key_rejected: AtomicBool,
    /// A specific reason for failing the handshake, if the handler has one.
    failure: Mutex<Option<String>>,
}

impl Ctx {
    fn state(&self, state: SessionState) {
        self.sink.event(SessionEvent::State { state });
    }
}

#[derive(Default)]
pub struct SessionManager {
    sessions: Arc<Mutex<HashMap<String, SessionHandle>>>,
}

impl SessionManager {
    pub(crate) fn open(
        &self,
        runtime: &tokio::runtime::Handle,
        services: Arc<Services>,
        req: ConnectRequest,
        size: Option<TerminalSize>,
        sink: Arc<dyn EventSink>,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let (signal_tx, signal_rx) = watch::channel(Signal::None);
        let queued_input = Arc::new(AtomicUsize::new(0));
        let host_key = HostKeyAnswer::default();
        self.sessions.lock().unwrap().insert(
            id.clone(),
            SessionHandle { cmd_tx, signal_tx, queued_input: queued_input.clone(), host_key: host_key.clone() },
        );

        let ctx = Arc::new(Ctx {
            sink,
            services,
            host_key,
            host_key_rejected: AtomicBool::new(false),
            failure: Mutex::new(None),
        });
        let registry = self.sessions.clone();
        let session_id = id.clone();
        runtime.spawn(async move {
            let inbox = Inbox { cmd_rx, signal_rx, queued_input };
            let result = run(&ctx, req, size, inbox).await;
            // Deregister before the final event, so anyone reacting to
            // `closed` sees an accurate live-session count.
            registry.lock().unwrap().remove(&session_id);
            ctx.state(SessionState::Closed { error: result.err() });
        });
        id
    }

    /// Queue keystrokes. Overload closes the session rather than silently
    /// dropping input. Synchronous so input keeps the order it was sent in.
    pub fn write(&self, id: &str, data: &[u8]) {
        let sessions = self.sessions.lock().unwrap();
        let Some(s) = sessions.get(id) else { return };
        let len = data.len();
        let queued = s.queued_input.fetch_add(len, Ordering::AcqRel) + len;
        if queued > MAX_QUEUED_INPUT_BYTES || s.cmd_tx.try_send(Cmd::Write(data.to_vec())).is_err() {
            s.queued_input.fetch_sub(len, Ordering::AcqRel);
            // A disconnect already requested takes precedence.
            s.signal_tx.send_if_modified(|signal| {
                let first = *signal == Signal::None;
                if first {
                    *signal = Signal::InputOverflow;
                }
                first
            });
        }
    }

    pub fn resize(&self, id: &str, cols: u32, rows: u32) {
        if let Some(s) = self.sessions.lock().unwrap().get(id) {
            let _ = s.cmd_tx.try_send(Cmd::Resize { cols, rows });
        }
    }

    pub fn answer_host_key(&self, id: &str, accept: bool) {
        if let Some(s) = self.sessions.lock().unwrap().get(id) {
            if let Some(tx) = s.host_key.lock().unwrap().take() {
                let _ = tx.send(accept);
            }
        }
    }

    /// Graceful disconnect; the session reports `closed` when it is done.
    pub fn disconnect(&self, id: &str) {
        if let Some(s) = self.sessions.lock().unwrap().get(id) {
            let _ = s.signal_tx.send(Signal::Disconnect);
        }
    }

    pub fn disconnect_all(&self) {
        for s in self.sessions.lock().unwrap().values() {
            let _ = s.signal_tx.send(Signal::Disconnect);
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

struct Inbox {
    cmd_rx: mpsc::Receiver<Cmd>,
    signal_rx: watch::Receiver<Signal>,
    queued_input: Arc<AtomicUsize>,
}

enum Stop {
    Disconnect,
    Overflow,
}

/// Wait for the next signal that ends the session.
async fn next_stop(signal_rx: &mut watch::Receiver<Signal>) -> Stop {
    loop {
        if signal_rx.changed().await.is_err() {
            return Stop::Disconnect; // manager dropped
        }
        match *signal_rx.borrow_and_update() {
            Signal::None => continue,
            Signal::Disconnect => return Stop::Disconnect,
            Signal::InputOverflow => return Stop::Overflow,
        }
    }
}

/// Connect, authenticate, open a PTY shell, then pump bytes both ways. Ok
/// means a normal end; Err carries what to tell the user.
async fn run(ctx: &Arc<Ctx>, req: ConnectRequest, size: Option<TerminalSize>, inbox: Inbox) -> Result<(), String> {
    let Inbox { mut cmd_rx, mut signal_rx, queued_input } = inbox;
    let timeouts = ctx.services.timeouts.clone();
    ctx.state(SessionState::Connecting);

    // inactivity_timeout stays None: idle-but-healthy sessions must not drop.
    let config = Arc::new(russh::client::Config {
        keepalive_interval: Some(timeouts.keepalive),
        ..Default::default()
    });
    let (cols, rows) = size.map(|s| (s.cols, s.rows)).unwrap_or((80, 24));
    let connect = async {
        let handle = auth::connect_and_auth(ctx, &req, config).await?;
        let channel = tokio::time::timeout(timeouts.open_shell, open_shell(&handle, cols, rows))
            .await
            .map_err(|_| "Timed out while opening the SSH shell".to_string())?
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((handle, channel))
    };
    tokio::pin!(connect);

    // The PTY doesn't exist yet: keep the latest resize and apply it once it does.
    let mut pending_resize = None;
    let (handle, mut channel) = loop {
        tokio::select! {
            result = &mut connect => break result?,
            cmd = cmd_rx.recv() => match cmd {
                None => return Ok(()),
                Some(Cmd::Resize { cols, rows }) => pending_resize = Some((cols, rows)),
                // Input typed before the shell exists has nowhere to go.
                Some(Cmd::Write(bytes)) => { queued_input.fetch_sub(bytes.len(), Ordering::AcqRel); }
            },
            // Dropping the connect future closes the socket and any open prompt.
            stop = next_stop(&mut signal_rx) => return match stop {
                Stop::Disconnect => Ok(()),
                Stop::Overflow => Err(OVERFLOW_MESSAGE.into()),
            },
        }
    };

    save_password(ctx, &req);
    ctx.state(SessionState::Ready);
    if let Some((cols, rows)) = pending_resize {
        let _ = channel.window_change(cols, rows, 0, 0).await;
    }

    let mut result = Ok(());
    loop {
        tokio::select! {
            msg = channel.wait() => match msg {
                Some(russh::ChannelMsg::Data { data }) | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                    ctx.sink.output(&data);
                }
                Some(russh::ChannelMsg::Close) | Some(russh::ChannelMsg::Eof) | None => break,
                Some(_) => {} // exit-status etc.; close follows
            },
            cmd = cmd_rx.recv() => match cmd {
                Some(Cmd::Write(bytes)) => {
                    let sent = channel.data(&bytes[..]).await;
                    queued_input.fetch_sub(bytes.len(), Ordering::AcqRel);
                    if sent.is_err() { break; }
                }
                Some(Cmd::Resize { cols, rows }) => { let _ = channel.window_change(cols, rows, 0, 0).await; }
                None => break,
            },
            stop = next_stop(&mut signal_rx) => {
                match stop {
                    Stop::Disconnect => { let _ = channel.eof().await; }
                    Stop::Overflow => result = Err(OVERFLOW_MESSAGE.into()),
                }
                break;
            }
        }
    }
    let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

/// Authentication worked: persist the password if the user asked to.
fn save_password(ctx: &Ctx, req: &ConnectRequest) {
    let Some(password) = req.password.as_deref().filter(|_| req.save_password) else { return };
    if let Err(e) = ctx.services.secrets.set(&password_id(&req.target), password) {
        log::warn!("failed to save password for {}: {e}", req.target);
        ctx.sink.event(SessionEvent::Notice {
            message: "The password could not be saved to Windows Credential Manager.".into(),
        });
    }
}

async fn open_shell(
    handle: &russh::client::Handle<handler::ClientHandler>,
    cols: u32,
    rows: u32,
) -> Result<russh::Channel<russh::client::Msg>, russh::Error> {
    let channel = handle.channel_open_session().await?;
    channel.request_pty(false, "xterm-256color", cols, rows, 0, 0, &[]).await?;
    channel.request_shell(false).await?;
    Ok(channel)
}
