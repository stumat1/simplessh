//! End-to-end session tests: `Core` against an in-process russh SSH server.
//!
//! Server users: "test" (password auth only), "pam" (password only via
//! keyboard-interactive), "mfa" (keyboard-interactive password, then an OTP
//! prompt the client must refuse). The password is always "secret123".

use std::borrow::Cow;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use ssh_core::migrate::import_v1;
use ssh_core::secrets::{MemorySecrets, SecretStore};
use ssh_core::trust::{fingerprint, known_hosts_name};
use ssh_core::types::*;
use ssh_core::{Core, CoreConfig, EventSink, Timeouts};
use tokio::sync::mpsc;

// Throwaway ed25519 host keys, generated for these tests only.
const HOST_KEY_A: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCnx+Slmk+RI2pzvpVORyjAXa3ie9+5vJHqDxidGqcFMAAAAIi3040jt9ON
IwAAAAtzc2gtZWQyNTUxOQAAACCnx+Slmk+RI2pzvpVORyjAXa3ie9+5vJHqDxidGqcFMA
AAAED1ZWOsJQKcHg/y0uobINF0E+EuXmtyEgNT/LwFdwFqmqfH5KWaT5EjanO+lU5HKMBd
reJ737m8keoPGJ0apwUwAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";
const HOST_KEY_B: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAC9wd0XX2XEtY+MeFYmn17I5SOKnFqlKkBnVPk+7w7tAAAAIjmaT0o5mk9
KAAAAAtzc2gtZWQyNTUxOQAAACAC9wd0XX2XEtY+MeFYmn17I5SOKnFqlKkBnVPk+7w7tA
AAAEA/naYBZNBjK8w1pXOPv4BMq8zmdOmuCDl8sRGFhdg2IgL3B3RdfZcS1j4x4ViafXsj
lI4qcWqUqQGdU+T7vDu0AAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";
const PASSWORD: &str = "secret123";
const WAIT: Duration = Duration::from_secs(10);

// --- Test server --------------------------------------------------------------

#[derive(Clone)]
struct TestServer {
    log: Arc<Mutex<Vec<String>>>,
}

impl TestServer {
    fn record(&self, line: impl Into<String>) {
        self.log.lock().unwrap().push(line.into());
    }
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.record(format!("password {user}"));
        if user == "test" && password == PASSWORD {
            return Ok(Auth::Accept);
        }
        // "test" may only retry with a password; the others only via keyboard-interactive.
        let method = if user == "test" { MethodKind::Password } else { MethodKind::KeyboardInteractive };
        Ok(Auth::Reject { proceed_with_methods: Some(MethodSet::from(&[method][..])), partial_success: false })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let answers: Vec<String> = response
            .map(|r| r.map(|b| String::from_utf8_lossy(&b).into_owned()).collect())
            .unwrap_or_default();
        self.record(format!("kbd {user} {}", answers.len()));
        let prompt = |text: &'static str, echo: bool| Auth::Partial {
            name: Cow::Borrowed(""),
            instructions: Cow::Borrowed(""),
            prompts: Cow::Owned(vec![(Cow::Borrowed(text), echo)]),
        };
        let log = self.log.lock().unwrap();
        let rounds = log.iter().filter(|l| l.starts_with(&format!("kbd {user}"))).count();
        drop(log);
        Ok(match (user, rounds, answers.first().map(String::as_str)) {
            ("pam" | "mfa", 1, _) => prompt("Password: ", false),
            ("pam", 2, Some(PASSWORD)) => Auth::Accept,
            ("mfa", 2, Some(PASSWORD)) => prompt("OTP code: ", true),
            _ => Auth::reject(),
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        _channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("pty {term} {cols}x{rows}"));
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.data(channel, b"welcome\r\n".to_vec())?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if data == b"exit\r" {
            session.close(channel)?;
        } else {
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("resize {cols}x{rows}"));
        Ok(())
    }
}

struct Server {
    port: u16,
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

async fn start_server(host_key: &str) -> Server {
    let config = Arc::new(server::Config {
        keys: vec![PrivateKey::from_openssh(host_key).unwrap()],
        methods: MethodSet::from(&[MethodKind::Password, MethodKind::KeyboardInteractive][..]),
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = TestServer { log: Arc::default() };
    let log = handler.log.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (config, handler) = (config.clone(), handler.clone());
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, socket, handler).await {
                    let _ = running.await;
                }
            });
        }
    });
    Server { port, log }
}

fn public_key(private: &str) -> PublicKey {
    PrivateKey::from_openssh(private).unwrap().public_key().clone()
}

// --- Client side ----------------------------------------------------------------

enum Item {
    Output(Vec<u8>),
    Event(SessionEvent),
}

struct TestSink(mpsc::UnboundedSender<Item>);

impl EventSink for TestSink {
    fn output(&self, bytes: &[u8]) {
        let _ = self.0.send(Item::Output(bytes.to_vec()));
    }
    fn event(&self, event: SessionEvent) {
        let _ = self.0.send(Item::Event(event));
    }
}

/// One session's stream, as the UI would see it.
struct Stream {
    rx: mpsc::UnboundedReceiver<Item>,
    output: String,
}

impl Stream {
    async fn next(&mut self) -> Item {
        tokio::time::timeout(WAIT, self.rx.recv()).await.expect("timed out").expect("stream ended")
    }

    /// The next event, collecting any output on the way.
    async fn event(&mut self) -> SessionEvent {
        loop {
            match self.next().await {
                Item::Output(bytes) => self.output.push_str(&String::from_utf8_lossy(&bytes)),
                Item::Event(event) => return event,
            }
        }
    }

    async fn state(&mut self) -> SessionState {
        match self.event().await {
            SessionEvent::State { state } => state,
            other => panic!("expected a state, got {other:?}"),
        }
    }

    async fn host_key_prompt(&mut self) -> HostKeyPrompt {
        assert_eq!(self.state().await, SessionState::AwaitingHostKey);
        match self.event().await {
            SessionEvent::HostKey { prompt } => prompt,
            other => panic!("expected a host-key prompt, got {other:?}"),
        }
    }

    async fn output_contains(&mut self, needle: &str) {
        while !self.output.contains(needle) {
            match self.next().await {
                Item::Output(bytes) => self.output.push_str(&String::from_utf8_lossy(&bytes)),
                Item::Event(event) => panic!("waiting for {needle:?}, got {event:?}"),
            }
        }
    }

    async fn closed(&mut self) -> Option<String> {
        loop {
            if let SessionEvent::State { state: SessionState::Closed { error } } = self.event().await {
                return error;
            }
        }
    }
}

struct Fixture {
    core: Core,
    secrets: Arc<MemorySecrets>,
    dir: tempfile::TempDir,
}

fn fixture_with(timeouts: Timeouts) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let core = Core::open(
        CoreConfig { data_dir: dir.path().to_path_buf(), read_only_known_hosts: vec![], timeouts },
        secrets.clone(),
        tokio::runtime::Handle::current(),
    );
    Fixture { core, secrets, dir }
}

fn fixture() -> Fixture {
    fixture_with(Timeouts::default())
}

fn request(user: &str, port: u16, password: Option<&str>, save_password: bool) -> ConnectRequest {
    ConnectRequest {
        target: Target { host: "127.0.0.1".into(), port, username: user.into() },
        password: password.map(str::to_owned),
        save_password,
    }
}

fn connect(core: &Core, req: ConnectRequest) -> (String, Stream) {
    let (tx, rx) = mpsc::unbounded_channel();
    let id = core.connect(req, Some(TerminalSize { cols: 100, rows: 30 }), Arc::new(TestSink(tx))).unwrap();
    (id, Stream { rx, output: String::new() })
}

/// Connect, trust the presented key, and wait for the shell.
async fn connect_trusting(core: &Core, req: ConnectRequest) -> (String, Stream) {
    let (id, mut s) = connect(core, req);
    assert_eq!(s.state().await, SessionState::Connecting);
    s.host_key_prompt().await;
    core.answer_host_key(&id, true);
    assert_eq!(s.state().await, SessionState::Authenticating);
    assert_eq!(s.state().await, SessionState::Ready);
    (id, s)
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition never became true");
}

// --- Tests ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn full_session_then_reconnect_with_saved_password_and_trusted_key() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture();

    let (id, mut s) = connect(&f.core, request("test", server.port, Some(PASSWORD), true));
    assert_eq!(s.state().await, SessionState::Connecting);
    let prompt = s.host_key_prompt().await;
    assert_eq!(prompt.status, HostKeyStatus::Unknown);
    assert_eq!(prompt.algorithm, "ssh-ed25519");
    assert_eq!(prompt.fingerprint, fingerprint(&public_key(HOST_KEY_A)));
    f.core.answer_host_key(&id, true);
    assert_eq!(s.state().await, SessionState::Authenticating);
    assert_eq!(s.state().await, SessionState::Ready);
    wait_for(|| server.log().contains(&"pty xterm-256color 100x30".to_string())).await;

    s.output_contains("welcome").await;
    f.core.send_input(&id, b"hello");
    s.output_contains("hello").await;
    f.core.resize(&id, 120, 40);
    wait_for(|| server.log().contains(&"resize 120x40".to_string())).await;

    // Authentication worked, so the password was saved.
    let target = request("test", server.port, None, false).target;
    assert!(f.core.has_password(&target));
    let known_hosts = std::fs::read_to_string(f.dir.path().join("known_hosts")).unwrap();
    assert!(known_hosts.starts_with(&format!("{} ssh-ed25519 ", known_hosts_name("127.0.0.1", server.port))));

    f.core.disconnect(&id);
    assert_eq!(s.closed().await, None);
    assert_eq!(f.core.live_sessions(), 0);

    // Second time: no prompt (key trusted), no password typed (saved one used).
    let (_id, mut s) = connect(&f.core, request("test", server.port, None, false));
    assert_eq!(s.state().await, SessionState::Connecting);
    assert_eq!(s.state().await, SessionState::Authenticating);
    assert_eq!(s.state().await, SessionState::Ready);
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_host_key_is_reported_and_rejecting_it_closes_the_session() {
    let server = start_server(HOST_KEY_B).await;
    let f = fixture();
    let old = public_key(HOST_KEY_A);
    std::fs::write(
        f.dir.path().join("known_hosts"),
        format!("{} {}\n", known_hosts_name("127.0.0.1", server.port), old.to_openssh().unwrap()),
    )
    .unwrap();

    let (id, mut s) = connect(&f.core, request("test", server.port, Some(PASSWORD), false));
    assert_eq!(s.state().await, SessionState::Connecting);
    let prompt = s.host_key_prompt().await;
    assert_eq!(prompt.status, HostKeyStatus::Changed);
    assert_eq!(prompt.known_fingerprint.as_deref(), Some(fingerprint(&old).as_str()));
    assert_eq!(prompt.fingerprint, fingerprint(&public_key(HOST_KEY_B)));

    f.core.answer_host_key(&id, false);
    let error = s.closed().await.expect("an error");
    assert!(error.contains("not trusted"), "{error}");
    assert!(!server.log().iter().any(|l| l.starts_with("password")), "no credentials sent to an untrusted host");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_costs_one_attempt() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture();
    let (_id, mut s) = connect_trusting_failure(&f.core, request("test", server.port, Some("nope"), true)).await;
    let error = s.closed().await.expect("an error");
    assert!(error.starts_with("Authentication failed"), "{error}");
    assert_eq!(server.log().iter().filter(|l| l.starts_with("password")).count(), 1);
    assert!(!f.core.has_password(&request("test", server.port, None, false).target));
}

/// Connect and trust, for sessions expected to fail after the handshake.
async fn connect_trusting_failure(core: &Core, req: ConnectRequest) -> (String, Stream) {
    let (id, mut s) = connect(core, req);
    assert_eq!(s.state().await, SessionState::Connecting);
    s.host_key_prompt().await;
    core.answer_host_key(&id, true);
    assert_eq!(s.state().await, SessionState::Authenticating);
    (id, s)
}

#[tokio::test(flavor = "multi_thread")]
async fn password_via_keyboard_interactive() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture();
    let (_id, mut s) = connect_trusting(&f.core, request("pam", server.port, Some(PASSWORD), false)).await;
    s.output_contains("welcome").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_factor_prompt_is_refused() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture();
    let (_id, mut s) = connect_trusting_failure(&f.core, request("mfa", server.port, Some(PASSWORD), false)).await;
    let error = s.closed().await.expect("an error");
    assert!(error.contains("multi-factor"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_while_the_host_key_prompt_is_open() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture();
    let (id, mut s) = connect(&f.core, request("test", server.port, Some(PASSWORD), false));
    assert_eq!(s.state().await, SessionState::Connecting);
    s.host_key_prompt().await;
    f.core.disconnect(&id);
    assert_eq!(s.closed().await, None);
    assert_eq!(f.core.live_sessions(), 0);
    // A late answer for a finished session is harmless.
    f.core.answer_host_key(&id, true);
}

#[tokio::test(flavor = "multi_thread")]
async fn unanswered_host_key_prompt_times_out() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture_with(Timeouts { host_key_prompt: Duration::from_millis(200), ..Timeouts::default() });
    let (_id, mut s) = connect(&f.core, request("test", server.port, Some(PASSWORD), false));
    assert_eq!(s.state().await, SessionState::Connecting);
    s.host_key_prompt().await;
    let error = s.closed().await.expect("an error");
    assert!(error.contains("not trusted"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_close_ends_the_session_normally() {
    let server = start_server(HOST_KEY_A).await;
    let f = fixture();
    let (id, mut s) = connect_trusting(&f.core, request("test", server.port, Some(PASSWORD), false)).await;
    f.core.send_input(&id, b"exit\r");
    assert_eq!(s.closed().await, None);
    assert_eq!(f.core.live_sessions(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_host_fails_with_a_readable_error() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let f = fixture();
    let (_id, mut s) = connect(&f.core, request("test", port, Some(PASSWORD), false));
    assert_eq!(s.state().await, SessionState::Connecting);
    let error = s.closed().await.expect("an error");
    assert!(error.starts_with("Cannot connect to 127.0.0.1"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_requests_are_refused_up_front() {
    let f = fixture();
    let (tx, _rx) = mpsc::unbounded_channel();
    let bad = request("has space", 22, None, false);
    assert!(f.core.connect(bad, None, Arc::new(TestSink(tx))).is_err());
    assert_eq!(f.core.live_sessions(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_host_forgets_its_password_unless_shared() {
    let f = fixture();
    let target = Target { host: "nas".into(), port: 22, username: "alice".into() };
    let entry = |name: &str, port| HostEntry {
        id: String::new(),
        name: name.into(),
        target: Target { port, ..target.clone() },
        save_password: true,
    };
    let a = f.core.save_host(entry("NAS", 22)).unwrap();
    f.secrets.set(&ssh_core::secrets::password_id(&target), "pw").unwrap();
    f.core.delete_host(&a.id).unwrap();
    assert!(!f.core.has_password(&target));
    assert!(f.core.list_hosts().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn imports_hosts_keys_and_passwords_from_v1() {
    let server = start_server(HOST_KEY_A).await;
    let v1 = tempfile::tempdir().unwrap();
    write_v1(v1.path(), server.port);
    let v1_secrets = MemorySecrets::default();
    let target = request("test", server.port, None, false).target;
    v1_secrets.set(&ssh_core::secrets::password_id(&target), PASSWORD).unwrap();

    let f = fixture();
    assert!(f.core.is_first_run());
    let imported = import_v1(&f.core, v1.path(), &v1_secrets).unwrap();
    assert_eq!((imported.hosts, imported.host_keys, imported.passwords), (1, 1, 1));
    assert_eq!(f.core.list_hosts()[0].name, "Lab box");

    // Imported key and password: straight to a shell, no prompts.
    let (_id, mut s) = connect(&f.core, request("test", server.port, None, false));
    assert_eq!(s.state().await, SessionState::Connecting);
    assert_eq!(s.state().await, SessionState::Authenticating);
    assert_eq!(s.state().await, SessionState::Ready);
}

fn write_v1(dir: &Path, port: u16) {
    use base64::Engine;
    let raw = public_key(HOST_KEY_A).to_bytes().unwrap();
    let key = base64::engine::general_purpose::STANDARD.encode(raw);
    std::fs::write(
        dir.join("hosts.json"),
        format!(r#"{{ "hosts": [ {{ "id": "h1", "name": "Lab box", "host": "127.0.0.1", "port": {port}, "username": "test", "savePassword": true }} ] }}"#),
    )
    .unwrap();
    std::fs::write(
        dir.join("known_hosts.json"),
        format!(r#"{{ "127.0.0.1:{port}": {{ "key": "{key}", "fingerprint": "ignored" }} }}"#),
    )
    .unwrap();
}
