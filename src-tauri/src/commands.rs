//! The Tauri command surface: argument plumbing only. All behavior is in
//! `ssh_core::Core`; the types come from `ssh_core::types` and are generated
//! into src/generated for the UI.

use std::sync::Arc;

use ssh_core::types::{ConnectRequest, HostEntry, Target, TerminalSize};
use ssh_core::{Core, Error};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;

use crate::sink::ChannelSink;

/// Problems found at startup, shown once by the UI.
pub struct StartupNotices(pub Vec<String>);

// Commands that touch Credential Manager or the disk run off the main
// thread (`async`), so they can't stall the window. The per-keystroke ones
// stay on the main thread: they're cheap, and running there keeps input in
// the order it was typed.

/// Returns the session id. Everything else about the session arrives on `on_event`.
#[tauri::command(async)]
fn session_open(
    core: State<'_, Core>,
    req: ConnectRequest,
    size: Option<TerminalSize>,
    on_event: Channel<InvokeResponseBody>,
) -> Result<String, Error> {
    core.connect(req, size, Arc::new(ChannelSink(on_event)))
}

/// `binary`: `data` is xterm's binary string (one char per byte, e.g. some
/// mouse reports), not text to send as UTF-8.
#[tauri::command]
fn session_input(core: State<'_, Core>, id: String, data: String, binary: Option<bool>) {
    if binary == Some(true) {
        let bytes: Vec<u8> = data.chars().map(|c| c as u32 as u8).collect();
        core.send_input(&id, &bytes);
    } else {
        core.send_input(&id, data.as_bytes());
    }
}

#[tauri::command]
fn session_resize(core: State<'_, Core>, id: String, cols: u32, rows: u32) {
    core.resize(&id, cols, rows);
}

#[tauri::command]
fn session_answer_host_key(core: State<'_, Core>, id: String, accept: bool) {
    core.answer_host_key(&id, accept);
}

#[tauri::command]
fn session_close(core: State<'_, Core>, id: String) {
    core.disconnect(&id);
}

/// Presence only: saved passwords never cross into the UI.
#[tauri::command(async)]
fn password_saved(core: State<'_, Core>, target: Target) -> bool {
    core.has_password(&target)
}

#[tauri::command(async)]
fn password_forget(core: State<'_, Core>, target: Target) {
    core.forget_password(&target);
}

#[tauri::command]
fn hosts_list(core: State<'_, Core>) -> Vec<HostEntry> {
    core.list_hosts()
}

#[tauri::command(async)]
fn hosts_save(core: State<'_, Core>, entry: HostEntry) -> Result<HostEntry, Error> {
    core.save_host(entry)
}

#[tauri::command(async)]
fn hosts_delete(core: State<'_, Core>, id: String) -> Result<(), Error> {
    core.delete_host(&id)
}

#[tauri::command]
fn app_notices(notices: State<'_, StartupNotices>) -> Vec<String> {
    notices.0.clone()
}

/// Registers the handlers and records their names in one place, so the list
/// the UI uses (src/api.ts) can be checked against it.
macro_rules! commands {
    ($($name:ident),* $(,)?) => {
        #[cfg_attr(not(test), allow(dead_code))]
        pub const NAMES: &[&str] = &[$(stringify!($name)),*];

        pub fn handler() -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
            tauri::generate_handler![$($name),*]
        }
    };
}

commands![
    session_open,
    session_input,
    session_resize,
    session_answer_host_key,
    session_close,
    password_saved,
    password_forget,
    hosts_list,
    hosts_save,
    hosts_delete,
    app_notices,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// The UI's `Command` type must name exactly the registered commands.
    #[test]
    fn ui_and_backend_agree_on_command_names() {
        let api = include_str!("../../src/api.ts");
        let start = api.find("type Command =").expect("`type Command` in src/api.ts");
        let list = &api[start..start + api[start..].find("\n\n").unwrap()];
        let ui: BTreeSet<&str> = list.split('\'').skip(1).step_by(2).collect();
        let backend: BTreeSet<&str> = super::NAMES.iter().copied().collect();
        assert_eq!(ui, backend);
    }
}
