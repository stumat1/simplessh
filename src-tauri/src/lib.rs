//! The desktop shell: wires `ssh_core::Core` to Tauri. No SSH logic here.

mod commands;
mod sink;

use std::sync::Arc;

use ssh_core::migrate::import_v1;
use ssh_core::secrets::KeyringSecrets;
use ssh_core::{Core, CoreConfig, Timeouts};
use tauri::{AppHandle, Manager};

use commands::StartupNotices;

/// Credential Manager service for this version's saved passwords. Distinct
/// from v1's "simplessh", so v1's uninstaller can't remove them.
const SECRET_SERVICE: &str = "simplessh2";
const V1_SECRET_SERVICE: &str = "simplessh";
const V1_IDENTIFIER: &str = "com.simplessh.app";

pub fn run() {
    tauri::Builder::default()
        // First, so a second launch exits before touching any data files:
        // two processes would overwrite each other's saved hosts.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(commands::handler())
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle()
                    .plugin(tauri_plugin_log::Builder::default().level(log::LevelFilter::Info).build())?;
            }
            let (core, notices) = open_core(app.handle())?;
            app.manage(core);
            app.manage(StartupNotices(notices));
            create_main_window(app.handle())?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            // Close every SSH connection before quitting so none are leaked.
            if let tauri::RunEvent::ExitRequested { .. } = event {
                if let Some(core) = app.try_state::<Core>() {
                    core.disconnect_all();
                }
            }
        });
}

/// The window from tauri.conf.json (`create: false`), built here so the
/// webview can refuse `window.open`: nothing in the app needs a popup, and
/// one would load remote content in an unmanaged window. Links open in the
/// default browser through the opener plugin instead.
fn create_main_window(app: &AppHandle) -> tauri::Result<()> {
    let config = app.config().app.windows.iter().find(|w| w.label == "main").cloned().unwrap_or_default();
    tauri::WebviewWindowBuilder::from_config(app, &config)?
        .on_new_window(|url, _| {
            log::warn!("blocked a new window for {url}");
            tauri::webview::NewWindowResponse::Deny
        })
        .build()?;
    Ok(())
}

fn open_core(app: &AppHandle) -> Result<(Core, Vec<String>), Box<dyn std::error::Error>> {
    let paths = app.path();
    let config = CoreConfig {
        data_dir: paths.app_data_dir()?,
        // Hosts already trusted with Windows' ssh.exe are trusted here too.
        read_only_known_hosts: paths.home_dir().map(|h| h.join(".ssh").join("known_hosts")).into_iter().collect(),
        timeouts: Timeouts::default(),
    };
    let runtime = tauri::async_runtime::handle().inner().clone();
    let core = Core::open(config, Arc::new(KeyringSecrets::new(SECRET_SERVICE)), runtime);

    let mut notices = core.warnings();
    if core.is_first_run() {
        let v1_dir = paths.data_dir()?.join(V1_IDENTIFIER);
        match import_v1(&core, &v1_dir, &KeyringSecrets::new(V1_SECRET_SERVICE)) {
            Ok(i) if i.hosts + i.host_keys > 0 => notices.push(format!(
                "Imported from simplessh v1: {} saved host(s), {} trusted host key(s), {} saved password(s).",
                i.hosts, i.host_keys, i.passwords
            )),
            Ok(_) => {}
            Err(e) => notices.push(format!("Could not import from simplessh v1: {e}")),
        }
    }
    Ok((core, notices))
}
