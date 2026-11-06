//! One-time import from simplessh v1 (`%APPDATA%\com.simplessh.app`): saved
//! hosts, trusted host keys, and saved passwords. v1's files and credentials
//! are only read, never changed.

use std::collections::HashMap;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use russh::keys::PublicKey;
use serde::Deserialize;

use crate::secrets::{password_id, SecretStore};
use crate::types::{is_valid_host, HostEntry, Target};
use crate::{Core, Result};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub hosts: usize,
    pub host_keys: usize,
    pub passwords: usize,
}

#[derive(Deserialize)]
struct V1Hosts {
    #[serde(default)]
    hosts: Vec<V1Host>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V1Host {
    id: String,
    name: String,
    host: String,
    port: u16,
    username: String,
    #[serde(default)]
    save_password: bool,
}

/// v1 keyed trusted keys by "host:port" and stored the raw wire-format key.
#[derive(Deserialize)]
struct V1KnownHost {
    key: String,
}

/// Import whatever v1 left behind. Missing or unreadable v1 files are skipped.
pub fn import_v1(core: &Core, v1_dir: &Path, v1_secrets: &dyn SecretStore) -> Result<Imported> {
    let mut imported = Imported::default();

    if let Some(v1) = read_json::<V1Hosts>(&v1_dir.join("hosts.json")) {
        for h in v1.hosts {
            let target = Target { host: h.host, port: h.port, username: h.username };
            let entry = HostEntry { id: h.id, name: h.name, target: target.clone(), save_password: h.save_password };
            if core.save_host(entry).is_err() {
                continue;
            }
            imported.hosts += 1;
            let id = password_id(&target);
            if let Some(password) = v1_secrets.get(&id) {
                if !core.services.secrets.has(&id) && core.services.secrets.set(&id, &password).is_ok() {
                    imported.passwords += 1;
                }
            }
        }
    }

    if let Some(known) = read_json::<HashMap<String, V1KnownHost>>(&v1_dir.join("known_hosts.json")) {
        let trust = core.services.trust.lock().unwrap();
        for (host_port, entry) in known {
            let Some((host, port)) = host_port.rsplit_once(':') else { continue };
            let (Ok(port), Ok(raw)) = (port.parse::<u16>(), STANDARD.decode(&entry.key)) else { continue };
            // Written into known_hosts verbatim, so it must be a plain host name.
            if port == 0 || !is_valid_host(host) {
                continue;
            }
            let Ok(key) = PublicKey::from_bytes(&raw) else { continue };
            if trust.trust(host, port, &key).is_ok() {
                imported.host_keys += 1;
            }
        }
    }

    // Create the v2 host file even when there was nothing to import, so this
    // runs only once.
    core.hosts.lock().unwrap().flush()?;
    Ok(imported)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text)
        .map_err(|e| log::warn!("skipping v1 import of {}: {e}", path.display()))
        .ok()
}
