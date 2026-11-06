//! Versioned JSON files: `{ "version": N, "data": ... }`. Writes are atomic;
//! a corrupt file is moved aside rather than overwritten; a file from a newer
//! version is opened read-only so an older build can't silently downgrade it.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Serialize)]
struct EnvelopeOut<'a, T> {
    version: u32,
    data: &'a T,
}

#[derive(Deserialize)]
struct EnvelopeIn<T> {
    version: u32,
    data: T,
}

#[derive(Debug)]
pub struct Loaded<T> {
    pub data: T,
    /// Why the file couldn't be used as-is; worth showing the user.
    pub warning: Option<String>,
    /// Saving would destroy something we couldn't read or understand.
    pub read_only: bool,
}

pub fn load<T: DeserializeOwned + Default>(path: &Path, version: u32) -> Loaded<T> {
    let fresh = |warning, read_only| Loaded { data: T::default(), warning, read_only };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fresh(None, false),
        Err(e) => return fresh(Some(format!("{} could not be read: {e}", path.display())), true),
    };

    // Peek at the version before committing to this build's schema.
    let found = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("version")?.as_u64());
    if let Some(found) = found.filter(|&v| v > u64::from(version)) {
        return fresh(
            Some(format!(
                "{} was written by a newer version of simplessh (format {found}); it is read-only here.",
                path.display()
            )),
            true,
        );
    }

    match serde_json::from_str::<EnvelopeIn<T>>(&text) {
        Ok(envelope) if envelope.version == version => Loaded { data: envelope.data, warning: None, read_only: false },
        Ok(envelope) => fresh(
            Some(format!("{} has unsupported format {}.", path.display(), envelope.version)),
            true,
        ),
        Err(e) => {
            let backup = sibling(path, &format!("corrupt-{}", unix_time()));
            let warning = match std::fs::rename(path, &backup) {
                Ok(()) => format!("{} was corrupt ({e}); it was moved to {}.", path.display(), backup.display()),
                Err(move_err) => {
                    return fresh(
                        Some(format!("{} is corrupt ({e}) and could not be moved aside: {move_err}", path.display())),
                        true,
                    )
                }
            };
            log::warn!("{warning}");
            fresh(Some(warning), false)
        }
    }
}

pub fn save<T: Serialize>(path: &Path, version: u32, data: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(&EnvelopeOut { version, data })?;
    write_atomic(path, json.as_bytes())
}

/// Write a sibling temp file, flush it to disk, then rename it over `path`, so
/// a crash mid-write leaves the previous version intact.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Unique per write, so two writers can never share (and clobber) one temp file.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let tmp = sibling(path, &format!("tmp-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::msg(format!("Could not save {}: {e}", path.display()))
    })
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{suffix}"));
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    type Data = BTreeMap<String, u32>;

    #[test]
    fn round_trip_and_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        save(&path, 1, &Data::from([("a".into(), 1)])).unwrap();
        save(&path, 1, &Data::from([("b".into(), 2)])).unwrap();
        let loaded = load::<Data>(&path, 1);
        assert_eq!(loaded.data, Data::from([("b".into(), 2)]));
        assert!(loaded.warning.is_none() && !loaded.read_only);
        let leftovers = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 1, "no temp files left behind");
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"version\": 1"));
    }

    #[test]
    fn missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = load::<Data>(&dir.path().join("nope.json"), 1);
        assert!(loaded.data.is_empty() && loaded.warning.is_none() && !loaded.read_only);
    }

    #[test]
    fn corrupt_file_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        std::fs::write(&path, "{ not json").unwrap();
        let loaded = load::<Data>(&path, 1);
        assert!(loaded.data.is_empty() && loaded.warning.is_some() && !loaded.read_only);
        assert!(!path.exists());
        let backups: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("store.json.corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1);
    }

    #[test]
    fn newer_version_is_read_only_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let text = r#"{ "version": 7, "data": { "future": [1, 2] } }"#;
        std::fs::write(&path, text).unwrap();
        let loaded = load::<Data>(&path, 1);
        assert!(loaded.read_only && loaded.warning.is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
}
