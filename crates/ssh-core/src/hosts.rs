//! The saved-host list (`hosts.json`).

use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::store;
use crate::types::HostEntry;

const VERSION: u32 = 1;

pub struct HostStore {
    path: PathBuf,
    hosts: Vec<HostEntry>,
    warning: Option<String>,
    read_only: bool,
}

impl HostStore {
    pub fn open(path: PathBuf) -> Self {
        let loaded = store::load::<Vec<HostEntry>>(&path, VERSION);
        Self { path, hosts: loaded.data, warning: loaded.warning, read_only: loaded.read_only }
    }

    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    pub fn list(&self) -> &[HostEntry] {
        &self.hosts
    }

    /// Insert or update by id. A new entry (empty id) for a user@host:port
    /// that is already saved updates that entry instead of duplicating it.
    pub fn save(&mut self, input: HostEntry) -> Result<HostEntry> {
        input.target.validate()?;
        if input.name.trim().is_empty() {
            return Err(Error::msg("Enter a name for this host."));
        }
        let id = if !input.id.is_empty() {
            input.id.clone()
        } else if let Some(existing) = self.hosts.iter().find(|h| h.target == input.target) {
            existing.id.clone()
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        let entry = HostEntry { id, ..input };
        let mut next = self.hosts.clone();
        match next.iter_mut().find(|h| h.id == entry.id) {
            Some(slot) => *slot = entry.clone(),
            None => next.push(entry.clone()),
        }
        self.commit(next)?;
        Ok(entry)
    }

    /// Returns the removed entry, or None if no entry had that id.
    pub fn delete(&mut self, id: &str) -> Result<Option<HostEntry>> {
        let Some(index) = self.hosts.iter().position(|h| h.id == id) else {
            return Ok(None);
        };
        let mut next = self.hosts.clone();
        let removed = next.remove(index);
        self.commit(next)?;
        Ok(Some(removed))
    }

    /// Write the current list (creates the file on first run).
    pub fn flush(&mut self) -> Result<()> {
        self.commit(self.hosts.clone())
    }

    fn commit(&mut self, next: Vec<HostEntry>) -> Result<()> {
        if self.read_only {
            return Err(Error::msg(self.warning.clone().unwrap_or_else(|| "The host list is read-only.".into())));
        }
        store::save(&self.path, VERSION, &next)?;
        self.hosts = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Target;

    fn entry(name: &str, host: &str) -> HostEntry {
        HostEntry {
            id: String::new(),
            name: name.into(),
            target: Target { host: host.into(), port: 22, username: "u".into() },
            save_password: false,
        }
    }

    #[test]
    fn save_update_delete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts.json");
        let mut store = HostStore::open(path.clone());
        let saved = store.save(entry("NAS", "nas")).unwrap();
        assert!(!saved.id.is_empty());
        store.save(HostEntry { name: "Renamed".into(), ..saved.clone() }).unwrap();

        let mut reloaded = HostStore::open(path);
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.list()[0].name, "Renamed");
        assert_eq!(reloaded.delete(&saved.id).unwrap().map(|h| h.id), Some(saved.id.clone()));
        assert!(reloaded.list().is_empty());
        assert!(reloaded.delete(&saved.id).unwrap().is_none());
    }

    #[test]
    fn same_target_updates_instead_of_duplicating() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HostStore::open(dir.path().join("hosts.json"));
        let first = store.save(entry("NAS", "nas")).unwrap();
        let second = store.save(HostEntry { save_password: true, ..entry("NAS 2", "nas") }).unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(store.list().len(), 1);
        assert!(store.list()[0].save_password);
    }

    #[test]
    fn rejects_invalid_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HostStore::open(dir.path().join("hosts.json"));
        assert!(store.save(entry("", "nas")).is_err());
        assert!(store.save(entry("Bad", "has space")).is_err());
        // known_hosts pattern characters.
        for host in ["a,b", "*", "nas?", "!nas", "[nas]:22", "|1|x", "#nas", "@revoked"] {
            assert!(store.save(entry("Bad", host)).is_err(), "{host}");
        }
        for host in ["nas", "pi-4.lab", "192.168.1.10", "fe80::1%3", "my_host", "café.lab"] {
            assert!(Target { host: host.into(), port: 22, username: "u".into() }.validate().is_ok(), "{host}");
        }
        assert!(store.list().is_empty());
    }
}
