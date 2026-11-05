//! Saved passwords. The core only sees the `SecretStore` trait; the app uses
//! the Windows Credential Manager, tests use memory.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::Result;
use crate::types::Target;

pub trait SecretStore: Send + Sync {
    fn get(&self, id: &str) -> Option<String>;
    fn set(&self, id: &str, secret: &str) -> Result<()>;
    fn delete(&self, id: &str);
    fn has(&self, id: &str) -> bool {
        self.get(id).is_some()
    }
}

/// Stable id for a target's password: `pw:user@host:port`.
pub fn password_id(target: &Target) -> String {
    format!("pw:{target}")
}

/// Windows Credential Manager via the keyring crate. Entries are stored as
/// `<id>.<service>`, e.g. `pw:alice@nas:22.simplessh2`.
pub struct KeyringSecrets {
    service: String,
}

impl KeyringSecrets {
    pub fn new(service: impl Into<String>) -> Self {
        Self { service: service.into() }
    }

    fn entry(&self, id: &str) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new(&self.service, id)
    }
}

impl SecretStore for KeyringSecrets {
    fn get(&self, id: &str) -> Option<String> {
        self.entry(id).and_then(|e| e.get_password()).ok()
    }

    fn set(&self, id: &str, secret: &str) -> Result<()> {
        Ok(self.entry(id).and_then(|e| e.set_password(secret))?)
    }

    fn delete(&self, id: &str) {
        let _ = self.entry(id).and_then(|e| e.delete_credential());
    }
}

#[derive(Default)]
pub struct MemorySecrets(Mutex<HashMap<String, String>>);

impl SecretStore for MemorySecrets {
    fn get(&self, id: &str) -> Option<String> {
        self.0.lock().unwrap().get(id).cloned()
    }

    fn set(&self, id: &str, secret: &str) -> Result<()> {
        self.0.lock().unwrap().insert(id.into(), secret.into());
        Ok(())
    }

    fn delete(&self, id: &str) {
        self.0.lock().unwrap().remove(id);
    }
}
