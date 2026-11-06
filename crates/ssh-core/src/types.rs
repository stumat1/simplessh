//! Types shared with the UI. `cargo test -p ssh-core` exports each one to
//! `src/generated/*.ts`; nothing on the TypeScript side is written by hand.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::{Error, Result};

/// user@host:port: what a connection, a saved password and a trusted key are keyed by.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub username: String,
}

/// Letters, digits and `.-_` (names), `:` and `%` (IPv6, zone ids). This
/// also keeps out characters that mean something in known_hosts (`,*?!|#@[]`),
/// so a saved host can never become a pattern there.
pub fn is_valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 255 && host.chars().all(|c| c.is_alphanumeric() || ".-_:%".contains(c))
}

impl Target {
    pub fn validate(&self) -> Result<()> {
        let bad = |s: &str| s.chars().any(|c| c.is_whitespace() || c.is_control());
        if !is_valid_host(&self.host) {
            return Err(Error::msg("Enter a valid host name or IP address."));
        }
        if self.port == 0 {
            return Err(Error::msg("The port must be between 1 and 65535."));
        }
        if self.username.is_empty() || self.username.len() > 256 || bad(&self.username) {
            return Err(Error::msg("Enter a valid user name."));
        }
        Ok(())
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}:{}", self.username, self.host, self.port)
    }
}

/// A saved host. The password itself never lives here (see `secrets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export)]
pub struct HostEntry {
    /// Empty when creating a new entry.
    pub id: String,
    pub name: String,
    #[serde(flatten)]
    #[ts(flatten)]
    pub target: Target,
    /// Persist the password after a successful connection.
    pub save_password: bool,
}

/// A request to open a session (a saved host or a one-off connection).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export)]
pub struct ConnectRequest {
    #[serde(flatten)]
    #[ts(flatten)]
    pub target: Target,
    /// Omitted to use the saved password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub password: Option<String>,
    /// Save the password once authentication succeeds.
    #[serde(default)]
    pub save_password: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct TerminalSize {
    pub cols: u32,
    pub rows: u32,
}

/// Where a session is in its life. Every session ends with exactly one `closed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(tag = "phase", rename_all = "camelCase")]
#[ts(export)]
pub enum SessionState {
    Connecting,
    /// Paused until the user answers a `hostKey` event.
    AwaitingHostKey,
    Authenticating,
    Ready,
    /// `error` is set when the session failed rather than ended normally.
    Closed {
        #[ts(optional)]
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export)]
pub enum HostKeyStatus {
    /// Never seen before.
    Unknown,
    /// Differs from a key trusted earlier: possibly a man-in-the-middle.
    Changed,
    /// The host is known only by keys of other types. Servers rarely drop a
    /// key type, so this is also a possible man-in-the-middle.
    NewKeyType,
}

/// A host key that needs the user's trust decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export)]
pub struct HostKeyPrompt {
    pub host: String,
    pub port: u16,
    /// Key algorithm, e.g. "ssh-ed25519".
    pub algorithm: String,
    /// "SHA256:…", the same format `ssh-keygen -lf` prints.
    pub fingerprint: String,
    pub status: HostKeyStatus,
    /// For `changed` / `newKeyType`: the type of the key on file.
    #[ts(optional)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_algorithm: Option<String>,
    /// For `changed` / `newKeyType`: the fingerprint on file.
    #[ts(optional)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_fingerprint: Option<String>,
    /// For `changed` / `newKeyType`: the known_hosts file holding that key.
    #[ts(optional)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_location: Option<String>,
    /// Set when a known_hosts file couldn't be read, so a changed key could
    /// look unknown.
    #[ts(optional)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_warning: Option<String>,
}

/// Everything a session reports besides terminal output, in order, on the
/// session's own stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(tag = "type", rename_all = "camelCase")]
#[ts(export)]
pub enum SessionEvent {
    State { state: SessionState },
    HostKey { prompt: HostKeyPrompt },
    /// Something worth telling the user that doesn't end the session.
    Notice { message: String },
}
