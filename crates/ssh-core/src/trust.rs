//! Host-key trust in OpenSSH `known_hosts` format.
//!
//! Keys the user trusts in this app are written to the app's own file. Extra
//! files (normally `~/.ssh/known_hosts`) are only read, so hosts already
//! trusted with `ssh.exe` aren't unknown here, and a changed key is caught even
//! if it was only ever trusted there.
//!
//! Supported: plain and hashed (`|1|salt|hash`) host names, `*`/`?` wildcards,
//! `!` negation, `[host]:port`, and `@revoked`. `@cert-authority` lines are
//! ignored because the app has no host-certificate trust.

use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::{HashAlg, PublicKey};
use sha1::Sha1;

use crate::error::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyCheck {
    Match,
    Unknown,
    Changed { known_fingerprint: String, location: PathBuf },
    Revoked { location: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marker {
    Revoked,
    CertAuthority,
}

struct Entry {
    marker: Option<Marker>,
    patterns: String,
    key: PublicKey,
}

pub struct TrustStore {
    app_file: PathBuf,
    read_only_files: Vec<PathBuf>,
}

/// The name known_hosts uses for a host: `host`, or `[host]:port` off port 22.
pub fn known_hosts_name(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

impl TrustStore {
    pub fn new(app_file: PathBuf, read_only_files: Vec<PathBuf>) -> Self {
        Self { app_file, read_only_files }
    }

    pub fn app_file(&self) -> &Path {
        &self.app_file
    }

    /// Classify a presented key. The second value is set when a file couldn't
    /// be read, since trust recorded there can't be checked.
    pub fn check(&self, host: &str, port: u16, key: &PublicKey) -> (HostKeyCheck, Option<String>) {
        let name = known_hosts_name(host, port);
        let mut warning = None;
        let mut matched = false;
        let mut changed = None;

        for file in std::iter::once(&self.app_file).chain(&self.read_only_files) {
            let entries = match read_entries(file) {
                Ok(entries) => entries,
                Err(e) => {
                    warning = Some(format!("{} could not be read: {e}", file.display()));
                    continue;
                }
            };
            for entry in entries.iter().filter(|e| host_matches(&e.patterns, &name)) {
                let same_key = entry.key.key_data() == key.key_data();
                match entry.marker {
                    Some(Marker::Revoked) if same_key => return (HostKeyCheck::Revoked { location: file.clone() }, warning),
                    Some(_) => {}
                    None if same_key => matched = true,
                    // A different key of another algorithm isn't a change:
                    // servers have several host keys and may offer a new type.
                    None if entry.key.algorithm() == key.algorithm() && changed.is_none() => {
                        changed = Some(HostKeyCheck::Changed {
                            known_fingerprint: fingerprint(&entry.key),
                            location: file.clone(),
                        });
                    }
                    None => {}
                }
            }
        }

        let check = if matched { HostKeyCheck::Match } else { changed.unwrap_or(HostKeyCheck::Unknown) };
        (check, warning)
    }

    /// Trust `key` for this host in the app's file, replacing any key of the
    /// same algorithm recorded there before.
    pub fn trust(&self, host: &str, port: u16, key: &PublicKey) -> Result<()> {
        let name = known_hosts_name(host, port);
        let existing = match std::fs::read_to_string(&self.app_file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let mut out = String::with_capacity(existing.len() + 128);
        for line in existing.lines() {
            let replaced = parse_line(line).is_some_and(|e| {
                e.marker.is_none() && e.key.algorithm() == key.algorithm() && host_matches(&e.patterns, &name)
            });
            if !replaced {
                out.push_str(line);
                out.push('\n');
            }
        }
        let openssh = key.to_openssh().map_err(|e| crate::Error::msg(format!("Could not encode host key: {e}")))?;
        out.push_str(&format!("{name} {}\n", openssh.trim_end()));
        crate::store::write_atomic(&self.app_file, out.as_bytes())
    }
}

/// Entries of one file. A missing file has none; lines that don't parse are skipped.
fn read_entries(path: &Path) -> std::io::Result<Vec<Entry>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text.lines().filter_map(parse_line).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn parse_line(line: &str) -> Option<Entry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let mut first = fields.next()?;
    let marker = match first {
        "@revoked" => Some(Marker::Revoked),
        "@cert-authority" => Some(Marker::CertAuthority),
        m if m.starts_with('@') => return None,
        _ => None,
    };
    if marker.is_some() {
        first = fields.next()?;
    }
    let algorithm = fields.next()?;
    let base64 = fields.next()?;
    let key = PublicKey::from_openssh(&format!("{algorithm} {base64}")).ok()?;
    Some(Entry { marker, patterns: first.to_string(), key })
}

/// OpenSSH host-pattern matching: any positive match, and no negated one.
fn host_matches(patterns: &str, name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns.split(',') {
        if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard(&negated.to_ascii_lowercase(), name) {
                return false;
            }
        } else if pattern.starts_with("|1|") {
            matched |= hashed_matches(pattern, name);
        } else {
            matched |= wildcard(&pattern.to_ascii_lowercase(), name);
        }
    }
    matched
}

fn hashed_matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('|').skip(2);
    let (Some(Ok(salt)), Some(Ok(hash))) = (
        parts.next().map(|p| STANDARD.decode(p)),
        parts.next().map(|p| STANDARD.decode(p)),
    ) else {
        return false;
    };
    Hmac::<Sha1>::new_from_slice(&salt)
        .map(|mac| mac.chain_update(name.as_bytes()).verify_slice(&hash).is_ok())
        .unwrap_or(false)
}

/// `*` matches any run of characters, `?` exactly one.
fn wildcard(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway ed25519 public keys (from russh's known_hosts tests).
    const KEY_A: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const KEY_B: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X";

    fn key(s: &str) -> PublicKey {
        PublicKey::from_openssh(s).unwrap()
    }

    fn store(app: &str, system: &str) -> (tempfile::TempDir, TrustStore) {
        let dir = tempfile::tempdir().unwrap();
        let app_file = dir.path().join("known_hosts");
        let system_file = dir.path().join("system_known_hosts");
        std::fs::write(&app_file, app).unwrap();
        std::fs::write(&system_file, system).unwrap();
        (dir, TrustStore::new(app_file, vec![system_file]))
    }

    #[test]
    fn unknown_then_trusted() {
        let (_dir, trust) = store("", "");
        assert_eq!(trust.check("nas", 22, &key(KEY_A)).0, HostKeyCheck::Unknown);
        trust.trust("nas", 22, &key(KEY_A)).unwrap();
        assert_eq!(trust.check("NAS", 22, &key(KEY_A)).0, HostKeyCheck::Match);
        assert_eq!(trust.check("nas", 2222, &key(KEY_A)).0, HostKeyCheck::Unknown);
    }

    #[test]
    fn changed_key_reports_old_fingerprint_and_trust_replaces_it() {
        let (_dir, trust) = store(&format!("[nas]:2222 {KEY_A}\nother {KEY_A}\n"), "");
        match trust.check("nas", 2222, &key(KEY_B)).0 {
            HostKeyCheck::Changed { known_fingerprint, .. } => assert_eq!(known_fingerprint, fingerprint(&key(KEY_A))),
            other => panic!("expected Changed, got {other:?}"),
        }
        trust.trust("nas", 2222, &key(KEY_B)).unwrap();
        assert_eq!(trust.check("nas", 2222, &key(KEY_B)).0, HostKeyCheck::Match);
        assert_eq!(trust.check("nas", 2222, &key(KEY_A)).0, HostKeyCheck::Changed {
            known_fingerprint: fingerprint(&key(KEY_B)),
            location: trust.app_file().to_path_buf(),
        });
        // Unrelated entries survive the rewrite.
        assert_eq!(trust.check("other", 22, &key(KEY_A)).0, HostKeyCheck::Match);
    }

    #[test]
    fn read_only_file_counts_but_is_never_written() {
        let system = format!("# comment\n\nnas,192.168.0.2 {KEY_A} alice@laptop\n");
        let (dir, trust) = store("", &system);
        assert_eq!(trust.check("192.168.0.2", 22, &key(KEY_A)).0, HostKeyCheck::Match);
        assert!(matches!(trust.check("nas", 22, &key(KEY_B)).0, HostKeyCheck::Changed { .. }));
        trust.trust("nas", 22, &key(KEY_B)).unwrap();
        assert_eq!(trust.check("nas", 22, &key(KEY_B)).0, HostKeyCheck::Match);
        assert_eq!(std::fs::read_to_string(dir.path().join("system_known_hosts")).unwrap(), system);
    }

    #[test]
    fn hashed_wildcard_negated_and_revoked() {
        // HMAC-SHA1 of "example.com" from russh's own test suite, with that test's key.
        let hashed = "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";
        let system = format!("{hashed}\n*.lab,!bad.lab {KEY_A}\n@revoked * {KEY_B}\n@cert-authority * {KEY_A}\n");
        let (_dir, trust) = store("", &system);
        let hashed_key = key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF");
        assert_eq!(trust.check("example.com", 22, &hashed_key).0, HostKeyCheck::Match);
        assert_eq!(trust.check("example.org", 22, &hashed_key).0, HostKeyCheck::Unknown);
        assert_eq!(trust.check("pi.lab", 22, &key(KEY_A)).0, HostKeyCheck::Match);
        assert_eq!(trust.check("bad.lab", 22, &key(KEY_A)).0, HostKeyCheck::Unknown);
        assert!(matches!(trust.check("anything", 22, &key(KEY_B)).0, HostKeyCheck::Revoked { .. }));
    }

    #[test]
    fn different_algorithm_is_not_a_change() {
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDHO8MKI80l58FimJViaiI07Dex+FIX4tTK85AOGVqTOFZcxgcFRGj7A1Z1s4DiNpEYYxLYK2r3sYbOE94aR8TQVTe7j/lLfVG1g8QXl4zyok5dhdjCYOPa8FoF6HDSoc3Um54IdA//TEbhkPOjrQgnl894IImwpOkBKG3mqSSuxw==";
        let (_dir, trust) = store(&format!("nas {rsa}\n"), "");
        assert_eq!(trust.check("nas", 22, &key(KEY_A)).0, HostKeyCheck::Unknown);
    }

    #[test]
    fn wildcards() {
        assert!(wildcard("*.lab", "pi.lab"));
        assert!(wildcard("pi?", "pi4"));
        assert!(wildcard("*", ""));
        assert!(!wildcard("pi?", "pi"));
        assert!(!wildcard("*.lab", "pi.lab.example"));
        assert!(wildcard("[nas]:*", "[nas]:2222"));
    }
}
