//! Servers whose certificate or SSH host key the user trusted (`%APPDATA%\rdp-rs\known_hosts.json`).
//!
//! Trust on first use: the first connection to a host asks, a matching
//! key/certificate later connects silently, and a changed one asks again with
//! a warning. Only fingerprints are stored, nothing secret.
//!
//! Every update re-reads, merges, and atomically writes the store under a
//! cross-process lock file via [`remora_link::store::update_within`]. Lookups
//! fail closed ([`Lookup::StoreError`]) on unreadable or damaged stores, and
//! updates refuse to overwrite damaged stores.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Whether a remembered entry is an RDP TLS certificate or an SSH jump host key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Used by the Trusted Hosts UI in Wave 2.
pub enum HostKind {
    Rdp,
    Ssh,
}

/// One remembered entry in `known_hosts.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Used by the Trusted Hosts UI in Wave 2.
pub struct KnownEntry {
    pub key: String,
    pub kind: HostKind,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
}

/// Result of checking a presented certificate or SSH host key against `known_hosts.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// Matches the remembered fingerprint.
    Trusted,
    /// No record for this host: first contact.
    New,
    /// A different fingerprint was previously remembered.
    Changed(String),
    /// The store exists but could not be read or parsed; callers must fail closed.
    StoreError(String),
}

fn path() -> Option<PathBuf> {
    crate::store::data_dir().map(|d| d.join("known_hosts.json"))
}

fn key(host: &str, port: u16) -> String {
    format!("{}:{port}", host.to_lowercase())
}

fn parse(p: &Path, bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("cannot parse {}: {e}", p.display()))
}

fn load_strict(p: &Path) -> Result<BTreeMap<String, String>, String> {
    match std::fs::read(p) {
        Ok(bytes) => parse(p, &bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!("cannot read {}: {e}", p.display())),
    }
}

fn update_store<R>(
    p: &Path,
    wait: Duration,
    change: impl FnOnce(&mut BTreeMap<String, String>) -> (bool, R),
) -> Result<R, String> {
    remora_link::store::update_within(p, wait, |cur| {
        let mut all = match cur {
            Some(bytes) => parse(p, &bytes).map_err(remora_link::Error::Malformed)?,
            None => BTreeMap::new(),
        };
        let (changed, out) = change(&mut all);
        if !changed {
            return Ok((None, out));
        }
        let json = serde_json::to_vec_pretty(&all).map_err(|e| {
            remora_link::Error::Malformed(format!("cannot encode {}: {e}", p.display()))
        })?;
        Ok((Some(json), out))
    })
    .map_err(|e| match e {
        remora_link::Error::Malformed(m) => m,
        remora_link::Error::Io(io) => format!("cannot update {}: {io}", p.display()),
        other => format!("cannot update {}: {other}", p.display()),
    })
}

fn check_key_in(p: &Path, entry_key: &str, fingerprint: &str) -> Lookup {
    match load_strict(p) {
        Err(e) => Lookup::StoreError(e),
        Ok(all) => match all.get(entry_key) {
            None => Lookup::New,
            Some(saved) if saved == fingerprint => Lookup::Trusted,
            Some(saved) => Lookup::Changed(saved.clone()),
        },
    }
}

fn remember_key_in(p: &Path, entry_key: String, fingerprint: &str) -> Result<(), String> {
    update_store(p, LOCK_WAIT, |all| {
        if all.get(&entry_key).map(String::as_str) == Some(fingerprint) {
            return (false, ());
        }
        all.insert(entry_key, fingerprint.to_string());
        (true, ())
    })
}

fn parse_entry(raw_key: String, fingerprint: String) -> KnownEntry {
    let (kind, rest) = match raw_key.strip_prefix("ssh:") {
        Some(r) => (HostKind::Ssh, r),
        None => (HostKind::Rdp, raw_key.as_str()),
    };
    let (host, port) = match rest
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse().ok()?)))
    {
        Some((h, port)) => (h.to_string(), port),
        None => (rest.to_string(), 0),
    };
    KnownEntry {
        key: raw_key,
        kind,
        host,
        port,
        fingerprint,
    }
}

/// Checks an RDP server's SHA-256 certificate fingerprint against `known_hosts.json`.
pub fn check(host: &str, port: u16, sha256_hex: &str) -> Lookup {
    let Some(p) = path() else {
        return Lookup::StoreError("no settings folder".into());
    };
    check_in(&p, host, port, sha256_hex)
}

pub(crate) fn check_in(p: &Path, host: &str, port: u16, sha256_hex: &str) -> Lookup {
    check_key_in(p, &key(host, port), sha256_hex)
}

/// The remembered fingerprint (lower-case hex SHA-256) of a host.
pub fn lookup(host: &str, port: u16) -> Option<String> {
    lookup_in(&path()?, host, port)
}

pub fn remember(host: &str, port: u16, sha256_hex: &str) -> Result<(), String> {
    let p = path().ok_or("no settings folder")?;
    remember_in(&p, host, port, sha256_hex)
}

fn lookup_in(p: &Path, host: &str, port: u16) -> Option<String> {
    load_strict(p).ok()?.get(&key(host, port)).cloned()
}

fn remember_in(p: &Path, host: &str, port: u16, sha256_hex: &str) -> Result<(), String> {
    remember_key_in(p, key(host, port), sha256_hex)
}

/// SSH host keys (jump hosts, RDP-88) live in the same file under
/// `ssh:host:port`, as OpenSSH's `SHA256:...` fingerprint.
fn ssh_host(host: &str) -> String {
    format!("ssh:{host}")
}

/// Checks an SSH jump host's key fingerprint against `known_hosts.json`.
pub fn check_ssh(host: &str, port: u16, fingerprint: &str) -> Lookup {
    let Some(p) = path() else {
        return Lookup::StoreError("no settings folder".into());
    };
    check_ssh_in(&p, host, port, fingerprint)
}

pub(crate) fn check_ssh_in(p: &Path, host: &str, port: u16, fingerprint: &str) -> Lookup {
    check_key_in(p, &key(&ssh_host(host), port), fingerprint)
}

/// The remembered SSH host key fingerprint of a jump host.
#[allow(dead_code)] // Kept for callers migrating from Option to Lookup.
pub fn lookup_ssh(host: &str, port: u16) -> Option<String> {
    lookup_in(&path()?, &ssh_host(host), port)
}

pub fn remember_ssh(host: &str, port: u16, fingerprint: &str) -> Result<(), String> {
    let p = path().ok_or("no settings folder")?;
    remember_ssh_in(&p, host, port, fingerprint)
}

#[allow(dead_code)]
pub(crate) fn lookup_ssh_in(p: &Path, host: &str, port: u16) -> Option<String> {
    lookup_in(p, &ssh_host(host), port)
}

pub(crate) fn remember_ssh_in(p: &Path, host: &str, port: u16, fp: &str) -> Result<(), String> {
    remember_key_in(p, key(&ssh_host(host), port), fp)
}

/// Lists every remembered RDP and SSH entry in `known_hosts.json`.
#[allow(dead_code)] // Used by the Trusted Hosts UI in Wave 2.
pub fn list() -> Result<Vec<KnownEntry>, String> {
    let p = path().ok_or("no settings folder")?;
    list_in(&p)
}

#[allow(dead_code)]
pub(crate) fn list_in(p: &Path) -> Result<Vec<KnownEntry>, String> {
    let all = load_strict(p)?;
    Ok(all.into_iter().map(|(k, fp)| parse_entry(k, fp)).collect())
}

/// Removes an entry from `known_hosts.json` by its map key (`host:port` or `ssh:host:port`).
#[allow(dead_code)] // Used by the Trusted Hosts UI in Wave 2.
pub fn forget(entry_key: &str) -> Result<(), String> {
    let p = path().ok_or("no settings folder")?;
    forget_in(&p, entry_key)
}

#[allow(dead_code)]
pub(crate) fn forget_in(p: &Path, entry_key: &str) -> Result<(), String> {
    let lower = entry_key.to_lowercase();
    update_store(p, LOCK_WAIT, |all| {
        let removed =
            all.remove(entry_key).is_some() || (lower != entry_key && all.remove(&lower).is_some());
        (removed, ())
    })
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("remora-known-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn remembers_per_host_and_port() {
        let dir = temp_dir("basic");
        let p = dir.join("known_hosts.json");
        assert_eq!(lookup_in(&p, "PC", 3389), None);
        remember_in(&p, "PC", 3389, "aa").unwrap();
        assert_eq!(
            lookup_in(&p, "pc", 3389).as_deref(),
            Some("aa"),
            "host names ignore case"
        );
        assert_eq!(
            lookup_in(&p, "pc", 3390),
            None,
            "another port is another server"
        );
        remember_in(&p, "pc", 3389, "bb").unwrap();
        assert_eq!(lookup_in(&p, "PC", 3389).as_deref(), Some("bb"));
        assert_eq!(
            lookup_ssh_in(&p, "pc", 3389),
            None,
            "SSH keys are kept apart"
        );
        remember_ssh_in(&p, "PC", 22, "SHA256:abc").unwrap();
        assert_eq!(lookup_ssh_in(&p, "pc", 22).as_deref(), Some("SHA256:abc"));
        assert_eq!(lookup_in(&p, "pc", 22), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_distinguishes_new_trusted_and_changed() {
        let dir = temp_dir("check");
        let p = dir.join("known_hosts.json");
        assert_eq!(check_in(&p, "PC", 3389, "aa"), Lookup::New);
        assert_eq!(check_ssh_in(&p, "PC", 22, "SHA256:x"), Lookup::New);

        remember_in(&p, "PC", 3389, "aa").unwrap();
        remember_ssh_in(&p, "PC", 22, "SHA256:x").unwrap();

        assert_eq!(check_in(&p, "pc", 3389, "aa"), Lookup::Trusted);
        assert_eq!(check_in(&p, "pc", 3389, "bb"), Lookup::Changed("aa".into()));
        assert_eq!(check_in(&p, "pc", 3390, "aa"), Lookup::New);
        assert_eq!(check_in(&p, "pc", 22, "SHA256:x"), Lookup::New);

        assert_eq!(check_ssh_in(&p, "pc", 22, "SHA256:x"), Lookup::Trusted);
        assert_eq!(
            check_ssh_in(&p, "pc", 22, "SHA256:y"),
            Lookup::Changed("SHA256:x".into())
        );
        assert_eq!(check_ssh_in(&p, "pc", 3389, "aa"), Lookup::New);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_and_unreadable_store_fails_closed_and_refuses_overwrite() {
        let dir = temp_dir("corrupt");
        let p = dir.join("known_hosts.json");
        for bad in [&b"{not valid json"[..], b"", b"[]"] {
            std::fs::write(&p, bad).unwrap();
            assert!(
                matches!(check_in(&p, "pc", 3389, "aa"), Lookup::StoreError(_)),
                "RDP check must fail closed for {bad:?}"
            );
            assert!(
                matches!(
                    check_ssh_in(&p, "pc", 22, "SHA256:abc"),
                    Lookup::StoreError(_)
                ),
                "SSH check must fail closed for {bad:?}"
            );
            assert!(list_in(&p).is_err());
            assert!(remember_in(&p, "pc", 3389, "aa").is_err());
            assert!(remember_ssh_in(&p, "pc", 22, "SHA256:abc").is_err());
            assert!(forget_in(&p, "pc:3389").is_err());
            assert_eq!(
                std::fs::read(&p).unwrap(),
                bad,
                "damaged store must stay untouched on disk"
            );
        }

        // An unreadable path (a directory at known_hosts.json) also fails closed.
        let dir_store = dir.join("dir_as_file.json");
        std::fs::create_dir_all(&dir_store).unwrap();
        assert!(matches!(
            check_in(&dir_store, "pc", 3389, "aa"),
            Lookup::StoreError(_)
        ));
        assert!(matches!(
            check_ssh_in(&dir_store, "pc", 22, "SHA256:abc"),
            Lookup::StoreError(_)
        ));
        assert!(remember_in(&dir_store, "pc", 3389, "aa").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_writes_merge_without_losing_entries() {
        let dir = temp_dir("concurrent");
        let p = dir.join("known_hosts.json");
        let threads: Vec<_> = (0..8u16)
            .map(|i| {
                let p = p.clone();
                std::thread::spawn(move || {
                    remember_in(&p, &format!("rdp-a-{i}"), 3389, &format!("fp-a-{i}")).unwrap();
                    remember_in(&p, &format!("rdp-b-{i}"), 3390, &format!("fp-b-{i}")).unwrap();
                    remember_ssh_in(&p, &format!("jump-{i}"), 22, &format!("SHA256:{i}")).unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let entries = list_in(&p).unwrap();
        assert_eq!(entries.len(), 24, "every concurrent entry must be kept");
        for i in 0..8u16 {
            assert_eq!(
                check_in(&p, &format!("rdp-a-{i}"), 3389, &format!("fp-a-{i}")),
                Lookup::Trusted
            );
            assert_eq!(
                check_in(&p, &format!("rdp-b-{i}"), 3390, &format!("fp-b-{i}")),
                Lookup::Trusted
            );
            assert_eq!(
                check_ssh_in(&p, &format!("jump-{i}"), 22, &format!("SHA256:{i}")),
                Lookup::Trusted
            );
        }
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["known_hosts.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_and_forget_manage_rdp_and_ssh_entries() {
        let dir = temp_dir("list-forget");
        let p = dir.join("known_hosts.json");
        assert_eq!(list_in(&p).unwrap(), Vec::new());
        forget_in(&p, "missing:3389").unwrap();
        assert!(
            !p.exists(),
            "forgetting from missing store does not create file"
        );

        remember_in(&p, "PC", 3389, "aa").unwrap();
        remember_in(&p, "fd00::1", 3390, "bb").unwrap();
        remember_ssh_in(&p, "Bastion", 22, "SHA256:b").unwrap();
        remember_ssh_in(&p, "fd00::2", 2222, "SHA256:v6").unwrap();

        let entries = list_in(&p).unwrap();
        assert_eq!(
            entries,
            vec![
                KnownEntry {
                    key: "fd00::1:3390".into(),
                    kind: HostKind::Rdp,
                    host: "fd00::1".into(),
                    port: 3390,
                    fingerprint: "bb".into(),
                },
                KnownEntry {
                    key: "pc:3389".into(),
                    kind: HostKind::Rdp,
                    host: "pc".into(),
                    port: 3389,
                    fingerprint: "aa".into(),
                },
                KnownEntry {
                    key: "ssh:bastion:22".into(),
                    kind: HostKind::Ssh,
                    host: "bastion".into(),
                    port: 22,
                    fingerprint: "SHA256:b".into(),
                },
                KnownEntry {
                    key: "ssh:fd00::2:2222".into(),
                    kind: HostKind::Ssh,
                    host: "fd00::2".into(),
                    port: 2222,
                    fingerprint: "SHA256:v6".into(),
                },
            ]
        );

        forget_in(&p, "PC:3389").unwrap();
        forget_in(&p, "ssh:bastion:22").unwrap();
        assert_eq!(check_in(&p, "pc", 3389, "aa"), Lookup::New);
        assert_eq!(check_ssh_in(&p, "bastion", 22, "SHA256:b"), Lookup::New);
        assert_eq!(check_in(&p, "fd00::1", 3390, "bb"), Lookup::Trusted);
        assert_eq!(
            check_ssh_in(&p, "fd00::2", 2222, "SHA256:v6"),
            Lookup::Trusted
        );
        assert_eq!(list_in(&p).unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
