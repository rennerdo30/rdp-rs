//! The host password and logon rate limiting.
//!
//! The password is stored as an Argon2id hash in the PHC string format
//! (`password.argon2` in the data directory); the plain password is never
//! written. Verification is Argon2's own constant-time comparison. Any user
//! name is accepted: the password is the host's single credential.
//!
//! For NLA (CredSSP with NTLMv2, which needs the password's NT hash to check
//! a client's proof) `set-password` also stores the NT hash, MD4 of the
//! UTF-16LE password, in `password.nt`. **The NT hash is password-equivalent
//! for NTLM**: whoever reads it can log on to this host over NLA (and
//! pass-the-hash to any other service that takes the same password). It is
//! therefore protected exactly like the TLS private key (`cert.rs`): DPAPI in
//! user scope on Windows, a 0600 file in a 0700 directory elsewhere. It is
//! wiped from memory (`zeroize`) wherever this module holds it temporarily;
//! the running host keeps it in memory while NLA is on.
//!
//! A data directory that only has the Argon2id hash (made before NLA
//! existed) starts with NLA unavailable and serves TLS clients as before; a
//! TLS logon with the right password then derives and stores the NT hash
//! ([`Authenticator::password_accepted`]), and `set-password` writes it too.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use zeroize::Zeroizing;

use crate::backend::Authenticator;
use crate::cert::{self, Protector};
use crate::info;

/// The NT hash of the host password, wiped when dropped.
pub type NtHash = Zeroizing<[u8; 16]>;

/// First four bytes of `password.nt`.
const NT_MAGIC: &[u8; 4] = b"RHN1";

/// The shortest password `set-password` takes.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Argon2id cost: 64 MiB, 3 passes, 1 lane (as Remora's vault): about half
/// a second per logon attempt on a desktop PC, which also slows guessing.
fn params() -> Params {
    Params::new(64 * 1024, 3, 1, None).expect("valid Argon2 parameters")
}

/// `<data dir>/password.argon2`.
pub fn password_path(dir: &Path) -> PathBuf {
    dir.join("password.argon2")
}

/// Hashes a password with Argon2id and a random salt (PHC string).
pub fn hash_password(password: &str) -> io::Result<String> {
    hash_with(password, params())
}

fn hash_with(password: &str, params: Params) -> io::Result<String> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| io::Error::other(format!("cannot hash the password: {e}")))
}

/// `<data dir>/password.nt`: the protected NT hash.
pub fn nt_hash_path(dir: &Path) -> PathBuf {
    dir.join("password.nt")
}

/// The NT hash of a password (MD4 of its UTF-16LE form; MS-NLMP 3.3.1).
pub fn nt_hash_of(password: &str) -> NtHash {
    Zeroizing::new(rdp::ntlm::nt_hash(password))
}

/// Writes the NT hash, protected by `protector` like the TLS key.
pub fn store_nt_hash(dir: &Path, hash: &[u8; 16], protector: &dyn Protector) -> io::Result<()> {
    crate::paths::write_private(&nt_hash_path(dir), &nt_hash_file(hash, protector)?)
}

/// As [`store_nt_hash`], but never replaces a stored hash
/// (`ErrorKind::AlreadyExists`).
pub fn store_nt_hash_new(dir: &Path, hash: &[u8; 16], protector: &dyn Protector) -> io::Result<()> {
    crate::paths::write_private_new(&nt_hash_path(dir), &nt_hash_file(hash, protector)?)
}

fn nt_hash_file(hash: &[u8; 16], protector: &dyn Protector) -> io::Result<Zeroizing<Vec<u8>>> {
    let blob = Zeroizing::new(protector.protect(hash)?);
    Ok(Zeroizing::new(cert::encode_protected(NT_MAGIC, &blob)))
}

/// Reads the NT hash: Ok(None) when none is stored (a data directory from
/// before NLA), an error when the file is there but unusable (damaged, or
/// protected for another user or machine).
pub fn load_nt_hash(dir: &Path, protector: &dyn Protector) -> io::Result<Option<NtHash>> {
    let data = match std::fs::read(nt_hash_path(dir)) {
        Ok(d) => Zeroizing::new(d),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    let blob = cert::decode_protected(NT_MAGIC, &data)
        .map_err(|e| invalid(format!("password.nt: {e}")))?;
    let plain = Zeroizing::new(
        protector
            .unprotect(blob)
            .map_err(|e| invalid(format!("password.nt cannot be decrypted: {e}")))?,
    );
    let hash: [u8; 16] = plain[..]
        .try_into()
        .map_err(|_| invalid("password.nt holds no 16-byte NT hash".into()))?;
    Ok(Some(Zeroizing::new(hash)))
}

/// Writes the Argon2id hash and the NT hash of a new password (replacing
/// the old ones), the NT hash protected by the platform's protector.
pub fn set_password(dir: &Path, password: &str) -> io::Result<()> {
    set_password_with(dir, password, cert::platform_protector().as_ref())
}

/// [`set_password`] with a given protector.
pub fn set_password_with(dir: &Path, password: &str, protector: &dyn Protector) -> io::Result<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the password needs at least {MIN_PASSWORD_CHARS} characters"),
        ));
    }
    let hash = hash_password(password)?;
    // An old NT hash goes first: should a later step fail, NLA is off
    // rather than answering for the old password.
    match std::fs::remove_file(nt_hash_path(dir)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    crate::paths::write_private(&password_path(dir), hash.as_bytes())?;
    store_nt_hash(dir, &nt_hash_of(password), protector)
}

/// What the host knows of the NT hash, for the start-up message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtState {
    /// NLA is available.
    Available,
    /// Nothing stored: the password was set before NLA existed.
    Missing,
    /// A file is there but cannot be used (the reason).
    Unusable(String),
}

/// Checks passwords against the stored Argon2id hash and, when the NT hash
/// is stored too, hands it to NLA.
pub struct PasswordAuthenticator {
    hash: String,
    nt: Mutex<Option<NtHash>>,
    nt_state: Mutex<NtState>,
    /// Where a derived NT hash is written, with its protector.
    store: Option<(PathBuf, Arc<dyn Protector + Send + Sync>)>,
}

impl PasswordAuthenticator {
    /// From a PHC string, as `hash_password` makes it; no NT hash, so no
    /// NLA, until [`with_nt_hash`](Self::with_nt_hash) or a TLS logon.
    pub fn from_hash(hash: &str) -> io::Result<PasswordAuthenticator> {
        let hash = hash.trim();
        argon2::PasswordHash::new(hash)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad hash: {e}")))?;
        if !hash.starts_with("$argon2id$") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the stored hash is not Argon2id",
            ));
        }
        Ok(PasswordAuthenticator {
            hash: hash.into(),
            nt: Mutex::new(None),
            nt_state: Mutex::new(NtState::Missing),
            store: None,
        })
    }

    /// With this NT hash for NLA.
    pub fn with_nt_hash(self, hash: NtHash) -> PasswordAuthenticator {
        *lock(&self.nt) = Some(hash);
        *lock(&self.nt_state) = NtState::Available;
        self
    }

    /// Loads the stored hash and NT hash with the platform's protector;
    /// NotFound when no password was set.
    pub fn load(dir: &Path) -> io::Result<PasswordAuthenticator> {
        Self::load_with(dir, Arc::new(CertProtector(cert::platform_protector())))
    }

    /// [`load`](Self::load) with a given protector. An NT hash that cannot
    /// be read does not stop the host: NLA is off and [`nt_state`](Self::nt_state)
    /// says why.
    pub fn load_with(
        dir: &Path,
        protector: Arc<dyn Protector + Send + Sync>,
    ) -> io::Result<PasswordAuthenticator> {
        let text = std::fs::read_to_string(password_path(dir))?;
        let mut a = Self::from_hash(&text)?;
        match load_nt_hash(dir, protector.as_ref()) {
            Ok(Some(hash)) => a = a.with_nt_hash(hash),
            Ok(None) => {}
            Err(e) => *lock(&a.nt_state) = NtState::Unusable(e.to_string()),
        }
        a.store = Some((dir.to_path_buf(), protector));
        Ok(a)
    }

    /// Whether NLA is available, and if not why.
    pub fn nt_state(&self) -> NtState {
        lock(&self.nt_state).clone()
    }
}

/// A poisoned lock still holds a usable value.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lets the boxed platform protector be shared.
struct CertProtector(Box<dyn Protector + Send + Sync>);

impl Protector for CertProtector {
    fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
        self.0.protect(plain)
    }
    fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>> {
        self.0.unprotect(blob)
    }
}

impl Authenticator for PasswordAuthenticator {
    fn check(&self, _user: &str, _domain: &str, password: &str) -> bool {
        // The hash string carries its own parameters and salt.
        !password.is_empty()
            && Argon2::default()
                .verify_password(password.as_bytes(), self.hash.as_str())
                .is_ok()
    }

    fn nt_hash(&self) -> Option<NtHash> {
        lock(&self.nt).clone()
    }

    /// Migration: the TLS logon proved the password, so the NT hash can be
    /// derived and stored (protected like the TLS key) when it is missing.
    /// Nothing is replaced when an NT hash is there already.
    fn password_accepted(&self, password: &str) {
        let mut nt = lock(&self.nt);
        if nt.is_some() {
            return;
        }
        let hash = nt_hash_of(password);
        match &self.store {
            Some((dir, protector)) => {
                // `set-password` may have run since this host started. The
                // password this logon proved must still be the stored one,
                // and no NT hash may have appeared: either would mean the
                // hash derived here belongs to an old password.
                let current = std::fs::read_to_string(password_path(dir));
                if current.map_or(true, |c| c.trim() != self.hash) {
                    info!(
                        "the host password was changed while this host runs; the NT hash was not stored. Restart the host to use the new password"
                    );
                    return;
                }
                match store_nt_hash_new(dir, &hash, protector.as_ref()) {
                    Ok(()) => info!(
                        "stored the NT hash of the password after a TLS logon; NLA is available now"
                    ),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        info!(
                            "an NT hash was stored while this host runs (set-password?); not replaced. Restart the host to use it"
                        );
                        return;
                    }
                    Err(e) => info!(
                        "cannot store the NT hash ({e}); NLA is available until the host stops. Run `remora-host set-password` again"
                    ),
                }
            }
            None => {
                info!("derived the NT hash of the password after a TLS logon; NLA is available now")
            }
        }
        *nt = Some(hash);
        *lock(&self.nt_state) = NtState::Available;
    }
}

/// Logon failure limits per source address.
#[derive(Debug, Clone, Copy)]
pub struct RateLimit {
    /// The answer to the first wrong password waits this long; each further
    /// consecutive failure doubles it, up to `max_delay`.
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// After this many failures within `window`, new connections from the
    /// address are refused until the window has passed.
    pub max_failures: u32,
    pub window: Duration,
}

impl Default for RateLimit {
    fn default() -> Self {
        RateLimit {
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            max_failures: 5,
            window: Duration::from_secs(60),
        }
    }
}

struct Entry {
    /// Consecutive failures (reset by a successful logon).
    consecutive: u32,
    /// Failures since `window_start`.
    in_window: u32,
    window_start: Instant,
}

/// Counts logon failures per IP address.
pub struct RateLimiter {
    limit: RateLimit,
    entries: Mutex<HashMap<IpAddr, Entry>>,
}

impl RateLimiter {
    pub fn new(limit: RateLimit) -> RateLimiter {
        RateLimiter {
            limit,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// False while the address has used up its failures in the window.
    pub fn allowed(&self, ip: IpAddr, now: Instant) -> bool {
        let mut map = self.entries();
        let Some(e) = map.get_mut(&ip) else {
            return true;
        };
        if now.duration_since(e.window_start) >= self.limit.window {
            e.in_window = 0;
            e.window_start = now;
        }
        e.in_window < self.limit.max_failures
    }

    /// Records a failure; returns how long to wait before answering.
    pub fn failure(&self, ip: IpAddr, now: Instant) -> Duration {
        let mut map = self.entries();
        let e = map.entry(ip).or_insert(Entry {
            consecutive: 0,
            in_window: 0,
            window_start: now,
        });
        if now.duration_since(e.window_start) >= self.limit.window {
            e.in_window = 0;
            e.window_start = now;
        }
        e.consecutive = e.consecutive.saturating_add(1);
        e.in_window = e.in_window.saturating_add(1);
        let factor = 1u32 << (e.consecutive - 1).min(16);
        self.limit
            .base_delay
            .saturating_mul(factor)
            .min(self.limit.max_delay)
    }

    /// A successful logon resets the address's consecutive failures.
    pub fn success(&self, ip: IpAddr) {
        if let Some(e) = self.entries().get_mut(&ip) {
            e.consecutive = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap(password: &str) -> PasswordAuthenticator {
        let p = Params::new(64, 1, 1, None).unwrap();
        PasswordAuthenticator::from_hash(&hash_with(password, p).unwrap()).unwrap()
    }

    #[test]
    fn password_is_checked_against_the_hash() {
        let a = cheap("correct horse");
        assert!(a.hash.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        assert!(!a.hash.contains("correct"));
        assert!(a.check("anyone", "", "correct horse"));
        assert!(!a.check("anyone", "", "correct hors"));
        assert!(!a.check("anyone", "", "correct horse "));
        assert!(!a.check("anyone", "", ""));
        // Other algorithms or garbage are refused when loading.
        assert!(PasswordAuthenticator::from_hash("plain").is_err());
        let argon2i = a.hash.replacen("argon2id", "argon2i", 1);
        assert!(PasswordAuthenticator::from_hash(&argon2i).is_err());
    }

    #[test]
    fn set_password_stores_only_a_hash() {
        let dir = std::env::temp_dir().join(format!("remora-host-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(set_password(&dir, "short").is_err());
        assert!(PasswordAuthenticator::load(&dir).is_err());
        set_password(&dir, "a long enough one").unwrap();
        let stored = std::fs::read_to_string(password_path(&dir)).unwrap();
        assert!(!stored.contains("long enough"));
        let a = PasswordAuthenticator::load(&dir).unwrap();
        assert!(a.check("u", "", "a long enough one"));
        assert!(!a.check("u", "", "a long enough two"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stand-in for DPAPI: XOR with a byte plus a tag, so that "another
    /// user" (another byte) cannot unprotect it.
    struct Fake(u8);

    impl Protector for Fake {
        fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
            let mut v = vec![b'T', self.0];
            v.extend(plain.iter().map(|b| b ^ self.0));
            Ok(v)
        }
        fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>> {
            if blob.len() < 2 || blob[..2] != [b'T', self.0] {
                return Err(io::Error::other("bad blob"));
            }
            Ok(blob[2..].iter().map(|b| b ^ self.0).collect())
        }
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("remora-host-nt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// MS-NLMP 4.2.2.1.2: NTOWFv1("Password").
    const PASSWORD_NT_HASH: [u8; 16] = [
        0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca, 0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8,
        0x52,
    ];

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn set_password_stores_the_nt_hash_protected() {
        let dir = temp("store");
        set_password_with(&dir, "Password", &Fake(0x5A)).unwrap();
        // The spec's NT hash of "Password", read back with the same protector.
        let hash = load_nt_hash(&dir, &Fake(0x5A)).unwrap().unwrap();
        assert_eq!(*hash, PASSWORD_NT_HASH);
        assert_eq!(*nt_hash_of("Password"), PASSWORD_NT_HASH);
        // On disk it is neither in the clear nor readable by another user.
        let file = std::fs::read(nt_hash_path(&dir)).unwrap();
        assert!(!contains(&file, &PASSWORD_NT_HASH));
        assert_eq!(&file[..4], b"RHN1");
        assert!(load_nt_hash(&dir, &Fake(0x5B)).is_err());
        // The Argon2id hash is there as before and does not hold the NT hash.
        let argon = std::fs::read(password_path(&dir)).unwrap();
        assert!(!contains(&argon, &PASSWORD_NT_HASH));
        assert!(PasswordAuthenticator::load_with(&dir, Arc::new(Fake(0x5A))).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_password_replaces_the_nt_hash() {
        let dir = temp("replace");
        set_password_with(&dir, "Password", &Fake(1)).unwrap();
        set_password_with(&dir, "another one", &Fake(1)).unwrap();
        let hash = load_nt_hash(&dir, &Fake(1)).unwrap().unwrap();
        assert_eq!(*hash, *nt_hash_of("another one"));
        assert_ne!(*hash, PASSWORD_NT_HASH);
        // A password that is refused changes nothing.
        assert!(set_password_with(&dir, "short", &Fake(1)).is_err());
        assert_eq!(
            *load_nt_hash(&dir, &Fake(1)).unwrap().unwrap(),
            *nt_hash_of("another one")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unusable_nt_hash_files_are_errors_not_hashes() {
        let dir = temp("bad");
        assert!(
            load_nt_hash(&dir, &Fake(1)).unwrap().is_none(),
            "none stored"
        );
        set_password_with(&dir, "Password", &Fake(1)).unwrap();
        let good = std::fs::read(nt_hash_path(&dir)).unwrap();
        // Every cut of the file, a changed magic and trailing bytes.
        for n in 0..good.len() {
            std::fs::write(nt_hash_path(&dir), &good[..n]).unwrap();
            assert!(load_nt_hash(&dir, &Fake(1)).is_err(), "cut at {n}");
        }
        let mut bad = good.clone();
        bad[0] = b'X';
        std::fs::write(nt_hash_path(&dir), &bad).unwrap();
        assert!(load_nt_hash(&dir, &Fake(1)).is_err());
        let mut longer = good.clone();
        longer.push(0);
        std::fs::write(nt_hash_path(&dir), &longer).unwrap();
        assert!(load_nt_hash(&dir, &Fake(1)).is_err());
        // A protected blob that is not 16 bytes.
        let blob = Fake(1).protect(&[7u8; 15]).unwrap();
        std::fs::write(nt_hash_path(&dir), cert::encode_protected(NT_MAGIC, &blob)).unwrap();
        assert!(load_nt_hash(&dir, &Fake(1)).is_err());
        // The host still starts, with NLA off and the reason.
        let a = PasswordAuthenticator::load_with(&dir, Arc::new(Fake(1))).unwrap();
        assert!(a.nt_hash().is_none());
        assert!(matches!(a.nt_state(), NtState::Unusable(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_old_data_directory_starts_without_nla_and_learns_the_hash() {
        let dir = temp("migrate");
        // Only the Argon2id hash, as before NLA.
        let p = Params::new(64, 1, 1, None).unwrap();
        let phc = hash_with("Password", p).unwrap();
        crate::paths::write_private(&password_path(&dir), phc.as_bytes()).unwrap();
        let a = PasswordAuthenticator::load_with(&dir, Arc::new(Fake(9))).unwrap();
        assert_eq!(a.nt_state(), NtState::Missing);
        assert!(a.nt_hash().is_none());
        assert!(a.check("u", "", "Password"), "TLS logons still work");

        // A TLS logon with the right password stores the NT hash...
        a.password_accepted("Password");
        assert_eq!(a.nt_state(), NtState::Available);
        assert_eq!(*a.nt_hash().unwrap(), PASSWORD_NT_HASH);
        assert_eq!(
            *load_nt_hash(&dir, &Fake(9)).unwrap().unwrap(),
            PASSWORD_NT_HASH
        );
        // ...and keeps it: a later call never replaces it.
        a.password_accepted("something else entirely");
        assert_eq!(*a.nt_hash().unwrap(), PASSWORD_NT_HASH);
        // The next start has NLA.
        let b = PasswordAuthenticator::load_with(&dir, Arc::new(Fake(9))).unwrap();
        assert_eq!(b.nt_state(), NtState::Available);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A host that started with only the Argon2id hash of "Password".
    fn old_host(dir: &Path) -> PasswordAuthenticator {
        let p = Params::new(64, 1, 1, None).unwrap();
        let phc = hash_with("Password", p).unwrap();
        crate::paths::write_private(&password_path(dir), phc.as_bytes()).unwrap();
        PasswordAuthenticator::load_with(dir, Arc::new(Fake(9))).unwrap()
    }

    #[test]
    fn a_password_changed_meanwhile_stops_the_migration() {
        let dir = temp("race-password");
        let a = old_host(&dir);
        // `set-password` runs while the host runs: the file now holds the
        // hash of another password (and no NT hash yet).
        let p = Params::new(64, 1, 1, None).unwrap();
        let other = hash_with("another password", p).unwrap();
        crate::paths::write_private(&password_path(&dir), other.as_bytes()).unwrap();
        // A client that still knows the old password logs on over TLS.
        a.password_accepted("Password");
        assert!(a.nt_hash().is_none(), "the old password's hash is not kept");
        assert!(!nt_hash_path(&dir).exists(), "and not stored");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stored_nt_hash_is_not_replaced_by_the_migration() {
        let dir = temp("race-nt");
        let a = old_host(&dir);
        // `set-password` wrote its NT hash after this host loaded.
        let newer = nt_hash_of("a newer password");
        store_nt_hash(&dir, &newer, &Fake(9)).unwrap();
        a.password_accepted("Password");
        assert!(
            a.nt_hash().is_none(),
            "the host does not guess which is right"
        );
        assert_eq!(*load_nt_hash(&dir, &Fake(9)).unwrap().unwrap(), *newer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failures_back_off_and_lock_out() {
        let l = RateLimiter::new(RateLimit {
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(350),
            max_failures: 3,
            window: Duration::from_secs(60),
        });
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        let t0 = Instant::now();
        assert!(l.allowed(ip, t0));
        let delays: Vec<u128> = (0..3).map(|_| l.failure(ip, t0).as_millis()).collect();
        assert_eq!(delays, [100, 200, 350]);
        assert!(!l.allowed(ip, t0), "three failures in the window");
        assert!(l.allowed(other, t0), "per address");
        // After the window the address may try again; the delay keeps growing
        // until a success.
        let later = t0 + Duration::from_secs(61);
        assert!(l.allowed(ip, later));
        assert_eq!(l.failure(ip, later).as_millis(), 350);
        l.success(ip);
        assert_eq!(l.failure(ip, later).as_millis(), 100);
    }
}
