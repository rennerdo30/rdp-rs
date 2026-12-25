//! Update checks and self-update installation for Remora (and adaptable to
//! other GitHub Releases projects via [`Config`]).
//!
//! The parsing, version ordering, channel choice, platform asset matching and
//! install-location checks have no I/O and are unit-tested on every platform.
//! Network access goes through WinHTTP on Windows and the system `curl`
//! elsewhere, so no HTTP or TLS crate enters the build. Only GitHub's fixed
//! release URLs for the configured repository are ever fetched.
//!
//! The UI needs only a few calls, all of them blocking (run them on a
//! worker thread, never on the UI thread):
//!
//! 1. [`due`] with [`stamp_path`]: is a daily check due? Then [`check`] and
//!    [`write_stamp`] (also after a failed check: no retry storm).
//! 2. [`is_installed_copy`]: only an installed copy updates itself
//!    (`%LOCALAPPDATA%\Programs\Remora` on Windows; `/Applications/Remora.app`
//!    or `~/Applications/Remora.app` on macOS); other copies name [`RELEASE_PAGE`].
//! 3. [`download_verified`], then [`launch_setup`], then close the app:
//!    - Windows: starts the NSIS setup with `/S /UPDATE`, which waits for the
//!      app to exit, installs and restarts it.
//!    - macOS: verifies and unpacks the `.zip` archive with `ditto`, checks
//!      bundle identity and `codesign`, and spawns a detached helper that waits
//!      for the app to exit, atomically swaps the `.app` bundle (with rollback
//!      on error) and relaunches it via `open`.
//!
//! Release asset contract:
//! - Windows: `<prefix>-<version>-setup.exe` and `SHA256SUMS.txt`.
//! - macOS: `<prefix>-<version>-macos-<arch>.zip` (or `-macos-universal.zip`)
//!   and `SHA256SUMS.txt`.
//! - Releases also carry a byte-identical `rdpc-<version>-setup.exe` for
//!   installs of rdpc (Remora's name before the rename), whose updater looks
//!   for that name; this crate never reads it (`docs/RELEASING.md`).

use serde_json::Value;
use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const REPO: &str = "rennerdo30/rdp-rs";
pub const RELEASE_PAGE: &str = "https://github.com/rennerdo30/rdp-rs/releases";
/// The product name: window titles, the setup, the Start menu entry and
/// the Windows install folder (`%LOCALAPPDATA%\Programs\Remora`).
pub const PRODUCT: &str = "Remora";
pub const BUNDLE_NAME: &str = "Remora.app";
pub const BUNDLE_ID: &str = "dev.renner.remora";
pub const SUMS: &str = "SHA256SUMS.txt";
pub const MAX_METADATA: usize = 8 * 1024 * 1024;
pub const MAX_SETUP: usize = 200 * 1024 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Repository and packaging parameters so any project can reuse this updater
/// without hardcoding Remora constants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// GitHub repository in `owner/repo` form (e.g. `"rennerdo30/rdp-rs"`).
    pub repo: String,
    /// Human-readable product name (e.g. `"Remora"`).
    pub product: String,
    /// Lowercase prefix of release asset names (e.g. `"remora"`).
    pub asset_prefix: String,
    /// Main executable file name without `.exe` (e.g. `"remora"`).
    pub executable: String,
    /// Per-user data folder name for the daily check stamp (e.g. `"rdp-rs"`).
    pub data_dir_name: String,
    /// macOS `.app` bundle directory name (e.g. `"Remora.app"`).
    pub bundle_name: String,
    /// Expected macOS `CFBundleIdentifier` on downloaded bundles (empty skips check).
    pub bundle_id: String,
}

impl Config {
    /// Remora's built-in updater configuration.
    pub fn remora() -> Self {
        Self {
            repo: REPO.into(),
            product: PRODUCT.into(),
            asset_prefix: "remora".into(),
            executable: "remora".into(),
            data_dir_name: "rdp-rs".into(),
            bundle_name: BUNDLE_NAME.into(),
            bundle_id: BUNDLE_ID.into(),
        }
    }

    pub fn release_page(&self) -> String {
        format!("https://github.com/{}/releases", self.repo)
    }

    fn api_prefix(&self) -> String {
        format!("https://api.github.com/repos/{}/", self.repo)
    }

    fn api_url(&self) -> String {
        format!(
            "https://api.github.com/repos/{}/releases?per_page=30",
            self.repo
        )
    }

    fn download_prefix(&self) -> String {
        format!("https://github.com/{}/releases/download/", self.repo)
    }

    pub fn allowed(&self, url: &str) -> bool {
        url.starts_with(&self.api_prefix()) || url.starts_with(&self.download_prefix())
    }

    /// Preferred release asset name for `target` and version `v`.
    pub fn setup_name_for(&self, v: &Version, target: Target) -> String {
        match target {
            Target::WindowsX64 | Target::Other => format!("{}-{v}-setup.exe", self.asset_prefix),
            Target::MacosArm64 => format!("{}-{v}-macos-arm64.zip", self.asset_prefix),
            Target::MacosX64 => format!("{}-{v}-macos-x64.zip", self.asset_prefix),
        }
    }

    /// Acceptable release asset names in preference order for `target`.
    /// On macOS, an architecture-specific zip is preferred with a universal
    /// zip accepted as fallback.
    pub fn setup_names_for(&self, v: &Version, target: Target) -> Vec<String> {
        match target {
            Target::MacosArm64 | Target::MacosX64 => vec![
                self.setup_name_for(v, target),
                format!("{}-{v}-macos-universal.zip", self.asset_prefix),
            ],
            Target::WindowsX64 | Target::Other => vec![self.setup_name_for(v, target)],
        }
    }

    /// Picks the newest eligible release for `target` from GitHub's releases JSON.
    pub fn pick_for(
        &self,
        current: &Version,
        channel: Channel,
        body: &[u8],
        target: Target,
    ) -> Result<Option<Candidate>, Error> {
        if body.len() > MAX_METADATA {
            return Err(err("release metadata exceeds 8 MiB"));
        }
        let v: Value = serde_json::from_slice(body)
            .map_err(|e| err(format!("unexpected answer from GitHub: {e}")))?;
        let list = v
            .as_array()
            .ok_or_else(|| err("unexpected answer from GitHub: not a list"))?;
        let download_prefix = self.download_prefix();
        let mut best: Option<Candidate> = None;
        for rel in list {
            if rel.get("draft").and_then(Value::as_bool) != Some(false) {
                continue;
            }
            let Some(version) = rel
                .get("tag_name")
                .and_then(Value::as_str)
                .and_then(|t| Version::parse(t).ok())
            else {
                continue;
            };
            let pre = rel
                .get("prerelease")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if version <= *current
                || (channel == Channel::Stable && (pre || version.is_prerelease()))
            {
                continue;
            }
            let Some(assets) = rel.get("assets").and_then(Value::as_array) else {
                continue;
            };
            let url = |name: &str| {
                assets
                    .iter()
                    .find(|a| a.get("name").and_then(Value::as_str) == Some(name))
                    .and_then(|a| a.get("browser_download_url"))
                    .and_then(Value::as_str)
                    .filter(|u| u.starts_with(&download_prefix))
                    .map(str::to_owned)
            };
            let Some(sums_url) = url(SUMS) else {
                continue;
            };
            let matched = self
                .setup_names_for(&version, target)
                .into_iter()
                .find_map(|name| url(&name).map(|setup_url| (name, setup_url)));
            let Some((asset_name, setup_url)) = matched else {
                continue;
            };
            if best.as_ref().is_none_or(|b| version > b.version) {
                best = Some(Candidate {
                    version,
                    asset_name,
                    setup_url,
                    sums_url,
                });
            }
        }
        Ok(best)
    }

    pub fn pick(
        &self,
        current: &Version,
        channel: Channel,
        body: &[u8],
    ) -> Result<Option<Candidate>, Error> {
        self.pick_for(current, channel, body, Target::current())
    }

    pub fn check(&self, current: &Version, channel: Channel) -> Result<Option<Candidate>, Error> {
        let body = fetch_with(self, &self.api_url(), MAX_METADATA)?;
        self.pick(current, channel, &body)
    }

    pub fn download_verified(&self, c: &Candidate) -> Result<Vec<u8>, Error> {
        let sums = fetch_with(self, &c.sums_url, 1024 * 1024)?;
        let sums = String::from_utf8(sums).map_err(|_| err(format!("{SUMS} is not text")))?;
        let expected = expected_hash(&sums, &c.asset_name)?;
        let setup = fetch_with(self, &c.setup_url, MAX_SETUP)?;
        if sha256_hex(&setup) != expected {
            return Err(err(
                "the downloaded update does not match its published checksum, so it was not run",
            ));
        }
        Ok(setup)
    }

    pub fn stamp_path(&self) -> Option<PathBuf> {
        #[cfg(windows)]
        let d =
            std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join(&self.data_dir_name));
        #[cfg(target_os = "macos")]
        let d = std::env::var_os("HOME").map(|p| {
            PathBuf::from(p)
                .join("Library/Application Support")
                .join(&self.data_dir_name)
        });
        #[cfg(not(any(windows, target_os = "macos")))]
        let d = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/share")))
            .map(|p| p.join(&self.data_dir_name));
        d.map(|d| d.join("update-check"))
    }

    pub fn install_dir_in(&self, local_app_data: &Path) -> PathBuf {
        local_app_data.join("Programs").join(&self.product)
    }

    pub fn is_windows_installed_at(&self, exe: &Path, local_app_data: &Path) -> bool {
        let dir = self.install_dir_in(local_app_data);
        exe.parent().is_some_and(|p| {
            p.to_string_lossy()
                .eq_ignore_ascii_case(&dir.to_string_lossy())
        })
    }

    /// Returns the enclosing `.app` bundle path when `exe` is installed in
    /// `/Applications/<bundle_name>` or `<home>/Applications/<bundle_name>`.
    /// Refuses App Translocation paths and mounted `/Volumes` disk images.
    pub fn macos_bundle_at(&self, exe: &Path, home: Option<&Path>) -> Option<PathBuf> {
        let s = exe.to_string_lossy();
        if s.contains("/AppTranslocation/") || s.starts_with("/Volumes/") {
            return None;
        }
        if exe.file_name().and_then(|n| n.to_str()) != Some(self.executable.as_str()) {
            return None;
        }
        let macos_dir = exe.parent()?;
        if macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
            return None;
        }
        let contents_dir = macos_dir.parent()?;
        if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
            return None;
        }
        let bundle = contents_dir.parent()?;
        if bundle.file_name().and_then(|n| n.to_str()) != Some(self.bundle_name.as_str()) {
            return None;
        }
        let parent = bundle.parent()?;
        let in_system_apps = parent == Path::new("/Applications");
        let in_user_apps = home.is_some_and(|h| parent == h.join("Applications"));
        (in_system_apps || in_user_apps).then(|| bundle.to_path_buf())
    }

    pub fn is_installed_copy(&self) -> bool {
        #[cfg(windows)]
        {
            let (Ok(exe), Some(local)) =
                (std::env::current_exe(), std::env::var_os("LOCALAPPDATA"))
            else {
                return false;
            };
            self.is_windows_installed_at(&exe, Path::new(&local))
        }
        #[cfg(target_os = "macos")]
        {
            let Ok(exe) = std::env::current_exe() else {
                return false;
            };
            let home = std::env::var_os("HOME").map(PathBuf::from);
            self.macos_bundle_at(&exe, home.as_deref()).is_some()
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            false
        }
    }

    /// Human-readable message shown when the user clicks "Check now" from a
    /// portable/development copy that cannot self-update.
    pub fn not_installed_message(&self) -> String {
        let page = self.release_page();
        #[cfg(windows)]
        {
            format!("This copy was not installed by the setup; new versions are on {page}")
        }
        #[cfg(target_os = "macos")]
        {
            format!(
                "Move {} into Applications to enable in-app updates; new versions are on {page}",
                self.bundle_name
            )
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            format!(
                "Automatic updates are not available on this platform; new versions are on {page}"
            )
        }
    }

    pub fn launch_setup(&self, setup: &[u8], version: &Version) -> Result<PathBuf, Error> {
        #[cfg(windows)]
        {
            if !self.is_installed_copy() {
                return Err(err(format!(
                    "This copy was not installed by the setup; get {} {version} from {}",
                    self.product,
                    self.release_page()
                )));
            }
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "{}-update-{}-{nonce}",
                self.asset_prefix,
                std::process::id()
            ));
            std::fs::create_dir(&dir)
                .map_err(|e| err(format!("could not create the download folder: {e}")))?;
            let path = dir.join(self.setup_name_for(version, Target::WindowsX64));
            std::fs::write(&path, setup)
                .map_err(|e| err(format!("could not save the setup: {e}")))?;
            let on_disk = std::fs::read(&path).map_err(|e| err(e.to_string()))?;
            if sha256_hex(&on_disk) != sha256_hex(setup) {
                return Err(err("the saved setup changed on disk, so it was not run"));
            }
            spawn_detached(&path, &["/S", "/UPDATE"])
                .map_err(|e| err(format!("could not start the setup: {e}")))?;
            Ok(path)
        }
        #[cfg(target_os = "macos")]
        {
            let Ok(exe) = std::env::current_exe() else {
                return Err(err("could not locate the running app bundle"));
            };
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let Some(target_app) = self.macos_bundle_at(&exe, home.as_deref()) else {
                return Err(err(format!(
                    "Move {} into Applications to update automatically, or download {} {version} from {}",
                    self.bundle_name,
                    self.product,
                    self.release_page()
                )));
            };
            macos::launch_bundle_update(self, setup, version, &target_app, std::process::id(), true)
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = setup;
            Err(err(format!(
                "Download {} {version} from {}",
                self.product,
                self.release_page()
            )))
        }
    }
}

/// Platform/architecture tuple for selecting the right GitHub release asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    WindowsX64,
    MacosArm64,
    MacosX64,
    Other,
}

impl Target {
    pub fn current() -> Self {
        #[cfg(windows)]
        {
            Self::WindowsX64
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Self::MacosArm64
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Self::MacosX64
        }
        #[cfg(not(any(
            windows,
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64")
        )))]
        {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err(s: impl Into<String>) -> Error {
    Error(s.into())
}

/// A SemVer version, `MAJOR.MINOR.PATCH[-PRE]`, no build metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<Ident>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ident {
    Num(u64),
    Text(String),
}

impl Version {
    /// Strict parse; a leading `v` (tags) is accepted.
    pub fn parse(input: &str) -> Result<Version, Error> {
        let input = input.strip_prefix('v').unwrap_or(input);
        if input.len() > 64 {
            return Err(err("version is too long"));
        }
        let (core, pre) = match input.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (input, None),
        };
        let mut parts = core.split('.');
        let mut number = || -> Result<u64, Error> {
            let s = parts
                .next()
                .ok_or_else(|| err("version needs major.minor.patch"))?;
            if s.is_empty()
                || (s.len() > 1 && s.starts_with('0'))
                || !s.bytes().all(|c| c.is_ascii_digit())
            {
                return Err(err("invalid numeric version component"));
            }
            s.parse().map_err(|_| err("version component is too large"))
        };
        let (major, minor, patch) = (number()?, number()?, number()?);
        if parts.next().is_some() {
            return Err(err("version needs exactly three numeric components"));
        }
        let mut ids = Vec::new();
        if let Some(pre) = pre {
            for part in pre.split('.') {
                if part.is_empty() || !part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                {
                    return Err(err("invalid prerelease identifier"));
                }
                if part.bytes().all(|c| c.is_ascii_digit()) {
                    if part.len() > 1 && part.starts_with('0') {
                        return Err(err("numeric prerelease identifier has a leading zero"));
                    }
                    ids.push(Ident::Num(
                        part.parse()
                            .map_err(|_| err("prerelease number is too large"))?,
                    ));
                } else {
                    ids.push(Ident::Text(part.to_owned()));
                }
            }
        }
        Ok(Version {
            major,
            minor,
            patch,
            pre: ids,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for Version {
    /// SemVer precedence: a release ranks above its prereleases; numeric
    /// identifiers compare numerically and below text identifiers.
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let c = match (a, b) {
                            (Ident::Num(x), Ident::Num(y)) => x.cmp(y),
                            (Ident::Num(_), Ident::Text(_)) => Ordering::Less,
                            (Ident::Text(_), Ident::Num(_)) => Ordering::Greater,
                            (Ident::Text(x), Ident::Text(y)) => x.cmp(y),
                        };
                        if c != Ordering::Equal {
                            return c;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for (i, p) in self.pre.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            match p {
                Ident::Num(n) => write!(f, "{n}")?,
                Ident::Text(s) => f.write_str(s)?,
            }
        }
        Ok(())
    }
}

/// Which releases an install is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Published stable releases only.
    Stable,
    /// The newest published release, prerelease or stable.
    Beta,
}

impl Channel {
    /// A prerelease build follows Beta, a stable build follows Stable.
    pub fn for_version(v: &Version) -> Channel {
        if v.is_prerelease() {
            Channel::Beta
        } else {
            Channel::Stable
        }
    }

    pub fn from_setting(s: Option<&str>, current: &Version) -> Channel {
        match s {
            Some("stable") => Channel::Stable,
            Some("beta") => Channel::Beta,
            _ => Channel::for_version(current),
        }
    }
}

/// Preferred setup/update asset name for the current platform.
pub fn setup_name(v: &Version) -> String {
    Config::remora().setup_name_for(v, Target::current())
}

/// The server helper's asset name in release `v`.
pub fn agent_name(v: &Version) -> String {
    format!("remora-agent-{v}-windows-x64.exe")
}

/// The largest server helper downloaded.
pub const MAX_AGENT: usize = 32 * 1024 * 1024;

/// Downloads the server helper of release `v` (Remora's own version) and
/// returns it only when it matches that release's `SHA256SUMS.txt` (RDP-61:
/// Remora then sends it to a paired helper).
pub fn download_agent(v: &Version) -> Result<Vec<u8>, Error> {
    let cfg = Config::remora();
    let base = format!("{}v{v}/", cfg.download_prefix());
    let sums = fetch_with(&cfg, &format!("{base}{SUMS}"), 1024 * 1024)?;
    let sums = String::from_utf8(sums).map_err(|_| err(format!("{SUMS} is not text")))?;
    let name = agent_name(v);
    let expected = expected_hash(&sums, &name)?;
    let exe = fetch_with(&cfg, &format!("{base}{name}"), MAX_AGENT)?;
    if sha256_hex(&exe) != expected {
        return Err(err(
            "the downloaded helper does not match its published checksum",
        ));
    }
    Ok(exe)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub version: Version,
    /// Matched release asset filename listed in `SHA256SUMS.txt`.
    pub asset_name: String,
    pub setup_url: String,
    pub sums_url: String,
}

/// The newest release newer than `current` that `channel` offers, from the
/// GitHub releases list. Drafts, unparseable tags, downgrades and releases
/// without the platform setup and checksum assets are skipped; Stable never
/// takes a prerelease.
pub fn pick(current: &Version, channel: Channel, body: &[u8]) -> Result<Option<Candidate>, Error> {
    Config::remora().pick(current, channel, body)
}

/// The expected SHA-256 (lowercase hex) of `name` in a sha256sum file.
/// Exactly one well-formed line for the name is required.
pub fn expected_hash(sums: &str, name: &str) -> Result<String, Error> {
    let mut found = Vec::new();
    for line in sums.lines() {
        let line = line.trim_end_matches('\r');
        let Some((hash, file)) = line.split_once(' ') else {
            continue;
        };
        let file = file.trim_start_matches([' ', '*']);
        if file == name {
            if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(err(format!("{SUMS} has a malformed entry for {name}")));
            }
            found.push(hash.to_ascii_lowercase());
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(err(format!("{SUMS} has no checksum for {name}"))),
        _ => Err(err(format!("{SUMS} lists {name} more than once"))),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest.iter() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Whether a daily check is due, from the timestamp file of the last one.
pub fn due(stamp: &Path, now: SystemTime) -> bool {
    let last = std::fs::read_to_string(stamp)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    last.is_none_or(|l| now.saturating_sub(l) >= CHECK_INTERVAL.as_secs() || l > now)
}

pub fn write_stamp(stamp: &Path, now: SystemTime) -> Result<(), Error> {
    if let Some(dir) = stamp.parent() {
        std::fs::create_dir_all(dir).map_err(|e| err(e.to_string()))?;
    }
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    std::fs::write(stamp, secs.to_string()).map_err(|e| err(e.to_string()))
}

/// Asks GitHub for the release list and picks a candidate.
pub fn check(current: &Version, channel: Channel) -> Result<Option<Candidate>, Error> {
    Config::remora().check(current, channel)
}

/// Downloads `SHA256SUMS.txt` and the update package of `c`, and returns the
/// package bytes only when they match their published checksum.
pub fn download_verified(c: &Candidate) -> Result<Vec<u8>, Error> {
    Config::remora().download_verified(c)
}

/// The current build's version (`CARGO_PKG_VERSION` of the workspace).
pub fn current_version() -> Result<Version, Error> {
    Version::parse(env!("CARGO_PKG_VERSION"))
}

/// The file that records when the last update check ran: in the per-user,
/// non-roaming data folder (`%LOCALAPPDATA%\rdp-rs\update-check` on
/// Windows, `~/Library/Application Support/rdp-rs/update-check` on macOS).
pub fn stamp_path() -> Option<PathBuf> {
    Config::remora().stamp_path()
}

/// Where the Windows setup installs Remora: `<LOCALAPPDATA>\Programs\Remora`.
pub fn install_dir_in(local_app_data: &Path) -> PathBuf {
    Config::remora().install_dir_in(local_app_data)
}

/// Whether `exe` sits directly in the Windows setup's install folder under
/// `local_app_data` (compared case-insensitively, as Windows paths are).
pub fn is_installed_at(exe: &Path, local_app_data: &Path) -> bool {
    Config::remora().is_windows_installed_at(exe, local_app_data)
}

/// Whether the running executable is an installed copy that can update itself
/// (`%LOCALAPPDATA%\Programs\Remora` on Windows; `/Applications/Remora.app` or
/// `~/Applications/Remora.app` on macOS).
pub fn is_installed_copy() -> bool {
    Config::remora().is_installed_copy()
}

/// User-facing guidance when `is_installed_copy()` is false.
pub fn not_installed_message() -> String {
    Config::remora().not_installed_message()
}

/// Installs the verified update payload for `version` and starts the detached
/// handoff process. On `Ok` the caller closes the app so the updater can
/// replace it and relaunch.
pub fn launch_setup(setup: &[u8], version: &Version) -> Result<PathBuf, Error> {
    Config::remora().launch_setup(setup, version)
}

/// Starts `exe` detached (no console, its own process group) with no
/// inherited stdio. Remora is a GUI program, and when the setup itself
/// started it (after an update) its standard handle values are stale
/// copies that can name unrelated objects in this process. Rust duplicates
/// inherited handles, and duplicating such an object fails with
/// ERROR_NOT_SUPPORTED: every later update failed with "could not start
/// the setup ... (os error 50)" (RDP-50).
#[cfg(windows)]
pub fn spawn_detached(exe: &Path, args: &[&str]) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    std::process::Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{Config, Error, Version, err, sha256_hex};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    const APPLY_SCRIPT: &str = r#"#!/bin/sh
set -eu

OLD_PID="$1"
TARGET_APP="$2"
STAGED_APP="$3"
STAGE_ROOT="$4"
RELAUNCH="$5"

cleanup_stage() {
    rm -rf "$STAGE_ROOT" 2>/dev/null || true
}

# Wait up to 30 seconds for the running app process to exit.
i=0
while [ "$i" -lt 150 ]; do
    if ! kill -0 "$OLD_PID" 2>/dev/null; then
        break
    fi
    sleep 0.2
    i=$((i + 1))
done
if kill -0 "$OLD_PID" 2>/dev/null; then
    cleanup_stage
    exit 2
fi

PARENT="$(dirname "$TARGET_APP")"
BASE="$(basename "$TARGET_APP")"
NEW_APP="$PARENT/.${BASE}.new.$$"
BACKUP_APP="$PARENT/.${BASE}.backup.$$"

rm -rf "$NEW_APP" "$BACKUP_APP" 2>/dev/null || true
/usr/bin/xattr -dr com.apple.quarantine "$STAGED_APP" 2>/dev/null || true

# Copy onto the same filesystem as TARGET_APP so mv is atomic.
if ! /usr/bin/ditto "$STAGED_APP" "$NEW_APP"; then
    rm -rf "$NEW_APP" 2>/dev/null || true
    cleanup_stage
    exit 3
fi

if [ -e "$TARGET_APP" ]; then
    if ! mv "$TARGET_APP" "$BACKUP_APP"; then
        rm -rf "$NEW_APP" 2>/dev/null || true
        cleanup_stage
        exit 4
    fi
fi

if ! mv "$NEW_APP" "$TARGET_APP"; then
    if [ -e "$BACKUP_APP" ]; then
        mv "$BACKUP_APP" "$TARGET_APP" 2>/dev/null || true
    fi
    rm -rf "$NEW_APP" 2>/dev/null || true
    cleanup_stage
    exit 5
fi

rm -rf "$BACKUP_APP" 2>/dev/null || true
cleanup_stage

if [ "$RELAUNCH" = "1" ]; then
    /usr/bin/open "$TARGET_APP" >/dev/null 2>&1 || true
fi
"#;

    /// Verifies that `parent` can accept a staged bundle alongside `target_app`
    /// before closing the running application.
    fn check_writable(target_app: &Path) -> Result<(), Error> {
        let parent = target_app
            .parent()
            .ok_or_else(|| err("invalid app bundle location"))?;
        let probe = parent.join(format!(".remora-update-probe-{}", std::process::id()));
        match std::fs::File::create(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(e) => Err(err(format!(
                "Cannot write to {}: {e}. Move the app into ~/Applications or update manually.",
                parent.display()
            ))),
        }
    }

    pub fn launch_bundle_update(
        cfg: &Config,
        zip_bytes: &[u8],
        version: &Version,
        target_app: &Path,
        wait_pid: u32,
        relaunch: bool,
    ) -> Result<PathBuf, Error> {
        check_writable(target_app)?;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let stage_root = std::env::temp_dir().join(format!(
            "{}-update-{}-{nonce}",
            cfg.asset_prefix,
            std::process::id()
        ));
        std::fs::create_dir(&stage_root)
            .map_err(|e| err(format!("could not create the download folder: {e}")))?;
        let _ = std::fs::set_permissions(&stage_root, std::fs::Permissions::from_mode(0o700));

        let cleanup_err = |e: Error| -> Error {
            let _ = std::fs::remove_dir_all(&stage_root);
            e
        };

        let zip_path = stage_root.join(format!("{}-{version}-update.zip", cfg.asset_prefix));
        std::fs::write(&zip_path, zip_bytes)
            .map_err(|e| cleanup_err(err(format!("could not save the update archive: {e}"))))?;
        let on_disk = std::fs::read(&zip_path).map_err(|e| cleanup_err(err(e.to_string())))?;
        if sha256_hex(&on_disk) != sha256_hex(zip_bytes) {
            return Err(cleanup_err(err(
                "the saved update archive changed on disk, so it was not run",
            )));
        }

        let extract_dir = stage_root.join("extract");
        std::fs::create_dir(&extract_dir)
            .map_err(|e| cleanup_err(err(format!("could not create extraction folder: {e}"))))?;
        let ditto = Command::new("/usr/bin/ditto")
            .args(["-x", "-k"])
            .arg(&zip_path)
            .arg(&extract_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| cleanup_err(err(format!("could not run ditto: {e}"))))?;
        if !ditto.status.success() {
            return Err(cleanup_err(err(format!(
                "could not unpack update archive (ditto {})",
                ditto.status
            ))));
        }

        let staged_app = extract_dir.join(&cfg.bundle_name);
        let meta = std::fs::symlink_metadata(&staged_app).map_err(|_| {
            cleanup_err(err(format!(
                "update archive did not contain {}",
                cfg.bundle_name
            )))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(cleanup_err(err(format!(
                "update archive entry {} is not a valid app bundle",
                cfg.bundle_name
            ))));
        }

        let staged_exe = staged_app.join("Contents/MacOS").join(&cfg.executable);
        if !staged_exe.is_file() {
            return Err(cleanup_err(err(format!(
                "update bundle is missing executable {}",
                cfg.executable
            ))));
        }
        let plist = staged_app.join("Contents/Info.plist");
        if !plist.is_file() {
            return Err(cleanup_err(err("update bundle is missing Info.plist")));
        }

        if !cfg.bundle_id.is_empty() {
            let out = Command::new("/usr/libexec/PlistBuddy")
                .args(["-c", "Print :CFBundleIdentifier"])
                .arg(&plist)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .map_err(|e| cleanup_err(err(format!("could not inspect Info.plist: {e}"))))?;
            let got = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !out.status.success() || got != cfg.bundle_id {
                return Err(cleanup_err(err(format!(
                    "update bundle identifier {got:?} does not match expected {:?}",
                    cfg.bundle_id
                ))));
            }
        }

        let verify = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", "--deep"])
            .arg(&staged_app)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| cleanup_err(err(format!("could not run codesign: {e}"))))?;
        if !verify.success() {
            return Err(cleanup_err(err(
                "downloaded app bundle failed code signature verification",
            )));
        }

        let script_path = stage_root.join("apply-update.sh");
        std::fs::write(&script_path, APPLY_SCRIPT)
            .map_err(|e| cleanup_err(err(format!("could not write updater helper: {e}"))))?;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| cleanup_err(err(format!("could not set helper permissions: {e}"))))?;

        Command::new("/bin/sh")
            .arg(&script_path)
            .arg(wait_pid.to_string())
            .arg(target_app)
            .arg(&staged_app)
            .arg(&stage_root)
            .arg(if relaunch { "1" } else { "0" })
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| cleanup_err(err(format!("could not start updater helper: {e}"))))?;

        Ok(zip_path)
    }
}

#[cfg(not(windows))]
fn fetch_with(cfg: &Config, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
    use std::process::{Command, Stdio};
    if !cfg.allowed(url) {
        return Err(err(format!(
            "refusing a URL outside {}'s GitHub releases",
            cfg.repo
        )));
    }
    let ua = format!("{}/{}", cfg.product, env!("CARGO_PKG_VERSION"));
    let out = Command::new("curl")
        .stdin(Stdio::null())
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "60",
        ])
        .args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-filesize",
            &limit.to_string(),
        ])
        .args(["--user-agent", &ua, url])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| err(format!("could not run curl: {e}")))?;
    if !out.status.success() {
        return Err(err(format!("download failed (curl {})", out.status)));
    }
    if out.stdout.len() > limit {
        return Err(err("download exceeds its size limit"));
    }
    Ok(out.stdout)
}

#[cfg(windows)]
fn fetch_with(cfg: &Config, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
    if !cfg.allowed(url) {
        return Err(err(format!(
            "refusing a URL outside {}'s GitHub releases",
            cfg.repo
        )));
    }
    let ua = format!("{}/{}", cfg.product, env!("CARGO_PKG_VERSION"));
    winhttp::get(url, &ua, limit)
}

#[cfg(windows)]
mod winhttp {
    use super::{Error, err};
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Networking::WinHttp::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Closes a WinHTTP handle when dropped, on every return path.
    struct H(*mut c_void);
    impl Drop for H {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the handle came from WinHTTP and is closed once.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    pub fn get(url: &str, user_agent: &str, limit: usize) -> Result<Vec<u8>, Error> {
        let agent = wide(user_agent);
        let u = wide(url);
        // SAFETY: every pointer passed below points into a live, NUL-terminated
        // buffer owned by this function; handles are wrapped in `H`.
        unsafe {
            let session = H(WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            ));
            if session.0.is_null() {
                return Err(err("WinHTTP is unavailable"));
            }
            WinHttpSetTimeouts(session.0, 15_000, 15_000, 60_000, 60_000);
            let mut parts: URL_COMPONENTS = std::mem::zeroed();
            parts.dwStructSize = std::mem::size_of::<URL_COMPONENTS>() as u32;
            parts.dwHostNameLength = u32::MAX;
            parts.dwUrlPathLength = u32::MAX;
            parts.dwExtraInfoLength = u32::MAX;
            if WinHttpCrackUrl(u.as_ptr(), 0, 0, &mut parts) == 0
                || parts.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS
            {
                return Err(err("not an HTTPS URL"));
            }
            let slice = |p: *mut u16, n: u32| {
                String::from_utf16_lossy(std::slice::from_raw_parts(p, n as usize))
            };
            let host = slice(parts.lpszHostName, parts.dwHostNameLength);
            if host != "api.github.com" && host != "github.com" {
                return Err(err("refusing a host other than GitHub"));
            }
            let path = slice(parts.lpszUrlPath, parts.dwUrlPathLength)
                + &slice(parts.lpszExtraInfo, parts.dwExtraInfoLength);
            let hw = wide(&host);
            let conn = H(WinHttpConnect(session.0, hw.as_ptr(), parts.nPort, 0));
            if conn.0.is_null() {
                return Err(err("could not connect to GitHub"));
            }
            let (pw, get) = (wide(&path), wide("GET"));
            let req = H(WinHttpOpenRequest(
                conn.0,
                get.as_ptr(),
                pw.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            ));
            if req.0.is_null() {
                return Err(err("could not create the request"));
            }
            // Redirects to GitHub's download CDN are followed (HTTPS only).
            let headers = wide("Accept: application/vnd.github+json\r\n");
            if WinHttpSendRequest(req.0, headers.as_ptr(), u32::MAX, ptr::null(), 0, 0, 0) == 0
                || WinHttpReceiveResponse(req.0, ptr::null_mut()) == 0
            {
                return Err(err("the request to GitHub failed (network or proxy)"));
            }
            let mut status: u32 = 0;
            let mut len = std::mem::size_of::<u32>() as u32;
            if WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&mut status as *mut u32).cast(),
                &mut len,
                ptr::null_mut(),
            ) == 0
                || status != 200
            {
                return Err(err(format!("GitHub answered with HTTP {status}")));
            }
            let mut out = Vec::new();
            loop {
                let mut avail = 0u32;
                if WinHttpQueryDataAvailable(req.0, &mut avail) == 0 {
                    return Err(err("the download was interrupted"));
                }
                if avail == 0 {
                    break;
                }
                if out.len().saturating_add(avail as usize) > limit {
                    return Err(err("download exceeds its size limit"));
                }
                let old = out.len();
                out.resize(old + avail as usize, 0);
                let mut read = 0u32;
                if WinHttpReadData(req.0, out[old..].as_mut_ptr().cast(), avail, &mut read) == 0 {
                    return Err(err("the download was interrupted"));
                }
                out.truncate(old + read as usize);
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn semver_order() {
        let order = [
            "0.1.0-alpha",
            "0.1.0-beta.2",
            "0.1.0-beta.10",
            "0.1.0-poc",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "1.0.0",
        ];
        for p in order.windows(2) {
            assert!(v(p[0]) < v(p[1]), "{} < {}", p[0], p[1]);
        }
        assert_eq!(v("v0.1.0-beta.12").to_string(), "0.1.0-beta.12");
        for bad in [
            "1.0",
            "01.0.0",
            "1.0.0-01",
            "1.0.0-",
            "1.0.0-a..b",
            "1.0.0.0",
            "x.y.z",
            "",
        ] {
            assert!(Version::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Channel::for_version(&v("0.1.0-poc")), Channel::Beta);
        assert_eq!(
            Channel::from_setting(Some("stable"), &v("0.1.0-poc")),
            Channel::Stable
        );
    }

    fn release_with_prefix(
        download_prefix: &str,
        tag: &str,
        pre: bool,
        draft: bool,
        setups: &[String],
    ) -> String {
        let mut a: Vec<String> = setups
            .iter()
            .map(|n| {
                format!(r#"{{"name":"{n}","browser_download_url":"{download_prefix}{tag}/{n}"}}"#)
            })
            .collect();
        if !setups.is_empty() {
            a.push(format!(
                r#"{{"name":"{SUMS}","browser_download_url":"{download_prefix}{tag}/{SUMS}"}}"#
            ));
        }
        let a = a.join(",");
        format!(r#"{{"tag_name":"{tag}","prerelease":{pre},"draft":{draft},"assets":[{a}]}}"#)
    }

    fn release_with(tag: &str, pre: bool, draft: bool, setups: &[String]) -> String {
        release_with_prefix(&Config::remora().download_prefix(), tag, pre, draft, setups)
    }

    fn release(tag: &str, pre: bool, draft: bool, assets: bool) -> String {
        let ver = tag.trim_start_matches('v');
        let setups = if assets {
            let name = match Target::current() {
                Target::WindowsX64 | Target::Other => format!("remora-{ver}-setup.exe"),
                Target::MacosArm64 => format!("remora-{ver}-macos-arm64.zip"),
                Target::MacosX64 => format!("remora-{ver}-macos-x64.zip"),
            };
            vec![name]
        } else {
            Vec::new()
        };
        release_with(tag, pre, draft, &setups)
    }

    #[test]
    fn setup_asset_names_for_windows_and_macos() {
        let cfg = Config::remora();
        let ver = v("0.2.0-beta.1");
        assert_eq!(
            cfg.setup_name_for(&ver, Target::WindowsX64),
            "remora-0.2.0-beta.1-setup.exe"
        );
        assert_eq!(
            cfg.setup_name_for(&ver, Target::MacosArm64),
            "remora-0.2.0-beta.1-macos-arm64.zip"
        );
        assert_eq!(
            cfg.setup_name_for(&ver, Target::MacosX64),
            "remora-0.2.0-beta.1-macos-x64.zip"
        );

        let cur = v("0.1.0-beta.1");
        let both = format!(
            "[{}]",
            release_with(
                "v0.2.0",
                false,
                false,
                &[
                    "rdpc-0.2.0-setup.exe".into(),
                    "remora-0.2.0-setup.exe".into(),
                    "remora-0.2.0-macos-arm64.zip".into(),
                    "remora-0.2.0-macos-universal.zip".into(),
                ],
            )
        );
        let win = cfg
            .pick_for(&cur, Channel::Beta, both.as_bytes(), Target::WindowsX64)
            .unwrap()
            .unwrap();
        assert_eq!(win.asset_name, "remora-0.2.0-setup.exe");
        assert_eq!(
            win.setup_url,
            format!("{}v0.2.0/remora-0.2.0-setup.exe", cfg.download_prefix()),
            "Windows downloads its own setup, never the legacy copy"
        );

        let arm = cfg
            .pick_for(&cur, Channel::Beta, both.as_bytes(), Target::MacosArm64)
            .unwrap()
            .unwrap();
        assert_eq!(
            arm.asset_name, "remora-0.2.0-macos-arm64.zip",
            "macOS arm64 prefers arch-specific zip over universal"
        );

        let x64 = cfg
            .pick_for(&cur, Channel::Beta, both.as_bytes(), Target::MacosX64)
            .unwrap()
            .unwrap();
        assert_eq!(
            x64.asset_name, "remora-0.2.0-macos-universal.zip",
            "macOS x64 falls back to universal zip when x64 zip is absent"
        );

        let legacy = format!(
            "[{}]",
            release_with("v0.2.0", false, false, &["rdpc-0.2.0-setup.exe".into()])
        );
        assert!(
            cfg.pick_for(&cur, Channel::Beta, legacy.as_bytes(), Target::WindowsX64)
                .unwrap()
                .is_none()
        );
        let caps = format!(
            "[{}]",
            release_with("v0.2.0", false, false, &["Remora-0.2.0-setup.exe".into()])
        );
        assert!(
            cfg.pick_for(&cur, Channel::Beta, caps.as_bytes(), Target::WindowsX64)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn custom_project_config_works_generically() {
        let other = Config {
            repo: "acme/widget".into(),
            product: "Widget".into(),
            asset_prefix: "widget".into(),
            executable: "widget".into(),
            data_dir_name: "widget".into(),
            bundle_name: "Widget.app".into(),
            bundle_id: "com.acme.widget".into(),
        };
        let body = format!(
            "[{}]",
            release_with_prefix(
                &other.download_prefix(),
                "v2.0.0",
                false,
                false,
                &["widget-2.0.0-macos-arm64.zip".into()]
            )
        );
        let c = other
            .pick_for(
                &v("1.0.0"),
                Channel::Stable,
                body.as_bytes(),
                Target::MacosArm64,
            )
            .unwrap()
            .unwrap();
        assert_eq!(c.version, v("2.0.0"));
        assert_eq!(c.asset_name, "widget-2.0.0-macos-arm64.zip");
        assert!(other.allowed(&c.setup_url));
        assert!(!Config::remora().allowed(&c.setup_url));
    }

    #[test]
    fn checksum_file_serves_all_release_assets() {
        let h = "c".repeat(64);
        let m = "e".repeat(64);
        let sums = format!(
            "{h}  rdpc-0.2.0-setup.exe\n{h}  remora-0.2.0-setup.exe\n{m}  remora-0.2.0-macos-arm64.zip\n{}  remora-0.2.0-windows-x64.zip\n",
            "d".repeat(64)
        );
        assert_eq!(expected_hash(&sums, "remora-0.2.0-setup.exe").unwrap(), h);
        assert_eq!(expected_hash(&sums, "rdpc-0.2.0-setup.exe").unwrap(), h);
        assert_eq!(
            expected_hash(&sums, "remora-0.2.0-macos-arm64.zip").unwrap(),
            m
        );
    }

    #[test]
    fn channels_pick_the_right_release() {
        let list = format!(
            "[{},{},{},{},{}]",
            release("v0.3.0-beta.1", true, false, true),
            release("v0.2.0", false, false, true),
            release("v0.9.0", false, true, true),
            release("v0.4.0", false, false, false),
            release("not-a-version", false, false, true),
        );
        let cur = v("0.1.0-poc");
        let beta = pick(&cur, Channel::Beta, list.as_bytes()).unwrap().unwrap();
        assert_eq!(beta.version, v("0.3.0-beta.1"));
        let stable = pick(&cur, Channel::Stable, list.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(
            stable.version,
            v("0.2.0"),
            "drafts, prereleases and releases without assets are skipped"
        );
        assert!(
            pick(&v("0.3.0"), Channel::Beta, list.as_bytes())
                .unwrap()
                .is_none(),
            "never a downgrade"
        );
        assert!(pick(&cur, Channel::Beta, b"{oops").is_err());
        let asset = setup_name(&v("1.0.0"));
        let foreign = format!(
            r#"[{{"tag_name":"v1.0.0","prerelease":false,"draft":false,"assets":[{{"name":"{asset}","browser_download_url":"https://evil.example/x"}},{{"name":"SHA256SUMS.txt","browser_download_url":"https://evil.example/y"}}]}}]"#
        );
        assert!(
            pick(&cur, Channel::Stable, foreign.as_bytes())
                .unwrap()
                .is_none(),
            "URLs outside rdp-rs's releases are refused"
        );
    }

    #[test]
    fn checksum_file() {
        let h = "a".repeat(64);
        let sums = format!(
            "{h}  remora-1.0.0-setup.exe\r\n{}  other.zip\n",
            "b".repeat(64)
        );
        assert_eq!(expected_hash(&sums, "remora-1.0.0-setup.exe").unwrap(), h);
        assert!(expected_hash(&sums, "missing.exe").is_err());
        assert!(expected_hash(&format!("{h}  x\n{h}  x\n"), "x").is_err());
        assert!(expected_hash("short  x", "x").is_err());
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Talks to GitHub: the published beta.8 helper, checked (RDP-61).
    #[test]
    #[ignore]
    fn live_agent_download() {
        let exe = download_agent(&v("0.1.0-beta.8")).expect("helper downloaded and checked");
        assert!(exe.len() > 100_000 && exe.starts_with(b"MZ"));
        assert!(download_agent(&v("0.0.1")).is_err(), "no such release");
    }

    /// Talks to GitHub; run by hand with `cargo test -p remora-update -- --ignored`.
    #[test]
    #[ignore]
    fn live_release_list() {
        let r = check(&v("0.0.1"), Channel::Beta);
        assert!(r.is_ok(), "{r:?}");
        assert!(
            fetch_with(&Config::remora(), "https://example.com/", 10).is_err(),
            "foreign hosts are refused"
        );
    }

    #[test]
    fn only_this_repositorys_release_urls_are_fetched() {
        let cfg = Config::remora();
        assert!(cfg.allowed(&cfg.api_url()));
        assert!(cfg.allowed(&format!("{}v1.0.0/{SUMS}", cfg.download_prefix())));
        for bad in [
            "https://api.github.com/repos/rennerdo30/ffwd/releases",
            "https://api.github.com/repos/rennerdo30/rdp-rs-evil/releases",
            "https://github.com/rennerdo30/rdp-rs/archive/main.zip",
            "http://github.com/rennerdo30/rdp-rs/releases/download/v1.0.0/x",
            "https://example.com/",
        ] {
            assert!(!cfg.allowed(bad), "{bad}");
            assert!(
                fetch_with(&cfg, bad, 10).is_err(),
                "{bad} must be refused before any network access"
            );
        }
        assert_eq!(current_version().unwrap(), v(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn installed_copy_is_the_setup_folder() {
        let local = Path::new(r"C:\Users\u\AppData\Local");
        let dir = local.join("Programs").join("Remora");
        assert!(is_installed_at(&dir.join("remora.exe"), local));
        let upper = PathBuf::from(dir.to_string_lossy().to_uppercase()).join("remora.exe");
        assert!(
            is_installed_at(&upper, local),
            "Windows paths compare case-insensitively"
        );
        assert!(!is_installed_at(&dir.join("sub").join("remora.exe"), local));
        assert!(!is_installed_at(
            &local.join("Programs").join("ffwd").join("remora.exe"),
            local
        ));
        assert!(!is_installed_at(Path::new(r"C:\tools\remora.exe"), local));
        assert!(
            !is_installed_at(&local.join("Programs").join("rdpc").join("rdpc.exe"), local),
            "rdpc's old install folder is not Remora's; the setup moves it"
        );
    }

    #[test]
    fn macos_installed_bundle_detection() {
        let cfg = Config::remora();
        let home = Path::new("/Users/alice");
        assert_eq!(
            cfg.macos_bundle_at(
                Path::new("/Applications/Remora.app/Contents/MacOS/remora"),
                Some(home)
            ),
            Some(PathBuf::from("/Applications/Remora.app"))
        );
        assert_eq!(
            cfg.macos_bundle_at(
                Path::new("/Users/alice/Applications/Remora.app/Contents/MacOS/remora"),
                Some(home)
            ),
            Some(PathBuf::from("/Users/alice/Applications/Remora.app"))
        );
        for non_installed in [
            "/Users/alice/Downloads/Remora.app/Contents/MacOS/remora",
            "/Volumes/Remora 1.0.1/Remora.app/Contents/MacOS/remora",
            "/private/var/folders/xx/AppTranslocation/1234/d/Remora.app/Contents/MacOS/remora",
            "/Users/alice/Development/rdp-rs/target/release/remora",
            "/Applications/Other.app/Contents/MacOS/remora",
        ] {
            assert_eq!(
                cfg.macos_bundle_at(Path::new(non_installed), Some(home)),
                None,
                "{non_installed} must not be treated as an installed bundle"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_bundle_self_update_swaps_atomically_after_process_exits() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let root = std::env::temp_dir().join(format!(
            "remora-update-macos-swap-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let apps = root.join("Applications");
        let src_dir = root.join("src");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(&src_dir).unwrap();

        let make_app = |dest: &Path, marker: &str, bundle_id: &str| {
            let macos_dir = dest.join("Contents/MacOS");
            std::fs::create_dir_all(&macos_dir).unwrap();
            let exe = macos_dir.join("remora");
            std::fs::write(&exe, format!("#!/bin/sh\necho {marker}\n")).unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(
                dest.join("Contents/Info.plist"),
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>remora</string>
<key>CFBundleIdentifier</key><string>{bundle_id}</string>
<key>CFBundleName</key><string>Remora</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>{marker}</string>
</dict></plist>"#
                ),
            )
            .unwrap();
            assert!(
                Command::new("/usr/bin/codesign")
                    .args(["--force", "--sign", "-"])
                    .arg(dest)
                    .status()
                    .unwrap()
                    .success()
            );
        };

        let target_app = apps.join("Remora.app");
        make_app(&target_app, "1.0.0", BUNDLE_ID);

        let new_app = src_dir.join("Remora.app");
        make_app(&new_app, "2.0.0", BUNDLE_ID);

        let zip_path = root.join("remora-2.0.0-macos-arm64.zip");
        assert!(
            Command::new("/usr/bin/ditto")
                .args(["-c", "-k", "--sequesterRsrc", "--keepParent"])
                .arg(&new_app)
                .arg(&zip_path)
                .status()
                .unwrap()
                .success()
        );
        let zip_bytes = std::fs::read(&zip_path).unwrap();

        // Wrong bundle ID must be rejected before swapping anything.
        let mut wrong_cfg = Config::remora();
        wrong_cfg.bundle_id = "dev.renner.other".into();
        assert!(
            macos::launch_bundle_update(
                &wrong_cfg,
                &zip_bytes,
                &v("2.0.0"),
                &target_app,
                std::process::id(),
                false,
            )
            .is_err()
        );

        // Spawn a short-lived dummy process that exits after 0.3s, simulating Remora closing.
        let mut child = Command::new("/bin/sleep").arg("0.3").spawn().unwrap();
        let pid = child.id();
        macos::launch_bundle_update(
            &Config::remora(),
            &zip_bytes,
            &v("2.0.0"),
            &target_app,
            pid,
            false,
        )
        .unwrap();
        let _ = child.wait();

        // Poll up to 5s for the detached swap helper to finish replacing the bundle.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut swapped = false;
        while std::time::Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(target_app.join("Contents/MacOS/remora"))
                && text.contains("2.0.0")
            {
                swapped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(swapped, "macOS updater helper did not replace Remora.app");
        assert!(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--strict", "--deep"])
                .arg(&target_app)
                .status()
                .unwrap()
                .success()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn daily_stamp() {
        let dir = std::env::temp_dir().join(format!("remora-update-test-{}", std::process::id()));
        let stamp = dir.join("update-check");
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(due(&stamp, t0));
        write_stamp(&stamp, t0).unwrap();
        assert!(!due(&stamp, t0 + Duration::from_secs(3600)));
        assert!(due(&stamp, t0 + Duration::from_secs(25 * 3600)));
        assert!(
            due(&stamp, t0 - Duration::from_secs(10)),
            "a stamp from the future does not block checks"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
