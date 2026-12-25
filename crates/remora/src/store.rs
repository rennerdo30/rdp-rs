//! Saved connections.
//!
//! - Without a master password: `%APPDATA%\rdp-rs\connections.json`, plain,
//!   and never with a password in it.
//! - With a master password: `%APPDATA%\rdp-rs\vault.bin`, encrypted (see
//!   `vault.rs`), which may hold saved passwords. Creating the vault moves the
//!   connections into it; `connections.json` is removed only after the vault
//!   was written and read back.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::vault::{self, VaultKey};

pub use crate::scale::DisplayMode;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub name: String,
    pub host: String,
    pub port: u16,
    /// `user`, `DOMAIN\user` or `user@domain`.
    pub user: String,
    /// 0 x 0: fit the session to the tab ("Fit window").
    pub width: u16,
    pub height: u16,
    /// Session settings applied on connect (and changeable live in the
    /// drawer). Missing in older files: everything off, Auto scale.
    #[serde(default)]
    pub options: SessionOptions,
    /// Saved password; only ever written into the encrypted vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Group path ("Work/Servers"); empty: top level.
    #[serde(default)]
    pub group: String,
    /// RD Gateway as host[:port]; empty: direct. Part of Credentials.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    /// Reach the gateway over RPC over HTTP only; off: the HTTP transport,
    /// and RPC over HTTP when the gateway lacks it. Part of Credentials.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gateway_rpc: bool,
    /// Separate RD Gateway user name (`user`, `DOMAIN\user` or `user@domain`);
    /// empty: use the connection's own credentials. Part of Credentials.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway_user: String,
    /// Separate RD Gateway password; only ever written into the encrypted vault.
    /// Part of Credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_password: Option<String>,
    /// Connect to the server's administrative/console session (`/admin`).
    /// Per connection, never inherited.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin_console: bool,
    /// Initial alternate shell program instead of the default desktop shell.
    /// Per connection, never inherited.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alternate_shell: String,
    /// Working directory for `alternate_shell`. Per connection, never inherited.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub working_dir: String,
    /// Sign in with Windows (Kerberos, NTLM fallback) instead of Remora's own
    /// NTLM. Part of Credentials.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kerberos: bool,
    /// Allow legacy RDP security (Standard RDP Security: RC4, no TLS) when
    /// the server offers nothing better. Weak; off by default, per
    /// connection, never inherited from a group.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_security: bool,
    /// Sections taken from the group instead of this connection.
    #[serde(default)]
    pub inherit: Inherit,
    /// The desktop, or single programs in their own windows (RemoteApp).
    /// Per connection, never inherited; missing in older files: Desktop.
    #[serde(default, skip_serializing_if = "Opens::is_desktop")]
    pub opens: Opens,
    /// The programs an Apps connection offers (its own, not inherited).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<AppEntry>,
    /// RDP (missing in older files), or an SSH host that opens in the
    /// system terminal (RDP-87). Per connection, never inherited.
    #[serde(default, skip_serializing_if = "Protocol::is_rdp")]
    pub protocol: Protocol,
    /// SSH jump host for RDP, `user@host:port`; empty: none (RDP-88).
    /// Part of Credentials.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jump: String,
    /// SSH private key file: an SSH connection's own, or the jump host's;
    /// empty: the OpenSSH agent. Part of Credentials.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_key: String,
    /// Pinned to the Home view's Favourites (the star).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
    /// When a session of it last ran (Unix seconds) and how long the last
    /// one lasted (seconds); missing in older files: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_duration: Option<u64>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            name,
            host,
            port,
            user,
            width,
            height,
            options,
            password,
            group,
            gateway,
            gateway_rpc,
            gateway_user,
            gateway_password,
            admin_console,
            alternate_shell,
            working_dir,
            kerberos,
            legacy_security,
            inherit,
            opens,
            apps,
            protocol,
            jump,
            ssh_key,
            pinned,
            last_used,
            last_duration,
        } = self;
        f.debug_struct("Connection")
            .field("name", name)
            .field("host", host)
            .field("port", port)
            .field("user", user)
            .field("width", width)
            .field("height", height)
            .field("options", options)
            .field("password", &password.as_ref().map(|_| "<redacted>"))
            .field("group", group)
            .field("gateway", gateway)
            .field("gateway_rpc", gateway_rpc)
            .field("gateway_user", gateway_user)
            .field(
                "gateway_password",
                &gateway_password.as_ref().map(|_| "<redacted>"),
            )
            .field("admin_console", admin_console)
            .field("alternate_shell", alternate_shell)
            .field("working_dir", working_dir)
            .field("kerberos", kerberos)
            .field("legacy_security", legacy_security)
            .field("inherit", inherit)
            .field("opens", opens)
            .field("apps", apps)
            .field("protocol", protocol)
            .field("jump", jump)
            .field("ssh_key", ssh_key)
            .field("pinned", pinned)
            .field("last_used", last_used)
            .field("last_duration", last_duration)
            .finish()
    }
}

impl Connection {
    /// Returns a clone with a non-colliding copy name (`"<name> (copy)"`,
    /// `"<name> (copy 2)"`, ...) and cleared usage history.
    #[allow(
        dead_code,
        reason = "used by Wave 2.6 Duplicate connection UI (RDP-106)"
    )]
    pub fn duplicate(&self, existing_names: &[&str]) -> Connection {
        let mut copy = self.clone();
        let base = if self.name.trim().is_empty() {
            if !self.host.trim().is_empty() {
                self.host.trim()
            } else {
                "Connection"
            }
        } else {
            self.name.trim()
        };
        let taken = |candidate: &str| {
            existing_names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(candidate))
        };
        let first = format!("{base} (copy)");
        copy.name = if !taken(&first) {
            first
        } else {
            let mut n = 2usize;
            loop {
                let candidate = format!("{base} (copy {n})");
                if !taken(&candidate) {
                    break candidate;
                }
                n += 1;
            }
        };
        copy.last_used = None;
        copy.last_duration = None;
        copy
    }
}

/// What kind of connection it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Rdp,
    /// Opens Windows' OpenSSH client in a terminal window.
    Ssh,
}

impl Protocol {
    fn is_rdp(&self) -> bool {
        *self == Protocol::Rdp
    }

    /// The port a new connection of this kind uses.
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Rdp => 3389,
            Protocol::Ssh => 22,
        }
    }
}

/// What a connection opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Opens {
    #[default]
    Desktop,
    /// RemoteApp: each program in its own window on this PC's desktop.
    Apps,
}

impl Opens {
    fn is_desktop(&self) -> bool {
        *self == Opens::Desktop
    }
}

/// A program an Apps connection starts (MS-RDPERP Client Execute PDU).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppEntry {
    /// Shown in the sidebar and the session tab.
    pub name: String,
    /// A published alias such as `||Excel`, or a path on the server.
    pub program: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub args: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub working_dir: String,
}

impl AppEntry {
    pub fn remote_app(&self) -> rdp::RemoteApp {
        rdp::RemoteApp {
            program: self.program.clone(),
            args: self.args.clone(),
            working_dir: self.working_dir.clone(),
        }
    }
}

/// The name an app gets when none is typed: the alias or file name without
/// its extension, first letter capitalised (`||excel` -> Excel,
/// `C:\Windows\notepad.exe` -> Notepad).
pub fn default_app_name(program: &str) -> String {
    let p = program.trim().trim_matches('"');
    let p = p.strip_prefix("||").unwrap_or(p);
    let file = p.rsplit(['\\', '/']).next().unwrap_or(p);
    let stem = match file.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s,
        _ => file,
    };
    let mut c = stem.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Which settings come from the enclosing group (or, for a group, its parent).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Inherit {
    /// User name and saved password.
    pub credentials: bool,
    /// Size and scale.
    pub display: bool,
    /// Clipboard, sound, printers, smart cards, ports and shared folders.
    pub sharing: bool,
}

impl Inherit {
    pub const ALL: Inherit = Inherit {
        credentials: true,
        display: true,
        sharing: true,
    };
}

/// A group of connections ("Work/Servers"): settings its members can inherit.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    /// Full path, segments separated by '/'.
    pub path: String,
    pub user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// RD Gateway as host[:port]; empty: direct.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    /// Reach the gateway over RPC over HTTP only.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub gateway_rpc: bool,
    /// Separate RD Gateway user name; empty: use the group's own credentials.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gateway_user: String,
    /// Separate RD Gateway password; only ever written into the encrypted vault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_password: Option<String>,
    /// SSH jump host and key file, as in [`Connection`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub jump: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ssh_key: String,
    /// Sign in with Windows (Kerberos).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kerberos: bool,
    pub width: u16,
    pub height: u16,
    pub options: SessionOptions,
    /// Sections taken from the parent group.
    pub inherit: Inherit,
    /// Colour (index into `theme::GROUP_COLORS`); None: the parent's, or
    /// one picked from the name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<u8>,
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            path,
            user,
            password,
            gateway,
            gateway_rpc,
            gateway_user,
            gateway_password,
            jump,
            ssh_key,
            kerberos,
            width,
            height,
            options,
            inherit,
            color,
        } = self;
        f.debug_struct("Group")
            .field("path", path)
            .field("user", user)
            .field("password", &password.as_ref().map(|_| "<redacted>"))
            .field("gateway", gateway)
            .field("gateway_rpc", gateway_rpc)
            .field("gateway_user", gateway_user)
            .field(
                "gateway_password",
                &gateway_password.as_ref().map(|_| "<redacted>"),
            )
            .field("jump", jump)
            .field("ssh_key", ssh_key)
            .field("kerberos", kerberos)
            .field("width", width)
            .field("height", height)
            .field("options", options)
            .field("inherit", inherit)
            .field("color", color)
            .finish()
    }
}

impl Group {
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn parent(&self) -> &str {
        parent_of(&self.path)
    }
}

pub fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

/// Cleans a typed group path: trims segments, drops empty ones.
pub fn normalize_path(path: &str) -> String {
    path.split(['/', '\\'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// What is written to disk (version 3). Version 1 was a bare list of
/// connections; version 2 had the old Windows keys default (below).
#[derive(Serialize, Deserialize)]
struct FileV2 {
    version: u32,
    #[serde(default)]
    groups: Vec<Group>,
    #[serde(default)]
    connections: Vec<Connection>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AnyFile {
    V2(FileV2),
    V1(Vec<Connection>),
}

/// The file format written now.
const FILE_VERSION: u32 = 5;

fn parse(bytes: &[u8]) -> Result<(Vec<Group>, Vec<Connection>), String> {
    let (version, mut groups, mut connections) =
        match serde_json::from_slice::<AnyFile>(bytes).map_err(|e| e.to_string())? {
            AnyFile::V2(f) => (f.version, f.groups, f.connections),
            AnyFile::V1(c) => (1, Vec::new(), c),
        };
    if version < 3 {
        // Files before version 3 always wrote the then default, "full
        // screen", so it says nothing about a choice: move them to today's
        // default once (RDP-53). From version 3 on a full screen setting is
        // the user's and stays.
        let migrate = |o: &mut SessionOptions| {
            if o.win_keys == WinKeys::FullScreen {
                o.win_keys = WinKeys::Remote;
            }
        };
        groups.iter_mut().for_each(|g| migrate(&mut g.options));
        connections.iter_mut().for_each(|c| migrate(&mut c.options));
    }
    if version < 4 {
        // Bitmaps was the default before version 4 and the graphics
        // pipeline was experimental, so "bitmaps" says nothing about a
        // choice: move to today's default, GFX, once. From version 4 on
        // bitmaps is the user's choice and stays.
        let migrate = |o: &mut SessionOptions| o.quality.gfx = true;
        groups.iter_mut().for_each(|g| migrate(&mut g.options));
        connections.iter_mut().for_each(|c| migrate(&mut c.options));
    }
    if version < 5 {
        // Automatic was the default before version 5, so it says nothing
        // about a choice: move to today's default, Remote, once (RDP-68).
        // Translate was chosen and stays.
        let migrate = |o: &mut SessionOptions| {
            if o.keyboard == KeyboardMode::Auto {
                o.keyboard = KeyboardMode::Remote;
            }
        };
        groups.iter_mut().for_each(|g| migrate(&mut g.options));
        connections.iter_mut().for_each(|c| migrate(&mut c.options));
    }
    Ok((groups, connections))
}

/// What a connection shares and how it scales, from the first moment of the
/// session (sharing is switched on before logon, so shared folders and
/// printers are already there when the desktop appears).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct SessionOptions {
    /// Desktop scale in percent; None follows this PC's Windows scaling.
    pub scale: Option<u32>,
    /// How the remote desktop fits inside the session tab (Resize, Scale to fit, Actual).
    pub display_mode: DisplayMode,
    pub clipboard: bool,
    pub sound: bool,
    pub printers: bool,
    pub smart_cards: bool,
    /// Local folders shared as drives.
    pub drives: Vec<String>,
    /// Local serial and parallel ports shared with the session ("COM3",
    /// "LPT1"); none by default (RDP-74).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    /// Output device for the session's sound, by name; None: the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
    /// This PC's microphone in the session, and its device by name.
    pub microphone: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mic: Option<String>,
    /// This PC's cameras in the session (MS-RDPECAM), and which one by
    /// name; None: every camera. Missing in older files: off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub camera: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cam: Option<String>,
    /// Picture quality and desktop experience (part of Display for inheritance).
    pub quality: Quality,
    /// Where Windows key combinations go (part of Display for inheritance).
    pub win_keys: WinKeys,
    /// How typing reaches the session (part of Display for inheritance).
    pub keyboard: KeyboardMode,
    /// The session's keyboard layout (KLID), when the user names it: typed
    /// text then goes as that layout's keys (RDP-68). A server helper's
    /// report wins over it. None: unknown (text as Unicode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_layout: Option<u32>,
    /// Local monitors the session spans, by device name; empty: the window.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub monitors: Vec<String>,
    /// What the server helper (remora-agent) may do; part of Sharing for
    /// inheritance. Missing in older files: session info only.
    #[serde(skip_serializing_if = "HelperOptions::is_default")]
    pub helper: HelperOptions,
}

impl<'de> Deserialize<'de> for SessionOptions {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct SessionOptionsDe {
            scale: Option<u32>,
            display_mode: Option<DisplayMode>,
            fit_to_window: Option<bool>,
            clipboard: bool,
            sound: bool,
            printers: bool,
            smart_cards: bool,
            drives: Vec<String>,
            ports: Vec<String>,
            speaker: Option<String>,
            microphone: bool,
            mic: Option<String>,
            camera: bool,
            cam: Option<String>,
            quality: Quality,
            win_keys: WinKeys,
            keyboard: KeyboardMode,
            server_layout: Option<u32>,
            monitors: Vec<String>,
            helper: HelperOptions,
        }

        let raw = SessionOptionsDe::deserialize(deserializer)?;
        let display_mode = match (raw.display_mode, raw.fit_to_window) {
            (Some(mode), _) => mode,
            (None, Some(true)) => DisplayMode::Resize,
            (None, Some(false)) => DisplayMode::Actual,
            (None, None) => DisplayMode::default(),
        };
        Ok(SessionOptions {
            scale: raw.scale,
            display_mode,
            clipboard: raw.clipboard,
            sound: raw.sound,
            printers: raw.printers,
            smart_cards: raw.smart_cards,
            drives: raw.drives,
            ports: raw.ports,
            speaker: raw.speaker,
            microphone: raw.microphone,
            mic: raw.mic,
            camera: raw.camera,
            cam: raw.cam,
            quality: raw.quality,
            win_keys: raw.win_keys,
            keyboard: raw.keyboard,
            server_layout: raw.server_layout,
            monitors: raw.monitors,
            helper: raw.helper,
        })
    }
}

/// The server helper's switches for a connection (RDP-42/43/44). Session
/// info is always allowed once a helper paired; everything else is off
/// until the user switches it on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HelperOptions {
    /// Links clicked on the server open in this PC's browser (asks first).
    pub open_links: bool,
    /// ... without asking ("Always for this host"). Kept per connection:
    /// a group's choice adds to it, never clears it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub links_unasked: bool,
    /// The server may offer files (each one is confirmed).
    pub receive_files: bool,
    /// Files dropped on the session go to the server.
    pub send_files: bool,
    /// Where received files go; None: `%USERPROFILE%\Downloads\Remora`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<String>,
    /// An admin-set helper fingerprint (`remora-agent fingerprint` on the
    /// server): only that helper key is accepted, and no code is compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl HelperOptions {
    pub fn is_default(&self) -> bool {
        *self == HelperOptions::default()
    }
}

/// Where Win, Alt+Tab and the like go, as mstsc's "Apply Windows key combinations".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WinKeys {
    /// This PC keeps them.
    Local,
    /// The remote session gets them whenever it has the keyboard (the
    /// default: the status bar then says the keyboard goes to the session,
    /// and Ctrl+Alt+Home gives it back).
    #[default]
    Remote,
    /// The remote session gets them only in full screen (mstsc's default).
    FullScreen,
}

impl WinKeys {
    pub const ALL: [WinKeys; 3] = [WinKeys::Local, WinKeys::Remote, WinKeys::FullScreen];

    pub fn label(self) -> &'static str {
        match self {
            WinKeys::Local => "This PC",
            WinKeys::Remote => "Remote",
            WinKeys::FullScreen => "Full screen",
        }
    }
}

/// How keys reach the session (RDP-32, RDP-53). Remora asks for this PC's
/// layout at connect, but the session keeps its own when the server lacks
/// it or the session already existed, and RDP does not say which is in use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardMode {
    /// Text as typed on this PC; shortcuts and special keys stay keys.
    /// With the session's layout known (helper or Server keyboard layout)
    /// the text goes as that layout's keys, else as Unicode (RDP-68).
    Auto,
    /// Always scancodes: the session's layout decides the characters. The
    /// default (owner, 2026-11-17): every program reads keys, while some
    /// ignore Unicode text (winit apps such as Remora and ffwd, RDP-68).
    #[default]
    Remote,
    /// Text always as typed on this PC (Unicode); shortcuts and special
    /// keys stay keys.
    Translate,
}

impl KeyboardMode {
    pub const ALL: [KeyboardMode; 3] = [
        KeyboardMode::Auto,
        KeyboardMode::Remote,
        KeyboardMode::Translate,
    ];

    pub fn label(self) -> &'static str {
        match self {
            KeyboardMode::Auto => "Automatic",
            KeyboardMode::Remote => "Remote",
            KeyboardMode::Translate => "Translate",
        }
    }

    /// One line on what the choice does.
    pub fn hint(self) -> &'static str {
        match self {
            KeyboardMode::Auto => "Text as typed here; shortcuts and other keys stay keys.",
            KeyboardMode::Remote => "Keys only; the session's layout picks characters.",
            KeyboardMode::Translate => "Text as typed here; shortcuts stay keys.",
        }
    }
}

/// Picture quality, as on mstsc's Display and Experience tabs. Fixed at
/// logon: a change applies on the next connect or reconnect.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Quality {
    /// Connection speed (MS-RDPBCGR connectionType): 6 LAN, 5 WAN,
    /// 4 broadband, 2 low-speed broadband, 1 modem.
    pub connection: u8,
    /// 15, 16, 24 or 32 bits per pixel.
    pub color_depth: u16,
    pub wallpaper: bool,
    pub font_smoothing: bool,
    pub composition: bool,
    pub window_drag: bool,
    pub animations: bool,
    pub visual_styles: bool,
    /// Bulk compression (advertised; the server may pick a lower one).
    pub compression: Comp,
    /// Graphics pipeline (MS-RDPEGFX, H.264) instead of bitmap updates.
    pub gfx: bool,
    /// Touch and pen go to the session as touch and pen (MS-RDPEI) when the
    /// server offers it; off, they act as the mouse. Applies live.
    pub touch: bool,
    /// Video redirection (MS-RDPEVOR, MS-RDPEGT): video the server detects
    /// comes as an H.264 stream decoded here. Needs `gfx`; off by default
    /// until checked against live servers (RDP-76).
    pub video: bool,
    /// Dynamic channels (graphics, sound, input) over UDP when the server
    /// offers it (MS-RDPEMT); TCP whenever UDP fails. Off by default until
    /// proven against servers; missing in older files: off.
    pub udp: bool,
}

/// Bulk compression setting, saved by name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Comp {
    #[default]
    Off,
    Rdp5,
    Rdp6,
    Rdp61,
}

impl Comp {
    fn library(self) -> rdp::Compression {
        match self {
            Comp::Off => rdp::Compression::Off,
            Comp::Rdp5 => rdp::Compression::Rdp5,
            Comp::Rdp6 => rdp::Compression::Rdp6,
            Comp::Rdp61 => rdp::Compression::Rdp61,
        }
    }
}

/// Compression choices in the UI: (setting, label).
pub const COMPRESSION: [(Comp, &str); 4] = [
    (Comp::Off, "Off"),
    (Comp::Rdp61, "RDP 6.1"),
    (Comp::Rdp6, "RDP 6.0"),
    (Comp::Rdp5, "RDP 5.0"),
];

impl Default for Quality {
    fn default() -> Self {
        Quality::preset(rdp::ConnectionType::Lan as u8, 32)
    }
}

/// The speed presets offered in the form: (connection type, label).
/// 7 is CONNECTION_TYPE_AUTODETECT (MS-RDPBCGR 2.2.1.3.2): the server
/// measures the link (network auto-detect, 2.2.14).
pub const PRESETS: [(u8, &str); 6] = [
    (7, "Detect automatically"),
    (6, "LAN"),
    (5, "WAN"),
    (4, "Broadband"),
    (2, "Low bandwidth"),
    (1, "Modem"),
];

pub fn preset_name(connection: u8) -> &'static str {
    match connection {
        3 => "Satellite",
        c => PRESETS.iter().find(|p| p.0 == c).map_or("LAN", |p| p.1),
    }
}

impl Quality {
    /// What mstsc enables at that speed; the colour depth stays as given.
    pub fn preset(connection: u8, color_depth: u16) -> Quality {
        let ct = rdp::ConnectionType::from_u8(connection).unwrap_or_default();
        let e = rdp::Experience::for_connection(ct);
        Quality {
            connection: ct as u8,
            color_depth,
            wallpaper: e.wallpaper,
            font_smoothing: e.font_smoothing,
            composition: e.desktop_composition,
            window_drag: e.window_drag,
            animations: e.animations,
            visual_styles: e.visual_styles,
            compression: Comp::Off,
            gfx: true,
            touch: true,
            video: false,
            udp: false,
        }
    }

    pub fn apply(&self, cfg: &mut rdp::Config) {
        let ct = rdp::ConnectionType::from_u8(self.connection).unwrap_or_default();
        cfg.connection_type = ct;
        cfg.color_depth = rdp::experience::valid_color_depth(self.color_depth);
        cfg.compression = self.compression.library();
        cfg.multitransport = self.udp;
        if self.gfx {
            cfg.graphics = rdp::Graphics::Gfx;
            #[cfg(windows)]
            {
                cfg.h264 = Some(crate::h264_mf::factory());
            }
        } else {
            cfg.graphics = rdp::Graphics::Bitmap;
            cfg.h264 = None;
        }
        cfg.video = self.gfx && self.video;
        cfg.experience = rdp::Experience {
            wallpaper: self.wallpaper,
            font_smoothing: self.font_smoothing,
            desktop_composition: self.composition,
            window_drag: self.window_drag,
            animations: self.animations,
            visual_styles: self.visual_styles,
            cursor_shadow: rdp::Experience::for_connection(ct).cursor_shadow,
        };
    }
}

enum Backend {
    /// Snapshots and tests: never touches disk.
    Memory,
    Plain(PathBuf),
    /// A vault exists but is not unlocked: no connections in memory.
    Locked(PathBuf),
    Vault {
        path: PathBuf,
        key: VaultKey,
    },
}

pub struct Store {
    pub connections: Vec<Connection>,
    pub groups: Vec<Group>,
    backend: Backend,
}

impl Default for Store {
    fn default() -> Self {
        Store::memory(Vec::new())
    }
}

/// Opens a backup (or vault) file with a key derived from its password.
pub fn read_backup(bytes: &[u8], key: &VaultKey) -> Result<(Vec<Group>, Vec<Connection>), String> {
    parse(&vault::open(key, bytes)?)
}

pub fn data_dir() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(base).join("rdp-rs"))
}

/// Write then rename, so a crash never leaves a half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

fn wipe(connections: &mut Vec<Connection>) {
    for c in connections.iter_mut() {
        if let Some(p) = c.password.as_mut() {
            p.zeroize();
        }
        if let Some(p) = c.gateway_password.as_mut() {
            p.zeroize();
        }
    }
    connections.clear();
}

impl Store {
    pub fn load() -> Store {
        let Some(dir) = data_dir() else {
            return Store::memory(Vec::new());
        };
        let vault = dir.join("vault.bin");
        if vault.exists() {
            return Store {
                connections: Vec::new(),
                groups: Vec::new(),
                backend: Backend::Locked(vault),
            };
        }
        let plain = dir.join("connections.json");
        let (mut groups, mut connections) = std::fs::read(&plain)
            .ok()
            .and_then(|b| parse(&b).ok())
            .unwrap_or_default();
        // A plain file never carries passwords; drop any that slipped in.
        for c in &mut connections {
            c.password = None;
            c.gateway_password = None;
        }
        for g in &mut groups {
            g.password = None;
            g.gateway_password = None;
        }
        Store {
            connections,
            groups,
            backend: Backend::Plain(plain),
        }
    }

    /// An in-memory store that never touches disk (snapshots).
    pub fn memory(connections: Vec<Connection>) -> Store {
        Store {
            connections,
            groups: Vec::new(),
            backend: Backend::Memory,
        }
    }

    pub fn is_locked(&self) -> bool {
        matches!(self.backend, Backend::Locked(_))
    }

    /// True when connections live in the encrypted vault (passwords can be saved).
    pub fn is_vault(&self) -> bool {
        matches!(self.backend, Backend::Vault { .. })
    }

    /// A locked store for `--snapshot-ui` (never touches disk).
    /// Snapshots only: pretend this in-memory store is an open vault.
    pub fn vault_sample(&mut self) {
        self.backend = Backend::Vault {
            path: PathBuf::new(),
            key: VaultKey {
                key: zeroize::Zeroizing::new([0; 32]),
                params: vault::KdfParams::fresh(),
            },
        };
    }

    /// Creates a real encrypted `vault.bin` in `dir` with fast test KDF params.
    #[cfg(test)]
    pub fn vault_in(dir: &Path, connections: Vec<Connection>) -> (Store, VaultKey) {
        let key = vault::derive(
            "test-master",
            vault::KdfParams {
                m_kib: 64,
                t: 1,
                p: 1,
                salt: [7; 16],
            },
        )
        .unwrap();
        let mut s = Store {
            connections,
            groups: Vec::new(),
            backend: Backend::Plain(dir.join("connections.json")),
        };
        s.create_vault(key.clone()).unwrap();
        (s, key)
    }

    /// Re-opens a `vault.bin` from `dir` with `key` (simulates GUI restart).
    #[cfg(test)]
    pub fn reopen_vault(dir: &Path, key: VaultKey) -> Store {
        let mut s = Store {
            connections: Vec::new(),
            groups: Vec::new(),
            backend: Backend::Locked(dir.join("vault.bin")),
        };
        s.unlock(key).unwrap();
        s
    }

    pub fn locked_sample() -> Store {
        Store {
            connections: Vec::new(),
            groups: Vec::new(),
            backend: Backend::Locked(PathBuf::new()),
        }
    }

    /// The locked vault's file bytes, to read its key parameters.
    pub fn vault_bytes(&self) -> Option<Vec<u8>> {
        match &self.backend {
            Backend::Locked(p) | Backend::Vault { path: p, .. } => std::fs::read(p).ok(),
            _ => None,
        }
    }

    /// Where the "remember on this PC" key lives.
    pub fn remembered_key_path(&self) -> Option<PathBuf> {
        match &self.backend {
            Backend::Locked(p) | Backend::Vault { path: p, .. } => {
                Some(p.with_file_name("vault.key"))
            }
            _ => None,
        }
    }

    /// Opens the vault with a derived key.
    pub fn unlock(&mut self, key: VaultKey) -> Result<(), String> {
        let Backend::Locked(path) = &self.backend else {
            return Ok(());
        };
        let path = path.clone();
        let bytes =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let plain = vault::open(&key, &bytes)?;
        let (groups, connections) = parse(&plain).map_err(|e| format!("vault content: {e}"))?;
        self.groups = groups;
        self.connections = connections;
        self.backend = Backend::Vault { path, key };
        Ok(())
    }

    /// The open vault's key (for "remember on this PC" and backups).
    pub fn vault_key(&self) -> Option<&VaultKey> {
        match &self.backend {
            Backend::Vault { key, .. } => Some(key),
            _ => None,
        }
    }

    /// Re-encrypts the vault with a new key (a new master password). The
    /// file is replaced only after the new one was written and read back.
    pub fn rekey(&mut self, key: VaultKey) -> Result<(), String> {
        let Backend::Vault { path, .. } = &self.backend else {
            return Err("no vault is open".into());
        };
        let path = path.clone();
        let bytes = vault::seal(&key, &self.file_json(true)?);
        let (groups, back) = parse(&vault::open(&key, &bytes)?)?;
        if back != self.connections || groups != self.groups {
            return Err("re-encryption check failed; the vault was not changed".into());
        }
        write_atomic(&path, &bytes)?;
        self.backend = Backend::Vault { path, key };
        Ok(())
    }

    /// An encrypted backup of every connection and group (same format as the
    /// vault, opened with the master password that was current when exported).
    pub fn export_backup(&self) -> Result<Vec<u8>, String> {
        let key = self
            .vault_key()
            .ok_or("set a master password first: backups are encrypted with it")?;
        Ok(vault::seal(key, &self.file_json(true)?))
    }

    /// Adds the groups and connections of a backup; connections that already
    /// exist (same name, host and group) are skipped. Returns how many were added.
    pub fn merge(&mut self, groups: Vec<Group>, connections: Vec<Connection>) -> usize {
        for g in groups {
            if self.group_index(&g.path).is_none() {
                self.groups.push(g);
            }
        }
        let mut added = 0;
        for c in connections {
            let dup = self.connections.iter().any(|o| {
                o.name == c.name
                    && o.host == c.host
                    && o.group == c.group
                    && o.protocol == c.protocol
            });
            if !dup {
                if !c.group.is_empty() {
                    self.ensure_group(&c.group);
                }
                self.connections.push(c);
                added += 1;
            }
        }
        self.groups.sort_by_key(|g| g.path.to_lowercase());
        added
    }

    /// Forgets the key and every connection in memory.
    pub fn lock(&mut self) {
        if let Backend::Vault { path, .. } = &self.backend {
            let path = path.clone();
            wipe(&mut self.connections);
            wipe_groups(&mut self.groups);
            self.backend = Backend::Locked(path);
        }
    }

    /// Moves the connections into a new vault encrypted with `key`. The plain
    /// file is removed only after the vault was written and opened again.
    pub fn create_vault(&mut self, key: VaultKey) -> Result<(), String> {
        let Backend::Plain(plain) = &self.backend else {
            return Err("a vault already exists".into());
        };
        let plain = plain.clone();
        let path = plain.with_file_name("vault.bin");
        let bytes = vault::seal(&key, &self.file_json(true)?);
        write_atomic(&path, &bytes)?;
        let check = std::fs::read(&path).map_err(|e| e.to_string())?;
        let (groups, back) = parse(&vault::open(&key, &check)?)?;
        if back != self.connections || groups != self.groups {
            return Err("vault check failed; connections.json was kept".into());
        }
        let _ = std::fs::remove_file(&plain);
        self.backend = Backend::Vault { path, key };
        Ok(())
    }

    pub fn save(&self) -> Result<(), String> {
        match &self.backend {
            Backend::Memory => Ok(()),
            Backend::Locked(_) => Err("the vault is locked".into()),
            Backend::Plain(path) => write_atomic(path, &self.file_json(false)?),
            Backend::Vault { path, key } => {
                let json = zeroize::Zeroizing::new(self.file_json(true)?);
                write_atomic(path, &vault::seal(key, &json))
            }
        }
    }

    /// The file contents; passwords only when they go into the vault.
    fn file_json(&self, with_passwords: bool) -> Result<Vec<u8>, String> {
        let mut file = FileV2 {
            version: FILE_VERSION,
            groups: self.groups.clone(),
            connections: self.connections.clone(),
        };
        if !with_passwords {
            for c in &mut file.connections {
                c.password = None;
                c.gateway_password = None;
            }
            for g in &mut file.groups {
                g.password = None;
                g.gateway_password = None;
            }
        }
        let out = if with_passwords {
            serde_json::to_vec(&file)
        } else {
            serde_json::to_vec_pretty(&file)
        };
        wipe(&mut file.connections);
        wipe_groups(&mut file.groups);
        out.map_err(|e| e.to_string())
    }

    /// Creates groups that connections name but that are missing.
    pub fn adopt_groups(&mut self) {
        let paths: Vec<String> = self
            .connections
            .iter()
            .filter(|c| !c.group.is_empty())
            .map(|c| c.group.clone())
            .collect();
        for path in paths {
            self.ensure_group(&path);
        }
    }

    /// Connections in a group or any of its sub-groups.
    pub fn members<'a>(&'a self, path: &'a str) -> impl Iterator<Item = &'a Connection> + 'a {
        self.connections.iter().filter(move |c| {
            c.group == path
                || c.group
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    pub fn group_index(&self, path: &str) -> Option<usize> {
        self.groups.iter().position(|g| g.path == path)
    }

    /// A group's colour: its own choice, else the nearest parent's, else
    /// one picked from its top-level name.
    pub fn group_color(&self, path: &str) -> usize {
        let n = crate::theme::GROUP_COLORS.len();
        let mut p = path;
        while !p.is_empty() {
            if let Some(c) = self
                .groups
                .iter()
                .find(|g| g.path == p)
                .and_then(|g| g.color)
            {
                return c as usize % n;
            }
            p = parent_of(p);
        }
        crate::theme::color_for_name(path.split('/').next().unwrap_or(path))
    }

    /// A connection's colour: its group's, or one picked from its name.
    pub fn connection_color(&self, c: &Connection) -> usize {
        if c.group.is_empty() {
            crate::theme::color_for_name(&c.name)
        } else {
            self.group_color(&c.group)
        }
    }

    /// Creates the group and any missing parents.
    pub fn ensure_group(&mut self, path: &str) {
        let mut prefix = String::new();
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if self.group_index(&prefix).is_none() {
                self.groups.push(Group {
                    path: prefix.clone(),
                    ..Default::default()
                });
            }
        }
        self.groups.sort_by_key(|g| g.path.to_lowercase());
    }

    /// Renames a group path, moving its sub-groups and connections along.
    pub fn rename_group(&mut self, old: &str, new: &str) {
        if old == new || old.is_empty() {
            return;
        }
        let moved = |p: &str| -> Option<String> {
            if p == old {
                Some(new.to_string())
            } else {
                p.strip_prefix(old)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .map(|rest| format!("{new}/{rest}"))
            }
        };
        for g in &mut self.groups {
            if let Some(p) = moved(&g.path) {
                g.path = p;
            }
        }
        for c in &mut self.connections {
            if let Some(p) = moved(&c.group) {
                c.group = p;
            }
        }
        self.ensure_group(new);
    }

    /// Removes a group; its connections and sub-groups move up to its parent.
    pub fn delete_group(&mut self, path: &str) {
        let parent = parent_of(path).to_string();
        self.groups.retain(|g| g.path != path);
        let up = |p: &str| -> Option<String> {
            let rest = p.strip_prefix(path)?.strip_prefix('/')?;
            Some(if parent.is_empty() {
                rest.to_string()
            } else {
                format!("{parent}/{rest}")
            })
        };
        for g in &mut self.groups {
            if let Some(p) = up(&g.path) {
                g.path = p;
            }
        }
        for c in &mut self.connections {
            if c.group == path {
                c.group = parent.clone();
            } else if let Some(p) = up(&c.group) {
                c.group = p;
            }
        }
        self.groups.sort_by_key(|g| g.path.to_lowercase());
    }

    /// The group that provides a section for something at `path` (a group
    /// path): the nearest group up the tree that does not inherit it.
    fn provider(&self, mut path: &str, pick: fn(&Inherit) -> bool) -> Option<&Group> {
        while !path.is_empty() {
            if let Some(g) = self.groups.iter().find(|g| g.path == path)
                && !pick(&g.inherit)
            {
                return Some(g);
            }
            path = parent_of(path);
        }
        None
    }

    /// The group a connection's (or group's) section comes from, if inherited.
    pub fn source_of(
        &self,
        group_path: &str,
        inherit: &Inherit,
        pick: fn(&Inherit) -> bool,
    ) -> Option<&Group> {
        if pick(inherit) {
            self.provider(group_path, pick)
        } else {
            None
        }
    }

    /// A connection with every inherited section filled in from its groups.
    pub fn resolve(&self, c: &Connection) -> Connection {
        let mut out = c.clone();
        if let Some(g) = self.source_of(&c.group, &c.inherit, |i| i.credentials) {
            out.user = g.user.clone();
            out.password = g.password.clone();
            out.gateway = g.gateway.clone();
            out.gateway_rpc = g.gateway_rpc;
            out.gateway_user = g.gateway_user.clone();
            out.gateway_password = g.gateway_password.clone();
            out.jump = g.jump.clone();
            out.ssh_key = g.ssh_key.clone();
            out.kerberos = g.kerberos;
        }
        if let Some(g) = self.source_of(&c.group, &c.inherit, |i| i.display) {
            out.width = g.width;
            out.height = g.height;
            out.options.scale = g.options.scale;
            out.options.display_mode = g.options.display_mode;
            out.options.quality = g.options.quality;
            out.options.win_keys = g.options.win_keys;
            out.options.keyboard = g.options.keyboard;
            out.options.server_layout = g.options.server_layout;
            out.options.monitors = g.options.monitors.clone();
        }
        if let Some(g) = self.source_of(&c.group, &c.inherit, |i| i.sharing) {
            let own = out.options.clone();
            out.options = g.options.clone();
            out.options.scale = own.scale;
            out.options.display_mode = own.display_mode;
            out.options.quality = own.quality;
            out.options.win_keys = own.win_keys;
            out.options.keyboard = own.keyboard;
            out.options.server_layout = own.server_layout;
            out.options.monitors = own.monitors;
            // "Always for this host" stays the connection's own.
            out.options.helper.links_unasked |= own.helper.links_unasked;
        }
        out
    }
}

fn wipe_groups(groups: &mut Vec<Group>) {
    for g in groups.iter_mut() {
        if let Some(p) = g.password.as_mut() {
            p.zeroize();
        }
        if let Some(p) = g.gateway_password.as_mut() {
            p.zeroize();
        }
    }
    groups.clear();
}

impl Drop for Store {
    fn drop(&mut self) {
        wipe(&mut self.connections);
        wipe_groups(&mut self.groups);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{KdfParams, derive};

    #[test]
    fn connections_saved_before_session_options_still_load() {
        let old =
            r#"[{"name":"pc","host":"10.0.0.1","port":3389,"user":"u","width":0,"height":0}]"#;
        let list: Vec<Connection> = serde_json::from_str(old).unwrap();
        assert_eq!(list[0].options, SessionOptions::default());
        assert_eq!(list[0].password, None);
        assert_eq!(list[0].opens, Opens::Desktop);
        assert!(list[0].apps.is_empty());
    }

    #[test]
    fn apps_round_trip_and_desktop_files_stay_unchanged() {
        let c = Connection {
            name: "office".into(),
            opens: Opens::Apps,
            apps: vec![
                AppEntry {
                    name: "Excel".into(),
                    program: "||Excel".into(),
                    ..Default::default()
                },
                AppEntry {
                    name: "Report".into(),
                    program: r"C:\Tools\report.exe".into(),
                    args: "/q %USERNAME%".into(),
                    working_dir: r"C:\Tools".into(),
                },
            ],
            ..Default::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""opens":"apps""#), "{json}");
        let back: Connection = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
        // Through the store file, and through inheritance: apps are the
        // connection's own, whatever the group says.
        let mut s = store_with(vec![], vec![c.clone()]);
        s.ensure_group("Work");
        s.connections[0].group = "Work".into();
        s.connections[0].inherit = Inherit::ALL;
        let (_, c2) = parse(&s.file_json(false).unwrap()).unwrap();
        assert_eq!(c2[0].apps, c.apps);
        let r = s.resolve(&s.connections[0]);
        assert_eq!((r.opens, r.apps.len()), (Opens::Apps, 2));
        // A desktop connection writes neither field.
        let plain = serde_json::to_string(&Connection::default()).unwrap();
        assert!(
            !plain.contains("opens") && !plain.contains("apps"),
            "{plain}"
        );
    }

    /// RDP-73: legacy RDP security is off unless the connection says so,
    /// stays the connection's own when everything else is inherited, and
    /// older files without the field read as off.
    #[test]
    fn legacy_security_is_per_connection_and_off_by_default() {
        let c = Connection::default();
        assert!(!c.legacy_security);
        assert!(!serde_json::to_string(&c).unwrap().contains("legacy"));
        let on = Connection {
            legacy_security: true,
            group: "Work".into(),
            inherit: Inherit::ALL,
            ..Default::default()
        };
        let json = serde_json::to_string(&on).unwrap();
        assert!(json.contains(r#""legacy_security":true"#), "{json}");
        let mut s = store_with(vec![], vec![on.clone()]);
        s.ensure_group("Work");
        assert!(s.resolve(&s.connections[0]).legacy_security);
        let off = Connection {
            legacy_security: false,
            ..on
        };
        assert!(!s.resolve(&off).legacy_security);
    }

    #[test]
    fn gateway_rpc_round_trips_and_comes_with_the_sign_in() {
        // Off is not written, so older files and older Remora versions agree.
        let plain = serde_json::to_string(&Connection::default()).unwrap();
        assert!(!plain.contains("gateway_rpc"), "{plain}");
        let c = Connection {
            name: "old gateway".into(),
            gateway: "rdg.example".into(),
            gateway_rpc: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""gateway_rpc":true"#), "{json}");
        assert_eq!(serde_json::from_str::<Connection>(&json).unwrap(), c);
        // A member inheriting the sign-in takes the group's gateway and
        // its transport.
        let work = Group {
            path: "Work".into(),
            gateway: "rdg.corp".into(),
            gateway_rpc: true,
            ..Default::default()
        };
        let member = Connection {
            group: "Work".into(),
            gateway: "own".into(),
            inherit: Inherit::ALL,
            ..Default::default()
        };
        let s = store_with(vec![work], vec![member.clone()]);
        let r = s.resolve(&member);
        assert_eq!((r.gateway.as_str(), r.gateway_rpc), ("rdg.corp", true));
    }

    #[test]
    fn default_app_names() {
        assert_eq!(default_app_name("||excel"), "Excel");
        assert_eq!(default_app_name(r#""C:\Windows\notepad.exe""#), "Notepad");
        assert_eq!(default_app_name("/opt/app/tool"), "Tool");
        assert_eq!(default_app_name(".hidden"), ".hidden");
        assert_eq!(default_app_name("  "), "");
    }

    #[test]
    fn session_options_round_trip() {
        let c = Connection {
            name: "pc".into(),
            options: SessionOptions {
                scale: Some(150),
                clipboard: true,
                drives: vec!["C:/Share".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let back: Connection = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("remora-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn plain_file_never_contains_a_password() {
        let dir = temp_dir("plain");
        let plain = dir.join("connections.json");
        let s = Store {
            connections: vec![Connection {
                name: "pc".into(),
                password: Some("hunter2".into()),
                ..Default::default()
            }],
            groups: Vec::new(),
            backend: Backend::Plain(plain.clone()),
        };
        s.save().unwrap();
        let text = std::fs::read_to_string(&plain).unwrap();
        assert!(
            !text.contains("hunter2") && !text.contains("password"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_vault_migrates_then_lock_and_unlock() {
        let dir = temp_dir("vault");
        let plain = dir.join("connections.json");
        std::fs::write(
            &plain,
            br#"[{"name":"pc","host":"h","port":3389,"user":"u","width":0,"height":0}]"#,
        )
        .unwrap();
        let key = derive(
            "master",
            KdfParams {
                m_kib: 64,
                t: 1,
                p: 1,
                salt: [3; 16],
            },
        )
        .unwrap();
        let mut s = Store {
            connections: Vec::new(),
            groups: Vec::new(),
            backend: Backend::Plain(plain.clone()),
        };
        s.connections = serde_json::from_slice(&std::fs::read(&plain).unwrap()).unwrap();
        s.create_vault(key.clone()).unwrap();
        assert!(!plain.exists(), "plain file removed after a verified vault");
        let vault_path = dir.join("vault.bin");
        assert!(vault_path.exists());

        s.connections[0].password = Some("hunter2".into());
        s.save().unwrap();
        let raw = std::fs::read(&vault_path).unwrap();
        assert!(
            !raw.windows(7).any(|w| w == b"hunter2"),
            "password visible in the vault file"
        );

        s.lock();
        assert!(s.is_locked() && s.connections.is_empty());
        let wrong = derive("nope", key.params).unwrap();
        assert!(s.unlock(wrong).is_err() && s.is_locked());
        s.unlock(key).unwrap();
        assert_eq!(s.connections[0].password.as_deref(), Some("hunter2"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn store_with(groups: Vec<Group>, connections: Vec<Connection>) -> Store {
        let mut s = Store::memory(connections);
        s.groups = groups;
        s
    }

    #[test]
    fn inheritance_takes_the_nearest_group_that_defines_a_section() {
        let work = Group {
            path: "Work".into(),
            user: r"CORP\alex".into(),
            width: 1920,
            height: 1080,
            options: SessionOptions {
                clipboard: true,
                ..Default::default()
            },
            ..Default::default()
        };
        // Servers inherits credentials from Work but sets its own display.
        let servers = Group {
            path: "Work/Servers".into(),
            user: "ignored".into(),
            width: 1280,
            height: 800,
            inherit: Inherit {
                credentials: true,
                display: false,
                sharing: true,
            },
            ..Default::default()
        };
        let c = Connection {
            name: "db".into(),
            user: "own".into(),
            group: "Work/Servers".into(),
            inherit: Inherit {
                credentials: true,
                display: true,
                sharing: true,
            },
            ..Default::default()
        };
        let s = store_with(vec![work, servers], vec![c.clone()]);
        let r = s.resolve(&c);
        assert_eq!(
            r.user, r"CORP\alex",
            "credentials from Work (Servers inherits them)"
        );
        assert_eq!((r.width, r.height), (1280, 800), "display from Servers");
        assert!(r.options.clipboard, "sharing from Work");
        let own = Connection {
            inherit: Inherit::default(),
            ..c
        };
        assert_eq!(s.resolve(&own).user, "own", "no inheritance: own values");
    }

    #[test]
    fn version_1_files_load_and_version_2_round_trips() {
        let v1 = br#"[{"name":"pc","host":"h","port":3389,"user":"u","width":0,"height":0}]"#;
        let (g, c) = parse(v1).unwrap();
        assert!(g.is_empty() && c.len() == 1 && c[0].group.is_empty());
        let mut s = store_with(vec![], c);
        s.ensure_group("Work/Servers");
        s.connections[0].group = "Work/Servers".into();
        let json = s.file_json(false).unwrap();
        let (g2, c2) = parse(&json).unwrap();
        assert_eq!(
            g2.iter().map(|g| g.path.as_str()).collect::<Vec<_>>(),
            ["Work", "Work/Servers"]
        );
        assert_eq!(c2[0].group, "Work/Servers");
    }

    /// RDP-53: version 2 files wrote "full screen" as the default for every
    /// connection; they move to "remote" once. A version 3 file keeps it.
    #[test]
    fn older_files_move_windows_keys_to_the_new_default_once() {
        let v2 = br#"{"version":2,"groups":[{"path":"Work","options":{"win_keys":"full_screen"}}],
            "connections":[
              {"name":"a","host":"h","port":3389,"user":"u","width":0,"height":0,"options":{"win_keys":"full_screen"}},
              {"name":"b","host":"h","port":3389,"user":"u","width":0,"height":0,"options":{"win_keys":"local"}}]}"#;
        let (g, c) = parse(v2).unwrap();
        assert_eq!(g[0].options.win_keys, WinKeys::Remote);
        assert_eq!(
            c[0].options.win_keys,
            WinKeys::Remote,
            "the old default moves"
        );
        assert_eq!(c[1].options.win_keys, WinKeys::Local, "a real choice stays");
        // Chosen again and saved in today's format, full screen stays.
        let mut s = store_with(vec![], c);
        s.connections[0].options.win_keys = WinKeys::FullScreen;
        let (_, back) = parse(&s.file_json(false).unwrap()).unwrap();
        assert_eq!(back[0].options.win_keys, WinKeys::FullScreen);
        assert_eq!(WinKeys::default(), WinKeys::Remote);
    }

    #[test]
    fn older_files_move_to_remote_keys_once() {
        let v4 = br#"{"version":4,"groups":[{"path":"Work","options":{"keyboard":"auto"}}],
            "connections":[
              {"name":"a","host":"h","port":3389,"user":"u","width":0,"height":0,"options":{"keyboard":"auto"}},
              {"name":"b","host":"h","port":3389,"user":"u","width":0,"height":0,"options":{"keyboard":"translate"}}]}"#;
        let (g, c) = parse(v4).unwrap();
        assert_eq!(g[0].options.keyboard, KeyboardMode::Remote);
        assert_eq!(c[0].options.keyboard, KeyboardMode::Remote);
        assert_eq!(
            c[1].options.keyboard,
            KeyboardMode::Translate,
            "a choice stays"
        );
        // Automatic chosen again and saved in today's format stays.
        let mut s = store_with(vec![], c);
        s.connections[0].options.keyboard = KeyboardMode::Auto;
        let (_, back) = parse(&s.file_json(false).unwrap()).unwrap();
        assert_eq!(back[0].options.keyboard, KeyboardMode::Auto);
        assert_eq!(KeyboardMode::default(), KeyboardMode::Remote);
    }

    #[test]
    fn older_files_move_to_gfx_once() {
        let v3 = br#"{"version":3,"groups":[{"path":"Work","options":{"quality":{"gfx":false}}}],
            "connections":[
              {"name":"a","host":"h","port":3389,"user":"u","width":0,"height":0,"options":{"quality":{"gfx":false}}}]}"#;
        let (g, c) = parse(v3).unwrap();
        assert!(g[0].options.quality.gfx && c[0].options.quality.gfx);
        // Bitmaps chosen again and saved in today's format stays.
        let mut s = store_with(vec![], c);
        s.connections[0].options.quality.gfx = false;
        let (_, back) = parse(&s.file_json(false).unwrap()).unwrap();
        assert!(!back[0].options.quality.gfx);
        assert!(Quality::default().gfx, "new connections use GFX");
    }

    #[test]
    fn rename_and_delete_move_members() {
        let mut s = store_with(
            vec![],
            vec![Connection {
                group: "A/B".into(),
                ..Default::default()
            }],
        );
        s.ensure_group("A/B/C");
        s.rename_group("A/B", "A/X");
        assert_eq!(s.connections[0].group, "A/X");
        assert!(s.group_index("A/X/C").is_some() && s.group_index("A/B").is_none());
        s.delete_group("A/X");
        assert_eq!(s.connections[0].group, "A", "members move up to the parent");
        assert!(s.group_index("A/C").is_some(), "sub-groups move up too");
        assert_eq!(normalize_path(" Work / /Servers/ "), "Work/Servers");
    }

    #[test]
    fn group_colours_are_chosen_inherited_or_picked_from_the_name() {
        let s = store_with(
            vec![
                Group {
                    path: "Work".into(),
                    color: Some(5),
                    ..Default::default()
                },
                Group {
                    path: "Work/Lab".into(),
                    ..Default::default()
                },
                Group {
                    path: "Home".into(),
                    ..Default::default()
                },
            ],
            vec![Connection {
                name: "Box".into(),
                group: "Work/Lab".into(),
                ..Default::default()
            }],
        );
        assert_eq!(s.group_color("Work"), 5);
        assert_eq!(
            s.group_color("Work/Lab"),
            5,
            "a sub-group takes its parent's"
        );
        assert_eq!(s.connection_color(&s.connections[0]), 5);
        assert_eq!(s.group_color("Home"), crate::theme::color_for_name("Home"));
        // Saved only when chosen; old files without it still load.
        let json = String::from_utf8(s.file_json(false).unwrap()).unwrap();
        assert_eq!(json.matches("\"color\"").count(), 1);
    }

    #[test]
    fn plain_file_never_contains_a_group_password() {
        let s = store_with(
            vec![Group {
                path: "W".into(),
                password: Some("hunter2".into()),
                ..Default::default()
            }],
            vec![],
        );
        let json = String::from_utf8(s.file_json(false).unwrap()).unwrap();
        assert!(!json.contains("hunter2"));
    }

    #[test]
    fn quality_is_inherited_with_display_not_with_sharing() {
        let modem = SessionOptions {
            clipboard: true,
            quality: Quality::preset(1, 16),
            ..Default::default()
        };
        let g = Group {
            path: "W".into(),
            options: modem,
            ..Default::default()
        };
        let sharing_only = Connection {
            group: "W".into(),
            inherit: Inherit {
                sharing: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let s = store_with(vec![g], vec![]);
        let r = s.resolve(&sharing_only);
        assert!(r.options.clipboard);
        assert_eq!(r.options.quality, Quality::default(), "own quality kept");
        let display = Connection {
            inherit: Inherit {
                display: true,
                ..Default::default()
            },
            ..sharing_only
        };
        let r = s.resolve(&display);
        assert_eq!(r.options.quality.connection, 1);
        assert_eq!(r.options.quality.color_depth, 16);
        assert!(!r.options.quality.wallpaper);
        let mut cfg = rdp::Config::new("h", "u", "p");
        r.options.quality.apply(&mut cfg);
        assert_eq!(cfg.color_depth, 16);
        assert_eq!(cfg.experience.performance_flags() & 1, 1, "wallpaper off");
    }

    #[test]
    fn keyboard_mode_is_inherited_with_display_and_defaults_to_remote() {
        // Saved without the setting: today's default, Remote (RDP-68).
        let o: SessionOptions = serde_json::from_str(r#"{"win_keys":"remote"}"#).unwrap();
        assert_eq!(o.keyboard, KeyboardMode::Remote);
        let o: SessionOptions = serde_json::from_str(r#"{"keyboard":"translate"}"#).unwrap();
        assert_eq!(o.keyboard, KeyboardMode::Translate);
        assert!(
            serde_json::to_string(&o)
                .unwrap()
                .contains(r#""keyboard":"translate""#)
        );

        let g = Group {
            path: "W".into(),
            options: SessionOptions {
                keyboard: KeyboardMode::Remote,
                ..Default::default()
            },
            ..Default::default()
        };
        let own = SessionOptions {
            keyboard: KeyboardMode::Translate,
            ..Default::default()
        };
        let conn = |inherit| Connection {
            group: "W".into(),
            inherit,
            options: own.clone(),
            ..Default::default()
        };
        let s = store_with(vec![g], vec![]);
        let display = conn(Inherit {
            display: true,
            ..Default::default()
        });
        assert_eq!(s.resolve(&display).options.keyboard, KeyboardMode::Remote);
        let sharing = conn(Inherit {
            sharing: true,
            ..Default::default()
        });
        assert_eq!(
            s.resolve(&sharing).options.keyboard,
            KeyboardMode::Translate,
            "sharing keeps the connection's own"
        );
    }

    #[test]
    fn helper_options_round_trip_default_off_and_inherit_with_sharing() {
        // Saved before the helper existed: everything off, nothing written.
        let o: SessionOptions = serde_json::from_str(r#"{"clipboard":true}"#).unwrap();
        assert_eq!(o.helper, HelperOptions::default());
        assert!(!serde_json::to_string(&o).unwrap().contains("helper"));
        let on = HelperOptions {
            open_links: true,
            links_unasked: false,
            receive_files: true,
            send_files: false,
            download_dir: Some(r"D:\In".into()),
            fingerprint: None,
        };
        let o = SessionOptions {
            helper: on.clone(),
            ..Default::default()
        };
        let back: SessionOptions =
            serde_json::from_str(&serde_json::to_string(&o).unwrap()).unwrap();
        assert_eq!(back.helper, on);

        // Inherited with Sharing, not with Display; "Always for this host"
        // set on the connection survives the group's switches.
        let g = Group {
            path: "W".into(),
            options: SessionOptions {
                helper: on.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        let own = SessionOptions {
            helper: HelperOptions {
                open_links: false,
                links_unasked: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let conn = |inherit| Connection {
            group: "W".into(),
            inherit,
            options: own.clone(),
            ..Default::default()
        };
        let s = store_with(vec![g], vec![]);
        let sharing = s.resolve(&conn(Inherit {
            sharing: true,
            ..Default::default()
        }));
        assert!(sharing.options.helper.open_links && sharing.options.helper.receive_files);
        assert!(sharing.options.helper.links_unasked, "own trust kept");
        assert_eq!(
            sharing.options.helper.download_dir.as_deref(),
            Some(r"D:\In")
        );
        let display = s.resolve(&conn(Inherit {
            display: true,
            ..Default::default()
        }));
        assert_eq!(display.options.helper, own.helper, "display keeps its own");
    }

    #[test]
    fn serial_ports_default_off_round_trip_and_inherit_with_sharing() {
        // Saved before ports existed: none shared, nothing written.
        let o: SessionOptions = serde_json::from_str(r#"{"clipboard":true}"#).unwrap();
        assert!(o.ports.is_empty());
        assert!(!serde_json::to_string(&o).unwrap().contains("ports"));
        let o = SessionOptions {
            ports: vec!["COM3".into(), "LPT1".into()],
            ..Default::default()
        };
        let json = serde_json::to_string(&o).unwrap();
        assert!(json.contains(r#""ports":["COM3","LPT1"]"#), "{json}");
        let back: SessionOptions = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ports, o.ports);
        // A group's ports come with Sharing, not with Display.
        let g = Group {
            path: "Lab".into(),
            options: o.clone(),
            ..Default::default()
        };
        let s = store_with(vec![g], vec![]);
        let conn = |inherit| Connection {
            group: "Lab".into(),
            inherit,
            ..Default::default()
        };
        let sharing = s.resolve(&conn(Inherit {
            sharing: true,
            ..Default::default()
        }));
        assert_eq!(sharing.options.ports, o.ports);
        let display = s.resolve(&conn(Inherit {
            display: true,
            ..Default::default()
        }));
        assert!(display.options.ports.is_empty());
    }

    #[test]
    fn camera_is_off_by_default_round_trips_and_inherits_with_sharing() {
        // Saved before cameras existed: off, and nothing written for it.
        let o: SessionOptions = serde_json::from_str(r#"{"microphone":true}"#).unwrap();
        assert!(!o.camera && o.cam.is_none());
        let json = serde_json::to_string(&o).unwrap();
        assert!(
            !json.contains("camera") && !json.contains("cam\""),
            "{json}"
        );
        let on = SessionOptions {
            camera: true,
            cam: Some("USB Webcam".into()),
            ..Default::default()
        };
        let back: SessionOptions =
            serde_json::from_str(&serde_json::to_string(&on).unwrap()).unwrap();
        assert_eq!(back, on);
        // A member inherits the group's camera choice with Sharing only.
        let g = Group {
            path: "W".into(),
            options: on.clone(),
            ..Default::default()
        };
        let conn = |inherit| Connection {
            group: "W".into(),
            inherit,
            ..Default::default()
        };
        let s = store_with(vec![g], vec![]);
        let shared = s.resolve(&conn(Inherit {
            sharing: true,
            ..Default::default()
        }));
        assert!(shared.options.camera);
        assert_eq!(shared.options.cam.as_deref(), Some("USB Webcam"));
        let own = s.resolve(&conn(Inherit {
            display: true,
            ..Default::default()
        }));
        assert!(!own.options.camera);
    }

    #[test]
    fn touch_is_on_unless_saved_off() {
        assert!(Quality::default().touch);
        assert!(Quality::preset(1, 16).touch);
        // Saved before the setting existed.
        let o: SessionOptions =
            serde_json::from_str(r#"{"quality":{"connection":1,"color_depth":16}}"#).unwrap();
        assert!(o.quality.touch);
        let off = Quality {
            touch: false,
            ..Quality::default()
        };
        let back: Quality = serde_json::from_str(&serde_json::to_string(&off).unwrap()).unwrap();
        assert!(!back.touch);
    }

    #[test]
    fn video_redirection_is_off_unless_chosen_and_needs_gfx() {
        assert!(!Quality::default().video);
        // Saved before the setting existed.
        let o: SessionOptions =
            serde_json::from_str(r#"{"quality":{"connection":6,"gfx":true}}"#).unwrap();
        assert!(!o.quality.video);
        let mut cfg = rdp::Config::new("h", "u", "p");
        let on = Quality {
            video: true,
            ..Quality::default()
        };
        on.apply(&mut cfg);
        assert!(cfg.video);
        let back: Quality = serde_json::from_str(&serde_json::to_string(&on).unwrap()).unwrap();
        assert!(back.video);
        // Without the graphics pipeline there is no video redirection.
        Quality { gfx: false, ..on }.apply(&mut cfg);
        assert!(!cfg.video);
    }

    #[test]
    fn udp_is_off_unless_switched_on() {
        assert!(!Quality::default().udp);
        // Saved before the setting existed.
        let o: SessionOptions =
            serde_json::from_str(r#"{"quality":{"connection":1,"color_depth":16}}"#).unwrap();
        assert!(!o.quality.udp);
        let mut cfg = rdp::Config::new("h", "u", "p");
        o.quality.apply(&mut cfg);
        assert!(!cfg.multitransport);
        let on = Quality {
            udp: true,
            ..Quality::default()
        };
        let back: Quality = serde_json::from_str(&serde_json::to_string(&on).unwrap()).unwrap();
        assert!(back.udp);
        back.apply(&mut cfg);
        assert!(cfg.multitransport);
    }

    #[test]
    fn saved_options_without_quality_load_as_lan() {
        let o: SessionOptions = serde_json::from_str(r#"{"clipboard":true}"#).unwrap();
        assert_eq!(o.quality, Quality::default());
        assert!(o.quality.wallpaper && o.quality.color_depth == 32);
    }

    #[test]
    fn backup_round_trip_and_merge_skips_duplicates() {
        let key = derive(
            "pw",
            KdfParams {
                m_kib: 64,
                t: 1,
                p: 1,
                salt: [9; 16],
            },
        )
        .unwrap();
        let conn = Connection {
            name: "pc".into(),
            host: "h".into(),
            group: "Work".into(),
            password: Some("hunter2".into()),
            ..Default::default()
        };
        let mut s = Store::memory(vec![conn.clone()]);
        s.ensure_group("Work");
        s.backend = Backend::Vault {
            path: PathBuf::new(),
            key: key.clone(),
        };
        let backup = s.export_backup().unwrap();
        assert!(
            !backup.windows(7).any(|w| w == b"hunter2"),
            "backup is encrypted"
        );
        let (g, c) = read_backup(&backup, &key).unwrap();
        assert_eq!(c, vec![conn.clone()]);
        let mut other = Store::memory(vec![conn]);
        assert_eq!(
            other.merge(g.clone(), c.clone()),
            0,
            "same connection skipped"
        );
        let fresh = Connection {
            name: "new".into(),
            ..c[0].clone()
        };
        assert_eq!(other.merge(g, vec![fresh]), 1);
        assert!(other.group_index("Work").is_some());
        let wrong = derive("nope", key.params).unwrap();
        assert!(read_backup(&backup, &wrong).is_err());
        s.backend = Backend::Memory;
    }

    #[test]
    fn ssh_fields_round_trip_and_rdp_files_stay_unchanged() {
        let old =
            r#"[{"name":"pc","host":"10.0.0.1","port":3389,"user":"u","width":0,"height":0}]"#;
        let list: Vec<Connection> = serde_json::from_str(old).unwrap();
        assert_eq!(list[0].protocol, Protocol::Rdp);
        assert_eq!((list[0].jump.as_str(), list[0].ssh_key.as_str()), ("", ""));
        let json = serde_json::to_string(&list[0]).unwrap();
        assert!(
            !json.contains("protocol") && !json.contains("jump") && !json.contains("ssh_key"),
            "{json}"
        );
        let ssh = Connection {
            name: "web".into(),
            host: "web1".into(),
            port: 22,
            protocol: Protocol::Ssh,
            ssh_key: r"C:\keys\id".into(),
            ..Connection::default()
        };
        let json = serde_json::to_string(&ssh).unwrap();
        assert!(json.contains(r#""protocol":"ssh""#), "{json}");
        assert_eq!(serde_json::from_str::<Connection>(&json).unwrap(), ssh);
        assert_eq!(
            (Protocol::Rdp.default_port(), Protocol::Ssh.default_port()),
            (3389, 22)
        );
    }

    #[test]
    fn the_jump_host_is_part_of_the_inherited_sign_in() {
        let mut s = Store::memory(vec![Connection {
            name: "pc".into(),
            host: "pc".into(),
            group: "Lab".into(),
            jump: "me@own".into(),
            inherit: Inherit::ALL,
            ..Connection::default()
        }]);
        s.groups.push(Group {
            path: "Lab".into(),
            jump: "ops@bastion".into(),
            ssh_key: "k".into(),
            ..Group::default()
        });
        let r = s.resolve(&s.connections[0].clone());
        assert_eq!((r.jump.as_str(), r.ssh_key.as_str()), ("ops@bastion", "k"));
    }

    #[test]
    fn an_rdp_and_an_ssh_entry_of_one_host_both_import() {
        let mut s = Store::memory(Vec::new());
        let rdp = Connection {
            name: "web1".into(),
            host: "web1".into(),
            ..Connection::default()
        };
        let ssh = Connection {
            protocol: Protocol::Ssh,
            port: 22,
            ..rdp.clone()
        };
        assert_eq!(s.merge(Vec::new(), vec![rdp.clone(), ssh.clone()]), 2);
        assert_eq!(
            s.merge(Vec::new(), vec![rdp, ssh]),
            0,
            "duplicates still skip"
        );
    }

    #[test]
    fn debug_redacts_connection_and_group_passwords() {
        let conn = Connection {
            name: "prod".into(),
            host: "rdp.example".into(),
            user: "alice".into(),
            password: Some("hunter2-secret-pw".into()),
            ..Connection::default()
        };
        let conn_dbg = format!("{conn:?}");
        assert!(!conn_dbg.contains("hunter2-secret-pw"), "{conn_dbg}");
        assert!(conn_dbg.contains("<redacted>"), "{conn_dbg}");

        let group = Group {
            path: "Work/Prod".into(),
            user: "alice".into(),
            password: Some("group-secret-pw".into()),
            ..Group::default()
        };
        let group_dbg = format!("{group:?}");
        assert!(!group_dbg.contains("group-secret-pw"), "{group_dbg}");
        assert!(group_dbg.contains("<redacted>"), "{group_dbg}");

        let conn_none = Connection::default();
        let conn_none_dbg = format!("{conn_none:?}");
        assert!(!conn_none_dbg.contains("<redacted>"), "{conn_none_dbg}");
        assert!(conn_none_dbg.contains("password: None"), "{conn_none_dbg}");

        let group_none = Group::default();
        let group_none_dbg = format!("{group_none:?}");
        assert!(!group_none_dbg.contains("<redacted>"), "{group_none_dbg}");
        assert!(
            group_none_dbg.contains("password: None"),
            "{group_none_dbg}"
        );
    }

    #[test]
    fn display_mode_round_trips_migrates_fit_to_window_and_inherits_with_display() {
        // Legacy files without display_mode migrate fit_to_window -> Resize / Actual
        let legacy_fit: SessionOptions = serde_json::from_str(r#"{"fit_to_window":true}"#).unwrap();
        assert_eq!(legacy_fit.display_mode, DisplayMode::Resize);

        let legacy_no_fit: SessionOptions =
            serde_json::from_str(r#"{"fit_to_window":false}"#).unwrap();
        assert_eq!(legacy_no_fit.display_mode, DisplayMode::Actual);

        // Missing both defaults to Resize
        let missing: SessionOptions = serde_json::from_str(r#"{"clipboard":true}"#).unwrap();
        assert_eq!(missing.display_mode, DisplayMode::Resize);

        // Explicit display_mode wins over fit_to_window
        let explicit: SessionOptions =
            serde_json::from_str(r#"{"fit_to_window":false,"display_mode":"smart_size"}"#).unwrap();
        assert_eq!(explicit.display_mode, DisplayMode::SmartSize);

        // Round-trip all three modes
        for mode in DisplayMode::ALL {
            let opts = SessionOptions {
                display_mode: mode,
                ..Default::default()
            };
            let json = serde_json::to_string(&opts).unwrap();
            let back: SessionOptions = serde_json::from_str(&json).unwrap();
            assert_eq!(back.display_mode, mode);
        }

        // Inherits with Display, not with Sharing
        let g = Group {
            path: "Work".into(),
            options: SessionOptions {
                display_mode: DisplayMode::SmartSize,
                ..Default::default()
            },
            ..Default::default()
        };
        let own = SessionOptions {
            display_mode: DisplayMode::Actual,
            ..Default::default()
        };
        let s = store_with(vec![g], vec![]);
        let display_conn = Connection {
            group: "Work".into(),
            inherit: Inherit {
                display: true,
                ..Default::default()
            },
            options: own.clone(),
            ..Default::default()
        };
        assert_eq!(
            s.resolve(&display_conn).options.display_mode,
            DisplayMode::SmartSize
        );
        let sharing_conn = Connection {
            group: "Work".into(),
            inherit: Inherit {
                sharing: true,
                ..Default::default()
            },
            options: own,
            ..Default::default()
        };
        assert_eq!(
            s.resolve(&sharing_conn).options.display_mode,
            DisplayMode::Actual
        );
    }

    #[test]
    fn enterprise_fields_and_gateway_passwords_vault_plain_and_legacy_json() {
        // Legacy JSON without enterprise/gateway credential fields loads with defaults.
        let legacy_conn: Connection = serde_json::from_str(
            r#"{"name":"legacy","host":"10.0.0.5","port":3389,"user":"u","width":0,"height":0}"#,
        )
        .unwrap();
        assert_eq!(legacy_conn.gateway_user, "");
        assert_eq!(legacy_conn.gateway_password, None);
        assert!(!legacy_conn.admin_console);
        assert_eq!(legacy_conn.alternate_shell, "");
        assert_eq!(legacy_conn.working_dir, "");

        let legacy_group: Group = serde_json::from_str(r#"{"path":"Corp"}"#).unwrap();
        assert_eq!(legacy_group.gateway_user, "");
        assert_eq!(legacy_group.gateway_password, None);

        // Default structs omit the new fields from serialized JSON.
        let plain_conn = serde_json::to_string(&Connection::default()).unwrap();
        for key in [
            "gateway_user",
            "gateway_password",
            "admin_console",
            "alternate_shell",
            "working_dir",
        ] {
            assert!(!plain_conn.contains(key), "{plain_conn}");
        }
        let plain_group = serde_json::to_string(&Group::default()).unwrap();
        assert!(
            !plain_group.contains("gateway_user") && !plain_group.contains("gateway_password"),
            "{plain_group}"
        );

        // Plain connections.json strips both password and gateway_password on connections & groups.
        let dir = temp_dir("gw-vault");
        let plain = dir.join("connections.json");
        let mut s = Store {
            connections: vec![Connection {
                name: "prod".into(),
                host: "app.corp".into(),
                port: 3389,
                user: r"CORP\alice".into(),
                password: Some("target-secret-1".into()),
                gateway: "rdg.corp".into(),
                gateway_user: r"GW\gw_alice".into(),
                gateway_password: Some("gw-secret-conn".into()),
                admin_console: true,
                alternate_shell: "powershell.exe".into(),
                working_dir: r"C:\Scripts".into(),
                ..Default::default()
            }],
            groups: vec![Group {
                path: "Corp".into(),
                user: r"CORP\grp".into(),
                password: Some("grp-target-secret".into()),
                gateway: "gw.corp".into(),
                gateway_user: r"GW\gw_grp".into(),
                gateway_password: Some("gw-secret-group".into()),
                ..Default::default()
            }],
            backend: Backend::Plain(plain.clone()),
        };
        s.save().unwrap();
        let plain_text = std::fs::read_to_string(&plain).unwrap();
        assert!(
            !plain_text.contains("gw-secret-conn")
                && !plain_text.contains("gw-secret-group")
                && !plain_text.contains("gateway_password")
                && !plain_text.contains("target-secret-1")
                && !plain_text.contains("grp-target-secret"),
            "{plain_text}"
        );

        // Vault encrypts and restores gateway_password on both Connection and Group.
        let key = derive(
            "master",
            KdfParams {
                m_kib: 64,
                t: 1,
                p: 1,
                salt: [5; 16],
            },
        )
        .unwrap();
        s.create_vault(key.clone()).unwrap();
        let vault_bytes = std::fs::read(dir.join("vault.bin")).unwrap();
        assert!(
            !vault_bytes.windows(14).any(|w| w == b"gw-secret-conn")
                && !vault_bytes.windows(15).any(|w| w == b"gw-secret-group"),
            "gateway_password must be encrypted inside vault.bin"
        );
        s.lock();
        assert!(s.is_locked() && s.connections.is_empty() && s.groups.is_empty());
        s.unlock(key).unwrap();
        assert_eq!(
            s.connections[0].gateway_password.as_deref(),
            Some("gw-secret-conn")
        );
        assert_eq!(s.connections[0].gateway_user, r"GW\gw_alice");
        assert!(s.connections[0].admin_console);
        assert_eq!(s.connections[0].alternate_shell, "powershell.exe");
        assert_eq!(s.connections[0].working_dir, r"C:\Scripts");
        assert_eq!(
            s.groups[0].gateway_password.as_deref(),
            Some("gw-secret-group")
        );
        assert_eq!(s.groups[0].gateway_user, r"GW\gw_grp");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_redacts_gateway_passwords_on_connection_and_group() {
        let conn = Connection {
            name: "prod".into(),
            gateway: "rdg.example".into(),
            gateway_user: "gwuser".into(),
            gateway_password: Some("gw-super-secret".into()),
            ..Default::default()
        };
        let conn_dbg = format!("{conn:?}");
        assert!(!conn_dbg.contains("gw-super-secret"), "{conn_dbg}");
        assert!(
            conn_dbg.contains("gateway_password: Some(\"<redacted>\")"),
            "{conn_dbg}"
        );

        let group = Group {
            path: "Corp".into(),
            gateway: "rdg.example".into(),
            gateway_user: "gwgroup".into(),
            gateway_password: Some("grp-gw-secret".into()),
            ..Default::default()
        };
        let group_dbg = format!("{group:?}");
        assert!(!group_dbg.contains("grp-gw-secret"), "{group_dbg}");
        assert!(
            group_dbg.contains("gateway_password: Some(\"<redacted>\")"),
            "{group_dbg}"
        );

        let conn_none_dbg = format!("{:?}", Connection::default());
        assert!(
            conn_none_dbg.contains("gateway_password: None"),
            "{conn_none_dbg}"
        );
        let group_none_dbg = format!("{:?}", Group::default());
        assert!(
            group_none_dbg.contains("gateway_password: None"),
            "{group_none_dbg}"
        );
    }

    #[test]
    fn resolve_inherits_gateway_creds_and_keeps_enterprise_session_flags_per_connection() {
        let root = Group {
            path: "Corp".into(),
            user: r"CORP\svc".into(),
            password: Some("svc-pw".into()),
            gateway: "rdg.corp".into(),
            gateway_rpc: true,
            gateway_user: r"GW\root_gw".into(),
            gateway_password: Some("root-gw-pw".into()),
            ..Default::default()
        };
        let nested = Group {
            path: "Corp/Prod".into(),
            gateway_user: "ignored-gw".into(),
            gateway_password: Some("ignored-gw-pw".into()),
            inherit: Inherit::ALL,
            ..Default::default()
        };
        let inheriting = Connection {
            name: "db1".into(),
            host: "db1.corp".into(),
            group: "Corp/Prod".into(),
            gateway_user: "own-gw".into(),
            gateway_password: Some("own-gw-pw".into()),
            admin_console: true,
            alternate_shell: "cmd.exe".into(),
            working_dir: r"C:\Ops".into(),
            inherit: Inherit::ALL,
            ..Default::default()
        };
        let s = store_with(vec![root, nested], vec![inheriting.clone()]);
        let resolved = s.resolve(&inheriting);
        assert_eq!(resolved.gateway, "rdg.corp");
        assert!(resolved.gateway_rpc);
        assert_eq!(resolved.gateway_user, r"GW\root_gw");
        assert_eq!(resolved.gateway_password.as_deref(), Some("root-gw-pw"));
        // Per-connection fields remain untouched even with Inherit::ALL.
        assert!(resolved.admin_console);
        assert_eq!(resolved.alternate_shell, "cmd.exe");
        assert_eq!(resolved.working_dir, r"C:\Ops");

        let own = Connection {
            inherit: Inherit {
                credentials: false,
                ..Inherit::ALL
            },
            ..inheriting
        };
        let own_resolved = s.resolve(&own);
        assert_eq!(own_resolved.gateway_user, "own-gw");
        assert_eq!(own_resolved.gateway_password.as_deref(), Some("own-gw-pw"));
    }

    #[test]
    fn connection_duplicate_generates_non_colliding_name_and_clears_history() {
        let src = Connection {
            name: "Prod DB".into(),
            host: "db.corp".into(),
            port: 3390,
            user: r"CORP\dba".into(),
            password: Some("pw".into()),
            group: "Corp".into(),
            gateway: "rdg.corp".into(),
            gateway_user: r"GW\dba".into(),
            gateway_password: Some("gw-pw".into()),
            admin_console: true,
            alternate_shell: "pwsh.exe".into(),
            working_dir: r"C:\DBA".into(),
            pinned: true,
            last_used: Some(1_700_000_000),
            last_duration: Some(420),
            ..Default::default()
        };

        let c1 = src.duplicate(&["Prod DB"]);
        assert_eq!(c1.name, "Prod DB (copy)");
        assert_eq!(c1.last_used, None);
        assert_eq!(c1.last_duration, None);
        assert!(c1.pinned);
        assert_eq!(c1.host, "db.corp");
        assert_eq!(c1.port, 3390);
        assert_eq!(c1.password.as_deref(), Some("pw"));
        assert_eq!(c1.gateway_user, r"GW\dba");
        assert_eq!(c1.gateway_password.as_deref(), Some("gw-pw"));
        assert!(c1.admin_console);
        assert_eq!(c1.alternate_shell, "pwsh.exe");
        assert_eq!(c1.working_dir, r"C:\DBA");

        // Case-insensitive collision skips to "(copy 2)", then "(copy 3)".
        let c2 = src.duplicate(&["Prod DB", "prod db (COPY)"]);
        assert_eq!(c2.name, "Prod DB (copy 2)");

        let c3 = src.duplicate(&["Prod DB", "Prod DB (copy)", "Prod DB (copy 2)"]);
        assert_eq!(c3.name, "Prod DB (copy 3)");

        // Empty name falls back to host, then "Connection".
        let host_fallback = Connection {
            name: "  ".into(),
            host: "app.corp".into(),
            ..Default::default()
        };
        assert_eq!(host_fallback.duplicate(&[]).name, "app.corp (copy)");
        assert_eq!(
            Connection::default().duplicate(&[]).name,
            "Connection (copy)"
        );
    }
}
