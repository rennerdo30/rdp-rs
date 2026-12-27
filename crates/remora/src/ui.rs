//! The main window: saved connections on the left, a tab strip with a
//! Connections tab (edit form) and one tab per session, a session toolbar, a
//! control drawer for live session settings and a status bar.
//!
//! Painting is immediate: every paint lays out the whole window and records
//! hit rectangles. The session picture itself is not painted here: `paint`
//! reports the session area and the app copies the remote framebuffer into
//! it, so session updates never repaint the chrome.

use ffwd_render::{Canvas, FontId, Rect, TextEngine};

use crate::icons::Icon;
use crate::kit::{self, Button, Font, Hint as KitHint, Kit, Lead, Segment, State, Variant};
use crate::scale::DisplayMode;
use crate::store::{
    AppEntry, COMPRESSION, Connection, Group, Inherit, KeyboardMode, Opens, PRESETS, Protocol,
    Quality, SessionOptions, Store, WinKeys, default_app_name, normalize_path, parent_of,
    preset_name,
};
use crate::text_field::TextField;
use crate::theme::{self, ThemeChoice, Tone, pal, radius, size};

mod palette;
pub use palette::{SESSION_CHORD, sample as sample_palette};
pub mod helper;
mod home;
mod panel;
mod shadow;
mod sidebar;
mod summary;
pub use panel::{sample_panel_float, sample_panel_strip};
pub use shadow::sample_shadow;
pub use sidebar::{Divider, sample_rail, sample_resized};

pub use helper::{
    HelperView, sample_cards as sample_helper_cards, sample_drop as sample_helper_drop,
    sample_folder_offer as sample_helper_folder, sample_helper_blocked, sample_helper_form,
    sample_helper_hint, sample_helper_panel, sample_helper_update, sample_latency,
    sample_pairing as sample_helper_pairing, sample_server_graphics, sample_stream,
    sample_update_ask,
};
pub use home::ThumbDue;
pub mod session_view;
pub use session_view::Live;

mod dialogs;
mod editor;
mod samples;
mod settings;
mod tabs;
pub use editor::sample_form_enterprise;
pub use samples::{
    sample, sample_apps_form, sample_apps_tab, sample_cert, sample_desktop_apps, sample_empty,
    sample_empty_found, sample_exit, sample_form, sample_form_gateway_rpc, sample_form_jump,
    sample_form_keyboard, sample_form_ssh, sample_group, sample_home, sample_home_ssh,
    sample_home_typed, sample_locked_sessions, sample_panel, sample_ports, sample_settings,
    sample_settings_found, sample_settings_import, sample_ssh_key, sample_tab_state,
};
pub use session_view::sample_ssh_passphrase;

pub struct Fonts {
    pub ui: FontId,
    pub semi: FontId,
}

pub fn load_fonts(te: &mut TextEngine) -> Option<Fonts> {
    type P = &'static [&'static str];
    #[cfg(windows)]
    let (ui, semi): (P, P) = (
        &[
            r"C:\Windows\Fonts\Inter-Regular.ttf",
            r"C:\Windows\Fonts\segoeui.ttf",
        ],
        &[
            r"C:\Windows\Fonts\Inter-SemiBold.ttf",
            r"C:\Windows\Fonts\seguisb.ttf",
            r"C:\Windows\Fonts\segoeuib.ttf",
        ],
    );
    #[cfg(target_os = "macos")]
    let (ui, semi): (P, P) = (
        &["/System/Library/Fonts/Supplemental/Arial.ttf"],
        &["/System/Library/Fonts/Supplemental/Arial Bold.ttf"],
    );
    #[cfg(not(any(windows, target_os = "macos")))]
    let (ui, semi): (P, P) = (
        &[
            "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ],
        &[
            "/usr/share/fonts/truetype/inter/Inter-SemiBold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ],
    );
    // fontdue parses every outline up front, so the faces load in parallel.
    let read = |paths: P| {
        std::thread::spawn(move || {
            paths
                .iter()
                .find_map(|p| std::fs::read(p).ok())
                .and_then(TextEngine::parse)
        })
    };
    let (a, b) = (read(ui), read(semi));
    let ui = te.add(a.join().ok()??);
    let semi = b.join().ok().flatten().map_or(ui, |f| te.add(f));
    Some(Fonts { ui, semi })
}

/// Fixed starting sizes. The Display choice before them, "Fit window", is
/// stored as 0 x 0 and sizes the desktop to the session tab.
/// Fixed desktop scales offered in the drawer, besides Auto.
pub const SCALES: [u32; 4] = [100, 125, 150, 200];

/// Per-session playback volume levels offered in the Sharing panel (percent).
pub const VOLUME_LEVELS: [u8; 5] = [0, 25, 50, 75, 100];

pub const SIZES: [(u16, u16); 4] = [(1280, 800), (1600, 900), (1920, 1080), (2560, 1440)];

/// Placeholder of a password field whose password is saved: drawn as dots.
const SAVED_MASK: &str =
    "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";

/// Main window layout in logical px; `session_size_for` uses the same.
/// The sidebar and the session panel start at these widths; the user can
/// drag both (see `sidebar`).
pub const SIDEBAR_W: f32 = 264.0;
const STRIP_H: f32 = 40.0;
const STATUS_H: f32 = 28.0;
pub const DRAWER_W: f32 = 320.0;

/// Text size of text fields (logical px); the caret maths uses it too.
const FIELD_TEXT: f32 = 13.0;

/// Colour depths offered in the form.
const DEPTHS: [u16; 4] = [32, 24, 16, 15];
/// Sub-label of the "Touch and pen" switch.
const TOUCH_HINT: &str = "Off: they act as the mouse";
/// `TabGraphics` / `FormGraphics` index of the video redirection switch
/// (0 and 1 choose bitmaps or GFX).
const VIDEO_SWITCH: usize = 2;

/// Sub-label of the "Video redirection" switch.
fn video_hint(gfx: bool) -> &'static str {
    if gfx {
        "Video the server detects plays as H.264 here"
    } else {
        "Needs GFX (H.264)"
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    Filter = 0,
    Name,
    Host,
    Port,
    User,
    Password,
    DrivePath,
    /// Shared-folder path in the connection form.
    FormDrive,
    /// Master password (unlock or create), and its confirmation.
    Master,
    MasterConfirm,
    /// Group path of a connection, or the parent path of a group.
    GroupPath,
    /// RD Gateway host[:port].
    Gateway,
    /// Settings: new master password (current one in Master, confirmation
    /// in MasterConfirm), and the password of a backup to import.
    NewMaster,
    ImportPass,
    /// Apps card: a new app's program, name, arguments and working folder.
    AppProgram,
    AppName,
    AppArgs,
    AppDir,
    /// The Home view's quick connect field.
    Quick,
    /// Editor, Sharing page: the admin-set helper fingerprint.
    HelperFingerprint,
    /// SSH jump host of an RDP connection (RDP-88).
    Jump,
    /// SSH key file: an SSH connection's own, or the jump host's.
    SshKey,
    /// Separate RD Gateway user (`DOMAIN\user` or `user@domain`, RDP-106).
    GatewayUser,
    /// Separate RD Gateway password (RDP-106).
    GatewayPassword,
    /// Initial program instead of the desktop shell (RDP-106).
    AlternateShell,
    /// Working directory for `AlternateShell` (RDP-106).
    WorkingDir,
    /// Passphrase for an encrypted SSH jump-host key file (RDP-106).
    SshPassphrase,
}

/// One sidebar row: a group, a connection, or one of a connection's
/// RemoteApp apps (connection, app); groups and connections with their
/// tree depth.
#[derive(Clone, Copy)]
enum Row {
    Group(usize, usize),
    Conn(usize, usize),
    App(usize, usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hit {
    Row(usize),
    /// Sidebar row: Connect (shown on hover).
    RowConnect(usize),
    /// Sidebar group row (opens the group form) and its expand arrow.
    GroupRow(usize),
    GroupToggle(usize),
    NewGroup,
    /// Status bar: install the offered update.
    Update,
    /// New connection inside the open group.
    NewInGroup,
    /// Connection/group form: inherit switch (credentials, display, sharing).
    FormInherit(u8),
    /// Connection editor page (General, Display, Experience, Sharing, Advanced).
    FormPage(u8),
    /// Sign in with Windows (Kerberos) on or off.
    FormKerberos,
    /// Allow legacy RDP security (no TLS) for this connection.
    FormLegacySecurity,
    /// Reach the gateway over RPC over HTTP only, on or off.
    FormGatewayRpc,
    /// Connection type: 0 Remote Desktop, 1 SSH (RDP-87).
    FormProtocol(u8),
    /// Group form: colour swatch (index into GROUP_COLORS; past the end: automatic).
    FormColor(usize),
    /// Settings page and its controls.
    OpenSettings,
    AutoLock(usize),
    RememberKey,
    VerifyOsCa,
    ForgetKnownHost(usize),
    PickRecordingDir,
    ResetRecordingDir,
    RecordingFps(usize),
    RecordingAudio,
    ChangeMasterOpen,
    ChangeMasterOk,
    ChangeMasterCancel,
    Export,
    Import,
    /// Import one of [`Ui::import_found`].
    ImportFound(usize),
    ImportOk,
    ImportCancel,
    CheckUpdates,
    SetupVault,
    DiagnosticLog,
    OpenLogFolder,
    /// Settings: update channel (index into CHANNELS) and Check now.
    UpdateChannel(usize),
    CheckNow,
    /// Settings: theme (index into ThemeChoice::ALL); sidebar: dark/light toggle.
    Theme(usize),
    ThemeToggle,
    /// Monitor map in the editor: toggle a monitor (index into `local_monitors`).
    FormMonitor(usize),
    /// Microphone device: index into `mics` + 1 (0 = default); form and panel.
    FormMic(usize),
    TabMic(u64, usize),
    /// Microphone on/off in the panel (live).
    Microphone(u64),
    /// Camera choice: index into `cams` + 1 (0 = every camera); form and panel.
    FormCam(usize),
    TabCam(u64, usize),
    /// Camera sharing on/off in the panel (live).
    Camera(u64),
    /// Quick panel: page, and the session's quality (applies on reconnect).
    DrawerPage(u8),
    TabPreset(u64, usize),
    TabDepth(u64, usize),
    TabExperience(u64, u8),
    /// Graphics: 0 bitmaps, 1 GFX (panel and form).
    TabGraphics(u64, usize),
    FormGraphics(usize),
    /// Compression: index into COMPRESSION (panel and form).
    TabCompression(u64, usize),
    FormCompression(usize),
    /// UDP transport on/off (form, applies on the next connect).
    FormUdp,
    /// Enter or leave full screen.
    FullScreen,
    /// Full screen: keep the bar, or let it hide.
    PinBar,
    /// Start or stop recording the session to a video.
    Record(u64),
    /// A shared desktop: ask for control, or give it back (RDP-77).
    ShareControl(u64),
    /// Bring a session from its monitors back into the window.
    Unspan(u64),
    /// Quit confirmation: quit, stay, and the dimmed rest of the window.
    ExitConfirm,
    ExitCancel,
    Modal,
    /// Server certificate prompt: trust (and remember) or refuse.
    CertTrust(u64),
    CertRefuse(u64),
    /// Folder picker: connection form, or the session's panel.
    BrowseForm,
    BrowseDrive(u64),
    /// Sound output: index into `speakers` + 1 (0 = default); panel and form.
    TabSpeaker(u64, usize),
    TabVolume(u64, usize),
    FormSpeaker(usize),
    /// Windows key combinations: panel (live) and connection form.
    TabWinKeys(u64, usize),
    FormWinKeys(usize),
    TabKeyboard(u64, usize),
    FormKeyboard(usize),
    /// The editor's server keyboard layout (RDP-68), by [`SERVER_LAYOUTS`] index + 1.
    FormServerLayout(usize),
    /// Quality: speed preset (index into PRESETS), colour depth, experience toggle.
    FormPreset(usize),
    FormDepth(usize),
    FormExperience(u8),
    New,
    Field(Field),
    Size(usize),
    Connect,
    Save,
    Delete,
    Home,
    Tab(u64),
    CloseTab(u64),
    Drawer,
    /// Show or hide the statistics overlay.
    StatsOverlay,
    Reconnect(u64),
    Disconnect(u64),
    Clipboard(u64),
    Printers(u64),
    Sound(u64),
    SmartCards(u64),
    /// A port row of the panel: index into `port_rows`.
    Port(u64, usize),
    /// Display mode in the panel and editor: index into DisplayMode::ALL.
    DisplayMode(u64, usize),
    FormDisplayMode(usize),
    /// Scale choice: 0 = Auto, else an index into SCALES + 1.
    Scale(u64, usize),
    /// Connection form: scale choice, sharing chip, folder remove/add.
    FormScale(usize),
    FormShare(u8),
    /// A port row of the editor: index into `port_rows`.
    FormPort(usize),
    FormRemoveDrive(usize),
    FormAddDrive,
    /// Vault: save-password chip, unlock, remember, create, cancel, lock.
    SavePassword,
    Unlock,
    Remember,
    CreateVault,
    CancelVault,
    Lock,
    AddDrive(u64),
    RemoveDrive(u64, usize),
    CtrlAltDel(u64),
    CtrlAltEnd(u64),
    Session(u64),
    WinMinimize,
    WinClose,
    /// Editor: Opens Desktop (0) or Apps (1); remove an app; add the typed one.
    FormOpens(u8),
    FormRemoveApp(usize),
    FormAddApp,
    /// Sidebar: an app of a connection (connection, app): launches it.
    AppRow(usize, usize),
    /// RemoteApp tab: launch one of its apps; focus or close a remote window.
    TabLaunch(u64, usize),
    RailFocus(u64, u32),
    RailClose(u64, u32),
    /// Opens the command palette (sidebar search, session toolbar).
    Palette,
    /// The Home view's controls (see `home`).
    HomeView(home::HomeHit),
    /// Session toolbar: its handle (shows the pill), its menu button, and
    /// the pill's body between the buttons (takes the click, does nothing).
    ToolbarHandle,
    ToolbarMore,
    ToolbarBody,
    /// Error screen: open the connection's editor; copy the technical text.
    EditConnection(u64),
    CopyDetails(u64),
    /// Folds the sidebar to its icon rail or unfolds it (the hamburger,
    /// Ctrl+B, the palette); the rail's "+N" tile unfolds it too.
    SidebarToggle,
    RailMore,
    /// The draggable edge of the sidebar or of the session panel.
    Divider(Divider),
    /// The session panel's strip: a page's icon (opens the panel on it),
    /// the pin (docks the panel beside the picture, or floats it again),
    /// the floating panel's close button, and its body (takes the pointer
    /// from the picture under it, does nothing).
    PanelPage(u8),
    PanelPin,
    PanelClose,
    PanelBody,
    /// The server helper (see `helper`): the pairing question's answers,
    /// a link's (always the first waiting one), an offered file's (index
    /// into the offers), a transfer row's (index into the rows), Clear
    /// finished, Send files, Show transfers and Forget (the tab's helper).
    HelperPair(u64),
    HelperNoPair(u64),
    LinkOpen(u64),
    LinkAlways(u64),
    LinkIgnore(u64),
    OfferSave(u64, usize),
    OfferDecline(u64, usize),
    TransferCancel(u64, usize),
    TransferShow(u64, usize),
    TransfersClear(u64),
    SendFiles(u64),
    ShowTransfers(u64),
    ForgetHelper(u64),
    /// Pairing was blocked after aborted attempts: try again.
    RetryHelperPairing(u64),
    /// Change the server's graphics settings (RDP-59): improve (true) or
    /// restore Windows' defaults.
    TuneServer(u64, bool),
    /// Run the latency meter on this tab's session (RDP-67).
    MeasureLatency(u64),
    /// Show the helper's picture stream instead of RDP's, or stop it
    /// (RDP-67, experimental).
    ToggleStream(u64),
    /// The no-helper notice (RDP-60).
    HelperHintInstall,
    HelperHintLater(u64),
    HelperHintNever(u64),
    /// Send the paired helper Remora's version of it (RDP-61).
    UpdateHelper(u64),
    /// The update question over the session (RDP-66).
    HelperUpdateLater(u64),
    HelperUpdateNever(u64),
    /// Editor: a helper switch (0 links, 1 receive, 2 send, 3 links
    /// without asking), the download folder, Forget; the forget question.
    FormHelper(u8),
    FormDownloads,
    FormForgetHelper,
    ForgetOk,
    ForgetCancel,
    /// Shadowing (RDP-85): the editor's Sessions button; the dialog's
    /// consent switch, Refresh, Close, and a session row's Watch and
    /// Control (index into the listed sessions).
    ShadowOpen,
    ShadowConsent,
    ShadowRefresh,
    ShadowClose,
    ShadowWatch(usize),
    ShadowControl(usize),
    /// The palette's "Join a shared desktop": pick an invitation file.
    OpenInvitation,
    /// Editor: duplicate the selected connection; export it as `.rdp`; toggle `/admin`.
    Duplicate,
    ExportRdp,
    FormAdminConsole,
    /// Session actions (RDP-106): screenshots, detach/re-attach window.
    CopyScreenshot(u64),
    SaveScreenshot(u64),
    Detach(u64),
    Reattach(u64),
    /// Inline SSH jump-host key passphrase prompt.
    SshPassphraseSubmit(u64),
    SshPassphraseCancel(u64),
}

/// A RemoteApp session tab: the connection's apps and the open windows.
#[derive(Clone, Default, PartialEq)]
pub struct RemoteAppView {
    pub apps: Vec<AppEntry>,
    pub windows: Vec<AppWindowItem>,
    /// Programs with windows open, and launched ones still starting.
    pub running: Vec<String>,
    pub starting: Vec<String>,
}

/// One remote window in the session tab's list.
#[derive(Clone, PartialEq)]
pub struct AppWindowItem {
    pub id: u32,
    pub title: String,
    /// Small icon: width, height, straight RGBA.
    pub icon: Option<(u16, u16, Vec<u8>)>,
    pub minimized: bool,
}

#[derive(Clone, PartialEq)]
pub enum TabState {
    Connecting,
    Connected { width: u16, height: u16, bpp: u16 },
    Ended(String),
    Failed(String),
}

impl TabState {
    fn tone(&self) -> Tone {
        match self {
            TabState::Connecting => Tone::Warning,
            TabState::Connected { .. } => Tone::Success,
            TabState::Ended(_) => Tone::Muted,
            TabState::Failed(_) => Tone::Danger,
        }
    }
}

#[derive(Clone)]
pub struct SharedDrive {
    pub device_id: u32,
    pub name: String,
    pub path: String,
}

/// The port rows of the editor and the panel: this PC's ports, then the
/// chosen ones it does not have now (a USB adapter unplugged).
pub fn port_rows(local: &[String], chosen: &[String]) -> Vec<String> {
    let mut rows = local.to_vec();
    rows.extend(chosen.iter().filter(|c| !local.contains(c)).cloned());
    rows
}

/// One session tab and its live settings.
pub struct Tab {
    pub id: u64,
    pub name: String,
    pub host: String,
    pub state: TabState,
    pub clipboard: bool,
    pub printers: bool,
    pub sound: bool,
    pub smart_cards: bool,
    pub display_mode: DisplayMode,
    /// Remote desktop scale in percent; None follows this PC's scaling.
    pub scale: Option<u32>,
    pub drives: Vec<SharedDrive>,
    /// Serial and parallel ports shared now ("COM3").
    pub ports: Vec<String>,
    /// Quality chosen in the panel, and the one the session logged on with.
    pub quality: Quality,
    pub quality_live: Quality,
    /// The server certificate waits for the user's decision.
    pub cert: Option<CertPrompt>,
    /// Where Windows key combinations go (changeable live).
    pub win_keys: WinKeys,
    /// How typing reaches the session (changeable live).
    pub keyboard: KeyboardMode,
    /// The session's layout as the connection names it (RDP-68).
    pub server_layout: Option<u32>,
    /// The keyboard layout (KLID) the session logged on with; None until
    /// it is connected.
    pub keyboard_layout: Option<u32>,
    /// The output device its sound plays on (None: default).
    pub speaker: Option<String>,
    /// Microphone on, and the device it records from (None: default).
    pub microphone: bool,
    pub mic: Option<String>,
    /// This PC's cameras shared, and which one (None: every camera).
    pub camera: bool,
    pub cam: Option<String>,
    /// The session's picture is being recorded to a video file.
    pub recording: bool,
    /// Shown on chosen monitors in their own windows, not in this tab.
    pub spanned: bool,
    /// Shown in a detached OS window rather than inside this tab pane (RDP-106).
    pub detached: bool,
    /// A RemoteApp session: apps in their own windows, no desktop picture.
    pub remote_app: Option<RemoteAppView>,
    /// The server the session was redirected to after logon (MS-RDPBCGR
    /// 3.2.5.13), if any; `host` stays the one the user connected to.
    pub redirected_to: Option<String>,
    /// What network auto-detect measured ("RTT 12 ms · 48.0 Mbit/s").
    pub network: Option<String>,
    /// The no-helper notice was closed for this connection (RDP-60), and
    /// whether it is on screen now.
    pub helper_hint_closed: bool,
    pub helper_hint_shown: bool,
    /// The update question was closed for this connection (RDP-66).
    pub helper_update_closed: bool,
    /// The statistics overlay's latest reading (RDP-56).
    pub stats: Option<crate::stats::Stats>,
    /// Connection steps, timings, and why it failed or ended.
    pub live: Live,
    /// The server helper, its questions and transfers.
    pub helper: HelperView,
    /// A shared desktop (Desktop Sharing, a shadowed session): this
    /// participant's control level; None for a normal session (RDP-77).
    pub shared: Option<rdp::Control>,
    /// Waiting for an encrypted SSH jump-host key passphrase (RDP-106).
    pub ssh_passphrase: Option<SshPassphrasePrompt>,
}

/// Inline prompt for an encrypted SSH jump-host private key passphrase (RDP-106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshPassphrasePrompt {
    pub host: String,
    pub port: u16,
    pub key_file: std::path::PathBuf,
    pub retry: bool,
}

/// A server certificate to trust or refuse.
#[derive(Clone, Debug)]
pub struct CertPrompt {
    /// "AB:CD:…" (SHA-256).
    pub fingerprint: String,
    /// A different certificate was trusted for this server before.
    pub changed: bool,
    /// The server it belongs to: the RDP host, or the gateway.
    pub host: String,
    /// An SSH jump host's key (`SHA256:...`), not a certificate.
    pub ssh: bool,
}

pub enum Action {
    /// `fit`: size the desktop to the tab (the app fills in the size) and follow resizes.
    /// With `cfg.remote_app` set, a RemoteApp session; `apps` are the
    /// connection's apps (for names and the session tab).
    Connect {
        name: String,
        cfg: Box<rdp::Config>,
        fit: bool,
        opts: Box<SessionOptions>,
        apps: Vec<AppEntry>,
        /// Through this SSH jump host (the app adds the connector, which
        /// asks about a new host key in the session tab).
        jump: Option<Box<crate::ssh_tunnel::JumpHost>>,
    },
    /// An SSH connection: start ssh.exe in a terminal (RDP-87).
    OpenSsh(crate::ssh_launch::Launch),
    /// Start an app in a RemoteApp session that is up or connecting.
    ExecApp(u64, AppEntry),
    /// A remote window: bring it to the front, or ask it to close.
    RailFocus(u64, u32),
    RailClose(u64, u32),
    Disconnect(u64),
    Reconnect(u64),
    CloseTab(u64),
    SetClipboard(u64, bool),
    SetPrinters(u64, bool),
    SetSound(u64, bool),
    SetSmartCards(u64, bool),
    /// Share a serial or parallel port ("COM3") or stop sharing it.
    SetPort(u64, String, bool),
    SetDisplayMode(u64, DisplayMode),
    SetScale(u64, Option<u32>),
    AddDrive(u64, String),
    RemoveDrive(u64, usize),
    CtrlAltDel(u64),
    CtrlAltEnd(u64),
    /// A shared desktop: ask for control, or give it back (MS-RDPEMC).
    ShareControl(u64),
    WinMinimize,
    WinClose,
    /// Derive the key off the UI thread, then open the vault.
    Unlock {
        master: zeroize::Zeroizing<String>,
        remember: bool,
    },
    CreateVault {
        master: zeroize::Zeroizing<String>,
    },
    Lock,
    /// Several actions at once ("Connect all" of a group).
    Batch(Vec<Action>),
    /// Download, verify and start the setup of the offered update.
    InstallUpdate,
    /// A session's quality for its next logon.
    SetQuality(u64, Quality),
    SetFullscreen(bool),
    /// Quit now (confirmed).
    Quit,
    /// The session area changed size (fit may resize the remote desktop).
    Relayout,
    /// Start or stop recording a session.
    ToggleRecording(u64),
    /// Bring a session from its monitors back into the window.
    Unspan(u64),
    /// Settings.
    SetAutoLock(u32),
    SetCheckUpdates(bool),
    SetDiagnosticLog(bool),
    OpenLogFolder,
    SetUpdateChannel(String),
    CheckUpdatesNow,
    RefreshKnownHosts,
    SetVerifyOsCa(bool),
    ForgetKnownHost(String),
    PickRecordingDir,
    ResetRecordingDir,
    SetRecordingFps(u32),
    SetRecordingAudio(bool),
    /// Per-session playback volume (`0.0..=1.0`).
    SetVolume(u64, f32),
    /// Colour theme (Settings, or the sidebar's theme button).
    SetTheme(ThemeChoice),
    SetRemember(bool),
    ChangeMaster {
        current: zeroize::Zeroizing<String>,
        new: zeroize::Zeroizing<String>,
    },
    Export,
    PickImport,
    /// Probe this file for an import, as if it had been picked.
    ImportPath(std::path::PathBuf),
    Import {
        path: std::path::PathBuf,
        password: zeroize::Zeroizing<String>,
    },
    /// The user's answer about a server certificate.
    CertAnswer(u64, bool),
    /// Open the folder picker; None: for the connection form.
    Browse(Option<u64>),
    /// Sound of a session to this output (None: default).
    SetSpeaker(u64, Option<String>),
    /// A session's microphone on or off, and its device (None: default).
    SetMicrophone(u64, bool),
    SetMic(u64, Option<String>),
    /// A session's cameras shared or not, and which one (None: every camera).
    SetCamera(u64, bool, Option<String>),
    /// Put this text on the clipboard (error details).
    CopyText(String),
    /// The sidebar folded or unfolded, or a divider was dragged: keep the
    /// layout ([`Ui::layout_settings`]) in the settings.
    SaveLayout,
    /// The server helper's pairing question answered for the code it
    /// showed: pair (true) or not.
    HelperPairing(u64, remora_link::Sas, bool),
    /// A link request answered: open it (checked again) or not.
    AnswerLink {
        id: u64,
        request_id: u32,
        url: String,
        open: bool,
    },
    /// Save an offered file into this folder, or decline it.
    AcceptFile(u64, remora_link::msg::TransferId, std::path::PathBuf),
    DeclineFile(u64, remora_link::msg::TransferId),
    CancelTransfer(u64, remora_link::msg::TransferId),
    /// Explorer with this file selected.
    ShowInFolder(std::path::PathBuf),
    /// The file picker for files to send to the session's server.
    PickSendFiles(u64),
    /// The folder picker for the editor's download folder.
    BrowseDownloads,
    /// Forget the helper pinned for this server (`host:port`).
    ForgetHelper(String),
    /// Lift a tab's "pairing blocked" (its helper's next open is answered).
    RetryHelperPairing(u64),
    /// Change the server's graphics settings (RDP-59): improve (true) or
    /// restore Windows' defaults.
    TuneServer(u64, bool),
    /// Run the latency meter on this tab's session (RDP-67).
    MeasureLatency(u64),
    /// Show the helper's picture stream instead of RDP's, or stop it
    /// (RDP-67, experimental).
    ToggleStream(u64),
    /// Open the user guide's server helper section (RDP-60).
    OpenHelperGuide,
    /// Never show the no-helper notice for this server again.
    HelperHintNever(String),
    /// Never ask to update this server's helper again (RDP-66).
    HelperUpdateNever(String),
    /// Download and send the helper update (RDP-61).
    UpdateHelper(u64),
    /// Read a server's sessions for the shadow dialog (RDP-85).
    ListSessions(String),
    /// Ask a server for a shadow invitation and connect to it.
    Shadow {
        name: String,
        host: String,
        req: crate::shadow::ShadowRequest,
    },
    /// Pick a Desktop Sharing invitation file and connect to it.
    PickInvitation,
    /// Export the resolved connection to a `.rdp` file (RDP-104).
    ExportRdp(Box<Connection>),
    /// Copy the active session's framebuffer to the clipboard as CF_DIB (RDP-106).
    CopyScreenshot(u64),
    /// Save the active session's framebuffer to a PNG file (RDP-106).
    SaveScreenshot {
        id: u64,
        stem: String,
    },
    /// Move the session into or back out of a detached floating window (RDP-106).
    Detach(u64),
    Reattach(u64),
    /// User answer for an encrypted SSH jump-host private key passphrase (RDP-106).
    SshPassphraseAnswer {
        id: u64,
        passphrase: Option<zeroize::Zeroizing<String>>,
    },
}

pub enum Key {
    Char(char),
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    Tab,
    BackTab,
    Enter,
    Esc,
    SelectAll,
    Paste(String),
    /// Ctrl+C or Ctrl+Insert in a field.
    Copy,
    /// Ctrl+X in a field.
    Cut,
    New,
    Save,
    /// Ctrl+F: the sidebar's search.
    Find,
    NextTab,
    PrevTab,
    /// Ctrl+K or Ctrl+Shift+P: the command palette.
    Palette,
    PageUp,
    PageDown,
    /// Ctrl+B: fold or unfold the sidebar.
    ToggleSidebar,
}

#[derive(Default)]
struct SecretFields([TextField; 27]);

impl Drop for SecretFields {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for f in [
            Field::Password,
            Field::GatewayPassword,
            Field::SshPassphrase,
            Field::Master,
            Field::MasterConfirm,
            Field::NewMaster,
            Field::ImportPass,
        ] {
            self.0[f as usize].text.zeroize();
        }
    }
}

pub struct Ui {
    store: Store,
    selected: Option<usize>,
    /// Editing a group instead of a connection: Some(None) is a new group.
    group_edit: Option<Option<String>>,
    /// Inherit choices of the edited connection or group.
    inherit: Inherit,
    /// The edited connection or group signs in with Windows (Kerberos).
    kerberos: bool,
    /// The edited connection allows legacy RDP security (never a group's).
    legacy_security: bool,
    /// Connect to the server's console/admin session (`/admin`, never a group's).
    admin_console: bool,
    /// The edited connection or group reaches its gateway over RPC over HTTP.
    gateway_rpc: bool,
    /// The edited connection's type (RDP or SSH).
    protocol: Protocol,
    /// The edited group's chosen colour (None: automatic).
    group_color: Option<u8>,
    /// Collapsed group paths in the sidebar.
    collapsed: std::collections::HashSet<String>,
    /// Session settings of the connection being edited.
    opts: SessionOptions,
    /// What the edited connection opens, and its apps.
    opens: Opens,
    apps: Vec<AppEntry>,
    /// The edited connection keeps (or gets) a saved password.
    save_password: bool,
    /// Showing the "set a master password" panel.
    vault_setup: bool,
    remember: bool,
    /// Key derivation running.
    pub unlocking: bool,
    /// The user locked Remora (Lock, or idle): the unlock card covers the
    /// window, open sessions are out of reach until the vault opens again.
    screen_locked: bool,
    /// The tab that was in front when Remora locked; shown again on unlock.
    locked_return: Option<u64>,
    vault_error: Option<String>,
    fields: SecretFields,
    size: usize,
    focus: Option<Field>,
    pub tabs: Vec<Tab>,
    /// None: the Connections tab.
    pub active: Option<u64>,
    pub drawer: bool,
    /// Quick panel page (0 Sharing, 1 Display, 2 Quality, 3 Session) and scrolling.
    drawer_page: u8,
    drawer_scroll: i32,
    drawer_content: i32,
    drawer_area: Rect,
    /// The window is full screen (the app sets it): only the session and its bar.
    pub fullscreen: bool,
    /// Full screen: the bar stays (pinned), or hides and shows when the
    /// pointer touches the top edge.
    pub bar_pinned: bool,
    bar_revealed: bool,
    /// The part of the session area the picture may be drawn in (chrome
    /// such as the revealed full-screen bar covers the rest).
    pub session_clip: Option<Rect>,
    /// Local sound output devices (the app fills it in).
    pub speakers: Vec<String>,
    /// Local microphones (the app fills it in).
    pub mics: Vec<String>,
    /// This PC's serial and parallel ports, "COM3" (the app fills it in).
    pub local_ports: Vec<String>,
    /// Other apps' connection files on this PC (the app fills it in).
    pub import_found: Vec<crate::import::Found>,
    /// Local cameras, by name (the app fills it in).
    pub cams: Vec<String>,
    /// This PC's monitors (the app fills it in).
    pub local_monitors: Vec<crate::monitors::LocalMonitor>,
    /// Connection editor page.
    form_page: u8,
    /// The Settings page is open (instead of the editor).
    pub settings_open: bool,
    /// Settings state the app fills in.
    pub auto_lock: u32,
    pub check_updates: bool,
    pub remembered: bool,
    pub diagnostic_log: bool,
    pub update_channel: String,
    pub verify_os_ca: bool,
    pub known_hosts: Result<Vec<crate::known_hosts::KnownEntry>, String>,
    pub recording_dir: Option<String>,
    pub recording_fps: u32,
    pub recording_audio: bool,
    tab_volumes: std::collections::HashMap<u64, u8>,
    /// Colour theme choice (the app applies the palette).
    pub theme: ThemeChoice,
    /// Settings: the change-master form is open; a picked file waits for
    /// Import (and its password, when it has one).
    change_master: bool,
    pub import_file: Option<std::path::PathBuf>,
    pub import_probe: Option<crate::import::Probe>,
    pub settings_note: Option<(String, Tone)>,
    /// Asking whether to quit while this many sessions are open.
    pub confirm_exit: Option<usize>,
    /// Keyboard goes to the active session (set by clicking into it).
    pub session_focus: bool,
    /// Where the active session's picture goes, set by `paint`.
    pub session_area: Option<(u64, Rect)>,
    hover: Option<Hit>,
    press: Option<Hit>,
    hits: Vec<(Rect, Hit)>,
    field_rects: Vec<(Field, Rect)>,
    message: Option<(String, Tone)>,
    pub scale: f32,
    pub renderer: String,
    /// The tab strip is the window's title row (Windows 11 frame installed).
    pub custom_frame: bool,
    pub title_insets: TitleInsets,
    pub maximized: bool,
    /// Maximise button (hover, pressed); it gets non-client messages, so the
    /// frame hook reports its state.
    pub max_state: (bool, bool),
    /// The window has the focus (caption glyphs dim when it does not).
    pub window_active: bool,
    /// Title-row spans that are controls (clicks are ours, not window drags).
    title_controls: Vec<(i32, i32)>,
    caption: Rect,
    title_bar: Rect,
    /// Version of a newer release, if the update check found one.
    pub update: Option<String>,
    /// The update is downloading or its setup is starting.
    pub update_busy: bool,
    /// Asked once to confirm an update that closes open sessions.
    update_confirm: bool,
    /// Connection form scrolling: offset, content height, visible area.
    home_scroll: i32,
    home_content: i32,
    home_area: Rect,
    /// The command palette, while it is open.
    palette: Option<palette::Palette>,
    /// The Home view: shown, quick connect, thumbnails, session clocks.
    home: home::HomeState,
    /// The session toolbar's state and layout.
    toolbar: session_view::Toolbar,
    /// The sidebar is folded to its icon rail.
    pub sidebar_collapsed: bool,
    /// The widths the sidebar and the session panel were dragged to
    /// (logical px; painting clamps them).
    pub sidebar_w: f32,
    pub panel_w: f32,
    /// Divider drags and where the dividers were painted.
    dividers: sidebar::Dividers,
    /// The tooltip of the rail item under the pointer.
    tip: Option<sidebar::Tip>,
    /// The session panel docks beside the picture (`drawer` shows or hides
    /// it there); unpinned, a strip of page icons stays at the picture's
    /// right edge and the panel floats over the picture (`panel`). The app
    /// sets it from the settings (default unpinned); samples start pinned.
    pub panel_pinned: bool,
    /// The statistics overlay over the session picture; the app sets it
    /// from the settings.
    pub stats_overlay: bool,
    /// Servers the no-helper notice is switched off for (RDP-60); the app
    /// sets it from the settings.
    pub helper_hint_off: Vec<String>,
    /// Servers whose helper Remora never asks to update (RDP-66).
    pub helper_update_off: Vec<String>,
    /// The floating panel's state and where it was painted.
    panel: panel::PanelState,
    /// The server helper's cards over the session, as laid out.
    helper_ov: helper::Overlay,
    /// Files dragged over the window (the app counts them).
    pub dropping: usize,
    /// Servers with a paired helper (`host:port`; the app fills it in).
    pub helper_pins: std::collections::HashSet<String>,
    /// This PC's Remora-Link key fingerprint (Settings → Security), for
    /// `remora-agent trust-client` on a server. Empty: not loaded.
    pub client_fp: String,
    /// Asking to forget a paired helper: server id and host.
    pub forget: Option<(String, String)>,
    /// The "Sessions on <server>" dialog (RDP-85).
    shadow: Option<shadow::ShadowDialog>,
}

/// Space in points for AppKit's window buttons. Even an English-language
/// app can have the buttons on the right when the system reads right-to-left.
#[derive(Default)]
pub struct TitleInsets {
    left: f32,
    right: f32,
}

impl TitleInsets {
    pub fn macos(width: f32, rtl: bool) -> Self {
        // A compact toolbar's zoom button ends at 72 pt on macOS 27.
        // Allow for its surround, including in offscreen snapshots.
        let inset = width.max(76.0);
        if rtl {
            Self {
                left: 0.0,
                right: inset,
            }
        } else {
            Self {
                left: inset,
                right: 0.0,
            }
        }
    }
}

/// Title-row geometry in physical pixels for the frame hook.
#[derive(Clone, Debug, PartialEq)]
pub struct TitleGeometry {
    pub height: i32,
    pub controls: Vec<(i32, i32)>,
    pub buttons_left: i32,
    pub max_button: (i32, i32),
}

impl Ui {
    pub fn new(store: Store, scale: f32) -> Ui {
        let mut m = Ui {
            store,
            selected: None,
            group_edit: None,
            inherit: Inherit::default(),
            kerberos: false,
            legacy_security: false,
            admin_console: false,
            gateway_rpc: false,
            protocol: Protocol::Rdp,
            group_color: None,
            collapsed: Default::default(),
            opts: SessionOptions::default(),
            opens: Opens::Desktop,
            apps: Vec::new(),
            save_password: false,
            vault_setup: false,
            remember: false,
            unlocking: false,
            screen_locked: false,
            locked_return: None,
            vault_error: None,
            fields: Default::default(),
            size: 0,
            focus: None,
            tabs: Vec::new(),
            active: None,
            drawer: true,
            drawer_page: 0,
            drawer_scroll: 0,
            drawer_content: 0,
            drawer_area: Rect::default(),
            fullscreen: false,
            bar_pinned: false,
            bar_revealed: false,
            session_clip: None,
            speakers: Vec::new(),
            mics: Vec::new(),
            local_ports: Vec::new(),
            cams: Vec::new(),
            local_monitors: Vec::new(),
            form_page: 0,
            settings_open: false,
            auto_lock: 15,
            check_updates: true,
            remembered: false,
            diagnostic_log: false,
            update_channel: "auto".into(),
            verify_os_ca: false,
            known_hosts: Ok(Vec::new()),
            recording_dir: None,
            recording_fps: crate::recorder::DEFAULT_FPS,
            recording_audio: true,
            tab_volumes: std::collections::HashMap::new(),
            theme: ThemeChoice::Dark,
            change_master: false,
            import_file: None,
            import_found: Vec::new(),
            import_probe: None,
            settings_note: None,
            confirm_exit: None,
            session_focus: false,
            session_area: None,
            hover: None,
            press: None,
            hits: Vec::new(),
            field_rects: Vec::new(),
            message: None,
            scale,
            renderer: "CPU".into(),
            custom_frame: false,
            title_insets: if cfg!(target_os = "macos") {
                TitleInsets::macos(0.0, false)
            } else {
                TitleInsets::default()
            },
            maximized: false,
            max_state: (false, false),
            window_active: true,
            title_controls: Vec::new(),
            caption: Rect::default(),
            title_bar: Rect::default(),
            update: None,
            update_busy: false,
            update_confirm: false,
            home_scroll: 0,
            home_content: 0,
            home_area: Rect::default(),
            palette: None,
            home: home::HomeState::default(),
            toolbar: Default::default(),
            sidebar_collapsed: false,
            sidebar_w: SIDEBAR_W,
            panel_w: DRAWER_W,
            dividers: Default::default(),
            tip: None,
            panel_pinned: true,
            stats_overlay: false,
            helper_hint_off: Vec::new(),
            helper_update_off: Vec::new(),
            panel: Default::default(),
            helper_ov: Default::default(),
            dropping: 0,
            helper_pins: Default::default(),
            client_fp: String::new(),
            forget: None,
            shadow: None,
        };
        m.fields.0[Field::Password as usize] = TextField::secret();
        m.fields.0[Field::GatewayPassword as usize] = TextField::secret();
        m.fields.0[Field::SshPassphrase as usize] = TextField::secret();
        m.fields.0[Field::Master as usize] = TextField::secret();
        m.fields.0[Field::MasterConfirm as usize] = TextField::secret();
        m.fields.0[Field::NewMaster as usize] = TextField::secret();
        m.fields.0[Field::ImportPass as usize] = TextField::secret();
        m.store.adopt_groups();
        // The Connections tab opens on the Home view.
        m.go_home();
        if m.store.is_locked() {
            m.focus = Some(Field::Master);
        }
        m
    }

    pub(super) fn clear_secret(&mut self, f: Field) {
        use zeroize::Zeroize;
        let tf = self.field_mut(f);
        tf.text.zeroize();
        tf.set("");
    }

    /// Opens Settings ready to probe or import a dropped connection file.
    pub fn open_import_settings(&mut self) {
        self.clear_secret(Field::SshPassphrase);
        self.active = None;
        self.settings_open = true;
        self.home_scroll = 0;
        self.focus = None;
    }

    fn active_ssh_passphrase_id(&self) -> Option<u64> {
        let id = self.active?;
        self.tabs
            .iter()
            .find(|t| t.id == id && t.ssh_passphrase.is_some())
            .map(|t| t.id)
    }

    fn submit_ssh_passphrase(&mut self, id: u64) -> Option<Action> {
        let active_prompt = self
            .tabs
            .iter()
            .any(|t| t.id == id && t.ssh_passphrase.is_some());
        if !active_prompt {
            return None;
        }
        if self.field(Field::SshPassphrase).text.is_empty() {
            self.focus = Some(Field::SshPassphrase);
            self.set_message("Enter the SSH key passphrase.", Tone::Muted);
            return None;
        }
        let pass = zeroize::Zeroizing::new(self.field(Field::SshPassphrase).text.clone());
        self.clear_secret(Field::SshPassphrase);
        if self.focus == Some(Field::SshPassphrase) {
            self.focus = None;
        }
        if let Some(t) = self.tab_mut(id) {
            t.ssh_passphrase = None;
        }
        Some(Action::SshPassphraseAnswer {
            id,
            passphrase: Some(pass),
        })
    }

    fn cancel_ssh_passphrase(&mut self, id: u64) -> Option<Action> {
        let t = self.tab_mut(id)?;
        t.ssh_passphrase.take()?;
        self.clear_secret(Field::SshPassphrase);
        if self.focus == Some(Field::SshPassphrase) {
            self.focus = None;
        }
        Some(Action::SshPassphraseAnswer {
            id,
            passphrase: None,
        })
    }

    fn save_screenshot_action(&self, id: u64) -> Option<Action> {
        let t = self.tabs.iter().find(|t| t.id == id)?;
        let stem = if t.name.trim().is_empty() {
            t.host.clone()
        } else {
            t.name.clone()
        };
        Some(Action::SaveScreenshot { id, stem })
    }

    fn field(&self, f: Field) -> &TextField {
        &self.fields.0[f as usize]
    }

    fn field_mut(&mut self, f: Field) -> &mut TextField {
        &mut self.fields.0[f as usize]
    }

    pub fn set_message(&mut self, text: impl Into<String>, tone: Tone) {
        self.message = Some((text.into(), tone));
    }

    pub fn tab_volume(&self, id: u64) -> u8 {
        *self.tab_volumes.get(&id).unwrap_or(&100)
    }

    pub fn set_tab_volume(&mut self, id: u64, percent: u8) {
        self.tab_volumes.insert(id, percent.min(100));
    }

    pub fn remove_tab_volume(&mut self, id: u64) {
        self.tab_volumes.remove(&id);
    }

    /// The physical size the session picture gets in a window of `w` x `h`
    /// pixels: the same layout as `paint` (sidebar, tab strip, docked panel
    /// or its strip; the toolbar and the floating panel go over the
    /// picture).
    pub fn session_size_for(&self, w: i32, h: i32) -> (i32, i32) {
        let p = |v: f32| (v * self.scale).round() as i32;
        let (mut aw, ah) = if self.fullscreen {
            (w, h)
        } else {
            // Sidebar, the content panel's 1 px edges, tab strip and
            // status bar.
            let side_w = self.sidebar_px(w);
            (w - side_w - 1, h - p(STATUS_H) - p(STRIP_H) - 1)
        };
        // The docked panel, or the strip that stands in for it (the
        // floating panel goes over the picture).
        if self.panel_pinned && self.drawer {
            aw -= self.panel_px(aw) + 1;
        } else {
            aw -= self.strip_px();
        }
        (aw.max(1), ah.max(1))
    }

    /// Only empty header space starts a native drag. Modal overlays and
    /// the session in full screen must keep their own input.
    #[cfg(any(target_os = "macos", test))]
    pub fn title_drag_at(&self, x: i32, y: i32) -> bool {
        self.title_bar.contains(x, y) && self.hit_at(x, y).is_none()
    }

    fn hit_at(&self, x: i32, y: i32) -> Option<Hit> {
        if let Some(h) = self.overlay_hit(x, y) {
            return Some(h);
        }
        self.hits
            .iter()
            .rev()
            .find(|(r, _)| r.contains(x, y))
            .map(|(_, h)| *h)
    }

    /// Returns true when the hover target changed (needs a repaint).
    /// Showing, hiding or hovering the session toolbar repaints only its
    /// rectangle: see [`Ui::take_overlay_damage`].
    pub fn mouse_move(&mut self, x: i32, y: i32) -> bool {
        if self.palette.is_some() && self.confirm_exit.is_none() {
            return self.palette_mouse_move(x, y);
        }
        // A divider follows the pointer (leaving the window is not a move).
        if self.resizing() {
            return (x, y) != (-1, -1) && self.drag_to(x);
        }
        // The session toolbar: the top edge shows it, leaving hides it.
        self.toolbar_pointer(x, y);
        let h = self.hit_at(x, y);
        let changed = h != self.hover
            && !matches!(
                (h, self.hover),
                (Some(Hit::Session(_)), Some(Hit::Session(_)))
            );
        let old = std::mem::replace(&mut self.hover, h);
        changed && !self.overlay_hover(old, h)
    }

    pub fn cursor_is_text(&self) -> bool {
        matches!(self.hover, Some(Hit::Field(_)))
    }

    pub fn mouse_down(&mut self, x: i32, y: i32, te: &mut TextEngine, fonts: &Fonts) {
        if self.palette.is_some() && self.confirm_exit.is_none() {
            return self.palette_mouse_down(x, y);
        }
        // The floating panel closes on a press outside it; on the picture
        // that press does nothing else.
        if self.panel_press(x, y) {
            return;
        }
        self.press = self.hit_at(x, y);
        if let Some(Hit::Divider(d)) = self.press {
            // A drag or a double-click; the session keeps the keyboard.
            return self.divider_press(d, x, std::time::Instant::now());
        }
        self.session_focus = matches!(self.press, Some(Hit::Session(_)));
        match self.press {
            Some(Hit::Field(f)) => {
                self.focus = Some(f);
                if let Some(&(_, r)) = self.field_rects.iter().find(|(ff, _)| *ff == f) {
                    let display = self.field(f).display();
                    let size = field_text(f) * self.scale;
                    let rel = (x - r.x) as f32 + self.field_scroll(f, r, te, fonts);
                    let mut caret = 0;
                    let mut prefix = String::new();
                    for c in display.chars() {
                        let before = te.measure(fonts.ui, size, &prefix);
                        prefix.push(c);
                        let after = te.measure(fonts.ui, size, &prefix);
                        if rel < (before + after) / 2.0 {
                            break;
                        }
                        caret += 1;
                    }
                    let tf = self.field_mut(f);
                    tf.caret = caret;
                    tf.all = false;
                }
            }
            Some(Hit::Session(_)) => {
                self.focus = None;
                self.toolbar_reset();
            }
            Some(_) => {}
            None => self.focus = None,
        }
    }

    pub fn mouse_up(&mut self, x: i32, y: i32) -> Option<Action> {
        if self.palette.is_some() && self.confirm_exit.is_none() {
            return self.palette_mouse_up(x, y);
        }
        let pressed = self.press.take();
        if self.panel_release() {
            return None;
        }
        if let Some(Hit::Divider(_)) = pressed {
            return self.divider_release();
        }
        let hit = self.hit_at(x, y);
        if pressed.is_some() && pressed == hit {
            self.activate(hit?)
        } else {
            None
        }
    }

    fn activate(&mut self, hit: Hit) -> Option<Action> {
        if self.screen_locked && !Self::allowed_while_locked(hit) {
            return None;
        }
        if hit != Hit::ToolbarMore {
            self.menu_done();
        }
        match hit {
            Hit::ShadowOpen => return self.open_shadow(),
            Hit::ShadowConsent
            | Hit::ShadowRefresh
            | Hit::ShadowClose
            | Hit::ShadowWatch(_)
            | Hit::ShadowControl(_) => return self.activate_shadow(hit),
            Hit::OpenInvitation => return Some(Action::PickInvitation),
            Hit::ToolbarHandle
            | Hit::ToolbarMore
            | Hit::ToolbarBody
            | Hit::EditConnection(_)
            | Hit::CopyDetails(_) => return self.activate_view(hit),
            Hit::Row(i) => {
                self.select(i);
                self.active = None;
                self.settings_open = false;
            }
            Hit::RowConnect(i) => {
                self.select(i);
                self.active = None;
                self.settings_open = false;
                return self.connect();
            }
            Hit::GroupRow(gi) => {
                self.select_group(gi);
                self.active = None;
                self.settings_open = false;
            }
            Hit::FormColor(i) => {
                self.group_color = (i < theme::GROUP_COLORS.len()).then_some(i as u8);
            }
            Hit::GroupToggle(gi) => {
                if let Some(g) = self.store.groups.get(gi) {
                    let path = g.path.clone();
                    if !self.collapsed.remove(&path) {
                        self.collapsed.insert(path);
                    }
                }
            }
            Hit::Update => {
                if self.update_busy || self.update.is_none() {
                    return None;
                }
                let open = self
                    .tabs
                    .iter()
                    .filter(|t| {
                        matches!(t.state, TabState::Connected { .. } | TabState::Connecting)
                    })
                    .count();
                if open > 0 && !self.update_confirm {
                    self.update_confirm = true;
                    self.set_message(
                        format!(
                            "Installing restarts Remora and closes {open} open session{}. Click Update again to go ahead.",
                            if open == 1 { "" } else { "s" }
                        ),
                        Tone::Warning,
                    );
                    return None;
                }
                return Some(Action::InstallUpdate);
            }
            Hit::NewGroup => {
                self.new_group();
                self.active = None;
                self.settings_open = false;
            }
            Hit::NewInGroup => {
                let g = self.context_group();
                self.new_connection_in(&g);
            }
            Hit::OpenSettings => {
                self.clear_secret(Field::SshPassphrase);
                self.settings_open = true;
                self.active = None;
                self.home_scroll = 0;
                self.focus = None;
                return Some(Action::RefreshKnownHosts);
            }
            Hit::AutoLock(i) => return Some(Action::SetAutoLock(crate::settings::AUTO_LOCK[i])),
            Hit::CheckUpdates => return Some(Action::SetCheckUpdates(!self.check_updates)),
            Hit::DiagnosticLog => return Some(Action::SetDiagnosticLog(!self.diagnostic_log)),
            Hit::VerifyOsCa => return Some(Action::SetVerifyOsCa(!self.verify_os_ca)),
            Hit::ForgetKnownHost(i) => {
                return self
                    .known_hosts
                    .as_ref()
                    .ok()?
                    .get(i)
                    .map(|e| Action::ForgetKnownHost(e.key.clone()));
            }
            Hit::PickRecordingDir => return Some(Action::PickRecordingDir),
            Hit::ResetRecordingDir => return Some(Action::ResetRecordingDir),
            Hit::RecordingFps(i) => {
                return crate::settings::RECORDING_FPS
                    .get(i)
                    .copied()
                    .map(Action::SetRecordingFps);
            }
            Hit::RecordingAudio => return Some(Action::SetRecordingAudio(!self.recording_audio)),
            Hit::UpdateChannel(i) => {
                return Some(Action::SetUpdateChannel(
                    crate::settings::CHANNELS[i].0.to_string(),
                ));
            }
            Hit::CheckNow => return Some(Action::CheckUpdatesNow),
            Hit::Theme(i) => {
                let choice = ThemeChoice::ALL[i.min(ThemeChoice::ALL.len() - 1)];
                return Some(Action::SetTheme(choice));
            }
            // The sidebar button flips what is on screen now (System included).
            Hit::ThemeToggle => {
                let next = if pal().dark {
                    ThemeChoice::Light
                } else {
                    ThemeChoice::Dark
                };
                return Some(Action::SetTheme(next));
            }
            Hit::OpenLogFolder => return Some(Action::OpenLogFolder),
            Hit::RememberKey => return Some(Action::SetRemember(!self.remembered)),
            Hit::ChangeMasterOpen => {
                self.change_master = true;
                self.settings_note = None;
                for f in [Field::Master, Field::NewMaster, Field::MasterConfirm] {
                    self.field_mut(f).set("");
                }
                self.focus = Some(Field::Master);
            }
            Hit::ChangeMasterCancel => {
                self.change_master = false;
                for f in [Field::Master, Field::NewMaster, Field::MasterConfirm] {
                    self.field_mut(f).set("");
                }
            }
            Hit::ChangeMasterOk => return self.change_master_action(),
            Hit::Export => return Some(Action::Export),
            Hit::Import => return Some(Action::PickImport),
            Hit::ImportFound(i) => {
                return self
                    .import_found
                    .get(i)
                    .map(|f| Action::ImportPath(f.path.clone()));
            }
            Hit::ImportOk => return self.import_action(),
            Hit::ImportCancel => {
                self.import_file = None;
                self.import_probe = None;
                self.field_mut(Field::ImportPass).set("");
            }
            Hit::SetupVault => {
                self.vault_setup = true;
                self.vault_error = None;
                self.focus = Some(Field::Master);
            }
            Hit::FormKerberos => self.kerberos = !self.kerberos,
            Hit::FormLegacySecurity => self.legacy_security = !self.legacy_security,
            Hit::FormAdminConsole => self.admin_console = !self.admin_console,
            Hit::FormGatewayRpc => self.gateway_rpc = !self.gateway_rpc,
            Hit::FormProtocol(i) => {
                let new = if i == 1 { Protocol::Ssh } else { Protocol::Rdp };
                // The port follows the type while it is the other's default.
                let port = self.field(Field::Port).text.trim().to_string();
                if port.is_empty() || port == self.protocol.default_port().to_string() {
                    self.field_mut(Field::Port)
                        .set(&new.default_port().to_string());
                }
                self.protocol = new;
                self.form_page = 0;
                self.home_scroll = 0;
            }
            Hit::FormPage(i) => {
                self.form_page = i;
                self.home_scroll = 0;
                self.focus = None;
            }
            Hit::FormMonitor(i) => {
                if let Some(m) = self.local_monitors.get(i) {
                    let name = m.name.clone();
                    let list = &mut self.opts.monitors;
                    if let Some(at) = list.iter().position(|n| *n == name) {
                        list.remove(at);
                    } else {
                        list.push(name);
                    }
                }
            }
            Hit::FormMic(i) => {
                self.opts.mic = i.checked_sub(1).and_then(|i| self.mics.get(i).cloned());
            }
            Hit::TabMic(id, i) => {
                let name = i.checked_sub(1).and_then(|i| self.mics.get(i).cloned());
                let t = self.tab_mut(id)?;
                t.mic = name.clone();
                return Some(Action::SetMic(id, name));
            }
            Hit::Microphone(id) => {
                let t = self.tab_mut(id)?;
                t.microphone = !t.microphone;
                return Some(Action::SetMicrophone(id, t.microphone));
            }
            Hit::FormCam(i) => {
                self.opts.cam = i.checked_sub(1).and_then(|i| self.cams.get(i).cloned());
            }
            Hit::TabCam(id, i) => {
                let name = i.checked_sub(1).and_then(|i| self.cams.get(i).cloned());
                let t = self.tab_mut(id)?;
                t.cam = name.clone();
                return Some(Action::SetCamera(id, t.camera, name));
            }
            Hit::Camera(id) => {
                let t = self.tab_mut(id)?;
                t.camera = !t.camera;
                return Some(Action::SetCamera(id, t.camera, t.cam.clone()));
            }
            Hit::DrawerPage(i) => {
                self.drawer_page = i;
                self.drawer_scroll = 0;
            }
            Hit::FullScreen => return Some(Action::SetFullscreen(!self.fullscreen)),
            Hit::Record(id) => return Some(Action::ToggleRecording(id)),
            Hit::ShareControl(id) => return Some(Action::ShareControl(id)),
            Hit::Unspan(id) => return Some(Action::Unspan(id)),
            Hit::PinBar => {
                self.bar_pinned = !self.bar_pinned;
                self.bar_revealed = self.bar_pinned;
                return Some(Action::Relayout);
            }
            Hit::ExitConfirm => return Some(Action::Quit),
            Hit::ExitCancel => self.confirm_exit = None,
            Hit::Modal => {}
            Hit::HelperPair(_)
            | Hit::HelperNoPair(_)
            | Hit::LinkOpen(_)
            | Hit::LinkAlways(_)
            | Hit::LinkIgnore(_)
            | Hit::OfferSave(..)
            | Hit::OfferDecline(..)
            | Hit::TransferCancel(..)
            | Hit::TransferShow(..)
            | Hit::TransfersClear(_)
            | Hit::SendFiles(_)
            | Hit::ShowTransfers(_)
            | Hit::ForgetHelper(_)
            | Hit::RetryHelperPairing(_)
            | Hit::TuneServer(..)
            | Hit::MeasureLatency(_)
            | Hit::ToggleStream(_)
            | Hit::HelperHintInstall
            | Hit::HelperHintLater(_)
            | Hit::HelperHintNever(_)
            | Hit::UpdateHelper(_)
            | Hit::HelperUpdateLater(_)
            | Hit::HelperUpdateNever(_)
            | Hit::FormHelper(_)
            | Hit::FormDownloads
            | Hit::FormForgetHelper
            | Hit::ForgetOk
            | Hit::ForgetCancel => return self.activate_helper(hit),
            Hit::TabWinKeys(id, i) => {
                let t = self.tab_mut(id)?;
                t.win_keys = WinKeys::ALL[i];
            }
            Hit::FormWinKeys(i) => self.opts.win_keys = WinKeys::ALL[i],
            Hit::TabKeyboard(id, i) => {
                let t = self.tab_mut(id)?;
                t.keyboard = KeyboardMode::ALL[i];
            }
            Hit::FormKeyboard(i) => self.opts.keyboard = KeyboardMode::ALL[i],
            Hit::FormServerLayout(i) => {
                self.opts.server_layout = i.checked_sub(1).map(|i| SERVER_LAYOUTS[i].0);
            }
            Hit::BrowseForm => return Some(Action::Browse(None)),
            Hit::BrowseDrive(id) => return Some(Action::Browse(Some(id))),
            Hit::TabSpeaker(id, i) => {
                let name = i.checked_sub(1).and_then(|i| self.speakers.get(i).cloned());
                let t = self.tab_mut(id)?;
                t.speaker = name.clone();
                return Some(Action::SetSpeaker(id, name));
            }
            Hit::TabVolume(id, i) => {
                let pct = *VOLUME_LEVELS.get(i)?;
                self.set_tab_volume(id, pct);
                return Some(Action::SetVolume(id, f32::from(pct) / 100.0));
            }
            Hit::FormSpeaker(i) => {
                self.opts.speaker = i.checked_sub(1).and_then(|i| self.speakers.get(i).cloned());
            }
            Hit::CertTrust(id) => return Some(Action::CertAnswer(id, true)),
            Hit::CertRefuse(id) => return Some(Action::CertAnswer(id, false)),
            Hit::TabPreset(id, i) => {
                let t = self.tab_mut(id)?;
                let q = t.quality;
                t.quality = Quality::preset(PRESETS[i].0, t.quality.color_depth);
                t.quality.touch = q.touch;
                t.quality.video = q.video;
                t.quality.udp = q.udp;
                return Some(Action::SetQuality(id, t.quality));
            }
            Hit::TabDepth(id, i) => {
                let t = self.tab_mut(id)?;
                t.quality.color_depth = DEPTHS[i];
                return Some(Action::SetQuality(id, t.quality));
            }
            Hit::TabExperience(id, i) => {
                let t = self.tab_mut(id)?;
                let q = &mut t.quality;
                let flag = match i {
                    0 => &mut q.wallpaper,
                    1 => &mut q.font_smoothing,
                    2 => &mut q.composition,
                    3 => &mut q.window_drag,
                    4 => &mut q.animations,
                    5 => &mut q.visual_styles,
                    _ => &mut q.touch,
                };
                *flag = !*flag;
                return Some(Action::SetQuality(id, t.quality));
            }
            Hit::TabCompression(id, i) => {
                let t = self.tab_mut(id)?;
                t.quality.compression = COMPRESSION[i].0;
                return Some(Action::SetQuality(id, t.quality));
            }
            Hit::FormCompression(i) => self.opts.quality.compression = COMPRESSION[i].0,
            Hit::FormUdp => self.opts.quality.udp = !self.opts.quality.udp,
            Hit::TabGraphics(id, i) => {
                let t = self.tab_mut(id)?;
                match i {
                    VIDEO_SWITCH => t.quality.video = !t.quality.video,
                    _ => t.quality.gfx = i == 1,
                }
                return Some(Action::SetQuality(id, t.quality));
            }
            Hit::FormGraphics(VIDEO_SWITCH) => {
                self.opts.quality.video = !self.opts.quality.video;
            }
            Hit::FormGraphics(i) => self.opts.quality.gfx = i == 1,
            Hit::FormPreset(i) => {
                let depth = self.opts.quality.color_depth;
                let q = self.opts.quality;
                self.opts.quality = Quality::preset(PRESETS[i].0, depth);
                self.opts.quality.touch = q.touch;
                self.opts.quality.gfx = q.gfx;
                self.opts.quality.video = q.video;
                self.opts.quality.udp = q.udp;
            }
            Hit::FormDepth(i) => self.opts.quality.color_depth = DEPTHS[i],
            Hit::FormExperience(i) => {
                let q = &mut self.opts.quality;
                let flag = match i {
                    0 => &mut q.wallpaper,
                    1 => &mut q.font_smoothing,
                    2 => &mut q.composition,
                    3 => &mut q.window_drag,
                    4 => &mut q.animations,
                    5 => &mut q.visual_styles,
                    _ => &mut q.touch,
                };
                *flag = !*flag;
            }
            Hit::FormInherit(i) => {
                let h = &mut self.inherit;
                let flag = match i {
                    0 => &mut h.credentials,
                    1 => &mut h.display,
                    _ => &mut h.sharing,
                };
                *flag = !*flag;
            }
            Hit::New => {
                let g = self.context_group();
                self.new_connection_in(&g);
                self.active = None;
                self.settings_open = false;
            }
            Hit::Field(f) => self.focus = Some(f),
            Hit::Size(i) => self.size = i,
            Hit::Connect => return self.connect(),
            Hit::Save => self.save(),
            Hit::Duplicate => self.duplicate_connection(),
            Hit::ExportRdp => return self.export_rdp(),
            Hit::Delete => self.delete(),
            Hit::Home => {
                self.clear_secret(Field::SshPassphrase);
                self.go_home();
            }
            Hit::Tab(id) => {
                if self.active != Some(id) {
                    self.clear_secret(Field::SshPassphrase);
                }
                self.active = Some(id);
                if self
                    .tabs
                    .iter()
                    .any(|t| t.id == id && t.ssh_passphrase.is_some())
                {
                    self.focus = Some(Field::SshPassphrase);
                } else if self.focus == Some(Field::SshPassphrase) {
                    self.focus = None;
                }
            }
            Hit::CloseTab(id) => return Some(Action::CloseTab(id)),
            Hit::Drawer => self.toggle_panel(),
            Hit::StatsOverlay => return self.toggle_stats(),
            Hit::PanelPage(i) => self.panel_page(i),
            Hit::PanelPin => return self.pin_panel(),
            Hit::PanelClose => self.close_panel(),
            Hit::PanelBody => {}
            Hit::SidebarToggle | Hit::RailMore => return self.toggle_sidebar(),
            // Dividers drag (see `mouse_down`); a click does nothing.
            Hit::Divider(_) => {}
            Hit::Reconnect(id) => return Some(Action::Reconnect(id)),
            Hit::Disconnect(id) => return Some(Action::Disconnect(id)),
            Hit::Sound(id) => {
                let t = self.tab_mut(id)?;
                t.sound = !t.sound;
                return Some(Action::SetSound(id, t.sound));
            }
            Hit::Printers(id) => {
                let t = self.tab_mut(id)?;
                t.printers = !t.printers;
                return Some(Action::SetPrinters(id, t.printers));
            }
            Hit::SmartCards(id) => {
                let t = self.tab_mut(id)?;
                t.smart_cards = !t.smart_cards;
                return Some(Action::SetSmartCards(id, t.smart_cards));
            }
            Hit::Port(id, i) => {
                let local = self.local_ports.clone();
                let t = self.tab_mut(id)?;
                let name = port_rows(&local, &t.ports).into_iter().nth(i)?;
                let on = !t.ports.contains(&name);
                if on {
                    t.ports.push(name.clone());
                } else {
                    t.ports.retain(|p| *p != name);
                }
                return Some(Action::SetPort(id, name, on));
            }
            Hit::Clipboard(id) => {
                let t = self.tab_mut(id)?;
                t.clipboard = !t.clipboard;
                return Some(Action::SetClipboard(id, t.clipboard));
            }
            Hit::FormScale(i) => {
                self.opts.scale = if i == 0 { None } else { Some(SCALES[i - 1]) };
            }
            Hit::FormShare(i) => {
                let o = &mut self.opts;
                let flag = match i {
                    0 => &mut o.clipboard,
                    1 => &mut o.sound,
                    2 => &mut o.printers,
                    3 => &mut o.smart_cards,
                    4 => &mut o.microphone,
                    _ => &mut o.camera,
                };
                *flag = !*flag;
            }
            Hit::FormPort(i) => {
                if let Some(name) = port_rows(&self.local_ports, &self.opts.ports)
                    .into_iter()
                    .nth(i)
                {
                    if self.opts.ports.contains(&name) {
                        self.opts.ports.retain(|p| *p != name);
                    } else {
                        self.opts.ports.push(name);
                    }
                }
            }
            Hit::FormRemoveDrive(i) => {
                if i < self.opts.drives.len() {
                    self.opts.drives.remove(i);
                }
            }
            Hit::FormAddDrive => self.form_add_drive(),
            Hit::SavePassword => {
                if self.store.is_vault() {
                    self.save_password = !self.save_password;
                } else {
                    // Saving passwords needs the encrypted vault first.
                    self.vault_setup = true;
                    self.vault_error = None;
                    self.focus = Some(Field::Master);
                }
            }
            Hit::Remember => self.remember = !self.remember,
            Hit::Unlock => return self.unlock(),
            Hit::CreateVault => return self.create_vault(),
            Hit::CancelVault => {
                self.vault_setup = false;
                self.field_mut(Field::Master).set("");
                self.field_mut(Field::MasterConfirm).set("");
            }
            Hit::Lock => return Some(Action::Lock),
            Hit::Scale(id, i) => {
                let t = self.tab_mut(id)?;
                t.scale = if i == 0 { None } else { Some(SCALES[i - 1]) };
                return Some(Action::SetScale(id, t.scale));
            }
            Hit::DisplayMode(id, i) => {
                let mode = DisplayMode::ALL[i.min(DisplayMode::ALL.len() - 1)];
                let t = self.tab_mut(id)?;
                t.display_mode = mode;
                return Some(Action::SetDisplayMode(id, mode));
            }
            Hit::FormDisplayMode(i) => {
                self.opts.display_mode = DisplayMode::ALL[i.min(DisplayMode::ALL.len() - 1)];
            }
            Hit::AddDrive(id) => return self.add_drive(id),
            Hit::RemoveDrive(id, i) => return Some(Action::RemoveDrive(id, i)),
            Hit::CtrlAltDel(id) => return Some(Action::CtrlAltDel(id)),
            Hit::CtrlAltEnd(id) => return Some(Action::CtrlAltEnd(id)),
            Hit::CopyScreenshot(id) => return Some(Action::CopyScreenshot(id)),
            Hit::SaveScreenshot(id) => return self.save_screenshot_action(id),
            Hit::Detach(id) => return Some(Action::Detach(id)),
            Hit::Reattach(id) => return Some(Action::Reattach(id)),
            Hit::SshPassphraseSubmit(id) => return self.submit_ssh_passphrase(id),
            Hit::SshPassphraseCancel(id) => return self.cancel_ssh_passphrase(id),
            Hit::Session(_) => {}
            Hit::WinMinimize => return Some(Action::WinMinimize),
            Hit::WinClose => return Some(Action::WinClose),
            Hit::FormOpens(i) => {
                self.opens = if i == 1 { Opens::Apps } else { Opens::Desktop };
                if self.opens == Opens::Apps && self.apps.is_empty() {
                    self.focus = Some(Field::AppProgram);
                }
            }
            Hit::FormRemoveApp(i) => {
                if i < self.apps.len() {
                    let gone = self.apps.remove(i);
                    self.set_message(
                        format!("Removed {}. Save keeps it.", gone.name),
                        Tone::Muted,
                    );
                }
            }
            Hit::FormAddApp => self.add_app_clicked(),
            Hit::AppRow(ci, ai) => return self.launch_app(ci, ai),
            Hit::TabLaunch(id, i) => {
                let app = self
                    .tabs
                    .iter()
                    .find(|t| t.id == id)?
                    .remote_app
                    .as_ref()?
                    .apps
                    .get(i)?
                    .clone();
                self.set_message(format!("Starting {}…", app.name), Tone::Muted);
                return Some(Action::ExecApp(id, app));
            }
            Hit::RailFocus(id, w) => return Some(Action::RailFocus(id, w)),
            Hit::RailClose(id, w) => return Some(Action::RailClose(id, w)),
            Hit::Palette => self.open_palette(None),
            Hit::HomeView(h) => return self.home_activate(h),
        }
        None
    }

    /// The app calls these with the result of key derivation.
    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    pub fn store_is_vault(&self) -> bool {
        self.store.is_vault()
    }

    pub fn store_is_locked(&self) -> bool {
        self.store.is_locked()
    }

    /// Resolves the saved connection matching a tab's `(name, host)`, if any.
    pub fn resolved_connection_for_tab(&self, id: u64) -> Option<Connection> {
        let t = self.tabs.iter().find(|t| t.id == id)?;
        let c = self
            .store
            .connections
            .iter()
            .find(|c| c.name == t.name && c.host == t.host)?;
        Some(self.store.resolve(c))
    }

    /// Non-spanned, non-detached failed tabs matching `(name, host)`.
    pub fn failed_tabs_for(&self, name: &str, host: &str) -> Vec<u64> {
        self.tabs
            .iter()
            .filter(|t| {
                t.name == name
                    && t.host == host
                    && matches!(t.state, TabState::Failed(_))
                    && !t.spanned
                    && !t.detached
            })
            .map(|t| t.id)
            .collect()
    }

    /// Shows the SSH jump-host key passphrase prompt in tab `id`.
    pub fn open_ssh_passphrase(&mut self, id: u64, prompt: SshPassphrasePrompt) {
        self.clear_secret(Field::SshPassphrase);
        self.session_focus = false;
        if let Some(t) = self.tab_mut(id) {
            t.ssh_passphrase = Some(prompt);
        }
        if self.active == Some(id) {
            self.focus = Some(Field::SshPassphrase);
        }
    }

    pub fn focus_import(&mut self) {
        self.focus = Some(Field::ImportPass);
    }

    /// After an import: keep the selection valid.
    pub fn refresh_selection(&mut self) {
        if self.selected.is_none()
            && !self.home.showing
            && !self.store.connections.is_empty()
            && self.group_edit.is_none()
        {
            self.select(0);
        }
    }

    /// A folder chosen in the picker for the connection form.
    pub fn form_add_folder(&mut self, path: String) {
        if !self.opts.drives.contains(&path) {
            self.opts.drives.push(path);
        }
    }

    fn add_drive(&mut self, id: u64) -> Option<Action> {
        let path = self
            .field(Field::DrivePath)
            .text
            .trim()
            .trim_matches('"')
            .to_string();
        if path.is_empty() {
            self.focus = Some(Field::DrivePath);
            self.set_message("Type the folder to share, then press Add.", Tone::Muted);
            return None;
        }
        if !std::path::Path::new(&path).is_dir() {
            self.set_message(format!("{path} is not a folder."), Tone::Danger);
            return None;
        }
        self.field_mut(Field::DrivePath).set("");
        Some(Action::AddDrive(id, path))
    }

    pub fn key(&mut self, k: Key) -> Option<Action> {
        if self.confirm_exit.is_some() {
            match k {
                Key::Esc => self.confirm_exit = None,
                Key::Enter => return Some(Action::Quit),
                _ => {}
            }
            return None;
        }
        if self.screen_locked {
            return self.locked_key(k);
        }
        if self.shadow.is_some() {
            return self.shadow_key(&k);
        }
        if self.forget.is_some() {
            return match k {
                Key::Esc => self.activate_helper(Hit::ForgetCancel),
                Key::Enter => self.activate_helper(Hit::ForgetOk),
                _ => None,
            };
        }
        if self.palette.is_some() {
            return self.palette_key(k);
        }
        if let Some(done) = self.helper_key(&k) {
            return done;
        }
        if let Key::ToggleSidebar = k {
            return self.toggle_sidebar();
        }
        let k = match self.home_key(k) {
            Ok(done) => return done,
            Err(k) => k,
        };
        if let Some(done) = self.toolbar_key(&k) {
            return done;
        }
        if let Key::Esc = k
            && self.panel_esc()
        {
            return None;
        }
        match k {
            Key::Palette => self.open_palette(None),
            Key::Enter if self.focus == Some(Field::DrivePath) => {
                return self.active.and_then(|id| self.add_drive(id));
            }
            Key::Enter if self.focus == Some(Field::FormDrive) => self.form_add_drive(),
            Key::Enter
                if matches!(
                    self.focus,
                    Some(Field::AppProgram | Field::AppName | Field::AppArgs | Field::AppDir)
                ) =>
            {
                self.add_app_clicked()
            }
            Key::Enter if self.store.is_locked() => return self.unlock(),
            Key::Enter
                if self.settings_open && self.active.is_none() && self.import_file.is_some() =>
            {
                return self.import_action();
            }
            Key::Enter if self.settings_open && self.active.is_none() && self.change_master => {
                return self.change_master_action();
            }
            Key::Enter if self.settings_open && self.active.is_none() && !self.vault_setup => {}
            Key::Enter if self.vault_setup => return self.create_vault(),
            Key::Enter if self.active_ssh_passphrase_id().is_some() => {
                return self
                    .active_ssh_passphrase_id()
                    .and_then(|id| self.submit_ssh_passphrase(id));
            }
            Key::Enter if self.active.is_none() => return self.connect(),
            Key::Enter => {}
            Key::Esc if self.active_ssh_passphrase_id().is_some() => {
                return self
                    .active_ssh_passphrase_id()
                    .and_then(|id| self.cancel_ssh_passphrase(id));
            }
            Key::Esc => self.focus = None,
            Key::New => {
                let g = self.context_group();
                self.new_connection_in(&g);
                self.active = None;
            }
            Key::Find if !self.store.is_locked() && !self.fullscreen => {
                // The rail has no filter: unfold the sidebar to show it.
                let unfold = std::mem::take(&mut self.sidebar_collapsed);
                self.focus = Some(Field::Filter);
                let tf = self.field_mut(Field::Filter);
                tf.caret = tf.text.chars().count();
                tf.all = true;
                if unfold {
                    return Some(Action::SaveLayout);
                }
            }
            Key::Find => {}
            Key::Save if self.active.is_none() => self.save(),
            Key::Save => {}
            Key::NextTab | Key::PrevTab => {
                let ids: Vec<Option<u64>> = std::iter::once(None)
                    .chain(self.tabs.iter().map(|t| Some(t.id)))
                    .collect();
                let pos = ids.iter().position(|&x| x == self.active).unwrap_or(0);
                let n = ids.len();
                let next = if matches!(k, Key::NextTab) {
                    (pos + 1) % n
                } else {
                    (pos + n - 1) % n
                };
                self.clear_secret(Field::SshPassphrase);
                self.active = ids[next];
                self.session_focus = false;
                if self.active_ssh_passphrase_id().is_some() {
                    self.focus = Some(Field::SshPassphrase);
                } else if self.focus == Some(Field::SshPassphrase) {
                    self.focus = None;
                }
            }
            Key::Tab | Key::BackTab if self.active.is_none() => {
                let back = matches!(k, Key::BackTab);
                let order = self.form_order();
                let i = self.focus.and_then(|f| order.iter().position(|&x| x == f));
                let n = order.len();
                if n == 0 {
                    return None;
                }
                let next = match (i, back) {
                    (Some(i), false) => (i + 1) % n,
                    (Some(i), true) => (i + n - 1) % n,
                    (None, false) => 0,
                    (None, true) => n - 1,
                };
                self.focus = Some(order[next]);
                self.field_mut(order[next]).select_all();
            }
            Key::Up | Key::Down if self.focus.is_none() || self.focus == Some(Field::Filter) => {
                let vis = self.visible();
                if !vis.is_empty() {
                    let pos = self.selected.and_then(|s| vis.iter().position(|&v| v == s));
                    let next = match (pos, matches!(k, Key::Up)) {
                        (Some(p), true) => p.saturating_sub(1),
                        (Some(p), false) => (p + 1).min(vis.len() - 1),
                        (None, _) => 0,
                    };
                    let keep = self.focus;
                    self.select(vis[next]);
                    self.focus = keep;
                    self.active = None;
                }
            }
            other => {
                let f = self.focus?;
                let tf = self.field_mut(f);
                match other {
                    Key::Char(c) => tf.insert(&c.to_string()),
                    Key::Paste(s) => tf.insert(s.lines().next().unwrap_or("")),
                    Key::Backspace => tf.backspace(),
                    Key::Delete => tf.delete(),
                    Key::Left => tf.left(),
                    Key::Right => tf.right(),
                    Key::Home => tf.home(),
                    Key::End => tf.end(),
                    Key::SelectAll => tf.select_all(),
                    Key::Copy => return tf.copy_text().map(|t| Action::CopyText(t.to_owned())),
                    Key::Cut => return tf.cut().map(Action::CopyText),
                    _ => {}
                }
            }
        }
        None
    }

    /// How far a focused field's text scrolls left to keep the caret in
    /// view; `inner` is the text rectangle.
    fn field_scroll(&self, f: Field, inner: Rect, te: &mut TextEngine, fonts: &Fonts) -> f32 {
        let tf = self.field(f);
        let size = field_text(f) * self.scale;
        let inner = inner.w as f32;
        let caret_x = te.measure(
            fonts.ui,
            size,
            &tf.display().chars().take(tf.caret).collect::<String>(),
        );
        (caret_x - inner + 2.0).max(0.0)
    }

    /// The whole window with no session picture (tests; the app and the
    /// snapshots copy the picture in between, see `paint_snapshot`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn paint(&mut self, cv: &mut Canvas, te: &mut TextEngine, f: &Fonts) {
        self.paint_window(cv, te, f);
        self.paint_overlays(cv, te, f);
    }

    /// What floats over the window: the command palette and the quit
    /// question. The app paints the window, copies the session picture in,
    /// then calls this, so a palette over a session dims its picture.
    pub fn paint_overlays(&mut self, cv: &mut Canvas, te: &mut TextEngine, f: &Fonts) {
        // The session toolbar and reconnect card first: they float over
        // the picture, under the palette.
        self.paint_session_overlay(cv, te, f);
        if self.palette.is_some() && self.confirm_exit.is_none() {
            self.paint_palette(cv, te, f);
            self.toolbar_clear();
        }
        if self.shadow.is_some() && self.confirm_exit.is_none() {
            self.paint_shadow(cv, te, f);
        }
        if let Some((_, host)) = self.forget.clone() {
            self.paint_forget_confirm(cv, te, f, &host);
        }
        if let Some(n) = self.confirm_exit {
            self.paint_exit_confirm(cv, te, f, n);
        }
    }

    pub fn paint_window(&mut self, cv: &mut Canvas, te: &mut TextEngine, f: &Fonts) {
        self.hits.clear();
        self.field_rects.clear();
        self.session_area = None;
        self.title_controls.clear();
        self.caption = Rect::default();
        self.tip = None;
        self.dividers.panel_x = None;
        self.panel.float_rect = None;
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let (w, h) = (cv.width() as i32, cv.height() as i32);
        cv.fill(Rect::new(0, 0, w, h), c.bg_sidebar);
        // Full screen: the session with its toolbar and panel, nothing else.
        if self.fullscreen
            && !self.screen_locked
            && let Some(id) = self.active_tab().map(|t| t.id)
        {
            cv.fill(Rect::new(0, 0, w, h), c.bg);
            self.title_bar = Rect::default();
            self.paint_session(cv, te, f, Rect::new(0, 0, w, h), id);
            return;
        }
        let bar_h = p(STATUS_H);
        let body_h = h - bar_h;
        let side_w = self.sidebar_px(w);
        let strip_h = p(STRIP_H);

        // The content panel sits in the chrome with a rounded top-left
        // corner and a 1 px edge; the active tab opens into it.
        let panel = Rect::new(side_w, strip_h, w - side_w, body_h - strip_h);
        let old = cv.set_clip(panel);
        cv.round_border(
            Rect::new(panel.x, panel.y, panel.w + p(24.0), panel.h + p(24.0)),
            radius::CARD * s,
            c.border,
            c.bg,
        );
        cv.set_clip(old);
        let content = Rect::new(panel.x + 1, panel.y + 1, panel.w - 1, panel.h - 1);

        // The traffic lights and menu can extend past the folded rail.
        // Widen only the header, leaving the session and its input coordinates alone.
        let header_min = if self.sidebar_collapsed {
            sidebar::RAIL_W
        } else {
            120.0 // menu, Home mark and lock icon
        };
        let tab_x = side_w.max(p(self.title_insets.left + header_min));
        if self.sidebar_collapsed {
            self.paint_rail(cv, te, f, Rect::new(0, 0, side_w, body_h));
        } else {
            self.paint_sidebar(cv, te, f, Rect::new(0, 0, side_w, body_h), tab_x);
        }
        self.paint_tabs(cv, te, f, Rect::new(tab_x, 0, w - tab_x, strip_h));
        // Locked: never a session, whatever tab was in front.
        match self
            .active_tab()
            .map(|t| t.id)
            .filter(|_| !self.screen_locked)
        {
            Some(id) => self.paint_session(cv, te, f, content, id),
            None if self.store.is_locked() || self.vault_setup => {
                self.paint_vault(cv, te, f, content)
            }
            None if self.settings_open => self.paint_settings(cv, te, f, content),
            None if self.home.showing => self.paint_home_view(cv, te, f, content),
            None => self.paint_home(cv, te, f, content),
        }
        self.paint_status(cv, te, f, Rect::new(0, body_h, w, bar_h));
        // Last, so its grip wins over the rows and the picture beside it.
        self.paint_divider(cv, Divider::Sidebar, side_w, strip_h, body_h);
    }

    /// Mouse wheel over the quick panel or the connection form; true when
    /// something scrolled.
    pub fn scroll(&mut self, x: i32, y: i32, lines: f32) -> bool {
        if self.palette.is_some() && self.confirm_exit.is_none() {
            return self.palette_scroll(lines);
        }
        if self.active.is_some() && self.panel_visible() && self.drawer_area.contains(x, y) {
            let max = (self.drawer_content - self.drawer_area.h).max(0);
            let next = (self.drawer_scroll - (lines * 48.0 * self.scale) as i32).clamp(0, max);
            let changed = next != self.drawer_scroll;
            self.drawer_scroll = next;
            return changed;
        }
        self.scroll_home(x, y, lines)
    }

    /// Mouse wheel over the connection form; true when it scrolled.
    pub fn scroll_home(&mut self, x: i32, y: i32, lines: f32) -> bool {
        if self.active.is_some() || !self.home_area.contains(x, y) {
            return false;
        }
        let max = (self.home_content - self.home_area.h).max(0);
        let next = (self.home_scroll - (lines * 48.0 * self.scale) as i32).clamp(0, max);
        let changed = next != self.home_scroll;
        self.home_scroll = next;
        changed
    }

    /// The kit state of a hit target (hover, pressed).
    fn st(&self, hit: Hit) -> State {
        let hover = self.hover == Some(hit);
        State {
            hover,
            press: hover && self.press == Some(hit),
            ..State::default()
        }
    }

    /// Equal-width segments in one inset frame; the chosen one is raised.
    fn segmented(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        items: &[(String, bool, Hit)],
    ) {
        let items: Vec<(String, Option<Icon>, bool, Hit)> = items
            .iter()
            .map(|(t, on, h)| (t.clone(), None, *on, *h))
            .collect();
        self.segmented_i(cv, te, f, r, &items);
    }

    /// Segments with icons (page switchers).
    fn segmented_i(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        items: &[(String, Option<Icon>, bool, Hit)],
    ) {
        let segs: Vec<Segment> = items
            .iter()
            .map(|(label, icon, on, hit)| Segment {
                label,
                icon: *icon,
                on: *on,
                hover: self.hover == Some(*hit),
            })
            .collect();
        let cells = Kit::new(cv, te, f, self.scale).segmented(r, &segs);
        for (cell, item) in cells.into_iter().zip(items) {
            self.hits.push((cell, item.3));
        }
    }

    /// A card with rows of the given heights and dividers between them;
    /// returns the row rectangles.
    fn card(&self, cv: &mut Canvas, x: i32, y: i32, w: i32, heights: &[i32]) -> Vec<Rect> {
        kit::card_rows(cv, self.scale, x, y, w, heights)
    }

    /// The hover wash of a clickable card row.
    fn row_hover(&self, cv: &mut Canvas, r: Rect, hit: Hit) {
        if self.hover == Some(hit) {
            let p = |v: f32| (v * self.scale).round() as i32;
            cv.fill_round(
                Rect::new(r.x + p(4.0), r.y + p(3.0), r.w - p(8.0), r.h - p(6.0)),
                6.0 * self.scale,
                pal().surface_hover,
            );
        }
    }

    /// Label and second line of a card row, after an optional leading icon;
    /// `right` is the room kept for the control at the right.
    #[allow(clippy::too_many_arguments)]
    fn row_text(
        &self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        icon: Option<Icon>,
        label: &str,
        sub: &str,
        strong: bool,
        right: i32,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let mut k = Kit::new(cv, te, f, s);
        let mut x = r.x + p(16.0);
        if let Some(icon) = icon {
            let c = pal().text_muted;
            k.icon(icon, x, r.y + (r.h - p(16.0)) / 2, 16.0, c);
            x += p(30.0);
        }
        let w = r.right() - right - x;
        let font = if strong { Font::Semi } else { Font::Regular };
        let mid = r.y + r.h / 2;
        if sub.is_empty() {
            let base = k.baseline(font, size::BODY, r);
            k.text(font, size::BODY, x, base, label, pal().text, w);
        } else if r.h >= p(66.0) && k.measure(Font::Regular, size::SMALL - 0.5, sub) > w {
            let lines = k.wrap(Font::Regular, size::SMALL - 0.5, sub, w);
            let top = r.y + p(23.0);
            let lh = p(15.0);
            k.text(font, size::BODY, x, top, label, pal().text, w);
            for (i, line) in lines.iter().enumerate() {
                k.text(
                    Font::Regular,
                    size::SMALL - 0.5,
                    x,
                    top + p(16.0) + i as i32 * lh,
                    line,
                    pal().text_muted,
                    w,
                );
            }
        } else {
            k.text(font, size::BODY, x, mid - p(2.0), label, pal().text, w);
            k.text(
                Font::Regular,
                size::SMALL - 0.5,
                x,
                mid + p(14.0),
                sub,
                pal().text_muted,
                w,
            );
        }
    }

    /// A card row with a label, an optional second line and a switch.
    #[allow(clippy::too_many_arguments)]
    fn card_switch(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        label: &str,
        sub: &str,
        on: bool,
        hit: Hit,
    ) {
        self.card_switch_i(cv, te, f, r, None, label, sub, on, hit);
    }

    /// A switch row with a leading icon.
    #[allow(clippy::too_many_arguments)]
    fn card_switch_i(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        icon: Option<Icon>,
        label: &str,
        sub: &str,
        on: bool,
        hit: Hit,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        self.row_hover(cv, r, hit);
        self.row_text(cv, te, f, r, icon, label, sub, false, p(72.0));
        let st = self.st(hit);
        Kit::new(cv, te, f, s).switch(r.right() - p(52.0), r.y + (r.h - p(20.0)) / 2, on, st);
        self.hits.push((r, hit));
    }

    /// A card row that is one of several choices (a radio mark on the right).
    #[allow(clippy::too_many_arguments)]
    fn card_choice(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        label: &str,
        sub: &str,
        chosen: bool,
        hit: Hit,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        self.row_hover(cv, r, hit);
        self.row_text(cv, te, f, r, None, label, sub, chosen, p(60.0));
        let st = self.st(hit);
        Kit::new(cv, te, f, s).radio(r.right() - p(28.0), r.y + r.h / 2, chosen, st);
        self.hits.push((r, hit));
    }

    /// A one-line card row that is one of several choices.
    #[allow(clippy::too_many_arguments)]
    fn card_radio(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        label: &str,
        chosen: bool,
        hit: Hit,
    ) {
        self.card_choice(cv, te, f, r, label, "", chosen, hit);
    }

    /// A section header above a card.
    #[allow(clippy::too_many_arguments)]
    fn caption(
        &self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        y: i32,
        w: i32,
        text: &str,
    ) {
        Kit::new(cv, te, f, self.scale).section(x, y, w, text, None);
    }

    /// A section header with an action link at the right.
    #[allow(clippy::too_many_arguments)]
    fn caption_action(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        y: i32,
        w: i32,
        text: &str,
        action: &str,
        hit: Hit,
    ) {
        let hover = self.hover == Some(hit);
        let r = Kit::new(cv, te, f, self.scale).section(x, y, w, text, Some((action, hover)));
        if let Some(r) = r {
            self.hits.push((r, hit));
        }
    }

    /// A quiet line of help under a control.
    #[allow(clippy::too_many_arguments)]
    fn hint(
        &self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        y: i32,
        w: i32,
        text: &str,
    ) {
        Kit::new(cv, te, f, self.scale).text(
            Font::Regular,
            size::SMALL - 0.5,
            x + (2.0 * self.scale) as i32,
            y,
            text,
            pal().text_muted,
            w,
        );
    }

    /// Key caps and words, centred on `cy`.
    #[allow(clippy::too_many_arguments)]
    fn key_hints(
        &self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        cy: i32,
        w: i32,
        items: &[KitHint],
    ) {
        Kit::new(cv, te, f, self.scale).hints(x + (2.0 * self.scale) as i32, cy, w, items);
    }

    /// Hits of rows scrolled out of `area` must not catch clicks.
    fn clip_hits(&mut self, from: usize, area: Rect) {
        let mut i = from;
        while i < self.hits.len() {
            let r = self.hits[i].0.intersect(area);
            if r.w <= 0 || r.h <= 0 {
                self.hits.remove(i);
            } else {
                self.hits[i].0 = r;
                i += 1;
            }
        }
    }

    fn text_input(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        field: Field,
        placeholder: &str,
    ) {
        self.text_input_i(cv, te, f, r, None, field, placeholder);
    }

    /// A text field with a leading icon.
    #[allow(clippy::too_many_arguments)]
    fn text_input_i(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        icon: Option<Icon>,
        field: Field,
        placeholder: &str,
    ) {
        let s = self.scale;
        let hit = Hit::Field(field);
        let focused = self.focus == Some(field);
        let st = State {
            hover: self.hover == Some(hit),
            focus: focused,
            ..State::default()
        };
        let mut inner = Kit::new(cv, te, f, s).field_frame(r, icon, st);
        if field == Field::Quick {
            // Room for the suggestion at the right.
            inner.w -= self.home.reserve;
        }
        let size = field_text(field) * s;
        let tf = self.field(field).clone();
        let display = tf.display();
        // A saved password shows as dots, like a filled field; focusing it
        // says that typing replaces it.
        let saved = placeholder == SAVED_MASK;
        let placeholder = if saved && focused {
            "Type to replace the saved password"
        } else {
            placeholder
        };
        let base = (r.y as f32 + (r.h as f32 + te.ascent(f.ui, size) * 0.72) / 2.0).round();
        let old =
            cv.set_clip(Rect::new(inner.x - 1, r.y + 2, inner.w + 2, r.h - 4).intersect(cv.clip()));
        if display.is_empty() && !focused {
            let color = if saved {
                pal().text_secondary
            } else {
                pal().text_faint
            };
            te.draw(
                cv,
                f.ui,
                size,
                inner.x as f32,
                base,
                placeholder,
                color,
                inner.w as f32,
            );
        } else {
            let scroll = if focused {
                self.field_scroll(field, inner, te, f)
            } else {
                0.0
            };
            let x = inner.x as f32 - scroll;
            if focused && tf.all {
                let tw = te.measure(f.ui, size, &display);
                cv.fill(
                    Rect::new(
                        x as i32,
                        r.y + (6.0 * s) as i32,
                        tw.ceil() as i32 + 1,
                        r.h - (12.0 * s) as i32,
                    ),
                    pal().text_selection,
                );
            }
            if display.is_empty() {
                te.draw(
                    cv,
                    f.ui,
                    size,
                    x + (5.0 * s).round(),
                    base,
                    placeholder,
                    pal().text_faint,
                    f32::MAX,
                );
            } else {
                te.draw(cv, f.ui, size, x, base, &display, pal().text, f32::MAX);
            }
            if focused {
                let cx = x + te.measure(
                    f.ui,
                    size,
                    &display.chars().take(tf.caret).collect::<String>(),
                );
                cv.fill(
                    Rect::new(
                        cx.round() as i32,
                        r.y + (8.0 * s) as i32,
                        (1.5 * s).max(1.0).round() as i32,
                        r.h - (16.0 * s) as i32,
                    ),
                    pal().accent,
                );
            }
        }
        cv.set_clip(old);
        self.hits.push((r, hit));
        self.field_rects.push((field, inner));
    }

    /// A kit button that reports `hit`.
    fn btn(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        b: &Button,
        hit: Hit,
    ) {
        let st = self.st(hit);
        Kit::new(cv, te, f, self.scale).button(r, b, st);
        self.hits.push((r, hit));
    }

    /// The width a kit button needs.
    fn btn_w(&self, te: &mut TextEngine, f: &Fonts, b: &Button) -> i32 {
        kit::button_width(te, f, self.scale, b)
    }

    /// An icon-only button that reports `hit`.
    #[allow(clippy::too_many_arguments)]
    fn icon_btn(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        icon: Icon,
        variant: Variant,
        hit: Hit,
    ) {
        let st = self.st(hit);
        Kit::new(cv, te, f, self.scale).icon_button(r, icon, variant, st);
        self.hits.push((r, hit));
    }
}

/// Text size of a field (logical px): the Home view's quick connect field
/// is larger than the form's.
fn field_text(f: Field) -> f32 {
    if f == Field::Quick { 16.0 } else { FIELD_TEXT }
}

/// "host" or "host:port" (443 by default); None when empty.
pub(crate) fn parse_gateway(text: &str) -> Option<(String, u16)> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let t = t.trim_start_matches("https://").trim_end_matches('/');
    match t.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => {
            Some((h.to_string(), p.parse().unwrap_or(443)))
        }
        _ => Some((t.to_string(), 443)),
    }
}

fn size_index(w: u16, h: u16) -> usize {
    SIZES.iter().position(|&s| s == (w, h)).map_or(0, |i| i + 1)
}

/// A jump host and a gateway exclude each other; a jump host must parse.
fn check_jump(jump: &str, gateway: &str) -> Result<(), String> {
    if jump.is_empty() {
        return Ok(());
    }
    if !gateway.is_empty() {
        return Err("Use a gateway or a jump host, not both: clear one of them.".into());
    }
    crate::ssh_tunnel::parse(jump, "user")
        .map(drop)
        .ok_or_else(|| {
            format!("{jump:?} is not a jump host: write it as user@host or user@host:port.")
        })
}

/// Why a resolved RDP connection cannot start as configured: a jump host
/// that does not parse, or one next to a gateway. Never falls back to a
/// direct connection.
fn route_error(r: &Connection) -> Option<String> {
    if r.jump.trim().is_empty() {
        return None;
    }
    if !r.gateway.trim().is_empty() {
        return Some(format!(
            "{} has both a gateway and a jump host (from its group?): clear one of them.",
            r.name
        ));
    }
    if jump_host(r).is_none() {
        return Some(format!(
            "The jump host {:?} of {} is not user@host or user@host:port.",
            r.jump, r.name
        ));
    }
    None
}

/// The Windows user name, which OpenSSH also uses when none is given.
fn windows_user() -> String {
    std::env::var("USERNAME").unwrap_or_default()
}

/// The jump host of a resolved RDP connection, with its key file.
fn jump_host(r: &Connection) -> Option<crate::ssh_tunnel::JumpHost> {
    let mut j = crate::ssh_tunnel::parse(&r.jump, &windows_user())?;
    let key = r.ssh_key.trim();
    j.key_file = (!key.is_empty()).then(|| std::path::PathBuf::from(key));
    Some(j)
}

impl Ui {
    /// The terminal launch of a resolved SSH connection.
    fn ssh_launch(&self, r: &Connection) -> Result<crate::ssh_launch::Launch, String> {
        let key = r.ssh_key.trim();
        let key = (!key.is_empty()).then(|| std::path::Path::new(key));
        let jump = Some(r.jump.trim()).filter(|j| !j.is_empty());
        crate::ssh_launch::launch_for(&r.name, &r.host, r.port, &r.user, key, jump)
    }

    /// The session for a resolved RDP connection, or a message why its
    /// route (jump host, gateway) cannot work.
    pub(super) fn checked_session(
        &mut self,
        r: &Connection,
        password: &str,
        app: Option<&AppEntry>,
    ) -> Option<Action> {
        if let Some(e) = route_error(r) {
            self.set_message(e, Tone::Danger);
            return None;
        }
        Some(session_action(r, password, app))
    }

    /// Opens a resolved SSH connection in a terminal and notes it as used.
    pub(super) fn open_ssh(&mut self, r: &Connection) -> Option<Action> {
        match self.ssh_launch(r) {
            Ok(l) => {
                self.set_message(
                    format!("Opening SSH to {} in a terminal…", r.host),
                    Tone::Muted,
                );
                self.mark_opened(&r.name, &r.host);
                Some(Action::OpenSsh(l))
            }
            Err(e) => {
                self.set_message(e, Tone::Danger);
                None
            }
        }
    }
}

/// The Connect action for a resolved connection; with `app`, a RemoteApp
/// session that starts it (the app sizes the desktop to the monitors).
fn session_action(r: &Connection, password: &str, app: Option<&AppEntry>) -> Action {
    let mut cfg = rdp::Config::new(&r.host, &r.user, password);
    cfg.port = r.port;
    cfg.remote_app = app.map(AppEntry::remote_app);
    cfg.license_store = crate::settings::license_dir();
    cfg.bitmap_cache_dir = crate::settings::bitmap_cache_dir(&r.host, r.port);
    // Opt-in per connection; never inherited from a group.
    cfg.legacy_security = r.legacy_security;
    cfg.admin_console = r.admin_console;
    let trim_opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    };
    cfg.alternate_shell = trim_opt(&r.alternate_shell);
    cfg.working_dir = trim_opt(&r.working_dir);
    #[cfg(windows)]
    if r.kerberos {
        cfg.auth = Some(crate::sspi::factory());
    }
    #[cfg(target_os = "macos")]
    if r.kerberos {
        cfg.auth = Some(crate::macos::auth_factory());
    }
    if let Some(gw) = parse_gateway(&r.gateway) {
        let gw_user = {
            let u = r.gateway_user.trim();
            if u.is_empty() { r.user.as_str() } else { u }
        };
        let gw_pass = r.gateway_password.as_deref().unwrap_or(password);
        let mut g = rdp::GatewayConfig::new(&gw.0, gw_user, gw_pass);
        g.port = gw.1;
        if r.gateway_rpc {
            g.transport = rdp::gateway::GatewayTransport::Rpc;
        }
        cfg.gateway = Some(g);
    }
    let fit = r.width == 0 && app.is_none();
    if r.width != 0 {
        cfg.width = r.width;
        cfg.height = r.height;
    }
    // A gateway wins over a jump host (the editor allows only one).
    let jump = cfg
        .gateway
        .is_none()
        .then(|| jump_host(r))
        .flatten()
        .map(Box::new);
    Action::Connect {
        name: r.name.clone(),
        cfg: Box::new(cfg),
        fit,
        opts: Box::new(r.options.clone()),
        apps: if app.is_some() {
            r.apps.clone()
        } else {
            Vec::new()
        },
        jump,
    }
}

/// Layouts the editor offers for the session (RDP-68): KLID and name.
pub const SERVER_LAYOUTS: [(u32, &str); 10] = [
    (0x0000_0407, "German"),
    (0x0000_0807, "German (Switzerland)"),
    (0x0000_0409, "English (US)"),
    (0x0000_0809, "English (UK)"),
    (0x0000_040C, "French"),
    (0x0000_0410, "Italian"),
    (0x0000_040A, "Spanish"),
    (0x0000_0816, "Portuguese"),
    (0x0000_0413, "Dutch"),
    (0x0000_0411, "Japanese"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use samples::sample_apps_session;

    #[test]
    fn tab_stays_in_the_master_password_panel() {
        let mut m = sample(false);
        m.activate(Hit::SavePassword); // no vault yet: opens the set-master panel
        assert!(m.vault_setup);
        assert_eq!(m.focus, Some(Field::Master));
        m.key(Key::Tab);
        assert_eq!(m.focus, Some(Field::MasterConfirm));
        m.key(Key::Tab);
        assert_eq!(m.focus, Some(Field::Master));
        m.key(Key::BackTab);
        assert_eq!(m.focus, Some(Field::MasterConfirm));

        let mut locked = Ui::new(Store::locked_sample(), 1.0);
        locked.key(Key::Tab);
        assert_eq!(locked.focus, Some(Field::Master));
    }

    #[test]
    fn port_switches_follow_the_rows_and_go_live_in_a_session() {
        let local: Vec<String> = ["COM3", "LPT1"].map(String::from).to_vec();
        assert_eq!(
            port_rows(&local, &["COM7".into(), "COM3".into()]),
            ["COM3", "LPT1", "COM7"]
        );
        // Editor: rows are this PC's ports, then chosen ones it lacks.
        let mut m = sample_ports(false); // local COM3 COM4 LPT1; chosen COM3 COM7
        m.activate(Hit::FormPort(2)); // LPT1 on
        m.activate(Hit::FormPort(0)); // COM3 off
        m.activate(Hit::FormPort(3)); // COM7 (unplugged) off
        assert_eq!(m.opts.ports, ["LPT1"]);
        // Panel: a switch is a live change for that session.
        let mut m = sample_ports(true); // COM3 shared
        match m.activate(Hit::Port(1, 1)) {
            Some(Action::SetPort(1, name, true)) => assert_eq!(name, "COM4"),
            _ => panic!("expected SetPort on"),
        }
        match m.activate(Hit::Port(1, 0)) {
            Some(Action::SetPort(1, name, false)) => assert_eq!(name, "COM3"),
            _ => panic!("expected SetPort off"),
        }
        assert_eq!(m.tab_mut(1).unwrap().ports, ["COM4"]);
        assert!(m.activate(Hit::Port(1, 9)).is_none(), "no such row");
    }

    #[test]
    fn the_ports_card_shows_only_when_there_are_ports() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        let painted = |m: &mut Ui, te: &mut TextEngine| {
            let (w, h) = (1320usize, 2400usize);
            let mut px = vec![0u32; w * h];
            m.paint(&mut Canvas::new(&mut px, w, h), te, &fonts);
            m.hits
                .iter()
                .filter(|(_, h)| matches!(h, Hit::FormPort(_) | Hit::Port(..)))
                .count()
        };
        assert_eq!(
            painted(&mut sample_form(3), &mut te),
            0,
            "no ports: no card"
        );
        assert_eq!(painted(&mut sample_ports(false), &mut te), 4);
        assert_eq!(painted(&mut sample_ports(true), &mut te), 3);
    }

    #[test]
    fn tab_skips_hidden_fields_of_a_group_form() {
        let mut m = sample_group();
        m.focus = Some(Field::Name);
        m.key(Key::Tab);
        assert_eq!(
            m.focus,
            Some(Field::GroupPath),
            "groups have no host or port"
        );
    }

    #[test]
    fn a_tall_form_scrolls_and_hidden_rows_take_no_clicks() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        let mut m = sample(false);
        m.select(2); // top level, no inheritance: every row shown
        m.form_page = 2; // Experience: the tallest page
        m.opts.keyboard = KeyboardMode::Auto; // with the server layout list
        let (w, h) = (1100usize, 520usize);
        let mut px = vec![0u32; w * h];
        m.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
        assert!(
            m.home_content > m.home_area.h,
            "form taller than the window"
        );
        let inside = |m: &Ui| {
            m.hits
                .iter()
                .all(|(r, h)| !matches!(h, Hit::Connect) || r.y >= m.home_area.y)
        };
        let (cx, cy) = (m.home_area.x + 50, m.home_area.y + 50);
        assert!(m.scroll_home(cx, cy, -100.0), "scrolls down");
        m.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
        assert_eq!(
            m.home_scroll,
            m.home_content - m.home_area.h,
            "clamped at the end"
        );
        assert!(inside(&m));
        assert!(
            m.hits
                .iter()
                .any(|(_, h)| *h == Hit::FormServerLayout(SERVER_LAYOUTS.len())),
            "the last row is reachable"
        );
        assert!(m.scroll_home(cx, cy, 100.0));
        assert_eq!(m.home_scroll, 0);
        assert!(!m.scroll_home(cx, cy, 5.0), "already at the top");
    }

    /// `session_size_for` (used to size the remote desktop before a paint)
    /// matches the area `paint` gives the picture, with and without the
    /// panel, at 100 and 150 %.
    #[test]
    fn session_size_matches_the_painted_area() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        for (scale, drawer) in [(1.0, true), (1.0, false), (1.5, true), (1.5, false)] {
            let mut m = sample(true);
            m.scale = scale;
            m.drawer = drawer;
            let (w, h) = (1500usize, 940usize);
            let mut px = vec![0u32; w * h];
            m.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
            let (_, area) = m.session_area.expect("connected tab shows the picture");
            assert_eq!(
                m.session_size_for(w as i32, h as i32),
                (area.w, area.h),
                "scale {scale}, panel {drawer}"
            );
        }
    }

    #[test]
    fn gateway_text_parses() {
        assert_eq!(parse_gateway(""), None);
        assert_eq!(
            parse_gateway("rdg.example.com"),
            Some(("rdg.example.com".into(), 443))
        );
        assert_eq!(
            parse_gateway("https://rdg:8443/"),
            Some(("rdg".into(), 8443))
        );
    }

    #[test]
    fn quit_question_blocks_everything_else() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        let mut m = sample(true);
        m.confirm_exit = Some(2);
        let (w, h) = (1000usize, 700usize);
        let mut px = vec![0u32; w * h];
        m.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
        assert!(
            m.session_area.is_none(),
            "no session picture under the dialog"
        );
        assert!(
            m.hits
                .iter()
                .all(|(_, h)| matches!(h, Hit::Modal | Hit::ExitConfirm | Hit::ExitCancel))
        );
        assert!(
            m.key(Key::Esc).is_none() && m.confirm_exit.is_none(),
            "Esc stays"
        );
    }

    #[test]
    fn full_screen_bar_hides_and_shows_at_the_top_edge() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        let mut m = sample_panel(0, true);
        m.drawer = false;
        m.session_focus = true; // the session has the keyboard: bar hidden
        let (w, h) = (1000usize, 700usize);
        let mut px = vec![0u32; w * h];
        m.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
        let (_, area) = m.session_area.unwrap();
        assert_eq!(
            (area.y, area.h),
            (0, h as i32),
            "the session gets the whole screen"
        );
        assert_eq!(m.session_size_for(w as i32, h as i32), (w as i32, h as i32));
        assert!(m.overlay_hit(500, 30).is_none(), "hidden: the picture's");
        // The bar floats over the picture: showing it repaints only its
        // rectangle, never the window.
        assert!(!m.mouse_move(500, 1), "the top edge reveals the bar");
        assert!(m.take_overlay_damage().is_some());
        assert!(m.over_overlay(500, 30), "the bar takes the pointer");
        m.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
        assert_eq!(
            m.session_area.unwrap().1,
            area,
            "the remote size does not change"
        );
        m.mouse_move(500, 300);
        assert!(
            m.take_overlay_damage().is_some(),
            "leaving the bar hides it"
        );
        assert!(!m.over_overlay(500, 30));
    }

    #[test]
    fn touch_switch_toggles_and_survives_a_speed_preset() {
        let mut m = sample(false);
        assert!(m.opts.quality.touch, "on by default");
        m.activate(Hit::FormExperience(6));
        assert!(!m.opts.quality.touch);
        assert!(m.opts.quality.visual_styles, "row 5 untouched");
        m.activate(Hit::FormPreset(PRESETS.len() - 1)); // Modem
        assert_eq!(m.opts.quality.connection, 1);
        assert!(!m.opts.quality.touch, "a speed preset keeps the choice");
        m.activate(Hit::FormExperience(6));
        assert!(m.opts.quality.touch);
    }

    #[test]
    fn video_switch_toggles_and_survives_a_speed_preset() {
        let mut m = sample(false);
        assert!(!m.opts.quality.video, "off by default");
        m.activate(Hit::FormGraphics(VIDEO_SWITCH));
        assert!(m.opts.quality.video);
        assert!(m.opts.quality.gfx, "GFX stays chosen");
        m.activate(Hit::FormPreset(PRESETS.len() - 1)); // Modem
        assert!(m.opts.quality.video, "a speed preset keeps the choice");
        m.activate(Hit::FormGraphics(0));
        assert!(
            !m.opts.quality.gfx && m.opts.quality.video,
            "bitmaps keep it"
        );
        m.activate(Hit::FormGraphics(VIDEO_SWITCH));
        assert!(!m.opts.quality.video);
    }

    #[test]
    fn udp_switch_toggles_and_survives_a_speed_preset() {
        let mut m = sample(false);
        assert!(!m.opts.quality.udp, "off by default");
        m.activate(Hit::FormUdp);
        assert!(m.opts.quality.udp);
        m.activate(Hit::FormPreset(0));
        assert!(m.opts.quality.udp, "a speed preset keeps the choice");
        m.activate(Hit::FormUdp);
        assert!(!m.opts.quality.udp);
    }

    #[test]
    fn touch_needs_no_reconnect() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        let banner = |m: &mut Ui, te: &mut TextEngine| {
            let (w, h) = (1320usize, 1500usize);
            let mut px = vec![0u32; w * h];
            m.paint(&mut Canvas::new(&mut px, w, h), te, &fonts);
            m.hits.iter().any(|(_, h)| *h == Hit::Reconnect(1))
        };
        let mut m = sample_panel(2, false);
        assert!(banner(&mut m, &mut te), "wallpaper changed: reconnect");
        let t = m.tab_mut(1).unwrap();
        t.quality = t.quality_live;
        t.quality.touch = !t.quality_live.touch;
        assert!(!banner(&mut m, &mut te), "touch applies live");
    }

    /// Clicks the centre of the first hit rectangle for `hit`.
    fn click(m: &mut Ui, te: &mut TextEngine, fonts: &Fonts, hit: Hit) -> Option<Action> {
        let (w, h) = (1320usize, 860usize);
        let mut px = vec![0u32; w * h];
        m.paint(&mut Canvas::new(&mut px, w, h), te, fonts);
        let r = m
            .hits
            .iter()
            .rev()
            .find(|(_, x)| *x == hit)
            .map(|(r, _)| *r)
            .unwrap_or_else(|| panic!("{hit:?} not painted"));
        let (x, y) = (r.x + r.w / 2, r.y + r.h / 2);
        m.mouse_move(x, y);
        m.mouse_down(x, y, te, fonts);
        m.mouse_up(x, y)
    }

    /// RDP-73: the Advanced page's legacy security switch is off by
    /// default, saved per connection and passed to the session; a group's
    /// editor has none.
    #[test]
    fn legacy_security_switch_is_per_connection() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        let mut m = sample(false);
        let name = m.store.connections[0].name.clone();
        click(&mut m, &mut te, &fonts, Hit::Row(0));
        click(&mut m, &mut te, &fonts, Hit::FormPage(4));
        assert!(!m.legacy_security);
        click(&mut m, &mut te, &fonts, Hit::FormLegacySecurity);
        click(&mut m, &mut te, &fonts, Hit::Save);
        let c = m
            .store
            .connections
            .iter()
            .find(|c| c.name == name)
            .unwrap()
            .clone();
        assert!(c.legacy_security);
        let Action::Connect { cfg, .. } = session_action(&m.store.resolve(&c), "pw", None) else {
            panic!("expected Connect");
        };
        assert!(cfg.legacy_security);
        m.select_group(0);
        let mut px = vec![0u32; 1320 * 860];
        m.paint(&mut Canvas::new(&mut px, 1320, 860), &mut te, &fonts);
        assert!(m.hits.iter().all(|(_, h)| *h != Hit::FormLegacySecurity));
    }

    #[test]
    fn a_click_on_an_app_row_launches_it() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        let mut m = sample(false);
        // No session yet: a RemoteApp connection for Planner, saved password.
        let Some(Action::Connect { cfg, apps, fit, .. }) =
            click(&mut m, &mut te, &fonts, Hit::AppRow(3, 1))
        else {
            panic!("expected Connect");
        };
        assert_eq!(cfg.remote_app.as_ref().unwrap().program, "||Planner");
        assert_eq!(cfg.password, "sample");
        assert_eq!(apps.len(), 3);
        assert!(!fit);
        // With its session up (or connecting), the same click starts the
        // app in it: no new logon.
        sample_apps_session(&mut m, false);
        match click(&mut m, &mut te, &fonts, Hit::AppRow(3, 2)) {
            Some(Action::ExecApp(3, app)) => assert_eq!(app.name, "Expense report"),
            _ => panic!("expected ExecApp"),
        }
        m.tab_mut(3).unwrap().state = TabState::Connecting;
        assert!(matches!(
            click(&mut m, &mut te, &fonts, Hit::AppRow(3, 0)),
            Some(Action::ExecApp(3, _))
        ));
        // Ended: a new session again.
        m.tab_mut(3).unwrap().state = TabState::Ended("x".into());
        assert!(matches!(
            click(&mut m, &mut te, &fonts, Hit::AppRow(3, 0)),
            Some(Action::Connect { .. })
        ));
        // The connection row still opens the editor.
        assert!(click(&mut m, &mut te, &fonts, Hit::Row(3)).is_none());
        assert_eq!((m.selected, m.active), (Some(3), None));
        // The session tab launches too.
        m.tab_mut(3).unwrap().state = TabState::Connected {
            width: 1,
            height: 1,
            bpp: 32,
        };
        m.active = Some(3);
        assert!(matches!(
            click(&mut m, &mut te, &fonts, Hit::TabLaunch(3, 1)),
            Some(Action::ExecApp(3, a)) if a.program == "||Planner"
        ));
        assert!(matches!(
            click(&mut m, &mut te, &fonts, Hit::RailClose(3, 0x2002)),
            Some(Action::RailClose(3, 0x2002))
        ));
    }

    /// RDP-119: locking puts open sessions out of reach (no tab, no
    /// picture, no clicks or keys into them) until the vault opens, then
    /// shows the session that was in front again.
    #[test]
    fn locking_puts_open_sessions_out_of_reach() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        let mut m = sample(true);
        let front = m.active;
        assert!(front.is_some());
        let ids: Vec<u64> = m.tabs.iter().map(|t| t.id).collect();
        assert!(!ids.is_empty());
        m.session_focus = true;
        m.store.vault_sample();
        m.store.lock();
        m.vault_locked();
        assert!(m.screen_locked());
        assert_eq!(m.active, None);
        assert!(!m.keys_to_session());
        assert!(m.session_input_blocked());

        let mut px = vec![0u32; 1320 * 860];
        m.paint(&mut Canvas::new(&mut px, 1320, 860), &mut te, &fonts);
        assert!(
            m.hits
                .iter()
                .all(|(_, h)| !matches!(h, Hit::Tab(_) | Hit::CloseTab(_) | Hit::Session(_))),
            "a session shows while locked"
        );
        assert!(m.hits.iter().any(|(_, h)| *h == Hit::Unlock));
        assert!(m.session_area.is_none());

        // Neither shortcuts nor stale clicks bring a session forward.
        for k in [Key::NextTab, Key::PrevTab, Key::Palette, Key::New] {
            assert!(m.key(k).is_none());
            assert_eq!(m.active, None);
        }
        assert!(m.palette.is_none());
        for &id in &ids {
            assert!(m.activate(Hit::Tab(id)).is_none());
            assert!(m.activate(Hit::CloseTab(id)).is_none());
            assert!(m.activate(Hit::Reconnect(id)).is_none());
        }
        assert_eq!(m.active, None);
        // A session that opens while locked stays behind the lock.
        m.open_tab(99, "Late".into(), "late.lab".into(), true);
        assert_eq!(m.active, None);
        m.close_tab(99);

        // The master password can still be typed.
        m.key(Key::Char('p'));
        m.key(Key::Char('w'));
        assert_eq!(m.field(Field::Master).text, "pw");

        m.vault_opened();
        assert!(!m.screen_locked());
        assert_eq!(m.active, front);
        m.paint(&mut Canvas::new(&mut px, 1320, 860), &mut te, &fonts);
        assert!(m.hits.iter().any(|(_, h)| matches!(h, Hit::Tab(_))));
    }

    #[test]
    fn ctrl_c_and_ctrl_x_copy_a_field_but_never_the_password() {
        let mut m = sample(false);
        m.focus = Some(Field::Host);
        m.field_mut(Field::Host).set("host.corp");
        assert!(matches!(m.key(Key::Copy), Some(Action::CopyText(t)) if t == "host.corp"));
        assert!(matches!(m.key(Key::Cut), Some(Action::CopyText(t)) if t == "host.corp"));
        assert!(m.field(Field::Host).text.is_empty());

        m.focus = Some(Field::Password);
        m.field_mut(Field::Password).set("pw");
        assert!(m.key(Key::Copy).is_none());
        assert!(m.key(Key::Cut).is_none());
        assert_eq!(m.field(Field::Password).text, "pw");
    }

    #[test]
    fn an_app_without_a_password_asks_for_it() {
        let mut m = sample(false);
        m.store.connections[3].password = None;
        assert!(m.launch_app(3, 0).is_none());
        assert_eq!(m.selected, Some(3));
        assert_eq!(m.focus, Some(Field::Password));
        let msg = m.message.clone().unwrap().0;
        assert_eq!(
            msg,
            "Type the password for Office apps, then click Ledger again."
        );
        // Typed into its form: the next click connects with it.
        m.field_mut(Field::Password).set("typed");
        match m.launch_app(3, 0) {
            Some(Action::Connect { cfg, .. }) => assert_eq!(cfg.password, "typed"),
            _ => panic!("expected Connect"),
        }
    }

    #[test]
    fn apps_are_added_and_removed_in_the_editor() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        let mut m = sample(false);
        m.select(2);
        // Desktop: the apps card is there too, its fields in the tab order
        // (apps are the connection's whatever it opens).
        assert!(m.form_order().contains(&Field::AppProgram));
        click(&mut m, &mut te, &fonts, Hit::FormOpens(1));
        assert_eq!(m.opens, Opens::Apps);
        assert!(m.form_order().contains(&Field::AppProgram));
        // Saving Apps without an app says what to do.
        assert!(m.form().unwrap_err().contains("Add at least one app"));
        click(&mut m, &mut te, &fonts, Hit::FormAddApp);
        assert!(m.apps.is_empty());
        assert!(
            m.message
                .clone()
                .unwrap()
                .0
                .starts_with("Type the program first")
        );
        m.field_mut(Field::AppProgram)
            .set(r"C:\Windows\notepad.exe");
        click(&mut m, &mut te, &fonts, Hit::FormAddApp);
        m.field_mut(Field::AppProgram).set("||calc");
        m.field_mut(Field::AppName).set("Calculator");
        m.field_mut(Field::AppArgs).set("/x");
        assert!(m.key(Key::Enter).is_none(), "Enter in the add row adds");
        let names: Vec<&str> = m.apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["Notepad", "Calculator"]);
        assert_eq!(m.apps[1].args, "/x");
        assert!(m.field(Field::AppProgram).text.is_empty(), "the row clears");
        // The same name twice is refused in plain words.
        m.field_mut(Field::AppProgram).set("notepad.exe");
        click(&mut m, &mut te, &fonts, Hit::FormAddApp);
        assert_eq!(m.apps.len(), 2);
        assert!(
            m.message
                .clone()
                .unwrap()
                .0
                .contains("already an app called Notepad")
        );
        m.field_mut(Field::AppProgram).set(&"x".repeat(261));
        m.field_mut(Field::AppName).set("Long");
        assert!(m.form_add_app().unwrap_err().contains("260 characters"));
        // Remove, then save: the store keeps the change.
        click(&mut m, &mut te, &fonts, Hit::FormRemoveApp(0));
        assert_eq!(m.apps.len(), 1);
        let c = m.form().unwrap();
        assert_eq!(
            (c.opens, c.apps[0].program.as_str()),
            (Opens::Apps, "||calc")
        );
        // Back to Desktop keeps the list, but connects a desktop.
        click(&mut m, &mut te, &fonts, Hit::FormOpens(0));
        assert_eq!(m.opens, Opens::Desktop);
        m.field_mut(Field::Password).set("pw");
        match m.connect() {
            Some(Action::Connect { cfg, .. }) => assert!(cfg.remote_app.is_none()),
            _ => panic!("expected Connect"),
        }
        // Saved that way, the app stays listed under it and starts.
        m.save();
        assert_eq!(m.store.connections[2].opens, Opens::Desktop);
        assert!(m.rows().iter().any(|r| matches!(r, Row::App(2, 0))));
        assert!(matches!(
            click(&mut m, &mut te, &fonts, Hit::AppRow(2, 0)),
            Some(Action::Connect { cfg, .. }) if cfg.remote_app.is_some()
        ));
    }

    /// RDP-38: "Opens" decides only what Connect does. A desktop
    /// connection with apps lists them (sidebar, palette) and each starts
    /// its own RemoteApp session; Connect still opens the desktop.
    #[test]
    fn a_desktop_connection_lists_its_apps_and_connects_the_desktop() {
        let mut m = sample(false);
        let c = &mut m.store.connections[2];
        assert_eq!(c.opens, Opens::Desktop);
        c.password = Some("pw".into());
        c.apps.push(AppEntry {
            name: "Event viewer".into(),
            program: "eventvwr.msc".into(),
            ..Default::default()
        });
        assert!(m.rows().iter().any(|r| matches!(r, Row::App(2, 0))));
        // While filtering too.
        m.field_mut(Field::Filter).set("event");
        assert!(matches!(
            m.rows().as_slice(),
            [Row::Conn(2, 0), Row::App(2, 0)]
        ));
        m.field_mut(Field::Filter).set("");
        let cmds: Vec<_> = m.palette_entries().into_iter().map(|e| e.cmd).collect();
        assert!(cmds.contains(&palette::Command::ConnectApp(2, 0)));
        // The app row starts the app in a RemoteApp session.
        match m.launch_app(2, 0) {
            Some(Action::Connect { cfg, .. }) => assert_eq!(
                cfg.remote_app.as_ref().map(|a| a.program.as_str()),
                Some("eventvwr.msc")
            ),
            _ => panic!("expected a RemoteApp Connect"),
        }
        // Connect opens the desktop.
        m.select(2);
        match m.connect() {
            Some(Action::Connect { cfg, .. }) => assert!(cfg.remote_app.is_none()),
            _ => panic!("expected Connect"),
        }
        // Opens Apps: Connect starts the first app instead.
        m.opens = Opens::Apps;
        match m.connect() {
            Some(Action::Connect { cfg, .. }) => assert!(cfg.remote_app.is_some()),
            _ => panic!("expected Connect"),
        }
    }

    #[test]
    fn ssh_connections_are_edited_and_open_a_terminal() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        let mut m = sample(false);
        m.new_connection_in("");
        assert_eq!(m.field(Field::Port).text, "3389");
        click(&mut m, &mut te, &fonts, Hit::FormProtocol(1));
        assert_eq!(m.field(Field::Port).text, "22", "the port follows the type");
        // No password, gateway or apps for SSH; the key file and a jump
        // host (ssh -J) instead.
        let order = m.form_order();
        assert!(order.contains(&Field::SshKey) && order.contains(&Field::Jump));
        for f in [Field::Password, Field::Gateway, Field::AppProgram] {
            assert!(!order.contains(&f), "{f:?}");
        }
        m.field_mut(Field::Host).set("-oProxyCommand=calc");
        assert!(m.form().is_err(), "an option is not a host");
        m.field_mut(Field::Host).set("web1.lab");
        assert!(m.form().is_ok(), "no user: ssh uses the Windows one");
        m.field_mut(Field::User).set("ops");
        let c = m.form().unwrap();
        assert_eq!(
            (c.protocol, c.port, c.password.clone()),
            (Protocol::Ssh, 22, None)
        );
        // Connect opens the terminal (or says how to install OpenSSH).
        match m.connect() {
            Some(Action::OpenSsh(l)) => {
                let args: Vec<String> = l
                    .args
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect();
                #[cfg(not(target_os = "macos"))]
                assert!(args.ends_with(&["-l", "ops", "--", "web1.lab"].map(String::from)));
                #[cfg(target_os = "macos")]
                {
                    assert_eq!(l.program, std::path::PathBuf::from("/usr/bin/osascript"));
                    assert!(args[1].contains("'-l' 'ops' '--' 'web1.lab'"));
                }
            }
            None => assert_eq!(m.message.clone().unwrap().0, crate::ssh_launch::NO_SSH),
            _ => panic!("expected OpenSsh"),
        }
        click(&mut m, &mut te, &fonts, Hit::FormProtocol(0));
        assert_eq!(m.field(Field::Port).text, "3389");
        m.field_mut(Field::Port).set("2222");
        click(&mut m, &mut te, &fonts, Hit::FormProtocol(1));
        assert_eq!(m.field(Field::Port).text, "2222", "a port of its own stays");
    }

    #[test]
    fn a_jump_host_goes_with_the_rdp_connection() {
        let mut m = sample(false);
        m.select(2);
        m.field_mut(Field::Jump).set("ops@bastion:2222");
        m.field_mut(Field::SshKey).set(r"C:\keys\id");
        assert!(m.form_order().contains(&Field::SshKey));
        let c = m.form().unwrap();
        assert_eq!(c.jump, "ops@bastion:2222");
        match session_action(&m.store.resolve(&c), "pw", None) {
            Action::Connect {
                jump: Some(j), cfg, ..
            } => {
                assert_eq!(j.label(), "ops@bastion:2222");
                assert_eq!(
                    j.key_file.as_deref(),
                    Some(std::path::Path::new(r"C:\keys\id"))
                );
                assert!(cfg.gateway.is_none());
            }
            _ => panic!("expected Connect through the jump host"),
        }
        // A route that cannot work never falls back to a direct one.
        let mut both = c.clone();
        both.gateway = "rdg.corp".into();
        assert!(m.checked_session(&both, "pw", None).is_none());
        let mut bad = c.clone();
        bad.jump = "ops@bastion:x".into();
        assert!(m.checked_session(&bad, "pw", None).is_none());
        assert!(m.message.clone().unwrap().0.contains("is not user@host"));
        m.field_mut(Field::Gateway).set("rdg.corp");
        assert!(m.form().unwrap_err().contains("not both"));
        m.field_mut(Field::Gateway).set("");
        m.field_mut(Field::Jump).set("-oProxyCommand=x");
        assert!(m.form().is_err());
    }

    #[test]
    fn fit_to_window_hint_fits_without_truncation() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return; // no UI font on this machine (headless CI)
        };
        for panel_w in [sidebar::PANEL_MIN, DRAWER_W, 360.0] {
            for scale in [1.0, 1.5] {
                let card_w = (panel_w * scale).round() as i32 - (24.0 * scale).round() as i32;
                for mode in DisplayMode::ALL {
                    let hint = mode.hint();
                    let measured = te.measure(fonts.ui, (size::SMALL - 0.5) * scale, hint);
                    assert!(
                        measured <= card_w as f32,
                        "hint {hint:?} width {measured} exceeds {card_w} at panel_w={panel_w}, scale={scale}"
                    );

                    let mut m = sample_panel(1, false);
                    m.panel_w = panel_w;
                    m.scale = scale;
                    m.tab_mut(1).unwrap().display_mode = mode;
                    let (w, h) = ((1320.0 * scale) as usize, (860.0 * scale) as usize);
                    let mut px = vec![0u32; w * h];
                    let mut cv = Canvas::new(&mut px, w, h);
                    m.paint(&mut cv, &mut te, &fonts);

                    for (i, dm) in DisplayMode::ALL.iter().enumerate() {
                        let seg_rect = m
                            .hits
                            .iter()
                            .find(|(_, hit)| *hit == Hit::DisplayMode(1, i))
                            .map(|(r, _)| *r)
                            .unwrap_or_else(|| {
                                panic!("DisplayMode({i}) segment should be painted")
                            });
                        assert!(m.drawer_area.contains(seg_rect.x + 1, seg_rect.y + 1));
                        let seg_w = te.measure(fonts.semi, size::SMALL * scale, dm.label());
                        assert!(
                            seg_w <= seg_rect.w as f32,
                            "segment {:?} width {seg_w} exceeds {} at panel_w={panel_w}, scale={scale}",
                            dm.label(),
                            seg_rect.w
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn display_mode_controls_switch_panel_and_editor() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        let mut m = sample(false);
        click(&mut m, &mut te, &fonts, Hit::Row(2));
        click(&mut m, &mut te, &fonts, Hit::FormPage(1));
        click(&mut m, &mut te, &fonts, Hit::FormDisplayMode(1));
        assert_eq!(m.opts.display_mode, DisplayMode::SmartSize);
        click(&mut m, &mut te, &fonts, Hit::Save);
        assert_eq!(
            m.store.connections[2].options.display_mode,
            DisplayMode::SmartSize
        );
        let Action::Connect { opts, .. } =
            session_action(&m.store.resolve(&m.store.connections[2]), "pw", None)
        else {
            panic!("expected Connect");
        };
        assert_eq!(opts.display_mode, DisplayMode::SmartSize);

        let mut p = sample_panel(1, false);
        assert!(matches!(
            click(&mut p, &mut te, &fonts, Hit::DisplayMode(1, 1)),
            Some(Action::SetDisplayMode(1, DisplayMode::SmartSize))
        ));
        assert_eq!(p.tab_mut(1).unwrap().display_mode, DisplayMode::SmartSize);
        assert!(matches!(
            click(&mut p, &mut te, &fonts, Hit::DisplayMode(1, 2)),
            Some(Action::SetDisplayMode(1, DisplayMode::Actual))
        ));
        assert_eq!(p.tab_mut(1).unwrap().display_mode, DisplayMode::Actual);
        assert!(matches!(
            click(&mut p, &mut te, &fonts, Hit::DisplayMode(1, 0)),
            Some(Action::SetDisplayMode(1, DisplayMode::Resize))
        ));
        assert_eq!(p.tab_mut(1).unwrap().display_mode, DisplayMode::Resize);
    }

    #[test]
    fn no_excel_placeholder_in_ui_strings() {
        let excel = concat!("||", "Excel");
        assert!(editor::APP_PROGRAM_PLACEHOLDER.contains("||Ledger"));
        assert!(!editor::APP_PROGRAM_PLACEHOLDER.contains(excel));

        let mut m = sample(false);
        m.select(2);
        m.opens = Opens::Apps;
        m.field_mut(Field::AppProgram).set("");
        let err = m.form_add_app().unwrap_err();
        assert!(err.contains("||Ledger"), "expected ||Ledger in: {err}");
        assert!(
            !err.contains(excel),
            "unexpected Excel placeholder in: {err}"
        );

        for (name, src) in [
            ("ui.rs", include_str!("ui.rs")),
            ("ui/editor.rs", include_str!("ui/editor.rs")),
            ("ui/settings.rs", include_str!("ui/settings.rs")),
            ("ui/dialogs.rs", include_str!("ui/dialogs.rs")),
            ("ui/tabs.rs", include_str!("ui/tabs.rs")),
            ("ui/samples.rs", include_str!("ui/samples.rs")),
        ] {
            assert!(!src.contains(excel), "{name} still contains {excel}");
        }
    }

    #[test]
    fn settings_security_trusted_hosts_and_recording_controls_work() {
        let mut m = sample(false);
        assert!(matches!(
            m.activate(Hit::OpenSettings),
            Some(Action::RefreshKnownHosts)
        ));
        assert!(m.settings_open);

        assert!(matches!(
            m.activate(Hit::VerifyOsCa),
            Some(Action::SetVerifyOsCa(true))
        ));
        m.verify_os_ca = true;
        assert!(matches!(
            m.activate(Hit::VerifyOsCa),
            Some(Action::SetVerifyOsCa(false))
        ));

        assert!(m.activate(Hit::ForgetKnownHost(0)).is_none());
        m.known_hosts = Ok(vec![
            crate::known_hosts::KnownEntry {
                key: "10.0.0.15:3389".into(),
                kind: crate::known_hosts::HostKind::Rdp,
                host: "10.0.0.15".into(),
                port: 3389,
                fingerprint: "ab".repeat(32),
            },
            crate::known_hosts::KnownEntry {
                key: "ssh:bastion.corp.example:22".into(),
                kind: crate::known_hosts::HostKind::Ssh,
                host: "bastion.corp.example".into(),
                port: 22,
                fingerprint: "SHA256:k3Vq0Zp8yR2mXwT6cB1nH4sL9eJ7aU5dG0fK2iO3vQw".into(),
            },
        ]);
        match m.activate(Hit::ForgetKnownHost(1)) {
            Some(Action::ForgetKnownHost(k)) => assert_eq!(k, "ssh:bastion.corp.example:22"),
            _ => panic!("expected ForgetKnownHost"),
        }
        assert!(m.activate(Hit::ForgetKnownHost(2)).is_none());

        assert!(matches!(
            m.activate(Hit::PickRecordingDir),
            Some(Action::PickRecordingDir)
        ));
        assert!(matches!(
            m.activate(Hit::ResetRecordingDir),
            Some(Action::ResetRecordingDir)
        ));
        for (i, &fps) in crate::settings::RECORDING_FPS.iter().enumerate() {
            match m.activate(Hit::RecordingFps(i)) {
                Some(Action::SetRecordingFps(got)) => assert_eq!(got, fps),
                _ => panic!("expected SetRecordingFps({fps})"),
            }
        }
        assert!(m.activate(Hit::RecordingFps(9)).is_none());
        assert!(matches!(
            m.activate(Hit::RecordingAudio),
            Some(Action::SetRecordingAudio(false))
        ));
        m.recording_audio = false;
        assert!(matches!(
            m.activate(Hit::RecordingAudio),
            Some(Action::SetRecordingAudio(true))
        ));

        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        for scale in [1.0, 1.5] {
            let (w, h) = ((1320.0 * scale) as usize, (1400.0 * scale) as usize);
            let mut px = vec![0u32; w * h];

            // Empty trusted hosts + default recording folder.
            let mut s = sample_settings(false);
            s.scale = scale;
            s.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
            assert!(s.hits.iter().any(|(_, h)| *h == Hit::VerifyOsCa));
            assert!(s.hits.iter().any(|(_, h)| *h == Hit::PickRecordingDir));
            assert!(s.hits.iter().any(|(_, h)| *h == Hit::RecordingAudio));
            assert!(
                !s.hits
                    .iter()
                    .any(|(_, h)| matches!(h, Hit::ForgetKnownHost(_) | Hit::ResetRecordingDir))
            );
            for i in 0..crate::settings::RECORDING_FPS.len() {
                assert!(s.hits.iter().any(|(_, h)| *h == Hit::RecordingFps(i)));
            }

            // Populated trusted hosts + custom recording folder.
            s.known_hosts = m.known_hosts.clone();
            s.recording_dir = Some(r"E:\Captures\Remora".into());
            s.home_scroll = 240;
            s.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
            assert!(s.hits.iter().any(|(_, h)| *h == Hit::ForgetKnownHost(0)));
            assert!(s.hits.iter().any(|(_, h)| *h == Hit::ForgetKnownHost(1)));
            assert!(s.hits.iter().any(|(_, h)| *h == Hit::ResetRecordingDir));

            // StoreError in known_hosts renders banner cleanly without Forget hits.
            s.known_hosts = Err("cannot parse known_hosts.json: expected value".into());
            s.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
            assert!(
                !s.hits
                    .iter()
                    .any(|(_, h)| matches!(h, Hit::ForgetKnownHost(_)))
            );
        }
    }

    #[test]
    fn sharing_panel_volume_control_switches_and_fits() {
        let mut te = TextEngine::new();
        let Some(fonts) = load_fonts(&mut te) else {
            return;
        };
        let mut m = sample_panel(0, false);
        assert_eq!(m.tab_volume(1), 100);
        match click(&mut m, &mut te, &fonts, Hit::TabVolume(1, 0)) {
            Some(Action::SetVolume(1, level)) => assert!((level - 0.0).abs() < 1e-6),
            _ => panic!("expected SetVolume(1, 0.0)"),
        }
        assert_eq!(m.tab_volume(1), 0);
        match click(&mut m, &mut te, &fonts, Hit::TabVolume(1, 2)) {
            Some(Action::SetVolume(1, level)) => assert!((level - 0.5).abs() < 1e-6),
            _ => panic!("expected SetVolume(1, 0.5)"),
        }
        assert_eq!(m.tab_volume(1), 50);

        for panel_w in [sidebar::PANEL_MIN, DRAWER_W, 360.0] {
            for scale in [1.0, 1.5] {
                let mut p = sample_panel(0, false);
                p.panel_w = panel_w;
                p.scale = scale;
                let (w, h) = ((1320.0 * scale) as usize, (980.0 * scale) as usize);
                let mut px = vec![0u32; w * h];
                p.paint(&mut Canvas::new(&mut px, w, h), &mut te, &fonts);
                for (i, &pct) in VOLUME_LEVELS.iter().enumerate() {
                    let seg = p
                        .hits
                        .iter()
                        .find(|(_, hit)| *hit == Hit::TabVolume(1, i))
                        .map(|(r, _)| *r)
                        .unwrap_or_else(|| panic!("TabVolume(1, {i}) not painted"));
                    assert!(p.drawer_area.contains(seg.x + 1, seg.y + 1));
                    let label = if pct == 0 {
                        "Mute".to_string()
                    } else {
                        format!("{pct} %")
                    };
                    let tw = te.measure(fonts.semi, size::SMALL * scale, &label);
                    assert!(
                        tw <= seg.w as f32,
                        "volume label {label:?} width {tw} exceeds {} at panel_w={panel_w}, scale={scale}",
                        seg.w
                    );
                }
            }
        }

        let mut off = sample_panel(0, false);
        off.tab_mut(1).unwrap().sound = false;
        let mut px = vec![0u32; 1320 * 900];
        off.paint(&mut Canvas::new(&mut px, 1320, 900), &mut te, &fonts);
        assert!(
            !off.hits
                .iter()
                .any(|(_, h)| matches!(h, Hit::TabVolume(..)))
        );

        m.remove_tab_volume(1);
        assert_eq!(m.tab_volume(1), 100);
    }

    #[test]
    fn session_action_wires_enterprise_fields_and_gateway_creds() {
        let c = Connection {
            name: "App01".into(),
            host: "app.corp.example".into(),
            port: 3389,
            user: "CORP\\alice".into(),
            gateway: "rdg.corp.example".into(),
            gateway_user: "GW\\svc".into(),
            gateway_password: Some("gw-secret".into()),
            gateway_rpc: true,
            admin_console: true,
            alternate_shell: " C:\\Tools\\pos.exe ".into(),
            working_dir: " C:\\Tools ".into(),
            ..Default::default()
        };
        match session_action(&c, "main-pw", None) {
            Action::Connect { cfg, .. } => {
                assert!(cfg.admin_console);
                assert_eq!(cfg.alternate_shell.as_deref(), Some("C:\\Tools\\pos.exe"));
                assert_eq!(cfg.working_dir.as_deref(), Some("C:\\Tools"));
                let gw = cfg.gateway.as_ref().expect("gateway");
                assert_eq!(gw.username, "GW\\svc");
                assert_eq!(gw.password, "gw-secret");
                assert_eq!(gw.transport, rdp::gateway::GatewayTransport::Rpc);
            }
            _ => panic!("expected Connect"),
        }

        // Empty gateway user/password falls back to main credentials.
        let fallback = Connection {
            name: "App02".into(),
            host: "app2.corp.example".into(),
            port: 3389,
            user: "alice".into(),
            gateway: "rdg.corp.example".into(),
            ..Default::default()
        };
        match session_action(&fallback, "main-pw", None) {
            Action::Connect { cfg, .. } => {
                assert!(!cfg.admin_console);
                assert!(cfg.alternate_shell.is_none());
                assert!(cfg.working_dir.is_none());
                let gw = cfg.gateway.as_ref().expect("gateway");
                assert_eq!(gw.username, "alice");
                assert_eq!(gw.password, "main-pw");
            }
            _ => panic!("expected Connect"),
        }
    }

    #[test]
    fn editor_saves_enterprise_fields_duplicates_and_exports_rdp() {
        let mut store = Store::memory(vec![Connection {
            name: "Prod".into(),
            host: "prod.corp".into(),
            port: 3389,
            user: "alice".into(),
            ..Default::default()
        }]);
        store.vault_sample();
        let mut m = Ui::new(store, 1.0);
        m.select(0);
        m.field_mut(Field::Gateway).set("rdg.corp");
        m.field_mut(Field::GatewayUser).set("GW\\alice");
        m.field_mut(Field::GatewayPassword).set("gw-pass");
        m.activate(Hit::SavePassword);
        m.activate(Hit::FormAdminConsole);
        m.field_mut(Field::AlternateShell).set("cmd.exe");
        m.field_mut(Field::WorkingDir).set("C:\\Work");
        m.activate(Hit::Save);

        let saved = &m.store.connections[0];
        assert_eq!(saved.gateway_user, "GW\\alice");
        assert_eq!(saved.gateway_password.as_deref(), Some("gw-pass"));
        assert!(saved.admin_console);
        assert_eq!(saved.alternate_shell, "cmd.exe");
        assert_eq!(saved.working_dir, "C:\\Work");

        match m.activate(Hit::ExportRdp) {
            Some(Action::ExportRdp(conn)) => {
                assert_eq!(conn.name, "Prod");
                assert!(conn.admin_console);
                assert_eq!(conn.alternate_shell, "cmd.exe");
                assert_eq!(conn.working_dir, "C:\\Work");
            }
            _ => panic!("expected ExportRdp"),
        }

        m.activate(Hit::Duplicate);
        assert_eq!(m.store.connections.len(), 2);
        assert_eq!(m.selected, Some(1));
        assert!(m.store.connections[1].admin_console);
        assert_eq!(m.store.connections[1].gateway_user, "GW\\alice");
        assert!(m.field(Field::GatewayPassword).text.is_empty());
    }

    #[test]
    fn ssh_passphrase_prompt_submits_retries_cancels_and_zeroizes() {
        let mut m = sample_ssh_passphrase();
        let tab_id = m.active.expect("active SSH passphrase tab");
        assert_eq!(m.focus, Some(Field::SshPassphrase));
        for ch in "hunter2".chars() {
            m.key(Key::Char(ch));
        }
        match m.key(Key::Enter) {
            Some(Action::SshPassphraseAnswer { id, passphrase }) => {
                assert_eq!(id, tab_id);
                assert_eq!(passphrase.as_deref().map(String::as_str), Some("hunter2"));
            }
            _ => panic!("expected passphrase submit on Enter"),
        }
        assert!(m.field(Field::SshPassphrase).text.is_empty());
        assert!(m.tab_mut(tab_id).unwrap().ssh_passphrase.is_none());

        // Retry prompt: typing then pressing Esc cancels and wipes field.
        m.tab_mut(tab_id).unwrap().ssh_passphrase = Some(SshPassphrasePrompt {
            host: "bastion.corp".into(),
            port: 22,
            key_file: std::path::PathBuf::from("C:\\Users\\alice\\.ssh\\id_ed25519"),
            retry: true,
        });
        m.focus = Some(Field::SshPassphrase);
        m.key(Key::Char('x'));
        match m.key(Key::Esc) {
            Some(Action::SshPassphraseAnswer { id, passphrase }) => {
                assert_eq!(id, tab_id);
                assert!(passphrase.is_none());
            }
            _ => panic!("expected passphrase cancel on Esc"),
        }
        assert!(m.field(Field::SshPassphrase).text.is_empty());
        assert!(m.tab_mut(tab_id).unwrap().ssh_passphrase.is_none());
    }

    #[test]
    fn editor_warns_instead_of_silently_dropping_unsaved_passwords() {
        let dir =
            std::env::temp_dir().join(format!("remora-editor-pw-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Vault open, Save password OFF: Save warns and does not store password.
        let (store, key) = Store::vault_in(
            &dir,
            vec![Connection {
                name: "mac mini".into(),
                host: "192.168.1.12".into(),
                port: 3390,
                user: "rennerdo30".into(),
                ..Default::default()
            }],
        );
        let mut m = Ui::new(store, 1.0);
        m.select(0);
        assert!(!m.save_password);
        m.field_mut(Field::Password).set("typed-pw");
        m.activate(Hit::Save);
        assert_eq!(m.store.connections[0].password, None);
        let (msg, tone) = m.message.clone().expect("warning message");
        assert_eq!(tone, Tone::Warning);
        assert!(msg.contains("without the password"), "{msg}");

        // 2. Connect with Save password OFF still connects with typed password,
        //    and warns that it was not saved.
        match m.activate(Hit::Connect) {
            Some(Action::Connect { cfg, .. }) => assert_eq!(cfg.password, "typed-pw"),
            _ => panic!("expected Connect"),
        }
        assert_eq!(m.store.connections[0].password, None);
        let (msg, tone) = m.message.clone().expect("connect warning");
        assert_eq!(tone, Tone::Warning);
        assert!(msg.contains("password not saved"), "{msg}");

        // 3. Turn Save password ON -> Save persists to vault.bin and clears plaintext field.
        m.activate(Hit::SavePassword);
        assert!(m.save_password);
        m.field_mut(Field::Password).set("persisted-pw");
        m.activate(Hit::Save);
        assert_eq!(
            m.store.connections[0].password.as_deref(),
            Some("persisted-pw")
        );
        assert!(
            m.field(Field::Password).text.is_empty(),
            "saved password field should be cleared"
        );
        assert_eq!(m.message.as_ref().map(|x| x.1), Some(Tone::Muted));
        let reopened = Store::reopen_vault(&dir, key.clone());
        assert_eq!(
            reopened.connections[0].password.as_deref(),
            Some("persisted-pw"),
            "saved password must survive GUI restart"
        );

        // 4. Connect with Save password ON updates vault.bin and clears the field.
        m.field_mut(Field::Password).set("updated-on-connect");
        match m.activate(Hit::Connect) {
            Some(Action::Connect { cfg, .. }) => assert_eq!(cfg.password, "updated-on-connect"),
            _ => panic!("expected Connect"),
        }
        assert_eq!(
            m.store.connections[0].password.as_deref(),
            Some("updated-on-connect")
        );
        assert!(m.field(Field::Password).text.is_empty());
        let reopened = Store::reopen_vault(&dir, key);
        assert_eq!(
            reopened.connections[0].password.as_deref(),
            Some("updated-on-connect"),
            "password updated on Connect must survive GUI restart"
        );

        // 5. Inherited credentials: Save warns instead of silently dropping typed password.
        m.store.groups.push(crate::store::Group {
            path: "Lab".into(),
            user: "lab-user".into(),
            password: Some("group-pw".into()),
            ..Default::default()
        });
        m.store.connections[0].group = "Lab".into();
        m.store.connections[0].inherit.credentials = true;
        m.select(0);
        m.field_mut(Field::Password).set("ignored-pw");
        m.activate(Hit::Save);
        let (msg, tone) = m.message.clone().expect("inherited warning");
        assert_eq!(tone, Tone::Warning);
        assert!(msg.contains("inherited"), "{msg}");

        // 6. Vault write error on Connect is surfaced rather than overwritten by "Connecting to...".
        let mut unwritable = Store::memory(vec![Connection {
            name: "mac mini".into(),
            host: "192.168.1.12".into(),
            port: 3390,
            user: "rennerdo30".into(),
            password: Some("old".into()),
            ..Default::default()
        }]);
        unwritable.vault_sample();
        let mut m2 = Ui::new(unwritable, 1.0);
        m2.select(0);
        m2.field_mut(Field::Password).set("new");
        assert!(matches!(
            m2.activate(Hit::Connect),
            Some(Action::Connect { .. })
        ));
        let (msg, tone) = m2.message.clone().expect("save error message");
        assert_eq!(tone, Tone::Danger);
        assert!(msg.contains("saving the password failed"), "{msg}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolved_connection_for_tab_and_failed_tabs_for_match_saved_entries() {
        let mut store = Store::memory(vec![Connection {
            name: "mac mini".into(),
            host: "192.168.1.12".into(),
            port: 3390,
            user: "rennerdo30".into(),
            password: Some("fresh-pw".into()),
            ..Default::default()
        }]);
        store.vault_sample();
        let mut m = Ui::new(store, 1.0);
        m.open_tab(1, "mac mini".into(), "192.168.1.12".into(), true);
        m.open_tab(2, "mac mini".into(), "192.168.1.12".into(), true);
        m.tab_mut(1).unwrap().state = TabState::Failed("wrong password".into());
        m.tab_mut(2).unwrap().state = TabState::Connected {
            width: 1600,
            height: 900,
            bpp: 32,
        };

        let resolved = m
            .resolved_connection_for_tab(1)
            .expect("resolves matching saved connection");
        assert_eq!(resolved.password.as_deref(), Some("fresh-pw"));
        assert_eq!(
            m.failed_tabs_for("mac mini", "192.168.1.12"),
            vec![1],
            "only failed tabs are replaced on reconnect"
        );
    }
}
