//! The application: one window with a connections sidebar and session tabs.
//!
//! No frame loop: the event loop waits and redraws only on change. Two
//! present paths keep remote updates cheap:
//! - chrome changes (input, tabs, state) repaint the UI offscreen, blit the
//!   active session into its area, diff against the shown frame in 64 x 16
//!   tiles and present only the changed tiles;
//! - session updates copy the damaged rectangles straight into the shown
//!   frame and present just those rectangles (on Windows a BitBlt each),
//!   which is what RDP and VNC encode cheaply when Remora itself runs remotely.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ffwd_render::{Canvas, Rect, TextEngine};
use rdp::{Config, InputEvent};
use softbuffer::{Context, Surface};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key as WKey, ModifiersState, NamedKey};
use winit::window::{CursorIcon, CustomCursor, Window, WindowId};

use crate::controls::Controls;
use crate::scale::{
    self, DisplayMode, ScrollAxis, ScrollDrag, ScrollState, ScrollbarColors, ScrollbarHit,
};
use crate::session::{self, Worker};
use crate::store::{SessionOptions, Store, WinKeys};
use crate::theme::{ThemeChoice, Tone};
use crate::ui::{self, Action, Fonts, Key, SharedDrive, TabState, Ui};

mod helpers;
mod rail;
mod touch;

pub enum UserEvent {
    /// A session event: tab id, the serial of the worker that sent it.
    Session(u64, u64, session::Event),
    /// The frame hook saw the maximise button or window state change.
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "native Windows frame hook event")
    )]
    Frame,
    /// Key derivation for the vault finished (unlock or create).
    Vault(VaultResult),
    /// Time for the next automatic reconnect attempt of a dropped session.
    Retry(u64),
    /// A Windows key combination taken by the keyboard hook: (scancode, extended, down).
    HookKey(u8, bool, bool),
    /// A recording was finished (its file, or why it failed).
    Recorded(Result<crate::recorder::RecordingInfo, String>),
    /// The helper update for a tab was downloaded and checked (RDP-61).
    HelperDownload(u64, Result<(String, Vec<u8>), String>),
    /// Export: the chosen file; Import: the chosen file and what it is (a
    /// Remora backup or a custom mRemoteNG master asks for its password).
    ExportTo(std::path::PathBuf),
    ImportFrom(std::path::PathBuf, Result<crate::import::Probe, String>),
    /// The folder picker closed: (session or None for the form, folder).
    Picked(Option<u64>, Option<std::path::PathBuf>),
    /// A session waits for the user to trust its server certificate.
    Certificate(u64, ui::CertPrompt, std::sync::mpsc::Sender<bool>),
    /// A session waits for the passphrase of an encrypted SSH jump-host key.
    SshPassphrase(
        u64,
        ui::SshPassphrasePrompt,
        std::sync::mpsc::Sender<Option<zeroize::Zeroizing<String>>>,
    ),
    /// The update check found a newer release.
    UpdateAvailable(remora_update::Candidate),
    /// "Check now" finished without an update (or failed: the reason).
    UpToDate(Result<(), String>),
    /// Installing an update: the setup started (Remora closes), or it failed.
    UpdateStarted(Result<(), String>),
    /// Time for a throttled Home thumbnail of a session (sent once).
    Thumb(u64),
    /// A tab's server helper queued events.
    Helper(u64),
    /// Files picked to send to a tab's server; the download folder picked.
    PickedFiles(u64, Vec<std::path::PathBuf>),
    PickedDownloads(std::path::PathBuf),
    /// A server's sessions for the shadow dialog (RDP-85).
    ShadowSessions(String, Result<Vec<crate::shadow::RemoteSession>, String>),
    /// A shared desktop to open (its name and configuration), from a
    /// shadow request to the server named (Some) or an invitation file.
    SharedDesktop(Option<String>, Result<(String, Box<Config>), String>),
    /// The recording folder picker closed with a chosen folder.
    #[cfg_attr(not(windows), allow(dead_code))]
    PickedRecordingDir(std::path::PathBuf),
    /// Background notice to display in the status bar.
    Notice(String, Tone),
}

/// Automatic reconnect attempts after a network drop, and the wait before each.
const RETRY_DELAYS_S: [u64; 5] = [1, 2, 4, 8, 15];

pub enum VaultResult {
    Unlocked(Result<crate::vault::VaultKey, String>, bool),
    Created(Result<crate::vault::VaultKey, String>),
    /// A new master password's key (or why the change failed).
    Rekeyed(Result<crate::vault::VaultKey, String>),
    /// The contents of an imported file (or why it could not be read).
    Imported(Result<crate::import::Imported, String>),
}

struct Gfx {
    window: Rc<Window>,
    surface: Surface<Rc<Window>, Rc<Window>>,
}

/// Locks a mutex, recovering its inner value if a worker thread panicked while
/// holding it so one faulted session never panics the UI thread.
fn lock_recovered<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn to_sb(x: usize, y: usize, w: usize, h: usize) -> Option<softbuffer::Rect> {
    Some(softbuffer::Rect {
        x: x as u32,
        y: y as u32,
        width: NonZeroU32::new(w as u32)?,
        height: NonZeroU32::new(h as u32)?,
    })
}

/// Rectangles where two frames differ, as horizontal runs of 64 x 16 tiles.
fn diff_tiles(prev: &[u32], cur: &[u32], w: usize, h: usize) -> Vec<softbuffer::Rect> {
    const TW: usize = 64;
    const TH: usize = 16;
    let mut out = Vec::new();
    for ty in (0..h).step_by(TH) {
        let th = TH.min(h - ty);
        let mut run: Option<(usize, usize)> = None;
        for tx in (0..w).step_by(TW) {
            let tw = TW.min(w - tx);
            let changed = (ty..ty + th).any(|y| {
                let o = y * w + tx;
                prev[o..o + tw] != cur[o..o + tw]
            });
            match (changed, run) {
                (true, Some((x0, _))) => run = Some((x0, tx + tw)),
                (true, None) => run = Some((tx, tx + tw)),
                (false, Some((x0, x1))) => {
                    out.extend(to_sb(x0, ty, x1 - x0, th));
                    run = None;
                }
                (false, None) => {}
            }
        }
        if let Some((x0, x1)) = run {
            out.extend(to_sb(x0, ty, x1 - x0, th));
        }
    }
    out
}

/// One session: its worker (None after it ended), what is needed to
/// reconnect, and its live controls.
struct Session {
    worker: Option<Worker>,
    cfg: Config,
    controls: Controls,
    /// A shared desktop's control handle (MS-RDPEMC), once connected (RDP-77).
    shared: Option<rdp::MultipartyHandle>,
    mouse: (u16, u16),
    /// Viewport scroll offset in 1:1 Actual mode.
    scroll: ScrollState,
    /// The size last requested for fit-to-window.
    fit_requested: Option<(u32, u32)>,
    /// The remote cursor to show over this session's picture.
    cursor: RemoteCursor,
    /// Native cursors made from the server's shapes, by shape identity. The
    /// Arc is kept so a freed shape's address cannot be reused for another.
    cursors: Vec<(Arc<rdp::PointerShape>, CustomCursor)>,
    /// Automatic reconnects since the last successful connection.
    retries: usize,
    /// A retry is scheduled (cleared by Disconnect or a manual reconnect).
    retry_pending: bool,
    /// The worker waits for this answer about the server certificate.
    cert_reply: Option<std::sync::mpsc::Sender<bool>>,
    /// The tunnel thread waits for an SSH jump-host key passphrase.
    ssh_passphrase_reply: Option<std::sync::mpsc::Sender<Option<zeroize::Zeroizing<String>>>>,
    /// Shown in its own windows on chosen monitors (see `span`).
    spanned: bool,
    /// Shown in a single detached floating window (`span` with `detached: true`).
    detached: bool,
    /// RemoteApp: its apps' windows on this PC's desktop (see `remoteapp`).
    rail: Option<crate::remoteapp::RailSession>,
    /// Keyboard layout and typing translation state (see `keyboard`); a
    /// cell because every send passes through it.
    keys: std::cell::RefCell<crate::keyboard::Keys>,
    /// The last picture of a dropped session, shown dimmed while it
    /// reconnects.
    last_fb: Option<rdp::Framebuffer>,
    /// The tab's server helper, kept across its reconnects.
    helper: helpers::TabHelper,
    /// The latency meter while it measures (RDP-67).
    latency: std::cell::RefCell<Option<crate::latency::Run>>,
    /// The helper's picture stream while it shows (RDP-67).
    #[cfg(any(windows, target_os = "macos"))]
    stream: std::cell::RefCell<Option<crate::stream_player::Player>>,
}

#[derive(Clone, PartialEq)]
enum RemoteCursor {
    Default,
    Hidden,
    Custom(CustomCursor),
}

/// What the window shows right now, so the cursor is only set on a change.
#[derive(Clone, PartialEq)]
enum Shown {
    Icon(CursorIcon),
    Remote(RemoteCursor),
}

struct MainWin {
    gfx: Gfx,
    ui: Ui,
    /// What is on screen.
    shown: Vec<u32>,
    /// Scratch frame for chrome repaints.
    scratch: Vec<u32>,
    size: (usize, usize),
    cursor: (i32, i32),
    shown_cursor: Shown,
    chrome_dirty: bool,
    /// Presents since the last statistics reading, for its repaint rate.
    repaints: (u32, std::time::Instant),
    /// When the session update being painted was ready (decoded), and the
    /// update-to-screen times since the last reading: sum, count, worst.
    painting: Option<std::time::Instant>,
    to_screen: (std::time::Duration, u32, std::time::Duration),
    /// Until then every chrome render presents the whole window: while the
    /// window resizes or moves, Windows may change screen pixels behind our
    /// back, so presenting only changed tiles could leave stale ones.
    settle: Option<std::time::Instant>,
    /// The session a mouse button went down in (gets the release too).
    pressed_in: Option<u64>,
    /// Active 1:1 scrollbar drag: session id and drag state.
    scroll_drag: Option<(u64, ScrollDrag)>,
    /// Hovered 1:1 scrollbar hit region.
    scroll_hover: Option<ScrollbarHit>,
}

struct PendingSpan {
    spec: crate::span::SpanSpec,
    detached: bool,
}

pub struct App {
    proxy: EventLoopProxy<UserEvent>,
    te: TextEngine,
    fonts: Fonts,
    win: Option<MainWin>,
    sessions: HashMap<u64, Session>,
    next_id: u64,
    direct: Option<(String, Config, SessionOptions)>,
    mods: ModifiersState,
    /// Set by the drawn close button; the event loop exits after the event.
    quit: bool,
    /// Title-row geometry last given to the frame hook.
    caption_sent: Option<ui::TitleGeometry>,
    /// A newer release offered by the update check.
    update: Option<remora_update::Candidate>,
    /// Session windows on chosen monitors, and those still to open (the
    /// event loop creates windows), and the session whose window has focus.
    spans: Vec<crate::span::SpanWin>,
    pending_spans: Vec<PendingSpan>,
    span_focus: Option<u64>,
    /// The RemoteApp session whose app window has the keyboard.
    app_focus: Option<u64>,
    settings: crate::settings::AppSettings,
    /// Live mirror of `settings.verify_os_ca` for session worker threads.
    verify_os_ca: Arc<std::sync::atomic::AtomicBool>,
    /// The last keyboard or mouse input (idle auto-lock).
    last_input: std::time::Instant,
    /// Server helper progress: the last repaint, and one that waits.
    helper_drawn: std::time::Instant,
    helper_redraw: Option<std::time::Instant>,
    pub exit_code: i32,
}

pub fn run(direct: Option<(String, Config, SessionOptions)>) -> i32 {
    let event_loop = match EventLoop::<UserEvent>::with_user_event().build() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("remora: cannot start the event loop: {e}");
            return 1;
        }
    };
    event_loop.set_control_flow(ControlFlow::Wait);
    // No raw input: Remora uses no device events, and a process registered
    // for raw keyboard input does not get its own low-level keyboard hook
    // called while its window has the focus. The hook never saw the Windows
    // key, so the local shell opened Start (RDP-53).
    event_loop.listen_device_events(winit::event_loop::DeviceEvents::Never);
    let mut te = TextEngine::new();
    let Some(fonts) = ui::load_fonts(&mut te) else {
        eprintln!("remora: no usable UI font found");
        return 1;
    };
    let settings = crate::settings::AppSettings::load();
    let verify_os_ca = Arc::new(std::sync::atomic::AtomicBool::new(settings.verify_os_ca));
    let mut app = App {
        proxy: event_loop.create_proxy(),
        te,
        fonts,
        win: None,
        sessions: HashMap::new(),
        next_id: 1,
        direct,
        mods: ModifiersState::empty(),
        quit: false,
        caption_sent: None,
        update: None,
        spans: Vec::new(),
        pending_spans: Vec::new(),
        span_focus: None,
        app_focus: None,
        settings,
        verify_os_ca,
        last_input: std::time::Instant::now(),
        helper_drawn: std::time::Instant::now(),
        helper_redraw: None,
        exit_code: 0,
    };
    if let Err(e) = event_loop.run_app(&mut app) {
        eprintln!("remora: event loop failed: {e}");
        return 1;
    }
    app.exit_code
}

impl App {
    /// Starts recording a session into the configured recording folder (or
    /// `Videos\Remora`), or stops and finishes the file (off the UI thread:
    /// the encoder drains first).
    fn toggle_recording(&mut self, id: u64) {
        let Some(worker) = self.sessions.get(&id).and_then(|s| s.worker.as_ref()) else {
            return;
        };
        if worker.is_recording() {
            let old = worker.set_recorder(None);
            if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                t.recording = false;
            }
            if let Some(rec) = old {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let _ = proxy.send_event(UserEvent::Recorded(rec.finish()));
                });
            }
            self.message("Finishing the recording…", Tone::Muted);
            return;
        }
        let (w, h) = worker
            .shared
            .lock()
            .map(|s| (s.fb.width as u32, s.fb.height as u32))
            .unwrap_or((0, 0));
        let name = self
            .win
            .as_ref()
            .and_then(|m| m.ui.tabs.iter().find(|t| t.id == id))
            .map(|t| t.name.clone())
            .unwrap_or_else(|| "session".into());
        let path = recording_path(&name, self.settings.recording_dir.as_deref());
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match crate::recorder::Recorder::start_with_audio(
            &path,
            w,
            h,
            self.settings.recording_fps,
            self.settings.recording_audio,
        ) {
            Ok(rec) => {
                worker.set_recorder(Some(rec));
                if let Some(t) = self.win.as_mut().and_then(|m| m.ui.tab_mut(id)) {
                    t.recording = true;
                }
                self.message(format!("Recording to {}", path.display()), Tone::Warning);
            }
            Err(e) => self.message(format!("Cannot record: {e}"), Tone::Danger),
        }
    }

    /// Quits, but asks first while sessions are open or connecting.
    fn request_quit(&mut self) {
        let open = self.win.as_ref().map_or(0, |m| {
            m.ui.tabs
                .iter()
                .filter(|t| matches!(t.state, TabState::Connected { .. } | TabState::Connecting))
                .count()
        });
        match &mut self.win {
            Some(m) if open > 0 => {
                if m.ui.fullscreen {
                    // The question must be visible: leave full screen first.
                    m.gfx.window.set_fullscreen(None);
                    m.ui.fullscreen = false;
                    m.shown.clear();
                }
                m.ui.confirm_exit = Some(open);
                m.ui.session_focus = false;
                m.gfx.window.focus_window();
                self.dirty();
            }
            _ => self.quit = true,
        }
    }

    fn set_fullscreen(&mut self, on: bool) {
        let Some(m) = &mut self.win else { return };
        if on && m.ui.active.is_none() {
            return;
        }
        m.gfx
            .window
            .set_fullscreen(on.then_some(winit::window::Fullscreen::Borderless(None)));
        m.ui.fullscreen = on;
        m.shown.clear();
        self.settle();
        self.dirty();
    }

    /// When the open vault locks itself, if auto-lock is on.
    fn auto_lock_deadline(&self) -> Option<std::time::Instant> {
        let min = self.settings.auto_lock_minutes;
        let m = self.win.as_ref()?;
        (min > 0 && m.ui.store_is_vault())
            .then(|| self.last_input + std::time::Duration::from_secs(min as u64 * 60))
    }

    /// Full presents for a moment (see `MainWin::settle`).
    fn settle(&mut self) {
        if let Some(m) = &mut self.win {
            m.settle = Some(std::time::Instant::now() + std::time::Duration::from_millis(250));
        }
    }

    /// The keyboard hook takes Windows key combinations only while the
    /// session has the keyboard and its setting asks for it.
    fn update_key_hook(&self) {
        let span = self.span_focus.is_some_and(|id| {
            let detached = self.spans.iter().any(|s| s.session == id && s.detached);
            self.win.as_ref().is_some_and(|m| {
                m.ui.tabs.iter().any(|t| {
                    t.id == id
                        && if detached {
                            t.win_keys == WinKeys::Remote
                        } else {
                            t.win_keys != WinKeys::Local
                        }
                })
            })
        });
        // App windows are never full screen: only "Remote" sends the keys.
        let app = self.app_focus.is_some_and(|id| {
            self.win.as_ref().is_some_and(|m| {
                m.ui.tabs
                    .iter()
                    .any(|t| t.id == id && t.win_keys == WinKeys::Remote)
            })
        });
        let on = span
            || app
            || self.win.as_ref().is_some_and(|m| {
                let ui = &m.ui;
                ui.window_active
                    && ui.session_focus
                    && ui.active_tab().is_some_and(|t| match t.win_keys {
                        WinKeys::Local => false,
                        WinKeys::Remote => true,
                        WinKeys::FullScreen => ui.fullscreen,
                    })
            });
        crate::keyhook::set_active(on);
    }

    fn dirty(&mut self) {
        self.update_key_hook();
        if let Some(w) = &mut self.win {
            w.chrome_dirty = true;
            w.gfx.window.request_redraw();
        }
    }

    /// The main window's native handle (Windows HWND), 0 when unavailable.
    fn hwnd(&self) -> isize {
        use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Some(w) = &self.win else { return 0 };
        match w.gfx.window.window_handle().map(|h| h.as_raw()) {
            Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
            _ => 0,
        }
    }

    fn spawn_worker(
        &self,
        id: u64,
        cfg: Config,
        helper: &crate::helper::HelperHandle,
    ) -> (Worker, Controls) {
        let proxy = self.proxy.clone();
        let (channels, controls) = Controls::build(&cfg.client_name, self.hwnd(), helper);
        // The helper's key is pinned per server and user (each user of a
        // server runs their own helper), like the certificate.
        controls.helper().set_server(
            remora_link::pin_id(&cfg.host, cfg.port, &account(&cfg.domain, &cfg.username)),
            crate::helper_app::pins_path(),
        );
        // Remora's persistent key, so the helper can pin this PC.
        controls
            .helper()
            .set_client(crate::link_key::key(), &cfg.client_name);
        let worker = session::spawn(cfg, channels, move |serial, ev| {
            let _ = proxy.send_event(UserEvent::Session(id, serial, ev));
        });
        (worker, controls)
    }

    fn start_session(
        &mut self,
        name: String,
        mut cfg: Config,
        fit: bool,
        opts: SessionOptions,
        apps: Vec<crate::store::AppEntry>,
    ) {
        // Auto scale follows this PC's Windows scaling.
        cfg.scale = opts.scale.unwrap_or_else(|| self.auto_scale());
        cfg.verify_certificate = Some(certificate_check(
            self.proxy.clone(),
            self.next_id,
            Arc::clone(&self.verify_os_ca),
        ));
        // This PC's keyboard layout, type and IME (RDP-32).
        let (klid, keyboard) = crate::keyboard::local();
        cfg.keyboard = keyboard;
        // Picture quality is fixed at logon; reconnects keep this config.
        let keep_rdp4 = cfg.compression == rdp::Compression::Rdp4;
        opts.quality.apply(&mut cfg);
        if keep_rdp4 {
            cfg.compression = rdp::Compression::Rdp4;
        }
        // RemoteApp: the desktop is all monitors; apps get their own windows.
        let rail = cfg
            .remote_app
            .is_some()
            .then(|| Self::rail_prepare(&mut cfg, apps));
        // Chosen monitors: the session spans them, full screen.
        let chosen = if opts.monitors.is_empty() || rail.is_some() {
            Vec::new()
        } else {
            crate::monitors::chosen(&crate::monitors::list(), &opts.monitors)
        };
        if !opts.monitors.is_empty() && chosen.is_empty() && rail.is_none() {
            self.message(
                "The chosen monitors are not connected; using this window.",
                Tone::Warning,
            );
        }
        if rail.is_none() {
            cfg.monitors = chosen.iter().map(|m| m.monitor.clone()).collect();
        }
        let fit = fit && rail.is_none();
        // One window per chosen monitor, each showing its part of the desktop.
        let span: Vec<crate::span::SpanSpec> = match crate::monitors::bounds(&chosen) {
            None => Vec::new(),
            Some((bx, by, _, _)) => chosen
                .iter()
                .enumerate()
                .map(|(i, m)| crate::span::SpanSpec {
                    session: 0,
                    rect: (m.monitor.left, m.monitor.top, m.width(), m.height()),
                    fb: (m.monitor.left - bx, m.monitor.top - by),
                    first: i == 0,
                    title: name.clone(),
                })
                .collect(),
        };
        let mode = if rail.is_some()
            || !span.is_empty()
            || (!fit && opts.display_mode == DisplayMode::Resize)
        {
            DisplayMode::Actual
        } else {
            opts.display_mode
        };
        let id = self.next_id;
        self.next_id += 1;
        let helper = self.new_helper(id);
        let (worker, controls) = self.spawn_worker(id, cfg.clone(), &helper.handle);
        if let Some(w) = &mut self.win {
            w.ui.open_tab(id, name, cfg.host.clone(), mode == DisplayMode::Resize);
            if let Some(t) = w.ui.tab_mut(id) {
                t.live = ui::Live::for_config(&cfg);
            }
        }
        let sent_layout = cfg.keyboard.layout;
        let remote_app = rail.is_some();
        self.sessions.insert(
            id,
            Session {
                worker: Some(worker),
                cfg,
                controls,
                shared: None,
                mouse: (0, 0),
                scroll: ScrollState::default(),
                fit_requested: None,
                cursor: RemoteCursor::Default,
                cursors: Vec::new(),
                retries: 0,
                retry_pending: false,
                cert_reply: None,
                ssh_passphrase_reply: None,
                spanned: false,
                detached: false,
                rail,
                keys: std::cell::RefCell::new({
                    let mut k = crate::keyboard::Keys::new(klid, sent_layout);
                    // The layout the connection names (RDP-68); the
                    // helper's report replaces it.
                    k.set_layout(opts.server_layout.and_then(crate::keyboard::layout_table));
                    k
                }),
                last_fb: None,
                helper,
                latency: Default::default(),
                #[cfg(any(windows, target_os = "macos"))]
                stream: Default::default(),
            },
        );
        if remote_app {
            self.rail_ended(id); // the tab's view, empty until the session is up
        }
        self.apply_options(id, &opts);
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.display_mode = mode;
        }
        if !span.is_empty() {
            if let Some(s) = self.sessions.get_mut(&id) {
                s.spanned = true;
            }
            if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                t.spanned = true;
            }
            for mut spec in span {
                spec.session = id;
                self.pending_spans.push(PendingSpan {
                    spec,
                    detached: false,
                });
            }
        }
        self.dirty();
    }

    fn apply_options(&mut self, id: u64, opts: &SessionOptions) {
        let scale = opts.scale.unwrap_or_else(|| self.auto_scale());
        let volume = self.win.as_ref().map_or(100, |w| w.ui.tab_volume(id));
        let Some(s) = self.sessions.get(&id) else {
            return;
        };
        let c = &s.controls;
        c.set_scale(scale);
        c.set_speaker(crate::audio::device_index(opts.speaker.as_deref()));
        c.set_volume(f32::from(volume) / 100.0);
        c.set_microphone_device(crate::mic::device_index(opts.mic.as_deref()));
        let mut warn = Vec::new();
        let mut on = |r: Result<(), String>, what: &str| match r {
            Ok(()) => true,
            Err(e) => {
                warn.push(format!("{what}: {e}"));
                false
            }
        };
        let clipboard = opts.clipboard && on(c.set_clipboard(true), "Clipboard");
        let sound = opts.sound && on(c.set_sound(true), "Sound");
        let printers = opts.printers && on(c.set_printers(true), "Printers");
        let smart_cards = opts.smart_cards && on(c.set_smart_cards(true), "Smart cards");
        let microphone = opts.microphone && on(c.set_microphone(true), "Microphone");
        let camera = opts.camera && on(c.set_camera(true, opts.cam.as_deref()), "Camera");
        // The server helper may do what the connection allows (taken at
        // its next HelloAck).
        c.helper()
            .set_capabilities(crate::helper_app::capabilities(&opts.helper));
        c.helper().set_pairing_policy(
            crate::helper_app::attempts_path(),
            crate::helper_app::expected_fingerprint(&opts.helper),
        );
        let mut ports = Vec::new();
        for name in &opts.ports {
            match c.set_port(name, true) {
                Ok(()) => ports.push(name.to_ascii_uppercase()),
                Err(e) => warn.push(e),
            }
        }
        let mut drives = Vec::new();
        for path in &opts.drives {
            let name = drive_name(path);
            match c.add_drive(&name, path) {
                Ok(device_id) => drives.push(SharedDrive {
                    device_id,
                    name,
                    path: path.clone(),
                }),
                Err(e) => warn.push(e),
            }
        }
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.quality = opts.quality;
            t.quality_live = opts.quality;
            t.win_keys = opts.win_keys;
            t.keyboard = opts.keyboard;
            t.server_layout = opts.server_layout;
            t.speaker = opts.speaker.clone();
            t.microphone = microphone;
            t.mic = opts.mic.clone();
            t.camera = camera;
            t.cam = opts.cam.clone();
            t.scale = opts.scale;
            t.display_mode = opts.display_mode;
            t.clipboard = clipboard;
            t.sound = sound;
            t.printers = printers;
            t.smart_cards = smart_cards;
            t.ports = ports;
            t.drives = drives;
            t.helper.opts = opts.helper.clone();
        }
        if !warn.is_empty() {
            self.message(warn.join(" · "), Tone::Warning);
        }
    }

    /// The tab's current settings, to carry them over a reconnect.
    fn tab_options(&self, id: u64) -> SessionOptions {
        let Some(t) = self
            .win
            .as_ref()
            .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
        else {
            return SessionOptions::default();
        };
        SessionOptions {
            scale: t.scale,
            display_mode: t.display_mode,
            clipboard: t.clipboard,
            sound: t.sound,
            printers: t.printers,
            smart_cards: t.smart_cards,
            drives: t.drives.iter().map(|d| d.path.clone()).collect(),
            ports: t.ports.clone(),
            quality: t.quality,
            win_keys: t.win_keys,
            keyboard: t.keyboard,
            server_layout: t.server_layout,
            speaker: t.speaker.clone(),
            microphone: t.microphone,
            mic: t.mic.clone(),
            camera: t.camera,
            cam: t.cam.clone(),
            // A reconnect keeps the session's monitors in its config.
            monitors: Vec::new(),
            helper: t.helper.opts.clone(),
        }
    }

    fn close_tab(&mut self, id: u64) {
        self.helper_closed(id);
        self.spans.retain(|sp| sp.session != id);
        self.pending_spans.retain(|p| p.spec.session != id);
        if self.span_focus == Some(id) {
            self.span_focus = None;
        }
        if let Some(mut s) = self.sessions.remove(&id) {
            if let Some(tx) = s.cert_reply.take() {
                let _ = tx.send(false);
            }
            if let Some(tx) = s.ssh_passphrase_reply.take() {
                let _ = tx.send(None);
            }
            if let Some(w) = s.worker.as_mut() {
                w.close();
            }
        }
        if let Some(w) = &mut self.win {
            if w.scroll_drag.is_some_and(|(sid, _)| sid == id) {
                w.scroll_drag = None;
            }
            w.scroll_hover = None;
            w.ui.remove_tab_volume(id);
            w.ui.close_tab(id);
        }
        self.dirty();
    }

    fn reconnect(&mut self, id: u64) {
        let saved = self
            .win
            .as_ref()
            .and_then(|w| w.ui.resolved_connection_for_tab(id));
        let Some(mut cfg) = self.sessions.get(&id).map(|s| s.cfg.clone()) else {
            return;
        };
        if let Some(r) = saved {
            refresh_reconnect_cfg(&mut cfg, &r);
            if let Some(s) = self.sessions.get_mut(&id) {
                s.cfg = cfg.clone();
            }
            if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                t.live = ui::Live::for_config(&cfg);
            }
        }
        self.reconnect_with(id, cfg);
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.redirected_to = None;
        }
    }

    /// The server's graphics encoder failed (ERRINFO_GRAPHICSSUBSYSTEMFAILED
    /// and its neighbours): connects again once with the plain bitmap path,
    /// without the graphics pipeline, surface commands (RemoteFX, NSCodec)
    /// or drawing orders, and
    /// keeps that for the tab's later reconnects. False when the tab already
    /// uses the plain path; the failure screen shows then.
    fn graphics_fallback(&mut self, id: u64) -> bool {
        let Some(s) = self.sessions.get_mut(&id) else {
            return false;
        };
        let gfx = s.cfg.graphics == rdp::Graphics::Gfx;
        if !s.cfg.surface_commands && !s.cfg.drawing_orders && !gfx {
            return false;
        }
        s.cfg.surface_commands = false;
        s.cfg.drawing_orders = false;
        // GFX is the default since 0.1.0-beta.9: the plain path below it.
        s.cfg.graphics = rdp::Graphics::Bitmap;
        s.cfg.h264 = None;
        let cfg = s.cfg.clone();
        rdp::trace!(
            "ui: session {id}: the server's graphics failed; connecting again with plain bitmaps (no GFX, surface commands or drawing orders)"
        );
        self.ended(id, TabState::Connecting);
        self.reconnect_with(id, cfg);
        if gfx && let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            // The session panel shows what the tab now uses.
            t.quality.gfx = false;
        }
        self.message(
            "The server's graphics failed; connecting again in compatible mode…",
            Tone::Muted,
        );
        true
    }

    /// The server moved the running session to another server (MS-RDPBCGR
    /// 3.2.5.13): the tab connects the next hop with its current settings.
    /// The session's saved config stays the original one, so a later
    /// reconnect goes through the broker again.
    fn redirected(&mut self, id: u64, cfg: Config, to: String) {
        rdp::trace!("ui: session {id} redirected to {to}");
        self.ended(id, TabState::Connecting);
        self.reconnect_with(id, cfg);
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.redirected_to = Some(to.clone());
        }
        self.message(format!("Redirected to {to}; connecting…"), Tone::Muted);
    }

    fn reconnect_with(&mut self, id: u64, mut cfg: Config) {
        let opts = self.tab_options(id);
        cfg.scale = self.tab_scale(id);
        // A reconnect takes this PC's layout as it is now.
        let (klid, keyboard) = crate::keyboard::local();
        cfg.keyboard = keyboard;
        let mut keys = crate::keyboard::Keys::new(klid, cfg.keyboard.layout);
        keys.set_layout(opts.server_layout.and_then(crate::keyboard::layout_table));
        if let Some(mut old) = self.sessions.get_mut(&id).and_then(|s| s.worker.take()) {
            old.close();
        }
        // The same helper adapter: its transfers resume on the new
        // connection once the helper is back.
        let Some(helper) = self.sessions.get(&id).map(|s| s.helper.handle.clone()) else {
            return;
        };
        let (worker, controls) = self.spawn_worker(id, cfg, &helper);
        if let Some(s) = self.sessions.get_mut(&id) {
            s.worker = Some(worker);
            s.controls = controls;
            s.scroll = ScrollState::default();
            s.fit_requested = None;
            s.cursor = RemoteCursor::Default;
            s.cursors.clear();
            s.keys = std::cell::RefCell::new(keys);
        }
        self.rail_reset(id);
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.state = TabState::Connecting;
            t.network = None; // measured again by the new connection
            t.stats = None;
            t.live.restart();
        }
        // The new session gets the settings the tab had.
        self.apply_options(id, &opts);
        self.dirty();
    }

    fn send(&self, id: u64, events: Vec<InputEvent>) {
        if let Some(s) = self.sessions.get(&id) {
            s.keys.borrow_mut().observe(&events);
            if let Some(w) = s.worker.as_ref() {
                w.send(events);
            }
        }
    }

    /// The lock keys for session `id` as it gains the keyboard (RDP-91):
    /// this PC's, but Caps Lock off while its typing is translated.
    fn lock_sync(&self, id: u64) -> Vec<InputEvent> {
        let mode = self
            .win
            .as_ref()
            .and_then(|m| m.ui.tabs.iter().find(|t| t.id == id))
            .map(|t| t.keyboard)
            .unwrap_or_default();
        let follows = self.sessions.get(&id).is_none_or(|s| {
            s.keys
                .borrow()
                .caps_follows(mode, crate::keyboard::local_klid())
        });
        session::lock_sync(follows)
    }

    /// A key for session `id`: a scancode, or the typed text as Unicode when
    /// the tab's Keyboard setting translates (RDP-32).
    ///
    /// `synthetic`: winit made the event up on a focus change (a release for
    /// each key it thinks held as the window loses focus, a press as it gets
    /// it back). Never sent: the remote gets its modifiers released and its
    /// lock keys synchronized instead. A Japanese keyboard's 英数 key (the
    /// Caps Lock scancode) is never reported released, so its made-up press
    /// toggled the remote Caps Lock on every focus (RDP-91).
    fn session_key(&self, id: u64, ev: &winit::event::KeyEvent, synthetic: bool) {
        if synthetic {
            return;
        }
        let mode = self
            .win
            .as_ref()
            .and_then(|m| m.ui.tabs.iter().find(|t| t.id == id))
            .map(|t| t.keyboard)
            .unwrap_or_default();
        let Some(s) = self.sessions.get(&id) else {
            return;
        };
        let input = crate::keyboard::KeyInput::of(ev);
        // A Windows key the hook took never reaches this window. One that
        // does went to the local shell too, so it is never sent on (RDP-53:
        // both Start menus opened). If the hook should have taken it,
        // Windows dropped the hook: install it again.
        if input.scancode.is_some_and(crate::keyboard::is_win_key) {
            if input.down && crate::keyhook::is_active() {
                rdp::trace!("keyhook: a Windows key passed the active hook; reinstalling");
                crate::keyhook::reinstall();
            }
            return;
        }
        let events = s
            .keys
            .borrow_mut()
            .key(&input, mode, crate::keyboard::local_klid());
        self.send(id, events);
    }

    /// A shared desktop's control level, for the tab's commands (RDP-77).
    fn set_shared_level(&mut self, id: u64, level: rdp::Control) {
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.shared = Some(level);
        }
        self.dirty();
    }

    /// Asks the sharer for control, or gives it back (MS-RDPEMC 2.2.4.3);
    /// the answer arrives as a Shared event.
    fn request_shared_control(&mut self, id: u64) {
        let Some(h) = self.sessions.get(&id).and_then(|s| s.shared.clone()) else {
            return;
        };
        let interact = h.control() != rdp::Control::Interact;
        h.request_control(interact);
        self.message(
            if interact {
                "Asked the sharer for control..."
            } else {
                "Gave control back to the sharer."
            },
            Tone::Muted,
        );
    }

    fn message(&mut self, text: impl Into<String>, tone: Tone) {
        if let Some(w) = &mut self.win {
            w.ui.set_message(text, tone);
        }
        self.dirty();
    }

    fn handle_action(&mut self, action: Action) {
        let Some(action) = self.helper_action(action) else {
            return;
        };
        match action {
            Action::ExecApp(id, app) => self.rail_exec(id, app),
            Action::RailFocus(id, w) => self.rail_focus(id, w),
            Action::RailClose(id, w) => self.rail_close(id, w),
            Action::Connect {
                name,
                mut cfg,
                fit,
                opts,
                apps,
                jump,
            } => {
                // Close any stale failed tab for the same connection so fixing
                // credentials via "Edit connection" -> "Connect" replaces it
                // instead of leaving an outdated failed tab behind.
                let stale_failed: Vec<u64> = self
                    .win
                    .as_ref()
                    .map(|w| w.ui.failed_tabs_for(&name, &cfg.host))
                    .unwrap_or_default();
                for old_id in stale_failed {
                    self.close_tab(old_id);
                }
                if let Some(j) = jump {
                    // RDP-88: the stream goes through the jump host; new
                    // host keys and encrypted key passphrases prompt in the session tab.
                    let check = ssh_key_check(self.proxy.clone(), self.next_id);
                    let pass = ssh_passphrase_check(self.proxy.clone(), self.next_id);
                    cfg.connector = Some(crate::ssh_tunnel::connector_with_passphrase(
                        *j, check, pass,
                    ));
                }
                if fit && let Some(m) = &self.win {
                    let (w, h) = m.ui.session_size_for(m.size.0 as i32, m.size.1 as i32);
                    // Desktop widths must be even; sizes between 200 and 8192.
                    cfg.width = ((w.clamp(200, 8192) as u16) & !1).max(200);
                    cfg.height = h.clamp(200, 8192) as u16;
                }
                if let Some(w) = self.win.as_mut() {
                    w.ui.local_ports = local_port_names();
                }
                self.start_session(name, *cfg, fit, *opts, apps);
            }
            Action::SetQuality(id, q) => {
                // Used by the next logon of this session.
                if let Some(s) = self.sessions.get_mut(&id) {
                    q.apply(&mut s.cfg);
                }
                self.dirty();
            }
            Action::SetFullscreen(on) => self.set_fullscreen(on),
            Action::OpenSsh(launch) => {
                if let Err(e) = crate::ssh_launch::start(&launch)
                    && let Some(w) = self.win.as_mut()
                {
                    w.ui.set_message(e, Tone::Danger);
                }
                self.dirty();
            }
            Action::CopyText(text) => {
                use rdp::ClipboardBackend;
                let mut cb = crate::clipboard::WindowsClipboard::new(self.hwnd());
                if !cb.write_text(&text) {
                    self.message("Could not copy to the clipboard.", Tone::Warning);
                }
                self.dirty();
            }
            Action::Browse(target) => {
                let proxy = std::sync::Mutex::new(self.proxy.clone());
                crate::picker::pick_folder(self.hwnd(), move |path| {
                    if let Ok(p) = proxy.lock() {
                        let _ = p.send_event(UserEvent::Picked(target, path));
                    }
                });
            }
            Action::SetMicrophone(id, on) => {
                let r = self
                    .sessions
                    .get(&id)
                    .map(|s| s.controls.set_microphone(on));
                if let Some(Err(e)) = r {
                    self.message(format!("Microphone: {e}"), Tone::Danger);
                }
                self.dirty();
            }
            Action::SetCamera(id, on, name) => {
                let r = self
                    .sessions
                    .get(&id)
                    .map(|s| s.controls.set_camera(on, name.as_deref()));
                if let Some(Err(e)) = r {
                    self.message(format!("Camera: {e}"), Tone::Warning);
                }
                self.dirty();
            }
            Action::SetMic(id, name) => {
                if let Some(s) = self.sessions.get(&id) {
                    s.controls
                        .set_microphone_device(crate::mic::device_index(name.as_deref()));
                }
            }
            Action::SetSpeaker(id, name) => {
                if let Some(s) = self.sessions.get(&id) {
                    s.controls
                        .set_speaker(crate::audio::device_index(name.as_deref()));
                }
            }
            Action::SetVolume(id, level) => {
                if let Some(s) = self.sessions.get(&id) {
                    s.controls.set_volume(level);
                }
                let pct = (level.clamp(0.0, 1.0) * 100.0).round() as u8;
                if pct == 0 {
                    self.message("Session sound muted.", Tone::Muted);
                } else {
                    self.message(format!("Session volume {pct} %."), Tone::Muted);
                }
            }
            Action::CertAnswer(id, trust) => {
                if let Some(tx) = self.sessions.get_mut(&id).and_then(|s| s.cert_reply.take()) {
                    let _ = tx.send(trust);
                }
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.cert = None;
                }
                self.dirty();
            }
            Action::InstallUpdate => {
                let Some(c) = self.update.clone() else {
                    return;
                };
                if let Some(m) = &mut self.win {
                    m.ui.update_busy = true;
                }
                self.message(format!("Downloading Remora {}…", c.version), Tone::Muted);
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let r = remora_update::download_verified(&c)
                        .and_then(|setup| remora_update::launch_setup(&setup, &c.version))
                        .map(|_| ())
                        .map_err(|e| e.to_string());
                    let _ = proxy.send_event(UserEvent::UpdateStarted(r));
                });
            }
            Action::Batch(actions) => {
                for a in actions {
                    self.handle_action(a);
                }
            }
            Action::Disconnect(id) => {
                if let Some(s) = self.sessions.get_mut(&id) {
                    if let Some(tx) = s.cert_reply.take() {
                        let _ = tx.send(false);
                    }
                    if let Some(tx) = s.ssh_passphrase_reply.take() {
                        let _ = tx.send(None);
                    }
                    if s.retry_pending {
                        s.retry_pending = false;
                        s.last_fb = None;
                        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                            t.state = TabState::Ended("reconnect cancelled".into());
                            t.live.stopped();
                            t.live.ended = Some(crate::failure::EndReason::ReconnectCancelled);
                        }
                    }
                    if let Some(w) = s.worker.as_mut() {
                        w.close();
                    }
                }
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.cert = None;
                    t.ssh_passphrase = None;
                }
            }
            Action::Reconnect(id) => {
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.retry_pending = false;
                    s.retries = 0;
                    s.cfg.auto_reconnect = None;
                }
                self.reconnect(id)
            }
            Action::CloseTab(id) => self.close_tab(id),
            Action::SetSound(id, on) => {
                let r = self.sessions.get(&id).map(|s| s.controls.set_sound(on));
                self.toggle_result(id, r, on, "Sound", |t| t.sound = false);
            }
            Action::SetPrinters(id, on) => {
                let r = self.sessions.get(&id).map(|s| s.controls.set_printers(on));
                self.toggle_result(id, r, on, "Printers", |t| t.printers = false);
            }
            Action::SetSmartCards(id, on) => {
                let r = self
                    .sessions
                    .get(&id)
                    .map(|s| s.controls.set_smart_cards(on));
                self.toggle_result(id, r, on, "Smart cards", |t| t.smart_cards = false);
            }
            Action::SetPort(id, name, on) => {
                let r = self
                    .sessions
                    .get(&id)
                    .map(|s| s.controls.set_port(&name, on));
                let what = name.clone();
                self.toggle_result(id, r, on, &what, |t| t.ports.retain(|p| *p != name));
                // Ports come and go (USB adapters): list them again.
                if let Some(w) = self.win.as_mut() {
                    w.ui.local_ports = local_port_names();
                }
            }
            Action::SetClipboard(id, on) => {
                rdp::trace!("ui: Clipboard switched {}", if on { "on" } else { "off" });
                let r = self.sessions.get(&id).map(|s| s.controls.set_clipboard(on));
                if let Some(Err(e)) = r {
                    if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                        t.clipboard = false;
                    }
                    self.message(e, Tone::Warning);
                } else {
                    self.message(
                        if on {
                            "Clipboard shared."
                        } else {
                            "Clipboard no longer shared."
                        },
                        Tone::Muted,
                    );
                }
            }
            Action::SetScale(id, choice) => {
                let pct = self.tab_scale(id);
                rdp::trace!("ui: scale for session {id}: {choice:?} -> {pct} %");
                if let Some(s) = self.sessions.get(&id) {
                    s.controls.set_scale(pct);
                }
                self.message(format!("Remote desktop scale {pct} %."), Tone::Muted);
            }
            Action::SetDisplayMode(id, mode) => {
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.fit_requested = None;
                    if mode != DisplayMode::Actual {
                        s.scroll = ScrollState::default();
                    }
                }
                if let Some(m) = &mut self.win {
                    if m.scroll_drag.is_some_and(|(sid, _)| sid == id) {
                        m.scroll_drag = None;
                    }
                    m.scroll_hover = None;
                    m.shown.clear();
                }
                let msg = match mode {
                    DisplayMode::Resize => "Display mode: resize to window.",
                    DisplayMode::SmartSize => "Display mode: scale to fit window.",
                    DisplayMode::Actual => "Display mode: actual size (1:1).",
                };
                self.message(msg, Tone::Muted);
            }
            Action::AddDrive(id, path) => {
                let name = drive_name(&path);
                let r = self
                    .sessions
                    .get(&id)
                    .map(|s| s.controls.add_drive(&name, &path));
                match r {
                    Some(Ok(device_id)) => {
                        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                            t.drives.push(SharedDrive {
                                device_id,
                                name: name.clone(),
                                path,
                            });
                        }
                        self.message(format!("Sharing {name}."), Tone::Muted);
                    }
                    Some(Err(e)) => self.message(e, Tone::Warning),
                    None => {}
                }
            }
            Action::RemoveDrive(id, i) => {
                let drive = self
                    .win
                    .as_mut()
                    .and_then(|w| w.ui.tab_mut(id))
                    .and_then(|t| (i < t.drives.len()).then(|| t.drives.remove(i)));
                if let (Some(d), Some(s)) = (drive, self.sessions.get(&id)) {
                    s.controls.remove_drive(d.device_id);
                    self.message(format!("Stopped sharing {}.", d.name), Tone::Muted);
                }
            }
            Action::CtrlAltDel(id) => self.send(id, session::ctrl_alt_del()),
            Action::CtrlAltEnd(id) => self.send(id, session::ctrl_alt_end()),
            Action::WinMinimize => {
                if let Some(m) = &self.win {
                    m.gfx.window.set_minimized(true);
                }
            }
            Action::WinClose => self.request_quit(),
            Action::Quit => self.quit = true,
            Action::ToggleRecording(id) => self.toggle_recording(id),
            Action::ShareControl(id) => self.request_shared_control(id),
            Action::Unspan(id) | Action::Reattach(id) => self.unspan(id),
            Action::Detach(id) => self.detach(id),
            Action::Relayout => {
                if let Some(m) = &mut self.win {
                    m.shown.clear();
                }
                self.dirty();
            }
            Action::SaveLayout => {
                // The repaint that follows sizes a fitted session to the
                // new area (`fit_active`), once the drag is over.
                if let Some(m) = &self.win {
                    let (collapsed, sidebar, panel) = m.ui.layout_settings();
                    self.settings.sidebar_collapsed = collapsed;
                    self.settings.sidebar_width = sidebar;
                    self.settings.panel_width = panel;
                    self.settings.panel_pinned = m.ui.panel_pinned;
                    self.settings.stats_overlay = m.ui.stats_overlay;
                    let _ = self.settings.save();
                }
                self.dirty();
            }
            Action::SetAutoLock(min) => {
                self.settings.auto_lock_minutes = min;
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.auto_lock = min;
                }
                self.dirty();
            }
            Action::SetTheme(choice) => {
                self.settings.theme = choice;
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.theme = choice;
                    m.gfx.window.set_theme(winit_theme(choice));
                    apply_theme(choice, &m.gfx.window);
                    m.shown.clear();
                }
                for s in &self.spans {
                    s.window.request_redraw();
                }
                self.dirty();
            }
            Action::SetUpdateChannel(ch) => {
                self.settings.update_channel = ch.clone();
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.update_channel = ch;
                }
                self.dirty();
            }
            Action::CheckUpdatesNow => {
                if !remora_update::is_installed_copy() {
                    if let Some(m) = &mut self.win {
                        m.ui.settings_done(false, remora_update::not_installed_message());
                    }
                    return self.dirty();
                }
                let proxy = self.proxy.clone();
                let channel = self.settings.update_channel.clone();
                std::thread::spawn(move || {
                    let ev = match run_update_check(&channel) {
                        Ok(Some(c)) => UserEvent::UpdateAvailable(c),
                        Ok(None) => UserEvent::UpToDate(Ok(())),
                        Err(e) => UserEvent::UpToDate(Err(e)),
                    };
                    let _ = proxy.send_event(ev);
                });
                if let Some(m) = &mut self.win {
                    m.ui.settings_note = Some(("Checking for updates…".into(), Tone::Muted));
                }
                self.dirty();
            }
            Action::SetDiagnosticLog(on) => {
                self.settings.diagnostic_log = on;
                let _ = self.settings.save();
                crate::settings::apply_logging(on);
                if let Some(m) = &mut self.win {
                    m.ui.diagnostic_log = on;
                }
                if on {
                    self.message(
                        "Diagnostic log on: connect, then send remora.log.",
                        Tone::Muted,
                    );
                }
                self.dirty();
            }
            Action::OpenLogFolder => {
                if let Some(log) = crate::settings::log_path() {
                    show_in_explorer(&log);
                }
            }
            Action::SetCheckUpdates(on) => {
                self.settings.check_updates = on;
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.check_updates = on;
                }
                self.dirty();
            }
            Action::RefreshKnownHosts => {
                if let Some(m) = &mut self.win {
                    m.ui.known_hosts = crate::known_hosts::list();
                }
                self.dirty();
            }
            Action::SetVerifyOsCa(on) => {
                self.settings.verify_os_ca = on;
                self.verify_os_ca.store(on, Ordering::Relaxed);
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.verify_os_ca = on;
                }
                self.dirty();
            }
            Action::ForgetKnownHost(key) => {
                let res = crate::known_hosts::forget(&key);
                let list = crate::known_hosts::list();
                if let Some(m) = &mut self.win {
                    m.ui.known_hosts = list;
                    match res {
                        Ok(()) => m.ui.settings_done(true, format!("Forgot {key}.")),
                        Err(e) => {
                            m.ui.settings_done(false, format!("Could not forget {key}: {e}"))
                        }
                    }
                }
                self.dirty();
            }
            Action::PickRecordingDir => {
                #[cfg(windows)]
                {
                    let proxy = std::sync::Mutex::new(self.proxy.clone());
                    let initial = self
                        .settings
                        .recording_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|d| !d.is_empty())
                        .map(std::path::PathBuf::from)
                        .filter(|p| p.is_dir())
                        .or_else(|| {
                            let d = crate::settings::default_recording_dir();
                            d.is_dir().then_some(d)
                        });
                    std::thread::spawn(move || {
                        let mut dialog =
                            rfd::FileDialog::new().set_title("Choose recording folder");
                        if let Some(dir) = initial {
                            dialog = dialog.set_directory(dir);
                        }
                        if let Some(path) = dialog.pick_folder()
                            && let Ok(p) = proxy.lock()
                        {
                            let _ = p.send_event(UserEvent::PickedRecordingDir(path));
                        }
                    });
                }
                #[cfg(target_os = "macos")]
                {
                    let proxy = std::sync::Mutex::new(self.proxy.clone());
                    crate::picker::pick_folder(self.hwnd(), move |path| {
                        if let Some(path) = path
                            && let Ok(p) = proxy.lock()
                        {
                            let _ = p.send_event(UserEvent::PickedRecordingDir(path));
                        }
                    });
                }
            }
            Action::ResetRecordingDir => {
                self.settings.recording_dir = None;
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.recording_dir = None;
                }
                self.dirty();
            }
            Action::SetRecordingFps(fps) => {
                self.settings.recording_fps = fps;
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.recording_fps = fps;
                }
                self.dirty();
            }
            Action::SetRecordingAudio(on) => {
                self.settings.recording_audio = on;
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.recording_audio = on;
                }
                self.dirty();
            }
            Action::SetRemember(on) => {
                if let Some(m) = &mut self.win {
                    let path = m.ui.store_mut().remembered_key_path();
                    let blob =
                        m.ui.store_mut()
                            .vault_key()
                            .and_then(crate::vault::protect_key);
                    let r = match (on, path) {
                        (true, Some(p)) => blob
                            .ok_or("Could not protect the key".to_string())
                            .and_then(|b| std::fs::write(&p, b).map_err(|e| e.to_string())),
                        (false, Some(p)) => match std::fs::remove_file(&p) {
                            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                Err(e.to_string())
                            }
                            _ => Ok(()),
                        },
                        _ => Err("no vault".into()),
                    };
                    match r {
                        Ok(()) => m.ui.remembered = on,
                        Err(e) => m.ui.settings_done(false, e),
                    }
                }
                self.dirty();
            }
            Action::ChangeMaster { current, new } => {
                let Some(m) = &mut self.win else { return };
                let store = m.ui.store_mut();
                let (Some(old), Some(bytes)) = (store.vault_key().cloned(), store.vault_bytes())
                else {
                    return;
                };
                let proxy = self.proxy.clone();
                // Two Argon2id runs: never on the UI thread.
                std::thread::spawn(move || {
                    let r = crate::vault::read_params(&bytes)
                        .and_then(|p| crate::vault::derive(&current, p))
                        .and_then(|k| {
                            if *k.key == *old.key {
                                Ok(())
                            } else {
                                Err("The current master password is wrong.".to_string())
                            }
                        })
                        .and_then(|()| {
                            crate::vault::derive(&new, crate::vault::KdfParams::fresh())
                        });
                    let _ = proxy.send_event(UserEvent::Vault(VaultResult::Rekeyed(r)));
                });
            }
            Action::Export => {
                let proxy = std::sync::Mutex::new(self.proxy.clone());
                crate::picker::pick_with(
                    crate::picker::Pick::SaveBackup,
                    self.hwnd(),
                    move |path| {
                        if let (Some(path), Ok(p)) = (path, proxy.lock()) {
                            let _ = p.send_event(UserEvent::ExportTo(path));
                        }
                    },
                );
            }
            Action::PickImport => {
                if let Some(m) = &mut self.win {
                    m.ui.known_hosts = crate::known_hosts::list();
                }
                let proxy = std::sync::Mutex::new(self.proxy.clone());
                crate::picker::pick_with(
                    crate::picker::Pick::OpenBackup,
                    self.hwnd(),
                    move |path| {
                        if let (Some(path), Ok(p)) = (path, proxy.lock()) {
                            // On the picker thread: tell the format from the
                            // content, and whether a password is needed.
                            let probe = crate::import::read_file(&path)
                                .and_then(|bytes| crate::import::probe(&bytes));
                            let _ = p.send_event(UserEvent::ImportFrom(path, probe));
                        }
                    },
                );
            }
            Action::ImportPath(path) => {
                if let Some(m) = &mut self.win {
                    m.ui.known_hosts = crate::known_hosts::list();
                }
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let probe = crate::import::read_file(&path)
                        .and_then(|bytes| crate::import::probe(&bytes));
                    let _ = proxy.send_event(UserEvent::ImportFrom(path, probe));
                });
            }
            Action::ListSessions(host) => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let r = crate::shadow::list_sessions(&host);
                    let _ = proxy.send_event(UserEvent::ShadowSessions(host, r));
                });
            }
            Action::Shadow { name, host, req } => {
                // Blocks while the session's user decides (about 30 s).
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let r = crate::shadow::request_invitation(&host, req)
                        .and_then(|text| {
                            crate::shadow::invitation_config(&text, Some(&host), "", false)
                        })
                        .map(|cfg| {
                            let n = crate::shadow::window_name(&cfg, Some((&name, req.session_id)));
                            (n, Box::new(cfg))
                        });
                    let _ = proxy.send_event(UserEvent::SharedDesktop(Some(host), r));
                });
            }
            Action::PickInvitation => {
                let proxy = std::sync::Mutex::new(self.proxy.clone());
                crate::picker::pick_with(
                    crate::picker::Pick::Invitation,
                    self.hwnd(),
                    move |path| {
                        if let (Some(path), Ok(p)) = (path, proxy.lock()) {
                            let r = std::fs::read(&path)
                                .map_err(|e| format!("Cannot read {}: {e}", path.display()))
                                .and_then(|b| {
                                    let text = crate::shadow::invitation_text(&b);
                                    crate::shadow::invitation_config(&text, None, "", false)
                                })
                                .map(|cfg| (crate::shadow::window_name(&cfg, None), Box::new(cfg)));
                            let _ = p.send_event(UserEvent::SharedDesktop(None, r));
                        }
                    },
                );
            }
            Action::ExportRdp(conn) => {
                let stem = if conn.name.trim().is_empty() {
                    conn.host.clone()
                } else {
                    conn.name.clone()
                };
                let content = crate::import::rdpfile::export_rdp(&conn);
                let proxy = std::sync::Mutex::new(self.proxy.clone());
                crate::picker::pick_with(
                    crate::picker::Pick::SaveRdp(stem),
                    self.hwnd(),
                    move |path| {
                        let (Some(path), Ok(p)) = (path, proxy.lock()) else {
                            return;
                        };
                        let note = match std::fs::write(&path, content.as_bytes()) {
                            Ok(()) => (format!("Exported to {}.", path.display()), Tone::Success),
                            Err(e) => (format!("Export failed: {e}"), Tone::Danger),
                        };
                        let _ = p.send_event(UserEvent::Notice(note.0, note.1));
                    },
                );
            }
            Action::CopyScreenshot(id) => {
                let Some(fb) = self.snapshot_framebuffer(id) else {
                    self.message("No frame captured yet.", Tone::Muted);
                    return;
                };
                match crate::screenshot::copy_to_clipboard(&fb) {
                    Ok(()) => self.message("Copied screenshot to clipboard.", Tone::Success),
                    Err(e) => self.message(format!("Screenshot failed: {e}"), Tone::Danger),
                }
            }
            Action::SaveScreenshot { id, stem } => {
                let Some(fb) = self.snapshot_framebuffer(id) else {
                    self.message("No frame captured yet.", Tone::Muted);
                    return;
                };
                let proxy = std::sync::Mutex::new(self.proxy.clone());
                crate::picker::pick_with(
                    crate::picker::Pick::SaveScreenshot(stem),
                    self.hwnd(),
                    move |path| {
                        let (Some(path), Ok(p)) = (path, proxy.lock()) else {
                            return;
                        };
                        let note = match crate::screenshot::save_png(&fb, &path) {
                            Ok(()) => (
                                format!("Screenshot saved to {}.", path.display()),
                                Tone::Success,
                            ),
                            Err(e) => (format!("Screenshot failed: {e}"), Tone::Danger),
                        };
                        let _ = p.send_event(UserEvent::Notice(note.0, note.1));
                    },
                );
            }
            Action::SshPassphraseAnswer { id, passphrase } => {
                if let Some(tx) = self
                    .sessions
                    .get_mut(&id)
                    .and_then(|s| s.ssh_passphrase_reply.take())
                {
                    let _ = tx.send(passphrase);
                }
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.ssh_passphrase = None;
                }
                self.dirty();
            }
            Action::Import { path, password } => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let r = crate::import::read_file(&path).and_then(|bytes| {
                        crate::import::read(&bytes, &password, &crate::import::SystemDpapi)
                    });
                    let _ = proxy.send_event(UserEvent::Vault(VaultResult::Imported(r)));
                });
            }
            Action::Unlock { master, remember } => {
                let params = self
                    .win
                    .as_mut()
                    .and_then(|m| m.ui.store_mut().vault_bytes())
                    .ok_or_else(|| "The vault file cannot be read.".to_string())
                    .and_then(|b| crate::vault::read_params(&b));
                let proxy = self.proxy.clone();
                // Argon2id takes about half a second: never on the UI thread.
                std::thread::spawn(move || {
                    let r = params.and_then(|p| crate::vault::derive(&master, p));
                    let _ = proxy.send_event(UserEvent::Vault(VaultResult::Unlocked(r, remember)));
                });
            }
            Action::CreateVault { master } => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let r = crate::vault::derive(&master, crate::vault::KdfParams::fresh());
                    let _ = proxy.send_event(UserEvent::Vault(VaultResult::Created(r)));
                });
            }
            Action::Lock => self.lock_app(false),
            // Taken by `helper_action` above.
            Action::HelperPairing(..)
            | Action::AnswerLink { .. }
            | Action::AcceptFile(..)
            | Action::DeclineFile(..)
            | Action::CancelTransfer(..)
            | Action::ShowInFolder(_)
            | Action::PickSendFiles(_)
            | Action::BrowseDownloads
            | Action::ForgetHelper(_)
            | Action::RetryHelperPairing(_)
            | Action::TuneServer(..)
            | Action::MeasureLatency(_)
            | Action::ToggleStream(_)
            | Action::OpenHelperGuide
            | Action::HelperHintNever(_)
            | Action::HelperUpdateNever(_)
            | Action::UpdateHelper(_) => {}
        }
    }

    /// Repaints the chrome, blits the active session and presents the changed tiles.
    fn render_chrome(&mut self) {
        let Some(m) = &mut self.win else { return };
        let (w, h) = m.size;
        if w == 0 || h == 0 {
            return;
        }
        m.scratch.resize(w * h, 0);
        m.ui.paint_window(
            &mut Canvas::new(&mut m.scratch, w, h),
            &mut self.te,
            &self.fonts,
        );
        // The Home view just showed (or changed layout): pictures of the
        // sessions that ran meanwhile, then paint them.
        let need = m.ui.thumbs_needed();
        if !need.is_empty() {
            make_thumbs(&mut m.ui, &self.sessions, &need);
            m.ui.paint_window(
                &mut Canvas::new(&mut m.scratch, w, h),
                &mut self.te,
                &self.fonts,
            );
        }
        let active_mode =
            m.ui.active_tab()
                .map_or(DisplayMode::Resize, |t| t.display_mode);
        let bar_px = scrollbar_px(m.ui.scale);
        let scroll_hover = m.scroll_hover;
        let colors = scrollbar_colors();
        let letterbox = crate::theme::pal().bg_sidebar;
        if let Some((id, area)) = m.ui.session_area
            && m.ui.session_backdrop()
            && let Some(s) = self.sessions.get_mut(&id)
            && let Some(fb) = s.last_fb.as_ref()
        {
            // Reconnecting: the last picture, dimmed by the overlay.
            blit_session(
                fb,
                &mut m.scratch,
                w,
                area,
                area,
                None,
                active_mode,
                &mut s.scroll,
                bar_px,
                None,
                None,
                colors,
                letterbox,
            );
        } else if let Some((id, area)) = m.ui.session_area
            && let Some(s) = self.sessions.get_mut(&id)
            && let Some(worker) = s.worker.as_ref()
        {
            let mut sh = lock_recovered(&worker.shared);
            worker.notified.store(false, Ordering::Release);
            let clip = m.ui.session_clip.unwrap_or(area);
            let active = m
                .scroll_drag
                .and_then(|(sid, d)| (sid == id).then_some(d.axis));
            blit_session(
                &sh.fb,
                &mut m.scratch,
                w,
                area,
                clip,
                None,
                active_mode,
                &mut s.scroll,
                bar_px,
                scroll_hover,
                active,
                colors,
                letterbox,
            );
            sh.damage.clear();
            sh.full = false;
            m.painting = sh.ready.take();
        }
        // The toolbar and the reconnect card float over the picture; the
        // palette and the quit question go over that (dimming it), and
        // while they are up the session takes no updates.
        m.ui.paint_overlays(
            &mut Canvas::new(&mut m.scratch, w, h),
            &mut self.te,
            &self.fonts,
        );
        let _ = m.ui.take_overlay_damage();
        let Ok(mut buf) = m.gfx.surface.buffer_mut() else {
            return;
        };
        let settling = m.settle.is_some_and(|t| std::time::Instant::now() < t);
        let full = buf.age() == 0 || m.shown.len() != m.scratch.len() || settling;
        let rects: Vec<softbuffer::Rect> = if full {
            to_sb(0, 0, w, h).into_iter().collect()
        } else {
            diff_tiles(&m.shown, &m.scratch, w, h)
        };
        m.chrome_dirty = false;
        if rects.is_empty() {
            return;
        }
        if full {
            buf.copy_from_slice(&m.scratch);
        } else {
            for r in &rects {
                for y in r.y as usize..(r.y + r.height.get()) as usize {
                    let o = y * w + r.x as usize;
                    let n = r.width.get() as usize;
                    buf[o..o + n].copy_from_slice(&m.scratch[o..o + n]);
                }
            }
        }
        m.repaints.0 += 1;
        if let Some(t) = m.painting.take() {
            let took = t.elapsed();
            m.to_screen.0 += took;
            m.to_screen.1 += 1;
            m.to_screen.2 = m.to_screen.2.max(took);
        }
        if let Err(e) = buf.present_with_damage(&rects) {
            eprintln!("remora: present failed: {e}");
        }
        std::mem::swap(&mut m.shown, &mut m.scratch);
    }

    /// Repaints only what the session toolbar changed (shown, hidden,
    /// hovered): the picture under it, then the toolbar, one present.
    fn render_overlay(&mut self) {
        let Some(m) = &mut self.win else { return };
        let Some(r) = m.ui.take_overlay_damage() else {
            return;
        };
        if m.chrome_dirty {
            return; // a full repaint is coming anyway
        }
        let (w, h) = m.size;
        let (Some((id, area)), true) = (m.ui.session_area, m.shown.len() == w * h) else {
            // No live picture under it (RemoteApp, spanned): repaint it all.
            return self.dirty();
        };
        // Only over the picture: a floating panel beside it is chrome.
        let r = r.intersect(m.ui.session_clip.unwrap_or(area));
        if r.is_empty() {
            return;
        }
        let mode =
            m.ui.active_tab()
                .filter(|t| t.id == id)
                .map_or(DisplayMode::Resize, |t| t.display_mode);
        let bar_px = scrollbar_px(m.ui.scale);
        let hover = m.scroll_hover;
        let active = m
            .scroll_drag
            .and_then(|(sid, d)| (sid == id).then_some(d.axis));
        let colors = scrollbar_colors();
        let letterbox = crate::theme::pal().bg_sidebar;
        let Some(s) = self.sessions.get_mut(&id) else {
            return self.dirty();
        };
        let Some(worker) = s.worker.as_ref() else {
            return self.dirty();
        };
        {
            let mut cv = Canvas::new(&mut m.shown, w, h);
            cv.fill(r, letterbox);
            let sh = lock_recovered(&worker.shared);
            blit_session(
                &sh.fb,
                &mut m.shown,
                w,
                area,
                r,
                None,
                mode,
                &mut s.scroll,
                bar_px,
                hover,
                active,
                colors,
                letterbox,
            );
        }
        let mut cv = Canvas::new(&mut m.shown, w, h);
        cv.set_clip(r);
        m.ui.paint_overlays(&mut cv, &mut self.te, &self.fonts);
        let Ok(mut buf) = m.gfx.surface.buffer_mut() else {
            return;
        };
        let rects: Vec<softbuffer::Rect> =
            to_sb(r.x as usize, r.y as usize, r.w as usize, r.h as usize)
                .into_iter()
                .collect();
        if buf.age() == 0 {
            buf.copy_from_slice(&m.shown);
        } else {
            for y in r.y as usize..r.bottom() as usize {
                let o = y * w + r.x as usize;
                buf[o..o + r.w as usize].copy_from_slice(&m.shown[o..o + r.w as usize]);
            }
        }
        if let Err(e) = buf.present_with_damage(&rects) {
            eprintln!("remora: present failed: {e}");
        }
    }

    /// Copies only the active session's damaged rectangles to the screen.
    fn render_session_damage(&mut self) {
        let Some(m) = &mut self.win else { return };
        let Some((id, area)) = m.ui.session_area else {
            return;
        };
        if m.ui.session_backdrop() {
            return; // the dimmed last picture does not change
        }
        let (w, h) = m.size;
        if m.shown.len() != w * h {
            m.chrome_dirty = true;
            return self.render_chrome();
        }
        let mode =
            m.ui.active_tab()
                .filter(|t| t.id == id)
                .map_or(DisplayMode::Resize, |t| t.display_mode);
        let bar_px = scrollbar_px(m.ui.scale);
        let colors = scrollbar_colors();
        let letterbox = crate::theme::pal().bg_sidebar;
        let clip = m.ui.session_clip.unwrap_or(area);
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        let Some(worker) = s.worker.as_ref() else {
            return;
        };
        let mut sh = lock_recovered(&worker.shared);
        worker.notified.store(false, Ordering::Release);
        if sh.full {
            drop(sh);
            m.chrome_dirty = true;
            return self.render_chrome();
        }
        let damage = std::mem::take(&mut sh.damage);
        m.painting = sh.ready.take();
        let mut rects = Vec::new();
        for d in &damage {
            if let Some(r) = blit_session(
                &sh.fb,
                &mut m.shown,
                w,
                area,
                clip,
                Some(*d),
                mode,
                &mut s.scroll,
                bar_px,
                None,
                None,
                colors,
                letterbox,
            ) {
                rects.extend(to_sb(
                    r.x as usize,
                    r.y as usize,
                    r.w as usize,
                    r.h as usize,
                ));
            }
        }
        drop(sh);
        if rects.is_empty() {
            return;
        }
        // The toolbar floats over the picture: paint it again where the
        // update touched it (only there).
        if let Some(over) = m.ui.overlay_rect() {
            for r in &rects {
                let (x, y) = (r.x as i32, r.y as i32);
                let d =
                    Rect::new(x, y, r.width.get() as i32, r.height.get() as i32).intersect(over);
                if !d.is_empty() {
                    let mut cv = Canvas::new(&mut m.shown, w, h);
                    cv.set_clip(d);
                    m.ui.paint_session_overlay(&mut cv, &mut self.te, &self.fonts);
                }
            }
        }
        let Ok(mut buf) = m.gfx.surface.buffer_mut() else {
            return;
        };
        if buf.age() == 0 {
            buf.copy_from_slice(&m.shown);
            rects = to_sb(0, 0, w, h).into_iter().collect();
        } else {
            for r in &rects {
                for y in r.y as usize..(r.y + r.height.get()) as usize {
                    let o = y * w + r.x as usize;
                    let n = r.width.get() as usize;
                    buf[o..o + n].copy_from_slice(&m.shown[o..o + n]);
                }
            }
        }
        m.repaints.0 += 1;
        if let Some(t) = m.painting.take() {
            let took = t.elapsed();
            m.to_screen.0 += took;
            m.to_screen.1 += 1;
            m.to_screen.2 = m.to_screen.2.max(took);
        }
        if let Err(e) = buf.present_with_damage(&rects) {
            eprintln!("remora: present failed: {e}");
        }
    }

    /// Requests a server-side resize when fit-to-window is on and the tab size changed.
    fn fit_active(&mut self) {
        let Some(m) = &self.win else { return };
        let Some((id, area)) = m.ui.session_area else {
            return;
        };
        // A divider drags: one resize when it is let go, not one per move.
        if m.ui.resizing() {
            return;
        }
        let resize =
            m.ui.active_tab()
                .is_some_and(|t| t.display_mode == DisplayMode::Resize);
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        let want = (area.w.max(0) as u32, area.h.max(0) as u32);
        if resize && s.fit_requested != Some(want) && s.controls.request_resize(want.0, want.1) {
            s.fit_requested = Some(want);
        }
    }

    fn manager_key(&self, ev: &winit::event::KeyEvent) -> Option<Key> {
        if ev.state != ElementState::Pressed {
            return None;
        }
        let ctrl = self.mods.control_key() || (cfg!(target_os = "macos") && self.mods.super_key());
        Some(match &ev.logical_key {
            WKey::Named(n) => match n {
                NamedKey::Tab if ctrl && self.mods.shift_key() => Key::PrevTab,
                NamedKey::Tab if ctrl => Key::NextTab,
                NamedKey::Backspace => Key::Backspace,
                // The Windows edit-control shortcuts beside Ctrl+C/V.
                NamedKey::Insert if ctrl => Key::Copy,
                NamedKey::Insert if self.mods.shift_key() => {
                    Key::Paste(crate::clipboard::read_text()?)
                }
                NamedKey::Delete => Key::Delete,
                NamedKey::ArrowLeft => Key::Left,
                NamedKey::ArrowRight => Key::Right,
                NamedKey::ArrowUp => Key::Up,
                NamedKey::ArrowDown => Key::Down,
                NamedKey::Home => Key::Home,
                NamedKey::End => Key::End,
                NamedKey::Tab if self.mods.shift_key() => Key::BackTab,
                NamedKey::Tab => Key::Tab,
                NamedKey::Enter => Key::Enter,
                NamedKey::Escape => Key::Esc,
                NamedKey::PageUp => Key::PageUp,
                NamedKey::PageDown => Key::PageDown,
                NamedKey::Space if !ctrl => Key::Char(' '),
                _ => return None,
            },
            WKey::Character(s) if ctrl => match s.to_lowercase().as_str() {
                "a" => Key::SelectAll,
                "c" => Key::Copy,
                "x" => Key::Cut,
                "v" => Key::Paste(crate::clipboard::read_text()?),
                "n" => Key::New,
                "f" => Key::Find,
                "b" => Key::ToggleSidebar,
                "s" => Key::Save,
                // The command palette (and the editor-style alias).
                "k" => Key::Palette,
                "p" if self.mods.shift_key() => Key::Palette,
                _ => return None,
            },
            WKey::Character(s) => text_key(s)?,
            // Typed text without a key (VK_PACKET: an RDP client's Unicode
            // input, the touch keyboard, injected text): winit leaves the
            // key unidentified but carries the text (RDP-68).
            WKey::Unidentified(_) if !ctrl => text_key(ev.text.as_deref()?)?,
            _ => return None,
        })
    }

    fn keyboard(&mut self, ev: winit::event::KeyEvent, synthetic: bool) {
        // Ctrl+Shift+U installs an offered update (as in the other apps).
        let session_has_keys = self.win.as_ref().is_some_and(|m| m.ui.session_focus);
        if !session_has_keys
            && !self.screen_locked()
            && ev.state.is_pressed()
            && self.mods.control_key()
            && self.mods.shift_key()
            && matches!(&ev.logical_key, WKey::Character(c) if c.eq_ignore_ascii_case("u"))
            && self.update.is_some()
        {
            return self.handle_action(Action::InstallUpdate);
        }
        // Ctrl+Alt+Break switches full screen (as in mstsc), also from inside a session.
        if ev.state.is_pressed()
            && self.mods.control_key()
            && self.mods.alt_key()
            && matches!(
                ev.logical_key,
                WKey::Named(NamedKey::Pause | NamedKey::Cancel)
            )
        {
            let on = self.win.as_ref().is_some_and(|m| m.ui.fullscreen);
            return self.set_fullscreen(!on);
        }
        let Some(m) = &mut self.win else { return };
        // Not while the server helper's pairing question is up.
        let session = if m.ui.keys_to_session() {
            m.ui.session_area.map(|(id, _)| id)
        } else {
            None
        };
        // Ctrl+Alt+P: the session panel, also from inside a session (a
        // floating panel takes the keyboard; Esc gives it back).
        if panel_chord(&ev, self.mods) && m.ui.panel_shortcut(session) {
            if let Some(id) = session {
                self.send(id, session::release_modifiers());
            }
            return self.dirty();
        }
        if let Some(id) = session {
            // Alt (the host key) shows the toolbar while it is held; the
            // key still goes to the session.
            if matches!(ev.logical_key, WKey::Named(NamedKey::Alt)) {
                m.ui.alt_key(ev.state.is_pressed());
                self.render_overlay();
            }
            let Some(m) = &mut self.win else { return };
            let release = ev.state.is_pressed()
                && self.mods.control_key()
                && self.mods.alt_key()
                && matches!(ev.logical_key, WKey::Named(NamedKey::Home));
            if release {
                m.ui.session_focus = false;
                self.send(id, session::release_modifiers());
                self.dirty();
            } else if palette_chord(&ev, self.mods) {
                // Ctrl+Alt+K: the command palette over the session, which
                // gets the keyboard back when it closes.
                m.ui.open_palette(Some(id));
                self.send(id, session::release_modifiers());
                self.dirty();
            } else {
                // Scancodes, or Unicode by the tab's Keyboard setting and for
                // keys without one (touch keyboard, emoji panel).
                self.session_key(id, &ev, synthetic);
            }
            return;
        }
        if let Some(k) = self.manager_key(&ev) {
            let action = self.win.as_mut().and_then(|m| m.ui.key(k));
            self.dirty();
            if let Some(a) = action {
                self.handle_action(a);
            }
        }
    }

    /// Reports a sharing toggle; a failure switches it back off in the drawer.
    /// This PC's display scaling for the window, in percent.
    fn auto_scale(&self) -> u32 {
        self.win
            .as_ref()
            .map_or(100, |m| {
                (m.gfx.window.scale_factor() * 100.0).round() as u32
            })
            .clamp(100, 500)
    }

    /// The scale a tab should use: its own choice, or Auto.
    fn tab_scale(&self, id: u64) -> u32 {
        let own = self
            .win
            .as_ref()
            .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
            .and_then(|t| t.scale);
        own.unwrap_or_else(|| self.auto_scale())
    }

    fn toggle_result(
        &mut self,
        id: u64,
        r: Option<Result<(), String>>,
        on: bool,
        what: &str,
        reset: impl FnOnce(&mut ui::Tab),
    ) {
        rdp::trace!("ui: {what} switched {}", if on { "on" } else { "off" });
        match r {
            Some(Err(e)) => {
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    reset(t);
                }
                self.message(e, Tone::Warning);
            }
            Some(Ok(())) => {
                let text = if on {
                    format!("{what} shared.")
                } else {
                    format!("{what} no longer shared.")
                };
                self.message(text, Tone::Muted);
            }
            None => {}
        }
    }

    fn vault_result(&mut self, r: VaultResult) {
        let Some(m) = &mut self.win else { return };
        let ui = &mut m.ui;
        match r {
            VaultResult::Unlocked(Ok(key), remember) => {
                let remembered = remember.then(|| crate::vault::protect_key(&key)).flatten();
                match ui.store_mut().unlock(key) {
                    Ok(()) => {
                        if let (Some(blob), Some(path)) =
                            (remembered, ui.store_mut().remembered_key_path())
                            && let Err(e) = std::fs::write(&path, blob)
                        {
                            ui.set_message(
                                format!("Could not remember the key: {e}"),
                                Tone::Warning,
                            );
                        }
                        ui.vault_opened();
                    }
                    Err(e) => ui.vault_failed(e),
                }
            }
            VaultResult::Created(Ok(key)) => match ui.store_mut().create_vault(key) {
                Ok(()) => ui.vault_opened(),
                Err(e) => ui.vault_failed(e),
            },
            VaultResult::Unlocked(Err(e), _) | VaultResult::Created(Err(e)) => ui.vault_failed(e),
            VaultResult::Rekeyed(Ok(key)) => {
                let remember = ui.store_mut().remembered_key_path().filter(|p| p.exists());
                match ui.store_mut().rekey(key) {
                    Ok(()) => {
                        // A remembered key must follow the new password.
                        if let (Some(path), Some(blob)) = (
                            remember,
                            ui.store_mut()
                                .vault_key()
                                .and_then(crate::vault::protect_key),
                        ) {
                            let _ = std::fs::write(path, blob);
                        }
                        ui.settings_done(true, "Master password changed.".into());
                    }
                    Err(e) => ui.settings_done(false, e),
                }
            }
            VaultResult::Rekeyed(Err(e)) => ui.settings_done(false, e),
            VaultResult::Imported(Ok(mut imported)) => {
                // Passwords live only in the vault: without one they are
                // left out, and the result line says so.
                if !ui.store_is_vault() {
                    imported.drop_passwords();
                }
                let total = imported.connections.len();
                let groups = std::mem::take(&mut imported.groups);
                let connections = std::mem::take(&mut imported.connections);
                let added = ui.store_mut().merge(groups, connections);
                imported.report.duplicates = total.saturating_sub(added);
                match ui.store_mut().save() {
                    Ok(()) => ui.settings_done(true, imported.report.summary(added)),
                    Err(e) => ui.settings_done(false, e),
                }
                ui.refresh_selection();
            }
            VaultResult::Imported(Err(e)) => ui.settings_done(false, e),
        }
    }

    /// The worker finished: join it and show why in the tab.
    /// The network dropped a session: reconnect after a short wait, with the
    /// server's auto-reconnect cookie, a few times before giving up.
    fn dropped(&mut self, id: u64, why: String, cookie: Option<rdp::AutoReconnectCookie>) {
        self.helper_connection_ended(id);
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        let attempt = s.retries;
        let Some(&delay) = RETRY_DELAYS_S.get(attempt) else {
            return self.failed(
                id,
                format!(
                    "{why} (gave up after {} reconnect attempts)",
                    RETRY_DELAYS_S.len()
                ),
                crate::failure::Failure {
                    cause: crate::failure::Cause::ConnectionLost,
                    step: None,
                },
            );
        };
        s.retries += 1;
        s.retry_pending = true;
        if cookie.is_some() {
            s.cfg.auto_reconnect = cookie;
        }
        // Keep the last picture to show (dimmed) while reconnecting; a
        // failed attempt has none, so the first one's stays.
        if let Some(w) = &s.worker
            && let Ok(sh) = w.shared.lock()
            && sh.fb.width > 0
        {
            let mut fb = rdp::Framebuffer::new(sh.fb.width, sh.fb.height);
            fb.pixels.copy_from_slice(&sh.fb.pixels);
            s.last_fb = Some(fb);
        }
        let has_frame = s.last_fb.is_some();
        rdp::trace!(
            "ui: session {id} dropped ({why}); reconnect {}/{} in {delay} s",
            attempt + 1,
            RETRY_DELAYS_S.len()
        );
        self.ended(id, TabState::Connecting);
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.live.restart();
            t.live.reconnect = Some((attempt + 1, RETRY_DELAYS_S.len()));
            t.live.has_frame = has_frame;
        }
        self.message(
            format!(
                "Connection lost ({why}). Reconnecting in {delay} s, attempt {}/{}…",
                attempt + 1,
                RETRY_DELAYS_S.len()
            ),
            Tone::Warning,
        );
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(delay));
            let _ = proxy.send_event(UserEvent::Retry(id));
        });
    }

    /// The session failed: why, in technical and plain terms.
    fn failed(&mut self, id: u64, why: String, failure: crate::failure::Failure) {
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.live.stopped();
            t.live.failure = Some(failure);
        }
        if let Some(s) = self.sessions.get_mut(&id) {
            s.last_fb = None;
        }
        self.ended(id, TabState::Failed(why));
    }

    fn ended(&mut self, id: u64, state: TabState) {
        self.helper_connection_ended(id);
        // Its monitor or detached windows close; the tab tells what happened.
        self.pending_spans.retain(|p| p.spec.session != id);
        if self.spans.iter().any(|s| s.session == id) {
            self.spans.retain(|s| s.session != id);
            if self.span_focus == Some(id) {
                self.span_focus = None;
            }
        }
        if let Some(s) = self.sessions.get_mut(&id) {
            s.spanned = false;
            s.detached = false;
            if let Some(tx) = s.cert_reply.take() {
                let _ = tx.send(false);
            }
            if let Some(tx) = s.ssh_passphrase_reply.take() {
                let _ = tx.send(None);
            }
        }
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.spanned = false;
            t.detached = false;
            t.cert = None;
            t.ssh_passphrase = None;
        }
        self.rail_ended(id);
        // The worker's recorder finishes its file when the worker goes.
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.recording = false;
        }
        // Never wait on the window thread: a worker still running is told
        // to close and finishes on its own (RDP-55).
        if let Some(s) = self.sessions.get_mut(&id)
            && let Some(mut w) = s.worker.take()
        {
            w.close();
            if let Some(t) = w.thread.take()
                && t.is_finished()
            {
                let _ = t.join();
            }
        }
        if let Some(m) = &mut self.win
            && state != TabState::Connecting
        {
            // Its saved connection keeps when and how long it ran.
            m.ui.session_ended(id);
        }
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.state = state;
        }
        self.dirty();
    }

    /// A session reported damage: refresh its Home thumbnail now, or once
    /// after the throttle, or not at all while Home is hidden.
    fn thumb_frame(&mut self, id: u64) {
        let Some(m) = &mut self.win else { return };
        if self.sessions.get(&id).is_some_and(|s| s.rail.is_some()) {
            return;
        }
        match m.ui.thumb_due(id) {
            ui::ThumbDue::No => {}
            ui::ThumbDue::Now => {
                self.make_thumb(id);
                self.dirty();
            }
            ui::ThumbDue::After(wait) => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(wait);
                    let _ = proxy.send_event(UserEvent::Thumb(id));
                });
            }
        }
    }

    fn make_thumb(&mut self, id: u64) {
        let Some(m) = &mut self.win else { return };
        make_thumbs(&mut m.ui, &self.sessions, &[id]);
    }

    fn active_session_fb_size(&self, id: u64) -> Option<(usize, usize)> {
        let s = self.sessions.get(&id)?;
        let sh = s.worker.as_ref()?.shared.lock().ok()?;
        (sh.fb.width > 0 && sh.fb.height > 0).then_some((sh.fb.width, sh.fb.height))
    }

    fn scrollbar_at(&self, x: i32, y: i32) -> Option<(u64, scale::Scrollbars, ScrollbarHit)> {
        let m = self.win.as_ref()?;
        let (id, area) = m.ui.session_area?;
        if m.ui.session_backdrop()
            || m.ui.over_overlay(x, y)
            || m.ui.over_divider(x, y)
            || m.ui.resizing()
            || m.ui.session_input_blocked()
        {
            return None;
        }
        let visible = m.ui.session_clip.unwrap_or(area);
        if !visible.contains(x, y) {
            return None;
        }
        let mode =
            m.ui.active_tab()
                .filter(|t| t.id == id)
                .map_or(DisplayMode::Resize, |t| t.display_mode);
        if mode != DisplayMode::Actual {
            return None;
        }
        let (fb_w, fb_h) = self.active_session_fb_size(id)?;
        let s = self.sessions.get(&id)?;
        let bars = s.scroll.layout(area, fb_w, fb_h, scrollbar_px(m.ui.scale));
        let hit = bars.hit(x, y)?;
        Some((id, bars, hit))
    }

    /// Shows the remote cursor while the pointer is over a session picture,
    /// otherwise the app's own (I-beam over fields, arrow elsewhere).
    fn apply_cursor(&mut self) {
        let Some(m) = &self.win else { return };
        let (x, y) = m.cursor;
        let over_bar_or_letterbox = m.scroll_drag.is_some()
            || m.scroll_hover.is_some()
            || match m.ui.session_area {
                Some((id, area)) if area.contains(x, y) => {
                    let mode =
                        m.ui.active_tab()
                            .filter(|t| t.id == id)
                            .map_or(DisplayMode::Resize, |t| t.display_mode);
                    let effective = self
                        .active_session_fb_size(id)
                        .map_or(mode, |(fw, fh)| mode.effective(area, fw, fh));
                    match effective {
                        DisplayMode::Resize => false,
                        DisplayMode::SmartSize => self
                            .active_session_fb_size(id)
                            .is_some_and(|(fw, fh)| !scale::fit_rect(area, fw, fh).contains(x, y)),
                        DisplayMode::Actual => self
                            .active_session_fb_size(id)
                            .zip(self.sessions.get(&id))
                            .is_some_and(|((fw, fh), s)| {
                                let bars = s.scroll.layout(area, fw, fh, scrollbar_px(m.ui.scale));
                                !bars.view.contains(x, y)
                            }),
                    }
                }
                _ => false,
            };
        let want = match m.ui.session_area {
            // A divider's grip, or one being dragged (over the picture too).
            _ if m.ui.cursor_is_resize() => Shown::Icon(CursorIcon::ColResize),
            _ if over_bar_or_letterbox => Shown::Icon(CursorIcon::Default),
            Some((id, area))
                if area.contains(x, y)
                    && !m.ui.over_overlay(x, y)
                    && !m.ui.session_backdrop()
                    && !m.ui.session_input_blocked() =>
            {
                let c = self
                    .sessions
                    .get(&id)
                    .map_or(RemoteCursor::Default, |s| s.cursor.clone());
                Shown::Remote(c)
            }
            _ if m.ui.cursor_is_text() => Shown::Icon(CursorIcon::Text),
            _ => Shown::Icon(CursorIcon::Default),
        };
        let Some(m) = &mut self.win else { return };
        if want == m.shown_cursor {
            return;
        }
        let w = &m.gfx.window;
        match &want {
            Shown::Icon(icon) => {
                w.set_cursor_visible(true);
                w.set_cursor(*icon);
            }
            Shown::Remote(RemoteCursor::Default) => {
                w.set_cursor_visible(true);
                w.set_cursor(CursorIcon::Default);
            }
            Shown::Remote(RemoteCursor::Hidden) => w.set_cursor_visible(false),
            Shown::Remote(RemoteCursor::Custom(c)) => {
                w.set_cursor_visible(true);
                w.set_cursor(c.clone());
            }
        }
        m.shown_cursor = want;
    }

    fn mouse_to_session(&self, x: i32, y: i32) -> Option<(u64, u16, u16)> {
        let m = self.win.as_ref()?;
        if m.scroll_drag.is_some() {
            return None;
        }
        let (id, area) = m.ui.session_area?;
        // The toolbar over the picture takes its own clicks.
        if m.ui.session_backdrop() || m.pressed_in != Some(id) && m.ui.over_overlay(x, y) {
            return None;
        }
        // A divider's grip overlaps the picture's edge; a drag is not input.
        if m.pressed_in != Some(id) && (m.ui.over_divider(x, y) || m.ui.resizing()) {
            return None;
        }
        // The session panel floats over the picture (a click on the
        // picture only closes it), or that click is still down.
        if m.ui.session_input_blocked() {
            return None;
        }
        let (fb_w, fb_h) = self.active_session_fb_size(id)?;
        let s = self.sessions.get(&id)?;
        let visible = m.ui.session_clip.unwrap_or(area);
        let dragging = m.pressed_in == Some(id);
        if !dragging && !visible.contains(x, y) {
            return None;
        }
        let mode =
            m.ui.active_tab()
                .filter(|t| t.id == id)
                .map_or(DisplayMode::Resize, |t| t.display_mode);
        scale::window_to_session(
            mode,
            area,
            fb_w,
            fb_h,
            s.scroll,
            scrollbar_px(m.ui.scale),
            x,
            y,
            dragging,
        )
        .map(|(fx, fy)| (id, fx, fy))
    }
}

/// Refreshes a tab's cached `Config` from its saved (resolved) connection so
/// clicking **Retry** after editing credentials or settings uses the latest
/// values instead of the stale ones captured when the tab was first opened.
///
/// If the saved connection does not store a password, the session's existing
/// in-memory password (entered when opening the tab) is preserved so transient
/// network reconnects keep working.
fn refresh_reconnect_cfg(cfg: &mut Config, r: &crate::store::Connection) {
    cfg.port = r.port;
    cfg.username = r.user.clone();
    if let Some(pw) = r.password.as_deref()
        && !pw.is_empty()
    {
        cfg.password = pw.to_string();
    }
    cfg.bitmap_cache_dir = crate::settings::bitmap_cache_dir(&r.host, r.port);
    cfg.legacy_security = r.legacy_security;
    cfg.admin_console = r.admin_console;
    let trim_opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    };
    cfg.alternate_shell = trim_opt(&r.alternate_shell);
    cfg.working_dir = trim_opt(&r.working_dir);
    #[cfg(windows)]
    {
        cfg.auth = r.kerberos.then(crate::sspi::factory);
    }
    #[cfg(target_os = "macos")]
    {
        cfg.auth = r.kerberos.then(crate::macos::auth_factory);
    }
    cfg.gateway = crate::ui::parse_gateway(&r.gateway).map(|gw| {
        let gw_user = {
            let u = r.gateway_user.trim();
            if u.is_empty() { r.user.as_str() } else { u }
        };
        let gw_pass = r.gateway_password.as_deref().unwrap_or(&cfg.password);
        let mut g = rdp::GatewayConfig::new(&gw.0, gw_user, gw_pass);
        g.port = gw.1;
        if r.gateway_rpc {
            g.transport = rdp::gateway::GatewayTransport::Rpc;
        }
        g
    });
}

/// Makes the Home thumbnails of these sessions from their framebuffers.
fn make_thumbs(ui: &mut Ui, sessions: &HashMap<u64, Session>, ids: &[u64]) {
    let Some((tw, th)) = ui.thumb_target() else {
        return;
    };
    for &id in ids {
        let Some(worker) = sessions.get(&id).and_then(|s| s.worker.as_ref()) else {
            continue;
        };
        let pic = {
            let sh = lock_recovered(&worker.shared);
            crate::thumb::of_framebuffer(&sh.fb, tw, th)
        };
        ui.set_thumb(id, pic);
    }
}

fn scrollbar_px(scale: f32) -> i32 {
    (scale::SCROLLBAR_SIZE * scale).round().max(8.0) as i32
}

fn scrollbar_colors() -> ScrollbarColors {
    let c = crate::theme::pal();
    ScrollbarColors {
        track: c.surface,
        thumb: c.scrollbar,
        thumb_hover: c.text_muted,
        thumb_active: c.accent,
        border: c.divider,
    }
}

/// Copies the session picture (all of it, or one damaged rectangle) into
/// `frame` at `area` according to `mode`, clipped to `clip`.
#[allow(clippy::too_many_arguments)]
fn blit_session(
    fb: &rdp::Framebuffer,
    frame: &mut [u32],
    frame_w: usize,
    area: Rect,
    clip: Rect,
    only: Option<rdp::Damage>,
    mode: DisplayMode,
    scroll: &mut ScrollState,
    bar_px: i32,
    hover: Option<ScrollbarHit>,
    active: Option<ScrollAxis>,
    colors: ScrollbarColors,
    letterbox: u32,
) -> Option<Rect> {
    match mode.effective(area, fb.width, fb.height) {
        DisplayMode::Resize => {
            *scroll = ScrollState::default();
            scale::blit_1to1(fb, frame, frame_w, area, clip, ScrollState::default(), only)
        }
        DisplayMode::SmartSize => {
            *scroll = ScrollState::default();
            scale::blit_scaled(fb, frame, frame_w, area, clip, only, letterbox)
        }
        DisplayMode::Actual => {
            let bars = scroll.layout(area, fb.width, fb.height, bar_px);
            scroll.clamp(bars.max_x, bars.max_y);
            let out = scale::blit_1to1(fb, frame, frame_w, bars.view, clip, *scroll, only);
            if only.is_none() && bars.has_bars() {
                scale::paint_scrollbars(frame, frame_w, clip, &bars, hover, active, colors);
            }
            match only {
                None => {
                    let full = area.intersect(clip);
                    (!full.is_empty()).then_some(full).or(out)
                }
                Some(_) => out,
            }
        }
    }
}

impl ApplicationHandler<UserEvent> for App {
    /// After a resize or move settles, present the whole window once more.
    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        for pending in std::mem::take(&mut self.pending_spans) {
            self.open_span(el, pending);
        }
        let suppress_main_touch = self.win.as_ref().is_some_and(|m| {
            let Some((id, area)) = m.ui.session_area else {
                return false;
            };
            let Some(tab) = m.ui.active_tab().filter(|t| t.id == id) else {
                return false;
            };
            let effective = self
                .active_session_fb_size(id)
                .map_or(tab.display_mode, |(fw, fh)| {
                    tab.display_mode.effective(area, fw, fh)
                });
            match effective {
                DisplayMode::Resize => false,
                DisplayMode::SmartSize => true,
                DisplayMode::Actual => {
                    let scrolled = self
                        .sessions
                        .get(&id)
                        .is_some_and(|s| s.scroll != ScrollState::default());
                    let has_bars = self
                        .active_session_fb_size(id)
                        .zip(self.sessions.get(&id))
                        .is_some_and(|((fw, fh), s)| {
                            s.scroll
                                .layout(area, fw, fh, scrollbar_px(m.ui.scale))
                                .has_bars()
                        });
                    scrolled || has_bars
                }
            }
        });
        let saved_session_area = if suppress_main_touch {
            self.win.as_mut().and_then(|m| m.ui.session_area.take())
        } else {
            None
        };
        self.sync_touch();
        if let (Some(sa), Some(m)) = (saved_session_area, self.win.as_mut()) {
            m.ui.session_area = Some(sa);
        }
        self.helper_tick();
        let latency_at = self.latency_tick();
        // Idle auto-lock of the vault.
        let lock_at = self.auto_lock_deadline();
        if lock_at.is_some_and(|t| std::time::Instant::now() >= t) {
            self.lock_app(true);
        }
        // RemoteApp sessions whose apps all closed end after a while.
        let rail_at = self.rail_timers();
        let lock_at = [
            self.auto_lock_deadline(),
            rail_at,
            self.helper_redraw,
            latency_at,
        ]
        .into_iter()
        .flatten()
        .min();
        let wait = |t: Option<std::time::Instant>| match t {
            Some(t) => ControlFlow::WaitUntil(t),
            None => ControlFlow::Wait,
        };
        let settle = self.win.as_ref().and_then(|m| m.settle);
        let Some(t) = settle else {
            el.set_control_flow(wait(lock_at));
            return;
        };
        if std::time::Instant::now() >= t {
            if let Some(m) = &mut self.win {
                m.settle = None;
                m.shown.clear();
            }
            self.dirty();
            el.set_control_flow(wait(lock_at));
        } else {
            el.set_control_flow(wait(Some(lock_at.map_or(t, |l| l.min(t)))));
        }
    }

    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.win.is_none() {
            let attrs = Window::default_attributes()
                .with_title("Remora")
                .with_inner_size(LogicalSize::new(1320.0, 860.0))
                .with_min_inner_size(LogicalSize::new(900.0, 560.0))
                .with_window_icon(crate::icon::window_icon(64))
                .with_theme(winit_theme(self.settings.theme));
            #[cfg(target_os = "macos")]
            let attrs = {
                use winit::platform::macos::WindowAttributesExtMacOS;
                attrs
                    .with_fullsize_content_view(true)
                    .with_titlebar_transparent(true)
                    .with_title_hidden(true)
            };
            // The taskbar (and Alt+Tab) uses the large icon; give it full resolution.
            #[cfg(windows)]
            let attrs = {
                use winit::platform::windows::WindowAttributesExtWindows;
                attrs.with_taskbar_icon(crate::icon::window_icon(256))
            };
            let made = el
                .create_window(attrs)
                .map_err(|e| e.to_string())
                .and_then(|w| {
                    let window = Rc::new(w);
                    let ctx = Context::new(window.clone()).map_err(|e| e.to_string())?;
                    let surface = Surface::new(&ctx, window.clone()).map_err(|e| e.to_string())?;
                    Ok(Gfx { window, surface })
                });
            match made {
                Ok(mut gfx) => {
                    // Before reading the size: removing the caption grows the client area.
                    let framed = self.install_frame(&gfx);
                    #[cfg(target_os = "macos")]
                    let title_inset = crate::macos::main_titlebar(&gfx.window);
                    let proxy = std::sync::Mutex::new(self.proxy.clone());
                    crate::keyhook::install(move |scancode, extended, down| {
                        if let Ok(p) = proxy.lock() {
                            let _ = p.send_event(UserEvent::HookKey(scancode, extended, down));
                        }
                    });
                    let scale = gfx.window.scale_factor() as f32;
                    let sz = gfx.window.inner_size();
                    if let (Some(w), Some(h)) =
                        (NonZeroU32::new(sz.width), NonZeroU32::new(sz.height))
                    {
                        let _ = gfx.surface.resize(w, h);
                    }
                    apply_theme(self.settings.theme, &gfx.window);
                    gfx.window.request_redraw();
                    self.win = Some(MainWin {
                        gfx,
                        ui: {
                            let mut ui = Ui::new(Store::load(), scale);
                            remembered_unlock(&mut ui);
                            ui.speakers = crate::audio::output_devices();
                            ui.mics = crate::mic::input_devices();
                            ui.local_ports = local_port_names();
                            // Other apps' connection files: only whether they exist.
                            ui.import_found = crate::import::found();
                            // Names only; no camera is opened.
                            ui.cams = crate::camera::names();
                            ui.local_monitors = crate::monitors::list();
                            // Loads the folder picker's shell components early.
                            crate::picker::prewarm();
                            std::thread::spawn(|| {
                                clean_clipboard_files(&rdp::cliprdr::default_file_root());
                                // Left by rdpc, the app's name before Remora.
                                clean_clipboard_files(&std::env::temp_dir().join("rdpc-clip"));
                            });
                            ui.auto_lock = self.settings.auto_lock_minutes;
                            ui.check_updates = self.settings.check_updates;
                            ui.diagnostic_log = rdp::log::verbose();
                            ui.remembered = remembered_exists(&mut ui);
                            ui.update_channel = self.settings.update_channel.clone();
                            ui.verify_os_ca = self.settings.verify_os_ca;
                            ui.recording_dir = self.settings.recording_dir.clone();
                            ui.recording_fps = self.settings.recording_fps;
                            ui.recording_audio = self.settings.recording_audio;
                            ui.known_hosts = crate::known_hosts::list();
                            ui.theme = self.settings.theme;
                            ui.set_layout(
                                self.settings.sidebar_collapsed,
                                self.settings.sidebar_width,
                                self.settings.panel_width,
                            );
                            ui.panel_pinned = self.settings.panel_pinned;
                            ui.stats_overlay = self.settings.stats_overlay;
                            ui.helper_hint_off = self.settings.helper_hint_off.clone();
                            ui.helper_update_off = self.settings.helper_update_off.clone();
                            ui.helper_pins = crate::helper_app::pinned_servers();
                            ui.client_fp = crate::link_key::fingerprint();
                            if self.settings.check_updates {
                                check_for_update(
                                    self.proxy.clone(),
                                    self.settings.update_channel.clone(),
                                );
                            }
                            ui.custom_frame = framed;
                            #[cfg(target_os = "macos")]
                            {
                                ui.mac_title_inset = title_inset;
                            }
                            ui
                        },
                        shown: Vec::new(),
                        scratch: Vec::new(),
                        size: (sz.width as usize, sz.height as usize),
                        cursor: (-1, -1),
                        shown_cursor: Shown::Icon(CursorIcon::Default),
                        chrome_dirty: true,
                        repaints: (0, std::time::Instant::now()),
                        painting: None,
                        to_screen: Default::default(),
                        settle: None,
                        pressed_in: None,
                        scroll_drag: None,
                        scroll_hover: None,
                    });
                }
                Err(e) => {
                    eprintln!("remora: cannot open a window: {e}");
                    self.exit_code = 1;
                    el.exit();
                    return;
                }
            }
        }
        if let Some((name, cfg, opts)) = self.direct.take() {
            self.start_session(name, cfg, false, opts, Vec::new());
        }
    }

    fn user_event(&mut self, el: &ActiveEventLoop, event: UserEvent) {
        let (id, ev) = match event {
            // A worker that a reconnect replaced still reports its end
            // ("disconnected"); taken for the tab's current worker, that
            // ended the new connection and hung the window (RDP-55).
            UserEvent::Session(id, serial, ev) => {
                let current = self
                    .sessions
                    .get(&id)
                    .and_then(|s| s.worker.as_ref())
                    .is_some_and(|w| w.sent(serial));
                if !current {
                    rdp::trace!("ui: session {id}: event from a replaced connection ignored");
                    return;
                }
                (id, ev)
            }
            UserEvent::Helper(id) => return self.helper_events(id),
            UserEvent::HelperDownload(id, r) => return self.helper_downloaded(id, r),
            UserEvent::PickedFiles(id, files) => return self.send_files(id, files),
            UserEvent::PickedDownloads(dir) => {
                // Received files need the Mark-of-the-Web: say at once when
                // the folder's drive cannot keep it (the download would be
                // refused).
                if crate::helper_app::named_streams(&dir) == Some(false) {
                    self.message(
                        "That folder's drive can't mark files from the internet, so downloads \
                         there would be refused; choose a folder on an NTFS drive.",
                        Tone::Warning,
                    );
                }
                if let Some(m) = &mut self.win {
                    m.ui.form_set_download_dir(dir.to_string_lossy().into_owned());
                }
                return self.dirty();
            }
            UserEvent::Thumb(id) => {
                if self.win.as_mut().is_some_and(|m| m.ui.thumb_tick(id)) {
                    self.make_thumb(id);
                    self.dirty();
                }
                return;
            }
            UserEvent::Vault(r) => {
                let was_locked = self.screen_locked();
                self.vault_result(r);
                if was_locked && !self.screen_locked() {
                    self.unveil();
                }
                return self.dirty();
            }
            UserEvent::UpdateAvailable(c) => {
                rdp::trace!("ui: update {} available", c.version);
                if let Some(m) = &mut self.win {
                    m.ui.update = Some(c.version.to_string());
                    m.ui.settings_note = Some((
                        format!(
                            "Remora {} is available: Ctrl+Shift+U or Update in the status bar.",
                            c.version
                        ),
                        Tone::Success,
                    ));
                }
                self.update = Some(c);
                return self.dirty();
            }
            UserEvent::UpToDate(r) => {
                if let Some(m) = &mut self.win {
                    match r {
                        Ok(()) => m.ui.settings_done(
                            true,
                            format!(
                                "Remora {} is the newest version.",
                                env!("CARGO_PKG_VERSION")
                            ),
                        ),
                        Err(e) => {
                            m.ui.settings_done(false, format!("Update check failed: {e}"))
                        }
                    }
                }
                return self.dirty();
            }
            UserEvent::UpdateStarted(Ok(())) => {
                // The setup waits for Remora to exit, installs and starts it again.
                return self.close_all(el);
            }
            UserEvent::UpdateStarted(Err(e)) => {
                if let Some(m) = &mut self.win {
                    m.ui.update_busy = false;
                }
                return self.message(format!("Update failed: {e}"), Tone::Danger);
            }
            UserEvent::HookKey(scancode, extended, down) => {
                let main = self
                    .win
                    .as_ref()
                    .filter(|m| m.ui.keys_to_session())
                    .and_then(|m| m.ui.session_area.map(|(id, _)| id));
                if let Some(id) = self.app_focus.or(main) {
                    self.send(
                        id,
                        vec![InputEvent::Key {
                            scancode,
                            extended,
                            down,
                        }],
                    );
                }
                return;
            }
            UserEvent::Picked(target, Some(path)) => {
                let path = path.to_string_lossy().into_owned();
                match target {
                    Some(id) => self.handle_action(Action::AddDrive(id, path)),
                    None => {
                        if let Some(m) = &mut self.win {
                            m.ui.form_add_folder(path);
                        }
                    }
                }
                return self.dirty();
            }
            UserEvent::Picked(_, None) => return,
            UserEvent::PickedRecordingDir(dir) => {
                let path = dir.to_string_lossy().into_owned();
                self.settings.recording_dir = Some(path.clone());
                let _ = self.settings.save();
                if let Some(m) = &mut self.win {
                    m.ui.recording_dir = Some(path);
                }
                return self.dirty();
            }
            UserEvent::Notice(text, tone) => {
                self.message(text, tone);
                return;
            }
            UserEvent::Recorded(r) => {
                match r {
                    Ok(info) => {
                        let secs = info.duration.as_secs();
                        self.message(
                            format!(
                                "Recording saved: {} ({}:{:02}, {:.1} MB).",
                                info.path.display(),
                                secs / 60,
                                secs % 60,
                                info.bytes as f64 / 1e6
                            ),
                            Tone::Success,
                        );
                    }
                    Err(e) => self.message(format!("Recording failed: {e}"), Tone::Danger),
                }
                return;
            }
            UserEvent::ExportTo(path) => {
                if let Some(m) = &mut self.win {
                    let r =
                        m.ui.store_mut()
                            .export_backup()
                            .and_then(|b| std::fs::write(&path, b).map_err(|e| e.to_string()));
                    match r {
                        Ok(()) => {
                            m.ui.settings_done(true, format!("Exported to {}.", path.display()))
                        }
                        Err(e) => m.ui.settings_done(false, e),
                    }
                }
                return self.dirty();
            }
            UserEvent::ShadowSessions(host, r) => {
                if let Some(m) = &mut self.win {
                    m.ui.shadow_sessions(&host, r);
                }
                return self.dirty();
            }
            UserEvent::SharedDesktop(host, r) => {
                // A shadow request whose dialog was closed meanwhile is
                // dropped: closing it is how the user gives up waiting.
                if let Some(h) = &host
                    && !self.win.as_ref().is_some_and(|m| m.ui.shadow_waiting(h))
                {
                    return;
                }
                match r {
                    Ok((name, cfg)) => {
                        if let Some(m) = &mut self.win {
                            m.ui.shadow_done();
                        }
                        self.start_session(
                            name,
                            *cfg,
                            false,
                            SessionOptions {
                                display_mode: DisplayMode::Actual,
                                ..Default::default()
                            },
                            Vec::new(),
                        );
                    }
                    Err(e) => {
                        let shown = self.win.as_mut().is_some_and(|m| m.ui.shadow_failed(&e));
                        if !shown {
                            self.message(e, Tone::Danger);
                        }
                    }
                }
                return self.dirty();
            }
            UserEvent::ImportFrom(path, probe) => {
                if let Some(m) = &mut self.win {
                    match probe {
                        Ok(probe) => {
                            m.ui.import_file = Some(path);
                            m.ui.import_probe = Some(probe);
                            m.ui.settings_note = None;
                            if probe.needs_password {
                                m.ui.focus_import();
                            }
                        }
                        Err(e) => {
                            m.ui.import_file = None;
                            m.ui.import_probe = None;
                            m.ui.settings_done(false, e);
                        }
                    }
                }
                return self.dirty();
            }
            UserEvent::Certificate(id, prompt, reply) => {
                match self.sessions.get_mut(&id) {
                    Some(s) => s.cert_reply = Some(reply),
                    None => {
                        let _ = reply.send(false);
                        return;
                    }
                }
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.cert = Some(prompt);
                }
                return self.dirty();
            }
            UserEvent::SshPassphrase(id, prompt, reply) => {
                match self.sessions.get_mut(&id) {
                    Some(s) => {
                        if let Some(old) = s.ssh_passphrase_reply.replace(reply) {
                            let _ = old.send(None);
                        }
                    }
                    None => {
                        let _ = reply.send(None);
                        return;
                    }
                }
                if let Some(m) = &mut self.win {
                    m.ui.open_ssh_passphrase(id, prompt);
                }
                return self.dirty();
            }
            UserEvent::Retry(id) => {
                if let Some(s) = self.sessions.get_mut(&id)
                    && std::mem::take(&mut s.retry_pending)
                {
                    self.reconnect(id);
                }
                return;
            }
            UserEvent::Frame => {
                if let Some(m) = &mut self.win {
                    #[cfg(windows)]
                    {
                        m.ui.max_state = crate::frame::max_button_state();
                    }
                    m.ui.maximized = m.gfx.window.is_maximized();
                }
                return self.dirty();
            }
        };
        let active = self.win.as_ref().and_then(|w| w.ui.active) == Some(id);
        if matches!(ev, session::Event::Frame) {
            self.thumb_frame(id);
        }
        match ev {
            session::Event::Progress(step) => {
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.live.progress(step);
                }
                if active {
                    self.dirty();
                }
            }
            session::Event::Connected(info) => {
                let mut layout = None;
                if let Some(s) = self.sessions.get_mut(&id) {
                    // Fail closed: the helper channels answer only once the
                    // connection is known to be TLS-protected.
                    s.controls.helper().set_transport_protocol(info.protocol);
                    s.retries = 0;
                    s.last_fb = None;
                    let keys = s.keys.get_mut();
                    keys.connected(info.unicode_input());
                    layout = Some(keys.sent_layout);
                }
                // The new session starts with this PC's lock keys.
                self.send(id, self.lock_sync(id));
                if let Some(m) = &mut self.win {
                    m.ui.session_started(id);
                }
                let mut host = self
                    .sessions
                    .get(&id)
                    .map_or(String::new(), |s| s.cfg.host.clone());
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.state = TabState::Connected {
                        width: info.width,
                        height: info.height,
                        bpp: info.bpp,
                    };
                    t.keyboard_layout = layout;
                    t.live.connected();
                    // After a redirection the session runs on the target.
                    if let Some(to) = &t.redirected_to {
                        host = to.clone();
                    }
                }
                self.message(
                    format!("Connected: {host} ({}×{}).", info.width, info.height),
                    Tone::Muted,
                );
            }
            session::Event::Pointer(p) => {
                let Some(s) = self.sessions.get_mut(&id) else {
                    return;
                };
                s.cursor = match p {
                    rdp::PointerUpdate::Default => RemoteCursor::Default,
                    rdp::PointerUpdate::Hidden => RemoteCursor::Hidden,
                    rdp::PointerUpdate::Shape(shape) => {
                        if let Some((_, c)) = s.cursors.iter().find(|(k, _)| Arc::ptr_eq(k, &shape))
                        {
                            RemoteCursor::Custom(c.clone())
                        } else {
                            match CustomCursor::from_rgba(
                                shape.rgba.clone(),
                                shape.width,
                                shape.height,
                                shape.hotspot_x,
                                shape.hotspot_y,
                            ) {
                                Ok(src) => {
                                    let c = el.create_custom_cursor(src);
                                    // Bounded: the server cache has 32 slots; keep a little history.
                                    if s.cursors.len() >= 64 {
                                        s.cursors.remove(0);
                                    }
                                    s.cursors.push((shape, c.clone()));
                                    RemoteCursor::Custom(c)
                                }
                                Err(_) => RemoteCursor::Default,
                            }
                        }
                    }
                };
                self.apply_cursor();
                self.apply_span_cursor(id);
                self.apply_rail_cursor(id);
            }
            session::Event::RailReady(handle) => self.rail_ready(id, handle),
            session::Event::Rail(events) => self.rail_events(el, id, events),
            session::Event::SharedReady(handle) => {
                let level = handle.control();
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.shared = Some(handle);
                }
                self.set_shared_level(id, level);
            }
            session::Event::Shared(events) => {
                for ev in &events {
                    if let rdp::MultipartyEvent::ControlChanged(level) = ev {
                        self.set_shared_level(id, *level);
                    }
                    let tone = match ev {
                        rdp::MultipartyEvent::ControlChanged(rdp::Control::Interact) => {
                            Tone::Accent
                        }
                        rdp::MultipartyEvent::Paused(true) => Tone::Warning,
                        _ => Tone::Muted,
                    };
                    self.message(crate::shadow::event_text(ev), tone);
                }
            }
            session::Event::Frame if self.sessions.get(&id).is_some_and(|s| s.rail.is_some()) => {
                self.render_rail(id);
            }
            session::Event::Frame
                if self
                    .sessions
                    .get(&id)
                    .is_some_and(|s| s.spanned || s.detached) =>
            {
                self.render_spans(id);
            }
            session::Event::Frame => {
                if active {
                    if let Some(w) = &self.win {
                        w.gfx.window.request_redraw();
                    }
                } else if let Some(worker) = self.sessions.get(&id).and_then(|s| s.worker.as_ref())
                {
                    // Hidden tab: drop the damage; switching to it blits the whole picture.
                    let mut sh = lock_recovered(&worker.shared);
                    sh.damage.clear();
                    sh.ready = None;
                    drop(sh);
                    worker.notified.store(false, Ordering::Release);
                }
            }
            session::Event::Closed { error_info, .. }
                if crate::failure::is_graphics_failure(error_info)
                    && self.graphics_fallback(id) => {}
            session::Event::Closed { why, error_info } => {
                use crate::failure::{EndReason, Outcome};
                let (why, outcome) = if why == "disconnected" {
                    (
                        "disconnected by you".into(),
                        Outcome::Ended(EndReason::ByYou),
                    )
                } else {
                    (why, crate::failure::closed(error_info))
                };
                match outcome {
                    Outcome::Failed(cause) => {
                        let failure = crate::failure::Failure { cause, step: None };
                        self.failed(id, why, failure)
                    }
                    Outcome::Ended(reason) => {
                        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                            t.live.stopped();
                            t.live.ended = Some(reason);
                        }
                        self.ended(id, TabState::Ended(why));
                    }
                }
            }
            // A reconnect attempt that cannot reach the server yet: the
            // automatic retries go on.
            session::Event::Failed { why, failure }
                if failure.cause.is_network()
                    && self.sessions.get(&id).is_some_and(|s| s.retries > 0) =>
            {
                self.dropped(id, why, None)
            }
            session::Event::Failed { why, failure } => self.failed(id, why, failure),
            session::Event::Dropped {
                why,
                cookie,
                udp_failed,
            } => {
                if udp_failed && let Some(s) = self.sessions.get_mut(&id) {
                    // UDP failed (blocked, lost or refused): this tab's
                    // reconnects stay on TCP.
                    rdp::trace!("ui: session {id}: UDP failed; reconnects use TCP only");
                    s.cfg.multitransport = false;
                }
                self.dropped(id, why, cookie)
            }
            session::Event::Redirected { cfg, to } => self.redirected(id, *cfg, to),
            session::Event::Stats(mut st) => {
                let Some(m) = &mut self.win else { return };
                if active {
                    let (n, since) =
                        std::mem::replace(&mut m.repaints, (0, std::time::Instant::now()));
                    st.repaints_per_s = n as f64 / since.elapsed().as_secs_f64().max(1e-3);
                    let (sum, count, worst) = std::mem::take(&mut m.to_screen);
                    st.screen_ms = (count > 0).then(|| {
                        let ms = |d: std::time::Duration| d.as_secs_f64() * 1000.0;
                        (ms(sum) / count as f64, ms(worst))
                    });
                }
                let shown = m.ui.set_stats(id, st);
                if m.ui.helper_hint_changed(id) {
                    // The no-helper notice came or went: lay out again.
                    return self.dirty();
                }
                if shown {
                    self.render_overlay();
                }
            }
            session::Event::Network(n) => {
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.network = n.summary();
                }
                self.dirty();
            }
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, wid: WindowId, event: WindowEvent) {
        self.window_event_inner(el, wid, event);
        if std::mem::take(&mut self.quit) {
            self.close_all(el);
        }
    }
}

impl App {
    /// Disconnects every session and ends the event loop.
    fn close_all(&mut self, el: &ActiveEventLoop) {
        self.spans.clear();
        self.pending_spans.clear();
        for s in self.sessions.values_mut() {
            if let Some(tx) = s.cert_reply.take() {
                let _ = tx.send(false);
            }
            if let Some(tx) = s.ssh_passphrase_reply.take() {
                let _ = tx.send(None);
            }
            if let Some(w) = s.worker.as_mut() {
                w.close();
            }
        }
        el.exit();
    }

    /// Makes the tab strip the title row (Windows 11 look). False when the
    /// hook is not available; the system caption then stays.
    fn install_frame(&self, gfx: &Gfx) -> bool {
        #[cfg(windows)]
        {
            use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
            let hwnd = match gfx.window.window_handle().map(|h| h.as_raw()) {
                Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
                _ => return false,
            };
            let proxy = std::sync::Mutex::new(self.proxy.clone());
            crate::frame::install(hwnd, move || {
                if let Ok(p) = proxy.lock() {
                    let _ = p.send_event(UserEvent::Frame);
                }
            })
        }
        #[cfg(not(windows))]
        {
            let _ = gfx;
            false
        }
    }

    /// Tells the frame hook where the title row's controls are (on change).
    fn send_caption(&mut self) {
        let Some(m) = &self.win else { return };
        if !m.ui.custom_frame {
            return;
        }
        let geo = m.ui.title_geometry();
        if self.caption_sent.as_ref() == Some(&geo) {
            return;
        }
        #[cfg(windows)]
        crate::frame::set_caption(crate::frame::Caption {
            height: geo.height,
            controls: geo.controls.clone(),
            buttons_left: geo.buttons_left,
            max_button: geo.max_button,
        });
        self.caption_sent = Some(geo);
    }

    fn window_event_inner(&mut self, _el: &ActiveEventLoop, wid: WindowId, event: WindowEvent) {
        if let Some(i) = self.spans.iter().position(|s| s.window.id() == wid) {
            return self.span_event(i, event);
        }
        if let Some((id, i)) = self.rail_window(wid) {
            return self.rail_window_event(id, i, event);
        }
        if self.win.is_none() {
            return;
        }
        match event {
            WindowEvent::CloseRequested => self.request_quit(),
            // Windows switched between light and dark apps: System follows.
            WindowEvent::ThemeChanged(_) if self.settings.theme == ThemeChoice::System => {
                if let Some(m) = &mut self.win {
                    apply_theme(ThemeChoice::System, &m.gfx.window);
                    m.shown.clear();
                }
                for s in &self.spans {
                    s.window.request_redraw();
                }
                self.dirty();
            }
            WindowEvent::Resized(sz) => {
                let Some(m) = self.win.as_mut() else { return };
                m.size = (sz.width as usize, sz.height as usize);
                m.ui.maximized = m.gfx.window.is_maximized();
                if let (Some(w), Some(h)) = (NonZeroU32::new(sz.width), NonZeroU32::new(sz.height))
                {
                    let _ = m.gfx.surface.resize(w, h);
                }
                m.shown.clear();
                self.settle();
                self.dirty();
            }
            WindowEvent::Moved(_) => {
                self.settle();
                self.dirty();
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                self.settle();
                let Some(m) = self.win.as_mut() else { return };
                m.ui.scale = scale_factor as f32;
                // Tabs on Auto follow the monitor the window moved to.
                let auto: Vec<u64> =
                    m.ui.tabs
                        .iter()
                        .filter(|t| t.scale.is_none())
                        .map(|t| t.id)
                        .collect();
                let pct = self.auto_scale();
                for id in auto {
                    if let Some(s) = self.sessions.get(&id) {
                        s.controls.set_scale(pct);
                    }
                }
                self.dirty();
            }
            WindowEvent::RedrawRequested => {
                let Some(m) = self.win.as_ref() else { return };
                if m.chrome_dirty {
                    self.render_chrome();
                    self.send_caption();
                    self.fit_active();
                    // Tabs and the drawer move the session area: re-pick the cursor.
                    self.apply_cursor();
                } else {
                    self.render_session_damage();
                }
            }
            WindowEvent::Focused(focused) => {
                let Some(m) = self.win.as_mut() else { return };
                m.ui.window_active = focused;
                // Alt+Tab away leaves no Alt release behind.
                m.ui.alt_key(false);
                if let Some((id, _)) = m.ui.session_area {
                    // Away: let go of the modifiers. Back: the remote lock
                    // keys take this PC's (Caps Lock pressed meanwhile).
                    self.send(
                        id,
                        if focused {
                            self.lock_sync(id)
                        } else {
                            session::release_modifiers()
                        },
                    );
                }
                self.dirty();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let (x, y) = (position.x as i32, position.y as i32);
                let drag_info = match self.win.as_mut() {
                    Some(m) => {
                        m.cursor = (x, y);
                        m.scroll_drag.and_then(|(id, drag)| {
                            let area =
                                m.ui.session_area
                                    .and_then(|(sid, a)| (sid == id).then_some(a))?;
                            Some((id, drag, area, scrollbar_px(m.ui.scale)))
                        })
                    }
                    None => return,
                };
                if let Some((id, drag, area, bar_px)) = drag_info {
                    let fb = self.active_session_fb_size(id);
                    if let (Some((fb_w, fb_h)), Some(s)) = (fb, self.sessions.get_mut(&id)) {
                        let bars = s.scroll.layout(area, fb_w, fb_h, bar_px);
                        if s.scroll.drag_to(drag, (x, y), &bars) {
                            self.dirty();
                        }
                    }
                    self.apply_cursor();
                    return;
                }
                let pressed_in = self.win.as_ref().and_then(|m| m.pressed_in);
                let next_hover = if pressed_in.is_some() {
                    None
                } else {
                    self.scrollbar_at(x, y).map(|(_, _, h)| h)
                };
                let Some(m) = self.win.as_mut() else { return };
                let bar_hover_changed = m.scroll_hover != next_hover;
                m.scroll_hover = next_hover;
                if m.ui.mouse_move(x, y) || bar_hover_changed {
                    self.dirty();
                } else {
                    // Only the toolbar over the picture changed.
                    self.render_overlay();
                }
                self.apply_cursor();
                if let Some((id, fx, fy)) = self.mouse_to_session(x, y)
                    && let Some(s) = self.sessions.get_mut(&id)
                    && s.mouse != (fx, fy)
                {
                    s.mouse = (fx, fy);
                    self.send(id, vec![InputEvent::mouse_move(fx, fy)]);
                }
            }
            WindowEvent::CursorLeft { .. } => {
                let Some(m) = self.win.as_mut() else { return };
                let bar_changed = m.scroll_hover.take().is_some();
                if m.ui.mouse_move(-1, -1) || bar_changed {
                    self.dirty();
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                self.last_input = std::time::Instant::now();
                let Some((x, y)) = self.win.as_ref().map(|m| m.cursor) else {
                    return;
                };
                let down = state == ElementState::Pressed;
                if button == MouseButton::Left {
                    if down {
                        #[cfg(target_os = "macos")]
                        if let Some(m) = &self.win
                            && m.ui.title_drag_at(x, y)
                            && m.gfx.window.fullscreen().is_none()
                            && m.gfx.window.drag_window().is_ok()
                        {
                            return;
                        }
                        if let Some((id, bars, hit)) = self.scrollbar_at(x, y) {
                            let drag = match hit {
                                ScrollbarHit::HThumb => bars.h_thumb.map(|r| ScrollDrag {
                                    axis: ScrollAxis::Horizontal,
                                    grab: x - r.x,
                                }),
                                ScrollbarHit::VThumb => bars.v_thumb.map(|r| ScrollDrag {
                                    axis: ScrollAxis::Vertical,
                                    grab: y - r.y,
                                }),
                                ScrollbarHit::HTrack => self.sessions.get_mut(&id).and_then(|s| {
                                    s.scroll.press_track(ScrollAxis::Horizontal, (x, y), &bars)
                                }),
                                ScrollbarHit::VTrack => self.sessions.get_mut(&id).and_then(|s| {
                                    s.scroll.press_track(ScrollAxis::Vertical, (x, y), &bars)
                                }),
                                ScrollbarHit::Corner => None,
                            };
                            if let Some(m) = self.win.as_mut() {
                                m.scroll_drag = drag.map(|d| (id, d));
                                m.scroll_hover = Some(hit);
                                m.pressed_in = None;
                                m.ui.session_focus = true;
                            }
                            self.apply_cursor();
                            self.dirty();
                            return;
                        }
                    } else if self
                        .win
                        .as_mut()
                        .is_some_and(|m| m.scroll_drag.take().is_some())
                    {
                        let next_hover = self.scrollbar_at(x, y).map(|(_, _, h)| h);
                        if let Some(m) = self.win.as_mut() {
                            m.scroll_hover = next_hover;
                        }
                        self.apply_cursor();
                        self.dirty();
                        return;
                    }
                }
                let target = self.mouse_to_session(x, y);
                if let Some((id, fx, fy)) = target {
                    self.send(
                        id,
                        session::mouse_button(button, down, (fx, fy))
                            .into_iter()
                            .collect(),
                    );
                }
                let Some(m) = self.win.as_mut() else { return };
                if button == MouseButton::Left {
                    let action = if down {
                        let was = m.ui.session_focus;
                        m.ui.mouse_down(x, y, &mut self.te, &self.fonts);
                        m.pressed_in = target.map(|t| t.0);
                        if was != m.ui.session_focus
                            || m.ui.session_area.is_none_or(|(_, r)| !r.contains(x, y))
                        {
                            self.dirty();
                        }
                        None
                    } else {
                        m.pressed_in = None;
                        let a = m.ui.mouse_up(x, y);
                        self.dirty();
                        a
                    };
                    if let Some(a) = action {
                        self.handle_action(a);
                    }
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                self.last_input = std::time::Instant::now();
                let Some((x, y, scale)) = self
                    .win
                    .as_ref()
                    .map(|m| (m.cursor.0, m.cursor.1, m.ui.scale))
                else {
                    return;
                };
                if let Some((id, bars, hit)) = self.scrollbar_at(x, y) {
                    let (dx, dy) = match delta {
                        MouseScrollDelta::LineDelta(lx, ly) => {
                            let step = 48.0 * scale;
                            let mut px = (-lx * step).round() as i32;
                            let mut py = (-ly * step).round() as i32;
                            if matches!(hit, ScrollbarHit::HThumb | ScrollbarHit::HTrack) && px == 0
                            {
                                px = py;
                                py = 0;
                            }
                            (px, py)
                        }
                        MouseScrollDelta::PixelDelta(p) => {
                            let mut px = (-p.x).round() as i32;
                            let mut py = (-p.y).round() as i32;
                            if matches!(hit, ScrollbarHit::HThumb | ScrollbarHit::HTrack) && px == 0
                            {
                                px = py;
                                py = 0;
                            }
                            (px, py)
                        }
                    };
                    if self
                        .sessions
                        .get_mut(&id)
                        .is_some_and(|s| s.scroll.pan(dx, dy, bars.max_x, bars.max_y))
                    {
                        self.dirty();
                    }
                } else if let Some((id, fx, fy)) = self.mouse_to_session(x, y) {
                    self.send(id, session::wheel(delta, (fx, fy)).into_iter().collect());
                } else {
                    let lines = match delta {
                        MouseScrollDelta::LineDelta(_, l) => l,
                        MouseScrollDelta::PixelDelta(p) => p.y as f32 / 40.0,
                    };
                    if self.win.as_mut().is_some_and(|m| m.ui.scroll(x, y, lines)) {
                        self.dirty();
                    }
                }
            }
            // Files dragged over the window: the drop target shows over a
            // session whose helper takes files (or says why it cannot).
            WindowEvent::HoveredFile(_) => {
                let Some(m) = self.win.as_mut() else { return };
                m.ui.dropping += 1;
                self.dirty();
            }
            WindowEvent::HoveredFileCancelled => {
                let Some(m) = self.win.as_mut() else { return };
                m.ui.dropping = 0;
                self.dirty();
            }
            WindowEvent::DroppedFile(path) => self.dropped_file(path),
            WindowEvent::ModifiersChanged(mods) => self.mods = mods.state(),
            WindowEvent::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => {
                self.last_input = std::time::Instant::now();
                self.keyboard(event, is_synthetic)
            }
            _ => {}
        }
    }
}

/// Ctrl+Alt+K, the chord that opens the command palette while a session has
/// the keyboard. AltGr is Ctrl+Alt on Windows, so an AltGr+K that types a
/// character stays the session's.
fn palette_chord(ev: &winit::event::KeyEvent, mods: ModifiersState) -> bool {
    use winit::keyboard::{KeyCode, PhysicalKey};
    ev.state.is_pressed()
        && mods.control_key()
        && mods.alt_key()
        && !mods.shift_key()
        && ev.physical_key == PhysicalKey::Code(KeyCode::KeyK)
        && match &ev.logical_key {
            WKey::Character(c) => c.eq_ignore_ascii_case("k"),
            _ => true,
        }
}

/// Ctrl+Alt+P, the chord that shows or hides the session panel (also while
/// a session has the keyboard). As with [`palette_chord`], an AltGr+P that
/// types a character stays the session's.
fn panel_chord(ev: &winit::event::KeyEvent, mods: ModifiersState) -> bool {
    use winit::keyboard::{KeyCode, PhysicalKey};
    ev.state.is_pressed()
        && mods.control_key()
        && mods.alt_key()
        && !mods.shift_key()
        && ev.physical_key == PhysicalKey::Code(KeyCode::KeyP)
        && match &ev.logical_key {
            WKey::Character(c) => c.eq_ignore_ascii_case("p"),
            _ => true,
        }
}

/// The names of this PC's serial and parallel ports ("COM3", "LPT1").
fn local_port_names() -> Vec<String> {
    crate::serial::local_ports()
        .into_iter()
        .map(|p| p.name)
        .collect()
}

/// The display name of a shared folder: its last path component.
fn drive_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.trim_end_matches(['\\', '/', ':']).to_string())
}

/// "Remember on this PC": open the vault with the DPAPI-protected key, if any.
fn remembered_unlock(ui: &mut Ui) {
    let store = ui.store_mut();
    if !store.is_locked() {
        return;
    }
    let Some(path) = store.remembered_key_path() else {
        return;
    };
    let Some(key) = std::fs::read(&path)
        .ok()
        .and_then(|b| crate::vault::unprotect_key(&b))
    else {
        return;
    };
    if store.unlock(key).is_ok() {
        ui.vault_opened();
    }
}

/// Once a day, an installed copy asks GitHub for a newer release (off the UI
/// thread). Portable copies and development builds never check.
fn check_for_update(proxy: EventLoopProxy<UserEvent>, channel: String) {
    if !remora_update::is_installed_copy() {
        return;
    }
    let Some(stamp) = remora_update::stamp_path() else {
        return;
    };
    let now = std::time::SystemTime::now();
    if !remora_update::due(&stamp, now) {
        return;
    }
    std::thread::spawn(move || {
        // A failed check also waits a day.
        let _ = remora_update::write_stamp(&stamp, now);
        match run_update_check(&channel) {
            Ok(Some(c)) => {
                let _ = proxy.send_event(UserEvent::UpdateAvailable(c));
            }
            Ok(None) => rdp::trace!("ui: no update"),
            Err(e) => rdp::trace!("ui: update check failed: {e}"),
        }
    });
}

/// Asks GitHub for a newer release on the chosen channel.
fn run_update_check(channel: &str) -> Result<Option<remora_update::Candidate>, String> {
    let v = remora_update::current_version().map_err(|e| e.to_string())?;
    let ch = remora_update::Channel::from_setting(Some(channel), &v);
    remora_update::check(&v, ch).map_err(|e| e.to_string())
}

/// A field key for typed text: one character, or several pasted.
fn text_key(s: &str) -> Option<Key> {
    let mut chars = s.chars().filter(|c| !c.is_control());
    let c = chars.next()?;
    Some(if chars.next().is_some() {
        Key::Paste(s.to_string())
    } else {
        Key::Char(c)
    })
}

/// Evaluates an RDP server certificate against optional Windows Root CA trust
/// and fail-closed `known_hosts.json` TOFU verification.
#[allow(clippy::too_many_arguments)]
fn evaluate_certificate_check(
    cert: &rdp::ServerCertificate,
    fp: &str,
    verify_os_ca: bool,
    verify_os: impl FnOnce(&[u8], &str) -> Result<(), String>,
    check_known: impl FnOnce(&str, u16, &str) -> crate::known_hosts::Lookup,
    prompt_user: impl FnOnce(ui::CertPrompt) -> bool,
    remember: impl FnOnce(&str, u16, &str) -> Result<(), String>,
    mut notify: impl FnMut(String, Tone),
) -> bool {
    if verify_os_ca {
        match verify_os(&cert.der, &cert.host) {
            Ok(()) => {
                rdp::trace!(
                    "ui: {}:{} certificate trusted by Windows root store",
                    cert.host,
                    cert.port
                );
                return true;
            }
            Err(reason) => {
                rdp::trace!(
                    "ui: {}:{} Windows root store verification failed ({reason}); falling back to known_hosts",
                    cert.host,
                    cert.port
                );
            }
        }
    }
    let changed = match check_known(&cert.host, cert.port, fp) {
        crate::known_hosts::Lookup::Trusted => {
            rdp::trace!("ui: {}:{} certificate known", cert.host, cert.port);
            return true;
        }
        crate::known_hosts::Lookup::New => false,
        crate::known_hosts::Lookup::Changed(previous) => {
            rdp::trace!(
                "ui: {}:{} certificate changed (previously {previous})",
                cert.host,
                cert.port
            );
            true
        }
        crate::known_hosts::Lookup::StoreError(err) => {
            rdp::trace!(
                "ui: {}:{} known_hosts store error ({err}); refusing connection",
                cert.host,
                cert.port
            );
            notify(
                format!("Connection refused: cannot read or parse known_hosts.json ({err})."),
                Tone::Danger,
            );
            return false;
        }
    };
    let prompt = ui::CertPrompt {
        fingerprint: cert.fingerprint(),
        changed,
        host: cert.host.clone(),
        ssh: false,
    };
    let trusted = prompt_user(prompt);
    if trusted && let Err(e) = remember(&cert.host, cert.port, fp) {
        rdp::trace!("ui: cannot remember the certificate: {e}");
        notify(
            format!(
                "Certificate trusted for this session, but could not update known_hosts.json: {e}"
            ),
            Tone::Warning,
        );
    }
    trusted
}

/// Trust on first use (with optional Windows root CA pre-check): a trusted
/// CA or known certificate connects silently; `known_hosts.json` errors fail
/// closed; a new or changed certificate asks in the session tab.
fn certificate_check(
    proxy: EventLoopProxy<UserEvent>,
    id: u64,
    verify_os_ca: Arc<std::sync::atomic::AtomicBool>,
) -> rdp::CertificateCheck {
    let proxy = std::sync::Mutex::new(proxy);
    rdp::CertificateCheck(Arc::new(move |c: &rdp::ServerCertificate| {
        let fp = crate::known_hosts::hex(&c.sha256);
        evaluate_certificate_check(
            c,
            &fp,
            verify_os_ca.load(Ordering::Relaxed),
            crate::known_hosts::verify_os_certificate,
            crate::known_hosts::check,
            |prompt| {
                let (tx, rx) = std::sync::mpsc::channel();
                let sent = proxy
                    .lock()
                    .map(|p| p.send_event(UserEvent::Certificate(id, prompt, tx)).is_ok())
                    .unwrap_or(false);
                sent && rx.recv().unwrap_or(false)
            },
            crate::known_hosts::remember,
            |text, tone| {
                if let Ok(p) = proxy.lock() {
                    let _ = p.send_event(UserEvent::Notice(text, tone));
                }
            },
        )
    }))
}

/// A new or changed SSH jump host key asks the user in the session tab,
/// like a certificate (the tunnel waits); trusted keys never get here.
fn ssh_key_check(proxy: EventLoopProxy<UserEvent>, id: u64) -> crate::ssh_tunnel::HostKeyCheck {
    let proxy = std::sync::Mutex::new(proxy);
    Arc::new(move |k: &crate::ssh_tunnel::HostKeyPrompt| {
        let (tx, rx) = std::sync::mpsc::channel();
        let host = if k.port == crate::ssh_tunnel::PORT {
            k.host.clone()
        } else {
            format!("{}:{}", k.host, k.port)
        };
        let prompt = ui::CertPrompt {
            fingerprint: k.fingerprint.clone(),
            changed: k.changed,
            host,
            ssh: true,
        };
        let sent = proxy
            .lock()
            .map(|p| p.send_event(UserEvent::Certificate(id, prompt, tx)).is_ok())
            .unwrap_or(false);
        sent && rx.recv().unwrap_or(false)
    })
}

/// Asks the user in the session tab for an encrypted SSH jump-host key passphrase.
fn ssh_passphrase_check(
    proxy: EventLoopProxy<UserEvent>,
    id: u64,
) -> crate::ssh_tunnel::PassphraseCheck {
    let proxy = std::sync::Mutex::new(proxy);
    Arc::new(move |p: &crate::ssh_tunnel::PassphrasePrompt| {
        let (tx, rx) = std::sync::mpsc::channel();
        let prompt = ui::SshPassphrasePrompt {
            host: p.host.clone(),
            port: p.port,
            key_file: p.key_file.clone(),
            retry: p.retry,
        };
        let sent = proxy
            .lock()
            .map(|ev| {
                ev.send_event(UserEvent::SshPassphrase(id, prompt, tx))
                    .is_ok()
            })
            .unwrap_or(false);
        if !sent {
            return None;
        }
        rx.recv()
            .ok()
            .flatten()
            .map(|mut z| std::mem::take(&mut *z))
    })
}

/// Whether a "remember on this PC" key is stored.
fn remembered_exists(ui: &mut Ui) -> bool {
    ui.store_mut()
        .remembered_key_path()
        .is_some_and(|p| p.exists())
}

/// Removes files copied from sessions more than a day ago: the clipboard
/// pointed at them, so they stay until then (one folder per transfer in
/// [`rdp::cliprdr::default_file_root`]).
fn clean_clipboard_files(root: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let day = std::time::Duration::from_secs(24 * 60 * 60);
    for e in entries.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > day);
        if old && e.path().is_dir() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// `<custom_dir or Videos\Remora>\<name> <date> <time>.mp4`.
fn recording_path(name: &str, custom_dir: Option<&str>) -> std::path::PathBuf {
    let base = custom_dir
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(crate::settings::default_recording_dir);
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || " -_.()".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = clean.trim();
    let stem = if stem.is_empty() { "session" } else { stem };
    base.join(format!("{stem} {}.mp4", local_stamp()))
}

/// The local date and time as "2026-11-14 09-30-05".
fn local_stamp() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        // SAFETY: GetLocalTime fills the given structure.
        let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe { GetLocalTime(&mut t) };
        format!(
            "{:04}-{:02}-{:02} {:02}-{:02}-{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        )
    }
    #[cfg(not(windows))]
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        secs.to_string()
    }
}

impl App {
    /// Remora is locked (see [`ui::Ui::screen_locked`]).
    fn screen_locked(&self) -> bool {
        self.win.as_ref().is_some_and(|m| m.ui.screen_locked())
    }

    /// Locks Remora (the Lock button, the palette, or idle): the vault
    /// closes and nothing of an open session stays in reach. Sessions keep
    /// running; their tabs leave the strip, their monitor, detached and
    /// RemoteApp windows hide, and full screen ends, until the master
    /// password opens the vault again (RDP-119).
    fn lock_app(&mut self, idle: bool) {
        // Keys held into a session are released now: the lock takes the
        // keyboard, and their key-ups would never reach it.
        let mut held: Vec<u64> = self.span_focus.into_iter().chain(self.app_focus).collect();
        if let Some(m) = &mut self.win {
            if m.ui.session_focus
                && let Some(id) = m.ui.active
            {
                held.push(id);
            }
            m.pressed_in = None;
        }
        held.dedup();
        for id in held {
            self.send(id, session::release_modifiers());
        }
        if self.win.as_ref().is_some_and(|m| m.ui.fullscreen) {
            self.set_fullscreen(false);
        }
        let Some(m) = &mut self.win else { return };
        m.ui.store_mut().lock();
        m.ui.vault_locked();
        if idle {
            m.ui.set_message("Locked after being idle.", Tone::Muted);
        }
        m.ui.session_focus = false;
        for sw in &self.spans {
            sw.window.set_visible(false);
        }
        for s in self.sessions.values_mut() {
            if let Some(rs) = s.rail.as_mut() {
                rs.set_veiled(true);
            }
        }
        self.span_focus = None;
        self.app_focus = None;
        self.update_key_hook();
        self.dirty();
    }

    /// The vault opened after [`App::lock_app`]: the hidden session
    /// windows come back.
    fn unveil(&mut self) {
        for sw in &mut self.spans {
            sw.window.set_visible(true);
            sw.needs_full = true;
            sw.window.request_redraw();
        }
        for s in self.sessions.values_mut() {
            if let Some(rs) = s.rail.as_mut() {
                rs.set_veiled(false);
            }
        }
        self.dirty();
    }

    fn snapshot_framebuffer(&self, id: u64) -> Option<rdp::Framebuffer> {
        let worker = self.sessions.get(&id)?.worker.as_ref()?;
        let sh = lock_recovered(&worker.shared);
        if sh.fb.width == 0 || sh.fb.height == 0 {
            return None;
        }
        let mut fb = rdp::Framebuffer::new(sh.fb.width, sh.fb.height);
        fb.pixels.copy_from_slice(&sh.fb.pixels);
        Some(fb)
    }

    fn detach(&mut self, id: u64) {
        let title = {
            let Some(s) = self.sessions.get(&id) else {
                return;
            };
            if s.worker.is_none() || s.spanned || s.detached || s.rail.is_some() {
                return;
            }
            self.win
                .as_ref()
                .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
                .map(|t| t.name.clone())
                .unwrap_or_else(|| s.cfg.host.clone())
        };
        let (fw, fh) = self.snapshot_framebuffer(id).map_or((1280, 800), |fb| {
            (
                (fb.width as i32).clamp(400, 3840),
                (fb.height as i32).clamp(300, 2160),
            )
        });
        if let Some(s) = self.sessions.get_mut(&id) {
            s.detached = true;
            s.fit_requested = None;
        }
        if let Some(m) = &mut self.win {
            m.ui.session_focus = false;
            if let Some(t) = m.ui.tab_mut(id) {
                t.detached = true;
            }
        }
        self.pending_spans.push(PendingSpan {
            spec: crate::span::SpanSpec {
                session: id,
                rect: (0, 0, fw, fh),
                fb: (0, 0),
                first: true,
                title,
            },
            detached: true,
        });
        self.dirty();
    }

    /// Opens one monitor or detached window of a session.
    fn open_span(&mut self, el: &ActiveEventLoop, pending: PendingSpan) {
        let spec = pending.spec;
        let id = spec.session;
        let (x, y, w, h) = spec.rect;
        let mut attrs = Window::default_attributes()
            .with_title(format!("{} - Remora", spec.title))
            .with_inner_size(winit::dpi::PhysicalSize::new(w as u32, h as u32))
            .with_window_icon(crate::icon::window_icon(64));
        let made = if pending.detached {
            attrs = attrs.with_decorations(true).with_resizable(true);
            el.create_window(attrs)
                .map_err(|e| e.to_string())
                .and_then(|win| crate::span::SpanWin::new_detached(Rc::new(win), spec))
        } else {
            attrs = attrs
                .with_decorations(false)
                .with_position(winit::dpi::PhysicalPosition::new(x, y));
            el.create_window(attrs)
                .map_err(|e| e.to_string())
                .and_then(|win| crate::span::SpanWin::new(Rc::new(win), spec))
        };
        match made {
            Ok(sw) => {
                if self.screen_locked() {
                    // Opened while locked: it shows after unlocking.
                    sw.window.set_visible(false);
                } else {
                    sw.window.request_redraw();
                    sw.window.focus_window();
                }
                self.spans.push(sw);
            }
            Err(e) => {
                if pending.detached {
                    if let Some(s) = self.sessions.get_mut(&id) {
                        s.detached = false;
                    }
                    if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                        t.detached = false;
                    }
                    self.dirty();
                    self.message(format!("Cannot detach window: {e}"), Tone::Danger);
                } else {
                    self.message(format!("Cannot open the monitor window: {e}"), Tone::Danger);
                }
            }
        }
    }

    /// Back from monitor or detached windows into the window's tab.
    fn unspan(&mut self, id: u64) {
        self.spans.retain(|s| s.session != id);
        self.pending_spans.retain(|p| p.spec.session != id);
        if self.span_focus == Some(id) {
            self.span_focus = None;
        }
        let was_spanned = self.sessions.get(&id).is_some_and(|s| s.spanned)
            || self
                .win
                .as_ref()
                .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
                .is_some_and(|t| t.spanned);
        if let Some(s) = self.sessions.get_mut(&id) {
            s.spanned = false;
            s.detached = false;
            s.fit_requested = None;
        }
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.spanned = false;
            t.detached = false;
            if was_spanned {
                t.display_mode = DisplayMode::Resize;
            }
        }
        if let Some(m) = &self.win {
            m.gfx.window.focus_window();
        }
        self.update_key_hook();
        self.dirty();
    }

    /// Hands new session pictures to its monitor windows.
    fn render_spans(&mut self, id: u64) {
        let Some(worker) = self.sessions.get(&id).and_then(|s| s.worker.as_ref()) else {
            return;
        };
        let mut sh = lock_recovered(&worker.shared);
        worker.notified.store(false, Ordering::Release);
        let damage = std::mem::take(&mut sh.damage);
        let full = std::mem::take(&mut sh.full);
        sh.ready = None;
        for sw in self.spans.iter_mut().filter(|s| s.session == id) {
            if full {
                sw.needs_full = true;
            }
            sw.present(&sh.fb, &damage, &mut self.te, &self.fonts);
        }
    }

    /// The remote cursor on a session's monitor windows.
    fn apply_span_cursor(&self, id: u64) {
        let Some(s) = self.sessions.get(&id) else {
            return;
        };
        for sw in self.spans.iter().filter(|w| w.session == id) {
            let w = &sw.window;
            match &s.cursor {
                RemoteCursor::Default => {
                    w.set_cursor_visible(true);
                    w.set_cursor(CursorIcon::Default);
                }
                RemoteCursor::Hidden => w.set_cursor_visible(false),
                RemoteCursor::Custom(c) => {
                    w.set_cursor_visible(true);
                    w.set_cursor(c.clone());
                }
            }
        }
    }

    fn span_fb_size(&self, id: u64) -> (usize, usize) {
        self.sessions
            .get(&id)
            .and_then(|s| s.worker.as_ref())
            .and_then(|w| w.shared.lock().ok().map(|s| (s.fb.width, s.fb.height)))
            .unwrap_or((0, 0))
    }

    /// Input and window events of a monitor window: everything goes to its
    /// session, except the session bar at the top of the first monitor.
    fn span_event(&mut self, i: usize, event: WindowEvent) {
        let id = self.spans[i].session;
        match event {
            WindowEvent::CloseRequested => self.unspan(id),
            WindowEvent::Resized(sz) => {
                let detached = self.spans[i].detached;
                self.spans[i].resized(sz.width, sz.height);
                if detached {
                    let resize = self
                        .win
                        .as_ref()
                        .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
                        .is_some_and(|t| t.display_mode == DisplayMode::Resize);
                    if resize
                        && sz.width >= 200
                        && sz.height >= 200
                        && let Some(s) = self.sessions.get_mut(&id)
                    {
                        let want = (sz.width.min(8192) & !1, sz.height.min(8192));
                        if s.fit_requested != Some(want)
                            && s.controls.request_resize(want.0, want.1)
                        {
                            s.fit_requested = Some(want);
                        }
                    }
                }
                self.spans[i].window.request_redraw();
            }
            WindowEvent::ScaleFactorChanged {
                mut inner_size_writer,
                ..
            } => {
                if !self.spans[i].detached {
                    // The window keeps its monitor's size in physical pixels.
                    let (w, h) = self.spans[i].size;
                    let _ = inner_size_writer
                        .request_inner_size(winit::dpi::PhysicalSize::new(w as u32, h as u32));
                }
            }
            WindowEvent::RedrawRequested => {
                self.spans[i].needs_full = true;
                self.render_spans(id);
            }
            WindowEvent::Focused(focused) => {
                if focused {
                    self.span_focus = Some(id);
                    self.send(id, self.lock_sync(id));
                } else {
                    if self.span_focus == Some(id) {
                        self.span_focus = None;
                    }
                    self.send(id, session::release_modifiers());
                }
                self.update_key_hook();
            }
            WindowEvent::ModifiersChanged(mods) => self.mods = mods.state(),
            WindowEvent::CursorEntered { .. } => self.apply_span_cursor(id),
            WindowEvent::CursorMoved { position, .. } => {
                let (x, y) = (position.x as i32, position.y as i32);
                if self.spans[i].pointer(x, y) {
                    self.render_spans(id);
                }
                if !self.spans[i].over_bar(x, y) {
                    let fb = self.span_fb_size(id);
                    let pos = self.spans[i].to_session(x, y, fb);
                    if let Some(s) = self.sessions.get_mut(&id)
                        && s.mouse != pos
                    {
                        s.mouse = pos;
                        self.send(id, vec![InputEvent::mouse_move(pos.0, pos.1)]);
                    }
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                self.last_input = std::time::Instant::now();
                let down = state == ElementState::Pressed;
                let (x, y) = self.spans[i].cursor;
                if self.spans[i].over_bar(x, y) {
                    use crate::span::BarButton as B;
                    if !down && button == MouseButton::Left {
                        match self.spans[i].button_at(x, y) {
                            Some(B::Exit) => self.unspan(id),
                            Some(B::Disconnect) => self.handle_action(Action::Disconnect(id)),
                            Some(B::CtrlAltDel) => self.send(id, session::ctrl_alt_del()),
                            Some(B::Handle) => {
                                self.spans[i].toggle_open();
                                self.render_spans(id);
                            }
                            None => {}
                        }
                    }
                    return;
                }
                if down && self.spans[i].picture_clicked() {
                    self.render_spans(id);
                }
                let fb = self.span_fb_size(id);
                let pos = self.spans[i].to_session(x, y, fb);
                self.send(
                    id,
                    session::mouse_button(button, down, pos)
                        .into_iter()
                        .collect(),
                );
            }
            WindowEvent::MouseWheel { delta, .. } => {
                self.last_input = std::time::Instant::now();
                let (x, y) = self.spans[i].cursor;
                let fb = self.span_fb_size(id);
                let pos = self.spans[i].to_session(x, y, fb);
                self.send(id, session::wheel(delta, pos).into_iter().collect());
            }
            WindowEvent::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => {
                self.last_input = std::time::Instant::now();
                // Ctrl+Alt+Break leaves the monitors, as full screen elsewhere.
                if event.state.is_pressed()
                    && self.mods.control_key()
                    && self.mods.alt_key()
                    && matches!(
                        event.logical_key,
                        WKey::Named(NamedKey::Pause | NamedKey::Cancel)
                    )
                {
                    return self.unspan(id);
                }
                self.session_key(id, &event, is_synthetic);
            }
            _ => {}
        }
    }
}

/// The native frame's theme: a fixed choice, or None to follow Windows.
fn winit_theme(choice: ThemeChoice) -> Option<winit::window::Theme> {
    match choice {
        ThemeChoice::Dark => Some(winit::window::Theme::Dark),
        ThemeChoice::Light => Some(winit::window::Theme::Light),
        ThemeChoice::System => None,
    }
}

/// Paints with `choice`; System asks the window which theme Windows uses.
fn apply_theme(choice: ThemeChoice, window: &Window) {
    let light = window.theme() == Some(winit::window::Theme::Light);
    crate::theme::set(choice.palette(light));
}

/// Opens an Explorer window on `file`'s folder with the file selected (the
/// folder alone when the file does not exist yet). The request goes to the
/// running shell process, which has no right to take the foreground, so its
/// window opened behind Remora; AllowSetForegroundWindow passes our right on.
fn show_in_explorer(file: &std::path::Path) {
    let Some(dir) = file.parent() else {
        return;
    };
    let _ = std::fs::create_dir_all(dir);
    #[cfg(windows)]
    let args = if file.exists() {
        format!("/select,\"{}\"", file.display())
    } else {
        format!("\"{}\"", dir.display())
    };
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            AllowSetForegroundWindow, SW_SHOWNORMAL,
        };
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (verb, exe, params) = (wide("open"), wide("explorer.exe"), wide(&args));
        // ASFW_ANY: the shell process may bring its window to the front.
        unsafe { AllowSetForegroundWindow(u32::MAX) };
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                exe.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        // Values up to 32 are errors (ShellExecuteW's documented contract).
        if r as usize <= 32 {
            rdp::trace!("ui: Explorer did not start for {args}: code {}", r as usize);
        }
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("/usr/bin/open")
        .args(if file.exists() {
            vec![std::ffi::OsStr::new("-R"), file.as_os_str()]
        } else {
            vec![dir.as_os_str()]
        })
        .spawn();
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open")
        .arg(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// `DOMAIN\user`, or the user name alone when it already says where it
/// belongs (`DOMAIN\user`, `user@domain`): the user part of a helper pin.
fn account(domain: &str, user: &str) -> String {
    let (d, u) = (domain.trim(), user.trim());
    if u.is_empty() || d.is_empty() || u.contains(['\\', '@']) {
        u.to_string()
    } else {
        format!("{d}\\{u}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_recovered_reads_and_updates_unpoisoned_mutex() {
        let m = std::sync::Mutex::new(10u32);
        *lock_recovered(&m) = 42;
        assert_eq!(*lock_recovered(&m), 42);
    }

    #[test]
    fn lock_recovered_recovers_poisoned_mutex_after_worker_panic() {
        let shared = Arc::new(std::sync::Mutex::new(1u32));
        let worker = Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            let mut guard = lock_recovered(&worker);
            *guard = 77;
            panic!("simulated session worker panic");
        });
        assert!(handle.join().is_err());
        assert!(shared.is_poisoned());

        {
            let mut guard = lock_recovered(&shared);
            assert_eq!(*guard, 77);
            *guard = 88;
        }
        assert_eq!(*lock_recovered(&shared), 88);
    }

    #[test]
    fn account_combines_domain_and_plain_user() {
        assert_eq!(account("CORP", "alice"), r"CORP\alice");
        assert_eq!(account("CORP", r"OTHER\alice"), r"OTHER\alice");
        assert_eq!(account("CORP", "alice@corp.local"), "alice@corp.local");
        assert_eq!(account("", "alice"), "alice");
        assert_eq!(account("CORP", "  "), "");
    }

    #[test]
    fn blit_session_handles_resize_smart_size_and_actual_modes() {
        let mut fb = rdp::Framebuffer::new(40, 20);
        for y in 0..20 {
            for x in 0..40 {
                fb.pixels[y * 40 + x] = ((x as u32 * 5) << 16) | ((y as u32 * 10) << 8) | 0x40;
            }
        }
        let area = Rect::new(10, 10, 80, 60);
        let colors = ScrollbarColors {
            track: 0x151920,
            thumb: 0x343c48,
            thumb_hover: 0x454f5e,
            thumb_active: 0x2ec4b6,
            border: 0x1e232b,
        };

        // 1a. Resize mode blits 1:1 when the server delivers the requested size
        let mut exact_fb = rdp::Framebuffer::new(80, 60);
        for y in 0..60 {
            for x in 0..80 {
                exact_fb.pixels[y * 80 + x] = ((x as u32 * 3) << 16) | ((y as u32 * 4) << 8) | 0x40;
            }
        }
        let mut frame = vec![0x010203u32; 120 * 100];
        let mut scroll = ScrollState { x: 15, y: 8 };
        let written = blit_session(
            &exact_fb,
            &mut frame,
            120,
            area,
            area,
            None,
            DisplayMode::Resize,
            &mut scroll,
            12,
            None,
            None,
            colors,
            0x0a0c10,
        );
        assert_eq!(written, Some(area));
        assert_eq!(scroll, ScrollState::default());
        assert_eq!(frame[10 * 120 + 10], exact_fb.pixels[0]);

        // 1b. Resize mode scales to fit when the server delivers a different size
        let mut frame = vec![0x111111u32; 120 * 100];
        let mut scroll = ScrollState { x: 15, y: 8 };
        let written = blit_session(
            &fb,
            &mut frame,
            120,
            area,
            area,
            None,
            DisplayMode::Resize,
            &mut scroll,
            12,
            None,
            None,
            colors,
            0x0a0c10,
        );
        assert_eq!(written, Some(area));
        assert_eq!(scroll, ScrollState::default());
        assert_eq!(frame[10 * 120 + 10], 0x0a0c10, "top letterbox bar");
        assert_eq!(frame[69 * 120 + 10], 0x0a0c10, "bottom letterbox bar");

        // 2. SmartSize fills letterbox bars and scales to fit 80x40 centered vertically
        let mut frame = vec![0x111111u32; 120 * 100];
        let written = blit_session(
            &fb,
            &mut frame,
            120,
            area,
            area,
            None,
            DisplayMode::SmartSize,
            &mut scroll,
            12,
            None,
            None,
            colors,
            0x0a0c10,
        );
        assert_eq!(written, Some(area));
        assert_eq!(frame[10 * 120 + 10], 0x0a0c10, "top letterbox bar");
        assert_eq!(frame[69 * 120 + 10], 0x0a0c10, "bottom letterbox bar");

        // 3. Actual mode on oversized desktop clamps scroll and paints scrollbars
        let big = rdp::Framebuffer::new(200, 120);
        let mut frame = vec![0u32; 120 * 100];
        let mut scroll = ScrollState { x: 9999, y: 9999 };
        let written = blit_session(
            &big,
            &mut frame,
            120,
            area,
            area,
            None,
            DisplayMode::Actual,
            &mut scroll,
            12,
            Some(ScrollbarHit::VThumb),
            Some(ScrollAxis::Horizontal),
            colors,
            0x0a0c10,
        );
        assert_eq!(written, Some(area));
        assert_eq!(scroll, ScrollState { x: 132, y: 72 });
        assert_eq!(frame[69 * 120 + 89], colors.track);
    }

    #[test]
    fn certificate_check_handles_ca_trust_fallback_and_store_errors() {
        let cert = rdp::ServerCertificate {
            host: "pc.example".into(),
            port: 3389,
            der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
            sha256: [0xAB; 32],
        };
        let fp = crate::known_hosts::hex(&cert.sha256);

        // 1. verify_os_ca enabled and OS CA trusts: silent trust without TOFU or prompt.
        let mut checked_known = false;
        let mut prompted = false;
        let mut remembered = false;
        let mut notices = Vec::new();
        let ok = evaluate_certificate_check(
            &cert,
            &fp,
            true,
            |_, _| Ok(()),
            |_, _, _| {
                checked_known = true;
                crate::known_hosts::Lookup::New
            },
            |_| {
                prompted = true;
                false
            },
            |_, _, _| {
                remembered = true;
                Ok(())
            },
            |m, t| notices.push((m, t)),
        );
        assert!(ok);
        assert!(!checked_known && !prompted && !remembered && notices.is_empty());

        // 2. verify_os_ca enabled and OS CA fails: falls back to known_hosts TOFU.
        let mut prompt_seen = None;
        let mut saved = None;
        let ok = evaluate_certificate_check(
            &cert,
            &fp,
            true,
            |_, _| Err("not trusted by root store".into()),
            |_, _, _| crate::known_hosts::Lookup::Changed("00".repeat(32)),
            |p| {
                prompt_seen = Some(p);
                true
            },
            |h, port, f| {
                saved = Some((h.to_string(), port, f.to_string()));
                Ok(())
            },
            |m, t| notices.push((m, t)),
        );
        assert!(ok);
        assert!(prompt_seen.as_ref().is_some_and(|p| p.changed && !p.ssh));
        assert_eq!(saved, Some(("pc.example".into(), 3389, fp.clone())));
        assert!(notices.is_empty());

        // 3. StoreError fails closed immediately without prompting or remembering.
        let mut prompted = false;
        let mut remembered = false;
        let ok = evaluate_certificate_check(
            &cert,
            &fp,
            false,
            |_, _| unreachable!("OS CA disabled"),
            |_, _, _| crate::known_hosts::Lookup::StoreError("corrupted json".into()),
            |_| {
                prompted = true;
                true
            },
            |_, _, _| {
                remembered = true;
                Ok(())
            },
            |m, t| notices.push((m, t)),
        );
        assert!(!ok);
        assert!(!prompted && !remembered);
        assert!(
            notices
                .iter()
                .any(|(m, t)| *t == Tone::Danger && m.contains("known_hosts.json"))
        );

        // 4. remember() failure on user trust surfaces a warning but keeps session trusted.
        notices.clear();
        let ok = evaluate_certificate_check(
            &cert,
            &fp,
            false,
            |_, _| Ok(()),
            |_, _, _| crate::known_hosts::Lookup::New,
            |p| !p.changed,
            |_, _, _| Err("disk full".into()),
            |m, t| notices.push((m, t)),
        );
        assert!(ok);
        assert!(
            notices
                .iter()
                .any(|(m, t)| *t == Tone::Warning && m.contains("disk full"))
        );
    }

    #[test]
    fn recording_path_respects_custom_dir_and_sanitizes_name() {
        let custom = recording_path("Prod: App/01", Some(r"E:\Captures\Remora"));
        assert_eq!(
            custom.parent(),
            Some(std::path::Path::new(r"E:\Captures\Remora"))
        );
        let name = custom.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(name.starts_with("Prod_ App_01 "));
        assert!(name.ends_with(".mp4"));

        let default = recording_path("   ", None);
        assert_eq!(
            default.parent(),
            Some(crate::settings::default_recording_dir().as_path())
        );
        let def_name = default.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(def_name.starts_with("session "));
    }

    #[test]
    fn importable_file_extensions_match_supported_imports() {
        use std::path::Path;
        for ok in [
            "corp.rdp",
            "CORP.RDP",
            "remora.rdpbackup",
            "legacy.bin",
            "confCons.xml",
            "team.RDG",
            "work.mxtsessions",
            "home.mobaconf",
            "MobaXterm.ini",
        ] {
            assert!(helpers::is_importable_file(Path::new(ok)), "expected {ok}");
        }
        for bad in ["notes.txt", "shot.png", "setup.exe", "README", "folder/"] {
            assert!(
                !helpers::is_importable_file(Path::new(bad)),
                "unexpected {bad}"
            );
        }
    }

    #[test]
    fn refresh_reconnect_cfg_updates_credentials_and_keeps_ephemeral_password() {
        let mut cfg = Config::new("192.168.1.12", "old-user", "old-pw");
        cfg.port = 3389;

        // 1. Saved connection with a newly updated password, user, port, and gateway
        let updated = crate::store::Connection {
            name: "mac mini".into(),
            host: "192.168.1.12".into(),
            port: 3390,
            user: "rennerdo30".into(),
            password: Some("new-pw".into()),
            gateway: "rdg.example:4443".into(),
            gateway_user: "gw-user".into(),
            gateway_password: Some("gw-pw".into()),
            gateway_rpc: true,
            legacy_security: true,
            admin_console: true,
            ..Default::default()
        };
        refresh_reconnect_cfg(&mut cfg, &updated);
        assert_eq!(cfg.username, "rennerdo30");
        assert_eq!(cfg.password, "new-pw");
        assert_eq!(cfg.port, 3390);
        assert!(cfg.legacy_security);
        assert!(cfg.admin_console);
        let gw = cfg.gateway.as_ref().expect("gateway refreshed");
        assert_eq!(gw.host, "rdg.example");
        assert_eq!(gw.port, 4443);
        assert_eq!(gw.username, "gw-user");
        assert_eq!(gw.password, "gw-pw");
        assert_eq!(gw.transport, rdp::gateway::GatewayTransport::Rpc);

        // 2. Saved connection without a stored password preserves the session's typed password
        let without_saved_pw = crate::store::Connection {
            name: "mac mini".into(),
            host: "192.168.1.12".into(),
            port: 3390,
            user: "rennerdo30".into(),
            password: None,
            ..Default::default()
        };
        refresh_reconnect_cfg(&mut cfg, &without_saved_pw);
        assert_eq!(cfg.password, "new-pw");
        assert!(cfg.gateway.is_none());
    }
}
