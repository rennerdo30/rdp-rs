//! The server helper in the app (RDP-42/43/44): one helper adapter per
//! tab, kept across the tab's reconnects so transfers resume; its events
//! turned into the tab's view; the user's answers carried out.
//!
//! The adapter wakes the event loop at most once per batch of events
//! (`pending`); progress repaints at most every [`PROGRESS_REDRAW`].

use crate::ui::helper::{LatencyView, StreamView};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use remora_link::msg::UrlStatus;
use remora_link::transfer::TransferEvent;

use super::{App, UserEvent};
use crate::helper::{HelperEvent, HelperHandle};
use crate::helper_app;
use crate::session;
use crate::theme::Tone;
use crate::ui::helper::{Effect, HelloView, PROGRESS_REDRAW};
use crate::ui::{Action, TabState};

/// The user guide's section on the server helper (RDP-60).
const HELPER_GUIDE: &str =
    "https://github.com/rennerdo30/rdp-rs/blob/main/docs/USER-GUIDE.md#server-helper";

/// A tab's server helper and its wake-up flag.
pub(super) struct TabHelper {
    pub(super) handle: HelperHandle,
    /// An event is queued and the event loop was told; cleared when the
    /// app drains the queue.
    pending: Arc<AtomicBool>,
}

impl App {
    /// The helper adapter of a new tab, with the app's hooks: wake-up,
    /// Mark-of-the-Web on received files, and free space net of the other
    /// downloads.
    pub(super) fn new_helper(&self, id: u64) -> TabHelper {
        let handle = HelperHandle::new();
        let pending = Arc::new(AtomicBool::new(false));
        let proxy = Mutex::new(self.proxy.clone());
        let flag = pending.clone();
        handle.set_notify(move || {
            if !flag.swap(true, Ordering::AcqRel)
                && let Ok(p) = proxy.lock()
            {
                let _ = p.send_event(UserEvent::Helper(id));
            }
        });
        handle.set_received_file_hook(|path| {
            helper_app::mark_of_the_web(path).inspect_err(|e| {
                rdp::trace!("ui: no Mark-of-the-Web on {}: {e}", path.display());
            })
        });
        handle.set_mark_check(helper_app::check_marks);
        handle.set_free_space(helper_app::free_for_downloads);
        TabHelper { handle, pending }
    }

    /// The helper update arrived from the release (or did not): send it.
    pub(super) fn helper_downloaded(&mut self, id: u64, r: Result<(String, Vec<u8>), String>) {
        use crate::ui::helper::HelperUpdate;
        let state = match (r, self.helper_of(id)) {
            (Ok((version, exe)), Some(h)) => {
                if h.send_update(&version, &exe) {
                    HelperUpdate::Sending
                } else {
                    HelperUpdate::NotDownloaded("The helper is not ready for an update".into())
                }
            }
            (Err(e), _) => {
                rdp::trace!("ui: helper update download failed: {e}");
                self.message(
                    format!("Could not get the helper update: {e}."),
                    Tone::Warning,
                );
                HelperUpdate::NotDownloaded(format!("Could not get it: {e}"))
            }
            (Ok(_), None) => return,
        };
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.helper.update = state;
        }
        self.dirty();
    }

    fn helper_of(&self, id: u64) -> Option<HelperHandle> {
        self.sessions.get(&id).map(|s| s.helper.handle.clone())
    }

    /// Drains a tab's helper events into its view and acts on them.
    pub(super) fn helper_events(&mut self, id: u64) {
        let Some(s) = self.sessions.get(&id) else {
            return;
        };
        s.helper.pending.store(false, Ordering::Release);
        let h = s.helper.handle.clone();
        let now = Instant::now();
        let active = self.win.as_ref().and_then(|w| w.ui.active) == Some(id);
        let (mut changed, mut ticked) = (false, false);
        let mut effects = Vec::new();
        let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) else {
            while h.next_event().is_some() {}
            return;
        };
        while let Some(ev) = h.next_event() {
            if let HelperEvent::LatencyShown { request_id, square } = ev {
                if let Some(run) = s.latency.borrow_mut().as_mut() {
                    let mut link = AppLink {
                        helper: &h,
                        shared: s.worker.as_ref().map(|w| &w.shared),
                    };
                    run.shown(&mut link, request_id, square, Instant::now());
                }
                continue;
            }
            #[cfg(any(windows, target_os = "macos"))]
            if let HelperEvent::StreamState { state, .. } = &ev
                && *state != 0
            {
                // Stopped or failed: the player ends, RDP's picture is back.
                *s.stream.borrow_mut() = None;
            }
            if let HelperEvent::KeyboardLayout(klid) = ev {
                // Typed text now goes as this layout's keys (RDP-68).
                rdp::trace!("keyboard: the helper reports layout {klid:08x}");
                s.keys
                    .borrow_mut()
                    .set_layout(crate::keyboard::layout_table(klid));
                continue;
            }
            let quiet = matches!(
                ev,
                HelperEvent::SessionInfo(_) | HelperEvent::Transfer(TransferEvent::Progress { .. })
            );
            if quiet {
                ticked = true;
            } else {
                changed = true;
            }
            effects.extend(t.helper.apply(ev, now));
        }
        t.helper.refusals = h.second_instance_refusals();
        t.helper.server_pending = h.server_pending();
        if let Some(fp) = h.helper_fingerprint() {
            t.helper.fingerprint = Some(fp);
        }
        if t.helper.paired() {
            t.helper.accepted = h.accepted_capabilities();
            t.helper.hello = h.hello().map(|x| HelloView {
                version: x.helper_version,
                os_build: x.os_build,
                offered: x.capabilities,
                policy: x.policy,
            });
        }
        let host = t.host.clone();
        for e in effects {
            self.helper_effect(id, &h, e, active, &host);
        }
        if changed {
            self.helper_drawn = now;
            self.dirty();
        } else if ticked && active {
            let due = self.helper_drawn + PROGRESS_REDRAW;
            if now >= due {
                self.helper_drawn = now;
                self.dirty();
            } else {
                self.helper_redraw = Some(due);
            }
        }
    }

    fn helper_effect(&mut self, id: u64, h: &HelperHandle, e: Effect, active: bool, host: &str) {
        match e {
            Effect::Answer(rid, st) => h.answer_url(rid, st),
            Effect::Open(rid, url) => self.open_link(h, rid, &url),
            Effect::Notice(text, tone) => self.message(text, tone),
            Effect::PairingAsked => {
                if active {
                    // The question takes the keyboard from the session.
                    if let Some(m) = &mut self.win {
                        m.ui.session_focus = false;
                    }
                    self.send(id, session::release_modifiers());
                } else {
                    self.message(
                        format!(
                            "The server helper on {host} asks to pair; open its tab to answer."
                        ),
                        Tone::Accent,
                    );
                }
            }
            Effect::Reserve(tid, dir, left) => helper_app::reserve(tid, &dir, left),
            Effect::Release(tid) => helper_app::release(tid),
        }
    }

    /// Opens a link the user (or "Always") allowed; the helper hears how
    /// it went.
    fn open_link(&mut self, h: &HelperHandle, rid: u32, url: &str) {
        match helper_app::open_web_url(url) {
            Ok(()) => h.answer_url(rid, UrlStatus::Opened),
            Err(e) => {
                h.answer_url(rid, UrlStatus::Declined);
                self.message(format!("Could not open the link: {e}"), Tone::Warning);
            }
        }
    }

    /// Starts the latency meter on a tab's session (RDP-67).
    pub(super) fn start_latency(&mut self, id: u64) {
        let Some(s) = self.sessions.get(&id) else {
            return;
        };
        let mut link = AppLink {
            helper: &s.helper.handle,
            shared: s.worker.as_ref().map(|w| &w.shared),
        };
        let view = if link.shared.is_none() {
            LatencyView::Finished(Err("the session is not connected".into()))
        } else {
            if let Some(old) = s.latency.borrow_mut().as_mut() {
                old.cancel(&mut link);
            }
            match crate::latency::Run::start(&mut link, Instant::now()) {
                Ok(run) => {
                    *s.latency.borrow_mut() = Some(run);
                    LatencyView::Running(0, crate::latency::ROUNDS)
                }
                Err(e) => LatencyView::Finished(Err(e)),
            }
        };
        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
            t.helper.latency = view;
        }
        self.dirty();
    }

    /// Starts or stops the helper's picture stream on a tab (RDP-67).
    pub(super) fn toggle_stream(&mut self, id: u64) {
        #[cfg(any(windows, target_os = "macos"))]
        {
            let Some(s) = self.sessions.get(&id) else {
                return;
            };
            let view = if s.stream.borrow().is_some() {
                s.helper.handle.stream_stop();
                *s.stream.borrow_mut() = None;
                StreamView::Off
            } else if let Some(w) = s.worker.as_ref() {
                let (tx, rx) = std::sync::mpsc::channel();
                let (fw, fh) = {
                    let sh = w.shared.lock().unwrap_or_else(|p| p.into_inner());
                    (sh.fb.width, sh.fb.height)
                };
                // About 0.05 bit per pixel at 60 fps, as the benchmark.
                let kbps = ((fw * fh) as f64 * 60.0 * 0.05 / 1000.0) as u32;
                match s
                    .helper
                    .handle
                    .stream_start(60, kbps.clamp(2_000, 50_000), tx)
                {
                    Some(_) => {
                        let (proxy, serial) = (self.proxy.clone(), w.serial);
                        let wake = move || {
                            let _ = proxy.send_event(super::UserEvent::Session(
                                id,
                                serial,
                                session::Event::Frame,
                            ));
                        };
                        let player = crate::stream_player::Player::start(
                            rx,
                            w.shared.clone(),
                            w.notified.clone(),
                            s.helper.handle.clone(),
                            wake,
                        );
                        *s.stream.borrow_mut() = Some(player);
                        StreamView::Starting
                    }
                    None => StreamView::Failed(
                        "the server helper does not offer it (update the helper)".into(),
                    ),
                }
            } else {
                StreamView::Failed("the session is not connected".into())
            };
            if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                t.helper.stream = view;
            }
            self.dirty();
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = id;
    }

    /// Drives running latency meters (from `about_to_wait`); the next time
    /// one needs a look.
    pub(super) fn latency_tick(&mut self) -> Option<Instant> {
        let now = Instant::now();
        let mut views = Vec::new();
        let mut running = false;
        for (&id, s) in &self.sessions {
            let mut slot = s.latency.borrow_mut();
            let Some(run) = slot.as_mut() else {
                continue;
            };
            let mut link = AppLink {
                helper: &s.helper.handle,
                shared: s.worker.as_ref().map(|w| &w.shared),
            };
            if link.shared.is_none() {
                run.cancel(&mut link);
                *slot = None;
                views.push((
                    id,
                    LatencyView::Finished(Err("the session closed while measuring".into())),
                ));
                continue;
            }
            match run.poll(&mut link, now) {
                Some(result) => {
                    *slot = None;
                    let view = match result {
                        Ok(report) => {
                            // What this PC spent decoding meanwhile (the
                            // overlay's last reading): the meter explains its
                            // own number.
                            let gfx = self.win.as_ref().and_then(|w| {
                                let t = w.ui.tabs.iter().find(|t| t.id == id)?;
                                t.stats.as_ref()?.gfx.clone()
                            });
                            let mut text = report.summary();
                            // With the helper picture on, its own stages;
                            // RDP's decoder keeps running and would mislead.
                            #[cfg(any(windows, target_os = "macos"))]
                            let stream = s
                                .stream
                                .borrow()
                                .as_ref()
                                .and_then(|p| p.stage_times().summary());
                            #[cfg(not(any(windows, target_os = "macos")))]
                            let stream: Option<String> = None;
                            if let Some(st) = stream {
                                text += &format!("; {st}");
                            } else if let Some(g) = gfx {
                                text += &format!(
                                    "; Remora decoding {:.1} ms per frame ({}, {:.0} fps)",
                                    g.decode_ms,
                                    g.codec.unwrap_or("no codec"),
                                    g.fps
                                );
                            }
                            rdp::trace!("latency meter: {text}");
                            LatencyView::Finished(Ok(text))
                        }
                        Err(e) => {
                            rdp::trace!("latency meter: {e}");
                            LatencyView::Finished(Err(e))
                        }
                    };
                    views.push((id, view));
                }
                None => {
                    running = true;
                    let (done, total) = run.progress();
                    views.push((id, LatencyView::Running(done, total)));
                }
            }
        }
        let mut changed = false;
        for (id, view) in views {
            if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id))
                && t.helper.latency != view
            {
                t.helper.latency = view;
                changed = true;
            }
        }
        if changed {
            self.dirty();
        }
        running.then(|| now + std::time::Duration::from_millis(4))
    }

    /// A progress repaint that waited for its turn (from `about_to_wait`).
    pub(super) fn helper_tick(&mut self) {
        if self.helper_redraw.is_some_and(|t| Instant::now() >= t) {
            self.helper_redraw = None;
            self.helper_drawn = Instant::now();
            self.dirty();
        }
    }

    /// Re-reads which servers have a paired helper.
    pub(super) fn refresh_pins(&mut self) {
        if let Some(m) = &mut self.win {
            m.ui.helper_pins = helper_app::pinned_servers();
        }
    }

    /// Sends files to the tab's server, one transfer each.
    pub(super) fn send_files(&mut self, id: u64, paths: Vec<PathBuf>) {
        let Some(h) = self.helper_of(id) else {
            return;
        };
        for path in paths {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let folder = path.is_dir();
            let size = if folder {
                folder_size(&path)
            } else {
                std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
            };
            let sent = if folder {
                h.send_folder(&path)
            } else {
                h.send_file(&path)
            };
            match sent {
                Ok(tid) => {
                    if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                        t.helper.sending(tid, name, size);
                    }
                }
                Err(e) => self.message(format!("Cannot send {name}: {e}"), Tone::Warning),
            }
        }
        self.dirty();
    }

    /// Files dropped on the window (folders too): sent when the active session's helper
    /// takes them, otherwise imports supported connection files.
    pub(super) fn dropped_file(&mut self, path: PathBuf) {
        let target = self.win.as_mut().and_then(|m| {
            m.ui.dropping = 0;
            let send = matches!(
                m.ui.drop_hint(1),
                Some(crate::ui::helper::DropHint::Send(_))
            );
            m.ui.active.filter(|_| send)
        });
        match target {
            Some(id) => self.send_files(id, vec![path]),
            None if is_importable_file(&path) => {
                if self.win.as_ref().is_some_and(|m| m.ui.store_is_locked()) {
                    self.message(
                        "Unlock the vault before importing a connection file.",
                        Tone::Warning,
                    );
                } else {
                    if let Some(m) = self.win.as_mut() {
                        m.ui.open_import_settings();
                    }
                    self.handle_action(Action::ImportPath(path));
                }
                self.dirty();
            }
            None => self.dirty(),
        }
    }

    /// The tab's connection ended (or dropped, or failed): a pairing that
    /// waited for the user there counts as aborted now.
    pub(super) fn helper_connection_ended(&mut self, id: u64) {
        if let Some(h) = self.helper_of(id) {
            h.connection_ended();
        }
    }

    /// Releases what a closing tab still reserved for its downloads, and
    /// counts a pairing it left unanswered.
    pub(super) fn helper_closed(&mut self, id: u64) {
        self.helper_connection_ended(id);
        if let Some(t) = self
            .win
            .as_ref()
            .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
        {
            for r in &t.helper.transfers {
                helper_app::release(r.id);
            }
        }
    }

    /// The helper's actions; any other action is handed back.
    pub(super) fn helper_action(&mut self, a: Action) -> Option<Action> {
        match a {
            Action::HelperPairing(id, sas, pair) => {
                // Handled: nothing to do for a closed tab.
                let h = self.helper_of(id)?;
                if pair {
                    if let Err(e) = h.confirm_pairing(sas) {
                        self.message(format!("Server helper: {e}."), Tone::Warning);
                    }
                    self.refresh_pins();
                } else {
                    h.reject_pairing(sas);
                }
                // The session gets the keyboard back.
                if let Some(m) = &mut self.win
                    && m.ui.active == Some(id)
                    && m.ui
                        .active_tab()
                        .is_some_and(|t| matches!(t.state, TabState::Connected { .. }))
                {
                    m.ui.session_focus = true;
                }
                self.helper_events(id);
                self.dirty();
            }
            Action::AnswerLink {
                id,
                request_id,
                url,
                open,
            } => {
                if let Some(h) = self.helper_of(id) {
                    if open {
                        self.open_link(&h, request_id, &url);
                    } else {
                        h.answer_url(request_id, UrlStatus::Declined);
                    }
                }
                self.dirty();
            }
            Action::AcceptFile(id, tid, folder) => {
                // Handled: nothing to do for a closed tab.
                let h = self.helper_of(id)?;
                let r = std::fs::create_dir_all(&folder)
                    .map_err(|e| format!("Cannot create {}: {e}", folder.display()))
                    .and_then(|()| h.accept_file(tid, &folder));
                let size = self
                    .win
                    .as_ref()
                    .and_then(|w| w.ui.tabs.iter().find(|t| t.id == id))
                    .and_then(|t| t.helper.transfers.iter().find(|r| r.id == tid))
                    .map_or(0, |r| r.total.saturating_sub(r.done));
                match r {
                    Ok(()) => helper_app::reserve(tid, &folder, size),
                    Err(e) => {
                        h.reject_file(tid);
                        if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                            t.helper.fail(tid, e);
                        }
                    }
                }
                self.helper_events(id);
                self.dirty();
            }
            Action::DeclineFile(id, tid) => {
                if let Some(h) = self.helper_of(id) {
                    h.reject_file(tid);
                }
                self.dirty();
            }
            Action::CancelTransfer(id, tid) => {
                if let Some(h) = self.helper_of(id) {
                    h.cancel_file(tid);
                }
                helper_app::release(tid);
                self.helper_events(id);
                self.dirty();
            }
            Action::ShowInFolder(path) => super::show_in_explorer(&path),
            Action::PickSendFiles(id) => {
                let proxy = Mutex::new(self.proxy.clone());
                crate::picker::pick_files(self.hwnd(), move |files| {
                    if !files.is_empty()
                        && let Ok(p) = proxy.lock()
                    {
                        let _ = p.send_event(UserEvent::PickedFiles(id, files));
                    }
                });
            }
            Action::BrowseDownloads => {
                let proxy = Mutex::new(self.proxy.clone());
                crate::picker::pick_with(
                    crate::picker::Pick::DownloadFolder,
                    self.hwnd(),
                    move |dir| {
                        if let (Some(dir), Ok(p)) = (dir, proxy.lock()) {
                            let _ = p.send_event(UserEvent::PickedDownloads(dir));
                        }
                    },
                );
            }
            Action::UpdateHelper(id) => {
                if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                    t.helper.update = crate::ui::helper::HelperUpdate::Downloading;
                }
                let proxy = Mutex::new(self.proxy.clone());
                std::thread::spawn(move || {
                    let r = remora_update::current_version()
                        .and_then(|v| {
                            remora_update::download_agent(&v).map(|exe| (v.to_string(), exe))
                        })
                        .map_err(|e| e.to_string());
                    if let Ok(p) = proxy.lock() {
                        let _ = p.send_event(UserEvent::HelperDownload(id, r));
                    }
                });
                self.dirty();
            }
            Action::OpenHelperGuide => {
                if let Err(e) = helper_app::open_web_url(HELPER_GUIDE) {
                    self.message(format!("Could not open the guide: {e}."), Tone::Warning);
                }
            }
            Action::HelperHintNever(server) => {
                if !self.settings.helper_hint_off.contains(&server) {
                    self.settings.helper_hint_off.push(server);
                    let _ = self.settings.save();
                }
                self.dirty();
            }
            Action::HelperUpdateNever(server) => {
                if !self.settings.helper_update_off.contains(&server) {
                    self.settings.helper_update_off.push(server);
                    let _ = self.settings.save();
                }
                self.dirty();
            }
            Action::MeasureLatency(id) => self.start_latency(id),
            Action::ToggleStream(id) => self.toggle_stream(id),
            Action::TuneServer(id, apply) => {
                let h = self.helper_of(id)?;
                let action = if apply {
                    remora_link::msg::TuneAction::Apply
                } else {
                    remora_link::msg::TuneAction::Restore
                };
                if h.tune(action) {
                    if let Some(t) = self.win.as_mut().and_then(|w| w.ui.tab_mut(id)) {
                        t.helper.tune = crate::ui::helper::Tune::Waiting(action);
                    }
                } else {
                    self.message(
                        "The server helper cannot change settings right now.",
                        Tone::Warning,
                    );
                }
                self.dirty();
            }
            Action::RetryHelperPairing(id) => {
                // Handled: nothing to do for a closed tab.
                let h = self.helper_of(id)?;
                match h.retry_pairing() {
                    Ok(()) => self.message(
                        "Pairing allowed again; the helper's next attempt asks you.",
                        Tone::Muted,
                    ),
                    Err(e) => self.message(format!("Server helper: {e}."), Tone::Warning),
                }
                self.helper_events(id);
                self.dirty();
            }
            Action::ForgetHelper(server) => {
                let r = helper_app::pins_path()
                    .ok_or_else(|| "no settings folder".to_string())
                    .and_then(|p| helper_app::forget_pin(&p, &server));
                if let Err(e) = r {
                    self.message(format!("Could not forget the helper: {e}"), Tone::Danger);
                }
                self.refresh_pins();
                self.dirty();
            }
            other => return Some(other),
        }
        None
    }
}

/// Bytes of the regular files below `dir` (links not followed), for the
/// progress row of a folder being sent.
fn folder_size(dir: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            match std::fs::symlink_metadata(e.path()) {
                Ok(m) if m.is_dir() && !m.is_symlink() => stack.push(e.path()),
                Ok(m) if m.is_file() => total += m.len(),
                _ => {}
            }
        }
    }
    total
}

/// The latency meter's view of one session: its helper and the picture
/// the worker decodes (RDP-67).
struct AppLink<'a> {
    helper: &'a HelperHandle,
    shared: Option<&'a std::sync::Arc<std::sync::Mutex<crate::session::Shared>>>,
}

impl crate::latency::Link for AppLink<'_> {
    fn mark(&mut self, rgb: u32) -> Option<u32> {
        self.helper.latency_mark(rgb)
    }

    fn end(&mut self) {
        self.helper.latency_end();
    }

    fn probe(&mut self, f: &mut dyn FnMut(&mut crate::latency::Probe)) {
        if let Some(s) = self.shared {
            let mut g = s.lock().unwrap_or_else(|p| p.into_inner());
            f(&mut g.latency);
        }
    }
}

/// True when `path` has a connection or backup extension supported by Settings import.
pub(super) fn is_importable_file(path: &std::path::Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rdp" | "rdpbackup" | "bin" | "xml" | "rdg" | "mxtsessions" | "mobaconf" | "ini"
    )
}
