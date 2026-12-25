//! One RDP session: the protocol runs on a worker thread; the UI thread only
//! copies damaged rectangles to the window and forwards input.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use rdp::input::{PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON2, PTRFLAGS_BUTTON3};
use rdp::{Client, Config, ConnectionInfo, Damage, Framebuffer, InputEvent, StaticChannel};

use crate::recorder::Recorder;

pub enum Event {
    /// A step of the connection sequence started (for the connecting screen).
    Progress(rdp::ConnectStep),
    Connected(ConnectionInfo),
    /// New damage is waiting in `Shared`.
    Frame,
    /// The session ended: "disconnected" after [`Cmd::Close`], else the
    /// server's reason with its Set Error Info code (0 = none).
    Closed {
        why: String,
        error_info: u32,
    },
    /// The network dropped the session; reconnecting may resume it (the
    /// cookie lets the server reattach without a new logon).
    Dropped {
        why: String,
        cookie: Option<rdp::AutoReconnectCookie>,
        /// The UDP transport failed in this session: reconnect over TCP.
        udp_failed: bool,
    },
    /// The remote cursor changed shape (or was hidden / reset).
    Pointer(rdp::PointerUpdate),
    /// RemoteApp: the window model and actions, right after `Connected`.
    RailReady(rdp::RailHandle),
    /// RemoteApp window and channel events, in order.
    Rail(Vec<rdp::RailEvent>),
    /// A shared desktop (Desktop Sharing, shadowing; MS-RDPEMC): the
    /// control handle, right after `Connected` (RDP-77).
    SharedReady(rdp::MultipartyHandle),
    /// A shared desktop's control level, participant and pause changes.
    Shared(Vec<rdp::MultipartyEvent>),
    /// The server redirected the running session (MS-RDPBCGR 3.2.5.13):
    /// connect `cfg` (the next hop, from [`Client::follow_redirection`])
    /// with new channel handlers. `to` names the target for the status line.
    Redirected {
        cfg: Box<Config>,
        to: String,
    },
    /// New network auto-detect results (MS-RDPBCGR 2.2.14.1.5).
    Network(rdp::NetworkCharacteristics),
    /// The statistics overlay's reading, once a second (RDP-56).
    Stats(crate::stats::Stats),
    /// The connection or session failed: the technical text, and its cause
    /// in plain terms with the connection step it happened in.
    Failed {
        why: String,
        failure: crate::failure::Failure,
    },
}

/// A failure event for `e`, which happened in connection step `step`.
fn failed(e: &rdp::Error, step: Option<rdp::ConnectStep>) -> Event {
    Event::Failed {
        why: e.to_string(),
        failure: crate::failure::Failure {
            cause: crate::failure::classify(e, step.as_ref()),
            step,
        },
    }
}

/// The event sink, shared by the worker loop and the progress callback.
type Emit = Arc<Mutex<dyn Fn(Event) + Send>>;

pub enum Cmd {
    Input(Vec<InputEvent>),
    Close,
}

/// What the worker hands to the UI thread.
pub struct Shared {
    pub fb: Framebuffer,
    pub damage: Vec<Damage>,
    /// The whole framebuffer must be presented (first frame or resize).
    pub full: bool,
    /// When the oldest update not yet shown was ready here (decoded), for
    /// the statistics' update-to-screen time (RDP-56).
    pub ready: Option<std::time::Instant>,
    /// The latency meter's watch on the decoded picture (RDP-67).
    pub latency: crate::latency::Probe,
    /// The helper's picture stream paints the picture (RDP-67): the worker
    /// keeps decoding RDP but leaves `fb` alone.
    pub stream_owns: bool,
    /// The stream ended: copy RDP's whole picture back.
    pub resync: bool,
}

pub struct Worker {
    /// Unique per worker: a reconnect replaces a tab's worker, and events
    /// the old one still sends (its "disconnected" above all) must not be
    /// taken for the new one's (RDP-55).
    pub serial: u64,
    pub tx: Sender<Cmd>,
    /// Ends the session's wait for the server once it is connected, so that
    /// a command is handled at once.
    waker: Arc<OnceLock<rdp::Waker>>,
    pub shared: Arc<Mutex<Shared>>,
    /// True while a Frame event is in flight, so the worker sends at most one.
    pub notified: Arc<AtomicBool>,
    pub thread: Option<JoinHandle<()>>,
    /// The session recording, while one runs; the worker hands it every update.
    recorder: Arc<Mutex<Option<Recorder>>>,
    /// Shared PCM tap slot on the session's `rdpsnd` / `AUDIO_PLAYBACK_DVC`
    /// output backends, attached while an audio-enabled recorder runs.
    audio_tap: Option<crate::audio::AudioTap>,
}

impl Worker {
    /// Starts recording (Some) or stops it (None); applies at the next update.
    /// The new recorder starts from the picture on screen now. Returns the
    /// recorder this replaces, for the caller to [`Recorder::finish`] (that
    /// waits for the encoder to drain, so off the UI thread if it matters);
    /// dropping it finishes the file as well.
    #[allow(dead_code, reason = "called by the session UI's record control")]
    pub fn set_recorder(&self, mut recorder: Option<Recorder>) -> Option<Recorder> {
        if let Some(r) = recorder.as_mut() {
            let s = self.shared.lock().unwrap();
            r.frame(&s.fb);
        }
        let tap = recorder.as_ref().and_then(Recorder::audio_tap);
        let mut slot = self.recorder.lock().unwrap_or_else(|p| p.into_inner());
        let old = std::mem::replace(&mut *slot, recorder);
        drop(slot);
        if let Some(audio_tap) = &self.audio_tap {
            crate::audio::set_audio_tap(audio_tap, tap);
        }
        old
    }

    /// True while a recording runs.
    #[allow(dead_code, reason = "called by the session UI's record control")]
    pub fn is_recording(&self) -> bool {
        self.recorder
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    pub fn close(&mut self) {
        self.command(Cmd::Close);
    }

    fn command(&self, cmd: Cmd) {
        let _ = self.tx.send(cmd);
        if let Some(w) = self.waker.get() {
            w.wake();
        }
    }

    /// Whether an event carrying this serial came from this worker.
    pub fn sent(&self, serial: u64) -> bool {
        self.serial == serial
    }

    pub fn send(&self, events: Vec<InputEvent>) {
        if !events.is_empty() {
            self.command(Cmd::Input(events));
        }
    }
}

pub fn spawn(
    cfg: Config,
    channels: Vec<Box<dyn StaticChannel>>,
    emit: impl Fn(u64, Event) + Send + 'static,
) -> Worker {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    let emit = move |ev| emit(serial, ev);
    let (tx, rx) = mpsc::channel();
    let shared = Arc::new(Mutex::new(Shared {
        fb: Framebuffer::new(0, 0),
        damage: Vec::new(),
        full: true,
        ready: None,
        latency: Default::default(),
        stream_owns: false,
        resync: false,
    }));
    let notified = Arc::new(AtomicBool::new(false));
    let recorder = Arc::new(Mutex::new(None));
    let audio_tap = crate::controls::take_channel_audio_tap(&channels);
    let waker = Arc::new(OnceLock::new());
    let wake = waker.clone();
    let (s, n, r, tap) = (
        shared.clone(),
        notified.clone(),
        recorder.clone(),
        audio_tap.clone(),
    );
    // Shared with the connection's progress callback, which runs on the
    // same thread while `connect_with` blocks.
    let emit: Emit = Arc::new(Mutex::new(emit));
    let thread = std::thread::Builder::new()
        .name("rdp-session".into())
        .spawn(move || run(cfg, channels, rx, s, n, r, tap, emit, wake))
        .expect("spawn session thread");
    Worker {
        serial,
        tx,
        waker,
        shared,
        notified,
        thread: Some(thread),
        recorder,
        audio_tap,
    }
}

fn copy_rect(src: &Framebuffer, dst: &mut Framebuffer, d: Damage) {
    for row in d.y..d.y + d.h {
        let o = row * src.width + d.x;
        dst.pixels[o..o + d.w].copy_from_slice(&src.pixels[o..o + d.w]);
    }
}

struct ClearAudioTap(Option<crate::audio::AudioTap>);

impl Drop for ClearAudioTap {
    fn drop(&mut self) {
        if let Some(slot) = &self.0 {
            crate::audio::set_audio_tap(slot, None);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    mut cfg: Config,
    mut channels: Vec<Box<dyn StaticChannel>>,
    rx: Receiver<Cmd>,
    shared: Arc<Mutex<Shared>>,
    notified: Arc<AtomicBool>,
    recorder: Arc<Mutex<Option<Recorder>>>,
    audio_tap: Option<crate::audio::AudioTap>,
    shared_emit: Emit,
    waker: Arc<OnceLock<rdp::Waker>>,
) {
    let _clear_audio_tap = ClearAudioTap(audio_tap);
    let emit = |ev| (shared_emit.lock().unwrap_or_else(|p| p.into_inner()))(ev);
    // The graphics pipeline decodes AVC420 with Media Foundation; the
    // client asks for a decoder only when cfg.graphics is Gfx.
    #[cfg(windows)]
    if cfg.h264.is_none() {
        cfg.h264 = Some(crate::h264_mf::factory());
    }
    #[cfg(target_os = "macos")]
    if cfg.h264.is_none() {
        cfg.h264 = Some(crate::macos::h264_factory());
    }
    // Steps go to the UI; the last one reached explains a failure.
    let reached = Arc::new(Mutex::new(None::<rdp::ConnectStep>));
    {
        let (out, reached) = (shared_emit.clone(), reached.clone());
        cfg.progress = Some(rdp::ConnectProgress::new(move |step| {
            let mut r = reached.lock().unwrap_or_else(|p| p.into_inner());
            *r = match step {
                rdp::ConnectStep::Redirected(_) => None,
                s => Some(s.clone()),
            };
            drop(r);
            (out.lock().unwrap_or_else(|p| p.into_inner()))(Event::Progress(step.clone()));
        }));
    }
    // A shared desktop says who may control it on `encomsp` (MS-RDPEMC).
    let desk = cfg.assistance.is_some().then(|| {
        let (channel, handle) = rdp::multiparty();
        channels.push(Box::new(channel));
        handle
    });
    let mut client = match Client::connect_with(&cfg, channels) {
        Ok(c) => c,
        Err(e) => {
            let step = reached.lock().unwrap_or_else(|p| p.into_inner()).take();
            return emit(failed(&e, step));
        }
    };
    let _ = waker.set(client.waker());
    {
        let fb = client.framebuffer();
        let mut s = shared.lock().unwrap();
        s.fb = Framebuffer::new(fb.width, fb.height);
        s.full = true;
    }
    emit(Event::Connected(client.info().clone()));
    let mut meter = crate::stats::Meter::new(std::time::Instant::now(), client.stats());
    // The network's own round trip (the TCP figure includes the server's
    // delayed acknowledgements).
    let pinger = client
        .tcp_stream()
        .and_then(|s| s.peer_addr().ok())
        .map(|a| crate::stats::Pinger::start(a.ip()));
    if let Some(rail) = client.rail() {
        emit(Event::RailReady(rail));
    }
    if let Some(h) = &desk {
        emit(Event::SharedReady(h.clone()));
    }

    loop {
        loop {
            match rx.try_recv() {
                Ok(Cmd::Input(ev)) => {
                    meter.input(&ev, std::time::Instant::now());
                    if let Err(e) = client.send_input(&ev) {
                        return emit(failed(&e, None));
                    }
                }
                Ok(Cmd::Close) | Err(TryRecvError::Disconnected) => {
                    client.disconnect();
                    return emit(Event::Closed {
                        why: "disconnected".into(),
                        error_info: 0,
                    });
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        let out = match client.poll(Duration::from_millis(4)) {
            Ok(o) => o,
            Err(e) if e.is_network_drop() => {
                return emit(Event::Dropped {
                    why: e.to_string(),
                    cookie: client.auto_reconnect_cookie(),
                    udp_failed: client.udp_failure().is_some(),
                });
            }
            Err(e) => return emit(failed(&e, None)),
        };
        let now = std::time::Instant::now();
        // The helper stream just ended (RDP-67): RDP's picture again.
        let resync = {
            let mut s = shared.lock().unwrap();
            std::mem::take(&mut s.resync)
        };
        if out.resized || !out.damage.is_empty() || resync {
            meter.picture(now);
            let fb = client.framebuffer();
            let mut s = shared.lock().unwrap();
            if out.resized || resync || s.fb.width != fb.width || s.fb.height != fb.height {
                s.fb = Framebuffer::new(fb.width, fb.height);
                s.fb.pixels.copy_from_slice(&fb.pixels);
                s.damage.clear();
                s.full = true;
            } else if !s.stream_owns {
                for &d in &out.damage {
                    copy_rect(fb, &mut s.fb, d);
                }
                s.damage.extend_from_slice(&out.damage);
            }
            s.ready.get_or_insert(now);
            {
                // The latency meter times the decoded picture (RDP-67).
                let Shared {
                    fb: picture,
                    latency,
                    ..
                } = &mut *s;
                latency.check(picture, now);
            }
            drop(s);
            if !notified.swap(true, Ordering::AcqRel) {
                emit(Event::Frame);
            }
            // One copy into the recorder's mailbox; encoding is on its thread.
            if let Some(r) = recorder.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                r.frame(fb);
            }
        }
        if let Some(p) = out.pointer {
            emit(Event::Pointer(p));
        }
        if !out.rail.is_empty() {
            emit(Event::Rail(out.rail));
        }
        if let Some(events) = desk.as_ref().map(|h| h.take_events())
            && !events.is_empty()
        {
            emit(Event::Shared(events));
        }
        if let Some(n) = out.network {
            emit(Event::Network(n));
        }
        if meter.due(now) {
            let rtt = client.tcp_stream().and_then(crate::stats::tcp_rtt);
            let ping = pinger.as_ref().and_then(|p| p.rtt());
            emit(Event::Stats(meter.take(now, client.stats(), rtt, ping)));
        }
        if let Some(reason) = out.closed {
            // A Server Redirection PDU after logon: the next hop needs new
            // channel handlers, so the UI starts it (same tab, same settings).
            match client.follow_redirection(&cfg) {
                Some(Ok(next)) => {
                    let to = redirect_target(&next);
                    return emit(Event::Redirected {
                        cfg: Box::new(next),
                        to,
                    });
                }
                Some(Err(e)) => return emit(failed(&e, None)),
                None => {}
            }
            if reason.reconnectable {
                return emit(Event::Dropped {
                    why: reason.text,
                    cookie: client.auto_reconnect_cookie(),
                    udp_failed: client.udp_failure().is_some(),
                });
            }
            return emit(Event::Closed {
                why: reason.text,
                error_info: reason.error_info,
            });
        }
    }
}

/// The server a redirection's next hop goes to, for the status line: its
/// first target, or the sender when it names none (MS-RDPBCGR 1.3.8).
fn redirect_target(next: &Config) -> String {
    next.redirection
        .as_ref()
        .and_then(|r| r.targets().into_iter().next())
        .unwrap_or_else(|| next.host.clone())
}

pub fn key_event(ev: &winit::event::KeyEvent) -> Option<InputEvent> {
    #[cfg(not(target_os = "macos"))]
    use winit::platform::scancode::PhysicalKeyExtScancode;
    #[cfg(target_os = "macos")]
    let (scancode, extended) = match ev.physical_key {
        winit::keyboard::PhysicalKey::Code(key) => crate::macos::keys::scancode(key)?,
        _ => return None,
    };
    #[cfg(not(target_os = "macos"))]
    let (scancode, extended) = {
        let code = ev.physical_key.to_scancode()?;
        // Windows reports extended keys with an E0 prefix in the high byte.
        let extended = code & 0xFF00 == 0xE000;
        let scancode = (code & 0xFF) as u8;
        if scancode == 0 {
            return None;
        }
        (scancode, extended)
    };
    Some(InputEvent::Key {
        scancode,
        extended,
        down: ev.state.is_pressed(),
    })
}

/// Releases every modifier, so focus changes never leave a key stuck down remotely.
/// Ctrl+Alt+Del as scancodes (the local OS never sees it, so it is safe to send).
pub fn ctrl_alt_del() -> Vec<InputEvent> {
    let k = |scancode, extended, down| InputEvent::Key {
        scancode,
        extended,
        down,
    };
    vec![
        k(0x1D, false, true),
        k(0x38, false, true),
        k(0x53, true, true),
        k(0x53, true, false),
        k(0x38, false, false),
        k(0x1D, false, false),
    ]
}

/// Ctrl+Alt+End as Set 1 make/break scancodes (extended `0x4F` for End), opening
/// the remote Windows Security screen inside an RDP session (MS-RDPBCGR 2.2.8.1.1.3.1.1.1).
pub fn ctrl_alt_end() -> Vec<InputEvent> {
    let k = |scancode, extended, down| InputEvent::Key {
        scancode,
        extended,
        down,
    };
    vec![
        k(0x1D, false, true),
        k(0x38, false, true),
        k(0x4F, true, true),
        k(0x4F, true, false),
        k(0x38, false, false),
        k(0x1D, false, false),
    ]
}

pub fn release_modifiers() -> Vec<InputEvent> {
    [
        (0x1D, false),
        (0x1D, true),
        (0x38, false),
        (0x38, true),
        (0x2A, false),
        (0x36, false),
        (0x5B, true),
        (0x5C, true),
    ]
    .into_iter()
    .map(|(scancode, extended)| InputEvent::Key {
        scancode,
        extended,
        down: false,
    })
    .collect()
}

/// This PC's Caps, Num, Scroll and Kana Lock states as a synchronize event
/// (MS-RDPBCGR 2.2.8.1.2.2.5), sent whenever a session gains the keyboard,
/// as mstsc does on focus. Without it the remote toggle keys drift from the
/// local ones: a Caps Lock pressed while another window had the keyboard
/// changes only this PC. `caps_follows` false: the remote's Caps Lock is
/// set off (translated typing, `Keys::caps_follows`).
pub fn lock_sync(caps_follows: bool) -> Vec<InputEvent> {
    match local_toggles() {
        Some(mut toggles) => {
            if !caps_follows {
                toggles &= !rdp::input::FASTPATH_INPUT_SYNC_CAPS_LOCK;
            }
            vec![InputEvent::Sync { toggles }]
        }
        None => Vec::new(),
    }
}

#[cfg(windows)]
fn local_toggles() -> Option<u8> {
    use rdp::input::{
        FASTPATH_INPUT_SYNC_CAPS_LOCK, FASTPATH_INPUT_SYNC_KANA_LOCK, FASTPATH_INPUT_SYNC_NUM_LOCK,
        FASTPATH_INPUT_SYNC_SCROLL_LOCK,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, VK_CAPITAL, VK_KANA, VK_NUMLOCK, VK_SCROLL,
    };
    // SAFETY: plain call; the low bit of the result is the toggle state.
    let on = |vk: u16| unsafe { GetKeyState(vk as i32) } & 1 != 0;
    Some(
        [
            (VK_SCROLL, FASTPATH_INPUT_SYNC_SCROLL_LOCK),
            (VK_NUMLOCK, FASTPATH_INPUT_SYNC_NUM_LOCK),
            (VK_CAPITAL, FASTPATH_INPUT_SYNC_CAPS_LOCK),
            (VK_KANA, FASTPATH_INPUT_SYNC_KANA_LOCK),
        ]
        .into_iter()
        .filter(|&(vk, _)| on(vk))
        .fold(0, |acc, (_, bit)| acc | bit),
    )
}

/// winit does not tell the lock states: the remote keeps its own.
#[cfg(target_os = "macos")]
fn local_toggles() -> Option<u8> {
    Some(crate::macos::lock_state())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn local_toggles() -> Option<u8> {
    None
}

pub fn mouse_button(
    button: winit::event::MouseButton,
    down: bool,
    pos: (u16, u16),
) -> Option<InputEvent> {
    use winit::event::MouseButton as B;
    let flag = match button {
        B::Left => PTRFLAGS_BUTTON1,
        B::Right => PTRFLAGS_BUTTON2,
        B::Middle => PTRFLAGS_BUTTON3,
        _ => return None,
    };
    Some(InputEvent::mouse_button(flag, down, pos.0, pos.1))
}

pub fn wheel(delta: winit::event::MouseScrollDelta, pos: (u16, u16)) -> Option<InputEvent> {
    use winit::event::MouseScrollDelta as D;
    let notches = match delta {
        D::LineDelta(_, y) => y,
        D::PixelDelta(p) => (p.y / 120.0) as f32,
    };
    if notches == 0.0 {
        return None;
    }
    let units = (notches * 120.0).round().clamp(-255.0, 255.0) as i16;
    Some(InputEvent::wheel(units, pos.0, pos.1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Each worker tags its events with its own serial, so the UI can drop
    /// what a replaced worker still sends (RDP-55).
    #[test]
    fn events_carry_the_serial_of_the_worker_that_sent_them() {
        let (tx, rx) = mpsc::channel();
        let spawn_one = |tx: mpsc::Sender<(u64, bool)>| {
            // Nothing listens on port 1: the connection fails at once.
            let mut cfg = Config::new("127.0.0.1", "u", "p");
            cfg.port = 1;
            cfg.timeout = Duration::from_secs(2);
            spawn(cfg, Vec::new(), move |serial, ev| {
                let _ = tx.send((serial, matches!(ev, Event::Failed { .. })));
            })
        };
        let mut a = spawn_one(tx.clone());
        let mut b = spawn_one(tx);
        assert_ne!(a.serial, b.serial);
        let mut ended = Vec::new();
        while ended.len() < 2 {
            let (serial, failed) = rx
                .recv_timeout(Duration::from_secs(20))
                .expect("both workers report");
            assert!(a.sent(serial) || b.sent(serial), "unknown serial {serial}");
            if failed {
                ended.push(serial);
            }
        }
        ended.sort_unstable();
        let mut want = vec![a.serial, b.serial];
        want.sort_unstable();
        assert_eq!(ended, want);
        for w in [&mut a, &mut b] {
            w.close();
            w.thread.take().map(|t| t.join());
        }
    }

    #[test]
    fn set_recorder_attaches_and_detaches_audio_tap() {
        let helper = crate::helper::HelperHandle::new();
        let (channels, _controls) = crate::controls::Controls::build("test-pc", 0, &helper);
        let mut cfg = Config::new("127.0.0.1", "u", "p");
        cfg.port = 1;
        cfg.timeout = Duration::from_secs(2);
        let mut w = spawn(cfg, channels, |_, _| {});
        let slot = w
            .audio_tap
            .as_ref()
            .expect("rdpsnd tap slot wired on spawn")
            .clone();
        assert!(slot.lock().unwrap().is_none());

        let (rec, rx) = Recorder::test_with_audio_tap();
        assert!(w.set_recorder(Some(rec)).is_none());
        let tap = slot
            .lock()
            .unwrap()
            .clone()
            .expect("tap attached by set_recorder");
        tap(
            &rdp::rdpsnd::PcmFormat {
                channels: 2,
                sample_rate: 48_000,
                bits: 16,
            },
            &[1, 2, 3, 4],
        );
        assert_eq!(rx.recv_count(), 1);

        let old = w.set_recorder(None);
        assert!(old.is_some());
        assert!(slot.lock().unwrap().is_none(), "tap detached cleanly");
        w.close();
        w.thread.take().map(|t| t.join());
    }

    #[test]
    fn ctrl_alt_end_presses_and_releases_in_reverse_order() {
        let seq: Vec<(u8, bool, bool)> = ctrl_alt_end()
            .into_iter()
            .map(|e| match e {
                InputEvent::Key {
                    scancode,
                    extended,
                    down,
                } => (scancode, extended, down),
                _ => panic!("expected Key event"),
            })
            .collect();
        assert_eq!(
            seq,
            vec![
                (0x1D, false, true),
                (0x38, false, true),
                (0x4F, true, true),
                (0x4F, true, false),
                (0x38, false, false),
                (0x1D, false, false),
            ]
        );
    }
}
