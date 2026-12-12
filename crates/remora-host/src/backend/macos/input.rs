//! Keyboard and mouse input through Quartz events (CGEvent).
//!
//! Events are made from one `CGEventSource` of the HID system state and
//! posted at the HID event tap, so they travel the same path as real
//! hardware. Keys go as virtual key codes ([`map::keycode`]): physical key
//! positions, which the Mac's own input source turns into characters, as the
//! Windows backend sends scancodes. Every key and mouse event carries the
//! flags of the modifier keys the client holds ([`map::Modifiers`]), because
//! Quartz does not reliably derive them from earlier posted modifier
//! events. Unicode events type a character regardless of the layout.
//!
//! Posting needs the Accessibility permission. Without it the system drops
//! the events silently; the sink checks the permission again every few
//! seconds, logs when it was granted, and keeps its key and button state in
//! step meanwhile.
//!
//! Keys and buttons a client still holds when its session ends are released
//! by the host core, which sends their up events through this sink. A new
//! session starts from the real pointer position again
//! ([`InputSink::session_started`]). Caps Lock is read from the HID system
//! before every decision and at most once per second on key events, so the
//! flag it sets follows the Mac's own state.
//!
//! The mapping lives in [`map`] with tests; the posting is only run by the
//! host, never by the tests (it would type into the desktop of the machine
//! running them).

use std::time::{Duration, Instant};

use objc2_core_foundation::{
    CFNumber, CFPreferencesCopyAppValue, CFRetained, CFString, CFType, CGPoint,
    kCFPreferencesAnyApplication,
};
use objc2_core_graphics::{
    CGEvent, CGEventField, CGEventFlags, CGEventSource, CGEventSourceStateID, CGEventTapLocation,
    CGEventType, CGMouseButton, CGPreflightPostEventAccess, CGScrollEventUnit,
};

use super::map::{self, Modifiers, Mouse, MouseKind, SharedMap, Utf16Pairs, Wheel};
use super::outage::Throttle;
use super::sys::CapsLock;
use crate::backend::{Button, InputSink, Toggles};
use crate::info;

/// How often an untrusted sink looks again whether Accessibility was
/// granted.
const TRUST_RECHECK: Duration = Duration::from_secs(3);

/// How often the real Caps Lock state is read again on key events, so that
/// the flag the sink sets never contradicts the Mac's own state for long
/// (the user may press the Mac's own Caps Lock key).
const CAPS_REFRESH: Duration = Duration::from_secs(1);

/// How often the user's double-click interval is read again.
const DOUBLE_CLICK_REFRESH: Duration = Duration::from_secs(5);

/// The double-click time when the user's setting cannot be read (AppKit's
/// default).
const DEFAULT_DOUBLE_CLICK: Duration = Duration::from_millis(500);

/// The user's double-click interval: the `com.apple.mouse.doubleClickThreshold`
/// global default (seconds), which `NSEvent.doubleClickInterval` reads too.
fn double_click_interval() -> Duration {
    let key = CFString::from_str("com.apple.mouse.doubleClickThreshold");
    // SAFETY: kCFPreferencesAnyApplication is a constant CFString.
    let any = unsafe { kCFPreferencesAnyApplication };
    CFPreferencesCopyAppValue(&key, any)
        .and_then(|v| CFRetained::<CFType>::downcast::<CFNumber>(v).ok())
        .and_then(|n| n.as_f64())
        .filter(|s| s.is_finite() && (0.1..=5.0).contains(s))
        .map_or(DEFAULT_DOUBLE_CLICK, Duration::from_secs_f64)
}

/// Where the pointer is now (global points), for the first button event
/// that no move precedes.
fn pointer_position() -> Option<(f64, f64)> {
    let event = CGEvent::new(None)?;
    let p = CGEvent::location(Some(&event));
    (p.x.is_finite() && p.y.is_finite()).then_some((p.x, p.y))
}

fn mouse_type(kind: MouseKind) -> CGEventType {
    match kind {
        MouseKind::Moved => CGEventType::MouseMoved,
        MouseKind::LeftDown => CGEventType::LeftMouseDown,
        MouseKind::LeftUp => CGEventType::LeftMouseUp,
        MouseKind::LeftDragged => CGEventType::LeftMouseDragged,
        MouseKind::RightDown => CGEventType::RightMouseDown,
        MouseKind::RightUp => CGEventType::RightMouseUp,
        MouseKind::RightDragged => CGEventType::RightMouseDragged,
        MouseKind::OtherDown => CGEventType::OtherMouseDown,
        MouseKind::OtherUp => CGEventType::OtherMouseUp,
        MouseKind::OtherDragged => CGEventType::OtherMouseDragged,
    }
}

/// Posts input events into the logged-in user's session.
pub struct QuartzInputSink {
    source: CFRetained<CGEventSource>,
    /// The captured display; the capturer updates it after a restart.
    map: SharedMap,
    mods: Modifiers,
    mouse: Mouse,
    wheel: Wheel,
    pairs: Utf16Pairs,
    /// The pointer's last position (global points); only meaningful once
    /// `moved`.
    pos: (f64, f64),
    /// True once the client has moved the pointer in this session (reset
    /// by [`InputSink::session_started`]).
    moved: bool,
    caps: Option<CapsLock>,
    caps_refresh: Throttle,
    click_interval: Duration,
    click_refresh: Throttle,
    trusted: bool,
    /// When an untrusted sink last looked at the permission.
    checked: Instant,
    /// True once input was dropped for lack of Accessibility, so that this
    /// is said once.
    said_untrusted: bool,
}

// SAFETY: the host drives the sink from one thread at a time (the trait
// takes `&mut self`); a CGEventSource and the events made from it are plain
// Core Foundation objects without thread affinity, and the IOKit connection
// is a mach port.
unsafe impl Send for QuartzInputSink {}

impl QuartzInputSink {
    /// `map`: the captured display; `trusted`: the Accessibility state the
    /// backend found at start.
    pub fn new(map: SharedMap, trusted: bool) -> std::io::Result<QuartzInputSink> {
        let source = CGEventSource::new(CGEventSourceStateID::HIDSystemState)
            .ok_or_else(|| std::io::Error::other("CGEventSourceCreate failed"))?;
        let caps = match CapsLock::open() {
            Ok(c) => Some(c),
            Err(e) => {
                info!("Caps Lock cannot be synchronized with the client: {e}");
                None
            }
        };
        let pos = map.get().origin;
        Ok(QuartzInputSink {
            source,
            map,
            mods: Modifiers::default(),
            mouse: Mouse::default(),
            wheel: Wheel::default(),
            pairs: Utf16Pairs::default(),
            pos,
            moved: false,
            caps,
            caps_refresh: Throttle::new(CAPS_REFRESH),
            click_interval: DEFAULT_DOUBLE_CLICK,
            click_refresh: Throttle::new(DOUBLE_CLICK_REFRESH),
            trusted,
            checked: Instant::now(),
            said_untrusted: false,
        })
    }

    /// Whether events may be posted now; looks the permission up again
    /// every [`TRUST_RECHECK`] while it is missing.
    fn may_post(&mut self) -> bool {
        if !self.trusted && self.checked.elapsed() >= TRUST_RECHECK {
            self.checked = Instant::now();
            if CGPreflightPostEventAccess() {
                self.trusted = true;
                info!("Accessibility was granted: the client's input is delivered now");
            }
        }
        if !self.trusted && !self.said_untrusted {
            self.said_untrusted = true;
            info!(
                "the client's input is dropped: grant Accessibility to the program that runs remora-host (System Settings > Privacy & Security > Accessibility)"
            );
        }
        self.trusted
    }

    fn post(&mut self, event: Option<CFRetained<CGEvent>>) {
        let Some(event) = event else {
            rdp::trace!("the system refused to make an input event");
            return;
        };
        if self.may_post() {
            CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&event));
        }
    }

    fn key_event(&mut self, code: u16, down: bool) {
        let event = CGEvent::new_keyboard_event(Some(&self.source), code, down);
        if let Some(e) = &event {
            if map::is_modifier(code) {
                CGEvent::set_type(Some(e), CGEventType::FlagsChanged);
            }
            CGEvent::set_flags(
                Some(e),
                CGEventFlags::from_bits_retain(self.mods.key_flags(code)),
            );
        }
        self.post(event);
    }

    /// A mouse event of `kind` at the current position, with the held
    /// modifiers; `clicks` is set for button events.
    fn mouse_event(
        &mut self,
        kind: MouseKind,
        button: u32,
        clicks: Option<i64>,
        delta: (f64, f64),
    ) {
        let event = CGEvent::new_mouse_event(
            Some(&self.source),
            mouse_type(kind),
            CGPoint::new(self.pos.0, self.pos.1),
            CGMouseButton(button),
        );
        if let Some(e) = &event {
            CGEvent::set_flags(Some(e), CGEventFlags::from_bits_retain(self.mods.flags()));
            if let Some(n) = clicks {
                CGEvent::set_integer_value_field(Some(e), CGEventField::MouseEventClickState, n);
            }
            if button > 1 {
                // Quartz takes the number of the "other" buttons from this
                // field.
                CGEvent::set_integer_value_field(
                    Some(e),
                    CGEventField::MouseEventButtonNumber,
                    i64::from(button),
                );
            }
            // Games and some toolkits take movement from the deltas.
            CGEvent::set_integer_value_field(
                Some(e),
                CGEventField::MouseEventDeltaX,
                delta.0.round() as i64,
            );
            CGEvent::set_integer_value_field(
                Some(e),
                CGEventField::MouseEventDeltaY,
                delta.1.round() as i64,
            );
        }
        self.post(event);
    }

    /// Reads the keyboard's real Caps Lock state and makes the modifier
    /// flags agree with it; None when it cannot be read.
    fn read_caps(&mut self) -> Option<bool> {
        let caps = self.caps.as_ref()?;
        match caps.get() {
            Ok(now) => {
                self.mods.set_caps_lock(now);
                Some(now)
            }
            Err(e) => {
                rdp::trace!("cannot read Caps Lock: {e}");
                None
            }
        }
    }

    /// [`read_caps`](Self::read_caps) at most once per [`CAPS_REFRESH`].
    fn refresh_caps(&mut self) {
        if self.caps.is_some() && self.caps_refresh.due(Instant::now()) {
            self.read_caps();
        }
    }

    /// Brings Caps Lock to `wanted` (None: the opposite of what it is now),
    /// deciding from the state the keyboard has right now.
    fn set_caps_lock(&mut self, wanted: Option<bool>) {
        let Some(now) = self.read_caps() else {
            return;
        };
        let wanted = wanted.unwrap_or(!now);
        if now == wanted {
            return;
        }
        let Some(caps) = self.caps.as_ref() else {
            return;
        };
        match caps.set(wanted) {
            Ok(()) => self.mods.set_caps_lock(wanted),
            Err(e) => rdp::trace!("cannot set Caps Lock: {e}"),
        }
    }

    /// The user's double-click interval, read at most every
    /// [`DOUBLE_CLICK_REFRESH`].
    fn click_interval(&mut self) -> Duration {
        if self.click_refresh.due(Instant::now()) {
            self.click_interval = double_click_interval();
        }
        self.click_interval
    }
}

impl InputSink for QuartzInputSink {
    fn key(&mut self, scancode: u16, extended: bool, down: bool) {
        let Some(code) = map::keycode(scancode, extended) else {
            rdp::trace!("no Mac key for scancode {scancode:#06x} (extended: {extended}); dropped");
            return;
        };
        if code == map::kvk::CAPS_LOCK {
            // A posted Caps Lock event does not toggle the lock (nor its
            // light): the HID system's lock state does, on the press.
            if down {
                self.set_caps_lock(None);
            }
            return;
        }
        self.refresh_caps();
        self.mods.key(code, down);
        self.key_event(code, down);
    }

    fn unicode(&mut self, ch: u16, down: bool) {
        // One press types the whole character; the release has nothing
        // left to do.
        if !down {
            return;
        }
        let units = self.pairs.push(ch);
        if units.is_empty() {
            return;
        }
        self.refresh_caps();
        for down in [true, false] {
            let event = CGEvent::new_keyboard_event(Some(&self.source), 0, down);
            if let Some(e) = &event {
                // SAFETY: `units` holds `units.len()` UTF-16 code units.
                unsafe {
                    CGEvent::keyboard_set_unicode_string(
                        Some(e),
                        units.len() as u64,
                        units.as_ptr(),
                    );
                }
                CGEvent::set_flags(Some(e), CGEventFlags::from_bits_retain(self.mods.flags()));
            }
            self.post(event);
        }
    }

    fn mouse_move(&mut self, x: u16, y: u16) {
        let to = self.map.get().to_points(x, y);
        // The first move since the start has no previous position of its
        // own: the pointer is where it is.
        let from = if self.moved {
            self.pos
        } else {
            pointer_position().unwrap_or(to)
        };
        let delta = (to.0 - from.0, to.1 - from.1);
        self.pos = to;
        self.moved = true;
        let (kind, button) = self.mouse.moved();
        self.mouse_event(kind, button, None, delta);
    }

    fn button(&mut self, b: Button, down: bool) {
        if !self.moved
            && let Some(at) = pointer_position()
        {
            // No client move yet: the pointer is wherever it was left.
            self.pos = at;
        }
        let interval = self.click_interval();
        let (kind, button, clicks) = self
            .mouse
            .button(b, down, self.pos, Instant::now(), interval);
        self.mouse_event(kind, button, Some(clicks), (0.0, 0.0));
    }

    fn wheel(&mut self, delta: i16, horizontal: bool) {
        let lines = self.wheel.lines(delta, horizontal);
        if lines == 0 {
            return;
        }
        let (v, h) = if horizontal { (0, lines) } else { (lines, 0) };
        let event = CGEvent::new_scroll_wheel_event2(
            Some(&self.source),
            CGScrollEventUnit::Line,
            2,
            v,
            h,
            0,
        );
        if let Some(e) = &event {
            CGEvent::set_flags(Some(e), CGEventFlags::from_bits_retain(self.mods.flags()));
        }
        self.post(event);
    }

    fn sync(&mut self, toggles: Toggles) {
        // Scroll, Num and Kana Lock mean nothing on a Mac.
        self.set_caps_lock(Some(toggles.caps_lock));
    }

    fn session_started(&mut self) {
        // `pos` is where the previous client left the pointer, and the user
        // may have moved it since: the new client's first move starts from
        // the real position again.
        self.moved = false;
    }
}
