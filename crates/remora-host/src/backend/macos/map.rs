//! The macOS backend's pure mapping logic: RDP input to Quartz event values
//! and ScreenCaptureKit damage to RDP rectangles. No system calls, so it is
//! compiled and tested on every platform; `input.rs` and `capture.rs` call
//! it at run time on macOS.
//!
//! Key codes are the virtual key codes of Carbon's `Events.h` (`kVK_*`),
//! the values `CGEventCreateKeyboardEvent` takes. Like the Windows backend
//! sends scancodes, these name physical key positions: the Mac's own input
//! source (keyboard layout) turns them into characters.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::super::{Button, Rect};

/// `kVK_*` virtual key codes (Carbon `HIToolbox/Events.h`).
pub mod kvk {
    pub const A: u16 = 0x00;
    pub const S: u16 = 0x01;
    pub const D: u16 = 0x02;
    pub const F: u16 = 0x03;
    pub const H: u16 = 0x04;
    pub const G: u16 = 0x05;
    pub const Z: u16 = 0x06;
    pub const X: u16 = 0x07;
    pub const C: u16 = 0x08;
    pub const V: u16 = 0x09;
    pub const ISO_SECTION: u16 = 0x0A;
    pub const B: u16 = 0x0B;
    pub const Q: u16 = 0x0C;
    pub const W: u16 = 0x0D;
    pub const E: u16 = 0x0E;
    pub const R: u16 = 0x0F;
    pub const Y: u16 = 0x10;
    pub const T: u16 = 0x11;
    pub const N1: u16 = 0x12;
    pub const N2: u16 = 0x13;
    pub const N3: u16 = 0x14;
    pub const N4: u16 = 0x15;
    pub const N6: u16 = 0x16;
    pub const N5: u16 = 0x17;
    pub const EQUAL: u16 = 0x18;
    pub const N9: u16 = 0x19;
    pub const N7: u16 = 0x1A;
    pub const MINUS: u16 = 0x1B;
    pub const N8: u16 = 0x1C;
    pub const N0: u16 = 0x1D;
    pub const RIGHT_BRACKET: u16 = 0x1E;
    pub const O: u16 = 0x1F;
    pub const U: u16 = 0x20;
    pub const LEFT_BRACKET: u16 = 0x21;
    pub const I: u16 = 0x22;
    pub const P: u16 = 0x23;
    pub const RETURN: u16 = 0x24;
    pub const L: u16 = 0x25;
    pub const J: u16 = 0x26;
    pub const QUOTE: u16 = 0x27;
    pub const K: u16 = 0x28;
    pub const SEMICOLON: u16 = 0x29;
    pub const BACKSLASH: u16 = 0x2A;
    pub const COMMA: u16 = 0x2B;
    pub const SLASH: u16 = 0x2C;
    pub const N: u16 = 0x2D;
    pub const M: u16 = 0x2E;
    pub const PERIOD: u16 = 0x2F;
    pub const TAB: u16 = 0x30;
    pub const SPACE: u16 = 0x31;
    pub const GRAVE: u16 = 0x32;
    /// Backspace.
    pub const DELETE: u16 = 0x33;
    pub const ESCAPE: u16 = 0x35;
    pub const RIGHT_COMMAND: u16 = 0x36;
    pub const COMMAND: u16 = 0x37;
    pub const SHIFT: u16 = 0x38;
    pub const CAPS_LOCK: u16 = 0x39;
    pub const OPTION: u16 = 0x3A;
    pub const CONTROL: u16 = 0x3B;
    pub const RIGHT_SHIFT: u16 = 0x3C;
    pub const RIGHT_OPTION: u16 = 0x3D;
    pub const RIGHT_CONTROL: u16 = 0x3E;
    pub const F17: u16 = 0x40;
    pub const KEYPAD_DECIMAL: u16 = 0x41;
    pub const KEYPAD_MULTIPLY: u16 = 0x43;
    pub const KEYPAD_PLUS: u16 = 0x45;
    /// Where Apple keyboards have Num Lock.
    pub const KEYPAD_CLEAR: u16 = 0x47;
    pub const VOLUME_UP: u16 = 0x48;
    pub const VOLUME_DOWN: u16 = 0x49;
    pub const MUTE: u16 = 0x4A;
    pub const KEYPAD_DIVIDE: u16 = 0x4B;
    pub const KEYPAD_ENTER: u16 = 0x4C;
    pub const KEYPAD_MINUS: u16 = 0x4E;
    pub const F18: u16 = 0x4F;
    pub const F19: u16 = 0x50;
    pub const KEYPAD_EQUALS: u16 = 0x51;
    pub const KEYPAD_0: u16 = 0x52;
    pub const KEYPAD_1: u16 = 0x53;
    pub const KEYPAD_2: u16 = 0x54;
    pub const KEYPAD_3: u16 = 0x55;
    pub const KEYPAD_4: u16 = 0x56;
    pub const KEYPAD_5: u16 = 0x57;
    pub const KEYPAD_6: u16 = 0x58;
    pub const KEYPAD_7: u16 = 0x59;
    pub const F20: u16 = 0x5A;
    pub const KEYPAD_8: u16 = 0x5B;
    pub const KEYPAD_9: u16 = 0x5C;
    pub const JIS_YEN: u16 = 0x5D;
    pub const JIS_UNDERSCORE: u16 = 0x5E;
    pub const JIS_KEYPAD_COMMA: u16 = 0x5F;
    pub const F5: u16 = 0x60;
    pub const F6: u16 = 0x61;
    pub const F7: u16 = 0x62;
    pub const F3: u16 = 0x63;
    pub const F8: u16 = 0x64;
    pub const F9: u16 = 0x65;
    pub const JIS_EISU: u16 = 0x66;
    pub const F11: u16 = 0x67;
    pub const JIS_KANA: u16 = 0x68;
    pub const F13: u16 = 0x69;
    pub const F16: u16 = 0x6A;
    pub const F14: u16 = 0x6B;
    pub const F10: u16 = 0x6D;
    pub const CONTEXTUAL_MENU: u16 = 0x6E;
    pub const F12: u16 = 0x6F;
    pub const F15: u16 = 0x71;
    /// Where Apple keyboards have Insert.
    pub const HELP: u16 = 0x72;
    pub const HOME: u16 = 0x73;
    pub const PAGE_UP: u16 = 0x74;
    pub const FORWARD_DELETE: u16 = 0x75;
    pub const F4: u16 = 0x76;
    pub const END: u16 = 0x77;
    pub const F2: u16 = 0x78;
    pub const PAGE_DOWN: u16 = 0x79;
    pub const F1: u16 = 0x7A;
    pub const LEFT_ARROW: u16 = 0x7B;
    pub const RIGHT_ARROW: u16 = 0x7C;
    pub const DOWN_ARROW: u16 = 0x7D;
    pub const UP_ARROW: u16 = 0x7E;
}

/// The Mac key for a set-1 scancode (`extended`: the E0 prefix; Pause
/// arrives as `0xE11D`, see [`InputSink::key`](super::super::InputSink::key)).
/// None for keys a Mac has no counterpart for; the caller drops them.
///
/// Windows keys follow Apple's own mapping for PC keyboards: Alt is Option,
/// the Windows keys are Command, Insert is Help, Num Lock is Clear, Print
/// Screen, Scroll Lock and Pause are F13, F14 and F15. Japanese keys:
/// Muhenkan is Eisu and Henkan and Katakana/Hiragana are Kana, the keys at
/// the same places on Apple's JIS keyboard; the Korean Hanja and Hangul keys
/// are the same HID usages (LANG2, LANG1).
pub fn keycode(scancode: u16, extended: bool) -> Option<u16> {
    use kvk::*;
    if scancode & 0xFF00 == 0xE100 {
        return (scancode & 0xFF == 0x1D).then_some(F15);
    }
    let sc = scancode & 0xFF;
    if extended {
        return Some(match sc {
            0x1C => KEYPAD_ENTER,
            0x1D => RIGHT_CONTROL,
            0x20 => MUTE,
            0x2E => VOLUME_DOWN,
            0x30 => VOLUME_UP,
            0x35 => KEYPAD_DIVIDE,
            0x37 => F13, // Print Screen
            0x38 => RIGHT_OPTION,
            0x47 => HOME,
            0x48 => UP_ARROW,
            0x49 => PAGE_UP,
            0x4B => LEFT_ARROW,
            0x4D => RIGHT_ARROW,
            0x4F => END,
            0x50 => DOWN_ARROW,
            0x51 => PAGE_DOWN,
            0x52 => HELP, // Insert
            0x53 => FORWARD_DELETE,
            0x5B => COMMAND,
            0x5C => RIGHT_COMMAND,
            0x5D => CONTEXTUAL_MENU,
            _ => return None,
        });
    }
    Some(match sc {
        0x01 => ESCAPE,
        0x02 => N1,
        0x03 => N2,
        0x04 => N3,
        0x05 => N4,
        0x06 => N5,
        0x07 => N6,
        0x08 => N7,
        0x09 => N8,
        0x0A => N9,
        0x0B => N0,
        0x0C => MINUS,
        0x0D => EQUAL,
        0x0E => DELETE,
        0x0F => TAB,
        0x10 => Q,
        0x11 => W,
        0x12 => E,
        0x13 => R,
        0x14 => T,
        0x15 => Y,
        0x16 => U,
        0x17 => I,
        0x18 => O,
        0x19 => P,
        0x1A => LEFT_BRACKET,
        0x1B => RIGHT_BRACKET,
        0x1C => RETURN,
        0x1D => CONTROL,
        0x1E => A,
        0x1F => S,
        0x20 => D,
        0x21 => F,
        0x22 => G,
        0x23 => H,
        0x24 => J,
        0x25 => K,
        0x26 => L,
        0x27 => SEMICOLON,
        0x28 => QUOTE,
        // Grave on US keyboards, Hankaku/Zenkaku on JIS ones.
        0x29 => GRAVE,
        0x2A => SHIFT,
        0x2B => BACKSLASH,
        0x2C => Z,
        0x2D => X,
        0x2E => C,
        0x2F => V,
        0x30 => B,
        0x31 => N,
        0x32 => M,
        0x33 => COMMA,
        0x34 => PERIOD,
        0x35 => SLASH,
        0x36 => RIGHT_SHIFT,
        0x37 => KEYPAD_MULTIPLY,
        0x38 => OPTION,
        0x39 => SPACE,
        // Also the Eisu key of Windows' JIS driver, which sends Caps Lock.
        0x3A => CAPS_LOCK,
        0x3B => F1,
        0x3C => F2,
        0x3D => F3,
        0x3E => F4,
        0x3F => F5,
        0x40 => F6,
        0x41 => F7,
        0x42 => F8,
        0x43 => F9,
        0x44 => F10,
        0x45 => KEYPAD_CLEAR, // Num Lock
        0x46 => F14,          // Scroll Lock
        0x47 => KEYPAD_7,
        0x48 => KEYPAD_8,
        0x49 => KEYPAD_9,
        0x4A => KEYPAD_MINUS,
        0x4B => KEYPAD_4,
        0x4C => KEYPAD_5,
        0x4D => KEYPAD_6,
        0x4E => KEYPAD_PLUS,
        0x4F => KEYPAD_1,
        0x50 => KEYPAD_2,
        0x51 => KEYPAD_3,
        0x52 => KEYPAD_0,
        0x53 => KEYPAD_DECIMAL,
        // The ISO key between left Shift and Z.
        0x56 => ISO_SECTION,
        0x57 => F11,
        0x58 => F12,
        0x59 => KEYPAD_EQUALS,
        0x64 => F13,
        0x65 => F14,
        0x66 => F15,
        0x67 => F16,
        0x68 => F17,
        0x69 => F18,
        0x6A => F19,
        0x6B => F20,
        0x70 => JIS_KANA,       // Katakana/Hiragana
        0x71 => JIS_EISU,       // Hanja (LANG2)
        0x72 => JIS_KANA,       // Hangul (LANG1)
        0x73 => JIS_UNDERSCORE, // Ro
        0x79 => JIS_KANA,       // Henkan
        0x7B => JIS_EISU,       // Muhenkan
        0x7D => JIS_YEN,
        0x7E => JIS_KEYPAD_COMMA,
        _ => return None,
    })
}

/// `CGEventFlags` bits (`CGEventTypes.h`) and the device-dependent
/// left/right bits of `IOLLEvent.h` (`NX_DEVICE*KEYMASK`), which apps such as
/// games and remappers read to tell the two sides apart.
pub mod flags {
    pub const ALPHA_SHIFT: u64 = 0x0001_0000;
    pub const SHIFT: u64 = 0x0002_0000;
    pub const CONTROL: u64 = 0x0004_0000;
    pub const ALTERNATE: u64 = 0x0008_0000;
    pub const COMMAND: u64 = 0x0010_0000;
    pub const NUMERIC_PAD: u64 = 0x0020_0000;
    pub const SECONDARY_FN: u64 = 0x0080_0000;
    /// Set on the host's posted events, as on real input events.
    pub const NON_COALESCED: u64 = 0x0000_0100;
    pub const DEVICE_LCTL: u64 = 0x0000_0001;
    pub const DEVICE_LSHIFT: u64 = 0x0000_0002;
    pub const DEVICE_RSHIFT: u64 = 0x0000_0004;
    pub const DEVICE_LCMD: u64 = 0x0000_0008;
    pub const DEVICE_RCMD: u64 = 0x0000_0010;
    pub const DEVICE_LALT: u64 = 0x0000_0020;
    pub const DEVICE_RALT: u64 = 0x0000_0040;
    pub const DEVICE_RCTL: u64 = 0x0000_2000;
}

/// The flag bits a modifier key holds while down: the generic bit and its
/// side's device bit. None for other keys.
fn modifier_bits(key: u16) -> Option<(u64, u64)> {
    use flags::*;
    Some(match key {
        kvk::SHIFT => (SHIFT, DEVICE_LSHIFT),
        kvk::RIGHT_SHIFT => (SHIFT, DEVICE_RSHIFT),
        kvk::CONTROL => (CONTROL, DEVICE_LCTL),
        kvk::RIGHT_CONTROL => (CONTROL, DEVICE_RCTL),
        kvk::OPTION => (ALTERNATE, DEVICE_LALT),
        kvk::RIGHT_OPTION => (ALTERNATE, DEVICE_RALT),
        kvk::COMMAND => (COMMAND, DEVICE_LCMD),
        kvk::RIGHT_COMMAND => (COMMAND, DEVICE_RCMD),
        _ => return None,
    })
}

/// True for keys whose events Quartz posts as `kCGEventFlagsChanged`
/// rather than key down/up: the modifiers and Caps Lock.
pub fn is_modifier(key: u16) -> bool {
    key == kvk::CAPS_LOCK || modifier_bits(key).is_some()
}

/// Keys that real Apple keyboards report with the numeric pad flag: the
/// keypad and the arrow keys.
fn numeric_pad(key: u16) -> bool {
    use kvk::*;
    matches!(
        key,
        KEYPAD_DECIMAL
            | KEYPAD_MULTIPLY
            | KEYPAD_PLUS
            | KEYPAD_CLEAR
            | KEYPAD_DIVIDE
            | KEYPAD_ENTER
            | KEYPAD_MINUS
            | KEYPAD_EQUALS
            | KEYPAD_0..=KEYPAD_7
            | KEYPAD_8
            | KEYPAD_9
            | JIS_KEYPAD_COMMA
            | LEFT_ARROW..=UP_ARROW
    )
}

/// Keys that real Apple keyboards report with the Fn flag: the function
/// keys and the navigation block.
fn secondary_fn(key: u16) -> bool {
    use kvk::*;
    matches!(
        key,
        F1 | F2
            | F3
            | F4
            | F5
            | F6
            | F7
            | F8
            | F9
            | F10
            | F11
            | F12
            | F13
            | F14
            | F15
            | F16
            | F17
            | F18
            | F19
            | F20
            | HELP
            | HOME
            | PAGE_UP
            | FORWARD_DELETE
            | END
            | PAGE_DOWN
            | LEFT_ARROW..=UP_ARROW
    )
}

/// The modifier keys the client holds and the Caps Lock state, as event
/// flags. Quartz does not derive the flags of a posted event from earlier
/// posted modifier key events reliably, so every key and mouse event gets
/// these flags set explicitly (Shift-click, Command-click, Option-drag).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Modifiers {
    /// Device bits of the held modifier keys.
    held: u64,
    caps_lock: bool,
}

impl Modifiers {
    /// Records a key event; returns true when it changed a modifier.
    pub fn key(&mut self, key: u16, down: bool) -> bool {
        let Some((_, device)) = modifier_bits(key) else {
            return false;
        };
        let before = self.held;
        if down {
            self.held |= device;
        } else {
            self.held &= !device;
        }
        before != self.held
    }

    pub fn set_caps_lock(&mut self, on: bool) {
        self.caps_lock = on;
    }

    pub fn caps_lock(&self) -> bool {
        self.caps_lock
    }

    /// The flags for any event while this state holds.
    pub fn flags(&self) -> u64 {
        use flags::*;
        let mut f = self.held;
        for (generic, left, right) in [
            (SHIFT, DEVICE_LSHIFT, DEVICE_RSHIFT),
            (CONTROL, DEVICE_LCTL, DEVICE_RCTL),
            (ALTERNATE, DEVICE_LALT, DEVICE_RALT),
            (COMMAND, DEVICE_LCMD, DEVICE_RCMD),
        ] {
            if self.held & (left | right) != 0 {
                f |= generic;
            }
        }
        if self.caps_lock {
            f |= ALPHA_SHIFT;
        }
        f | NON_COALESCED
    }

    /// The flags for an event of `key`: [`flags`](Self::flags) plus the
    /// numeric pad and Fn bits a real keyboard sets for that key.
    pub fn key_flags(&self, key: u16) -> u64 {
        let mut f = self.flags();
        if numeric_pad(key) {
            f |= flags::NUMERIC_PAD;
        }
        if secondary_fn(key) {
            f |= flags::SECONDARY_FN;
        }
        f
    }
}

/// Maps desktop pixels of the captured display to Quartz global display
/// coordinates (points, origin at the top left of the main display).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayMap {
    /// The display's top left in global points (`CGDisplayBounds` origin).
    pub origin: (f64, f64),
    /// The display's size in points.
    pub points: (f64, f64),
    /// The captured picture's size in pixels.
    pub pixels: (u16, u16),
}

impl DisplayMap {
    /// The point for pixel (x, y), at the pixel's centre, inside the
    /// display.
    pub fn to_points(&self, x: u16, y: u16) -> (f64, f64) {
        let axis = |p: u16, px: u16, pts: f64, start: f64| {
            let px = px.max(1);
            let p = f64::from(p.min(px - 1)) + 0.5;
            start + p * pts / f64::from(px)
        };
        (
            axis(x, self.pixels.0, self.points.0, self.origin.0),
            axis(y, self.pixels.1, self.points.1, self.origin.1),
        )
    }
}

/// The display geometry the capturer and the input sink share: the
/// capturer updates it when it re-reads the display (after a stream
/// restart), the sink maps every pointer position through the current one.
#[derive(Debug, Clone)]
pub struct SharedMap(Arc<Mutex<DisplayMap>>);

impl SharedMap {
    pub fn new(map: DisplayMap) -> SharedMap {
        SharedMap(Arc::new(Mutex::new(map)))
    }

    pub fn get(&self) -> DisplayMap {
        // A DisplayMap is plain data: a panic elsewhere cannot leave it
        // half written.
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set(&self, map: DisplayMap) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = map;
    }
}

/// The picture size for a display of `points` at `scale` pixels per point,
/// within RDP's 16-bit sizes. RDP clients want an even width (some decoders
/// and the bitmap row padding), so an odd width is cut by one pixel.
pub fn capture_size(points: (f64, f64), scale: f64) -> (u16, u16) {
    let px = |p: f64| (p * scale).round().clamp(1.0, f64::from(u16::MAX)) as u16;
    let w = px(points.0);
    let w = if w > 1 { w & !1 } else { w };
    (w, px(points.1))
}

/// ScreenCaptureKit's dirty rectangles (`SCStreamFrameInfoDirtyRects`,
/// `CGRect`s in `unit` pixels per rectangle unit) as RDP rectangles in the
/// picture, rounded outwards and clipped to it. Empty or wholly outside
/// rectangles are dropped.
pub fn damage(rects: &[(f64, f64, f64, f64)], unit: f64, size: (u16, u16)) -> Vec<Rect> {
    let (w, h) = (f64::from(size.0), f64::from(size.1));
    rects
        .iter()
        .filter_map(|&(x, y, rw, rh)| {
            if !(x.is_finite() && y.is_finite() && rw.is_finite() && rh.is_finite()) {
                return None;
            }
            let x0 = (x * unit).floor().clamp(0.0, w);
            let y0 = (y * unit).floor().clamp(0.0, h);
            let x1 = ((x + rw) * unit).ceil().clamp(0.0, w);
            let y1 = ((y + rh) * unit).ceil().clamp(0.0, h);
            (x1 > x0 && y1 > y0)
                .then(|| Rect::new(x0 as u16, y0 as u16, (x1 - x0) as u16, (y1 - y0) as u16))
        })
        .collect()
}

/// Which Quartz mouse event a move or button change is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseKind {
    Moved,
    LeftDown,
    LeftUp,
    LeftDragged,
    RightDown,
    RightUp,
    RightDragged,
    OtherDown,
    OtherUp,
    OtherDragged,
}

/// Quartz's button number (`CGMouseButton`; the mouse event's
/// `kCGMouseEventButtonNumber`): 0 left, 1 right, 2 middle, 3 back,
/// 4 forward.
pub fn button_number(b: Button) -> u32 {
    match b {
        Button::Left => 0,
        Button::Right => 1,
        Button::Middle => 2,
        Button::X1 => 3,
        Button::X2 => 4,
    }
}

/// The held buttons and the click count of the current press.
#[derive(Debug, Default)]
pub struct Mouse {
    /// Bit n: button number n is down.
    held: u8,
    last_press: Option<(u32, Instant, (f64, f64))>,
    clicks: i64,
}

/// How far (points) the pointer may move between the presses of a double
/// click; Apple's own tolerance is a few points.
pub const CLICK_SLOP_POINTS: f64 = 4.0;

impl Mouse {
    /// The event for a move with the current buttons: a drag of the lowest
    /// held button, else a plain move. The button number to set on the
    /// event comes with it.
    pub fn moved(&self) -> (MouseKind, u32) {
        if self.held & 1 != 0 {
            (MouseKind::LeftDragged, 0)
        } else if self.held & 2 != 0 {
            (MouseKind::RightDragged, 1)
        } else if self.held != 0 {
            (MouseKind::OtherDragged, self.held.trailing_zeros())
        } else {
            (MouseKind::Moved, 0)
        }
    }

    /// Records a button change at `pos` and `now`; returns the event kind,
    /// the button number and the click count (`kCGMouseEventClickState`:
    /// 1, 2 for a double click, 3 for a triple click). A press counts on
    /// from the previous one when it is the same button, within `interval`
    /// (the user's double-click time) and within [`CLICK_SLOP_POINTS`]. A
    /// release carries its press's count, as AppKit expects.
    pub fn button(
        &mut self,
        b: Button,
        down: bool,
        pos: (f64, f64),
        now: Instant,
        interval: Duration,
    ) -> (MouseKind, u32, i64) {
        let n = button_number(b);
        let bit = 1u8 << n;
        if down {
            let repeat = self.last_press.is_some_and(|(pn, t, p)| {
                pn == n
                    && now.saturating_duration_since(t) <= interval
                    && (p.0 - pos.0).abs() <= CLICK_SLOP_POINTS
                    && (p.1 - pos.1).abs() <= CLICK_SLOP_POINTS
            });
            self.clicks = if repeat { self.clicks + 1 } else { 1 };
            self.last_press = Some((n, now, pos));
            self.held |= bit;
        } else {
            self.held &= !bit;
        }
        let kind = match (n, down) {
            (0, true) => MouseKind::LeftDown,
            (0, false) => MouseKind::LeftUp,
            (1, true) => MouseKind::RightDown,
            (1, false) => MouseKind::RightUp,
            (_, true) => MouseKind::OtherDown,
            (_, false) => MouseKind::OtherUp,
        };
        (kind, n, self.clicks.max(1))
    }
}

/// RDP's wheel unit: one notch.
pub const WHEEL_DELTA: i32 = 120;

/// Turns RDP wheel rotation into whole scroll lines for
/// `CGEventCreateScrollWheelEvent2` (line units): one line per notch, with
/// the remainder of high-resolution wheels and touchpads carried over.
#[derive(Debug, Default)]
pub struct Wheel {
    rest: [i32; 2],
}

impl Wheel {
    /// Lines to scroll (wheel1 for vertical, wheel2 for horizontal), 0 when
    /// the rotation is still below one notch. Quartz's signs: wheel1
    /// positive scrolls up (as RDP's positive, away from the user); wheel2
    /// positive scrolls left (RDP's positive is right, so it is negated).
    pub fn lines(&mut self, delta: i16, horizontal: bool) -> i32 {
        let i = usize::from(horizontal);
        self.rest[i] += i32::from(delta);
        let lines = self.rest[i] / WHEEL_DELTA;
        self.rest[i] -= lines * WHEEL_DELTA;
        if horizontal { -lines } else { lines }
    }
}

/// Pairs the UTF-16 code units of RDP Unicode key events. A character
/// outside the basic plane arrives as two events, a high surrogate and a low
/// one, but the system takes the whole character in one key event.
#[derive(Debug, Default)]
pub struct Utf16Pairs {
    high: Option<u16>,
}

impl Utf16Pairs {
    /// Feeds the next code unit of a key press; returns the units to type
    /// now: one, a pair, or none (a high surrogate waits for its partner).
    /// A surrogate without its partner is no character and is dropped.
    pub fn push(&mut self, unit: u16) -> Vec<u16> {
        match unit {
            0xD800..=0xDBFF => {
                // A second high surrogate replaces a lone one.
                self.high = Some(unit);
                Vec::new()
            }
            0xDC00..=0xDFFF => match self.high.take() {
                Some(high) => vec![high, unit],
                None => Vec::new(),
            },
            _ => {
                self.high = None;
                vec![unit]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_digits_and_us_punctuation() {
        assert_eq!(keycode(0x1E, false), Some(kvk::A));
        assert_eq!(keycode(0x10, false), Some(kvk::Q));
        assert_eq!(keycode(0x2C, false), Some(kvk::Z));
        assert_eq!(keycode(0x02, false), Some(kvk::N1));
        assert_eq!(keycode(0x0B, false), Some(kvk::N0));
        assert_eq!(keycode(0x06, false), Some(kvk::N5));
        assert_eq!(keycode(0x07, false), Some(kvk::N6));
        assert_eq!(keycode(0x1C, false), Some(kvk::RETURN));
        assert_eq!(keycode(0x0E, false), Some(kvk::DELETE));
        assert_eq!(keycode(0x56, false), Some(kvk::ISO_SECTION));
    }

    #[test]
    fn extended_keys_differ_from_their_plain_twins() {
        assert_eq!(keycode(0x1C, true), Some(kvk::KEYPAD_ENTER));
        assert_eq!(keycode(0x1D, false), Some(kvk::CONTROL));
        assert_eq!(keycode(0x1D, true), Some(kvk::RIGHT_CONTROL));
        assert_eq!(keycode(0x38, false), Some(kvk::OPTION));
        assert_eq!(keycode(0x38, true), Some(kvk::RIGHT_OPTION));
        assert_eq!(keycode(0x48, false), Some(kvk::KEYPAD_8));
        assert_eq!(keycode(0x48, true), Some(kvk::UP_ARROW));
        assert_eq!(keycode(0x53, false), Some(kvk::KEYPAD_DECIMAL));
        assert_eq!(keycode(0x53, true), Some(kvk::FORWARD_DELETE));
        assert_eq!(keycode(0x5B, true), Some(kvk::COMMAND));
        assert_eq!(keycode(0x5C, true), Some(kvk::RIGHT_COMMAND));
        assert_eq!(keycode(0x52, true), Some(kvk::HELP));
    }

    #[test]
    fn pc_only_keys_follow_apples_pc_keyboard_mapping() {
        assert_eq!(keycode(0x37, true), Some(kvk::F13), "Print Screen");
        assert_eq!(keycode(0x46, false), Some(kvk::F14), "Scroll Lock");
        assert_eq!(keycode(0xE11D, false), Some(kvk::F15), "Pause");
        assert_eq!(keycode(0x45, false), Some(kvk::KEYPAD_CLEAR), "Num Lock");
        assert_eq!(keycode(0xE145, false), None, "unknown E1 key");
        assert_eq!(keycode(0x5F, true), None, "Sleep has no key code");
    }

    #[test]
    fn japanese_keys_land_on_the_jis_keys() {
        assert_eq!(keycode(0x7B, false), Some(kvk::JIS_EISU), "Muhenkan");
        assert_eq!(keycode(0x79, false), Some(kvk::JIS_KANA), "Henkan");
        assert_eq!(keycode(0x70, false), Some(kvk::JIS_KANA), "Kana");
        assert_eq!(keycode(0x73, false), Some(kvk::JIS_UNDERSCORE), "Ro");
        assert_eq!(keycode(0x7D, false), Some(kvk::JIS_YEN), "Yen");
        assert_eq!(keycode(0x29, false), Some(kvk::GRAVE), "Hankaku/Zenkaku");
    }

    #[test]
    fn function_keys_are_in_order() {
        let f = [
            kvk::F1,
            kvk::F2,
            kvk::F3,
            kvk::F4,
            kvk::F5,
            kvk::F6,
            kvk::F7,
            kvk::F8,
            kvk::F9,
            kvk::F10,
        ];
        for (i, k) in f.iter().enumerate() {
            assert_eq!(keycode(0x3B + i as u16, false), Some(*k), "F{}", i + 1);
        }
        assert_eq!(keycode(0x57, false), Some(kvk::F11));
        assert_eq!(keycode(0x58, false), Some(kvk::F12));
        assert_eq!(keycode(0x6B, false), Some(kvk::F20));
    }

    #[test]
    fn no_two_plain_scancodes_share_a_letter_or_digit() {
        // A typo in the table would type the wrong letter; every main-block
        // key code appears at most once among the non-extended scancodes
        // (the deliberate duplicates are the language and F13+ aliases).
        let mut seen = std::collections::HashMap::new();
        for sc in 0x01..=0x58u16 {
            if let Some(k) = keycode(sc, false)
                && let Some(prev) = seen.insert(k, sc)
            {
                panic!("scancodes {prev:#x} and {sc:#x} both map to {k:#x}");
            }
        }
    }

    #[test]
    fn modifier_flags_track_both_sides() {
        let mut m = Modifiers::default();
        assert_eq!(m.flags(), flags::NON_COALESCED);
        assert!(m.key(kvk::SHIFT, true));
        assert!(m.key(kvk::RIGHT_SHIFT, true));
        assert!(!m.key(kvk::RIGHT_SHIFT, true), "repeat changes nothing");
        assert!(!m.key(kvk::A, true), "not a modifier");
        m.key(kvk::SHIFT, false);
        // Right Shift still down: Shift stays set.
        assert_ne!(m.flags() & flags::SHIFT, 0);
        assert_eq!(m.flags() & flags::DEVICE_LSHIFT, 0);
        assert_ne!(m.flags() & flags::DEVICE_RSHIFT, 0);
        m.key(kvk::RIGHT_SHIFT, false);
        m.key(kvk::COMMAND, true);
        m.set_caps_lock(true);
        let f = m.flags();
        assert_eq!(f & flags::SHIFT, 0);
        assert_ne!(f & flags::COMMAND, 0);
        assert_ne!(f & flags::DEVICE_LCMD, 0);
        assert_ne!(f & flags::ALPHA_SHIFT, 0);
    }

    #[test]
    fn keypad_arrows_and_function_keys_carry_their_flags() {
        let m = Modifiers::default();
        let has = |k, bit| m.key_flags(k) & bit != 0;
        assert!(has(kvk::KEYPAD_5, flags::NUMERIC_PAD));
        assert!(!has(kvk::KEYPAD_5, flags::SECONDARY_FN));
        assert!(has(kvk::UP_ARROW, flags::NUMERIC_PAD));
        assert!(has(kvk::UP_ARROW, flags::SECONDARY_FN));
        assert!(has(kvk::F5, flags::SECONDARY_FN));
        assert!(has(kvk::FORWARD_DELETE, flags::SECONDARY_FN));
        assert!(!has(kvk::JIS_KANA, flags::SECONDARY_FN));
        assert!(!has(kvk::MUTE, flags::SECONDARY_FN));
        assert!(!has(kvk::A, flags::NUMERIC_PAD | flags::SECONDARY_FN));
        assert!(is_modifier(kvk::CAPS_LOCK) && is_modifier(kvk::RIGHT_OPTION));
        assert!(!is_modifier(kvk::SPACE));
    }

    #[test]
    fn retina_pixels_map_to_points() {
        // A 1512 x 982 point display at 2x, as the second display at x 1512.
        let d = DisplayMap {
            origin: (1512.0, 0.0),
            points: (1512.0, 982.0),
            pixels: (3024, 1964),
        };
        assert_eq!(d.to_points(0, 0), (1512.25, 0.25));
        assert_eq!(d.to_points(3023, 1963), (3023.75, 981.75));
        // Out of range positions stay on the display.
        assert_eq!(d.to_points(u16::MAX, u16::MAX), (3023.75, 981.75));
    }

    #[test]
    fn a_shared_map_shows_the_capturers_update_to_the_sink() {
        let before = DisplayMap {
            origin: (0.0, 0.0),
            points: (1512.0, 982.0),
            pixels: (3024, 1964),
        };
        let capturer_side = SharedMap::new(before);
        let sink_side = capturer_side.clone();
        assert_eq!(sink_side.get().to_points(10, 10), before.to_points(10, 10));
        // The display moved right and shrank to 1024 x 768 points; the
        // capture keeps its 3024 x 1964 pixels.
        let after = DisplayMap {
            origin: (1512.0, 0.0),
            points: (1024.0, 768.0),
            pixels: (3024, 1964),
        };
        capturer_side.set(after);
        assert_eq!(sink_side.get(), after);
        assert_eq!(sink_side.get().to_points(0, 0), after.to_points(0, 0));
        assert_ne!(after.to_points(0, 0), before.to_points(0, 0));
    }

    #[test]
    fn capture_size_is_even_and_in_range() {
        assert_eq!(capture_size((1512.0, 982.0), 2.0), (3024, 1964));
        assert_eq!(capture_size((1440.5, 900.0), 1.0), (1440, 900));
        assert_eq!(capture_size((99_999.0, 10.0), 2.0), (65534, 20));
    }

    #[test]
    fn damage_rounds_out_and_clips() {
        let size = (100, 50);
        assert_eq!(
            damage(&[(10.5, 5.2, 4.0, 4.0)], 1.0, size),
            vec![Rect::new(10, 5, 5, 5)]
        );
        // Point units at 2x.
        assert_eq!(
            damage(&[(1.0, 1.0, 2.0, 2.0)], 2.0, size),
            vec![Rect::new(2, 2, 4, 4)]
        );
        // Clipped to the picture; wholly outside, empty and NaN dropped.
        assert_eq!(
            damage(
                &[
                    (90.0, 40.0, 50.0, 50.0),
                    (200.0, 0.0, 5.0, 5.0),
                    (1.0, 1.0, 0.0, 3.0),
                    (f64::NAN, 0.0, 1.0, 1.0),
                    (-5.0, -5.0, 10.0, 10.0),
                ],
                1.0,
                size
            ),
            vec![Rect::new(90, 40, 10, 10), Rect::new(0, 0, 5, 5)]
        );
    }

    #[test]
    fn moves_drag_the_held_button() {
        let mut m = Mouse::default();
        let t = Instant::now();
        let iv = Duration::from_millis(500);
        assert_eq!(m.moved(), (MouseKind::Moved, 0));
        m.button(Button::Middle, true, (0.0, 0.0), t, iv);
        assert_eq!(m.moved(), (MouseKind::OtherDragged, 2));
        m.button(Button::Right, true, (0.0, 0.0), t, iv);
        assert_eq!(m.moved(), (MouseKind::RightDragged, 1));
        m.button(Button::Left, true, (0.0, 0.0), t, iv);
        assert_eq!(m.moved(), (MouseKind::LeftDragged, 0));
        m.button(Button::Left, false, (0.0, 0.0), t, iv);
        assert_eq!(m.moved(), (MouseKind::RightDragged, 1));
        m.button(Button::Right, false, (0.0, 0.0), t, iv);
        assert_eq!(m.moved(), (MouseKind::OtherDragged, 2));
        m.button(Button::Middle, false, (0.0, 0.0), t, iv);
        assert_eq!(m.moved(), (MouseKind::Moved, 0));
    }

    #[test]
    fn click_counts_need_same_button_place_and_time() {
        let mut m = Mouse::default();
        let t = Instant::now();
        let iv = Duration::from_millis(500);
        let ms = Duration::from_millis;
        let p = (100.0, 100.0);
        assert_eq!(
            m.button(Button::Left, true, p, t, iv),
            (MouseKind::LeftDown, 0, 1)
        );
        assert_eq!(m.button(Button::Left, false, p, t, iv).2, 1);
        assert_eq!(m.button(Button::Left, true, p, t + ms(200), iv).2, 2);
        assert_eq!(
            m.button(Button::Left, false, p, t + ms(250), iv).2,
            2,
            "release keeps the count"
        );
        assert_eq!(
            m.button(Button::Left, true, (102.0, 99.0), t + ms(400), iv)
                .2,
            3
        );
        m.button(Button::Left, false, p, t + ms(450), iv);
        // Too late, too far, another button: a new single click each.
        assert_eq!(m.button(Button::Left, true, p, t + ms(1000), iv).2, 1);
        m.button(Button::Left, false, p, t + ms(1000), iv);
        assert_eq!(
            m.button(Button::Left, true, (110.0, 100.0), t + ms(1100), iv)
                .2,
            1
        );
        m.button(Button::Left, false, p, t + ms(1100), iv);
        assert_eq!(
            m.button(Button::Right, true, (110.0, 100.0), t + ms(1200), iv),
            (MouseKind::RightDown, 1, 1)
        );
        assert_eq!(
            m.button(Button::X2, true, p, t, iv),
            (MouseKind::OtherDown, 4, 1)
        );
    }

    #[test]
    fn wheel_notches_become_lines_with_signs() {
        let mut w = Wheel::default();
        assert_eq!(w.lines(120, false), 1, "away from the user scrolls up");
        assert_eq!(w.lines(-240, false), -2);
        assert_eq!(w.lines(120, true), -1, "right is negative wheel2");
        // High-resolution steps add up to a line, per axis.
        assert_eq!(w.lines(40, false), 0);
        assert_eq!(w.lines(40, true), 0);
        assert_eq!(w.lines(40, false), 0);
        assert_eq!(w.lines(40, false), 1);
        assert_eq!(w.lines(-40, false), 0, "the remainder runs both ways");
    }

    #[test]
    fn surrogates_pair_up_and_lone_ones_are_dropped() {
        let mut u = Utf16Pairs::default();
        assert_eq!(u.push(u16::from(b'a')), vec![0x61]);
        // U+1F600 is D83D DE00.
        assert!(u.push(0xD83D).is_empty(), "waits for the low surrogate");
        assert_eq!(u.push(0xDE00), vec![0xD83D, 0xDE00]);
        assert_eq!(u.push(0x61), vec![0x61], "the pair is used up");
        assert!(u.push(0xDE00).is_empty(), "a lone low surrogate");
        // A high surrogate followed by an ordinary unit: the lone one is
        // dropped, the ordinary one typed, and no stale half remains.
        assert!(u.push(0xD83D).is_empty());
        assert_eq!(u.push(0x62), vec![0x62]);
        assert!(u.push(0xDE00).is_empty());
        // Two highs in a row: the later one pairs.
        assert!(u.push(0xD83D).is_empty());
        assert!(u.push(0xD83E).is_empty());
        assert_eq!(u.push(0xDD16), vec![0xD83E, 0xDD16]);
    }

    #[test]
    fn the_caps_lock_flag_follows_the_state_it_is_given() {
        let mut m = Modifiers::default();
        assert_eq!(m.flags(), flags::NON_COALESCED);
        m.set_caps_lock(true);
        assert!(m.caps_lock());
        assert_eq!(m.flags(), flags::ALPHA_SHIFT | flags::NON_COALESCED);
        m.key(kvk::SHIFT, true);
        assert_ne!(m.flags() & flags::ALPHA_SHIFT, 0);
        m.set_caps_lock(false);
        assert_eq!(m.flags() & flags::ALPHA_SHIFT, 0, "the Mac's state wins");
    }
}
