//! The few system calls the objc2 crates are not used for: whether the
//! process may post input (Accessibility, `AXIsProcessTrusted`), the Caps
//! Lock state (IOKit's IOHIDSystem) and IOKit's power assertions (wake the
//! display, keep it awake). Kept as minimal extern blocks: the IOKit binding
//! crate is huge for a handful of functions.

use std::ffi::{c_char, c_int, c_void};
use std::io;

use objc2_core_foundation::CFString;
use objc2_core_graphics::CGMainDisplayID;

type MachPort = u32;
type KernReturn = i32;
type IoReturn = i32;
/// `IOPMAssertionID`.
type AssertionId = u32;

const KERN_SUCCESS: KernReturn = 0;
/// `kIOMainPortDefault`: IOKit documents MACH_PORT_NULL (0) as the default
/// main port, so the value is passed directly instead of linking the extern
/// static (which only macOS 12 and later export).
const IO_MAIN_PORT_DEFAULT: MachPort = 0;
/// `kIOHIDParamConnectType`: a connection for reading and setting HID
/// parameters (`IOHIDLib.h`).
const IOHID_PARAM_CONNECT_TYPE: u32 = 1;
/// `kIOHIDCapsLockState`: the selector of the Caps Lock lock state.
const IOHID_CAPS_LOCK_STATE: c_int = 1;
/// `kIOHIDSystemClass`.
const IOHID_SYSTEM_CLASS: &[u8] = b"IOHIDSystem\0";
/// `kIOPMNullAssertionID`: no assertion yet.
const NULL_ASSERTION_ID: AssertionId = 0;
/// `kIOPMAssertionLevelOn`.
const ASSERTION_LEVEL_ON: u32 = 255;
/// `kIOPMUserActiveLocal`: the user is active at this machine, which wakes
/// a sleeping display (`IOPMLib.h`).
const USER_ACTIVE_LOCAL: u32 = 0;
/// `kIOPMAssertionTypePreventUserIdleDisplaySleep` (`IOPMLib.h`): the
/// display does not go to sleep from idleness while it is held.
const PREVENT_USER_IDLE_DISPLAY_SLEEP: &str = "PreventUserIdleDisplaySleep";

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    /// Boolean: true when the process may control the computer through the
    /// Accessibility API (and so post events).
    fn AXIsProcessTrusted() -> u8;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    /// Boolean: true when the display is asleep (the objc2 binding does not
    /// have it).
    fn CGDisplayIsAsleep(display: u32) -> u32;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> *mut c_void;
    /// Consumes `matching`.
    fn IOServiceGetMatchingService(main_port: MachPort, matching: *mut c_void) -> MachPort;
    fn IOServiceOpen(
        service: MachPort,
        owning_task: MachPort,
        kind: u32,
        connect: *mut MachPort,
    ) -> KernReturn;
    fn IOServiceClose(connect: MachPort) -> KernReturn;
    fn IOObjectRelease(object: MachPort) -> KernReturn;
    fn IOHIDGetModifierLockState(handle: MachPort, selector: c_int, state: *mut u8) -> KernReturn;
    fn IOHIDSetModifierLockState(handle: MachPort, selector: c_int, state: u8) -> KernReturn;
    /// `name` and `kind` are CFStrings. `id` is in and out: 0 for a new
    /// assertion, a held one's ID to refresh it.
    fn IOPMAssertionDeclareUserActivity(
        name: *const c_void,
        kind: u32,
        id: *mut AssertionId,
    ) -> IoReturn;
    /// `kind` and `name` are CFStrings.
    fn IOPMAssertionCreateWithName(
        kind: *const c_void,
        level: u32,
        name: *const c_void,
        id: *mut AssertionId,
    ) -> IoReturn;
    fn IOPMAssertionRelease(id: AssertionId) -> IoReturn;
}

unsafe extern "C" {
    /// libSystem's task port of this process (`mach_task_self()`).
    static mach_task_self_: MachPort;
}

/// True when the process is trusted for Accessibility: the input it posts is
/// delivered. The answer can change while the process runs (the user grants
/// it in System Settings).
pub fn process_trusted() -> bool {
    // SAFETY: no arguments, no preconditions.
    unsafe { AXIsProcessTrusted() != 0 }
}

/// True while the main display is asleep (`CGDisplayIsAsleep`; true while
/// the machine is locked with the display off, or its lid is closed).
pub fn main_display_asleep() -> bool {
    // SAFETY: any display ID is accepted; an unknown one is not asleep.
    unsafe { CGDisplayIsAsleep(CGMainDisplayID()) != 0 }
}

/// Tells the power manager that the user is active at this machine, which
/// wakes a sleeping display and restarts its idle timer. Holds the
/// assertion (IOKit lets it lapse by itself) until it is dropped.
#[derive(Debug, Default)]
pub struct UserActivity {
    id: AssertionId,
}

impl UserActivity {
    /// Declares activity now (again, if it was declared before). This is a
    /// power-management call only: it posts no keyboard or mouse event.
    pub fn declare(&mut self, reason: &str) -> io::Result<()> {
        let name = CFString::from_str(reason);
        // SAFETY: `name` is a live CFString; `id` is a live local that
        // holds 0 or an ID this struct got from this call.
        let r = unsafe {
            IOPMAssertionDeclareUserActivity(
                (&*name as *const CFString).cast(),
                USER_ACTIVE_LOCAL,
                &mut self.id,
            )
        };
        kern("IOPMAssertionDeclareUserActivity", r)
    }
}

impl Drop for UserActivity {
    fn drop(&mut self) {
        if self.id != NULL_ASSERTION_ID {
            // SAFETY: the ID is one this struct holds and releases only here.
            unsafe {
                IOPMAssertionRelease(self.id);
            }
        }
    }
}

/// Keeps the display from going to sleep from idleness while it is alive:
/// a `PreventUserIdleDisplaySleep` assertion, released on drop.
#[derive(Debug)]
pub struct DisplayStaysAwake {
    id: AssertionId,
}

impl DisplayStaysAwake {
    /// Takes the assertion; `reason` is what `pmset -g assertions` shows.
    pub fn hold(reason: &str) -> io::Result<DisplayStaysAwake> {
        let kind = CFString::from_str(PREVENT_USER_IDLE_DISPLAY_SLEEP);
        let name = CFString::from_str(reason);
        let mut id = NULL_ASSERTION_ID;
        // SAFETY: both CFStrings are live; `id` is a live local.
        let r = unsafe {
            IOPMAssertionCreateWithName(
                (&*kind as *const CFString).cast(),
                ASSERTION_LEVEL_ON,
                (&*name as *const CFString).cast(),
                &mut id,
            )
        };
        kern("IOPMAssertionCreateWithName", r)?;
        Ok(DisplayStaysAwake { id })
    }
}

impl Drop for DisplayStaysAwake {
    fn drop(&mut self) {
        // SAFETY: `id` is the assertion created in `hold`, released only here.
        unsafe {
            IOPMAssertionRelease(self.id);
        }
    }
}

fn kern(what: &str, r: KernReturn) -> io::Result<()> {
    if r == KERN_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what} failed (kern_return_t {r:#x})"
        )))
    }
}

/// A connection to the HID system for the Caps Lock state.
pub struct CapsLock {
    connect: MachPort,
}

impl CapsLock {
    pub fn open() -> io::Result<CapsLock> {
        // SAFETY: the class name is a NUL-terminated string; the matching
        // dictionary is consumed by IOServiceGetMatchingService; the
        // service reference is released after the connection is open;
        // every out-pointer is a live local.
        unsafe {
            let matching = IOServiceMatching(IOHID_SYSTEM_CLASS.as_ptr().cast());
            if matching.is_null() {
                return Err(io::Error::other("IOServiceMatching(IOHIDSystem) failed"));
            }
            let service = IOServiceGetMatchingService(IO_MAIN_PORT_DEFAULT, matching);
            if service == 0 {
                return Err(io::Error::other("the IOHIDSystem service was not found"));
            }
            let mut connect: MachPort = 0;
            let r = IOServiceOpen(
                service,
                mach_task_self_,
                IOHID_PARAM_CONNECT_TYPE,
                &mut connect,
            );
            IOObjectRelease(service);
            kern("IOServiceOpen(IOHIDSystem)", r)?;
            Ok(CapsLock { connect })
        }
    }

    /// The keyboard's Caps Lock state.
    pub fn get(&self) -> io::Result<bool> {
        let mut on = 0u8;
        // SAFETY: `connect` is an open connection; `on` is a live local.
        let r = unsafe { IOHIDGetModifierLockState(self.connect, IOHID_CAPS_LOCK_STATE, &mut on) };
        kern("IOHIDGetModifierLockState", r)?;
        Ok(on != 0)
    }

    pub fn set(&self, on: bool) -> io::Result<()> {
        // SAFETY: `connect` is an open connection.
        let r =
            unsafe { IOHIDSetModifierLockState(self.connect, IOHID_CAPS_LOCK_STATE, u8::from(on)) };
        kern("IOHIDSetModifierLockState", r)
    }
}

impl Drop for CapsLock {
    fn drop(&mut self) {
        // SAFETY: `connect` is open and closed only here.
        unsafe {
            IOServiceClose(self.connect);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `pmset -g assertions` lists.
    fn assertions() -> String {
        let out = std::process::Command::new("pmset")
            .args(["-g", "assertions"])
            .output()
            .expect("pmset runs");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn the_session_assertion_is_held_while_it_lives_and_gone_after() {
        let reason = format!("Remora Host test {}", std::process::id());
        let held = DisplayStaysAwake::hold(&reason).expect("the assertion is created");
        let listed = assertions();
        assert!(
            listed
                .lines()
                .any(|l| l.contains("PreventUserIdleDisplaySleep") && l.contains(&reason)),
            "the held assertion is not listed:\n{listed}"
        );
        drop(held);
        let listed = assertions();
        assert!(
            !listed.contains(&reason),
            "the assertion is still listed after the drop:\n{listed}"
        );
    }
}
