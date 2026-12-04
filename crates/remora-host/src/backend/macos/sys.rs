//! The few system calls the objc2 crates are not used for: whether the
//! process may post input (Accessibility, `AXIsProcessTrusted`) and the Caps
//! Lock state (IOKit's IOHIDSystem). Kept as minimal extern blocks: the
//! IOKit binding crate is huge for three functions.

use std::ffi::{c_char, c_int, c_void};
use std::io;

type MachPort = u32;
type KernReturn = i32;

const KERN_SUCCESS: KernReturn = 0;
/// `kIOMainPortDefault`: IOKit documents MACH_PORT_NULL (0) as the default\n/// main port, so the value is passed directly instead of linking the extern\n/// static (which only macOS 12 and later export).
const IO_MAIN_PORT_DEFAULT: MachPort = 0;
/// `kIOHIDParamConnectType`: a connection for reading and setting HID
/// parameters (`IOHIDLib.h`).
const IOHID_PARAM_CONNECT_TYPE: u32 = 1;
/// `kIOHIDCapsLockState`: the selector of the Caps Lock lock state.
const IOHID_CAPS_LOCK_STATE: c_int = 1;
/// `kIOHIDSystemClass`.
const IOHID_SYSTEM_CLASS: &[u8] = b"IOHIDSystem\0";

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    /// Boolean: true when the process may control the computer through the
    /// Accessibility API (and so post events).
    fn AXIsProcessTrusted() -> u8;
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
