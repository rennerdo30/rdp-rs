//! Accessibility-gated native shortcut capture. The sink only queues input;
//! ordinary keys remain with winit and no event is synthesized locally.
use std::sync::{Mutex, OnceLock};
type Sink = Box<dyn Fn(u8, bool, bool) + Send>;
static SINK: OnceLock<Mutex<Sink>> = OnceLock::new();
unsafe extern "C" {
    fn rm_keys_install(sink: extern "C" fn(u32, i32));
    fn rm_keys_enable(on: i32);
    fn rm_keys_active() -> i32;
}
extern "C" fn key(code: u32, down: i32) {
    use winit::platform::scancode::PhysicalKeyExtScancode;
    let winit::keyboard::PhysicalKey::Code(key) = winit::keyboard::PhysicalKey::from_scancode(code)
    else {
        return;
    };
    let Some((scan, extended)) = super::keys::scancode(key) else {
        return;
    };
    let _ = std::panic::catch_unwind(|| {
        if let Some(sink) = SINK.get().and_then(|s| s.lock().ok()) {
            sink(scan, extended, down != 0);
        }
    });
}
pub fn install(sink: impl Fn(u8, bool, bool) + Send + 'static) -> bool {
    if SINK.set(Mutex::new(Box::new(sink))).is_err() {
        return false;
    }
    unsafe { rm_keys_install(key) };
    true
}
pub fn set_active(on: bool) {
    unsafe { rm_keys_enable(on.into()) }
}
pub fn is_active() -> bool {
    unsafe { rm_keys_active() != 0 }
}
pub fn reinstall() {
    if is_active() {
        set_active(true);
    }
}
