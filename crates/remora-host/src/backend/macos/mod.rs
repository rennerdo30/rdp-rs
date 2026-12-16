//! The macOS backend: ScreenCaptureKit for the picture and Quartz events
//! (CGEvent) for keyboard and mouse (RDP-92).
//!
//! Limits of this first version: the main display only; the host runs in
//! the logged-in user's session, so input never reaches the login window or
//! the lock screen (the picture of a locked screen does arrive, see below);
//! nothing here runs as a LaunchAgent or daemon yet.
//!
//! Permissions (TCC): Screen Recording for the capture and Accessibility for
//! the input, granted to the program that starts the host (the terminal, or
//! the host binary itself). Without Screen Recording the host refuses to
//! start. The host requests permission to post input at startup. Until it is
//! granted, clients can watch and their input is dropped.
//!
//! A capture stream that ScreenCaptureKit stops with an error (display
//! sleep, display reconfiguration, a permission change) is restarted at most
//! once per second and reported as an error only after 30 s without success;
//! the input mapping follows the display's new geometry. The limit counts
//! only while a client's session is active, and every session starts a new
//! window: a host that waits for its first client behind a sleeping display
//! never gives up. The picture keeps
//! its starting size (RDP has no resize here yet): after a display mode
//! change a client reconnects to get the new size.
//!
//! A Mac nobody sits at has a sleeping display and often a locked screen, and
//! ScreenCaptureKit lists no display then. The host wakes the display (IOKit
//! `IOPMAssertionDeclareUserActivity`: a power-management call, no keyboard or
//! mouse event) at start and before every attempt to start the capture that
//! finds it asleep, takes the picture size from Quartz (which knows the display
//! while it sleeps) and, if the capture cannot start yet, starts anyway and
//! tries again while a client is connected. While a client's session is
//! active it holds a `PreventUserIdleDisplaySleep` assertion ("Remora Host
//! session"), released when the session ends however it ends. A MacBook
//! with its lid closed and no external display may have no display at all to
//! capture (not tested); the host then refuses to start and says so.
//!
//! [`map`] holds the pure mapping logic (key codes, flags, coordinates,
//! damage, clicks, wheel), [`picture`] the damage bookkeeping and [`outage`]
//! the restart timing; all are tested on every platform.

pub mod clipboard;
pub mod map;
pub mod outage;
pub mod picture;

#[cfg(target_os = "macos")]
mod capture;
#[cfg(target_os = "macos")]
mod input;
#[cfg(target_os = "macos")]
mod sys;

#[cfg(target_os = "macos")]
pub use capture::ScreenCaptureKitCapturer;
#[cfg(target_os = "macos")]
pub use clipboard::MacosClipboard;
#[cfg(target_os = "macos")]
pub use input::QuartzInputSink;

#[cfg(target_os = "macos")]
use std::io;

#[cfg(target_os = "macos")]
use super::Backend;
#[cfg(target_os = "macos")]
use crate::info;

/// The capturer of the main display and an input sink mapped to it.
///
/// Screen Recording must be granted: without it the host refuses to start
/// (the first refusal also makes macOS show its permission prompt).
/// The host requests Accessibility at startup. The sink delivers input once
/// permission is granted.
#[cfg(target_os = "macos")]
pub fn backend() -> io::Result<Backend> {
    use objc2_core_graphics::{
        CGPreflightScreenCaptureAccess, CGRequestPostEventAccess, CGRequestScreenCaptureAccess,
    };

    if !CGPreflightScreenCaptureAccess() {
        // Shows the system's prompt (once per program); the answer only
        // counts for the next start.
        CGRequestScreenCaptureAccess();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Screen Recording is not granted: allow the program that runs remora-host (the terminal, or the remora-host binary) in System Settings > Privacy & Security > Screen & System Audio Recording, then start remora-host again",
        ));
    }
    let trusted = CGRequestPostEventAccess();
    if !trusted {
        info!(
            "Requested macOS permission to post keyboard and mouse events. Until it is granted, clients can watch and their input is dropped."
        );
    }
    let capturer = ScreenCaptureKitCapturer::new()?;
    let sink = QuartzInputSink::new(capturer.display_map(), trusted)?;
    Ok((Box::new(capturer), Box::new(sink)))
}
