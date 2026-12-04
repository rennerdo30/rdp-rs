//! The macOS backend: ScreenCaptureKit for the picture and Quartz events
//! (CGEvent) for keyboard and mouse (RDP-92).
//!
//! Limits of this first version: the main display only; the host runs in
//! the logged-in user's session, so the login window and the lock screen
//! are not shared; nothing here runs as a LaunchAgent or daemon yet.
//!
//! Permissions (TCC): Screen Recording for the capture and Accessibility for
//! the input, granted to the program that starts the host (the terminal, or
//! the host binary itself). Without Screen Recording the host refuses to
//! start; without Accessibility clients can watch but their input is
//! dropped, and the host says so at start.
//!
//! [`map`] holds the pure mapping logic (key codes, flags, coordinates,
//! damage, clicks, wheel) and is tested on every platform.

pub mod map;
