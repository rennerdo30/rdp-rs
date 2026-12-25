//! App settings (`%APPDATA%\rdp-rs\settings.json`): not secret, plain JSON.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// Lock the vault after this many idle minutes; 0: never.
    pub auto_lock_minutes: u32,
    /// Installed copies look for a newer release once a day.
    pub check_updates: bool,
    /// Protocol tracing into the log file (see [`log_path`]).
    pub diagnostic_log: bool,
    /// Update channel: "auto" (follows the installed version), "stable", "beta".
    pub update_channel: String,
    /// Colour theme: dark (default), light, or the Windows app theme.
    pub theme: crate::theme::ThemeChoice,
    /// The connections sidebar is folded to its icon rail.
    pub sidebar_collapsed: bool,
    /// Widths the user dragged the sidebar and the session side panel to,
    /// in logical px (the UI clamps them to its limits).
    pub sidebar_width: u32,
    pub panel_width: u32,
    /// The session panel docks beside the picture; otherwise (the default)
    /// a strip of its pages stays at the picture's edge and the panel
    /// floats over the picture.
    pub panel_pinned: bool,
    /// The statistics overlay over the session picture.
    pub stats_overlay: bool,
    /// Servers without the helper whose notice was switched off (RDP-60).
    pub helper_hint_off: Vec<String>,
    /// Servers whose outdated helper Remora does not ask to update (RDP-66).
    pub helper_update_off: Vec<String>,
    /// Verify RDP server certificates against the Windows root trust store before TOFU.
    pub verify_os_ca: bool,
    /// Custom folder for MP4 session recordings; None uses the default Videos\Remora folder.
    pub recording_dir: Option<String>,
    /// Frame rate (FPS) for MP4 session recordings.
    pub recording_fps: u32,
    /// Include remote session audio (AAC) in MP4 recordings.
    pub recording_audio: bool,
}

/// Update channel choices offered in Settings: (setting, label).
pub const CHANNELS: [(&str, &str); 3] = [
    ("auto", "Automatic"),
    ("stable", "Stable"),
    ("beta", "Beta"),
];

/// Frame rate choices offered in Settings for session recordings (FPS).
pub const RECORDING_FPS: [u32; 4] = [10, 15, 24, 30];

/// Default folder for session recordings (`%USERPROFILE%\Videos\Remora`, or
/// `$HOME/Videos/Remora`, falling back to the temp directory).
pub fn default_recording_dir() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| {
            std::path::PathBuf::from(p).join(if cfg!(target_os = "macos") {
                "Movies"
            } else {
                "Videos"
            })
        })
        .unwrap_or_else(std::env::temp_dir)
        .join("Remora")
}

/// The diagnostic log: `%LOCALAPPDATA%\rdp-rs\logs\remora.log`, rewritten
/// at each start.
pub fn log_path() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| {
            std::path::PathBuf::from(p)
                .join("rdp-rs")
                .join("logs")
                .join("remora.log")
        })
}

/// The RDS client license store (MS-RDPELE): `%LOCALAPPDATA%\rdp-rs\licenses`.
pub fn license_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| std::path::PathBuf::from(p).join("rdp-rs").join("licenses"))
}

/// The persistent bitmap cache of one server (MS-RDPEGDI 3.2.1.4):
/// `%LOCALAPPDATA%\rdp-rs\bitmap-cache\<host hash>`, the hash being the
/// first 8 bytes of SHA-256 over the lower-case `host:port`.
pub fn bitmap_cache_dir(host: &str, port: u16) -> Option<std::path::PathBuf> {
    let key = format!("{}:{port}", host.to_lowercase());
    let hash: String = rdp::crypto::sha256(key.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| {
            std::path::PathBuf::from(p)
                .join("rdp-rs")
                .join("bitmap-cache")
                .join(hash)
        })
}

/// Turns protocol tracing and the log file on or off.
pub fn apply_logging(on: bool) {
    rdp::set_verbose(on);
    let _ = rdp::log::set_log_file(if on { log_path() } else { None }.as_deref());
    if on {
        rdp::trace!("Remora {} diagnostic log", env!("CARGO_PKG_VERSION"));
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        AppSettings {
            auto_lock_minutes: 15,
            check_updates: true,
            diagnostic_log: false,
            update_channel: "auto".into(),
            theme: crate::theme::ThemeChoice::Dark,
            sidebar_collapsed: false,
            sidebar_width: crate::ui::SIDEBAR_W as u32,
            panel_width: crate::ui::DRAWER_W as u32,
            panel_pinned: false,
            stats_overlay: false,
            helper_hint_off: Vec::new(),
            helper_update_off: Vec::new(),
            verify_os_ca: false,
            recording_dir: None,
            recording_fps: crate::recorder::DEFAULT_FPS,
            recording_audio: true,
        }
    }
}

/// Auto-lock choices offered in Settings, in minutes (0: never).
pub const AUTO_LOCK: [u32; 4] = [0, 5, 15, 60];

impl AppSettings {
    fn path() -> Option<std::path::PathBuf> {
        crate::store::data_dir().map(|d| d.join("settings.json"))
    }

    pub fn load() -> AppSettings {
        Self::path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let p = Self::path().ok_or("no settings folder")?;
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&p, json).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_the_defaults() {
        let s: AppSettings = serde_json::from_str(r#"{"check_updates":false}"#).unwrap();
        assert_eq!(s.auto_lock_minutes, 15);
        assert!(!s.check_updates);
        assert_eq!(s.theme, crate::theme::ThemeChoice::Dark);
        let s: AppSettings = serde_json::from_str(r#"{"theme":"light"}"#).unwrap();
        assert_eq!(s.theme, crate::theme::ThemeChoice::Light);
        // Settings from before the sidebar could fold or resize.
        assert!(!s.sidebar_collapsed);
        assert_eq!((s.sidebar_width, s.panel_width), (264, 320));
        // Settings from before the panel could pin: the strip.
        assert!(!s.panel_pinned);
        // Settings from before Windows CA trust and recording preferences.
        assert!(!s.verify_os_ca);
        assert_eq!(s.recording_dir, None);
        assert_eq!(s.recording_fps, crate::recorder::DEFAULT_FPS);
        assert!(s.recording_audio);
    }

    #[test]
    fn sidebar_layout_round_trips() {
        let s = AppSettings {
            sidebar_collapsed: true,
            sidebar_width: 400,
            panel_width: 360,
            panel_pinned: true,
            ..AppSettings::default()
        };
        let json = serde_json::to_vec(&s).unwrap();
        let back: AppSettings = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn security_and_recording_settings_round_trip() {
        assert_eq!(RECORDING_FPS, [10, 15, 24, 30]);
        assert!(RECORDING_FPS.contains(&crate::recorder::DEFAULT_FPS));
        let s = AppSettings {
            verify_os_ca: true,
            recording_dir: Some(r"E:\Recordings".into()),
            recording_fps: 30,
            recording_audio: false,
            ..AppSettings::default()
        };
        let json = serde_json::to_vec(&s).unwrap();
        let back: AppSettings = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, s);
    }
}
