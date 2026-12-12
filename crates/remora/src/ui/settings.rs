//! The Settings page: appearance, security, trusted hosts, recording, backup, updates, and logs.

use super::*;

impl Ui {
    pub(super) fn change_master_action(&mut self) -> Option<Action> {
        let current = zeroize::Zeroizing::new(self.field(Field::Master).text.clone());
        let new = zeroize::Zeroizing::new(self.field(Field::NewMaster).text.clone());
        let again = zeroize::Zeroizing::new(self.field(Field::MasterConfirm).text.clone());
        if current.is_empty() {
            self.settings_note = Some(("Enter your current master password.".into(), Tone::Danger));
            return None;
        }
        if new.chars().count() < 8 {
            self.settings_note = Some((
                "Use at least 8 characters for the new one.".into(),
                Tone::Danger,
            ));
            return None;
        }
        if new != again {
            self.settings_note = Some(("The two new passwords differ.".into(), Tone::Danger));
            return None;
        }
        for f in [Field::Master, Field::NewMaster, Field::MasterConfirm] {
            self.field_mut(f).set("");
        }
        self.unlocking = true;
        self.settings_note = Some(("Changing the master password…".into(), Tone::Muted));
        Some(Action::ChangeMaster { current, new })
    }

    pub(super) fn import_action(&mut self) -> Option<Action> {
        let path = self.import_file.clone()?;
        let probe = self.import_probe?;
        let password = zeroize::Zeroizing::new(self.field(Field::ImportPass).text.clone());
        if probe.needs_password && password.is_empty() {
            let ask = match probe.format {
                crate::import::Format::MRemoteNg => "Enter the mRemoteNG master password.",
                _ => "Enter the backup's master password.",
            };
            self.settings_note = Some((ask.into(), Tone::Danger));
            return None;
        }
        self.field_mut(Field::ImportPass).set("");
        self.unlocking = true;
        self.settings_note = Some(("Reading the file…".into(), Tone::Muted));
        Some(Action::Import { path, password })
    }

    /// The app reports the end of a settings job (change master, export, import).
    pub fn settings_done(&mut self, ok: bool, text: String) {
        self.unlocking = false;
        if ok {
            self.change_master = false;
            self.import_file = None;
            self.import_probe = None;
        }
        self.settings_note = Some((text, if ok { Tone::Success } else { Tone::Danger }));
    }

    /// App settings: appearance, security, backup, updates, troubleshooting.
    pub(super) fn paint_settings(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        area: Rect,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let old = cv.set_clip(area);
        let first_hit = self.hits.len();
        self.home_area = area;
        let top = area.y - self.home_scroll;
        let x = area.x + p(40.0);
        let w = p(640.0).min(area.w - p(80.0)).max(p(300.0));
        {
            let mut k = Kit::new(cv, te, f, s);
            let d = p(52.0);
            let tile = Rect::new(x, top + p(28.0), d, d);
            k.cv.round_border(tile, d as f32 * 0.28, c.border, c.surface_raised);
            k.icon_in(Icon::Gear, tile, 24.0, c.accent);
            let tx = x + d + p(16.0);
            k.text(
                Font::Semi,
                size::TITLE,
                tx,
                top + p(52.0),
                "Settings",
                c.text,
                w,
            );
            let version = format!("Remora {}", env!("CARGO_PKG_VERSION"));
            k.text(
                Font::Regular,
                12.5,
                tx,
                top + p(74.0),
                &version,
                c.text_muted,
                w,
            );
        }
        let mut y = top + p(104.0);
        if let Some((note, tone)) = self.settings_note.clone() {
            let icon = match tone {
                Tone::Danger | Tone::Warning => Icon::Warning,
                Tone::Success => Icon::Check,
                _ => Icon::Info,
            };
            let tone = if tone == Tone::Muted {
                Tone::Info
            } else {
                tone
            };
            Kit::new(cv, te, f, s).banner(Rect::new(x, y, w, p(46.0)), tone, icon, &note, "");
            y += p(46.0) + p(20.0);
        }

        // Appearance
        self.caption(cv, te, f, x, y, w, "Appearance");
        y += p(26.0);
        let items: Vec<(String, Option<Icon>, bool, Hit)> = ThemeChoice::ALL
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let icon = match t {
                    ThemeChoice::Dark => Icon::Moon,
                    ThemeChoice::Light => Icon::Sun,
                    ThemeChoice::System => Icon::Contrast,
                };
                (
                    t.label().to_string(),
                    Some(icon),
                    self.theme == *t,
                    Hit::Theme(i),
                )
            })
            .collect();
        self.segmented_i(cv, te, f, Rect::new(x, y, w, p(38.0)), &items);
        y += p(38.0);
        self.hint(
            cv,
            te,
            f,
            x,
            y + p(20.0),
            w,
            "System follows the operating system’s app theme.",
        );
        y += p(32.0) + p(20.0);

        // Security
        self.caption(cv, te, f, x, y, w, "Security");
        y += p(26.0);
        let row = p(60.0);
        if self.store.is_vault() {
            let cells = self.card(cv, x, y, w, &[row, row]);
            let remembered = self.remembered;
            self.card_switch_i(
                cv,
                te,
                f,
                cells[0],
                Some(Icon::Key),
                "Unlock automatically on this PC",
                if cfg!(target_os = "macos") {
                    "Keychain keeps the key for your Mac user account"
                } else {
                    "Windows keeps the key for your user account (DPAPI)"
                },
                remembered,
                Hit::RememberKey,
            );
            self.card_action(
                cv,
                te,
                f,
                cells[1],
                Icon::Lock,
                "Master password",
                "Encrypts saved passwords and backups",
                "Change…",
                Hit::ChangeMasterOpen,
            );
            y += 2 * row + p(16.0);
            if self.change_master {
                let rh = p(52.0);
                let cells = self.card(cv, x, y, w, &[rh, rh, rh, p(60.0)]);
                self.field_row_i(
                    cv,
                    te,
                    f,
                    cells[0],
                    "Current",
                    Some(Icon::Key),
                    Field::Master,
                    "Current master password",
                );
                self.field_row_i(
                    cv,
                    te,
                    f,
                    cells[1],
                    "New",
                    Some(Icon::Key),
                    Field::NewMaster,
                    "At least 8 characters",
                );
                self.field_row_i(
                    cv,
                    te,
                    f,
                    cells[2],
                    "Again",
                    Some(Icon::Key),
                    Field::MasterConfirm,
                    "The new one once more",
                );
                let r = cells[3];
                let label = if self.unlocking {
                    "Working…"
                } else {
                    "Change password"
                };
                let ok = Button::primary(label).icon(Icon::Check);
                let ow = self.btn_w(te, f, &ok);
                let by = r.y + (r.h - p(34.0)) / 2;
                self.btn(
                    cv,
                    te,
                    f,
                    Rect::new(r.x + p(132.0), by, ow, p(34.0)),
                    &ok,
                    Hit::ChangeMasterOk,
                );
                let cancel = Button::secondary("Cancel");
                let cw = self.btn_w(te, f, &cancel);
                self.btn(
                    cv,
                    te,
                    f,
                    Rect::new(r.x + p(140.0) + ow, by, cw, p(34.0)),
                    &cancel,
                    Hit::ChangeMasterCancel,
                );
                y += 3 * rh + p(60.0) + p(16.0);
            }
            self.caption(cv, te, f, x, y, w, "Lock automatically when idle");
            y += p(26.0);
            let items: Vec<(String, bool, Hit)> = crate::settings::AUTO_LOCK
                .iter()
                .enumerate()
                .map(|(i, m)| {
                    let t = match m {
                        0 => "Never".to_string(),
                        60 => "After 1 hour".to_string(),
                        m => format!("After {m} min"),
                    };
                    (t, self.auto_lock == *m, Hit::AutoLock(i))
                })
                .collect();
            self.segmented(cv, te, f, Rect::new(x, y, w, p(36.0)), &items);
            y += p(36.0) + p(16.0);
        } else {
            let cells = self.card(cv, x, y, w, &[row]);
            self.card_action(
                cv,
                te,
                f,
                cells[0],
                Icon::Shield,
                "Encrypt your connections",
                "A master password lets Remora save passwords and back up",
                "Set up…",
                Hit::SetupVault,
            );
            y += row + p(12.0);
        }
        {
            let verify_ca = self.verify_os_ca;
            let fp = self.client_fp.clone();
            let heights = if fp.is_empty() {
                vec![row]
            } else {
                vec![row, row]
            };
            let cells = self.card(cv, x, y, w, &heights);
            self.card_switch_i(
                cv,
                te,
                f,
                cells[0],
                Some(Icon::Shield),
                "Verify certificates with system trust store",
                "Trust servers signed by a system root CA; fall back to known hosts",
                verify_ca,
                Hit::VerifyOsCa,
            );
            if !fp.is_empty() {
                self.row_text(
                    cv,
                    te,
                    f,
                    cells[1],
                    Some(Icon::ShieldCheck),
                    "This PC for server helpers",
                    &format!("Fingerprint {fp}"),
                    false,
                    p(12.0),
                );
            }
            y += heights.len() as i32 * row + p(20.0);
        }

        // Trusted hosts
        self.caption(cv, te, f, x, y, w, "Trusted hosts");
        y += p(26.0);
        match self.known_hosts.clone() {
            Ok(entries) if entries.is_empty() => {
                let eh = p(48.0);
                let cells = self.card(cv, x, y, w, &[eh]);
                Kit::new(cv, te, f, s).text_in(
                    Font::Regular,
                    size::BODY,
                    Rect::new(
                        cells[0].x + p(16.0),
                        cells[0].y,
                        cells[0].w - p(32.0),
                        cells[0].h,
                    ),
                    "No remembered hosts.",
                    c.text_muted,
                );
                y += eh + p(20.0);
            }
            Ok(entries) => {
                let rh = p(58.0);
                let cells = self.card(cv, x, y, w, &vec![rh; entries.len()]);
                let tag_w = {
                    let mut k = Kit::new(cv, te, f, s);
                    k.pill_width("RDP", Lead::None)
                        .max(k.pill_width("SSH", Lead::None))
                };
                for (i, (r, entry)) in cells.iter().zip(&entries).enumerate() {
                    let forget = Button::new("Forget", Variant::DangerGhost);
                    let bw = self.btn_w(te, f, &forget);
                    let btn_r = Rect::new(
                        r.right() - p(14.0) - bw,
                        r.y + (r.h - p(32.0)) / 2,
                        bw,
                        p(32.0),
                    );
                    let (tag, tone) = match entry.kind {
                        crate::known_hosts::HostKind::Rdp => ("RDP", Tone::Info),
                        crate::known_hosts::HostKind::Ssh => ("SSH", Tone::Accent),
                    };
                    let host_line = host_port_label(entry);
                    let fp_line = compact_fingerprint(entry.kind, &entry.fingerprint);
                    {
                        let mut k = Kit::new(cv, te, f, s);
                        k.pill(
                            r.x + p(16.0),
                            r.y + (r.h - p(20.0)) / 2,
                            tag,
                            tone,
                            Lead::None,
                        );
                        let tx = r.x + p(16.0) + tag_w + p(12.0);
                        let tw = (btn_r.x - tx - p(12.0)).max(0);
                        let mid = r.y + r.h / 2;
                        k.text(
                            Font::Semi,
                            size::BODY,
                            tx,
                            mid - p(2.0),
                            &host_line,
                            c.text,
                            tw,
                        );
                        k.text(
                            Font::Regular,
                            size::SMALL - 0.5,
                            tx,
                            mid + p(14.0),
                            &fp_line,
                            c.text_muted,
                            tw,
                        );
                    }
                    self.btn(cv, te, f, btn_r, &forget, Hit::ForgetKnownHost(i));
                }
                y += entries.len() as i32 * rh + p(20.0);
            }
            Err(err) => {
                let bh = p(62.0);
                Kit::new(cv, te, f, s).banner(
                    Rect::new(x, y, w, bh),
                    Tone::Danger,
                    Icon::Warning,
                    "Cannot read known_hosts.json",
                    &err,
                );
                y += bh + p(20.0);
            }
        }

        // Recording
        self.caption(cv, te, f, x, y, w, "Recording");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[row, row]);
        {
            let custom = self
                .recording_dir
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(str::to_string);
            let folder_sub = custom.as_deref().unwrap_or(r"Default (Videos\Remora)");
            let choose = Button::secondary("Choose…");
            let cw = self.btn_w(te, f, &choose);
            let choose_r = Rect::new(
                cells[0].right() - p(14.0) - cw,
                cells[0].y + (cells[0].h - p(32.0)) / 2,
                cw,
                p(32.0),
            );
            if custom.is_some() {
                let reset = Button::ghost("Reset");
                let rw = self.btn_w(te, f, &reset);
                let reset_r = Rect::new(choose_r.x - p(6.0) - rw, choose_r.y, rw, p(32.0));
                self.row_text(
                    cv,
                    te,
                    f,
                    cells[0],
                    Some(Icon::Folder),
                    "Recording folder",
                    folder_sub,
                    false,
                    cw + rw + p(34.0),
                );
                self.btn(cv, te, f, reset_r, &reset, Hit::ResetRecordingDir);
                self.btn(cv, te, f, choose_r, &choose, Hit::PickRecordingDir);
            } else {
                self.row_text(
                    cv,
                    te,
                    f,
                    cells[0],
                    Some(Icon::Folder),
                    "Recording folder",
                    folder_sub,
                    false,
                    cw + p(28.0),
                );
                self.btn(cv, te, f, choose_r, &choose, Hit::PickRecordingDir);
            }
            let audio_on = self.recording_audio;
            self.card_switch_i(
                cv,
                te,
                f,
                cells[1],
                Some(Icon::Speaker),
                "Record session audio (AAC)",
                "Include remote audio in MP4 recordings",
                audio_on,
                Hit::RecordingAudio,
            );
        }
        y += 2 * row + p(14.0);
        self.caption(cv, te, f, x, y, w, "Frame rate");
        y += p(24.0);
        let fps_items: Vec<(String, bool, Hit)> = crate::settings::RECORDING_FPS
            .iter()
            .enumerate()
            .map(|(i, fps)| {
                (
                    format!("{fps} fps"),
                    self.recording_fps == *fps,
                    Hit::RecordingFps(i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(36.0)), &fps_items);
        y += p(36.0) + p(24.0);

        // Backup
        self.caption(cv, te, f, x, y, w, "Backup");
        y += p(26.0);
        let found = self.import_found.clone();
        let cells = self.card(cv, x, y, w, &vec![row; 2 + found.len()]);
        self.card_action(
            cv,
            te,
            f,
            cells[0],
            Icon::Download,
            "Export connections",
            "One encrypted file, opened with your master password",
            "Export…",
            Hit::Export,
        );
        self.card_action(
            cv,
            te,
            f,
            cells[1],
            Icon::FolderOpen,
            "Import connections",
            "From a Remora backup, mRemoteNG, RDCMan, MobaXterm or .rdp file",
            "Import…",
            Hit::Import,
        );
        // Found where those apps keep them: one click, no file dialog.
        for (i, found) in found.iter().enumerate() {
            self.card_action(
                cv,
                te,
                f,
                cells[2 + i],
                Icon::FolderOpen,
                &format!("{} on this PC", found.app),
                &found.path.display().to_string(),
                "Import",
                Hit::ImportFound(i),
            );
        }
        y += (2 + found.len() as i32) * row + p(16.0);
        if let Some(path) = self.import_file.clone() {
            use crate::import::Format;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let format = self.import_probe.map(|p| p.format);
            let source = match format {
                Some(Format::MRemoteNg) => "mRemoteNG",
                Some(Format::RdcMan) => "Remote Desktop Connection Manager",
                Some(Format::MobaXterm) => "MobaXterm",
                Some(Format::RdpFile) => "Remote Desktop file (.rdp)",
                _ => "Remora backup",
            };
            // The password row only when the file needs one.
            let needs = self.import_probe.is_some_and(|p| p.needs_password);
            let rows = if needs {
                vec![p(46.0), p(52.0), p(60.0)]
            } else {
                vec![p(46.0), p(60.0)]
            };
            let cells = self.card(cv, x, y, w, &rows);
            {
                let mut k = Kit::new(cv, te, f, s);
                let r = cells[0];
                k.icon(
                    Icon::FolderOpen,
                    r.x + p(16.0),
                    r.y + (r.h - p(16.0)) / 2,
                    16.0,
                    c.accent,
                );
                k.text_in(
                    Font::Regular,
                    12.5,
                    Rect::new(r.x + p(46.0), r.y, r.w - p(62.0), r.h),
                    &format!("Import from {name} ({source})"),
                    c.text_secondary,
                );
            }
            if needs {
                self.field_row_i(
                    cv,
                    te,
                    f,
                    cells[1],
                    "Password",
                    Some(Icon::Key),
                    Field::ImportPass,
                    if format == Some(Format::MRemoteNg) {
                        "mRemoteNG master password"
                    } else {
                        "Master password of the backup"
                    },
                );
            }
            let r = cells[rows.len() - 1];
            let label = if self.unlocking {
                "Working…"
            } else {
                "Import"
            };
            let ok = Button::primary(label).icon(Icon::Check);
            let ow = self.btn_w(te, f, &ok);
            let by = r.y + (r.h - p(34.0)) / 2;
            // Under the password field, or under the file name.
            let bx = r.x + if needs { p(132.0) } else { p(30.0) };
            self.btn(
                cv,
                te,
                f,
                Rect::new(bx, by, ow, p(34.0)),
                &ok,
                Hit::ImportOk,
            );
            let cancel = Button::secondary("Cancel");
            let cw = self.btn_w(te, f, &cancel);
            self.btn(
                cv,
                te,
                f,
                Rect::new(bx + p(8.0) + ow, by, cw, p(34.0)),
                &cancel,
                Hit::ImportCancel,
            );
            y += rows.iter().sum::<i32>() + p(16.0);
        }
        y += p(12.0);

        // Updates
        self.caption(cv, te, f, x, y, w, "Updates");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[row, row]);
        let check = self.check_updates;
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Refresh),
            "Check for updates daily",
            "Ctrl+Shift+U or the status bar installs an offered update",
            check,
            Hit::CheckUpdates,
        );
        let version = format!("Installed: Remora {}", env!("CARGO_PKG_VERSION"));
        self.card_action(
            cv,
            te,
            f,
            cells[1],
            Icon::Download,
            "Check now",
            &version,
            "Check",
            Hit::CheckNow,
        );
        y += 2 * row + p(12.0);
        let items: Vec<(String, bool, Hit)> = crate::settings::CHANNELS
            .iter()
            .enumerate()
            .map(|(i, (key, name))| {
                (
                    name.to_string(),
                    self.update_channel == *key,
                    Hit::UpdateChannel(i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(36.0)), &items);
        y += p(36.0);
        self.hint(
            cv,
            te,
            f,
            x,
            y + p(20.0),
            w,
            "Automatic follows the installed version: beta builds get betas, stable builds stable releases.",
        );
        y += p(32.0) + p(24.0);

        // Troubleshooting
        self.caption(cv, te, f, x, y, w, "Troubleshooting");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[row, row]);
        let log_on = self.diagnostic_log;
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Info),
            "Diagnostic log",
            "Protocol details to remora.log; never passwords",
            log_on,
            Hit::DiagnosticLog,
        );
        self.card_action(
            cv,
            te,
            f,
            cells[1],
            Icon::Folder,
            "Log folder",
            r"%LOCALAPPDATA%\rdp-rs\logs",
            "Open",
            Hit::OpenLogFolder,
        );
        y += 2 * row;

        self.home_content = y + p(40.0) - top;
        let max = (self.home_content - area.h).max(0);
        self.home_scroll = self.home_scroll.min(max);
        Kit::new(cv, te, f, s).scrollbar(area, self.home_content, self.home_scroll);
        self.clip_hits(first_hit, area);
        cv.set_clip(old);
    }

    /// A card row with an icon, a label, a second line and a button on the
    /// right.
    #[allow(clippy::too_many_arguments)]
    fn card_action(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        icon: Icon,
        label: &str,
        sub: &str,
        button: &str,
        hit: Hit,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let b = Button::secondary(button);
        let bw = self.btn_w(te, f, &b);
        self.row_text(cv, te, f, r, Some(icon), label, sub, false, bw + p(28.0));
        self.btn(
            cv,
            te,
            f,
            Rect::new(
                r.right() - p(14.0) - bw,
                r.y + (r.h - p(32.0)) / 2,
                bw,
                p(32.0),
            ),
            &b,
            hit,
        );
    }
}

fn host_port_label(entry: &crate::known_hosts::KnownEntry) -> String {
    if entry.port == 0 {
        entry.host.clone()
    } else if entry.host.contains(':') && !entry.host.starts_with('[') {
        format!("[{}]:{}", entry.host, entry.port)
    } else {
        format!("{}:{}", entry.host, entry.port)
    }
}

fn compact_fingerprint(kind: crate::known_hosts::HostKind, fp: &str) -> String {
    if kind == crate::known_hosts::HostKind::Rdp
        && fp.len() == 64
        && fp.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let pairs: Vec<String> = fp
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| {
                format!(
                    "{}{}",
                    (*a as char).to_ascii_uppercase(),
                    (*b as char).to_ascii_uppercase()
                )
            })
            .collect();
        return format!(
            "SHA-256 {}…{}",
            pairs[..6].join(":"),
            pairs[pairs.len() - 4..].join(":")
        );
    }
    fp.to_string()
}
