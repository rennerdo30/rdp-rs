//! Modal dialogs, vault unlock/setup, certificate/SSH key prompts, RemoteApp tab, and session drawer pages.

use super::*;

/// The tab values the panel paints (copied out to paint without borrowing).
struct TabView {
    clipboard: bool,
    sound: bool,
    printers: bool,
    smart_cards: bool,
    display_mode: DisplayMode,
    scale: Option<u32>,
    drives: Vec<SharedDrive>,
    ports: Vec<String>,
    quality: Quality,
    quality_live: Quality,
    state: TabState,
    host: String,
    win_keys: WinKeys,
    keyboard: KeyboardMode,
    keyboard_layout: Option<u32>,
    speaker: Option<String>,
    volume: u8,
    microphone: bool,
    mic: Option<String>,
    camera: bool,
    cam: Option<String>,
    redirected_to: Option<String>,
    network: Option<String>,
    spanned: bool,
    detached: bool,
    apps: bool,
}

impl Ui {
    pub(super) fn unlock(&mut self) -> Option<Action> {
        if self.unlocking {
            return None;
        }
        let master =
            zeroize::Zeroizing::new(std::mem::take(&mut self.field_mut(Field::Master).text));
        self.field_mut(Field::Master).set("");
        if master.is_empty() {
            self.vault_error = Some("Enter your master password.".into());
            return None;
        }
        self.unlocking = true;
        self.vault_error = None;
        Some(Action::Unlock {
            master,
            remember: self.remember,
        })
    }

    pub(super) fn create_vault(&mut self) -> Option<Action> {
        let a = zeroize::Zeroizing::new(self.field(Field::Master).text.clone());
        let b = zeroize::Zeroizing::new(self.field(Field::MasterConfirm).text.clone());
        if a.chars().count() < 8 {
            self.vault_error = Some("Use at least 8 characters.".into());
            return None;
        }
        if a != b {
            self.vault_error = Some("The two passwords differ.".into());
            return None;
        }
        self.field_mut(Field::Master).set("");
        self.field_mut(Field::MasterConfirm).set("");
        self.unlocking = true;
        self.vault_error = None;
        Some(Action::CreateVault { master: a })
    }

    pub fn vault_opened(&mut self) {
        self.store.adopt_groups();
        self.unlocking = false;
        self.vault_error = None;
        if self.vault_setup {
            self.vault_setup = false;
            self.save_password = true;
            self.set_message(
                "Master password set. Passwords you save are encrypted.",
                Tone::Muted,
            );
        } else {
            self.go_home();
        }
        // Back to the session that was in front when Remora locked.
        if std::mem::take(&mut self.screen_locked)
            && let Some(id) = self
                .locked_return
                .take()
                .filter(|id| self.tabs.iter().any(|t| t.id == *id))
        {
            self.active = Some(id);
            self.home.showing = false;
            self.focus = None;
        }
        self.locked_return = None;
    }

    pub fn vault_failed(&mut self, e: String) {
        self.unlocking = false;
        self.vault_error = Some(e);
        self.focus = Some(Field::Master);
    }

    /// The vault locked (Lock, or idle): the unlock card covers the whole
    /// window. Open sessions keep running, but their tabs, pictures and
    /// input are out of reach until the master password opens the vault.
    pub fn vault_locked(&mut self) {
        if !self.screen_locked {
            self.locked_return = self.active;
        }
        self.screen_locked = true;
        self.palette = None;
        self.shadow = None;
        self.forget = None;
        self.menu_done();
        self.close_panel();
        self.clear_secret(Field::SshPassphrase);
        self.go_home();
        self.focus = Some(Field::Master);
        self.set_message("Locked.", Tone::Muted);
    }

    /// Remora is locked: only the unlock card and the window controls work.
    pub fn screen_locked(&self) -> bool {
        self.screen_locked
    }

    /// What a click may do while Remora is locked: unlock, the window's
    /// own controls and the quit question. Nothing reaches a session.
    pub(super) fn allowed_while_locked(hit: Hit) -> bool {
        matches!(
            hit,
            Hit::Field(Field::Master)
                | Hit::Unlock
                | Hit::Remember
                | Hit::Home
                | Hit::SidebarToggle
                | Hit::RailMore
                | Hit::Divider(_)
                | Hit::ThemeToggle
                | Hit::WinMinimize
                | Hit::WinClose
                | Hit::ExitConfirm
                | Hit::ExitCancel
                | Hit::Modal
        )
    }

    /// Keys while Remora is locked: typing the master password and Enter.
    /// Tab switching, the palette and every shortcut stay off.
    pub(super) fn locked_key(&mut self, k: Key) -> Option<Action> {
        match k {
            Key::Enter => return self.unlock(),
            Key::ToggleSidebar => return self.toggle_sidebar(),
            Key::Esc => {}
            Key::Tab | Key::BackTab => self.focus = Some(Field::Master),
            other => {
                if self.focus != Some(Field::Master) {
                    return None;
                }
                let tf = self.field_mut(Field::Master);
                match other {
                    Key::Char(c) => tf.insert(&c.to_string()),
                    Key::Paste(s) => tf.insert(s.lines().next().unwrap_or("")),
                    Key::Backspace => tf.backspace(),
                    Key::Delete => tf.delete(),
                    Key::Left => tf.left(),
                    Key::Right => tf.right(),
                    Key::Home => tf.home(),
                    Key::End => tf.end(),
                    Key::SelectAll => tf.select_all(),
                    _ => {}
                }
            }
        }
        None
    }

    /// "Quit Remora?" over the dimmed window; nothing else takes clicks.
    pub(super) fn paint_exit_confirm(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        n: usize,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let (w, h) = (cv.width() as i32, cv.height() as i32);
        let all = Rect::new(0, 0, w, h);
        // The session picture and its toolbar are not drawn under the dialog.
        self.session_area = None;
        self.toolbar_clear();
        self.hits.clear();
        self.title_controls.clear();
        self.hits.push((all, Hit::Modal));
        let cw = p(440.0).min(w - p(32.0));
        let ch = p(196.0);
        let r = Rect::new((w - cw) / 2, (h - ch) / 2, cw, ch);
        let line = if n == 1 {
            "1 session is open and will be disconnected.".to_string()
        } else {
            format!("{n} sessions are open and will be disconnected.")
        };
        {
            let mut k = Kit::new(cv, te, f, s);
            k.scrim(all);
            k.dialog(r);
            let d = p(44.0);
            let tile = Rect::new(r.x + p(28.0), r.y + p(28.0), d, d);
            k.cv.fill_round(tile, 12.0 * s, c.danger_subtle);
            k.icon_in(Icon::Power, tile, 22.0, c.danger);
            let tx = tile.right() + p(16.0);
            let tw = r.right() - tx - p(28.0);
            k.text(
                Font::Semi,
                size::HEADING + 2.0,
                tx,
                r.y + p(46.0),
                "Quit Remora?",
                c.text,
                tw,
            );
            k.text(
                Font::Regular,
                12.5,
                tx,
                r.y + p(68.0),
                &line,
                c.text_secondary,
                tw,
            );
            k.hints(
                tx,
                r.y + p(98.0),
                tw,
                &[KitHint::Keys("Esc"), KitHint::Text("stays")],
            );
        }
        let by = r.bottom() - p(28.0) - p(36.0);
        let quit = Button::new("Disconnect and quit", Variant::Danger).icon(Icon::Power);
        let cancel = Button::secondary("Cancel");
        let (qw, cw2) = (self.btn_w(te, f, &quit), self.btn_w(te, f, &cancel));
        let qx = r.right() - p(28.0) - qw;
        self.btn(
            cv,
            te,
            f,
            Rect::new(qx, by, qw, p(36.0)),
            &quit,
            Hit::ExitConfirm,
        );
        self.btn(
            cv,
            te,
            f,
            Rect::new(qx - p(8.0) - cw2, by, cw2, p(36.0)),
            &cancel,
            Hit::ExitCancel,
        );
    }

    /// The unlock screen, or the "set a master password" panel: one
    /// centred card.
    pub(super) fn paint_vault(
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
        let creating = !self.store.is_locked();
        let (title, sub) = if creating {
            (
                "Set a master password",
                "Saved passwords are encrypted with it. Forget it, and they are lost.",
            )
        } else if self.screen_locked && !self.tabs.is_empty() {
            (
                "Remora is locked",
                "Your open sessions keep running behind the lock and come back when you unlock.",
            )
        } else {
            (
                "Unlock your connections",
                "Your connections and saved passwords are encrypted on this PC.",
            )
        };
        let w = p(400.0).min(area.w - p(48.0));
        let inner_w = w - p(64.0);
        let sub_lines = Kit::new(cv, te, f, s)
            .wrap(Font::Regular, 12.5, sub, inner_w)
            .len() as i32;
        let fh = p(36.0);
        let mut h = p(32.0) + p(52.0) + p(22.0) + p(30.0) + sub_lines * p(19.0) + p(16.0);
        h += fh + p(10.0);
        h += if creating { fh + p(10.0) } else { p(40.0) };
        if self.vault_error.is_some() {
            h += p(26.0);
        }
        h += p(38.0) + p(32.0);
        let card = Rect::new(
            area.x + (area.w - w) / 2,
            area.y + ((area.h - h) / 2).clamp(p(24.0), p(120.0)),
            w,
            h,
        );
        let x = card.x + p(32.0);
        let mut y = card.y + p(32.0);
        {
            let mut k = Kit::new(cv, te, f, s);
            k.dialog(card);
            let d = p(52.0);
            let tile = Rect::new(card.x + (card.w - d) / 2, y, d, d);
            k.cv.fill_round(tile, 16.0 * s, c.accent_subtle);
            let icon = if creating { Icon::Key } else { Icon::Lock };
            k.icon_in(icon, tile, 24.0, c.accent);
            y += d + p(22.0);
            let tr = Rect::new(card.x, y, card.w, p(28.0));
            k.text_center(Font::Semi, 19.0, tr, title, c.text);
            y += p(30.0) + p(14.0);
            y = k.paragraph(Font::Regular, 12.5, x, y, inner_w, sub, c.text_muted, true);
            y += p(2.0);
        }
        self.text_input_i(
            cv,
            te,
            f,
            Rect::new(x, y, inner_w, fh),
            Some(Icon::Key),
            Field::Master,
            "Master password",
        );
        y += fh + p(10.0);
        if creating {
            self.text_input_i(
                cv,
                te,
                f,
                Rect::new(x, y, inner_w, fh),
                Some(Icon::Key),
                Field::MasterConfirm,
                "Repeat the master password",
            );
            y += fh + p(10.0);
        } else {
            let r = Rect::new(x - p(8.0), y, inner_w + p(16.0), p(36.0));
            let on = self.remember;
            let st = self.st(Hit::Remember);
            let mut k = Kit::new(cv, te, f, s);
            if st.hover {
                k.cv.fill_round(r, radius::CONTROL * s, c.surface_hover);
            }
            k.switch(x, r.y + (r.h - p(20.0)) / 2, on, st);
            k.text_in(
                Font::Regular,
                12.5,
                Rect::new(x + p(48.0), r.y, inner_w - p(48.0), r.h),
                "Remember on this PC (Windows account)",
                c.text_secondary,
            );
            self.hits.push((r, Hit::Remember));
            y += p(40.0);
        }
        if let Some(e) = self.vault_error.clone() {
            let mut k = Kit::new(cv, te, f, s);
            k.icon(Icon::Warning, x, y + p(2.0), 14.0, c.danger);
            k.text(
                Font::Regular,
                12.5,
                x + p(22.0),
                y + p(13.0),
                &e,
                c.danger,
                inner_w - p(22.0),
            );
            y += p(26.0);
        }
        let bh = p(38.0);
        y += p(4.0);
        if self.unlocking {
            let busy = if creating {
                "Encrypting…"
            } else {
                "Unlocking…"
            };
            let b = Button::secondary(busy).icon(Icon::Refresh);
            Kit::new(cv, te, f, s).button(
                Rect::new(x, y, inner_w, bh),
                &b,
                State {
                    disabled: true,
                    ..State::default()
                },
            );
        } else if creating {
            let half = (inner_w - p(8.0)) / 2;
            self.btn(
                cv,
                te,
                f,
                Rect::new(x, y, inner_w - half - p(8.0), bh),
                &Button::secondary("Cancel"),
                Hit::CancelVault,
            );
            self.btn(
                cv,
                te,
                f,
                Rect::new(x + inner_w - half, y, half, bh),
                &Button::primary("Set password").icon(Icon::Check),
                Hit::CreateVault,
            );
        } else {
            self.btn(
                cv,
                te,
                f,
                Rect::new(x, y, inner_w, bh),
                &Button::primary("Unlock").icon(Icon::Unlock),
                Hit::Unlock,
            );
        }
        cv.set_clip(old);
    }

    /// The panel's device card (hits carry the session id).
    #[allow(clippy::too_many_arguments)]
    fn device_card_tab(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        caption: &str,
        default: &str,
        devices: &[String],
        chosen: Option<&str>,
        id: u64,
        hit: fn(u64, usize) -> Hit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        self.caption(cv, te, f, x, y, w, caption);
        y += p(24.0);
        let names: Vec<&str> = std::iter::once(default)
            .chain(devices.iter().map(String::as_str))
            .collect();
        let pick = chosen
            .and_then(|c| devices.iter().position(|d| d == c))
            .map_or(0, |i| i + 1);
        let cells = self.card(cv, x, y, w, &vec![p(40.0); names.len()]);
        for (i, (r, name)) in cells.iter().zip(&names).enumerate() {
            self.card_radio(cv, te, f, *r, name, pick == i, hit(id, i));
        }
        y + names.len() as i32 * p(40.0) + p(20.0)
    }

    /// A centred status: an icon tile in `tone`, a title and wrapped text.
    /// Returns the y for the buttons below it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn state_card(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        area: Rect,
        icon: Icon,
        tone: Tone,
        title: &str,
        text: &str,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let w = p(460.0).min(area.w - p(48.0));
        let x = area.x + (area.w - w) / 2;
        let mut k = Kit::new(cv, te, f, s);
        let lines = k.wrap(Font::Regular, 12.5, text, w).len().min(4) as i32;
        let total = p(56.0) + p(20.0) + p(26.0) + lines * p(19.0) + p(20.0) + p(36.0);
        let mut y = area.y + (area.h - total) / 2;
        let d = p(56.0);
        let tile = Rect::new(area.x + (area.w - d) / 2, y, d, d);
        let (fill, fg) = match tone {
            Tone::Muted | Tone::Neutral => (c.surface_raised, c.text_secondary),
            t => (t.subtle(), t.color()),
        };
        k.cv.fill_round(tile, 16.0 * s, fill);
        k.icon_in(icon, tile, 26.0, fg);
        y += d + p(20.0);
        k.text_center(
            Font::Semi,
            size::HEADING + 1.0,
            Rect::new(area.x, y, area.w, p(24.0)),
            title,
            c.text,
        );
        y += p(26.0) + p(14.0);
        let color = if tone == Tone::Danger {
            c.danger
        } else {
            c.text_muted
        };
        let y = k.paragraph(Font::Regular, 12.5, x, y, w, text, color, true);
        y + p(8.0)
    }

    /// A RemoteApp session tab: its open windows (Focus, Close) and its
    /// apps to launch. The windows themselves are on this PC's desktop.
    pub(super) fn paint_apps_tab(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        area: Rect,
        id: u64,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
            return;
        };
        let (host, name) = (t.host.clone(), t.name.clone());
        let view = t.remote_app.clone().unwrap_or_default();
        let color = self.tab_color(&name, &host);
        let old = cv.set_clip(area);
        let first_hit = self.hits.len();
        let x = area.x + p(40.0);
        let w = p(640.0).min(area.w - p(80.0)).max(p(300.0));
        let mut y = area.y + p(28.0);
        let n = view.windows.len();
        {
            let mut k = Kit::new(cv, te, f, s);
            let d = p(52.0);
            let tile = Rect::new(x, y, d, d);
            let (fill, fg) = theme::group_tile(color);
            k.cv.fill_round(tile, d as f32 * 0.28, fill);
            k.icon_in(Icon::Apps, tile, 24.0, fg);
            let tx = x + d + p(16.0);
            let title = format!("Apps on {host}");
            k.text(
                Font::Semi,
                size::TITLE,
                tx,
                y + p(24.0),
                &title,
                c.text,
                w - d - p(16.0),
            );
            let end = k.text(
                Font::Regular,
                12.5,
                tx,
                y + p(46.0),
                &name,
                c.text_muted,
                w / 2,
            );
            let pill = match n {
                0 => "No window open".to_string(),
                1 => "1 window on this PC".to_string(),
                n => format!("{n} windows on this PC"),
            };
            let tone = if n > 0 { Tone::Success } else { Tone::Muted };
            k.pill(end + p(10.0), y + p(32.0), &pill, tone, Lead::Dot);
        }
        y += p(52.0) + p(28.0);

        self.caption(cv, te, f, x, y, w, "Open windows");
        y += p(26.0);
        let rh = p(56.0);
        let cells = self.card(cv, x, y, w, &vec![rh; n.max(1)]);
        if n == 0 {
            let r = cells[0];
            let text = if view.starting.is_empty() {
                "Start an app below; its windows appear on this PC's desktop."
            } else {
                "Starting…"
            };
            Kit::new(cv, te, f, s).text_in(
                Font::Regular,
                size::BODY,
                Rect::new(r.x + p(16.0), r.y, r.w - p(32.0), r.h),
                text,
                c.text_muted,
            );
        }
        for (r, win) in cells.iter().zip(&view.windows) {
            let isz = p(20.0);
            let ir = Rect::new(r.x + p(16.0), r.y + (r.h - isz) / 2, isz, isz);
            match &win.icon {
                Some((iw, ih, rgba)) if rgba.len() == *iw as usize * *ih as usize * 4 => {
                    cv.draw_rgba_scaled(ir, *iw as usize, *ih as usize, rgba)
                }
                _ => app_glyph(cv, s, ir.x + p(3.0), ir.y + p(3.0), c.text_muted),
            }
            let focus_b = Button::secondary("Focus").icon(Icon::Window);
            let close_b = Button::new("Close", Variant::DangerGhost).icon(Icon::Close);
            let (fw, cw) = (self.btn_w(te, f, &focus_b), self.btn_w(te, f, &close_b));
            let close = Rect::new(
                r.right() - p(12.0) - cw,
                r.y + (r.h - p(32.0)) / 2,
                cw,
                p(32.0),
            );
            let focus = Rect::new(close.x - p(6.0) - fw, close.y, fw, close.h);
            let title = if win.title.is_empty() {
                "(untitled)"
            } else {
                &win.title
            };
            {
                let mut k = Kit::new(cv, te, f, s);
                let tx = r.x + p(50.0);
                let tw = focus.x - tx - p(12.0);
                if win.minimized {
                    k.text(
                        Font::Regular,
                        size::BODY,
                        tx,
                        r.y + p(24.0),
                        title,
                        c.text,
                        tw,
                    );
                    k.pill(tx, r.y + p(31.0), "Minimized", Tone::Muted, Lead::None);
                } else {
                    k.text_in(
                        Font::Regular,
                        size::BODY,
                        Rect::new(tx, r.y, tw, r.h),
                        title,
                        c.text,
                    );
                }
            }
            self.btn(cv, te, f, focus, &focus_b, Hit::RailFocus(id, win.id));
            self.btn(cv, te, f, close, &close_b, Hit::RailClose(id, win.id));
        }
        y += rh * n.max(1) as i32 + p(24.0);

        self.caption(cv, te, f, x, y, w, "Launch");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &vec![rh; view.apps.len().max(1)]);
        if view.apps.is_empty() {
            Kit::new(cv, te, f, s).text_in(
                Font::Regular,
                size::BODY,
                Rect::new(cells[0].x + p(16.0), cells[0].y, w - p(32.0), rh),
                "This connection has no apps; add them in its editor.",
                c.text_muted,
            );
        }
        let same =
            |l: &[String], prog: &str| l.iter().any(|p| crate::remoteapp::same_program(p, prog));
        for (i, (r, app)) in cells.iter().zip(&view.apps).enumerate() {
            let hit = Hit::TabLaunch(id, i);
            self.row_hover(cv, *r, hit);
            let hover = self.hover == Some(hit);
            let mut k = Kit::new(cv, te, f, s);
            let d = p(32.0);
            let tile = Rect::new(r.x + p(12.0), r.y + (r.h - d) / 2, d, d);
            k.cv.fill_round(tile, 8.0 * s, c.accent_subtle);
            k.icon_in(Icon::Apps, tile, 16.0, c.accent);
            let (state, tone) = if same(&view.running, &app.program) {
                (Some("Running"), Tone::Success)
            } else if same(&view.starting, &app.program) {
                (Some("Starting"), Tone::Warning)
            } else {
                (None, Tone::Accent)
            };
            let action = if state.is_some() {
                "Start another"
            } else {
                "Start"
            };
            let aw = k.measure(Font::Semi, size::SMALL, action) + p(20.0);
            let pw = state.map_or(0, |t| k.pill_width(t, Lead::Dot) + p(10.0));
            let tx = r.x + p(56.0);
            let tw = r.right() - tx - aw - pw - p(24.0);
            k.text(
                Font::Semi,
                size::BODY,
                tx,
                r.y + p(24.0),
                &app.name,
                c.text,
                tw,
            );
            k.text(
                Font::Regular,
                11.5,
                tx,
                r.y + p(41.0),
                &app.program,
                c.text_muted,
                tw,
            );
            let ar = Rect::new(
                r.right() - p(12.0) - aw,
                r.y + (r.h - p(28.0)) / 2,
                aw,
                p(28.0),
            );
            if hover {
                k.cv.fill_round(ar, radius::CONTROL * s, c.accent_subtle);
            }
            k.text_center(Font::Semi, size::SMALL, ar, action, c.accent);
            if let Some(t) = state {
                k.pill(ar.x - pw, r.y + (r.h - p(20.0)) / 2, t, tone, Lead::Dot);
            }
            self.hits.push((*r, hit));
        }
        self.clip_hits(first_hit, area);
        cv.set_clip(old);
    }

    /// Asks whether to trust the server certificate (first connection, or a
    /// certificate that changed since it was trusted).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn paint_cert_prompt(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        area: Rect,
        id: u64,
        host: &str,
        cp: &CertPrompt,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let w = p(480.0).min(area.w - p(32.0));
        let h = p(316.0);
        let r = Rect::new(
            area.x + (area.w - w) / 2,
            area.y + ((area.h - h) / 2).max(p(16.0)),
            w,
            h,
        );
        let (icon, tone, title) = match (cp.changed, cp.ssh) {
            (true, false) => (
                Icon::ShieldAlert,
                Tone::Danger,
                "The server certificate changed",
            ),
            (true, true) => (
                Icon::ShieldAlert,
                Tone::Danger,
                "The jump host's key changed",
            ),
            (false, false) => (Icon::ShieldCheck, Tone::Accent, "Verify the server"),
            (false, true) => (Icon::ShieldCheck, Tone::Accent, "Verify the jump host"),
        };
        // The prompt's own host: the jump host's, not the RDP server's.
        let host = if cp.ssh { cp.host.as_str() } else { host };
        let line = match (cp.changed, cp.ssh) {
            (true, false) => {
                format!("{host} shows a different certificate than the one you trusted.")
            }
            (true, true) => format!("{host} shows a different SSH key than the one you trusted."),
            (false, false) => {
                format!("First connection to {host}. Check the fingerprint with its admin.")
            }
            (false, true) => {
                format!("First SSH connection to {host}. Check the key fingerprint with its admin.")
            }
        };
        let sub = match (cp.changed, cp.ssh) {
            (true, _) => "A reinstalled server does this, but so does an attack.",
            (false, false) => "Your password is sent only after you trust it.",
            (false, true) => "Nothing is sent to it before you trust it.",
        };
        let x = r.x + p(28.0);
        let tw = r.w - p(56.0);
        {
            let mut k = Kit::new(cv, te, f, s);
            k.dialog(r);
            let d = p(44.0);
            let tile = Rect::new(x, r.y + p(28.0), d, d);
            k.cv.fill_round(tile, 12.0 * s, tone.subtle());
            k.icon_in(icon, tile, 22.0, tone.color());
            let hx = x + d + p(14.0);
            k.text(
                Font::Semi,
                size::HEADING + 1.0,
                hx,
                r.y + p(46.0),
                title,
                c.text,
                r.right() - hx - p(28.0),
            );
            k.text(
                Font::Regular,
                12.0,
                hx,
                r.y + p(65.0),
                host,
                c.text_muted,
                r.right() - hx - p(28.0),
            );
            let mut y = r.y + p(102.0);
            y = k.paragraph(
                Font::Regular,
                12.5,
                x,
                y,
                tw,
                &line,
                c.text_secondary,
                false,
            );
            let color = if cp.changed { c.danger } else { c.text_muted };
            k.text(Font::Regular, 12.0, x, y, sub, color, tw);
            // The fingerprint, 16 bytes per line.
            let fr = Rect::new(x, r.y + p(150.0), tw, p(72.0));
            k.cv.round_border(fr, radius::CONTROL * s, c.border, c.field);
            let cap_y = fr.y + p(20.0);
            let cap = if cp.ssh {
                "SSH KEY FINGERPRINT"
            } else {
                "SHA-256 FINGERPRINT"
            };
            k.caption_text(fr.x + p(14.0), cap_y, cap, c.text_faint);
            // An SSH fingerprint (SHA256:base64) fits one line.
            let split = if cp.ssh { cp.fingerprint.len() } else { 48 };
            let (a, b) = cp.fingerprint.split_at(cp.fingerprint.len().min(split));
            for (i, part) in [a.trim_end_matches(':'), b].iter().enumerate() {
                k.text(
                    Font::Regular,
                    12.0,
                    fr.x + p(14.0),
                    fr.y + p(40.0) + i as i32 * p(18.0),
                    part,
                    c.text,
                    fr.w - p(28.0),
                );
            }
        }
        // Footer: the safe choice is the loud one.
        let by = r.bottom() - p(28.0) - p(36.0);
        let (left, right) = if cp.changed {
            (
                (
                    Button::new("Trust the new one", Variant::DangerGhost).icon(Icon::Unlock),
                    Hit::CertTrust(id),
                ),
                (
                    Button::primary("Don't connect").icon(Icon::Close),
                    Hit::CertRefuse(id),
                ),
            )
        } else {
            (
                (Button::secondary("Cancel"), Hit::CertRefuse(id)),
                (
                    Button::primary("Trust and connect").icon(Icon::ShieldCheck),
                    Hit::CertTrust(id),
                ),
            )
        };
        let rw = self.btn_w(te, f, &right.0);
        let lw = self.btn_w(te, f, &left.0);
        let rx = r.right() - p(28.0) - rw;
        self.btn(cv, te, f, Rect::new(rx, by, rw, p(36.0)), &right.0, right.1);
        self.btn(
            cv,
            te,
            f,
            Rect::new(rx - p(8.0) - lw, by, lw, p(36.0)),
            &left.0,
            left.1,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn paint_ssh_passphrase_prompt(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        area: Rect,
        id: u64,
        sp: &SshPassphrasePrompt,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let w = p(480.0).min(area.w - p(32.0));
        let h = p(300.0);
        let r = Rect::new(
            area.x + (area.w - w) / 2,
            area.y + ((area.h - h) / 2).max(p(16.0)),
            w,
            h,
        );
        let tone = if sp.retry {
            Tone::Warning
        } else {
            Tone::Accent
        };
        let host = if sp.port == crate::ssh_tunnel::PORT {
            sp.host.clone()
        } else {
            format!("{}:{}", sp.host, sp.port)
        };
        let key_desc = format!("Private key: {}", sp.key_file.display());
        let sub = if sp.retry {
            "That passphrase did not unlock the key. Try again."
        } else {
            "Passphrase is kept in memory only for this connection."
        };
        let sub_color = if sp.retry { c.danger } else { c.text_muted };
        let x = r.x + p(28.0);
        let tw = r.w - p(56.0);
        {
            let mut k = Kit::new(cv, te, f, s);
            k.dialog(r);
            let d = p(44.0);
            let tile = Rect::new(x, r.y + p(28.0), d, d);
            k.cv.fill_round(tile, 12.0 * s, tone.subtle());
            k.icon_in(Icon::Key, tile, 22.0, tone.color());
            let hx = x + d + p(14.0);
            k.text(
                Font::Semi,
                size::HEADING + 1.0,
                hx,
                r.y + p(46.0),
                "Unlock SSH jump-host key",
                c.text,
                r.right() - hx - p(28.0),
            );
            k.text(
                Font::Regular,
                12.0,
                hx,
                r.y + p(65.0),
                &host,
                c.text_muted,
                r.right() - hx - p(28.0),
            );
            let mut y = r.y + p(102.0);
            y = k.paragraph(
                Font::Regular,
                12.5,
                x,
                y,
                tw,
                &key_desc,
                c.text_secondary,
                false,
            );
            k.text(Font::Regular, 12.0, x, y, sub, sub_color, tw);
        }
        let field_rect = Rect::new(x, r.y + p(172.0), tw, p(36.0));
        self.text_input_i(
            cv,
            te,
            f,
            field_rect,
            Some(Icon::Key),
            Field::SshPassphrase,
            "Key passphrase",
        );
        let by = r.bottom() - p(28.0) - p(36.0);
        let left = (Button::secondary("Cancel"), Hit::SshPassphraseCancel(id));
        let right = (
            Button::primary("Unlock and connect").icon(Icon::Unlock),
            Hit::SshPassphraseSubmit(id),
        );
        let rw = self.btn_w(te, f, &right.0);
        let lw = self.btn_w(te, f, &left.0);
        let rx = r.right() - p(28.0) - rw;
        self.btn(cv, te, f, Rect::new(rx, by, rw, p(36.0)), &right.0, right.1);
        self.btn(
            cv,
            te,
            f,
            Rect::new(rx - p(8.0) - lw, by, lw, p(36.0)),
            &left.0,
            left.1,
        );
    }

    /// The quick panel: four pages (Sharing, Display, Quality, Session) of
    /// grouped cards, like Windows Settings. Its body scrolls. Docked, the
    /// page switcher leads with the pin beside it; floating, a header with
    /// the page's name, the pin and Close (and the switcher in full
    /// screen, where there is no strip).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn paint_drawer(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        d: Rect,
        id: u64,
        shape: panel::Shape,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        cv.fill(d, pal().bg);
        let old = cv.set_clip(d);
        let volume = self.tab_volume(id);
        let Some(tab) = self.tabs.iter().find(|t| t.id == id) else {
            cv.set_clip(old);
            return;
        };
        let t = TabView {
            clipboard: tab.clipboard,
            sound: tab.sound,
            printers: tab.printers,
            smart_cards: tab.smart_cards,
            display_mode: tab.display_mode,
            scale: tab.scale,
            drives: tab.drives.clone(),
            ports: tab.ports.clone(),
            quality: tab.quality,
            quality_live: tab.quality_live,
            state: tab.state.clone(),
            host: tab.host.clone(),
            win_keys: tab.win_keys,
            keyboard: tab.keyboard,
            keyboard_layout: tab.keyboard_layout,
            speaker: tab.speaker.clone(),
            volume,
            microphone: tab.microphone,
            mic: tab.mic.clone(),
            camera: tab.camera,
            cam: tab.cam.clone(),
            redirected_to: tab.redirected_to.clone(),
            network: tab.network.clone(),
            spanned: tab.spanned,
            detached: tab.detached,
            apps: tab.remote_app.is_some(),
        };
        let x = d.x + p(12.0);
        let w = d.w - p(24.0);

        let mut top = d.y;
        if let panel::Shape::Float { .. } = shape {
            top = self.paint_panel_head(cv, te, f, d);
        }
        // Page switcher
        if matches!(
            shape,
            panel::Shape::Docked | panel::Shape::Float { pages: true }
        ) {
            let pin_w = if shape == panel::Shape::Docked {
                p(36.0) + p(6.0)
            } else {
                0
            };
            let seg = Rect::new(x, top + p(12.0), w - pin_w, p(36.0));
            let pages: Vec<(String, Option<Icon>, bool, Hit)> = panel::PAGES
                .iter()
                .enumerate()
                .map(|(i, (n, icon, _))| {
                    (
                        n.to_string(),
                        Some(*icon),
                        self.drawer_page == i as u8,
                        Hit::DrawerPage(i as u8),
                    )
                })
                .collect();
            self.segmented_i(cv, te, f, seg, &pages);
            if pin_w > 0 {
                let pin = Rect::new(seg.right() + p(6.0), seg.y, p(36.0), p(36.0));
                self.paint_docked_pin(cv, te, f, pin);
            }
            top = seg.bottom();
        }

        let body = Rect::new(d.x, top + p(8.0), d.w, d.bottom() - top - p(8.0));
        self.drawer_area = body;
        let inner = cv.set_clip(body);
        let first_hit = self.hits.len();
        let top = body.y + p(8.0) - self.drawer_scroll;
        let mut y = top;
        match self.drawer_page {
            0 => y = self.page_sharing(cv, te, f, x, y, w, id, &t),
            1 => y = self.page_display(cv, te, f, x, y, w, id, &t),
            2 => y = self.page_quality(cv, te, f, x, y, w, id, &t),
            _ => y = self.page_session(cv, te, f, x, y, w, id, &t),
        }
        self.drawer_content = y - top + p(16.0);
        let max = (self.drawer_content - body.h).max(0);
        self.drawer_scroll = self.drawer_scroll.min(max);
        let mut k = Kit::new(cv, te, f, s);
        k.scrollbar(
            Rect::new(body.x, body.y, body.w + p(4.0), body.h),
            self.drawer_content,
            self.drawer_scroll,
        );
        self.clip_hits(first_hit, body);
        cv.set_clip(inner);
        cv.set_clip(old);
    }

    #[allow(clippy::too_many_arguments)]
    fn page_sharing(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        id: u64,
        t: &TabView,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        // Files with the server first: what is moving now matters most.
        y = self.page_sharing_transfers(cv, te, f, x, y, w, id);
        let rows = [
            (
                Icon::Clipboard,
                "Clipboard",
                "Text, images and files, both ways",
                t.clipboard,
                Hit::Clipboard(id),
            ),
            (
                Icon::Speaker,
                "Sound",
                "Remote audio on this PC",
                t.sound,
                Hit::Sound(id),
            ),
            (
                Icon::Mic,
                "Microphone",
                "This PC's microphone",
                t.microphone,
                Hit::Microphone(id),
            ),
            (
                Icon::Camera,
                "Camera",
                "This PC's cameras",
                t.camera,
                Hit::Camera(id),
            ),
            (
                Icon::Printer,
                "Printers",
                "Local printers in the session",
                t.printers,
                Hit::Printers(id),
            ),
            (
                Icon::SmartCard,
                "Smart cards",
                "Local readers and cards",
                t.smart_cards,
                Hit::SmartCards(id),
            ),
        ];
        let cells = self.card(cv, x, y, w, &[p(56.0); 6]);
        for (r, (icon, label, sub, on, hit)) in cells.iter().zip(rows) {
            self.card_switch_i(cv, te, f, *r, Some(icon), label, sub, on, hit);
        }
        y += 6 * p(56.0) + p(24.0);
        y = self.ports_card(cv, te, f, (x, y, w), &t.ports, 56.0, |i| Hit::Port(id, i));
        if t.sound {
            self.caption(cv, te, f, x, y, w, "Volume");
            y += p(24.0);
            let items: Vec<(String, bool, Hit)> = VOLUME_LEVELS
                .iter()
                .enumerate()
                .map(|(i, &pct)| {
                    let label = if pct == 0 {
                        "Mute".to_string()
                    } else {
                        format!("{pct} %")
                    };
                    (label, t.volume == pct, Hit::TabVolume(id, i))
                })
                .collect();
            self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
            y += p(34.0) + p(20.0);

            let speakers = self.speakers.clone();
            y = self.device_card_tab(
                cv,
                te,
                f,
                x,
                y,
                w,
                "Play sound on",
                "Default output",
                &speakers,
                t.speaker.as_deref(),
                id,
                Hit::TabSpeaker,
            );
        }
        if t.microphone {
            let mics = self.mics.clone();
            y = self.device_card_tab(
                cv,
                te,
                f,
                x,
                y,
                w,
                "Record from",
                "Default microphone",
                &mics,
                t.mic.as_deref(),
                id,
                Hit::TabMic,
            );
        }
        if t.camera {
            let cams = self.cams.clone();
            y = self.device_card_tab(
                cv,
                te,
                f,
                x,
                y,
                w,
                "Share camera",
                "All cameras",
                &cams,
                t.cam.as_deref(),
                id,
                Hit::TabCam,
            );
        }

        self.caption(cv, te, f, x, y, w, "Shared folders");
        y += p(26.0);
        if t.drives.is_empty() {
            let cells = self.card(cv, x, y, w, &[p(48.0)]);
            Kit::new(cv, te, f, s).text_in(
                Font::Regular,
                size::SMALL,
                Rect::new(
                    cells[0].x + p(14.0),
                    cells[0].y,
                    cells[0].w - p(28.0),
                    cells[0].h,
                ),
                "None yet; they show in the remote Explorer.",
                c.text_muted,
            );
            y += p(48.0);
        } else {
            let n = t.drives.len();
            let cells = self.card(cv, x, y, w, &vec![p(54.0); n]);
            for (i, (r, drv)) in cells.iter().zip(&t.drives).enumerate() {
                let close = Rect::new(
                    r.right() - p(40.0),
                    r.y + (r.h - p(28.0)) / 2,
                    p(28.0),
                    p(28.0),
                );
                let mut k = Kit::new(cv, te, f, s);
                k.icon(
                    Icon::Folder,
                    r.x + p(14.0),
                    r.y + (r.h - p(16.0)) / 2,
                    16.0,
                    c.accent,
                );
                let tx = r.x + p(42.0);
                let tw = close.x - tx - p(6.0);
                k.text(Font::Semi, 12.5, tx, r.y + p(23.0), &drv.name, c.text, tw);
                k.text(
                    Font::Regular,
                    11.5,
                    tx,
                    r.y + p(40.0),
                    &drv.path,
                    c.text_muted,
                    tw,
                );
                self.icon_btn(
                    cv,
                    te,
                    f,
                    close,
                    Icon::Close,
                    Variant::DangerGhost,
                    Hit::RemoveDrive(id, i),
                );
            }
            y += n as i32 * p(54.0);
        }
        y += p(12.0);
        self.btn(
            cv,
            te,
            f,
            Rect::new(x, y, w, p(34.0)),
            &Button::secondary("Browse for a folder…").icon(Icon::FolderOpen),
            Hit::BrowseDrive(id),
        );
        y += p(42.0);
        let add = Button::secondary("Add").icon(Icon::Plus);
        let add_w = self.btn_w(te, f, &add);
        self.text_input(
            cv,
            te,
            f,
            Rect::new(x, y, w - add_w - p(6.0), p(32.0)),
            Field::DrivePath,
            r"or type a path, e.g. C:\Share",
        );
        self.btn(
            cv,
            te,
            f,
            Rect::new(x + w - add_w, y, add_w, p(32.0)),
            &add,
            Hit::AddDrive(id),
        );
        y += p(32.0);
        self.hint(cv, te, f, x, y + p(20.0), w, "Sharing switches apply live.");
        y + p(32.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn page_display(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        id: u64,
        t: &TabView,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let full = self.fullscreen;
        let h0 = p(56.0);
        let cells = self.card(cv, x, y, w, &[h0]);
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Fullscreen),
            "Full screen",
            "Ctrl+Alt+Break switches it",
            full,
            Hit::FullScreen,
        );
        y += h0 + p(24.0);

        self.caption(cv, te, f, x, y, w, "Display mode");
        y += p(26.0);
        let modes: Vec<(String, bool, Hit)> = DisplayMode::ALL
            .iter()
            .enumerate()
            .map(|(i, m)| {
                (
                    m.label().to_string(),
                    t.display_mode == *m,
                    Hit::DisplayMode(id, i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &modes);
        y += p(34.0);
        self.hint(cv, te, f, x, y + p(20.0), w, t.display_mode.hint());
        y += p(42.0);

        self.caption(cv, te, f, x, y, w, "Scale");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = std::iter::once("Auto".to_string())
            .chain(SCALES.iter().map(|v| format!("{v} %")))
            .enumerate()
            .map(|(i, text)| {
                let chosen = match (i, t.scale) {
                    (0, None) => true,
                    (i, Some(v)) if i > 0 => SCALES[i - 1] == v,
                    _ => false,
                };
                (text, chosen, Hit::Scale(id, i))
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0);
        let auto = format!(
            "Auto follows this PC's scaling ({} %). Applies live.",
            (self.scale * 100.0).round() as u32
        );
        self.hint(cv, te, f, x, y + p(20.0), w, &auto);
        y + p(32.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn page_quality(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        id: u64,
        t: &TabView,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let q = t.quality;
        // Touch and pen apply live; everything else waits for a logon.
        let fixed = Quality {
            touch: t.quality_live.touch,
            ..q
        };
        if fixed != t.quality_live {
            let r = Rect::new(x, y, w, p(108.0));
            Kit::new(cv, te, f, s).banner(
                r,
                Tone::Accent,
                Icon::Refresh,
                "Reconnect to apply",
                "Quality is fixed when the session logs on.",
            );
            self.btn(
                cv,
                te,
                f,
                Rect::new(r.x + p(42.0), r.y + p(62.0), p(150.0), p(32.0)),
                &Button::primary("Reconnect now").icon(Icon::Refresh),
                Hit::Reconnect(id),
            );
            y += p(108.0) + p(20.0);
        }

        self.caption(cv, te, f, x, y, w, "Connection speed");
        y += p(26.0);
        let subs = [
            "The server measures the link and adapts",
            "Everything on",
            "Everything on, for slower links",
            "No wallpaper or animations",
            "Visual styles only",
            "Plain desktop, least data",
        ];
        let cells = self.card(cv, x, y, w, &[p(50.0); PRESETS.len()]);
        for (i, (r, ((c, name), sub))) in cells.iter().zip(PRESETS.iter().zip(subs)).enumerate() {
            self.card_choice(
                cv,
                te,
                f,
                *r,
                name,
                sub,
                q.connection == *c,
                Hit::TabPreset(id, i),
            );
        }
        y += PRESETS.len() as i32 * p(50.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Colours");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = DEPTHS
            .iter()
            .enumerate()
            .map(|(i, d)| {
                (
                    format!("{d}-bit"),
                    q.color_depth == *d,
                    Hit::TabDepth(id, i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Show");
        y += p(26.0);
        let rows = [
            ("Desktop background", q.wallpaper),
            ("Font smoothing", q.font_smoothing),
            ("Desktop composition", q.composition),
            ("Window contents while dragging", q.window_drag),
            ("Menu and window animations", q.animations),
            ("Visual styles", q.visual_styles),
        ];
        let cells = self.card(cv, x, y, w, &[p(44.0); 6]);
        for (i, (r, (label, on))) in cells.iter().zip(rows).enumerate() {
            self.card_switch(
                cv,
                te,
                f,
                *r,
                label,
                "",
                on,
                Hit::TabExperience(id, i as u8),
            );
        }
        y += 6 * p(44.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Input");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[p(58.0)]);
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Edit),
            "Touch and pen",
            TOUCH_HINT,
            q.touch,
            Hit::TabExperience(id, 6),
        );
        y += p(58.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Graphics");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = ["Bitmaps", "GFX (H.264)"]
            .iter()
            .enumerate()
            .map(|(i, n)| (n.to_string(), q.gfx == (i == 1), Hit::TabGraphics(id, i)))
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0) + p(8.0);
        let cells = self.card(cv, x, y, w, &[p(58.0)]);
        self.card_switch(
            cv,
            te,
            f,
            cells[0],
            "Video redirection",
            video_hint(q.gfx),
            q.video,
            Hit::TabGraphics(id, VIDEO_SWITCH),
        );
        y += p(58.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Compression");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = COMPRESSION
            .iter()
            .enumerate()
            .map(|(i, (key, name))| {
                (
                    name.to_string(),
                    q.compression == *key,
                    Hit::TabCompression(id, i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0);
        self.hint(
            cv,
            te,
            f,
            x,
            y + p(20.0),
            w,
            "Less data on slow links; costs a little CPU.",
        );
        y + p(32.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn page_session(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        id: u64,
        t: &TabView,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let (status, desktop, colours) = match &t.state {
            TabState::Connected { width, height, bpp } => (
                "Connected".to_string(),
                format!("{width} × {height}"),
                format!("{bpp}-bit"),
            ),
            TabState::Connecting => ("Connecting…".into(), "–".into(), "–".into()),
            TabState::Ended(_) => ("Ended".into(), "–".into(), "–".into()),
            TabState::Failed(_) => ("Failed".into(), "–".into(), "–".into()),
        };
        let mut rows = vec![(Icon::Monitor, "Host", t.host.clone())];
        // The server moved the session after logon (MS-RDPBCGR 3.2.5.13).
        if let Some(to) = &t.redirected_to {
            rows.push((Icon::ChevronRight, "Moved to", to.clone()));
        }
        rows.extend([
            (Icon::Info, "Status", status),
            (Icon::Fullscreen, "Desktop", desktop),
            (Icon::Star, "Colours", colours),
            (
                Icon::Sliders,
                "Speed",
                preset_name(t.quality_live.connection).to_string(),
            ),
        ]);
        // The keyboard layout the session logged on with (RDP-32).
        if let Some(l) = t.keyboard_layout {
            rows.push((Icon::Keyboard, "Keyboard", crate::keyboard::layout_name(l)));
        }
        // Network auto-detect results, once the server sent some.
        if let Some(n) = &t.network {
            rows.push((Icon::Network, "Network", n.clone()));
        }
        let count = rows.len();
        let cells = self.card(cv, x, y, w, &vec![p(40.0); count]);
        {
            let mut k = Kit::new(cv, te, f, s);
            for (r, (icon, label, value)) in cells.iter().zip(rows) {
                k.icon(
                    icon,
                    r.x + p(14.0),
                    r.y + (r.h - p(14.0)) / 2,
                    14.0,
                    c.text_faint,
                );
                k.text_in(
                    Font::Regular,
                    12.5,
                    Rect::new(r.x + p(36.0), r.y, p(80.0), r.h),
                    label,
                    c.text_muted,
                );
                let room = r.w - p(124.0);
                k.text_right(
                    Font::Regular,
                    12.5,
                    Rect::new(r.right() - p(14.0) - room, r.y, room, r.h),
                    &value,
                    c.text,
                );
            }
        }
        y += count as i32 * p(40.0) + p(24.0);

        // RDP-56: a switch here, not a key chord the session would want.
        self.caption(cv, te, f, x, y, w, "Statistics");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[p(58.0)]);
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Clock),
            "Show statistics",
            "Latency, frame rate and traffic",
            self.stats_overlay,
            Hit::StatsOverlay,
        );
        y += p(58.0) + p(24.0);
        y = self.page_session_helper(cv, te, f, x, y, w, id);
        y = self.page_helper_update(cv, te, f, x, y, w, id);
        y = self.page_server_graphics(cv, te, f, x, y, w, id);

        self.caption(cv, te, f, x, y, w, "Windows keys (Win, Alt+Tab)");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = WinKeys::ALL
            .iter()
            .enumerate()
            .map(|(i, k)| {
                (
                    k.label().to_string(),
                    t.win_keys == *k,
                    Hit::TabWinKeys(id, i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0) + p(24.0);

        y = self.keyboard_choice(cv, te, f, (x, y, w), t.keyboard, false, |i| {
            Hit::TabKeyboard(id, i)
        });
        // Remote layout keeps the session's layout: after a switch on this
        // PC only a reconnect gives it the new one.
        let local = crate::keyboard::server_layout(crate::keyboard::local_klid());
        if t.keyboard == KeyboardMode::Remote && t.keyboard_layout.is_some_and(|l| l != local) {
            y += p(4.0);
            let r = Rect::new(x, y, w, p(108.0));
            Kit::new(cv, te, f, s).banner(
                r,
                Tone::Accent,
                Icon::Refresh,
                &format!("This PC types {}", crate::keyboard::layout_name(local)),
                "Reconnect to give the session this layout.",
            );
            self.btn(
                cv,
                te,
                f,
                Rect::new(r.x + p(42.0), r.y + p(62.0), p(150.0), p(32.0)),
                &Button::primary("Reconnect now").icon(Icon::Refresh),
                Hit::Reconnect(id),
            );
            y += p(108.0);
        }
        y += p(12.0);

        self.caption(cv, te, f, x, y, w, "Actions");
        y += p(26.0);
        if !t.apps {
            let mut btns: Vec<(Button<'_>, Hit)> = vec![
                (
                    Button::secondary("Send Ctrl+Alt+Del").icon(Icon::Keyboard),
                    Hit::CtrlAltDel(id),
                ),
                (
                    Button::secondary("Send Ctrl+Alt+End").icon(Icon::Keyboard),
                    Hit::CtrlAltEnd(id),
                ),
                (
                    Button::secondary("Copy screenshot").icon(Icon::Copy),
                    Hit::CopyScreenshot(id),
                ),
                (
                    Button::secondary("Save screenshot…").icon(Icon::Download),
                    Hit::SaveScreenshot(id),
                ),
            ];
            if t.detached {
                btns.push((
                    Button::secondary("Re-attach window").icon(Icon::Monitor),
                    Hit::Reattach(id),
                ));
            } else if !t.spanned && matches!(t.state, TabState::Connected { .. }) {
                btns.push((
                    Button::secondary("Detach window").icon(Icon::Window),
                    Hit::Detach(id),
                ));
            }
            for (b, hit) in btns {
                self.btn(cv, te, f, Rect::new(x, y, w, p(34.0)), &b, hit);
                y += p(40.0);
            }
        }
        let half = (w - p(8.0)) / 2;
        self.btn(
            cv,
            te,
            f,
            Rect::new(x, y, half, p(34.0)),
            &Button::secondary("Reconnect").icon(Icon::Refresh),
            Hit::Reconnect(id),
        );
        if matches!(t.state, TabState::Connected { .. } | TabState::Connecting) {
            self.btn(
                cv,
                te,
                f,
                Rect::new(x + w - half, y, half, p(34.0)),
                &Button::new("Disconnect", Variant::DangerGhost).icon(Icon::Power),
                Hit::Disconnect(id),
            );
        }
        y += p(34.0);
        self.key_hints(
            cv,
            te,
            f,
            x,
            y + p(24.0),
            w,
            &[
                KitHint::Keys("Ctrl+Alt+Home"),
                KitHint::Text("gives the keyboard back"),
            ],
        );
        self.key_hints(
            cv,
            te,
            f,
            x,
            y + p(50.0),
            w,
            &[
                KitHint::Keys("Ctrl+Alt+Break"),
                KitHint::Text("full screen"),
            ],
        );
        y + p(64.0)
    }
}

/// The app icon (14 px at 100 %) at (x, y).
fn app_glyph(cv: &mut Canvas, s: f32, x: i32, y: i32, color: u32) {
    crate::icons::draw(cv, Icon::Apps, x as f32, y as f32, 14.0 * s, color);
}
