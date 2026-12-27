//! Tab lifecycle, title bar caption buttons, tab strip, status bar, and expanded sidebar chrome.

use super::*;

impl Ui {
    pub fn tab_mut(&mut self, id: u64) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn active_tab(&self) -> Option<&Tab> {
        self.active
            .and_then(|id| self.tabs.iter().find(|t| t.id == id))
    }

    pub fn open_tab(&mut self, id: u64, name: String, host: String, fit: bool) {
        self.tabs.push(Tab {
            id,
            name,
            host,
            state: TabState::Connecting,
            clipboard: false,
            printers: false,
            sound: false,
            smart_cards: false,
            display_mode: if fit {
                DisplayMode::Resize
            } else {
                DisplayMode::Actual
            },
            scale: None,
            drives: Vec::new(),
            ports: Vec::new(),
            quality: Quality::default(),
            quality_live: Quality::default(),
            cert: None,
            win_keys: WinKeys::default(),
            keyboard: KeyboardMode::default(),
            server_layout: None,
            keyboard_layout: None,
            speaker: None,
            microphone: false,
            mic: None,
            camera: false,
            cam: None,
            recording: false,
            spanned: false,
            detached: false,
            remote_app: None,
            redirected_to: None,
            network: None,
            helper_hint_closed: false,
            helper_hint_shown: false,
            helper_update_closed: false,
            stats: None,
            live: Live::default(),
            helper: HelperView::default(),
            shared: None,
            ssh_passphrase: None,
        });
        // Locked: it waits behind the lock with the others.
        if !self.screen_locked {
            self.active = Some(id);
            self.session_focus = false;
        }
    }

    pub fn close_tab(&mut self, id: u64) {
        let Some(i) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let was_active = self.active == Some(id);
        self.session_ended(id);
        self.tabs.remove(i);
        if was_active {
            self.clear_secret(Field::SshPassphrase);
            self.active = if self.tabs.is_empty() {
                None
            } else {
                Some(self.tabs[i.min(self.tabs.len() - 1)].id)
            };
            self.session_focus = false;
            if self.active_ssh_passphrase_id().is_some() {
                self.focus = Some(Field::SshPassphrase);
            } else if self.focus == Some(Field::SshPassphrase) {
                self.focus = None;
            }
        }
    }

    /// Sidebar rows: the group tree, or a flat list of matches while filtering.
    pub(super) fn rows(&self) -> Vec<Row> {
        let q = self.field(Field::Filter).text.to_lowercase();
        if !q.is_empty() {
            let mut out = Vec::new();
            for (i, c) in self.store.connections.iter().enumerate() {
                let hit = [&c.name, &c.host, &c.user, &c.group]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&q))
                    || c.apps.iter().any(|a| a.name.to_lowercase().contains(&q));
                if hit {
                    self.push_conn(i, 0, &mut out);
                }
            }
            return out;
        }
        let mut out = Vec::new();
        self.tree_rows("", 0, &mut out);
        out
    }

    /// A connection's row, and its apps' rows under it. Apps are listed
    /// whatever the connection opens: "Opens" only decides what Connect
    /// does, each app row always starts its own RemoteApp session.
    fn push_conn(&self, i: usize, depth: usize, out: &mut Vec<Row>) {
        out.push(Row::Conn(i, depth));
        let n = self.store.connections[i].apps.len();
        out.extend((0..n).map(|a| Row::App(i, a)));
    }

    fn tree_rows(&self, path: &str, depth: usize, out: &mut Vec<Row>) {
        for (gi, g) in self.store.groups.iter().enumerate() {
            if g.parent() == path {
                out.push(Row::Group(gi, depth));
                if !self.collapsed.contains(&g.path) {
                    self.tree_rows(&g.path, depth + 1, out);
                }
            }
        }
        for (i, c) in self.store.connections.iter().enumerate() {
            if c.group == path {
                self.push_conn(i, depth, out);
            }
        }
    }

    /// Connections in sidebar order (keyboard Up/Down).
    pub(super) fn visible(&self) -> Vec<usize> {
        self.rows()
            .into_iter()
            .filter_map(|r| match r {
                Row::Conn(i, _) => Some(i),
                Row::Group(..) | Row::App(..) => None,
            })
            .collect()
    }

    /// The status bar: the last message (with a tone dot), the update
    /// button and the renderer note.
    pub(super) fn paint_status(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        bar: Rect,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let mut k = Kit::new(cv, te, f, s);
        let right = format!("{} renderer · damage-only presents", self.renderer);
        let text_w = k.measure(Font::Regular, 11.5, &right);
        let mut rw = text_w + p(14.0);
        k.text_in(
            Font::Regular,
            11.5,
            Rect::new(bar.right() - text_w - p(14.0), bar.y, text_w + 1, bar.h),
            &right,
            c.text_faint,
        );
        let mut update_hit = None;
        if let Some(v) = self.update.clone() {
            let text = if self.update_busy {
                format!("Updating to {v}…")
            } else {
                format!("Update to {v}")
            };
            let b = Button::secondary(&text)
                .icon(Icon::Download)
                .icon_color(c.accent);
            let bw = k.button_width(&b) - p(6.0);
            let r = Rect::new(
                bar.right() - rw - p(12.0) - bw,
                bar.y + p(3.0),
                bw,
                bar.h - p(6.0),
            );
            let hover = self.hover == Some(Hit::Update) && !self.update_busy;
            k.button(
                r,
                &b,
                State {
                    hover,
                    disabled: self.update_busy,
                    ..State::default()
                },
            );
            update_hit = Some(r);
            rw += bw + p(16.0);
        }
        let room = Rect::new(bar.x + p(14.0), bar.y, bar.w - rw - p(40.0), bar.h);
        let cy = bar.y + bar.h / 2;
        if self.keys_to_session() && self.active.is_some() {
            let d = p(14.0);
            k.icon(Icon::Keyboard, room.x, cy - d / 2, 14.0, c.accent);
            let x = room.x + p(22.0);
            let end = k.text_in(
                Font::Regular,
                12.0,
                Rect::new(x, bar.y, room.w - p(22.0), bar.h),
                "Keyboard goes to the remote session",
                c.text_secondary,
            );
            k.hints(
                end + p(6.0),
                cy,
                room.right() - end,
                &[
                    KitHint::Keys("Ctrl+Alt+Home"),
                    KitHint::Text("gives it back"),
                    KitHint::Keys(SESSION_CHORD),
                    KitHint::Text("commands"),
                ],
            );
        } else {
            let (msg, tone) = self
                .message
                .clone()
                .unwrap_or_else(|| ("Ready".into(), Tone::Muted));
            let mut x = room.x;
            if !matches!(tone, Tone::Muted | Tone::Neutral) {
                k.cv.fill_circle((x + p(3.0)) as f32, cy as f32, 3.0 * s, tone.color());
                x += p(14.0);
            }
            let color = match tone {
                Tone::Danger | Tone::Warning => tone.color(),
                _ => c.text_muted,
            };
            k.text_in(
                Font::Regular,
                12.0,
                Rect::new(x, bar.y, room.right() - x, bar.h),
                &msg,
                color,
            );
        }
        if let Some(r) = update_hit {
            self.hits.push((r, Hit::Update));
        }
    }

    pub(super) fn paint_sidebar(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        area: Rect,
        header_right: i32,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let pad = p(12.0);
        let locked = self.store.is_locked();

        // Header in the title row: the hamburger (it folds the sidebar to
        // its rail, where it stays in the same place), the mark and the
        // name; Lock at the right.
        let menu = self.menu_button_rect();
        self.icon_btn(
            cv,
            te,
            f,
            menu,
            Icon::Menu,
            Variant::Ghost,
            Hit::SidebarToggle,
        );
        self.title_controls.push((menu.x, menu.right()));
        // Keep the Home mark and the lock reachable on narrow Mac sidebars.
        let lock = self.store.is_vault() && !locked;
        let left = area.x + p(self.title_insets.left);
        let show_name = left + p(144.0) <= header_right - if lock { p(36.0) } else { pad };
        {
            let mut k = Kit::new(cv, te, f, s);
            k.logo(left + p(52.0), p(9.0), 22.0);
            if show_name {
                let row = Rect::new(left + p(82.0), 0, p(100.0), p(40.0));
                k.text_in(Font::Semi, size::HEADING, row, "Remora", c.text);
            }
        }
        // The mark and the name lead Home.
        let logo_w = if show_name { p(96.0) } else { p(30.0) };
        let logo = Rect::new(left + p(48.0), p(4.0), logo_w, p(32.0));
        self.hits.push((logo, Hit::HomeView(home::HomeHit::Home)));
        self.title_controls.push((logo.x, logo.right()));
        if lock {
            // Narrow: the lock's icon only, clear of the name.
            let b = Button::ghost("Lock").icon(Icon::Lock);
            let bw = self.btn_w(te, f, &b);
            let r = if header_right - pad - bw >= logo.right() {
                let r = Rect::new(header_right - pad - bw + p(4.0), p(6.0), bw, p(28.0));
                self.btn(cv, te, f, r, &b, Hit::Lock);
                r
            } else {
                let r = Rect::new(header_right - pad - p(24.0), p(6.0), p(28.0), p(28.0));
                self.icon_btn(cv, te, f, r, Icon::Lock, Variant::Ghost, Hit::Lock);
                r
            };
            self.title_controls.push((r.x, r.right()));
        }

        // Search, with its shortcut while it is empty.
        let sr = Rect::new(pad, p(48.0), area.w - 2 * pad, p(32.0));
        // Empty and idle it opens the command palette; Ctrl+F filters the
        // list in place.
        let launcher = !locked
            && self.field(Field::Filter).text.is_empty()
            && self.focus != Some(Field::Filter);
        let placeholder = if locked {
            "Locked"
        } else if launcher {
            ""
        } else {
            "Filter connections"
        };
        self.text_input_i(
            cv,
            te,
            f,
            sr,
            Some(Icon::Search),
            Field::Filter,
            placeholder,
        );
        if launcher {
            let mut k = Kit::new(cv, te, f, s);
            let kw = k.keys_width("Ctrl+K");
            let kx = sr.right() - p(8.0) - kw;
            k.keys(kx, sr.y + (sr.h - p(18.0)) / 2, "Ctrl+K");
            // The placeholder ends before the key caps, whole.
            let tx = sr.x + p(33.0);
            let room = Rect::new(tx, sr.y, kx - p(6.0) - tx, sr.h);
            let text = ["Search or run a command…", "Search or run…", "Search…"]
                .into_iter()
                .find(|t| k.measure(Font::Regular, FIELD_TEXT, t) <= room.w)
                .unwrap_or("");
            k.text_in(Font::Regular, FIELD_TEXT, room, text, c.text_faint);
            self.hits.push((sr, Hit::Palette));
        }

        let mut list_top = p(96.0);
        if !locked {
            let b = Button::secondary("New connection")
                .icon(Icon::Plus)
                .icon_color(c.accent);
            self.btn(
                cv,
                te,
                f,
                Rect::new(pad, p(90.0), area.w - 2 * pad, p(34.0)),
                &b,
                Hit::New,
            );
            self.caption_action(
                cv,
                te,
                f,
                pad,
                p(140.0),
                area.w - 2 * pad,
                "Connections",
                "+ Group",
                Hit::NewGroup,
            );
            list_top = p(164.0);
        }

        // Footer: Settings and the theme switch.
        let foot = p(52.0);
        let fy = area.bottom() - foot;
        cv.fill(Rect::new(0, fy, area.w, 1), c.divider);
        let settings_on = self.settings_open && self.active.is_none();
        let b = Button::new(
            "Settings",
            if settings_on {
                Variant::Secondary
            } else {
                Variant::Ghost
            },
        )
        .icon(Icon::Gear);
        let bw = self.btn_w(te, f, &b);
        self.btn(
            cv,
            te,
            f,
            Rect::new(pad - p(4.0), fy + p(10.0), bw, p(32.0)),
            &b,
            Hit::OpenSettings,
        );
        let (icon, label) = if c.dark {
            (Icon::Sun, "Light")
        } else {
            (Icon::Moon, "Dark")
        };
        let b = Button::ghost(label).icon(icon);
        let bw = self.btn_w(te, f, &b);
        self.btn(
            cv,
            te,
            f,
            Rect::new(area.right() - pad - bw + p(4.0), fy + p(10.0), bw, p(32.0)),
            &b,
            Hit::ThemeToggle,
        );

        let list = Rect::new(0, list_top, area.w, fy - list_top);
        let old = cv.set_clip(list);
        let rows = self.rows();
        if self.store.connections.is_empty() && self.store.groups.is_empty() {
            let (title, sub) = if locked {
                ("Locked", "Unlock to see your connections.")
            } else {
                (
                    "No connections yet",
                    "New connection adds one; Save keeps it.",
                )
            };
            let mut k = Kit::new(cv, te, f, s);
            let x = pad + p(4.0);
            k.text(
                Font::Semi,
                size::BODY,
                x,
                list.y + p(18.0),
                title,
                c.text_secondary,
                list.w - 2 * pad,
            );
            k.paragraph(
                Font::Regular,
                size::SMALL,
                x,
                list.y + p(38.0),
                list.w - 2 * pad - p(8.0),
                sub,
                c.text_muted,
                false,
            );
        } else if rows.is_empty() {
            let mut k = Kit::new(cv, te, f, s);
            let x = pad + p(4.0);
            k.text(
                Font::Regular,
                size::BODY,
                x,
                list.y + p(18.0),
                "No match.",
                c.text_muted,
                list.w,
            );
        }
        let home = self.active.is_none() && !self.settings_open;
        let open_group = self.group_edit.clone().flatten();
        let mut y = list.y;
        let mut app_line: Option<(i32, i32)> = None;
        for row in rows {
            if y > list.bottom() {
                break;
            }
            match row {
                Row::Group(gi, depth) => {
                    app_line = None;
                    let indent = depth as i32 * p(14.0);
                    let r = Rect::new(p(8.0), y, area.w - p(16.0), p(32.0));
                    y += r.h + p(2.0);
                    let g = &self.store.groups[gi];
                    let (path, name) = (g.path.clone(), g.name().to_string());
                    let count = self.store.members(&path).count().to_string();
                    let color = theme::group_solid(self.store.group_color(&path));
                    let hovered = matches!(self.hover, Some(Hit::GroupRow(h) | Hit::GroupToggle(h)) if h == gi);
                    let chosen = home && open_group.as_deref() == Some(path.as_str());
                    if chosen {
                        cv.fill_round(r, radius::CONTROL * s, c.selected);
                        cv.fill_round(
                            Rect::new(r.x, r.y + p(8.0), p(3.0), r.h - p(16.0)),
                            1.5 * s,
                            c.accent,
                        );
                    } else if hovered {
                        cv.fill_round(r, radius::CONTROL * s, c.surface_hover);
                    }
                    let open = !self.collapsed.contains(&path);
                    let mut k = Kit::new(cv, te, f, s);
                    let cx = r.x + indent + p(6.0);
                    let chev = if open {
                        Icon::ChevronDown
                    } else {
                        Icon::ChevronRight
                    };
                    k.icon(chev, cx, r.y + (r.h - p(14.0)) / 2, 14.0, c.text_faint);
                    k.cv.fill_circle(
                        (cx + p(28.0)) as f32,
                        (r.y + r.h / 2) as f32,
                        4.0 * s,
                        color,
                    );
                    let cw = k.measure(Font::Regular, size::SMALL, &count);
                    let nx = cx + p(40.0);
                    let name_color = if chosen { c.text } else { c.text_secondary };
                    let base = k.baseline(Font::Semi, size::SMALL + 0.5, r);
                    k.text(
                        Font::Semi,
                        size::SMALL + 0.5,
                        nx,
                        base,
                        &name,
                        name_color,
                        r.right() - nx - cw - p(20.0),
                    );
                    k.text_right(
                        Font::Regular,
                        size::SMALL,
                        Rect::new(r.x, r.y, r.w - p(12.0), r.h),
                        &count,
                        c.text_faint,
                    );
                    self.hits.push((r.intersect(list), Hit::GroupRow(gi)));
                    self.hits.push((
                        Rect::new(r.x, r.y, indent + p(26.0), r.h).intersect(list),
                        Hit::GroupToggle(gi),
                    ));
                }
                Row::Conn(i, depth) => {
                    let indent = depth as i32 * p(14.0);
                    let r = Rect::new(p(8.0) + indent, y, area.w - p(16.0) - indent, p(48.0));
                    y += r.h + p(2.0);
                    self.paint_connection_row(cv, te, f, r, list, i, home);
                    app_line = Some((r.x + p(24.0), r.bottom()));
                }
                Row::App(ci, ai) => {
                    let (lx, top) = app_line.unwrap_or((p(32.0), y));
                    let r = Rect::new(lx + p(12.0), y, area.w - p(8.0) - lx - p(12.0), p(30.0));
                    y += r.h + p(2.0);
                    // The tree line from the connection's avatar.
                    cv.fill(Rect::new(lx, top, 1, r.y + r.h / 2 - top), c.border_strong);
                    cv.fill(Rect::new(lx, r.y + r.h / 2, p(8.0), 1), c.border_strong);
                    app_line = Some((lx, r.y + r.h / 2));
                    self.paint_app_row(cv, te, f, r, list, ci, ai);
                }
            }
        }
        cv.set_clip(old);
    }

    /// An app under its connection: a click launches it.
    #[allow(clippy::too_many_arguments)]
    fn paint_app_row(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        list: Rect,
        ci: usize,
        ai: usize,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let hit = Hit::AppRow(ci, ai);
        let hover = self.hover == Some(hit);
        if hover {
            cv.fill_round(r, radius::CONTROL * s, c.surface_hover);
        }
        let conn = &self.store.connections[ci];
        let (name, program) = (conn.apps[ai].name.clone(), conn.apps[ai].program.clone());
        let dot = self.app_dot(&conn.name, &conn.host, &program);
        let mut k = Kit::new(cv, te, f, s);
        let ic = if hover { c.accent } else { c.text_muted };
        k.icon(
            Icon::Apps,
            r.x + p(8.0),
            r.y + (r.h - p(14.0)) / 2,
            14.0,
            ic,
        );
        let text_w = r.w - p(40.0) - if dot.is_some() { p(16.0) } else { 0 };
        let base = k.baseline(Font::Regular, 12.5, r);
        let tc = if hover { c.text } else { c.text_secondary };
        k.text(Font::Regular, 12.5, r.x + p(30.0), base, &name, tc, text_w);
        if let Some(color) = dot {
            k.cv.fill_circle(
                (r.right() - p(14.0)) as f32,
                (r.y + r.h / 2) as f32,
                3.5 * s,
                color,
            );
        }
        self.hits.push((r.intersect(list), hit));
    }

    /// Green while the app has windows open, amber while it starts.
    fn app_dot(&self, name: &str, host: &str, program: &str) -> Option<u32> {
        let same = |l: &[String]| l.iter().any(|p| crate::remoteapp::same_program(p, program));
        let mut out = None;
        for t in self
            .tabs
            .iter()
            .filter(|t| t.name == name && t.host == host)
        {
            let Some(v) = &t.remote_app else { continue };
            let live = matches!(t.state, TabState::Connected { .. } | TabState::Connecting);
            if live && same(&v.running) {
                return Some(pal().success);
            }
            if live && same(&v.starting) {
                out = Some(pal().warning);
            }
        }
        out
    }

    /// A saved connection: avatar in its group's colour with a live dot,
    /// name, host and user; Connect and Edit appear on hover.
    #[allow(clippy::too_many_arguments)]
    fn paint_connection_row(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        list: Rect,
        i: usize,
        home: bool,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let hit = Hit::Row(i);
        let hovered = matches!(self.hover, Some(Hit::Row(h) | Hit::RowConnect(h)) if h == i);
        let chosen = home && self.selected == Some(i) && self.group_edit.is_none();
        let row_bg = if chosen {
            cv.fill_round(r, radius::CONTROL * s, c.selected);
            cv.fill_round(
                Rect::new(r.x, r.y + p(12.0), p(3.0), r.h - p(24.0)),
                1.5 * s,
                c.accent,
            );
            c.selected
        } else if hovered {
            cv.fill_round(r, radius::CONTROL * s, c.surface_hover);
            c.surface_hover
        } else {
            c.bg_sidebar
        };
        let conn = self.store.resolve(&self.store.connections[i]);
        let color = self.store.connection_color(&self.store.connections[i]);
        let dot = self.connection_dot(&conn);
        let pinned = self.store.connections[i].pinned;
        let actions = if hovered {
            p(94.0)
        } else if pinned {
            p(18.0)
        } else {
            0
        };
        let mut k = Kit::new(cv, te, f, s);
        let d = p(32.0);
        k.avatar(
            Rect::new(r.x + p(8.0), r.y + (r.h - d) / 2, d, d),
            &conn.name,
            color,
            dot,
            row_bg,
        );
        let tx = r.x + p(50.0);
        let text_w = r.right() - tx - p(10.0) - actions;
        k.text(
            Font::Semi,
            size::BODY,
            tx,
            r.y + p(21.0),
            &conn.name,
            c.text,
            text_w,
        );
        let sub = match (
            conn.port == conn.protocol.default_port(),
            conn.user.is_empty(),
        ) {
            (true, true) => conn.host.clone(),
            (true, false) => format!("{} · {}", conn.host, conn.user),
            (false, true) => format!("{}:{}", conn.host, conn.port),
            (false, false) => format!("{}:{} · {}", conn.host, conn.port, conn.user),
        };
        k.text(
            Font::Regular,
            11.5,
            tx,
            r.y + p(37.0),
            &sub,
            c.text_muted,
            text_w,
        );
        if pinned && !hovered {
            k.icon(
                Icon::StarFilled,
                r.right() - p(24.0),
                r.y + (r.h - p(12.0)) / 2,
                12.0,
                c.warning,
            );
        }
        self.hits.push((r.intersect(list), hit));
        if hovered {
            let b = p(28.0);
            let y = r.y + (r.h - b) / 2;
            let edit = Rect::new(r.right() - p(6.0) - b, y, b, b);
            let play = Rect::new(edit.x - p(2.0) - b, y, b, b);
            let star = Rect::new(play.x - p(2.0) - b, y, b, b);
            self.star_btn(cv, te, f, star.intersect(list), i);
            self.icon_btn(
                cv,
                te,
                f,
                play.intersect(list),
                Icon::Play,
                Variant::Ghost,
                Hit::RowConnect(i),
            );
            self.icon_btn(
                cv,
                te,
                f,
                edit.intersect(list),
                Icon::Edit,
                Variant::Ghost,
                hit,
            );
        }
    }

    pub(super) fn connection_dot(&self, conn: &Connection) -> Option<u32> {
        let mut out = None;
        for t in self
            .tabs
            .iter()
            .filter(|t| t.name == conn.name && t.host == conn.host)
        {
            match t.state {
                TabState::Connected { .. } => return Some(pal().success),
                TabState::Connecting => out = Some(pal().warning),
                _ => {}
            }
        }
        out
    }

    /// The colour of a session tab's avatar: its saved connection's.
    pub(super) fn tab_color(&self, name: &str, host: &str) -> usize {
        self.store
            .connections
            .iter()
            .find(|c| c.name == name && c.host == host)
            .map_or_else(
                || theme::color_for_name(name),
                |c| self.store.connection_color(c),
            )
    }

    pub(super) fn paint_tabs(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        strip: Rect,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let left = p(self.title_insets.left);
        let mut right = strip.right() - p(self.title_insets.right);
        self.title_bar = Rect::new(left, 0, right - left, strip.bottom());
        let mac = self.title_insets.left > 0.0 || self.title_insets.right > 0.0;
        if self.custom_frame {
            let cw = 3 * p(46.0);
            self.caption = Rect::new(strip.right() - cw, strip.y, cw, strip.h - 1);
            right = self.caption.x - p(8.0);
            self.paint_caption(cv);
        } else if mac {
            // Leave a drag target even with enough sessions to fill the row.
            right -= p(36.0);
        }
        let mut x = strip.x + p(8.0);
        let y = strip.y + p(6.0);
        let th = strip.bottom() - y;

        // Collapse the Connections label to its Home icon before losing a
        // session to the space reserved for the native buttons and dragging.
        let label = "Connections";
        let full = te.measure(f.ui, size::BODY * s, label) as i32 + p(48.0);
        let min_width = p(72.0);
        let pitch = (min_width + p(4.0)).max(1);
        let room = right - x - full - p(4.0) - p(6.0);
        let compact =
            mac && !self.screen_locked && self.tabs.len() > (room.max(0) / p(94.0).max(1)) as usize;
        let tw = if compact { p(43.0) } else { full };
        let r = Rect::new(x, y, tw, th);
        let home = self.active.is_none();
        self.tab_shape(cv, r, home, self.hover == Some(Hit::Home));
        {
            let mut k = Kit::new(cv, te, f, s);
            let (ic, tc) = if home {
                (c.accent, c.text)
            } else {
                (c.text_muted, c.text_secondary)
            };
            let body = Rect::new(r.x, r.y, r.w, r.h - p(2.0));
            k.icon(
                Icon::Home,
                r.x + p(14.0),
                body.y + (body.h - p(15.0)) / 2,
                15.0,
                ic,
            );
            if !compact {
                let font = if home { Font::Semi } else { Font::Regular };
                k.text_in(
                    font,
                    size::BODY,
                    Rect::new(r.x + p(36.0), body.y, r.w - p(40.0), body.h),
                    label,
                    tc,
                );
            }
        }
        self.hits.push((r, Hit::Home));
        self.title_controls.push((r.x, r.right()));
        x += tw + p(4.0);

        let tabs: Vec<(u64, String, String, u32)> = self
            .tabs
            .iter()
            // Locked: the open sessions are not shown, not even by name.
            .filter(|_| !self.screen_locked)
            .map(|t| (t.id, t.name.clone(), t.host.clone(), t.state.tone().color()))
            .collect();
        let avail = right - x - p(6.0);
        if tabs.is_empty() {
            return;
        }
        // On Mac, compact crowded tabs before hiding any. If even the
        // minimum widths won't fit, slide the visible range to the active tab.
        let (first, each) = if mac {
            let slots = (avail / pitch).max(1) as usize;
            let first = tabs
                .iter()
                .position(|t| Some(t.0) == self.active)
                .map_or(0, |i| (i + 1).saturating_sub(slots));
            let count = tabs.len().min(slots) as i32;
            (first, (avail / count - p(4.0)).clamp(min_width, p(220.0)))
        } else {
            (
                0,
                (avail / tabs.len() as i32 - p(4.0)).clamp(p(96.0), p(220.0)),
            )
        };
        for (id, name, host, dot) in tabs.into_iter().skip(first) {
            if x + p(70.0) > right {
                break;
            }
            let r = Rect::new(x, y, each.min(right - x), th);
            self.title_controls.push((r.x, r.right()));
            let active = self.active == Some(id);
            let hover_tab = matches!(self.hover, Some(Hit::Tab(h) | Hit::CloseTab(h)) if h == id);
            self.tab_shape(cv, r, active, self.hover == Some(Hit::Tab(id)));
            let body = Rect::new(r.x, r.y, r.w, r.h - p(2.0));
            let color = self.tab_color(&name, &host);
            let ring = if active {
                c.bg
            } else if self.hover == Some(Hit::Tab(id)) {
                c.surface_hover
            } else {
                c.bg_sidebar
            };
            let show_close = active || hover_tab;
            // In a narrow tab the avatar and close button would leave space
            // for only an ellipsis. Keep the status dot and give the name room.
            let narrow = mac && r.w < p(104.0);
            let close = Rect::new(
                r.right() - p(if narrow { 22.0 } else { 30.0 }),
                body.y + (body.h - p(22.0)) / 2,
                p(22.0),
                p(22.0),
            );
            {
                let mut k = Kit::new(cv, te, f, s);
                let tx = if narrow {
                    k.cv.fill_circle(
                        (r.x + p(7.0)) as f32,
                        (body.y + body.h / 2) as f32,
                        3.0 * s,
                        dot,
                    );
                    r.x + p(13.0)
                } else {
                    let d = p(18.0);
                    k.avatar(
                        Rect::new(r.x + p(10.0), body.y + (body.h - d) / 2, d, d),
                        &name,
                        color,
                        Some(dot),
                        ring,
                    );
                    r.x + p(36.0)
                };
                let end = if show_close {
                    close.x - if narrow { 0 } else { p(4.0) }
                } else {
                    r.right() - p(12.0)
                };
                let (font, tc) = if active {
                    (Font::Semi, c.text)
                } else {
                    (Font::Regular, c.text_secondary)
                };
                let size = if !narrow {
                    size::BODY
                } else if r.w < p(90.0) {
                    size::CAPTION
                } else {
                    size::SMALL
                };
                k.text_in(
                    font,
                    size,
                    Rect::new(tx, body.y, end - tx, body.h),
                    &name,
                    tc,
                );
            }
            self.hits.push((r, Hit::Tab(id)));
            if show_close {
                self.icon_btn(
                    cv,
                    te,
                    f,
                    close,
                    Icon::Close,
                    Variant::Ghost,
                    Hit::CloseTab(id),
                );
            } else {
                self.hits.push((close, Hit::CloseTab(id)));
            }
            x += r.w + p(4.0);
        }
    }

    /// Windows 11 caption buttons (46 px each at 100 %), drawn like the
    /// system's: minimise, maximise/restore, close with a red hover.
    fn paint_caption(&mut self, cv: &mut Canvas) {
        let r = self.caption;
        let s = self.scale;
        let c = pal();
        let bw = r.w / 3;
        let line = (1.0 * s).round().max(1.0) as i32;
        let g = (5.0 * s).round() as i32;
        for i in 0..3 {
            let x = r.x + i * bw;
            let b = Rect::new(x, r.y, if i == 2 { r.right() - x } else { bw }, r.h);
            let (hover, pressed) = match i {
                1 => self.max_state,
                0 => (
                    self.hover == Some(Hit::WinMinimize),
                    self.press == Some(Hit::WinMinimize),
                ),
                _ => (
                    self.hover == Some(Hit::WinClose),
                    self.press == Some(Hit::WinClose),
                ),
            };
            let idle = if self.window_active {
                c.text_secondary
            } else {
                c.text_faint
            };
            let (fill, glyph) = match (i, hover, pressed && hover) {
                (2, true, true) => (c.close_pressed, c.on_solid),
                (2, true, false) => (c.close_hover, c.on_solid),
                (_, true, true) => (c.surface_pressed, c.text),
                (_, true, false) => (c.surface_hover, c.text),
                _ => (c.bg_sidebar, idle),
            };
            cv.fill(b, fill);
            let (cx, cy) = (b.x + b.w / 2, b.y + b.h / 2);
            match i {
                0 => cv.fill(Rect::new(cx - g, cy, 2 * g, line), glyph),
                1 if self.maximized => {
                    let k = (2.0 * s).round() as i32;
                    // Back window: only its top and right edges show.
                    cv.fill(Rect::new(cx - g + k, cy - g, 2 * g - k, line), glyph);
                    cv.fill(Rect::new(cx + g - line, cy - g, line, 2 * g - k), glyph);
                    let front = Rect::new(cx - g, cy - g + k, 2 * g - k, 2 * g - k);
                    cv.fill(front, fill);
                    cv.stroke_rect(front, glyph);
                }
                1 => cv.stroke_rect(Rect::new(cx - g, cy - g, 2 * g, 2 * g), glyph),
                _ => {
                    let (fx, fy, fs) = (cx as f32, cy as f32, g as f32);
                    let w = s.max(1.0);
                    cv.stroke(&[(fx - fs, fy - fs), (fx + fs, fy + fs)], w, glyph);
                    cv.stroke(&[(fx - fs, fy + fs), (fx + fs, fy - fs)], w, glyph);
                }
            }
            match i {
                0 => self.hits.push((b, Hit::WinMinimize)),
                2 => self.hits.push((b, Hit::WinClose)),
                _ => {}
            }
        }
    }

    /// Where the title row's controls are, for the frame hook.
    pub fn title_geometry(&self) -> TitleGeometry {
        let c = self.caption;
        let bw = c.w / 3;
        TitleGeometry {
            height: self.title_bar.h,
            controls: self.title_controls.clone(),
            buttons_left: if c.is_empty() { i32::MAX } else { c.x },
            max_button: (c.x + bw, c.x + 2 * bw),
        }
    }

    /// A tab: the active one is a raised shape that opens into the content
    /// panel below; others show a soft chip on hover.
    fn tab_shape(&self, cv: &mut Canvas, r: Rect, active: bool, hover: bool) {
        let s = self.scale;
        let c = pal();
        let rad = 8.0 * s;
        if active {
            // Down to the panel's top edge (one row below the strip), which
            // it replaces, so tab and panel are one surface.
            let old = cv.set_clip(Rect::new(r.x, r.y, r.w, r.h + 1).intersect(cv.clip()));
            cv.round_border(
                Rect::new(r.x, r.y, r.w, r.h + (12.0 * s) as i32),
                rad,
                c.border,
                c.bg,
            );
            cv.set_clip(old);
        } else if hover {
            cv.fill_round(
                Rect::new(r.x, r.y, r.w, r.h - (5.0 * s) as i32),
                radius::CONTROL * s,
                c.surface_hover,
            );
        }
    }
}
