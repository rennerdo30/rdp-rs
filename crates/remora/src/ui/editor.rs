//! The connection and group editor pages, form validation, and launch helpers.

use super::*;

pub(super) const APP_PROGRAM_PLACEHOLDER: &str = r"Program: ||Ledger or C:\Tools\app.exe";
pub(super) const APP_PROGRAM_EMPTY_ERR: &str =
    r"Type the program first: a published name like ||Ledger, or a path like C:\Tools\app.exe.";

const UDP_HINT: &str = "Graphics and sound over UDP when the server offers it; TCP if UDP fails";

/// Fields cleared for a new connection or group.
const FORM: [Field; 18] = [
    Field::Name,
    Field::Host,
    Field::Port,
    Field::User,
    Field::Password,
    Field::GroupPath,
    Field::Gateway,
    Field::GatewayUser,
    Field::GatewayPassword,
    Field::AlternateShell,
    Field::WorkingDir,
    Field::AppProgram,
    Field::AppName,
    Field::AppArgs,
    Field::AppDir,
    Field::HelperFingerprint,
    Field::Jump,
    Field::SshKey,
];

impl Ui {
    pub(super) fn select(&mut self, i: usize) {
        let Some(c) = self.store.connections.get(i).cloned() else {
            return;
        };
        self.selected = Some(i);
        self.group_edit = None;
        self.home.showing = false;
        self.field_mut(Field::Name).set(&c.name);
        self.field_mut(Field::Host).set(&c.host);
        self.field_mut(Field::Port).set(&c.port.to_string());
        self.field_mut(Field::User).set(&c.user);
        self.clear_secret(Field::Password);
        self.field_mut(Field::GroupPath).set(&c.group);
        self.field_mut(Field::Gateway).set(&c.gateway);
        self.field_mut(Field::GatewayUser).set(&c.gateway_user);
        self.clear_secret(Field::GatewayPassword);
        self.field_mut(Field::AlternateShell)
            .set(&c.alternate_shell);
        self.field_mut(Field::WorkingDir).set(&c.working_dir);
        self.field_mut(Field::Jump).set(&c.jump);
        self.field_mut(Field::SshKey).set(&c.ssh_key);
        self.protocol = c.protocol;
        self.field_mut(Field::HelperFingerprint)
            .set(c.options.helper.fingerprint.as_deref().unwrap_or(""));
        self.kerberos = c.kerberos;
        self.legacy_security = c.legacy_security;
        self.admin_console = c.admin_console;
        self.gateway_rpc = c.gateway_rpc;
        self.size = size_index(c.width, c.height);
        self.opts = c.options.clone();
        self.opens = c.opens;
        self.apps = c.apps.clone();
        for f in [
            Field::AppProgram,
            Field::AppName,
            Field::AppArgs,
            Field::AppDir,
        ] {
            self.field_mut(f).set("");
        }
        self.save_password = c.password.is_some() || c.gateway_password.is_some();
        self.inherit = c.inherit;
        self.focus = Some(if c.protocol == Protocol::Ssh {
            Field::Host
        } else {
            Field::Password
        });
    }

    pub(super) fn select_group(&mut self, gi: usize) {
        let Some(g) = self.store.groups.get(gi).cloned() else {
            return;
        };
        self.selected = None;
        self.home.showing = false;
        self.group_edit = Some(Some(g.path.clone()));
        for f in FORM {
            self.field_mut(f).set("");
        }
        self.clear_secret(Field::Password);
        self.clear_secret(Field::GatewayPassword);
        self.field_mut(Field::Name).set(g.name());
        self.field_mut(Field::GroupPath).set(g.parent());
        self.field_mut(Field::User).set(&g.user);
        self.field_mut(Field::Gateway).set(&g.gateway);
        self.field_mut(Field::GatewayUser).set(&g.gateway_user);
        self.field_mut(Field::Jump).set(&g.jump);
        self.field_mut(Field::SshKey).set(&g.ssh_key);
        self.kerberos = g.kerberos;
        self.admin_console = false;
        self.gateway_rpc = g.gateway_rpc;
        self.group_color = g.color;
        self.size = size_index(g.width, g.height);
        self.opts = g.options.clone();
        self.save_password = g.password.is_some() || g.gateway_password.is_some();
        self.inherit = g.inherit;
        self.focus = None;
    }

    /// The group a new connection or group goes into: the open group, or
    /// the group of the selected connection.
    pub(super) fn context_group(&self) -> String {
        match &self.group_edit {
            Some(Some(path)) => path.clone(),
            Some(None) => normalize_path(&self.field(Field::GroupPath).text),
            None => self
                .selected
                .and_then(|i| self.store.connections.get(i))
                .map(|c| c.group.clone())
                .unwrap_or_default(),
        }
    }

    /// A new connection; inside a group it inherits everything to start with.
    pub(super) fn new_connection_in(&mut self, group: &str) {
        self.selected = None;
        self.home.showing = false;
        self.group_edit = None;
        for f in FORM {
            self.field_mut(f).set("");
        }
        self.clear_secret(Field::Password);
        self.clear_secret(Field::GatewayPassword);
        self.field_mut(Field::Port).set("3389");
        self.field_mut(Field::GroupPath).set(group);
        self.protocol = Protocol::Rdp;
        self.legacy_security = false;
        self.admin_console = false;
        self.size = 0;
        self.opts = SessionOptions::default();
        self.opens = Opens::Desktop;
        self.apps.clear();
        self.save_password = false;
        self.inherit = if group.is_empty() {
            Inherit::default()
        } else {
            Inherit::ALL
        };
        self.focus = Some(Field::Host);
    }

    pub(super) fn new_group(&mut self) {
        let parent = self.context_group();
        self.selected = None;
        self.home.showing = false;
        self.group_edit = Some(None);
        self.group_color = None;
        for f in FORM {
            self.field_mut(f).set("");
        }
        self.clear_secret(Field::Password);
        self.clear_secret(Field::GatewayPassword);
        self.admin_console = false;
        self.field_mut(Field::GroupPath).set(&parent);
        self.size = 0;
        self.opts = SessionOptions::default();
        self.save_password = false;
        self.inherit = if parent.is_empty() {
            Inherit::default()
        } else {
            Inherit::ALL
        };
        self.focus = Some(Field::Name);
    }

    /// The saved password of the edited connection or group.
    fn own_password(&self) -> Option<&String> {
        match &self.group_edit {
            Some(Some(path)) => self
                .store
                .group_index(path)
                .and_then(|i| self.store.groups[i].password.as_ref()),
            Some(None) => None,
            None => self
                .selected
                .and_then(|i| self.store.connections.get(i))
                .and_then(|c| c.password.as_ref()),
        }
    }

    /// The password to store: what was typed, else the saved one (vault only).
    fn form_password(&self, inherited: bool) -> Option<String> {
        if inherited {
            return self.own_password().cloned();
        }
        if !(self.save_password && self.store.is_vault()) {
            return None;
        }
        let typed = &self.field(Field::Password).text;
        if typed.is_empty() {
            self.own_password().cloned()
        } else {
            Some(typed.clone())
        }
    }

    /// The saved RD Gateway password of the edited connection or group.
    fn own_gateway_password(&self) -> Option<&String> {
        match &self.group_edit {
            Some(Some(path)) => self
                .store
                .group_index(path)
                .and_then(|i| self.store.groups[i].gateway_password.as_ref()),
            Some(None) => None,
            None => self
                .selected
                .and_then(|i| self.store.connections.get(i))
                .and_then(|c| c.gateway_password.as_ref()),
        }
    }

    /// The RD Gateway password to store: what was typed, else the saved one (vault only).
    fn form_gateway_password(&self, inherited: bool) -> Option<String> {
        if inherited {
            return self.own_gateway_password().cloned();
        }
        if !(self.save_password && self.store.is_vault()) {
            return None;
        }
        let typed = &self.field(Field::GatewayPassword).text;
        if typed.is_empty() {
            self.own_gateway_password().cloned()
        } else {
            Some(typed.clone())
        }
    }

    /// Inherit choices for the typed group path (nothing at the top level).
    pub(super) fn form_inherit(&self) -> Inherit {
        if normalize_path(&self.field(Field::GroupPath).text).is_empty() {
            Inherit::default()
        } else {
            self.inherit
        }
    }

    fn form_size(&self) -> (u16, u16) {
        if self.size == 0 {
            (0, 0)
        } else {
            SIZES[self.size - 1]
        }
    }

    pub(super) fn form(&self) -> Result<Connection, String> {
        let host = self.field(Field::Host).text.trim().to_string();
        if host.is_empty() {
            return Err("Enter a host name or address.".into());
        }
        let ssh = self.protocol == Protocol::Ssh;
        let port = match self.field(Field::Port).text.trim() {
            "" => self.protocol.default_port(),
            p => p
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| format!("Port {p:?} is not a number from 1 to 65535."))?,
        };
        let inherit = self.form_inherit();
        let user = self.field(Field::User).text.trim().to_string();
        let jump = self.field(Field::Jump).text.trim().to_string();
        let gateway = self.field(Field::Gateway).text.trim().to_string();
        if ssh {
            // SSH signs in with keys; without a user, ssh uses the Windows one.
            crate::ssh_launch::check_host(&host)?;
            crate::ssh_launch::check_user(&user)?;
            if !inherit.credentials {
                check_jump(&jump, "")?;
            }
        } else if user.is_empty() && !inherit.credentials && !self.kerberos {
            // Windows sign-in may use the logged-on user (single sign-on).
            return Err("Enter a user name.".into());
        }
        if !ssh && !inherit.credentials {
            check_jump(&jump, &gateway)?;
        }
        let name = match self.field(Field::Name).text.trim() {
            "" => host.clone(),
            n => n.to_string(),
        };
        if !ssh && self.opens == Opens::Apps && self.apps.is_empty() {
            return Err(
                "Add at least one app below (type its program and press Add), or choose Desktop."
                    .into(),
            );
        }
        let fp = self.field(Field::HelperFingerprint).text.trim().to_string();
        if !fp.is_empty() && remora_link::parse_fingerprint(&fp).is_none() {
            return Err(
                "The helper fingerprint is 40 hex digits, as `remora-agent fingerprint` prints it."
                    .into(),
            );
        }
        let (width, height) = self.form_size();
        // Pin and history belong to the saved connection, not the form.
        let kept = self
            .selected
            .and_then(|i| self.store.connections.get(i))
            .map(|c| (c.pinned, c.last_used, c.last_duration))
            .unwrap_or_default();
        Ok(Connection {
            name,
            host,
            port,
            user,
            width,
            height,
            options: {
                let mut o = self.opts.clone();
                let fp = self.field(Field::HelperFingerprint).text.trim().to_string();
                o.helper.fingerprint = (!fp.is_empty()).then_some(fp);
                o
            },
            // SSH asks in the terminal; nothing to save.
            password: if ssh {
                None
            } else {
                self.form_password(inherit.credentials)
            },
            group: normalize_path(&self.field(Field::GroupPath).text),
            gateway,
            gateway_rpc: self.gateway_rpc,
            gateway_user: if ssh {
                String::new()
            } else {
                self.field(Field::GatewayUser).text.trim().to_string()
            },
            gateway_password: if ssh {
                None
            } else {
                self.form_gateway_password(inherit.credentials)
            },
            admin_console: !ssh && self.admin_console,
            alternate_shell: if ssh {
                String::new()
            } else {
                self.field(Field::AlternateShell).text.trim().to_string()
            },
            working_dir: if ssh {
                String::new()
            } else {
                self.field(Field::WorkingDir).text.trim().to_string()
            },
            kerberos: self.kerberos,
            legacy_security: self.legacy_security,
            inherit,
            // An SSH connection has no RemoteApp programs.
            opens: if ssh { Opens::Desktop } else { self.opens },
            apps: if ssh { Vec::new() } else { self.apps.clone() },
            protocol: self.protocol,
            jump,
            ssh_key: self.field(Field::SshKey).text.trim().to_string(),
            pinned: kept.0,
            last_used: kept.1,
            last_duration: kept.2,
        })
    }

    /// Adds the app typed in the Apps card; the reason in plain words when
    /// it cannot be added.
    pub(super) fn form_add_app(&mut self) -> Result<(), String> {
        let text = |f: Field| self.field(f).text.trim().to_string();
        let program = text(Field::AppProgram).trim_matches('"').to_string();
        let (args, dir, typed_name) = (
            text(Field::AppArgs),
            text(Field::AppDir),
            text(Field::AppName),
        );
        if program.is_empty() {
            self.focus = Some(Field::AppProgram);
            return Err(APP_PROGRAM_EMPTY_ERR.into());
        }
        // Client Execute PDU limits (MS-RDPERP 2.2.2.3.1), in UTF-16 units.
        let units = |s: &str| s.encode_utf16().count();
        if units(&program) > 260 {
            return Err("The program is too long: 260 characters at most.".into());
        }
        if units(&dir) > 260 {
            return Err("The working folder is too long: 260 characters at most.".into());
        }
        if units(&args) > 8000 {
            return Err("The arguments are too long: 8,000 characters at most.".into());
        }
        let name = match typed_name {
            n if n.is_empty() => default_app_name(&program),
            n => n,
        };
        if name.is_empty() {
            return Err("Give the app a name.".into());
        }
        if self.apps.iter().any(|a| a.name.eq_ignore_ascii_case(&name)) {
            self.focus = Some(Field::AppName);
            return Err(format!(
                "There is already an app called {name}; give this one another name."
            ));
        }
        self.apps.push(AppEntry {
            name,
            program,
            args,
            working_dir: dir,
        });
        for f in [
            Field::AppProgram,
            Field::AppName,
            Field::AppArgs,
            Field::AppDir,
        ] {
            self.field_mut(f).set("");
        }
        self.focus = Some(Field::AppProgram);
        Ok(())
    }

    pub(super) fn add_app_clicked(&mut self) {
        match self.form_add_app() {
            Ok(()) => {
                let n = self.apps.last().map(|a| a.name.clone()).unwrap_or_default();
                self.set_message(format!("Added {n}. Save keeps it."), Tone::Muted);
            }
            Err(e) => self.set_message(e, Tone::Danger),
        }
    }

    /// The tabs as the launcher sees them.
    pub(super) fn launch_target(&self, name: &str, host: &str) -> Option<u64> {
        crate::remoteapp::launch_target(
            self.tabs.iter().map(|t| crate::remoteapp::Candidate {
                id: t.id,
                name: &t.name,
                host: &t.host,
                remote_app: t.remote_app.is_some(),
                connected: matches!(t.state, TabState::Connected { .. }),
                connecting: t.state == TabState::Connecting,
            }),
            name,
            host,
        )
    }

    /// A click on an app in the sidebar: start it in the running session
    /// of its connection, or connect one for it.
    pub(super) fn launch_app(&mut self, ci: usize, ai: usize) -> Option<Action> {
        let c = self.store.connections.get(ci)?.clone();
        if c.protocol == Protocol::Ssh {
            let r = self.store.resolve(&c);
            return self.open_ssh(&r);
        }
        let app = c.apps.get(ai)?.clone();
        if let Some(id) = self.launch_target(&c.name, &c.host) {
            self.set_message(format!("Starting {}…", app.name), Tone::Muted);
            return Some(Action::ExecApp(id, app));
        }
        let r = self.store.resolve(&c);
        // A password typed into this connection's open form counts too.
        let typed = (self.selected == Some(ci) && self.group_edit.is_none())
            .then(|| self.field(Field::Password).text.clone())
            .filter(|t| !t.is_empty());
        let password = typed.or_else(|| r.password.clone());
        if (r.user.is_empty() || password.is_none()) && !r.kerberos {
            self.select(ci);
            self.active = None;
            self.settings_open = false;
            self.form_page = 0;
            self.focus = Some(if r.user.is_empty() {
                Field::User
            } else {
                Field::Password
            });
            self.set_message(
                format!(
                    "Type the {} for {}, then click {} again.",
                    if r.user.is_empty() {
                        "user name"
                    } else {
                        "password"
                    },
                    c.name,
                    app.name
                ),
                Tone::Warning,
            );
            return None;
        }
        self.set_message(
            format!("Connecting to {} for {}…", r.host, app.name),
            Tone::Muted,
        );
        self.checked_session(&r, &password.unwrap_or_default(), Some(&app))
    }

    fn group_form(&self) -> Result<Group, String> {
        let name = self.field(Field::Name).text.trim().to_string();
        if name.is_empty() {
            return Err("Enter a group name.".into());
        }
        if name.contains(['/', '\\']) {
            return Err(r"A group name cannot contain / or \.".into());
        }
        let parent = normalize_path(&self.field(Field::GroupPath).text);
        let path = if parent.is_empty() {
            name
        } else {
            format!("{parent}/{name}")
        };
        if let Some(Some(old)) = &self.group_edit
            && path.starts_with(&format!("{old}/"))
        {
            return Err("A group cannot move into itself.".into());
        }
        let inherit = self.form_inherit();
        let (width, height) = self.form_size();
        if !inherit.credentials {
            check_jump(
                self.field(Field::Jump).text.trim(),
                self.field(Field::Gateway).text.trim(),
            )?;
        }
        Ok(Group {
            path,
            user: self.field(Field::User).text.trim().to_string(),
            password: self.form_password(inherit.credentials),
            gateway: self.field(Field::Gateway).text.trim().to_string(),
            gateway_rpc: self.gateway_rpc,
            gateway_user: self.field(Field::GatewayUser).text.trim().to_string(),
            gateway_password: self.form_gateway_password(inherit.credentials),
            jump: self.field(Field::Jump).text.trim().to_string(),
            ssh_key: self.field(Field::SshKey).text.trim().to_string(),
            kerberos: self.kerberos,
            width,
            height,
            options: self.opts.clone(),
            inherit,
            color: self.group_color,
        })
    }

    pub(super) fn save(&mut self) {
        if self.group_edit.is_some() {
            return self.save_group();
        }
        let c = match self.form() {
            Ok(c) => c,
            Err(e) => return self.set_message(e, Tone::Danger),
        };
        let typed_any = !self.field(Field::Password).text.is_empty()
            || !self.field(Field::GatewayPassword).text.is_empty();
        let inherited = c.inherit.credentials;
        let can_store = !inherited && self.save_password && self.store.is_vault();
        let name = c.name.clone();
        let group = c.group.clone();
        if !group.is_empty() {
            self.store.ensure_group(&group);
        }
        match self.selected {
            Some(i) => self.store.connections[i] = c,
            None => {
                self.store.connections.push(c);
                self.selected = Some(self.store.connections.len() - 1);
            }
        }
        self.field_mut(Field::Name).set(&name);
        self.field_mut(Field::GroupPath).set(&group);
        match self.store.save() {
            Ok(()) => {
                if typed_any && can_store {
                    self.clear_secret(Field::Password);
                    self.clear_secret(Field::GatewayPassword);
                    self.set_message(format!("Saved {name}."), Tone::Muted);
                } else if typed_any {
                    let msg = if inherited {
                        format!(
                            "Saved {name}, but the typed password was not saved (credentials are inherited from the group)."
                        )
                    } else if !self.store.is_vault() {
                        format!(
                            "Saved {name} without the password: turn on Save password to set a master password first."
                        )
                    } else {
                        format!(
                            "Saved {name} without the password: turn on Save password to keep it."
                        )
                    };
                    self.set_message(msg, Tone::Warning);
                } else {
                    self.set_message(format!("Saved {name}."), Tone::Muted);
                }
            }
            Err(e) => self.set_message(e, Tone::Danger),
        }
    }

    fn save_group(&mut self) {
        let g = match self.group_form() {
            Ok(g) => g,
            Err(e) => return self.set_message(e, Tone::Danger),
        };
        let typed_any = !self.field(Field::Password).text.is_empty()
            || !self.field(Field::GatewayPassword).text.is_empty();
        let inherited = g.inherit.credentials;
        let can_store = !inherited && self.save_password && self.store.is_vault();
        let old = self.group_edit.clone().flatten();
        if old.as_deref() != Some(g.path.as_str()) && self.store.group_index(&g.path).is_some() {
            return self.set_message(format!("A group {} already exists.", g.path), Tone::Danger);
        }
        match &old {
            Some(old) => self.store.rename_group(old, &g.path),
            None => self.store.ensure_group(&g.path),
        }
        let path = g.path.clone();
        let Some(i) = self.store.group_index(&path) else {
            return;
        };
        self.store.groups[i] = g;
        self.group_edit = Some(Some(path.clone()));
        self.field_mut(Field::GroupPath).set(parent_of(&path));
        match self.store.save() {
            Ok(()) => {
                if typed_any && can_store {
                    self.clear_secret(Field::Password);
                    self.clear_secret(Field::GatewayPassword);
                    self.set_message(format!("Saved group {path}."), Tone::Muted);
                } else if typed_any {
                    let msg = if inherited {
                        format!(
                            "Saved group {path}, but the typed password was not saved (credentials are inherited from the parent group)."
                        )
                    } else if !self.store.is_vault() {
                        format!(
                            "Saved group {path} without the password: turn on Save password to set a master password first."
                        )
                    } else {
                        format!(
                            "Saved group {path} without the password: turn on Save password to keep it."
                        )
                    };
                    self.set_message(msg, Tone::Warning);
                } else {
                    self.set_message(format!("Saved group {path}."), Tone::Muted);
                }
            }
            Err(e) => self.set_message(e, Tone::Danger),
        }
    }

    pub(super) fn delete(&mut self) {
        match self.group_edit.clone() {
            Some(Some(path)) => {
                self.store.delete_group(&path);
                if let Err(e) = self.store.save() {
                    return self.set_message(e, Tone::Danger);
                }
                self.set_message(
                    format!("Deleted group {path}; its connections moved up."),
                    Tone::Muted,
                );
                return self.go_home();
            }
            Some(None) => return self.go_home(),
            None => {}
        }
        let Some(i) = self.selected else { return };
        let gone = self.store.connections.remove(i);
        if let Err(e) = self.store.save() {
            return self.set_message(e, Tone::Danger);
        }
        self.set_message(format!("Deleted {}.", gone.name), Tone::Muted);
        self.go_home();
    }

    pub(super) fn duplicate_connection(&mut self) {
        if self.group_edit.is_some() {
            return;
        }
        let Some(i) = self.selected else { return };
        let names: Vec<&str> = self
            .store
            .connections
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        let dup = self.store.connections[i].duplicate(&names);
        let name = dup.name.clone();
        let next = i + 1;
        self.store.connections.insert(next, dup);
        self.select(next);
        match self.store.save() {
            Ok(()) => self.set_message(format!("Duplicated as {name}."), Tone::Muted),
            Err(e) => self.set_message(e, Tone::Danger),
        }
    }

    pub(super) fn export_rdp(&mut self) -> Option<Action> {
        if self.group_edit.is_some() {
            return None;
        }
        let c = match self.form() {
            Ok(c) => c,
            Err(e) => {
                self.set_message(e, Tone::Danger);
                return None;
            }
        };
        let resolved = self.store.resolve(&c);
        Some(Action::ExportRdp(Box::new(resolved)))
    }

    pub(super) fn connect(&mut self) -> Option<Action> {
        match self.group_edit.clone() {
            Some(Some(path)) => return self.connect_all(&path),
            Some(None) => {
                self.set_message("Save the group first.", Tone::Danger);
                return None;
            }
            None => {}
        }
        let c = match self.form() {
            Ok(c) => c,
            Err(e) => {
                self.set_message(e, Tone::Danger);
                return None;
            }
        };
        let typed = zeroize::Zeroizing::new(self.field(Field::Password).text.clone());
        let typed_gw = zeroize::Zeroizing::new(self.field(Field::GatewayPassword).text.clone());
        let typed_any = !typed.is_empty() || !typed_gw.is_empty();
        let can_store = !c.inherit.credentials && self.save_password && self.store.is_vault();
        let mut save_err: Option<String> = None;
        if can_store && typed_any {
            // Connecting with "Save password" on remembers what was typed.
            if let Some(i) = self.selected {
                self.store.connections[i].inherit.credentials = false;
                if !typed.is_empty() {
                    self.store.connections[i].password = c.password.clone();
                }
                if !typed_gw.is_empty() {
                    self.store.connections[i].gateway_password = c.gateway_password.clone();
                }
                match self.store.save() {
                    Ok(()) => {
                        self.clear_secret(Field::Password);
                        self.clear_secret(Field::GatewayPassword);
                    }
                    Err(e) => save_err = Some(e),
                }
            }
        }
        let mut r = self.store.resolve(&c);
        if !typed_gw.is_empty() {
            r.gateway_password = Some(typed_gw.to_string());
        }
        if r.protocol == Protocol::Ssh {
            return self.open_ssh(&r);
        }
        // Apps: Connect starts the first app (in a running session if any).
        let first = r.apps.first().filter(|_| r.opens == Opens::Apps).cloned();
        if let Some(app) = &first
            && let Some(id) = self.launch_target(&r.name, &r.host)
        {
            self.set_message(format!("Starting {}…", app.name), Tone::Muted);
            return Some(Action::ExecApp(id, app.clone()));
        }
        if r.user.is_empty() && !r.kerberos {
            self.set_message(
                "No user name: enter one here or in the group.",
                Tone::Danger,
            );
            return None;
        }
        // A typed password wins; otherwise the saved one (vault only).
        let password = if typed.is_empty() {
            zeroize::Zeroizing::new(r.password.clone().unwrap_or_default())
        } else {
            typed
        };
        if let Some(err) = save_err {
            self.set_message(
                format!(
                    "Connecting to {}, but saving the password failed: {err}",
                    r.host
                ),
                Tone::Danger,
            );
        } else if self.selected.is_some() && typed_any && !can_store {
            let note = if c.inherit.credentials {
                format!(
                    "Connecting to {}… (typed password used for this session only; credentials are inherited).",
                    r.host
                )
            } else {
                format!(
                    "Connecting to {}… (password not saved; turn on Save password to keep it).",
                    r.host
                )
            };
            self.set_message(note, Tone::Warning);
        } else {
            self.set_message(format!("Connecting to {}…", r.host), Tone::Muted);
        }
        if self.selected.is_none() {
            // Not saved: the Home view offers to save it.
            self.home_note_unsaved(&c);
        }
        self.checked_session(&r, &password, first.as_ref())
    }

    /// Opens every connection in a group (and its sub-groups) that has a
    /// user and a password: saved, or typed in the group form.
    fn connect_all(&mut self, path: &str) -> Option<Action> {
        let typed = zeroize::Zeroizing::new(self.field(Field::Password).text.clone());
        let typed_gw = zeroize::Zeroizing::new(self.field(Field::GatewayPassword).text.clone());
        let mut acts = Vec::new();
        let mut skipped = 0;
        let members: Vec<Connection> = self.store.members(path).cloned().collect();
        for c in &members {
            let mut r = self.store.resolve(c);
            if r.gateway_password.is_none() && !typed_gw.is_empty() {
                r.gateway_password = Some(typed_gw.to_string());
            }
            if r.protocol == Protocol::Ssh {
                // Each opens a terminal of its own.
                match self.ssh_launch(&r) {
                    Ok(l) => acts.push(Action::OpenSsh(l)),
                    Err(_) => skipped += 1,
                }
                continue;
            }
            let pw = r
                .password
                .clone()
                .or_else(|| (!typed.is_empty()).then(|| typed.to_string()));
            match pw {
                Some(pw) if !r.user.is_empty() && route_error(&r).is_none() => {
                    let first = r.apps.first().filter(|_| r.opens == Opens::Apps);
                    acts.push(session_action(&r, &pw, first))
                }
                _ => skipped += 1,
            }
        }
        let n = acts.len();
        let msg = match (n, skipped) {
            (0, 0) => "This group has no connections yet.".to_string(),
            (0, _) => "No member has a saved password; type one here to use it for all of them."
                .to_string(),
            (n, 0) => format!(
                "Connecting {n} connection{}…",
                if n == 1 { "" } else { "s" }
            ),
            (n, k) => format!("Connecting {n}; {k} skipped (no saved password or user)."),
        };
        self.set_message(msg, if n == 0 { Tone::Danger } else { Tone::Muted });
        (n > 0).then_some(Action::Batch(acts))
    }

    /// One line describing an inherited section: where it comes from and what it is.
    /// Where an inherited section comes from (the group that sets it) and
    /// its values in one line.
    fn inherited_parts(&self, parent: &str, section: u8) -> (Option<String>, String) {
        let pick: fn(&Inherit) -> bool = match section {
            0 => |i| i.credentials,
            1 => |i| i.display,
            _ => |i| i.sharing,
        };
        let Some(g) = self.store.source_of(parent, &Inherit::ALL, pick) else {
            return (None, "Inherited, but no group above sets it yet.".into());
        };
        let what = match section {
            0 => {
                let user = if g.user.is_empty() {
                    "no user set"
                } else {
                    g.user.as_str()
                };
                let mut t = if g.password.is_some() {
                    format!("{user} · password saved")
                } else {
                    user.to_string()
                };
                if !g.gateway.is_empty() {
                    t += &format!(" · via {}", g.gateway);
                    if !g.gateway_user.is_empty() {
                        t += &format!(" ({})", g.gateway_user);
                    }
                }
                t
            }
            1 => {
                let size = if g.width == 0 {
                    "Fit window".to_string()
                } else {
                    format!("{} × {}", g.width, g.height)
                };
                let mode = g.options.display_mode.label();
                let scale = g
                    .options
                    .scale
                    .map_or("Auto scale".to_string(), |v| format!("{v} %"));
                let q = g.options.quality;
                format!(
                    "{size} · {mode} · {scale} · {} · {}-bit",
                    preset_name(q.connection),
                    q.color_depth
                )
            }
            _ => {
                let o = &g.options;
                let on: Vec<&str> = [
                    ("Clipboard", o.clipboard),
                    ("Sound", o.sound),
                    ("Printers", o.printers),
                    ("Smart cards", o.smart_cards),
                ]
                .iter()
                .filter(|x| x.1)
                .map(|x| x.0)
                .collect();
                let mut t = if on.is_empty() {
                    "Nothing shared".to_string()
                } else {
                    on.join(", ")
                };
                let n = o.drives.len();
                if n > 0 {
                    t += &format!(" · {n} folder{}", if n == 1 { "" } else { "s" });
                }
                t
            }
        };
        (Some(g.path.clone()), what)
    }

    /// Tab order of the visible form fields.
    pub(super) fn form_order(&self) -> Vec<Field> {
        // The vault panels replace the form: only their own fields.
        if self.store.is_locked() {
            return vec![Field::Master];
        }
        if self.vault_setup {
            return vec![Field::Master, Field::MasterConfirm];
        }
        if self.home_visible() {
            return vec![Field::Quick];
        }
        match self.form_page {
            0 => {}
            3 if !self.form_inherit().sharing => {
                let mut v = vec![Field::FormDrive];
                if self.group_edit.is_none() {
                    v.push(Field::HelperFingerprint);
                }
                return v;
            }
            4 if self.group_edit.is_none() && !self.form_is_ssh() => {
                return vec![Field::AlternateShell, Field::WorkingDir];
            }
            _ => return Vec::new(),
        }
        let mut v = vec![Field::Name];
        if self.group_edit.is_none() {
            v.extend([Field::Host, Field::Port]);
        }
        v.push(Field::GroupPath);
        let ssh = self.form_is_ssh();
        // The Apps card is on every RDP connection's General page.
        if self.group_edit.is_none() && !ssh {
            v.extend([
                Field::AppProgram,
                Field::AppName,
                Field::AppArgs,
                Field::AppDir,
            ]);
        }
        let own = !self.form_inherit().credentials;
        if own {
            v.push(Field::User);
        }
        if ssh {
            if own {
                v.push(Field::SshKey);
                v.push(Field::Jump);
            }
            return v;
        }
        v.push(Field::Password);
        if own {
            v.push(Field::Gateway);
            if !self.field(Field::Gateway).text.trim().is_empty() {
                v.push(Field::GatewayUser);
                v.push(Field::GatewayPassword);
            }
            v.push(Field::Jump);
            if !self.field(Field::Jump).text.trim().is_empty() {
                v.push(Field::SshKey);
            }
        }
        v
    }

    pub(super) fn form_add_drive(&mut self) {
        let path = self
            .field(Field::FormDrive)
            .text
            .trim()
            .trim_matches('"')
            .to_string();
        if path.is_empty() {
            self.focus = Some(Field::FormDrive);
            return self.set_message("Type the folder to share, then press Add.", Tone::Muted);
        }
        if !std::path::Path::new(&path).is_dir() {
            return self.set_message(format!("{path} is not a folder."), Tone::Danger);
        }
        if !self.opts.drives.contains(&path) {
            self.opts.drives.push(path);
        }
        self.field_mut(Field::FormDrive).set("");
    }

    /// The connection (or group) editor: a header with the avatar, status
    /// pills and the actions, a page switcher and one page of cards at a
    /// time. A section a connection takes from its group shows one switch
    /// and where the values come from.
    pub(super) fn paint_home(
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
        // A breadcrumb row back to Home above the header.
        let crumb = p(26.0);
        let top = area.y - self.home_scroll + crumb;
        let x = area.x + p(40.0);
        let w = p(640.0).min(area.w - p(80.0)).max(p(300.0));
        let group_mode = self.group_edit.is_some();
        let open_group = self.group_edit.clone().flatten();
        self.paint_crumbs(cv, te, f, x, top - crumb + p(14.0), w);

        // Header: avatar, title, one line about it with pills, and the
        // actions on the right.
        let title = match (&open_group, self.selected) {
            (Some(path), _) => path.rsplit('/').next().unwrap_or(path).to_string(),
            (None, _) if group_mode => "New group".into(),
            (None, Some(i)) => self.store.connections[i].name.clone(),
            (None, None) => "New connection".into(),
        };
        let sub = if let Some(path) = &open_group {
            let n = self.store.members(path).count();
            format!("Group · {n} connection{}", if n == 1 { "" } else { "s" })
        } else if group_mode {
            "New group · not saved yet".to_string()
        } else {
            let host = self.field(Field::Host).text.trim().to_string();
            let user = self.field(Field::User).text.trim().to_string();
            match (host.is_empty(), user.is_empty()) {
                (true, _) => "Not saved yet".to_string(),
                (false, true) => host,
                (false, false) => format!("{host} · {user}"),
            }
        };
        let mut pills: Vec<(&str, Tone, Lead)> = Vec::new();
        let color = if let Some(path) = &open_group {
            self.store.group_color(path)
        } else if group_mode {
            self.group_color.map_or_else(
                || theme::color_for_name(&self.field(Field::Name).text),
                |c| c as usize,
            )
        } else if let Some(i) = self.selected {
            let conn = self.store.resolve(&self.store.connections[i]);
            match self.connection_dot(&conn) {
                Some(d) if d == c.success => pills.push(("Live", Tone::Success, Lead::Dot)),
                Some(_) => pills.push(("Connecting", Tone::Warning, Lead::Dot)),
                None => {}
            }
            if conn.protocol == Protocol::Ssh {
                pills.push(("SSH", Tone::Accent, Lead::Icon(Icon::Terminal)));
            } else if conn.opens == Opens::Apps {
                pills.push(("Apps", Tone::Accent, Lead::Icon(Icon::Apps)));
            }
            if !conn.jump.is_empty() && conn.protocol == Protocol::Rdp {
                pills.push(("Jump host", Tone::Info, Lead::Icon(Icon::Terminal)));
            }
            if conn.password.is_some() {
                pills.push(("Saved password", Tone::Neutral, Lead::Icon(Icon::Key)));
            }
            if !conn.gateway.is_empty() {
                pills.push(("Gateway", Tone::Info, Lead::Icon(Icon::Globe)));
            }
            if conn.admin_console {
                pills.push(("Admin", Tone::Info, Lead::Icon(Icon::Shield)));
            }
            if conn.kerberos {
                pills.push((
                    if cfg!(target_os = "macos") {
                        "Kerberos sign-in"
                    } else {
                        "Windows sign-in"
                    },
                    Tone::Neutral,
                    Lead::Icon(Icon::Shield),
                ));
            }
            if conn.legacy_security {
                pills.push(("Legacy security", Tone::Warning, Lead::Icon(Icon::Warning)));
            }
            self.store.connection_color(&self.store.connections[i])
        } else {
            let g = normalize_path(&self.field(Field::GroupPath).text);
            if g.is_empty() {
                theme::color_for_name(&self.field(Field::Name).text)
            } else {
                self.store.group_color(&g)
            }
        };

        // Actions, right to left.
        let bh = p(34.0);
        let by = top + p(26.0);
        let mut bx = x + w;
        let saved_conn = self.selected.is_some() && !group_mode;
        let connect = if group_mode { "Connect all" } else { "Connect" };
        let mut buttons = vec![
            (Button::primary(connect).icon(Icon::Play), Hit::Connect),
            (Button::secondary("Save"), Hit::Save),
        ];
        if let Some(_path) = &open_group {
            buttons.push((
                Button::secondary("Connection").icon(Icon::Plus),
                Hit::NewInGroup,
            ));
            buttons.push((
                Button::new("Delete", Variant::DangerGhost).icon(Icon::Trash),
                Hit::Delete,
            ));
        }
        if let (Some(i), false) = (self.selected, group_mode) {
            buttons.push(self.star_button(i));
        }
        for (b, hit) in &buttons {
            let bw = self.btn_w(te, f, b);
            bx -= bw;
            self.btn(cv, te, f, Rect::new(bx, by, bw, bh), b, *hit);
            bx -= p(8.0);
        }
        {
            let mut k = Kit::new(cv, te, f, s);
            let d = p(52.0);
            let av = Rect::new(x, top + p(28.0), d, d);
            if group_mode {
                let (fill, fg) = theme::group_tile(color);
                k.cv.fill_round(av, d as f32 * 0.28, fill);
                k.icon_in(Icon::Folder, av, 24.0, fg);
            } else {
                k.avatar(av, &title, color, None, c.bg);
            }
            let tx = x + d + p(16.0);
            let tw = bx - tx - p(8.0);
            k.text(
                Font::Semi,
                size::TITLE,
                tx,
                top + p(52.0),
                &title,
                c.text,
                tw,
            );
            let end = k.text(
                Font::Regular,
                12.5,
                tx,
                top + p(74.0),
                &sub,
                c.text_muted,
                tw,
            );
            let mut px = end + p(10.0);
            for (text, tone, lead) in pills {
                let pw = k.pill_width(text, lead);
                if px + pw > x + w {
                    break;
                }
                k.pill(px, top + p(62.0), text, tone, lead);
                px += pw + p(6.0);
            }
        }

        if saved_conn {
            let sy = top + p(98.0);
            let sbh = p(30.0);
            let mut sx = x;
            for (b, hit) in [
                (
                    Button::secondary("Duplicate").icon(Icon::Copy),
                    Hit::Duplicate,
                ),
                (
                    Button::secondary("Export .rdp…").icon(Icon::Download),
                    Hit::ExportRdp,
                ),
                (
                    Button::new("Delete", Variant::DangerGhost).icon(Icon::Trash),
                    Hit::Delete,
                ),
            ] {
                let bw = self.btn_w(te, f, &b);
                self.btn(cv, te, f, Rect::new(sx, sy, bw, sbh), &b, hit);
                sx += bw + p(8.0);
            }
        }

        // Page switcher; an SSH connection has only General.
        let ssh = self.form_is_ssh();
        if ssh {
            self.form_page = 0;
        }
        let nav_y = top + p(if saved_conn { 142.0 } else { 104.0 });
        let pages: Vec<(String, Option<Icon>, bool, Hit)> = [
            ("General", Icon::Sliders),
            ("Display", Icon::Monitor),
            ("Experience", Icon::Star),
            ("Sharing", Icon::Folder),
            ("Advanced", Icon::Gear),
        ]
        .iter()
        .enumerate()
        .map(|(i, (n, icon))| {
            (
                n.to_string(),
                Some(*icon),
                self.form_page == i as u8,
                Hit::FormPage(i as u8),
            )
        })
        .collect();
        if !ssh {
            self.segmented_i(cv, te, f, Rect::new(x, nav_y, w, p(38.0)), &pages);
        }

        let mut y = top
            + p(match (ssh, saved_conn) {
                (true, true) => 142.0,
                (true, false) => 104.0,
                (false, true) => 202.0,
                (false, false) => 164.0,
            });
        let parent = normalize_path(&self.field(Field::GroupPath).text);
        let inh = self.form_inherit();
        y = match self.form_page {
            0 => self.form_general(cv, te, f, x, y, w, group_mode, &parent, inh),
            1 => self.form_display(cv, te, f, x, y, w, &parent, inh),
            2 => self.form_experience(cv, te, f, x, y, w, &parent, inh),
            3 => self.form_sharing(cv, te, f, x, y, w, &parent, inh),
            _ => self.form_advanced(cv, te, f, x, y, w, &parent, inh),
        };
        let cy = y + p(26.0);
        if group_mode {
            self.hint(
                cv,
                te,
                f,
                x,
                cy + p(4.0),
                w,
                "Connect all opens every member with a saved password, or the one typed here.",
            );
        } else if ssh {
            self.key_hints(
                cv,
                te,
                f,
                x,
                cy,
                w,
                &[
                    KitHint::Keys("Enter"),
                    KitHint::Text("opens a terminal"),
                    KitHint::Keys("Ctrl+S"),
                    KitHint::Text("saves"),
                ],
            );
        } else if self.opens == Opens::Apps {
            self.key_hints(
                cv,
                te,
                f,
                x,
                cy,
                w,
                &[
                    KitHint::Keys("Enter"),
                    KitHint::Text("starts the first app"),
                    KitHint::Keys("Ctrl+S"),
                    KitHint::Text("saves · click an app in the sidebar to start it"),
                ],
            );
        } else if !self.apps.is_empty() {
            self.key_hints(
                cv,
                te,
                f,
                x,
                cy,
                w,
                &[
                    KitHint::Keys("Enter"),
                    KitHint::Text("connects the desktop"),
                    KitHint::Keys("Ctrl+S"),
                    KitHint::Text("saves · click an app in the sidebar to start it"),
                ],
            );
        } else {
            self.key_hints(
                cv,
                te,
                f,
                x,
                cy,
                w,
                &[
                    KitHint::Keys("Enter"),
                    KitHint::Text("connects"),
                    KitHint::Keys("Ctrl+S"),
                    KitHint::Text("saves"),
                    KitHint::Keys("Ctrl+N"),
                    KitHint::Text("new connection"),
                ],
            );
        }

        // Wide windows: what this connection will do, next to the form.
        let mut bottom = y + p(56.0);
        if !group_mode && area.w >= p(1100.0) {
            let sx = x + w + p(32.0);
            let sw = p(380.0).min(area.right() - p(40.0) - sx);
            bottom = bottom.max(self.paint_summary(cv, te, f, sx, nav_y, sw) + p(40.0));
        }

        // Scrolling: remember the height, keep the offset in range, show a bar.
        self.home_content = bottom - top + crumb;
        let max = (self.home_content - area.h).max(0);
        if self.home_scroll > max {
            self.home_scroll = max;
        }
        Kit::new(cv, te, f, s).scrollbar(area, self.home_content, self.home_scroll);
        self.clip_hits(first_hit, area);
        cv.set_clip(old);
    }

    /// A card row with a label on the left and a text field on the right.
    #[allow(clippy::too_many_arguments)]
    fn field_row(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        label: &str,
        field: Field,
        placeholder: &str,
    ) {
        self.field_row_i(cv, te, f, r, label, None, field, placeholder);
    }

    /// A field row whose input has a leading icon.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn field_row_i(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        r: Rect,
        label: &str,
        icon: Option<Icon>,
        field: Field,
        placeholder: &str,
    ) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        Kit::new(cv, te, f, s).text_in(
            Font::Regular,
            size::BODY,
            Rect::new(r.x + p(16.0), r.y, p(132.0), r.h),
            label,
            pal().text_secondary,
        );
        let input = Rect::new(
            r.x + p(154.0),
            r.y + (r.h - p(32.0)) / 2,
            r.w - p(154.0) - p(12.0),
            p(32.0),
        );
        self.text_input_i(cv, te, f, input, icon, field, placeholder);
    }

    /// The first card of an inheritable page in a group: the switch, a
    /// chip naming the group the values come from, and the values.
    /// Returns true when the page is inherited.
    #[allow(clippy::too_many_arguments)]
    fn inherit_card(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        y: &mut i32,
        w: i32,
        parent: &str,
        section: u8,
        on: bool,
        what: &str,
    ) -> bool {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        if parent.is_empty() {
            return false;
        }
        let c = pal();
        let hit = Hit::FormInherit(section);
        let (source, values) = if on {
            self.inherited_parts(parent, section)
        } else {
            (None, "Off: this one sets its own".to_string())
        };
        let r = self.card(cv, x, *y, w, &[p(62.0)])[0];
        self.row_hover(cv, r, hit);
        let label = format!("Use the group's {what}");
        let st = self.st(hit);
        let mut k = Kit::new(cv, te, f, s);
        let icon_c = if on { c.accent } else { c.text_muted };
        k.icon(
            Icon::Folder,
            r.x + p(16.0),
            r.y + (r.h - p(16.0)) / 2,
            16.0,
            icon_c,
        );
        let tx = r.x + p(46.0);
        let tw = r.right() - tx - p(72.0);
        let end = k.text(
            Font::Regular,
            size::BODY,
            tx,
            r.y + p(27.0),
            &label,
            c.text,
            tw,
        );
        let from = source.unwrap_or_else(|| parent.to_string());
        let chip = format!("from {}", from.rsplit('/').next().unwrap_or(&from));
        let swatch = theme::group_solid(self.store.group_color(&from));
        if on && end + p(10.0) + k.pill_width(&chip, Lead::Dot) < tx + tw {
            k.pill(
                end + p(10.0),
                r.y + p(12.0),
                &chip,
                Tone::Neutral,
                Lead::Swatch(swatch),
            );
        }
        k.text(
            Font::Regular,
            size::SMALL - 0.5,
            tx,
            r.y + p(45.0),
            &values,
            c.text_muted,
            tw,
        );
        k.switch(r.right() - p(52.0), r.y + (r.h - p(20.0)) / 2, on, st);
        self.hits.push((r, hit));
        *y += p(62.0) + p(20.0);
        on
    }

    #[allow(clippy::too_many_arguments)]
    fn form_general(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        group_mode: bool,
        parent: &str,
        inh: Inherit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let rh = p(52.0);
        self.caption(
            cv,
            te,
            f,
            x,
            y,
            w,
            if group_mode { "Group" } else { "Connection" },
        );
        y += p(26.0);
        if group_mode {
            let cells = self.card(cv, x, y, w, &[rh, rh, p(56.0)]);
            self.field_row(cv, te, f, cells[0], "Name", Field::Name, "Group name");
            self.field_row(
                cv,
                te,
                f,
                cells[1],
                "Parent",
                Field::GroupPath,
                "None (top level)",
            );
            self.color_row(cv, te, f, cells[2]);
            y += 2 * rh + p(56.0);
        } else {
            let ssh = self.protocol == Protocol::Ssh;
            let items = [
                (
                    "Remote Desktop".to_string(),
                    Some(Icon::Monitor),
                    !ssh,
                    Hit::FormProtocol(0),
                ),
                (
                    "SSH".to_string(),
                    Some(Icon::Terminal),
                    ssh,
                    Hit::FormProtocol(1),
                ),
            ];
            self.segmented_i(cv, te, f, Rect::new(x, y, w, p(36.0)), &items);
            y += p(36.0) + p(16.0);
            let cells = self.card(cv, x, y, w, &[rh; 3]);
            self.field_row(
                cv,
                te,
                f,
                cells[0],
                "Name",
                Field::Name,
                "Defaults to the host",
            );
            // Host and port share a row.
            let r = cells[1];
            Kit::new(cv, te, f, s).text_in(
                Font::Regular,
                size::BODY,
                Rect::new(r.x + p(16.0), r.y, p(132.0), r.h),
                "Host",
                pal().text_secondary,
            );
            let port_w = p(84.0);
            let hx = r.x + p(154.0);
            let hw = r.right() - p(12.0) - port_w - p(8.0) - hx;
            let iy = r.y + (r.h - p(32.0)) / 2;
            self.text_input_i(
                cv,
                te,
                f,
                Rect::new(hx, iy, hw, p(32.0)),
                Some(Icon::Monitor),
                Field::Host,
                "Name or IP address",
            );
            self.text_input(
                cv,
                te,
                f,
                Rect::new(r.right() - p(12.0) - port_w, iy, port_w, p(32.0)),
                Field::Port,
                "Port",
            );
            self.field_row_i(
                cv,
                te,
                f,
                cells[2],
                "Group",
                Some(Icon::Folder),
                Field::GroupPath,
                "None (top level), e.g. Work/Servers",
            );
            y += 3 * rh;
        }
        y += p(24.0);
        let ssh = !group_mode && self.protocol == Protocol::Ssh;
        if ssh {
            self.hint(
                cv,
                te,
                f,
                x,
                y - p(10.0),
                w,
                if cfg!(target_os = "macos") { "Opens the system SSH client in Terminal." } else { "Opens Windows' OpenSSH client in a terminal: a Windows Terminal tab when it is installed." },
            );
            y += p(18.0);
        } else if !group_mode {
            y = self.form_opens(cv, te, f, x, y, w);
        }

        self.caption(cv, te, f, x, y, w, "Sign-in");
        y += p(26.0);
        let inherited = self.inherit_card(
            cv,
            te,
            f,
            x,
            &mut y,
            w,
            parent,
            0,
            inh.credentials,
            "sign-in",
        );
        if inherited && ssh {
            // The inherit card names the user and key it takes.
            return y;
        }
        if ssh {
            let cells = self.card(cv, x, y, w, &[rh, rh, rh]);
            self.field_row_i(
                cv,
                te,
                f,
                cells[0],
                "User",
                Some(Icon::User),
                Field::User,
                "Defaults to your local user name",
            );
            self.field_row_i(
                cv,
                te,
                f,
                cells[1],
                "Key file",
                Some(Icon::Key),
                Field::SshKey,
                r"Optional, e.g. C:\Users\you\.ssh\id_ed25519",
            );
            self.field_row_i(
                cv,
                te,
                f,
                cells[2],
                "Jump host",
                Some(Icon::Terminal),
                Field::Jump,
                "None, or user@bastion (ssh -J)",
            );
            y += 3 * rh + p(12.0);
            self.hint(
                cv,
                te,
                f,
                x,
                y + p(4.0),
                w,
                "No password is saved: ssh asks in the terminal, or signs in with the key or the OpenSSH agent.",
            );
            return y + p(14.0);
        }
        if inherited {
            let cells = self.card(cv, x, y, w, &[rh]);
            let saved_in = self
                .store
                .source_of(parent, &Inherit::ALL, |i| i.credentials)
                .filter(|g| g.password.is_some())
                .map(|_| SAVED_MASK.to_string());
            let hint = saved_in.unwrap_or_else(|| "Asked for each connection".into());
            self.field_row_i(
                cv,
                te,
                f,
                cells[0],
                "Password",
                Some(Icon::Key),
                Field::Password,
                &hint,
            );
            return y + rh;
        }
        let saved = self.save_password && self.own_password().is_some();
        let gw_saved = self.save_password && self.own_gateway_password().is_some();
        // The transport switch and optional gateway credentials only once a gateway
        // is entered, the key file only once a jump host is.
        let has_gateway = !self.field(Field::Gateway).text.trim().is_empty();
        let has_jump = !self.field(Field::Jump).text.trim().is_empty();
        let mut rows = vec![rh, rh, p(60.0), p(60.0), rh];
        if has_gateway {
            rows.extend([p(60.0), rh, rh]);
        }
        rows.push(rh);
        if has_jump {
            rows.push(rh);
        }
        let cells = self.card(cv, x, y, w, &rows);
        let height: i32 = rows.iter().sum();
        self.field_row_i(
            cv,
            te,
            f,
            cells[0],
            "User",
            Some(Icon::User),
            Field::User,
            r"DOMAIN\user or user@domain",
        );
        let pw_hint = if saved {
            SAVED_MASK
        } else if group_mode {
            "Used by members that inherit it"
        } else {
            "Asked for each connection"
        };
        self.field_row_i(
            cv,
            te,
            f,
            cells[1],
            "Password",
            Some(Icon::Key),
            Field::Password,
            pw_hint,
        );
        let save_sub = if self.store.is_vault() {
            "Kept in the encrypted vault"
        } else {
            "Asks for a master password first"
        };
        self.card_switch_i(
            cv,
            te,
            f,
            cells[2],
            Some(Icon::Lock),
            "Save password",
            save_sub,
            self.save_password,
            Hit::SavePassword,
        );
        let kerberos = self.kerberos;
        self.card_switch_i(
            cv,
            te,
            f,
            cells[3],
            Some(Icon::Shield),
            if cfg!(target_os = "macos") {
                "Sign in with Kerberos"
            } else {
                "Sign in with Windows"
            },
            "Kerberos for domain servers, NTLM as a fallback; no user: you",
            kerberos,
            Hit::FormKerberos,
        );
        self.field_row_i(
            cv,
            te,
            f,
            cells[4],
            "Gateway",
            Some(Icon::Globe),
            Field::Gateway,
            "None (direct), or rdg.example.com",
        );
        let mut next = 5;
        if has_gateway {
            let gateway_rpc = self.gateway_rpc;
            self.card_switch_i(
                cv,
                te,
                f,
                cells[5],
                Some(Icon::Globe),
                "Gateway over RPC",
                "Always RPC over HTTP; off: only when the gateway lacks HTTP",
                gateway_rpc,
                Hit::FormGatewayRpc,
            );
            self.field_row_i(
                cv,
                te,
                f,
                cells[6],
                "Gateway user",
                Some(Icon::User),
                Field::GatewayUser,
                r"Optional; else main user (DOMAIN\user)",
            );
            let gw_pw_hint = if gw_saved {
                SAVED_MASK
            } else {
                "Optional; else connection password"
            };
            self.field_row_i(
                cv,
                te,
                f,
                cells[7],
                "Gateway password",
                Some(Icon::Key),
                Field::GatewayPassword,
                gw_pw_hint,
            );
            next = 8;
        }
        self.field_row_i(
            cv,
            te,
            f,
            cells[next],
            "Jump host",
            Some(Icon::Terminal),
            Field::Jump,
            "None, or user@bastion (SSH)",
        );
        if has_jump {
            self.field_row_i(
                cv,
                te,
                f,
                cells[next + 1],
                "Key file",
                Some(Icon::Key),
                Field::SshKey,
                "Optional; else the OpenSSH agent",
            );
        }
        y + height
    }

    /// The group's colour: eight swatches and Auto.
    fn color_row(&mut self, cv: &mut Canvas, te: &mut TextEngine, f: &Fonts, r: Rect) {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let n = theme::GROUP_COLORS.len();
        let chosen = self.group_color.map(|v| v as usize);
        let auto = self.group_edit.clone().flatten().map_or_else(
            || theme::color_for_name(&self.field(Field::Name).text),
            |path| {
                // What Auto would show: the parent's colour, or the name's.
                let parent = parent_of(&path);
                if parent.is_empty() {
                    theme::color_for_name(&path)
                } else {
                    self.store.group_color(parent)
                }
            },
        );
        let mut k = Kit::new(cv, te, f, s);
        k.text_in(
            Font::Regular,
            size::BODY,
            Rect::new(r.x + p(16.0), r.y, p(132.0), r.h),
            "Colour",
            c.text_secondary,
        );
        let d = p(22.0);
        let mut x = r.x + p(154.0);
        let cy = r.y + r.h / 2;
        let mut hits = Vec::new();
        for i in 0..n {
            let hit = Hit::FormColor(i);
            let on = chosen == Some(i);
            let (cx, fy) = ((x + d / 2) as f32, cy as f32);
            if on {
                k.cv.ring(cx, fy, d as f32 / 2.0 + 3.0 * s, 2.0 * s, c.text);
            } else if self.hover == Some(hit) {
                k.cv.ring(cx, fy, d as f32 / 2.0 + 3.0 * s, 2.0 * s, c.border_strong);
            }
            k.cv.fill_circle(cx, fy, d as f32 / 2.0, theme::group_solid(i));
            if on {
                let ic = p(12.0);
                k.icon(Icon::Check, x + (d - ic) / 2, cy - ic / 2, 12.0, c.on_solid);
            }
            hits.push((
                Rect::new(x - p(3.0), cy - d / 2 - p(3.0), d + p(6.0), d + p(6.0)),
                hit,
            ));
            x += d + p(10.0);
        }
        let hit = Hit::FormColor(n);
        let label = if chosen.is_none() {
            format!("Auto · {}", theme::GROUP_COLORS[auto].0)
        } else {
            "Auto".to_string()
        };
        let b = Button::new(
            &label,
            if chosen.is_none() {
                Variant::Secondary
            } else {
                Variant::Ghost
            },
        );
        let bw = k.button_width(&b);
        let br = Rect::new(x + p(4.0), cy - p(14.0), bw, p(28.0));
        k.button(br, &b, State::hover(self.hover == Some(hit)));
        hits.push((br, hit));
        self.hits.extend(hits);
    }

    /// "Opens: Desktop | Apps", and in Apps mode the connection's apps with
    /// their remove buttons and the row that adds one.
    #[allow(clippy::too_many_arguments)]
    fn form_opens(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let apps_mode = self.opens == Opens::Apps;
        self.caption(cv, te, f, x, y, w, "Opens");
        y += p(26.0);
        let items = [
            (
                "Desktop".to_string(),
                Some(Icon::Monitor),
                !apps_mode,
                Hit::FormOpens(0),
            ),
            (
                "Apps".to_string(),
                Some(Icon::Apps),
                apps_mode,
                Hit::FormOpens(1),
            ),
        ];
        self.segmented_i(cv, te, f, Rect::new(x, y, w, p(36.0)), &items);
        y += p(36.0) + p(20.0);
        self.hint(
            cv,
            te,
            f,
            x,
            y - p(2.0),
            w,
            if apps_mode {
                "Connect starts the first app below in its own window on this PC (RemoteApp)."
            } else {
                "Connect opens the whole remote desktop: in a tab, full screen or on monitors."
            },
        );
        y += p(24.0);
        // The apps are the connection's whatever it opens: each one is
        // listed under it in the sidebar and starts its own RemoteApp window.
        self.caption(cv, te, f, x, y, w, "Apps");
        y += p(26.0);
        let apps = self.apps.clone();
        let mut heights = vec![p(54.0); apps.len().max(1)];
        heights.extend([p(52.0), p(52.0)]);
        let cells = self.card(cv, x, y, w, &heights);
        if apps.is_empty() {
            let r = cells[0];
            Kit::new(cv, te, f, s).text_in(
                Font::Regular,
                size::BODY,
                Rect::new(r.x + p(16.0), r.y, r.w - p(32.0), r.h),
                "No apps yet. Add a program to start it on its own from the sidebar.",
                c.text_muted,
            );
        }
        for (i, (r, app)) in cells.iter().zip(&apps).enumerate() {
            let close = Rect::new(
                r.right() - p(44.0),
                r.y + (r.h - p(28.0)) / 2,
                p(28.0),
                p(28.0),
            );
            let mut k = Kit::new(cv, te, f, s);
            let d = p(30.0);
            let tile = Rect::new(r.x + p(14.0), r.y + (r.h - d) / 2, d, d);
            k.cv.fill_round(tile, 8.0 * s, c.accent_subtle);
            k.icon_in(Icon::Apps, tile, 15.0, c.accent);
            let tx = r.x + p(56.0);
            let tw = close.x - tx - p(8.0);
            k.text(
                Font::Semi,
                size::BODY,
                tx,
                r.y + p(23.0),
                &app.name,
                c.text,
                tw,
            );
            let mut sub = app.program.clone();
            if !app.args.is_empty() {
                sub = format!("{sub} {}", app.args);
            }
            if !app.working_dir.is_empty() {
                sub = format!("{sub} · in {}", app.working_dir);
            }
            k.text(
                Font::Regular,
                11.5,
                tx,
                r.y + p(40.0),
                &sub,
                c.text_muted,
                tw,
            );
            self.icon_btn(
                cv,
                te,
                f,
                close,
                Icon::Trash,
                Variant::DangerGhost,
                Hit::FormRemoveApp(i),
            );
        }
        // The add rows: program and name; arguments, folder and Add.
        let n = heights.len();
        let (r1, r2) = (cells[n - 2], cells[n - 1]);
        let gap = p(8.0);
        let i1 = Rect::new(
            r1.x + p(12.0),
            r1.y + (r1.h - p(32.0)) / 2,
            r1.w - p(24.0),
            p(32.0),
        );
        let pw = (i1.w - gap) * 3 / 5;
        self.text_input_i(
            cv,
            te,
            f,
            Rect::new(i1.x, i1.y, pw, i1.h),
            Some(Icon::Apps),
            Field::AppProgram,
            APP_PROGRAM_PLACEHOLDER,
        );
        self.text_input(
            cv,
            te,
            f,
            Rect::new(i1.x + pw + gap, i1.y, i1.w - pw - gap, i1.h),
            Field::AppName,
            "Name (optional)",
        );
        let i2 = Rect::new(
            r2.x + p(12.0),
            r2.y + (r2.h - p(32.0)) / 2,
            r2.w - p(24.0),
            p(32.0),
        );
        let add = Button::secondary("Add").icon(Icon::Plus);
        let aw = self.btn_w(te, f, &add);
        let fw = (i2.w - aw - 2 * gap) / 2;
        self.text_input(
            cv,
            te,
            f,
            Rect::new(i2.x, i2.y, fw, i2.h),
            Field::AppArgs,
            "Arguments (optional)",
        );
        self.text_input_i(
            cv,
            te,
            f,
            Rect::new(i2.x + fw + gap, i2.y, fw, i2.h),
            Some(Icon::Folder),
            Field::AppDir,
            "Working folder (optional)",
        );
        self.btn(
            cv,
            te,
            f,
            Rect::new(i2.right() - aw, i2.y, aw, i2.h),
            &add,
            Hit::FormAddApp,
        );
        y + heights.iter().sum::<i32>() + p(24.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn form_display(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        parent: &str,
        inh: Inherit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        if self.inherit_card(
            cv,
            te,
            f,
            x,
            &mut y,
            w,
            parent,
            1,
            inh.display,
            "display settings",
        ) {
            return y - p(20.0);
        }
        self.caption(cv, te, f, x, y, w, "DESKTOP SIZE");
        y += p(24.0);
        let items: Vec<(String, bool, Hit)> = std::iter::once("Fit window".to_string())
            .chain(SIZES.iter().map(|(sw, sh)| format!("{sw} × {sh}")))
            .enumerate()
            .map(|(i, t)| (t, self.size == i, Hit::Size(i)))
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0);
        self.hint(
            cv,
            te,
            f,
            x,
            y + p(16.0),
            w,
            "Fit window follows the tab's size; a fixed size stays as chosen.",
        );
        y += p(40.0);

        self.caption(cv, te, f, x, y, w, "DISPLAY MODE");
        y += p(24.0);
        let items: Vec<(String, bool, Hit)> = DisplayMode::ALL
            .iter()
            .enumerate()
            .map(|(i, m)| {
                (
                    m.label().to_string(),
                    self.opts.display_mode == *m,
                    Hit::FormDisplayMode(i),
                )
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0);
        self.hint(cv, te, f, x, y + p(16.0), w, self.opts.display_mode.hint());
        y += p(40.0);

        self.caption(cv, te, f, x, y, w, "SCALE");
        y += p(24.0);
        let auto = format!("Auto ({} %)", (self.scale * 100.0).round() as u32);
        let items: Vec<(String, bool, Hit)> = std::iter::once(auto)
            .chain(SCALES.iter().map(|v| format!("{v} %")))
            .enumerate()
            .map(|(i, t)| {
                let chosen = match (i, self.opts.scale) {
                    (0, None) => true,
                    (i, Some(v)) if i > 0 => SCALES[i - 1] == v,
                    _ => false,
                };
                (t, chosen, Hit::FormScale(i))
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0) + p(20.0);

        self.caption(cv, te, f, x, y, w, "MONITORS");
        y += p(24.0);
        y = self.monitor_map(cv, te, f, x, y, w);
        let n = self.opts.monitors.len();
        let hint = match n {
            0 => "None chosen: the session runs in this window. Click monitors to span the session over them.".to_string(),
            1 => "Full screen on the chosen monitor.".to_string(),
            n => format!("Full screen across the {n} chosen monitors."),
        };
        self.hint(cv, te, f, x, y + p(16.0), w, &hint);
        y + p(24.0)
    }

    /// This PC's monitors in their real arrangement; chosen ones are lit.
    #[allow(clippy::too_many_arguments)]
    fn monitor_map(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        y: i32,
        w: i32,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        let mons = self.local_monitors.clone();
        let box_h = p(160.0);
        let frame = Rect::new(x, y, w, box_h);
        cv.round_border(frame, radius::CARD * s, c.border, c.field);
        let mut k = Kit::new(cv, te, f, s);
        let Some((bl, bt, bw, bh)) = crate::monitors::bounds(&mons) else {
            k.text_center(
                Font::Regular,
                12.5,
                frame,
                "No monitors found.",
                c.text_muted,
            );
            return y + box_h;
        };
        let pad = p(20.0) as f32;
        let sc = ((frame.w as f32 - 2.0 * pad) / bw as f32)
            .min((frame.h as f32 - 2.0 * pad) / bh as f32);
        let ox = frame.x as f32 + (frame.w as f32 - bw as f32 * sc) / 2.0;
        let oy = frame.y as f32 + (frame.h as f32 - bh as f32 * sc) / 2.0;
        let mut hits = Vec::new();
        for (i, m) in mons.iter().enumerate() {
            let r = Rect::new(
                (ox + (m.monitor.left - bl) as f32 * sc) as i32 + p(3.0),
                (oy + (m.monitor.top - bt) as f32 * sc) as i32 + p(3.0),
                (m.width() as f32 * sc) as i32 - p(6.0),
                (m.height() as f32 * sc) as i32 - p(6.0),
            );
            let on = self.opts.monitors.contains(&m.name);
            let hit = Hit::FormMonitor(i);
            let hover = self.hover == Some(hit);
            let (border, fill, color) = if on {
                (c.accent, c.accent_subtle, c.text)
            } else if hover {
                (c.border_strong, c.surface_hover, c.text_secondary)
            } else {
                (c.border, c.surface_raised, c.text_muted)
            };
            k.cv.round_border(r, 7.0 * s, border, fill);
            if on {
                // A 2 px edge for the chosen ones.
                k.round_outline(r, 7.0 * s, 2.0 * s, border);
                let d = p(16.0);
                let badge = Rect::new(r.right() - d - p(6.0), r.y + p(6.0), d, d);
                k.cv.fill_round(badge, d as f32 / 2.0, c.accent);
                k.icon_in(Icon::Check, badge, 11.0, c.accent_text);
            }
            let num = (i + 1).to_string();
            let top = Rect::new(r.x, r.y + r.h / 2 - p(20.0), r.w, p(24.0));
            k.text_center(Font::Semi, 17.0, top, &num, color);
            let size = if m.monitor.primary {
                format!("{} × {} · main", m.width(), m.height())
            } else {
                format!("{} × {}", m.width(), m.height())
            };
            let bottom = Rect::new(r.x, r.y + r.h / 2 + p(5.0), r.w, p(16.0));
            k.text_center(Font::Regular, 11.0, bottom, &size, c.text_muted);
            hits.push((r, hit));
        }
        self.hits.extend(hits);
        y + box_h
    }

    #[allow(clippy::too_many_arguments)]
    fn form_experience(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        parent: &str,
        inh: Inherit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        if self.inherit_card(
            cv,
            te,
            f,
            x,
            &mut y,
            w,
            parent,
            1,
            inh.display,
            "display settings",
        ) {
            return y - p(20.0);
        }
        let q = self.opts.quality;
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
        let cells = self.card(cv, x, y, w, &[p(52.0); PRESETS.len()]);
        for (i, (r, ((c, name), sub))) in cells.iter().zip(PRESETS.iter().zip(subs)).enumerate() {
            self.card_choice(
                cv,
                te,
                f,
                *r,
                name,
                sub,
                q.connection == *c,
                Hit::FormPreset(i),
            );
        }
        y += PRESETS.len() as i32 * p(52.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Colours");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = DEPTHS
            .iter()
            .enumerate()
            .map(|(i, d)| (format!("{d}-bit"), q.color_depth == *d, Hit::FormDepth(i)))
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(36.0)), &items);
        y += p(36.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Show");
        y += p(26.0);
        let rows = [
            (Icon::Monitor, "Desktop background", q.wallpaper),
            (Icon::Edit, "Font smoothing", q.font_smoothing),
            (Icon::Window, "Desktop composition", q.composition),
            (
                Icon::Fullscreen,
                "Window contents while dragging",
                q.window_drag,
            ),
            (Icon::Star, "Menu and window animations", q.animations),
            (Icon::Sliders, "Visual styles", q.visual_styles),
        ];
        let cells = self.card(cv, x, y, w, &[p(46.0); 6]);
        for (i, (r, (icon, label, on))) in cells.iter().zip(rows).enumerate() {
            self.card_switch_i(
                cv,
                te,
                f,
                *r,
                Some(icon),
                label,
                "",
                on,
                Hit::FormExperience(i as u8),
            );
        }
        y += 6 * p(46.0) + p(24.0);

        self.caption(cv, te, f, x, y, w, "Input");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[p(60.0)]);
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Edit),
            "Touch and pen",
            TOUCH_HINT,
            q.touch,
            Hit::FormExperience(6),
        );
        y += p(60.0) + p(24.0);
        let y = self.keyboard_choice(
            cv,
            te,
            f,
            (x, y, w),
            self.opts.keyboard,
            true,
            Hit::FormKeyboard,
        );
        if self.opts.keyboard == KeyboardMode::Remote {
            return y;
        }
        // RDP-68: with the session's layout known, typing goes as its keys,
        // which every program reads (some ignore typed text).
        let names: Vec<String> = SERVER_LAYOUTS.iter().map(|l| l.1.to_string()).collect();
        let chosen = self
            .opts
            .server_layout
            .and_then(|k| SERVER_LAYOUTS.iter().find(|l| l.0 == k))
            .map(|l| l.1);
        let y = self.device_card(
            cv,
            te,
            f,
            x,
            y + p(8.0),
            w,
            "Server keyboard layout",
            "Unknown: send text as typed",
            &names,
            chosen,
            Hit::FormServerLayout,
        );
        self.hint(
            cv,
            te,
            f,
            x,
            y - p(4.0),
            w,
            "Name it so every program takes your typing (some ignore typed text). The server helper reports it by itself.",
        );
        y + p(28.0)
    }

    /// The Keyboard choice (RDP-32): segments and one line on the chosen
    /// one. `long`: the editor's full names. Returns the y below it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn keyboard_choice(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        (x, mut y, w): (i32, i32, i32),
        mode: KeyboardMode,
        long: bool,
        hit: impl Fn(usize) -> Hit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        self.caption(cv, te, f, x, y, w, "Keyboard");
        y += p(26.0);
        let items: Vec<(String, bool, Hit)> = KeyboardMode::ALL
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let name = match (long, k) {
                    (true, KeyboardMode::Remote) => "Remote layout",
                    (true, KeyboardMode::Translate) => "Translate typing",
                    _ => k.label(),
                };
                (name.to_string(), mode == *k, hit(i))
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0);
        self.hint(cv, te, f, x, y + p(20.0), w, mode.hint());
        y + p(32.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn form_sharing(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        parent: &str,
        inh: Inherit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        let c = pal();
        if self.inherit_card(cv, te, f, x, &mut y, w, parent, 2, inh.sharing, "sharing") {
            return y - p(20.0);
        }
        let o = self.opts.clone();
        let rows = [
            (
                0u8,
                Icon::Clipboard,
                "Clipboard",
                "Text, images and files, both ways",
                o.clipboard,
            ),
            (
                1,
                Icon::Speaker,
                "Sound",
                "Remote audio plays on this PC",
                o.sound,
            ),
            (
                4,
                Icon::Mic,
                "Microphone",
                "This PC's microphone in the session",
                o.microphone,
            ),
            (
                5,
                Icon::Camera,
                "Camera",
                "This PC's cameras in the session",
                o.camera,
            ),
            (
                2,
                Icon::Printer,
                "Printers",
                "Local printers in the session",
                o.printers,
            ),
            (
                3,
                Icon::SmartCard,
                "Smart cards",
                "Local readers and cards",
                o.smart_cards,
            ),
        ];
        self.caption(cv, te, f, x, y, w, "Devices");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &[p(58.0); 6]);
        for (r, (i, icon, label, sub, on)) in cells.iter().zip(rows) {
            self.card_switch_i(cv, te, f, *r, Some(icon), label, sub, on, Hit::FormShare(i));
        }
        y += 6 * p(58.0) + p(24.0);
        y = self.ports_card(cv, te, f, (x, y, w), &o.ports, 58.0, Hit::FormPort);

        if o.sound {
            y = self.device_card(
                cv,
                te,
                f,
                x,
                y,
                w,
                "Play sound on",
                "Default output",
                &self.speakers.clone(),
                o.speaker.as_deref(),
                Hit::FormSpeaker,
            );
        }
        if o.microphone {
            y = self.device_card(
                cv,
                te,
                f,
                x,
                y,
                w,
                "Record from",
                "Default microphone",
                &self.mics.clone(),
                o.mic.as_deref(),
                Hit::FormMic,
            );
        }
        if o.camera {
            y = self.device_card(
                cv,
                te,
                f,
                x,
                y,
                w,
                "Share camera",
                "All cameras",
                &self.cams.clone(),
                o.cam.as_deref(),
                Hit::FormCam,
            );
        }

        self.caption(cv, te, f, x, y, w, "Shared folders");
        y += p(26.0);
        let n = o.drives.len();
        let mut heights = vec![p(48.0); n];
        heights.push(p(56.0));
        let cells = self.card(cv, x, y, w, &heights);
        for (i, (r, path)) in cells.iter().zip(&o.drives).enumerate() {
            let close = Rect::new(
                r.right() - p(44.0),
                r.y + (r.h - p(28.0)) / 2,
                p(28.0),
                p(28.0),
            );
            let mut k = Kit::new(cv, te, f, s);
            k.icon(
                Icon::Folder,
                r.x + p(16.0),
                r.y + (r.h - p(16.0)) / 2,
                16.0,
                c.accent,
            );
            k.text_in(
                Font::Regular,
                size::BODY,
                Rect::new(r.x + p(46.0), r.y, close.x - r.x - p(54.0), r.h),
                path,
                c.text,
            );
            self.icon_btn(
                cv,
                te,
                f,
                close,
                Icon::Close,
                Variant::DangerGhost,
                Hit::FormRemoveDrive(i),
            );
        }
        let r = cells[n];
        let browse = Button::secondary("Browse…").icon(Icon::FolderOpen);
        let add = Button::secondary("Add").icon(Icon::Plus);
        let (bw, aw) = (self.btn_w(te, f, &browse), self.btn_w(te, f, &add));
        let inner = Rect::new(
            r.x + p(12.0),
            r.y + (r.h - p(32.0)) / 2,
            r.w - p(24.0),
            p(32.0),
        );
        self.btn(
            cv,
            te,
            f,
            Rect::new(inner.x, inner.y, bw, inner.h),
            &browse,
            Hit::BrowseForm,
        );
        self.text_input(
            cv,
            te,
            f,
            Rect::new(
                inner.x + bw + p(8.0),
                inner.y,
                inner.w - bw - aw - p(16.0),
                inner.h,
            ),
            Field::FormDrive,
            r"or type a path, e.g. C:\Share",
        );
        self.btn(
            cv,
            te,
            f,
            Rect::new(inner.right() - aw, inner.y, aw, inner.h),
            &add,
            Hit::FormAddDrive,
        );
        let y = y + heights.iter().sum::<i32>();
        self.form_helper(cv, te, f, x, y, w)
    }

    /// The Ports card (RDP-74): a switch per serial or parallel port; none
    /// at all on a PC without ports. Returns the y below it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ports_card(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        (x, mut y, w): (i32, i32, i32),
        chosen: &[String],
        row_h: f32,
        hit: impl Fn(usize) -> Hit,
    ) -> i32 {
        let rows = port_rows(&self.local_ports, chosen);
        if rows.is_empty() {
            return y;
        }
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        self.caption(cv, te, f, x, y, w, "Ports");
        y += p(26.0);
        let cells = self.card(cv, x, y, w, &vec![p(row_h); rows.len()]);
        for (i, (r, name)) in cells.iter().zip(&rows).enumerate() {
            let sub = match (self.local_ports.contains(name), name.starts_with("LPT")) {
                (false, _) => "Not on this PC now",
                (true, false) => "Serial port of this PC",
                (true, true) => "Parallel port of this PC",
            };
            let on = chosen.contains(name);
            self.card_switch_i(cv, te, f, *r, Some(Icon::SerialPort), name, sub, on, hit(i));
        }
        y + rows.len() as i32 * p(row_h) + p(24.0)
    }

    /// A caption and a card choosing one local device (or the default).
    #[allow(clippy::too_many_arguments)]
    fn device_card(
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
        hit: fn(usize) -> Hit,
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
        let cells = self.card(cv, x, y, w, &vec![p(42.0); names.len()]);
        for (i, (r, name)) in cells.iter().zip(&names).enumerate() {
            self.card_radio(cv, te, f, *r, name, pick == i, hit(i));
        }
        y + names.len() as i32 * p(42.0) + p(20.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn form_advanced(
        &mut self,
        cv: &mut Canvas,
        te: &mut TextEngine,
        f: &Fonts,
        x: i32,
        mut y: i32,
        w: i32,
        parent: &str,
        inh: Inherit,
    ) -> i32 {
        let s = self.scale;
        let p = |v: f32| (v * s).round() as i32;
        // Per connection and never inherited, so above the inherited part.
        if self.group_edit.is_none() {
            self.caption(cv, te, f, x, y, w, "SECURITY");
            y += p(24.0);
            let cells = self.card(cv, x, y, w, &[p(60.0)]);
            let on = self.legacy_security;
            self.card_switch_i(
                cv,
                te,
                f,
                cells[0],
                Some(Icon::Warning),
                "Allow legacy RDP security (weak)",
                "Only for old servers without TLS: RC4 or Triple DES, easy to intercept",
                on,
                Hit::FormLegacySecurity,
            );
            y += p(60.0) + p(20.0);
            self.caption(cv, te, f, x, y, w, "SESSION");
            y += p(24.0);
            let rh = p(52.0);
            let cells = self.card(cv, x, y, w, &[p(60.0), rh, rh]);
            let admin = self.admin_console;
            self.card_switch_i(
                cv,
                te,
                f,
                cells[0],
                Some(Icon::Shield),
                "Console / admin session (/admin)",
                "Attach to session 0 and skip Connection Broker redirection",
                admin,
                Hit::FormAdminConsole,
            );
            self.field_row_i(
                cv,
                te,
                f,
                cells[1],
                "Alternate shell",
                Some(Icon::Terminal),
                Field::AlternateShell,
                r"Optional program, e.g. C:\Tools\pos.exe",
            );
            self.field_row_i(
                cv,
                te,
                f,
                cells[2],
                "Working directory",
                Some(Icon::Folder),
                Field::WorkingDir,
                "Optional startup folder for the alternate shell",
            );
            y += p(60.0) + 2 * rh + p(20.0);
            // Shadowing another user's session on this server (RDP-85).
            self.caption(cv, te, f, x, y, w, "OTHER SESSIONS");
            y += p(24.0);
            let cells = self.card(cv, x, y, w, &[p(60.0)]);
            let r = cells[0];
            let b = Button::secondary("Sessions…").icon(Icon::Monitors);
            let bw = self.btn_w(te, f, &b);
            self.row_text(
                cv,
                te,
                f,
                r,
                Some(Icon::Monitors),
                "Sessions on this server",
                "Watch or control a signed-in user's session (shadowing)",
                false,
                bw + p(24.0),
            );
            self.btn(
                cv,
                te,
                f,
                Rect::new(
                    r.right() - p(12.0) - bw,
                    r.y + (r.h - p(32.0)) / 2,
                    bw,
                    p(32.0),
                ),
                &b,
                Hit::ShadowOpen,
            );
            y += p(60.0) + p(20.0);
        }
        if self.inherit_card(
            cv,
            te,
            f,
            x,
            &mut y,
            w,
            parent,
            1,
            inh.display,
            "display settings",
        ) {
            return y - p(20.0);
        }
        let q = self.opts.quality;
        self.caption(cv, te, f, x, y, w, "GRAPHICS");
        y += p(24.0);
        let subs = [
            "Classic bitmap updates, for servers or setups where GFX misbehaves.",
            "Graphics pipeline with H.264. Smoother video and less traffic; the default.",
        ];
        let cells = self.card(cv, x, y, w, &[p(50.0); 2]);
        for (i, (r, (name, sub))) in cells
            .iter()
            .zip([("Bitmaps", subs[0]), ("GFX (H.264)", subs[1])])
            .enumerate()
        {
            self.card_choice(
                cv,
                te,
                f,
                *r,
                name,
                sub,
                q.gfx == (i == 1),
                Hit::FormGraphics(i),
            );
        }
        y += 2 * p(50.0) + p(8.0);
        let cells = self.card(cv, x, y, w, &[p(50.0)]);
        self.card_switch(
            cv,
            te,
            f,
            cells[0],
            "Video redirection",
            video_hint(q.gfx),
            q.video,
            Hit::FormGraphics(VIDEO_SWITCH),
        );
        y += p(50.0) + p(20.0);

        self.caption(cv, te, f, x, y, w, "NETWORK");
        y += p(24.0);
        let cells = self.card(cv, x, y, w, &[p(60.0)]);
        self.card_switch_i(
            cv,
            te,
            f,
            cells[0],
            Some(Icon::Network),
            "UDP transport",
            UDP_HINT,
            q.udp,
            Hit::FormUdp,
        );
        y += p(60.0) + p(20.0);

        self.caption(cv, te, f, x, y, w, "WINDOWS KEYS (WIN, ALT+TAB, …)");
        y += p(24.0);
        let items: Vec<(String, bool, Hit)> = WinKeys::ALL
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let t = match k {
                    WinKeys::Local => "On this PC",
                    WinKeys::Remote => "On the remote",
                    WinKeys::FullScreen => "Remote in full screen",
                };
                (t.to_string(), self.opts.win_keys == *k, Hit::FormWinKeys(i))
            })
            .collect();
        self.segmented(cv, te, f, Rect::new(x, y, w, p(34.0)), &items);
        y += p(34.0) + p(20.0);

        self.caption(cv, te, f, x, y, w, "COMPRESSION");
        y += p(24.0);
        let items: Vec<(String, bool, Hit)> = COMPRESSION
            .iter()
            .enumerate()
            .map(|(i, (key, name))| {
                (
                    name.to_string(),
                    q.compression == *key,
                    Hit::FormCompression(i),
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
            y + p(16.0),
            w,
            "Less data on slow links, a little more CPU. Off is fastest on a LAN.",
        );
        y + p(24.0)
    }

    /// The edited item is an SSH connection (groups have no type).
    pub(super) fn form_is_ssh(&self) -> bool {
        self.group_edit.is_none() && self.protocol == Protocol::Ssh
    }
}

/// Snapshot sample: enterprise connection on the Advanced page (`/admin`,
/// alternate shell, working directory) with secondary actions (`Duplicate`,
/// `Export .rdp…`) in the header.
pub fn sample_form_enterprise() -> Ui {
    let c = Connection {
        name: "ERP-Prod01".into(),
        host: "erp.corp.example".into(),
        port: 3389,
        user: "CORP\\alice".into(),
        group: "Production".into(),
        password: Some("secret".into()),
        gateway: "rdg.corp.example".into(),
        gateway_user: "GW\\alice-adm".into(),
        gateway_password: Some("gw-secret".into()),
        admin_console: true,
        alternate_shell: r"C:\ERP\erpclient.exe".into(),
        working_dir: r"C:\ERP".into(),
        ..Default::default()
    };
    let mut store = Store::memory(vec![c]);
    store.vault_sample();
    let mut m = Ui::new(store, 1.0);
    m.select(0);
    m.form_page = 4;
    m
}
