//! Sample UI builders for `--snapshot-ui` and unit tests.

use super::*;

/// The Settings page (with the vault open when `vault`).
pub fn sample_settings(vault: bool) -> Ui {
    let mut m = sample(false);
    m.settings_open = true;
    m.client_fp = "8c41 d2e0 77b3 19fa 0e58 c6a2 4b9d 31e7 f05c a813".into();
    if vault {
        m.store.vault_sample();
        m.change_master = true;
    }
    m
}

/// Settings with MobaXterm's and mRemoteNG's files found on this PC.
pub fn sample_settings_found() -> Ui {
    let mut m = sample_settings(false);
    m.import_found = vec![
        crate::import::Found {
            app: "MobaXterm",
            path: r"C:\Users\alex\AppData\Roaming\MobaXterm\MobaXterm.ini".into(),
        },
        crate::import::Found {
            app: "mRemoteNG",
            path: r"C:\Users\alex\AppData\Roaming\mRemoteNG\confCons.xml".into(),
        },
    ];
    m.home_scroll = 380;
    m
}

/// Settings with a picked import file waiting: an mRemoteNG file with a
/// custom master password (`password`), or an RDCMan file (no password row).
pub fn sample_settings_import(password: bool) -> Ui {
    use crate::import::{Format, Probe};
    let mut m = sample_settings(false);
    let (file, format) = if password {
        ("confCons.xml", Format::MRemoteNg)
    } else {
        ("servers.rdg", Format::RdcMan)
    };
    m.import_file = Some(file.into());
    m.import_probe = Some(Probe {
        format,
        needs_password: password,
    });
    m.home_scroll = 380;
    m
}

/// The connection editor on `page` for a top-level connection.
/// The Experience page scrolled to the keyboard, with a server layout
/// named (RDP-68).
pub fn sample_form_keyboard() -> Ui {
    let mut m = sample_form(2);
    m.opts.keyboard = KeyboardMode::Auto;
    m.opts.server_layout = Some(0x0407);
    m.home_scroll = 1100;
    m
}

pub fn sample_form(page: u8) -> Ui {
    let mut m = sample(false);
    m.store.connections[2].password = Some("sample".into());
    m.select(2);
    m.focus = None;
    m.form_page = page;
    m.speakers = vec![
        "Speakers (Realtek Audio)".into(),
        "Headset (USB Audio)".into(),
    ];
    m.mics = vec!["Headset microphone (USB Audio)".into()];
    m.cams = vec!["Integrated Camera".into(), "USB Webcam".into()];
    let mon =
        |name: &str, left: i32, w: u32, h: u32, primary: bool| crate::monitors::LocalMonitor {
            name: name.into(),
            monitor: rdp::Monitor::new(left, 0, w, h, primary),
        };
    m.local_monitors = vec![
        mon(r"\.\DISPLAY2", -1920, 1920, 1080, false),
        mon(r"\.\DISPLAY1", 0, 2560, 1440, true),
        mon(r"\.\DISPLAY3", 2560, 1920, 1080, false),
    ];
    m.opts.monitors = vec![r"\.\DISPLAY1".into(), r"\.\DISPLAY3".into()];
    m.opts.sound = true;
    m.opts.microphone = true;
    // The Sharing page shows the camera choice; the other pages keep
    // their summary as before.
    m.opts.camera = page == 3;
    m.opts.clipboard = true;
    m.opts.drives = vec![r"C:\Share".into()];
    m
}

/// The Ports card: this PC has COM3, COM4 and LPT1; COM3 is shared and the
/// connection also names COM7, which is unplugged. `panel`: the session's
/// Sharing page, else the editor's.
pub fn sample_ports(panel: bool) -> Ui {
    let local: Vec<String> = ["COM3", "COM4", "LPT1"].map(String::from).to_vec();
    let mut m = if panel {
        let mut m = sample_panel(0, false);
        if let Some(t) = m.tab_mut(1) {
            t.ports = vec!["COM3".into()];
        }
        m
    } else {
        let mut m = sample_form(3);
        m.opts.ports = vec!["COM3".into(), "COM7".into()];
        m
    };
    m.local_ports = local;
    m
}

/// The editor's sign-in with a gateway: the "Gateway over RPC" switch on.
/// An SSH connection in the editor, and in the sidebar (RDP-87).
pub fn sample_form_ssh() -> Ui {
    let mut m = sample(false);
    m.store.connections.push(Connection {
        name: "Web server".into(),
        host: "web1.lab.local".into(),
        port: 22,
        user: "ops".into(),
        group: "Work/Lab".into(),
        protocol: Protocol::Ssh,
        ssh_key: r"C:\Users\alex\.ssh\id_ed25519".into(),
        ..Connection::default()
    });
    let i = m.store.connections.len() - 1;
    m.select(i);
    m.focus = None;
    m
}

/// An RDP connection through an SSH jump host (RDP-88).
pub fn sample_form_jump() -> Ui {
    let mut m = sample(false);
    m.store.connections[2].jump = "ops@bastion.corp.example".into();
    m.select(2);
    m.focus = None;
    m.form_page = 0;
    m.home_scroll = 480;
    m
}

/// The Home view with SSH connections and a jump host among the cards.
pub fn sample_home_ssh() -> Ui {
    let mut m = sample_home();
    for (name, host, group) in [
        ("Web server", "web1.lab.local", "Work/Lab"),
        ("Router", "192.168.1.1", ""),
    ] {
        m.store.connections.push(Connection {
            name: name.into(),
            host: host.into(),
            port: 22,
            user: "ops".into(),
            group: group.into(),
            protocol: Protocol::Ssh,
            ..Connection::default()
        });
    }
    m.store.connections[2].jump = "ops@bastion.corp.example".into();
    m
}

pub fn sample_form_gateway_rpc() -> Ui {
    let mut m = sample(false);
    m.store.connections[2].gateway = "rdg.corp.example".into();
    m.store.connections[2].gateway_rpc = true;
    m.select(2);
    m.focus = None;
    m.form_page = 0;
    m.home_scroll = 480;
    m
}

/// A session tab waiting for the user to trust the server certificate.
pub fn sample_cert(changed: bool) -> Ui {
    let mut m = sample(true);
    if let Some(t) = m.tab_mut(1) {
        t.state = TabState::Connecting;
        t.cert = Some(CertPrompt {
            fingerprint: (0..32u8)
                .map(|b| format!("{:02X}", b.wrapping_mul(37)))
                .collect::<Vec<_>>()
                .join(":"),
            changed,
            host: "10.0.0.15".into(),
            ssh: false,
        });
    }
    m
}

/// A session tab waiting for the user to trust a jump host's SSH key.
pub fn sample_ssh_key(changed: bool) -> Ui {
    let mut m = sample(true);
    if let Some(t) = m.tab_mut(1) {
        t.state = TabState::Connecting;
        t.live.jump = Some("ops@bastion.corp.example".into());
        t.cert = Some(CertPrompt {
            fingerprint: "SHA256:k3Vq0Zp8yR2mXwT6cB1nH4sL9eJ7aU5dG0fK2iO3vQw".into(),
            changed,
            host: "bastion.corp.example".into(),
            ssh: true,
        });
    }
    m
}

/// A session tab with the quick panel on `page`; page 2 shows a quality
/// change waiting for a reconnect. `fullscreen` lays it out full screen.
pub fn sample_panel(page: u8, fullscreen: bool) -> Ui {
    let mut m = sample(true);
    m.cams = vec!["Integrated Camera".into(), "USB Webcam".into()];
    m.drawer_page = page;
    m.fullscreen = fullscreen;
    m.speakers = vec![
        "Speakers (Realtek Audio)".into(),
        "Headset (USB Audio)".into(),
    ];
    if let Some(t) = m.tab_mut(1) {
        t.clipboard = true;
        t.sound = true;
        t.speaker = Some("Headset (USB Audio)".into());
        t.camera = true;
        t.cam = Some("USB Webcam".into());
        if page == 2 {
            t.quality.wallpaper = false;
        }
        if page == 3 {
            // Redirected after logon, with network auto-detect results.
            t.redirected_to = Some("rdsh2.corp.example".into());
            t.network = Some("RTT 14 ms · 50.0 Mbit/s".into());
            t.keyboard_layout = Some(0x0407);
        }
    }
    m
}

/// A running RemoteApp tab for the sample's "Office apps" connection: Ledger
/// open with a dialog, Planner starting.
pub(super) fn sample_apps_session(m: &mut Ui, active: bool) {
    let apps = m.store.connections[3].apps.clone();
    let before = m.active;
    m.open_tab(3, "Office apps".into(), "apps.corp.example".into(), false);
    let icon = |rgb: u32| {
        let mut px = Vec::new();
        for y in 0..16u32 {
            for x in 0..16u32 {
                let edge = x == 0 || y == 0 || x == 15 || y == 15;
                let c = if edge { 0xFFFFFF } else { rgb };
                px.extend([(c >> 16) as u8, (c >> 8) as u8, c as u8, 255]);
            }
        }
        Some((16, 16, px))
    };
    if let Some(t) = m.tab_mut(3) {
        t.state = TabState::Connected {
            width: 4480,
            height: 1440,
            bpp: 32,
        };
        t.remote_app = Some(RemoteAppView {
            apps,
            windows: vec![
                AppWindowItem {
                    id: 0x2001,
                    title: "Budget 2027 - Ledger".into(),
                    icon: icon(0x3D7BD9),
                    minimized: false,
                },
                AppWindowItem {
                    id: 0x2002,
                    title: "Q3 forecast - Ledger".into(),
                    icon: icon(0x3D7BD9),
                    minimized: true,
                },
            ],
            running: vec!["||Ledger".into()],
            starting: vec!["||Planner".into()],
        });
    }
    if !active {
        m.active = before;
    }
}

/// The editor of the "Office apps" connection (Opens: Apps), with its
/// session running so the sidebar shows the app dots.
pub fn sample_apps_form() -> Ui {
    let mut m = sample(false);
    sample_apps_session(&mut m, false);
    m.select(3);
    m.focus = None;
    m.field_mut(Field::AppProgram)
        .set(r"\\fs01\tools\timesheet.exe");
    m.set_message("Added Expense report. Save keeps it.", Tone::Muted);
    m
}

/// A desktop connection ("Test VM") with an app of its own: the app is
/// listed under it in the sidebar and in its editor, Connect still opens
/// the desktop.
pub fn sample_desktop_apps() -> Ui {
    let mut m = sample(false);
    m.store.connections[2].apps.push(AppEntry {
        name: "Event viewer".into(),
        program: "eventvwr.msc".into(),
        ..Default::default()
    });
    m.select(2);
    m.focus = None;
    m
}

/// The RemoteApp session tab.
pub fn sample_apps_tab() -> Ui {
    let mut m = sample(false);
    sample_apps_session(&mut m, true);
    m.set_message("Connected: apps.corp.example (4480×1440).", Tone::Muted);
    m
}

/// The sample with the "Work" group open (snapshot of the group form).
pub fn sample_group() -> Ui {
    let mut m = sample(false);
    if let Some(i) = m.store.group_index("Work") {
        m.select_group(i);
    }
    // Also shows the status-bar update button.
    m.update = Some("0.2.0".into());
    m
}

/// The quit question over a session tab.
pub fn sample_exit() -> Ui {
    let mut m = sample(true);
    m.confirm_exit = Some(2);
    m
}

/// Locked with sessions open (RDP-119): the unlock card covers the
/// window and no session tab shows.
pub fn sample_locked_sessions() -> Ui {
    let mut m = sample(true);
    m.store.vault_sample();
    m.store.lock();
    m.vault_locked();
    m
}

/// The Build server tab in a given state: 0 connecting, 1 ended, 2 failed,
/// 3 shown on its monitors (spanned).
pub fn sample_tab_state(state: u8) -> Ui {
    let mut m = sample(false);
    m.active = Some(2);
    if let Some(t) = m.tab_mut(2) {
        t.state = match state {
            0 => TabState::Connecting,
            1 => TabState::Ended("The server ended the session (logged off).".into()),
            2 => t.state.clone(),
            _ => {
                t.spanned = true;
                TabState::Connected {
                    width: 4480,
                    height: 1440,
                    bpp: 32,
                }
            }
        };
    }
    m
}

/// No saved connections yet (first start).
pub fn sample_empty() -> Ui {
    let mut m = Ui::new(Store::memory(Vec::new()), 1.0);
    m.focus = None;
    m
}

/// First start with MobaXterm's sessions found on this PC.
pub fn sample_empty_found() -> Ui {
    let mut m = sample_empty();
    m.import_found = sample_settings_found().import_found;
    m
}

/// The Home view with live sessions (one a RemoteApp), favourites,
/// history and a few more connections; a fixed clock (a Saturday evening).
pub fn sample_home() -> Ui {
    let mut m = sample(false);
    for (name, host, group, user) in [
        ("SQL server", "sql-02.lab.local", "Work/Lab", r"LABuilder"),
        ("Jump host", "jump.corp.example", "Work", r"CORPlex"),
        ("Media PC", "192.168.1.40", "", "media"),
        ("Home NAS", "nas.home.arpa", "", "admin"),
    ] {
        m.store.connections.push(Connection {
            name: name.into(),
            host: host.into(),
            port: 3389,
            user: user.into(),
            group: group.into(),
            inherit: if group.is_empty() {
                Inherit::default()
            } else {
                Inherit::ALL
            },
            ..Default::default()
        });
    }
    m.store.connections[5].kerberos = true;
    sample_apps_session(&mut m, false);
    m.home_sample(1_794_679_200 + 2 * 3600);
    m.focus = Some(Field::Quick);
    m.message = None;
    m
}

/// The Home view with text typed into quick connect.
pub fn sample_home_typed(text: &str) -> Ui {
    let mut m = sample_home();
    m.home_sample_typed(text);
    m
}

/// Sample data for `--snapshot-ui`; never the user's saved connections.
pub fn sample(session_tab: bool) -> Ui {
    let mut store = Store::memory(vec![
        Connection {
            name: "Office workstation".into(),
            host: "10.0.0.15".into(),
            port: 3389,
            user: r"CORP\alex".into(),
            width: 0,
            height: 0,
            options: SessionOptions::default(),
            password: None,
            gateway: String::new(),
            kerberos: false,
            group: "Work".into(),
            inherit: Inherit::ALL,
            ..Default::default()
        },
        Connection {
            name: "Build server".into(),
            host: "build-01.lab.local".into(),
            port: 3389,
            user: r"LAB\builder".into(),
            width: 1920,
            height: 1080,
            options: SessionOptions::default(),
            password: None,
            gateway: String::new(),
            kerberos: false,
            group: "Work/Lab".into(),
            inherit: Inherit {
                credentials: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Connection {
            name: "Test VM (Windows 11)".into(),
            host: "192.168.56.20".into(),
            port: 3390,
            user: "tester".into(),
            width: 1600,
            height: 900,
            options: SessionOptions::default(),
            password: None,
            gateway: String::new(),
            kerberos: false,
            group: String::new(),
            inherit: Inherit::default(),
            opens: Opens::Desktop,
            apps: Vec::new(),
            ..Default::default()
        },
        Connection {
            name: "Office apps".into(),
            host: "apps.corp.example".into(),
            port: 3389,
            user: r"CORP\alex".into(),
            password: Some("sample".into()),
            opens: Opens::Apps,
            apps: vec![
                AppEntry {
                    name: "Ledger".into(),
                    program: "||Ledger".into(),
                    ..Default::default()
                },
                AppEntry {
                    name: "Planner".into(),
                    program: "||Planner".into(),
                    ..Default::default()
                },
                AppEntry {
                    name: "Expense report".into(),
                    program: r"C:\Tools\expenses.exe".into(),
                    args: "/user %USERNAME%".into(),
                    working_dir: r"C:\Tools".into(),
                },
            ],
            ..Default::default()
        },
    ]);
    store.adopt_groups();
    if let Some(i) = store.group_index("Work") {
        let g = &mut store.groups[i];
        g.user = r"CORP\alex".into();
        g.options.clipboard = true;
        g.options.sound = true;
        g.options.scale = Some(125);
    }
    if let Some(i) = store.group_index("Work/Lab") {
        store.groups[i].inherit = Inherit::ALL;
    }
    let mut m = Ui::new(store, 1.0);
    m.open_tab(1, "Office workstation".into(), "10.0.0.15".into(), true);
    m.tabs[0].state = TabState::Connected {
        width: 1280,
        height: 720,
        bpp: 32,
    };
    m.tabs[0].clipboard = true;
    m.tabs[0].drives.push(SharedDrive {
        device_id: 1,
        name: "Share".into(),
        path: r"D:\Share".into(),
    });
    m.open_tab(2, "Build server".into(), "build-01.lab.local".into(), false);
    m.tabs[1].state = TabState::Failed(
        "authentication failed: server error 0xc000006d STATUS_LOGON_FAILURE".into(),
    );
    m.tabs[1].live = Live {
        user: r"LAB\builder".into(),
        port: 3389,
        failure: Some(crate::failure::Failure {
            cause: crate::failure::Cause::WrongPassword,
            step: Some(rdp::ConnectStep::SignIn),
        }),
        ..Live::default()
    };
    m.active = if session_tab { Some(1) } else { None };
    m.set_message("Connected to 10.0.0.15.", Tone::Muted);
    m
}
