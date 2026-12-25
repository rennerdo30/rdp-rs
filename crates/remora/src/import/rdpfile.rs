//! Standard Microsoft Remote Desktop (`.rdp`) file parser and serializer
//! (RDP-104).
//!
//! Microsoft `.rdp` files (`mstsc.exe`, Azure Virtual Desktop, RemoteApp) are
//! plain text `key:type:value` lines encoded as UTF-8 or UTF-16LE (typically
//! with a BOM when saved by `mstsc.exe`). Types are `s` (string), `i`
//! (integer), and `b` (binary, e.g. DPAPI-encrypted `password 51`, ignored
//! safely).

use std::collections::HashMap;

use crate::store::{
    AppEntry, Connection, DisplayMode, Opens, Protocol, SessionOptions, default_app_name,
};

/// Upper bound on `.rdp` file byte length (real files are a few kilobytes).
const MAX_RDP_BYTES: usize = 1 << 20;

/// Parsed `.rdp` connection together with extra metadata that Wave 2 CLI/UI
/// callers may apply beyond [`Connection`].
#[derive(Clone, Debug, PartialEq)]
#[allow(
    dead_code,
    reason = "metadata fields used by Wave 2 CLI/UI wiring (RDP-104)"
)]
pub struct RdpFile {
    pub connection: Connection,
    pub smart_sizing: bool,
    pub fullscreen: bool,
    pub admin: bool,
    pub alternate_shell: Option<String>,
    pub working_dir: Option<String>,
    pub authentication_level: Option<u8>,
    pub enable_credssp: Option<bool>,
    pub redirect_com_ports: bool,
    pub redirect_drives: bool,
    pub drives_to_redirect: Option<String>,
}

/// Decodes raw `.rdp` bytes as text (UTF-8 with/without BOM, or UTF-16LE/BE
/// with BOM, or BOM-less UTF-16LE when NUL bytes are present), rejecting
/// oversized, binary, or invalidly encoded input.
pub(super) fn decode(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("The .rdp file is empty.".into());
    }
    if bytes.len() > MAX_RDP_BYTES {
        return Err("The .rdp file is too large.".into());
    }

    let text = match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => std::str::from_utf8(rest)
            .map(str::to_owned)
            .map_err(|_| "The .rdp file is not valid UTF-8 text.".to_string())?,
        [0xFF, 0xFE, rest @ ..] => decode_utf16(rest, false)?,
        [0xFE, 0xFF, rest @ ..] => decode_utf16(rest, true)?,
        _ if bytes.contains(&0) => decode_utf16(bytes, false)?,
        _ => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "The .rdp file is not valid UTF-8 text.".to_string())?,
    };

    let text = text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_string();
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err("The .rdp file contains binary or control characters.".into());
    }
    Ok(text)
}

fn decode_utf16(bytes: &[u8], be: bool) -> Result<String, String> {
    let (chunks, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err("The .rdp file is not valid UTF-16 text.".into());
    }
    let units: Vec<u16> = chunks
        .iter()
        .map(|&b| {
            if be {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|_| "The .rdp file is not valid UTF-16 text.".into())
}

/// Parses one `key:type:value` line (`s`, `i`, or `b` type tag).
fn parse_line(line: &str) -> Option<(&str, char, &str)> {
    let (raw_key, rest) = line.split_once(':')?;
    let key = raw_key.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'.'))
    {
        return None;
    }
    let (ty, val) = rest.split_once(':')?;
    if ty.len() != 1 {
        return None;
    }
    let kind = ty.as_bytes()[0].to_ascii_lowercase() as char;
    if !matches!(kind, 's' | 'i' | 'b') {
        return None;
    }
    Some((key, kind, val))
}

/// Returns `true` if decoded text looks like a `.rdp` file (and not XML, JSON,
/// or INI) by requiring every non-empty line to be `key:type:value` and at
/// least one `full address:s:` or `alternate full address:s:` entry.
pub(super) fn looks_like(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.is_empty() || trimmed.starts_with(['<', '{', '[']) {
        return false;
    }
    let mut has_address = false;
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, kind, _)) = parse_line(line) else {
            return false;
        };
        if kind == 's'
            && (key.eq_ignore_ascii_case("full address")
                || key.eq_ignore_ascii_case("alternate full address"))
        {
            has_address = true;
        }
    }
    has_address
}

fn parse_int(val: &str) -> Option<i64> {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

/// Parses raw `.rdp` file bytes into an [`RdpFile`].
pub fn parse(bytes: &[u8]) -> Result<RdpFile, String> {
    parse_with_name(bytes, None)
}

/// Parses raw `.rdp` file bytes into an [`RdpFile`], preferring `name_hint`
/// when provided and non-empty.
#[allow(dead_code, reason = "used by Wave 2 CLI/UI single-file open (RDP-104)")]
pub fn parse_with_name(bytes: &[u8], name_hint: Option<&str>) -> Result<RdpFile, String> {
    let text = decode(bytes)?;
    parse_str(&text, name_hint)
}

/// Parses already-decoded `.rdp` text into an [`RdpFile`].
pub(super) fn parse_str(text: &str, name_hint: Option<&str>) -> Result<RdpFile, String> {
    let mut fields: HashMap<String, (char, &str)> = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, kind, val)) = parse_line(line) else {
            return Err(format!("Invalid .rdp setting on line {}.", idx + 1));
        };
        if kind == 'b' {
            // Binary entries (such as DPAPI password blobs) are ignored safely.
            continue;
        }
        fields.insert(key.to_ascii_lowercase(), (kind, val));
    }

    let str_val = |k: &str| -> Option<&str> {
        fields
            .get(k)
            .and_then(|&(kind, v)| (kind == 's').then_some(v.trim()))
    };
    let int_val = |k: &str| -> Option<i64> {
        fields
            .get(k)
            .and_then(|&(kind, v)| (kind == 'i').then_some(v))
            .and_then(parse_int)
    };
    let flag = |k: &str| int_val(k) == Some(1);

    let raw_addr = str_val("full address")
        .filter(|s| !s.is_empty())
        .or_else(|| str_val("alternate full address").filter(|s| !s.is_empty()))
        .unwrap_or("");
    let (host, addr_port) = super::split_host_port(raw_addr);
    let host = host.trim().to_string();
    let addr_port = addr_port.filter(|&p| p > 0);
    if host.is_empty() {
        return Err("The .rdp file has no server address.".into());
    }

    let server_port = int_val("server port")
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0);
    let port = server_port
        .or(addr_port)
        .unwrap_or_else(|| Protocol::Rdp.default_port());

    let user = super::user_with_domain(
        str_val("username").unwrap_or(""),
        str_val("domain").unwrap_or(""),
    );

    let gateway = match int_val("gatewayusagemethod") {
        Some(1 | 2) | None => str_val("gatewayhostname").unwrap_or("").to_string(),
        Some(_) => String::new(),
    };

    let dim = |k: &str| {
        int_val(k)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&n| n > 0)
    };
    let fullscreen = int_val("screen mode id") == Some(2);
    let (width, height) = if fullscreen {
        (0, 0)
    } else {
        match (dim("desktopwidth"), dim("desktopheight")) {
            (Some(w), Some(h)) => (w, h),
            _ => (0, 0),
        }
    };
    let smart_sizing = flag("smart sizing");

    let mut options = SessionOptions::default();
    if smart_sizing {
        options.display_mode = DisplayMode::SmartSize;
    }
    if let Some(bpp) = int_val("session bpp").and_then(|v| u16::try_from(v).ok()) {
        options.quality.color_depth = rdp::experience::valid_color_depth(bpp);
    }
    options.clipboard = flag("redirectclipboard");
    options.printers = flag("redirectprinters");
    options.smart_cards = flag("redirectsmartcards");
    options.sound = int_val("audiomode") == Some(0);
    options.microphone = flag("audiocapturemode");

    let redirect_com_ports = flag("redirectcomports");
    let drives_to_redirect = str_val("drivestoredirect")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let redirect_drives = flag("redirectdrives") || drives_to_redirect.is_some();

    let working_dir = str_val("shell working directory")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let alternate_shell = str_val("alternate shell")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let admin = flag("administrative session");
    let authentication_level =
        int_val("authentication level").and_then(|v| (0..=3).contains(&v).then_some(v as u8));
    let enable_credssp = match int_val("enablecredsspsupport") {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => None,
    };

    let remote_app_mode = flag("remoteapplicationmode");
    let remote_app_program = str_val("remoteapplicationprogram")
        .unwrap_or("")
        .to_string();
    let remote_app_name = str_val("remoteapplicationname").unwrap_or("").to_string();
    let remote_app_cmdline = str_val("remoteapplicationcmdline")
        .unwrap_or("")
        .to_string();

    let (opens, apps) = if remote_app_mode && !remote_app_program.is_empty() {
        let app_name = if remote_app_name.is_empty() {
            default_app_name(&remote_app_program)
        } else {
            remote_app_name
        };
        (
            Opens::Apps,
            vec![AppEntry {
                name: app_name,
                program: remote_app_program,
                args: remote_app_cmdline,
                working_dir: working_dir.clone().unwrap_or_default(),
            }],
        )
    } else {
        (Opens::Desktop, Vec::new())
    };

    let name = match name_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(hint) => hint.to_string(),
        None => host.clone(),
    };

    let connection = Connection {
        name,
        host,
        port,
        user,
        width,
        height,
        options,
        gateway,
        admin_console: admin,
        alternate_shell: alternate_shell.clone().unwrap_or_default(),
        working_dir: if opens == Opens::Apps {
            String::new()
        } else {
            working_dir.clone().unwrap_or_default()
        },
        opens,
        apps,
        protocol: Protocol::Rdp,
        ..Connection::default()
    };

    Ok(RdpFile {
        connection,
        smart_sizing,
        fullscreen,
        admin,
        alternate_shell,
        working_dir,
        authentication_level,
        enable_credssp,
        redirect_com_ports,
        redirect_drives,
        drives_to_redirect,
    })
}

fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

/// Serializes a Remora [`Connection`] into standard `.rdp` text lines.
#[allow(dead_code, reason = "used by Wave 2 Export .rdp UI (RDP-104)")]
pub fn export_rdp(conn: &Connection) -> String {
    let mut lines = Vec::new();
    let port = if conn.port == 0 {
        Protocol::Rdp.default_port()
    } else {
        conn.port
    };
    let host = sanitize(&conn.host);
    let host = host.trim();
    let full_address = if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        if port == 3389 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == 3389 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    lines.push(format!("full address:s:{full_address}"));
    if port != 3389 {
        lines.push(format!("server port:i:{port}"));
    }

    if conn.width > 0 && conn.height > 0 {
        lines.push("screen mode id:i:1".to_string());
        lines.push(format!("desktopwidth:i:{}", conn.width));
        lines.push(format!("desktopheight:i:{}", conn.height));
    } else {
        lines.push("screen mode id:i:2".to_string());
    }

    if conn.options.display_mode == DisplayMode::SmartSize {
        lines.push("smart sizing:i:1".to_string());
    }

    let bpp = rdp::experience::valid_color_depth(conn.options.quality.color_depth);
    lines.push(format!("session bpp:i:{bpp}"));

    let user = sanitize(&conn.user);
    let user = user.trim();
    if !user.is_empty() {
        lines.push(format!("username:s:{user}"));
    }

    let gateway = sanitize(&conn.gateway);
    let gateway = gateway.trim();
    if !gateway.is_empty() {
        lines.push(format!("gatewayhostname:s:{gateway}"));
        lines.push("gatewayusagemethod:i:1".to_string());
    } else {
        lines.push("gatewayusagemethod:i:0".to_string());
    }

    let flag_num = |b: bool| if b { 1 } else { 0 };
    lines.push(format!(
        "audiomode:i:{}",
        if conn.options.sound { 0 } else { 2 }
    ));
    lines.push(format!(
        "audiocapturemode:i:{}",
        flag_num(conn.options.microphone)
    ));
    lines.push(format!(
        "redirectclipboard:i:{}",
        flag_num(conn.options.clipboard)
    ));
    lines.push(format!(
        "redirectprinters:i:{}",
        flag_num(conn.options.printers)
    ));
    lines.push(format!(
        "redirectsmartcards:i:{}",
        flag_num(conn.options.smart_cards)
    ));
    lines.push(format!(
        "redirectcomports:i:{}",
        flag_num(!conn.options.ports.is_empty())
    ));
    lines.push("redirectdrives:i:0".to_string());

    let mut wrote_working_dir = false;
    if conn.opens == Opens::Apps
        && let Some(app) = conn.apps.first()
    {
        let program = sanitize(&app.program);
        let program = program.trim();
        if !program.is_empty() {
            lines.push("remoteapplicationmode:i:1".to_string());
            lines.push(format!("remoteapplicationprogram:s:{program}"));
            let app_name = sanitize(&app.name);
            let app_name = app_name.trim();
            if !app_name.is_empty() {
                lines.push(format!("remoteapplicationname:s:{app_name}"));
            }
            let args = sanitize(&app.args);
            let args = args.trim();
            if !args.is_empty() {
                lines.push(format!("remoteapplicationcmdline:s:{args}"));
            }
            let working_dir = sanitize(&app.working_dir);
            let working_dir = working_dir.trim();
            if !working_dir.is_empty() {
                lines.push(format!("shell working directory:s:{working_dir}"));
                wrote_working_dir = true;
            }
        } else {
            lines.push("remoteapplicationmode:i:0".to_string());
        }
    } else {
        lines.push("remoteapplicationmode:i:0".to_string());
    }

    if conn.admin_console {
        lines.push("administrative session:i:1".to_string());
    }
    let alternate_shell = sanitize(&conn.alternate_shell);
    let alternate_shell = alternate_shell.trim();
    if !alternate_shell.is_empty() {
        lines.push(format!("alternate shell:s:{alternate_shell}"));
    }
    if !wrote_working_dir {
        let working_dir = sanitize(&conn.working_dir);
        let working_dir = working_dir.trim();
        if !working_dir.is_empty() {
            lines.push(format!("shell working directory:s:{working_dir}"));
        }
    }

    lines.push(format!(
        "enablecredsspsupport:i:{}",
        if conn.legacy_security { 0 } else { 1 }
    ));

    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}
