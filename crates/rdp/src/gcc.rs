//! T.124 GCC Conference Create Request/Response with the RDP client/server
//! data blocks (MS-RDPBCGR 2.2.1.3, 2.2.1.4).

use crate::cursor::{Put, Reader, utf16le};
use crate::error::{Result, proto};
use crate::mcs::put_per_len;

const CS_CORE: u16 = 0xC001;
const CS_SECURITY: u16 = 0xC002;
const CS_NET: u16 = 0xC003;
const CS_CLUSTER: u16 = 0xC004;
/// Client Message Channel Data (2.2.1.3.7).
const CS_MCS_MSGCHANNEL: u16 = 0xC006;
/// Client Multitransport Channel Data (2.2.1.3.8).
const CS_MULTITRANSPORT: u16 = 0xC00A;

const SC_CORE: u16 = 0x0C01;
const SC_SECURITY: u16 = 0x0C02;
const SC_NET: u16 = 0x0C03;
/// Server Message Channel Data (2.2.1.4.5).
const SC_MCS_MSGCHANNEL: u16 = 0x0C04;
/// Server Multitransport Channel Data (2.2.1.4.6).
const SC_MULTITRANSPORT: u16 = 0x0C08;

const RNS_UD_COLOR_8BPP: u16 = 0xCA01;
const RNS_UD_SAS_DEL: u16 = 0xAA03;
const RNS_UD_24BPP_SUPPORT: u16 = 0x0001;
const RNS_UD_16BPP_SUPPORT: u16 = 0x0002;
const RNS_UD_15BPP_SUPPORT: u16 = 0x0004;
const RNS_UD_32BPP_SUPPORT: u16 = 0x0008;
const RNS_UD_CS_SUPPORT_ERRINFO_PDU: u16 = 0x0001;
const RNS_UD_CS_WANT_32BPP_SESSION: u16 = 0x0002;
const RNS_UD_CS_STRONG_ASYMMETRIC_KEYS: u16 = 0x0008;
const RNS_UD_CS_VALID_CONNECTION_TYPE: u16 = 0x0020;
const RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL: u16 = 0x0100;
/// The client handles Server Heartbeat PDUs (MS-RDPBCGR 2.2.1.3.2, 2.2.16.1).
const RNS_UD_CS_SUPPORT_HEARTBEAT_PDU: u16 = 0x0400;
/// The client handles the Monitor Layout PDU (MS-RDPBCGR 2.2.1.3.2, 2.2.12.1).
const RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU: u16 = 0x0040;
/// The client takes part in network characteristics detection (2.2.1.3.2, 2.2.14).
const RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT: u16 = 0x0080;

pub struct ClientSettings<'a> {
    pub width: u16,
    pub height: u16,
    /// keyboardLayout, keyboardType, keyboardSubType, keyboardFunctionKey,
    /// imeFileName.
    pub keyboard: &'a crate::KeyboardInfo,
    pub client_name: &'a str,
    pub selected_protocol: u32,
    /// Desktop scale in percent (100..=500), as Windows' display scaling.
    pub scale: u32,
    /// 15, 16, 24 or 32 bits per pixel.
    pub color_depth: u16,
    pub connection_type: crate::ConnectionType,
    /// Static virtual channels: (name, options).
    pub channels: &'a [(&'a str, u32)],
    /// Offer the graphics pipeline (MS-RDPEGFX) in earlyCapabilityFlags.
    pub gfx: bool,
    /// Several monitors: sends TS_UD_CS_MONITOR and TS_UD_CS_MONITOR_EX
    /// (2.2.1.3.6, 2.2.1.3.10). Only for a server that set
    /// EXTENDED_CLIENT_DATA_SUPPORTED (2.2.1.2.1). `width` and `height`
    /// should be the layout's bounding box.
    pub monitors: Option<&'a crate::monitor::VirtualDesktop>,
    /// RedirectedSessionID from a Server Redirection PDU (2.2.1.3.5).
    pub redirected_session_id: Option<u32>,
    /// REDIRECTED_SMARTCARD: the redirection said LB_SMARTCARD_LOGON.
    pub redirected_smartcard: bool,
    /// Client Multitransport Channel Data flags (2.2.1.3.8), for example
    /// [`crate::multitransport::CLIENT_FLAGS`]; 0 sends no such block. With
    /// flags the message channel is asked for too: the Initiate
    /// Multitransport Request travels on it (2.2.1.3.7). Only for a server
    /// that set EXTENDED_CLIENT_DATA_SUPPORTED (an Extended Client Data Block).
    pub multitransport: u32,
}

fn block(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.put_u16(ty);
    out.put_u16((body.len() + 4) as u16);
    out.put_bytes(body);
}

fn fixed_utf16(s: &str, bytes: usize) -> Vec<u8> {
    let mut v = utf16le(s);
    v.truncate(bytes - 2);
    v.resize(bytes, 0);
    v
}

/// Builds all GCC client user data blocks for a standard connection.
pub fn client_data_blocks(s: &ClientSettings) -> Vec<u8> {
    client_data_blocks_with(s, false)
}

/// Builds all GCC client user data blocks (MS-RDPBCGR 2.2.1.3), optionally
/// requesting an `/admin` console session in `TS_UD_CS_CLUSTER` (2.2.1.3.5).
pub fn client_data_blocks_with(s: &ClientSettings, admin_console: bool) -> Vec<u8> {
    let mut out = Vec::new();

    let mut core = Vec::new();
    // Announce a current client (RDP 10.12): Windows decides which in-session
    // services to start (clipboard, audio) partly from how modern the client is.
    core.put_u32(0x0008_0011); // RDP_VERSION_10_12
    core.put_u16(s.width);
    core.put_u16(s.height);
    core.put_u16(RNS_UD_COLOR_8BPP);
    core.put_u16(RNS_UD_SAS_DEL);
    core.put_u32(s.keyboard.layout); // keyboardLayout
    core.put_u32(22621); // clientBuild
    core.put_bytes(&fixed_utf16(s.client_name, 32));
    core.put_u32(s.keyboard.kind); // keyboardType
    core.put_u32(s.keyboard.subtype); // keyboardSubType
    core.put_u32(s.keyboard.function_keys); // keyboardFunctionKey
    core.put_bytes(&s.keyboard.ime_file_name_field()); // imeFileName
    core.put_u16(RNS_UD_COLOR_8BPP); // postBeta2ColorDepth
    core.put_u16(1); // clientProductId
    core.put_u32(0); // serialNumber
    // 32 bpp is asked for with RNS_UD_CS_WANT_32BPP_SESSION; highColorDepth
    // then says 24 (2.2.1.3.2).
    let depth = crate::experience::valid_color_depth(s.color_depth);
    core.put_u16(depth.min(24)); // highColorDepth
    core.put_u16(
        RNS_UD_24BPP_SUPPORT | RNS_UD_16BPP_SUPPORT | RNS_UD_15BPP_SUPPORT | RNS_UD_32BPP_SUPPORT,
    );
    let want32 = if depth == 32 {
        RNS_UD_CS_WANT_32BPP_SESSION
    } else {
        0
    };
    core.put_u16(
        RNS_UD_CS_SUPPORT_ERRINFO_PDU
            | want32
            | RNS_UD_CS_STRONG_ASYMMETRIC_KEYS
            | RNS_UD_CS_VALID_CONNECTION_TYPE
            | RNS_UD_CS_SUPPORT_HEARTBEAT_PDU
            | if s.monitors.is_some() {
                RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU
            } else {
                0
            }
            | if s.gfx {
                RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL
            } else {
                0
            }
            | if autodetect(s) {
                RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT
            } else {
                0
            },
    );
    core.put_zeros(64); // clientDigProductId
    core.put_u8(s.connection_type as u8); // connectionType (valid per the flag above)
    core.put_u8(0); // pad1octet
    core.put_u32(s.selected_protocol);
    // Display scaling (MS-RDPBCGR 2.2.1.3.2): the physical size is derived
    // from the pixels at 96 DPI x scale, so the server's DPI math matches.
    let scale = s.scale.clamp(100, 500);
    let mm = |px: u16| (px as u32 * 2540 / (96 * scale)).clamp(10, 10_000);
    core.put_u32(mm(s.width)); // desktopPhysicalWidth (mm)
    core.put_u32(mm(s.height)); // desktopPhysicalHeight (mm)
    core.put_u16(0); // desktopOrientation: landscape
    core.put_u32(scale); // desktopScaleFactor
    core.put_u32(crate::disp::device_scale(scale)); // deviceScaleFactor
    block(&mut out, CS_CORE, &core);

    let mut sec = Vec::new();
    // encryptionMethods: none when TLS/CredSSP protect the session; 40, 56
    // and 128-bit RC4 and FIPS for Standard RDP Security (2.2.1.3.3, 5.3.2).
    sec.put_u32(if s.selected_protocol == crate::x224::PROTOCOL_RDP {
        crate::security::CLIENT_ENCRYPTION_METHODS
    } else {
        0
    });
    sec.put_u32(0); // extEncryptionMethods
    block(&mut out, CS_SECURITY, &sec);

    let mut net = Vec::new();
    net.put_u32(s.channels.len() as u32);
    for (name, options) in s.channels {
        let mut n = name.as_bytes().to_vec();
        n.resize(8, 0);
        net.put_bytes(&n);
        net.put_u32(*options);
    }
    block(&mut out, CS_NET, &net);

    // Auto-detect PDUs travel on the message channel (2.2.14.3), and so do
    // multitransport requests (2.2.15.1); asking for it is the Client
    // Message Channel Data, flags unused and zero (2.2.1.3.7).
    if autodetect(s) || s.multitransport != 0 {
        block(&mut out, CS_MCS_MSGCHANNEL, &[0; 4]);
    }
    if s.multitransport != 0 {
        block(&mut out, CS_MULTITRANSPORT, &s.multitransport.to_le_bytes());
    }

    block(&mut out, CS_CLUSTER, &cluster_data(s, admin_console));

    if let Some(d) = s.monitors {
        out.extend(crate::monitor::client_monitor_data(d));
        out.extend(crate::monitor::client_monitor_ex_data(d, s.scale));
    }
    out
}

/// Network auto-detection is on for CONNECTION_TYPE_AUTODETECT (2.2.1.3.2).
fn autodetect(s: &ClientSettings) -> bool {
    s.connection_type == crate::ConnectionType::Auto
}

/// TS_UD_CS_CLUSTER body (MS-RDPBCGR 2.2.1.3.5): redirection version 4, plus
/// either an `/admin` console session request (`REDIRECTED_SESSIONID_FIELD_VALID`
/// with `RedirectedSessionID = 0`, matching `mstsc /admin`) or the session a
/// Server Redirection PDU named.
fn cluster_data(s: &ClientSettings, admin_console: bool) -> Vec<u8> {
    const REDIRECTION_SUPPORTED: u32 = 0x01;
    const REDIRECTED_SESSIONID_FIELD_VALID: u32 = 0x02;
    const REDIRECTION_VERSION4: u32 = 0x03 << 2;
    const REDIRECTED_SMARTCARD: u32 = 0x40;
    let (flags, session_id) = if admin_console {
        (
            REDIRECTION_SUPPORTED | REDIRECTED_SESSIONID_FIELD_VALID | REDIRECTION_VERSION4,
            0,
        )
    } else {
        let mut flags = REDIRECTION_SUPPORTED | REDIRECTION_VERSION4;
        if s.redirected_session_id.is_some() {
            flags |= REDIRECTED_SESSIONID_FIELD_VALID;
        }
        if s.redirected_smartcard {
            flags |= REDIRECTED_SMARTCARD;
        }
        (flags, s.redirected_session_id.unwrap_or(0))
    };
    let mut cluster = Vec::new();
    cluster.put_u32(flags);
    cluster.put_u32(session_id);
    cluster
}

/// GCC Conference Create Request wrapped in T.124 ConnectData.
pub fn conference_create_request(s: &ClientSettings) -> Vec<u8> {
    conference_create_request_with(s, false)
}

/// GCC Conference Create Request wrapped in T.124 ConnectData (MS-RDPBCGR 2.2.1.3),
/// optionally requesting an `/admin` console session (2.2.1.3.5).
pub fn conference_create_request_with(s: &ClientSettings, admin_console: bool) -> Vec<u8> {
    let blocks = client_data_blocks_with(s, admin_console);
    let mut ccr = vec![
        0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xC0, 0x00, b'D', b'u', b'c', b'a',
    ];
    put_per_len(&mut ccr, blocks.len());
    ccr.extend(blocks);
    let mut out = vec![0x00, 0x05, 0x00, 0x14, 0x7C, 0x00, 0x01];
    put_per_len(&mut out, ccr.len());
    out.extend(ccr);
    out
}

#[derive(Debug, Default)]
pub struct ServerData {
    pub version: u32,
    pub io_channel: u16,
    pub channel_ids: Vec<u16>,
    pub encryption_method: u32,
    pub encryption_level: u32,
    /// serverRandom (2.2.1.4.3): sent with a nonzero method or level,
    /// that is under Standard RDP Security only.
    pub server_random: Option<[u8; 32]>,
    /// serverCertificate (2.2.1.4.3.1): a proprietary certificate or an
    /// X.509 chain; empty under Enhanced RDP Security.
    pub server_certificate: Vec<u8>,
    /// The MCS message channel (2.2.1.4.5); None when the server sent none
    /// or sent zero (then it is not joined).
    pub message_channel: Option<u16>,
    /// Server Multitransport Channel Data flags (2.2.1.4.6); 0 when absent.
    pub multitransport: u32,
}

/// Parses the GCC Conference Create Response user data.
pub fn parse_conference_create_response(data: &[u8]) -> Result<ServerData> {
    let Some(pos) = data.windows(4).position(|w| w == b"McDn") else {
        return proto("GCC response without server data key");
    };
    let (len, n) = crate::mcs::read_per_len(data, pos + 4)?;
    let start = pos + 4 + n;
    let blocks = data
        .get(start..start + len)
        .ok_or_else(|| crate::Error::Protocol("GCC server data truncated".into()))?;

    let mut sd = ServerData::default();
    let mut r = Reader::new(blocks);
    while r.remaining() >= 4 {
        let ty = r.u16()?;
        let blen = r.u16()? as usize;
        if blen < 4 {
            return proto("bad server data block length");
        }
        let body = r.bytes(blen - 4)?;
        let mut b = Reader::new(body);
        match ty {
            SC_CORE => sd.version = b.u32()?,
            SC_SECURITY => {
                sd.encryption_method = b.u32()?;
                sd.encryption_level = b.u32()?;
                if (sd.encryption_method != 0 || sd.encryption_level != 0) && b.remaining() > 0 {
                    let random_len = b.u32()? as usize;
                    let cert_len = b.u32()? as usize;
                    if random_len != 32 {
                        return proto(format!("server random of {random_len} bytes"));
                    }
                    sd.server_random = Some(b.array()?);
                    sd.server_certificate = b.bytes(cert_len)?.to_vec();
                }
            }
            SC_NET => {
                sd.io_channel = b.u16()?;
                let count = b.u16()?;
                for _ in 0..count {
                    sd.channel_ids.push(b.u16()?);
                }
            }
            SC_MCS_MSGCHANNEL => sd.message_channel = Some(b.u16()?).filter(|&c| c != 0),
            SC_MULTITRANSPORT => sd.multitransport = b.u32()?,
            _ => {}
        }
    }
    if sd.io_channel == 0 {
        return proto("server did not assign an I/O channel");
    }
    Ok(sd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_block_has_spec_length() {
        let s = ClientSettings {
            width: 1024,
            height: 768,
            keyboard: &crate::KeyboardInfo::default(),
            client_name: "TEST",
            selected_protocol: 3,
            scale: 150,
            color_depth: 32,
            connection_type: crate::ConnectionType::Lan,
            channels: &[],
            gfx: false,
            monitors: None,
            redirected_session_id: None,
            redirected_smartcard: false,
            multitransport: 0,
        };
        let b = client_data_blocks(&s);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), CS_CORE);
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 234);
        // Client Security Data (2.2.1.3.3): no methods under TLS, 40, 56
        // and 128-bit RC4 and FIPS under Standard RDP Security.
        assert_eq!(&b[234..242], &[0x02, 0xC0, 12, 0, 0, 0, 0, 0]);
        let rdp = client_data_blocks(&ClientSettings {
            selected_protocol: 0,
            ..s
        });
        assert_eq!(&rdp[234..242], &[0x02, 0xC0, 12, 0, 0x1B, 0, 0, 0]);
        // Scale fields at the end of the core block: desktop 150, device 140.
        assert_eq!(&b[226..234], &[150, 0, 0, 0, 140, 0, 0, 0]);
        // earlyCapabilityFlags (offset 144): ERRINFO | WANT_32BPP |
        // STRONG_ASYMMETRIC_KEYS | VALID_CONNECTION_TYPE | HEARTBEAT, no GFX.
        assert_eq!(u16::from_le_bytes([b[144], b[145]]), 0x042B);
        let gfx = client_data_blocks(&ClientSettings { gfx: true, ..s });
        assert_eq!(u16::from_le_bytes([gfx[144], gfx[145]]), 0x052B);

        // Client Cluster Data is the last block (2.2.1.3.5): header, Flags,
        // RedirectedSessionID.
        let cluster = |s: &ClientSettings| {
            let b = client_data_blocks(s);
            let c = b[b.len() - 12..].to_vec();
            assert_eq!(&c[..4], &[0x04, 0xC0, 12, 0]);
            (
                u32::from_le_bytes(c[4..8].try_into().unwrap()),
                u32::from_le_bytes(c[8..12].try_into().unwrap()),
            )
        };
        // REDIRECTION_SUPPORTED | REDIRECTION_VERSION4, no session.
        assert_eq!(cluster(&s), (0x0D, 0));
        let redirected = ClientSettings {
            redirected_session_id: Some(2),
            ..s
        };
        // + REDIRECTED_SESSIONID_FIELD_VALID.
        assert_eq!(cluster(&redirected), (0x0F, 2));
        let smartcard = ClientSettings {
            redirected_smartcard: true,
            ..redirected
        };
        assert_eq!(cluster(&smartcard), (0x4F, 2));

        // Auto: NETCHAR_AUTODETECT in earlyCapabilityFlags and the message
        // channel block (2.2.1.3.7) before the cluster block.
        let msg = [0x06, 0xC0, 8, 0, 0, 0, 0, 0];
        assert!(!b.windows(8).any(|w| w == msg));
        let auto = ClientSettings {
            connection_type: crate::ConnectionType::Auto,
            ..smartcard
        };
        let a = client_data_blocks(&auto);
        assert_eq!(u16::from_le_bytes([a[144], a[145]]), 0x04AB);
        assert_eq!(a[210], 7, "CONNECTION_TYPE_AUTODETECT");
        assert_eq!(b[210], 6, "CONNECTION_TYPE_LAN");
        assert_eq!(&a[a.len() - 20..a.len() - 12], &msg);
        assert_eq!(cluster(&auto), (0x4F, 2));
    }

    #[test]
    fn core_block_carries_the_keyboard() {
        let kb = crate::KeyboardInfo {
            layout: 0x0001_0409,
            kind: 7,
            subtype: 2,
            function_keys: 12,
            ime_file_name: "IMJP.IME".into(),
        };
        let s = ClientSettings {
            width: 1024,
            height: 768,
            keyboard: &kb,
            client_name: "TEST",
            selected_protocol: 3,
            scale: 100,
            color_depth: 32,
            connection_type: crate::ConnectionType::Lan,
            channels: &[],
            gfx: false,
            monitors: None,
            redirected_session_id: None,
            redirected_smartcard: false,
            multitransport: 0,
        };
        let b = client_data_blocks(&s);
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        // After the 4-byte block header (2.2.1.3.2): keyboardLayout at 12,
        // keyboardType, keyboardSubType, keyboardFunctionKey at 52..64, then
        // imeFileName (64 bytes).
        assert_eq!(u32_at(16), 0x0001_0409);
        assert_eq!((u32_at(56), u32_at(60), u32_at(64)), (7, 2, 12));
        assert_eq!(&b[68..72], &[b'I', 0, b'M', 0]);
        assert_eq!(&b[84..132], &[0; 48]);
    }

    /// Server data with SC_CORE, SC_NET and SC_MCS_MSGCHANNEL (2.2.1.4.5).
    fn server_data(msg_channel: u16) -> Vec<u8> {
        let mut blocks = vec![0x01, 0x0C, 8, 0, 4, 0, 8, 0];
        blocks.extend([0x03, 0x0C, 8, 0, 0xEB, 0x03, 0, 0]);
        blocks.extend([0x04, 0x0C, 6, 0]);
        blocks.extend(msg_channel.to_le_bytes());
        let mut d = b"McDn".to_vec();
        put_per_len(&mut d, blocks.len());
        d.extend(blocks);
        d
    }

    #[test]
    fn server_message_channel_is_parsed() {
        let sd = parse_conference_create_response(&server_data(0x03EC)).unwrap();
        assert_eq!((sd.io_channel, sd.message_channel), (0x03EB, Some(0x03EC)));
        // Zero: the channel MUST NOT be joined.
        let sd = parse_conference_create_response(&server_data(0)).unwrap();
        assert_eq!(sd.message_channel, None);
        // Truncated block: an error, not a panic.
        let mut bad = server_data(0x03EC);
        bad.truncate(bad.len() - 1);
        assert!(parse_conference_create_response(&bad).is_err());
    }

    #[test]
    fn multitransport_blocks() {
        let kb = crate::KeyboardInfo::default();
        let s = ClientSettings {
            width: 1024,
            height: 768,
            keyboard: &kb,
            client_name: "TEST",
            selected_protocol: 3,
            scale: 100,
            color_depth: 32,
            connection_type: crate::ConnectionType::Lan,
            channels: &[],
            gfx: false,
            monitors: None,
            redirected_session_id: None,
            redirected_smartcard: false,
            multitransport: 0,
        };
        let off = client_data_blocks(&s);
        let on = client_data_blocks(&ClientSettings {
            multitransport: crate::multitransport::CLIENT_FLAGS,
            ..s
        });
        // Message channel (2.2.1.3.7), then TS_UD_CS_MULTITRANSPORT
        // (2.2.1.3.8): CS_MULTITRANSPORT, length 8, UDPFECR | SOFTSYNC.
        let blocks = [
            0x06, 0xC0, 8, 0, 0, 0, 0, 0, 0x0A, 0xC0, 8, 0, 0x01, 0x02, 0, 0,
        ];
        assert_eq!(on.len(), off.len() + 16);
        assert_eq!(&on[on.len() - 28..on.len() - 12], &blocks);
        assert!(!off.windows(2).any(|w| w == [0x0A, 0xC0]));

        // TS_UD_SC_MULTITRANSPORT (2.2.1.4.6) after the other blocks.
        let mut d = server_data(0x03EC);
        let n = d.len();
        d.extend([0x08, 0x0C, 8, 0, 0x01, 0x03, 0, 0]);
        d[4] = (n - 5 + 8) as u8; // the PER length after "McDn"
        let sd = parse_conference_create_response(&d).unwrap();
        assert_eq!(sd.multitransport, 0x0301);
        let sd = parse_conference_create_response(&server_data(0x03EC)).unwrap();
        assert_eq!(sd.multitransport, 0);
    }

    #[test]
    fn cluster_block_admin_console_flags() {
        let kb = crate::KeyboardInfo::default();
        let s = ClientSettings {
            width: 1024,
            height: 768,
            keyboard: &kb,
            client_name: "TEST",
            selected_protocol: 3,
            scale: 100,
            color_depth: 32,
            connection_type: crate::ConnectionType::Lan,
            channels: &[],
            gfx: false,
            monitors: None,
            redirected_session_id: None,
            redirected_smartcard: false,
            multitransport: 0,
        };
        let normal = client_data_blocks_with(&s, false);
        assert_eq!(
            &normal[normal.len() - 12..],
            &[0x04, 0xC0, 12, 0, 0x0D, 0, 0, 0, 0, 0, 0, 0]
        );
        let admin = client_data_blocks_with(&s, true);
        assert_eq!(
            &admin[admin.len() - 12..],
            &[0x04, 0xC0, 12, 0, 0x0F, 0, 0, 0, 0, 0, 0, 0]
        );

        // admin_console overrides stale redirection fields.
        let stale = ClientSettings {
            redirected_session_id: Some(42),
            redirected_smartcard: true,
            ..s
        };
        let admin_stale = client_data_blocks_with(&stale, true);
        assert_eq!(
            &admin_stale[admin_stale.len() - 12..],
            &[0x04, 0xC0, 12, 0, 0x0F, 0, 0, 0, 0, 0, 0, 0]
        );

        let ccr_normal = conference_create_request(&s);
        let ccr_admin = conference_create_request_with(&s, true);
        assert_eq!(
            &ccr_normal[ccr_normal.len() - 12..],
            &[0x04, 0xC0, 12, 0, 0x0D, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            &ccr_admin[ccr_admin.len() - 12..],
            &[0x04, 0xC0, 12, 0, 0x0F, 0, 0, 0, 0, 0, 0, 0]
        );
    }
}
