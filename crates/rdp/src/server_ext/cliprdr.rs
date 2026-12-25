//! Server-side clipboard redirection PDU codec (`cliprdr`, MS-RDPECLIP
//! 2.2.1–2.2.5) supporting capabilities, Monitor Ready, Format Lists, and
//! `CF_UNICODETEXT` / `CF_DIB` data transfer with strict length bounds.

pub use crate::cliprdr::{
    CB_ASCII_NAMES, CB_CAPS_VERSION_2, CB_CAPSTYPE_GENERAL, CB_CLIP_CAPS, CB_FORMAT_DATA_REQUEST,
    CB_FORMAT_DATA_RESPONSE, CB_FORMAT_LIST, CB_FORMAT_LIST_RESPONSE, CB_LOCK_CLIPDATA,
    CB_MONITOR_READY, CB_RESPONSE_FAIL, CB_RESPONSE_OK, CB_TEMP_DIRECTORY, CB_UNLOCK_CLIPDATA,
    CB_USE_LONG_FORMAT_NAMES, CF_DIB, CF_DIBV5, CF_UNICODETEXT,
};
use crate::cliprdr::{capabilities, format_data_request, format_list, pdu};
use crate::cursor::{Reader, utf16le_z};
use crate::error::{Result, proto};

/// Default server general capability flags advertised on `cliprdr`
/// (MS-RDPECLIP 2.2.2.1.1.1).
pub const SERVER_GENERAL_FLAGS: u32 = CB_USE_LONG_FORMAT_NAMES;

/// Maximum capability sets accepted in `CB_CLIP_CAPS` (MS-RDPECLIP 2.2.2.1).
pub const MAX_CAPABILITY_SETS: usize = 16;
/// Maximum format entries accepted in one `CB_FORMAT_LIST` (MS-RDPECLIP 2.2.3.1).
pub const MAX_FORMAT_COUNT: usize = 256;
/// Maximum UTF-16 code units allowed in one long format name.
pub const MAX_FORMAT_NAME_UNITS: usize = 256;
/// Maximum `CF_UNICODETEXT` payload size (4 MiB).
pub const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `CF_DIB` payload size (32 MiB).
pub const MAX_DIB_BYTES: usize = 32 * 1024 * 1024;
/// Maximum `CLIPRDR_HEADER.dataLen` accepted by default (32 MiB).
pub const MAX_DATA_PAYLOAD_BYTES: usize = MAX_DIB_BYTES;

const SHORT_NAME_ENTRY: usize = 36;
const TEMP_DIRECTORY_LEN: usize = 520;
const BITMAPINFOHEADER_SIZE: u32 = 40;
const BI_RGB: u32 = 0;

/// Strict upper bounds enforced by [`decode_client_pdu_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_data_bytes: usize,
    pub max_formats: usize,
    pub max_name_units: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_data_bytes: MAX_DATA_PAYLOAD_BYTES,
            max_formats: MAX_FORMAT_COUNT,
            max_name_units: MAX_FORMAT_NAME_UNITS,
        }
    }
}

/// One entry in a `CB_FORMAT_LIST` PDU (MS-RDPECLIP 2.2.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardFormat {
    pub id: u32,
    pub name: String,
}

/// Validated `BITMAPINFOHEADER` summary of a `CF_DIB` payload (MS-RDPECLIP 2.2.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DibInfo {
    pub header_size: u32,
    pub width: i32,
    pub height: i32,
    pub planes: u16,
    pub bit_count: u16,
    pub compression: u32,
    pub image_size: u32,
}

/// Decoded client-to-server `cliprdr` PDU (MS-RDPECLIP 2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientClipboardPdu {
    Capabilities { version: u32, general_flags: u32 },
    TempDirectory(String),
    FormatList(Vec<ClipboardFormat>),
    FormatListResponse { ok: bool },
    FormatDataRequest { format_id: u32 },
    FormatDataResponse { ok: bool, data: Vec<u8> },
    LockClipData { clip_data_id: u32 },
    UnlockClipData { clip_data_id: u32 },
}

/// Encodes a Server Clipboard Capabilities PDU (`CB_CLIP_CAPS`, MS-RDPECLIP 2.2.2.1).
pub fn encode_server_caps(general_flags: u32) -> Vec<u8> {
    capabilities(general_flags)
}

/// Encodes a Server Monitor Ready PDU (`CB_MONITOR_READY`, MS-RDPECLIP 2.2.2.2).
pub fn encode_monitor_ready() -> Vec<u8> {
    pdu(CB_MONITOR_READY, 0, &[])
}

/// Encodes a Format List PDU (`CB_FORMAT_LIST`, MS-RDPECLIP 2.2.3.1), rejecting
/// oversized format lists, names containing interior NULs, or long names over
/// `MAX_FORMAT_NAME_UNITS`.
pub fn encode_format_list(formats: &[(u32, &str)], long_names: bool) -> Result<Vec<u8>> {
    if formats.len() > MAX_FORMAT_COUNT {
        return proto(format!(
            "cliprdr format list count {} exceeds max {MAX_FORMAT_COUNT}",
            formats.len()
        ));
    }
    for &(_, name) in formats {
        if name.contains('\0') {
            return proto("cliprdr format name contains interior NUL");
        }
        if long_names && name.encode_utf16().count() > MAX_FORMAT_NAME_UNITS {
            return proto(format!(
                "cliprdr format name exceeds {MAX_FORMAT_NAME_UNITS} UTF-16 units"
            ));
        }
    }
    Ok(format_list(formats, long_names))
}

/// Encodes a Format List Response PDU (`CB_FORMAT_LIST_RESPONSE`, MS-RDPECLIP 2.2.3.2).
pub fn encode_format_list_response(ok: bool) -> Vec<u8> {
    let flags = if ok { CB_RESPONSE_OK } else { CB_RESPONSE_FAIL };
    pdu(CB_FORMAT_LIST_RESPONSE, flags, &[])
}

/// Encodes a Format Data Request PDU (`CB_FORMAT_DATA_REQUEST`, MS-RDPECLIP 2.2.5.1).
pub fn encode_format_data_request(format_id: u32) -> Vec<u8> {
    format_data_request(format_id)
}

/// Encodes a Format Data Response PDU (`CB_FORMAT_DATA_RESPONSE`, MS-RDPECLIP 2.2.5.2).
///
/// `None` sends `CB_RESPONSE_FAIL`; `Some(data)` sends `CB_RESPONSE_OK` after
/// verifying `data.len() <= MAX_DATA_PAYLOAD_BYTES`.
pub fn encode_format_data_response(data: Option<&[u8]>) -> Result<Vec<u8>> {
    match data {
        None => Ok(pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL, &[])),
        Some(bytes) => {
            if bytes.len() > MAX_DATA_PAYLOAD_BYTES {
                return proto(format!(
                    "cliprdr format data {} bytes exceeds max {MAX_DATA_PAYLOAD_BYTES}",
                    bytes.len()
                ));
            }
            Ok(pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, bytes))
        }
    }
}

/// Encodes `text` as NUL-terminated UTF-16LE bytes for `CF_UNICODETEXT`
/// (MS-RDPECLIP 2.2.5.2).
pub fn encode_unicode_text(text: &str) -> Result<Vec<u8>> {
    let bytes_needed = text
        .encode_utf16()
        .count()
        .checked_add(1)
        .and_then(|u| u.checked_mul(2))
        .ok_or_else(|| crate::Error::Protocol("cliprdr text length overflow".into()))?;
    if bytes_needed > MAX_TEXT_BYTES {
        return proto(format!(
            "cliprdr CF_UNICODETEXT {bytes_needed} bytes exceeds max {MAX_TEXT_BYTES}"
        ));
    }
    Ok(utf16le_z(text))
}

/// Decodes `CF_UNICODETEXT` UTF-16LE bytes up to the first NUL terminator
/// (MS-RDPECLIP 2.2.5.2), rejecting odd byte lengths or payloads over
/// `MAX_TEXT_BYTES`.
pub fn decode_unicode_text(data: &[u8]) -> Result<String> {
    if data.len() > MAX_TEXT_BYTES {
        return proto(format!(
            "cliprdr CF_UNICODETEXT {} bytes exceeds max {MAX_TEXT_BYTES}",
            data.len()
        ));
    }
    if !data.len().is_multiple_of(2) {
        return proto(format!(
            "cliprdr CF_UNICODETEXT length {} is not even",
            data.len()
        ));
    }
    let mut units = Vec::new();
    let mut r = Reader::new(data);
    while r.remaining() > 0 {
        let u = r.u16()?;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Ok(String::from_utf16_lossy(&units))
}

/// Encodes a `CB_FORMAT_DATA_RESPONSE` carrying NUL-terminated `CF_UNICODETEXT`
/// (MS-RDPECLIP 2.2.5.2).
pub fn encode_unicode_text_response(text: &str) -> Result<Vec<u8>> {
    let encoded = encode_unicode_text(text)?;
    encode_format_data_response(Some(&encoded))
}

/// Validates a `CF_DIB` payload's `BITMAPINFOHEADER` and pixel bounds
/// (MS-RDPECLIP 2.2.5.2).
pub fn validate_dib(dib: &[u8]) -> Result<DibInfo> {
    if dib.len() > MAX_DIB_BYTES {
        return proto(format!(
            "cliprdr CF_DIB {} bytes exceeds max {MAX_DIB_BYTES}",
            dib.len()
        ));
    }
    if dib.len() < BITMAPINFOHEADER_SIZE as usize {
        return proto(format!(
            "cliprdr CF_DIB truncated: {} bytes < {BITMAPINFOHEADER_SIZE}",
            dib.len()
        ));
    }
    let mut r = Reader::new(dib);
    let header_size = r.u32()?;
    let width = r.u32()? as i32;
    let height = r.u32()? as i32;
    let planes = r.u16()?;
    let bit_count = r.u16()?;
    let compression = r.u32()?;
    let image_size = r.u32()?;

    if header_size < BITMAPINFOHEADER_SIZE || (header_size as usize) > dib.len() {
        return proto(format!("cliprdr CF_DIB invalid header size {header_size}"));
    }
    if width <= 0 || height == 0 || height == i32::MIN {
        return proto(format!(
            "cliprdr CF_DIB invalid dimensions {width}x{height}"
        ));
    }
    if planes != 1 {
        return proto(format!("cliprdr CF_DIB invalid planes {planes}"));
    }
    if !matches!(bit_count, 1 | 4 | 8 | 16 | 24 | 32) {
        return proto(format!("cliprdr CF_DIB unsupported bit count {bit_count}"));
    }
    if compression == BI_RGB {
        let row_bits = u64::from(width as u32) * u64::from(bit_count);
        let stride = row_bits.div_ceil(32) * 4;
        let abs_h = u64::from(height.unsigned_abs());
        let min_bytes = stride
            .checked_mul(abs_h)
            .and_then(|px| px.checked_add(u64::from(header_size)))
            .ok_or_else(|| crate::Error::Protocol("cliprdr CF_DIB size overflow".into()))?;
        if (dib.len() as u64) < min_bytes {
            return proto(format!(
                "cliprdr CF_DIB truncated pixel data: need {min_bytes} bytes, got {}",
                dib.len()
            ));
        }
    }

    Ok(DibInfo {
        header_size,
        width,
        height,
        planes,
        bit_count,
        compression,
        image_size,
    })
}

/// Validates `dib` as `CF_DIB` and encodes it in a `CB_FORMAT_DATA_RESPONSE`
/// (MS-RDPECLIP 2.2.5.2).
pub fn encode_dib_response(dib: &[u8]) -> Result<Vec<u8>> {
    validate_dib(dib)?;
    encode_format_data_response(Some(dib))
}

/// Decodes one client-to-server `cliprdr` PDU using default safety limits
/// (MS-RDPECLIP 2.2.1).
pub fn decode_client_pdu(msg: &[u8], long_names: bool) -> Result<ClientClipboardPdu> {
    decode_client_pdu_with_limits(msg, long_names, DecodeLimits::default())
}

/// Decodes one client-to-server `cliprdr` PDU enforcing `limits` on payload,
/// format count, and format name lengths (MS-RDPECLIP 2.2.1).
pub fn decode_client_pdu_with_limits(
    msg: &[u8],
    long_names: bool,
    limits: DecodeLimits,
) -> Result<ClientClipboardPdu> {
    // CLIPRDR_HEADER (MS-RDPECLIP 2.2.1).
    let mut r = Reader::new(msg);
    let msg_type = r.u16()?;
    let flags = r.u16()?;
    let data_len = r.u32()? as usize;
    if data_len > limits.max_data_bytes {
        return proto(format!(
            "cliprdr dataLen {data_len} exceeds limit {}",
            limits.max_data_bytes
        ));
    }
    let body = r.bytes(data_len)?;

    match msg_type {
        CB_CLIP_CAPS => parse_caps(body),
        CB_TEMP_DIRECTORY => parse_temp_directory(body),
        CB_FORMAT_LIST => parse_format_list_bounded(flags, body, long_names, limits),
        CB_FORMAT_LIST_RESPONSE => Ok(ClientClipboardPdu::FormatListResponse {
            ok: parse_response_flags(flags, "format list response")?,
        }),
        CB_FORMAT_DATA_REQUEST => {
            if body.len() != 4 {
                return proto(format!(
                    "cliprdr format data request body len {}, expected 4",
                    body.len()
                ));
            }
            Ok(ClientClipboardPdu::FormatDataRequest {
                format_id: Reader::new(body).u32()?,
            })
        }
        CB_FORMAT_DATA_RESPONSE => {
            let ok = parse_response_flags(flags, "format data response")?;
            Ok(ClientClipboardPdu::FormatDataResponse {
                ok,
                data: if ok { body.to_vec() } else { Vec::new() },
            })
        }
        CB_LOCK_CLIPDATA => {
            if body.len() != 4 {
                return proto(format!(
                    "cliprdr lock clipdata body len {}, expected 4",
                    body.len()
                ));
            }
            Ok(ClientClipboardPdu::LockClipData {
                clip_data_id: Reader::new(body).u32()?,
            })
        }
        CB_UNLOCK_CLIPDATA => {
            if body.len() != 4 {
                return proto(format!(
                    "cliprdr unlock clipdata body len {}, expected 4",
                    body.len()
                ));
            }
            Ok(ClientClipboardPdu::UnlockClipData {
                clip_data_id: Reader::new(body).u32()?,
            })
        }
        other => proto(format!("cliprdr unexpected client msgType {other:#06x}")),
    }
}

fn parse_response_flags(flags: u16, what: &str) -> Result<bool> {
    let ok = flags & CB_RESPONSE_OK != 0;
    let fail = flags & CB_RESPONSE_FAIL != 0;
    match (ok, fail) {
        (true, false) => Ok(true),
        (false, true) => Ok(false),
        _ => proto(format!("cliprdr {what} invalid msgFlags {flags:#06x}")),
    }
}

fn parse_caps(body: &[u8]) -> Result<ClientClipboardPdu> {
    // CLIPRDR_CAPS (MS-RDPECLIP 2.2.2.1).
    let mut r = Reader::new(body);
    let count = r.u16()? as usize;
    r.skip(2)?; // pad1
    if count > MAX_CAPABILITY_SETS {
        return proto(format!(
            "cliprdr cCapabilitiesSets {count} exceeds max {MAX_CAPABILITY_SETS}"
        ));
    }
    let mut version = 0u32;
    let mut general_flags = 0u32;
    for _ in 0..count {
        let set_type = r.u16()?;
        let len = r.u16()? as usize;
        if len < 4 {
            return proto(format!("cliprdr capability set length {len} < 4"));
        }
        let data = r.bytes(len - 4)?;
        if set_type == CB_CAPSTYPE_GENERAL {
            if len < 12 {
                return proto(format!("cliprdr general capability length {len} < 12"));
            }
            let mut g = Reader::new(data);
            version = g.u32()?;
            general_flags = g.u32()?;
        }
    }
    Ok(ClientClipboardPdu::Capabilities {
        version,
        general_flags,
    })
}

fn parse_temp_directory(body: &[u8]) -> Result<ClientClipboardPdu> {
    // CLIPRDR_TEMP_DIRECTORY (MS-RDPECLIP 2.2.2.3): 520-byte UTF-16LE buffer.
    if body.len() < TEMP_DIRECTORY_LEN {
        return proto(format!(
            "cliprdr temp directory body {} bytes < {TEMP_DIRECTORY_LEN}",
            body.len()
        ));
    }
    let path = decode_unicode_text(&body[..TEMP_DIRECTORY_LEN])?;
    Ok(ClientClipboardPdu::TempDirectory(path))
}

fn parse_format_list_bounded(
    flags: u16,
    body: &[u8],
    long_names: bool,
    limits: DecodeLimits,
) -> Result<ClientClipboardPdu> {
    let mut r = Reader::new(body);
    let mut formats = Vec::new();
    if long_names {
        // MS-RDPECLIP 2.2.3.1.2.1: formatId + NUL-terminated UTF-16LE name.
        while r.remaining() > 0 {
            if formats.len() >= limits.max_formats {
                return proto(format!(
                    "cliprdr format list exceeds limit {}",
                    limits.max_formats
                ));
            }
            let id = r.u32()?;
            let mut units = Vec::new();
            loop {
                let u = r.u16()?;
                if u == 0 {
                    break;
                }
                if units.len() >= limits.max_name_units {
                    return proto(format!(
                        "cliprdr format name exceeds limit {} UTF-16 units",
                        limits.max_name_units
                    ));
                }
                units.push(u);
            }
            formats.push(ClipboardFormat {
                id,
                name: String::from_utf16_lossy(&units),
            });
        }
    } else {
        // MS-RDPECLIP 2.2.3.1.1.1: formatId + 32-byte fixed name.
        if !body.len().is_multiple_of(SHORT_NAME_ENTRY) {
            return proto(format!(
                "cliprdr short format list length {} not multiple of {SHORT_NAME_ENTRY}",
                body.len()
            ));
        }
        let count = body.len() / SHORT_NAME_ENTRY;
        if count > limits.max_formats {
            return proto(format!(
                "cliprdr short format list count {count} exceeds limit {}",
                limits.max_formats
            ));
        }
        while r.remaining() > 0 {
            let id = r.u32()?;
            let raw = r.bytes(32)?;
            let name = if flags & CB_ASCII_NAMES != 0 {
                raw.iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| char::from(c))
                    .collect()
            } else {
                decode_unicode_text(raw)?
            };
            formats.push(ClipboardFormat { id, name });
        }
    }
    Ok(ClientClipboardPdu::FormatList(formats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{ChannelOut, StaticChannel};
    use crate::cliprdr::{ClipboardBackend, Cliprdr, cliprdr};
    use crate::cursor::Put;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockState {
        seq: u32,
        text: Option<String>,
        dib: Option<Vec<u8>>,
        writes: Vec<String>,
    }

    struct MockBackend(Arc<Mutex<MockState>>);

    impl ClipboardBackend for MockBackend {
        fn sequence(&mut self) -> u32 {
            self.0.lock().unwrap().seq
        }
        fn read_text(&mut self) -> Option<String> {
            self.0.lock().unwrap().text.clone()
        }
        fn write_text(&mut self, text: &str) -> bool {
            let mut s = self.0.lock().unwrap();
            s.seq += 1;
            s.text = Some(text.to_string());
            s.writes.push(text.to_string());
            true
        }
        fn read_dib(&mut self) -> Option<Vec<u8>> {
            self.0.lock().unwrap().dib.clone()
        }
        fn available(&mut self) -> crate::cliprdr::LocalFormats {
            let s = self.0.lock().unwrap();
            crate::cliprdr::LocalFormats {
                text: s.text.is_some(),
                dib: s.dib.is_some(),
                ..Default::default()
            }
        }
    }

    fn sample_dib_2x2() -> Vec<u8> {
        let mut dib = Vec::with_capacity(40 + 16);
        dib.put_u32(40); // biSize
        dib.put_u32(2); // biWidth
        dib.put_u32(2); // biHeight
        dib.put_u16(1); // biPlanes
        dib.put_u16(32); // biBitCount
        dib.put_u32(0); // BI_RGB
        dib.put_u32(16); // biSizeImage
        dib.put_zeros(16); // pels/colors
        dib.put_bytes(&[0x10, 0x20, 0x30, 0xFF].repeat(4));
        dib
    }

    fn feed_client(c: &mut Cliprdr, msg: &[u8]) -> Vec<Vec<u8>> {
        let mut out = ChannelOut::default();
        c.process(msg, &mut out).unwrap();
        out.take()
    }

    #[test]
    fn spec_example_bytes_match_ms_rdpeclip() {
        // MS-RDPECLIP 4.1.1 Server Clipboard Capabilities PDU.
        assert_eq!(
            encode_server_caps(0x0E),
            [
                0x07, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
            ]
        );
        // MS-RDPECLIP 4.1.2 Server Monitor Ready PDU.
        assert_eq!(
            encode_monitor_ready(),
            [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        // MS-RDPECLIP 4.1.6 Format List Response PDU (CB_RESPONSE_OK).
        assert_eq!(
            encode_format_list_response(true),
            [0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        // MS-RDPECLIP 4.4.1 Format Data Request PDU (CF_UNICODETEXT).
        assert_eq!(
            encode_format_data_request(CF_UNICODETEXT),
            [
                0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
            ]
        );
        // MS-RDPECLIP 4.4.2 Format Data Response PDU ("hello world").
        assert_eq!(
            encode_unicode_text_response("hello world").unwrap(),
            [
                0x05, 0x00, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00, 0x68, 0x00, 0x65, 0x00, 0x6c, 0x00,
                0x6c, 0x00, 0x6f, 0x00, 0x20, 0x00, 0x77, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x6c, 0x00,
                0x64, 0x00, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn bidirectional_roundtrip_with_client_cliprdr() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut s = state.lock().unwrap();
            s.seq = 1;
            s.text = Some("café 日本語".into());
            s.dib = Some(sample_dib_2x2());
        }
        let (mut client, handle) = cliprdr(Box::new(MockBackend(state.clone())));
        handle.set_enabled(true);

        // 1. Server caps + monitor ready -> client caps + initial format list.
        assert!(feed_client(&mut client, &encode_server_caps(SERVER_GENERAL_FLAGS)).is_empty());
        let init_out = feed_client(&mut client, &encode_monitor_ready());
        assert_eq!(init_out.len(), 2);

        assert_eq!(
            decode_client_pdu(&init_out[0], true).unwrap(),
            ClientClipboardPdu::Capabilities {
                version: CB_CAPS_VERSION_2,
                general_flags: CB_USE_LONG_FORMAT_NAMES,
            }
        );
        assert_eq!(
            decode_client_pdu(&init_out[1], true).unwrap(),
            ClientClipboardPdu::FormatList(vec![
                ClipboardFormat {
                    id: CF_UNICODETEXT,
                    name: String::new(),
                },
                ClipboardFormat {
                    id: CF_DIB,
                    name: String::new(),
                },
            ])
        );

        // 2. Server acknowledges client format list & fetches text and DIB.
        assert!(feed_client(&mut client, &encode_format_list_response(true)).is_empty());
        let text_resp = feed_client(&mut client, &encode_format_data_request(CF_UNICODETEXT));
        let ClientClipboardPdu::FormatDataResponse { ok: true, data } =
            decode_client_pdu(&text_resp[0], true).unwrap()
        else {
            panic!("expected FormatDataResponse OK");
        };
        assert_eq!(decode_unicode_text(&data).unwrap(), "café 日本語");

        let dib_resp = feed_client(&mut client, &encode_format_data_request(CF_DIB));
        let ClientClipboardPdu::FormatDataResponse {
            ok: true,
            data: dib_bytes,
        } = decode_client_pdu(&dib_resp[0], true).unwrap()
        else {
            panic!("expected CF_DIB FormatDataResponse OK");
        };
        let dib_info = validate_dib(&dib_bytes).unwrap();
        assert_eq!(
            (dib_info.width, dib_info.height, dib_info.bit_count),
            (2, 2, 32)
        );
        assert_eq!(dib_bytes, sample_dib_2x2());

        // 3. Server sends new FormatList -> client acks + requests CF_UNICODETEXT -> server answers.
        let srv_list = encode_format_list(&[(CF_UNICODETEXT, "")], true).unwrap();
        let reqs = feed_client(&mut client, &srv_list);
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            decode_client_pdu(&reqs[0], true).unwrap(),
            ClientClipboardPdu::FormatListResponse { ok: true }
        );
        assert_eq!(
            decode_client_pdu(&reqs[1], true).unwrap(),
            ClientClipboardPdu::FormatDataRequest {
                format_id: CF_UNICODETEXT,
            }
        );
        let srv_text = encode_unicode_text_response("from server ✓").unwrap();
        assert!(feed_client(&mut client, &srv_text).is_empty());
        assert_eq!(state.lock().unwrap().writes, ["from server ✓"]);
    }

    #[test]
    fn short_format_list_unicode_and_ascii_roundtrip() {
        let short = encode_format_list(&[(0xC004, "Native"), (CF_UNICODETEXT, "")], false).unwrap();
        assert_eq!(
            decode_client_pdu(&short, false).unwrap(),
            ClientClipboardPdu::FormatList(vec![
                ClipboardFormat {
                    id: 0xC004,
                    name: "Native".into(),
                },
                ClipboardFormat {
                    id: CF_UNICODETEXT,
                    name: String::new(),
                },
            ])
        );

        let mut ascii_body = Vec::new();
        ascii_body.put_u32(0xC004);
        let mut name = b"Native".to_vec();
        name.resize(32, 0);
        ascii_body.extend_from_slice(&name);
        let ascii_pdu = pdu(CB_FORMAT_LIST, CB_ASCII_NAMES, &ascii_body);
        assert_eq!(
            decode_client_pdu(&ascii_pdu, false).unwrap(),
            ClientClipboardPdu::FormatList(vec![ClipboardFormat {
                id: 0xC004,
                name: "Native".into(),
            }])
        );

        // Lock/Unlock and TempDirectory roundtrip.
        let mut lock_body = Vec::new();
        lock_body.put_u32(99);
        assert_eq!(
            decode_client_pdu(&pdu(CB_LOCK_CLIPDATA, 0, &lock_body), true).unwrap(),
            ClientClipboardPdu::LockClipData { clip_data_id: 99 }
        );
        assert_eq!(
            decode_client_pdu(&pdu(CB_UNLOCK_CLIPDATA, 0, &lock_body), true).unwrap(),
            ClientClipboardPdu::UnlockClipData { clip_data_id: 99 }
        );
        let mut dir_body = encode_unicode_text("C:\\temp\\clip").unwrap();
        dir_body.resize(TEMP_DIRECTORY_LEN, 0);
        assert_eq!(
            decode_client_pdu(&pdu(CB_TEMP_DIRECTORY, 0, &dir_body), true).unwrap(),
            ClientClipboardPdu::TempDirectory("C:\\temp\\clip".into())
        );

        // Fail DIB response and Fail format data response.
        let fail_pdu = encode_format_data_response(None).unwrap();
        assert_eq!(
            decode_client_pdu(&fail_pdu, true).unwrap(),
            ClientClipboardPdu::FormatDataResponse {
                ok: false,
                data: Vec::new(),
            }
        );
        let dib_ok = encode_dib_response(&sample_dib_2x2()).unwrap();
        assert_eq!(
            decode_client_pdu(&dib_ok, true).unwrap(),
            ClientClipboardPdu::FormatDataResponse {
                ok: true,
                data: sample_dib_2x2(),
            }
        );
    }

    #[test]
    fn truncated_oversized_and_malformed_rejected() {
        let caps = encode_server_caps(SERVER_GENERAL_FLAGS);
        let list = encode_format_list(&[(CF_UNICODETEXT, ""), (0xC004, "Native")], true).unwrap();
        let req = encode_format_data_request(CF_UNICODETEXT);
        let resp = encode_unicode_text_response("abc").unwrap();

        for sample in [&caps, &list, &req, &resp] {
            for n in 0..sample.len() {
                assert!(decode_client_pdu(&sample[..n], true).is_err());
            }
        }

        // Oversized header dataLen (> MAX_DATA_PAYLOAD_BYTES) rejected before body slice.
        let mut huge_hdr = Vec::new();
        huge_hdr.put_u16(CB_FORMAT_DATA_RESPONSE);
        huge_hdr.put_u16(CB_RESPONSE_OK);
        huge_hdr.put_u32((MAX_DATA_PAYLOAD_BYTES + 1) as u32);
        assert!(decode_client_pdu(&huge_hdr, true).is_err());

        // Custom small limit rejects oversized payload and format counts/names.
        let tight = DecodeLimits {
            max_data_bytes: 16,
            max_formats: 1,
            max_name_units: 3,
        };
        let oversized_resp = encode_unicode_text_response("0123456789").unwrap();
        assert!(decode_client_pdu_with_limits(&oversized_resp, true, tight).is_err());
        assert!(decode_client_pdu_with_limits(&list, true, tight).is_err());
        let long_name = encode_format_list(&[(0xC004, "ABCD")], true).unwrap();
        assert!(decode_client_pdu_with_limits(&long_name, true, tight).is_err());

        // Unterminated long format name.
        let unterminated = pdu(CB_FORMAT_LIST, 0, &[0x0d, 0, 0, 0, b'A', 0]);
        assert!(decode_client_pdu(&unterminated, true).is_err());

        // Short format list not divisible by 36.
        let bad_short = pdu(CB_FORMAT_LIST, 0, &[0u8; 35]);
        assert!(decode_client_pdu(&bad_short, false).is_err());

        // Unknown msgType and ambiguous/missing response flags.
        assert!(decode_client_pdu(&pdu(0x00FF, 0, &[]), true).is_err());
        assert!(decode_client_pdu(&pdu(CB_FORMAT_LIST_RESPONSE, 0, &[]), true).is_err());
        assert!(
            decode_client_pdu(
                &pdu(
                    CB_FORMAT_DATA_RESPONSE,
                    CB_RESPONSE_OK | CB_RESPONSE_FAIL,
                    &[]
                ),
                true
            )
            .is_err()
        );

        // Invalid capabilities counts / lengths.
        assert!(decode_client_pdu(&pdu(CB_CLIP_CAPS, 0, &[0xFF, 0, 0, 0]), true).is_err());
        assert!(decode_client_pdu(&pdu(CB_CLIP_CAPS, 0, &[1, 0, 0, 0, 1, 0, 2, 0]), true).is_err());
        assert!(
            decode_client_pdu(
                &pdu(CB_CLIP_CAPS, 0, &[1, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0]),
                true
            )
            .is_err()
        );

        // Wrong body sizes for DataRequest / Lock / TempDirectory.
        assert!(decode_client_pdu(&pdu(CB_FORMAT_DATA_REQUEST, 0, &[1, 2]), true).is_err());
        assert!(decode_client_pdu(&pdu(CB_LOCK_CLIPDATA, 0, &[1, 2, 3]), true).is_err());
        assert!(decode_client_pdu(&pdu(CB_TEMP_DIRECTORY, 0, &[0u8; 10]), true).is_err());

        // Text / DIB / Encoder validation.
        assert!(decode_unicode_text(&[0x41, 0x00, 0x42]).is_err());
        let bad_dib = sample_dib_2x2();
        assert!(validate_dib(&bad_dib[..39]).is_err());
        assert!(validate_dib(&bad_dib[..48]).is_err());
        let mut zero_w = bad_dib.clone();
        zero_w[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(validate_dib(&zero_w).is_err());
        let mut bad_bpp = bad_dib.clone();
        bad_bpp[14..16].copy_from_slice(&12u16.to_le_bytes());
        assert!(validate_dib(&bad_bpp).is_err());

        assert!(encode_format_list(&[(0xC004, "bad\0name")], true).is_err());
        let too_many: Vec<(u32, &str)> = (0..=MAX_FORMAT_COUNT as u32).map(|i| (i, "")).collect();
        assert!(encode_format_list(&too_many, true).is_err());
    }
}
