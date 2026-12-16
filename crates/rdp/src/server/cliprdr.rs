//! Clipboard redirection, server side (MS-RDPECLIP) on the `cliprdr` static
//! virtual channel.
//!
//! Scope: Unicode text (`CF_UNICODETEXT`) and images (`PNG`, `CF_DIB`,
//! `CF_DIBV5`) in both directions. File lists and other formats are answered
//! with `CB_RESPONSE_FAIL`.
//!
//! Sans-IO state machine: feed complete reassembled messages from the client's
//! `cliprdr` channel into [`ServerCliprdr::handle`] and poll local host
//! clipboard changes via [`ServerCliprdr::tick`]. Returned byte vectors are
//! complete `cliprdr` PDUs to send via [`super::ServerSession::send_channel`].
//!
//! Clipboard contents are never traced; only lengths and format ids.

use std::collections::VecDeque;

use crate::cliprdr::{
    CB_CLIP_CAPS, CB_FORMAT_DATA_REQUEST, CB_FORMAT_DATA_RESPONSE, CB_FORMAT_LIST,
    CB_FORMAT_LIST_RESPONSE, CB_LOCK_CLIPDATA, CB_MONITOR_READY, CB_RESPONSE_FAIL, CB_RESPONSE_OK,
    CB_TEMP_DIRECTORY, CB_UNLOCK_CLIPDATA, CB_USE_LONG_FORMAT_NAMES, CF_DIB, CF_DIBV5,
    CF_UNICODETEXT, LOCAL_PNG_ID, LocalFormats, PNG_FORMAT, capabilities, decode_text,
    format_data_request, format_list, parse_capabilities, parse_format_list, parse_header, pdu,
};
use crate::cursor::{Reader, utf16le_z};
use crate::error::Result;
use crate::trace;

/// General flags this server advertises in `CB_CLIP_CAPS`.
const SERVER_GENERAL_FLAGS: u32 = CB_USE_LONG_FORMAT_NAMES;

/// Write attempts when the host clipboard stays busy (one per tick).
const WRITE_RETRIES: u8 = 25;

/// The host's local system clipboard. Runs on the session thread, so every
/// call must return quickly.
pub trait HostClipboard: Send {
    /// Changes whenever the host clipboard changes (macOS: `changeCount`,
    /// Windows: `GetClipboardSequenceNumber`).
    fn sequence(&mut self) -> u32;

    /// Formats currently available on the host clipboard.
    fn available(&mut self) -> LocalFormats;

    fn read_text(&mut self) -> Option<String>;
    fn write_text(&mut self, text: &str) -> bool;

    fn read_png(&mut self) -> Option<Vec<u8>> {
        None
    }

    fn write_png(&mut self, _png: &[u8]) -> bool {
        false
    }

    fn read_dib(&mut self) -> Option<Vec<u8>> {
        None
    }

    fn write_dib(&mut self, _dib: &[u8]) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestKind {
    Text,
    Png,
    Dib,
}

struct PendingRequest {
    generation: u64,
    kind: RequestKind,
    fallback: Vec<(u32, RequestKind)>,
}

enum PendingWrite {
    Text(String),
    Png(Vec<u8>),
    Dib(Vec<u8>),
}

/// Server side of the `cliprdr` static virtual channel.
pub struct ServerCliprdr {
    enabled: bool,
    started: bool,
    client_flags: u32,
    client_ready: bool,
    last_seq: u32,
    generation: u64,
    requested: VecDeque<PendingRequest>,
    pending_write: Option<(PendingWrite, u8)>,
    announced_nonempty: bool,
}

impl ServerCliprdr {
    /// Creates a new server-side clipboard handler. When `enabled` is false,
    /// no clipboard data is exchanged in either direction.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            started: false,
            client_flags: 0,
            client_ready: false,
            last_seq: 0,
            generation: 0,
            requested: VecDeque::new(),
            pending_write: None,
            announced_nonempty: false,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Resets per-session state when a session ends.
    pub fn reset(&mut self) {
        self.started = false;
        self.client_flags = 0;
        self.client_ready = false;
        self.requested.clear();
        self.pending_write = None;
        self.announced_nonempty = false;
    }

    /// Long Format Names only when both sides set `CB_USE_LONG_FORMAT_NAMES`
    /// (MS-RDPECLIP 2.2.2.1.1.1).
    fn long_names(&self) -> bool {
        self.client_flags & SERVER_GENERAL_FLAGS & CB_USE_LONG_FORMAT_NAMES != 0
    }

    /// Starts the MS-RDPECLIP initialization sequence once the RDP session is
    /// active and the client joined `"cliprdr"`.
    pub fn start(&mut self, backend: &mut dyn HostClipboard) -> Vec<Vec<u8>> {
        if !self.enabled || self.started {
            return Vec::new();
        }
        self.started = true;
        self.last_seq = backend.sequence();
        trace!("server cliprdr: sending capabilities and monitor ready");
        vec![
            capabilities(SERVER_GENERAL_FLAGS),
            pdu(CB_MONITOR_READY, 0, &[]),
        ]
    }

    /// Processes one complete message from the client on the `cliprdr` channel.
    pub fn handle(&mut self, msg: &[u8], backend: &mut dyn HostClipboard) -> Result<Vec<Vec<u8>>> {
        let (msg_type, flags, body) = parse_header(msg)?;
        let mut out = Vec::new();
        match msg_type {
            CB_CLIP_CAPS => {
                self.client_flags = parse_capabilities(body)?;
                trace!(
                    "server cliprdr: client general flags {:#x}",
                    self.client_flags
                );
            }
            CB_TEMP_DIRECTORY | CB_LOCK_CLIPDATA | CB_UNLOCK_CLIPDATA => {}
            CB_FORMAT_LIST => self.client_format_list(flags, body, backend, &mut out),
            CB_FORMAT_LIST_RESPONSE => {
                if flags & CB_RESPONSE_OK == 0 {
                    trace!("server cliprdr: client rejected our format list");
                }
            }
            CB_FORMAT_DATA_REQUEST => {
                let format = Reader::new(body).u32()?;
                out.push(self.serve_format_data(format, backend));
            }
            CB_FORMAT_DATA_RESPONSE => self.received_data(flags, body, backend, &mut out),
            other => trace!("server cliprdr: message type {other} ignored"),
        }
        Ok(out)
    }

    /// Polls for local host clipboard changes and retries pending writes.
    pub fn tick(&mut self, backend: &mut dyn HostClipboard) -> Vec<Vec<u8>> {
        if !self.enabled || !self.started || !self.client_ready {
            return Vec::new();
        }
        let seq = backend.sequence();
        if seq != self.last_seq {
            self.last_seq = seq;
            // A local copy on the host supersedes any remote data waiting to
            // arrive or be written.
            self.pending_write = None;
            self.generation = self.generation.wrapping_add(1);
            let mut out = Vec::new();
            self.announce_local(backend, false, &mut out);
            return out;
        }
        if self.pending_write.is_some() {
            self.try_write(backend);
        }
        Vec::new()
    }

    fn local_formats(&self, backend: &mut dyn HostClipboard) -> Vec<(u32, &'static str)> {
        let have = backend.available();
        let mut formats = Vec::new();
        if have.text {
            formats.push((CF_UNICODETEXT, ""));
        }
        if have.dib {
            formats.push((CF_DIB, ""));
        }
        if have.png && self.long_names() {
            formats.push((LOCAL_PNG_ID, PNG_FORMAT));
        }
        formats
    }

    fn announce_local(
        &mut self,
        backend: &mut dyn HostClipboard,
        only_if_nonempty: bool,
        out: &mut Vec<Vec<u8>>,
    ) {
        let formats = self.local_formats(backend);
        if formats.is_empty() && (only_if_nonempty || !self.announced_nonempty) {
            return;
        }
        self.announced_nonempty = !formats.is_empty();
        trace!("server cliprdr: announcing {} host formats", formats.len());
        out.push(format_list(&formats, self.long_names()));
    }

    fn client_format_list(
        &mut self,
        flags: u16,
        body: &[u8],
        backend: &mut dyn HostClipboard,
        out: &mut Vec<Vec<u8>>,
    ) {
        let formats = match parse_format_list(flags, body, self.long_names()) {
            Ok(f) => f,
            Err(e) => {
                trace!("server cliprdr: bad client format list ({e}); answered FAIL");
                out.push(pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_FAIL, &[]));
                return;
            }
        };
        trace!("server cliprdr: client offers {} formats", formats.len());
        out.push(pdu(CB_FORMAT_LIST_RESPONSE, CB_RESPONSE_OK, &[]));
        let first_list = !self.client_ready;
        self.client_ready = true;
        self.generation = self.generation.wrapping_add(1);
        self.pending_write = None;
        if !self.enabled {
            return;
        }
        if formats.is_empty() {
            if first_list {
                // Client connected with nothing to share: offer whatever is
                // already on the host clipboard so an immediate paste works.
                self.last_seq = backend.sequence();
                self.announce_local(backend, true, out);
            }
            return;
        }
        let candidates = pick_candidates(&formats);
        if let Some((&(id, kind), rest)) = candidates.split_first() {
            out.push(format_data_request(id));
            self.requested.push_back(PendingRequest {
                generation: self.generation,
                kind,
                fallback: rest.to_vec(),
            });
        }
    }

    fn serve_format_data(&self, format: u32, backend: &mut dyn HostClipboard) -> Vec<u8> {
        if !self.enabled {
            return pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL, &[]);
        }
        let data = match format {
            CF_UNICODETEXT => backend.read_text().map(|t| utf16le_z(&t)),
            LOCAL_PNG_ID => backend.read_png(),
            CF_DIB => backend.read_dib(),
            _ => None,
        };
        match data {
            Some(d) => {
                trace!(
                    "server cliprdr: sending format {format:#x}, {} bytes",
                    d.len()
                );
                pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, &d)
            }
            None => {
                trace!("server cliprdr: format {format:#x} not available");
                pdu(CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL, &[])
            }
        }
    }

    fn received_data(
        &mut self,
        flags: u16,
        body: &[u8],
        backend: &mut dyn HostClipboard,
        out: &mut Vec<Vec<u8>>,
    ) {
        let Some(mut req) = self.requested.pop_front() else {
            trace!("server cliprdr: unsolicited format data response ignored");
            return;
        };
        if !self.enabled || req.generation != self.generation {
            trace!("server cliprdr: stale or disabled format data response ignored");
            return;
        }
        if flags & CB_RESPONSE_OK == 0 {
            trace!("server cliprdr: client failed {:?}", req.kind);
            if !req.fallback.is_empty() {
                let (next_id, next_kind) = req.fallback.remove(0);
                out.push(format_data_request(next_id));
                self.requested.push_back(PendingRequest {
                    generation: req.generation,
                    kind: next_kind,
                    fallback: req.fallback,
                });
            }
            return;
        }
        trace!(
            "server cliprdr: received {:?}, {} bytes",
            req.kind,
            body.len()
        );
        let write = match req.kind {
            RequestKind::Text => PendingWrite::Text(decode_text(body)),
            RequestKind::Png => PendingWrite::Png(body.to_vec()),
            RequestKind::Dib => PendingWrite::Dib(body.to_vec()),
        };
        self.pending_write = Some((write, WRITE_RETRIES));
        self.try_write(backend);
    }

    /// Writes pending client clipboard data to the host clipboard and records
    /// the resulting sequence number so our own write is never echoed back.
    fn try_write(&mut self, backend: &mut dyn HostClipboard) {
        let Some((item, tries)) = self.pending_write.take() else {
            return;
        };
        let ok = match &item {
            PendingWrite::Text(t) => backend.write_text(t),
            PendingWrite::Png(p) => backend.write_png(p),
            PendingWrite::Dib(d) => backend.write_dib(d),
        };
        self.last_seq = backend.sequence();
        if !ok && tries > 1 {
            self.pending_write = Some((item, tries - 1));
        } else if !ok {
            trace!("server cliprdr: host clipboard busy; client data dropped");
        }
    }
}

/// Ordered candidate formats to request from a client's Format List:
/// Unicode text first (when offered), then PNG, then CF_DIB / CF_DIBV5.
fn pick_candidates(formats: &[(u32, String)]) -> Vec<(u32, RequestKind)> {
    let mut out = Vec::new();
    if formats.iter().any(|(id, _)| *id == CF_UNICODETEXT) {
        out.push((CF_UNICODETEXT, RequestKind::Text));
    }
    if let Some((id, _)) = formats
        .iter()
        .find(|(_, name)| name.eq_ignore_ascii_case(PNG_FORMAT))
    {
        out.push((*id, RequestKind::Png));
    }
    if formats.iter().any(|(id, _)| *id == CF_DIB) {
        out.push((CF_DIB, RequestKind::Dib));
    } else if formats.iter().any(|(id, _)| *id == CF_DIBV5) {
        out.push((CF_DIBV5, RequestKind::Dib));
    }
    out
}

#[cfg(test)]
#[path = "cliprdr_tests.rs"]
mod tests;
