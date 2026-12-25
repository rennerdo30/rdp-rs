//! Server output: fast-path updates (MS-RDPBCGR 2.2.9.1.2) with the
//! fragmentation rules of 2.2.9.1.2.1, the tiles of a bitmap update (encoded
//! by [`crate::server_ext::bitmap`]) and the system pointer.

use crate::cursor::Put;

/// FASTPATH_UPDATETYPE_PTR_DEFAULT (2.2.9.1.2.1): the system default pointer.
pub const UPDATETYPE_PTR_DEFAULT: u8 = 0x6;

const FRAGMENT_SINGLE: u8 = 0;
const FRAGMENT_LAST: u8 = 1;
const FRAGMENT_FIRST: u8 = 2;
const FRAGMENT_NEXT: u8 = 3;

/// The largest fast-path PDU sent. The length field has 15 bits
/// (2.2.9.1.2), but Windows' client ends the session on more than 14.
pub const MAX_FASTPATH_PDU: usize = 0x3FFF;
/// The update data in one fast-path PDU: the PDU less its header (1),
/// length (2), update header (1) and size (2).
pub const MAX_FRAGMENT: usize = MAX_FASTPATH_PDU - 6;

/// One fast-path output PDU (2.2.9.1.2) carrying one update or fragment,
/// uncompressed: fpOutputHeader (action FASTPATH_OUTPUT_ACTION_FASTPATH,
/// no encryption), length, updateHeader, size, data.
fn fastpath_pdu(code: u8, fragmentation: u8, data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= MAX_FRAGMENT);
    let total = 1 + 2 + 1 + 2 + data.len();
    let mut out = Vec::with_capacity(total);
    out.put_u8(0x00);
    out.put_u16_be(0x8000 | total as u16);
    out.put_u8((code & 0x0F) | (fragmentation << 4));
    out.put_u16(data.len() as u16);
    out.put_bytes(data);
    out
}

/// Fast-path output PDUs for one update: a single PDU, or FIRST, NEXT...
/// and LAST fragments of at most `max_fragment` bytes each (2.2.9.1.2.1).
/// The caller keeps `data` within the client's MaxRequestSize (2.2.7.2.6).
pub fn fastpath_update(code: u8, data: &[u8], max_fragment: usize) -> Vec<Vec<u8>> {
    let max = max_fragment.clamp(1, MAX_FRAGMENT);
    if data.len() <= max {
        return vec![fastpath_pdu(code, FRAGMENT_SINGLE, data)];
    }
    let chunks: Vec<&[u8]> = data.chunks(max).collect();
    let last = chunks.len() - 1;
    chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let frag = match i {
                0 => FRAGMENT_FIRST,
                i if i == last => FRAGMENT_LAST,
                _ => FRAGMENT_NEXT,
            };
            fastpath_pdu(code, frag, c)
        })
        .collect()
}

/// The fast-path update that shows the system default pointer
/// (TS_FP_SYSTEMPOINTERDEFAULTATTRIBUTE, 2.2.9.1.2.1.6); it has no data.
pub fn pointer_default() -> Vec<u8> {
    fastpath_pdu(UPDATETYPE_PTR_DEFAULT, FRAGMENT_SINGLE, &[])
}

/// A rectangle of a 32 bpp source image to send.
#[derive(Debug, Clone, Copy)]
pub struct Tile<'a> {
    /// The whole source image: BGRA (B, G, R, unused), rows top-down.
    pub pixels: &'a [u8],
    /// Bytes per source row.
    pub stride: usize,
    /// Source image size; the tile is clipped to it.
    pub image_width: u16,
    pub image_height: u16,
    /// The tile, in desktop pixels (the source maps 1:1 onto the desktop).
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compress::Decompressor;
    use crate::fastpath::{Reassembler, UPDATETYPE_BITMAP};

    #[test]
    fn large_updates_are_fragmented() {
        let data = vec![0xAB; MAX_FRAGMENT * 2 + 5];
        let pdus = fastpath_update(UPDATETYPE_BITMAP, &data, MAX_FRAGMENT);
        assert_eq!(pdus.len(), 3);
        // updateHeader: FIRST, NEXT, LAST.
        assert_eq!(
            pdus.iter().map(|p| p[3] >> 4).collect::<Vec<_>>(),
            [FRAGMENT_FIRST, FRAGMENT_NEXT, FRAGMENT_LAST]
        );
        let mut ra = Reassembler::default();
        let mut bulk = Decompressor::default();
        let mut got = Vec::new();
        for p in &pdus {
            assert_eq!(
                p.len(),
                usize::from(u16::from_be_bytes([p[1], p[2]]) & 0x7FFF)
            );
            got.extend(ra.feed(p, &mut bulk).unwrap());
        }
        assert_eq!(got, vec![(UPDATETYPE_BITMAP, data)]);
    }

    #[test]
    fn default_pointer_reaches_the_client() {
        let mut ra = Reassembler::default();
        let ups = ra
            .feed(&pointer_default(), &mut Decompressor::default())
            .unwrap();
        assert_eq!(ups, vec![(UPDATETYPE_PTR_DEFAULT, Vec::new())]);
        let mut cache = crate::pointer::PointerCache::default();
        assert_eq!(
            cache.fast_path(ups[0].0, &ups[0].1).unwrap(),
            Some(crate::PointerUpdate::Default)
        );
    }
}
