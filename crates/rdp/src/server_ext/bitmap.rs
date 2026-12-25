//! Server-side fast-path bitmap PDU encoder (MS-RDPBCGR 2.2.9.1.2.1.2,
//! 2.2.9.1.1.3.1.2) with 32 bpp Planar RLE compression (MS-RDPEGDI 2.2.2.5.1,
//! 3.1.9) and automatic uncompressed bottom-up fallback.

use crate::codec::planar_enc::{encode_bgra_if_smaller, encode_bgrx_with_alpha};
use crate::cursor::Put;
use crate::error::{Error, Result, proto};
use crate::fastpath::UPDATETYPE_BITMAP;
pub use crate::server::output::MAX_FASTPATH_PDU;
use crate::server::output::{Tile, fastpath_update};

/// Fixed header bytes before `updateData`: `fpOutputHeader` (1) + `length` (2)
/// + `updateHeader` (1) + `size` (2) (MS-RDPBCGR 2.2.9.1.2 / 2.2.9.1.2.1).
pub const FASTPATH_HEADER_LEN: usize = 6;
/// Maximum `updateData` bytes carried in a single 16,383-byte fast-path PDU.
pub const MAX_FASTPATH_PAYLOAD: usize = MAX_FASTPATH_PDU - FASTPATH_HEADER_LEN;
/// Maximum tile edge length per `TS_BITMAP_DATA` rectangle so uncompressed
/// 32 bpp `bitmapLength` fits in `u16` (`64 * 64 * 4 = 16,384`).
pub const MAX_TILE_DIM: u16 = 64;

/// `TS_BITMAP_DATA.flags`: bitmap data is compressed (MS-RDPBCGR 2.2.9.1.1.3.1.2.2).
pub const BITMAP_COMPRESSION: u16 = 0x0001;
/// `TS_BITMAP_DATA.flags`: `TS_CD_HEADER` is omitted before compressed data
/// (MS-RDPBCGR 2.2.9.1.1.3.1.2.2, negotiated via General Capability `extraFlags`).
pub const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;

/// `TS_UPDATE_BITMAP_DATA` before its rectangles: `updateType` and
/// `numberRectangles` (MS-RDPBCGR 2.2.9.1.1.3.1.2).
const UPDATE_HEADER_LEN: usize = 4;
/// `TS_BITMAP_DATA` before its data (MS-RDPBCGR 2.2.9.1.1.3.1.2.2).
const RECT_HEADER_LEN: usize = 18;
/// The largest update: one uncompressed 64 x 64 bitmap.
pub const MAX_UPDATE: usize =
    UPDATE_HEADER_LEN + RECT_HEADER_LEN + MAX_TILE_DIM as usize * MAX_TILE_DIM as usize * 4;

/// Options controlling fast-path bitmap encoding (`TS_FP_UPDATE_BITMAP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapOptions {
    /// Use 32 bpp Planar RLE when smaller than uncompressed 32 bpp.
    pub planar_rle: bool,
    /// Omit the 8-byte `TS_CD_HEADER` (`NO_BITMAP_COMPRESSION_HDR` negotiated).
    pub no_compression_hdr: bool,
    /// Leave the alpha plane out (`DRAW_ALLOW_SKIP_ALPHA`, MS-RDPBCGR
    /// 2.2.7.1.2); a client without that flag gets an opaque one.
    pub skip_alpha: bool,
    /// The client puts fragmented updates together (it sent a Multifragment
    /// Update Capability Set, MS-RDPBCGR 2.2.7.2.6). Otherwise every update
    /// fits in one PDU.
    pub fragments: bool,
    /// Maximum encoded fast-path PDU size in bytes (clamped to `<= MAX_FASTPATH_PDU`).
    pub max_pdu_size: usize,
}

impl Default for BitmapOptions {
    fn default() -> Self {
        Self {
            planar_rle: true,
            no_compression_hdr: true,
            skip_alpha: true,
            fragments: true,
            max_pdu_size: MAX_FASTPATH_PDU,
        }
    }
}

/// Wire encoding chosen for one `TS_BITMAP_DATA` rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileEncoding {
    /// Clipped tile had zero width or zero height; nothing written.
    Empty,
    /// Raw 32 bpp bottom-up BGRA (`flags = 0`).
    Uncompressed,
    /// MS-RDPEGDI 2.2.2.5.1 Planar stream (`BITMAP_COMPRESSION`).
    PlanarCompressed,
}

/// Summary counters produced by [`encode_bitmap_updates_with_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EncodeStats {
    pub packets: usize,
    pub rectangles: usize,
    pub compressed_rectangles: usize,
    pub uncompressed_rectangles: usize,
    /// Total uncompressed source BGRA bytes across all encoded rectangles (`w * h * 4`).
    pub raw_bytes: usize,
    /// Total wire bytes across all emitted fast-path PDUs (headers included).
    pub encoded_bytes: usize,
}

fn validated_tile_bounds(tile: &Tile<'_>) -> Result<Option<(u16, u16, usize)>> {
    let w = tile.w.min(tile.image_width.saturating_sub(tile.x));
    let h = tile.h.min(tile.image_height.saturating_sub(tile.y));
    if w == 0 || h == 0 {
        return Ok(None);
    }
    if w > MAX_TILE_DIM || h > MAX_TILE_DIM {
        return proto(format!(
            "bitmap tile {w}x{h} exceeds max {MAX_TILE_DIM}x{MAX_TILE_DIM}"
        ));
    }
    let row_bytes = usize::from(w) * 4;
    if tile.stride < row_bytes {
        return proto(format!(
            "bitmap tile stride {} smaller than row bytes {row_bytes}",
            tile.stride
        ));
    }
    let last_row = usize::from(tile.y) + usize::from(h) - 1;
    let col_bytes = usize::from(tile.x) * 4;
    let required_len = last_row
        .checked_mul(tile.stride)
        .and_then(|n| n.checked_add(col_bytes))
        .and_then(|n| n.checked_add(row_bytes))
        .ok_or_else(|| Error::Protocol("bitmap tile buffer offset overflow".into()))?;
    if tile.pixels.len() < required_len {
        return proto(format!(
            "bitmap tile pixel buffer too short: need {required_len} bytes, got {}",
            tile.pixels.len()
        ));
    }
    Ok(Some((w, h, required_len)))
}

fn put_bitmap_header(
    out: &mut Vec<u8>,
    tile: &Tile<'_>,
    w: u16,
    h: u16,
    bw: u16,
    flags: u16,
    bitmap_len: u16,
) {
    // TS_BITMAP_DATA (MS-RDPBCGR 2.2.9.1.1.3.1.2.2).
    out.put_u16(tile.x); // destLeft
    out.put_u16(tile.y); // destTop
    out.put_u16(tile.x + w - 1); // destRight (inclusive)
    out.put_u16(tile.y + h - 1); // destBottom (inclusive)
    out.put_u16(bw); // width (multiple of 4)
    out.put_u16(h); // height
    out.put_u16(32); // bitsPerPixel
    out.put_u16(flags); // flags
    out.put_u16(bitmap_len); // bitmapLength
}

fn encode_planar_payload(
    tile: &Tile<'_>,
    w: u16,
    h: u16,
    bw: u16,
    required_len: usize,
    skip_alpha: bool,
) -> Option<Vec<u8>> {
    let encode = if skip_alpha {
        encode_bgra_if_smaller
    } else {
        encode_bgrx_with_alpha
    };
    let wu = usize::from(w);
    let hu = usize::from(h);
    let bwu = usize::from(bw);
    if bw == w {
        let start = usize::from(tile.y) * tile.stride + usize::from(tile.x) * 4;
        encode(&tile.pixels[start..required_len], tile.stride, bwu, hu)
    } else {
        let padded_stride = bwu * 4;
        let row_bytes = wu * 4;
        let mut padded = vec![0u8; padded_stride * hu];
        for row in 0..hu {
            let src = (usize::from(tile.y) + row) * tile.stride + usize::from(tile.x) * 4;
            let dst = row * padded_stride;
            padded[dst..dst + row_bytes].copy_from_slice(&tile.pixels[src..src + row_bytes]);
        }
        encode(&padded, padded_stride, bwu, hu)
    }
}

/// Appends one `TS_BITMAP_DATA` entry (MS-RDPBCGR 2.2.9.1.1.3.1.2.2) to `out`.
///
/// Attempts 32 bpp Planar RLE (MS-RDPEGDI 2.2.2.5.1) when `opts.planar_rle` is
/// set and falls back to uncompressed bottom-up 32 bpp BGRA whenever planar
/// encoding does not save space. Width is padded to a multiple of 4 while
/// `destRight` clips to the true tile width.
pub fn put_bitmap_data(
    out: &mut Vec<u8>,
    tile: &Tile<'_>,
    opts: BitmapOptions,
) -> Result<TileEncoding> {
    let Some((w, h, required_len)) = validated_tile_bounds(tile)? else {
        return Ok(TileEncoding::Empty);
    };
    let bw = w.next_multiple_of(4);
    let uncompressed_len = usize::from(bw) * usize::from(h) * 4;

    if opts.planar_rle {
        let hdr_len = if opts.no_compression_hdr { 0 } else { 8 };
        if let Some(comp) = encode_planar_payload(tile, w, h, bw, required_len, opts.skip_alpha)
            && hdr_len + comp.len() < uncompressed_len
            && hdr_len + comp.len() <= usize::from(u16::MAX)
        {
            let flags = if opts.no_compression_hdr {
                BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR
            } else {
                BITMAP_COMPRESSION
            };
            put_bitmap_header(out, tile, w, h, bw, flags, (hdr_len + comp.len()) as u16);
            if !opts.no_compression_hdr {
                // TS_CD_HEADER (MS-RDPBCGR 2.2.9.1.1.3.1.2.3).
                out.put_u16(0); // cbCompFirstRowSize
                out.put_u16(comp.len() as u16); // cbCompMainBodySize
                out.put_u16(bw); // cbScanWidth
                out.put_u16(uncompressed_len as u16); // cbUncompressedSize
            }
            out.put_bytes(&comp);
            return Ok(TileEncoding::PlanarCompressed);
        }
    }

    put_bitmap_header(out, tile, w, h, bw, 0, uncompressed_len as u16);
    let row_bytes = usize::from(w) * 4;
    let pad = usize::from(bw - w) * 4;
    for row in (0..usize::from(h)).rev() {
        let start = (usize::from(tile.y) + row) * tile.stride + usize::from(tile.x) * 4;
        out.put_bytes(&tile.pixels[start..start + row_bytes]);
        out.put_zeros(pad);
    }
    Ok(TileEncoding::Uncompressed)
}

/// Encodes `tiles` into `TS_FP_UPDATE_BITMAP` fast-path PDUs (MS-RDPBCGR
/// 2.2.9.1.2.1.2) and returns summary statistics.
///
/// Every returned fast-path packet is strictly at most
/// `opts.max_pdu_size.min(MAX_FASTPATH_PDU)` bytes (default 16,383 bytes). Tiles
/// larger than 64x64 are split into 64x64 pieces, multiple compressed tiles are
/// batched per update packet up to the payload limit, and oversized single
/// uncompressed rectangles are fragmented via `FASTPATH_FRAGMENT_*`, or cut
/// lower when the client takes no fragments (`opts.fragments`).
pub fn encode_bitmap_updates_with_stats(
    tiles: &[Tile<'_>],
    opts: BitmapOptions,
) -> Result<(Vec<Vec<u8>>, EncodeStats)> {
    let max_pdu = opts.max_pdu_size.min(MAX_FASTPATH_PDU);
    let Some(max_payload) = max_pdu.checked_sub(FASTPATH_HEADER_LEN).filter(|&n| n >= 1) else {
        return proto(format!(
            "max fast-path PDU size {max_pdu} smaller than minimum {}",
            FASTPATH_HEADER_LEN + 1
        ));
    };

    // How high a piece can be and still fit in one PDU uncompressed.
    let piece_height = if opts.fragments {
        MAX_TILE_DIM
    } else {
        let row = usize::from(MAX_TILE_DIM) * 4;
        let rows = max_payload.saturating_sub(UPDATE_HEADER_LEN + RECT_HEADER_LEN) / row;
        if rows == 0 {
            return proto(format!(
                "a {max_pdu}-byte fast-path PDU holds no bitmap row"
            ));
        }
        MAX_TILE_DIM.min(rows as u16)
    };

    let mut pdus = Vec::new();
    let mut stats = EncodeStats::default();
    let mut update = Vec::new();
    let mut count = 0u16;
    let mut rect_buf = Vec::new();

    let flush = |update: &mut Vec<u8>, count: &mut u16, pdus: &mut Vec<Vec<u8>>| {
        if *count == 0 {
            return;
        }
        update[2..4].copy_from_slice(&count.to_le_bytes());
        pdus.extend(fastpath_update(UPDATETYPE_BITMAP, update, max_payload));
        update.clear();
        *count = 0;
    };

    for tile in tiles {
        let clipped_w = tile.w.min(tile.image_width.saturating_sub(tile.x));
        let clipped_h = tile.h.min(tile.image_height.saturating_sub(tile.y));
        if clipped_w == 0 || clipped_h == 0 {
            continue;
        }
        for dy in (0..clipped_h).step_by(usize::from(piece_height)) {
            for dx in (0..clipped_w).step_by(usize::from(MAX_TILE_DIM)) {
                let piece = Tile {
                    x: tile.x + dx,
                    y: tile.y + dy,
                    w: (clipped_w - dx).min(MAX_TILE_DIM),
                    h: (clipped_h - dy).min(piece_height),
                    ..*tile
                };
                rect_buf.clear();
                let kind = put_bitmap_data(&mut rect_buf, &piece, opts)?;
                if kind == TileEncoding::Empty {
                    continue;
                }
                stats.rectangles += 1;
                stats.raw_bytes += usize::from(piece.w) * usize::from(piece.h) * 4;
                match kind {
                    TileEncoding::PlanarCompressed => stats.compressed_rectangles += 1,
                    TileEncoding::Uncompressed => stats.uncompressed_rectangles += 1,
                    TileEncoding::Empty => {}
                }
                if count > 0 && (update.len() + rect_buf.len() > max_payload || count == u16::MAX) {
                    flush(&mut update, &mut count, &mut pdus);
                }
                if count == 0 {
                    // TS_UPDATE_BITMAP_DATA header (MS-RDPBCGR 2.2.9.1.1.3.1.2).
                    update.put_u16(1); // updateType: UPDATETYPE_BITMAP
                    update.put_u16(0); // numberRectangles (patched on flush)
                }
                update.extend_from_slice(&rect_buf);
                count += 1;
            }
        }
    }
    flush(&mut update, &mut count, &mut pdus);

    stats.packets = pdus.len();
    stats.encoded_bytes = pdus.iter().map(Vec::len).sum();
    Ok((pdus, stats))
}

/// Encodes `tiles` into `TS_FP_UPDATE_BITMAP` fast-path PDUs using `opts`.
pub fn encode_bitmap_updates(tiles: &[Tile<'_>], opts: BitmapOptions) -> Result<Vec<Vec<u8>>> {
    encode_bitmap_updates_with_stats(tiles, opts).map(|(pdus, _)| pdus)
}

/// Encodes `tiles` into `TS_FP_UPDATE_BITMAP` fast-path PDUs using default
/// Planar RLE compression (`NO_BITMAP_COMPRESSION_HDR`, `<= 16,383` bytes/PDU).
pub fn bitmap_updates_planar(tiles: &[Tile<'_>]) -> Result<Vec<Vec<u8>>> {
    encode_bitmap_updates(tiles, BitmapOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{draw_bitmap_update, planar};
    use crate::compress::Decompressor;
    use crate::cursor::Reader;
    use crate::fastpath::Reassembler;
    use crate::framebuffer::Framebuffer;

    fn tile_of<'a>(pixels: &'a [u8], w: u16, h: u16, x: u16, y: u16, tw: u16, th: u16) -> Tile<'a> {
        Tile {
            pixels,
            stride: usize::from(w) * 4,
            image_width: w,
            image_height: h,
            x,
            y,
            w: tw,
            h: th,
        }
    }

    fn expected_fb_pixel(px: &[u8], off: usize) -> u32 {
        u32::from(px[off]) | (u32::from(px[off + 1]) << 8) | (u32::from(px[off + 2]) << 16)
    }

    fn decode_through_fastpath(
        pdus: &[Vec<u8>],
        fb: &mut Framebuffer,
    ) -> Vec<(u16, u16, u16, u16, Vec<u8>)> {
        let mut ra = Reassembler::default();
        let mut bulk = Decompressor::default();
        let mut damage = Vec::new();
        let mut raw_rects = Vec::new();
        for p in pdus {
            assert!(
                p.len() <= MAX_FASTPATH_PDU,
                "PDU {} exceeds {MAX_FASTPATH_PDU}",
                p.len()
            );
            assert_eq!(p[0] & 0x03, 0);
            assert_eq!(p[1] & 0xC0, 0x80, "expected 2-byte PER length <= 16383");
            let wire_len = usize::from(u16::from_be_bytes([p[1], p[2]]) & 0x7FFF);
            assert_eq!(wire_len, p.len());
            for (code, update) in ra.feed(p, &mut bulk).unwrap() {
                assert_eq!(code, UPDATETYPE_BITMAP);
                let mut r = Reader::new(&update);
                assert_eq!(r.u16().unwrap(), 1);
                let count = r.u16().unwrap();
                for _ in 0..count {
                    let _left = r.u16().unwrap();
                    let _top = r.u16().unwrap();
                    let _right = r.u16().unwrap();
                    let _bottom = r.u16().unwrap();
                    let bw = r.u16().unwrap();
                    let bh = r.u16().unwrap();
                    let bpp = r.u16().unwrap();
                    let flags = r.u16().unwrap();
                    let len = r.u16().unwrap() as usize;
                    let body = r.bytes(len).unwrap().to_vec();
                    raw_rects.push((bw, bh, bpp, flags, body));
                }
                assert_eq!(r.remaining(), 0);
                draw_bitmap_update(&update, fb, &mut damage).unwrap();
            }
        }
        raw_rects
    }

    fn assert_fb_matches(fb: &Framebuffer, px: &[u8], w: u16, h: u16) {
        let wu = usize::from(w);
        for y in 0..usize::from(h) {
            for x in 0..wu {
                let off = (y * wu + x) * 4;
                assert_eq!(
                    fb.pixels[y * wu + x],
                    expected_fb_pixel(px, off),
                    "pixel ({x},{y})"
                );
            }
        }
    }

    #[test]
    fn solid_64x64_roundtrip_and_10x_reduction() {
        let (w, h) = (64u16, 64u16);
        let mut px = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
        for i in 0..(usize::from(w) * usize::from(h)) {
            px.extend_from_slice(&[0x34, 0x78, 0xBC, (i & 0xFF) as u8]);
        }
        let tile = tile_of(&px, w, h, 0, 0, w, h);
        let (pdus, stats) =
            encode_bitmap_updates_with_stats(&[tile], BitmapOptions::default()).unwrap();
        assert_eq!(pdus.len(), 1);
        assert_eq!(stats.compressed_rectangles, 1);
        assert_eq!(stats.uncompressed_rectangles, 0);
        assert!(
            stats.encoded_bytes * 10 <= stats.raw_bytes,
            "expected >=10x reduction, got {} vs {} bytes",
            stats.encoded_bytes,
            stats.raw_bytes
        );

        let mut fb = Framebuffer::new(w.into(), h.into());
        let rects = decode_through_fastpath(&pdus, &mut fb);
        assert_eq!(rects.len(), 1);
        let (bw, bh, bpp, flags, body) = &rects[0];
        assert_eq!((*bw, *bh, *bpp), (64, 64, 32));
        assert_eq!(*flags, BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR);
        let decoded = planar::decode(body, usize::from(*bw), usize::from(*bh)).unwrap();
        assert_eq!(decoded, fb.pixels);
        assert_fb_matches(&fb, &px, w, h);
    }

    #[test]
    fn synthetic_ui_tile_roundtrip_and_10x_reduction() {
        let (w, h) = (64u16, 64u16);
        let mut px = vec![0u8; usize::from(w) * usize::from(h) * 4];
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                let off = (y * usize::from(w) + x) * 4;
                let bgra = if x == 0 || y == 0 || x == 63 || y == 63 {
                    [0x4B, 0x3F, 0x3A, 0xFF]
                } else if y < 12 {
                    [0x2A, 0x24, 0x20, 0xFF]
                } else if y == 12 {
                    [0x88, 0x80, 0x78, 0xFF]
                } else if (18..26).contains(&y) && (8..56).contains(&x) && ((x - 8) % 6 < 4) {
                    [0x22, 0x22, 0x22, 0xFF]
                } else {
                    [0xF3, 0xF3, 0xF3, 0xFF]
                };
                px[off..off + 4].copy_from_slice(&bgra);
            }
        }
        let tile = tile_of(&px, w, h, 0, 0, w, h);
        let (pdus, stats) =
            encode_bitmap_updates_with_stats(&[tile], BitmapOptions::default()).unwrap();
        assert_eq!(pdus.len(), 1);
        assert!(
            stats.encoded_bytes * 10 <= stats.raw_bytes,
            "expected >=10x reduction on UI tile, got {} vs {}",
            stats.encoded_bytes,
            stats.raw_bytes
        );

        let mut fb = Framebuffer::new(w.into(), h.into());
        let rects = decode_through_fastpath(&pdus, &mut fb);
        assert_eq!(planar::decode(&rects[0].4, 64, 64).unwrap(), fb.pixels);
        assert_fb_matches(&fb, &px, w, h);
    }

    #[test]
    fn tiny_1x1_and_disabled_compression_fallback_to_uncompressed() {
        // 1x1 padded to 4x1 is smaller as planar when no TS_CD_HEADER is sent,
        // and still decodes pixel-exact with destRight clipping.
        let px1 = [0x12, 0x34, 0x56, 0xFF];
        let (pdus1, stats1) = encode_bitmap_updates_with_stats(
            &[tile_of(&px1, 1, 1, 0, 0, 1, 1)],
            BitmapOptions::default(),
        )
        .unwrap();
        assert_eq!(stats1.compressed_rectangles, 1);
        let mut fb1 = Framebuffer::new(1, 1);
        let rects1 = decode_through_fastpath(&pdus1, &mut fb1);
        assert_eq!(rects1[0].0, 4); // width rounded to multiple of 4
        assert_fb_matches(&fb1, &px1, 1, 1);

        // With 8-byte TS_CD_HEADER on a noisy 4x1 tile, raw 32 bpp (16 B) beats
        // TS_CD_HEADER + raw planar (22 B), triggering uncompressed fallback.
        let px4 = [
            0x12, 0x34, 0x56, 0xFF, 0x9A, 0xBC, 0xDE, 0xFF, 0x11, 0x77, 0x33, 0xFF, 0xE5, 0x49,
            0x81, 0xFF,
        ];
        let cd_opts = BitmapOptions {
            no_compression_hdr: false,
            ..BitmapOptions::default()
        };
        let (pdus4, stats4) =
            encode_bitmap_updates_with_stats(&[tile_of(&px4, 4, 1, 0, 0, 4, 1)], cd_opts).unwrap();
        assert_eq!(stats4.uncompressed_rectangles, 1);
        assert_eq!(stats4.compressed_rectangles, 0);
        let mut fb4 = Framebuffer::new(4, 1);
        let rects4 = decode_through_fastpath(&pdus4, &mut fb4);
        assert_eq!(rects4[0].3, 0);
        assert_fb_matches(&fb4, &px4, 4, 1);

        let px64 = vec![0x77u8; 64 * 64 * 4];
        let opts = BitmapOptions {
            planar_rle: false,
            ..BitmapOptions::default()
        };
        let (pdus64, stats64) =
            encode_bitmap_updates_with_stats(&[tile_of(&px64, 64, 64, 0, 0, 64, 64)], opts)
                .unwrap();
        assert_eq!(stats64.uncompressed_rectangles, 1);
        assert_eq!(stats64.compressed_rectangles, 0);
        assert!(
            pdus64.len() >= 2,
            "uncompressed 64x64 must fragment at 16,383 cap"
        );
        let mut fb64 = Framebuffer::new(64, 64);
        let rects64 = decode_through_fastpath(&pdus64, &mut fb64);
        assert_eq!(rects64[0].3, 0);
        assert_fb_matches(&fb64, &px64, 64, 64);
    }

    #[test]
    fn with_cd_header_roundtrip() {
        let px = vec![0x42u8; 64 * 64 * 4];
        let opts = BitmapOptions {
            no_compression_hdr: false,
            ..BitmapOptions::default()
        };
        let pdus = encode_bitmap_updates(&[tile_of(&px, 64, 64, 0, 0, 64, 64)], opts).unwrap();
        let mut fb = Framebuffer::new(64, 64);
        let rects = decode_through_fastpath(&pdus, &mut fb);
        assert_eq!(rects[0].3, BITMAP_COMPRESSION);
        let body = &rects[0].4;
        assert_eq!(u16::from_le_bytes([body[0], body[1]]), 0);
        assert_eq!(
            u16::from_le_bytes([body[2], body[3]]) as usize,
            body.len() - 8
        );
        assert_eq!(u16::from_le_bytes([body[4], body[5]]), 64);
        assert_eq!(u16::from_le_bytes([body[6], body[7]]), 64 * 64 * 4);
        assert_eq!(planar::decode(&body[8..], 64, 64).unwrap(), fb.pixels);
        assert_fb_matches(&fb, &px, 64, 64);
    }

    #[test]
    fn non_multiple_of_4_edges_roundtrip_pixel_exact() {
        let (w, h) = (150u16, 70u16);
        let mut px = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                px.extend_from_slice(&[
                    ((x * 7) & 0xFF) as u8,
                    ((y * 5) & 0xFF) as u8,
                    ((x ^ y) & 0xFF) as u8,
                    0xFF,
                ]);
            }
        }
        let pdus = bitmap_updates_planar(&[tile_of(&px, w, h, 0, 0, w, h)]).unwrap();
        let mut fb = Framebuffer::new(w.into(), h.into());
        let rects = decode_through_fastpath(&pdus, &mut fb);
        assert_eq!(rects.len(), 6);
        for r in &rects {
            assert!(r.0.is_multiple_of(4));
        }
        assert_fb_matches(&fb, &px, w, h);
    }

    /// A 150 x 70 picture: flat on the left, noise on the right.
    fn half_noise(w: u16, h: u16) -> Vec<u8> {
        let mut state = 0x2545_F491u32;
        let mut px = Vec::new();
        for _ in 0..h {
            for x in 0..w {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let v = if x < w / 2 { 0x0030_60A0 } else { state };
                px.extend_from_slice(&v.to_le_bytes());
            }
        }
        px
    }

    #[test]
    fn a_client_that_needs_alpha_gets_an_opaque_plane() {
        let (w, h) = (150u16, 70u16);
        let px = half_noise(w, h);
        let opts = BitmapOptions {
            skip_alpha: false,
            ..BitmapOptions::default()
        };
        let (pdus, stats) =
            encode_bitmap_updates_with_stats(&[tile_of(&px, w, h, 0, 0, w, h)], opts).unwrap();
        assert!(stats.compressed_rectangles >= 2);
        let mut fb = Framebuffer::new(w.into(), h.into());
        let rects = decode_through_fastpath(&pdus, &mut fb);
        assert_fb_matches(&fb, &px, w, h);
        for (bw, bh, _, flags, body) in rects.iter().filter(|r| r.3 != 0) {
            assert_eq!(*flags, BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR);
            // FormatHeader (MS-RDPEGDI 2.2.2.5.1): RLE, and NA not set. The
            // first plane is alpha: 0xFF in every pixel of the first row.
            assert_eq!(body[0], 0x10);
            assert_eq!(body[2], 0xFF, "{bw}x{bh}");
        }
    }

    #[test]
    fn a_client_without_reassembly_gets_single_pdus() {
        let (w, h) = (150u16, 70u16);
        let px = half_noise(w, h);
        for planar_rle in [true, false] {
            let opts = BitmapOptions {
                planar_rle,
                fragments: false,
                ..BitmapOptions::default()
            };
            let pdus = encode_bitmap_updates(&[tile_of(&px, w, h, 0, 0, w, h)], opts).unwrap();
            // updateHeader, high nibble: FASTPATH_FRAGMENT_SINGLE is 0.
            assert!(pdus.iter().all(|p| p[3] >> 4 == 0));
            let mut fb = Framebuffer::new(w.into(), h.into());
            decode_through_fastpath(&pdus, &mut fb);
            assert_fb_matches(&fb, &px, w, h);
        }
        let too_small = BitmapOptions {
            fragments: false,
            max_pdu_size: 200,
            ..BitmapOptions::default()
        };
        assert!(encode_bitmap_updates(&[], too_small).is_err());
    }

    #[test]
    fn large_region_chunks_within_16383_limit() {
        let (w, h) = (512u16, 256u16);
        let mut px = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                if y < 128 && x < 256 {
                    px.extend_from_slice(&[0x20, 0x40, 0x60, 0xFF]);
                } else {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    px.extend_from_slice(&state.to_le_bytes()[..4]);
                }
            }
        }
        let (pdus, stats) = encode_bitmap_updates_with_stats(
            &[tile_of(&px, w, h, 0, 0, w, h)],
            BitmapOptions::default(),
        )
        .unwrap();
        assert!(
            pdus.len() > 1,
            "large region must chunk across multiple fast-path PDUs"
        );
        assert_eq!(stats.rectangles, 32);
        assert!(stats.compressed_rectangles >= 8);
        let mut fb = Framebuffer::new(w.into(), h.into());
        let rects = decode_through_fastpath(&pdus, &mut fb);
        assert_eq!(rects.len(), 32);
        assert_fb_matches(&fb, &px, w, h);
    }

    #[test]
    fn invalid_tile_buffer_or_stride_rejected() {
        let px = vec![0u8; 32];
        let bad_len = tile_of(&px, 64, 64, 0, 0, 64, 64);
        assert!(bitmap_updates_planar(&[bad_len]).is_err());

        let bad_stride = Tile {
            pixels: &px,
            stride: 4,
            image_width: 8,
            image_height: 1,
            x: 0,
            y: 0,
            w: 8,
            h: 1,
        };
        assert!(put_bitmap_data(&mut Vec::new(), &bad_stride, BitmapOptions::default()).is_err());

        let big_single = Tile {
            pixels: &vec![0u8; 65 * 65 * 4],
            stride: 65 * 4,
            image_width: 65,
            image_height: 65,
            x: 0,
            y: 0,
            w: 65,
            h: 65,
        };
        assert!(put_bitmap_data(&mut Vec::new(), &big_single, BitmapOptions::default()).is_err());

        let tiny_pdu = BitmapOptions {
            max_pdu_size: FASTPATH_HEADER_LEN,
            ..BitmapOptions::default()
        };
        assert!(encode_bitmap_updates(&[], tiny_pdu).is_err());
    }
}
