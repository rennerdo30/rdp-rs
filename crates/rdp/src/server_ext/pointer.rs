//! Server-side fast-path pointer (mouse cursor) update encoders
//! (MS-RDPBCGR 2.2.9.1.2.1.5–2.2.9.1.2.1.11 and 2.2.9.1.1.4.2–2.2.9.1.1.4.7).

use super::bitmap::MAX_FASTPATH_PAYLOAD;
use crate::cursor::Put;
use crate::error::{Result, proto};
use crate::server::output::fastpath_update;

/// Fast-path update code: hidden/null pointer (`TS_FP_SYSTEMPOINTERHIDDENATTRIBUTE`, 2.2.9.1.2.1.5).
pub const FASTPATH_UPDATETYPE_PTR_NULL: u8 = 0x5;
/// Fast-path update code: default arrow pointer (`TS_FP_SYSTEMPOINTERDEFAULTATTRIBUTE`, 2.2.9.1.2.1.6).
pub const FASTPATH_UPDATETYPE_PTR_DEFAULT: u8 = 0x6;
/// Fast-path update code: pointer position (`TS_FP_POINTERPOSITIONATTRIBUTE`, 2.2.9.1.2.1.7).
pub const FASTPATH_UPDATETYPE_PTR_POSITION: u8 = 0x8;
/// Fast-path update code: 24 bpp color pointer (`TS_FP_COLORPOINTERATTRIBUTE`, 2.2.9.1.2.1.8).
pub const FASTPATH_UPDATETYPE_COLOR: u8 = 0x9;
/// Fast-path update code: cached pointer slot (`TS_FP_CACHEDPOINTERATTRIBUTE`, 2.2.9.1.2.1.9).
pub const FASTPATH_UPDATETYPE_CACHED: u8 = 0xA;
/// Fast-path update code: new pointer (`TS_FP_NEWPOINTERATTRIBUTE`, 2.2.9.1.2.1.10).
pub const FASTPATH_UPDATETYPE_POINTER: u8 = 0xB;
/// Fast-path update code: large pointer (`TS_FP_LARGEPOINTERATTRIBUTE`, 2.2.9.1.2.1.11).
pub const FASTPATH_UPDATETYPE_LARGE_POINTER: u8 = 0xC;

/// Maximum width/height for Color and New Pointer attributes (MS-RDPBCGR 2.2.9.1.1.4.4 / 2.2.9.1.1.4.5).
pub const MAX_POINTER_DIM: u16 = 96;
/// Maximum width/height for Large Pointer attributes (MS-RDPBCGR 2.2.9.1.1.4.7 / 2.2.7.2.7).
pub const MAX_LARGE_POINTER_DIM: u16 = 384;

/// Returns the 2-byte-aligned scanline byte stride for a pointer mask
/// (MS-RDPBCGR 2.2.9.1.1.4.4).
pub fn mask_stride(width: u16, bpp: u16) -> usize {
    (usize::from(width) * usize::from(bpp))
        .div_ceil(8)
        .div_ceil(2)
        * 2
}

/// `TS_COLORPOINTERATTRIBUTE` (24 bpp, MS-RDPBCGR 2.2.9.1.1.4.4 / 2.2.9.1.2.1.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColorPointer<'a> {
    pub cache_index: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub width: u16,
    pub height: u16,
    pub xor_mask: &'a [u8],
    pub and_mask: &'a [u8],
}

/// `TS_NEWPOINTERATTRIBUTE` (`xorBpp` in `{1, 8, 16, 24, 32}`, MS-RDPBCGR 2.2.9.1.1.4.5 / 2.2.9.1.2.1.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewPointer<'a> {
    pub xor_bpp: u16,
    pub cache_index: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub width: u16,
    pub height: u16,
    pub xor_mask: &'a [u8],
    pub and_mask: &'a [u8],
}

/// `TS_LARGEPOINTERATTRIBUTE` (up to 384x384, MS-RDPBCGR 2.2.9.1.1.4.7 / 2.2.9.1.2.1.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LargePointer<'a> {
    pub xor_bpp: u16,
    pub cache_index: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub width: u16,
    pub height: u16,
    pub xor_mask: &'a [u8],
    pub and_mask: &'a [u8],
}

/// High-level server fast-path pointer update variants (MS-RDPBCGR 2.2.9.1.2.1.5–11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerPointerUpdate<'a> {
    Hidden,
    Default,
    Position { x: u16, y: u16 },
    Cached { cache_index: u16 },
    Color(ColorPointer<'a>),
    New(NewPointer<'a>),
    Large(LargePointer<'a>),
}

fn validate_shape(attr: &LargePointer<'_>, max_dim: u16, u16_lengths: bool) -> Result<()> {
    let (bpp, hx, hy, w, h, xor, and) = (
        attr.xor_bpp,
        attr.hotspot_x,
        attr.hotspot_y,
        attr.width,
        attr.height,
        attr.xor_mask,
        attr.and_mask,
    );
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return proto(format!("pointer dimensions {w}x{h} outside 1..={max_dim}"));
    }
    if hx >= w || hy >= h {
        return proto(format!("pointer hotspot ({hx}, {hy}) outside {w}x{h}"));
    }
    if !matches!(bpp, 1 | 8 | 16 | 24 | 32) {
        return proto(format!("unsupported pointer xorBpp {bpp}"));
    }
    let expected_xor = mask_stride(w, bpp) * usize::from(h);
    if xor.len() != expected_xor {
        return proto(format!(
            "pointer XOR mask length {} does not match expected {expected_xor}",
            xor.len()
        ));
    }
    let expected_and = mask_stride(w, 1) * usize::from(h);
    let empty_32bpp_and = bpp == 32 && and.is_empty();
    if !empty_32bpp_and && and.len() != expected_and {
        return proto(format!(
            "pointer AND mask length {} does not match expected {expected_and}",
            and.len()
        ));
    }
    if u16_lengths && (xor.len() > usize::from(u16::MAX) || and.len() > usize::from(u16::MAX)) {
        return proto("pointer mask exceeds 16-bit length limit");
    }
    Ok(())
}

fn single_pdu(code: u8, data: &[u8]) -> Vec<u8> {
    fastpath_update(code, data, MAX_FASTPATH_PAYLOAD)
        .pop()
        .unwrap_or_default()
}

/// Encodes `TS_FP_SYSTEMPOINTERHIDDENATTRIBUTE` (MS-RDPBCGR 2.2.9.1.2.1.5).
pub fn encode_hidden() -> Vec<u8> {
    single_pdu(FASTPATH_UPDATETYPE_PTR_NULL, &[])
}

/// Encodes `TS_FP_SYSTEMPOINTERDEFAULTATTRIBUTE` (MS-RDPBCGR 2.2.9.1.2.1.6).
pub fn encode_default() -> Vec<u8> {
    single_pdu(FASTPATH_UPDATETYPE_PTR_DEFAULT, &[])
}

/// Encodes `TS_FP_POINTERPOSITIONATTRIBUTE` (MS-RDPBCGR 2.2.9.1.2.1.7, 2.2.9.1.1.4.2).
pub fn encode_position(x: u16, y: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(4);
    b.put_u16(x);
    b.put_u16(y);
    single_pdu(FASTPATH_UPDATETYPE_PTR_POSITION, &b)
}

/// Encodes `TS_FP_CACHEDPOINTERATTRIBUTE` (MS-RDPBCGR 2.2.9.1.2.1.9, 2.2.9.1.1.4.6).
pub fn encode_cached(cache_index: u16) -> Vec<u8> {
    single_pdu(FASTPATH_UPDATETYPE_CACHED, &cache_index.to_le_bytes())
}

fn put_color_body(out: &mut Vec<u8>, c: &ColorPointer<'_>) {
    // TS_COLORPOINTERATTRIBUTE (MS-RDPBCGR 2.2.9.1.1.4.4).
    out.put_u16(c.cache_index);
    out.put_u16(c.hotspot_x);
    out.put_u16(c.hotspot_y);
    out.put_u16(c.width);
    out.put_u16(c.height);
    out.put_u16(c.and_mask.len() as u16);
    out.put_u16(c.xor_mask.len() as u16);
    out.put_bytes(c.xor_mask);
    out.put_bytes(c.and_mask);
}

/// Encodes `TS_FP_COLORPOINTERATTRIBUTE` (24 bpp, MS-RDPBCGR 2.2.9.1.2.1.8, 2.2.9.1.1.4.4).
pub fn encode_color(attr: &ColorPointer<'_>) -> Result<Vec<Vec<u8>>> {
    validate_shape(
        &LargePointer {
            xor_bpp: 24,
            cache_index: attr.cache_index,
            hotspot_x: attr.hotspot_x,
            hotspot_y: attr.hotspot_y,
            width: attr.width,
            height: attr.height,
            xor_mask: attr.xor_mask,
            and_mask: attr.and_mask,
        },
        MAX_POINTER_DIM,
        true,
    )?;
    let mut b = Vec::with_capacity(14 + attr.xor_mask.len() + attr.and_mask.len());
    put_color_body(&mut b, attr);
    Ok(fastpath_update(
        FASTPATH_UPDATETYPE_COLOR,
        &b,
        MAX_FASTPATH_PAYLOAD,
    ))
}

/// Encodes `TS_FP_NEWPOINTERATTRIBUTE` (MS-RDPBCGR 2.2.9.1.2.1.10, 2.2.9.1.1.4.5).
pub fn encode_new(attr: &NewPointer<'_>) -> Result<Vec<Vec<u8>>> {
    validate_shape(
        &LargePointer {
            xor_bpp: attr.xor_bpp,
            cache_index: attr.cache_index,
            hotspot_x: attr.hotspot_x,
            hotspot_y: attr.hotspot_y,
            width: attr.width,
            height: attr.height,
            xor_mask: attr.xor_mask,
            and_mask: attr.and_mask,
        },
        MAX_POINTER_DIM,
        true,
    )?;
    let mut b = Vec::with_capacity(16 + attr.xor_mask.len() + attr.and_mask.len());
    b.put_u16(attr.xor_bpp);
    put_color_body(
        &mut b,
        &ColorPointer {
            cache_index: attr.cache_index,
            hotspot_x: attr.hotspot_x,
            hotspot_y: attr.hotspot_y,
            width: attr.width,
            height: attr.height,
            xor_mask: attr.xor_mask,
            and_mask: attr.and_mask,
        },
    );
    Ok(fastpath_update(
        FASTPATH_UPDATETYPE_POINTER,
        &b,
        MAX_FASTPATH_PAYLOAD,
    ))
}

/// Encodes `TS_FP_LARGEPOINTERATTRIBUTE` (MS-RDPBCGR 2.2.9.1.2.1.11, 2.2.9.1.1.4.7).
pub fn encode_large(attr: &LargePointer<'_>) -> Result<Vec<Vec<u8>>> {
    validate_shape(attr, MAX_LARGE_POINTER_DIM, false)?;
    let mut b = Vec::with_capacity(20 + attr.xor_mask.len() + attr.and_mask.len());
    b.put_u16(attr.xor_bpp);
    b.put_u16(attr.cache_index);
    b.put_u16(attr.hotspot_x);
    b.put_u16(attr.hotspot_y);
    b.put_u16(attr.width);
    b.put_u16(attr.height);
    b.put_u32(attr.and_mask.len() as u32);
    b.put_u32(attr.xor_mask.len() as u32);
    b.put_bytes(attr.xor_mask);
    b.put_bytes(attr.and_mask);
    Ok(fastpath_update(
        FASTPATH_UPDATETYPE_LARGE_POINTER,
        &b,
        MAX_FASTPATH_PAYLOAD,
    ))
}

/// Encodes any [`ServerPointerUpdate`] into one or more fast-path PDUs (`<= 16,383` bytes each).
pub fn encode_pointer_update(update: &ServerPointerUpdate<'_>) -> Result<Vec<Vec<u8>>> {
    match update {
        ServerPointerUpdate::Hidden => Ok(vec![encode_hidden()]),
        ServerPointerUpdate::Default => Ok(vec![encode_default()]),
        ServerPointerUpdate::Position { x, y } => Ok(vec![encode_position(*x, *y)]),
        ServerPointerUpdate::Cached { cache_index } => Ok(vec![encode_cached(*cache_index)]),
        ServerPointerUpdate::Color(c) => encode_color(c),
        ServerPointerUpdate::New(n) => encode_new(n),
        ServerPointerUpdate::Large(l) => encode_large(l),
    }
}

/// Converts top-down straight RGBA pixels (`width * height * 4` bytes) into
/// bottom-up 32 bpp BGRA `xor_mask` and 1 bpp `and_mask` suitable for
/// [`NewPointer`] or [`LargePointer`].
pub fn rgba_to_32bpp_masks(width: u16, height: u16, rgba: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if width == 0 || height == 0 || width > MAX_LARGE_POINTER_DIM || height > MAX_LARGE_POINTER_DIM
    {
        return proto(format!(
            "pointer dimensions {width}x{height} outside 1..={MAX_LARGE_POINTER_DIM}"
        ));
    }
    let wu = usize::from(width);
    let hu = usize::from(height);
    let expected = wu * hu * 4;
    if rgba.len() != expected {
        return proto(format!(
            "pointer RGBA buffer length {} does not match expected {expected}",
            rgba.len()
        ));
    }
    let xor_stride = mask_stride(width, 32);
    let and_stride = mask_stride(width, 1);
    let mut xor_mask = vec![0u8; xor_stride * hu];
    let mut and_mask = vec![0u8; and_stride * hu];

    for dst_y in 0..hu {
        let src_y = hu - 1 - dst_y;
        for x in 0..wu {
            let si = (src_y * wu + x) * 4;
            let [r, g, b, a] = [rgba[si], rgba[si + 1], rgba[si + 2], rgba[si + 3]];
            let di = dst_y * xor_stride + x * 4;
            if a == 0 {
                // Zero RGB on fully transparent pixels so fallback AND-mask
                // decoding also treats the pixel as transparent.
                xor_mask[di..di + 4].copy_from_slice(&[0, 0, 0, 0]);
                and_mask[dst_y * and_stride + x / 8] |= 0x80 >> (x % 8);
            } else {
                xor_mask[di..di + 4].copy_from_slice(&[b, g, r, a]);
            }
        }
    }
    Ok((xor_mask, and_mask))
}

/// Encodes a top-down straight RGBA cursor image using `NewPointer` (<= 96x96)
/// or `LargePointer` (> 96, up to 384x384).
pub fn encode_rgba_pointer(
    cache_index: u16,
    hotspot_x: u16,
    hotspot_y: u16,
    width: u16,
    height: u16,
    rgba: &[u8],
) -> Result<Vec<Vec<u8>>> {
    let (xor, and) = rgba_to_32bpp_masks(width, height, rgba)?;
    if width <= MAX_POINTER_DIM && height <= MAX_POINTER_DIM {
        encode_new(&NewPointer {
            xor_bpp: 32,
            cache_index,
            hotspot_x,
            hotspot_y,
            width,
            height,
            xor_mask: &xor,
            and_mask: &and,
        })
    } else {
        encode_large(&LargePointer {
            xor_bpp: 32,
            cache_index,
            hotspot_x,
            hotspot_y,
            width,
            height,
            xor_mask: &xor,
            and_mask: &and,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compress::Decompressor;
    use crate::fastpath::Reassembler;
    use crate::pointer::{PointerCache, PointerUpdate};
    use crate::server_ext::bitmap::MAX_FASTPATH_PDU;

    fn decode_pointer_pdus(cache: &mut PointerCache, pdus: &[Vec<u8>]) -> Option<PointerUpdate> {
        let mut ra = Reassembler::default();
        let mut bulk = Decompressor::default();
        let mut last = None;
        for p in pdus {
            assert!(
                p.len() <= MAX_FASTPATH_PDU,
                "PDU {} exceeds {MAX_FASTPATH_PDU}",
                p.len()
            );
            for (code, data) in ra.feed(p, &mut bulk).unwrap() {
                last = cache.fast_path(code, &data).unwrap();
            }
        }
        last
    }

    #[test]
    fn hidden_default_position_and_cached_roundtrip() {
        let mut cache = PointerCache::default();
        assert_eq!(
            decode_pointer_pdus(&mut cache, &[encode_hidden()]),
            Some(PointerUpdate::Hidden)
        );
        assert_eq!(
            decode_pointer_pdus(&mut cache, &[encode_default()]),
            Some(PointerUpdate::Default)
        );
        assert_eq!(
            decode_pointer_pdus(&mut cache, &[encode_position(123, 456)]),
            None
        );

        let pdu = encode_cached(7);
        let mut ra = Reassembler::default();
        let ups = ra.feed(&pdu, &mut Decompressor::default()).unwrap();
        assert_eq!(ups[0].0, FASTPATH_UPDATETYPE_CACHED);
        assert!(
            cache.fast_path(ups[0].0, &ups[0].1).is_err(),
            "slot 7 unpopulated"
        );
    }

    #[test]
    fn color_24bpp_roundtrip() {
        // 3x2 at 24 bpp: stride = ceil(3*3 / 2)*2 = 10 bytes, AND stride = 2 bytes.
        let xs = mask_stride(3, 24);
        let as_ = mask_stride(3, 1);
        assert_eq!((xs, as_), (10, 2));
        let mut xor = vec![0u8; xs * 2];
        // Bottom row (y=1 in top-down): (0,1)=blue, (1,1)=transparent(0,0,0), (2,1)=green
        xor[0..3].copy_from_slice(&[255, 0, 0]);
        xor[6..9].copy_from_slice(&[0, 255, 0]);
        // Top row (y=0 in top-down): (0,0)=red, (1,0)=white, (2,0)=invert(black+AND=1? no, non-black+AND=1 -> black)
        xor[xs..xs + 3].copy_from_slice(&[0, 0, 255]);
        xor[xs + 3..xs + 6].copy_from_slice(&[255, 255, 255]);
        xor[xs + 6..xs + 9].copy_from_slice(&[10, 20, 30]);
        // AND mask: bottom row pixel 1 = 1 (0b0100_0000), top row pixel 2 = 1 (0b0010_0000)
        let and = [0b0100_0000, 0, 0b0010_0000, 0];

        let pdus = encode_color(&ColorPointer {
            cache_index: 4,
            hotspot_x: 2,
            hotspot_y: 1,
            width: 3,
            height: 2,
            xor_mask: &xor,
            and_mask: &and,
        })
        .unwrap();

        let mut cache = PointerCache::default();
        let Some(PointerUpdate::Shape(shape)) = decode_pointer_pdus(&mut cache, &pdus) else {
            panic!("expected PointerUpdate::Shape");
        };
        assert_eq!(
            (shape.width, shape.height, shape.hotspot_x, shape.hotspot_y),
            (3, 2, 2, 1)
        );
        assert_eq!(
            shape.rgba,
            vec![
                255, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0, 255, // top row
                0, 0, 255, 255, 0, 0, 0, 0, 0, 255, 0, 255, // bottom row
            ]
        );
        // Cached hit returns the identical shape.
        assert_eq!(
            decode_pointer_pdus(&mut cache, &[encode_cached(4)]),
            Some(PointerUpdate::Shape(shape))
        );
    }

    #[test]
    fn new_pointer_all_supported_bpps_roundtrip() {
        let mut cache = PointerCache::default();

        // 1 bpp (4x1): AND 0011, XOR 0101
        let pdus1 = encode_new(&NewPointer {
            xor_bpp: 1,
            cache_index: 1,
            hotspot_x: 0,
            hotspot_y: 0,
            width: 4,
            height: 1,
            xor_mask: &[0b0101_0000, 0],
            and_mask: &[0b0011_0000, 0],
        })
        .unwrap();
        let Some(PointerUpdate::Shape(s1)) = decode_pointer_pdus(&mut cache, &pdus1) else {
            panic!();
        };
        assert_eq!(
            s1.rgba,
            vec![0, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 255]
        );

        // 8 bpp (2x1)
        let pdus8 = encode_new(&NewPointer {
            xor_bpp: 8,
            cache_index: 2,
            hotspot_x: 1,
            hotspot_y: 0,
            width: 2,
            height: 1,
            xor_mask: &[0x40, 0x80],
            and_mask: &[0, 0],
        })
        .unwrap();
        let Some(PointerUpdate::Shape(s8)) = decode_pointer_pdus(&mut cache, &pdus8) else {
            panic!();
        };
        assert_eq!(s8.rgba, vec![0x40, 0x40, 0x40, 255, 0x80, 0x80, 0x80, 255]);

        // 16 bpp (2x1): RGB565 pure red (0xF800) and pure blue (0x001F)
        let pdus16 = encode_new(&NewPointer {
            xor_bpp: 16,
            cache_index: 3,
            hotspot_x: 0,
            hotspot_y: 0,
            width: 2,
            height: 1,
            xor_mask: &[0x00, 0xF8, 0x1F, 0x00],
            and_mask: &[0, 0],
        })
        .unwrap();
        let Some(PointerUpdate::Shape(s16)) = decode_pointer_pdus(&mut cache, &pdus16) else {
            panic!();
        };
        assert_eq!(s16.rgba, vec![255, 0, 0, 255, 0, 0, 255, 255]);

        // 24 bpp via NewPointer (1x1)
        let pdus24 = encode_new(&NewPointer {
            xor_bpp: 24,
            cache_index: 4,
            hotspot_x: 0,
            hotspot_y: 0,
            width: 1,
            height: 1,
            xor_mask: &[10, 20, 30, 0],
            and_mask: &[0, 0],
        })
        .unwrap();
        let Some(PointerUpdate::Shape(s24)) = decode_pointer_pdus(&mut cache, &pdus24) else {
            panic!();
        };
        assert_eq!(s24.rgba, vec![30, 20, 10, 255]);

        // 32 bpp with empty AND mask (alpha only)
        let pdus32 = encode_new(&NewPointer {
            xor_bpp: 32,
            cache_index: 5,
            hotspot_x: 0,
            hotspot_y: 0,
            width: 2,
            height: 1,
            xor_mask: &[10, 20, 30, 128, 40, 50, 60, 255],
            and_mask: &[],
        })
        .unwrap();
        let Some(PointerUpdate::Shape(s32)) = decode_pointer_pdus(&mut cache, &pdus32) else {
            panic!();
        };
        assert_eq!(s32.rgba, vec![30, 20, 10, 128, 60, 50, 40, 255]);
    }

    #[test]
    fn large_pointer_128x128_and_384x384_fragmented_roundtrip() {
        let mut cache = PointerCache::default();

        // 128x128 RGBA via encode_rgba_pointer (must choose LargePointer & fragment)
        let (w, h) = (128u16, 128u16);
        let mut rgba = vec![0u8; usize::from(w) * usize::from(h) * 4];
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                let off = (y * usize::from(w) + x) * 4;
                if x < 4 && y < 4 {
                    rgba[off..off + 4].copy_from_slice(&[0, 0, 0, 0]);
                } else {
                    rgba[off..off + 4].copy_from_slice(&[(x * 2) as u8, (y * 2) as u8, 200, 220]);
                }
            }
        }
        let pdus = encode_rgba_pointer(10, 12, 34, w, h, &rgba).unwrap();
        assert!(
            pdus.len() >= 4,
            "128x128 32bpp must fragment across multiple fast-path PDUs"
        );
        let Some(PointerUpdate::Shape(shape)) = decode_pointer_pdus(&mut cache, &pdus) else {
            panic!();
        };
        assert_eq!(
            (shape.width, shape.height, shape.hotspot_x, shape.hotspot_y),
            (128, 128, 12, 34)
        );
        assert_eq!(shape.rgba, rgba);

        // 384x384 max large pointer boundary
        let (lw, lh) = (MAX_LARGE_POINTER_DIM, MAX_LARGE_POINTER_DIM);
        let lxor = vec![0x80u8; mask_stride(lw, 32) * usize::from(lh)];
        let land = vec![0u8; mask_stride(lw, 1) * usize::from(lh)];
        let lpdus = encode_large(&LargePointer {
            xor_bpp: 32,
            cache_index: 11,
            hotspot_x: 383,
            hotspot_y: 383,
            width: lw,
            height: lh,
            xor_mask: &lxor,
            and_mask: &land,
        })
        .unwrap();
        assert!(lpdus.len() > 30);
        let Some(PointerUpdate::Shape(lshape)) = decode_pointer_pdus(&mut cache, &lpdus) else {
            panic!();
        };
        assert_eq!(
            (
                lshape.width,
                lshape.height,
                lshape.hotspot_x,
                lshape.hotspot_y
            ),
            (384, 384, 383, 383)
        );
        assert_eq!(lshape.rgba[0..4], [0x80, 0x80, 0x80, 0x80]);

        // Also test ServerPointerUpdate enum dispatch + all-transparent cursor.
        let empty_rgba = vec![0u8; 4 * 4 * 4];
        let (tx, ta) = rgba_to_32bpp_masks(4, 4, &empty_rgba).unwrap();
        let tp = encode_pointer_update(&ServerPointerUpdate::New(NewPointer {
            xor_bpp: 32,
            cache_index: 12,
            hotspot_x: 0,
            hotspot_y: 0,
            width: 4,
            height: 4,
            xor_mask: &tx,
            and_mask: &ta,
        }))
        .unwrap();
        let Some(PointerUpdate::Shape(tshape)) = decode_pointer_pdus(&mut cache, &tp) else {
            panic!();
        };
        assert!(tshape.rgba.iter().all(|&b| b == 0));
    }

    #[test]
    fn validation_rejects_bad_bounds_hotspots_bpp_and_masks() {
        let valid_xor = vec![0u8; mask_stride(4, 24) * 4];
        let valid_and = vec![0u8; mask_stride(4, 1) * 4];

        // 0 dimensions
        assert!(
            encode_color(&ColorPointer {
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                width: 0,
                height: 4,
                xor_mask: &[],
                and_mask: &[],
            })
            .is_err()
        );
        assert!(
            encode_new(&NewPointer {
                xor_bpp: 32,
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                width: 4,
                height: 0,
                xor_mask: &[],
                and_mask: &[],
            })
            .is_err()
        );

        // Oversized dimensions
        assert!(
            encode_color(&ColorPointer {
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                width: MAX_POINTER_DIM + 1,
                height: 1,
                xor_mask: &vec![0u8; mask_stride(MAX_POINTER_DIM + 1, 24)],
                and_mask: &vec![0u8; mask_stride(MAX_POINTER_DIM + 1, 1)],
            })
            .is_err()
        );
        assert!(
            encode_large(&LargePointer {
                xor_bpp: 32,
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                width: MAX_LARGE_POINTER_DIM + 1,
                height: 1,
                xor_mask: &vec![0u8; mask_stride(MAX_LARGE_POINTER_DIM + 1, 32)],
                and_mask: &[],
            })
            .is_err()
        );

        // Hotspot out of bounds
        assert!(
            encode_color(&ColorPointer {
                cache_index: 0,
                hotspot_x: 4,
                hotspot_y: 0,
                width: 4,
                height: 4,
                xor_mask: &valid_xor,
                and_mask: &valid_and,
            })
            .is_err()
        );
        assert!(
            encode_color(&ColorPointer {
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 4,
                width: 4,
                height: 4,
                xor_mask: &valid_xor,
                and_mask: &valid_and,
            })
            .is_err()
        );

        // Invalid bpp
        for bad_bpp in [0, 4, 15, 64] {
            assert!(
                encode_new(&NewPointer {
                    xor_bpp: bad_bpp,
                    cache_index: 0,
                    hotspot_x: 0,
                    hotspot_y: 0,
                    width: 4,
                    height: 4,
                    xor_mask: &valid_xor,
                    and_mask: &valid_and,
                })
                .is_err()
            );
        }

        // Wrong mask lengths
        assert!(
            encode_color(&ColorPointer {
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                width: 4,
                height: 4,
                xor_mask: &valid_xor[..valid_xor.len() - 1],
                and_mask: &valid_and,
            })
            .is_err()
        );
        assert!(
            encode_color(&ColorPointer {
                cache_index: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                width: 4,
                height: 4,
                xor_mask: &valid_xor,
                and_mask: &[], // 24bpp requires AND mask
            })
            .is_err()
        );
        assert!(rgba_to_32bpp_masks(4, 4, &[0u8; 60]).is_err());
        assert!(rgba_to_32bpp_masks(0, 4, &[]).is_err());
    }
}
