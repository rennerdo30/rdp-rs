//! RDP 6.0 planar bitmap codec, encoder side (MS-RDPEGDI 2.2.2.5.1, 3.1.9).

/// Run-length encoding enabled flag in `RDP6_BITMAP_STREAM.FormatHeader` (MS-RDPEGDI 2.2.2.5.1).
const FORMAT_RLE: u8 = 0x10;
/// No alpha plane flag (`NA = 1`: 3 planes R, G, B) in `FormatHeader` (MS-RDPEGDI 2.2.2.5.1).
const FORMAT_NA: u8 = 0x20;

/// Encodes top-down 32 bpp BGRA pixels (`B, G, R, unused/alpha`) into an
/// `RDP6_BITMAP_STREAM` (MS-RDPEGDI 2.2.2.5.1), using RLE compression when
/// smaller than raw planar and falling back to uncompressed planar (`FORMAT_NA`)
/// otherwise.
///
/// Matches [`crate::codec::planar::decode`] and MS-RDPEGDI 2.2.2.5.1 / 3.1.9
/// bit-for-bit:
/// - 3 planes without alpha (`FORMAT_NA`), ordered R, G, B, stored bottom-up.
/// - First scanline (`y == 0` in the stream, i.e., bottom source row) stores
///   absolute values; subsequent scanlines store ZigZag sign-magnitude deltas
///   against the preceding scanline (`src_y + 1`).
pub fn encode_bgra(pixels: &[u8], stride: usize, w: usize, h: usize) -> Vec<u8> {
    if w == 0 || h == 0 {
        return vec![FORMAT_NA | FORMAT_RLE];
    }
    encode_bgra_rle(pixels, stride, w, h).unwrap_or_else(|| encode_bgra_raw(pixels, stride, w, h))
}

/// [`encode_bgra_rle`] with an opaque alpha plane in front, for a client
/// whose Bitmap Capability Set lacks DRAW_ALLOW_SKIP_ALPHA (MS-RDPBCGR
/// 2.2.7.1.2): it cannot be sent three planes. `None` when that is not
/// smaller than uncompressed 32 bpp.
pub fn encode_bgrx_with_alpha(pixels: &[u8], stride: usize, w: usize, h: usize) -> Option<Vec<u8>> {
    if w == 0 || h == 0 {
        return None;
    }
    let colour = encode_bgra_rle(pixels, stride, w, h)?;
    let mut out = Vec::with_capacity(colour.len() + 4 * h);
    out.push(FORMAT_RLE);
    // 0xFF everywhere: absolute values first, then rows without a change.
    let mut row = vec![0xFF; w];
    encode_scanline(&row, &mut out);
    row.fill(0);
    for _ in 1..h {
        encode_scanline(&row, &mut out);
    }
    out.extend_from_slice(&colour[1..]);
    (out.len() < w * h * 4 && out.len() <= usize::from(u16::MAX)).then_some(out)
}

/// Encodes top-down 32 bpp BGRA pixels (`B, G, R, unused/alpha`) as an
/// RLE-compressed `RDP6_BITMAP_STREAM` (`FORMAT_NA | FORMAT_RLE = 0x30`) per
/// MS-RDPEGDI 2.2.2.5.1 and 3.1.9.
///
/// Returns `None` if the RLE stream reaches or exceeds the raw planar size
/// (`1 + 3 * w * h + 1` bytes, including the `FormatHeader` and trailing `Pad`
/// byte). Returns `Some(vec![0x30])` when `w == 0 || h == 0`.
pub fn encode_bgra_rle(pixels: &[u8], stride: usize, w: usize, h: usize) -> Option<Vec<u8>> {
    if w == 0 || h == 0 {
        return Some(vec![FORMAT_NA | FORMAT_RLE]);
    }
    let row_bytes = validate_input(pixels, stride, w, h);
    let plane_len = w.checked_mul(h).expect("bitmap plane overflow");
    let raw_len = plane_len
        .checked_mul(3)
        .and_then(|n| n.checked_add(2))
        .expect("bitmap size overflow");

    let mut out = Vec::with_capacity(raw_len.min(4096));
    out.push(FORMAT_NA | FORMAT_RLE);
    let mut row = vec![0u8; w];

    // Plane order expected by planar::decode and MS-RDPEGDI 2.2.2.5.1 (NA=1): R, G, B.
    for ch in [2usize, 1, 0] {
        for y in 0..h {
            let src_y = h - 1 - y;
            let cur_off = src_y * stride;
            let cur_row = &pixels[cur_off..cur_off + row_bytes];
            if y == 0 {
                for (dst, px) in row.iter_mut().zip(cur_row.as_chunks::<4>().0) {
                    *dst = px[ch];
                }
            } else {
                let prev_off = (src_y + 1) * stride;
                let prev_row = &pixels[prev_off..prev_off + row_bytes];
                for ((dst, prev_px), cur_px) in row
                    .iter_mut()
                    .zip(prev_row.as_chunks::<4>().0)
                    .zip(cur_row.as_chunks::<4>().0)
                {
                    *dst = encode_delta(prev_px[ch], cur_px[ch]);
                }
            }
            encode_scanline(&row, &mut out);
            if out.len() >= raw_len {
                return None;
            }
        }
    }

    Some(out)
}

/// Encodes top-down 32 bpp BGRA pixels as planar (`encode_bgra`) only if the
/// result is strictly smaller than uncompressed 32 bpp (`w * h * 4`) and fits
/// in `TS_BITMAP_DATA.bitmapLength` (`u16::MAX`, MS-RDPBCGR 2.2.9.1.1.3.1.2.2).
///
/// Intended for `server::output` tile selection: returns `None` for empty tiles
/// or when uncompressed 32 bpp is smaller or equal.
pub fn encode_bgra_if_smaller(pixels: &[u8], stride: usize, w: usize, h: usize) -> Option<Vec<u8>> {
    if w == 0 || h == 0 {
        return None;
    }
    let encoded = encode_bgra(pixels, stride, w, h);
    let uncompressed = w.saturating_mul(h).saturating_mul(4);
    if encoded.len() < uncompressed && encoded.len() <= usize::from(u16::MAX) {
        Some(encoded)
    } else {
        None
    }
}

fn validate_input(pixels: &[u8], stride: usize, w: usize, h: usize) -> usize {
    let row_bytes = w.checked_mul(4).expect("bitmap width overflow");
    assert!(
        stride >= row_bytes,
        "stride {stride} smaller than row bytes {row_bytes}"
    );
    let min_len = (h - 1)
        .checked_mul(stride)
        .and_then(|n| n.checked_add(row_bytes))
        .expect("bitmap size overflow");
    assert!(
        pixels.len() >= min_len,
        "pixel buffer len {} smaller than required {min_len}",
        pixels.len()
    );
    row_bytes
}

/// Uncompressed planar stream (`FORMAT_NA = 0x20`), bottom-up R, G, B planes,
/// plus the 1-byte `Pad` field required when `RLE == 0` (MS-RDPEGDI 2.2.2.5.1).
fn encode_bgra_raw(pixels: &[u8], stride: usize, w: usize, h: usize) -> Vec<u8> {
    let row_bytes = validate_input(pixels, stride, w, h);
    let plane_len = w.checked_mul(h).expect("bitmap plane overflow");
    let total = plane_len
        .checked_mul(3)
        .and_then(|n| n.checked_add(2))
        .expect("bitmap size overflow");
    let mut out = Vec::with_capacity(total);
    out.push(FORMAT_NA);
    for ch in [2usize, 1, 0] {
        for y in 0..h {
            let src_y = h - 1 - y;
            let off = src_y * stride;
            for px in pixels[off..off + row_bytes].as_chunks::<4>().0 {
                out.push(px[ch]);
            }
        }
    }
    out.push(0); // Pad (MS-RDPEGDI 2.2.2.5.1, present when RLE == 0)
    out
}

/// Encodes a signed modulo-256 scanline delta `(cur - prev)` using MS-RDPEGDI
/// 3.1.9.2.2 sign-magnitude / ZigZag mapping:
/// `0 -> 0`, `-1 -> 1`, `+1 -> 2`, `-2 -> 3`, `+2 -> 4`, ..., `+127 -> 254`, `-128 -> 255`.
#[inline]
fn encode_delta(prev: u8, cur: u8) -> u8 {
    let d = cur.wrapping_sub(prev) as i8;
    ((d << 1) ^ (d >> 7)) as u8
}

/// Emits one `RDP6_RLE_SEGMENT` (MS-RDPEGDI 2.2.2.5.1.2) with `1..=15` raw
/// bytes and `run` equal to `0` or `3..=15`.
///
/// `run == 1` and `run == 2` are never passed here because decoders interpret
/// `nRunLength == 1` as `run = raw + 16, raw = 0` and `nRunLength == 2` as
/// `run = raw + 32, raw = 0` (MS-RDPEGDI 2.2.2.5.1.2).
#[inline]
fn emit_raw_run(out: &mut Vec<u8>, raw: &[u8], run: usize) {
    debug_assert!((1..=15).contains(&raw.len()));
    debug_assert!(run == 0 || (3..=15).contains(&run));
    out.push(((raw.len() as u8) << 4) | (run as u8));
    out.extend_from_slice(raw);
}

/// Emits one or more `cRawBytes == 0` segments repeating `0x00` for `rem >= 3`
/// pixels (MS-RDPEGDI 2.2.2.5.1.2, 3.1.9.2.1).
///
/// Callers must ensure the active repeat value is already `0x00` (either at
/// scanline start `x == 0` or immediately after emitting an explicit raw `0x00`),
/// so both decoders that carry `value` across segments (`planar.rs`) and
/// decoders that reset `value = 0` when `cRawBytes == 0` (MS-RDPEGDI 3.1.9.2.1)
/// produce identical output.
fn emit_zero_run(out: &mut Vec<u8>, mut rem: usize) {
    debug_assert!(rem >= 3);
    while rem > 0 {
        let chunk = if rem <= 47 {
            rem
        } else if rem - 47 < 3 {
            // Avoid leaving a remainder of 1 or 2, which cannot be encoded
            // without a raw byte.
            rem - 3
        } else {
            47
        };
        let control = if chunk <= 15 {
            chunk as u8
        } else if chunk <= 31 {
            (((chunk - 16) as u8) << 4) | 1
        } else {
            (((chunk - 32) as u8) << 4) | 2
        };
        out.push(control);
        rem -= chunk;
    }
}

/// Encodes one scanline of plane bytes (`syms`) into `RDP6_RLE_SEGMENT`s
/// (MS-RDPEGDI 2.2.2.5.1.2, 3.1.9.2.1).
fn encode_scanline(syms: &[u8], out: &mut Vec<u8>) {
    let mut raw_buf = [0u8; 15];
    let mut raw_len = 0usize;
    let mut i = 0usize;

    while i < syms.len() {
        let start = i;
        let val = syms[i];
        i += 1;
        while i < syms.len() && syms[i] == val {
            i += 1;
        }
        let count = i - start;

        // At scanline start, the decoder's initial run value is 0, so a zero run
        // of >= 3 needs no preceding raw 0x00 byte.
        if start == 0 && val == 0 && count >= 3 {
            emit_zero_run(out, count);
            continue;
        }

        if count < 4 {
            for _ in 0..count {
                if raw_len == 15 {
                    emit_raw_run(out, &raw_buf[..15], 0);
                    raw_len = 0;
                }
                raw_buf[raw_len] = val;
                raw_len += 1;
            }
            continue;
        }

        if val == 0 {
            // start > 0: emit one explicit raw 0x00 so both carry-over and
            // reset-to-zero decoders set the active run value to 0x00.
            if raw_len == 15 {
                emit_raw_run(out, &raw_buf[..15], 0);
                raw_len = 0;
            }
            raw_buf[raw_len] = 0;
            raw_len += 1;
            let rem = count - 1;
            let first_run = if rem <= 15 {
                rem
            } else if rem <= 17 {
                // Leave at least 3 zeroes for the following zero-run segment.
                rem - 3
            } else {
                15
            };
            emit_raw_run(out, &raw_buf[..raw_len], first_run);
            raw_len = 0;
            let tail = rem - first_run;
            if tail > 0 {
                emit_zero_run(out, tail);
            }
            continue;
        }

        // Non-zero run of length >= 4: always precede every run segment with at
        // least one explicit raw `val` so `cRawBytes > 0` holds unconditionally.
        let mut rem = count;
        while rem >= 4 {
            if raw_len == 15 {
                emit_raw_run(out, &raw_buf[..15], 0);
                raw_len = 0;
            }
            raw_buf[raw_len] = val;
            raw_len += 1;
            let after_one = rem - 1;
            let run = if after_one <= 15 {
                rem = 0;
                after_one
            } else if rem == 18 || rem == 19 {
                // Split 18 -> 14 + 4 and 19 -> 15 + 4 instead of 16 + 2/3 raw.
                let r = rem - 5;
                rem = 4;
                r
            } else {
                rem -= 16;
                15
            };
            emit_raw_run(out, &raw_buf[..raw_len], run);
            raw_len = 0;
        }
        for _ in 0..rem {
            if raw_len == 15 {
                emit_raw_run(out, &raw_buf[..15], 0);
                raw_len = 0;
            }
            raw_buf[raw_len] = val;
            raw_len += 1;
        }
    }

    if raw_len > 0 {
        emit_raw_run(out, &raw_buf[..raw_len], 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::planar;

    fn expected_rgb_top_down(pixels: &[u8], stride: usize, w: usize, h: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(w * h);
        for y in 0..h {
            let row = &pixels[y * stride..y * stride + w * 4];
            for px in row.as_chunks::<4>().0 {
                out.push((px[2] as u32) << 16 | (px[1] as u32) << 8 | px[0] as u32);
            }
        }
        out
    }

    /// Strict MS-RDPEGDI 2.2.2.5.1 / 3.1.9.2.1 reference decoder for tests:
    /// - rejects `control == 0`
    /// - resets `value = 0` on every segment (`cRawBytes == 0` repeats 0)
    /// - checks exact stream consumption (including the 1-byte `Pad` when `RLE == 0`)
    fn strict_ms_rdpegdi_decode(src: &[u8], w: usize, h: usize) -> Vec<u32> {
        let mut pos = 0usize;
        let header = src[pos];
        pos += 1;
        assert_eq!(
            header & !FORMAT_RLE,
            FORMAT_NA,
            "unexpected FormatHeader {header:#x}"
        );
        let rle = (header & FORMAT_RLE) != 0;

        let mut planes = Vec::with_capacity(3);
        if !rle {
            let plane_len = w * h;
            for _ in 0..3 {
                planes.push(src[pos..pos + plane_len].to_vec());
                pos += plane_len;
            }
            assert_eq!(pos + 1, src.len(), "expected 1-byte Pad after raw planes");
        } else {
            for _ in 0..3 {
                let mut plane = vec![0u8; w * h];
                for y in 0..h {
                    let mut x = 0usize;
                    while x < w {
                        let control = src[pos];
                        pos += 1;
                        assert_ne!(control, 0, "controlByte must not be 0x00");
                        let mut run = (control & 0x0F) as usize;
                        let mut raw = (control >> 4) as usize;
                        if run == 1 {
                            run = raw + 16;
                            raw = 0;
                        } else if run == 2 {
                            run = raw + 32;
                            raw = 0;
                        }
                        assert!(x + raw + run <= w, "segment overruns scanline");

                        let mut value: i32 = 0;
                        for _ in 0..raw {
                            let v = src[pos];
                            pos += 1;
                            value = if y == 0 {
                                v as i32
                            } else if v & 1 != 0 {
                                -((v >> 1) as i32) - 1
                            } else {
                                (v >> 1) as i32
                            };
                            plane[y * w + x] = if y == 0 {
                                value as u8
                            } else {
                                (plane[(y - 1) * w + x] as i32 + value) as u8
                            };
                            x += 1;
                        }
                        for _ in 0..run {
                            plane[y * w + x] = if y == 0 {
                                value as u8
                            } else {
                                (plane[(y - 1) * w + x] as i32 + value) as u8
                            };
                            x += 1;
                        }
                    }
                }
                planes.push(plane);
            }
            assert_eq!(pos, src.len(), "unexpected trailing bytes in RLE stream");
        }

        let mut out = vec![0u32; w * h];
        for y in 0..h {
            let sy = h - 1 - y;
            for x in 0..w {
                let i = sy * w + x;
                out[y * w + x] =
                    (planes[0][i] as u32) << 16 | (planes[1][i] as u32) << 8 | planes[2][i] as u32;
            }
        }
        out
    }

    fn assert_roundtrip(pixels: &[u8], stride: usize, w: usize, h: usize) -> Vec<u8> {
        let encoded = encode_bgra(pixels, stride, w, h);
        let expected = expected_rgb_top_down(pixels, stride, w, h);
        let decoded = planar::decode(&encoded, w, h).expect("planar::decode failed");
        assert_eq!(decoded, expected, "planar::decode mismatch for {w}x{h}");
        let strict = strict_ms_rdpegdi_decode(&encoded, w, h);
        assert_eq!(strict, expected, "strict MS-RDPEGDI mismatch for {w}x{h}");
        if let Some(rle_only) = encode_bgra_rle(pixels, stride, w, h) {
            assert_eq!(rle_only, encoded);
            assert_eq!(planar::decode(&rle_only, w, h).unwrap(), expected);
            assert_eq!(strict_ms_rdpegdi_decode(&rle_only, w, h), expected);
        }
        encoded
    }

    #[test]
    fn delta_exhaustive_all_256x256_pairs() {
        for prev in 0u8..=255 {
            for cur in 0u8..=255 {
                let enc = encode_delta(prev, cur);
                let delta = if enc & 1 != 0 {
                    -((enc >> 1) as i32) - 1
                } else {
                    (enc >> 1) as i32
                };
                assert_eq!(
                    (prev as i32 + delta) as u8,
                    cur,
                    "delta round-trip failed for prev={prev}, cur={cur}, enc={enc}"
                );
            }
        }

        // Full encode_bgra -> planar::decode round-trip over every (prev, cur) byte pair.
        let mut px = vec![0u8; 256 * 2 * 4];
        for prev in 0u8..=255 {
            for cur in 0u8..=255 {
                let top = (cur as usize) * 4;
                px[top] = cur;
                px[top + 1] = cur ^ 0x5A;
                px[top + 2] = cur.wrapping_add(prev);
                px[top + 3] = 0xAA;

                let bot = (256 + cur as usize) * 4;
                px[bot] = prev;
                px[bot + 1] = prev ^ 0x5A;
                px[bot + 2] = prev;
                px[bot + 3] = 0x55;
            }
            assert_roundtrip(&px, 256 * 4, 256, 2);
        }
    }

    #[test]
    fn dimensions_1x1_raw_fallback() {
        let px = [0x12, 0x34, 0x56, 0xFE];
        assert!(encode_bgra_rle(&px, 4, 1, 1).is_none());
        assert!(encode_bgra_if_smaller(&px, 4, 1, 1).is_none());
        let encoded = assert_roundtrip(&px, 4, 1, 1);
        assert_eq!(encoded, vec![FORMAT_NA, 0x56, 0x34, 0x12, 0x00]);
    }

    #[test]
    fn small_odd_dimensions_3x5_and_17x19() {
        for (w, h) in [(3usize, 5usize), (17, 19)] {
            let mut px = Vec::with_capacity(w * h * 4);
            for y in 0..h {
                for x in 0..w {
                    px.extend_from_slice(&[
                        ((x * 37 + y * 13) & 0xFF) as u8,
                        ((x ^ (y * 19)) & 0xFF) as u8,
                        ((x * 11 + y * 43) & 0xFF) as u8,
                        ((x + y) & 0xFF) as u8,
                    ]);
                }
            }
            assert_roundtrip(&px, w * 4, w, h);
        }
    }

    #[test]
    fn solid_color_64x64_compresses_over_10x() {
        let (w, h) = (64, 64);
        let mut px = Vec::with_capacity(w * h * 4);
        for i in 0..(w * h) {
            px.extend_from_slice(&[0x34, 0x78, 0xBC, (i & 0xFF) as u8]);
        }
        let encoded = assert_roundtrip(&px, w * 4, w, h);
        assert_eq!(encoded[0], FORMAT_NA | FORMAT_RLE);
        assert!(
            encoded.len() * 10 <= w * h * 4,
            "expected >=10x compression on solid 64x64 tile, got {} bytes vs {}",
            encoded.len(),
            w * h * 4
        );
        assert_eq!(encode_bgra_if_smaller(&px, w * 4, w, h), Some(encoded));
    }

    #[test]
    fn checkerboard_64x64() {
        let (w, h) = (64, 64);
        for cell in [1usize, 8] {
            let mut px = Vec::with_capacity(w * h * 4);
            for y in 0..h {
                for x in 0..w {
                    let white = ((x / cell) + (y / cell)) % 2 == 0;
                    if white {
                        px.extend_from_slice(&[0xF0, 0xE8, 0xE0, 0xFF]);
                    } else {
                        px.extend_from_slice(&[0x10, 0x20, 0x30, 0xFF]);
                    }
                }
            }
            assert_roundtrip(&px, w * 4, w, h);
        }
    }

    #[test]
    fn gradients_64x64() {
        let (w, h) = (64, 64);
        let mut px = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            for x in 0..w {
                px.extend_from_slice(&[(x * 4) as u8, (y * 4) as u8, ((x + y) * 2) as u8, 0xFF]);
            }
        }
        assert_roundtrip(&px, w * 4, w, h);
    }

    #[test]
    fn synthetic_ui_window_64x64_compresses_over_10x() {
        let (w, h) = (64, 64);
        let mut px = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                let bgra = if x == 0 || y == 0 || x == w - 1 || y == h - 1 {
                    [0x4B, 0x3F, 0x3A, 0xFF] // 1px border
                } else if y < 12 {
                    [0x2A, 0x24, 0x20, 0xFF] // title bar
                } else if y == 12 {
                    [0x88, 0x80, 0x78, 0xFF] // divider
                } else if (18..26).contains(&y) && (8..56).contains(&x) && ((x - 8) % 6 < 4) {
                    [0x22, 0x22, 0x22, 0xFF] // synthetic UI text glyph bars
                } else {
                    [0xF3, 0xF3, 0xF3, 0xFF] // window background
                };
                px[off..off + 4].copy_from_slice(&bgra);
            }
        }
        let encoded = assert_roundtrip(&px, w * 4, w, h);
        assert_eq!(encoded[0], FORMAT_NA | FORMAT_RLE);
        assert!(
            encoded.len() * 10 <= w * h * 4,
            "expected >=10x compression on synthetic UI tile, got {} bytes vs {}",
            encoded.len(),
            w * h * 4
        );
        assert_eq!(encode_bgra_if_smaller(&px, w * 4, w, h), Some(encoded));
    }

    #[test]
    fn random_noise_64x64_falls_back_to_raw_planar() {
        let (w, h) = (64, 64);
        let mut px = Vec::with_capacity(w * h * 4);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..(w * h) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            px.extend_from_slice(&bytes[..4]);
        }
        assert!(encode_bgra_rle(&px, w * 4, w, h).is_none());
        let encoded = assert_roundtrip(&px, w * 4, w, h);
        assert_eq!(encoded[0], FORMAT_NA);
        assert_eq!(encoded.len(), 3 * w * h + 2);
        assert_eq!(encode_bgra_if_smaller(&px, w * 4, w, h), Some(encoded));
    }

    #[test]
    fn stride_larger_than_width_and_subtile_slice() {
        let (w, h) = (17usize, 19usize);
        let stride = w * 4 + 23;
        let mut px = vec![0xDEu8; h * stride];
        for y in 0..h {
            for x in 0..w {
                let off = y * stride + x * 4;
                px[off] = (x * 9) as u8;
                px[off + 1] = (y * 11) as u8;
                px[off + 2] = (x ^ y) as u8;
                px[off + 3] = 0x7F;
            }
        }
        assert_roundtrip(&px, stride, w, h);

        // Sub-tile slice starting at (64, 64) of size 22x6 inside a 150x70 image,
        // ending at `(h - 1) * full_stride + sub_w * 4` (no trailing row padding).
        let (full_w, full_h) = (150usize, 70usize);
        let full_stride = full_w * 4;
        let mut full = vec![0u8; full_h * full_stride];
        for y in 0..full_h {
            for x in 0..full_w {
                let off = y * full_stride + x * 4;
                full[off] = (x * 7) as u8;
                full[off + 1] = (y * 5) as u8;
                full[off + 2] = (x ^ y) as u8;
                full[off + 3] = 0xFF;
            }
        }
        let (sub_w, sub_h) = (22usize, 6usize);
        let start = 64 * full_stride + 64 * 4;
        let end = start + (sub_h - 1) * full_stride + sub_w * 4;
        assert_roundtrip(&full[start..end], full_stride, sub_w, sub_h);
    }

    #[test]
    fn zero_run_edge_lengths() {
        for len in 1usize..=100 {
            // Zero run starting at x == 0 (single row).
            let px = vec![0u8; len * 4];
            assert_roundtrip(&px, len * 4, len, 1);

            // Zero run after a non-zero prefix.
            let total = len + 3;
            let mut px = vec![0u8; total * 4];
            px[0..12].copy_from_slice(&[
                0x55, 0x11, 0x22, 0xFF, 0x66, 0x33, 0x44, 0xFF, 0x77, 0x88, 0x99, 0xFF,
            ]);
            assert_roundtrip(&px, total * 4, total, 1);

            // Two-row image where row 0 == row 1, producing zero deltas of length `len`.
            let mut px2 = vec![0u8; len * 2 * 4];
            for x in 0..len {
                let v = ((x * 29 + 7) & 0xFF) as u8;
                let off0 = x * 4;
                let off1 = (len + x) * 4;
                px2[off0..off0 + 4].copy_from_slice(&[
                    v,
                    v.wrapping_add(1),
                    v.wrapping_add(2),
                    0xFF,
                ]);
                px2[off1..off1 + 4].copy_from_slice(&[
                    v,
                    v.wrapping_add(1),
                    v.wrapping_add(2),
                    0xFF,
                ]);
            }
            assert_roundtrip(&px2, len * 4, len, 2);
        }
    }

    #[test]
    fn nonzero_run_edge_lengths() {
        for len in 1usize..=70 {
            // Non-zero run at x == 0.
            let mut px = Vec::with_capacity(len * 4);
            for _ in 0..len {
                px.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
            }
            assert_roundtrip(&px, len * 4, len, 1);

            // Non-zero run following raw prefixes of lengths 1, 14, 15, 16.
            for prefix in [1usize, 14, 15, 16] {
                let total = prefix + len;
                let mut px = Vec::with_capacity(total * 4);
                for i in 0..prefix {
                    let v = ((i * 7 + 1) & 0x7F) as u8; // distinct from 0xAA/0xBB/0xCC
                    px.extend_from_slice(&[v, v.wrapping_add(1), v.wrapping_add(2), 0xFF]);
                }
                for _ in 0..len {
                    px.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
                }
                assert_roundtrip(&px, total * 4, total, 1);
            }

            // Multi-row non-zero delta run (+21 / -21).
            let mut px2 = vec![0u8; len * 2 * 4];
            for x in 0..len {
                let off_top = x * 4;
                let off_bot = (len + x) * 4;
                px2[off_bot..off_bot + 4].copy_from_slice(&[0x40, 0x50, 0x60, 0xFF]);
                px2[off_top..off_top + 4].copy_from_slice(&[0x55, 0x3B, 0x75, 0xFF]);
            }
            assert_roundtrip(&px2, len * 4, len, 2);
        }
    }

    #[test]
    fn empty_dimensions_do_not_panic() {
        for (w, h) in [(0usize, 0usize), (0, 4), (4, 0)] {
            let encoded = encode_bgra(&[], 0, w, h);
            assert_eq!(encoded, vec![FORMAT_NA | FORMAT_RLE]);
            assert_eq!(
                encode_bgra_rle(&[], 0, w, h),
                Some(vec![FORMAT_NA | FORMAT_RLE])
            );
            assert_eq!(encode_bgra_if_smaller(&[], 0, w, h), None);
            assert_eq!(planar::decode(&encoded, w, h).unwrap(), Vec::<u32>::new());
            assert_eq!(strict_ms_rdpegdi_decode(&encoded, w, h), Vec::<u32>::new());
        }
    }
}
