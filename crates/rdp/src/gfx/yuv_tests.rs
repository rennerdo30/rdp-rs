//! The row conversions give what the per-sample definitions give, for every
//! plane format, layout, odd size and column range.

use super::avc444::{CombinedRows, Layout, yuv444};
use super::h264::Yuv420Frame;
use super::yuv::{ChromaRows, GRAPHICS, Matrix, convert_row};

/// xorshift32: the pictures are noise, but the same noise in every run.
struct Noise(u32);

impl Noise {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn plane(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 11) as u8).collect()
    }
}

/// A noise picture with padded rows, NV12 or I420.
fn picture(n: &mut Noise, width: usize, height: usize, nv12: bool) -> Yuv420Frame {
    let (cw, ch) = (width.div_ceil(2), height.div_ceil(2));
    let y_stride = width + 5;
    let mut f = Yuv420Frame {
        width,
        height,
        y: n.plane(y_stride * height),
        y_stride,
        ..Default::default()
    };
    if nv12 {
        f.uv_stride = 2 * cw + 6;
        f.uv = n.plane(f.uv_stride * ch);
    } else {
        f.uv_stride = cw + 3;
        f.u = n.plane(f.uv_stride * ch);
        f.v = n.plane(f.uv_stride * ch);
    }
    f.validate().unwrap();
    f
}

/// Sizes around the layouts' groups of four columns and sixteen rows.
const SIZES: [(usize, usize); 9] = [
    (16, 16),
    (64, 48),
    (30, 34),
    (17, 9),
    (18, 23),
    (19, 24),
    (3, 5),
    (2, 1),
    (1, 1),
];

/// Every start column of the first group and every end of the last one.
fn ranges(width: usize) -> impl Iterator<Item = (usize, usize)> {
    (0..5.min(width)).flat_map(move |a| {
        (width.saturating_sub(5)..=width)
            .filter(move |&b| b > a)
            .map(move |b| (a, b))
    })
}

#[test]
fn rows_equal_the_pixel_formula() {
    let mut n = Noise(0x2545_F491);
    for (w, h) in SIZES {
        for nv12 in [true, false] {
            let f = picture(&mut n, w, h, nv12);
            let mut chroma = ChromaRows::default();
            for y in 0..h {
                for (a, b) in ranges(w) {
                    let mut out = vec![u32::MAX; b - a];
                    convert_row(&GRAPHICS, &f, &mut chroma, y, a, b, &mut out);
                    let want: Vec<u32> = (a..b).map(|x| f.rgb(x, y)).collect();
                    assert_eq!(out, want, "{w}x{h} nv12 {nv12} row {y} columns {a}..{b}");
                }
            }
        }
    }
}

#[test]
fn combined_rows_equal_the_sample_definition() {
    let mut n = Noise(0x9E37_79B9);
    let mut rows = CombinedRows::default();
    for (w, h) in SIZES {
        for nv12 in [true, false] {
            let main = picture(&mut n, w, h, nv12);
            let aux = picture(&mut n, w, h, nv12);
            for layout in [Layout::V1, Layout::V2] {
                for y in 0..h {
                    for (a, b) in ranges(w) {
                        let (u, v) = rows.row(&main, &aux, layout, y, a, b);
                        for x in a..b {
                            let (_, wu, wv) = yuv444(&main, &aux, layout, x, y);
                            assert_eq!(
                                (u[x - a], v[x - a]),
                                (wu, wv),
                                "{w}x{h} nv12 {nv12} {layout:?} ({x}, {y}) of {a}..{b}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn limited_range_matrix_maps_black_and_white() {
    // BT.601 limited range: Y 16 is black, 235 white, V 240 adds red.
    let m = Matrix {
        black: 16,
        y: 298,
        rv: 409,
        gu: 100,
        gv: 208,
        bu: 516,
        round: 128,
    };
    let mut out = [0; 4];
    m.row(
        &[16, 235, 0, 81],
        &[128, 128, 128, 90],
        &[128, 128, 128, 240],
        &mut out,
    );
    // 81/90/240: 1.164 * 65 + 1.596 * 112 = 254.4; 75.7 + 14.9 - 91.0 = -0.4;
    // 75.7 - 76.6 < 0.
    assert_eq!(out, [0x0000_0000, 0x00FF_FFFF, 0x0000_0000, 0x00FF_0000]);
}
