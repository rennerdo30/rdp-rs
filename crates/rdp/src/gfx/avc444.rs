//! AVC444 and AVC444v2 view combination (MS-RDPEGFX 3.3.8.3.2, 3.3.8.3.3).
//!
//! A YUV444 frame travels as two YUV420p pictures of the same size: the
//! main view (Y444 plus 2x2-filtered U and V, areas B1 - B3) and the
//! auxiliary view, which carries the chroma samples the main view lacks.
//! AVC444 and AVC444v2 differ only in how the auxiliary view is laid out.
//! Positions here are picture coordinates (origin at the destination
//! rectangle's top-left corner).

use super::h264::Yuv420Frame;
use super::yuv::double;

/// Layout of the auxiliary (Chroma420) view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// AVC444 (3.3.8.3.2): odd chroma rows interleaved per 16x16
    /// macroblock in the luma plane (U in lines 0 - 7, V in lines 8 - 15),
    /// even rows of odd columns in the chroma planes.
    V1,
    /// AVC444v2 (3.3.8.3.3): odd chroma columns side by side in the luma
    /// plane (U left half, V right half), even columns of odd rows in the
    /// chroma planes (columns 4x in U, 4x + 2 in V; each U left, V right).
    V2,
}

/// The reverse filter is kept only when it changes the main view's value
/// by more than this (3.3.8.3.2, 3.3.8.3.3).
const CUTOFF: i16 = 30;

fn sample(plane: &[u8], stride: usize, w: usize, h: usize, x: usize, y: usize) -> Option<u8> {
    if x < w && y < h {
        plane.get(y * stride + x).copied()
    } else {
        None
    }
}

fn luma(f: &Yuv420Frame, x: usize, y: usize) -> Option<u8> {
    sample(&f.y, f.y_stride, f.width, f.height, x, y)
}

fn chroma(f: &Yuv420Frame, v: bool, x: usize, y: usize) -> Option<u8> {
    f.chroma_get(v, x, y)
}

/// U444 (`v` false) or V444 at (x, y) with x or y odd: the sample the
/// auxiliary view carries for it. `None` outside the picture.
fn aux_sample(aux: &Yuv420Frame, layout: Layout, v: bool, x: usize, y: usize) -> Option<u8> {
    if x >= aux.width || y >= aux.height {
        return None;
    }
    match layout {
        Layout::V1 => {
            if y % 2 == 1 {
                // B4/B5: Y420(x, y) = U444(x, 2y + 1), Y420(x, 8 + y) =
                // V444(x, 2y + 1), y in 0..8 within each macroblock row.
                luma(aux, x, v1_row(y / 2, v))
            } else {
                // B6/B7: U420(x, y) = U444(2x + 1, 2y), V420 likewise V444.
                chroma(aux, v, x / 2, y / 2)
            }
        }
        Layout::V2 => {
            if x % 2 == 1 {
                // B4/B5: Y420(x, y) = U444(2x + 1, y),
                // Y420(W/2 + x, y) = V444(2x + 1, y).
                let col = x / 2 + if v { aux.width / 2 } else { 0 };
                luma(aux, col, y)
            } else {
                // B6 - B9: U420(x, y) = U444(4x, 2y + 1),
                // U420(W/4 + x, y) = V444(4x, 2y + 1), and V420 the same
                // for column 4x + 2.
                let col = x / 4 + if v { aux.width / 4 } else { 0 };
                chroma(aux, !x.is_multiple_of(4), col, y / 2)
            }
        }
    }
}

/// One chroma component at (x, y). `filtered` is the main view's sample
/// for the 2x2 block; at even/even positions it is Ũ444(2x, 2y), the mean
/// of the block, and the reverse filter recovers the sample itself:
/// U444(2x, 2y) = 4 Ũ444(2x, 2y) - U444(2x + 1, 2y) - U444(2x, 2y + 1) -
/// U444(2x + 1, 2y + 1), kept only past the cutoff.
fn component(filtered: u8, aux: &Yuv420Frame, layout: Layout, v: bool, x: usize, y: usize) -> u8 {
    if x % 2 == 1 || y % 2 == 1 {
        return aux_sample(aux, layout, v, x, y).unwrap_or(filtered);
    }
    let at = |dx, dy| aux_sample(aux, layout, v, x + dx, y + dy);
    let (Some(a), Some(b), Some(c)) = (at(1, 0), at(0, 1), at(1, 1)) else {
        // A block cut by the picture edge: no filter to reverse.
        return filtered;
    };
    unfilter(filtered, a, b, c)
}

/// The sample a block's mean was made from, given the other three; the mean
/// itself when they differ by no more than [`CUTOFF`].
#[inline(always)]
fn unfilter(mean: u8, a: u8, b: u8, c: u8) -> u8 {
    let f = i16::from(mean);
    let reversed = 4 * f - i16::from(a) - i16::from(b) - i16::from(c);
    if (reversed - f).abs() > CUTOFF {
        reversed.clamp(0, 255) as u8
    } else {
        mean
    }
}

/// The YUV444 sample (Y, U, V) at picture position (x, y), combined from
/// the main and auxiliary views; the caller keeps (x, y) inside `main`.
/// This is the definition, sample by sample; pictures go through
/// [`CombinedRows`], which is tested against it.
pub fn yuv444(
    main: &Yuv420Frame,
    aux: &Yuv420Frame,
    layout: Layout,
    x: usize,
    y: usize,
) -> (u8, u8, u8) {
    let (cx, cy) = (x / 2, y / 2);
    (
        main.y[y * main.y_stride + x],
        component(main.chroma(false, cx, cy), aux, layout, false, x, y),
        component(main.chroma(true, cx, cy), aux, layout, true, x, y),
    )
}

/// Combined U444 and V444 rows, in buffers that are kept from row to row.
#[derive(Default)]
pub struct CombinedRows {
    u: Vec<u8>,
    v: Vec<u8>,
    main_pairs: Vec<[u8; 2]>,
    aux_pairs: Vec<[u8; 2]>,
    /// The three known samples of each 2x2 block of an even row: right of,
    /// below and diagonal to the filtered one.
    right: Vec<u8>,
    below: Vec<u8>,
    diagonal: Vec<u8>,
}

/// Where a V2 auxiliary row keeps one component: the start of its half in
/// the luma plane and of its quarter in the chroma planes.
fn v2_offsets(width: usize, v: bool) -> (usize, usize) {
    if v { (width / 2, width / 4) } else { (0, 0) }
}

/// The auxiliary luma row that holds U444 or V444 of odd picture row
/// 2 * `k` + 1 in the V1 layout (areas B4, B5).
fn v1_row(k: usize, v: bool) -> usize {
    16 * (k / 8) + k % 8 + if v { 8 } else { 0 }
}

impl CombinedRows {
    /// U444 and V444 for the pixels `x0..x1` of picture row `y`: what
    /// [`yuv444`] gives for each of them. The caller keeps the range inside
    /// both views, which have the same size.
    pub fn row(
        &mut self,
        main: &Yuv420Frame,
        aux: &Yuv420Frame,
        layout: Layout,
        y: usize,
        x0: usize,
        x1: usize,
    ) -> (&[u8], &[u8]) {
        // Whole groups of four columns: V2 keeps the even ones by fours.
        let from = x0 & !3;
        let to = x1.next_multiple_of(4).min(main.width);
        self.fill(main, aux, layout, y, from, to);
        let range = x0 - from..x1 - from;
        (&self.u[range.clone()], &self.v[range])
    }

    fn fill(
        &mut self,
        main: &Yuv420Frame,
        aux: &Yuv420Frame,
        layout: Layout,
        y: usize,
        from: usize,
        to: usize,
    ) {
        #[cfg(target_arch = "x86_64")]
        if super::yuv::avx2() {
            // SAFETY: the CPU has AVX2, all this function needs.
            return unsafe { self.fill_avx2(main, aux, layout, y, from, to) };
        }
        self.fill_any(main, aux, layout, y, from, to);
    }

    /// [`CombinedRows::fill_any`] compiled for AVX2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn fill_avx2(
        &mut self,
        main: &Yuv420Frame,
        aux: &Yuv420Frame,
        layout: Layout,
        y: usize,
        from: usize,
        to: usize,
    ) {
        self.fill_any(main, aux, layout, y, from, to);
    }

    /// Fills `u` and `v` for the columns `from..to`, `from` a multiple of 4.
    #[inline(always)]
    fn fill_any(
        &mut self,
        main: &Yuv420Frame,
        aux: &Yuv420Frame,
        layout: Layout,
        y: usize,
        from: usize,
        to: usize,
    ) {
        let filtered = main.uv_pairs(
            y / 2,
            from / 2,
            (to - from).div_ceil(2),
            &mut self.main_pairs,
        );
        // Every pixel starts as the main view's sample of its block; what
        // the auxiliary view does not carry stays that way.
        double(filtered, &mut self.u, &mut self.v);
        for v in [false, true] {
            if y % 2 == 1 {
                self.odd_row(aux, layout, v, y, from, to);
            } else {
                self.even_row(aux, layout, v, y, from, to);
            }
        }
    }

    /// An odd row: the auxiliary view has every sample of it.
    #[inline(always)]
    fn odd_row(
        &mut self,
        aux: &Yuv420Frame,
        layout: Layout,
        v: bool,
        y: usize,
        from: usize,
        to: usize,
    ) {
        let out = if v { &mut self.v } else { &mut self.u };
        let n = to - from;
        match layout {
            Layout::V1 => {
                let row = v1_row(y / 2, v);
                if row < aux.height {
                    out[..n].copy_from_slice(aux.luma(row, from, n));
                }
            }
            Layout::V2 => {
                let (half, quarter) = v2_offsets(aux.width, v);
                let odd = aux.luma(y, half + from / 2, n / 2);
                let even = aux
                    .uv_pairs(
                        y / 2,
                        quarter + from / 4,
                        n.div_ceil(4),
                        &mut self.aux_pairs,
                    )
                    .as_flattened();
                let pairs = out.as_chunks_mut::<2>().0;
                for (o, &e) in pairs.iter_mut().zip(even) {
                    o[0] = e;
                }
                for (o, &s) in pairs.iter_mut().zip(odd) {
                    o[1] = s;
                }
            }
        }
    }

    /// An even row: odd columns come from the auxiliary view, even ones from
    /// reversing the main view's 2x2 filter with the block's other three.
    #[inline(always)]
    fn even_row(
        &mut self,
        aux: &Yuv420Frame,
        layout: Layout,
        v: bool,
        y: usize,
        from: usize,
        to: usize,
    ) {
        // Blocks with both columns inside the picture.
        let blocks = (to - from) / 2;
        let c = usize::from(v);
        let (right, below, diagonal) = (&mut self.right, &mut self.below, &mut self.diagonal);
        right.clear();
        below.clear();
        diagonal.clear();
        let next = y + 1 < aux.height;
        match layout {
            Layout::V1 => {
                let pairs = aux.uv_pairs(y / 2, from / 2, blocks, &mut self.aux_pairs);
                right.extend(pairs.iter().map(|p| p[c]));
                let row = v1_row(y / 2, v);
                if next && row < aux.height {
                    let pairs = aux.luma(row, from, 2 * blocks).as_chunks::<2>().0;
                    below.extend(pairs.iter().map(|p| p[0]));
                    diagonal.extend(pairs.iter().map(|p| p[1]));
                }
            }
            Layout::V2 => {
                let (half, quarter) = v2_offsets(aux.width, v);
                let at = half + from / 2;
                right.extend_from_slice(aux.luma(y, at, blocks));
                if next {
                    let pairs = aux.uv_pairs(
                        y / 2,
                        quarter + from / 4,
                        blocks.div_ceil(2),
                        &mut self.aux_pairs,
                    );
                    below.extend_from_slice(&pairs.as_flattened()[..blocks]);
                    diagonal.extend_from_slice(aux.luma(y + 1, at, blocks));
                }
            }
        }
        let out = if v { &mut self.v } else { &mut self.u };
        let pairs = out.as_chunks_mut::<2>().0;
        for (o, &a) in pairs.iter_mut().zip(right.iter()) {
            o[1] = a;
        }
        // Empty without a next row: the filtered value stays.
        for ((o, &b), &d) in pairs.iter_mut().zip(below.iter()).zip(diagonal.iter()) {
            o[0] = unfilter(o[0], o[1], b, d);
        }
    }
}
