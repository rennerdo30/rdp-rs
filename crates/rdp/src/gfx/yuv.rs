//! YUV to RGB by rows: the one conversion loop behind every H.264 picture
//! (AVC420 and AVC444 in the graphics pipeline, redirected video, the
//! helper's stream).
//!
//! A row is converted from three slices of one sample per pixel, so the loop
//! has no bounds checks or plane formats inside and the compiler vectorizes
//! it. [`ChromaRows`] brings 4:2:0 chroma to that form.

use super::h264::Yuv420Frame;

/// YUV to RGB coefficients in 8.8 fixed point:
///
/// R = (y (Y - black) + rv (V - 128) + round) >> 8
/// G = (y (Y - black) - gu (U - 128) - gv (V - 128) + round) >> 8
/// B = (y (Y - black) + bu (U - 128) + round) >> 8
///
/// each clamped to 0..=255.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Matrix {
    /// The luma value of black: 0 for full range, 16 for limited range.
    pub black: i16,
    pub y: i16,
    pub rv: i16,
    pub gu: i16,
    pub gv: i16,
    pub bu: i16,
    pub round: i16,
}

/// The graphics pipeline's conversion (MS-RDPEGFX 3.3.8.3.1): BT.709, full
/// range, rounded down.
pub const GRAPHICS: Matrix = Matrix {
    black: 0,
    y: 256,
    rv: 403,
    gu: 48,
    gv: 120,
    bu: 475,
    round: 0,
};

/// Whether the loops compiled for AVX2 can run (looked up once, then
/// cached by the standard library).
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn avx2() -> bool {
    std::arch::is_x86_feature_detected!("avx2")
}

impl Matrix {
    /// One pixel as 0x00RRGGBB.
    #[inline(always)]
    pub fn pixel(&self, y: u8, u: u8, v: u8) -> u32 {
        let c = i32::from(self.y) * i32::from(i16::from(y) - self.black) + i32::from(self.round);
        let d = i16::from(u) - 128;
        let e = i16::from(v) - 128;
        let mul = |k: i16, x: i16| i32::from(k) * i32::from(x);
        let clamp = |v: i32| (v >> 8).clamp(0, 255) as u32;
        let r = clamp(c + mul(self.rv, e));
        let g = clamp(c - mul(self.gu, d) - mul(self.gv, e));
        let b = clamp(c + mul(self.bu, d));
        r << 16 | g << 8 | b
    }

    /// One row: `out[i]` from `y[i]`, `u[i]` and `v[i]`, for as many pixels
    /// as all four hold.
    pub fn row(&self, y: &[u8], u: &[u8], v: &[u8], out: &mut [u32]) {
        #[cfg(target_arch = "x86_64")]
        if avx2() {
            // SAFETY: the CPU has AVX2, all this function needs.
            return unsafe { self.row_avx2(y, u, v, out) };
        }
        self.row_any(y, u, v, out);
    }

    /// [`Matrix::row_any`] compiled for AVX2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn row_avx2(&self, y: &[u8], u: &[u8], v: &[u8], out: &mut [u32]) {
        self.row_any(y, u, v, out);
    }

    #[inline(always)]
    fn row_any(&self, y: &[u8], u: &[u8], v: &[u8], out: &mut [u32]) {
        let m = *self;
        for (((o, &y), &u), &v) in out.iter_mut().zip(y).zip(u).zip(v) {
            *o = m.pixel(y, u, v);
        }
    }
}

impl Yuv420Frame {
    /// `n` (U, V) pairs of chroma row `cy` from column `cx`: borrowed from an
    /// NV12 picture, put together in `spare` from an I420 one. The caller
    /// keeps the range inside the picture.
    pub(crate) fn uv_pairs<'a>(
        &'a self,
        cy: usize,
        cx: usize,
        n: usize,
        spare: &'a mut Vec<[u8; 2]>,
    ) -> &'a [[u8; 2]] {
        let at = cy * self.uv_stride;
        if !self.uv.is_empty() {
            return self.uv[at + 2 * cx..at + 2 * (cx + n)].as_chunks::<2>().0;
        }
        let u = &self.u[at + cx..at + cx + n];
        let v = &self.v[at + cx..at + cx + n];
        spare.clear();
        spare.extend(u.iter().zip(v).map(|(&u, &v)| [u, v]));
        spare
    }

    /// The luma samples of row `y` from column `x`, `n` of them.
    pub(crate) fn luma(&self, y: usize, x: usize, n: usize) -> &[u8] {
        let at = y * self.y_stride + x;
        &self.y[at..at + n]
    }
}

/// The 4:2:0 chroma of one picture as one sample per pixel, row by row (each
/// sample twice), in buffers that are kept from row to row.
#[derive(Default)]
pub struct ChromaRows {
    u: Vec<u8>,
    v: Vec<u8>,
    spare: Vec<[u8; 2]>,
    /// The chroma row and columns the buffers hold now: a luma row pair
    /// shares them.
    held: Option<(usize, usize, usize)>,
}

impl ChromaRows {
    /// U and V for the pixels `x0..x1` of picture row `y`.
    pub fn row(&mut self, f: &Yuv420Frame, y: usize, x0: usize, x1: usize) -> (&[u8], &[u8]) {
        let (cx, end) = (x0 / 2, x1.div_ceil(2));
        let want = (y / 2, cx, end);
        if self.held != Some(want) {
            let pairs = f.uv_pairs(y / 2, cx, end - cx, &mut self.spare);
            double(pairs, &mut self.u, &mut self.v);
            self.held = Some(want);
        }
        let from = x0 - 2 * cx;
        (&self.u[from..from + x1 - x0], &self.v[from..from + x1 - x0])
    }
}

/// Every chroma sample twice: `u` and `v` get two pixels per pair.
pub(crate) fn double(pairs: &[[u8; 2]], u: &mut Vec<u8>, v: &mut Vec<u8>) {
    u.resize(2 * pairs.len(), 0);
    v.resize(2 * pairs.len(), 0);
    let twice = u.as_chunks_mut::<2>().0.iter_mut();
    for ((du, dv), &[su, sv]) in twice.zip(v.as_chunks_mut::<2>().0).zip(pairs) {
        *du = [su; 2];
        *dv = [sv; 2];
    }
}

/// Converts the pixels `x0..x1` of picture row `y` into `out`.
pub fn convert_row(
    m: &Matrix,
    f: &Yuv420Frame,
    chroma: &mut ChromaRows,
    y: usize,
    x0: usize,
    x1: usize,
    out: &mut [u32],
) {
    let (u, v) = chroma.row(f, y, x0, x1);
    m.row(f.luma(y, x0, x1 - x0), u, v, out);
}
