//! The capturer's picture: the pixels ScreenCaptureKit's callback copies in
//! and the damage that accumulates until the host fetches the next frame.
//! Pure memory logic (no system calls), compiled and tested on every
//! platform.
//!
//! Two copies of the picture exist: the shared one, which the capture queue
//! updates frame by frame, and the capturer's own, which [`Frame`](super::super::Frame)
//! borrows. [`Picture::take_into`] moves only the damaged rows from one to
//! the other, so a mostly still desktop costs almost nothing per frame.

use super::super::Rect;

/// More separate rectangles than this collapse into their bounding box:
/// a consumer that fetches rarely must not make the list grow without
/// bound.
const MAX_RECTS: usize = 64;

/// BGRA pixels, rows top-down, and the area that changed since the last
/// [`take_into`](Picture::take_into).
pub struct Picture {
    size: (u16, u16),
    /// Bytes per row: always `width * 4`.
    stride: usize,
    pixels: Vec<u8>,
    damage: Vec<Rect>,
    /// False until the first frame arrived. The first frame is the whole
    /// picture, whatever the system called its changed areas.
    started: bool,
}

/// The whole picture as one rectangle.
fn full(size: (u16, u16)) -> Rect {
    Rect::new(0, 0, size.0, size.1)
}

/// The smallest rectangle that holds both.
fn union(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.min(b.x);
    let y0 = a.y.min(b.y);
    let x1 = (u32::from(a.x) + u32::from(a.w)).max(u32::from(b.x) + u32::from(b.w));
    let y1 = (u32::from(a.y) + u32::from(a.h)).max(u32::from(b.y) + u32::from(b.h));
    Rect::new(
        x0,
        y0,
        (x1 - u32::from(x0)).min(u32::from(u16::MAX)) as u16,
        (y1 - u32::from(y0)).min(u32::from(u16::MAX)) as u16,
    )
}

/// Copies the rows of `rects` between two BGRA pictures (`src_stride` and
/// `dst_stride` bytes per row). A rectangle or row the buffers do not hold
/// is skipped, never a panic.
fn copy_rects(src: &[u8], src_stride: usize, dst: &mut [u8], dst_stride: usize, rects: &[Rect]) {
    for r in rects {
        let start = usize::from(r.x) * 4;
        let len = usize::from(r.w) * 4;
        for y in usize::from(r.y)..usize::from(r.y) + usize::from(r.h) {
            let from = y * src_stride + start;
            let to = y * dst_stride + start;
            if let (Some(s), Some(d)) = (src.get(from..from + len), dst.get_mut(to..to + len)) {
                d.copy_from_slice(s);
            }
        }
    }
}

impl Picture {
    /// A black picture of `size`, with nothing received yet.
    pub fn new(size: (u16, u16)) -> Picture {
        let stride = usize::from(size.0) * 4;
        Picture {
            size,
            stride,
            pixels: vec![0; stride * usize::from(size.1)],
            damage: Vec::new(),
            started: false,
        }
    }

    pub fn size(&self) -> (u16, u16) {
        self.size
    }

    pub fn stride(&self) -> usize {
        self.stride
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// True when [`take_into`](Self::take_into) has something to move.
    pub fn has_damage(&self) -> bool {
        !self.damage.is_empty()
    }

    /// The area that changed, as it is now (the tests read it).
    #[cfg(test)]
    fn damage(&self) -> &[Rect] {
        &self.damage
    }

    /// Adds `rects` to the damage; many rectangles become their bounding
    /// box.
    fn add_damage(&mut self, rects: impl IntoIterator<Item = Rect>) {
        self.damage.extend(rects);
        if self.damage.len() > MAX_RECTS {
            let all = self.damage.iter().copied().reduce(union);
            self.damage.clear();
            self.damage.extend(all);
        }
    }

    /// Takes in a frame of `src_size` pixels (`src_stride` bytes per row)
    /// whose changed areas are `rects` (in the frame's pixels), or None
    /// when the system gave no list of them.
    ///
    /// The first frame, a frame of another size than the picture (the
    /// display changed mode under the stream) and a frame without a list
    /// of areas are all taken as wholly changed: the overlap is copied and
    /// the damage is the whole picture. Otherwise only the rows of the
    /// areas are copied. A list with no area in it (or none inside the
    /// picture) says nothing changed: the picture and its damage stay as
    /// they are.
    pub fn update(
        &mut self,
        src: &[u8],
        src_size: (usize, usize),
        src_stride: usize,
        rects: Option<&[Rect]>,
    ) {
        let (w, h) = (usize::from(self.size.0), usize::from(self.size.1));
        let same_size = src_size == (w, h) && src_stride >= w * 4;
        match rects {
            Some(rects) if same_size && self.started => {
                let rects: Vec<Rect> = rects
                    .iter()
                    .filter_map(|r| r.clip(self.size.0, self.size.1))
                    .collect();
                copy_rects(src, src_stride, &mut self.pixels, self.stride, &rects);
                self.add_damage(rects);
            }
            _ => {
                // The overlap of the two sizes.
                let overlap = Rect::new(
                    0,
                    0,
                    w.min(src_size.0).min(usize::from(u16::MAX)) as u16,
                    h.min(src_size.1).min(usize::from(u16::MAX)) as u16,
                );
                copy_rects(src, src_stride, &mut self.pixels, self.stride, &[overlap]);
                self.started = true;
                self.damage.clear();
                self.damage.push(full(self.size));
            }
        }
    }

    /// Copies the damaged rows into `dst` (a picture of the same size,
    /// `dst.len() == pixels().len()`) and returns the damage, clearing it.
    pub fn take_into(&mut self, dst: &mut [u8]) -> Vec<Rect> {
        let damage = std::mem::take(&mut self.damage);
        copy_rects(&self.pixels, self.stride, dst, self.stride, &damage);
        damage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame of `w` x `h` pixels, stride `stride`, every pixel's blue
    /// byte `fill` (the padding is 0xEE).
    fn frame(w: usize, h: usize, stride: usize, fill: u8) -> Vec<u8> {
        let mut v = vec![0xEE; stride * h];
        for y in 0..h {
            for x in 0..w {
                v[y * stride + x * 4..y * stride + x * 4 + 4].copy_from_slice(&[fill, 0, 0, 255]);
            }
        }
        v
    }

    fn blue(p: &Picture, x: usize, y: usize) -> u8 {
        p.pixels()[y * p.stride() + x * 4]
    }

    #[test]
    fn the_first_frame_is_everything_whatever_the_system_said() {
        let mut p = Picture::new((4, 3));
        // The system reported one small area; the first frame is still full.
        p.update(
            &frame(4, 3, 16, 7),
            (4, 3),
            16,
            Some(&[Rect::new(1, 1, 1, 1)]),
        );
        assert_eq!(p.damage(), [Rect::new(0, 0, 4, 3)]);
        assert_eq!(blue(&p, 0, 0), 7);
        assert_eq!(blue(&p, 3, 2), 7);
    }

    #[test]
    fn later_frames_copy_and_report_only_their_areas() {
        let mut p = Picture::new((4, 3));
        p.update(&frame(4, 3, 16, 1), (4, 3), 16, None);
        let mut own = vec![0; p.pixels().len()];
        assert_eq!(p.take_into(&mut own), [Rect::new(0, 0, 4, 3)]);
        assert!(!p.has_damage());

        // The new frame differs everywhere, but only (2, 1) 2 x 1 changed
        // as far as the system says: the rest keeps the old pixels.
        p.update(
            &frame(4, 3, 16, 9),
            (4, 3),
            16,
            Some(&[Rect::new(2, 1, 2, 1)]),
        );
        assert_eq!(blue(&p, 2, 1), 9);
        assert_eq!(blue(&p, 3, 1), 9);
        assert_eq!(blue(&p, 1, 1), 1, "outside the area stays");
        assert_eq!(blue(&p, 2, 0), 1, "other rows stay");
        let damage = p.take_into(&mut own);
        assert_eq!(damage, [Rect::new(2, 1, 2, 1)]);
        assert_eq!(own[16 + 2 * 4], 9, "the copy has the new pixels");
        assert_eq!(own[16 + 4], 1);
        assert!(p.take_into(&mut own).is_empty(), "taking clears the damage");
    }

    #[test]
    fn a_list_without_any_area_inside_the_picture_is_no_change() {
        let mut p = Picture::new((8, 8));
        p.update(&frame(8, 8, 32, 0), (8, 8), 32, None);
        p.take_into(&mut vec![0; 8 * 8 * 4]);
        // An empty list, and one whose only area lies outside.
        p.update(&frame(8, 8, 32, 1), (8, 8), 32, Some(&[]));
        p.update(
            &frame(8, 8, 32, 1),
            (8, 8),
            32,
            Some(&[Rect::new(9, 0, 1, 1)]),
        );
        assert!(!p.has_damage(), "nothing changed, nothing to send");
        assert_eq!(blue(&p, 0, 0), 0, "and nothing was copied");

        // Damage that is waiting stays when an empty list follows.
        p.update(
            &frame(8, 8, 32, 2),
            (8, 8),
            32,
            Some(&[Rect::new(1, 1, 2, 2)]),
        );
        p.update(&frame(8, 8, 32, 3), (8, 8), 32, Some(&[]));
        assert_eq!(p.damage(), [Rect::new(1, 1, 2, 2)]);
        assert_eq!(blue(&p, 1, 1), 2);
    }

    #[test]
    fn a_frame_without_a_list_of_areas_is_wholly_changed() {
        let mut p = Picture::new((4, 3));
        p.update(&frame(4, 3, 16, 1), (4, 3), 16, None);
        p.take_into(&mut [0; 4 * 3 * 4]);
        p.update(&frame(4, 3, 16, 5), (4, 3), 16, None);
        assert_eq!(p.damage(), [Rect::new(0, 0, 4, 3)]);
        assert_eq!(blue(&p, 3, 2), 5);
    }

    #[test]
    fn damage_accumulates_until_taken_and_is_clipped() {
        let mut p = Picture::new((8, 8));
        p.update(&frame(8, 8, 32, 0), (8, 8), 32, None);
        p.take_into(&mut vec![0; 8 * 8 * 4]);
        p.update(
            &frame(8, 8, 32, 1),
            (8, 8),
            32,
            Some(&[Rect::new(0, 0, 2, 2)]),
        );
        // Hangs over the right edge; wholly outside is dropped.
        p.update(
            &frame(8, 8, 32, 2),
            (8, 8),
            32,
            Some(&[Rect::new(6, 6, 9, 9), Rect::new(9, 0, 1, 1)]),
        );
        assert_eq!(p.damage(), [Rect::new(0, 0, 2, 2), Rect::new(6, 6, 2, 2)]);
    }

    #[test]
    fn many_rectangles_collapse_into_their_bounding_box() {
        let mut p = Picture::new((200, 4));
        p.update(&frame(200, 4, 800, 0), (200, 4), 800, None);
        p.take_into(&mut vec![0; 800 * 4]);
        let rects: Vec<Rect> = (0..100u16).map(|i| Rect::new(i * 2, 1, 1, 2)).collect();
        p.update(&frame(200, 4, 800, 1), (200, 4), 800, Some(&rects));
        assert_eq!(p.damage(), [Rect::new(0, 1, 199, 2)]);
    }

    #[test]
    fn a_source_with_row_padding_is_read_by_its_stride() {
        let mut p = Picture::new((2, 2));
        // Source stride 12: 4 bytes of padding per row.
        p.update(&frame(2, 2, 12, 5), (2, 2), 12, None);
        assert_eq!(p.stride(), 8);
        assert_eq!(blue(&p, 1, 0), 5);
        assert_eq!(blue(&p, 0, 1), 5);
        assert!(
            p.pixels().iter().all(|&b| b != 0xEE),
            "padding must not leak into the picture"
        );
    }

    #[test]
    fn a_frame_of_another_size_is_copied_by_its_overlap_with_full_damage() {
        let mut p = Picture::new((4, 4));
        p.update(&frame(4, 4, 16, 1), (4, 4), 16, None);
        p.take_into(&mut [0; 64]);
        // The display became smaller (2 x 3): the overlap is copied, the
        // rest keeps its old pixels, and everything is damaged.
        p.update(
            &frame(2, 3, 8, 6),
            (2, 3),
            8,
            Some(&[Rect::new(0, 0, 1, 1)]),
        );
        assert_eq!(p.damage(), [Rect::new(0, 0, 4, 4)]);
        assert_eq!(blue(&p, 1, 2), 6);
        assert_eq!(blue(&p, 2, 2), 1);
        assert_eq!(blue(&p, 0, 3), 1);
        // A bigger frame: only the top left 4 x 4 is taken.
        p.update(&frame(6, 6, 24, 8), (6, 6), 24, None);
        assert_eq!(blue(&p, 3, 3), 8);
        assert_eq!(p.pixels().len(), 64);
    }

    #[test]
    fn a_short_source_buffer_never_panics() {
        let mut p = Picture::new((4, 4));
        // The buffer holds only 1.5 rows of what it claims.
        p.update(&frame(4, 1, 16, 3), (4, 4), 16, None);
        assert_eq!(p.damage(), [Rect::new(0, 0, 4, 4)]);
        assert_eq!(blue(&p, 0, 0), 3);
        p.update(
            &frame(4, 1, 16, 4),
            (4, 4),
            16,
            Some(&[Rect::new(0, 2, 4, 2)]),
        );
        assert_eq!(blue(&p, 0, 2), 0, "rows past the buffer are skipped");
    }

    #[test]
    fn a_short_source_buffer_with_areas_copies_the_rows_it_has() {
        let mut p = Picture::new((4, 4));
        p.update(&frame(4, 4, 16, 1), (4, 4), 16, None);
        p.take_into(&mut [0; 64]);
        // The buffer holds one row and a half of the four it claims; the
        // area covers rows 0 to 2.
        let mut short = frame(4, 2, 16, 7);
        short.truncate(16 + 8);
        p.update(&short, (4, 4), 16, Some(&[Rect::new(0, 0, 4, 3)]));
        assert_eq!(blue(&p, 0, 0), 7, "the complete row is copied");
        assert_eq!(blue(&p, 3, 0), 7);
        assert_eq!(blue(&p, 0, 1), 1, "the cut row is skipped whole");
        assert_eq!(blue(&p, 0, 2), 1, "rows past the buffer stay");
        assert_eq!(p.damage(), [Rect::new(0, 0, 4, 3)]);
    }

    #[test]
    fn taking_into_a_short_destination_never_panics() {
        let mut p = Picture::new((2, 2));
        p.update(&frame(2, 2, 8, 1), (2, 2), 8, None);
        let mut short = vec![0u8; 4];
        assert_eq!(p.take_into(&mut short), [Rect::new(0, 0, 2, 2)]);
        assert_eq!(short, [0; 4], "a row that does not fit is skipped whole");
    }
}
