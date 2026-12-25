//! Client-side desktop scaling (Smart Sizing) and 1:1 viewport scrollbars.
//!
//! Pure geometry, bilinear rescaling, inverse coordinate mapping, and solid-fill
//! scrollbar layout/rendering so both Windows and non-Windows CI test every
//! calculation without a window handle.

use ffwd_render::Rect;
use serde::{Deserialize, Serialize};

/// Logical thickness of each 1:1 mode scrollbar (multiplied by UI scale).
pub const SCROLLBAR_SIZE: f32 = 12.0;

/// How the remote desktop fits inside the session tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayMode {
    /// Ask the server to resize the desktop to match the tab (MS-RDPEDISP).
    #[default]
    Resize,
    /// Client-side aspect-preserving scaling ("Smart sizing") into the tab.
    SmartSize,
    /// Unscaled 1:1 pixels with horizontal/vertical scrollbars if larger.
    Actual,
}

impl DisplayMode {
    pub const ALL: [DisplayMode; 3] = [
        DisplayMode::Resize,
        DisplayMode::SmartSize,
        DisplayMode::Actual,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DisplayMode::Resize => "Resize",
            DisplayMode::SmartSize => "Scale to fit",
            DisplayMode::Actual => "Actual",
        }
    }

    /// One short line describing what the choice does.
    pub fn hint(self) -> &'static str {
        match self {
            DisplayMode::Resize => "Resizes desktop to window, or scales.",
            DisplayMode::SmartSize => "Scales desktop to fit the window.",
            DisplayMode::Actual => "1:1 pixels with scrollbars if larger.",
        }
    }

    /// Effective rendering and pointer-mapping mode for a framebuffer of
    /// `(fb_w, fb_h)` inside `area`.
    ///
    /// In [`DisplayMode::Resize`], when the server delivers the requested size
    /// (allowing the 1-pixel even-width rounding RDP requires), pixels blit 1:1
    /// with zero scaling. If the server does not support dynamic resize or
    /// delivers a different size (for example a fixed-resolution macOS host, or
    /// while a resize is pending), this falls back to aspect-preserving
    /// [`DisplayMode::SmartSize`] scaling so the picture fills the window.
    pub fn effective(self, area: Rect, fb_w: usize, fb_h: usize) -> DisplayMode {
        match self {
            DisplayMode::Resize if area.w > 0 && area.h > 0 && fb_w > 0 && fb_h > 0 => {
                let aw = area.w as usize;
                let ah = area.h as usize;
                if fb_h == ah && (fb_w == aw || fb_w == (aw & !1)) {
                    DisplayMode::Resize
                } else {
                    DisplayMode::SmartSize
                }
            }
            other => other,
        }
    }
}

/// Viewport scroll offset in remote desktop pixels (1:1 `Actual` mode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScrollState {
    pub x: i32,
    pub y: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollAxis {
    Horizontal,
    Vertical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollbarHit {
    HThumb,
    HTrack,
    VThumb,
    VTrack,
    Corner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrollDrag {
    pub axis: ScrollAxis,
    /// Pointer offset from the leading edge of the thumb in window pixels.
    pub grab: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrollbarColors {
    pub track: u32,
    pub thumb: u32,
    pub thumb_hover: u32,
    pub thumb_active: u32,
    pub border: u32,
}

/// Layout of the visible desktop viewport and any 1:1 scrollbars inside `area`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scrollbars {
    pub view: Rect,
    pub h_track: Option<Rect>,
    pub h_thumb: Option<Rect>,
    pub v_track: Option<Rect>,
    pub v_thumb: Option<Rect>,
    pub corner: Option<Rect>,
    pub max_x: i32,
    pub max_y: i32,
}

impl Scrollbars {
    pub fn hit(&self, x: i32, y: i32) -> Option<ScrollbarHit> {
        if self.h_thumb.is_some_and(|r| r.contains(x, y)) {
            Some(ScrollbarHit::HThumb)
        } else if self.v_thumb.is_some_and(|r| r.contains(x, y)) {
            Some(ScrollbarHit::VThumb)
        } else if self.h_track.is_some_and(|r| r.contains(x, y)) {
            Some(ScrollbarHit::HTrack)
        } else if self.v_track.is_some_and(|r| r.contains(x, y)) {
            Some(ScrollbarHit::VTrack)
        } else if self.corner.is_some_and(|r| r.contains(x, y)) {
            Some(ScrollbarHit::Corner)
        } else {
            None
        }
    }

    pub fn has_bars(&self) -> bool {
        self.h_track.is_some() || self.v_track.is_some()
    }
}

const TRACK_END_PAD: i32 = 2;

impl ScrollState {
    pub fn clamp(&mut self, max_x: i32, max_y: i32) {
        self.x = self.x.clamp(0, max_x.max(0));
        self.y = self.y.clamp(0, max_y.max(0));
    }

    pub fn pan(&mut self, dx: i32, dy: i32, max_x: i32, max_y: i32) -> bool {
        let prev = *self;
        self.x = (self.x.saturating_add(dx)).clamp(0, max_x.max(0));
        self.y = (self.y.saturating_add(dy)).clamp(0, max_y.max(0));
        *self != prev
    }

    pub fn layout(&self, area: Rect, fb_w: usize, fb_h: usize, bar_px: i32) -> Scrollbars {
        if area.w <= 0 || area.h <= 0 {
            return Scrollbars {
                view: Rect::new(area.x, area.y, 0, 0),
                h_track: None,
                h_thumb: None,
                v_track: None,
                v_thumb: None,
                corner: None,
                max_x: 0,
                max_y: 0,
            };
        }
        let fb_w_i = fb_w.min(i32::MAX as usize) as i32;
        let fb_h_i = fb_h.min(i32::MAX as usize) as i32;
        if bar_px <= 0 {
            return Scrollbars {
                view: area,
                h_track: None,
                h_thumb: None,
                v_track: None,
                v_thumb: None,
                corner: None,
                max_x: (fb_w_i - area.w).max(0),
                max_y: (fb_h_i - area.h).max(0),
            };
        }

        let mut need_h = fb_w_i > area.w && area.h > bar_px * 2;
        let mut need_v = fb_h_i > area.h && area.w > bar_px * 2;
        if need_h && !need_v && area.w > bar_px * 2 && fb_h_i > area.h - bar_px {
            need_v = true;
        }
        if need_v && !need_h && area.h > bar_px * 2 && fb_w_i > area.w - bar_px {
            need_h = true;
        }

        let view = Rect::new(
            area.x,
            area.y,
            (area.w - if need_v { bar_px } else { 0 }).max(1),
            (area.h - if need_h { bar_px } else { 0 }).max(1),
        );
        let max_x = (fb_w_i - view.w).max(0);
        let max_y = (fb_h_i - view.h).max(0);
        let ox = self.x.clamp(0, max_x);
        let oy = self.y.clamp(0, max_y);

        let pad = 2.min((bar_px - 2).max(0) / 2);

        let (h_track, h_thumb) = if need_h {
            let track = Rect::new(area.x, view.bottom(), view.w, bar_px);
            let inner = (track.w - 2 * TRACK_END_PAD).max(1);
            let min_thumb = (bar_px * 2).max(24).min(inner);
            let thumb_w = ((inner as i64 * view.w as i64) / fb_w_i.max(1) as i64)
                .clamp(min_thumb as i64, inner as i64) as i32;
            let travel = (inner - thumb_w).max(0);
            let tx = track.x
                + TRACK_END_PAD
                + if max_x > 0 && travel > 0 {
                    ((ox as i64 * travel as i64 + max_x as i64 / 2) / max_x as i64) as i32
                } else {
                    0
                };
            let thumb = Rect::new(
                tx,
                track.y + pad + 1.min((bar_px - 2 * pad - 1).max(0)),
                thumb_w,
                (bar_px - 2 * pad - 1).max(1),
            );
            (Some(track), Some(thumb))
        } else {
            (None, None)
        };

        let (v_track, v_thumb) = if need_v {
            let track = Rect::new(view.right(), area.y, bar_px, view.h);
            let inner = (track.h - 2 * TRACK_END_PAD).max(1);
            let min_thumb = (bar_px * 2).max(24).min(inner);
            let thumb_h = ((inner as i64 * view.h as i64) / fb_h_i.max(1) as i64)
                .clamp(min_thumb as i64, inner as i64) as i32;
            let travel = (inner - thumb_h).max(0);
            let ty = track.y
                + TRACK_END_PAD
                + if max_y > 0 && travel > 0 {
                    ((oy as i64 * travel as i64 + max_y as i64 / 2) / max_y as i64) as i32
                } else {
                    0
                };
            let thumb = Rect::new(
                track.x + pad + 1.min((bar_px - 2 * pad - 1).max(0)),
                ty,
                (bar_px - 2 * pad - 1).max(1),
                thumb_h,
            );
            (Some(track), Some(thumb))
        } else {
            (None, None)
        };

        let corner =
            (need_h && need_v).then(|| Rect::new(view.right(), view.bottom(), bar_px, bar_px));

        Scrollbars {
            view,
            h_track,
            h_thumb,
            v_track,
            v_thumb,
            corner,
            max_x,
            max_y,
        }
    }

    pub fn drag_to(&mut self, drag: ScrollDrag, pos: (i32, i32), bars: &Scrollbars) -> bool {
        let prev = *self;
        match drag.axis {
            ScrollAxis::Horizontal => {
                if let (Some(track), Some(thumb)) = (bars.h_track, bars.h_thumb)
                    && bars.max_x > 0
                {
                    let inner = (track.w - 2 * TRACK_END_PAD).max(1);
                    let travel = (inner - thumb.w).max(0);
                    if travel > 0 {
                        let rel = (pos.0 - drag.grab - (track.x + TRACK_END_PAD)).clamp(0, travel);
                        self.x = ((rel as i64 * bars.max_x as i64 + travel as i64 / 2)
                            / travel as i64) as i32;
                    } else {
                        self.x = 0;
                    }
                }
            }
            ScrollAxis::Vertical => {
                if let (Some(track), Some(thumb)) = (bars.v_track, bars.v_thumb)
                    && bars.max_y > 0
                {
                    let inner = (track.h - 2 * TRACK_END_PAD).max(1);
                    let travel = (inner - thumb.h).max(0);
                    if travel > 0 {
                        let rel = (pos.1 - drag.grab - (track.y + TRACK_END_PAD)).clamp(0, travel);
                        self.y = ((rel as i64 * bars.max_y as i64 + travel as i64 / 2)
                            / travel as i64) as i32;
                    } else {
                        self.y = 0;
                    }
                }
            }
        }
        self.clamp(bars.max_x, bars.max_y);
        *self != prev
    }

    /// Jumps the thumb to the pointer position on a track press and returns a
    /// drag handle so continuing to hold drags smoothly.
    pub fn press_track(
        &mut self,
        axis: ScrollAxis,
        pos: (i32, i32),
        bars: &Scrollbars,
    ) -> Option<ScrollDrag> {
        match axis {
            ScrollAxis::Horizontal => {
                let (track, thumb) = (bars.h_track?, bars.h_thumb?);
                let inner = (track.w - 2 * TRACK_END_PAD).max(1);
                let travel = (inner - thumb.w).max(0);
                let rel = (pos.0 - thumb.w / 2 - (track.x + TRACK_END_PAD)).clamp(0, travel);
                self.x = if travel > 0 && bars.max_x > 0 {
                    ((rel as i64 * bars.max_x as i64 + travel as i64 / 2) / travel as i64) as i32
                } else {
                    0
                };
                self.clamp(bars.max_x, bars.max_y);
                let new_thumb_x = track.x + TRACK_END_PAD + rel;
                let grab = (pos.0 - new_thumb_x).clamp(0, thumb.w);
                Some(ScrollDrag { axis, grab })
            }
            ScrollAxis::Vertical => {
                let (track, thumb) = (bars.v_track?, bars.v_thumb?);
                let inner = (track.h - 2 * TRACK_END_PAD).max(1);
                let travel = (inner - thumb.h).max(0);
                let rel = (pos.1 - thumb.h / 2 - (track.y + TRACK_END_PAD)).clamp(0, travel);
                self.y = if travel > 0 && bars.max_y > 0 {
                    ((rel as i64 * bars.max_y as i64 + travel as i64 / 2) / travel as i64) as i32
                } else {
                    0
                };
                self.clamp(bars.max_x, bars.max_y);
                let new_thumb_y = track.y + TRACK_END_PAD + rel;
                let grab = (pos.1 - new_thumb_y).clamp(0, thumb.h);
                Some(ScrollDrag { axis, grab })
            }
        }
    }
}

/// Paints solid-fill 1:1 scrollbars into `frame` clipped to `clip`.
pub fn paint_scrollbars(
    frame: &mut [u32],
    frame_w: usize,
    clip: Rect,
    bars: &Scrollbars,
    hover: Option<ScrollbarHit>,
    active: Option<ScrollAxis>,
    colors: ScrollbarColors,
) {
    if frame_w == 0 {
        return;
    }
    let frame_h = frame.len() / frame_w;
    let bounds = Rect::new(
        0,
        0,
        frame_w.min(i32::MAX as usize) as i32,
        frame_h.min(i32::MAX as usize) as i32,
    );
    let clip = clip.intersect(bounds);
    if clip.is_empty() {
        return;
    }

    if let Some(track) = bars.h_track {
        fill_rect(frame, frame_w, clip, track, colors.track);
        fill_rect(
            frame,
            frame_w,
            clip,
            Rect::new(track.x, track.y, track.w, 1),
            colors.border,
        );
        if let Some(thumb) = bars.h_thumb {
            let c = if active == Some(ScrollAxis::Horizontal) {
                colors.thumb_active
            } else if hover == Some(ScrollbarHit::HThumb) {
                colors.thumb_hover
            } else {
                colors.thumb
            };
            fill_rect(frame, frame_w, clip, thumb, c);
        }
    }

    if let Some(track) = bars.v_track {
        fill_rect(frame, frame_w, clip, track, colors.track);
        fill_rect(
            frame,
            frame_w,
            clip,
            Rect::new(track.x, track.y, 1, track.h),
            colors.border,
        );
        if let Some(thumb) = bars.v_thumb {
            let c = if active == Some(ScrollAxis::Vertical) {
                colors.thumb_active
            } else if hover == Some(ScrollbarHit::VThumb) {
                colors.thumb_hover
            } else {
                colors.thumb
            };
            fill_rect(frame, frame_w, clip, thumb, c);
        }
    }

    if let Some(corner) = bars.corner {
        fill_rect(frame, frame_w, clip, corner, colors.track);
        fill_rect(
            frame,
            frame_w,
            clip,
            Rect::new(corner.x, corner.y, corner.w, 1),
            colors.border,
        );
        fill_rect(
            frame,
            frame_w,
            clip,
            Rect::new(corner.x, corner.y, 1, corner.h),
            colors.border,
        );
    }
}

fn fill_rect(frame: &mut [u32], frame_w: usize, clip: Rect, r: Rect, color: u32) {
    let d = r.intersect(clip);
    if d.is_empty() {
        return;
    }
    let x = d.x as usize;
    let w = d.w as usize;
    for row in d.y..d.bottom() {
        let o = row as usize * frame_w + x;
        frame[o..o + w].fill(color);
    }
}

/// Largest rectangle inside `area` preserving `fb_w` x `fb_h`'s aspect ratio, centered.
pub fn fit_rect(area: Rect, fb_w: usize, fb_h: usize) -> Rect {
    if area.w <= 0 || area.h <= 0 || fb_w == 0 || fb_h == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }
    let (aw, ah, fw, fh) = (area.w as u64, area.h as u64, fb_w as u64, fb_h as u64);
    let (dw, dh) = if fw * ah >= fh * aw {
        (aw, ((fh * aw + fw / 2) / fw).clamp(1, ah))
    } else {
        (((fw * ah + fh / 2) / fh).clamp(1, aw), ah)
    };
    let (dw, dh) = (dw as i32, dh as i32);
    Rect::new(
        area.x + (area.w - dw) / 2,
        area.y + (area.h - dh) / 2,
        dw,
        dh,
    )
}

fn damage_span(s_start: usize, s_end: usize, src_len: usize, dst_len: usize) -> (i32, i32) {
    if s_start >= s_end || src_len == 0 || dst_len == 0 {
        return (0, 0);
    }
    let d0 = if s_start == 0 {
        0
    } else {
        (((s_start as f64 - 0.5) * dst_len as f64 / src_len as f64 - 0.5).floor() as i32)
            .clamp(0, dst_len as i32)
    };
    let d1 = if s_end >= src_len {
        dst_len as i32
    } else {
        ((((s_end as f64 + 0.5) * dst_len as f64 / src_len as f64 - 0.5).ceil() as i32) + 1)
            .clamp(d0, dst_len as i32)
    };
    (d0, d1)
}

#[inline]
fn sample_axis(d: usize, dst_len: usize, src_len: usize) -> (usize, usize, u32) {
    if src_len <= 1 || dst_len == 0 {
        return (0, 0, 0);
    }
    let pos =
        ((d as f64 + 0.5) * src_len as f64 / dst_len as f64 - 0.5).clamp(0.0, (src_len - 1) as f64);
    let i0 = pos.floor() as usize;
    let i1 = (i0 + 1).min(src_len - 1);
    let w = ((pos - i0 as f64) * 256.0).round() as u32;
    if w >= 256 { (i1, i1, 0) } else { (i0, i1, w) }
}

#[inline]
fn bilerp(p00: u32, p01: u32, p10: u32, p11: u32, wx: u32, wy: u32) -> u32 {
    if wx == 0 && wy == 0 {
        return p00;
    }
    let wx0 = 256 - wx;
    let wy0 = 256 - wy;
    let w00 = wx0 * wy0;
    let w01 = wx * wy0;
    let w10 = wx0 * wy;
    let w11 = wx * wy;
    let r = (((p00 >> 16) & 0xff) * w00
        + ((p01 >> 16) & 0xff) * w01
        + ((p10 >> 16) & 0xff) * w10
        + ((p11 >> 16) & 0xff) * w11
        + 32768)
        >> 16;
    let g = (((p00 >> 8) & 0xff) * w00
        + ((p01 >> 8) & 0xff) * w01
        + ((p10 >> 8) & 0xff) * w10
        + ((p11 >> 8) & 0xff) * w11
        + 32768)
        >> 16;
    let b =
        ((p00 & 0xff) * w00 + (p01 & 0xff) * w01 + (p10 & 0xff) * w10 + (p11 & 0xff) * w11 + 32768)
            >> 16;
    (r << 16) | (g << 8) | b
}

/// Copies and bilinearly scales `fb` (or one damaged rectangle `only`) into
/// `frame` inside `area`, clipped to `clip`. Full paints fill letterbox bars
/// with `letterbox`.
pub fn blit_scaled(
    fb: &rdp::Framebuffer,
    frame: &mut [u32],
    frame_w: usize,
    area: Rect,
    clip: Rect,
    only: Option<rdp::Damage>,
    letterbox: u32,
) -> Option<Rect> {
    if frame_w == 0 {
        return None;
    }
    let frame_h = frame.len() / frame_w;
    let frame_bounds = Rect::new(
        0,
        0,
        frame_w.min(i32::MAX as usize) as i32,
        frame_h.min(i32::MAX as usize) as i32,
    );
    let clipped_area = area.intersect(clip).intersect(frame_bounds);
    if clipped_area.is_empty() {
        return None;
    }
    if fb.width == 0 || fb.height == 0 || fb.pixels.len() < fb.width.saturating_mul(fb.height) {
        if only.is_none() {
            fill_rect(frame, frame_w, clipped_area, clipped_area, letterbox);
            return Some(clipped_area);
        }
        return None;
    }

    let fit = fit_rect(area, fb.width, fb.height);
    if fit.is_empty() {
        if only.is_none() {
            fill_rect(frame, frame_w, clipped_area, clipped_area, letterbox);
            return Some(clipped_area);
        }
        return None;
    }

    if only.is_none() {
        let vis_fit = fit.intersect(clipped_area);
        if vis_fit.is_empty() {
            fill_rect(frame, frame_w, clipped_area, clipped_area, letterbox);
            return Some(clipped_area);
        }
        let bars = [
            Rect::new(
                clipped_area.x,
                clipped_area.y,
                clipped_area.w,
                vis_fit.y - clipped_area.y,
            ),
            Rect::new(
                clipped_area.x,
                vis_fit.bottom(),
                clipped_area.w,
                clipped_area.bottom() - vis_fit.bottom(),
            ),
            Rect::new(
                clipped_area.x,
                vis_fit.y,
                vis_fit.x - clipped_area.x,
                vis_fit.h,
            ),
            Rect::new(
                vis_fit.right(),
                vis_fit.y,
                clipped_area.right() - vis_fit.right(),
                vis_fit.h,
            ),
        ];
        for bar in bars {
            fill_rect(frame, frame_w, clipped_area, bar, letterbox);
        }
    }

    let dst = match only {
        None => fit.intersect(clipped_area),
        Some(d) => {
            let sx0 = d.x.min(fb.width);
            let sy0 = d.y.min(fb.height);
            let sx1 = d.x.saturating_add(d.w).min(fb.width);
            let sy1 = d.y.saturating_add(d.h).min(fb.height);
            let (dx0, dx1) = damage_span(sx0, sx1, fb.width, fit.w as usize);
            let (dy0, dy1) = damage_span(sy0, sy1, fb.height, fit.h as usize);
            Rect::new(fit.x + dx0, fit.y + dy0, dx1 - dx0, dy1 - dy0)
                .intersect(fit)
                .intersect(clipped_area)
        }
    };

    if !dst.is_empty() {
        let fit_w = fit.w as usize;
        let fit_h = fit.h as usize;
        if fb.width == fit_w && fb.height == fit_h {
            let fx = (dst.x - fit.x) as usize;
            let w = dst.w as usize;
            for row in 0..dst.h {
                let fy = (dst.y - fit.y + row) as usize;
                let src_o = fy * fb.width + fx;
                let dst_o = (dst.y + row) as usize * frame_w + dst.x as usize;
                frame[dst_o..dst_o + w].copy_from_slice(&fb.pixels[src_o..src_o + w]);
            }
        } else {
            let xs: Vec<(usize, usize, u32)> = (dst.x..dst.right())
                .map(|rx| sample_axis((rx - fit.x) as usize, fit_w, fb.width))
                .collect();
            for ry in dst.y..dst.bottom() {
                let (y0, y1, wy) = sample_axis((ry - fit.y) as usize, fit_h, fb.height);
                let row0 = &fb.pixels[y0 * fb.width..(y0 + 1) * fb.width];
                let row1 = &fb.pixels[y1 * fb.width..(y1 + 1) * fb.width];
                let out_o = ry as usize * frame_w + dst.x as usize;
                for (dx, &(x0, x1, wx)) in xs.iter().enumerate() {
                    frame[out_o + dx] = bilerp(row0[x0], row0[x1], row1[x0], row1[x1], wx, wy);
                }
            }
        }
    }

    if only.is_none() {
        Some(clipped_area)
    } else {
        (!dst.is_empty()).then_some(dst)
    }
}

/// Copies a 1:1 cropped region of `fb` (or one damaged rectangle `only`) offset
/// by `scroll` into `frame` inside `view`, clipped to `clip`.
pub fn blit_1to1(
    fb: &rdp::Framebuffer,
    frame: &mut [u32],
    frame_w: usize,
    view: Rect,
    clip: Rect,
    scroll: ScrollState,
    only: Option<rdp::Damage>,
) -> Option<Rect> {
    if frame_w == 0 {
        return None;
    }
    let frame_h = frame.len() / frame_w;
    let frame_bounds = Rect::new(
        0,
        0,
        frame_w.min(i32::MAX as usize) as i32,
        frame_h.min(i32::MAX as usize) as i32,
    );
    let clipped = view.intersect(clip).intersect(frame_bounds);
    if clipped.is_empty()
        || fb.width == 0
        || fb.height == 0
        || fb.pixels.len() < fb.width.saturating_mul(fb.height)
    {
        return None;
    }

    let (sx, sy, sw, sh) = match only {
        Some(d) => {
            let sx = d.x.min(fb.width);
            let sy = d.y.min(fb.height);
            let sw = d.w.min(fb.width - sx);
            let sh = d.h.min(fb.height - sy);
            (
                sx.min(i32::MAX as usize) as i32,
                sy.min(i32::MAX as usize) as i32,
                sw.min(i32::MAX as usize) as i32,
                sh.min(i32::MAX as usize) as i32,
            )
        }
        None => (
            0,
            0,
            fb.width.min(i32::MAX as usize) as i32,
            fb.height.min(i32::MAX as usize) as i32,
        ),
    };

    let dst = Rect::new(
        view.x.saturating_add(sx).saturating_sub(scroll.x),
        view.y.saturating_add(sy).saturating_sub(scroll.y),
        sw,
        sh,
    )
    .intersect(clipped);

    if dst.is_empty() {
        return None;
    }

    let w = dst.w as usize;
    for row in 0..dst.h {
        let fy = (dst.y - view.y + scroll.y + row) as usize;
        let fx = (dst.x - view.x + scroll.x) as usize;
        let src_o = fy * fb.width + fx;
        let dst_o = (dst.y + row) as usize * frame_w + dst.x as usize;
        frame[dst_o..dst_o + w].copy_from_slice(&fb.pixels[src_o..src_o + w]);
    }
    Some(dst)
}

/// Maps window coordinates `(x, y)` back to remote desktop coordinates `(fx, fy)`.
/// Outside the active picture (e.g., letterbox bars or scrollbars) returns `None`
/// unless `dragging` is true, in which case coordinates clamp to the desktop bounds.
#[allow(clippy::too_many_arguments)]
pub fn window_to_session(
    mode: DisplayMode,
    area: Rect,
    fb_w: usize,
    fb_h: usize,
    scroll: ScrollState,
    bar_px: i32,
    x: i32,
    y: i32,
    dragging: bool,
) -> Option<(u16, u16)> {
    if area.w <= 0 || area.h <= 0 || fb_w == 0 || fb_h == 0 {
        return None;
    }
    let max_fx = (fb_w - 1).min(u16::MAX as usize) as i32;
    let max_fy = (fb_h - 1).min(u16::MAX as usize) as i32;
    match mode.effective(area, fb_w, fb_h) {
        DisplayMode::Resize => {
            if !dragging && !area.contains(x, y) {
                return None;
            }
            Some((
                (x - area.x).clamp(0, max_fx) as u16,
                (y - area.y).clamp(0, max_fy) as u16,
            ))
        }
        DisplayMode::SmartSize => {
            let fit = fit_rect(area, fb_w, fb_h);
            if fit.is_empty() || (!dragging && !fit.contains(x, y)) {
                return None;
            }
            let sx = ((x - fit.x) as f64 + 0.5) * fb_w as f64 / fit.w as f64 - 0.5;
            let sy = ((y - fit.y) as f64 + 0.5) * fb_h as f64 / fit.h as f64 - 0.5;
            Some((
                sx.round().clamp(0.0, max_fx as f64) as u16,
                sy.round().clamp(0.0, max_fy as f64) as u16,
            ))
        }
        DisplayMode::Actual => {
            let bars = scroll.layout(area, fb_w, fb_h, bar_px);
            if !dragging && !bars.view.contains(x, y) {
                return None;
            }
            let sx = scroll.x.clamp(0, bars.max_x);
            let sy = scroll.y.clamp(0, bars.max_y);
            Some((
                (x - bars.view.x + sx).clamp(0, max_fx) as u16,
                (y - bars.view.y + sy).clamp(0, max_fy) as u16,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(p: u32, shift: u32) -> i32 {
        ((p >> shift) & 0xff) as i32
    }

    #[test]
    fn fit_rect_preserves_aspect_ratio_across_downscale_upscale_and_identity() {
        // 16:9 inside 4:3 -> pillar/letterboxed top & bottom
        assert_eq!(
            fit_rect(Rect::new(0, 0, 800, 600), 1920, 1080),
            Rect::new(0, 75, 800, 450)
        );
        // 3024x1964 Retina Mac inside 1320x860 window
        assert_eq!(
            fit_rect(Rect::new(0, 0, 1320, 860), 3024, 1964),
            Rect::new(0, 1, 1320, 857)
        );
        // Upscaling a small 640x480 desktop into 1280x960
        assert_eq!(
            fit_rect(Rect::new(10, 20, 1280, 960), 640, 480),
            Rect::new(10, 20, 1280, 960)
        );
        // Upscaling 800x600 (4:3) into 1920x1080 (16:9) -> horizontal pillarbox
        assert_eq!(
            fit_rect(Rect::new(0, 0, 1920, 1080), 800, 600),
            Rect::new(240, 0, 1440, 1080)
        );
        // 1:1 identity with area offset
        assert_eq!(
            fit_rect(Rect::new(265, 41, 1280, 720), 1280, 720),
            Rect::new(265, 41, 1280, 720)
        );
        // Empty bounds
        assert_eq!(
            fit_rect(Rect::new(5, 6, 0, 100), 800, 600),
            Rect::new(5, 6, 0, 0)
        );
        assert_eq!(
            fit_rect(Rect::new(5, 6, 100, 100), 0, 600),
            Rect::new(5, 6, 0, 0)
        );
    }

    #[test]
    fn bilinear_blit_interpolates_smoothly_and_fills_letterbox() {
        // 2x2 source scaled to 4x4 inside a 6x4 viewport (horizontal letterbox)
        let mut fb = rdp::Framebuffer::new(2, 2);
        fb.pixels = vec![0x000000, 0xff0000, 0x00ff00, 0x0000ff];
        let mut frame = vec![0x111111u32; 6 * 4];
        let area = Rect::new(0, 0, 6, 4);
        let written = blit_scaled(&fb, &mut frame, 6, area, area, None, 0x090a0b);
        assert_eq!(written, Some(area));

        // Left & right 1-px letterbox bars
        for y in 0..4 {
            assert_eq!(frame[y * 6], 0x090a0b);
            assert_eq!(frame[y * 6 + 5], 0x090a0b);
        }
        // Corners of the 4x4 fit (x=1..=4, y=0..=3) match source corners
        assert_eq!(frame[1], 0x000000);
        assert_eq!(frame[4], 0xff0000);
        assert_eq!(frame[3 * 6 + 1], 0x00ff00);
        assert_eq!(frame[3 * 6 + 4], 0x0000ff);
        // Interior pixels are smoothly interpolated (red increases left->right on top row)
        assert!(channel(frame[2], 16) > 0 && channel(frame[2], 16) < channel(frame[3], 16));
        assert!(channel(frame[3], 16) < 255);
    }

    #[test]
    fn bilinear_partial_damage_matches_full_redraw_for_downscale_and_upscale() {
        for (src_w, src_h, area) in [
            (100, 60, Rect::new(13, 7, 45, 27)), // downscale non-integer ratio
            (20, 15, Rect::new(9, 5, 73, 55)),   // upscale with letterbox
            (40, 30, Rect::new(4, 2, 40, 30)),   // 1:1
        ] {
            let frame_w = 110;
            let frame_h = 80;
            let mut fb = rdp::Framebuffer::new(src_w, src_h);
            for y in 0..src_h {
                for x in 0..src_w {
                    let r = ((x * 255) / src_w.max(1)) as u32;
                    let g = ((y * 255) / src_h.max(1)) as u32;
                    let b = (((x + y) * 17) & 0xff) as u32;
                    fb.pixels[y * src_w + x] = (r << 16) | (g << 8) | b;
                }
            }

            let clip = Rect::new(area.x + 2, area.y + 1, area.w - 4, area.h - 2);
            let mut inc = vec![0x223344u32; frame_w * frame_h];
            blit_scaled(&fb, &mut inc, frame_w, area, clip, None, 0x0a0c10);

            // Mutate a sub-rectangle of fb
            let dmg = rdp::Damage {
                x: 4,
                y: 3,
                w: 9,
                h: 7,
            };
            for y in dmg.y..dmg.y + dmg.h {
                for x in dmg.x..dmg.x + dmg.w {
                    fb.pixels[y * src_w + x] = 0xfe8812 ^ ((x as u32) << 8) ^ (y as u32);
                }
            }

            let updated = blit_scaled(&fb, &mut inc, frame_w, area, clip, Some(dmg), 0x0a0c10);
            assert!(updated.is_some());

            let mut full = vec![0x223344u32; frame_w * frame_h];
            blit_scaled(&fb, &mut full, frame_w, area, clip, None, 0x0a0c10);
            assert_eq!(
                inc, full,
                "partial damage mismatch for {src_w}x{src_h} -> {area:?}"
            );
        }
    }

    #[test]
    fn window_to_session_round_trips_for_retina_upscale_identity_and_actual() {
        // 1. 1:1 identity
        let area = Rect::new(265, 41, 1280, 720);
        assert_eq!(
            window_to_session(
                DisplayMode::SmartSize,
                area,
                1280,
                720,
                ScrollState::default(),
                12,
                265,
                41,
                false
            ),
            Some((0, 0))
        );
        assert_eq!(
            window_to_session(
                DisplayMode::SmartSize,
                area,
                1280,
                720,
                ScrollState::default(),
                12,
                265 + 1279,
                41 + 719,
                false
            ),
            Some((1279, 719))
        );

        // 2. 3024x1964 Retina desktop inside 1320x860 window
        let retina = Rect::new(0, 0, 1320, 860);
        let fit = fit_rect(retina, 3024, 1964);
        assert_eq!(fit, Rect::new(0, 1, 1320, 857));
        // Letterbox top/bottom rows return None unless dragging
        assert_eq!(
            window_to_session(
                DisplayMode::SmartSize,
                retina,
                3024,
                1964,
                ScrollState::default(),
                12,
                500,
                0,
                false
            ),
            None
        );
        assert_eq!(
            window_to_session(
                DisplayMode::SmartSize,
                retina,
                3024,
                1964,
                ScrollState::default(),
                12,
                500,
                0,
                true
            ),
            Some((1146, 0))
        );
        // Round-trip grid of remote coordinates through window pixels
        for ry in [0usize, 250, 982, 1500, 1963] {
            for rx in [0usize, 400, 1512, 2600, 3023] {
                let wx = fit.x
                    + (((rx as f64 + 0.5) * fit.w as f64 / 3024.0) - 0.5)
                        .round()
                        .clamp(0.0, (fit.w - 1) as f64) as i32;
                let wy = fit.y
                    + (((ry as f64 + 0.5) * fit.h as f64 / 1964.0) - 0.5)
                        .round()
                        .clamp(0.0, (fit.h - 1) as f64) as i32;
                let (gx, gy) = window_to_session(
                    DisplayMode::SmartSize,
                    retina,
                    3024,
                    1964,
                    ScrollState::default(),
                    12,
                    wx,
                    wy,
                    false,
                )
                .expect("point inside fit_rect");
                assert!(
                    (gx as i32 - rx as i32).abs() <= 2 && (gy as i32 - ry as i32).abs() <= 2,
                    "retina ({rx},{ry}) -> win ({wx},{wy}) -> ({gx},{gy})"
                );
            }
        }

        // 3. Upscaled 640x480 in 1280x960 (2x)
        let up = Rect::new(0, 0, 1280, 960);
        assert_eq!(
            window_to_session(
                DisplayMode::SmartSize,
                up,
                640,
                480,
                ScrollState::default(),
                12,
                640,
                480,
                false
            ),
            Some((320, 240))
        );
        assert_eq!(
            window_to_session(
                DisplayMode::SmartSize,
                up,
                640,
                480,
                ScrollState::default(),
                12,
                1279,
                959,
                false
            ),
            Some((639, 479))
        );

        // 4. Actual 1:1 mode with scroll offset + scrollbar exclusion
        let scroll = ScrollState { x: 400, y: 250 };
        let area = Rect::new(100, 50, 800, 600);
        let bars = scroll.layout(area, 1920, 1080, 12);
        // Click inside viewport
        assert_eq!(
            window_to_session(
                DisplayMode::Actual,
                area,
                1920,
                1080,
                scroll,
                12,
                110,
                70,
                false
            ),
            Some((410, 270))
        );
        // Click on vertical scrollbar returns None unless dragging
        let vt = bars.v_track.unwrap();
        assert_eq!(
            window_to_session(
                DisplayMode::Actual,
                area,
                1920,
                1080,
                scroll,
                12,
                vt.x + 2,
                vt.y + 20,
                false
            ),
            None
        );
        assert!(
            window_to_session(
                DisplayMode::Actual,
                area,
                1920,
                1080,
                scroll,
                12,
                vt.x + 2,
                vt.y + 20,
                true
            )
            .is_some()
        );
    }

    #[test]
    fn scrollbars_layout_hit_test_drag_and_paint() {
        let area = Rect::new(100, 40, 800, 600);
        let s = ScrollState::default();

        // Fits cleanly -> no scrollbars
        let none = s.layout(area, 800, 600, 12);
        assert!(!none.has_bars());
        assert_eq!(none.view, area);
        assert_eq!((none.max_x, none.max_y), (0, 0));

        // Two-pass trigger: width overflows slightly, height barely fits 800x600
        // until horizontal bar shrinks height by 12px.
        let both_trigger = s.layout(area, 805, 595, 12);
        assert!(both_trigger.h_track.is_some() && both_trigger.v_track.is_some());
        assert!(both_trigger.corner.is_some());
        assert_eq!(both_trigger.view, Rect::new(100, 40, 788, 588));
        assert_eq!((both_trigger.max_x, both_trigger.max_y), (17, 7));

        // Oversized Retina desktop in 800x600
        let mut sc = ScrollState { x: 99999, y: 99999 };
        let bars = sc.layout(area, 3024, 1964, 12);
        assert_eq!(bars.view, Rect::new(100, 40, 788, 588));
        assert_eq!((bars.max_x, bars.max_y), (3024 - 788, 1964 - 588));
        sc.clamp(bars.max_x, bars.max_y);
        assert_eq!((sc.x, sc.y), (bars.max_x, bars.max_y));

        // Recomputing layout at clamped max places thumbs at far end of tracks
        let bars_end = sc.layout(area, 3024, 1964, 12);
        let ht = bars_end.h_track.unwrap();
        let hthumb = bars_end.h_thumb.unwrap();
        let vt = bars_end.v_track.unwrap();
        let vthumb = bars_end.v_thumb.unwrap();
        assert_eq!(hthumb.right(), ht.right() - TRACK_END_PAD);
        assert_eq!(vthumb.bottom(), vt.bottom() - TRACK_END_PAD);

        // Hit-testing
        assert_eq!(
            bars_end.hit(hthumb.x + 2, hthumb.y + 2),
            Some(ScrollbarHit::HThumb)
        );
        assert_eq!(bars_end.hit(ht.x + 2, ht.y + 2), Some(ScrollbarHit::HTrack));
        assert_eq!(
            bars_end.hit(vthumb.x + 2, vthumb.y + 2),
            Some(ScrollbarHit::VThumb)
        );
        assert_eq!(bars_end.hit(vt.x + 2, vt.y + 2), Some(ScrollbarHit::VTrack));
        let corner = bars_end.corner.unwrap();
        assert_eq!(
            bars_end.hit(corner.x + 2, corner.y + 2),
            Some(ScrollbarHit::Corner)
        );
        assert_eq!(bars_end.hit(area.x + 10, area.y + 10), None);

        // Track click jumps thumb to left edge and drags smoothly
        let drag = sc
            .press_track(ScrollAxis::Horizontal, (ht.x + 4, ht.y + 4), &bars_end)
            .expect("horizontal track drag");
        assert_eq!(sc.x, 0);
        let bars_start = sc.layout(area, 3024, 1964, 12);
        let hthumb_start = bars_start.h_thumb.unwrap();
        let drag_right = ScrollDrag {
            axis: ScrollAxis::Horizontal,
            grab: 0,
        };
        assert!(sc.drag_to(drag_right, (ht.right(), ht.y), &bars_start));
        assert_eq!(sc.x, bars_start.max_x);
        let _ = (drag, hthumb_start);

        // Paint scrollbars into a frame buffer without panicking and verify colors
        let fw = 950;
        let fh = 700;
        let mut frame = vec![0u32; fw * fh];
        let colors = ScrollbarColors {
            track: 0x151920,
            thumb: 0x343c48,
            thumb_hover: 0x454f5e,
            thumb_active: 0x5aa9ff,
            border: 0x1e232b,
        };
        paint_scrollbars(
            &mut frame,
            fw,
            area,
            &bars_end,
            Some(ScrollbarHit::HThumb),
            Some(ScrollAxis::Vertical),
            colors,
        );
        assert_eq!(
            frame[(hthumb.y + 1) as usize * fw + (hthumb.x + 1) as usize],
            colors.thumb_hover
        );
        assert_eq!(
            frame[(vthumb.y + 1) as usize * fw + (vthumb.x + 1) as usize],
            colors.thumb_active
        );
        assert_eq!(
            frame[(corner.y + 2) as usize * fw + (corner.x + 2) as usize],
            colors.track
        );
    }

    #[test]
    fn blit_1to1_crops_with_scroll_and_damage() {
        let mut fb = rdp::Framebuffer::new(20, 20);
        for y in 0..20 {
            for x in 0..20 {
                fb.pixels[y * 20 + x] = ((x as u32) << 8) | (y as u32);
            }
        }
        let view = Rect::new(10, 5, 8, 6);
        let scroll = ScrollState { x: 4, y: 3 };
        let mut frame = vec![0u32; 30 * 20];
        let written = blit_1to1(&fb, &mut frame, 30, view, view, scroll, None);
        assert_eq!(written, Some(view));
        assert_eq!(frame[5 * 30 + 10], (4 << 8) | 3);
        assert_eq!(frame[10 * 30 + 17], (11 << 8) | 8);

        // Partial damage outside visible window produces None
        assert_eq!(
            blit_1to1(
                &fb,
                &mut frame,
                30,
                view,
                view,
                scroll,
                Some(rdp::Damage {
                    x: 0,
                    y: 0,
                    w: 4,
                    h: 4
                })
            ),
            None
        );

        // Partial damage intersecting visible window updates only the overlap
        fb.pixels[5 * 20 + 7] = 0xabcdef;
        let hit = blit_1to1(
            &fb,
            &mut frame,
            30,
            view,
            view,
            scroll,
            Some(rdp::Damage {
                x: 6,
                y: 4,
                w: 3,
                h: 3,
            }),
        );
        assert_eq!(hit, Some(Rect::new(12, 6, 3, 3)));
        assert_eq!(frame[7 * 30 + 13], 0xabcdef);
    }

    #[test]
    fn resize_mode_scales_when_server_delivers_different_size() {
        let even_area = Rect::new(0, 0, 1920, 1080);
        assert_eq!(
            DisplayMode::Resize.effective(even_area, 1920, 1080),
            DisplayMode::Resize,
            "exact size stays 1:1"
        );
        let odd_area = Rect::new(0, 0, 1921, 1080);
        assert_eq!(
            DisplayMode::Resize.effective(odd_area, 1920, 1080),
            DisplayMode::Resize,
            "1-px even-width RDP rounding stays 1:1"
        );
        assert_eq!(
            DisplayMode::Resize.effective(even_area, 1600, 900),
            DisplayMode::SmartSize,
            "smaller fixed-size server scales to fit"
        );
        assert_eq!(
            DisplayMode::Resize.effective(even_area, 2560, 1440),
            DisplayMode::SmartSize,
            "larger fixed-size server scales down to fit"
        );
        assert_eq!(
            DisplayMode::Actual.effective(even_area, 1600, 900),
            DisplayMode::Actual,
            "Actual mode never switches to scaling"
        );

        // Pointer mapping in Resize mode maps through the scaled fit rect on mismatch
        let area = Rect::new(0, 0, 1600, 900);
        assert_eq!(
            window_to_session(
                DisplayMode::Resize,
                area,
                800,
                450,
                ScrollState::default(),
                12,
                800,
                450,
                false,
            ),
            Some((400, 225)),
            "center of 2x upscaled Resize fallback maps to center of remote desktop"
        );
    }
}
