//! The Remora mark: a light remora curled round a screen, on a tile that
//! runs from teal to deep blue. The fish has the remora's sucking disc (four
//! ridges behind the head), an eye and a forked tail. Drawn on the same
//! 256-unit grid as `assets/logo.svg`.
//!
//! No image decoder or SVG renderer is needed: the simple shapes are signed
//! distance fields and the fish is an outline filled with exact horizontal
//! coverage, so every size is anti-aliased from the geometry. Small sizes
//! are hinted ([`Hint`]): the tile fills the whole square, the fish is
//! larger and thicker, and the ridges and the screen's foot are left out.
//!
//! The same mark is the window and taskbar icon, `crates/remora/assets/remora.ico` and the
//! sidebar logo ([`crate::kit::Kit::logo`]), in every theme.

/// The tile, from its top right to its bottom left corner.
const TILE_LIGHT: u32 = 0x3be3cd;
const TILE_DEEP: u32 = 0x0a5f86;
/// The fish, from top to bottom.
const FISH_LIGHT: u32 = 0xffffff;
const FISH_SHADE: u32 = 0xcbf3ee;
const SCREEN: u32 = 0xffffff;
/// The eye and the ridges.
const INK: u32 = 0x053b4a;

/// The fish lies on a circle, from the tail (left) clockwise over the top to
/// the head (right); angles in degrees, y pointing down.
const TAIL_ANGLE: f32 = 166.0;
const HEAD_ANGLE: f32 = 391.0;
/// The part of the body over which it grows to its full thickness.
const TAPER: f32 = 0.72;
/// The snout's length in body thicknesses.
const SNOUT: f32 = 1.25;
/// Where the ridges of the sucking disc start.
const RIDGES: [f32; 4] = [331.0, 342.0, 353.0, 364.0];

type P = (f32, f32);

/// The geometry for a range of sizes.
struct Hint {
    /// Tile inset and corner radius.
    inset: f32,
    corner: f32,
    centre: P,
    /// The circle's radius, and the body's half thickness at head and tail.
    radius: f32,
    head: f32,
    tail: f32,
    /// The screen's half width and height, and how far it is moved up.
    screen: P,
    lift: f32,
    eye: f32,
    /// Ridges and the screen's foot.
    detail: bool,
}

/// 40 px and up: the geometry of `assets/logo.svg`.
const LARGE: Hint = Hint {
    inset: 8.0,
    corner: 56.0,
    centre: (131.0, 131.0),
    radius: 71.0,
    head: 24.0,
    tail: 5.0,
    screen: (32.0, 23.0),
    lift: 5.0,
    eye: 6.5,
    detail: true,
};
const SMALL: Hint = Hint {
    inset: 0.0,
    corner: 60.0,
    centre: (131.0, 131.0),
    radius: 80.0,
    head: 27.0,
    tail: 7.0,
    screen: (31.0, 23.0),
    lift: 0.0,
    eye: 8.5,
    detail: false,
};
/// Title bar and tray size.
const TINY: Hint = Hint {
    centre: (130.0, 132.0),
    radius: 82.0,
    head: 30.0,
    tail: 9.0,
    screen: (28.0, 20.0),
    eye: 10.0,
    ..SMALL
};

fn hint(size: usize) -> &'static Hint {
    match size {
        0..20 => &TINY,
        20..40 => &SMALL,
        _ => &LARGE,
    }
}

fn len(x: f32, y: f32) -> f32 {
    (x * x + y * y).sqrt()
}

/// The point at `radius` and `degrees` round `c`.
fn polar(c: P, radius: f32, degrees: f32) -> P {
    let (s, k) = degrees.to_radians().sin_cos();
    (c.0 + radius * k, c.1 + radius * s)
}

/// Rounded box round `c` with half size `h` and corner radius `r`.
fn round_box(p: P, c: P, h: P, r: f32) -> f32 {
    let qx = (p.0 - c.0).abs() - h.0 + r;
    let qy = (p.1 - c.1).abs() - h.1 + r;
    qx.max(qy).min(0.0) + len(qx.max(0.0), qy.max(0.0)) - r
}

/// A round-ended stroke of half width `r` from `a` to `b`.
fn stroke(p: P, a: P, b: P, r: f32) -> f32 {
    let (ex, ey) = (b.0 - a.0, b.1 - a.1);
    let (wx, wy) = (p.0 - a.0, p.1 - a.1);
    let t = ((wx * ex + wy * ey) / (ex * ex + ey * ey)).clamp(0.0, 1.0);
    len(wx - ex * t, wy - ey * t) - r
}

/// Appends a cubic Bézier curve from the last point of `out`.
fn curve(out: &mut Vec<P>, b: P, c: P, d: P, steps: usize) {
    let a = out[out.len() - 1];
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let w = [u * u * u, 3.0 * t * u * u, 3.0 * t * t * u, t * t * t];
        out.push((
            w[0] * a.0 + w[1] * b.0 + w[2] * c.0 + w[3] * d.0,
            w[0] * a.1 + w[1] * b.1 + w[2] * c.1 + w[3] * d.1,
        ));
    }
}

/// The body with the head, as an outline.
fn body(g: &Hint, steps: usize) -> Vec<P> {
    let side = |sign: f32, i: usize| {
        let t = i as f32 / steps as f32;
        let grown = (t / TAPER).min(1.0);
        let half = g.tail + (g.head - g.tail) * grown * grown * (3.0 - 2.0 * grown);
        let angle = TAIL_ANGLE + (HEAD_ANGLE - TAIL_ANGLE) * t;
        polar(g.centre, g.radius + sign * half, angle)
    };
    let mut out: Vec<P> = (0..=steps).map(|i| side(1.0, i)).collect();
    // The snout: half an ellipse beyond the end of the arc.
    let end = polar(g.centre, g.radius, HEAD_ANGLE);
    let (s, k) = HEAD_ANGLE.to_radians().sin_cos();
    let arc = steps / 2;
    for i in 1..arc {
        let a = std::f32::consts::PI * (0.5 - i as f32 / arc as f32);
        let (across, along) = (g.head * a.sin(), SNOUT * g.head * a.cos());
        out.push((
            end.0 + across * k - along * s,
            end.1 + across * s + along * k,
        ));
    }
    out.extend((0..=steps).rev().map(|i| side(-1.0, i)));
    out
}

/// The forked tail: it leaves the arc along its tangent, as wide as it.
fn tail(g: &Hint, steps: usize) -> Vec<P> {
    let k = g.radius / LARGE.radius;
    let (length, spread, notch) = (44.0 * k, 31.0 * k, 44.0 * 0.46 * k);
    let root = polar(g.centre, g.radius, TAIL_ANGLE);
    let (s, c) = (TAIL_ANGLE - 90.0).to_radians().sin_cos();
    let at = |along: f32, across: f32| {
        (
            root.0 + along * c - across * s,
            root.1 + along * s + across * c,
        )
    };
    let mut out = vec![at(-3.0, -g.tail)];
    curve(
        &mut out,
        at(length * 0.25, -g.tail),
        at(length * 0.55, -spread * 0.5),
        at(length, -spread),
        steps,
    );
    curve(
        &mut out,
        at(length * 0.9, -spread * 0.45),
        at(notch + 6.0, -spread * 0.16),
        at(notch, 0.0),
        steps,
    );
    curve(
        &mut out,
        at(notch + 6.0, spread * 0.16),
        at(length * 0.9, spread * 0.45),
        at(length, spread),
        steps,
    );
    curve(
        &mut out,
        at(length * 0.55, spread * 0.5),
        at(length * 0.25, g.tail),
        at(-3.0, g.tail),
        steps,
    );
    out
}

/// Sample lines per pixel row; along each line the coverage is exact.
const LINES: usize = 8;

/// Adds how much of each pixel of a `size` x `size` picture the closed
/// outline (grid units) covers, 0 to 1.
fn cover(size: usize, outline: &[P], out: &mut [f32]) {
    let scale = size as f32 / 256.0;
    let mut cuts = Vec::new();
    for line in 0..size * LINES {
        let y = (line as f32 + 0.5) / LINES as f32 / scale;
        cuts.clear();
        let mut a = outline[outline.len() - 1];
        for &b in outline {
            if (a.1 > y) != (b.1 > y) {
                cuts.push((a.0 + (y - a.1) * (b.0 - a.0) / (b.1 - a.1)) * scale);
            }
            a = b;
        }
        cuts.sort_by(f32::total_cmp);
        let row = &mut out[line / LINES * size..][..size];
        for &[from, to] in cuts.as_chunks::<2>().0 {
            let (from, to) = (from.max(0.0), to.min(size as f32));
            let mut x = from.floor();
            while x < to {
                let part = to.min(x + 1.0) - from.max(x);
                row[x as usize] += part / LINES as f32;
                x += 1.0;
            }
        }
    }
}

fn mix(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let ch = |s: u32| {
        let (x, y) = (((a >> s) & 0xff) as f32, ((b >> s) & 0xff) as f32);
        ((x + (y - x) * t).round() as u32) << s
    };
    ch(16) | ch(8) | ch(0)
}

/// The mark at `size` x `size` as (0xRRGGBB, alpha 0..=255) per pixel, row by
/// row. The colour is straight (not premultiplied).
fn render(size: usize) -> Vec<(u32, u8)> {
    let g = hint(size);
    let unit = 256.0 / size.max(1) as f32; // grid units per pixel
    let cov = |d: f32| (0.5 - d / unit).clamp(0.0, 1.0);
    let steps = (size / 2).clamp(24, 96);
    let mut fish = vec![0.0; size * size];
    cover(size, &body(g, steps), &mut fish);
    cover(size, &tail(g, steps / 3), &mut fish);
    let eye = polar(g.centre, g.radius - 3.0, HEAD_ANGLE - 1.0);
    let screen = (g.centre.0, g.centre.1 - g.lift);
    let foot = (g.centre.0, g.centre.1 + g.screen.1 + 3.5);
    let ridges = RIDGES.map(|a| {
        (
            polar(g.centre, g.radius + g.head * 0.38, a),
            polar(g.centre, g.radius + g.head * 0.72, a + 3.0),
        )
    });
    let half = 128.0 - g.inset;
    let mut out = Vec::with_capacity(size * size);
    for y in 0..size {
        for x in 0..size {
            let p = ((x as f32 + 0.5) * unit, (y as f32 + 0.5) * unit);
            let a = cov(round_box(p, (128.0, 128.0), (half, half), g.corner));
            if a <= 0.0 {
                out.push((0, 0));
                continue;
            }
            let mut col = mix(TILE_LIGHT, TILE_DEEP, (p.1 + 256.0 - p.0) / 512.0);
            let light = mix(FISH_LIGHT, FISH_SHADE, p.1 / 256.0);
            // Body and tail overlap where they meet.
            col = mix(col, light, fish[y * size + x].min(1.0));
            col = mix(col, SCREEN, cov(round_box(p, screen, g.screen, 7.0)));
            if g.detail {
                col = mix(col, SCREEN, cov(round_box(p, foot, (13.0, 3.5), 3.5)));
                for &(from, to) in &ridges {
                    col = mix(col, INK, cov(stroke(p, from, to, 2.6)));
                }
            }
            col = mix(col, INK, cov(len(p.0 - eye.0, p.1 - eye.1) - g.eye));
            out.push((col, (a * 255.0).round() as u8));
        }
    }
    out
}

/// The app icon as straight (non-premultiplied) RGBA bytes.
pub fn rgba(size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size * size * 4);
    for (col, a) in render(size) {
        out.extend_from_slice(&[(col >> 16) as u8, (col >> 8) as u8, col as u8, a]);
    }
    out
}

pub fn window_icon(size: usize) -> Option<winit::window::Icon> {
    winit::window::Icon::from_rgba(rgba(size), size as u32, size as u32).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corners_are_transparent_and_the_fish_reads() {
        for size in [16, 24, 32, 64, 256] {
            let g = hint(size);
            let px = rgba(size);
            let at = |p: P| {
                let grid = |v: f32| (v / 256.0 * size as f32) as usize;
                let i = (grid(p.1) * size + grid(p.0)) * 4;
                [px[i], px[i + 1], px[i + 2], px[i + 3]]
            };
            let lum = |c: [u8; 4]| c[0] as u32 + c[1] as u32 + c[2] as u32;
            assert_eq!(at((0.0, 0.0))[3], 0, "{size}: the corner is transparent");
            let tile = at((128.0, 240.0));
            assert_eq!(tile[3], 255, "{size}: the tile is opaque");
            // The back, the screen, and the water between them.
            let back = at(polar(g.centre, g.radius, 300.0));
            let screen = at(g.centre);
            let water = at((g.centre.0, g.centre.1 + g.radius));
            assert!(lum(back) > 650, "{size}: the fish is light: {back:?}");
            assert!(lum(screen) > 700, "{size}: the screen is white: {screen:?}");
            for dark in [tile, water] {
                assert!(lum(back) > lum(dark) + 200, "{size}: {back:?} on {dark:?}");
            }
            let eye = at(polar(g.centre, g.radius - 3.0, HEAD_ANGLE - 1.0));
            assert!(
                lum(eye) + 200 < lum(back),
                "{size}: the eye is dark: {eye:?}"
            );
        }
    }

    #[test]
    fn coverage_is_the_area_of_the_outline() {
        // A 100 x 50 unit box off the pixel grid, at 64 px (4 units each).
        let mut out = vec![0.0; 64 * 64];
        let outline = [(10.5, 21.0), (110.5, 21.0), (110.5, 71.0), (10.5, 71.0)];
        cover(64, &outline, &mut out);
        let area: f32 = out.iter().sum();
        assert!((area - 100.0 * 50.0 / 16.0).abs() < 0.01, "{area}");
        // Column 2 spans 8 to 12 units: 1.5 of its 4 units are covered.
        assert!((out[10 * 64 + 2] - 0.375).abs() < 1e-4);
        assert_eq!(out[10 * 64 + 1], 0.0);
        // Outlines past the edges are cut off, not wrapped or a panic.
        cover(
            8,
            &[(-50.0, -50.0), (400.0, -50.0), (400.0, 400.0)],
            &mut out,
        );
    }
}
