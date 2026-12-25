//! Speed of the picture paths, without a server or a window (RDP-121).
//!
//! `cargo run --release -p rdp-proto --example perf [-- picture.bgra W H]`
//!
//! The optional picture (raw BGRA, rows top-down) is what the bulk
//! decompression and the host's encoders work on; without it a synthetic
//! desktop is used. Every line is the best of many runs: other programs on
//! the PC only ever make a run slower.

use std::hint::black_box;
use std::time::{Duration, Instant};

use rdp::Framebuffer;
use rdp::codec::{planar, planar_enc};
use rdp::dvc::DvcOut;
use rdp::gfx::h264::{H264Decoder, Yuv420Frame};
use rdp::gfx::rfx_msg::RfxDecoder;
use rdp::gfx::zgfx::Zgfx;
use rdp::gfx::{GraphicsChannel, graphics};
use rdp::server::Tile;
use rdp::server_ext::bitmap::{BitmapOptions, encode_bitmap_updates};

/// Time spent on each measurement.
const BUDGET: Duration = Duration::from_millis(1500);
const TILE: u16 = 64;

/// The best time of one call of `f`.
fn best(mut f: impl FnMut()) -> Duration {
    let end = Instant::now() + BUDGET;
    let mut best = Duration::MAX;
    loop {
        let t = Instant::now();
        f();
        let took = t.elapsed();
        best = best.min(took);
        if Instant::now() >= end {
            return best;
        }
    }
}

fn line(name: &str, took: Duration, note: &str) {
    println!("{name:<44} {:>8.2} ms  {note}", took.as_secs_f64() * 1e3);
}

fn mb_per_s(bytes: usize, took: Duration) -> String {
    format!("{:.0} MB/s", bytes as f64 / 1e6 / took.as_secs_f64())
}

/// A decoder that returns the same picture again, as the platform's does
/// after the hardware decoded it.
struct Canned(Vec<Yuv420Frame>);

impl H264Decoder for Canned {
    fn decode(&mut self, _: &[u8]) -> rdp::Result<Option<Yuv420Frame>> {
        Ok(self.0.pop())
    }

    fn recycle(&mut self, frame: Yuv420Frame) {
        self.0.push(frame);
    }
}

fn yuv(w: usize, h: usize, seed: usize) -> Yuv420Frame {
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    Yuv420Frame {
        width: w,
        height: h,
        y: (0..w * h).map(|i| (i * 7 + i / w + seed) as u8).collect(),
        uv: (0..2 * cw * ch).map(|i| (i * 3 + seed) as u8).collect(),
        y_stride: w,
        uv_stride: 2 * cw,
        ..Default::default()
    }
}

fn pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(8 + body.len());
    p.extend(cmd.to_le_bytes());
    p.extend(0u16.to_le_bytes());
    p.extend((8 + body.len() as u32).to_le_bytes());
    p.extend(body);
    p
}

fn le16(v: &[usize]) -> Vec<u8> {
    v.iter().flat_map(|&x| (x as u16).to_le_bytes()).collect()
}

fn le32(v: &[usize]) -> Vec<u8> {
    v.iter().flat_map(|&x| (x as u32).to_le_bytes()).collect()
}

/// RFX_AVC420_BITMAP_STREAM (MS-RDPEGFX 2.2.4.4) with one region.
fn avc420(w: usize, h: usize) -> Vec<u8> {
    let mut s = le32(&[1]);
    s.extend(le16(&[0, 0, w, h]));
    s.extend([22, 100]);
    s.extend([0, 0, 0, 1]);
    s
}

/// RDPGFX_WIRE_TO_SURFACE_PDU_1 (2.2.2.1) for the whole surface.
fn wire(codec: u16, w: usize, h: usize, data: &[u8]) -> Vec<u8> {
    let mut b = le16(&[1, codec as usize]);
    b.push(0x20);
    b.extend(le16(&[0, 0, w, h]));
    b.extend(le32(&[data.len()]));
    b.extend(data);
    pdu(0x0001, &b)
}

/// A graphics channel with one mapped surface of `w` x `h`.
fn channel(w: usize, h: usize, frames: Vec<Yuv420Frame>) -> (GraphicsChannel, rdp::gfx::GfxHandle) {
    let (mut c, handle) = graphics(Some(Box::new(Canned(frames))));
    let mut reset = le32(&[w, h, 0]);
    reset.resize(332, 0);
    let mut create = le16(&[1, w, h]);
    create.push(0x20);
    let mut map = le16(&[1, 0]);
    map.extend(le32(&[0, 0]));
    let mut out = DvcOut::default();
    for p in [pdu(0x000E, &reset), pdu(0x0009, &create), pdu(0x000F, &map)] {
        c.handle(&p, &mut out).unwrap();
    }
    (c, handle)
}

fn h264(w: usize, h: usize) {
    let end = pdu(0x000C, &le32(&[1]));
    let mut fb = Framebuffer::new(w, h);
    let mut damage = Vec::new();
    let one = avc420(w, h);
    let mut both = le32(&[one.len()]);
    both.extend(&one);
    both.extend(&one);
    for (name, codec, data) in [
        ("AVC420", 0x000Bu16, &one),
        ("AVC444", 0x000E, &both),
        ("AVC444v2", 0x000F, &both),
    ] {
        let (mut c, handle) = channel(w, h, (0..3).map(|i| yuv(w, h, i)).collect());
        let msg = wire(codec, w, h, data);
        let mut out = DvcOut::default();
        let took = best(|| {
            c.handle(&msg, &mut out).unwrap();
        });
        line(&format!("{name} colour conversion {w}x{h}"), took, "");
        if codec == 0x000B {
            let took = best(|| {
                c.handle(&msg, &mut out).unwrap();
                c.handle(&end, &mut out).unwrap();
                damage.clear();
                handle.present(&mut fb, &mut damage);
            });
            line(&format!("{name} conversion + present {w}x{h}"), took, "");
        }
        out.take();
    }
}

struct BitWriter(Vec<u8>, u32);

impl BitWriter {
    fn put(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            if self.1.is_multiple_of(8) {
                self.0.push(0);
            }
            let bit = (v >> i & 1) as u8;
            *self.0.last_mut().unwrap() |= bit << (7 - self.1 % 8);
            self.1 += 1;
        }
    }
}

/// A plain ZGFX encoder (MS-RDPEGFX 3.1.9.1.2): literals, and matches at the
/// last place the next four bytes were seen.
fn zgfx_encode(data: &[u8]) -> Vec<u8> {
    const TOKENS: [(u32, u32, u32, u32); 11] = [
        (0b10001, 5, 5, 0),
        (0b10010, 5, 7, 32),
        (0b10011, 5, 9, 160),
        (0b10100, 5, 10, 672),
        (0b10101, 5, 12, 1696),
        (0b101100, 6, 14, 5792),
        (0b101101, 6, 15, 22176),
        (0b1011100, 7, 18, 54944),
        (0b1011101, 7, 20, 317088),
        (0b10111100, 8, 20, 1365664),
        (0b10111101, 8, 21, 2414240),
    ];
    const SEGMENT: usize = 65_535;
    let segments = data.len().div_ceil(SEGMENT);
    let mut msg = vec![0xE1];
    msg.extend((segments as u16).to_le_bytes());
    msg.extend((data.len() as u32).to_le_bytes());
    let mut seen = vec![usize::MAX; 1 << 16];
    let hash = |p: usize| {
        let v = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
        (v.wrapping_mul(0x9E37_79B1) >> 16) as usize
    };
    for s in 0..segments {
        let end = ((s + 1) * SEGMENT).min(data.len());
        let mut p = s * SEGMENT;
        let mut w = BitWriter(Vec::new(), 0);
        while p < end {
            let mut len = 0;
            let mut dist = 0;
            if p + 4 <= data.len() {
                let q = std::mem::replace(&mut seen[hash(p)], p);
                if q != usize::MAX && p - q < 2_400_000 {
                    dist = p - q;
                    while p + len < end && data[q + len] == data[p + len] {
                        len += 1;
                    }
                }
            }
            if len < 4 {
                w.put(0, 1);
                w.put(u32::from(data[p]), 8);
                p += 1;
                continue;
            }
            let t = TOKENS.iter().rfind(|t| dist as u32 >= t.3).unwrap();
            w.put(t.0, t.1);
            w.put(dist as u32 - t.3, t.2);
            let k = len.ilog2();
            for _ in 0..k - 1 {
                w.put(1, 1);
            }
            w.put(0, 1);
            w.put(len as u32 - (1 << k), k);
            p += len;
        }
        let unused = (8 - w.1 % 8) % 8;
        msg.extend((w.0.len() as u32 + 2).to_le_bytes());
        msg.push(0x24);
        msg.extend(&w.0);
        msg.push(unused as u8);
    }
    msg
}

fn synthetic(w: usize, h: usize) -> Vec<u8> {
    let mut px = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        for x in 0..w {
            // Flat panels with lines of text-like marks.
            let panel = if x < w / 5 { 0x22 } else { 0xF4 };
            let ink = y % 20 > 5 && y % 20 < 16 && (x * 31 + y / 20 * 17) % 13 < 5 && x % 200 < 150;
            let v = if ink {
                0x80u8.wrapping_add((x * y) as u8)
            } else {
                panel
            };
            px.extend([v, v, v.wrapping_add(4), 0xFF]);
        }
    }
    px
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (px, w, h) = match args.as_slice() {
        [file, w, h] => (
            std::fs::read(file).expect("read the picture"),
            w.parse().expect("width"),
            h.parse().expect("height"),
        ),
        _ => (synthetic(1920, 1080), 1920usize, 1080usize),
    };
    assert_eq!(px.len(), w * h * 4, "BGRA of {w}x{h}");

    println!("client: H.264 pictures (decoded by the platform) to the screen copy");
    h264(1920, 1080);
    h264(3840, 2160);

    println!("client: bulk decompression and tile codecs, picture {w}x{h}");
    let packed = zgfx_encode(&px);
    let took = best(|| {
        black_box(Zgfx::new().decompress(black_box(&packed)).unwrap());
    });
    line(
        "ZGFX, compressed",
        took,
        &format!(
            "{} out, {} in",
            mb_per_s(px.len(), took),
            mb_per_s(packed.len(), took)
        ),
    );
    assert_eq!(Zgfx::new().decompress(&packed).unwrap(), px);
    let mut raw = vec![0xE1];
    let chunks: Vec<&[u8]> = px.chunks(65_535).collect();
    raw.extend((chunks.len() as u16).to_le_bytes());
    raw.extend((px.len() as u32).to_le_bytes());
    for c in chunks {
        raw.extend((c.len() as u32 + 1).to_le_bytes());
        raw.push(0x04);
        raw.extend(c);
    }
    let took = best(|| {
        black_box(Zgfx::new().decompress(black_box(&raw)).unwrap());
    });
    line(
        "ZGFX, stored (H.264 and other packed data)",
        took,
        &mb_per_s(px.len(), took),
    );

    let message = include_bytes!("../src/gfx/testdata/rfx_message.bin");
    let mut tiles = 0;
    let took = best(|| {
        let mut d = RfxDecoder::new();
        tiles = d
            .decode(black_box(message))
            .unwrap()
            .iter()
            .map(|f| f.tiles.len())
            .sum::<usize>();
    });
    let per = took.as_secs_f64() / tiles.max(1) as f64;
    line(
        "RemoteFX tiles",
        took,
        &format!("{tiles} tiles, {:.0} us each", per * 1e6),
    );

    let cells: Vec<Tile> = (0..h as u16)
        .step_by(TILE.into())
        .flat_map(|y| (0..w as u16).step_by(TILE.into()).map(move |x| (x, y)))
        .map(|(x, y)| Tile {
            pixels: &px,
            stride: w * 4,
            image_width: w as u16,
            image_height: h as u16,
            x,
            y,
            w: TILE,
            h: TILE,
        })
        .collect();
    let packed: Vec<(Vec<u8>, usize, usize)> = cells
        .iter()
        .map(|t| {
            let (tw, th) = (
                usize::from(t.w).min(w - usize::from(t.x)),
                usize::from(t.h).min(h - usize::from(t.y)),
            );
            let at = usize::from(t.y) * t.stride + usize::from(t.x) * 4;
            (planar_enc::encode_bgra(&px[at..], t.stride, tw, th), tw, th)
        })
        .collect();
    let took = best(|| {
        for (d, tw, th) in &packed {
            black_box(planar::decode(black_box(d), *tw, *th).unwrap());
        }
    });
    line(
        "planar decode, whole picture",
        took,
        &mb_per_s(px.len(), took),
    );

    println!("host: the whole picture {w}x{h} for the network");
    let size = |pdus: &[Vec<u8>]| pdus.iter().map(Vec::len).sum::<usize>();
    for (name, planar_rle, skip_alpha) in [
        ("uncompressed", false, true),
        ("planar", true, true),
        ("planar with an alpha plane", true, false),
    ] {
        let opts = BitmapOptions {
            planar_rle,
            skip_alpha,
            ..BitmapOptions::default()
        };
        let mut bytes = 0;
        let took = best(|| {
            bytes = size(&encode_bitmap_updates(black_box(&cells), opts).unwrap());
        });
        line(name, took, &format!("{:.2} MB", bytes as f64 / 1e6));
    }
}
