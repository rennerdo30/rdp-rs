//! Random ZGFX streams against a plain model of the history: matches that
//! reach into earlier messages, cross from the ring into the message being
//! decoded, repeat themselves and wrap around the ring's end.

use super::zgfx::{HISTORY_SIZE, PACKET_COMPRESSED, SEGMENTED_MULTIPART, Zgfx};

/// xorshift32: random, but the same in every run.
struct Random(u32);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0 as usize % n
    }
}

/// Bits most significant first.
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    used: usize,
}

impl BitWriter {
    fn put(&mut self, value: usize, bits: usize) {
        for i in (0..bits).rev() {
            if self.used.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let bit = (value >> i & 1) as u8;
            *self.bytes.last_mut().unwrap() |= bit << (7 - self.used % 8);
            self.used += 1;
        }
    }

    /// The match tokens of 3.1.9.1.2.3: (prefix, its bits, value bits, base).
    fn distance(&mut self, d: usize) {
        const TOKENS: [(usize, usize, usize, usize); 11] = [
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
        let &(prefix, len, bits, base) = TOKENS.iter().rfind(|t| d >= t.3).unwrap();
        self.put(prefix, len);
        self.put(d - base, bits);
    }

    fn length(&mut self, n: usize) {
        if n == 3 {
            return self.put(0, 1);
        }
        let k = n.ilog2() as usize;
        self.put((1 << (k - 1)) - 1, k - 1);
        self.put(0, 1);
        self.put(n - (1 << k), k);
    }

    /// The segment: header, bits, trailer.
    fn segment(self) -> Vec<u8> {
        let unused = (8 - self.used % 8) % 8;
        let mut s = vec![PACKET_COMPRESSED | 4];
        s.extend(self.bytes);
        s.push(unused as u8);
        s
    }
}

fn message(segments: &[Vec<u8>], total: usize) -> Vec<u8> {
    let mut m = vec![SEGMENTED_MULTIPART];
    m.extend((segments.len() as u16).to_le_bytes());
    m.extend((total as u32).to_le_bytes());
    for s in segments {
        m.extend((s.len() as u32).to_le_bytes());
        m.extend(s);
    }
    m
}

#[test]
fn random_streams_match_a_plain_history() {
    let mut r = Random(0x6C07_8965);
    let mut z = Zgfx::new();
    // Everything ever decoded: the history without a ring.
    let mut all: Vec<u8> = Vec::new();
    // Over two and a half times the ring, so it wraps more than once.
    while all.len() < HISTORY_SIZE * 5 / 2 {
        let start = all.len();
        let mut segments = Vec::new();
        for _ in 0..1 + r.below(4) {
            let mut w = BitWriter::default();
            let from = all.len();
            while all.len() - from < 50_000 {
                let reach = all.len().min(HISTORY_SIZE);
                if reach == 0 || r.below(4) == 0 {
                    let b = r.below(256);
                    w.put(b, 9);
                    all.push(b as u8);
                    continue;
                }
                // Near, anywhere, just before this message, or the oldest.
                let d = match r.below(4) {
                    0 => 1 + r.below(reach.min(40)),
                    1 => 1 + r.below(reach),
                    2 => (all.len() - start + r.below(50)).clamp(1, reach),
                    _ => reach - r.below(reach.min(20)),
                };
                let longest = if r.below(20) == 0 { 12_000 } else { 60 };
                let n = 3 + r.below(longest);
                w.distance(d);
                w.length(n);
                for _ in 0..n {
                    all.push(all[all.len() - d]);
                }
            }
            segments.push(w.segment());
        }
        let out = z
            .decompress(&message(&segments, all.len() - start))
            .unwrap();
        assert!(out == all[start..], "message at {start} differs");
    }
}

#[test]
fn a_failed_message_still_counts_as_history() {
    let mut z = Zgfx::new();
    // "ABC", then a reserved token.
    let mut w = BitWriter::default();
    for b in *b"ABC" {
        w.put(b.into(), 9);
    }
    w.put(0b10000, 5);
    w.put(0, 8);
    assert!(z.decompress(&message(&[w.segment()], 3)).is_err());
    let mut w = BitWriter::default();
    w.distance(3);
    w.length(3);
    assert_eq!(z.decompress(&message(&[w.segment()], 3)).unwrap(), b"ABC");
    // Four back is before the first byte ever decoded... of six.
    let mut w = BitWriter::default();
    w.distance(7);
    w.length(3);
    assert!(z.decompress(&message(&[w.segment()], 3)).is_err());
}
