//! Session recording: the session's picture (and optional AAC audio) as an
//! MP4 file (H.264 video, optional AAC audio), written with Media Foundation's
//! sink writer, the encoders that ship with Windows and its MP4 container.
//!
//! The session worker only hands pictures over ([`Recorder::frame`]: one copy
//! into a two-buffer mailbox, newest wins, never a wait on the encoder) and
//! optional PCM waves over ([`Recorder::audio_tap`]: bounded non-blocking
//! channel). The recorder's own thread converts pictures to NV12 and audio to
//! 48 kHz stereo PCM, encoding both onto the same monotonic clock timeline.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rdp::rdpsnd::PcmFormat;

use crate::audio::AudioTapFn;

/// Frame rate when the caller has no preference.
pub const DEFAULT_FPS: u32 = 15;

/// Bounded capacity of the audio chunk queue from the session worker to the
/// recorder thread (`~2-3 s` of 40 ms waves).
const AUDIO_CHANNEL_CAP: usize = 64;

/// Output AAC / input PCM stream parameters for the MP4 audio track.
const AUDIO_SAMPLE_RATE: u32 = 48_000;
const AUDIO_CHANNELS: u32 = 2;
const AUDIO_BITS: u32 = 16;
const AUDIO_BLOCK_ALIGN: u32 = AUDIO_CHANNELS * (AUDIO_BITS / 8);
const AUDIO_PCM_AVG_BYTES_PER_SEC: u32 = AUDIO_SAMPLE_RATE * AUDIO_BLOCK_ALIGN;
/// 128 kbps AAC-LC output bitrate in bytes per second.
const AUDIO_AAC_AVG_BYTES_PER_SEC: u32 = 16_000;
/// AAC-LC Level 2 profile/level indication (stereo up to 48 kHz).
const AUDIO_AAC_PROFILE_LEVEL: u32 = 0x29;

/// What a finished recording holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingInfo {
    pub path: PathBuf,
    /// Length of the video timeline.
    pub duration: Duration,
    /// Encoded frames (a catch-up after a stall is one longer frame).
    pub frames: u64,
    /// File size after finalisation.
    pub bytes: u64,
}

/// A picture handed from the session to the encoder thread.
#[derive(Default)]
struct Picture {
    width: usize,
    height: usize,
    pixels: Vec<u32>,
}

/// Hand-off between the session and the encoder thread. Two picture buffers
/// circulate: the encoder's current one, and one that is either `pending`
/// (newest, not yet taken) or `spare` (free for the next copy).
#[derive(Default)]
struct Mailbox {
    pending: Option<Picture>,
    spare: Option<Picture>,
    /// Pictures overwritten before the encoder took them.
    dropped: u64,
}

struct AudioChunk {
    format: PcmFormat,
    at: Instant,
    samples: Vec<u8>,
}

fn lock(m: &Mutex<Mailbox>) -> std::sync::MutexGuard<'_, Mailbox> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A running recording. Dropping it finishes the file too (and waits for
/// that); [`Recorder::finish`] also reports what was written.
pub struct Recorder {
    mailbox: Arc<Mutex<Mailbox>>,
    audio_tx: Option<SyncSender<AudioChunk>>,
    audio_dropped: Arc<AtomicU64>,
    /// Dropped to tell the encoder thread to finish.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<Result<RecordingInfo, String>>>,
}

impl Recorder {
    /// Creates `path` (replacing a file there) and starts encoding
    /// `width`x`height` at `fps` frames per second (video-only). Fails when
    /// Media Foundation, the H.264 encoder or the file cannot be set up.
    pub fn start(path: &Path, width: u32, height: u32, fps: u32) -> Result<Recorder, String> {
        Self::start_with_audio(path, width, height, fps, false)
    }

    /// Like [`Recorder::start`], optionally adding an AAC audio track fed
    /// through [`Recorder::audio_tap`]. Falls back gracefully to video-only if
    /// AAC Media Foundation setup is unavailable.
    pub fn start_with_audio(
        path: &Path,
        width: u32,
        height: u32,
        fps: u32,
        audio: bool,
    ) -> Result<Recorder, String> {
        if width == 0 || height == 0 || width > 8192 || height > 8192 {
            return Err(format!("cannot record a {width}x{height} picture"));
        }
        let fps = fps.clamp(1, 60);
        // H.264 4:2:0 needs even sizes; an odd edge gets one black line.
        let (w, h) = ((width as usize + 1) & !1, (height as usize + 1) & !1);
        let mailbox = Arc::new(Mutex::new(Mailbox::default()));
        let (stop, stopped) = mpsc::channel();
        let (ready_tx, ready) = mpsc::sync_channel(1);
        let (audio_tx, audio_rx) = mpsc::sync_channel(AUDIO_CHANNEL_CAP);
        let audio_dropped = Arc::new(AtomicU64::new(0));
        let (mb, path, ad) = (
            mailbox.clone(),
            path.to_path_buf(),
            Arc::clone(&audio_dropped),
        );
        let thread = std::thread::Builder::new()
            .name("rdp-recorder".into())
            .spawn(move || {
                let sink = match sink::Sink::create(&path, w, h, fps, audio) {
                    Ok(s) => {
                        let has_audio = s.has_audio();
                        let _ = ready_tx.send(Ok(has_audio));
                        s
                    }
                    Err(e) => {
                        // The sink writer creates the file before it fails
                        // on the encoder; leave no empty file behind.
                        if std::fs::metadata(&path).is_ok_and(|m| m.len() == 0) {
                            let _ = std::fs::remove_file(&path);
                        }
                        let _ = ready_tx.send(Err(e.clone()));
                        return Err(e);
                    }
                };
                encode(sink, &mb, &audio_rx, &ad, &stopped, fps, w, h, path)
            })
            .map_err(|e| format!("cannot start the recorder thread: {e}"))?;
        match ready.recv() {
            Ok(Ok(has_audio)) => Ok(Recorder {
                mailbox,
                audio_tx: has_audio.then_some(audio_tx),
                audio_dropped,
                stop: Some(stop),
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err("the recorder thread ended during setup".into())
            }
        }
    }

    /// Returns a non-blocking audio tap forwarding `rdpsnd` PCM waves into
    /// this recording's AAC stream, or `None` when video-only.
    pub fn audio_tap(&self) -> Option<AudioTapFn> {
        let tx = self.audio_tx.as_ref()?.clone();
        let dropped = Arc::clone(&self.audio_dropped);
        Some(Arc::new(move |format: &PcmFormat, samples: &[u8]| {
            if samples.is_empty() {
                return;
            }
            let chunk = AudioChunk {
                format: *format,
                at: Instant::now(),
                samples: samples.to_vec(),
            };
            match tx.try_send(chunk) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }))
    }

    /// Hands the session's current picture to the encoder: one copy into a
    /// free buffer, replacing a picture the encoder has not taken yet. Never
    /// waits for the encoder; a picture of another size is letterboxed there.
    pub fn frame(&mut self, fb: &rdp::Framebuffer) {
        let n = fb.width * fb.height;
        if n == 0 || fb.pixels.len() < n {
            return;
        }
        let mut pic = {
            let mut m = lock(&self.mailbox);
            match m.pending.take() {
                Some(p) => {
                    m.dropped += 1;
                    p
                }
                None => m.spare.take().unwrap_or_default(),
            }
        };
        pic.width = fb.width;
        pic.height = fb.height;
        pic.pixels.clear();
        pic.pixels.extend_from_slice(&fb.pixels[..n]);
        lock(&self.mailbox).pending = Some(pic);
    }

    /// Stops recording, writes the file's index and reports the result.
    pub fn finish(mut self) -> Result<RecordingInfo, String> {
        self.stop_thread()
            .unwrap_or_else(|| Err("recorder already finished".into()))
    }

    fn stop_thread(&mut self) -> Option<Result<RecordingInfo, String>> {
        self.audio_tx = None;
        drop(self.stop.take());
        let t = self.thread.take()?;
        Some(
            t.join()
                .unwrap_or_else(|_| Err("the recorder thread panicked".into())),
        )
    }

    #[cfg(test)]
    pub(crate) fn test_with_audio_tap() -> (Recorder, TestAudioRx) {
        let (tx, rx) = mpsc::sync_channel(AUDIO_CHANNEL_CAP);
        let rec = Recorder {
            mailbox: Arc::new(Mutex::new(Mailbox::default())),
            audio_tx: Some(tx),
            audio_dropped: Arc::new(AtomicU64::new(0)),
            stop: None,
            thread: None,
        };
        (rec, TestAudioRx(rx))
    }
}

#[cfg(test)]
pub(crate) struct TestAudioRx(Receiver<AudioChunk>);

#[cfg(test)]
impl TestAudioRx {
    pub(crate) fn recv_count(&self) -> usize {
        let mut n = 0;
        while self.0.try_recv().is_ok() {
            n += 1;
        }
        n
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(Err(e)) = self.stop_thread() {
            rdp::trace!("recording failed: {e}");
        }
    }
}

/// The encoder thread: one frame per slot of the fixed-rate timeline, from
/// the newest picture, plus any incoming audio waves on the same monotonic
/// start timeline, until the recorder is stopped.
#[allow(clippy::too_many_arguments)]
fn encode(
    mut sink: sink::Sink,
    mailbox: &Mutex<Mailbox>,
    audio_rx: &Receiver<AudioChunk>,
    audio_dropped: &AtomicU64,
    stop: &Receiver<()>,
    fps: u32,
    w: usize,
    h: usize,
    path: PathBuf,
) -> Result<RecordingInfo, String> {
    let mut pacer = Pacer::new(fps);
    let mut current: Option<Picture> = None;
    let mut nv12 = vec![16u8; w * h];
    nv12.resize(w * h * 3 / 2, 128); // black until the first picture
    let mut canvas = Vec::new();
    let mut frames = 0u64;
    let mut result = Ok(());
    let has_audio = sink.has_audio();
    let mut converter = PcmConverter::default();
    let mut pcm_buf = Vec::new();
    let mut timeline = AudioTimeline::default();
    let start = Instant::now();
    loop {
        let stopping = !matches!(
            stop.recv_timeout(pacer.wait(start.elapsed())),
            Err(RecvTimeoutError::Timeout)
        );
        if has_audio {
            while let Ok(chunk) = audio_rx.try_recv() {
                pcm_buf.clear();
                converter.push(&chunk.format, &chunk.samples, &mut pcm_buf);
                if !pcm_buf.is_empty() {
                    let elapsed = chunk.at.saturating_duration_since(start);
                    if let Err(e) =
                        timeline.write_chunk(elapsed, &pcm_buf, |b, t, d| sink.write_audio(b, t, d))
                    {
                        result = Err(e);
                        break;
                    }
                }
            }
            if result.is_err() {
                break;
            }
        }
        if let Some((time, duration)) = pacer.due(start.elapsed()) {
            let fresh = take_newest(mailbox, &mut current);
            if let Some(p) = current.as_ref().filter(|_| fresh) {
                if (p.width, p.height) == (w, h) {
                    bgrx_to_nv12(&p.pixels, w, w, h, &mut nv12);
                } else {
                    letterbox(p, w, h, &mut canvas);
                    bgrx_to_nv12(&canvas, w, w, h, &mut nv12);
                }
            }
            if let Err(e) = sink.write(&nv12, time, duration) {
                result = Err(e);
                break;
            }
            frames += 1;
            if has_audio
                && let Err(e) = timeline.pad_idle(pacer.end(), |b, t, d| sink.write_audio(b, t, d))
            {
                result = Err(e);
                break;
            }
        }
        if stopping {
            break;
        }
    }
    if has_audio && result.is_ok() {
        while let Ok(chunk) = audio_rx.try_recv() {
            pcm_buf.clear();
            converter.push(&chunk.format, &chunk.samples, &mut pcm_buf);
            if !pcm_buf.is_empty() {
                let elapsed = chunk.at.saturating_duration_since(start);
                if let Err(e) =
                    timeline.write_chunk(elapsed, &pcm_buf, |b, t, d| sink.write_audio(b, t, d))
                {
                    result = Err(e);
                    break;
                }
            }
        }
        if result.is_ok() {
            pcm_buf.clear();
            converter.flush(&mut pcm_buf);
            if !pcm_buf.is_empty() {
                let end_dur = Duration::from_nanos(pacer.end().max(0) as u64 * 100);
                result =
                    timeline.write_chunk(end_dur, &pcm_buf, |b, t, d| sink.write_audio(b, t, d));
            }
        }
        if result.is_ok() {
            result = timeline.finish_to(pacer.end(), |b, t, d| sink.write_audio(b, t, d));
        }
    }
    let finalized = sink.finish();
    result?;
    finalized?;
    let dropped = lock(mailbox).dropped;
    let audio_dropped = audio_dropped.load(Ordering::Relaxed);
    if has_audio {
        rdp::trace!(
            "recording: {frames} frames, {dropped} pictures replaced, {audio_dropped} audio chunks dropped"
        );
    } else {
        rdp::trace!("recording: {frames} frames, {dropped} pictures replaced before encoding");
    }
    let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok(RecordingInfo {
        path,
        duration: Duration::from_nanos(pacer.end() as u64 * 100),
        frames,
        bytes,
    })
}

/// Encoder side of the mailbox: makes a waiting picture `current` and gives
/// the old buffer back as the spare. False when nothing new arrived.
fn take_newest(mailbox: &Mutex<Mailbox>, current: &mut Option<Picture>) -> bool {
    let mut m = lock(mailbox);
    match m.pending.take() {
        Some(p) => {
            m.spare = current.replace(p);
            true
        }
        None => false,
    }
}

/// Pure-Rust streaming PCM converter & linear resampler turning any supported
/// [`PcmFormat`] (8-bit unsigned or 16-bit signed LE, 1+ channels, any sample
/// rate) into 48 kHz stereo 16-bit signed LE PCM.
#[derive(Default)]
struct PcmConverter {
    format: Option<PcmFormat>,
    /// Rational input phase accumulator in units of `1 / AUDIO_SAMPLE_RATE`.
    phase_num: i64,
    /// Last decoded stereo frame from the previous chunk for cross-chunk
    /// linear interpolation.
    prev: Option<[i16; 2]>,
    /// Reusable scratch buffer holding decoded stereo frames of one chunk.
    stereo: Vec<[i16; 2]>,
}

impl PcmConverter {
    fn reset(&mut self, format: Option<PcmFormat>) {
        self.format = format;
        self.phase_num = 0;
        self.prev = None;
    }

    fn emit_frame(frame: [i16; 2], out: &mut Vec<u8>) {
        out.extend_from_slice(&frame[0].to_le_bytes());
        out.extend_from_slice(&frame[1].to_le_bytes());
    }

    fn lerp_frame(a: [i16; 2], b: [i16; 2], num: i64, den: i64) -> [i16; 2] {
        let t = num as f64 / den as f64;
        let ch = |x: i16, y: i16| -> i16 {
            let v = f64::from(x) + (f64::from(y) - f64::from(x)) * t;
            v.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
        };
        [ch(a[0], b[0]), ch(a[1], b[1])]
    }

    /// Converts and appends `samples` (in `format`) as 48 kHz stereo `i16` LE
    /// PCM to `out`. Invalid formats or incomplete trailing bytes are ignored.
    fn push(&mut self, format: &PcmFormat, samples: &[u8], out: &mut Vec<u8>) {
        if format.channels == 0 || format.sample_rate == 0 || !matches!(format.bits, 8 | 16) {
            return;
        }
        let bps = usize::from(format.bits / 8);
        let align = usize::from(format.channels) * bps;
        let frame_count = samples.len() / align;
        if frame_count == 0 {
            return;
        }
        if self.format != Some(*format) {
            self.reset(Some(*format));
        }

        if format.sample_rate == AUDIO_SAMPLE_RATE && format.channels == 2 && format.bits == 16 {
            out.extend_from_slice(&samples[..frame_count * 4]);
            return;
        }

        self.stereo.clear();
        self.stereo.reserve(frame_count);
        for frame_idx in 0..frame_count {
            let base = frame_idx * align;
            let sample_at = |ch: usize| -> i16 {
                let off = base + ch * bps;
                if format.bits == 8 {
                    ((i32::from(samples[off]) - 128) << 8) as i16
                } else {
                    i16::from_le_bytes([samples[off], samples[off + 1]])
                }
            };
            let pair = if format.channels == 1 {
                let s = sample_at(0);
                [s, s]
            } else {
                [sample_at(0), sample_at(1)]
            };
            self.stereo.push(pair);
        }

        if format.sample_rate == AUDIO_SAMPLE_RATE {
            out.reserve(frame_count * 4);
            for &frame in &self.stereo {
                Self::emit_frame(frame, out);
            }
            self.prev = self.stereo.last().copied();
            return;
        }

        const DEN: i64 = AUDIO_SAMPLE_RATE as i64;
        let rate = i64::from(format.sample_rate);
        let n = self.stereo.len();
        let limit = (n as i64 - 1) * DEN;
        while self.phase_num <= limit {
            let frame = if self.phase_num < 0 {
                let prev = self.prev.unwrap_or(self.stereo[0]);
                Self::lerp_frame(prev, self.stereo[0], self.phase_num + DEN, DEN)
            } else {
                let idx = (self.phase_num / DEN) as usize;
                let rem = self.phase_num % DEN;
                if rem == 0 {
                    self.stereo[idx]
                } else {
                    Self::lerp_frame(self.stereo[idx], self.stereo[idx + 1], rem, DEN)
                }
            };
            Self::emit_frame(frame, out);
            self.phase_num += rate;
        }
        self.phase_num -= n as i64 * DEN;
        self.prev = Some(self.stereo[n - 1]);
    }

    /// Emits any trailing fractional sample held across the last chunk boundary
    /// and resets the converter state.
    fn flush(&mut self, out: &mut Vec<u8>) {
        if let (Some(fmt), Some(prev)) = (self.format, self.prev) {
            let rate = i64::from(fmt.sample_rate);
            if fmt.sample_rate != AUDIO_SAMPLE_RATE && rate > 0 {
                while self.phase_num < 0 {
                    Self::emit_frame(prev, out);
                    self.phase_num += rate;
                }
            }
        }
        self.reset(None);
    }
}

/// Synchronizes 48 kHz stereo PCM waves onto the same monotonic `Start` clock
/// timeline as video frames, inserting silence only when the stream gaps or
/// sits idle so back-to-back waves stay continuous.
#[derive(Default)]
struct AudioTimeline {
    frames_written: u64,
    silence: Vec<u8>,
}

impl AudioTimeline {
    /// Allowed jitter between incoming wave arrival timestamps and continuous
    /// playback position before inserting silence (150 ms at 48 kHz).
    const JITTER_FRAMES: u64 = 7_200;
    /// Maximum lag behind the video clock while idle before padding silence
    /// (200 ms at 48 kHz).
    const IDLE_LAG_FRAMES: u64 = 9_600;
    /// Slack kept behind real time during idle padding (100 ms at 48 kHz) so
    /// slightly delayed waves still land without silence gaps.
    const IDLE_SLACK_FRAMES: u64 = 4_800;
    /// Chunk size for silence writes (100 ms at 48 kHz).
    const SILENCE_CHUNK_FRAMES: usize = 4_800;
    /// Minimum audio duration (1024 samples = 1 AAC frame) written on finish.
    const MIN_AAC_FRAMES: u64 = 1_024;

    fn time_hns(frames: u64) -> i64 {
        (u128::from(frames) * 10_000_000 / u128::from(AUDIO_SAMPLE_RATE)) as i64
    }

    fn target_frame(elapsed: Duration) -> u64 {
        (elapsed.as_nanos() * u128::from(AUDIO_SAMPLE_RATE) / 1_000_000_000) as u64
    }

    fn pad_silence_to<F>(&mut self, target_frame: u64, write_fn: &mut F) -> Result<(), String>
    where
        F: FnMut(&[u8], i64, i64) -> Result<(), String>,
    {
        while self.frames_written < target_frame {
            let remaining = (target_frame - self.frames_written) as usize;
            let chunk_frames = remaining.min(Self::SILENCE_CHUNK_FRAMES);
            let bytes = chunk_frames * AUDIO_BLOCK_ALIGN as usize;
            if self.silence.len() < bytes {
                self.silence.resize(bytes, 0);
            }
            let start = Self::time_hns(self.frames_written);
            let end = Self::time_hns(self.frames_written + chunk_frames as u64);
            write_fn(&self.silence[..bytes], start, end - start)?;
            self.frames_written += chunk_frames as u64;
        }
        Ok(())
    }

    fn write_chunk<F>(
        &mut self,
        elapsed: Duration,
        pcm_48k_stereo: &[u8],
        mut write_fn: F,
    ) -> Result<(), String>
    where
        F: FnMut(&[u8], i64, i64) -> Result<(), String>,
    {
        let align = AUDIO_BLOCK_ALIGN as usize;
        let frames = pcm_48k_stereo.len() / align;
        if frames == 0 {
            return Ok(());
        }
        let target = Self::target_frame(elapsed);
        if target > self.frames_written + Self::JITTER_FRAMES {
            self.pad_silence_to(target, &mut write_fn)?;
        }
        let start = Self::time_hns(self.frames_written);
        let end = Self::time_hns(self.frames_written + frames as u64);
        write_fn(&pcm_48k_stereo[..frames * align], start, end - start)?;
        self.frames_written += frames as u64;
        Ok(())
    }

    fn pad_idle<F>(&mut self, video_end_hns: i64, mut write_fn: F) -> Result<(), String>
    where
        F: FnMut(&[u8], i64, i64) -> Result<(), String>,
    {
        let video_end_frame =
            (video_end_hns.max(0) as u128 * u128::from(AUDIO_SAMPLE_RATE) / 10_000_000) as u64;
        if self.frames_written + Self::IDLE_LAG_FRAMES < video_end_frame {
            let target = video_end_frame.saturating_sub(Self::IDLE_SLACK_FRAMES);
            self.pad_silence_to(target, &mut write_fn)?;
        }
        Ok(())
    }

    fn finish_to<F>(&mut self, video_end_hns: i64, mut write_fn: F) -> Result<(), String>
    where
        F: FnMut(&[u8], i64, i64) -> Result<(), String>,
    {
        let video_end_frame =
            (video_end_hns.max(0) as u128 * u128::from(AUDIO_SAMPLE_RATE) / 10_000_000) as u64;
        self.pad_silence_to(video_end_frame.max(Self::MIN_AAC_FRAMES), &mut write_fn)
    }
}

/// Fixed-rate timeline: slot `n` covers `[n, n + 1) / fps` seconds after the
/// start. The frame for a slot is due once its start has passed; slots
/// missed during a stall fold into one longer frame, so the timeline stays
/// real time without encoding a burst of repeats.
struct Pacer {
    fps: u64,
    next: u64,
}

impl Pacer {
    fn new(fps: u32) -> Pacer {
        Pacer {
            fps: fps.max(1) as u64,
            next: 0,
        }
    }

    /// Start of `slot` in Media Foundation time (100 ns units).
    fn time(&self, slot: u64) -> i64 {
        (slot as u128 * 10_000_000 / self.fps as u128) as i64
    }

    /// The frame due at `elapsed`, as (start, duration) in 100 ns units.
    fn due(&mut self, elapsed: Duration) -> Option<(i64, i64)> {
        let slot = (elapsed.as_nanos() * self.fps as u128 / 1_000_000_000) as u64;
        if slot < self.next {
            return None;
        }
        let start = self.time(self.next);
        self.next = slot + 1;
        Some((start, self.time(self.next) - start))
    }

    /// How long until the next frame is due (rounded up: no early wake).
    fn wait(&self, elapsed: Duration) -> Duration {
        let at = (self.next as u128 * 1_000_000_000).div_ceil(self.fps as u128);
        Duration::from_nanos(at.saturating_sub(elapsed.as_nanos()) as u64)
    }

    /// End of the last frame handed out (100 ns units).
    fn end(&self) -> i64 {
        self.time(self.next)
    }
}

/// Encoder quality (0..100) under quality-based rate control: text stays
/// sharp, and a still desktop costs next to nothing.
const QUALITY: u32 = 70;

/// Frames between keyframes: one every two seconds, so a player can seek
/// anywhere without decoding from the start.
fn keyframe_spacing(fps: u32) -> u32 {
    fps.max(1) * 2
}

/// Target bitrate: 4 Mbit/s at 1920x1080, by area, within 0.5..20 Mbit/s.
/// The average under VBR when the encoder has no quality mode.
fn bitrate(w: usize, h: usize) -> u32 {
    let b = 4_000_000u64 * (w * h) as u64 / (1920 * 1080);
    b.clamp(500_000, 20_000_000) as u32
}

/// Where a `sw`x`sh` picture goes in a `dw`x`dh` frame: centred, aspect
/// kept, scaled down when it does not fit, never scaled up.
/// Returns (x, y, width, height).
fn fit(sw: usize, sh: usize, dw: usize, dh: usize) -> (usize, usize, usize, usize) {
    let (rw, rh) = if sw <= dw && sh <= dh {
        (sw, sh)
    } else if sw * dh <= dw * sh {
        ((sw * dh / sh).max(1), dh)
    } else {
        (dw, (sh * dw / sw).max(1))
    };
    ((dw - rw) / 2, (dh - rh) / 2, rw, rh)
}

/// Draws `p` into a black `dw`x`dh` canvas at [`fit`]'s place
/// (nearest-neighbour when scaled).
fn letterbox(p: &Picture, dw: usize, dh: usize, out: &mut Vec<u32>) {
    out.clear();
    out.resize(dw * dh, 0);
    let (x0, y0, rw, rh) = fit(p.width, p.height, dw, dh);
    let cols: Vec<usize> = (0..rw).map(|x| x * p.width / rw).collect();
    for y in 0..rh {
        let src = &p.pixels[(y * p.height / rh) * p.width..][..p.width];
        let dst = &mut out[(y0 + y) * dw + x0..][..rw];
        for (d, &sx) in dst.iter_mut().zip(&cols) {
            *d = src[sx];
        }
    }
}

/// 0x00RRGGBB pixels (`stride` pixels per row) to NV12 in `out`: a `w`x`h`
/// luma plane, then interleaved Cb/Cr at half resolution, both with pitch
/// `w`. BT.709, limited range (16..235 luma), 8-bit fixed point; chroma from
/// the 2x2 block's average. `w` and `h` are even.
fn bgrx_to_nv12(px: &[u32], stride: usize, w: usize, h: usize, out: &mut [u8]) {
    let rgb = |p: u32| {
        (
            (p >> 16 & 0xFF) as i32,
            (p >> 8 & 0xFF) as i32,
            (p & 0xFF) as i32,
        )
    };
    let (luma, chroma) = out[..w * h * 3 / 2].split_at_mut(w * h);
    for y in 0..h {
        for (x, d) in luma[y * w..][..w].iter_mut().enumerate() {
            let (r, g, b) = rgb(px[y * stride + x]);
            *d = (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16) as u8;
        }
    }
    for cy in 0..h / 2 {
        let (top, bottom) = (&px[2 * cy * stride..], &px[(2 * cy + 1) * stride..]);
        for cx in 0..w / 2 {
            let (mut r, mut g, mut b) = (0, 0, 0);
            for p in [
                top[2 * cx],
                top[2 * cx + 1],
                bottom[2 * cx],
                bottom[2 * cx + 1],
            ] {
                let (pr, pg, pb) = rgb(p);
                (r, g, b) = (r + pr, g + pg, b + pb);
            }
            let u = ((-26 * r - 86 * g + 112 * b + 512) >> 10) + 128;
            let v = ((112 * r - 102 * g - 10 * b + 512) >> 10) + 128;
            chroma[cy * w + 2 * cx] = u.clamp(16, 240) as u8;
            chroma[cy * w + 2 * cx + 1] = v.clamp(16, 240) as u8;
        }
    }
}

#[cfg(windows)]
mod sink {
    use std::path::Path;

    use windows::Win32::Media::MediaFoundation::*;
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
    use windows::core::HSTRING;

    fn err(what: &str) -> impl Fn(windows::core::Error) -> String + '_ {
        move |e| format!("recording: Media Foundation {what}: {e}")
    }

    enum OpenError {
        Video(String),
        Audio(String),
    }

    impl OpenError {
        fn into_string(self) -> String {
            match self {
                Self::Video(s) | Self::Audio(s) => s,
            }
        }
    }

    /// The sink writer with its H.264 stream and optional AAC audio stream;
    /// lives on the encoder thread.
    pub struct Sink {
        writer: Option<IMFSinkWriter>,
        stream: u32,
        audio_stream: Option<u32>,
        mf_started: bool,
        com_init: bool,
    }

    impl Sink {
        /// Prefers a hardware video encoder; falls back to the software one
        /// when hardware cannot be set up for this size. When `want_audio` is
        /// true, adds an AAC audio stream and falls back to video-only if AAC
        /// Media Foundation setup is unavailable.
        pub fn create(
            path: &Path,
            w: usize,
            h: usize,
            fps: u32,
            want_audio: bool,
        ) -> Result<Sink, String> {
            let mut s = Sink {
                writer: None,
                stream: 0,
                audio_stream: None,
                mf_started: false,
                com_init: false,
            };
            // SAFETY: COM / Media Foundation start-up on this thread,
            // balanced in Drop.
            unsafe {
                s.com_init = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
                MFStartup(MF_VERSION, MFSTARTUP_FULL).map_err(err("startup"))?;
            }
            s.mf_started = true;
            let (writer, stream, audio_stream) = match open(path, w, h, fps, true, want_audio) {
                Ok(o) => o,
                Err(OpenError::Video(e)) => {
                    rdp::trace!("{e}; trying the software encoder");
                    match open(path, w, h, fps, false, want_audio) {
                        Ok(o) => o,
                        Err(OpenError::Audio(ae)) if want_audio => {
                            rdp::trace!(
                                "recording: AAC audio unavailable ({ae}); using video-only"
                            );
                            open(path, w, h, fps, false, false).map_err(OpenError::into_string)?
                        }
                        Err(err) => return Err(err.into_string()),
                    }
                }
                Err(OpenError::Audio(ae)) => {
                    rdp::trace!("recording: AAC audio unavailable ({ae}); using video-only");
                    match open(path, w, h, fps, true, false) {
                        Ok(o) => o,
                        Err(OpenError::Video(ve)) => {
                            rdp::trace!("{ve}; trying the software encoder");
                            open(path, w, h, fps, false, false).map_err(OpenError::into_string)?
                        }
                        Err(err) => return Err(err.into_string()),
                    }
                }
            };
            s.writer = Some(writer);
            s.stream = stream;
            s.audio_stream = audio_stream;
            Ok(s)
        }

        pub fn has_audio(&self) -> bool {
            self.audio_stream.is_some()
        }

        /// Encodes one NV12 picture shown from `time` for `duration` (100 ns).
        pub fn write(&mut self, nv12: &[u8], time: i64, duration: i64) -> Result<(), String> {
            let writer = self.writer.as_ref().ok_or("recording: no writer")?;
            write_sample(writer, self.stream, nv12, time, duration)
        }

        /// Encodes one 48 kHz stereo 16-bit PCM chunk at `time` for `duration` (100 ns).
        pub fn write_audio(&mut self, pcm: &[u8], time: i64, duration: i64) -> Result<(), String> {
            let Some(stream) = self.audio_stream else {
                return Ok(());
            };
            let writer = self.writer.as_ref().ok_or("recording: no writer")?;
            write_sample(writer, stream, pcm, time, duration)
        }

        /// Drains the encoder and writes the MP4 index (moov).
        pub fn finish(&mut self) -> Result<(), String> {
            let writer = self.writer.take().ok_or("recording: no writer")?;
            // SAFETY: a call on an owned interface.
            unsafe { writer.Finalize().map_err(err("finalize")) }
        }
    }

    fn write_sample(
        writer: &IMFSinkWriter,
        stream: u32,
        data: &[u8],
        time: i64,
        duration: i64,
    ) -> Result<(), String> {
        // SAFETY: the buffer is locked for exactly its allocated length.
        unsafe {
            let len = data.len() as u32;
            let buffer = MFCreateMemoryBuffer(len).map_err(err("buffer"))?;
            let mut p = std::ptr::null_mut();
            buffer.Lock(&mut p, None, None).map_err(err("lock"))?;
            std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
            buffer.Unlock().map_err(err("unlock"))?;
            buffer.SetCurrentLength(len).map_err(err("buffer"))?;
            let sample = MFCreateSample().map_err(err("sample"))?;
            sample.AddBuffer(&buffer).map_err(err("sample"))?;
            sample.SetSampleTime(time).map_err(err("sample"))?;
            sample.SetSampleDuration(duration).map_err(err("sample"))?;
            writer.WriteSample(stream, &sample).map_err(err("encode"))
        }
    }

    /// Sink writer for an MP4 file with one H.264 stream fed NV12 and an
    /// optional AAC audio stream fed 48 kHz stereo 16-bit PCM.
    fn open(
        path: &Path,
        w: usize,
        h: usize,
        fps: u32,
        hardware: bool,
        audio: bool,
    ) -> Result<(IMFSinkWriter, u32, Option<u32>), OpenError> {
        let size = (w as u64) << 32 | h as u64;
        let rate = (fps as u64) << 32 | 1;
        // SAFETY: Media Foundation calls with valid arguments on interfaces
        // created here.
        unsafe {
            let mut attrs = None;
            MFCreateAttributes(&mut attrs, 2)
                .map_err(err("attributes"))
                .map_err(OpenError::Video)?;
            let attrs = attrs.ok_or_else(|| OpenError::Video("recording: no attributes".into()))?;
            attrs
                .SetGUID(&MF_TRANSCODE_CONTAINERTYPE, &MFTranscodeContainerType_MPEG4)
                .and_then(|_| {
                    attrs.SetUINT32(&MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, hardware as u32)
                })
                .map_err(err("attributes"))
                .map_err(OpenError::Video)?;
            let url = HSTRING::from(path.as_os_str());
            let writer = MFCreateSinkWriterFromURL(&url, None, &attrs)
                .map_err(err("file"))
                .map_err(OpenError::Video)?;
            let video = |subtype: &windows::core::GUID| -> windows::core::Result<IMFMediaType> {
                let t = MFCreateMediaType()?;
                t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                t.SetGUID(&MF_MT_SUBTYPE, subtype)?;
                t.SetUINT64(&MF_MT_FRAME_SIZE, size)?;
                t.SetUINT64(&MF_MT_FRAME_RATE, rate)?;
                t.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, 1 << 32 | 1)?;
                t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
                // BT.709 limited range, as bgrx_to_nv12 produces it.
                t.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32)?;
                t.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32)?;
                t.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32)?;
                t.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32)?;
                Ok(t)
            };
            let output = video(&MFVideoFormat_H264)
                .and_then(|t| {
                    t.SetUINT32(&MF_MT_AVG_BITRATE, super::bitrate(w, h))?;
                    t.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main.0 as u32)?;
                    // Also set on the encoder in `tune`; some take only one.
                    t.SetUINT32(&MF_MT_MAX_KEYFRAME_SPACING, super::keyframe_spacing(fps))?;
                    Ok(t)
                })
                .map_err(err("H.264 type"))
                .map_err(OpenError::Video)?;
            let stream = writer
                .AddStream(&output)
                .map_err(err("H.264 encoder"))
                .map_err(OpenError::Video)?;
            let input = video(&MFVideoFormat_NV12)
                .and_then(|t| {
                    t.SetUINT32(&MF_MT_DEFAULT_STRIDE, w as u32)?;
                    Ok(t)
                })
                .map_err(err("NV12 type"))
                .map_err(OpenError::Video)?;
            writer
                .SetInputMediaType(stream, &input, None)
                .map_err(err("NV12 input"))
                .map_err(OpenError::Video)?;
            tune(&writer, stream, fps);

            let audio_stream = if audio {
                let aac_out = MFCreateMediaType()
                    .and_then(|t| {
                        t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Audio)?;
                        t.SetGUID(&MF_MT_SUBTYPE, &MFAudioFormat_AAC)?;
                        t.SetUINT32(&MF_MT_AUDIO_BITS_PER_SAMPLE, super::AUDIO_BITS)?;
                        t.SetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND, super::AUDIO_SAMPLE_RATE)?;
                        t.SetUINT32(&MF_MT_AUDIO_NUM_CHANNELS, super::AUDIO_CHANNELS)?;
                        t.SetUINT32(
                            &MF_MT_AUDIO_AVG_BYTES_PER_SECOND,
                            super::AUDIO_AAC_AVG_BYTES_PER_SEC,
                        )?;
                        t.SetUINT32(&MF_MT_AAC_PAYLOAD_TYPE, 0)?;
                        t.SetUINT32(
                            &MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION,
                            super::AUDIO_AAC_PROFILE_LEVEL,
                        )?;
                        Ok(t)
                    })
                    .map_err(err("AAC type"))
                    .map_err(OpenError::Audio)?;
                let a_stream = writer
                    .AddStream(&aac_out)
                    .map_err(err("AAC encoder"))
                    .map_err(OpenError::Audio)?;
                let pcm_in = MFCreateMediaType()
                    .and_then(|t| {
                        t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Audio)?;
                        t.SetGUID(&MF_MT_SUBTYPE, &MFAudioFormat_PCM)?;
                        t.SetUINT32(&MF_MT_AUDIO_BITS_PER_SAMPLE, super::AUDIO_BITS)?;
                        t.SetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND, super::AUDIO_SAMPLE_RATE)?;
                        t.SetUINT32(&MF_MT_AUDIO_NUM_CHANNELS, super::AUDIO_CHANNELS)?;
                        t.SetUINT32(&MF_MT_AUDIO_BLOCK_ALIGNMENT, super::AUDIO_BLOCK_ALIGN)?;
                        t.SetUINT32(
                            &MF_MT_AUDIO_AVG_BYTES_PER_SECOND,
                            super::AUDIO_PCM_AVG_BYTES_PER_SEC,
                        )?;
                        Ok(t)
                    })
                    .map_err(err("PCM audio type"))
                    .map_err(OpenError::Audio)?;
                writer
                    .SetInputMediaType(a_stream, &pcm_in, None)
                    .map_err(err("PCM audio input"))
                    .map_err(OpenError::Audio)?;
                Some(a_stream)
            } else {
                None
            };

            writer.BeginWriting().map_err(err("start")).map_err(|msg| {
                if audio_stream.is_some() {
                    OpenError::Audio(msg)
                } else {
                    OpenError::Video(msg)
                }
            })?;
            Ok((writer, stream, audio_stream))
        }
    }

    /// Encoder settings the media types cannot carry, through its ICodecAPI
    /// (before BeginWriting). Without them a hardware encoder may run plain
    /// CBR with one keyframe: the AMD one pads every frame to the same size
    /// (a still desktop costs the full bitrate) and the only keyframe is the
    /// first, so a seek anywhere starts there. Rate control prefers
    /// quality-based VBR and falls back to unconstrained VBR at
    /// [`super::bitrate`]; a setting the encoder refuses is traced, and the
    /// recording goes on with its default.
    fn tune(writer: &IMFSinkWriter, stream: u32, fps: u32) {
        use windows::Win32::System::Variant::{
            VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_UI4,
        };
        use windows::core::{GUID, Interface};
        // A VT_UI4 VARIANT holds its value in ulVal (nothing to free).
        let ui4 = |v: u32| VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: std::mem::ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_UI4,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 { ulVal: v },
                }),
            },
        };
        // SAFETY: GetServiceForStream hands out an owned ICodecAPI pointer
        // on success; the calls pass VARIANTs that outlive them.
        unsafe {
            let mut p = std::ptr::null_mut();
            if let Err(e) =
                writer.GetServiceForStream(stream, &GUID::zeroed(), &ICodecAPI::IID, &mut p)
            {
                rdp::trace!("recording: the encoder has no settings interface: {e}");
                return;
            }
            let api = ICodecAPI::from_raw(p);
            let set = |what: &str, api_id: &GUID, v: u32| {
                api.SetValue(api_id, &ui4(v))
                    .inspect_err(|e| rdp::trace!("recording: encoder refused {what} {v}: {e}"))
                    .is_ok()
            };
            let quality = set(
                "quality rate control",
                &CODECAPI_AVEncCommonRateControlMode,
                eAVEncCommonRateControlMode_Quality.0 as u32,
            ) && set("quality", &CODECAPI_AVEncCommonQuality, super::QUALITY);
            if !quality {
                set(
                    "VBR rate control",
                    &CODECAPI_AVEncCommonRateControlMode,
                    eAVEncCommonRateControlMode_UnconstrainedVBR.0 as u32,
                );
            }
            set(
                "GOP size",
                &CODECAPI_AVEncMPVGOPSize,
                super::keyframe_spacing(fps),
            );
        }
    }

    impl Drop for Sink {
        fn drop(&mut self) {
            self.writer = None;
            // SAFETY: balances the successful start-up calls in create.
            unsafe {
                if self.mf_started {
                    let _ = MFShutdown();
                }
                if self.com_init {
                    CoUninitialize();
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod sink {
    pub use crate::macos::Recorder as Sink;
}

#[cfg(not(any(windows, target_os = "macos")))]
mod sink {
    use std::path::Path;

    pub struct Sink;

    impl Sink {
        pub fn create(_: &Path, _: usize, _: usize, _: u32, _: bool) -> Result<Sink, String> {
            Err("recording needs Windows (Media Foundation)".into())
        }
        pub fn has_audio(&self) -> bool {
            false
        }
        pub fn write(&mut self, _: &[u8], _: i64, _: i64) -> Result<(), String> {
            Ok(())
        }
        pub fn write_audio(&mut self, _: &[u8], _: i64, _: i64) -> Result<(), String> {
            Ok(())
        }
        pub fn finish(&mut self) -> Result<(), String> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHITE: u32 = 0xFF_FFFF;
    const RED: u32 = 0xFF_0000;
    const GREEN: u32 = 0x00_FF00;
    const BLUE: u32 = 0x00_00FF;

    fn convert_pcm_to_48k_stereo(format: &PcmFormat, samples: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut conv = PcmConverter::default();
        conv.push(format, samples, &mut out);
        conv.flush(&mut out);
        out
    }

    fn decode_stereo_i16(bytes: &[u8]) -> Vec<[i16; 2]> {
        let (chunks, rem) = bytes.as_chunks::<4>();
        assert!(rem.is_empty());
        chunks
            .iter()
            .map(|c| {
                [
                    i16::from_le_bytes([c[0], c[1]]),
                    i16::from_le_bytes([c[2], c[3]]),
                ]
            })
            .collect()
    }

    /// Y, Cb, Cr of a picture filled with one colour (2x2, one chroma block).
    fn solid(c: u32) -> [u8; 3] {
        let mut out = [0u8; 6];
        bgrx_to_nv12(&[c; 4], 2, 2, 2, &mut out);
        assert!(out[..4].iter().all(|&y| y == out[0]));
        [out[0], out[4], out[5]]
    }

    #[test]
    fn bt709_limited_range_colours() {
        // Hand-computed from BT.709 (Kr 0.2126, Kb 0.0722), 219/224 levels:
        // the fixed-point results match the exact values within one level
        // (green's exact luma is 172.6).
        assert_eq!(solid(0), [16, 128, 128]);
        assert_eq!(solid(WHITE), [235, 128, 128]);
        assert_eq!(solid(0x80_8080), [126, 128, 128]);
        assert_eq!(solid(RED), [63, 102, 240]);
        assert_eq!(solid(GREEN), [172, 42, 26]);
        assert_eq!(solid(BLUE), [32, 240, 118]);
    }

    #[test]
    fn nv12_layout_stride_and_block_average() {
        // 4x2 picture in rows of 5 pixels (the fifth is padding): a red
        // block, then a block half white, half black.
        let px = [
            RED, RED, WHITE, 0, 0x12_3456, //
            RED, RED, WHITE, 0, 0x12_3456,
        ];
        let mut out = [0u8; 12];
        bgrx_to_nv12(&px, 5, 4, 2, &mut out);
        assert_eq!(out[..8], [63, 63, 235, 16, 63, 63, 235, 16]);
        // Interleaved Cb, Cr per block; grey averages to neutral chroma.
        assert_eq!(out[8..], [102, 240, 128, 128]);
    }

    #[test]
    fn pacer_follows_the_clock() {
        let ms = Duration::from_millis;
        let mut p = Pacer::new(10); // 100 ms slots = 1,000,000 units
        assert_eq!(p.wait(ms(0)), ms(0));
        assert_eq!(p.due(ms(0)), Some((0, 1_000_000)));
        assert_eq!(p.due(ms(50)), None, "slot 0 already out");
        assert_eq!(p.wait(ms(50)), ms(50));
        assert_eq!(p.due(ms(100)), Some((1_000_000, 1_000_000)));
        // A stall over slots 2..=4: one frame covers them all.
        assert_eq!(p.due(ms(470)), Some((2_000_000, 3_000_000)));
        assert_eq!(p.end(), 5_000_000);
        assert_eq!(p.wait(ms(470)), ms(30));
        assert_eq!(p.due(ms(499)), None);
    }

    #[test]
    fn pacer_odd_rates_tile_the_timeline() {
        // 15 fps: 666,666.67 units per slot; frames must neither overlap
        // nor leave gaps, and 15 slots end at exactly one second.
        let mut p = Pacer::new(15);
        let (mut end, mut now) = (0, Duration::ZERO);
        for i in 0..15u64 {
            // Waking after `wait` finds the frame due (no early wake-up).
            now += p.wait(now);
            assert_eq!(now.as_nanos(), (i as u128 * 1_000_000_000).div_ceil(15));
            let (t, d) = p.due(now).expect("frame due at the wake-up");
            assert_eq!(t, end);
            end = t + d;
        }
        assert_eq!(end, 10_000_000);
        // Just before slot 15 starts nothing is due, and the wait reaches it.
        let before = Duration::from_nanos(999_999_999);
        assert_eq!(p.due(before), None);
        assert_eq!(p.wait(before), Duration::from_nanos(1));
    }

    #[test]
    fn fit_letterboxes_and_scales_down_only() {
        assert_eq!(fit(1280, 720, 1280, 720), (0, 0, 1280, 720));
        assert_eq!(fit(800, 600, 1280, 720), (240, 60, 800, 600));
        assert_eq!(fit(1920, 1080, 1280, 720), (0, 0, 1280, 720));
        assert_eq!(fit(1920, 1200, 1280, 720), (64, 0, 1152, 720));
        assert_eq!(fit(2560, 720, 1280, 720), (0, 180, 1280, 360));
    }

    #[test]
    fn letterbox_draws_centred_and_scaled() {
        // 2x1 into 4x4: unscaled, centred at (1, 1).
        let p = Picture {
            width: 2,
            height: 1,
            pixels: vec![RED, BLUE],
        };
        let mut out = Vec::new();
        letterbox(&p, 4, 4, &mut out);
        let mut want = vec![0; 16];
        want[5] = RED;
        want[6] = BLUE;
        assert_eq!(out, want);
        // 4x2 into 2x2: halved to 2x1 (every other column and row), with
        // the leftover row black.
        let p = Picture {
            width: 4,
            height: 2,
            pixels: vec![RED, GREEN, BLUE, WHITE, 1, 2, 3, 4],
        };
        letterbox(&p, 2, 2, &mut out);
        assert_eq!(out, [RED, BLUE, 0, 0]);
    }

    #[test]
    fn mailbox_keeps_the_newest_picture_in_two_buffers() {
        let mut rec = Recorder {
            mailbox: Arc::new(Mutex::new(Mailbox::default())),
            audio_tx: None,
            audio_dropped: Arc::new(AtomicU64::new(0)),
            stop: None,
            thread: None,
        };
        let fb = |v: u32| rdp::Framebuffer {
            width: 2,
            height: 1,
            pixels: vec![v, v],
        };
        let mut current = None;
        assert!(!take_newest(&rec.mailbox, &mut current), "nothing yet");
        rec.frame(&fb(1));
        rec.frame(&fb(2)); // the encoder is behind: 1 is replaced, not 2
        rec.frame(&rdp::Framebuffer::new(0, 0)); // ignored
        assert!(take_newest(&rec.mailbox, &mut current));
        assert_eq!(current.as_ref().unwrap().pixels, [2, 2]);
        assert!(!take_newest(&rec.mailbox, &mut current), "repeat the last");
        rec.frame(&fb(3));
        assert!(take_newest(&rec.mailbox, &mut current));
        assert_eq!(current.as_ref().unwrap().pixels, [3, 3]);
        let m = lock(&rec.mailbox);
        // Buffer 2 came back as the spare: two buffers circulate.
        assert_eq!(m.spare.as_ref().unwrap().pixels, [2, 2]);
        assert!(m.pending.is_none());
        assert_eq!(m.dropped, 1);
    }

    #[test]
    fn bitrate_scales_with_area() {
        assert_eq!(bitrate(1920, 1080), 4_000_000);
        assert_eq!(bitrate(3840, 2160), 16_000_000);
        assert_eq!(bitrate(320, 240), 500_000);
        assert_eq!(bitrate(7680, 4320), 20_000_000);
    }

    #[test]
    fn pcm_convert_48k_stereo_16bit_is_exact() {
        let fmt = PcmFormat {
            channels: 2,
            sample_rate: 48_000,
            bits: 16,
        };
        let input: Vec<u8> = [123i16, -456, 32_000, -32_000]
            .into_iter()
            .flat_map(i16::to_le_bytes)
            .collect();
        assert_eq!(convert_pcm_to_48k_stereo(&fmt, &input), input);
    }

    #[test]
    fn pcm_convert_mono_16bit_duplicates_channels() {
        let fmt = PcmFormat {
            channels: 1,
            sample_rate: 48_000,
            bits: 16,
        };
        let input: Vec<u8> = [1000i16, -2000]
            .into_iter()
            .flat_map(i16::to_le_bytes)
            .collect();
        let out = convert_pcm_to_48k_stereo(&fmt, &input);
        assert_eq!(decode_stereo_i16(&out), [[1000, 1000], [-2000, -2000]]);
    }

    #[test]
    fn pcm_convert_8bit_unsigned_mono_and_stereo() {
        let mono_fmt = PcmFormat {
            channels: 1,
            sample_rate: 48_000,
            bits: 8,
        };
        let out = convert_pcm_to_48k_stereo(&mono_fmt, &[128, 0, 255]);
        assert_eq!(
            decode_stereo_i16(&out),
            [[0, 0], [-32768, -32768], [32512, 32512]]
        );

        let stereo_fmt = PcmFormat {
            channels: 2,
            sample_rate: 48_000,
            bits: 8,
        };
        let out = convert_pcm_to_48k_stereo(&stereo_fmt, &[128, 255, 0, 128]);
        assert_eq!(decode_stereo_i16(&out), [[0, 32512], [-32768, 0]]);
    }

    #[test]
    fn pcm_convert_resamples_22050_and_44100_to_48000() {
        // 1 second of 22.05 kHz mono constant DC produces 48,000 stereo frames.
        let fmt_22 = PcmFormat {
            channels: 1,
            sample_rate: 22_050,
            bits: 16,
        };
        let input_22: Vec<u8> = std::iter::repeat_n(4_321i16, 22_050)
            .flat_map(i16::to_le_bytes)
            .collect();
        let out_22 = decode_stereo_i16(&convert_pcm_to_48k_stereo(&fmt_22, &input_22));
        assert_eq!(out_22.len(), 48_000);
        assert!(out_22.iter().all(|&p| p == [4_321, 4_321]));

        // 1 second of 44.1 kHz stereo ramp: single shot and multi-chunk
        // streaming match bit-for-bit and yield 48,000 frames.
        let fmt_44 = PcmFormat {
            channels: 2,
            sample_rate: 44_100,
            bits: 16,
        };
        let input_44: Vec<u8> = (0..44_100usize)
            .flat_map(|i| {
                let l = ((i % 200) as i16 - 100) * 100;
                let r = -l;
                [l, r]
            })
            .flat_map(i16::to_le_bytes)
            .collect();
        let one_shot = convert_pcm_to_48k_stereo(&fmt_44, &input_44);
        assert_eq!(one_shot.len(), 48_000 * 4);

        let mut streamed = Vec::new();
        let mut conv = PcmConverter::default();
        for chunk in input_44.chunks(441 * 4) {
            conv.push(&fmt_44, chunk, &mut streamed);
        }
        conv.flush(&mut streamed);
        assert_eq!(streamed, one_shot);

        // Downsampling 96 kHz -> 48 kHz halves the frame count cleanly.
        let fmt_96 = PcmFormat {
            channels: 1,
            sample_rate: 96_000,
            bits: 16,
        };
        let input_96: Vec<u8> = (0..96_000i32)
            .map(|i| ((i % 100) * 100) as i16)
            .flat_map(i16::to_le_bytes)
            .collect();
        assert_eq!(
            convert_pcm_to_48k_stereo(&fmt_96, &input_96).len(),
            48_000 * 4
        );
    }

    #[test]
    fn pcm_convert_ignores_invalid_formats_without_panicking() {
        for fmt in [
            PcmFormat {
                channels: 0,
                sample_rate: 48_000,
                bits: 16,
            },
            PcmFormat {
                channels: 2,
                sample_rate: 0,
                bits: 16,
            },
            PcmFormat {
                channels: 2,
                sample_rate: 48_000,
                bits: 24,
            },
        ] {
            assert!(convert_pcm_to_48k_stereo(&fmt, &[1, 2, 3, 4]).is_empty());
        }
        // Incomplete trailing frame yields empty without panicking.
        let fmt = PcmFormat {
            channels: 2,
            sample_rate: 48_000,
            bits: 16,
        };
        assert!(convert_pcm_to_48k_stereo(&fmt, &[1, 2, 3]).is_empty());
    }

    #[test]
    fn audio_timeline_pads_silence_and_rides_out_jitter() {
        let mut tl = AudioTimeline::default();
        let mut writes: Vec<(usize, i64, i64, bool)> = Vec::new();
        let wave = vec![7u8; 4_800 * 4]; // 100 ms @ 48 kHz stereo 16-bit

        // First wave at t = 50 ms (within 150 ms jitter tolerance): no gap inserted.
        tl.write_chunk(Duration::from_millis(50), &wave, |b, t, d| {
            writes.push((b.len() / 4, t, d, b.iter().all(|&x| x == 0)));
            Ok(())
        })
        .unwrap();
        assert_eq!(writes, vec![(4_800, 0, 1_000_000, false)]);

        // Second wave arrives after a 500 ms gap -> silence padded first.
        writes.clear();
        tl.write_chunk(Duration::from_millis(600), &wave, |b, t, d| {
            writes.push((b.len() / 4, t, d, b.iter().all(|&x| x == 0)));
            Ok(())
        })
        .unwrap();
        assert!(writes.len() >= 2);
        assert!(writes[..writes.len() - 1].iter().all(|w| w.3));
        let last = writes.last().unwrap();
        assert!(!last.3);
        assert_eq!(last.0, 4_800);
        assert_eq!(last.1, 6_000_000); // 600 ms in 100 ns units
        assert_eq!(tl.frames_written, 4_800 * 7);

        // Finalize pads out to video duration (1.0 s = 10_000_000 hns).
        writes.clear();
        tl.finish_to(10_000_000, |b, t, d| {
            writes.push((b.len() / 4, t, d, b.iter().all(|&x| x == 0)));
            Ok(())
        })
        .unwrap();
        assert!(writes.iter().all(|w| w.3));
        assert_eq!(tl.frames_written, 48_000);
    }

    /// Top-level MP4 boxes as (type, body).
    fn boxes(data: &[u8]) -> Vec<([u8; 4], &[u8])> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 8 <= data.len() {
            let size = u32::from_be_bytes(data[i..i + 4].try_into().unwrap()) as usize;
            let kind: [u8; 4] = data[i + 4..i + 8].try_into().unwrap();
            let (head, size) = match size {
                1 => (
                    16,
                    u64::from_be_bytes(data[i + 8..i + 16].try_into().unwrap()) as usize,
                ),
                0 => (8, data.len() - i),
                s => (8, s),
            };
            assert!(size >= head && i + size <= data.len(), "box overruns file");
            out.push((kind, &data[i + head..i + size]));
            i += size;
        }
        out
    }

    /// Encodes 2 s of 320x240 with Media Foundation and checks the file.
    /// Ignored by default: it needs Media Foundation and takes 2 s of real
    /// time (`cargo test -p remora-client recorder -- --ignored`).
    #[test]
    #[ignore]
    fn media_foundation_writes_a_valid_mp4() {
        let path = std::env::temp_dir().join(format!("remora-rec-{}.mp4", std::process::id()));
        let mut rec = Recorder::start(&path, 320, 240, 15).expect("recorder");
        let mut fb = rdp::Framebuffer::new(320, 240);
        let start = Instant::now();
        let mut i = 0u32;
        while start.elapsed() < Duration::from_secs(2) {
            for (n, p) in fb.pixels.iter_mut().enumerate() {
                *p = ((n as u32 + i * 4) & 0xFF) | ((i * 8) & 0xFF) << 16;
            }
            rec.frame(&fb);
            if i == 20 {
                // A resize mid-recording is letterboxed into 320x240.
                fb = rdp::Framebuffer::new(400, 200);
            }
            i += 1;
            std::thread::sleep(Duration::from_millis(40));
        }
        let info = rec.finish().expect("finished recording");
        let data = std::fs::read(&path).expect("file");
        let _ = std::fs::remove_file(&path);
        assert_eq!(info.bytes, data.len() as u64);
        assert!(
            (Duration::from_millis(1950)..Duration::from_millis(2250)).contains(&info.duration),
            "{info:?}"
        );
        assert!((29..=34).contains(&info.frames), "{info:?}");
        let top = boxes(&data);
        assert_eq!(&top[0].0, b"ftyp", "file starts with ftyp");
        let moov = top.iter().find(|b| &b.0 == b"moov").expect("moov box").1;
        let mvhd = boxes(moov)
            .into_iter()
            .find(|b| &b.0 == b"mvhd")
            .expect("mvhd box")
            .1;
        let (timescale, duration) = if mvhd[0] == 1 {
            (
                u32::from_be_bytes(mvhd[20..24].try_into().unwrap()) as f64,
                u64::from_be_bytes(mvhd[24..32].try_into().unwrap()) as f64,
            )
        } else {
            (
                u32::from_be_bytes(mvhd[12..16].try_into().unwrap()) as f64,
                u32::from_be_bytes(mvhd[16..20].try_into().unwrap()) as f64,
            )
        };
        let secs = duration / timescale;
        assert!(
            (secs - info.duration.as_secs_f64()).abs() < 0.1,
            "mvhd {secs} s, recorder {info:?}"
        );
        assert!(top.iter().any(|b| &b.0 == b"mdat"), "media data");
    }

    /// Encodes 1 s of 320x240 video + 44.1 kHz stereo PCM audio into an MP4
    /// with H.264 + AAC tracks. Ignored by default because it uses Media Foundation.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn media_foundation_writes_mp4_with_aac_audio() {
        let path = std::env::temp_dir().join(format!("remora-rec-aac-{}.mp4", std::process::id()));
        let mut rec = Recorder::start_with_audio(&path, 320, 240, 15, true).expect("recorder");
        let tap = rec.audio_tap().expect("AAC audio stream available");
        let fb = rdp::Framebuffer::new(320, 240);
        let fmt = PcmFormat {
            channels: 2,
            sample_rate: 44_100,
            bits: 16,
        };
        // 40 ms wave of 440 Hz tone at 44.1 kHz stereo (1764 frames).
        let wave: Vec<u8> = (0..1_764usize)
            .flat_map(|i| {
                let s = ((i as f32 * 440.0 * 2.0 * std::f32::consts::PI / 44_100.0).sin() * 8_000.0)
                    as i16;
                [s, s]
            })
            .flat_map(i16::to_le_bytes)
            .collect();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(1) {
            rec.frame(&fb);
            tap(&fmt, &wave);
            std::thread::sleep(Duration::from_millis(40));
        }
        let info = rec.finish().expect("finished recording");
        let data = std::fs::read(&path).expect("file");
        let _ = std::fs::remove_file(&path);
        assert_eq!(info.bytes, data.len() as u64);
        let moov = boxes(&data)
            .into_iter()
            .find(|b| &b.0 == b"moov")
            .expect("moov box")
            .1;
        let traks = boxes(moov).into_iter().filter(|b| &b.0 == b"trak").count();
        assert_eq!(traks, 2, "expected video + AAC audio trak boxes");
    }

    /// The body of the box at `path` (one type per level), if there is one.
    fn find<'a>(data: &'a [u8], path: &[&[u8; 4]]) -> Option<&'a [u8]> {
        let (first, rest) = path.split_first()?;
        let body = boxes(data).into_iter().find(|b| &b.0 == *first)?.1;
        if rest.is_empty() {
            Some(body)
        } else {
            find(body, rest)
        }
    }

    /// A still desktop costs next to nothing, and keyframes recur so a
    /// player can seek: 4 s of a still 1920x1080 picture with fine detail.
    /// Under the AMD encoder's default CBR every frame was padded to the
    /// same 16.7 KB and only the first was a keyframe. Ignored by default
    /// like the test above.
    #[test]
    #[ignore]
    fn media_foundation_still_picture_is_small_and_seekable() {
        let path = std::env::temp_dir().join(format!("remora-still-{}.mp4", std::process::id()));
        let (w, h) = (1920, 1080);
        let mut rec = Recorder::start(&path, w as u32, h as u32, 15).expect("recorder");
        let mut fb = rdp::Framebuffer::new(w, h);
        for (n, p) in fb.pixels.iter_mut().enumerate() {
            // Lines of dark marks on white, like text.
            let (x, y) = (n % w, n / w);
            let v = (x as u32).wrapping_mul(2_654_435_761) ^ (y as u32).wrapping_mul(40_503);
            *p = if y % 16 < 11 && v.wrapping_mul(2_246_822_519) >> 13 & 3 == 0 {
                0x10_1010
            } else {
                WHITE
            };
        }
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) {
            rec.frame(&fb);
            std::thread::sleep(Duration::from_millis(40));
        }
        let info = rec.finish().expect("finished recording");
        let data = std::fs::read(&path).expect("file");
        let _ = std::fs::remove_file(&path);
        let stbl = find(&data, &[b"moov", b"trak", b"mdia", b"minf", b"stbl"]).expect("stbl");
        // Sample sizes (ISO/IEC 14496-12 8.7.3): version and flags, a
        // common size (0: each listed), the count, then one per sample.
        let stsz = find(stbl, &[b"stsz"]).expect("stsz");
        let be = |b: &[u8], i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
        assert_eq!(be(stsz, 4), 0, "frames of one padded size: CBR");
        let mut sizes: Vec<u32> = (0..be(stsz, 8) as usize)
            .map(|i| be(stsz, 12 + 4 * i))
            .collect();
        sizes.sort_unstable();
        // Most frames repeat the still picture: a few bytes each.
        assert!(
            sizes[sizes.len() / 2] < 2_000,
            "median frame {} bytes, {info:?}",
            sizes[sizes.len() / 2]
        );
        // Sync samples (8.6.2); without the box every frame is one.
        let stss = find(stbl, &[b"stss"]).expect("stss: not every frame a keyframe");
        let keyframes = be(stss, 4);
        // About one per 2 s (30 frames) over 60 frames.
        assert!(
            (2..=4).contains(&keyframes),
            "{keyframes} keyframes, {info:?}"
        );
    }
}
