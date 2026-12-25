//! Local audio output for the `rdpsnd` channel: [`WaveOut`] plays PCM
//! through the Windows Audio Session API (WASAPI) in shared mode.
//!
//! The backend runs on the session worker thread and never blocks it: each
//! wave is copied into the shared-mode endpoint ring buffer up to its free
//! space; when the buffer is full the excess is dropped. Default-device
//! changes and device invalidations reopen the endpoint transparently.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::time::{Duration, Instant};

use rdp::rdpsnd::{AudioBackend, PcmFormat};

/// The chosen output device, shared with the session controls: an output
/// device index into [`output_devices`], or [`DEFAULT_DEVICE`] for the
/// system default.
pub type Speaker = Arc<AtomicU32>;

/// Sentinel for the system's default audio output endpoint.
pub const DEFAULT_DEVICE: u32 = u32::MAX;

/// Per-session software volume (`0.0..=1.0` stored as `f32::to_bits`).
pub type Volume = Arc<AtomicU32>;

/// Shared audio tap receiving played PCM frames before volume scaling.
pub type AudioTapFn = Arc<dyn Fn(&PcmFormat, &[u8]) + Send + Sync>;
pub type AudioTap = Arc<Mutex<Option<AudioTapFn>>>;

/// Default full-scale software volume (`1.0`).
pub fn default_volume() -> Volume {
    Arc::new(AtomicU32::new(1.0_f32.to_bits()))
}

/// Clamps a volume level to `0.0..=1.0`, mapping `NaN` to `1.0`.
pub fn clamp_volume(level: f32) -> f32 {
    if level.is_nan() {
        1.0
    } else {
        level.clamp(0.0, 1.0)
    }
}

/// Stores a new clamped software volume (`0.0..=1.0`).
#[allow(dead_code, reason = "wired to session volume UI in Wave 2.5")]
pub fn set_volume(volume: &Volume, level: f32) {
    volume.store(clamp_volume(level).to_bits(), Ordering::Relaxed);
}

/// Reads the current clamped software volume (`0.0..=1.0`).
pub fn get_volume(volume: &Volume) -> f32 {
    clamp_volume(f32::from_bits(volume.load(Ordering::Relaxed)))
}

/// Creates an empty audio tap slot.
pub fn new_audio_tap() -> AudioTap {
    Arc::new(Mutex::new(None))
}

/// Attaches or clears an audio tap callback in `slot`.
pub fn set_audio_tap(slot: &AudioTap, tap: Option<AudioTapFn>) {
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = tap;
}

/// Audio backend on a WASAPI shared-mode output device: the chosen one, or
/// the system default.
pub struct WaveOut {
    #[cfg(windows)]
    device: Option<win::Device>,
    /// Waves dropped or clipped because the endpoint buffer was full or
    /// temporarily unavailable during reopen.
    dropped: u64,
    speaker: Speaker,
    #[cfg_attr(not(windows), allow(dead_code))]
    volume: Volume,
    #[cfg_attr(not(windows), allow(dead_code))]
    audio_tap: AudioTap,
    /// The format and device the open handle plays (a device change reopens it).
    #[cfg_attr(not(windows), allow(dead_code))]
    format: Option<PcmFormat>,
    #[cfg_attr(not(windows), allow(dead_code))]
    opened_on: u32,
    #[cfg(any(windows, target_os = "macos"))]
    scratch: Vec<u8>,
    #[cfg(target_os = "macos")]
    mac_device: Option<crate::macos::Audio>,
    #[cfg(windows)]
    last_reopen: Option<Instant>,
}

impl Default for WaveOut {
    fn default() -> Self {
        WaveOut::new(Arc::new(AtomicU32::new(DEFAULT_DEVICE)))
    }
}

impl WaveOut {
    pub fn new(speaker: Speaker) -> Self {
        Self::with_controls(speaker, default_volume(), new_audio_tap())
    }

    pub fn with_controls(speaker: Speaker, volume: Volume, audio_tap: AudioTap) -> Self {
        WaveOut {
            #[cfg(windows)]
            device: None,
            dropped: 0,
            speaker,
            volume,
            audio_tap,
            format: None,
            opened_on: DEFAULT_DEVICE,
            #[cfg(any(windows, target_os = "macos"))]
            scratch: Vec::new(),
            #[cfg(target_os = "macos")]
            mac_device: None,
            #[cfg(windows)]
            last_reopen: None,
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn forward_tap(&self, format: &PcmFormat, samples: &[u8]) {
        if samples.is_empty() {
            return;
        }
        let tap = self
            .audio_tap
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(tap) = tap {
            tap(format, samples);
        }
    }

    #[cfg(windows)]
    fn reopen(&mut self, format: &PcmFormat, want: u32) -> bool {
        self.device = None;
        match win::Device::open(format, want) {
            Ok(dev) => {
                self.device = Some(dev);
                self.opened_on = want;
                self.last_reopen = None;
                true
            }
            Err(e) => {
                rdp::trace!("audio: WASAPI open failed during reopen: {e}");
                self.last_reopen = Some(Instant::now());
                false
            }
        }
    }
}

#[cfg(windows)]
impl AudioBackend for WaveOut {
    fn open(&mut self, format: &PcmFormat) -> Result<(), String> {
        self.close();
        let on = self.speaker.load(Ordering::Relaxed);
        self.device = Some(win::Device::open(format, on)?);
        self.format = Some(*format);
        self.opened_on = on;
        self.last_reopen = None;
        Ok(())
    }

    fn write(&mut self, samples: &[u8]) -> Result<(), String> {
        let Some(format) = self.format else {
            return Err("audio device not open".into());
        };
        self.forward_tap(&format, samples);

        let want = self.speaker.load(Ordering::Relaxed);
        let default_changed = want == DEFAULT_DEVICE
            && self
                .device
                .as_ref()
                .is_some_and(win::Device::default_changed);
        if want != self.opened_on
            || default_changed
            || (self.device.is_none()
                && self
                    .last_reopen
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1)))
        {
            self.reopen(&format, want);
        }

        if self.device.is_none() {
            self.dropped += 1;
            return Ok(());
        }

        let vol = get_volume(&self.volume);
        let scaled = (vol - 1.0).abs() >= f32::EPSILON;
        if scaled {
            scale_pcm(&format, samples, vol, &mut self.scratch);
        }
        let data = if scaled { &self.scratch } else { samples };

        let res = self
            .device
            .as_mut()
            .expect("device checked above")
            .write(data);
        match res {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.dropped += 1;
                Ok(())
            }
            Err(win::WriteError::DeviceInvalidated) => {
                rdp::trace!("audio: WASAPI device invalidated, reopening");
                if self.reopen(&format, want)
                    && let Some(dev) = self.device.as_mut()
                {
                    let retry = if scaled { &self.scratch } else { samples };
                    match dev.write(retry) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {
                            self.dropped += 1;
                            return Ok(());
                        }
                        Err(e) => {
                            rdp::trace!("audio: write after reopen failed: {e:?}");
                            self.device = None;
                            self.last_reopen = Some(Instant::now());
                        }
                    }
                }
                self.dropped += 1;
                Ok(())
            }
            Err(win::WriteError::Other(e)) => Err(e),
        }
    }

    fn close(&mut self) {
        // Device::drop stops playback and releases the COM interfaces.
        self.device = None;
        self.format = None;
        self.last_reopen = None;
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
impl AudioBackend for WaveOut {
    fn open(&mut self, _format: &PcmFormat) -> Result<(), String> {
        Err("no audio output on this platform".into())
    }

    fn write(&mut self, _samples: &[u8]) -> Result<(), String> {
        Err("no audio output on this platform".into())
    }

    fn close(&mut self) {}
}

/// Scales PCM `samples` in-memory by `volume` (`0.0..=1.0`) into `out`.
#[cfg_attr(not(windows), allow(dead_code))]
fn scale_pcm(format: &PcmFormat, samples: &[u8], volume: f32, out: &mut Vec<u8>) {
    out.clear();
    let v = clamp_volume(volume);
    if v <= 0.0 {
        let silence = if format.bits == 8 { 0x80 } else { 0x00 };
        out.resize(samples.len(), silence);
        return;
    }
    if v >= 1.0 {
        out.extend_from_slice(samples);
        return;
    }
    match format.bits {
        16 => {
            out.reserve(samples.len());
            let (chunks, remainder) = samples.as_chunks::<2>();
            for c in chunks {
                let s = i16::from_le_bytes(*c);
                let scaled = (s as f32 * v)
                    .round()
                    .clamp(i16::MIN as f32, i16::MAX as f32) as i16;
                out.extend_from_slice(&scaled.to_le_bytes());
            }
            out.extend_from_slice(remainder);
        }
        8 => {
            out.reserve(samples.len());
            for &b in samples {
                let centered = i32::from(b) - 128;
                let scaled = (centered as f32 * v).round().clamp(-128.0, 127.0) as i32 + 128;
                out.push(scaled as u8);
            }
        }
        _ => out.extend_from_slice(samples),
    }
}

/// WAVEFORMATEX fields for a PCM format, as
/// (wFormatTag, nChannels, nSamplesPerSec, nAvgBytesPerSec, nBlockAlign, wBitsPerSample).
#[cfg_attr(not(windows), allow(dead_code))]
fn wave_format(f: &PcmFormat) -> (u16, u16, u32, u32, u16, u16) {
    (
        1, // WAVE_FORMAT_PCM
        f.channels,
        f.sample_rate,
        f.avg_bytes_per_sec(),
        f.block_align(),
        f.bits,
    )
}

#[cfg(windows)]
mod win {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use rdp::rdpsnd::PcmFormat;
    use windows::Win32::Devices::FunctionDiscovery::PKEY_Device_FriendlyName;
    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::Media::Audio::{
        AUDCLNT_E_DEVICE_INVALIDATED, AUDCLNT_E_SERVICE_NOT_RUNNING, AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, DEVICE_STATE,
        DEVICE_STATE_ACTIVE, EDataFlow, ERole, IAudioClient, IAudioRenderClient, IMMDevice,
        IMMDeviceEnumerator, IMMNotificationClient, IMMNotificationClient_Impl, MMDeviceEnumerator,
        WAVEFORMATEX, eConsole, eMultimedia, eRender,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
        STGM_READ,
    };
    use windows::Win32::System::Variant::VT_LPWSTR;
    use windows::core::{PCWSTR, implement};

    use super::{DEFAULT_DEVICE, wave_format};

    /// Shared-mode buffer duration in 100 ns units (250 ms) to absorb network
    /// jitter without adding excessive playback latency.
    const BUFFER_HNS: i64 = 2_500_000;

    #[derive(Debug)]
    pub enum WriteError {
        DeviceInvalidated,
        Other(String),
    }

    fn is_invalidated(e: &windows::core::Error) -> bool {
        e.code() == AUDCLNT_E_DEVICE_INVALIDATED || e.code() == AUDCLNT_E_SERVICE_NOT_RUNNING
    }

    fn map_err(what: &str) -> impl FnOnce(windows::core::Error) -> String + '_ {
        move |e| format!("WASAPI {what} failed: {e}")
    }

    fn map_write_err(what: &str) -> impl FnOnce(windows::core::Error) -> WriteError + '_ {
        move |e| {
            if is_invalidated(&e) {
                WriteError::DeviceInvalidated
            } else {
                WriteError::Other(format!("WASAPI {what} failed: {e}"))
            }
        }
    }

    /// Balances `CoInitializeEx(COINIT_MULTITHREADED)` when this thread owns
    /// the initialization. Must be the last field of any struct holding COM
    /// interfaces so interfaces drop before `CoUninitialize`.
    struct ComGuard(bool);

    impl ComGuard {
        fn init() -> Self {
            // SAFETY: balanced in Drop only when CoInitializeEx succeeded.
            let ok = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() };
            Self(ok)
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: matches the successful CoInitializeEx in init.
                unsafe { CoUninitialize() };
            }
        }
    }

    #[implement(IMMNotificationClient)]
    struct DefaultDeviceWatcher {
        changed: Arc<AtomicBool>,
    }

    impl IMMNotificationClient_Impl for DefaultDeviceWatcher_Impl {
        fn OnDeviceStateChanged(
            &self,
            _pwstrdeviceid: &PCWSTR,
            _dwnewstate: DEVICE_STATE,
        ) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDeviceAdded(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDeviceRemoved(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDefaultDeviceChanged(
            &self,
            flow: EDataFlow,
            role: ERole,
            _pwstrdefaultdeviceid: &PCWSTR,
        ) -> windows::core::Result<()> {
            if flow == eRender && (role == eConsole || role == eMultimedia) {
                self.changed.store(true, Ordering::Release);
            }
            Ok(())
        }

        fn OnPropertyValueChanged(
            &self,
            _pwstrdeviceid: &PCWSTR,
            _key: &PROPERTYKEY,
        ) -> windows::core::Result<()> {
            Ok(())
        }
    }

    fn friendly_name(device: &IMMDevice) -> Option<String> {
        // SAFETY: read-only property store query; PROPVARIANT clears on Drop.
        unsafe {
            let store = device.OpenPropertyStore(STGM_READ).ok()?;
            let prop = store.GetValue(&PKEY_Device_FriendlyName).ok()?;
            let s = if prop.vt() == VT_LPWSTR {
                let p = prop.Anonymous.Anonymous.Anonymous.pwszVal;
                if p.is_null() {
                    return None;
                }
                p.to_string().ok()
            } else {
                let s = prop.to_string();
                (!s.is_empty()).then_some(s)
            };
            s.filter(|name| !name.is_empty())
        }
    }

    pub fn devices() -> Vec<String> {
        let _com = ComGuard::init();
        // SAFETY: COM is initialized on this thread; valid CLSID and flags.
        unsafe {
            let Ok(enumerator) =
                CoCreateInstance::<_, IMMDeviceEnumerator>(&MMDeviceEnumerator, None, CLSCTX_ALL)
            else {
                return Vec::new();
            };
            let Ok(collection) = enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) else {
                return Vec::new();
            };
            let count = collection.GetCount().unwrap_or(0);
            (0..count)
                .map(|i| {
                    collection
                        .Item(i)
                        .ok()
                        .and_then(|dev| friendly_name(&dev))
                        .unwrap_or_else(|| format!("Speaker {}", i + 1))
                })
                .collect()
        }
    }

    /// An open WASAPI shared-mode render stream.
    pub struct Device {
        render: IAudioRenderClient,
        client: IAudioClient,
        watcher: Option<IMMNotificationClient>,
        enumerator: IMMDeviceEnumerator,
        default_changed: Arc<AtomicBool>,
        buffer_frames: u32,
        block_align: u16,
        _com: ComGuard,
    }

    // SAFETY: WASAPI COM interfaces are created in the multithreaded apartment
    // (or live on the owning session worker thread); Device is owned by one
    // thread at a time (`AudioBackend: Send`).
    unsafe impl Send for Device {}

    impl Device {
        pub fn open(format: &PcmFormat, device_idx: u32) -> Result<Self, String> {
            let com = ComGuard::init();
            let (tag, channels, rate, avg, align, bits) = wave_format(format);
            if align == 0 {
                return Err("audio format has zero block align".into());
            }
            let wfx = WAVEFORMATEX {
                wFormatTag: tag,
                nChannels: channels,
                nSamplesPerSec: rate,
                nAvgBytesPerSec: avg,
                nBlockAlign: align,
                wBitsPerSample: bits,
                cbSize: 0,
            };

            // SAFETY: COM interfaces created and checked via Result; `wfx` lives
            // across `IAudioClient::Initialize`.
            unsafe {
                let enumerator: IMMDeviceEnumerator =
                    CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                        .map_err(map_err("device enumerator"))?;

                let endpoint = if device_idx == DEFAULT_DEVICE {
                    enumerator
                        .GetDefaultAudioEndpoint(eRender, eConsole)
                        .or_else(|_| enumerator.GetDefaultAudioEndpoint(eRender, eMultimedia))
                        .map_err(map_err("default output device"))?
                } else {
                    let collection = enumerator
                        .EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE)
                        .map_err(map_err("enumerate output devices"))?;
                    let count = collection.GetCount().map_err(map_err("device count"))?;
                    if device_idx < count {
                        collection
                            .Item(device_idx)
                            .map_err(map_err("output device"))?
                    } else {
                        enumerator
                            .GetDefaultAudioEndpoint(eRender, eConsole)
                            .or_else(|_| enumerator.GetDefaultAudioEndpoint(eRender, eMultimedia))
                            .map_err(map_err("fallback default output device"))?
                    }
                };

                let client: IAudioClient = endpoint
                    .Activate(CLSCTX_ALL, None)
                    .map_err(map_err("activate audio client"))?;

                let flags =
                    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
                client
                    .Initialize(AUDCLNT_SHAREMODE_SHARED, flags, BUFFER_HNS, 0, &wfx, None)
                    .map_err(map_err("initialize shared stream"))?;

                let buffer_frames = client.GetBufferSize().map_err(map_err("buffer size"))?;
                let render: IAudioRenderClient = client
                    .GetService()
                    .map_err(map_err("render client service"))?;

                let default_changed = Arc::new(AtomicBool::new(false));
                let watcher = if device_idx == DEFAULT_DEVICE {
                    let client_cb: IMMNotificationClient = DefaultDeviceWatcher {
                        changed: default_changed.clone(),
                    }
                    .into();
                    match enumerator.RegisterEndpointNotificationCallback(&client_cb) {
                        Ok(()) => Some(client_cb),
                        Err(e) => {
                            rdp::trace!("audio: default-device notification unavailable: {e}");
                            None
                        }
                    }
                } else {
                    None
                };

                client.Start().map_err(map_err("start render stream"))?;

                Ok(Self {
                    render,
                    client,
                    watcher,
                    enumerator,
                    default_changed,
                    buffer_frames,
                    block_align: align,
                    _com: com,
                })
            }
        }

        pub fn default_changed(&self) -> bool {
            self.default_changed.swap(false, Ordering::AcqRel)
        }

        /// Writes up to the available ring-buffer capacity without blocking.
        /// Returns `Ok(false)` if any frames were dropped because the buffer
        /// was full.
        pub fn write(&mut self, samples: &[u8]) -> Result<bool, WriteError> {
            let align = usize::from(self.block_align);
            let total_frames = samples.len() / align;
            if total_frames == 0 {
                return Ok(true);
            }
            // SAFETY: valid owned WASAPI interfaces; `GetBuffer(frames)` yields
            // a writable buffer of `frames * align` bytes released immediately.
            unsafe {
                let padding = self
                    .client
                    .GetCurrentPadding()
                    .map_err(map_write_err("padding"))?;
                let available = self.buffer_frames.saturating_sub(padding);
                if available == 0 {
                    return Ok(false);
                }
                let frames = (total_frames as u32).min(available);
                let byte_len = frames as usize * align;
                let dst = self
                    .render
                    .GetBuffer(frames)
                    .map_err(map_write_err("get render buffer"))?;
                std::ptr::copy_nonoverlapping(samples.as_ptr(), dst, byte_len);
                self.render
                    .ReleaseBuffer(frames, 0)
                    .map_err(map_write_err("release render buffer"))?;
                Ok(frames as usize == total_frames)
            }
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            // SAFETY: valid owned COM interfaces dropped before `_com`.
            unsafe {
                let _ = self.client.Stop();
                if let Some(w) = self.watcher.take() {
                    let _ = self.enumerator.UnregisterEndpointNotificationCallback(&w);
                }
            }
        }
    }
}

/// Full friendly names of the active local output endpoints.
pub fn output_devices() -> Vec<String> {
    #[cfg(windows)]
    {
        win::devices()
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::audio_devices(false)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Vec::new()
}

/// The output endpoint index of a device saved by name; None: the default (or gone).
pub fn device_index(name: Option<&str>) -> Option<u32> {
    let name = name?;
    output_devices()
        .iter()
        .position(|d| d == name)
        .map(|i| i as u32)
}

#[cfg(target_os = "macos")]
impl AudioBackend for WaveOut {
    fn open(&mut self, format: &PcmFormat) -> Result<(), String> {
        self.close();
        let device = self.speaker.load(Ordering::Relaxed);
        self.mac_device = Some(crate::macos::Audio::open(format, false, device)?);
        self.format = Some(*format);
        self.opened_on = device;
        Ok(())
    }
    fn write(&mut self, samples: &[u8]) -> Result<(), String> {
        let format = self.format.ok_or("Audio device is not open")?;
        self.forward_tap(&format, samples);
        if self.speaker.load(Ordering::Relaxed) != self.opened_on {
            self.open(&format)?;
        }
        scale_pcm(
            &format,
            samples,
            get_volume(&self.volume),
            &mut self.scratch,
        );
        self.mac_device
            .as_mut()
            .ok_or("Audio device is not open")?
            .write(&self.scratch)
    }
    fn close(&mut self) {
        self.mac_device = None;
        self.format = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // No device is opened here: only pure helpers, volume scaling, tap, and closed state.

    const STEREO_48: PcmFormat = PcmFormat {
        channels: 2,
        sample_rate: 48_000,
        bits: 16,
    };

    #[test]
    fn wave_format_for_48k_stereo() {
        assert_eq!(wave_format(&STEREO_48), (1, 2, 48_000, 192_000, 4, 16));
    }

    #[test]
    fn write_before_open_is_an_error() {
        let mut w = WaveOut::default();
        assert!(w.write(&[0; 4]).is_err());
        w.close();
        assert_eq!(w.dropped, 0);
    }

    #[test]
    fn clamp_volume_and_atomic_round_trip() {
        let vol = default_volume();
        assert_eq!(get_volume(&vol), 1.0);
        set_volume(&vol, 0.4);
        assert!((get_volume(&vol) - 0.4).abs() < 1e-6);
        set_volume(&vol, -2.0);
        assert_eq!(get_volume(&vol), 0.0);
        set_volume(&vol, 5.0);
        assert_eq!(get_volume(&vol), 1.0);
        set_volume(&vol, f32::NAN);
        assert_eq!(get_volume(&vol), 1.0);
    }

    #[test]
    fn scale_pcm_16bit_volume_and_mute() {
        let input: Vec<u8> = [1000i16, -2000i16, i16::MAX, i16::MIN]
            .into_iter()
            .flat_map(i16::to_le_bytes)
            .collect();
        let mut out = Vec::new();

        scale_pcm(&STEREO_48, &input, 1.0, &mut out);
        assert_eq!(out, input);

        scale_pcm(&STEREO_48, &input, 0.5, &mut out);
        let (chunks, _) = out.as_chunks::<2>();
        let scaled: Vec<i16> = chunks.iter().map(|c| i16::from_le_bytes(*c)).collect();
        assert_eq!(scaled, [500, -1000, 16384, -16384]);

        scale_pcm(&STEREO_48, &input, 0.0, &mut out);
        assert_eq!(out, vec![0u8; input.len()]);
    }

    #[test]
    fn scale_pcm_8bit_unsigned_centered_at_128() {
        let fmt = PcmFormat {
            channels: 1,
            sample_rate: 22_050,
            bits: 8,
        };
        let input = [128u8, 228, 28, 255, 0];
        let mut out = Vec::new();

        scale_pcm(&fmt, &input, 0.0, &mut out);
        assert_eq!(out, [128u8; 5]);

        scale_pcm(&fmt, &input, 0.5, &mut out);
        assert_eq!(out, [128, 178, 78, 192, 64]);

        scale_pcm(&fmt, &input, 1.0, &mut out);
        assert_eq!(out, input);
    }

    #[test]
    fn audio_tap_slot_attach_and_detach() {
        let slot = new_audio_tap();
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen_cb = seen.clone();
        set_audio_tap(
            &slot,
            Some(Arc::new(move |fmt, data| {
                assert_eq!(*fmt, STEREO_48);
                seen_cb.lock().unwrap().extend_from_slice(data);
            })),
        );
        if let Some(cb) = slot.lock().unwrap().clone() {
            cb(&STEREO_48, &[1, 2, 3, 4]);
        }
        assert_eq!(&*seen.lock().unwrap(), &[1, 2, 3, 4]);

        set_audio_tap(&slot, None);
        assert!(slot.lock().unwrap().is_none());
    }
}
