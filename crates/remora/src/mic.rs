//! Local microphone for the `AUDIO_INPUT` channel: [`WaveIn`] captures PCM
//! through the Windows Audio Session API (WASAPI) in shared mode, and
//! [`input_devices`] lists the active capture endpoints by full friendly name.
//!
//! The backend runs on the session worker thread and never blocks it: each
//! session tick drains any queued WASAPI capture packets via
//! `IAudioCaptureClient` without waiting for more. Nothing is opened until
//! the server starts recording and the user has switched the microphone on.

use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::time::{Duration, Instant};

use rdp::audin::CaptureBackend;
use rdp::rdpsnd::{CLIENT_FORMATS, PcmFormat};

/// The capture device a session uses: an index into [`input_devices`], or
/// None for the system default. Read when capture starts and checked on read.
pub type DeviceChoice = Arc<Mutex<Option<u32>>>;

/// Full friendly names of the active WASAPI capture endpoints.
#[cfg(windows)]
pub fn input_devices() -> Vec<String> {
    win::devices()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn input_devices() -> Vec<String> {
    Vec::new()
}

/// Capture backend on a WASAPI shared-mode capture endpoint.
pub struct WaveIn {
    device: DeviceChoice,
    #[cfg(target_os = "macos")]
    mac_capture: Option<crate::macos::Audio>,
    #[cfg(windows)]
    capture: Option<win::Capture>,
    #[cfg(any(windows, target_os = "macos"))]
    active_format: Option<(PcmFormat, u32)>,
    #[cfg(any(windows, target_os = "macos"))]
    opened_device: Option<u32>,
    #[cfg(windows)]
    last_reopen: Option<Instant>,
}

impl WaveIn {
    pub fn new(device: DeviceChoice) -> Self {
        Self {
            device,
            #[cfg(target_os = "macos")]
            mac_capture: None,
            #[cfg(windows)]
            capture: None,
            #[cfg(any(windows, target_os = "macos"))]
            active_format: None,
            #[cfg(any(windows, target_os = "macos"))]
            opened_device: None,
            #[cfg(windows)]
            last_reopen: None,
        }
    }

    fn chosen_device(&self) -> Option<u32> {
        *self.device.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[cfg(windows)]
    fn reopen(&mut self, format: &PcmFormat, frames_per_packet: u32, want: Option<u32>) -> bool {
        self.capture = None;
        let buffer_hns = buffer_duration_hns(format, frames_per_packet);
        match win::Capture::open(want, format, buffer_hns) {
            Ok(cap) => {
                self.capture = Some(cap);
                self.opened_device = want;
                self.last_reopen = None;
                true
            }
            Err(e) => {
                rdp::trace!("mic: WASAPI reopen failed: {e}");
                self.last_reopen = Some(Instant::now());
                false
            }
        }
    }
}

/// WASAPI shared-mode buffer duration in 100 ns units (4x server packet,
/// clamped to 200..=1000 ms) so brief scheduler pauses do not drop packets.
#[cfg_attr(not(windows), allow(dead_code))]
fn buffer_duration_hns(format: &PcmFormat, frames_per_packet: u32) -> i64 {
    let rate = u64::from(format.sample_rate.max(1));
    let hns = u64::from(frames_per_packet) * 4 * 10_000_000 / rate;
    hns.clamp(2_000_000, 10_000_000) as i64
}

/// PCM silence byte when WASAPI marks a captured packet `AUDCLNT_BUFFERFLAGS_SILENT`.
#[cfg_attr(not(windows), allow(dead_code))]
fn silence_byte(bits: u16) -> u8 {
    if bits == 8 { 0x80 } else { 0x00 }
}

impl CaptureBackend for WaveIn {
    fn formats(&self) -> Vec<PcmFormat> {
        // WASAPI auto-conversion (AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM) converts
        // from the endpoint's mix format to every PCM format the client knows.
        CLIENT_FORMATS.to_vec()
    }

    #[cfg(windows)]
    fn start(&mut self, format: &PcmFormat, frames_per_packet: u32) -> Result<(), String> {
        self.stop();
        let want = self.chosen_device();
        let buffer_hns = buffer_duration_hns(format, frames_per_packet);
        self.capture = Some(win::Capture::open(want, format, buffer_hns)?);
        self.active_format = Some((*format, frames_per_packet));
        self.opened_device = want;
        self.last_reopen = None;
        Ok(())
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn start(&mut self, _format: &PcmFormat, _frames_per_packet: u32) -> Result<(), String> {
        let _ = self.chosen_device();
        Err("no audio capture on this platform".into())
    }

    #[cfg(windows)]
    fn read(&mut self) -> Option<Vec<u8>> {
        let (format, frames_per_packet) = self.active_format?;
        let want = self.chosen_device();
        let default_changed = want.is_none()
            && self
                .capture
                .as_ref()
                .is_some_and(win::Capture::default_changed);
        if want != self.opened_device
            || default_changed
            || (self.capture.is_none()
                && self
                    .last_reopen
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1)))
        {
            self.reopen(&format, frames_per_packet, want);
        }

        let res = self.capture.as_mut()?.read();
        match res {
            Ok(pkt) => pkt,
            Err(win::ReadError::DeviceInvalidated) => {
                rdp::trace!("mic: WASAPI capture device invalidated, reopening");
                if self.reopen(&format, frames_per_packet, want) {
                    self.capture.as_mut()?.read().ok().flatten()
                } else {
                    None
                }
            }
            Err(win::ReadError::Other(e)) => {
                rdp::trace!("mic: WASAPI read failed: {e}");
                None
            }
        }
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn read(&mut self) -> Option<Vec<u8>> {
        None
    }

    #[cfg(target_os = "macos")]
    fn start(&mut self, format: &PcmFormat, frames_per_packet: u32) -> Result<(), String> {
        self.stop();
        let want = self.chosen_device();
        self.mac_capture = Some(crate::macos::Audio::open(
            format,
            true,
            want.unwrap_or(u32::MAX),
        )?);
        self.active_format = Some((*format, frames_per_packet));
        self.opened_device = want;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    fn read(&mut self) -> Option<Vec<u8>> {
        let (format, frames) = self.active_format?;
        if self.chosen_device() != self.opened_device {
            self.start(&format, frames).ok()?;
        }
        self.mac_capture.as_mut()?.read()
    }
    fn stop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            self.mac_capture = None;
            self.active_format = None;
        }
        // Capture::drop stops recording and releases the COM interfaces.
        #[cfg(windows)]
        {
            self.capture = None;
            self.active_format = None;
            self.last_reopen = None;
        }
    }
}

#[cfg(windows)]
mod win {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use rdp::rdpsnd::PcmFormat;
    use windows::Win32::Devices::FunctionDiscovery::PKEY_Device_FriendlyName;
    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::Media::Audio::{
        AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_E_DEVICE_INVALIDATED, AUDCLNT_E_SERVICE_NOT_RUNNING,
        AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
        AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, DEVICE_STATE, DEVICE_STATE_ACTIVE, EDataFlow,
        ERole, IAudioCaptureClient, IAudioClient, IMMDevice, IMMDeviceEnumerator,
        IMMNotificationClient, IMMNotificationClient_Impl, MMDeviceEnumerator, WAVE_FORMAT_PCM,
        WAVEFORMATEX, eCapture, eCommunications, eConsole,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
        STGM_READ,
    };
    use windows::Win32::System::Variant::VT_LPWSTR;
    use windows::core::{PCWSTR, implement};

    use super::silence_byte;

    #[derive(Debug)]
    pub enum ReadError {
        DeviceInvalidated,
        Other(String),
    }

    fn is_invalidated(e: &windows::core::Error) -> bool {
        e.code() == AUDCLNT_E_DEVICE_INVALIDATED || e.code() == AUDCLNT_E_SERVICE_NOT_RUNNING
    }

    fn map_err(what: &str) -> impl FnOnce(windows::core::Error) -> String + '_ {
        move |e| format!("WASAPI {what} failed: {e}")
    }

    fn map_read_err(what: &str) -> impl FnOnce(windows::core::Error) -> ReadError + '_ {
        move |e| {
            if is_invalidated(&e) {
                ReadError::DeviceInvalidated
            } else {
                ReadError::Other(format!("WASAPI {what} failed: {e}"))
            }
        }
    }

    /// Balances `CoInitializeEx(COINIT_MULTITHREADED)` when this thread owns
    /// the initialization. Must be the last field of [`Capture`] so COM
    /// interfaces drop before `CoUninitialize`.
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
    struct DefaultCaptureWatcher {
        changed: Arc<AtomicBool>,
    }

    impl IMMNotificationClient_Impl for DefaultCaptureWatcher_Impl {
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
            if flow == eCapture && (role == eConsole || role == eCommunications) {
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
            let Ok(collection) = enumerator.EnumAudioEndpoints(eCapture, DEVICE_STATE_ACTIVE)
            else {
                return Vec::new();
            };
            let count = collection.GetCount().unwrap_or(0);
            (0..count)
                .map(|i| {
                    collection
                        .Item(i)
                        .ok()
                        .and_then(|dev| friendly_name(&dev))
                        .unwrap_or_else(|| format!("Microphone {}", i + 1))
                })
                .collect()
        }
    }

    /// An open, recording WASAPI shared-mode capture stream.
    pub struct Capture {
        capture: IAudioCaptureClient,
        client: IAudioClient,
        watcher: Option<IMMNotificationClient>,
        enumerator: IMMDeviceEnumerator,
        default_changed: Arc<AtomicBool>,
        block_align: u16,
        bits: u16,
        _com: ComGuard,
    }

    // SAFETY: WASAPI COM interfaces are created in the multithreaded apartment
    // (or live on the owning session worker thread); Capture is owned by one
    // thread at a time (`CaptureBackend: Send`).
    unsafe impl Send for Capture {}

    impl Capture {
        pub fn open(
            device: Option<u32>,
            format: &PcmFormat,
            buffer_hns: i64,
        ) -> Result<Self, String> {
            let com = ComGuard::init();
            let align = format.block_align();
            if align == 0 {
                return Err("capture format has zero block align".into());
            }
            let wfx = WAVEFORMATEX {
                wFormatTag: WAVE_FORMAT_PCM as u16,
                nChannels: format.channels,
                nSamplesPerSec: format.sample_rate,
                nAvgBytesPerSec: format.avg_bytes_per_sec(),
                nBlockAlign: align,
                wBitsPerSample: format.bits,
                cbSize: 0,
            };

            // SAFETY: COM interfaces created and checked via Result; `wfx` lives
            // across `IAudioClient::Initialize`.
            unsafe {
                let enumerator: IMMDeviceEnumerator =
                    CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                        .map_err(map_err("device enumerator"))?;

                let endpoint = match device {
                    Some(idx) => {
                        let collection = enumerator
                            .EnumAudioEndpoints(eCapture, DEVICE_STATE_ACTIVE)
                            .map_err(map_err("enumerate capture devices"))?;
                        let count = collection.GetCount().map_err(map_err("device count"))?;
                        if idx >= count {
                            return Err(format!("capture device {idx} not found"));
                        }
                        collection.Item(idx).map_err(map_err("capture device"))?
                    }
                    None => enumerator
                        .GetDefaultAudioEndpoint(eCapture, eConsole)
                        .or_else(|_| enumerator.GetDefaultAudioEndpoint(eCapture, eCommunications))
                        .map_err(map_err("default capture device"))?,
                };

                let client: IAudioClient = endpoint
                    .Activate(CLSCTX_ALL, None)
                    .map_err(map_err("activate capture client"))?;

                let flags =
                    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
                client
                    .Initialize(AUDCLNT_SHAREMODE_SHARED, flags, buffer_hns, 0, &wfx, None)
                    .map_err(map_err("initialize shared capture"))?;

                let capture: IAudioCaptureClient = client
                    .GetService()
                    .map_err(map_err("capture client service"))?;

                let default_changed = Arc::new(AtomicBool::new(false));
                let watcher = if device.is_none() {
                    let client_cb: IMMNotificationClient = DefaultCaptureWatcher {
                        changed: default_changed.clone(),
                    }
                    .into();
                    match enumerator.RegisterEndpointNotificationCallback(&client_cb) {
                        Ok(()) => Some(client_cb),
                        Err(e) => {
                            rdp::trace!("mic: default-device notification unavailable: {e}");
                            None
                        }
                    }
                } else {
                    None
                };

                client.Start().map_err(map_err("start capture stream"))?;

                Ok(Self {
                    capture,
                    client,
                    watcher,
                    enumerator,
                    default_changed,
                    block_align: align,
                    bits: format.bits,
                    _com: com,
                })
            }
        }

        pub fn default_changed(&self) -> bool {
            self.default_changed.swap(false, Ordering::AcqRel)
        }

        /// Reads the next captured packet without blocking, or `Ok(None)` when
        /// none is ready yet.
        pub fn read(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
            // SAFETY: valid owned WASAPI interfaces; packet bytes are copied
            // before `ReleaseBuffer`.
            unsafe {
                let next = self
                    .capture
                    .GetNextPacketSize()
                    .map_err(map_read_err("next packet size"))?;
                if next == 0 {
                    return Ok(None);
                }
                let mut ptr = std::ptr::null_mut();
                let mut frames = 0u32;
                let mut flags = 0u32;
                self.capture
                    .GetBuffer(&mut ptr, &mut frames, &mut flags, None, None)
                    .map_err(map_read_err("get capture buffer"))?;
                if frames == 0 {
                    let _ = self.capture.ReleaseBuffer(0);
                    return Ok(None);
                }
                let byte_len = frames as usize * usize::from(self.block_align);
                let silent = (flags & (AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)) != 0 || ptr.is_null();
                let audio = if silent {
                    vec![silence_byte(self.bits); byte_len]
                } else {
                    std::slice::from_raw_parts(ptr, byte_len).to_vec()
                };
                self.capture
                    .ReleaseBuffer(frames)
                    .map_err(map_read_err("release capture buffer"))?;
                Ok(Some(audio))
            }
        }
    }

    impl Drop for Capture {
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

/// The capture endpoint index of a microphone saved by name; None: the
/// default (or gone).
pub fn device_index(name: Option<&str>) -> Option<u32> {
    let name = name?;
    input_devices()
        .iter()
        .position(|d| d == name)
        .map(|i| i as u32)
}

#[cfg(target_os = "macos")]
pub fn input_devices() -> Vec<String> {
    crate::macos::audio_devices(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    // No device is opened or enumerated here: only the pure helpers and the
    // closed state. Live capture is never tested automatically.

    const STEREO_48: PcmFormat = PcmFormat {
        channels: 2,
        sample_rate: 48_000,
        bits: 16,
    };

    #[test]
    fn buffer_duration_hns_is_clamped_to_200_to_1000_ms() {
        // 960 frames @ 48 kHz = 20 ms -> 4x = 80 ms -> clamped to 200 ms.
        assert_eq!(buffer_duration_hns(&STEREO_48, 960), 2_000_000);
        // 4800 frames @ 48 kHz = 100 ms -> 4x = 400 ms.
        assert_eq!(buffer_duration_hns(&STEREO_48, 4_800), 4_000_000);
        // Huge packet -> clamped to 1000 ms.
        assert_eq!(buffer_duration_hns(&STEREO_48, 100_000), 10_000_000);
    }

    #[test]
    fn silence_byte_matches_pcm_bit_depth() {
        assert_eq!(silence_byte(8), 0x80);
        assert_eq!(silence_byte(16), 0x00);
    }

    #[test]
    fn closed_backend_reads_nothing() {
        let mut w = WaveIn::new(Arc::new(Mutex::new(Some(3))));
        assert_eq!(w.chosen_device(), Some(3));
        assert!(w.read().is_none());
        w.stop();
        assert_eq!(w.formats(), CLIENT_FORMATS);
    }

    /// Records one second from the default microphone. Never run
    /// automatically: it opens the owner's real capture device.
    #[test]
    #[ignore = "records from the real microphone"]
    fn live_capture_default_device() {
        let mut w = WaveIn::new(Arc::new(Mutex::new(None)));
        w.start(&STEREO_48, 960).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let mut total = 0;
        while std::time::Instant::now() < until {
            while let Some(b) = w.read() {
                total += b.len();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        w.stop();
        assert!(total > 0);
    }
}
