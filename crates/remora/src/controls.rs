//! Live per-session controls: the virtual channels a session opens and the
//! handles the UI uses to switch sharing on and off without reconnecting.
//!
//! Every session declares all channels at connect time (the protocol cannot
//! add them later); sharing itself starts off and follows the drawer toggles.

use rdp::{
    AudioHandle, AudioInputHandle, ClipboardHandle, DisplayHandle, Drdynvc, RdpdrHandle,
    StaticChannel, StaticOverDvc,
};

use crate::audio::{AudioTap, AudioTapFn, DEFAULT_DEVICE, Speaker, Volume, WaveOut};
use crate::mic::{DeviceChoice, WaveIn};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::clipboard::WindowsClipboard;
use crate::printing::WindowsSpooler;
use crate::serial::WinSerial;
use crate::smartcard::WinSCard;

pub struct Controls {
    display: DisplayHandle,
    clipboard: ClipboardHandle,
    devices: RdpdrHandle,
    /// Sound over `rdpsnd` and over `AUDIO_PLAYBACK_DVC`; the server uses one.
    audio: [AudioHandle; 2],
    speaker: Speaker,
    volume: Volume,
    audio_tap: AudioTap,
    /// Microphone over the `AUDIO_INPUT` dynamic channel (MS-RDPEAI).
    microphone: AudioInputHandle,
    /// Capture device for the microphone; read when capture starts.
    mic_device: DeviceChoice,
    /// This PC's cameras over `RDCamera_*` dynamic channels (MS-RDPECAM);
    /// None when the PC had no camera when the session started.
    cameras: Option<rdp::CameraHandle>,
    /// Device ids of the printers currently shared.
    printers: Mutex<Vec<u32>>,
    /// Device id of the shared smart card subsystem, while shared.
    smart_card: Mutex<Option<u32>>,
    /// Shared serial and parallel ports: (port name, device id).
    ports: Mutex<Vec<(String, u32)>>,
    /// Touch and pen over `Microsoft::Windows::RDS::Input` (MS-RDPEI); only
    /// declared when this PC has a digitizer (MS-RDPEI 3.3.3).
    touch: Option<rdp::TouchHandle>,
    /// The server helper (`Remora::Ctl`, `Remora::Bulk`); inert unless a
    /// helper opens its channels on a TLS-protected connection.
    helper: crate::helper::HelperHandle,
}

impl Controls {
    /// The channel handlers for a new session, and the handles to steer them.
    /// `owner`: the main window's HWND, needed to set the local clipboard.
    /// `helper`: the tab's server helper, kept across its reconnects so file
    /// transfers resume ([`crate::helper::HelperHandle::reattach`]).
    pub fn build(
        client_name: &str,
        owner: isize,
        helper: &crate::helper::HelperHandle,
    ) -> (Vec<Box<dyn StaticChannel>>, Controls) {
        let (display_channel, display) = rdp::display_control();
        let (cliprdr, clipboard) = rdp::cliprdr(Box::new(WindowsClipboard::new(owner)));
        let (rdpdr, devices) = rdp::rdpdr(client_name);
        // Windows 8+ opens audio as the AUDIO_PLAYBACK_DVC dynamic channel and
        // falls back to the static rdpsnd channel, which also needs rdpdr
        // declared (MS-RDPEA 2.1). Offer both; whichever opens plays.
        let speaker: Speaker = Arc::new(AtomicU32::new(DEFAULT_DEVICE));
        let volume = crate::audio::default_volume();
        let audio_tap = crate::audio::new_audio_tap();
        // Compressed formats: ADPCM in the library, AAC and MP3 on Media
        // Foundation where present; PCM stays the fallback.
        let codecs = || rdp::AudioCodecs {
            adpcm: true,
            decoder: crate::audio_mf::decoder(),
        };
        let (rdpsnd, audio_static) = rdp::rdpsnd_with(
            Box::new(WaveOut::with_controls(
                speaker.clone(),
                volume.clone(),
                audio_tap.clone(),
            )),
            codecs(),
        );
        let (audio_dvc_channel, audio_dvc) = rdp::rdpsnd_with(
            Box::new(WaveOut::with_controls(
                speaker.clone(),
                volume.clone(),
                audio_tap.clone(),
            )),
            codecs(),
        );
        let mic_device: DeviceChoice = Arc::new(Mutex::new(None));
        let (audin, microphone) = rdp::audin(Box::new(WaveIn::new(mic_device.clone())));
        let mut dynamic: Vec<Box<dyn rdp::DynamicChannel>> = vec![
            Box::new(display_channel),
            Box::new(StaticOverDvc::new("AUDIO_PLAYBACK_DVC", audio_dvc_channel)),
            Box::new(audin),
        ];
        // Every camera present now gets its channel (listed, not opened);
        // each is announced to the server only once it is shared.
        let local_cameras = crate::camera::list();
        let cameras = (!local_cameras.is_empty()).then(|| {
            let devices = local_cameras
                .iter()
                .map(|c| {
                    let backend: Box<dyn rdp::CameraBackend> =
                        Box::new(crate::camera::MfCamera::new(&c.link));
                    (c.name.clone(), backend)
                })
                .collect();
            let (channels, handle) = rdp::cameras(devices);
            dynamic.extend(channels);
            handle
        });
        let touch = crate::touch::digitizer_present().then(|| {
            let (channel, handle) = rdp::touch_input(rdp::TouchOptions {
                show_touch_visuals: false,
                max_touch_contacts: crate::touch::max_contacts(),
            });
            dynamic.push(Box::new(channel));
            handle
        });
        dynamic.extend(helper.reattach());
        let helper = helper.clone();
        // Same channels and order as mstsc: rdpdr, rdpsnd, cliprdr, drdynvc.
        let rdpsnd: Box<dyn StaticChannel> = Box::new(rdpsnd);
        register_channel_audio_tap(&*rdpsnd, &audio_tap);
        let channels: Vec<Box<dyn StaticChannel>> = vec![
            Box::new(rdpdr),
            rdpsnd,
            Box::new(cliprdr),
            Box::new(Drdynvc::new(dynamic)),
        ];
        let audio = [audio_static, audio_dvc];
        let controls = Controls {
            display,
            clipboard,
            devices,
            audio,
            speaker,
            volume,
            audio_tap,
            microphone,
            mic_device,
            cameras,
            printers: Mutex::new(Vec::new()),
            smart_card: Mutex::new(None),
            ports: Mutex::new(Vec::new()),
            touch,
            helper,
        };
        if let Some(&device) = CLI_MICROPHONE.get() {
            controls.set_microphone_device(device);
            let _ = controls.set_microphone(true);
        }
        if let Some(name) = CLI_CAMERA.get() {
            let _ = controls.set_camera(true, name.as_deref());
        }
        (channels, controls)
    }

    /// Text clipboard sharing, both directions; applies on the next session poll.
    pub fn set_clipboard(&self, on: bool) -> Result<(), String> {
        self.clipboard.set_enabled(on);
        Ok(())
    }

    /// Where the session's sound plays: a waveOut device index, or None for
    /// the default output. Applies at once (the next wave reopens the device).
    pub fn set_speaker(&self, device: Option<u32>) {
        self.speaker
            .store(device.unwrap_or(DEFAULT_DEVICE), Ordering::Relaxed);
    }

    /// Plays the session's sound locally; off drops the audio (no renegotiation).
    pub fn set_sound(&self, on: bool) -> Result<(), String> {
        for a in &self.audio {
            a.set_enabled(on);
        }
        Ok(())
    }

    /// Software playback volume (`0.0..=1.0`, clamped). Applies on the next
    /// decoded audio wave without renegotiating the channel.
    #[allow(dead_code, reason = "wired to session volume UI in Wave 2.5")]
    pub fn set_volume(&self, level: f32) {
        crate::audio::set_volume(&self.volume, level);
    }

    /// Attaches or detaches a non-blocking PCM tap receiving `rdpsnd` audio
    /// waves before software volume scaling.
    #[allow(dead_code, reason = "called by session recording and UI controls")]
    pub fn set_audio_tap(&self, tap: Option<AudioTapFn>) {
        crate::audio::set_audio_tap(&self.audio_tap, tap);
    }

    /// Sends this PC's microphone to the session when the server records;
    /// off closes the local device and sends nothing (the channel stays open).
    pub fn set_microphone(&self, on: bool) -> Result<(), String> {
        self.microphone.set_enabled(on);
        Ok(())
    }

    /// Capture device: an index into [`crate::mic::input_devices`], or None
    /// for the system default. Takes effect on the next capture start (the
    /// server opening the recording, a format change, or the microphone
    /// being switched on).
    pub fn set_microphone_device(&self, device: Option<u32>) {
        *self.mic_device.lock().unwrap_or_else(|p| p.into_inner()) = device;
    }

    /// Shares this PC's cameras with the session: every camera for `name`
    /// None, else the one with that name; off stops sharing them all. A
    /// shared camera is announced to the server and opened only while an
    /// application in the session captures from it; off closes it at once.
    pub fn set_camera(&self, on: bool, name: Option<&str>) -> Result<(), String> {
        let Some(handle) = &self.cameras else {
            return if on {
                Err("No camera found on this PC.".into())
            } else {
                Ok(())
            };
        };
        let names = handle.names();
        let chosen = crate::camera::chosen(&names, on, name);
        for i in 0..names.len() {
            handle.set_enabled(i, chosen.contains(&i));
        }
        match name {
            Some(n) if on && chosen.is_empty() => Err(format!("{n} is not connected.")),
            _ => Ok(()),
        }
    }

    /// Shares every local printer (Easy Print: the server needs no drivers).
    pub fn set_printers(&self, on: bool) -> Result<(), String> {
        let mut shared = self.printers.lock().unwrap_or_else(|p| p.into_inner());
        for id in shared.drain(..) {
            self.devices.remove(id);
        }
        if on {
            let backend: rdp::rdpdr::SharedBackend =
                Arc::new(Mutex::new(WindowsSpooler::default()));
            *shared = rdp::share_printers(&self.devices, backend);
            if shared.is_empty() {
                return Err("No local printers found to share.".into());
            }
        }
        Ok(())
    }

    /// Shares the local smart card readers and cards (calls go to WinSCard).
    pub fn set_smart_cards(&self, on: bool) -> Result<(), String> {
        let mut shared = self.smart_card.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = shared.take() {
            // Releases every local card and context the session held.
            self.devices.remove(id);
        }
        if on {
            let device = rdp::smart_card_device(Arc::new(WinSCard));
            *shared = Some(self.devices.add_device(device));
        }
        Ok(())
    }

    /// Shares one local serial or parallel port ("COM3", "LPT1") with the
    /// session (MS-RDPESP), or stops sharing it: the server sees it appear
    /// or go away without a reconnect. Only ports this PC has now.
    pub fn set_port(&self, name: &str, on: bool) -> Result<(), String> {
        let mut shared = self.ports.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(i) = shared
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            if on {
                return Ok(());
            }
            // Closes the port if the session had it open.
            let (_, id) = shared.remove(i);
            self.devices.remove(id);
            return Ok(());
        }
        if !on {
            return Ok(());
        }
        let present = crate::serial::local_ports()
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(name));
        if !present {
            return Err(format!("{name} is not on this PC."));
        }
        let device = rdp::port_device(name, Arc::new(WinSerial))
            .ok_or_else(|| format!("{name} is not a COM or LPT port."))?;
        shared.push((name.to_ascii_uppercase(), self.devices.add_device(device)));
        Ok(())
    }

    /// Desktop scale in percent; the session re-renders at once.
    pub fn set_scale(&self, percent: u32) {
        self.display.set_scale(percent);
    }

    /// Asks the server to resize the desktop to the tab. The request waits
    /// until the server has opened the Display Control channel; servers
    /// without it (before Windows 8.1 / Server 2012 R2) keep their size.
    pub fn request_resize(&self, width: u32, height: u32) -> bool {
        self.display.request_resize(width, height);
        true
    }

    /// The server helper: pairing, session info, links and file transfer.
    /// The device redirection handle, for live tests that share a stand-in
    /// device (the serial loopback).
    #[cfg(test)]
    pub(crate) fn devices(&self) -> &rdp::RdpdrHandle {
        &self.devices
    }

    pub fn helper(&self) -> &crate::helper::HelperHandle {
        &self.helper
    }

    /// Touch and pen input to the session, when this PC has a digitizer.
    pub fn touch(&self) -> Option<&rdp::TouchHandle> {
        self.touch.as_ref()
    }

    /// Shares a local folder as a drive; it appears in the remote Explorer
    /// once the server has logged the user on.
    pub fn add_drive(&self, name: &str, path: &str) -> Result<u32, String> {
        let root = std::path::PathBuf::from(path);
        if !root.is_dir() {
            return Err(format!("{path} is not a folder."));
        }
        Ok(self.devices.add_drive(name, root, false))
    }

    /// Stops sharing a folder; files the remote side had open are closed.
    pub fn remove_drive(&self, device_id: u32) {
        self.devices.remove(device_id);
    }
}

/// `--microphone [index]` from the command line: every session starts with
/// the microphone on, on that device (manual testing).
static CLI_MICROPHONE: OnceLock<Option<u32>> = OnceLock::new();

pub fn enable_microphone_for_all(device: Option<u32>) {
    let _ = CLI_MICROPHONE.set(device);
}

/// `--camera [NAME]` from the command line: every session shares that
/// camera (None: all of them) from the start (manual testing).
static CLI_CAMERA: OnceLock<Option<String>> = OnceLock::new();

pub fn enable_camera_for_all(name: Option<String>) {
    let _ = CLI_CAMERA.set(name);
}

type TapRegistry = Mutex<HashMap<usize, Weak<Mutex<Option<AudioTapFn>>>>>;

fn channel_audio_taps() -> &'static TapRegistry {
    static TAPS: OnceLock<TapRegistry> = OnceLock::new();
    TAPS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn channel_key(ch: &dyn StaticChannel) -> usize {
    (ch as *const dyn StaticChannel).cast::<()>() as usize
}

fn register_channel_audio_tap(ch: &dyn StaticChannel, tap: &AudioTap) {
    let mut map = channel_audio_taps()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    map.retain(|_, w| w.strong_count() > 0);
    map.insert(channel_key(ch), Arc::downgrade(tap));
}

/// Takes the audio tap slot associated with a [`Controls::build`] channel
/// list so [`crate::session::Worker`] can attach or detach a recorder's tap.
pub(crate) fn take_channel_audio_tap(channels: &[Box<dyn StaticChannel>]) -> Option<AudioTap> {
    let ch = channels.iter().find(|c| c.name() == "rdpsnd")?;
    let key = channel_key(&**ch);
    let mut map = channel_audio_taps()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    map.retain(|_, w| w.strong_count() > 0);
    map.remove(&key).and_then(|w| w.upgrade())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_volume_and_audio_tap_wire_to_rdpsnd_channel() {
        let helper = crate::helper::HelperHandle::new();
        let (channels, controls) = Controls::build("test-pc", 0, &helper);
        assert_eq!(crate::audio::get_volume(&controls.volume), 1.0);
        controls.set_volume(0.35);
        assert!((crate::audio::get_volume(&controls.volume) - 0.35).abs() < 1e-6);
        controls.set_volume(2.5);
        assert_eq!(crate::audio::get_volume(&controls.volume), 1.0);

        let taken = take_channel_audio_tap(&channels).expect("rdpsnd audio tap registered");
        assert!(Arc::ptr_eq(&taken, &controls.audio_tap));
        let hits = Arc::new(AtomicU32::new(0));
        let hits_cb = hits.clone();
        controls.set_audio_tap(Some(Arc::new(move |_, _| {
            hits_cb.fetch_add(1, Ordering::Relaxed);
        })));
        if let Some(cb) = taken.lock().unwrap().clone() {
            cb(
                &rdp::rdpsnd::PcmFormat {
                    channels: 2,
                    sample_rate: 48_000,
                    bits: 16,
                },
                &[0; 4],
            );
        }
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        controls.set_audio_tap(None);
        assert!(taken.lock().unwrap().is_none());
    }
}
