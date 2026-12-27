//! Native macOS adapters. Opaque objects are owned by one session worker;
//! AppKit dialogs alone dispatch to the main thread. C buffers are copied and freed here.
use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr::NonNull;

#[repr(C)]
struct Bytes {
    data: *mut u8,
    len: usize,
}
impl Bytes {
    fn take(self) -> Vec<u8> {
        if self.data.is_null() {
            return Vec::new();
        }
        // SAFETY: the native adapter returns a malloc buffer of exactly len bytes.
        let data = unsafe { std::slice::from_raw_parts(self.data, self.len) }.to_vec();
        unsafe { rm_free(self.data.cast()) };
        data
    }
}
unsafe extern "C" {
    fn rm_error() -> *const c_char;
    fn rm_free(p: *mut c_void);
    fn rm_clip_sequence() -> u32;
    fn rm_clip_text() -> Bytes;
    fn rm_clip_set_text(data: *const u8, len: usize) -> i32;
    fn rm_clip_files() -> Bytes;
    fn rm_pick(kind: i32, suggestion: *const c_char) -> Bytes;
    fn rm_monitors() -> Bytes;
    fn rm_verify_certificate(der: *const u8, len: usize, host: *const c_char) -> i32;
    fn rm_audio_devices(input: i32) -> Bytes;
    fn rm_audio_open(rate: u32, channels: u16, bits: u16, input: i32, device: u32) -> *mut c_void;
    fn rm_audio_write(p: *mut c_void, data: *const u8, len: usize) -> i32;
    fn rm_audio_read(p: *mut c_void) -> Bytes;
    fn rm_audio_close(p: *mut c_void);
    fn rm_h264_new() -> *mut c_void;
    fn rm_h264_decode(
        p: *mut c_void,
        input: *const u8,
        len: usize,
        w: *mut u32,
        h: *mut u32,
        error: *mut i32,
    ) -> Bytes;
    fn rm_h264_close(p: *mut c_void);
    fn rm_cameras() -> Bytes;
    fn rm_camera_formats(link: *const c_char) -> Bytes;
    fn rm_camera_open(
        link: *const c_char,
        w: i32,
        h: i32,
        fps_num: i32,
        fps_den: i32,
    ) -> *mut c_void;
    fn rm_camera_read(p: *mut c_void) -> Bytes;
    fn rm_camera_close(p: *mut c_void);
    fn rm_record_new(path: *const c_char, w: i32, h: i32, fps: i32, audio: i32) -> *mut c_void;
    fn rm_record_has_audio(p: *mut c_void) -> i32;
    fn rm_record_video(
        p: *mut c_void,
        data: *const u8,
        len: usize,
        time: i64,
        duration: i64,
    ) -> i32;
    fn rm_record_audio(
        p: *mut c_void,
        data: *const u8,
        len: usize,
        time: i64,
        duration: i64,
    ) -> i32;
    fn rm_record_finish(p: *mut c_void) -> i32;
    fn rm_record_close(p: *mut c_void);
}
fn error() -> String {
    // SAFETY: thread-local, NUL-terminated error string, copied before another call.
    unsafe { CStr::from_ptr(rm_error()) }
        .to_string_lossy()
        .into_owned()
}
fn checked(status: i32) -> Result<(), String> {
    if status < 0 { Err(error()) } else { Ok(()) }
}
fn string(value: &str) -> Result<CString, String> {
    CString::new(value).map_err(|_| "Value contains a NUL character".into())
}
fn object(p: *mut c_void) -> Result<NonNull<c_void>, String> {
    NonNull::new(p).ok_or_else(error)
}
fn json<T: serde::de::DeserializeOwned>(bytes: Bytes) -> Vec<T> {
    serde_json::from_slice(&bytes.take()).unwrap_or_default()
}

pub fn clipboard_sequence() -> u32 {
    unsafe { rm_clip_sequence() }
}
pub fn clipboard_text() -> Option<String> {
    String::from_utf8(unsafe { rm_clip_text() }.take()).ok()
}
pub fn clipboard_write(text: &str) -> bool {
    unsafe { rm_clip_set_text(text.as_ptr(), text.len()) == 0 }
}
pub fn clipboard_files() -> Vec<std::path::PathBuf> {
    json(unsafe { rm_clip_files() })
}
pub fn pick(kind: i32, name: &str) -> Vec<std::path::PathBuf> {
    let Ok(name) = string(name) else {
        return Vec::new();
    };
    json(unsafe { rm_pick(kind, name.as_ptr()) })
}
#[derive(serde::Deserialize)]
pub struct Monitor {
    pub name: String,
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
    pub scale: u32,
    pub work: [i32; 4],
}
pub fn monitors() -> Vec<Monitor> {
    json(unsafe { rm_monitors() })
}
pub fn verify_certificate(der: &[u8], host: &str) -> Result<(), String> {
    let host = string(host)?;
    checked(unsafe { rm_verify_certificate(der.as_ptr(), der.len(), host.as_ptr()) })
}
#[derive(serde::Deserialize)]
struct AudioDevice {
    name: String,
}
pub fn audio_devices(input: bool) -> Vec<String> {
    json::<AudioDevice>(unsafe { rm_audio_devices(i32::from(input)) })
        .into_iter()
        .map(|d| d.name)
        .collect()
}
pub struct Audio(NonNull<c_void>);
// SAFETY: AudioQueue is thread-safe; this handle has a single owner. Native callbacks use a lock.
unsafe impl Send for Audio {}
impl Audio {
    pub fn open(format: &rdp::rdpsnd::PcmFormat, input: bool, device: u32) -> Result<Self, String> {
        object(unsafe {
            rm_audio_open(
                format.sample_rate,
                format.channels,
                format.bits,
                i32::from(input),
                device,
            )
        })
        .map(Self)
    }
    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        checked(unsafe { rm_audio_write(self.0.as_ptr(), data.as_ptr(), data.len()) })
    }
    pub fn read(&mut self) -> Option<Vec<u8>> {
        let bytes = unsafe { rm_audio_read(self.0.as_ptr()) }.take();
        (!bytes.is_empty()).then_some(bytes)
    }
}
impl Drop for Audio {
    fn drop(&mut self) {
        unsafe { rm_audio_close(self.0.as_ptr()) }
    }
}

struct H264(NonNull<c_void>);
// SAFETY: owned by one session thread, with synchronous VideoToolbox output completion.
unsafe impl Send for H264 {}
pub fn h264_factory() -> rdp::gfx::h264::H264Factory {
    std::sync::Arc::new(|| {
        NonNull::new(unsafe { rm_h264_new() })
            .map(|p| Box::new(H264(p)) as Box<dyn rdp::gfx::h264::H264Decoder>)
    })
}
impl rdp::gfx::h264::H264Decoder for H264 {
    fn decode(&mut self, data: &[u8]) -> rdp::Result<Option<rdp::gfx::h264::Yuv420Frame>> {
        let (mut w, mut h, mut status) = (0, 0, 0);
        let bytes = unsafe {
            rm_h264_decode(
                self.0.as_ptr(),
                data.as_ptr(),
                data.len(),
                &mut w,
                &mut h,
                &mut status,
            )
        }
        .take();
        if status < 0 {
            return Err(rdp::Error::Protocol(error()));
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        let (w, h) = (w as usize, h as usize);
        let y_len = w * h;
        if bytes.len() < y_len {
            return Err(rdp::Error::Protocol("Invalid VideoToolbox frame".into()));
        }
        let frame = rdp::gfx::h264::Yuv420Frame {
            width: w,
            height: h,
            y: bytes[..y_len].to_vec(),
            uv: bytes[y_len..].to_vec(),
            u: Vec::new(),
            v: Vec::new(),
            y_stride: w,
            uv_stride: w.div_ceil(2) * 2,
        };
        frame.validate()?;
        Ok(Some(frame))
    }
}
impl Drop for H264 {
    fn drop(&mut self) {
        unsafe { rm_h264_close(self.0.as_ptr()) }
    }
}

#[derive(serde::Deserialize)]
pub struct CameraInfo {
    pub name: String,
    pub link: String,
}
pub fn cameras() -> Vec<CameraInfo> {
    json(unsafe { rm_cameras() })
}
#[derive(serde::Deserialize)]
struct CameraFormat {
    width: u32,
    height: u32,
    fps_num: u32,
    fps_den: u32,
}
pub fn camera_formats(link: &str) -> Result<Vec<rdp::camera::MediaType>, String> {
    let link = string(link)?;
    Ok(
        json::<CameraFormat>(unsafe { rm_camera_formats(link.as_ptr()) })
            .into_iter()
            .map(|f| {
                rdp::camera::MediaType::new(
                    rdp::camera::VideoFormat::Nv12,
                    f.width,
                    f.height,
                    f.fps_num,
                    f.fps_den,
                )
            })
            .collect(),
    )
}
pub struct Camera(NonNull<c_void>);
// SAFETY: AVCaptureSession owns a serial callback queue; the mailbox is locked.
unsafe impl Send for Camera {}
impl Camera {
    pub fn open(link: &str, format: &rdp::camera::MediaType) -> Result<Self, String> {
        if format.format != rdp::camera::VideoFormat::Nv12 || format.frame_rate_denominator == 0 {
            return Err("Unsupported camera format".into());
        }
        let link = string(link)?;
        object(unsafe {
            rm_camera_open(
                link.as_ptr(),
                format.width as i32,
                format.height as i32,
                format.frame_rate_numerator as i32,
                format.frame_rate_denominator as i32,
            )
        })
        .map(Self)
    }
    pub fn read(&mut self) -> Option<Vec<u8>> {
        let b = unsafe { rm_camera_read(self.0.as_ptr()) }.take();
        (!b.is_empty()).then_some(b)
    }
}
impl Drop for Camera {
    fn drop(&mut self) {
        unsafe { rm_camera_close(self.0.as_ptr()) }
    }
}

pub struct Recorder(NonNull<c_void>);
impl Recorder {
    pub fn create(
        path: &std::path::Path,
        w: usize,
        h: usize,
        fps: u32,
        audio: bool,
    ) -> Result<Self, String> {
        use std::os::unix::ffi::OsStrExt;
        let path =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| "Invalid recording path")?;
        object(unsafe {
            rm_record_new(
                path.as_ptr(),
                w as i32,
                h as i32,
                fps as i32,
                i32::from(audio),
            )
        })
        .map(Self)
    }
    pub fn has_audio(&self) -> bool {
        unsafe { rm_record_has_audio(self.0.as_ptr()) != 0 }
    }
    pub fn write(&mut self, b: &[u8], t: i64, d: i64) -> Result<(), String> {
        checked(unsafe { rm_record_video(self.0.as_ptr(), b.as_ptr(), b.len(), t, d) })
    }
    pub fn write_audio(&mut self, b: &[u8], t: i64, d: i64) -> Result<(), String> {
        checked(unsafe { rm_record_audio(self.0.as_ptr(), b.as_ptr(), b.len(), t, d) })
    }
    pub fn finish(&mut self) -> Result<(), String> {
        checked(unsafe { rm_record_finish(self.0.as_ptr()) })
    }
}
impl Drop for Recorder {
    fn drop(&mut self) {
        unsafe { rm_record_close(self.0.as_ptr()) }
    }
}

unsafe extern "C" {
    fn rm_gss_new(host: *const c_char, user: *const c_char, password: *const c_char)
    -> *mut c_void;
    fn rm_gss_step(
        p: *mut c_void,
        data: *const u8,
        len: usize,
        done: *mut i32,
        error: *mut i32,
    ) -> Bytes;
    fn rm_gss_seal(
        p: *mut c_void,
        data: *const u8,
        len: usize,
        unwrap: i32,
        error: *mut i32,
    ) -> Bytes;
    fn rm_gss_close(p: *mut c_void);
}
struct Gss(NonNull<c_void>);
// SAFETY: GSS context is owned by one session worker and never accessed concurrently.
unsafe impl Send for Gss {}
pub fn auth_factory() -> rdp::AuthFactory {
    std::sync::Arc::new(|p| {
        let host = string(p.host).map_err(rdp::Error::Auth)?;
        let principal = if p.user.contains('@') || p.domain.is_empty() {
            p.user.to_string()
        } else {
            format!("{}@{}", p.user, p.domain)
        };
        let user = string(&principal).map_err(rdp::Error::Auth)?;
        let secret = zeroize::Zeroizing::new(p.password.as_bytes().to_vec());
        let password = zeroize::Zeroizing::new(
            CString::new(secret.as_slice())
                .map_err(|_| rdp::Error::Auth("Password contains NUL".into()))?
                .into_bytes_with_nul(),
        );
        let g =
            object(unsafe { rm_gss_new(host.as_ptr(), user.as_ptr(), password.as_ptr().cast()) })
                .map_err(rdp::Error::Auth)?;
        Ok(Box::new(Gss(g)) as Box<dyn rdp::AuthPackage>)
    })
}
impl rdp::AuthPackage for Gss {
    fn step(&mut self, input: Option<&[u8]>) -> rdp::Result<rdp::Step> {
        let input = input.unwrap_or_default();
        let (mut done, mut status) = (0, 0);
        let token = unsafe {
            rm_gss_step(
                self.0.as_ptr(),
                input.as_ptr(),
                input.len(),
                &mut done,
                &mut status,
            )
        }
        .take();
        checked(status).map_err(rdp::Error::Auth)?;
        Ok(rdp::Step {
            token,
            done: done != 0,
        })
    }
    fn wrap(&mut self, data: &[u8]) -> rdp::Result<Vec<u8>> {
        self.seal(data, false)
    }
    fn unwrap(&mut self, data: &[u8]) -> rdp::Result<Vec<u8>> {
        self.seal(data, true)
    }
}
impl Gss {
    fn seal(&mut self, data: &[u8], unwrap: bool) -> rdp::Result<Vec<u8>> {
        let mut status = 0;
        let result = unsafe {
            rm_gss_seal(
                self.0.as_ptr(),
                data.as_ptr(),
                data.len(),
                i32::from(unwrap),
                &mut status,
            )
        }
        .take();
        checked(status).map_err(rdp::Error::Auth)?;
        Ok(result)
    }
}
impl Drop for Gss {
    fn drop(&mut self) {
        unsafe { rm_gss_close(self.0.as_ptr()) }
    }
}

pub mod clipboard;
mod smartcard;

unsafe extern "C" {
    fn rm_codec_new(
        codec: i32,
        rate: u32,
        channels: u32,
        cookie: *const u8,
        cookie_len: usize,
    ) -> *mut c_void;
    fn rm_codec_decode(p: *mut c_void, data: *const u8, len: usize, error: *mut i32) -> Bytes;
    fn rm_codec_close(p: *mut c_void);
}
pub struct AudioDecoder {
    handle: Option<NonNull<c_void>>,
}
// SAFETY: a converter is used by one audio channel worker at a time.
unsafe impl Send for AudioDecoder {}
impl AudioDecoder {
    pub fn new() -> Self {
        Self { handle: None }
    }
}
impl rdp::rdpsnd::AudioDecoder for AudioDecoder {
    fn accepts(&self, f: &rdp::rdpsnd::AudioFormat) -> bool {
        use rdp::rdpsnd::codec::*;
        (1..=2).contains(&f.channels)
            && (8000..=96000).contains(&f.samples_per_sec)
            && matches!(
                f.tag,
                WAVE_FORMAT_AAC_MS | WAVE_FORMAT_MPEG_HEAAC | WAVE_FORMAT_MPEGLAYER3
            )
    }
    fn open(&mut self, f: &rdp::rdpsnd::AudioFormat) -> Result<rdp::rdpsnd::PcmFormat, String> {
        use rdp::rdpsnd::codec::*;
        self.close();
        if !self.accepts(f) {
            return Err("Unsupported compressed audio format".into());
        }
        let aac = f.tag != WAVE_FORMAT_MPEGLAYER3;
        let cookie = if aac {
            crate::audio_mf::mac_aac_config(f)
                .ok_or("Unsupported AAC configuration")?
                .to_vec()
        } else {
            Vec::new()
        };
        self.handle = Some(object(unsafe {
            rm_codec_new(
                if aac { 1 } else { 2 },
                f.samples_per_sec,
                f.channels.into(),
                cookie.as_ptr(),
                cookie.len(),
            )
        })?);
        Ok(rdp::rdpsnd::PcmFormat {
            sample_rate: f.samples_per_sec,
            channels: f.channels,
            bits: 16,
        })
    }
    fn decode(&mut self, b: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        let h = self.handle.ok_or("Audio decoder is closed")?;
        let mut status = 0;
        let data = unsafe { rm_codec_decode(h.as_ptr(), b.as_ptr(), b.len(), &mut status) }.take();
        checked(status)?;
        out.extend_from_slice(&data);
        Ok(())
    }
    fn close(&mut self) {
        if let Some(h) = self.handle.take() {
            unsafe { rm_codec_close(h.as_ptr()) }
        }
    }
}
impl Drop for AudioDecoder {
    fn drop(&mut self) {
        use rdp::rdpsnd::AudioDecoder;
        self.close();
    }
}

mod serial;

pub fn serial_ports() -> Vec<rdp::rdpdr::serial::PortInfo> {
    serial::ports()
}

pub mod printing;

unsafe extern "C" {
    fn rm_main_titlebar(view: *mut c_void, rtl: *mut i32) -> f64;
    fn rm_window_no_activate(view: *mut c_void);
    fn rm_window_owner(view: *mut c_void, owner: *mut c_void);
    fn rm_window_region(view: *mut c_void, rects: *const i32, count: usize, whole: i32, scale: f64);
    fn rm_key_protect(data: *const u8, len: usize, error: *mut i32) -> Bytes;
    fn rm_key_unprotect(data: *const u8, len: usize, error: *mut i32) -> Bytes;
    fn rm_clip_set_files(data: *const u8, len: usize) -> i32;
    fn rm_clip_png() -> Bytes;
}
fn view(window: &winit::window::Window) -> Option<NonNull<c_void>> {
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match window.window_handle().ok()?.as_raw() {
        RawWindowHandle::AppKit(h) => Some(h.ns_view),
        _ => None,
    }
}

/// Install the main window's toolbar on the event thread. Return insets
/// in points, so a change of backing scale needs no new query.
pub fn main_titlebar(window: &winit::window::Window) -> crate::ui::TitleInsets {
    let mut rtl = 0;
    let width = view(window).map_or(0.0, |v| unsafe { rm_main_titlebar(v.as_ptr(), &mut rtl) });
    crate::ui::TitleInsets::macos(width as f32, rtl != 0)
}

pub fn window_no_activate(window: &winit::window::Window) {
    if let Some(v) = view(window) {
        unsafe { rm_window_no_activate(v.as_ptr()) }
    }
}
pub fn window_owner(window: &winit::window::Window, owner: &winit::window::Window) {
    if let (Some(v), Some(o)) = (view(window), view(owner)) {
        unsafe { rm_window_owner(v.as_ptr(), o.as_ptr()) }
    }
}
pub fn window_region(window: &winit::window::Window, region: &Option<Vec<(i32, i32, i32, i32)>>) {
    let Some(v) = view(window) else { return };
    let rects = region
        .as_ref()
        .into_iter()
        .flatten()
        .flat_map(|r| [r.0, r.1, r.2, r.3])
        .collect::<Vec<_>>();
    unsafe {
        rm_window_region(
            v.as_ptr(),
            rects.as_ptr(),
            rects.len() / 4,
            i32::from(region.is_none()),
            window.scale_factor(),
        )
    }
}
pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
    let mut status = 0;
    let out = unsafe { rm_key_protect(data.as_ptr(), data.len(), &mut status) }.take();
    (status == 0).then_some(out)
}
pub fn unprotect(data: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut status = 0;
    let out = unsafe { rm_key_unprotect(data.as_ptr(), data.len(), &mut status) }.take();
    (status == 0).then(|| zeroize::Zeroizing::new(out))
}
pub fn clipboard_write_files(paths: &[std::path::PathBuf]) -> bool {
    serde_json::to_vec(paths).is_ok_and(|b| unsafe { rm_clip_set_files(b.as_ptr(), b.len()) == 0 })
}
pub fn clipboard_png() -> Option<Vec<u8>> {
    let b = unsafe { rm_clip_png() }.take();
    (!b.is_empty()).then_some(b)
}

pub mod keys;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn videotoolbox_decodes_and_reconfigures() {
        let mut d = (h264_factory())().unwrap();
        let red = d
            .decode(include_bytes!("fixtures/red.h264"))
            .unwrap()
            .unwrap();
        assert_eq!((red.width, red.height), (32, 24));
        red.validate().unwrap();
        assert!(red.rgb(16, 12) >> 16 & 255 > 180);
        assert!(red.rgb(16, 12) & 255 < 80);
        let blue = d
            .decode(include_bytes!("fixtures/blue.h264"))
            .unwrap()
            .unwrap();
        assert_eq!((blue.width, blue.height), (48, 32));
        blue.validate().unwrap();
        assert!(blue.rgb(20, 20) & 255 > 180);
        assert!(d.decode(&[1, 2, 3, 4]).is_err());
    }
    #[test]
    fn audiotoolbox_decodes_aac_and_mp3() {
        use rdp::rdpsnd::AudioDecoder as _;
        use rdp::rdpsnd::codec::*;
        for (tag, data) in [
            (
                WAVE_FORMAT_AAC_MS,
                include_bytes!("fixtures/tone.aac").as_slice(),
            ),
            (
                WAVE_FORMAT_MPEGLAYER3,
                include_bytes!("fixtures/tone.mp3").as_slice(),
            ),
        ] {
            let format = rdp::rdpsnd::AudioFormat {
                tag,
                channels: 2,
                samples_per_sec: 48000,
                avg_bytes_per_sec: 16000,
                block_align: 1,
                bits_per_sample: 0,
                extra: Vec::new(),
            };
            let mut d = super::AudioDecoder::new();
            assert!(d.accepts(&format));
            assert_eq!(d.open(&format).unwrap().bits, 16);
            let mut pcm = Vec::new();
            d.decode(data, &mut pcm).unwrap();
            assert!(!pcm.is_empty(), "codec {tag}");
            assert_eq!(pcm.len() % 4, 0);
            d.close();
        }
    }
    #[test]
    fn records_a_readable_mp4_without_devices() {
        unsafe extern "C" {
            fn rm_media_probe(path: *const c_char) -> Bytes;
        }
        let path =
            std::env::temp_dir().join(format!("remora-native-record-{}.mp4", std::process::id()));
        let mut r = Recorder::create(&path, 32, 24, 15, true).unwrap();
        assert!(r.has_audio());
        let mut picture = vec![80u8; 32 * 24];
        picture.resize(32 * 24 * 3 / 2, 128);
        for i in 0..5 {
            r.write(&picture, i * 666666, 666666).unwrap();
            r.write_audio(&vec![0; 12800], i * 666666, 666666).unwrap();
        }
        r.finish().unwrap();
        drop(r);
        let name = CString::new(path.to_str().unwrap()).unwrap();
        let info: serde_json::Value =
            serde_json::from_slice(&unsafe { rm_media_probe(name.as_ptr()) }.take()).unwrap();
        assert_eq!(info["frames"], 5);
        assert_eq!(info["valid"], true);
        assert!(std::fs::metadata(&path).unwrap().len() > 1000);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn malformed_certificate_is_rejected() {
        assert!(verify_certificate(b"invalid", "example.test").is_err());
    }
}

unsafe extern "C" {
    fn rm_keyboard_layout() -> u32;
    fn rm_lock_state() -> u32;
    fn rm_open_web(url: *const c_char) -> i32;
    fn rm_clip_set_png(data: *const u8, len: usize) -> i32;
}
pub fn keyboard_layout() -> u32 {
    unsafe { rm_keyboard_layout() }
}
pub fn lock_state() -> u8 {
    unsafe { rm_lock_state() as u8 }
}
pub fn open_web(url: &str) -> Result<(), String> {
    let url = string(url)?;
    if unsafe { rm_open_web(url.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err("Cannot open web link".into())
    }
}
pub fn clipboard_write_png(data: &[u8]) -> Result<(), String> {
    if unsafe { rm_clip_set_png(data.as_ptr(), data.len()) } == 0 {
        Ok(())
    } else {
        Err("Cannot copy image to pasteboard".into())
    }
}

pub fn quarantine(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let value = format!("0083;{timestamp:x};Remora;");
    if unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"com.apple.quarantine".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    } < 0
    {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}
pub fn free_space(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut info = unsafe { std::mem::zeroed::<libc::statvfs>() };
    (unsafe { libc::statvfs(path.as_ptr(), &mut info) } == 0)
        .then(|| u64::from(info.f_bavail).saturating_mul(info.f_frsize))
}

pub mod keyhook;
