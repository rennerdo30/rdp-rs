//! Screen capture with ScreenCaptureKit.
//!
//! The main display is captured through an `SCStream` at its native pixel
//! size, BGRA, at most 30 frames per second, without the cursor (the client
//! draws its own pointer). ScreenCaptureKit calls an `SCStreamOutput` on a
//! serial dispatch queue; for every complete frame the callback copies the
//! changed rows (`SCStreamFrameInfoDirtyRects`) into a shared
//! [`Picture`] and wakes the capturer's `next_frame`, which hands the
//! damaged rows over in its own copy. Idle frames (nothing changed) are
//! ignored.
//!
//! Dirty rectangles are taken as pixels of the frame, not points:
//! ScreenCaptureKit's header documents `SCStreamFrameInfoDirtyRects` as
//! "specified in pixels", and the stream is configured at the display's pixel
//! size, so frame and rectangle coordinates share one space ([`DIRTY_RECT_UNIT`]
//! is 1). That is the documented behaviour, NOT yet measured on real
//! hardware: the check needs Screen Recording granted to the process, and the
//! first run on a Retina display should confirm it. `remora-host run -v`
//! traces the frame size, the extent of the dirty rectangles and the
//! `ScaleFactor` and `ContentScale` attachments of the first frames; on a
//! 2x display whose first frames have rectangles reaching only half the
//! frame's width and height, the unit is points and the constant is wrong.
//!
//! A stream that ScreenCaptureKit stops with an error (the display sleeps
//! or is reconfigured, a permission changes) is restarted by the capturer;
//! see [`ScreenCaptureKitCapturer`] and [`Outage`]. A Mac nobody sits at
//! has a sleeping display and often a locked screen, and ScreenCaptureKit
//! lists no display then: the capturer wakes the display with an IOKit
//! user-activity assertion (see `sys`) before every start attempt that
//! finds it asleep, and starts without a stream if none can start yet. The session's picture
//! size cannot change (RDP has no resize here yet), so a display that
//! changed size is scaled into the old size until the client reconnects.
//!
//! The pixel and damage handling is [`Picture`] with tests, the restart
//! timing is [`Outage`] with tests; the stream itself only runs when the
//! host runs.

use std::io;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{AllocAnyThread, DefinedClass, define_class, msg_send};
use objc2_core_foundation::{CFArray, CFDictionary, CFNumber, CFString, CFType, CGRect};
use objc2_core_graphics::{
    CGDisplayBounds, CGDisplayCopyDisplayMode, CGDisplayMode, CGMainDisplayID,
    CGRectMakeWithDictionaryRepresentation,
};
use objc2_core_media::{CMSampleBuffer, CMTime};
use objc2_core_video::{
    CVPixelBufferGetBaseAddress, CVPixelBufferGetBytesPerRow, CVPixelBufferGetDataSize,
    CVPixelBufferGetHeight, CVPixelBufferGetPixelFormatType, CVPixelBufferGetWidth,
    CVPixelBufferLockBaseAddress, CVPixelBufferLockFlags, CVPixelBufferUnlockBaseAddress,
};
use objc2_foundation::{NSArray, NSError, NSObject, NSObjectProtocol, NSString};
use objc2_screen_capture_kit::{
    SCContentFilter, SCDisplay, SCFrameStatus, SCShareableContent, SCStream, SCStreamConfiguration,
    SCStreamDelegate, SCStreamFrameInfoContentScale, SCStreamFrameInfoDirtyRects,
    SCStreamFrameInfoScaleFactor, SCStreamFrameInfoStatus, SCStreamOutput, SCStreamOutputType,
    SCWindow,
};

use super::map::{self, DisplayMap, SharedMap};
use super::outage::{GIVE_UP_AFTER, Outage, Step, wake_pause};
use super::picture::Picture;
use super::sys;
use crate::backend::{Capturer, Frame, Rect};
use crate::info;

/// Pixels per unit of the dirty rectangles ScreenCaptureKit reports: 1,
/// they are documented as pixels (see the module documentation).
const DIRTY_RECT_UNIT: f64 = 1.0;

/// `kCVPixelFormatType_32BGRA`: 'BGRA'.
const PIXEL_FORMAT_BGRA: u32 = u32::from_be_bytes(*b"BGRA");

/// Frames per second the stream delivers at most.
const FRAMES_PER_SECOND: i32 = 30;

/// How many frames ScreenCaptureKit may queue for the callback.
const QUEUE_DEPTH: isize = 4;

/// How long the asynchronous start-up calls may take.
const SYSTEM_TIMEOUT: Duration = Duration::from_secs(5);

/// The same while restarting: the session loop waits for it in `next_frame`
/// (twice per attempt: the shareable content, then the start), so an
/// unresponsive system stalls the loop for at most twice this, 4 s, per
/// attempt, plus the wait for a display that was woken (at most
/// [`WAKE_WAIT`](super::outage::WAKE_WAIT), 3 s, in front of both calls): 7 s. The old stream is
/// stopped on a reaper thread and adds nothing.
const RESTART_TIMEOUT: Duration = Duration::from_secs(2);

/// What the power manager shows for the assertion that keeps the display
/// awake during a session (`pmset -g assertions`).
const SESSION_REASON: &str = "Remora Host session";

/// The same for the user-activity declaration that wakes the display.
const WAKE_REASON: &str = "Remora Host wakes the display";

/// The frames after the first this many get their geometry traced (`-v`).
const TRACED_FRAMES: u32 = 3;

/// Passes a system object to the thread that waits for it.
struct AssertSend<T>(T);
// SAFETY: used only for immutable ScreenCaptureKit objects (SCDisplay) that
// the system documents as usable from any thread.
unsafe impl<T> Send for AssertSend<T> {}

/// What the capture queue and the capturer share.
struct Shared {
    state: Mutex<State>,
    /// Signalled when the picture has new damage or the stream failed.
    ready: Condvar,
}

struct State {
    picture: Picture,
    /// Why the stream stopped.
    error: Option<String>,
    /// Complete frames received (for the trace).
    frames: u32,
    /// True once a frame of an unusable pixel format was reported.
    said_format: bool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // The callbacks never panic while holding the lock; if one did, the
        // picture is still a picture.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A key of ScreenCaptureKit's frame info dictionary as a `CFString` (the
/// constants are `NSString`s, toll-free bridged).
fn info_key(key: &'static NSString) -> &'static CFString {
    // SAFETY: NSString and CFString are the same object.
    unsafe { &*(key as *const NSString).cast::<CFString>() }
}

/// The value of `key` in a frame info dictionary.
fn info_value<'a>(info: &'a CFDictionary, key: &'static NSString) -> Option<&'a CFType> {
    // SAFETY: the dictionary maps CFStrings to CF objects, as the generic
    // arguments say; the key is a constant CFString.
    unsafe {
        info.cast_unchecked::<CFString, CFType>()
            .get_unchecked(info_key(key))
    }
}

fn info_number<'a>(info: &'a CFDictionary, key: &'static NSString) -> Option<&'a CFNumber> {
    info_value(info, key)?.downcast_ref::<CFNumber>()
}

/// The dirty rectangles of a frame as (x, y, width, height); None when the
/// frame has none, or one that cannot be read (the caller then takes the
/// whole frame as changed).
fn dirty_rects(info: &CFDictionary) -> Option<Vec<(f64, f64, f64, f64)>> {
    let list =
        info_value(info, unsafe { SCStreamFrameInfoDirtyRects })?.downcast_ref::<CFArray>()?;
    let mut out = Vec::with_capacity(list.len());
    for i in 0..list.len() {
        // SAFETY: `i` is in bounds; the element stays alive with the array.
        let item = unsafe { list.cast_unchecked::<CFType>().get_unchecked(i as isize) };
        let dict = item.downcast_ref::<CFDictionary>()?;
        let mut r = CGRect::ZERO;
        // SAFETY: `dict` is a CFDictionary and `r` a live CGRect.
        if !unsafe { CGRectMakeWithDictionaryRepresentation(Some(dict), &mut r) } {
            return None;
        }
        out.push((r.origin.x, r.origin.y, r.size.width, r.size.height));
    }
    Some(out)
}

/// The frame info dictionary attached to a sample buffer.
fn frame_info(sample: &CMSampleBuffer) -> Option<objc2_core_foundation::CFRetained<CFDictionary>> {
    // SAFETY: a valid sample buffer; the array holds one dictionary per
    // sample.
    let list = unsafe { sample.sample_attachments_array(false) }?;
    // SAFETY: the elements of the attachments array are dictionaries.
    let first = unsafe { list.cast_unchecked::<CFDictionary>() }.get(0)?;
    Some(first)
}

/// Copies the frame of one screen sample buffer into the shared picture.
fn on_sample(shared: &Shared, sample: &CMSampleBuffer) {
    let Some(frame_info) = frame_info(sample) else {
        return;
    };
    // Only Complete frames carry new pixels; Idle (and Blank, Suspended,
    // Started, Stopped) say nothing changed or nothing is there.
    if info_number(&frame_info, unsafe { SCStreamFrameInfoStatus }).and_then(|n| n.as_isize())
        != Some(SCFrameStatus::Complete.0)
    {
        return;
    }
    // SAFETY: a valid sample buffer.
    let Some(image) = (unsafe { sample.image_buffer() }) else {
        return;
    };
    let (w, h) = (
        CVPixelBufferGetWidth(&image),
        CVPixelBufferGetHeight(&image),
    );
    if CVPixelBufferGetPixelFormatType(&image) != PIXEL_FORMAT_BGRA {
        let mut st = shared.lock();
        if !st.said_format {
            st.said_format = true;
            info!(
                "ScreenCaptureKit delivered pixel format {:#010x}, not BGRA; frames are dropped",
                CVPixelBufferGetPixelFormatType(&image)
            );
        }
        return;
    }
    let rects = dirty_rects(&frame_info);
    // SAFETY: the pixel buffer is valid; locked read-only for the copy.
    if unsafe { CVPixelBufferLockBaseAddress(&image, CVPixelBufferLockFlags::ReadOnly) } != 0 {
        return;
    }
    let base = CVPixelBufferGetBaseAddress(&image);
    let stride = CVPixelBufferGetBytesPerRow(&image);
    let mut number = None;
    if !base.is_null() {
        let len = stride
            .saturating_mul(h)
            .min(CVPixelBufferGetDataSize(&image));
        // SAFETY: the locked buffer holds `CVPixelBufferGetDataSize` bytes
        // at its base address, valid until the unlock below.
        let pixels = unsafe { std::slice::from_raw_parts(base.cast::<u8>().cast_const(), len) };
        let size = (
            u16::try_from(w).unwrap_or(u16::MAX),
            u16::try_from(h).unwrap_or(u16::MAX),
        );
        let damage: Option<Vec<Rect>> = rects
            .as_deref()
            .map(|r| map::damage(r, DIRTY_RECT_UNIT, size));
        let mut st = shared.lock();
        number = Some(st.frames);
        st.frames = st.frames.saturating_add(1);
        st.picture.update(pixels, (w, h), stride, damage.as_deref());
        drop(st);
        shared.ready.notify_all();
    }
    // SAFETY: balances the lock above.
    unsafe { CVPixelBufferUnlockBaseAddress(&image, CVPixelBufferLockFlags::ReadOnly) };

    if number.is_some_and(|n| n < TRACED_FRAMES) {
        let extent = rects.as_deref().map(|r| {
            r.iter().fold((0.0f64, 0.0f64), |m, &(x, y, rw, rh)| {
                (m.0.max(x + rw), m.1.max(y + rh))
            })
        });
        rdp::trace!(
            "capture frame {w}x{h}: dirty rects {:?}, their extent {extent:?}, ScaleFactor {:?}, ContentScale {:?}",
            rects.as_ref().map(Vec::len),
            info_number(&frame_info, unsafe { SCStreamFrameInfoScaleFactor })
                .and_then(|n| n.as_f64()),
            info_number(&frame_info, unsafe { SCStreamFrameInfoContentScale })
                .and_then(|n| n.as_f64()),
        );
    }
}

fn on_stop(shared: &Shared, error: &NSError) {
    let why = error.localizedDescription().to_string();
    info!("ScreenCaptureKit stopped the capture: {why}");
    shared.lock().error = Some(why);
    shared.ready.notify_all();
}

define_class!(
    /// The stream's output and delegate: forwards frames and the stop
    /// error to the [`Shared`] state.
    // SAFETY: NSObject has no subclassing requirements; the class has no
    // Drop that matters (the Arc drops with the ivars).
    #[unsafe(super(NSObject))]
    #[ivars = Arc<Shared>]
    struct StreamHandler;

    unsafe impl NSObjectProtocol for StreamHandler {}

    unsafe impl SCStreamOutput for StreamHandler {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        fn stream_did_output_sample_buffer_of_type(
            &self,
            _stream: &SCStream,
            sample_buffer: &CMSampleBuffer,
            kind: SCStreamOutputType,
        ) {
            if kind == SCStreamOutputType::Screen {
                on_sample(self.ivars(), sample_buffer);
            }
        }
    }

    unsafe impl SCStreamDelegate for StreamHandler {
        #[unsafe(method(stream:didStopWithError:))]
        fn stream_did_stop_with_error(&self, _stream: &SCStream, error: &NSError) {
            on_stop(self.ivars(), error);
        }
    }
);

impl StreamHandler {
    fn new(shared: Arc<Shared>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(shared);
        // SAFETY: NSObject's init.
        unsafe { msg_send![super(this), init] }
    }
}

/// What the main display looks like.
struct DisplayInfo {
    id: u32,
    /// The picture size in pixels.
    size: (u16, u16),
    map: DisplayMap,
}

/// The main display's geometry: its size in points from `CGDisplayBounds`
/// and its pixel size from the current display mode.
fn display_info() -> io::Result<DisplayInfo> {
    let id = CGMainDisplayID();
    let bounds = CGDisplayBounds(id);
    if !(bounds.size.width >= 1.0 && bounds.size.height >= 1.0) {
        return Err(io::Error::other(
            "the main display has no size: no display is online (the lid of a MacBook without an external display is closed, or the display is unplugged)",
        ));
    }
    let mode = CGDisplayCopyDisplayMode(id);
    let pixel_width = CGDisplayMode::pixel_width(mode.as_deref());
    let scale = if pixel_width > 0 {
        pixel_width as f64 / bounds.size.width
    } else {
        info!("the display mode has no pixel width; assuming 1 pixel per point");
        1.0
    };
    let points = (bounds.size.width, bounds.size.height);
    let size = map::capture_size(points, scale);
    Ok(DisplayInfo {
        id,
        size,
        map: DisplayMap {
            origin: (bounds.origin.x, bounds.origin.y),
            points,
            pixels: size,
        },
    })
}

/// The main display as ScreenCaptureKit knows it, asked synchronously. A
/// display that ScreenCaptureKit does not list (asleep, or the screen is
/// locked) is [`io::ErrorKind::NotFound`]: it may appear once the display is
/// awake, which the other errors do not suggest.
fn shareable_display(id: u32, timeout: Duration) -> io::Result<Retained<SCDisplay>> {
    /// Why the display is not there.
    enum Lookup {
        /// ScreenCaptureKit answered without it.
        Missing(String),
        /// ScreenCaptureKit gave an error.
        Failed(String),
    }
    let (tx, rx) = mpsc::channel();
    let handler = RcBlock::new(
        move |content: *mut SCShareableContent, error: *mut NSError| {
            // SAFETY: the system passes either a content object or an error,
            // valid for the call.
            let result = match unsafe { content.as_ref() } {
                Some(content) => {
                    let displays = unsafe { content.displays() };
                    let all: Vec<_> = (0..displays.count())
                        .map(|i| displays.objectAtIndex(i))
                        .collect();
                    let ids: Vec<u32> = all.iter().map(|d| unsafe { d.displayID() }).collect();
                    match ids.iter().position(|&d| d == id) {
                        Some(i) => Ok(AssertSend(all[i].clone())),
                        None if ids.is_empty() => Err(Lookup::Missing(format!(
                            "it lists no displays at all (main display {id}): the display may be asleep or locked, or Screen Recording is granted to another program than the one that runs remora-host (a sandbox around it hides the displays too)"
                        ))),
                        None => Err(Lookup::Missing(format!(
                            "it lists displays {ids:?} but not the main display {id}"
                        ))),
                    }
                }
                None => Err(Lookup::Failed(match unsafe { error.as_ref() } {
                    Some(e) => e.localizedDescription().to_string(),
                    None => "no answer".to_string(),
                })),
            };
            let _ = tx.send(result);
        },
    );
    // SAFETY: the block lives until the call returns; the system copies it.
    unsafe { SCShareableContent::getShareableContentWithCompletionHandler(&handler) };
    match rx.recv_timeout(timeout) {
        Ok(Ok(display)) => Ok(display.0),
        Ok(Err(Lookup::Missing(why))) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("ScreenCaptureKit cannot list the main display: {why}"),
        )),
        Ok(Err(Lookup::Failed(why))) => Err(io::Error::other(format!(
            "ScreenCaptureKit cannot list the displays: {why}"
        ))),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "ScreenCaptureKit did not answer within {timeout:?} (is Screen Recording granted to this program?)"
            ),
        )),
    }
}

/// Waits for a stream start or stop completion handler.
fn wait_completion(
    what: &str,
    timeout: Duration,
    start: impl FnOnce(&RcBlock<dyn Fn(*mut NSError)>),
) -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    let block = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: null or a valid error for the call.
        let result = match unsafe { error.as_ref() } {
            Some(e) => Err(e.localizedDescription().to_string()),
            None => Ok(()),
        };
        let _ = tx.send(result);
    });
    start(&block);
    match rx.recv_timeout(timeout) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(why)) => Err(io::Error::other(format!("{what}: {why}"))),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{what}: no answer within {timeout:?}"),
        )),
    }
}

/// A running stream, what it needs to stay alive, and the picture state its
/// callbacks fill. Every stream has its own [`Shared`]: a restarted capture
/// starts from a fresh picture (so its first frame is full damage) and a
/// late callback of the dead stream cannot touch it.
///
/// Dropping a stream stops it and waits for the answer (up to
/// [`SYSTEM_TIMEOUT`]); a caller that must not wait uses [`Stream::retire`].
struct Stream {
    stream: Retained<SCStream>,
    handler: Retained<StreamHandler>,
    _queue: DispatchRetained<DispatchQueue>,
    shared: Arc<Shared>,
    /// True once ScreenCaptureKit confirmed the start. Only for the log: a
    /// stream that never started has nothing worth reporting when its stop
    /// is refused.
    started: bool,
}

// SAFETY: SCStream is documented as thread safe (its methods may be called
// from any thread; the output runs on its own queue), and the handler's
// state is an `Arc<Shared>` of Send + Sync parts.
unsafe impl Send for Stream {}

impl Stream {
    /// Starts capturing `display`, scaled to `size` pixels. The start gets
    /// `timeout`.
    fn start(
        display: Retained<SCDisplay>,
        size: (u16, u16),
        timeout: Duration,
    ) -> io::Result<Stream> {
        // The whole display, no window excluded.
        let no_windows: Retained<NSArray<SCWindow>> = NSArray::new();
        // SAFETY: valid display and window array.
        let filter = unsafe {
            SCContentFilter::initWithDisplay_excludingWindows(
                SCContentFilter::alloc(),
                &display,
                &no_windows,
            )
        };
        // SAFETY: plain property setters on a new configuration.
        let config = unsafe {
            let c = SCStreamConfiguration::new();
            c.setWidth(usize::from(size.0));
            c.setHeight(usize::from(size.1));
            c.setPixelFormat(PIXEL_FORMAT_BGRA);
            c.setMinimumFrameInterval(CMTime::new(1, FRAMES_PER_SECOND));
            // The client draws its own pointer; cursor shapes are a later
            // issue.
            c.setShowsCursor(false);
            c.setQueueDepth(QUEUE_DEPTH);
            c
        };

        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                picture: Picture::new(size),
                error: None,
                frames: 0,
                said_format: false,
            }),
            ready: Condvar::new(),
        });
        let handler = StreamHandler::new(shared.clone());
        // SAFETY: the filter, configuration and delegate are valid; the
        // handler adopts both protocols.
        let stream = unsafe {
            SCStream::initWithFilter_configuration_delegate(
                SCStream::alloc(),
                &filter,
                &config,
                Some(ProtocolObject::from_ref(&*handler)),
            )
        };
        let queue = DispatchQueue::new("dev.renner.remora-host.capture", None);
        // SAFETY: the output is the handler, which implements SCStreamOutput.
        unsafe {
            stream.addStreamOutput_type_sampleHandlerQueue_error(
                ProtocolObject::from_ref(&*handler),
                SCStreamOutputType::Screen,
                Some(&queue),
            )
        }
        .map_err(|e| {
            io::Error::other(format!(
                "cannot add the stream output: {}",
                e.localizedDescription()
            ))
        })?;
        // From here on the stream is an owned `Stream`, so that whatever
        // happens to the wait below (an error, or a timeout of a start that
        // completes late) it is stopped by `retire`/`Drop` and cannot keep
        // capturing (the recording indicator, CPU) with nobody holding it.
        // A stop issued while the start is still pending is the best that
        // can be done about a late start; it is not testable without a
        // system that answers that slowly.
        let mut stream = Stream {
            stream,
            handler,
            _queue: queue,
            shared,
            started: false,
        };
        let started = wait_completion("cannot start the screen capture", timeout, |block| {
            // SAFETY: the block is kept alive by the caller until it is
            // answered or the wait ends.
            unsafe { stream.stream.startCaptureWithCompletionHandler(Some(block)) }
        });
        match started {
            Ok(()) => {
                stream.started = true;
                Ok(stream)
            }
            Err(e) => {
                stream.retire();
                Err(e)
            }
        }
    }

    /// Stops and drops the stream without making the caller wait for
    /// ScreenCaptureKit: the stop (up to [`SYSTEM_TIMEOUT`]) runs on a
    /// short-lived thread. The session loop calls this for a dead stream it
    /// replaces, and for a start that failed, so that neither stalls frames
    /// and input.
    fn retire(self) {
        let spawned = std::thread::Builder::new()
            .name("remora-capture-reaper".into())
            .spawn(move || drop(self));
        if let Err(e) = spawned {
            // The closure, and the stream with it, was dropped by the failed
            // spawn: stopped on this thread, only slower.
            info!(
                "cannot start a thread to stop the old screen capture, stopped here instead: {e}"
            );
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let stopped = wait_completion("cannot stop the screen capture", SYSTEM_TIMEOUT, |block| {
            // SAFETY: as in `start`.
            unsafe { self.stream.stopCaptureWithCompletionHandler(Some(block)) }
        });
        if let Err(e) = stopped {
            // A stream that already failed has stopped, and one that never
            // started has nothing to stop; anything else is worth a line.
            if self.started && self.shared.lock().error.is_none() {
                info!("{e}");
            } else {
                rdp::trace!("{e}");
            }
        }
        // SAFETY: the output was added as the handler.
        let _ = unsafe {
            self.stream.removeStreamOutput_type_error(
                ProtocolObject::from_ref(&*self.handler),
                SCStreamOutputType::Screen,
            )
        };
    }
}

/// Says, once per outage (`first`), and otherwise only in the trace, that
/// the display is being woken.
fn wake_display(wake: &mut sys::UserActivity, first: bool) {
    match wake.declare(WAKE_REASON) {
        Ok(()) if first => info!(
            "the display is asleep or the screen is locked: waking the display so that it can be captured"
        ),
        Ok(()) => rdp::trace!("waking the display again"),
        Err(e) if first => info!("cannot wake the display: {e}"),
        Err(e) => rdp::trace!("cannot wake the display: {e}"),
    }
}

/// Starts a stream of display `id`. When the display is asleep, or
/// ScreenCaptureKit lists no such display (a sleeping or locked Mac lists
/// none), the display is woken first (once per call) and the lookup is
/// repeated in short steps for [`WAKE_WAIT`](super::outage::WAKE_WAIT) before the attempt fails. The asynchronous system calls get `timeout`
/// each; `first` is whether this is the first attempt of an outage (what the
/// log says).
fn start_waking(
    wake: &mut sys::UserActivity,
    id: u32,
    size: (u16, u16),
    timeout: Duration,
    first: bool,
) -> io::Result<Stream> {
    let begun = Instant::now();
    let mut woken = false;
    if sys::main_display_asleep() {
        wake_display(wake, first);
        woken = true;
    }
    let display = loop {
        match shareable_display(id, timeout) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !woken {
                    wake_display(wake, first);
                    woken = true;
                }
                let Some(pause) = wake_pause(begun.elapsed()) else {
                    return Err(e);
                };
                std::thread::sleep(pause);
            }
            other => break other?,
        }
    };
    Stream::start(display, size, timeout)
}

/// Captures the main display with ScreenCaptureKit.
///
/// When ScreenCaptureKit stops the stream with an error (display sleep or
/// reconfiguration, a permission change), `next_frame` starts a new one (see
/// [`Outage`]): it answers `Ok(None)` meanwhile, re-reads the display
/// geometry for the input mapping, and the first frame of the new stream is
/// full damage. The picture keeps the size it was started with, whatever
/// the display becomes: the RDP session cannot resize yet, so ScreenCaptureKit
/// scales the new display into the old size, and a client reconnects to get
/// the new one.
///
/// A Mac nobody sits at has a sleeping display and often a locked screen,
/// and then ScreenCaptureKit lists no display. The capturer wakes the
/// display (an IOKit user-activity assertion, no input event) before every
/// start attempt that finds it asleep, and takes the picture size from
/// Quartz, which knows the display while it sleeps. If the first stream
/// cannot start, the capturer starts without one and begins in an outage:
/// `next_frame` retries, and the 30 s limit counts only while a client's
/// session is active. While a session is active the capturer holds a
/// `PreventUserIdleDisplaySleep` assertion.
pub struct ScreenCaptureKitCapturer {
    /// None until the first stream could start.
    stream: Option<Stream>,
    /// The capturer's own copy of the picture; [`Frame`]s borrow it.
    local: Vec<u8>,
    /// The picture size of the session, fixed at start.
    size: (u16, u16),
    /// Shared with the input sink; updated at every restart.
    map: SharedMap,
    outage: Outage,
    /// The display size the log last said the session does not follow.
    said_size: Option<(u16, u16)>,
    /// Wakes a sleeping display.
    wake: sys::UserActivity,
    /// Held while a client's session is active.
    awake: Option<sys::DisplayStaysAwake>,
}

impl ScreenCaptureKitCapturer {
    /// Starts capturing the main display. Needs the Screen Recording
    /// permission (the caller checks it first for a clear message). A
    /// display that sleeps, or a locked screen, is no reason to fail: see the
    /// type's documentation.
    pub fn new() -> io::Result<ScreenCaptureKitCapturer> {
        let display = display_info()?;
        let size = display.size;
        let mut wake = sys::UserActivity::default();
        let stream = match start_waking(&mut wake, display.id, size, SYSTEM_TIMEOUT, true) {
            Ok(stream) => {
                info!(
                    "capturing display {} at {}x{} pixels ({}x{} points)",
                    display.id, size.0, size.1, display.map.points.0, display.map.points.1
                );
                Some(stream)
            }
            Err(e) => {
                info!(
                    "display {} ({}x{} pixels, {}x{} points) cannot be captured yet; the host starts anyway and keeps trying while a client is connected: {e}",
                    display.id, size.0, size.1, display.map.points.0, display.map.points.1
                );
                None
            }
        };
        Ok(ScreenCaptureKitCapturer {
            local: vec![0; usize::from(size.0) * 4 * usize::from(size.1)],
            stream,
            size,
            map: SharedMap::new(display.map),
            outage: Outage::default(),
            said_size: None,
            wake,
            awake: None,
        })
    }

    /// The captured display's geometry for the input sink; the capturer
    /// keeps it current.
    pub fn display_map(&self) -> SharedMap {
        self.map.clone()
    }

    /// Starts a new stream of the main display as it is now, at the
    /// session's picture size, and points the input mapping at it. `first`
    /// is whether this is the first attempt of an outage.
    fn restart(&mut self, first: bool) -> io::Result<()> {
        let display = display_info()?;
        let stream = start_waking(
            &mut self.wake,
            display.id,
            self.size,
            RESTART_TIMEOUT,
            first,
        )?;
        if display.size != self.size && self.said_size != Some(display.size) {
            self.said_size = Some(display.size);
            info!(
                "the display is now {}x{} pixels; this session keeps {}x{} and the picture is scaled to it (reconnect to get the new size)",
                display.size.0, display.size.1, self.size.0, self.size.1
            );
        }
        let before = self.map.get();
        let map = DisplayMap {
            pixels: self.size,
            ..display.map
        };
        if map != before {
            rdp::trace!("the display geometry changed: {before:?} -> {map:?}");
        }
        self.map.set(map);
        // The dead stream is stopped on a reaper thread: waiting for it
        // here would add up to SYSTEM_TIMEOUT to the stall of the session
        // loop.
        if let Some(old) = self.stream.replace(stream) {
            old.retire();
        }
        Ok(())
    }

    /// There is no running stream (it stopped with `why`, or none could
    /// start yet): tries to start a new one, as often as the back-off
    /// allows, waiting at most `timeout` when it does not. Fails only when
    /// this has not worked for [`GIVE_UP_AFTER`] of a client's session.
    fn recover(&mut self, why: &str, timeout: Duration) -> io::Result<()> {
        let now = Instant::now();
        self.outage.stopped(now);
        match self.outage.step(now) {
            Step::GiveUp => Err(io::Error::other(format!(
                "screen capture is not running ({why}) and could not be restarted for {} s: is the display awake and Screen Recording still granted to this program? Reconnect to try again",
                GIVE_UP_AFTER.as_secs()
            ))),
            Step::Wait(left) => {
                std::thread::sleep(left.min(timeout));
                Ok(())
            }
            Step::Attempt => {
                let first = self.outage.attempts() <= 1;
                match self.restart(first) {
                    Ok(()) => {
                        self.outage.restarted(Instant::now());
                        info!("screen capture started");
                    }
                    // Said once per outage; the retries are traced.
                    Err(e) if first => {
                        info!("cannot start the screen capture yet, retrying: {e}");
                    }
                    Err(e) => rdp::trace!("screen capture start failed again: {e}"),
                }
                Ok(())
            }
        }
    }
}

impl Capturer for ScreenCaptureKitCapturer {
    fn size(&self) -> (u16, u16) {
        self.size
    }

    fn next_frame(&mut self, timeout: Duration) -> io::Result<Option<Frame<'_>>> {
        let shared = match &self.stream {
            Some(stream) => stream.shared.clone(),
            None => {
                self.recover("no stream has started yet", timeout)?;
                return Ok(None);
            }
        };
        let mut st = shared.lock();
        if st.error.is_none() && !st.picture.has_damage() {
            st = shared
                .ready
                .wait_timeout_while(st, timeout, |s| {
                    s.error.is_none() && !s.picture.has_damage()
                })
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        if let Some(why) = st.error.clone() {
            drop(st);
            self.recover(&why, timeout)?;
            return Ok(None);
        }
        if !st.picture.has_damage() {
            return Ok(None);
        }
        let damage = st.picture.take_into(&mut self.local);
        drop(st);
        self.outage.frame(Instant::now());
        Ok(Some(Frame {
            width: self.size.0,
            height: self.size.1,
            stride: usize::from(self.size.0) * 4,
            pixels: &self.local,
            damage,
        }))
    }

    fn session_started(&mut self) {
        self.outage.session_started(Instant::now());
        self.awake = match sys::DisplayStaysAwake::hold(SESSION_REASON) {
            Ok(held) => Some(held),
            Err(e) => {
                info!("cannot keep the display awake for the session: {e}");
                None
            }
        };
        if sys::main_display_asleep() {
            wake_display(&mut self.wake, true);
        }
    }

    fn session_ended(&mut self) {
        self.outage.session_ended();
        // Releases the assertion: the display may sleep again.
        self.awake = None;
    }
}
