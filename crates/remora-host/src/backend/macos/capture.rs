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
//! The pixel and damage handling is [`Picture`] with tests; the stream
//! itself only runs when the host runs.

use std::io;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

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

use super::map::{self, DisplayMap};
use super::picture::Picture;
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
    let first_frames = {
        let mut st = shared.lock();
        let n = st.frames;
        st.frames = st.frames.saturating_add(1);
        n < TRACED_FRAMES
    };
    if first_frames {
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

    // SAFETY: the pixel buffer is valid; locked read-only for the copy.
    if unsafe { CVPixelBufferLockBaseAddress(&image, CVPixelBufferLockFlags::ReadOnly) } != 0 {
        return;
    }
    let base = CVPixelBufferGetBaseAddress(&image);
    let stride = CVPixelBufferGetBytesPerRow(&image);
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
        let damage: Option<Vec<Rect>> = rects.map(|r| map::damage(&r, DIRTY_RECT_UNIT, size));
        let mut st = shared.lock();
        st.picture.update(pixels, (w, h), stride, damage.as_deref());
        drop(st);
        shared.ready.notify_all();
    }
    // SAFETY: balances the lock above.
    unsafe { CVPixelBufferUnlockBaseAddress(&image, CVPixelBufferLockFlags::ReadOnly) };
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
        return Err(io::Error::other("the main display has no size"));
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

/// The main display as ScreenCaptureKit knows it, asked synchronously.
fn shareable_display(id: u32) -> io::Result<Retained<SCDisplay>> {
    let (tx, rx) = mpsc::channel();
    let handler = RcBlock::new(
        move |content: *mut SCShareableContent, error: *mut NSError| {
            // SAFETY: the system passes either a content object or an error,
            // valid for the call.
            let result = match unsafe { content.as_ref() } {
                Some(content) => {
                    let displays = unsafe { content.displays() };
                    (0..displays.count())
                        .map(|i| displays.objectAtIndex(i))
                        .find(|d| unsafe { d.displayID() } == id)
                        .map(AssertSend)
                        .ok_or_else(|| format!("ScreenCaptureKit does not list display {id}"))
                }
                None => Err(match unsafe { error.as_ref() } {
                    Some(e) => e.localizedDescription().to_string(),
                    None => "no answer".to_string(),
                }),
            };
            let _ = tx.send(result);
        },
    );
    // SAFETY: the block lives until the call returns; the system copies it.
    unsafe { SCShareableContent::getShareableContentWithCompletionHandler(&handler) };
    match rx.recv_timeout(SYSTEM_TIMEOUT) {
        Ok(Ok(display)) => Ok(display.0),
        Ok(Err(why)) => Err(io::Error::other(format!(
            "ScreenCaptureKit cannot list the displays: {why}"
        ))),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ScreenCaptureKit did not answer within 5 s (is Screen Recording granted to this program?)",
        )),
    }
}

/// Waits for a stream start or stop completion handler.
fn wait_completion(
    what: &str,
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
    match rx.recv_timeout(SYSTEM_TIMEOUT) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(why)) => Err(io::Error::other(format!("{what}: {why}"))),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{what}: no answer within 5 s"),
        )),
    }
}

/// The running stream and what it needs to stay alive.
struct Stream {
    stream: Retained<SCStream>,
    handler: Retained<StreamHandler>,
    _queue: DispatchRetained<DispatchQueue>,
}

// SAFETY: SCStream is documented as thread safe (its methods may be called
// from any thread; the output runs on its own queue), and the handler's
// state is an `Arc<Shared>` of Send + Sync parts.
unsafe impl Send for Stream {}

/// Captures the main display with ScreenCaptureKit.
pub struct ScreenCaptureKitCapturer {
    shared: Arc<Shared>,
    stream: Stream,
    /// The capturer's own copy of the picture; [`Frame`]s borrow it.
    local: Vec<u8>,
    size: (u16, u16),
    map: DisplayMap,
}

impl ScreenCaptureKitCapturer {
    /// Starts capturing the main display. Needs the Screen Recording
    /// permission (the caller checks it first for a clear message).
    pub fn new() -> io::Result<ScreenCaptureKitCapturer> {
        let display_info = display_info()?;
        let display = shareable_display(display_info.id)?;
        let size = display_info.size;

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
        wait_completion("cannot start the screen capture", |block| {
            // SAFETY: the block is kept alive by the caller until it is
            // answered or the wait ends.
            unsafe { stream.startCaptureWithCompletionHandler(Some(block)) }
        })?;
        info!(
            "capturing display {} at {}x{} pixels ({}x{} points)",
            display_info.id, size.0, size.1, display_info.map.points.0, display_info.map.points.1
        );
        Ok(ScreenCaptureKitCapturer {
            local: vec![0; usize::from(size.0) * 4 * usize::from(size.1)],
            shared,
            stream: Stream {
                stream,
                handler,
                _queue: queue,
            },
            size,
            map: display_info.map,
        })
    }

    /// The captured display's geometry for the input sink.
    pub fn display_map(&self) -> DisplayMap {
        self.map
    }
}

impl Capturer for ScreenCaptureKitCapturer {
    fn size(&self) -> (u16, u16) {
        self.size
    }

    fn next_frame(&mut self, timeout: Duration) -> io::Result<Option<Frame<'_>>> {
        let mut st = self.shared.lock();
        if st.error.is_none() && !st.picture.has_damage() {
            st = self
                .shared
                .ready
                .wait_timeout_while(st, timeout, |s| {
                    s.error.is_none() && !s.picture.has_damage()
                })
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        if let Some(why) = &st.error {
            return Err(io::Error::other(format!("screen capture stopped: {why}")));
        }
        if !st.picture.has_damage() {
            return Ok(None);
        }
        let damage = st.picture.take_into(&mut self.local);
        drop(st);
        Ok(Some(Frame {
            width: self.size.0,
            height: self.size.1,
            stride: usize::from(self.size.0) * 4,
            pixels: &self.local,
            damage,
        }))
    }
}

impl Drop for ScreenCaptureKitCapturer {
    fn drop(&mut self) {
        let Stream {
            stream, handler, ..
        } = &self.stream;
        let stopped = wait_completion("cannot stop the screen capture", |block| {
            // SAFETY: as in `new`.
            unsafe { stream.stopCaptureWithCompletionHandler(Some(block)) }
        });
        if let Err(e) = stopped {
            // A stream that already failed has stopped; anything else is
            // worth a line.
            if self.shared.lock().error.is_none() {
                info!("{e}");
            }
        }
        // SAFETY: the output was added as the handler.
        let _ = unsafe {
            stream.removeStreamOutput_type_error(
                ProtocolObject::from_ref(&**handler),
                SCStreamOutputType::Screen,
            )
        };
    }
}
