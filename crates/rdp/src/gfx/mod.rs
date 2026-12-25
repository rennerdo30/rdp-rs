//! Graphics Pipeline Extension, client side (MS-RDPEGFX), on the
//! `Microsoft::Windows::RDS::Graphics` dynamic virtual channel.
//!
//! Opt-in ([`crate::Graphics::Gfx`]): the client sets
//! RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL in its core data (MS-RDPBCGR
//! 2.2.1.3.2) and offers this channel. The server then sends the desktop as
//! surface commands instead of bitmap updates.
//!
//! - [`zgfx`]: RDP 8.0 bulk decompression of every server message (2.2.5).
//! - [`pdu`]: the graphics PDUs (2.2.1 - 2.2.4).
//! - [`surface`]: surfaces, bitmap cache and the output buffer (3.3.1).
//! - [`h264`]: the H.264 decoder interface and colour conversion (3.3.8.3).
//! - [`yuv`]: YUV to RGB by rows, for every H.264 picture.
//! - [`avc444`]: the AVC444 and AVC444v2 view combination (3.3.8.3.2,
//!   3.3.8.3.3).
//! - [`clearcodec`]: ClearCodec and its caches (2.2.4.1, 3.3.8.1), with the
//!   NSCodec subcodec in [`nsc`] (MS-RDPNSC).
//! - [`progressive`]: RemoteFX Progressive (2.2.4.2, 3.3.8.2) and its
//!   codec contexts, on the RemoteFX core in [`rfx`] (MS-RDPRFX).
//!
//! Codecs: uncompressed, planar (MS-RDPEGDI 2.2.2.5.1), ClearCodec, RemoteFX
//! Progressive (WireToSurface2), and AVC420 (2.2.4.4), AVC444 (2.2.4.5) and
//! AVC444v2 (2.2.4.6) when an H.264 decoder is supplied. Not implemented:
//! RemoteFX in WireToSurface1 and Alpha; their updates are dropped and
//! traced. The persistent bitmap cache is not
//! offered (no RDPGFX_CACHE_IMPORT_OFFER_PDU, 3.3.5.16).
//!
//! Frames are composed into the output buffer at RDPGFX_END_FRAME_PDU and
//! acknowledged at once (3.3.5.12, 3.3.5.13); the session loop copies the
//! composed areas into its framebuffer through [`GfxHandle::present`].

pub mod avc444;
pub mod clearcodec;
pub mod h264;
pub mod nsc;
pub mod pdu;
pub mod progressive;
pub mod rfx;
pub mod rfx_msg;
pub mod surface;
pub mod yuv;
pub mod zgfx;

#[cfg(test)]
mod avc444_tests;
#[cfg(test)]
mod clearcodec_tests;
#[cfg(test)]
mod progressive_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod yuv_tests;
#[cfg(test)]
mod zgfx_tests;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::codec::planar;
use crate::dvc::{DvcOut, DynamicChannel};
use crate::error::Result;
use crate::framebuffer::{Damage, Framebuffer};
use crate::trace;

use clearcodec::ClearCodec;
use h264::{H264Decoder, Yuv420Frame};
use pdu::{Avc420, CapSet, Rect16, ServerPdu};
use progressive::Progressive;
use surface::{Area, GfxState};

/// Dynamic virtual channel name (2.1).
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::Graphics";

/// How the server sends the desktop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Graphics {
    /// Classic bitmap updates (MS-RDPBCGR 2.2.9.1.1.3.1.2): lowest latency.
    #[default]
    Bitmap,
    /// The graphics pipeline (MS-RDPEGFX), with H.264 when a decoder exists.
    Gfx,
}

/// The capability sets the client advertises (2.2.2.18), best first.
///
/// Without an H.264 decoder: versions 10.7 and 10.0 with AVC disabled and
/// 8.1 without AVC420. With a decoder: 10.7, 10.6, 10.5, 10.4, 10.2 and
/// 10.0 without RDPGFX_CAPS_FLAG_AVC_DISABLED, which obliges the client to
/// decode AVC444 and AVC420 (2.2.3.2 - 2.2.3.10), and 8.1 with AVC420 for
/// servers without 10.x. The server confirms one set (2.2.2.19). 10.1 (16
/// reserved bytes) and 10.3 are not offered. No set asks for the small
/// (16 MB) bitmap cache: the server may cache 100 MB and 25,600 tiles
/// (3.3.1.4), as with Microsoft's client. A 4K desktop is about 30 MB, so
/// with 16 MB the server re-encoded what it had sent before (scrolling,
/// switching windows), costing its encoder time and the session latency.
pub fn advertised_caps(avc: bool) -> Vec<CapSet> {
    use pdu::*;
    if avc {
        let set = |version, flags| CapSet { version, flags };
        return vec![
            set(CAPVERSION_107, CAPS_FLAG_SCALEDMAP_DISABLE),
            set(CAPVERSION_106, 0),
            set(CAPVERSION_105, 0),
            set(CAPVERSION_104, 0),
            set(CAPVERSION_102, 0),
            set(CAPVERSION_10, 0),
            set(CAPVERSION_81, CAPS_FLAG_AVC420_ENABLED),
        ];
    }
    vec![
        CapSet {
            version: CAPVERSION_107,
            flags: CAPS_FLAG_AVC_DISABLED | CAPS_FLAG_SCALEDMAP_DISABLE,
        },
        CapSet {
            version: CAPVERSION_10,
            flags: CAPS_FLAG_AVC_DISABLED,
        },
        CapSet {
            version: CAPVERSION_81,
            flags: 0,
        },
    ]
}

/// What the graphics channel decoded since it opened, for a statistics
/// display. Rates come from comparing two readings.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GfxStats {
    /// Frames ended (RDPGFX_END_FRAME_PDU) and acknowledged.
    pub frames: u64,
    /// Time spent decoding WireToSurface commands (all codecs).
    pub decode: Duration,
    /// The codec of the last WireToSurface command.
    pub codec: Option<&'static str>,
}

/// A codec's short name (2.2.3.1).
pub fn codec_name(codec: u16) -> &'static str {
    match codec {
        pdu::CODECID_UNCOMPRESSED => "Uncompressed",
        pdu::CODECID_CAVIDEO => "RemoteFX",
        pdu::CODECID_CAPROGRESSIVE => "Progressive",
        pdu::CODECID_CLEARCODEC => "ClearCodec",
        pdu::CODECID_PLANAR => "Planar",
        pdu::CODECID_AVC420 => "AVC420",
        pdu::CODECID_ALPHA => "Alpha",
        pdu::CODECID_AVC444 => "AVC444",
        pdu::CODECID_AVC444V2 => "AVC444v2",
        _ => "Unknown",
    }
}

/// The session side of the graphics channel: composed output to present,
/// with redirected video (MS-RDPEVOR) painted over it when attached.
#[derive(Clone)]
pub struct GfxHandle {
    state: Arc<Mutex<GfxState>>,
    video: Option<crate::video::VideoHandle>,
}

impl GfxHandle {
    fn lock(&self) -> MutexGuard<'_, GfxState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Paints redirected video over the composed picture from now on.
    pub fn with_video(mut self, video: crate::video::VideoHandle) -> GfxHandle {
        self.video = Some(video);
        self
    }

    /// Copies what finished frames changed into `fb` and appends the areas
    /// to `damage`. Returns true if `fb` was resized (RDPGFX_RESET_GRAPHICS).
    /// With video attached, areas the video left are copied back from the
    /// output first, and due video frames are painted last, as are current
    /// ones where the graphics just painted over them.
    pub fn present(&self, fb: &mut Framebuffer, damage: &mut Vec<Damage>) -> bool {
        let from = damage.len();
        let mut st = self.lock();
        if let Some(v) = &self.video {
            for d in v.take_restore() {
                st.restore(d);
            }
        }
        let resized = st.present(fb, damage);
        drop(st);
        if let Some(v) = &self.video {
            v.present(fb, damage, from, Instant::now());
        }
        resized
    }

    /// Decoding statistics since the channel opened.
    pub fn stats(&self) -> GfxStats {
        self.lock().stats
    }

    /// Video redirection statistics, when video is attached.
    pub fn video_stats(&self) -> Option<crate::video::VideoStats> {
        self.video.as_ref().map(|v| v.stats())
    }
}

/// Graphics channel handler (client side of MS-RDPEGFX).
pub struct GraphicsChannel {
    state: Arc<Mutex<GfxState>>,
    zgfx: zgfx::Zgfx,
    h264: Option<Box<dyn H264Decoder>>,
    /// ClearCodec storages and cursors; they belong to the channel, not to
    /// a surface (3.3.1.9 - 3.3.1.13).
    clear: ClearCodec,
    /// RemoteFX Progressive tiles and codec contexts (3.3.1.1 - 3.3.1.3).
    progressive: Progressive,
    /// The capability set the server confirmed (3.3.1.14).
    confirmed: Option<CapSet>,
    /// Frames decoded since the channel opened (2.2.2.13).
    frames: u32,
    /// The last decoded YUV420 (main) view, which a later Chroma420
    /// subframe combines with (3.3.8.3.2, 3.3.8.3.3).
    main_view: Option<MainView>,
}

/// A decoded main view and where its picture lies.
struct MainView {
    surface: u16,
    x: u16,
    y: u16,
    frame: Yuv420Frame,
}

/// Creates the graphics channel and the handle the session presents from.
/// With `h264` the client offers AVC420, AVC444 and AVC444v2. AVC444
/// decodes both subframes with this one decoder: 2.2.4.5 and 2.2.4.6 say
/// they MUST be decoded by a single decoder as one stream.
pub fn graphics(h264: Option<Box<dyn H264Decoder>>) -> (GraphicsChannel, GfxHandle) {
    let state = Arc::new(Mutex::new(GfxState::new()));
    (
        GraphicsChannel {
            state: state.clone(),
            zgfx: zgfx::Zgfx::new(),
            h264,
            clear: ClearCodec::new(),
            progressive: Progressive::new(),
            confirmed: None,
            frames: 0,
            main_view: None,
        },
        GfxHandle { state, video: None },
    )
}

fn area(r: &Rect16) -> Area {
    Area::new(r.left as usize, r.top as usize, r.width(), r.height())
}

/// Whether `outer` covers all of `inner`.
fn contains(outer: &Rect16, inner: &Rect16) -> bool {
    outer.left <= inner.left
        && outer.top <= inner.top
        && outer.right >= inner.right
        && outer.bottom >= inner.bottom
}

impl GraphicsChannel {
    fn state(&self) -> MutexGuard<'_, GfxState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The capability set the server confirmed, once it has.
    pub fn confirmed(&self) -> Option<CapSet> {
        self.confirmed
    }

    /// Handles one decompressed graphics message (one or more PDUs).
    pub fn handle(&mut self, buf: &[u8], out: &mut DvcOut) -> Result<()> {
        for (pdu, end) in pdu::parse_pdus(buf)? {
            self.pdu(pdu, buf.len() - end, out);
        }
        Ok(())
    }

    /// One PDU. Commands that name unknown surfaces or slots are traced and
    /// skipped, so one bad command does not end the graphics stream.
    /// `unprocessed` counts the bytes of this message after the PDU.
    fn pdu(&mut self, pdu: ServerPdu, unprocessed: usize, out: &mut DvcOut) {
        let missing = |what: &str, id: u16| trace!("gfx: {what} for unknown surface {id}");
        match pdu {
            ServerPdu::CapsConfirm(caps) => {
                trace!(
                    "gfx: caps confirm {:#010x} flags {:#x}",
                    caps.version, caps.flags
                );
                let small = caps.flags & (pdu::CAPS_FLAG_SMALL_CACHE | pdu::CAPS_FLAG_THINCLIENT);
                self.state().set_small_cache(small != 0);
                self.confirmed = Some(caps);
            }
            ServerPdu::ResetGraphics {
                width,
                height,
                monitor_count,
            } => {
                trace!("gfx: reset graphics {width}x{height}, {monitor_count} monitors");
                self.main_view = None;
                self.state().reset(width as usize, height as usize);
            }
            ServerPdu::CreateSurface {
                surface_id,
                width,
                height,
                pixel_format,
            } => {
                trace!(
                    "gfx: create surface {surface_id} {width}x{height} format {pixel_format:#x}"
                );
                // A new surface starts without tiles (3.3.1.3).
                self.progressive.delete_surface(surface_id);
                if let Err(e) = self
                    .state()
                    .create(surface_id, width as usize, height as usize)
                {
                    trace!("{e}");
                }
            }
            ServerPdu::DeleteSurface { surface_id } => {
                if self
                    .main_view
                    .as_ref()
                    .is_some_and(|m| m.surface == surface_id)
                {
                    self.main_view = None;
                }
                self.progressive.delete_surface(surface_id);
                self.state().delete(surface_id);
            }
            ServerPdu::MapSurfaceToOutput { surface_id, x, y } => {
                if !self.state().map(surface_id, x as usize, y as usize) {
                    missing("map to output", surface_id);
                }
            }
            ServerPdu::StartFrame { .. } => {}
            ServerPdu::EndFrame { frame_id } => {
                self.state().compose();
                self.frames = self.frames.wrapping_add(1);
                // queueDepth counts graphics bytes received and not yet
                // processed: what follows this PDU in the same message.
                // Zero there reads as QUEUE_DEPTH_UNAVAILABLE (2.2.2.13).
                let depth = (unprocessed as u32).min(pdu::SUSPEND_FRAME_ACKNOWLEDGEMENT - 1);
                out.send(pdu::frame_acknowledge(depth, frame_id, self.frames));
                self.state().stats.frames += 1;
                if self.frames <= 3 || self.frames.is_multiple_of(200) {
                    trace!(
                        "gfx: frame {frame_id} acknowledged ({} decoded)",
                        self.frames
                    );
                }
            }
            ServerPdu::SolidFill {
                surface_id,
                color,
                rects,
            } => {
                let areas: Vec<Area> = rects.iter().map(area).collect();
                if !self.state().fill(surface_id, color, &areas) {
                    missing("solid fill", surface_id);
                }
            }
            ServerPdu::SurfaceToSurface {
                src,
                dst,
                rect,
                points,
            } => {
                let pts: Vec<_> = points
                    .iter()
                    .map(|p| (p.x as usize, p.y as usize))
                    .collect();
                if !self.state().copy(src, area(&rect), dst, &pts) {
                    trace!("gfx: surface to surface {src} -> {dst}: unknown surface");
                }
            }
            ServerPdu::SurfaceToCache {
                surface_id,
                cache_slot,
                rect,
                ..
            } => match self.state().to_cache(surface_id, area(&rect), cache_slot) {
                Ok(true) => {}
                Ok(false) => missing("surface to cache", surface_id),
                Err(e) => trace!("{e}"),
            },
            ServerPdu::CacheToSurface {
                cache_slot,
                surface_id,
                points,
            } => {
                let pts: Vec<_> = points
                    .iter()
                    .map(|p| (p.x as usize, p.y as usize))
                    .collect();
                match self.state().from_cache(cache_slot, surface_id, &pts) {
                    Ok(true) => {}
                    Ok(false) => missing("cache to surface", surface_id),
                    Err(e) => trace!("{e}"),
                }
            }
            ServerPdu::EvictCacheEntry { cache_slot } => self.state().evict(cache_slot),
            ServerPdu::CacheImportReply { slots } => {
                // No offer is sent, so nothing was imported.
                trace!(
                    "gfx: cache import reply with {} entries ignored",
                    slots.len()
                );
            }
            ServerPdu::WireToSurface1 {
                surface_id,
                codec_id,
                pixel_format,
                dest,
                data,
            } => {
                let started = Instant::now();
                if let Err(e) = self.wire_to_surface(surface_id, codec_id, pixel_format, dest, data)
                {
                    trace!("gfx: wire to surface {surface_id} codec {codec_id:#x}: {e}");
                }
                self.count_decode(codec_id, started);
            }
            ServerPdu::WireToSurface2 {
                surface_id,
                codec_id,
                context_id,
                data,
                ..
            } => {
                let started = Instant::now();
                if let Err(e) = self.wire_to_surface2(surface_id, codec_id, context_id, data) {
                    trace!("gfx: wire to surface 2 {surface_id} context {context_id}: {e}");
                }
                self.count_decode(codec_id, started);
            }
            ServerPdu::DeleteEncodingContext {
                surface_id,
                context_id,
            } => self.progressive.delete_context(surface_id, context_id),
            ServerPdu::Other(cmd) => {
                trace!("gfx: command {cmd:#x} not supported, ignored");
            }
        }
    }

    /// Adds one WireToSurface command's decoding time to the statistics.
    fn count_decode(&mut self, codec: u16, started: Instant) {
        let took = started.elapsed();
        let mut st = self.state();
        st.stats.decode += took;
        st.stats.codec = Some(codec_name(codec));
    }

    /// RDPGFX_WIRE_TO_SURFACE_PDU_1 (3.3.5.1): decode and copy to a surface.
    fn wire_to_surface(
        &mut self,
        id: u16,
        codec: u16,
        pixel_format: u8,
        dest: Rect16,
        data: &[u8],
    ) -> Result<()> {
        let (w, h) = (dest.width(), dest.height());
        let target = area(&dest);
        let pixels = match codec {
            pdu::CODECID_UNCOMPRESSED => {
                if pixel_format != pdu::PIXEL_FORMAT_XRGB_8888
                    && pixel_format != pdu::PIXEL_FORMAT_ARGB_8888
                {
                    return crate::error::proto(format!("pixel format {pixel_format:#x}"));
                }
                if data.len() != w * h * 4 {
                    return crate::error::proto(format!(
                        "{} bytes for {w}x{h} uncompressed",
                        data.len()
                    ));
                }
                // Little-endian XRGB/ARGB: B, G, R, X/A per pixel; alpha is
                // not copied (3.3.5.1).
                data.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|[b, g, r, _]| (*r as u32) << 16 | (*g as u32) << 8 | *b as u32)
                    .collect()
            }
            pdu::CODECID_PLANAR => planar::decode(data, w, h)?,
            pdu::CODECID_CLEARCODEC => {
                if w * h > surface::MAX_SURFACE_PIXELS {
                    return crate::error::proto(format!("{w}x{h} ClearCodec bitmap"));
                }
                // Layers draw over what the surface shows; the stream is
                // decoded even for an unknown surface so the caches stay in
                // step with the server.
                let mut px = self
                    .state()
                    .surface(id)
                    .map_or_else(|| vec![0; w * h], |s| s.read_padded(target));
                self.clear.decode(data, w, h, &mut px)?;
                px
            }
            pdu::CODECID_AVC420 => return self.avc420(id, dest, data),
            pdu::CODECID_AVC444 => return self.avc444(id, dest, data, avc444::Layout::V1),
            pdu::CODECID_AVC444V2 => return self.avc444(id, dest, data, avc444::Layout::V2),
            _ => {
                trace!("gfx: codec {codec:#x} not implemented; {w}x{h} update dropped");
                return Ok(());
            }
        };
        if !self.state().blit(id, target, &pixels, w) {
            trace!("gfx: wire to surface for unknown surface {id}");
        }
        Ok(())
    }

    /// RDPGFX_WIRE_TO_SURFACE_PDU_2 (3.3.5.2): RemoteFX Progressive tiles
    /// painted into the surface, clipped to the region rectangles.
    fn wire_to_surface2(&mut self, id: u16, codec: u16, ctx: u32, data: &[u8]) -> Result<()> {
        if codec != pdu::CODECID_CAPROGRESSIVE {
            trace!("gfx: codec {codec:#x} in wire to surface 2 not implemented");
            return Ok(());
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(surface) = st.surface_mut(id) else {
            trace!("gfx: wire to surface 2 for unknown surface {id}");
            return Ok(());
        };
        let mut painted = Vec::new();
        let r = self
            .progressive
            .decode(id, ctx, data, surface, &mut painted);
        // What was painted before an error stays and is shown.
        for a in painted {
            st.mark(id, a);
        }
        r
    }

    /// Whether the confirmed capability set lets the server send this AVC
    /// codec: AVC420 under 8.1 with RDPGFX_CAPS_FLAG_AVC420_ENABLED, and
    /// AVC420 and AVC444 under 10.x without RDPGFX_CAPS_FLAG_AVC_DISABLED
    /// (2.2.3.2 - 2.2.3.10). Before any confirmation nothing is refused.
    fn avc_allowed(&self, avc444: bool) -> bool {
        match self.confirmed {
            None => true,
            Some(c) if c.version >= pdu::CAPVERSION_10 => {
                c.flags & pdu::CAPS_FLAG_AVC_DISABLED == 0
            }
            Some(c) => {
                !avc444
                    && c.version == pdu::CAPVERSION_81
                    && c.flags & pdu::CAPS_FLAG_AVC420_ENABLED != 0
            }
        }
    }

    /// AVC420 (2.2.4.4): decode the frame, then copy the region rectangles
    /// (surface coordinates inside `dest`) from the picture, whose origin is
    /// the top-left corner of `dest`.
    fn avc420(&mut self, id: u16, dest: Rect16, data: &[u8]) -> Result<()> {
        if !self.avc_allowed(false) {
            trace!("gfx: AVC420 not allowed by the confirmed capabilities; dropped");
            return Ok(());
        }
        let avc = pdu::parse_avc420(data)?;
        self.main_view(id, dest, &avc, true).map(|_| ())
    }

    /// AVC444 (2.2.4.5) or AVC444v2 (2.2.4.6). A YUV420 subframe paints its
    /// regions as 4:2:0 from the main view alone; a Chroma420 subframe
    /// paints its regions from the last main view combined with it
    /// (3.3.8.3.2, 3.3.8.3.3).
    fn avc444(&mut self, id: u16, dest: Rect16, data: &[u8], layout: avc444::Layout) -> Result<()> {
        if !self.avc_allowed(true) {
            trace!("gfx: AVC444 not allowed by the confirmed capabilities; dropped");
            return Ok(());
        }
        match pdu::parse_avc444(data)? {
            pdu::Avc444::Both { luma, chroma } => {
                // What the combined picture paints over is not painted as
                // 4:2:0 first, unless no combined picture comes out.
                let covered = luma
                    .regions
                    .iter()
                    .all(|l| chroma.regions.iter().any(|c| contains(c, l)));
                let decoded = self.main_view(id, dest, &luma, !covered)?;
                let combined = self.aux_view(id, dest, &chroma, layout);
                if covered && decoded && !matches!(combined, Ok(true)) {
                    self.paint_main(dest, &luma.regions);
                }
                combined.map(|_| ())
            }
            pdu::Avc444::Luma(luma) => self.main_view(id, dest, &luma, true).map(|_| ()),
            pdu::Avc444::Chroma(chroma) => self.aux_view(id, dest, &chroma, layout).map(|_| ()),
        }
    }

    /// Decodes one subframe; `None` when there is no decoder or no picture.
    fn decode(&mut self, avc: &Avc420) -> Result<Option<Yuv420Frame>> {
        let Some(decoder) = self.h264.as_mut() else {
            trace!("gfx: AVC update without a decoder dropped");
            return Ok(None);
        };
        let Some(frame) = decoder.decode(avc.bitstream)? else {
            return Ok(None);
        };
        frame.validate()?;
        Ok(Some(frame))
    }

    /// A YUV420 picture: painted as 4:2:0 and kept as the main view.
    fn main_view(&mut self, id: u16, dest: Rect16, avc: &Avc420, paint: bool) -> Result<bool> {
        let Some(frame) = self.decode(avc)? else {
            return Ok(false);
        };
        let old = self.main_view.replace(MainView {
            surface: id,
            x: dest.left,
            y: dest.top,
            frame,
        });
        if let Some(old) = old {
            self.recycle(old.frame);
        }
        if paint {
            self.paint_main(dest, &avc.regions);
        }
        Ok(true)
    }

    /// Paints `regions` from the kept main view as 4:2:0.
    fn paint_main(&self, dest: Rect16, regions: &[Rect16]) {
        let Some(MainView { surface, frame, .. }) = &self.main_view else {
            return;
        };
        let mut chroma = yuv::ChromaRows::default();
        self.paint(
            *surface,
            dest,
            regions,
            (frame.width, frame.height),
            |y, x0, x1, out| {
                yuv::convert_row(&yuv::GRAPHICS, frame, &mut chroma, y, x0, x1, out);
            },
        );
    }

    /// A Chroma420 picture: combined with the main view of the same
    /// surface and origin into 4:4:4.
    fn aux_view(
        &mut self,
        id: u16,
        dest: Rect16,
        avc: &Avc420,
        layout: avc444::Layout,
    ) -> Result<bool> {
        let Some(aux) = self.decode(avc)? else {
            return Ok(false);
        };
        let main = match self.main_view.take() {
            Some(m)
                if m.surface == id
                    && (m.x, m.y) == (dest.left, dest.top)
                    && (m.frame.width, m.frame.height) == (aux.width, aux.height) =>
            {
                m
            }
            other => {
                self.main_view = other;
                trace!("gfx: AVC444 chroma subframe without a matching main view dropped");
                return Ok(false);
            }
        };
        let mut rows = avc444::CombinedRows::default();
        self.paint(
            id,
            dest,
            &avc.regions,
            (aux.width, aux.height),
            |y, x0, x1, out| {
                let (u, v) = rows.row(&main.frame, &aux, layout, y, x0, x1);
                yuv::GRAPHICS.row(main.frame.luma(y, x0, x1 - x0), u, v, out);
            },
        );
        self.main_view = Some(main);
        self.recycle(aux);
        Ok(true)
    }

    /// Hands a picture's memory back to the decoder.
    fn recycle(&mut self, frame: Yuv420Frame) {
        if let Some(d) = self.h264.as_mut() {
            d.recycle(frame);
        }
    }

    /// Copies the region rectangles (surface coordinates inside `dest`)
    /// from a decoded picture of `size` whose origin is the top-left corner
    /// of `dest`; `row(y, x0, x1, out)` writes the picture's pixels
    /// `x0..x1` of row `y`, straight into the surface.
    fn paint(
        &self,
        id: u16,
        dest: Rect16,
        regions: &[Rect16],
        size: (usize, usize),
        mut row: impl FnMut(usize, usize, usize, &mut [u32]),
    ) {
        let mut st = self.state();
        let Some(surface) = st.surface_mut(id) else {
            trace!("gfx: AVC for unknown surface {id}");
            return;
        };
        let mut painted = Vec::with_capacity(regions.len());
        let (dx, dy) = (dest.left as usize, dest.top as usize);
        for r in regions {
            // Region ∩ destRect ∩ decoded picture ∩ surface.
            let left = r.left.max(dest.left) as usize;
            let top = r.top.max(dest.top) as usize;
            let right = (r.right.min(dest.right) as usize)
                .min(dx + size.0)
                .min(surface.width);
            let bottom = (r.bottom.min(dest.bottom) as usize)
                .min(dy + size.1)
                .min(surface.height);
            if right <= left || bottom <= top {
                continue;
            }
            for y in top..bottom {
                let at = y * surface.width;
                let out = &mut surface.pixels[at + left..at + right];
                row(y - dy, left - dx, right - dx, out);
            }
            painted.push(Area::new(left, top, right - left, bottom - top));
        }
        for a in painted {
            st.mark(id, a);
        }
    }
}

impl DynamicChannel for GraphicsChannel {
    fn name(&self) -> &str {
        CHANNEL_NAME
    }

    /// A graphics message can carry a whole uncompressed bitmap
    /// (RDPGFX_WIRE_TO_SURFACE_PDU_1 with the uncompressed codec,
    /// MS-RDPEGFX 2.2.2.1); a 7680 x 4320 desktop at 32 bpp is about
    /// 127 MiB. So this channel keeps a cap far above the 16 MiB default.
    fn max_message_size(&self) -> usize {
        512 << 20
    }

    /// Sends RDPGFX_CAPS_ADVERTISE_PDU first (3.3.5.18).
    fn opened(&mut self, out: &mut DvcOut) -> Result<()> {
        let caps = advertised_caps(self.h264.is_some());
        trace!("gfx: channel open, advertising {caps:x?}");
        out.send(pdu::caps_advertise(&caps));
        Ok(())
    }

    /// One RDP_SEGMENTED_DATA message (2.1). A decompression or framing
    /// error closes the channel: the history is lost and later messages
    /// cannot be decoded.
    /// A message that cannot be decompressed or parsed is traced and
    /// dropped: an error here would close the channel, and with it every
    /// screen update for the rest of the session.
    fn process(&mut self, msg: &[u8], out: &mut DvcOut) -> Result<()> {
        let buf = match self.zgfx.decompress(msg) {
            Ok(b) => b,
            Err(e) => {
                trace!("gfx: message of {} bytes dropped: {e}", msg.len());
                return Ok(());
            }
        };
        if let Err(e) = self.handle(&buf, out) {
            trace!("gfx: message of {} bytes dropped: {e}", buf.len());
        }
        Ok(())
    }

    fn closed(&mut self) {
        trace!("gfx: channel closed");
        self.zgfx = zgfx::Zgfx::new();
        self.clear = ClearCodec::new();
        self.progressive = Progressive::new();
        self.confirmed = None;
        self.main_view = None;
    }
}
