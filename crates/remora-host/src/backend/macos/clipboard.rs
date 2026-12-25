//! macOS host clipboard backend (`NSPasteboard.generalPasteboard`) and pure
//! format conversion helpers (tested on every platform).
//!
//! Uses `objc2` directly against AppKit so `remora-host` adds zero new crate
//! dependencies and requires no `NSApplication` runloop.

/// Maximum image size accepted from or read off the host clipboard (64 MiB).
pub const MAX_IMAGE_BYTES: usize = 64 << 20;

/// Normalizes Windows CRLF (`\r\n`) line endings to Unix LF (`\n`) for macOS
/// pasteboard consumers so pasted text does not leave stray carriage returns.
pub fn normalize_crlf_to_lf(text: &str) -> String {
    if !text.contains("\r\n") {
        return text.to_string();
    }
    text.replace("\r\n", "\n")
}

/// Wraps a Windows `CF_DIB` / `CF_DIBV5` payload in a 14-byte
/// `BITMAPFILEHEADER` so macOS `NSBitmapImageRep` can decode it.
pub fn dib_to_bmp(dib: &[u8]) -> Option<Vec<u8>> {
    if dib.len() < 40 || dib.len() > MAX_IMAGE_BYTES {
        return None;
    }
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(dib.get(at..at + 4)?.try_into().ok()?))
    };
    let header = u32_at(0)? as usize;
    if header < 40 || header > dib.len() {
        return None;
    }
    let bits = u16::from_le_bytes(dib.get(14..16)?.try_into().ok()?);
    let compression = u32_at(16)?;
    let colors = u32_at(32)? as usize;
    let palette = if colors > 0 {
        colors
    } else if bits <= 8 {
        1usize << bits
    } else {
        0
    };
    let masks = if header == 40 && compression == 3 {
        12
    } else if header == 40 && compression == 6 {
        16
    } else {
        0
    };
    let offset = 14usize
        .checked_add(header)?
        .checked_add(masks)?
        .checked_add(palette.checked_mul(4)?)?;
    let size = 14usize.checked_add(dib.len())?;
    if offset > size || size > u32::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(offset as u32).to_le_bytes());
    out.extend_from_slice(dib);
    Some(out)
}

/// Strips the 14-byte `BITMAPFILEHEADER` from a standard BMP image to produce
/// a `CF_DIB` payload.
pub fn bmp_to_dib(bmp: &[u8]) -> Option<Vec<u8>> {
    if bmp.len() < 54 || bmp.len() > MAX_IMAGE_BYTES || &bmp[..2] != b"BM" {
        return None;
    }
    let dib = &bmp[14..];
    let header = u32::from_le_bytes(dib.get(0..4)?.try_into().ok()?) as usize;
    if header < 40 || header > dib.len() {
        return None;
    }
    Some(dib.to_vec())
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::c_void;

    use objc2::rc::autoreleasepool;
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2::{ClassType, msg_send};
    use objc2_foundation::{NSArray, NSString};
    use rdp::cliprdr::LocalFormats;
    use rdp::server::HostClipboard;

    use super::{MAX_IMAGE_BYTES, bmp_to_dib, dib_to_bmp, normalize_crlf_to_lf};

    /// `NSBitmapImageFileTypeBMP` (AppKit `NSBitmapImageRep.h`).
    const NS_BITMAP_IMAGE_FILE_TYPE_BMP: usize = 1;
    /// `NSBitmapImageFileTypePNG` (AppKit `NSBitmapImageRep.h`).
    const NS_BITMAP_IMAGE_FILE_TYPE_PNG: usize = 4;

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {
        static NSPasteboardTypeString: *const NSString;
        static NSPasteboardTypePNG: *const NSString;
        static NSPasteboardTypeTIFF: *const NSString;
    }

    /// macOS `NSPasteboard` backend for `remora-host`.
    ///
    /// Uses `NSPasteboard.generalPasteboard` in production; tests can construct
    /// an isolated pasteboard via `pasteboardWithUniqueName` so the user's
    /// system clipboard is never modified.
    #[derive(Default)]
    pub struct MacosClipboard {
        /// Optional private pasteboard name (None = `generalPasteboard`).
        name: Option<String>,
    }

    impl MacosClipboard {
        pub fn new() -> Self {
            Self { name: None }
        }

        #[cfg(test)]
        fn unique() -> Self {
            autoreleasepool(|_| unsafe {
                let cls = AnyClass::get(c"NSPasteboard").expect("NSPasteboard class");
                let pb: *mut AnyObject = msg_send![cls, pasteboardWithUniqueName];
                assert!(!pb.is_null(), "pasteboardWithUniqueName returned null");
                let name: *const NSString = msg_send![pb, name];
                assert!(!name.is_null(), "pasteboard name returned null");
                Self {
                    name: Some((&*name).to_string()),
                }
            })
        }

        /// Returns an autoreleased pointer to the target `NSPasteboard`.
        /// Must be called inside an `autoreleasepool`.
        unsafe fn pasteboard(&self) -> Option<*mut AnyObject> {
            let cls = AnyClass::get(c"NSPasteboard")?;
            let pb: *mut AnyObject = match &self.name {
                Some(n) => {
                    let ns = NSString::from_str(n);
                    unsafe { msg_send![cls, pasteboardWithName: &*ns] }
                }
                None => unsafe { msg_send![cls, generalPasteboard] },
            };
            (!pb.is_null()).then_some(pb)
        }
    }

    impl Drop for MacosClipboard {
        fn drop(&mut self) {
            if self.name.is_some() {
                autoreleasepool(|_| unsafe {
                    if let Some(pb) = self.pasteboard() {
                        let _: () = msg_send![pb, releaseGlobally];
                    }
                });
            }
        }
    }

    /// Copies up to `MAX_IMAGE_BYTES` from an autoreleased `NSData*`.
    unsafe fn nsdata_to_vec(data: *mut AnyObject) -> Option<Vec<u8>> {
        if data.is_null() {
            return None;
        }
        // SAFETY: `data` is a live `NSData` instance inside the autorelease pool.
        let len: usize = unsafe { msg_send![data, length] };
        if len == 0 || len > MAX_IMAGE_BYTES {
            return None;
        }
        let ptr: *const c_void = unsafe { msg_send![data, bytes] };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` points to `len` valid bytes owned by `data`.
        Some(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) }.to_vec())
    }

    /// Creates an autoreleased `NSData*` containing a copy of `bytes`.
    unsafe fn vec_to_nsdata(bytes: &[u8]) -> Option<*mut AnyObject> {
        let cls = AnyClass::get(c"NSData")?;
        // SAFETY: `dataWithBytes:length:` copies `bytes.len()` bytes.
        let data: *mut AnyObject = unsafe {
            msg_send![cls, dataWithBytes: bytes.as_ptr().cast::<c_void>(), length: bytes.len()]
        };
        (!data.is_null()).then_some(data)
    }

    /// Converts encoded image bytes (`TIFF`, `BMP`, `PNG`) via `NSBitmapImageRep`
    /// into `file_type` (`NS_BITMAP_IMAGE_FILE_TYPE_PNG` or `_BMP`).
    unsafe fn convert_image_bytes(src: *mut AnyObject, file_type: usize) -> Option<Vec<u8>> {
        if src.is_null() {
            return None;
        }
        let rep_cls = AnyClass::get(c"NSBitmapImageRep")?;
        let dict_cls = AnyClass::get(c"NSDictionary")?;
        // SAFETY: `imageRepWithData:` and `dictionary` are standard AppKit/Foundation factory methods.
        let rep: *mut AnyObject = unsafe { msg_send![rep_cls, imageRepWithData: src] };
        if rep.is_null() {
            return None;
        }
        let empty_props: *mut AnyObject = unsafe { msg_send![dict_cls, dictionary] };
        let encoded: *mut AnyObject =
            unsafe { msg_send![rep, representationUsingType: file_type, properties: empty_props] };
        unsafe { nsdata_to_vec(encoded) }
    }

    /// True if `pb` currently advertises at least one of the given pasteboard types.
    unsafe fn has_any_type(pb: *mut AnyObject, types: &[*const NSString]) -> bool {
        let mut raw_objs = Vec::with_capacity(types.len());
        for &t in types {
            if !t.is_null() {
                raw_objs.push(t.cast::<AnyObject>());
            }
        }
        if raw_objs.is_empty() {
            return false;
        }
        let arr_cls = NSArray::<NSString>::class();
        // SAFETY: `raw_objs` contains valid non-null `NSString*` pointers.
        let arr: *mut AnyObject = unsafe {
            msg_send![arr_cls, arrayWithObjects: raw_objs.as_ptr(), count: raw_objs.len()]
        };
        if arr.is_null() {
            return false;
        }
        // SAFETY: `availableTypeFromArray:` queries pasteboard type metadata only.
        let found: *mut AnyObject = unsafe { msg_send![pb, availableTypeFromArray: arr] };
        !found.is_null()
    }

    impl HostClipboard for MacosClipboard {
        fn sequence(&mut self) -> u32 {
            autoreleasepool(|_| unsafe {
                let Some(pb) = self.pasteboard() else {
                    return 0;
                };
                let count: isize = msg_send![pb, changeCount];
                count as u32
            })
        }

        fn available(&mut self) -> LocalFormats {
            autoreleasepool(|_| unsafe {
                let Some(pb) = self.pasteboard() else {
                    return LocalFormats::default();
                };
                let text = has_any_type(pb, &[NSPasteboardTypeString]);
                let image = has_any_type(pb, &[NSPasteboardTypePNG, NSPasteboardTypeTIFF]);
                LocalFormats {
                    text,
                    png: image,
                    dib: image,
                    files: false,
                }
            })
        }

        fn read_text(&mut self) -> Option<String> {
            autoreleasepool(|_| unsafe {
                let pb = self.pasteboard()?;
                let s: *const NSString = msg_send![pb, stringForType: NSPasteboardTypeString];
                if s.is_null() {
                    return None;
                }
                Some((&*s).to_string())
            })
        }

        fn write_text(&mut self, text: &str) -> bool {
            let normalized = normalize_crlf_to_lf(text);
            autoreleasepool(|_| unsafe {
                let Some(pb) = self.pasteboard() else {
                    return false;
                };
                let ns = NSString::from_str(&normalized);
                let _: isize = msg_send![pb, clearContents];
                let ok: Bool = msg_send![pb, setString: &*ns, forType: NSPasteboardTypeString];
                ok.as_bool()
            })
        }

        fn read_png(&mut self) -> Option<Vec<u8>> {
            autoreleasepool(|_| unsafe {
                let pb = self.pasteboard()?;
                let direct: *mut AnyObject = msg_send![pb, dataForType: NSPasteboardTypePNG];
                if let Some(png) = nsdata_to_vec(direct) {
                    return Some(png);
                }
                let tiff: *mut AnyObject = msg_send![pb, dataForType: NSPasteboardTypeTIFF];
                convert_image_bytes(tiff, NS_BITMAP_IMAGE_FILE_TYPE_PNG)
            })
        }

        fn write_png(&mut self, png: &[u8]) -> bool {
            if png.is_empty() || png.len() > MAX_IMAGE_BYTES {
                return false;
            }
            autoreleasepool(|_| unsafe {
                let Some(pb) = self.pasteboard() else {
                    return false;
                };
                let Some(data) = vec_to_nsdata(png) else {
                    return false;
                };
                let _: isize = msg_send![pb, clearContents];
                let ok: Bool = msg_send![pb, setData: data, forType: NSPasteboardTypePNG];
                ok.as_bool()
            })
        }

        fn read_dib(&mut self) -> Option<Vec<u8>> {
            autoreleasepool(|_| unsafe {
                let pb = self.pasteboard()?;
                let png: *mut AnyObject = msg_send![pb, dataForType: NSPasteboardTypePNG];
                let src = if !png.is_null() {
                    png
                } else {
                    let tiff: *mut AnyObject = msg_send![pb, dataForType: NSPasteboardTypeTIFF];
                    if tiff.is_null() {
                        return None;
                    }
                    tiff
                };
                let bmp = convert_image_bytes(src, NS_BITMAP_IMAGE_FILE_TYPE_BMP)?;
                bmp_to_dib(&bmp)
            })
        }

        fn write_dib(&mut self, dib: &[u8]) -> bool {
            let Some(bmp) = dib_to_bmp(dib) else {
                return false;
            };
            autoreleasepool(|_| unsafe {
                let Some(pb) = self.pasteboard() else {
                    return false;
                };
                let Some(bmp_data) = vec_to_nsdata(&bmp) else {
                    return false;
                };
                let Some(png) = convert_image_bytes(bmp_data, NS_BITMAP_IMAGE_FILE_TYPE_PNG) else {
                    return false;
                };
                let Some(png_data) = vec_to_nsdata(&png) else {
                    return false;
                };
                let _: isize = msg_send![pb, clearContents];
                let ok: Bool = msg_send![pb, setData: png_data, forType: NSPasteboardTypePNG];
                ok.as_bool()
            })
        }
    }

    #[cfg(test)]
    mod native_tests {
        use super::*;

        /// Minimal valid 1x1 red RGB PNG (67 bytes).
        const ONE_BY_ONE_PNG: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];

        #[test]
        fn unique_pasteboard_round_trips_text_png_and_dib() {
            let mut pb = MacosClipboard::unique();
            let seq0 = pb.sequence();

            // Text write normalizes CRLF -> LF and bumps changeCount.
            assert!(pb.write_text("hello\r\nmacOS"));
            let seq1 = pb.sequence();
            assert_ne!(seq1, seq0);
            let avail = pb.available();
            assert!(avail.text);
            assert!(!avail.png);
            assert_eq!(pb.read_text().as_deref(), Some("hello\nmacOS"));

            // PNG write -> available reports png & dib; read_png and read_dib both succeed.
            assert!(pb.write_png(ONE_BY_ONE_PNG));
            let seq2 = pb.sequence();
            assert_ne!(seq2, seq1);
            let avail = pb.available();
            assert!(!avail.text);
            assert!(avail.png);
            assert!(avail.dib);
            assert_eq!(pb.read_png().as_deref(), Some(ONE_BY_ONE_PNG));
            let dib = pb.read_dib().expect("PNG converts to CF_DIB");
            assert!(dib.len() >= 40);

            // DIB write -> converted to PNG on pasteboard and readable back as PNG.
            assert!(pb.write_dib(&dib));
            assert_ne!(pb.sequence(), seq2);
            let roundtripped = pb.read_png().expect("DIB stored as PNG");
            assert_eq!(&roundtripped[..8], &ONE_BY_ONE_PNG[..8]);
        }
    }
}

#[cfg(target_os = "macos")]
pub use native::MacosClipboard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_crlf_to_lf() {
        assert_eq!(normalize_crlf_to_lf("hello"), "hello");
        assert_eq!(normalize_crlf_to_lf("a\r\nb\r\nc"), "a\nb\nc");
        assert_eq!(normalize_crlf_to_lf("a\nb"), "a\nb");
    }

    #[test]
    fn dib_and_bmp_round_trip_and_reject_malformed() {
        assert!(dib_to_bmp(&[0; 20]).is_none());
        let mut dib = vec![0u8; 44];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1u32.to_le_bytes());
        dib[8..12].copy_from_slice(&1u32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        let bmp = dib_to_bmp(&dib).unwrap();
        assert_eq!(&bmp[..2], b"BM");
        assert_eq!(bmp_to_dib(&bmp).unwrap(), dib);

        // Overflowing color table count is rejected.
        dib[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(dib_to_bmp(&dib).is_none());

        // Non-BM header or truncated BMP is rejected.
        assert!(bmp_to_dib(&[0u8; 60]).is_none());
        assert!(bmp_to_dib(b"BMshort").is_none());
    }
}
