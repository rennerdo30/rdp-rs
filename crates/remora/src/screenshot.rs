//! Session screenshot encoding (PNG) and clipboard DIB formatting (RDP-106).

use std::path::Path;

fn validate_fb(fb: &rdp::Framebuffer) -> Result<usize, String> {
    if fb.width == 0 || fb.height == 0 {
        return Err("cannot capture an empty framebuffer".into());
    }
    let expected = fb
        .width
        .checked_mul(fb.height)
        .ok_or_else(|| "framebuffer dimensions overflow".to_string())?;
    if fb.pixels.len() < expected {
        return Err(format!(
            "framebuffer pixel buffer truncated: expected {expected} pixels, got {}",
            fb.pixels.len()
        ));
    }
    Ok(expected)
}

/// Encodes `fb` (`0x00RRGGBB`, top-down) as an 8-bit RGB PNG byte vector.
pub fn encode_png(fb: &rdp::Framebuffer) -> Result<Vec<u8>, String> {
    let expected = validate_fb(fb)?;
    let width =
        u32::try_from(fb.width).map_err(|_| "framebuffer width exceeds PNG limit".to_string())?;
    let height =
        u32::try_from(fb.height).map_err(|_| "framebuffer height exceeds PNG limit".to_string())?;

    let mut rgb = Vec::with_capacity(expected * 3);
    for &p in &fb.pixels[..expected] {
        rgb.push((p >> 16) as u8);
        rgb.push((p >> 8) as u8);
        rgb.push(p as u8);
    }

    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc
            .write_header()
            .map_err(|e| format!("cannot write PNG header: {e}"))?;
        writer
            .write_image_data(&rgb)
            .map_err(|e| format!("cannot encode PNG image data: {e}"))?;
    }
    Ok(out)
}

/// Encodes `fb` as PNG and writes it to `path`, creating parent directories if needed.
pub fn save_png(fb: &rdp::Framebuffer, path: &Path) -> Result<(), String> {
    let bytes = encode_png(fb)?;
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create directory {}: {e}", dir.display()))?;
    }
    std::fs::write(path, &bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Builds a `CF_DIB` payload: a 40-byte `BITMAPINFOHEADER` followed by bottom-up
/// 32-bpp BGRA (`BI_RGB`) pixel rows from `fb` (`0x00RRGGBB`, top-down).
#[allow(
    dead_code,
    reason = "used by copy_to_clipboard and Wave 2.6 toolbar Screenshot UI (RDP-106)"
)]
pub fn build_cf_dib(fb: &rdp::Framebuffer) -> Result<Vec<u8>, String> {
    let expected = validate_fb(fb)?;
    let width =
        i32::try_from(fb.width).map_err(|_| "framebuffer width exceeds DIB limit".to_string())?;
    let height =
        i32::try_from(fb.height).map_err(|_| "framebuffer height exceeds DIB limit".to_string())?;
    let image_bytes = expected
        .checked_mul(4)
        .ok_or_else(|| "framebuffer byte size overflows".to_string())?;
    let image_bytes_u32 = u32::try_from(image_bytes)
        .map_err(|_| "framebuffer byte size exceeds DIB limit".to_string())?;
    let total = 40usize
        .checked_add(image_bytes)
        .ok_or_else(|| "DIB size overflows".to_string())?;

    let mut dib = Vec::with_capacity(total);
    // BITMAPINFOHEADER (40 bytes, little-endian; positive biHeight = bottom-up).
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&width.to_le_bytes()); // biWidth
    dib.extend_from_slice(&height.to_le_bytes()); // biHeight
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    dib.extend_from_slice(&image_bytes_u32.to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    for y in (0..fb.height).rev() {
        let row = &fb.pixels[y * fb.width..(y + 1) * fb.width];
        for &p in row {
            dib.push(p as u8);
            dib.push((p >> 8) as u8);
            dib.push((p >> 16) as u8);
            dib.push(0xFF);
        }
    }
    Ok(dib)
}

/// Copies `fb` onto the Windows clipboard as `CF_DIB`.
#[cfg(windows)]
#[allow(dead_code, reason = "used by Wave 2.6 toolbar Screenshot UI (RDP-106)")]
pub fn copy_to_clipboard(fb: &rdp::Framebuffer) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };

    const CF_DIB: u32 = 8;
    const OPEN_ATTEMPTS: u32 = 3;

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: only constructed after OpenClipboard succeeded on this thread.
            unsafe {
                CloseClipboard();
            }
        }
    }

    let dib = build_cf_dib(fb)?;
    let mut opened = false;
    for attempt in 0..OPEN_ATTEMPTS {
        // SAFETY: passing null opens the clipboard without associating a window handle;
        // we immediately call EmptyClipboard + SetClipboardData + CloseClipboard.
        if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
            opened = true;
            break;
        }
        if attempt + 1 < OPEN_ATTEMPTS {
            std::thread::yield_now();
        }
    }
    if !opened {
        return Err("could not open the Windows clipboard (it may be busy)".into());
    }
    let _guard = ClipboardGuard;

    // SAFETY: the clipboard is open on this thread.
    unsafe {
        if EmptyClipboard() == 0 {
            return Err("could not clear the Windows clipboard".into());
        }
        let mem = GlobalAlloc(GMEM_MOVEABLE, dib.len());
        if mem.is_null() {
            return Err("could not allocate clipboard memory".into());
        }
        let ptr = GlobalLock(mem) as *mut u8;
        if ptr.is_null() {
            GlobalFree(mem);
            return Err("could not lock clipboard memory".into());
        }
        std::ptr::copy_nonoverlapping(dib.as_ptr(), ptr, dib.len());
        GlobalUnlock(mem);
        // On success the system owns `mem`; on failure we free it.
        if SetClipboardData(CF_DIB, mem).is_null() {
            GlobalFree(mem);
            return Err("could not place screenshot on the Windows clipboard".into());
        }
    }
    Ok(())
}

/// Copies `fb` onto the system clipboard (`CF_DIB`, Windows only).
#[cfg(not(any(windows, target_os = "macos")))]
#[allow(dead_code, reason = "used by Wave 2.6 toolbar Screenshot UI (RDP-106)")]
pub fn copy_to_clipboard(fb: &rdp::Framebuffer) -> Result<(), String> {
    let _ = build_cf_dib(fb)?;
    Err("copying screenshots to the clipboard is only supported on Windows".into())
}

#[cfg(target_os = "macos")]
pub fn copy_to_clipboard(fb: &rdp::Framebuffer) -> Result<(), String> {
    crate::macos::clipboard_write_png(&encode_png(fb)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_fb() -> rdp::Framebuffer {
        // 3x2 non-square framebuffer: top row (y=0) then bottom row (y=1).
        rdp::Framebuffer {
            width: 3,
            height: 2,
            pixels: vec![
                0x00_FF_00_00, // (0, 0) red
                0x00_00_FF_00, // (1, 0) green
                0x00_00_00_FF, // (2, 0) blue
                0x00_11_22_33, // (0, 1) custom
                0x00_AA_BB_CC, // (1, 1) custom
                0x00_FF_FF_FF, // (2, 1) white
            ],
        }
    }

    #[test]
    fn encode_png_round_trips_magic_dimensions_and_pixels() {
        let fb = sample_fb();
        let bytes = encode_png(&fb).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");

        let decoder = png::Decoder::new(std::io::Cursor::new(&bytes));
        let mut reader = decoder.read_info().unwrap();
        let size = reader.output_buffer_size().unwrap();
        let mut decoded = vec![0u8; size];
        let info = reader.next_frame(&mut decoded).unwrap();
        assert_eq!((info.width, info.height), (3, 2));
        assert_eq!(info.color_type, png::ColorType::Rgb);
        assert_eq!(info.bit_depth, png::BitDepth::Eight);
        assert_eq!(
            &decoded[..info.buffer_size()],
            &[
                0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, // row 0
                0x11, 0x22, 0x33, 0xAA, 0xBB, 0xCC, 0xFF, 0xFF, 0xFF, // row 1
            ]
        );
    }

    #[test]
    fn save_png_writes_valid_png_file() {
        let fb = sample_fb();
        let dir = std::env::temp_dir().join(format!("remora-screenshot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("shot.png");
        save_png(&fb, &path).unwrap();
        let disk = std::fs::read(&path).unwrap();
        assert_eq!(disk, encode_png(&fb).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_cf_dib_header_and_bottom_up_bgra_ordering() {
        let fb = rdp::Framebuffer {
            width: 2,
            height: 2,
            pixels: vec![
                0x00_12_34_56, // (0, 0) top-left
                0x00_78_9A_BC, // (1, 0) top-right
                0x00_DE_F0_01, // (0, 1) bottom-left
                0x00_02_03_04, // (1, 1) bottom-right
            ],
        };
        let dib = build_cf_dib(&fb).unwrap();
        assert_eq!(dib.len(), 40 + 16);

        let u32_at = |o: usize| u32::from_le_bytes(dib[o..o + 4].try_into().unwrap());
        let i32_at = |o: usize| i32::from_le_bytes(dib[o..o + 4].try_into().unwrap());
        let u16_at = |o: usize| u16::from_le_bytes(dib[o..o + 2].try_into().unwrap());

        assert_eq!(u32_at(0), 40); // biSize
        assert_eq!(i32_at(4), 2); // biWidth
        assert_eq!(i32_at(8), 2); // biHeight (positive = bottom-up)
        assert_eq!(u16_at(12), 1); // biPlanes
        assert_eq!(u16_at(14), 32); // biBitCount
        assert_eq!(u32_at(16), 0); // biCompression = BI_RGB
        assert_eq!(u32_at(20), 16); // biSizeImage

        // Bottom row (y=1) appears first in BGRA byte order, then top row (y=0).
        assert_eq!(
            &dib[40..],
            &[
                0x01, 0xF0, 0xDE, 0xFF, 0x04, 0x03, 0x02, 0xFF, // y=1
                0x56, 0x34, 0x12, 0xFF, 0xBC, 0x9A, 0x78, 0xFF, // y=0
            ]
        );
    }

    #[test]
    fn rejects_empty_and_truncated_framebuffers() {
        for bad in [
            rdp::Framebuffer::new(0, 0),
            rdp::Framebuffer::new(0, 2),
            rdp::Framebuffer::new(2, 0),
            rdp::Framebuffer {
                width: 2,
                height: 2,
                pixels: vec![0; 3],
            },
        ] {
            assert!(encode_png(&bad).is_err());
            assert!(build_cf_dib(&bad).is_err());
        }
    }
}
