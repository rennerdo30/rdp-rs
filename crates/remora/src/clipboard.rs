//! The system clipboard: reading text (paste into fields) and the
//! [`WindowsClipboard`] backend for clipboard sharing in sessions.
//!
//! The server's copies reach this PC's clipboard through [`remote`] (an OLE
//! data object, fetched on paste); this PC's text, images and files are
//! read here when the server asks for them.

use std::path::PathBuf;

#[cfg(windows)]
mod remote;

#[cfg(windows)]
pub fn read_text() -> Option<String> {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, OpenClipboard};
    // SAFETY: the clipboard is opened by this thread and closed right after.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let text = win::unicode_text();
        CloseClipboard();
        text
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn read_text() -> Option<String> {
    None
}

/// Read the native pasteboard for pasting into connection fields.
#[cfg(target_os = "macos")]
pub fn read_text() -> Option<String> {
    crate::macos::clipboard_text()
}

/// Clipboard backend for the `cliprdr` channel on Windows. Runs on the
/// session worker thread: a busy clipboard is retried at most 3 times
/// without sleeping, then the call gives up for this tick.
///
/// `owner` is the app's main window (HWND as an integer). Windows needs an
/// owner window to *set* clipboard data: after OpenClipboard(NULL),
/// EmptyClipboard leaves the clipboard without owner and SetClipboardData
/// fails. The owner must be a window whose thread pumps messages (the UI
/// thread does), because other programs send it WM_DESTROYCLIPBOARD.
#[derive(Default)]
pub struct WindowsClipboard {
    pub owner: isize,
    /// Id of the server copy this session put on the clipboard last.
    offered: Option<u64>,
}

impl WindowsClipboard {
    pub fn new(owner: isize) -> Self {
        WindowsClipboard {
            owner,
            offered: None,
        }
    }
}

#[cfg(windows)]
impl rdp::cliprdr::ClipboardBackend for WindowsClipboard {
    fn sequence(&mut self) -> u32 {
        // SAFETY: no arguments; reads a per-window-station counter.
        unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() }
    }

    fn read_text(&mut self) -> Option<String> {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        // This session's own offer would render through this very session:
        // never read it back on the session's thread. Another session's
        // offer is fine (copy from server A, paste on server B).
        if remote::holds(self.offered) || !win::open(self.owner) {
            return None;
        }
        // SAFETY: the clipboard is open on this thread until CloseClipboard.
        unsafe {
            let text = win::unicode_text();
            CloseClipboard();
            text
        }
    }

    fn write_text(&mut self, text: &str) -> bool {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        if !win::open(self.owner) {
            return false;
        }
        // SAFETY: the clipboard is open on this thread until CloseClipboard.
        unsafe {
            let ok = win::set_unicode_text(text);
            CloseClipboard();
            ok
        }
    }

    fn supports_files(&self) -> bool {
        true
    }

    fn read_files(&mut self) -> Option<Vec<PathBuf>> {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        if remote::holds(self.offered) || !win::open(self.owner) {
            return None;
        }
        // SAFETY: the clipboard is open on this thread until CloseClipboard.
        unsafe {
            let files = win::hdrop_files();
            CloseClipboard();
            files
        }
    }

    fn write_files(&mut self, paths: &[PathBuf]) -> bool {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        if !win::open(self.owner) {
            return false;
        }
        // SAFETY: the clipboard is open on this thread until CloseClipboard.
        unsafe {
            let ok = win::set_hdrop_files(paths);
            CloseClipboard();
            ok
        }
    }

    fn read_virtual_list(&mut self) -> Option<Vec<rdp::cliprdr::FileDescriptor>> {
        if remote::holds(self.offered) {
            return None;
        }
        let bytes = remote::read_local(remote::LocalRead::List)?;
        rdp::cliprdr::files::parse_file_list(&bytes).ok()
    }

    fn read_virtual(&mut self, lindex: u32, position: u64, size: u32) -> Option<Vec<u8>> {
        if remote::holds(self.offered) {
            return None;
        }
        remote::read_local(remote::LocalRead::Range {
            lindex,
            position,
            size,
        })
    }

    fn available(&mut self) -> rdp::cliprdr::LocalFormats {
        if remote::holds(self.offered) {
            return rdp::cliprdr::LocalFormats::default();
        }
        win::available()
    }

    fn read_dib(&mut self) -> Option<Vec<u8>> {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        if remote::holds(self.offered) || !win::open(self.owner) {
            return None;
        }
        // SAFETY: the clipboard is open on this thread until CloseClipboard.
        unsafe {
            let d = win::bytes(win::CF_DIB);
            CloseClipboard();
            d
        }
    }

    fn read_png(&mut self) -> Option<Vec<u8>> {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        if remote::holds(self.offered) || !win::open(self.owner) {
            return None;
        }
        // SAFETY: the clipboard is open on this thread until CloseClipboard.
        unsafe {
            let d = win::bytes(win::png_format());
            CloseClipboard();
            d
        }
    }

    fn lazy_remote(&self) -> bool {
        true
    }

    fn remote_offer(&mut self, offer: Option<rdp::cliprdr::RemoteOffer>) {
        match offer {
            Some(o) => {
                self.offered = Some(o.id);
                remote::offer(o);
            }
            None => {
                if let Some(id) = self.offered.take() {
                    remote::withdraw(id);
                }
            }
        }
    }

    fn owns_clipboard(&mut self) -> bool {
        remote::holds(self.offered)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
impl rdp::cliprdr::ClipboardBackend for WindowsClipboard {
    fn sequence(&mut self) -> u32 {
        0
    }
    fn read_text(&mut self) -> Option<String> {
        None
    }
    fn write_text(&mut self, _text: &str) -> bool {
        false
    }
    fn read_files(&mut self) -> Option<Vec<PathBuf>> {
        None
    }
}

// Text-only pasteboard sharing. File and image sharing remain Windows-only.
#[cfg(target_os = "macos")]
impl rdp::cliprdr::ClipboardBackend for WindowsClipboard {
    fn sequence(&mut self) -> u32 {
        crate::macos::clipboard_sequence()
    }
    fn read_text(&mut self) -> Option<String> {
        if self.owns_clipboard() {
            None
        } else {
            read_text()
        }
    }
    fn write_text(&mut self, text: &str) -> bool {
        crate::macos::clipboard_write(text)
    }
    fn read_files(&mut self) -> Option<Vec<PathBuf>> {
        if self.owns_clipboard() {
            return None;
        }
        let files = crate::macos::clipboard_files();
        (!files.is_empty()).then_some(files)
    }
    fn supports_files(&self) -> bool {
        true
    }
    fn write_files(&mut self, paths: &[PathBuf]) -> bool {
        crate::macos::clipboard_write_files(paths)
    }
    fn read_png(&mut self) -> Option<Vec<u8>> {
        if self.owns_clipboard() {
            None
        } else {
            crate::macos::clipboard_png()
        }
    }
    fn available(&mut self) -> rdp::cliprdr::LocalFormats {
        if self.owns_clipboard() {
            return Default::default();
        }
        rdp::cliprdr::LocalFormats {
            text: read_text().is_some(),
            files: !crate::macos::clipboard_files().is_empty(),
            png: crate::macos::clipboard_png().is_some(),
            ..Default::default()
        }
    }

    fn lazy_remote(&self) -> bool {
        true
    }
    fn remote_offer(&mut self, offer: Option<rdp::cliprdr::RemoteOffer>) {
        if let Some(offer) = offer {
            self.offered = Some(offer.id);
            crate::macos::clipboard::offer(offer);
        } else if let Some(id) = self.offered.take() {
            crate::macos::clipboard::withdraw(id);
        }
    }
    fn owns_clipboard(&mut self) -> bool {
        crate::macos::clipboard::owns(self.offered)
    }
}

#[cfg(windows)]
mod win {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE};
    use windows_sys::Win32::System::DataExchange::{
        EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows_sys::Win32::UI::Shell::{DROPFILES, DragQueryFileW};

    const CF_UNICODETEXT: u32 = 13;
    /// Standard clipboard format: a DROPFILES list of paths.
    const CF_HDROP: u32 = 15;
    /// Standard clipboard format: a device-independent bitmap.
    pub const CF_DIB: u32 = 8;
    /// Largest image read from the clipboard (an 8K screen is 130 MB).
    const MAX_IMAGE: usize = 256 << 20;

    /// The registered "FileGroupDescriptorW" format.
    fn descriptor_format() -> u32 {
        static ID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        let name: Vec<u16> = "FileGroupDescriptorW"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: a NUL-terminated name.
        *ID.get_or_init(|| unsafe { RegisterClipboardFormatW(name.as_ptr()) })
    }

    /// The registered "PNG" format.
    pub fn png_format() -> u32 {
        static ID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        let name: Vec<u16> = "PNG".encode_utf16().chain(Some(0)).collect();
        // SAFETY: a NUL-terminated name.
        *ID.get_or_init(|| unsafe { RegisterClipboardFormatW(name.as_ptr()) })
    }

    /// What the clipboard holds, without opening it.
    pub fn available() -> rdp::cliprdr::LocalFormats {
        use windows_sys::Win32::System::DataExchange::IsClipboardFormatAvailable;
        let png = png_format();
        // SAFETY: plain queries.
        unsafe {
            rdp::cliprdr::LocalFormats {
                text: IsClipboardFormatAvailable(CF_UNICODETEXT) != 0,
                dib: IsClipboardFormatAvailable(CF_DIB) != 0,
                png: png != 0 && IsClipboardFormatAvailable(png) != 0,
                // Paths, or files that exist only as data (a zip folder's
                // files, an e-mail attachment).
                files: IsClipboardFormatAvailable(CF_HDROP) != 0
                    || IsClipboardFormatAvailable(descriptor_format()) != 0,
            }
        }
    }

    /// The bytes of a global-memory format of the open clipboard.
    ///
    /// # Safety
    /// The clipboard must be open on this thread.
    pub unsafe fn bytes(format: u32) -> Option<Vec<u8>> {
        unsafe {
            let handle = GetClipboardData(format);
            if handle.is_null() {
                return None;
            }
            let size = GlobalSize(handle);
            if size == 0 || size > MAX_IMAGE {
                return None;
            }
            let p = GlobalLock(handle) as *const u8;
            if p.is_null() {
                return None;
            }
            let v = std::slice::from_raw_parts(p, size).to_vec();
            GlobalUnlock(handle);
            Some(v)
        }
    }
    /// DROPEFFECT_COPY: a paste copies the files, never moves them.
    const DROPEFFECT_COPY: u32 = 1;
    /// Most paths read from one CF_HDROP.
    const MAX_DROP_FILES: u32 = 65_536;
    const OPEN_ATTEMPTS: u32 = 3;

    /// Opens the clipboard without an owner window (the worker thread has no
    /// message pump). Another process holding it open is retried with a
    /// yield, never a sleep, so the session poll stays within its budget.
    pub fn open(owner: isize) -> bool {
        for attempt in 0..OPEN_ATTEMPTS {
            // SAFETY: `owner` is the app's live main window (or 0 = none).
            if unsafe { OpenClipboard(owner as _) } != 0 {
                return true;
            }
            if attempt + 1 < OPEN_ATTEMPTS {
                std::thread::yield_now();
            }
        }
        false
    }

    /// CF_UNICODETEXT of the open clipboard, read up to its NUL or the end
    /// of the global block, whichever comes first.
    ///
    /// # Safety
    /// The clipboard must be open on this thread.
    pub unsafe fn unicode_text() -> Option<String> {
        unsafe {
            let handle = GetClipboardData(CF_UNICODETEXT);
            if handle.is_null() {
                return None;
            }
            let p = GlobalLock(handle) as *const u16;
            if p.is_null() {
                return None;
            }
            let max = GlobalSize(handle) / 2;
            let units = std::slice::from_raw_parts(p, max);
            let n = units.iter().position(|&u| u == 0).unwrap_or(max);
            let text = String::from_utf16_lossy(&units[..n]);
            GlobalUnlock(handle);
            Some(text)
        }
    }

    /// Replaces the open clipboard's contents with `text` as CF_UNICODETEXT.
    ///
    /// # Safety
    /// The clipboard must be open on this thread.
    pub unsafe fn set_unicode_text(text: &str) -> bool {
        let units: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        unsafe {
            if EmptyClipboard() == 0 {
                return false;
            }
            let mem = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2);
            if mem.is_null() {
                return false;
            }
            let p = GlobalLock(mem) as *mut u16;
            if p.is_null() {
                GlobalFree(mem);
                return false;
            }
            std::ptr::copy_nonoverlapping(units.as_ptr(), p, units.len());
            GlobalUnlock(mem);
            // On success the system owns the block; on failure we free it.
            if SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                GlobalFree(mem);
                return false;
            }
            true
        }
    }

    /// Paths of the open clipboard's CF_HDROP, if it has one.
    ///
    /// # Safety
    /// The clipboard must be open on this thread.
    pub unsafe fn hdrop_files() -> Option<Vec<PathBuf>> {
        unsafe {
            let hdrop = GetClipboardData(CF_HDROP);
            if hdrop.is_null() {
                return None;
            }
            let count = DragQueryFileW(hdrop, u32::MAX, std::ptr::null_mut(), 0);
            let mut paths = Vec::new();
            for i in 0..count.min(MAX_DROP_FILES) {
                let len = DragQueryFileW(hdrop, i, std::ptr::null_mut(), 0);
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u16; len as usize + 1];
                let got = DragQueryFileW(hdrop, i, buf.as_mut_ptr(), len + 1) as usize;
                buf.truncate(got.min(len as usize));
                paths.push(PathBuf::from(std::ffi::OsString::from_wide(&buf)));
            }
            (!paths.is_empty()).then_some(paths)
        }
    }

    /// Copies `bytes` into a new movable global block (null on failure).
    unsafe fn global(bytes: &[u8]) -> HANDLE {
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len());
            if mem.is_null() {
                return mem;
            }
            let p = GlobalLock(mem) as *mut u8;
            if p.is_null() {
                GlobalFree(mem);
                return std::ptr::null_mut();
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            GlobalUnlock(mem);
            mem
        }
    }

    /// DROPFILES header plus the wide, NUL-separated, double-NUL-terminated
    /// path list of a CF_HDROP block.
    fn hdrop_block(paths: &[PathBuf]) -> Vec<u8> {
        let header = DROPFILES {
            pFiles: size_of::<DROPFILES>() as u32,
            fWide: 1,
            ..Default::default()
        };
        // SAFETY: DROPFILES is plain packed data of exactly this size.
        let mut block = unsafe {
            std::slice::from_raw_parts((&raw const header).cast::<u8>(), size_of::<DROPFILES>())
        }
        .to_vec();
        for p in paths {
            for u in p.as_os_str().encode_wide().chain(Some(0)) {
                block.extend_from_slice(&u.to_le_bytes());
            }
        }
        block.extend_from_slice(&[0, 0]);
        block
    }

    /// Replaces the open clipboard's contents with `paths` as CF_HDROP and
    /// "Preferred DropEffect" = DROPEFFECT_COPY.
    ///
    /// # Safety
    /// The clipboard must be open on this thread.
    pub unsafe fn set_hdrop_files(paths: &[PathBuf]) -> bool {
        let block = hdrop_block(paths);
        let effect_name: Vec<u16> = "Preferred DropEffect"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        unsafe {
            if EmptyClipboard() == 0 {
                return false;
            }
            let mem = global(&block);
            if mem.is_null() {
                return false;
            }
            // On success the system owns the block; on failure we free it.
            if SetClipboardData(CF_HDROP, mem).is_null() {
                GlobalFree(mem);
                return false;
            }
            let effect_format = RegisterClipboardFormatW(effect_name.as_ptr());
            if effect_format != 0 {
                let mem = global(&DROPEFFECT_COPY.to_le_bytes());
                if !mem.is_null() && SetClipboardData(effect_format, mem).is_null() {
                    GlobalFree(mem);
                }
            }
            true
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn hdrop_block_layout() {
            let b = hdrop_block(&[PathBuf::from("C:\\a"), PathBuf::from("D:\\b")]);
            // pFiles = 20, pt = (0, 0), fNC = 0, fWide = 1.
            assert_eq!(
                &b[..20],
                &[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
            );
            let units: Vec<u16> = b[20..]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let want: Vec<u16> = "C:\\a\0D:\\b\0\0".encode_utf16().collect();
            assert_eq!(units, want);
        }
    }
}
