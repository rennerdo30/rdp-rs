//! The Windows file and folder pickers (rfd: the system's own
//! IFileOpenDialog): shared folders, backups, files to send to the server
//! helper and the folder received files go to.
//!
//! The first file dialog in a process loads the shell's COM components,
//! which takes seconds. So one long-lived picker thread joins a COM
//! apartment and creates (and drops) a dialog object at start-up, off the UI
//! thread; later pickers open on that warmed thread at once. Each picker is
//! owned by the main window, which keeps painting while it is open.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc::{Sender, channel};

type Done = Box<dyn FnOnce(Vec<PathBuf>) + Send>;

/// What the dialog picks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pick {
    /// A folder to share.
    Folder,
    /// Where to write a connections backup.
    SaveBackup,
    /// Where to export a single `.rdp` file (suggested stem).
    SaveRdp(String),
    /// Where to save a session screenshot PNG (suggested stem).
    SaveScreenshot(String),
    /// A file to import: a Remora backup, mRemoteNG, RDCMan, MobaXterm or `.rdp` file.
    OpenBackup,
    /// Files to send to the server helper (several at once).
    Files,
    /// The folder received files go to.
    DownloadFolder,
    /// A Windows Desktop Sharing invitation (RDP-85).
    Invitation,
}

struct Request {
    kind: Pick,
    owner: isize,
    done: Done,
}

static PICKER: Mutex<Option<Sender<Request>>> = Mutex::new(None);

/// Starts the picker thread and warms the shell's dialog components.
pub fn prewarm() {
    let mut slot = PICKER.lock().unwrap_or_else(|p| p.into_inner());
    if slot.is_some() {
        return;
    }
    let (tx, rx) = channel::<Request>();
    let spawned = std::thread::Builder::new()
        .name("folder-picker".into())
        .spawn(move || {
            #[cfg(windows)]
            warm();
            for req in rx {
                (req.done)(pick(req.kind, req.owner));
            }
        });
    if spawned.is_ok() {
        *slot = Some(tx);
    }
}

/// Opens the file picker for several files over `owner` and calls `done`
/// with them (empty when it was cancelled).
pub fn pick_files(owner: isize, done: impl FnOnce(Vec<PathBuf>) + Send + 'static) {
    send(Pick::Files, owner, Box::new(done));
}

fn send(kind: Pick, owner: isize, done: Done) {
    prewarm();
    let slot = PICKER.lock().unwrap_or_else(|p| p.into_inner());
    let req = Request { kind, owner, done };
    match slot.as_ref() {
        Some(tx) => {
            if let Err(e) = tx.send(req) {
                (e.0.done)(Vec::new());
            }
        }
        None => (req.done)(Vec::new()),
    }
}

/// Opens the folder picker over `owner` (an HWND) and calls `done` with the
/// chosen folder, or None when it was cancelled.
pub fn pick_folder(owner: isize, done: impl FnOnce(Option<PathBuf>) + Send + 'static) {
    pick_with(Pick::Folder, owner, done);
}

/// Opens the dialog for `kind` over `owner` and calls `done` with the result.
pub fn pick_with(kind: Pick, owner: isize, done: impl FnOnce(Option<PathBuf>) + Send + 'static) {
    send(
        kind,
        owner,
        Box::new(move |v: Vec<PathBuf>| done(v.into_iter().next())),
    );
}

fn pick(kind: Pick, owner: isize) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut dialog = rfd::FileDialog::new();
        if let Some(parent) = Owner::new(owner) {
            dialog = dialog.set_parent(&parent);
        }
        let one = match kind {
            Pick::Files => {
                return dialog
                    .set_title("Send files to the server")
                    .pick_files()
                    .unwrap_or_default();
            }
            Pick::Folder => dialog.set_title("Share a folder").pick_folder(),
            Pick::DownloadFolder => dialog.set_title("Save received files in").pick_folder(),
            Pick::SaveBackup => dialog
                .set_title("Export connections")
                .set_file_name("remora-connections.rdpbackup")
                .add_filter("Remora backup", &["rdpbackup"])
                .save_file(),
            Pick::SaveRdp(stem) => dialog
                .set_title("Export .rdp connection")
                .set_file_name(format!("{}.rdp", sanitize_filename(&stem)))
                .add_filter("Remote Desktop file", &["rdp"])
                .save_file(),
            Pick::SaveScreenshot(stem) => dialog
                .set_title("Save screenshot")
                .set_file_name(format!("{}.png", sanitize_filename(&stem)))
                .add_filter("PNG image", &["png"])
                .save_file(),
            // The import tells the format from the content; the filters
            // only help find the file.
            Pick::Invitation => dialog
                .set_title("Join a shared desktop")
                .add_filter("Invitations", &["xml", "txt"])
                .add_filter("All files", &["*"])
                .pick_file(),
            Pick::OpenBackup => dialog
                .set_title("Import connections")
                .add_filter(
                    "All connection files",
                    &[
                        "rdpbackup",
                        "bin",
                        "xml",
                        "rdg",
                        "mxtsessions",
                        "mobaconf",
                        "ini",
                        "rdp",
                    ],
                )
                .add_filter("Remora backup", &["rdpbackup", "bin"])
                .add_filter("mRemoteNG connections (confCons.xml)", &["xml"])
                .add_filter("Remote Desktop Connection Manager", &["rdg"])
                .add_filter(
                    "MobaXterm (MobaXterm.ini, .mobaconf, .mxtsessions)",
                    &["mxtsessions", "mobaconf", "ini"],
                )
                .add_filter("Remote Desktop file (.rdp)", &["rdp"])
                .pick_file(),
        };
        one.into_iter().collect()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = owner;
        let (kind, name) = match kind {
            Pick::Folder | Pick::DownloadFolder => (0, String::new()),
            Pick::SaveBackup => (1, "remora-connections.rdpbackup".into()),
            Pick::SaveRdp(stem) => (2, format!("{}.rdp", sanitize_filename(&stem))),
            Pick::SaveScreenshot(stem) => (3, format!("{}.png", sanitize_filename(&stem))),
            Pick::Files => (5, String::new()),
            Pick::OpenBackup | Pick::Invitation => (4, String::new()),
        };
        crate::macos::pick(kind, &name)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (kind, owner);
        Vec::new()
    }
}

/// Joins a single-threaded COM apartment for this thread's lifetime and
/// creates one file dialog object, which loads the shell components.
#[cfg(windows)]
fn warm() {
    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    };
    use windows_sys::Win32::UI::Shell::FileOpenDialog;
    use windows_sys::core::GUID;
    const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
    // SAFETY: COM initialisation for this thread (kept: the thread lives as
    // long as the process). CoCreateInstance writes an IUnknown pointer,
    // released through its vtable (slot 2, Release).
    unsafe {
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let mut obj: *mut core::ffi::c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &FileOpenDialog,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IUNKNOWN,
            &mut obj,
        );
        if hr >= 0 && !obj.is_null() {
            type Release = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
            let vtable = *(obj as *const *const Release);
            (*vtable.add(2))(obj);
        }
    }
}

/// The main window as the dialog's owner.
#[cfg(windows)]
struct Owner(std::num::NonZeroIsize);

#[cfg(windows)]
impl Owner {
    fn new(hwnd: isize) -> Option<Owner> {
        std::num::NonZeroIsize::new(hwnd).map(Owner)
    }
}

#[cfg(windows)]
impl winit::raw_window_handle::HasWindowHandle for Owner {
    fn window_handle(
        &self,
    ) -> Result<winit::raw_window_handle::WindowHandle<'_>, winit::raw_window_handle::HandleError>
    {
        let raw = winit::raw_window_handle::Win32WindowHandle::new(self.0);
        // SAFETY: the main window outlives the dialog (the dialog is modal to it).
        Ok(unsafe { winit::raw_window_handle::WindowHandle::borrow_raw(raw.into()) })
    }
}

#[cfg(windows)]
impl winit::raw_window_handle::HasDisplayHandle for Owner {
    fn display_handle(
        &self,
    ) -> Result<winit::raw_window_handle::DisplayHandle<'_>, winit::raw_window_handle::HandleError>
    {
        Ok(winit::raw_window_handle::DisplayHandle::windows())
    }
}

/// Replaces filesystem-unsafe characters and Windows reserved device names with safe file stems.
fn sanitize_filename(stem: &str) -> String {
    let mut out = String::with_capacity(stem.len());
    for ch in stem.trim().chars() {
        let mapped = match ch {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        };
        out.push(mapped);
    }
    let trimmed = out.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() {
        return "remora".to_string();
    }
    let first_segment = trimmed.split('.').next().unwrap_or("");
    let upper = first_segment.to_ascii_uppercase();
    let is_reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        format!("{trimmed}_")
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_filename;

    #[test]
    fn sanitize_filename_strips_illegal_chars_and_reserved_names() {
        assert_eq!(sanitize_filename("prod/web:01*?"), "prod_web_01__");
        assert_eq!(sanitize_filename("  ...  "), "remora");
        assert_eq!(sanitize_filename("con"), "con_");
        assert_eq!(sanitize_filename("NUL.extra"), "NUL.extra_");
        assert_eq!(sanitize_filename("DC01 (Prod)"), "DC01 (Prod)");
    }
}
