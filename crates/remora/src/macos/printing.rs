//! MS-RDPEPC jobs -> CUPS. Easy Print XPS is converted to PDF by the bundled
//! MuPDF tool in a private job directory; driver-native jobs pass through.
use rdp::rdpdr::printer::*;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
#[repr(C)]
struct Dest {
    name: *mut c_char,
    instance: *mut c_char,
    is_default: c_int,
    count: c_int,
    options: *mut c_void,
}
#[link(name = "cups")]
unsafe extern "C" {
    fn cupsGetDests(dests: *mut *mut Dest) -> c_int;
    fn cupsFreeDests(count: c_int, dests: *mut Dest);
    fn cupsPrintFile2(
        http: *mut c_void,
        name: *const c_char,
        file: *const c_char,
        title: *const c_char,
        count: c_int,
        options: *mut c_void,
    ) -> c_int;
}
pub struct Job {
    dir: PathBuf,
    file: File,
    printer: String,
    title: String,
    format: PrintFormat,
    bytes: u64,
}
impl Drop for Job {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
pub fn printers() -> Vec<PrinterInfo> {
    let mut dests = std::ptr::null_mut();
    let n = unsafe { cupsGetDests(&mut dests) };
    if n <= 0 || dests.is_null() {
        return Vec::new();
    }
    let out = unsafe { std::slice::from_raw_parts(dests, n as usize) }
        .iter()
        .filter_map(|d| {
            if d.name.is_null() {
                return None;
            }
            Some(PrinterInfo {
                name: unsafe { CStr::from_ptr(d.name) }
                    .to_string_lossy()
                    .into_owned(),
                driver: "Remote Desktop Easy Print".into(),
                is_default: d.is_default != 0,
            })
        })
        .collect();
    unsafe { cupsFreeDests(n, dests) };
    out
}
pub fn converter() -> Option<PathBuf> {
    let bundled = std::env::current_exe()
        .ok()?
        .parent()?
        .parent()?
        .join("Resources/mutool");
    [
        bundled,
        PathBuf::from("/opt/homebrew/bin/mutool"),
        PathBuf::from("/usr/local/bin/mutool"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}
pub fn convert_xps(tool: &Path, input: &Path, out: &Path) -> Result<(), String> {
    let result = std::process::Command::new(tool)
        .arg("convert")
        .arg("-F")
        .arg("pdf")
        .arg("-o")
        .arg(out)
        .arg(input)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("Cannot run XPS converter: {e}"))?;
    if !result.status.success() {
        return Err("The XPS print document could not be converted to PDF".into());
    }
    Ok(())
}
pub fn start(printer: &str, title: &str, format: PrintFormat) -> Result<Job, String> {
    if !printers().iter().any(|p| p.name == printer) {
        return Err("Printer is no longer available".into());
    }
    if matches!(format, PrintFormat::Xps) && converter().is_none() {
        return Err("XPS converter is missing from Remora.app".into());
    }
    use ring::rand::SecureRandom;
    let mut nonce = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "Cannot create print job")?;
    let name = nonce.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let dir = std::env::temp_dir().join(format!("remora-print-{name}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("input"));
    match file {
        Ok(file) => Ok(Job {
            dir,
            file,
            printer: printer.into(),
            title: title.into(),
            format,
            bytes: 0,
        }),
        Err(e) => {
            let _ = std::fs::remove_dir_all(dir);
            Err(e.to_string())
        }
    }
}
pub fn write(job: &mut Job, data: &[u8]) -> Result<(), String> {
    job.file
        .write_all(data)
        .map_err(|e| format!("Cannot spool print job: {e}"))?;
    job.bytes += data.len() as u64;
    Ok(())
}
pub fn finish(job: Job) -> Result<(), String> {
    job.file.sync_all().map_err(|e| e.to_string())?;
    let input = job.dir.join("input");
    let path = if matches!(job.format, PrintFormat::Xps) {
        let pdf = job.dir.join("job.pdf");
        convert_xps(
            &converter().ok_or("XPS converter is missing")?,
            &input,
            &pdf,
        )?;
        pdf
    } else {
        input
    };
    let string = |s: &str| CString::new(s).map_err(|_| "Invalid print job metadata".to_string());
    let (printer, file, title) = (
        string(&job.printer)?,
        string(&path.to_string_lossy())?,
        string(&job.title)?,
    );
    if unsafe {
        cupsPrintFile2(
            std::ptr::null_mut(),
            printer.as_ptr(),
            file.as_ptr(),
            title.as_ptr(),
            0,
            std::ptr::null_mut(),
        )
    } <= 0
    {
        return Err("CUPS rejected the print job".into());
    }
    Ok(())
}
impl PrintBackend for crate::printing::WindowsSpooler {
    fn printers(&mut self) -> Vec<PrinterInfo> {
        printers()
    }
    fn start(&mut self, p: &str, n: &str, f: PrintFormat) -> Result<u64, String> {
        let job = start(p, n, f)?;
        self.next += 1;
        self.mac_jobs.insert(self.next, job);
        Ok(self.next)
    }
    fn write(&mut self, id: u64, data: &[u8]) -> Result<(), String> {
        write(self.mac_jobs.get_mut(&id).ok_or("Unknown print job")?, data)
    }
    fn finish(&mut self, id: u64) -> Result<(), String> {
        finish(self.mac_jobs.remove(&id).ok_or("Unknown print job")?)
    }
    fn cancel(&mut self, id: u64) {
        self.mac_jobs.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires the MuPDF packaging dependency"]
    fn converts_xps_without_submitting_a_print_job() {
        let tool = converter().expect("Install mupdf-tools for this integration test");
        let dir = std::env::temp_dir().join(format!("remora-xps-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("input.xps");
        let output = dir.join("output.pdf");
        std::fs::write(&input, include_bytes!("fixtures/print.xps")).unwrap();
        convert_xps(&tool, &input, &output).unwrap();
        let pdf = std::fs::read(&output).unwrap();
        assert!(pdf.starts_with(b"%PDF"));
        assert!(pdf.len() > 100);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
