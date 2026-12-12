//! On-demand macOS clipboard downloads. Requests run from AppKit's provider,
//! never on the owning RDP worker. File paths use the protocol's strict validator.
use super::{Bytes, c_void};
use rdp::cliprdr::{RemoteFormat, RemoteOffer, remote::wait};
use std::path::PathBuf;
use std::time::Duration;
const WAIT: Duration = Duration::from_secs(30);
unsafe extern "C" {
    fn rm_clip_offer(
        context: *mut c_void,
        fetch: extern "C" fn(*mut c_void, i32) -> Bytes,
        release: extern "C" fn(*mut c_void),
        id: u64,
        text: i32,
        png: i32,
        dib: i32,
        files: i32,
    );
    fn rm_clip_owned(id: u64) -> i32;
    fn rm_clip_withdraw(id: u64);
}
struct Offer {
    offer: RemoteOffer,
    files: std::sync::Mutex<Option<Vec<PathBuf>>>,
}
pub fn owns(id: Option<u64>) -> bool {
    id.is_some_and(|id| unsafe { rm_clip_owned(id) != 0 })
}
pub fn offer(offer: RemoteOffer) {
    let (id, text, png, dib, files) = (offer.id, offer.text, offer.png, offer.dib, offer.files);
    let data = Box::into_raw(Box::new(Offer {
        offer,
        files: std::sync::Mutex::new(None),
    }));
    unsafe {
        rm_clip_offer(
            data.cast(),
            fetch,
            release,
            id,
            text.into(),
            png.into(),
            dib.into(),
            files.into(),
        )
    }
}
pub fn withdraw(id: u64) {
    unsafe { rm_clip_withdraw(id) }
}
extern "C" fn release(p: *mut c_void) {
    unsafe { drop(Box::from_raw(p.cast::<Offer>())) }
}
extern "C" fn fetch(p: *mut c_void, kind: i32) -> Bytes {
    // Never unwind through Objective-C. The provider owns this Box until deallocation.
    let data = std::panic::catch_unwind(|| unsafe { (&*p.cast::<Offer>()).fetch(kind) })
        .ok()
        .flatten();
    let Some(data) = data else {
        return Bytes {
            data: std::ptr::null_mut(),
            len: 0,
        };
    };
    if data.is_empty() {
        return Bytes {
            data: std::ptr::null_mut(),
            len: 0,
        };
    }
    let out = unsafe { libc::malloc(data.len()) }.cast::<u8>();
    if !out.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
        Bytes {
            data: out,
            len: data.len(),
        }
    } else {
        Bytes { data: out, len: 0 }
    }
}
impl Offer {
    fn fetch(&self, kind: i32) -> Option<Vec<u8>> {
        if !self.offer.source.current() {
            return None;
        }
        match kind {
            0 => {
                let bytes = wait(&self.offer.source.data(RemoteFormat::Text), WAIT)?;
                let words = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .take_while(|&c| c != 0)
                    .collect::<Vec<_>>();
                Some(String::from_utf16_lossy(&words).into_bytes())
            }
            1 => wait(&self.offer.source.data(RemoteFormat::Png), WAIT),
            2 => dib_to_bmp(&wait(&self.offer.source.data(RemoteFormat::Dib), WAIT)?),
            3 => {
                let mut cache = self.files.lock().ok()?;
                if cache.is_none() {
                    *cache = Some(self.download()?);
                }
                serde_json::to_vec(cache.as_ref()?).ok()
            }
            _ => None,
        }
    }
    fn download(&self) -> Option<Vec<PathBuf>> {
        use rdp::cliprdr::files::safe_relative_path;
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let list = self.offer.source.file_list(WAIT)?;
        let names = list
            .iter()
            .map(|f| safe_relative_path(&f.name))
            .collect::<Option<Vec<_>>>()?;
        let mut unique = std::collections::HashSet::new();
        if names
            .iter()
            .any(|p| !unique.insert(p.to_string_lossy().to_lowercase()))
        {
            return None;
        }
        let mut nonce = [0u8; 16];
        use ring::rand::SecureRandom;
        ring::rand::SystemRandom::new().fill(&mut nonce).ok()?;
        let nonce = nonce.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let root = std::env::temp_dir().join(format!("remora-paste-{nonce}"));
        std::fs::DirBuilder::new().mode(0o700).create(&root).ok()?;
        let result = (|| {
            for (i, (file, relative)) in list.iter().zip(&names).enumerate() {
                if !self.offer.source.current() {
                    return None;
                }
                let path = root.join(relative);
                if file.is_dir() {
                    std::fs::create_dir_all(&path).ok()?;
                    continue;
                }
                std::fs::create_dir_all(path.parent()?).ok()?;
                let size = wait(&self.offer.source.size(i as u32), WAIT)?;
                let size = u64::from_le_bytes(size.as_slice().try_into().ok()?);
                if super::free_space(&root).is_none_or(|free| size > free) {
                    return None;
                }
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .ok()?;
                let mut pos = 0;
                while pos < size {
                    if !self.offer.source.current() {
                        return None;
                    }
                    let count = (size - pos).min(64 * 1024) as u32;
                    let data = wait(&self.offer.source.range(i as u32, pos, count), WAIT)?;
                    if data.is_empty() || data.len() > count as usize {
                        return None;
                    }
                    out.write_all(&data).ok()?;
                    pos += data.len() as u64;
                }
                super::quarantine(&path).ok()?;
            }
            let mut roots = Vec::new();
            for name in names {
                let first = name.components().next()?.as_os_str();
                let p = root.join(first);
                if !roots.contains(&p) {
                    roots.push(p);
                }
            }
            Some(roots)
        })();
        if result.is_none() {
            let _ = std::fs::remove_dir_all(root);
        }
        result
    }
}
fn dib_to_bmp(dib: &[u8]) -> Option<Vec<u8>> {
    let u32_at = |at| Some(u32::from_le_bytes(dib.get(at..at + 4)?.try_into().ok()?));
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_bad_bitmap_headers() {
        assert!(dib_to_bmp(&[0; 20]).is_none());
        let mut b = vec![0; 40];
        b[..4].copy_from_slice(&40u32.to_le_bytes());
        b[14..16].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(&dib_to_bmp(&b).unwrap()[..2], b"BM");
        b[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(dib_to_bmp(&b).is_none());
    }
}
