//! MS-RDPESC backend using macOS PC/SC. Handles remain local; wire IDs are
//! allocated by the protocol device. Card bytes and PINs are never logged.
use crate::smartcard::WinSCard;
use rdp::rdpdr::smartcard::*;
use std::ffi::{CString, c_char, c_void};
#[repr(C, packed)]
struct State {
    name: *const c_char,
    user: *mut c_void,
    current: u32,
    event: u32,
    len: u32,
    atr: [u8; 33],
}
#[repr(C)]
struct Pci {
    protocol: u32,
    len: u32,
}
#[link(name = "PCSC", kind = "framework")]
unsafe extern "C" {
    fn SCardEstablishContext(scope: u32, a: *const c_void, b: *const c_void, ctx: *mut i32) -> i32;
    fn SCardReleaseContext(ctx: i32) -> i32;
    fn SCardIsValidContext(ctx: i32) -> i32;
    fn SCardListReaders(ctx: i32, groups: *const c_char, out: *mut c_char, len: *mut u32) -> i32;
    fn SCardGetStatusChange(ctx: i32, timeout: u32, states: *mut State, count: u32) -> i32;
    fn SCardCancel(ctx: i32) -> i32;
    fn SCardConnect(
        ctx: i32,
        reader: *const c_char,
        share: u32,
        protocols: u32,
        card: *mut i32,
        active: *mut u32,
    ) -> i32;
    fn SCardReconnect(card: i32, share: u32, protocols: u32, init: u32, active: *mut u32) -> i32;
    fn SCardDisconnect(card: i32, disposition: u32) -> i32;
    fn SCardBeginTransaction(card: i32) -> i32;
    fn SCardEndTransaction(card: i32, disposition: u32) -> i32;
    fn SCardStatus(
        card: i32,
        names: *mut c_char,
        names_len: *mut u32,
        state: *mut u32,
        protocol: *mut u32,
        atr: *mut u8,
        atr_len: *mut u32,
    ) -> i32;
    fn SCardTransmit(
        card: i32,
        send_pci: *const Pci,
        send: *const u8,
        send_len: u32,
        recv_pci: *mut Pci,
        recv: *mut u8,
        recv_len: *mut u32,
    ) -> i32;
    fn SCardControl(
        card: i32,
        code: u32,
        input: *const u8,
        input_len: u32,
        out: *mut u8,
        out_len: u32,
        written: *mut u32,
    ) -> i32;
    fn SCardGetAttrib(card: i32, attr: u32, out: *mut u8, len: *mut u32) -> i32;
    fn SCardSetAttrib(card: i32, attr: u32, data: *const u8, len: u32) -> i32;
}
fn check(s: i32) -> ScResult<()> {
    if s == 0 { Ok(()) } else { Err(s as u32) }
}
fn cstring(s: &str) -> ScResult<CString> {
    CString::new(s).map_err(|_| SCARD_E_INVALID_PARAMETER)
}
fn multi(b: &[u8]) -> Vec<String> {
    b.split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}
fn buffer(n: usize) -> ScResult<Vec<u8>> {
    if n > 1024 * 1024 {
        Err(SCARD_E_INSUFFICIENT_BUFFER)
    } else {
        Ok(vec![0; n])
    }
}
// SAFETY: PC/SC is thread-safe; inputs and outputs point at bounded, live buffers.
impl rdp::SmartCardBackend for WinSCard {
    fn establish_context(&self, scope: u32) -> ScResult<u64> {
        let mut h = 0;
        check(unsafe { SCardEstablishContext(scope, std::ptr::null(), std::ptr::null(), &mut h) })?;
        Ok(h as u32 as u64)
    }
    fn release_context(&self, h: u64) -> ScResult<()> {
        check(unsafe { SCardReleaseContext(h as i32) })
    }
    fn is_valid_context(&self, h: u64) -> ScResult<()> {
        check(unsafe { SCardIsValidContext(h as i32) })
    }
    fn list_readers(&self, h: u64, groups: &[String]) -> ScResult<Vec<String>> {
        let mut group = Vec::new();
        for g in groups {
            group.extend_from_slice(cstring(g)?.as_bytes_with_nul());
        }
        group.push(0);
        let gp = if groups.is_empty() {
            std::ptr::null()
        } else {
            group.as_ptr().cast()
        };
        let mut len = 0;
        check(unsafe { SCardListReaders(h as i32, gp, std::ptr::null_mut(), &mut len) })?;
        let mut out = buffer(len as usize)?;
        check(unsafe { SCardListReaders(h as i32, gp, out.as_mut_ptr().cast(), &mut len) })?;
        Ok(multi(&out[..(len as usize).min(out.len())]))
    }
    fn get_status_change(&self, h: u64, timeout: u32, states: &mut [ReaderState]) -> ScResult<()> {
        let names = states
            .iter()
            .map(|s| cstring(&s.reader))
            .collect::<ScResult<Vec<_>>>()?;
        let mut native = states
            .iter()
            .zip(&names)
            .map(|(s, n)| State {
                name: n.as_ptr(),
                user: std::ptr::null_mut(),
                current: s.current_state,
                event: 0,
                len: 0,
                atr: [0; 33],
            })
            .collect::<Vec<_>>();
        check(unsafe {
            SCardGetStatusChange(h as i32, timeout, native.as_mut_ptr(), native.len() as u32)
        })?;
        for (s, n) in states.iter_mut().zip(native) {
            s.event_state = n.event;
            s.atr = n.atr[..(n.len as usize).min(33)].to_vec();
        }
        Ok(())
    }
    fn cancel(&self, h: u64) -> ScResult<()> {
        check(unsafe { SCardCancel(h as i32) })
    }
    fn connect(&self, h: u64, reader: &str, share: u32, protocols: u32) -> ScResult<(u64, u32)> {
        let reader = cstring(reader)?;
        let (mut card, mut active) = (0, 0);
        check(unsafe {
            SCardConnect(
                h as i32,
                reader.as_ptr(),
                share,
                protocols,
                &mut card,
                &mut active,
            )
        })?;
        Ok((card as u32 as u64, active))
    }
    fn reconnect(&self, h: u64, share: u32, protocols: u32, init: u32) -> ScResult<u32> {
        let mut p = 0;
        check(unsafe { SCardReconnect(h as i32, share, protocols, init, &mut p) })?;
        Ok(p)
    }
    fn disconnect(&self, h: u64, d: u32) -> ScResult<()> {
        check(unsafe { SCardDisconnect(h as i32, d) })
    }
    fn begin_transaction(&self, h: u64) -> ScResult<()> {
        check(unsafe { SCardBeginTransaction(h as i32) })
    }
    fn end_transaction(&self, h: u64, d: u32) -> ScResult<()> {
        check(unsafe { SCardEndTransaction(h as i32, d) })
    }
    fn status(&self, h: u64) -> ScResult<CardStatus> {
        let (mut names, mut atr) = (vec![0u8; 65536], vec![0u8; 36]);
        let (mut nl, mut al, mut state, mut protocol) =
            (names.len() as u32, atr.len() as u32, 0, 0);
        check(unsafe {
            SCardStatus(
                h as i32,
                names.as_mut_ptr().cast(),
                &mut nl,
                &mut state,
                &mut protocol,
                atr.as_mut_ptr(),
                &mut al,
            )
        })?;
        names.truncate(nl as usize);
        atr.truncate(al as usize);
        // PC/SC Lite uses bit masks for card state; MS-RDPESC uses the Windows ordinal.
        let state = match state {
            1 => 0,
            2 => 1,
            4 => 2,
            8 => 3,
            16 => 4,
            32 => 5,
            64 => 6,
            _ => state,
        };
        Ok(CardStatus {
            readers: multi(&names),
            state,
            protocol,
            atr,
        })
    }
    fn transmit(
        &self,
        h: u64,
        pci: &IoPci,
        send: &[u8],
        recv_pci: Option<&IoPci>,
        max: usize,
    ) -> ScResult<Transmitted> {
        if !pci.extra.is_empty() || recv_pci.is_some_and(|p| !p.extra.is_empty()) {
            return Err(SCARD_E_UNSUPPORTED_FEATURE);
        }
        let sp = Pci {
            protocol: pci.protocol,
            len: 8,
        };
        let mut rp = Pci {
            protocol: recv_pci.map_or(0, |p| p.protocol),
            len: 8,
        };
        let mut out = buffer(max)?;
        let mut len = out.len() as u32;
        check(unsafe {
            SCardTransmit(
                h as i32,
                &sp,
                send.as_ptr(),
                u32::try_from(send.len()).map_err(|_| SCARD_E_INVALID_PARAMETER)?,
                if recv_pci.is_some() {
                    &mut rp
                } else {
                    std::ptr::null_mut()
                },
                out.as_mut_ptr(),
                &mut len,
            )
        })?;
        out.truncate(len as usize);
        Ok(Transmitted {
            recv_pci: recv_pci.map(|_| IoPci {
                protocol: rp.protocol,
                extra: Vec::new(),
            }),
            data: out,
        })
    }
    fn control(&self, h: u64, code: u32, input: &[u8], max: usize) -> ScResult<Vec<u8>> {
        // Windows SCARD_CTL_CODE(n) -> PC/SC Lite SCARD_CTL_CODE(n).
        let code = if code >> 16 == 0x31 {
            0x42000000 + ((code & 0xffff) >> 2)
        } else {
            return Err(SCARD_E_UNSUPPORTED_FEATURE);
        };
        let mut out = buffer(max)?;
        let mut len = 0;
        check(unsafe {
            SCardControl(
                h as i32,
                code,
                input.as_ptr(),
                u32::try_from(input.len()).map_err(|_| SCARD_E_INVALID_PARAMETER)?,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut len,
            )
        })?;
        out.truncate(len as usize);
        Ok(out)
    }
    fn get_attrib(&self, h: u64, attr: u32, max: usize) -> ScResult<Vec<u8>> {
        let mut out = buffer(max)?;
        let mut len = out.len() as u32;
        check(unsafe { SCardGetAttrib(h as i32, attr, out.as_mut_ptr(), &mut len) })?;
        out.truncate(len as usize);
        Ok(out)
    }
    fn set_attrib(&self, h: u64, attr: u32, data: &[u8]) -> ScResult<()> {
        check(unsafe {
            SCardSetAttrib(
                h as i32,
                attr,
                data.as_ptr(),
                u32::try_from(data.len()).map_err(|_| SCARD_E_INVALID_PARAMETER)?,
            )
        })
    }
    fn get_device_type_id(&self, _: u64, _: &str) -> ScResult<u32> {
        Err(SCARD_E_UNSUPPORTED_FEATURE)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packed_pcsc_abi() {
        assert_eq!(std::mem::size_of::<State>(), 61);
        assert_eq!(std::mem::size_of::<Pci>(), 8);
    }
    #[test]
    fn reader_multistring() {
        assert_eq!(
            multi(b"Reader A\0Reader B\0\0"),
            vec!["Reader A", "Reader B"]
        );
    }
}
