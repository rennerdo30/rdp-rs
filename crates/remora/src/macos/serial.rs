//! MS-RDPESP serial redirection using Darwin termios. Only discovered /dev/cu.*
//! devices can be opened. Nonblocking I/O and bounded poll slices allow cancellation.
use rdp::rdpdr::fscc::*;
use rdp::rdpdr::serial::*;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
};
use std::time::{Duration, Instant};

// Darwin termios.h: hardware flow-control flags not exported by libc.
const CCTS_OFLOW: libc::tcflag_t = 0x00010000;
const CRTS_IFLOW: libc::tcflag_t = 0x00020000;

fn devices() -> Vec<std::path::PathBuf> {
    let mut out = std::fs::read_dir("/dev")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|d| d.file_name().to_string_lossy().starts_with("cu."))
        .map(|d| d.path())
        .collect::<Vec<_>>();
    out.sort();
    out
}
pub fn ports() -> Vec<PortInfo> {
    devices()
        .iter()
        .enumerate()
        .filter_map(|(i, _)| PortInfo::new(&format!("COM{}", i + 1)))
        .collect()
}
impl rdp::SerialBackend for crate::serial::WinSerial {
    fn open(&self, name: &str) -> PortResult<Arc<dyn rdp::SerialPort>> {
        let index = name
            .strip_prefix("COM")
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1))
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        let path = devices()
            .into_iter()
            .nth(index)
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(map_io)?;
        let fd = file.as_raw_fd();
        // SAFETY: a live TTY file; termios and output pointers have their native layouts.
        unsafe {
            if libc::ioctl(fd, libc::TIOCEXCL as libc::c_ulong) < 0 {
                return Err(map_io(std::io::Error::last_os_error()));
            }
            let mut t = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) < 0 {
                return Err(STATUS_UNSUCCESSFUL);
            }
            libc::cfmakeraw(&mut t);
            t.c_cflag |= libc::CLOCAL | libc::CREAD;
            libc::cfsetspeed(&mut t, libc::B9600);
            if libc::tcsetattr(fd, libc::TCSANOW, &t) < 0 {
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        Ok(Arc::new(Port {
            file,
            closed: AtomicBool::new(false),
            mask: AtomicU32::new(0),
            generation: AtomicU32::new(0),
            state: Mutex::new(Settings::default()),
        }))
    }
}
fn map_io(e: std::io::Error) -> u32 {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
        std::io::ErrorKind::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        _ => STATUS_UNSUCCESSFUL,
    }
}
#[derive(Default)]
struct Settings {
    timeouts: Timeouts,
    chars: Chars,
    handflow: Handflow,
}
struct Port {
    file: File,
    closed: AtomicBool,
    mask: AtomicU32,
    generation: AtomicU32,
    state: Mutex<Settings>,
}
impl Port {
    fn fd(&self) -> PortResult<RawFd> {
        if self.closed.load(Ordering::Acquire) {
            Err(STATUS_CANCELLED)
        } else {
            Ok(self.file.as_raw_fd())
        }
    }
    fn poll(&self, events: i16, until: Option<Instant>) -> PortResult<bool> {
        loop {
            let fd = self.fd()?;
            let mut p = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let wait = until.map_or(20, |t| {
                t.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(20) as i32
            });
            let n = unsafe { libc::poll(&mut p, 1, wait) };
            if n > 0 {
                if p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err(STATUS_DEVICE_REMOVED);
                }
                return Ok(p.revents & events != 0);
            }
            if n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return Err(STATUS_UNSUCCESSFUL);
            }
            if until.is_some_and(|t| Instant::now() >= t) {
                return Ok(false);
            }
        }
    }
    fn termios(&self) -> PortResult<libc::termios> {
        let mut t = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(self.fd()?, &mut t) } < 0 {
            Err(STATUS_UNSUCCESSFUL)
        } else {
            Ok(t)
        }
    }
    fn set_termios(&self, t: &libc::termios) -> PortResult<()> {
        if unsafe { libc::tcsetattr(self.fd()?, libc::TCSANOW, t) } < 0 {
            Err(STATUS_INVALID_PARAMETER)
        } else {
            Ok(())
        }
    }
    fn ioctl(&self, code: libc::c_ulong, value: &mut i32) -> PortResult<()> {
        if unsafe { libc::ioctl(self.fd()?, code, value) } < 0 {
            Err(STATUS_NOT_SUPPORTED)
        } else {
            Ok(())
        }
    }
}
fn deadline(multiplier: u32, constant: u32, bytes: usize) -> Option<Instant> {
    let ms = (multiplier as u64)
        .saturating_mul(bytes as u64)
        .saturating_add(constant as u64);
    (ms != 0).then(|| Instant::now() + Duration::from_millis(ms.min(86_400_000)))
}
impl rdp::SerialPort for Port {
    fn read(&self, max: usize) -> PortResult<Vec<u8>> {
        if max > 16 * 1024 * 1024 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let t = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .timeouts;
        let immediate = t.read_interval == u32::MAX
            && t.read_total_multiplier == 0
            && t.read_total_constant == 0;
        let until = if immediate {
            Some(Instant::now())
        } else {
            deadline(t.read_total_multiplier, t.read_total_constant, max)
        };
        let mut out = vec![0; max];
        let mut used = 0;
        let mut next = until;
        while used < max && self.poll(libc::POLLIN, next)? {
            let n = unsafe { libc::read(self.fd()?, out[used..].as_mut_ptr().cast(), max - used) };
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                    continue;
                }
                return Err(STATUS_UNSUCCESSFUL);
            }
            if n == 0 {
                break;
            }
            used += n as usize;
            if immediate || t.read_interval == u32::MAX {
                break;
            }
            if t.read_interval > 0 {
                let gap = Instant::now() + Duration::from_millis(t.read_interval.into());
                next = Some(until.map_or(gap, |t| t.min(gap)));
            }
        }
        out.truncate(used);
        Ok(out)
    }
    fn write(&self, data: &[u8]) -> PortResult<u32> {
        let t = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .timeouts;
        let until = deadline(t.write_total_multiplier, t.write_total_constant, data.len());
        let mut used = 0;
        while used < data.len() && self.poll(libc::POLLOUT, until)? {
            let n =
                unsafe { libc::write(self.fd()?, data[used..].as_ptr().cast(), data.len() - used) };
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                    continue;
                }
                return Err(STATUS_UNSUCCESSFUL);
            }
            used += n as usize;
        }
        Ok(used as u32)
    }
    fn wait_event(&self) -> PortResult<u32> {
        let generation = self.generation.load(Ordering::Acquire);
        loop {
            self.fd()?;
            if self.generation.load(Ordering::Acquire) != generation {
                return Ok(0);
            }
            let mask = self.mask.load(Ordering::Acquire);
            if mask == 0 {
                return Ok(0);
            }
            if mask & !1 != 0 {
                return Err(STATUS_NOT_SUPPORTED);
            }
            if self.poll(
                libc::POLLIN,
                Some(Instant::now() + Duration::from_millis(20)),
            )? {
                return Ok(mask & 1);
            }
        }
    }
    fn control(&self, c: &SerialControl) -> PortResult<ControlOut> {
        use ControlOut as O;
        use SerialControl as C;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        self.fd()?;
        match c {
            C::SetBaudRate(baud) => {
                let mut t = self.termios()?;
                if unsafe { libc::cfsetspeed(&mut t, *baud as libc::speed_t) } < 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.set_termios(&t)?;
                Ok(O::None)
            }
            C::GetBaudRate => {
                let t = self.termios()?;
                Ok(O::U32(unsafe { libc::cfgetospeed(&t) } as u32))
            }
            C::SetTimeouts(t) => {
                state.timeouts = *t;
                Ok(O::None)
            }
            C::GetTimeouts => Ok(O::Timeouts(state.timeouts)),
            C::SetWaitMask(mask) => {
                if mask & !1 != 0 {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                self.mask.store(*mask, Ordering::Release);
                self.generation.fetch_add(1, Ordering::AcqRel);
                Ok(O::None)
            }
            C::GetWaitMask => Ok(O::U32(self.mask.load(Ordering::Acquire))),
            C::SetLineControl(line) => {
                if line.stop_bits == STOP_BITS_1_5 || line.parity > EVEN_PARITY {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                let mut t = self.termios()?;
                t.c_cflag &= !(libc::CSIZE | libc::PARENB | libc::PARODD | libc::CSTOPB);
                t.c_cflag |= match line.word_length {
                    5 => libc::CS5,
                    6 => libc::CS6,
                    7 => libc::CS7,
                    8 => libc::CS8,
                    _ => return Err(STATUS_INVALID_PARAMETER),
                };
                if line.parity != NO_PARITY {
                    t.c_cflag |= libc::PARENB;
                }
                if line.parity == ODD_PARITY {
                    t.c_cflag |= libc::PARODD;
                }
                if line.stop_bits == STOP_BITS_2 {
                    t.c_cflag |= libc::CSTOPB;
                }
                self.set_termios(&t)?;
                Ok(O::None)
            }
            C::GetLineControl => {
                let t = self.termios()?;
                Ok(O::LineControl(LineControl {
                    word_length: match t.c_cflag & libc::CSIZE {
                        libc::CS5 => 5,
                        libc::CS6 => 6,
                        libc::CS7 => 7,
                        _ => 8,
                    },
                    parity: if t.c_cflag & libc::PARENB == 0 {
                        NO_PARITY
                    } else if t.c_cflag & libc::PARODD != 0 {
                        ODD_PARITY
                    } else {
                        EVEN_PARITY
                    },
                    stop_bits: if t.c_cflag & libc::CSTOPB != 0 {
                        STOP_BITS_2
                    } else {
                        STOP_BIT_1
                    },
                }))
            }
            C::SetChars(chars) => {
                let mut t = self.termios()?;
                t.c_cc[libc::VSTART] = chars.xon;
                t.c_cc[libc::VSTOP] = chars.xoff;
                self.set_termios(&t)?;
                state.chars = *chars;
                Ok(O::None)
            }
            C::GetChars => Ok(O::Chars(state.chars)),
            C::SetHandflow(flow) => {
                if flow.control_handshake & !(SERIAL_DTR_CONTROL | SERIAL_CTS_HANDSHAKE) != 0
                    || flow.flow_replace
                        & !(SERIAL_AUTO_TRANSMIT
                            | SERIAL_AUTO_RECEIVE
                            | SERIAL_RTS_CONTROL
                            | SERIAL_RTS_HANDSHAKE)
                        != 0
                {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                let mut t = self.termios()?;
                t.c_cflag &= !(CCTS_OFLOW | CRTS_IFLOW);
                t.c_iflag &= !(libc::IXON | libc::IXOFF);
                if flow.control_handshake & SERIAL_CTS_HANDSHAKE != 0 {
                    t.c_cflag |= CCTS_OFLOW;
                }
                if flow.flow_replace & SERIAL_RTS_HANDSHAKE != 0 {
                    t.c_cflag |= CRTS_IFLOW;
                }
                if flow.flow_replace & SERIAL_AUTO_TRANSMIT != 0 {
                    t.c_iflag |= libc::IXON;
                }
                if flow.flow_replace & SERIAL_AUTO_RECEIVE != 0 {
                    t.c_iflag |= libc::IXOFF;
                }
                self.set_termios(&t)?;
                state.handflow = *flow;
                Ok(O::None)
            }
            C::GetHandflow => Ok(O::Handflow(state.handflow)),
            C::Purge(mask) => {
                let mode = match (
                    mask & SERIAL_PURGE_RXCLEAR != 0,
                    mask & SERIAL_PURGE_TXCLEAR != 0,
                ) {
                    (true, true) => libc::TCIOFLUSH,
                    (true, false) => libc::TCIFLUSH,
                    (false, true) => libc::TCOFLUSH,
                    _ => return Err(STATUS_NOT_SUPPORTED),
                };
                if unsafe { libc::tcflush(self.fd()?, mode) } < 0 {
                    return Err(STATUS_UNSUCCESSFUL);
                }
                Ok(O::None)
            }
            C::Line(op) => {
                let (code, mut bits) = match op {
                    LineOp::SetDtr => (libc::TIOCMBIS, libc::TIOCM_DTR),
                    LineOp::ClrDtr => (libc::TIOCMBIC, libc::TIOCM_DTR),
                    LineOp::SetRts => (libc::TIOCMBIS, libc::TIOCM_RTS),
                    LineOp::ClrRts => (libc::TIOCMBIC, libc::TIOCM_RTS),
                    LineOp::BreakOn => (libc::TIOCSBRK as libc::c_ulong, 0),
                    LineOp::BreakOff => (libc::TIOCCBRK as libc::c_ulong, 0),
                    LineOp::SetXoff | LineOp::SetXon => {
                        let on = matches!(op, LineOp::SetXon);
                        if unsafe {
                            libc::tcflow(self.fd()?, if on { libc::TCOON } else { libc::TCOOFF })
                        } < 0
                        {
                            return Err(STATUS_UNSUCCESSFUL);
                        }
                        return Ok(O::None);
                    }
                };
                self.ioctl(code, &mut bits)?;
                Ok(O::None)
            }
            C::ImmediateChar(byte) => {
                if unsafe { libc::write(self.fd()?, byte as *const u8 as *const libc::c_void, 1) }
                    == 1
                {
                    Ok(O::None)
                } else {
                    Err(STATUS_UNSUCCESSFUL)
                }
            }
            C::GetDtrRts | C::GetModemStatus => {
                let mut bits = 0;
                self.ioctl(libc::TIOCMGET, &mut bits)?;
                let value = if matches!(c, C::GetDtrRts) {
                    u32::from(bits & libc::TIOCM_DTR != 0)
                        | u32::from(bits & libc::TIOCM_RTS != 0) << 1
                } else {
                    u32::from(bits & libc::TIOCM_CTS != 0) << 4
                        | u32::from(bits & libc::TIOCM_DSR != 0) << 5
                        | u32::from(bits & libc::TIOCM_RI != 0) << 6
                        | u32::from(bits & libc::TIOCM_CD != 0) << 7
                };
                Ok(O::U32(value))
            }
            C::GetCommStatus => {
                let mut input = 0;
                let mut output = 0;
                self.ioctl(libc::FIONREAD, &mut input)?;
                self.ioctl(libc::TIOCOUTQ, &mut output)?;
                Ok(O::Status(CommStatus {
                    in_queue: input.max(0) as u32,
                    out_queue: output.max(0) as u32,
                    ..Default::default()
                }))
            }
            C::GetProperties => Ok(O::Properties(CommProp {
                packet_length: SERIAL_COMMPROP_LEN as u16,
                packet_version: 2,
                service_mask: 1,
                prov_sub_type: 1,
                ..Default::default()
            })),
            C::SetQueueSize { .. } | C::Raw { .. } => Err(STATUS_NOT_SUPPORTED),
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pty_roundtrip_and_cancel() {
        use rdp::SerialPort;
        use std::os::fd::FromRawFd;
        let (mut master, mut slave) = (0, 0);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let mut t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::tcgetattr(slave.as_raw_fd(), &mut t);
            libc::cfmakeraw(&mut t);
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t);
            libc::fcntl(slave.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
        }
        let port = Arc::new(Port {
            file: slave,
            closed: AtomicBool::new(false),
            mask: AtomicU32::new(0),
            generation: AtomicU32::new(0),
            state: Mutex::new(Settings::default()),
        });
        port.control(&SerialControl::SetTimeouts(Timeouts {
            read_total_constant: 500,
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            unsafe { libc::write(master.as_raw_fd(), b"abc".as_ptr().cast(), 3) },
            3
        );
        assert_eq!(port.read(3).unwrap(), b"abc");
        assert_eq!(port.write(b"xyz").unwrap(), 3);
        let mut data = [0; 3];
        assert_eq!(
            unsafe { libc::read(master.as_raw_fd(), data.as_mut_ptr().cast(), 3) },
            3
        );
        assert_eq!(&data, b"xyz");
        let other = port.clone();
        let worker = std::thread::spawn(move || other.read(1));
        std::thread::sleep(Duration::from_millis(30));
        port.close();
        assert_eq!(worker.join().unwrap(), Err(STATUS_CANCELLED));
    }
}
