//! TCP/TLS transport and message framing.
//!
//! A reader thread does plain blocking reads on the socket and hands the
//! bytes over a channel; the session waits on that channel with its own
//! timeout. The socket itself never gets a read timeout: on Windows an
//! expired SO_RCVTIMEO can leave an overlapped receive behind ("os error
//! 997") and the socket in an undefined state. A partial PDU stays in `buf`
//! until the rest arrives, so the session loop interleaves network reads
//! with window events on one thread.
//!
//! The bytes travel over a [`ByteStream`]: plain TCP, or an RD Gateway
//! tunnel ([`crate::gateway`]) that carries them in HTTP_DATA_PACKETs.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use crate::error::{Error, Result, proto};

pub enum Frame {
    /// A complete TPKT packet (header included).
    X224(Vec<u8>),
    /// A complete fast-path output PDU (header included).
    FastPath(Vec<u8>),
}

fn is_reset(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
    )
}

/// What the session waits for: the reader thread's messages, and wake-ups.
enum Incoming {
    Data(Vec<u8>),
    Closed,
    Failed(io::Error),
    /// [`Waker::wake`]: nothing arrived, but the session has work to do.
    Wake,
}

/// The reader thread's end of the channel. Whatever ends the thread, the
/// session hears that no more data comes ([`Waker`]s keep the channel open).
struct ReaderEnd(SyncSender<Incoming>);

impl Drop for ReaderEnd {
    fn drop(&mut self) {
        let _ = self.0.send(Incoming::Closed);
    }
}

/// Ends the session thread's wait for server data, from any thread: input
/// is then sent at once and not when the wait runs out
/// ([`crate::Client::waker`]).
#[derive(Clone)]
pub struct Waker {
    tx: SyncSender<Incoming>,
    /// A wake-up is in the channel already.
    pending: Arc<AtomicBool>,
}

impl Waker {
    pub fn wake(&self) {
        // A full channel is data to read, so the session is not waiting.
        if !self.pending.swap(true, Ordering::AcqRel) && self.tx.try_send(Incoming::Wake).is_err() {
            self.pending.store(false, Ordering::Release);
        }
    }
}

/// The write side of the byte stream under the RDP connection.
pub trait ByteStream: Write + Send {
    /// Ends the connection, which also ends a blocking read on the read side.
    fn shutdown(&mut self);
}

impl ByteStream for TcpStream {
    fn shutdown(&mut self) {
        let _ = TcpStream::shutdown(self, Shutdown::Both);
    }
}

/// Maximum queued unread socket chunks (`64 * 64 KiB` ≈ 4 MiB backpressure cap).
const READER_QUEUE_CAP: usize = 64;

/// Bytes from the socket, read on a thread of their own.
struct Reader {
    rx: Receiver<Incoming>,
    /// Taken from `rx` behind the data and not handled yet.
    next: Option<Incoming>,
    waker: Waker,
    /// A wake-up arrived since the last [`Framer::take_woken`].
    woken: bool,
    /// Received bytes not yet consumed (by TLS, which takes them in pieces).
    pending: Vec<u8>,
    /// Read cursor into `pending`.
    pending_off: usize,
    closed: bool,
    /// Bytes received from the socket so far.
    received: u64,
}

impl Reader {
    fn spawn(sock: Box<dyn Read + Send>) -> Reader {
        let (tx, rx) = sync_channel(READER_QUEUE_CAP);
        let reader = Reader::over(tx.clone(), rx);
        std::thread::Builder::new()
            .name("rdp-socket-read".into())
            .spawn(move || {
                let tx = ReaderEnd(tx);
                let mut sock = sock;
                let mut tmp = vec![0u8; 64 * 1024];
                loop {
                    let msg = match sock.read(&mut tmp) {
                        Ok(0) => return,
                        Ok(n) => Incoming::Data(tmp[..n].to_vec()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => Incoming::Failed(e),
                    };
                    let last = !matches!(msg, Incoming::Data(_));
                    if tx.0.send(msg).is_err() || last {
                        return;
                    }
                }
            })
            .expect("spawn socket reader");
        reader
    }

    /// The session's end of the channel `tx` sends on.
    fn over(tx: SyncSender<Incoming>, rx: Receiver<Incoming>) -> Reader {
        Reader {
            rx,
            next: None,
            waker: Waker {
                tx,
                pending: Arc::default(),
            },
            woken: false,
            pending: Vec::new(),
            pending_off: 0,
            closed: false,
            received: 0,
        }
    }

    fn unconsumed(&self) -> &[u8] {
        &self.pending[self.pending_off..]
    }

    fn has_pending(&self) -> bool {
        self.pending_off < self.pending.len()
    }

    fn consume(&mut self, n: usize) {
        self.pending_off += n;
        if self.pending_off >= self.pending.len() {
            self.pending.clear();
            self.pending_off = 0;
        }
    }

    fn take_pending_into(&mut self, dst: &mut Vec<u8>) -> usize {
        let rest = &self.pending[self.pending_off..];
        let n = rest.len();
        dst.extend_from_slice(rest);
        self.pending.clear();
        self.pending_off = 0;
        n
    }

    /// Waits up to `wait` for bytes in `pending`. Ok(false): nothing came,
    /// or a [`Waker`] ended the wait.
    fn fill(&mut self, wait: Duration) -> Result<bool> {
        if self.has_pending() {
            return Ok(true);
        }
        if self.closed {
            return Err(Error::ConnectionLost("connection closed by server".into()));
        }
        let msg = match self.next.take() {
            Some(m) => m,
            None => match self.rx.recv_timeout(wait) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => return Ok(false),
                Err(RecvTimeoutError::Disconnected) => Incoming::Closed,
            },
        };
        match msg {
            Incoming::Data(d) => {
                self.pending = d;
                self.pending_off = 0;
                // Take whatever else already arrived in the same go.
                while let Ok(m) = self.rx.try_recv() {
                    match m {
                        Incoming::Data(more) => self.pending.extend_from_slice(&more),
                        m => {
                            self.next = Some(m);
                            break;
                        }
                    }
                }
                self.received += self.pending.len() as u64;
                Ok(true)
            }
            Incoming::Wake => {
                // Cleared first: a wake-up from here on is a new one.
                self.waker.pending.store(false, Ordering::Release);
                self.woken = true;
                Ok(false)
            }
            Incoming::Closed => {
                self.closed = true;
                Err(Error::ConnectionLost("connection closed by server".into()))
            }
            Incoming::Failed(e) if is_reset(&e) => {
                self.closed = true;
                Err(Error::ConnectionLost("connection reset by server".into()))
            }
            Incoming::Failed(e) => {
                self.closed = true;
                Err(e.into())
            }
        }
    }

    /// Feeds pending bytes to TLS (it may take only part of them).
    fn feed(&mut self, conn: &mut ClientConnection) -> Result<()> {
        let mut rd = self.unconsumed();
        let n = conn.read_tls(&mut rd)?;
        self.consume(n);
        conn.process_new_packets()?;
        Ok(())
    }
}

pub struct Framer {
    /// The write side; the reader thread owns the read side.
    sock: Box<dyn ByteStream>,
    reader: Reader,
    tls: Option<Box<ClientConnection>>,
    /// How long one read waits for data (`set_read_timeout`).
    wait: Duration,
    buf: Vec<u8>,
    /// Bytes written to the socket so far (TLS records included).
    sent: u64,
    /// The TCP connection, when the stream is a direct one (not through a
    /// gateway): for socket-level statistics such as the round-trip time.
    tcp: Option<TcpStream>,
}

impl Drop for Framer {
    fn drop(&mut self) {
        // Ends the reader thread's blocking read.
        self.sock.shutdown();
    }
}

impl Framer {
    pub fn new(sock: TcpStream) -> Self {
        let read = sock
            .try_clone()
            .expect("clone socket for the reader thread");
        let tcp = sock.try_clone().ok();
        let mut f = Self::over(Box::new(sock), Box::new(read));
        f.tcp = tcp;
        f
    }

    /// Bytes received and sent on the connection so far.
    pub fn traffic(&self) -> (u64, u64) {
        (self.reader.received, self.sent)
    }

    /// The TCP connection under a direct (not gateway) session.
    pub fn tcp(&self) -> Option<&TcpStream> {
        self.tcp.as_ref()
    }

    /// A framer over any byte stream: `read` is read on a thread of its own
    /// with blocking reads, Ok(0) meaning the peer closed the stream.
    pub fn over(stream: Box<dyn ByteStream>, read: Box<dyn Read + Send>) -> Self {
        Self {
            sock: stream,
            reader: Reader::spawn(read),
            tls: None,
            wait: Duration::from_millis(100),
            buf: Vec::new(),
            sent: 0,
            tcp: None,
        }
    }

    /// Ends this framer's waits from other threads.
    pub fn waker(&self) -> Waker {
        self.reader.waker.clone()
    }

    /// Whether a [`Waker`] ended a wait since the last call.
    pub fn take_woken(&mut self) -> bool {
        std::mem::take(&mut self.reader.woken)
    }

    /// How long one read waits for data before reporting none.
    pub fn set_read_timeout(&mut self, t: Duration) -> Result<()> {
        self.wait = t;
        Ok(())
    }

    fn flush_tls(&mut self) -> Result<()> {
        if let Some(conn) = &mut self.tls {
            while conn.wants_write() {
                self.sent += conn.write_tls(&mut self.sock)? as u64;
            }
        }
        Ok(())
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.tls {
            None => {
                self.sock.write_all(data)?;
                self.sent += data.len() as u64;
            }
            Some(conn) => {
                conn.writer().write_all(data)?;
                self.flush_tls()?;
            }
        }
        Ok(())
    }

    /// Appends whatever is available to `buf`; Ok(0) means nothing came in time.
    fn read_some(&mut self) -> Result<usize> {
        let Some(conn) = &mut self.tls else {
            if !self.reader.fill(self.wait)? {
                return Ok(0);
            }
            return Ok(self.reader.take_pending_into(&mut self.buf));
        };
        let mut tmp = [0u8; 16 * 1024];
        loop {
            match conn.reader().read(&mut tmp) {
                Ok(0) => {
                    return Err(Error::ConnectionLost("TLS session closed by server".into()));
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            if !self.reader.fill(self.wait)? {
                return Ok(0);
            }
            self.reader.feed(conn)?;
            while conn.wants_write() {
                self.sent += conn.write_tls(&mut self.sock)? as u64;
            }
        }
    }

    /// Returns one message once `len_of(buf)` reports a complete one. With no
    /// deadline this makes at most one read attempt and returns `None` if the
    /// message is still incomplete; with a deadline it waits until then.
    pub fn read_with(
        &mut self,
        len_of: impl Fn(&[u8]) -> Result<Option<usize>>,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(n) = len_of(&self.buf)? {
                if n == 0 {
                    return proto("zero-length frame");
                }
                if self.buf.len() >= n {
                    return Ok(Some(self.buf.drain(..n).collect()));
                }
            }
            if self.read_some()? == 0 {
                match deadline {
                    None => return Ok(None),
                    Some(d) if Instant::now() >= d => return Err(Error::Timeout),
                    Some(_) => {}
                }
            }
        }
    }

    pub fn read_frame(&mut self, deadline: Option<Instant>) -> Result<Option<Frame>> {
        let raw = self.read_with(frame_len, deadline)?;
        Ok(raw.map(|r| {
            if r[0] == 0x03 {
                Frame::X224(r)
            } else {
                Frame::FastPath(r)
            }
        }))
    }

    pub fn read_exact(&mut self, n: usize, deadline: Instant) -> Result<Vec<u8>> {
        self.read_with(|_| Ok(Some(n)), Some(deadline))
            .map(|o| o.expect("deadline given"))
    }

    pub fn read_der(&mut self, deadline: Instant) -> Result<Vec<u8>> {
        self.read_with(|b| Ok(crate::der::frame_len(b)), Some(deadline))
            .map(|o| o.expect("deadline given"))
    }

    /// Upgrades the TCP stream to TLS and returns the server's end-entity certificate (DER).
    pub fn upgrade_tls(&mut self, host: &str, deadline: Instant) -> Result<Vec<u8>> {
        if !self.buf.is_empty() || self.reader.has_pending() {
            return proto("unexpected data before TLS handshake");
        }
        if self.tls.is_some() {
            return proto("TLS already active");
        }
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| Error::Protocol(format!("invalid server name {host:?}")))?;
        let mut conn = ClientConnection::new(tls_config()?, name)?;
        while conn.is_handshaking() {
            while conn.wants_write() {
                conn.write_tls(&mut self.sock)?;
            }
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::Timeout);
                }
                if self.reader.fill(left.min(self.wait))? {
                    self.reader.feed(&mut conn)?;
                }
            }
        }
        while conn.wants_write() {
            conn.write_tls(&mut self.sock)?;
        }
        let cert = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| Error::Protocol("server sent no certificate".into()))?;
        self.tls = Some(Box::new(conn));
        Ok(cert)
    }
}

/// Connects to the first reachable address in `addrs` within `deadline`.
pub(crate) fn connect_addrs(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream> {
    if addrs.is_empty() {
        return proto("no addresses to connect to");
    }
    let mut last: Option<io::Error> = None;
    for (i, addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Timeout);
        }
        let remaining = (addrs.len() - i) as u32;
        let slice = left / remaining;
        let budget = if slice.is_zero() { left } else { slice };
        match TcpStream::connect_timeout(addr, budget) {
            Ok(sock) => {
                sock.set_nodelay(true)?;
                return Ok(sock);
            }
            Err(e) => {
                crate::trace!("cannot reach {addr}: {e}");
                last = Some(e);
            }
        }
    }
    match last {
        Some(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() >= deadline => {
            Err(Error::Timeout)
        }
        Some(e) => Err(e.into()),
        None => proto("no addresses to connect to"),
    }
}

/// Length of the TPKT or fast-path PDU at the start of `b`, once known. The
/// server uses it for fast-path input too: the same header layout.
pub(crate) fn frame_len(b: &[u8]) -> Result<Option<usize>> {
    let Some(&first) = b.first() else {
        return Ok(None);
    };
    if first == 0x03 {
        if b.len() < 4 {
            return Ok(None);
        }
        return Ok(Some(u16::from_be_bytes([b[2], b[3]]) as usize));
    }
    if first & 0x03 != 0 {
        return proto(format!("unknown PDU header byte {first:#04x}"));
    }
    let Some(&l1) = b.get(1) else { return Ok(None) };
    if l1 & 0x80 == 0 {
        return Ok(Some(l1 as usize));
    }
    let Some(&l2) = b.get(2) else { return Ok(None) };
    Ok(Some((((l1 & 0x7F) as usize) << 8) | l2 as usize))
}

/// rustls client settings shared by the RDP and the gateway TLS.
pub(crate) fn tls_config() -> Result<Arc<ClientConfig>> {
    #[allow(deprecated)] // rdp-proto intentionally uses the `ring` crypto provider
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Prototype only: RDP servers usually present self-signed certificates. The
/// caller prints the certificate fingerprint; CredSSP still binds the
/// authentication to this certificate's public key, so a man in the middle
/// cannot complete NLA without the password.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct CountingReader {
        reads: Arc<AtomicUsize>,
        exited: Arc<AtomicBool>,
    }

    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::AcqRel);
            buf[0] = 0xAA;
            Ok(1)
        }
    }

    impl Drop for CountingReader {
        fn drop(&mut self) {
            self.exited.store(true, Ordering::Release);
        }
    }

    #[test]
    fn reader_channel_applies_backpressure() {
        let reads = Arc::new(AtomicUsize::new(0));
        let exited = Arc::new(AtomicBool::new(false));
        let mut reader = Reader::spawn(Box::new(CountingReader {
            reads: reads.clone(),
            exited: exited.clone(),
        }));

        std::thread::sleep(Duration::from_millis(40));
        let before = reads.load(Ordering::Acquire);
        assert!(
            before <= READER_QUEUE_CAP + 1,
            "unbounded reader raced to {before} reads (cap {READER_QUEUE_CAP})"
        );

        // Draining via fill lets the reader resume producing chunks.
        assert!(reader.fill(Duration::from_millis(200)).unwrap());
        let mut sink = Vec::new();
        reader.take_pending_into(&mut sink);
        assert!(!sink.is_empty());
        std::thread::sleep(Duration::from_millis(20));
        let after = reads.load(Ordering::Acquire);
        assert!(
            after > before,
            "reader did not resume ({after} <= {before})"
        );

        // Dropping Reader unblocks the reader thread cleanly.
        drop(reader);
        for _ in 0..100 {
            if exited.load(Ordering::Acquire) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("reader thread did not exit after Reader drop");
    }

    /// Longer than any wait that is meant to end early.
    const LONG: Duration = Duration::from_secs(20);

    #[test]
    fn a_wake_up_ends_the_wait_without_data() {
        let (tx, rx) = sync_channel(4);
        let mut reader = Reader::over(tx, rx);
        let waker = reader.waker.clone();
        let start = Instant::now();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            waker.wake();
        });
        assert!(!reader.fill(LONG).unwrap());
        assert!(start.elapsed() < LONG / 2);
        assert!(std::mem::take(&mut reader.woken));
        t.join().unwrap();
        // One wake-up ends one wait.
        assert!(!reader.fill(Duration::from_millis(1)).unwrap());
        assert!(!reader.woken);
    }

    #[test]
    fn wake_ups_do_not_pile_up() {
        let (tx, rx) = sync_channel(4);
        let mut reader = Reader::over(tx.clone(), rx);
        for _ in 0..100 {
            reader.waker.wake();
        }
        // Room for the reader thread's data is left.
        assert!(tx.try_send(Incoming::Data(b"x".to_vec())).is_ok());
        assert!(!reader.fill(LONG).unwrap());
        assert!(reader.fill(LONG).unwrap());
        assert_eq!(reader.unconsumed(), b"x");
        // A full channel loses the wake-up, but not later ones.
        for _ in 0..4 {
            tx.try_send(Incoming::Data(b"y".to_vec())).unwrap();
        }
        reader.waker.wake();
        reader.consume(1);
        assert!(reader.fill(LONG).unwrap());
        assert_eq!(reader.unconsumed(), b"yyyy");
        reader.consume(4);
        reader.woken = false;
        reader.waker.wake();
        assert!(!reader.fill(LONG).unwrap());
        assert!(reader.woken);
    }

    #[test]
    fn what_comes_behind_data_is_not_lost() {
        let (tx, rx) = sync_channel(8);
        let mut reader = Reader::over(tx.clone(), rx);
        tx.send(Incoming::Data(b"ab".to_vec())).unwrap();
        reader.waker.wake();
        tx.send(Incoming::Data(b"cd".to_vec())).unwrap();
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        tx.send(Incoming::Failed(reset)).unwrap();
        assert!(reader.fill(LONG).unwrap());
        assert_eq!(reader.unconsumed(), b"ab");
        reader.consume(2);
        assert!(!reader.fill(LONG).unwrap());
        assert!(reader.woken);
        assert!(reader.fill(LONG).unwrap());
        assert_eq!(reader.unconsumed(), b"cd");
        reader.consume(2);
        let e = reader.fill(LONG).unwrap_err();
        assert!(e.to_string().contains("reset"), "{e}");
    }

    #[test]
    fn the_end_of_the_stream_is_heard_while_a_waker_lives() {
        let mut reader = Reader::spawn(Box::new(io::empty()));
        let _waker = reader.waker.clone();
        assert!(matches!(reader.fill(LONG), Err(Error::ConnectionLost(_))));
    }

    #[test]
    fn reader_cursor_consumes_without_shifting_and_resets() {
        let (tx, rx) = sync_channel(1);
        let mut reader = Reader::over(tx, rx);
        reader.pending = b"abcdef".to_vec();
        assert!(reader.has_pending());
        assert_eq!(reader.unconsumed(), b"abcdef");

        reader.consume(2);
        assert_eq!(reader.pending_off, 2);
        assert_eq!(reader.pending.len(), 6);
        assert_eq!(reader.unconsumed(), b"cdef");
        assert!(reader.has_pending());

        let mut dst = b"01".to_vec();
        assert_eq!(reader.take_pending_into(&mut dst), 4);
        assert_eq!(dst, b"01cdef");
        assert!(!reader.has_pending());
        assert!(reader.pending.is_empty());
        assert_eq!(reader.pending_off, 0);

        reader.pending = b"xy".to_vec();
        reader.consume(2);
        assert!(!reader.has_pending());
        assert!(reader.pending.is_empty());
        assert_eq!(reader.pending_off, 0);
    }

    #[test]
    fn connect_addrs_falls_back_from_closed_to_live_socket() {
        let closed_addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept = std::thread::spawn(move || live_listener.accept().is_ok());

        let sock = connect_addrs(
            &[closed_addr, live_addr],
            Instant::now() + Duration::from_secs(10),
        )
        .expect("should fall back to live second address");
        assert_eq!(sock.peer_addr().unwrap(), live_addr);
        assert!(accept.join().unwrap());
    }

    #[test]
    fn connect_addrs_honors_expired_deadline() {
        let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let res = connect_addrs(&[live_addr], Instant::now() - Duration::from_millis(1));
        assert!(matches!(res, Err(Error::Timeout)));
    }

    #[test]
    fn connect_addrs_rejects_empty_list() {
        let res = connect_addrs(&[], Instant::now() + Duration::from_secs(5));
        assert!(matches!(res, Err(Error::Protocol(_))));
    }
}
