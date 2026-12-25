//! RD Gateway over RPC over HTTP: the RPC transport of MS-TSGU (1.3.1, 3.6)
//! on RPC over HTTP v2 (MS-RPCH 3.2.2), for gateways without the HTTP
//! transport.
//!
//! Setup:
//! 1. Two TLS connections to the gateway: the OUT channel (`RPC_OUT_DATA`,
//!    gateway to client) and the IN channel (`RPC_IN_DATA`, client to
//!    gateway), each authenticated with HTTP NTLM carrying RFC 5929
//!    `tls-server-end-point` channel bindings (MS-RPCH 2.1.2.1).
//! 2. The virtual connection: CONN/A1 on the OUT channel and CONN/B1 on the
//!    IN channel; the outbound proxy answers HTTP 200, CONN/A3 and CONN/C2
//!    (MS-RPCH 3.2.1.5.3.1, 3.2.2.5).
//! 3. A DCE/RPC bind to TsProxyRpcInterface with NTLM at packet privacy
//!    (bind, bind_ack, rpc_auth_3; MS-RPCE 3.3.1.5.2).
//! 4. TsProxyCreateTunnel, TsProxyAuthorizeTunnel, TsProxyMakeTunnelCall
//!    (for administrative messages, when offered), TsProxyCreateChannel,
//!    TsProxySetupReceivePipe (MS-TSGU 3.6.4).
//!
//! Then RDP bytes go out in TsProxySendToServer calls and come back in the
//! responses of the receive pipe; the final pipe response ends the stream.
//! Both directions keep MS-RPCH flow control (3.2.1.5.1): the client
//! acknowledges what the OUT channel delivered, and waits for the inbound
//! proxy's acknowledgments before it overruns its receive window. A Ping
//! keeps an idle IN channel open (3.2.2.6).
//!
//! Channel recycling (MS-RPCH 3.2.1.5.3.2 to .5):
//! - IN channel recycling (`IN_R1` / `IN_R2`, 3.2.1.5.3.2–.3, 3.2.2.4.2):
//!   tracks bytes sent against `IN_CHANNEL_LIFETIME` (1 GiB) and dials a
//!   successor `RPC_IN_DATA` channel (`IN_R1/A1`) before exhaustion; once
//!   `IN_R1/A4` or `IN_R2/A4` arrives on the OUT channel, sends `IN_R1/A5` on
//!   the predecessor IN channel, switches `Tx` and IN error polling to the
//!   successor, and closes the predecessor write half cleanly.
//! - OUT channel recycling (`OUT_R1` / `OUT_R2`, 3.2.1.5.3.4–.5): handles
//!   `OUT_R1/A2` (`OUT_R2/A2`) by opening a successor `RPC_OUT_DATA` channel
//!   (`OUT_R1/A3`, Content-Length 120), completing either `OUT_R1`
//!   (`A6` -> `A7` -> `A10` -> `A11`) or `OUT_R2` (`A6` -> `A7` + `C1` ->
//!   `B3`), and switching `Rx` cleanly after `HTTP 200` without dropping or
//!   reordering bytes of the receive pipe. Successor TLS connections pin the
//!   gateway certificate established during setup and carry RFC 5929 channel
//!   bindings.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSlice, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::dcerpc::{self as dce, Security};
use super::rts::{self, Cookie, Rts};
use super::tsproxy::{self as tsg, Handle};
use super::{
    GatewayConfig, GatewayReader, GatewayStream, Inbound, Link, Target, Tunnel, closed, http, lock,
    read_response, refused, spawn_socket_reader, split_user, tls_handshake, ws,
};
use crate::error::{Error, Result, proto};
use crate::ntlm::Ntlm;
use crate::trace;
use crate::transport::ByteStream;

/// Our OUT channel receive window (CONN/A1).
pub const RECEIVE_WINDOW: u32 = 0x10000;
/// The IN channel's Content-Length and lifetime (MS-RPCH 2.1.2.1.1 <8>).
pub const IN_CHANNEL_LIFETIME: u32 = 0x4000_0000;
/// The OUT channel request's Content-Length: CONN/A1 (2.1.2.1.2).
const OUT_CONTENT_LENGTH: u32 = 76;
/// Replacement OUT channel request's Content-Length: OUT_R1/A3 (96) +
/// OUT_R1/A11 or OUT_R2/C1 (24) = 120 bytes (MS-RPCH 2.1.2.1.2).
const OUT_RECYCLE_CONTENT_LENGTH: u32 = 120;
/// Size of IN_R1/A5 / IN_R2/A5 sent on the predecessor IN channel (2.2.4.14).
const IN_A5_LEN: u64 = 40;
/// Largest OUT recycling RTS PDU sent on the IN channel (OUT_R2/A7, 2.2.4.40).
const OUT_A7_MAX_LEN: u64 = 56;
/// Timeout for establishing a recycled IN or OUT channel.
const CHANNEL_RECYCLE_TIMEOUT: Duration = Duration::from_secs(60);
/// The keep-alive interval asked of the inbound proxy (CONN/B1).
const CLIENT_KEEPALIVE: u32 = 300_000;
/// Capabilities offered in TsProxyCreateTunnel: the idle timeout and
/// administrative messages, as over the HTTP transport.
const CAPABILITIES: u32 = tsg::TSG_NAP_CAPABILITY_IDLE_TIMEOUT | tsg::TSG_MESSAGING_CAP_SERVICE_MSG;
/// How long a write waits for the inbound proxy to open its window.
const WINDOW_WAIT: Duration = Duration::from_secs(60);
/// Bytes of a TsProxySendToServer request around its data: call header,
/// stub header (handle, sizes), the largest auth padding, sec_trailer and
/// signature.
const SEND_OVERHEAD: usize = dce::CALL_HEADER_LEN + 32 + 15 + dce::TRAILER_LEN + dce::SIGNATURE_LEN;

/// Bytes kept in reserve on the active IN channel for mandatory control PDUs
/// (`IN_R1/A5`, `OUT_R1/A7`, flow-control acks).
fn in_control_reserve(lifetime: u32) -> u64 {
    ((lifetime as u64) / 8).clamp(256, 4096)
}

/// Remaining lifetime threshold at which background IN recycling begins
/// (MS-RPCH 3.2.2.4.2).
fn in_recycle_margin(lifetime: u32) -> u64 {
    let r = in_control_reserve(lifetime);
    ((lifetime as u64) / 4).clamp(r + 256, 64 * 1024)
}

fn keepalive_period(timeout_ms: u32) -> Duration {
    Duration::from_millis(timeout_ms as u64 / 2)
        .clamp(Duration::from_secs(10), Duration::from_secs(150))
}

fn clone_error(e: &Error) -> Error {
    match e {
        Error::Io(io) => Error::Io(io::Error::new(io.kind(), io.to_string())),
        Error::Tls(tls) => Error::Tls(tls.clone()),
        Error::Protocol(m) => Error::Protocol(m.clone()),
        Error::Auth(m) => Error::Auth(m.clone()),
        Error::Unsupported(m) => Error::Unsupported(m.clone()),
        Error::Timeout => Error::Timeout,
        Error::Disconnected(m) => Error::Disconnected(m.clone()),
        Error::ConnectionLost(m) => Error::ConnectionLost(m.clone()),
    }
}

/// Gracefully closes the client's write side of a retired IN channel after
/// flushing `IN_R1/A5` so a TCP RST does not race ahead of it.
fn close_in_write(link: &Mutex<Link>) {
    let mut l = lock(link);
    let Link { sock, tls } = &mut *l;
    if let Some(c) = tls.as_mut() {
        c.send_close_notify();
        while c.wants_write() {
            if c.write_tls(sock).is_err() {
                break;
            }
        }
    }
    let _ = TcpStream::shutdown(sock, Shutdown::Write);
}

/// Prefixes an error with the setup step it happened in.
fn at<T>(step: &str, r: Result<T>) -> Result<T> {
    r.map_err(|e| match e {
        Error::Protocol(m) => Error::Protocol(format!("{step}: {m}")),
        Error::Auth(m) => Error::Auth(format!("{step}: {m}")),
        Error::Unsupported(m) => Error::Unsupported(format!("{step}: {m}")),
        Error::ConnectionLost(m) => Error::ConnectionLost(format!("{step}: {m}")),
        Error::Disconnected(m) => Error::Disconnected(format!("{step}: {m}")),
        Error::Io(e) => Error::Io(io::Error::new(e.kind(), format!("{step}: {e}"))),
        Error::Timeout => {
            trace!("RD Gateway timed out at {step}");
            Error::Timeout
        }
        e => e,
    })
}

/// A readable name for an RPC proxy error code (MS-ERREF 2.2).
fn rpc_error_name(code: u32) -> &'static str {
    match code {
        0x5 => "access denied",
        0x6BA => "the gateway's RPC server is unavailable",
        0x6BE => "the remote procedure call failed",
        0x6D9 => "the gateway's RPC endpoint is not registered",
        0x71A => "the call was cancelled",
        _ => "RPC proxy error",
    }
}

/// The error for an HTTP answer on a channel that is not the expected one.
fn channel_error(r: &http::Response) -> Error {
    match r.status {
        401 => Error::Auth("RD Gateway rejected the credentials".into()),
        403 => Error::Auth("RD Gateway denied access (HTTP 403)".into()),
        404 => Error::Unsupported(
            "RD Gateway does not offer RPC over HTTP (HTTP 404 for /rpc/rpcproxy.dll)".into(),
        ),
        s => match r.rpc_error() {
            Some(code) => Error::Protocol(format!(
                "RD Gateway RPC proxy: {} ({code:#x})",
                rpc_error_name(code)
            )),
            None => Error::Protocol(format!("RD Gateway answered HTTP {s} {}", r.reason)),
        },
    }
}

/// An RPC fault for a call, as an error.
fn fault_error(status: u32) -> Error {
    if status == 5 {
        return Error::Auth("RD Gateway rejected the credentials (RPC access denied)".into());
    }
    Error::Protocol(format!(
        "RD Gateway RPC fault: {} ({status:#x})",
        dce::status_name(status)
    ))
}

fn random_uuid() -> String {
    let b: [u8; 16] = crate::crypto::random();
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// HTTP NTLM on one channel (MS-RPCH 2.1.2.1, RFC 4559 style): the request
/// with an empty body and the NEGOTIATE, the 401 with the CHALLENGE, then
/// the real request with the AUTHENTICATE, followed by `body`.
#[allow(clippy::too_many_arguments)]
fn http_auth(
    link: &Mutex<Link>,
    inbound: &mut Inbound,
    gw: &GatewayConfig,
    client_name: &str,
    certificate: Option<&[u8]>,
    method: &str,
    content_length: u32,
    body: &[u8],
    session: &str,
    deadline: Instant,
) -> Result<()> {
    let (user, domain) = split_user(gw);
    let mut scheme = "NTLM";
    loop {
        let mut ntlm = Ntlm::new(&user, &domain, &gw.password, client_name);
        if let Some(cert) = certificate {
            ntlm = ntlm.with_tls_certificate(cert);
        }
        let request = |len: u32, token: &[u8]| {
            let auth = format!("{scheme} {}", ws::base64_encode(token));
            http::rpc_channel_request(method, &gw.host, gw.port, len, session, &auth)
        };
        lock(link).send(request(0, &ntlm.negotiate()).as_bytes())?;
        let r = read_response(link, inbound, deadline)?;
        trace!(
            "{method}: gateway answered NTLM negotiate with HTTP {}",
            r.status
        );
        if r.status != 401 {
            return Err(channel_error(&r));
        }
        let closing = r
            .header("Connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let Some(challenge) = r.auth_token(scheme)? else {
            if scheme == "NTLM" && r.offers("Negotiate") && !closing {
                // NTLM inside the Negotiate scheme.
                scheme = "Negotiate";
                continue;
            }
            let offered: Vec<&str> = r.headers_named("WWW-Authenticate").collect();
            return Err(Error::Unsupported(format!(
                "RD Gateway does not offer NTLM (offers {offered:?})"
            )));
        };
        if closing {
            return proto("RD Gateway closed the connection during NTLM");
        }
        let authenticate = ntlm.authenticate(&challenge)?;
        let mut msg = request(content_length, &authenticate).into_bytes();
        msg.extend_from_slice(body);
        lock(link).send(&msg)?;
        return Ok(());
    }
}

/// Parameters needed to dial and authenticate successor IN and OUT channels.
struct ChannelDialer {
    gw: GatewayConfig,
    peer_addr: Option<SocketAddr>,
    client_name: String,
    tls: bool,
    certificate: Option<Vec<u8>>,
    vc: Cookie,
    session: String,
    in_channel_lifetime: u32,
}

impl ChannelDialer {
    fn dial_tcp(&self, deadline: Instant) -> Result<TcpStream> {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        if let Some(addr) = self.peer_addr {
            match crate::transport::connect_addrs(&[addr], deadline) {
                Ok(sock) => return Ok(sock),
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => {}
            }
        }
        super::tcp(&self.gw, deadline)
    }

    fn open_channel(
        &self,
        method: &str,
        content_length: u32,
        body: &[u8],
        deadline: Instant,
    ) -> Result<(Arc<Mutex<Link>>, Inbound)> {
        let sock = self.dial_tcp(deadline)?;
        let rx = spawn_socket_reader(sock.try_clone()?);
        let link = Arc::new(Mutex::new(Link { sock, tls: None }));
        let mut inbound = Inbound {
            rx,
            plain: Vec::new(),
            stream: Vec::new(),
            eof: false,
        };
        let label = if method == "RPC_IN_DATA" {
            "recycled RPC IN channel"
        } else {
            "recycled RPC OUT channel"
        };
        let res = (|| -> Result<()> {
            let cert = if self.tls {
                let der = at(
                    label,
                    tls_handshake(&link, &mut inbound, &self.gw.host, deadline),
                )?;
                if Some(der.as_slice()) != self.certificate.as_deref() {
                    return Err(Error::Auth(
                        "the gateway certificate changed on a recycled RPC channel".into(),
                    ));
                }
                Some(der)
            } else {
                None
            };
            at(
                label,
                http_auth(
                    &link,
                    &mut inbound,
                    &self.gw,
                    &self.client_name,
                    cert.as_deref(),
                    method,
                    content_length,
                    body,
                    &self.session,
                    deadline,
                ),
            )
        })();
        if let Err(e) = res {
            let _ = lock(&link).sock.shutdown(Shutdown::Both);
            return Err(e);
        }
        Ok((link, inbound))
    }
}

struct PendingIn {
    link: Arc<Mutex<Link>>,
    inbound: Inbound,
    cookie: Cookie,
    lifetime_left: u64,
}

struct InA4 {
    receive_window: Option<u32>,
    connection_timeout_ms: Option<u32>,
}

enum InRecycle {
    Idle,
    /// Successor IN channel is dialing/authenticating in the background.
    Connecting {
        early_a4: Option<InA4>,
    },
    /// Successor IN connected and `IN_R1/A1` sent; waiting for `IN_R1/A4` or `IN_R2/A4`.
    WaitA4(PendingIn),
}

/// The IN channel side, shared by the writer, the reader (acknowledgments,
/// message calls) and the keep-alive thread.
struct Tx {
    link: Arc<Mutex<Link>>,
    call_id: u32,
    /// The largest request fragment the gateway takes.
    max_xmit: usize,
    /// RPC PDU bytes sent on the current IN channel (flow control, 3.2.1.1.4).
    bytes_sent: u64,
    /// Sender AvailableWindow (3.2.1.5.1.1).
    window: u32,
    /// Last negotiated inbound proxy ReceiveWindowSize (CONN/C2 or IN_R1/A4).
    in_receive_window: u32,
    /// What is left of the IN channel's Content-Length.
    lifetime_left: u64,
    control_reserve: u64,
    recycle_margin: u64,
    keepalive_period: Duration,
    last_send: Instant,
    in_cookie: Cookie,
    in_recycle: InRecycle,
    in_recycle_err: Option<Error>,
    /// Newly switched IN channel waiting to be adopted by `Rx::poll_in`.
    next_in_rx: Option<(Arc<Mutex<Link>>, Inbound)>,
    /// Control RTS PDUs (e.g. `OUT_R1/A7`) queued while IN recycles.
    deferred_rts: VecDeque<Vec<u8>>,
    /// Latest OUT flow control ack deferred while IN recycles.
    deferred_out_ack: Option<rts::Ack>,
    /// A TsProxyMakeTunnelCall waits for a message.
    msg_pending: bool,
    shutting_down: bool,
    closed: bool,
}

struct Shared {
    tx: Mutex<Tx>,
    /// Signalled when an acknowledgment opens the window, IN recycling finishes,
    /// or on close.
    window: Condvar,
    sec: Mutex<Option<Security>>,
    dialer: ChannelDialer,
    out_link: Mutex<Arc<Mutex<Link>>>,
    pending_out_link: Mutex<Option<Arc<Mutex<Link>>>>,
}

impl Shared {
    fn shutdown_out_links(&self) {
        let out = lock(&self.out_link).clone();
        let _ = lock(&out).sock.shutdown(Shutdown::Both);
        if let Some(pending) = lock(&self.pending_out_link).take() {
            let _ = lock(&pending).sock.shutdown(Shutdown::Both);
        }
    }

    fn fail_in_recycle(&self, tx: &mut Tx, err: Error) {
        if let InRecycle::WaitA4(pending) = std::mem::replace(&mut tx.in_recycle, InRecycle::Idle) {
            let _ = lock(&pending.link).sock.shutdown(Shutdown::Both);
        }
        if let Some((pending_rx, _)) = tx.next_in_rx.take() {
            let _ = lock(&pending_rx).sock.shutdown(Shutdown::Both);
        }
        if tx.in_recycle_err.is_none() {
            tx.in_recycle_err = Some(err);
        }
        tx.closed = true;
        let _ = lock(&tx.link).sock.shutdown(Shutdown::Both);
        self.window.notify_all();
        self.shutdown_out_links();
    }

    fn maybe_start_in_recycle(self: &Arc<Self>, tx: &mut Tx) {
        if tx.closed || tx.shutting_down || !matches!(tx.in_recycle, InRecycle::Idle) {
            return;
        }
        tx.in_recycle = InRecycle::Connecting { early_a4: None };
        let pred_cookie = tx.in_cookie;
        let shared = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("rdp-gateway-in-recycle".into())
            .spawn(move || {
                let succ_cookie: Cookie = crate::crypto::random();
                let a1 = rts::in_r1_a1(&shared.dialer.vc, &pred_cookie, &succ_cookie);
                let deadline = Instant::now() + CHANNEL_RECYCLE_TIMEOUT;
                let res = shared.dialer.open_channel(
                    "RPC_IN_DATA",
                    shared.dialer.in_channel_lifetime,
                    &a1,
                    deadline,
                );
                let mut tx = lock(&shared.tx);
                match res {
                    Ok((link, inbound)) => {
                        if tx.closed {
                            let _ = lock(&link).sock.shutdown(Shutdown::Both);
                            tx.in_recycle = InRecycle::Idle;
                            return;
                        }
                        let pending = PendingIn {
                            link,
                            inbound,
                            cookie: succ_cookie,
                            lifetime_left: (shared.dialer.in_channel_lifetime as u64)
                                .saturating_sub(a1.len() as u64),
                        };
                        match std::mem::replace(&mut tx.in_recycle, InRecycle::Idle) {
                            InRecycle::Connecting { early_a4: None } => {
                                tx.in_recycle = InRecycle::WaitA4(pending);
                            }
                            InRecycle::Connecting { early_a4: Some(a4) } => {
                                if let Err(e) = shared.complete_in_recycle(&mut tx, pending, a4) {
                                    shared.fail_in_recycle(&mut tx, e);
                                }
                            }
                            _ => {
                                let _ = lock(&pending.link).sock.shutdown(Shutdown::Both);
                            }
                        }
                    }
                    Err(e) => {
                        shared.fail_in_recycle(&mut tx, e);
                    }
                }
            });
        if let Err(e) = spawned {
            self.fail_in_recycle(tx, Error::Io(e));
        }
    }

    /// Completes IN channel recycling (MS-RPCH 3.2.2.5.5): sends `IN_R1/A5` on
    /// the predecessor IN channel, switches `Tx` and error polling to the
    /// successor, closes the predecessor write side cleanly, and flushes any
    /// deferred RTS control PDUs on the successor.
    fn complete_in_recycle(&self, tx: &mut Tx, pending: PendingIn, a4: InA4) -> Result<()> {
        if tx.closed {
            let _ = lock(&pending.link).sock.shutdown(Shutdown::Both);
            return Err(closed());
        }
        let a5 = rts::in_r1_a5(&pending.cookie);
        if let Err(e) = Self::send_raw(tx, &a5) {
            let _ = lock(&pending.link).sock.shutdown(Shutdown::Both);
            return Err(e);
        }
        let old_link = std::mem::replace(&mut tx.link, pending.link.clone());
        tx.in_cookie = pending.cookie;
        tx.bytes_sent = 0;
        tx.lifetime_left = pending.lifetime_left;
        tx.last_send = Instant::now();
        if let Some(w) = a4.receive_window {
            tx.in_receive_window = w;
        }
        tx.window = tx.in_receive_window;
        if let Some(t) = a4.connection_timeout_ms {
            tx.keepalive_period = keepalive_period(t);
        }
        if let Some((unadopted, _)) = tx.next_in_rx.replace((pending.link, pending.inbound)) {
            let _ = lock(&unadopted).sock.shutdown(Shutdown::Both);
        }
        close_in_write(&old_link);

        while let Some(pdu) = tx.deferred_rts.pop_front() {
            Self::send_raw(tx, &pdu)?;
        }
        if let Some(ack) = tx.deferred_out_ack.take() {
            Self::send_raw(tx, &rts::flow_control_ack(rts::FD_OUT_PROXY, ack))?;
        }
        trace!("RPC IN channel recycled cleanly");
        self.window.notify_all();
        Ok(())
    }

    /// Sends one PDU on the IN channel.
    fn send_raw(tx: &mut Tx, pdu: &[u8]) -> Result<()> {
        if tx.closed {
            return Err(closed());
        }
        if pdu.len() as u64 > tx.lifetime_left {
            return Err(Error::ConnectionLost(
                "the RD Gateway RPC IN channel lifetime was exhausted".into(),
            ));
        }
        lock(&tx.link).send(pdu)?;
        tx.lifetime_left -= pdu.len() as u64;
        tx.last_send = Instant::now();
        Ok(())
    }

    /// Sends an RPC PDU (bind, rpc_auth_3, request) under flow control.
    fn send_rpc(tx: &mut Tx, pdu: &[u8]) -> Result<()> {
        tx.window = tx.window.saturating_sub(pdu.len() as u32);
        tx.bytes_sent += pdu.len() as u64;
        Self::send_raw(tx, pdu)
    }

    /// Sends an OUT recycling RTS PDU on the IN channel without blocking `Rx`;
    /// queues on `deferred_rts` if IN recycling must finish first.
    fn send_rts_control(self: &Arc<Self>, pdu: &[u8]) -> Result<()> {
        let mut tx = lock(&self.tx);
        if let Some(err) = tx.in_recycle_err.as_ref() {
            return Err(clone_error(err));
        }
        if tx.closed {
            return Err(closed());
        }
        if tx.lifetime_left >= pdu.len() as u64 + IN_A5_LEN {
            Self::send_raw(&mut tx, pdu)?;
            if tx.lifetime_left <= tx.recycle_margin {
                self.maybe_start_in_recycle(&mut tx);
            }
        } else {
            tx.deferred_rts.push_back(pdu.to_vec());
            self.maybe_start_in_recycle(&mut tx);
        }
        Ok(())
    }

    /// Sends an OUT flow control acknowledgment without blocking `Rx`; keeps
    /// only the newest ack if IN recycling must finish first.
    fn send_out_ack(self: &Arc<Self>, ack: rts::Ack) -> Result<()> {
        let pdu = rts::flow_control_ack(rts::FD_OUT_PROXY, ack);
        let mut tx = lock(&self.tx);
        if let Some(err) = tx.in_recycle_err.as_ref() {
            return Err(clone_error(err));
        }
        if tx.closed {
            return Err(closed());
        }
        if tx.lifetime_left >= pdu.len() as u64 + IN_A5_LEN + OUT_A7_MAX_LEN {
            Self::send_raw(&mut tx, &pdu)?;
            if tx.lifetime_left <= tx.recycle_margin {
                self.maybe_start_in_recycle(&mut tx);
            }
        } else {
            tx.deferred_out_ack = Some(ack);
            self.maybe_start_in_recycle(&mut tx);
        }
        Ok(())
    }

    /// Sends an idle Ping if due and returns the current keep-alive period.
    fn send_ping(self: &Arc<Self>) -> Result<Duration> {
        let mut tx = lock(&self.tx);
        if tx.closed {
            return Err(closed());
        }
        let period = tx.keepalive_period;
        if tx.last_send.elapsed() >= period {
            let pdu = rts::ping();
            if tx.lifetime_left >= pdu.len() as u64 + tx.control_reserve {
                Self::send_raw(&mut tx, &pdu)?;
                if tx.lifetime_left <= tx.recycle_margin {
                    self.maybe_start_in_recycle(&mut tx);
                }
            } else {
                self.maybe_start_in_recycle(&mut tx);
            }
        }
        Ok(period)
    }

    /// Makes a call: one sealed request fragment. With `wait`, waits for
    /// the inbound proxy's window and IN channel recycling; without, a full
    /// window or busy channel is an error. Returns the call id.
    fn call(self: &Arc<Self>, opnum: u16, stub: &[u8], wait: bool) -> Result<u32> {
        let len = dce::CALL_HEADER_LEN
            + stub.len()
            + (16 - stub.len() % 16) % 16
            + dce::TRAILER_LEN
            + dce::SIGNATURE_LEN;
        let mut tx = lock(&self.tx);
        if len > tx.max_xmit {
            return proto(format!("RPC request of {len} bytes"));
        }
        let until = Instant::now() + WINDOW_WAIT;
        loop {
            if let Some(err) = tx.in_recycle_err.as_ref() {
                return Err(clone_error(err));
            }
            if tx.closed {
                return Err(closed());
            }
            let lifetime_ok = tx.lifetime_left >= len as u64 + tx.control_reserve;
            if !lifetime_ok && wait {
                self.maybe_start_in_recycle(&mut tx);
            }
            let window_ok = (tx.window as usize) >= len;
            if lifetime_ok && window_ok {
                break;
            }
            let left = until.saturating_duration_since(Instant::now());
            if !wait || left.is_zero() {
                let msg = if !lifetime_ok {
                    "the RD Gateway did not finish RPC IN channel recycling"
                } else {
                    "the RD Gateway did not open its RPC receive window"
                };
                return Err(Error::ConnectionLost(msg.into()));
            }
            tx = self
                .window
                .wait_timeout(tx, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let call_id = tx.call_id;
        tx.call_id = tx.call_id.wrapping_add(1);
        let pdu = {
            let mut sec = lock(&self.sec);
            let sec = sec
                .as_mut()
                .ok_or_else(|| Error::Auth("RPC security not established".into()))?;
            sec.request(
                call_id,
                opnum,
                stub.len() as u32,
                dce::PFC_FIRST_FRAG | dce::PFC_LAST_FRAG,
                stub,
            )?
        };
        debug_assert_eq!(pdu.len(), len);
        Self::send_rpc(&mut tx, &pdu)?;
        if tx.lifetime_left <= tx.recycle_margin {
            self.maybe_start_in_recycle(&mut tx);
        }
        Ok(call_id)
    }

    fn close(&self) {
        let mut links = Vec::new();
        {
            let mut tx = lock(&self.tx);
            tx.shutting_down = true;
            tx.closed = true;
            links.push(tx.link.clone());
            if let InRecycle::WaitA4(pending) =
                std::mem::replace(&mut tx.in_recycle, InRecycle::Idle)
            {
                links.push(pending.link);
            }
            if let Some((link, _)) = tx.next_in_rx.take() {
                links.push(link);
            }
        }
        self.window.notify_all();
        for link in links {
            let _ = lock(&link).sock.shutdown(Shutdown::Both);
        }
        self.shutdown_out_links();
    }
}

/// How long the OUT channel may still deliver after the IN channel ended.
const IN_CLOSED_GRACE: Duration = Duration::from_secs(2);

struct PendingOut {
    link: Arc<Mutex<Link>>,
    inbound: Inbound,
    cookie: Cookie,
}

enum OutRecycle {
    Idle,
    /// `OUT_R1/A3` sent on successor OUT; waiting for `OUT_R1/A6` or `OUT_R2/A6`.
    WaitA6(PendingOut),
    /// `OUT_R1/A7` sent on IN; waiting for `OUT_R1/A10` on predecessor OUT.
    WaitA10(PendingOut),
    /// `OUT_R2/A7` sent on IN and `OUT_R2/C1` on successor OUT; waiting for `OUT_R2/B3`.
    WaitB3(PendingOut),
}

/// The OUT channel side: PDUs from the outbound proxy, RTS handled here.
struct Rx {
    shared: Arc<Shared>,
    out_link: Arc<Mutex<Link>>,
    out: Inbound,
    /// The IN channel's receive side: only errors and TLS records arrive.
    inn: Inbound,
    in_link: Arc<Mutex<Link>>,
    /// RPC bytes received on the current OUT channel (3.2.1.1.5.1.3).
    received: u64,
    /// Receiver AvailableWindow (3.2.1.1.5.1.2).
    available: u32,
    out_cookie: Cookie,
    out_recycle: OutRecycle,
    /// Responses unsealed while waiting for another call.
    early: VecDeque<dce::Response>,
}

impl Drop for Rx {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.out_recycle, OutRecycle::Idle) {
            OutRecycle::Idle => {}
            OutRecycle::WaitA6(p) | OutRecycle::WaitA10(p) | OutRecycle::WaitB3(p) => {
                let _ = lock(&p.link).sock.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Rx {
    fn poll_pending_in(tx: &mut Tx) -> Result<()> {
        let InRecycle::WaitA4(pending) = &mut tx.in_recycle else {
            return Ok(());
        };
        while let Ok(chunk) = pending.inbound.rx.try_recv() {
            pending
                .inbound
                .take(&pending.link, chunk)
                .map_err(|e| match e {
                    Error::ConnectionLost(_) => Error::ConnectionLost(
                        "RD Gateway closed the successor RPC IN channel".into(),
                    ),
                    e => e,
                })?;
        }
        if !pending.inbound.plain.is_empty()
            && let Some(r) = http::parse_response(&pending.inbound.plain)?
        {
            return Err(channel_error(&r));
        }
        if pending.inbound.eof {
            return Err(Error::ConnectionLost(
                "RD Gateway closed the successor RPC IN channel".into(),
            ));
        }
        Ok(())
    }

    /// Checks the IN channel without blocking: an HTTP response there is an
    /// error, its end the end of the virtual connection.
    fn poll_in(&mut self) -> Result<()> {
        {
            let mut tx = lock(&self.shared.tx);
            if let Some(err) = tx.in_recycle_err.as_ref() {
                return Err(clone_error(err));
            }
            if let Some((link, inbound)) = tx.next_in_rx.take() {
                self.in_link = link;
                self.inn = inbound;
            }
            if let Err(e) = Self::poll_pending_in(&mut tx) {
                self.shared.fail_in_recycle(&mut tx, clone_error(&e));
                return Err(e);
            }
        }
        while let Ok(chunk) = self.inn.rx.try_recv() {
            self.inn.take(&self.in_link, chunk).map_err(|e| match e {
                Error::ConnectionLost(_) => {
                    Error::ConnectionLost("RD Gateway closed the RPC IN channel".into())
                }
                e => e,
            })?;
        }
        if !self.inn.plain.is_empty()
            && let Some(r) = http::parse_response(&self.inn.plain)?
        {
            return Err(channel_error(&r));
        }
        if self.inn.eof {
            return Err(Error::ConnectionLost(
                "RD Gateway closed the RPC IN channel".into(),
            ));
        }
        Ok(())
    }

    /// Waits for OUT channel bytes, watching the IN channel. With a
    /// deadline (setup) it polls the IN channel every 50 ms.
    fn fill(&mut self, deadline: Option<Instant>) -> Result<()> {
        loop {
            if let Err(e) = self.poll_in() {
                // The IN channel ended: the reason (an RPC fault) may still be
                // on its way on the OUT channel, and it says more (RDP-81).
                if matches!(e, Error::ConnectionLost(_))
                    && !self.out.eof
                    && let Ok(chunk) = self.out.rx.recv_timeout(IN_CLOSED_GRACE)
                {
                    return self.out.take(&self.out_link, chunk);
                }
                return Err(e);
            }
            if self.out.eof {
                if let Some(err) = lock(&self.shared.tx).in_recycle_err.as_ref() {
                    return Err(clone_error(err));
                }
                return Err(closed());
            }
            let chunk = match deadline {
                None => match self.out.rx.recv() {
                    Ok(c) => c,
                    Err(_) => {
                        if let Some(err) = lock(&self.shared.tx).in_recycle_err.as_ref() {
                            return Err(clone_error(err));
                        }
                        return Err(closed());
                    }
                },
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(Error::Timeout);
                    }
                    match self
                        .out
                        .rx
                        .recv_timeout(left.min(Duration::from_millis(50)))
                    {
                        Ok(c) => c,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => {
                            if let Some(err) = lock(&self.shared.tx).in_recycle_err.as_ref() {
                                return Err(clone_error(err));
                            }
                            return Err(closed());
                        }
                    }
                }
            };
            if let Err(e) = self.out.take(&self.out_link, chunk) {
                if let Some(err) = lock(&self.shared.tx).in_recycle_err.as_ref() {
                    return Err(clone_error(err));
                }
                return Err(e);
            }
            return Ok(());
        }
    }

    /// The OUT channel response head (2.1.2.1.4): 200, then the PDU stream.
    fn out_response(&mut self, deadline: Instant) -> Result<()> {
        loop {
            if let Some(r) = http::parse_response(&self.out.plain)? {
                self.out.plain.drain(..r.head_len);
                trace!("RPC OUT channel answered HTTP {}", r.status);
                return match r.status {
                    200 => Ok(()),
                    _ => Err(channel_error(&r)),
                };
            }
            self.fill(Some(deadline))?;
        }
    }

    /// The next PDU of the OUT channel, as is.
    fn next_raw(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>> {
        loop {
            if let Some(n) = dce::pdu_len(&self.out.plain)?
                && self.out.plain.len() >= n
            {
                return Ok(self.out.plain.drain(..n).collect());
            }
            self.fill(deadline)?;
        }
    }

    /// The next RPC PDU; RTS PDUs on the way are handled here.
    fn next_rpc(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>> {
        loop {
            let pdu = self.next_raw(deadline)?;
            if pdu[2] == dce::PTYPE_RTS {
                self.on_rts(&pdu)?;
                continue;
            }
            self.consumed(pdu.len())?;
            return Ok(pdu);
        }
    }

    /// Switches `Rx` from the predecessor OUT channel to the authenticated
    /// successor and reads its `HTTP 200` response header (MS-RPCH 3.2.2.5.8,
    /// 3.2.2.5.10).
    fn switch_out_channel(&mut self, pending: PendingOut) -> Result<()> {
        let _ = lock(&self.out_link).sock.shutdown(Shutdown::Both);
        *lock(&self.shared.out_link) = pending.link.clone();
        *lock(&self.shared.pending_out_link) = None;
        lock(&self.shared.tx).deferred_out_ack = None;
        self.out_link = pending.link;
        self.out = pending.inbound;
        self.out_cookie = pending.cookie;
        self.received = 0;
        self.available = RECEIVE_WINDOW;
        self.out_response(Instant::now() + CHANNEL_RECYCLE_TIMEOUT)?;
        trace!("RPC OUT channel recycled cleanly");
        Ok(())
    }

    /// RTS PDUs outside the connection setup: flow control acknowledgments
    /// for the IN channel (3.2.1.5.1.2), IN and OUT channel recycling
    /// (3.2.1.5.3.2–.5), and pings.
    fn on_rts(&mut self, pdu: &[u8]) -> Result<()> {
        let r = Rts::parse(pdu)?;
        if let Some(ack) = r.ack() {
            let mut tx = lock(&self.shared.tx);
            if ack.channel_cookie != tx.in_cookie {
                trace!("RPC flow control ack for another channel");
                return Ok(());
            }
            tx.window = rts::sender_window(&ack, tx.bytes_sent).ok_or_else(|| {
                Error::Protocol(format!(
                    "RPC flow control ack for {} of {} bytes",
                    ack.bytes_received, tx.bytes_sent
                ))
            })?;
            self.shared.window.notify_all();
        } else if r.is_in_r1_a4() || r.is_in_r2_a4() {
            // MS-RPCH 3.2.2.5.5: IN_R1/A4 or IN_R2/A4 on the OUT channel.
            let a4 = InA4 {
                receive_window: r.receive_window(),
                connection_timeout_ms: r.connection_timeout(),
            };
            let mut tx = lock(&self.shared.tx);
            match std::mem::replace(&mut tx.in_recycle, InRecycle::Idle) {
                InRecycle::WaitA4(pending) => {
                    self.shared.complete_in_recycle(&mut tx, pending, a4)?;
                }
                InRecycle::Connecting { early_a4: None } => {
                    tx.in_recycle = InRecycle::Connecting { early_a4: Some(a4) };
                }
                state => {
                    tx.in_recycle = state;
                    return proto("unexpected IN_R1/A4 or IN_R2/A4 RTS PDU");
                }
            }
        } else if r.is_out_r1_a2() {
            // MS-RPCH 3.2.2.5.6: OUT_R1/A2 or OUT_R2/A2 on the OUT channel.
            if !matches!(self.out_recycle, OutRecycle::Idle) {
                return proto("unexpected OUT_R1/A2 RTS PDU");
            }
            let succ_cookie: Cookie = crate::crypto::random();
            let a3 = rts::out_r1_a3(
                &self.shared.dialer.vc,
                &self.out_cookie,
                &succ_cookie,
                RECEIVE_WINDOW,
            );
            let deadline = Instant::now() + CHANNEL_RECYCLE_TIMEOUT;
            let (link, inbound) = self.shared.dialer.open_channel(
                "RPC_OUT_DATA",
                OUT_RECYCLE_CONTENT_LENGTH,
                &a3,
                deadline,
            )?;
            *lock(&self.shared.pending_out_link) = Some(link.clone());
            self.out_recycle = OutRecycle::WaitA6(PendingOut {
                link,
                inbound,
                cookie: succ_cookie,
            });
        } else if r.is_out_r1_a6() {
            // MS-RPCH 3.2.2.5.7: OUT_R1/A6 -> send OUT_R1/A7 on IN channel.
            let OutRecycle::WaitA6(pending) =
                std::mem::replace(&mut self.out_recycle, OutRecycle::Idle)
            else {
                return proto("unexpected OUT_R1/A6 RTS PDU");
            };
            if let Err(e) = self
                .shared
                .send_rts_control(&rts::out_r1_a7(&pending.cookie))
            {
                self.out_recycle = OutRecycle::WaitA10(pending);
                return Err(e);
            }
            self.out_recycle = OutRecycle::WaitA10(pending);
        } else if r.is_out_r2_a6() {
            // MS-RPCH 3.2.2.5.9: OUT_R2/A6 -> send OUT_R2/A7 on IN and OUT_R2/C1 on successor OUT.
            let OutRecycle::WaitA6(pending) =
                std::mem::replace(&mut self.out_recycle, OutRecycle::Idle)
            else {
                return proto("unexpected OUT_R2/A6 RTS PDU");
            };
            if let Err(e) = self
                .shared
                .send_rts_control(&rts::out_r2_a7(&pending.cookie))
            {
                self.out_recycle = OutRecycle::WaitB3(pending);
                return Err(e);
            }
            let c1_res = lock(&pending.link).send(&rts::out_r2_c1());
            if let Err(e) = c1_res {
                self.out_recycle = OutRecycle::WaitB3(pending);
                return Err(e.into());
            }
            self.out_recycle = OutRecycle::WaitB3(pending);
        } else if r.is_out_r1_a10() {
            // MS-RPCH 3.2.2.5.8: OUT_R1/A10 -> send OUT_R1/A11 on successor OUT and switch.
            let OutRecycle::WaitA10(pending) =
                std::mem::replace(&mut self.out_recycle, OutRecycle::Idle)
            else {
                return proto("unexpected OUT_R1/A10 RTS PDU");
            };
            if let Err(e) = lock(&pending.link).send(&rts::out_r1_a11()) {
                let _ = lock(&pending.link).sock.shutdown(Shutdown::Both);
                *lock(&self.shared.pending_out_link) = None;
                return Err(e.into());
            }
            self.switch_out_channel(pending)?;
        } else if r.is_out_r2_b3() {
            // MS-RPCH 3.2.2.5.10: OUT_R2/B3 -> switch to successor OUT.
            let OutRecycle::WaitB3(pending) =
                std::mem::replace(&mut self.out_recycle, OutRecycle::Idle)
            else {
                return proto("unexpected OUT_R2/B3 RTS PDU");
            };
            self.switch_out_channel(pending)?;
        } else if r.flags & rts::FLAG_RECYCLE_CHANNEL != 0 {
            return proto(format!("unexpected recycling RTS PDU {r:?}"));
        } else if r.flags & rts::FLAG_PING == 0 {
            trace!("ignoring RTS PDU flags {:#x} {:?}", r.flags, r.commands);
        }
        Ok(())
    }

    /// Receive window bookkeeping for an RPC PDU (3.2.1.5.1.1) and the
    /// acknowledgment once half the window is used (3.2.1.4.1.1).
    fn consumed(&mut self, n: usize) -> Result<()> {
        self.received += n as u64;
        self.available = self.available.saturating_sub(n as u32);
        if self.available < RECEIVE_WINDOW / 2 {
            let ack = rts::Ack {
                bytes_received: self.received as u32,
                available_window: RECEIVE_WINDOW,
                channel_cookie: self.out_cookie,
            };
            self.shared.send_out_ack(ack)?;
            self.available = RECEIVE_WINDOW;
        }
        Ok(())
    }

    /// The next response: one kept from setup, else from the channel.
    fn next_response(&mut self, deadline: Option<Instant>) -> Result<dce::Response> {
        match self.early.pop_front() {
            Some(r) => Ok(r),
            None => self.read_response(deadline),
        }
    }

    /// Unseals the next response from the channel (or fails on a fault).
    fn read_response(&mut self, deadline: Option<Instant>) -> Result<dce::Response> {
        let mut pdu = self.next_rpc(deadline)?;
        match pdu[2] {
            dce::PTYPE_RESPONSE => {
                let mut sec = lock(&self.shared.sec);
                let sec = sec
                    .as_mut()
                    .ok_or_else(|| Error::Protocol("RPC response before the bind".into()))?;
                sec.response(&mut pdu)
            }
            dce::PTYPE_FAULT => Err(fault_error(dce::parse_fault(&pdu)?)),
            t => proto(format!("unexpected RPC PDU type {t}")),
        }
    }

    /// Makes a call during setup and collects its (fragmented) response.
    fn call(&mut self, opnum: u16, stub: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        let id = self.shared.call(opnum, stub, false)?;
        let mut stub = Vec::new();
        loop {
            let r = self.read_response(Some(deadline))?;
            if r.call_id != id {
                self.early.push_back(r);
                if self.early.len() > 64 {
                    return proto("too many RPC responses for other calls");
                }
                continue;
            }
            stub.extend_from_slice(&r.stub);
            if r.flags & dce::PFC_LAST_FRAG != 0 {
                return Ok(stub);
            }
        }
    }

    /// The DCE/RPC bind with NTLM (MS-RPCE 3.3.1.5.2): bind with the
    /// NEGOTIATE, bind_ack with the CHALLENGE, rpc_auth_3 with the
    /// AUTHENTICATE.
    fn bind(&mut self, gw: &GatewayConfig, client_name: &str, deadline: Instant) -> Result<()> {
        let (user, domain) = split_user(gw);
        // Inner DCE/RPC runs over the virtual connection behind rpcproxy.dll,
        // not directly over TLS.
        let mut ntlm = Ntlm::new(&user, &domain, &gw.password, client_name);
        let level = dce::AUTHN_LEVEL_PKT_PRIVACY;
        let bind = dce::bind(1, dce::TSPROXY, level, &ntlm.negotiate());
        Shared::send_rpc(&mut lock(&self.shared.tx), &bind)?;
        let pdu = self.next_rpc(Some(deadline))?;
        let ack = match pdu[2] {
            dce::PTYPE_BIND_ACK => dce::parse_bind_ack(&pdu)?,
            dce::PTYPE_BIND_NAK => {
                return Err(Error::Auth(format!(
                    "RD Gateway refused the RPC bind (reason {})",
                    dce::parse_bind_nak(&pdu)?
                )));
            }
            dce::PTYPE_FAULT => return Err(fault_error(dce::parse_fault(&pdu)?)),
            t => return proto(format!("RPC PDU type {t} instead of bind_ack")),
        };
        match ack.results.first() {
            Some(&(dce::RESULT_ACCEPTANCE, _)) => {}
            r => {
                return Err(Error::Unsupported(format!(
                    "RD Gateway does not offer the TsProxy RPC interface ({r:?})"
                )));
            }
        }
        let authenticate = ntlm.authenticate(&ack.token)?;
        let auth3 = dce::auth3(1, level, &authenticate);
        {
            let mut tx = lock(&self.shared.tx);
            tx.max_xmit = (ack.max_recv_frag.min(dce::MAX_FRAG) as usize).max(1024);
            tx.call_id = 2;
            Shared::send_rpc(&mut tx, &auth3)?;
        }
        trace!(
            "RPC bound to TsProxy: frag {}, header signing {}",
            ack.max_recv_frag, ack.header_sign
        );
        *lock(&self.shared.sec) = Some(Security {
            ntlm,
            level,
            header_sign: ack.header_sign,
        });
        Ok(())
    }
}

/// Runs the RPC transport setup on two connected sockets (OUT channel,
/// IN channel). `tls` false is the plain transport of the loopback tests;
/// `trusted` is a certificate the caller already accepted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open(
    out_sock: TcpStream,
    in_sock: TcpStream,
    gw: &GatewayConfig,
    tls: bool,
    target: &Target,
    deadline: Instant,
    verify: Option<&crate::client::CertificateCheck>,
    trusted: Option<Vec<u8>>,
) -> Result<Tunnel> {
    open_with_lifetime_inner(
        out_sock,
        in_sock,
        gw,
        tls,
        target,
        deadline,
        verify,
        trusted,
        IN_CHANNEL_LIFETIME,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_with_lifetime(
    out_sock: TcpStream,
    in_sock: TcpStream,
    gw: &GatewayConfig,
    tls: bool,
    target: &Target,
    deadline: Instant,
    verify: Option<&crate::client::CertificateCheck>,
    trusted: Option<Vec<u8>>,
    in_channel_lifetime: u32,
) -> Result<Tunnel> {
    open_with_lifetime_inner(
        out_sock,
        in_sock,
        gw,
        tls,
        target,
        deadline,
        verify,
        trusted,
        in_channel_lifetime,
    )
}

#[allow(clippy::too_many_arguments)]
fn open_with_lifetime_inner(
    out_sock: TcpStream,
    in_sock: TcpStream,
    gw: &GatewayConfig,
    tls: bool,
    target: &Target,
    deadline: Instant,
    verify: Option<&crate::client::CertificateCheck>,
    trusted: Option<Vec<u8>>,
    in_channel_lifetime: u32,
) -> Result<Tunnel> {
    let peer_addr = out_sock.peer_addr().ok();
    let out_rx = spawn_socket_reader(out_sock.try_clone()?);
    let in_rx = spawn_socket_reader(in_sock.try_clone()?);
    let out_link = Arc::new(Mutex::new(Link {
        sock: out_sock,
        tls: None,
    }));
    let in_link = Arc::new(Mutex::new(Link {
        sock: in_sock,
        tls: None,
    }));
    let inbound = |rx| Inbound {
        rx,
        plain: Vec::new(),
        stream: Vec::new(),
        eof: false,
    };
    let r = setup(
        (out_link.clone(), inbound(out_rx)),
        (in_link.clone(), inbound(in_rx)),
        gw,
        tls,
        target,
        deadline,
        verify,
        trusted,
        peer_addr,
        in_channel_lifetime,
    );
    if r.is_err() {
        // Ends the socket reader threads.
        let _ = lock(&out_link).sock.shutdown(Shutdown::Both);
        let _ = lock(&in_link).sock.shutdown(Shutdown::Both);
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn setup(
    (out_link, mut out_in): (Arc<Mutex<Link>>, Inbound),
    (in_link, mut in_in): (Arc<Mutex<Link>>, Inbound),
    gw: &GatewayConfig,
    tls: bool,
    target: &Target,
    deadline: Instant,
    verify: Option<&crate::client::CertificateCheck>,
    trusted: Option<Vec<u8>>,
    peer_addr: Option<SocketAddr>,
    in_channel_lifetime: u32,
) -> Result<Tunnel> {
    let budget = deadline.saturating_duration_since(Instant::now());
    let mut deadline = deadline;
    let certificate = if tls {
        let der = at(
            "RPC OUT channel",
            tls_handshake(&out_link, &mut out_in, &gw.host, deadline),
        )?;
        if trusted.as_ref() != Some(&der)
            && let Some(check) = verify
        {
            let server = crate::client::ServerCertificate {
                host: gw.host.clone(),
                port: gw.port,
                der: der.clone(),
                sha256: crate::crypto::sha256(&der),
            };
            if !(check.0)(&server) {
                return Err(Error::Auth(
                    "the gateway certificate was not trusted".into(),
                ));
            }
            deadline = Instant::now() + budget;
        }
        let in_der = at(
            "RPC IN channel",
            tls_handshake(&in_link, &mut in_in, &gw.host, deadline),
        )?;
        if in_der != der {
            return Err(Error::Auth(
                "the gateway certificate was not trusted (it differs between the RPC channels)"
                    .into(),
            ));
        }
        Some(der)
    } else {
        None
    };

    let vc: Cookie = crate::crypto::random();
    let out_cookie: Cookie = crate::crypto::random();
    let in_cookie: Cookie = crate::crypto::random();
    let association: Cookie = crate::crypto::random();
    let session = random_uuid();
    let name = target.client_name;

    // MS-RPCH 3.2.2.4.1.2: the channel requests with CONN/A1 and CONN/B1.
    let a1 = rts::conn_a1(&vc, &out_cookie, RECEIVE_WINDOW);
    at(
        "RPC OUT channel",
        http_auth(
            &out_link,
            &mut out_in,
            gw,
            name,
            certificate.as_deref(),
            "RPC_OUT_DATA",
            OUT_CONTENT_LENGTH,
            &a1,
            &session,
            deadline,
        ),
    )?;
    let b1 = rts::conn_b1(
        &vc,
        &in_cookie,
        in_channel_lifetime,
        CLIENT_KEEPALIVE,
        &association,
    );
    at(
        "RPC IN channel",
        http_auth(
            &in_link,
            &mut in_in,
            gw,
            name,
            certificate.as_deref(),
            "RPC_IN_DATA",
            in_channel_lifetime,
            &b1,
            &session,
            deadline,
        ),
    )?;

    let shared = Arc::new(Shared {
        tx: Mutex::new(Tx {
            link: in_link.clone(),
            call_id: 1,
            max_xmit: dce::MAX_FRAG as usize,
            bytes_sent: 0,
            window: 0,
            in_receive_window: 0,
            lifetime_left: (in_channel_lifetime as u64).saturating_sub(b1.len() as u64),
            control_reserve: in_control_reserve(in_channel_lifetime),
            recycle_margin: in_recycle_margin(in_channel_lifetime),
            keepalive_period: Duration::from_secs(150),
            last_send: Instant::now(),
            in_cookie,
            in_recycle: InRecycle::Idle,
            in_recycle_err: None,
            next_in_rx: None,
            deferred_rts: VecDeque::new(),
            deferred_out_ack: None,
            msg_pending: false,
            shutting_down: false,
            closed: false,
        }),
        window: Condvar::new(),
        sec: Mutex::new(None),
        dialer: ChannelDialer {
            gw: gw.clone(),
            peer_addr,
            client_name: name.to_string(),
            tls,
            certificate: certificate.clone(),
            vc,
            session,
            in_channel_lifetime,
        },
        out_link: Mutex::new(out_link.clone()),
        pending_out_link: Mutex::new(None),
    });
    let mut rx = Rx {
        shared: shared.clone(),
        out_link,
        out: out_in,
        inn: in_in,
        in_link,
        received: 0,
        available: RECEIVE_WINDOW,
        out_cookie,
        out_recycle: OutRecycle::Idle,
        early: VecDeque::new(),
    };

    // 3.2.2.5.2 to 3.2.2.5.4: HTTP 200, CONN/A3, CONN/C2.
    at("RPC OUT channel", rx.out_response(deadline))?;
    let a3 = at(
        "RPC virtual connection",
        rx.next_raw(Some(deadline)).and_then(|p| Rts::parse(&p)),
    )?;
    if !a3.is_conn_a3() {
        return at("RPC virtual connection", proto("expected CONN/A3"));
    }
    let c2 = at(
        "RPC virtual connection",
        rx.next_raw(Some(deadline)).and_then(|p| Rts::parse(&p)),
    )?;
    if !c2.is_conn_c2() {
        return at("RPC virtual connection", proto("expected CONN/C2"));
    }
    let timeout_ms = c2
        .connection_timeout()
        .or(a3.connection_timeout())
        .unwrap_or(120_000);
    {
        let mut tx = lock(&shared.tx);
        let win = c2.receive_window().unwrap_or(0);
        tx.in_receive_window = win;
        tx.window = win;
        tx.keepalive_period = keepalive_period(timeout_ms);
    }
    trace!(
        "RPC virtual connection open: in-proxy window {:?}, timeout {timeout_ms} ms",
        c2.receive_window()
    );

    at("RPC bind", rx.bind(gw, name, deadline))?;

    // MS-TSGU 3.6.4: tunnel, authorization, messages, channel, pipe.
    let created = at(
        "TsProxyCreateTunnel",
        rx.call(
            tsg::OP_CREATE_TUNNEL,
            &tsg::create_tunnel(CAPABILITIES),
            deadline,
        )
        .and_then(|s| tsg::parse_create_tunnel(&s)),
    )?;
    if created.hresult != 0 {
        return at(
            "TsProxyCreateTunnel",
            Err(refused("refused the tunnel", created.hresult)),
        );
    }
    trace!(
        "gateway tunnel {}, capabilities {:#x}",
        created.tunnel_id, created.capabilities
    );
    if let Some(m) = &created.consent {
        trace!("gateway consent message: {m}");
    }
    let tunnel = created.tunnel;

    let auth = at(
        "TsProxyAuthorizeTunnel",
        rx.call(
            tsg::OP_AUTHORIZE_TUNNEL,
            &tsg::authorize_tunnel(&tunnel, name),
            deadline,
        )
        .and_then(|s| tsg::parse_authorize_tunnel(&s)),
    )?;
    if auth.hresult != 0 {
        return at(
            "TsProxyAuthorizeTunnel",
            Err(refused("denied the tunnel", auth.hresult)),
        );
    }
    if created.capabilities & tsg::TSG_NAP_CAPABILITY_IDLE_TIMEOUT != 0
        && let Some(m) = auth.response_data.get(..4)
    {
        trace!(
            "gateway idle timeout {} minutes",
            u32::from_le_bytes([m[0], m[1], m[2], m[3]])
        );
    }
    trace!("gateway redirection flags {:?}", auth.redirection);

    let msg_call = if created.capabilities & tsg::TSG_MESSAGING_CAP_SERVICE_MSG != 0 {
        let stub = tsg::make_tunnel_call(&tunnel, tsg::TSG_TUNNEL_CALL_ASYNC_MSG_REQUEST);
        let id = at(
            "TsProxyMakeTunnelCall",
            shared.call(tsg::OP_MAKE_TUNNEL_CALL, &stub, false),
        )?;
        lock(&shared.tx).msg_pending = true;
        Some(id)
    } else {
        None
    };

    let (hresult, channel, channel_id) = at(
        "TsProxyCreateChannel",
        rx.call(
            tsg::OP_CREATE_CHANNEL,
            &tsg::create_channel(&tunnel, target.host, target.port),
            deadline,
        )
        .and_then(|s| tsg::parse_create_channel(&s)),
    )?;
    if hresult != 0 {
        return at(
            "TsProxyCreateChannel",
            Err(refused(
                &format!("refused the channel to {}:{}", target.host, target.port),
                hresult,
            )),
        );
    }
    trace!("gateway channel {channel_id} open");

    let pipe_call = at(
        "TsProxySetupReceivePipe",
        shared.call(
            tsg::OP_SETUP_RECEIVE_PIPE,
            &tsg::setup_receive_pipe(&channel),
            false,
        ),
    )?;

    let period = lock(&shared.tx).keepalive_period;
    let stop = keepalive(shared.clone(), period);
    let chunk = {
        let tx = lock(&shared.tx);
        let max_in_pdu = (in_channel_lifetime as usize)
            .saturating_sub(128 + in_control_reserve(in_channel_lifetime) as usize);
        tx.max_xmit
            .min((max_in_pdu / 2).max(SEND_OVERHEAD + 64))
            .saturating_sub(SEND_OVERHEAD)
            .clamp(1, tsg::SEND_MAX)
    };
    Ok(Tunnel {
        stream: GatewayStream::Rpc(RpcStream {
            shared: shared.clone(),
            tunnel,
            channel,
            chunk,
            stop: Some(stop),
            closed: false,
        }),
        reader: GatewayReader::Rpc(Box::new(RpcReader {
            rx,
            tunnel,
            pipe_call,
            msg_call,
            partial: HashMap::new(),
            out: Vec::new(),
            pos: 0,
            done: false,
        })),
        certificate,
    })
}

/// Sends a Ping on the IN channel when nothing else went out for `period`
/// (MS-RPCH 3.2.2.6.1). Ends when the returned sender is dropped.
fn keepalive(shared: Arc<Shared>, mut period: Duration) -> Sender<()> {
    let (stop, rx) = channel::<()>();
    let spawned = std::thread::Builder::new()
        .name("rdp-gateway-keepalive".into())
        .spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(period) {
                match shared.send_ping() {
                    Ok(next) => period = next,
                    Err(_) => return,
                }
            }
        });
    if spawned.is_err() {
        trace!("no keep-alive thread for the RPC IN channel");
    }
    stop
}

/// The write half: RDP bytes go out in TsProxySendToServer calls.
pub struct RpcStream {
    shared: Arc<Shared>,
    tunnel: Handle,
    channel: Handle,
    /// The most data one call carries.
    chunk: usize,
    stop: Option<Sender<()>>,
    closed: bool,
}

fn io_error(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        Error::ConnectionLost(m) => io::Error::new(io::ErrorKind::ConnectionAborted, m),
        e => io::Error::other(e.to_string()),
    }
}

impl Write for RpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(buf)])
    }

    /// TLS writes come as several slices; they share one call.
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut data = Vec::new();
        for b in bufs {
            let take = b.len().min(self.chunk - data.len());
            data.extend_from_slice(&b[..take]);
            if data.len() == self.chunk {
                break;
            }
        }
        if data.is_empty() {
            return Ok(0);
        }
        let stub = tsg::send_to_server(&self.channel, &data);
        self.shared
            .call(tsg::OP_SEND_TO_SERVER, &stub, true)
            .map_err(io_error)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ByteStream for RpcStream {
    /// Cancels the message call and closes the channel and the tunnel
    /// (MS-TSGU 3.6.4, best effort, without waiting), then both sockets.
    fn shutdown(&mut self) {
        if !self.closed {
            self.closed = true;
            self.stop = None;
            let pending = {
                let mut tx = lock(&self.shared.tx);
                tx.shutting_down = true;
                tx.msg_pending
            };
            if pending {
                let stub =
                    tsg::make_tunnel_call(&self.tunnel, tsg::TSG_TUNNEL_CANCEL_ASYNC_MSG_REQUEST);
                let _ = self.shared.call(tsg::OP_MAKE_TUNNEL_CALL, &stub, false);
            }
            let _ = self
                .shared
                .call(tsg::OP_CLOSE_CHANNEL, &tsg::close(&self.channel), false);
            let _ = self
                .shared
                .call(tsg::OP_CLOSE_TUNNEL, &tsg::close(&self.tunnel), false);
        }
        self.shared.close();
    }
}

/// The read half: blocking reads return the RDP bytes of the receive
/// pipe's responses; Ok(0) after its final response or when the gateway
/// closed the connection.
pub struct RpcReader {
    rx: Rx,
    tunnel: Handle,
    pipe_call: u32,
    msg_call: Option<u32>,
    /// Stubs of fragmented responses to other calls.
    partial: HashMap<u32, Vec<u8>>,
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

impl RpcReader {
    fn step(&mut self) -> Result<()> {
        let r = self.rx.next_response(None)?;
        if r.call_id == self.pipe_call {
            if r.flags & dce::PFC_LAST_FRAG != 0 {
                let code = tsg::parse_return(&r.stub).unwrap_or(0);
                trace!(
                    "gateway closed the channel: {} ({code:#x})",
                    super::packets::error_name(code)
                );
                self.done = true;
            } else {
                self.out = r.stub;
                self.pos = 0;
            }
            return Ok(());
        }
        let stub = {
            let part = self.partial.entry(r.call_id).or_default();
            part.extend_from_slice(&r.stub);
            if r.flags & dce::PFC_LAST_FRAG == 0 {
                if self.partial.len() > 64 {
                    return proto("too many unfinished RPC responses");
                }
                return Ok(());
            }
            self.partial.remove(&r.call_id).unwrap_or_default()
        };
        if Some(r.call_id) == self.msg_call {
            return self.on_message(&stub);
        }
        // TsProxySendToServer (and close) results.
        let code = tsg::parse_return(&stub)?;
        if code != 0 {
            return Err(Error::Protocol(format!(
                "RD Gateway could not pass data on: {} ({code:#x})",
                super::packets::error_name(code)
            )));
        }
        Ok(())
    }

    /// An administrative message (MS-TSGU 3.6.4 data transfer step 3):
    /// logged, and the next one asked for.
    fn on_message(&mut self, stub: &[u8]) -> Result<()> {
        self.msg_call = None;
        lock(&self.rx.shared.tx).msg_pending = false;
        let (hresult, message) = tsg::parse_make_tunnel_call(stub)?;
        if hresult != 0 {
            trace!("gateway message call ended: {hresult:#x}");
            return Ok(());
        }
        match message {
            Some((tsg::TSG_ASYNC_MESSAGE_REAUTH, _)) => {
                trace!("gateway asks to reauthenticate; not supported over RPC")
            }
            Some((_, text)) => trace!("gateway message: {text}"),
            None => {}
        }
        let stub = tsg::make_tunnel_call(&self.tunnel, tsg::TSG_TUNNEL_CALL_ASYNC_MSG_REQUEST);
        // Never waits here: this thread processes the acknowledgments.
        if let Ok(id) = self.rx.shared.call(tsg::OP_MAKE_TUNNEL_CALL, &stub, false) {
            self.msg_call = Some(id);
            lock(&self.rx.shared.tx).msg_pending = true;
        }
        Ok(())
    }
}

impl Read for RpcReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.out.len() {
                let n = buf.len().min(self.out.len() - self.pos);
                buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            match self.step() {
                Ok(()) => {}
                Err(Error::ConnectionLost(m)) => {
                    trace!("RD Gateway RPC stream ended: {m}");
                    self.done = true;
                }
                Err(e) => {
                    self.done = true;
                    self.rx.shared.close();
                    return Err(io_error(e));
                }
            }
        }
    }
}
