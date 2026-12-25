//! Connection sequence (MS-RDPBCGR 1.3.1.1) and the session loop.

use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};

use crate::autodetect::{AutoDetect, NetworkCharacteristics};
use crate::channel::{self, ChannelOut, Slot, StaticChannel};
use crate::codec;
use crate::compress::{Compression, Decompressor};
use crate::credssp;
use crate::crypto::sha256;
use crate::der;
use crate::error::{Error, Result, proto};
use crate::fastpath::{self, Reassembler};
use crate::framebuffer::{Damage, Framebuffer};
use crate::gateway;
use crate::gcc;
use crate::input::{InputEvent, fastpath_input};
use crate::mcs::{self, DomainPdu};
use crate::multitransport::{self, InitiateRequest, Tunnel, TunnelEvent, UdpState, UdpStats};
use crate::pdu::{self, AutoReconnectCookie, DemandActive, SaveSessionInfo};
use crate::pointer::{PointerCache, PointerUpdate};
use crate::progress::{ConnectStep, report};
use crate::redirect::{self, Redirection};
use crate::security::{self, StandardSecurity};
use crate::trace;
use crate::transport::{Frame, Framer};
use crate::x224;

/// The RDP server's TLS certificate, shown to the caller before any
/// credentials are sent (CredSSP runs only after the check passes). Under
/// Standard RDP Security (no TLS) it is the certificate of the Server
/// Security Data instead (MS-RDPBCGR 2.2.1.4.3.1), checked before the
/// Client Info PDU carries the credentials.
#[derive(Debug, Clone)]
pub struct ServerCertificate {
    pub host: String,
    pub port: u16,
    /// The end-entity certificate, DER; under Standard RDP Security the
    /// SERVER_CERTIFICATE structure (a proprietary certificate or an X.509
    /// chain).
    pub der: Vec<u8>,
    pub sha256: [u8; 32],
}

impl ServerCertificate {
    /// "AB:CD:…" over the SHA-256 of the certificate.
    pub fn fingerprint(&self) -> String {
        self.sha256
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// Decides whether a server certificate is trusted. It may block, for
/// example to ask the user; the connection's step deadline restarts after it.
#[derive(Clone)]
pub struct CertificateCheck(pub std::sync::Arc<dyn Fn(&ServerCertificate) -> bool + Send + Sync>);

/// A byte stream opened by a [`Connector`]: the write side, and the read
/// side, read on a thread of its own with blocking reads (Ok(0) is the end
/// of the stream). Shutting the write side down must end a blocking read.
pub struct ConnectorStream {
    pub write: Box<dyn crate::transport::ByteStream>,
    pub read: Box<dyn std::io::Read + Send>,
}

/// Opens the byte stream to `host:port` itself, instead of a TCP
/// connection: an SSH jump host, a proxy. Called with the deadline of the
/// connection step, on the connecting thread, once per attempt (a
/// redirection or a reconnect calls it again). The RDP connection runs on
/// top unchanged (X.224, TLS, NLA), so the server certificate is still
/// checked end to end. Not combined with a gateway; no UDP transport is
/// offered over it.
/// What a [`Connector`] calls: host, port and deadline to a stream.
type OpenFn = dyn Fn(&str, u16, Instant) -> Result<ConnectorStream> + Send + Sync;

#[derive(Clone)]
pub struct Connector {
    open: std::sync::Arc<OpenFn>,
    /// What the stream goes through, for progress and messages
    /// ("ops@bastion").
    pub label: String,
}

impl Connector {
    pub fn new(
        label: impl Into<String>,
        open: impl Fn(&str, u16, Instant) -> Result<ConnectorStream> + Send + Sync + 'static,
    ) -> Connector {
        Connector {
            open: std::sync::Arc::new(open),
            label: label.into(),
        }
    }

    /// Opens the stream to `host:port`.
    pub fn open(&self, host: &str, port: u16, deadline: Instant) -> Result<ConnectorStream> {
        (self.open)(host, port, deadline)
    }
}

#[derive(Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: String,
    pub password: String,
    pub width: u16,
    pub height: u16,
    pub client_name: String,
    /// The client keyboard (layout, type, IME) the session is set up for
    /// (MS-RDPBCGR 2.2.1.3.2, 2.2.7.1.6); US English by default.
    pub keyboard: crate::KeyboardInfo,
    /// Desktop scale in percent (100..=500), like Windows' display scaling.
    pub scale: u32,
    /// Bound on every step of the connection sequence.
    pub timeout: Duration,
    /// Resume a disconnected session with this cookie (MS-RDPBCGR 5.5) instead
    /// of a new logon. Take it from [`Client::auto_reconnect_cookie`] of the
    /// session that dropped. The credentials are still sent: the server falls
    /// back to them if it rejects the cookie (3.3.5.3.11).
    pub auto_reconnect: Option<AutoReconnectCookie>,
    /// Colour depth: 15, 16, 24 or 32 bits per pixel.
    pub color_depth: u16,
    /// Connection speed hint for the server.
    pub connection_type: crate::ConnectionType,
    /// Desktop features (wallpaper, font smoothing, …); fixed at logon.
    pub experience: crate::Experience,
    /// Checks the server certificate before credentials are sent. None
    /// accepts any certificate (the fingerprint is still traced).
    pub verify_certificate: Option<CertificateCheck>,
    /// Connect through this RD Gateway (MS-TSGU); None connects directly.
    pub gateway: Option<crate::gateway::GatewayConfig>,
    /// Open the byte stream with this instead of TCP (an SSH jump host);
    /// None connects directly. Not combined with `gateway`.
    pub connector: Option<Connector>,
    /// Highest bulk compression type to advertise (MS-RDPBCGR 3.1.8).
    pub compression: Compression,
    /// Bitmap updates (default) or the graphics pipeline (MS-RDPEGFX).
    pub graphics: crate::Graphics,
    /// H.264 decoder for AVC420 with [`crate::Graphics::Gfx`]; without one
    /// (or if it returns `None`) the client advertises AVC as disabled.
    pub h264: Option<crate::H264Factory>,
    /// Video redirection: offer Video Optimized Remoting (MS-RDPEVOR) and
    /// geometry tracking (MS-RDPEGT), so the server can send video it
    /// detects as an H.264 stream placed over the picture. Offered only with
    /// [`crate::Graphics::Gfx`] and a working H.264 decoder (MS-RDPEVOR 1.5).
    pub video: bool,
    /// Several monitors (MS-RDPBCGR 2.2.1.3.6); empty is one monitor of
    /// `width` x `height`. When set, the desktop is their bounding box and
    /// `width`/`height` are not used.
    pub monitors: Vec<crate::Monitor>,
    /// Security package for NLA (MS-CSSP), for example Kerberos through the
    /// platform; None uses the crate's own NTLMv2.
    pub auth: Option<crate::AuthFactory>,
    /// Connect as told by a Server Redirection PDU (MS-RDPBCGR 3.2.5.13):
    /// its target, routing token, credentials and session id. Set by
    /// [`Client::connect_with`] between hops and by
    /// [`Client::follow_redirection`] after activation; set it yourself from
    /// [`Client::redirection`] to reconnect with an LB_NOREDIRECT routing token.
    pub redirection: Option<Redirection>,
    /// Server redirections already followed to get here, counted against
    /// [`redirect::MAX_REDIRECTS`] across connect-time and mid-session hops.
    /// 0 for a new connection; set by the redirection code.
    pub redirects: usize,
    /// RemoteApp mode (MS-RDPERP): start this program in seamless windows
    /// instead of a desktop. The client opens the `rail` channel itself;
    /// [`Client::rail`] gives its handle.
    pub remote_app: Option<crate::RemoteApp>,
    /// Advertise surface commands with RemoteFX and NSCodec (MS-RDPBCGR
    /// 2.2.9.2, MS-RDPRFX). With [`crate::Graphics::Gfx`] too, the server
    /// picks; it prefers the graphics pipeline. Off by default: a Windows
    /// server failed its graphics encoding with it (0x112F) or dropped the
    /// connection after a reactivation; not yet proven against servers.
    pub surface_commands: bool,
    /// Directory for client licenses and the client hardware id
    /// (MS-RDPELE 3.3.1.8, 3.3.1.9); None keeps nothing on disk.
    pub license_store: Option<std::path::PathBuf>,
    /// Advertise drawing orders, glyph, brush, offscreen and bitmap caches
    /// (MS-RDPEGDI). Off (the default, until proven against servers), the
    /// server sends bitmap updates only.
    pub drawing_orders: bool,
    /// Directory of the persistent bitmap cache (MS-RDPEGDI 3.2.1.4), one
    /// per server; None keeps no bitmaps between sessions.
    pub bitmap_cache_dir: Option<std::path::PathBuf>,
    /// Told each step of the connection sequence as it starts (for a
    /// progress display); None reports nothing.
    pub progress: Option<crate::progress::ConnectProgress>,
    /// Allow Standard RDP Security (MS-RDPBCGR 5.3: RC4, no TLS, no server
    /// authentication beyond trust on first use of its key) when the
    /// server offers nothing better. Off by default: such a server is
    /// refused with [`security::LEGACY_REFUSED`]. TLS is still preferred
    /// when it is on; it is never chosen on its own.
    pub legacy_security: bool,
    /// Join a shared desktop from an invitation (Desktop Sharing, a shadow
    /// session; MS-RA 2.2.7.2): TLS without NLA, the invitation's fields in
    /// the Client Info and, if set, a Preconnection PDU first (MS-RDPEPS).
    /// `host`/`port` are a listener of the invitation; `username` is the
    /// name the sharer shows. Open the `encomsp` channel
    /// ([`crate::multiparty`]) to see and change the control level.
    pub assistance: Option<crate::AssistanceLogon>,
    /// Offer a UDP transport for the dynamic channels (MS-RDPBCGR 2.2.15,
    /// MS-RDPEMT, MS-RDPEUDP). Only on a direct connection to a server
    /// that takes extended client data and does Soft-Sync; any failure
    /// while setting it up keeps the session on TCP. Off by default, until
    /// proven against servers.
    pub multitransport: bool,
    /// Offer NLA (CredSSP, PROTOCOL_HYBRID and PROTOCOL_HYBRID_EX) next to
    /// TLS, as every Windows client does. On by default; off, only TLS is
    /// offered and the password goes in the Client Info PDU (tests of a
    /// server's TLS-only path).
    pub nla: bool,
    /// Connect to the server's administrative/console session (`/admin`,
    /// MS-RDPBCGR 2.2.1.3.5): sets `REDIRECTED_SESSIONID_FIELD_VALID` with
    /// `RedirectedSessionID = 0` in `TS_UD_CS_CLUSTER` and skips server
    /// redirection hops.
    pub admin_console: bool,
    /// Initial program to launch instead of the default desktop shell
    /// (MS-RDPBCGR 2.2.1.11.1.1 `AlternateShell`). Ignored in RemoteApp
    /// mode ([`Config::remote_app`]).
    pub alternate_shell: Option<String>,
    /// Initial working directory for [`Config::alternate_shell`]
    /// (MS-RDPBCGR 2.2.1.11.1.1 `WorkingDir`). Ignored in RemoteApp mode.
    pub working_dir: Option<String>,
}

impl Config {
    pub fn new(host: &str, username: &str, password: &str) -> Self {
        Self {
            host: host.into(),
            port: 3389,
            username: username.into(),
            domain: String::new(),
            password: password.into(),
            width: 1280,
            height: 800,
            client_name: "RDP-RS".into(),
            keyboard: crate::KeyboardInfo::default(),
            scale: 100,
            timeout: Duration::from_secs(20),
            auto_reconnect: None,
            color_depth: 32,
            connection_type: crate::ConnectionType::Lan,
            experience: crate::Experience::default(),
            verify_certificate: None,
            gateway: None,
            connector: None,
            compression: Compression::Off,
            graphics: crate::Graphics::Bitmap,
            h264: None,
            video: false,
            monitors: Vec::new(),
            auth: None,
            redirection: None,
            redirects: 0,
            remote_app: None,
            surface_commands: false,
            license_store: None,
            drawing_orders: false,
            bitmap_cache_dir: None,
            progress: None,
            legacy_security: false,
            assistance: None,
            multitransport: false,
            nla: true,
            admin_console: false,
            alternate_shell: None,
            working_dir: None,
        }
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        if let Some(gw) = &mut self.gateway {
            gw.zeroize_secrets();
        }
        if let Some(a) = &mut self.assistance
            && let Some(p) = &mut a.password
        {
            p.zeroize();
        }
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Passwords and callbacks never leak through debug output.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"<redacted>")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("client_name", &self.client_name)
            .field("keyboard", &self.keyboard)
            .field("scale", &self.scale)
            .field("timeout", &self.timeout)
            .field("auto_reconnect", &self.auto_reconnect)
            .field("color_depth", &self.color_depth)
            .field("connection_type", &self.connection_type)
            .field("experience", &self.experience)
            .field(
                "verify_certificate",
                &self.verify_certificate.as_ref().map(|_| "<fn>"),
            )
            .field("gateway", &self.gateway)
            .field("connector", &self.connector.as_ref().map(|c| &c.label))
            .field("compression", &self.compression)
            .field("graphics", &self.graphics)
            .field("h264", &self.h264.as_ref().map(|_| "<factory>"))
            .field("video", &self.video)
            .field("monitors", &self.monitors)
            .field("auth", &self.auth.as_ref().map(|_| "<factory>"))
            .field("redirection", &self.redirection)
            .field("redirects", &self.redirects)
            .field("remote_app", &self.remote_app)
            .field("surface_commands", &self.surface_commands)
            .field("license_store", &self.license_store)
            .field("drawing_orders", &self.drawing_orders)
            .field("bitmap_cache_dir", &self.bitmap_cache_dir)
            .field("progress", &self.progress.as_ref().map(|_| "<fn>"))
            .field("legacy_security", &self.legacy_security)
            .field(
                "assistance",
                &self.assistance.as_ref().map(|_| "<redacted>"),
            )
            .field("multitransport", &self.multitransport)
            .field("admin_console", &self.admin_console)
            .field("alternate_shell", &self.alternate_shell)
            .field("working_dir", &self.working_dir)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    /// The negotiated protocol (2.2.1.2.1); `x224::PROTOCOL_RDP` (0) is
    /// Standard RDP Security.
    pub protocol: u32,
    /// SHA-256 of the TLS certificate, or of the Server Security Data
    /// certificate under Standard RDP Security.
    pub certificate_sha256: [u8; 32],
    /// The server's encryptionMethod and encryptionLevel under Standard RDP
    /// Security (2.2.1.4.3); 0 with TLS.
    pub encryption_method: u32,
    pub encryption_level: u32,
    /// SHA-256 of the RD Gateway's TLS certificate, when connected through one.
    pub gateway_certificate_sha256: Option<[u8; 32]>,
    pub server_rdp_version: u32,
    pub width: u16,
    pub height: u16,
    pub bpp: u16,
    /// inputFlags of the server's Input Capability Set (MS-RDPBCGR
    /// 2.2.7.1.6); 0 when it sent none.
    pub input_flags: u16,
}

impl ConnectionInfo {
    /// The server takes Unicode keyboard events (INPUT_FLAG_UNICODE); without
    /// it [`crate::InputEvent::Unicode`] MUST NOT be sent.
    pub fn unicode_input(&self) -> bool {
        self.input_flags & crate::input::INPUT_FLAG_UNICODE != 0
    }
}

#[derive(Debug, Default)]
pub struct PollOutcome {
    /// At least one bitmap was drawn.
    pub updated: bool,
    /// Framebuffer rectangles changed during this poll.
    pub damage: Vec<Damage>,
    /// The desktop size changed (reactivation); the framebuffer was reallocated.
    pub resized: bool,
    /// The session ended.
    pub closed: Option<CloseReason>,
    /// The latest cursor change during this poll.
    pub pointer: Option<PointerUpdate>,
    /// The server's latest Monitor Layout PDU (2.2.12.1) during this poll.
    pub monitors: Option<Vec<crate::Monitor>>,
    /// RemoteApp window and channel events, in order (MS-RDPERP).
    pub rail: Vec<crate::RailEvent>,
    /// The server sent a new Network Characteristics Result (MS-RDPBCGR
    /// 2.2.14.1.5); the merged values so far.
    pub network: Option<NetworkCharacteristics>,
}

impl PollOutcome {
    /// Whether the caller has something to show or handle.
    fn has_news(&self) -> bool {
        self.updated
            || self.resized
            || self.closed.is_some()
            || self.pointer.is_some()
            || self.monitors.is_some()
            || self.network.is_some()
            || !self.damage.is_empty()
            || !self.rail.is_empty()
    }
}

/// The longest wait for server data within one [`Client::poll`]: the virtual
/// channels' own work (audio, file transfers, the UDP tunnel) runs between.
const POLL_STEP: Duration = Duration::from_millis(2);

/// What [`Client::stats`] reports.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ClientStats {
    /// Bytes received and sent on the connection (TLS records included),
    /// the UDP transport's datagrams included.
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// The graphics pipeline's statistics, in [`crate::Graphics::Gfx`] mode.
    pub gfx: Option<crate::gfx::GfxStats>,
    /// The UDP transport (MS-RDPEMT): whether the session uses it.
    pub udp: UdpStats,
}

/// Why a session ended, and whether an auto-reconnect (MS-RDPBCGR 5.5) fits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseReason {
    /// Human-readable cause, including the server's error info if any.
    pub text: String,
    /// True for a network drop: the transport ended (TCP reset, EOF, TLS
    /// close) and the server sent no Set Error Info code (2.2.5.1.1). False
    /// when the server ended the session itself: an MCS Disconnect Provider
    /// Ultimatum, or any nonzero error info (logoff, admin disconnect, idle
    /// timeout, another connection took the session, shutdown, licensing or
    /// protocol errors). Every defined code describes a deliberate end or a
    /// server-side failure that a reconnect cannot cure.
    pub reconnectable: bool,
    /// The last Set Error Info code (0 = none).
    pub error_info: u32,
}

impl std::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// How the connection ended, before the error info is weighed.
enum CloseCause<'a> {
    /// Transport EOF or reset without an RDP-level goodbye.
    Transport(&'a str),
    /// MCS Disconnect Provider Ultimatum from the server.
    Ultimatum(&'a str),
}

/// How long a heartbeat-sending server may stay silent before the connection
/// counts as dropped: `reconnect` missed periods (MS-RDPBCGR 2.2.16.1).
fn silence_limit(hb: pdu::Heartbeat) -> Option<Duration> {
    if hb.period == 0 || hb.reconnect == 0 {
        return None;
    }
    Some(Duration::from_secs(hb.period as u64 * hb.reconnect as u64))
}

fn close_reason(cause: CloseCause, error_info: u32) -> CloseReason {
    let (base, transport) = match cause {
        CloseCause::Transport(m) => (m, true),
        CloseCause::Ultimatum(m) => (m, false),
    };
    let text = if error_info != 0 {
        format!(
            "{base} (error info {error_info:#x}: {})",
            pdu::error_info_name(error_info)
        )
    } else {
        base.to_string()
    };
    CloseReason {
        text,
        reconnectable: transport && error_info == 0,
        error_info,
    }
}

pub struct Client {
    f: Framer,
    user_id: u16,
    io_channel: u16,
    share_id: u32,
    keyboard: crate::KeyboardInfo,
    color_depth: u16,
    fb: Framebuffer,
    fastpath: Reassembler,
    /// Server-to-client bulk decompression of slow-path and fast-path data.
    bulk: Decompressor,
    /// A separate history for channel data a server compresses although
    /// the client did not offer it (RDP-69); normally unused.
    channel_bulk: Decompressor,
    info: ConnectionInfo,
    active: bool,
    last_error_info: u32,
    /// Heartbeat settings from the server (if it sends them), and when data
    /// last arrived: a silent connection is a dropped one.
    heartbeat: Option<pdu::Heartbeat>,
    last_seen: Instant,
    channels: Vec<Slot>,
    pointers: PointerCache,
    arc_cookie: Option<AutoReconnectCookie>,
    /// Graphics pipeline output, when [`Config::graphics`] asks for it.
    gfx: Option<crate::gfx::GfxHandle>,
    /// The server's monitor layout (2.2.12.1); empty until it sends one.
    monitor_layout: Vec<crate::Monitor>,
    /// The last Server Redirection PDU that was not followed here.
    redirection: Option<Redirection>,
    /// RemoteApp window model, when [`Config::remote_app`] is set.
    rail: Option<crate::RailHandle>,
    /// The MCS message channel (2.2.1.4.5), if the server opened one.
    message_channel: Option<u16>,
    /// Network auto-detection answers and results (2.2.14).
    autodetect: AutoDetect,
    /// The server this connection reached; a redirection without a target
    /// goes back to it (1.3.8).
    host: String,
    /// The session ended for a Server Redirection PDU to follow (3.2.5.13).
    follow: bool,
    /// Surface command state, when [`Config::surface_commands`] is set.
    surface: Option<crate::surfcmd::SurfaceCommands>,
    /// Drawing orders and their caches, when [`Config::drawing_orders`] is set.
    orders: Option<Box<crate::orders::Orders>>,
    /// Standard RDP Security, when [`Config::legacy_security`] let the
    /// connection use it.
    sec: Sec,
    /// The UDP side channel and its bookkeeping (MS-RDPEMT).
    udp: Udp,
}

/// The session's multitransport state.
struct Udp {
    /// Client Multitransport Channel Data was sent.
    offered: bool,
    /// The server's Multitransport Channel Data flags (2.2.1.4.6).
    server_flags: u32,
    state: UdpState,
    /// Dynamic channels on the tunnel, as of the last poll.
    channels: usize,
    tunnel: Option<Tunnel>,
    /// Why setting it up failed.
    failure: Option<String>,
    /// The main connection's certificate: the tunnel's TLS must present it.
    certificate: Vec<u8>,
}

impl Udp {
    /// Not offered.
    fn off() -> Udp {
        Udp {
            offered: false,
            server_flags: 0,
            state: UdpState::Off,
            channels: 0,
            tunnel: None,
            failure: None,
            certificate: Vec::new(),
        }
    }
}

/// The Standard RDP Security state of a connection that runs it (5.3);
/// None under TLS.
type Sec = Option<Box<StandardSecurity>>;

/// Connection-sequence traffic that is not the I/O channel PDU being waited
/// for: virtual channel data kept for the session, and message channel PDUs
/// (connect-time auto-detection, 2.2.14) answered on the spot.
struct EarlyIo {
    queued: Vec<(u16, Vec<u8>)>,
    user_id: u16,
    message_channel: Option<u16>,
    autodetect: AutoDetect,
    sec: Sec,
    /// Initiate Multitransport Requests (2.2.15.1), started once the
    /// session exists.
    multitransport: Vec<InitiateRequest>,
}

impl EarlyIo {
    /// Handles one PDU that is not for the I/O channel.
    fn take(&mut self, f: &mut Framer, channel: u16, data: &[u8]) -> Result<()> {
        if Some(channel) == self.message_channel {
            match multitransport::parse_initiate_request(data) {
                Ok(Some(req)) => {
                    self.multitransport.push(req);
                    return Ok(());
                }
                Ok(None) => {}
                Err(e) => {
                    trace!("multitransport request ignored: {e}");
                    return Ok(());
                }
            }
            if let Some(rsp) = self.autodetect.on_pdu(data, Instant::now()) {
                send_io_headed(f, &mut self.sec, self.user_id, channel, &rsp)?;
            }
            return Ok(());
        }
        trace!(
            "channel {channel}: {} bytes before activation, queued",
            data.len()
        );
        self.queued.push((channel, data.to_vec()));
        Ok(())
    }
}

/// One connection attempt's end: a session, or a redirection to follow
/// with the channel handlers, which have not seen any traffic yet.
enum Hop {
    Done(Box<Client>),
    /// The redirection, the host that sent it, and the handlers.
    Redirect(Box<Redirection>, String, Vec<Box<dyn StaticChannel>>),
}

/// Opens TCP (or the gateway tunnel) to the first reachable host: the
/// redirection's targets, else `cfg.host`. Returns the host it reached.
fn open(cfg: &Config, deadline: Instant) -> Result<(Framer, Option<[u8; 32]>, String)> {
    let mut hosts = if cfg.admin_console {
        Vec::new()
    } else {
        cfg.redirection
            .as_ref()
            .map(Redirection::targets)
            .unwrap_or_default()
    };
    if hosts.is_empty() {
        hosts.push(cfg.host.clone());
    }
    let progress = cfg.progress.as_ref();
    if cfg.gateway.is_some() && cfg.connector.is_some() {
        return Err(Error::Protocol(
            "a gateway and a connector cannot be combined".into(),
        ));
    }
    if let Some(c) = &cfg.connector {
        // The connector resolves and reaches the host itself; the first
        // host it opens wins, as with TCP.
        let mut last = None;
        for host in hosts {
            report(progress, ConnectStep::Connector);
            match c.open(&host, cfg.port, deadline) {
                Ok(s) => return Ok((Framer::over(s.write, s.read), None, host)),
                Err(e) => {
                    trace!("connector cannot reach {host}:{}: {e}", cfg.port);
                    last = Some(e);
                }
            }
        }
        return Err(last.unwrap_or_else(|| Error::Protocol("no host to connect to".into())));
    }
    if let Some(gw) = &cfg.gateway {
        // The gateway resolves and reaches the host itself.
        report(progress, ConnectStep::Gateway);
        let host = hosts.swap_remove(0);
        let verify = cfg.verify_certificate.as_ref();
        let t = gateway::connect(gw, &host, cfg.port, &cfg.client_name, deadline, verify)?;
        let cert = t.certificate.as_deref().map(sha256);
        let f = Framer::over(Box::new(t.stream), Box::new(t.reader));
        return Ok((f, cert, host));
    }
    let mut last = None;
    for host in hosts {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        report(progress, ConnectStep::Resolving);
        let addrs: Vec<std::net::SocketAddr> = match (host.as_str(), cfg.port).to_socket_addrs() {
            Ok(a) => a.collect(),
            Err(e) => {
                trace!("cannot reach {host}:{}: {e}", cfg.port);
                last = Some(e.into());
                continue;
            }
        };
        if addrs.is_empty() {
            let e = Error::Protocol(format!("cannot resolve {host}"));
            trace!("cannot reach {host}:{}: {e}", cfg.port);
            last = Some(e);
            continue;
        }
        report(progress, ConnectStep::Tcp);
        match crate::transport::connect_addrs(&addrs, deadline) {
            Ok(sock) => return Ok((Framer::new(sock), None, host)),
            Err(Error::Timeout) => return Err(Error::Timeout),
            Err(e) => {
                trace!("cannot reach {host}:{}: {e}", cfg.port);
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| Error::Protocol("no host to connect to".into())))
}

/// Adds the graphics channel to the `drdynvc` handler, or adds a `drdynvc`
/// handler for it (MS-RDPEGFX 2.1).
fn add_gfx_channel(
    cfg: &Config,
    handlers: &mut Vec<Box<dyn StaticChannel>>,
) -> crate::gfx::GfxHandle {
    let decoder = cfg.h264.as_ref().and_then(|make| make());
    trace!(
        "graphics pipeline offered; H.264 decoder {}",
        if decoder.is_some() {
            "available"
        } else {
            "not available"
        }
    );
    // Video redirection needs the graphics pipeline and a decoder that
    // works here (MS-RDPEVOR 1.5): the graphics channel's decoder says so.
    let video = cfg.video && decoder.is_some();
    let (channel, mut handle) = crate::gfx::graphics(decoder);
    let mut channels: Vec<Box<dyn crate::DynamicChannel>> = vec![Box::new(channel)];
    if let (true, Some(factory)) = (video, cfg.h264.clone()) {
        trace!("video redirection offered (MS-RDPEVOR, MS-RDPEGT)");
        let (video_channels, video) = crate::video::video(factory);
        channels.extend(video_channels);
        handle = handle.with_video(video);
    } else if cfg.video {
        trace!("video redirection not offered: no H.264 decoder");
    }
    if let Some(host) = handlers.iter_mut().find_map(|h| h.as_drdynvc()) {
        for c in channels.drain(..) {
            host.add(c);
        }
    }
    if !channels.is_empty() {
        handlers.push(Box::new(crate::Drdynvc::new(channels)));
    }
    handle
}

/// Sends one complete virtual channel message, chunked.
fn send_channel(
    f: &mut Framer,
    sec: &mut Sec,
    user_id: u16,
    slot: &Slot,
    msg: &[u8],
) -> Result<()> {
    let show = slot.handler.options() & channel::CHANNEL_OPTION_SHOW_PROTOCOL != 0;
    for c in channel::chunk(msg, show) {
        let c = seal(sec, &c, false);
        f.write(&x224::data(&mcs::send_data_request(user_id, slot.id, &c)))?;
    }
    Ok(())
}

/// MCS user data as it goes on the wire: under Standard RDP Security with
/// a security header, signed and encrypted (5.3.8). A `headed` PDU (Client
/// Info, licensing, auto-detect) starts with its basic security header
/// already; share control and channel data have none.
fn seal<'a>(sec: &mut Sec, data: &'a [u8], headed: bool) -> std::borrow::Cow<'a, [u8]> {
    match sec {
        None => std::borrow::Cow::Borrowed(data),
        Some(s) if headed => {
            let flags = crate::cursor::le16(data, 0).unwrap_or(0);
            std::borrow::Cow::Owned(s.wrap(flags, data.get(4..).unwrap_or_default()))
        }
        Some(s) => std::borrow::Cow::Owned(s.wrap(0, data)),
    }
}

/// Incoming MCS user data in the form Enhanced RDP Security delivers it
/// (decrypted and checked under Standard RDP Security).
fn unseal(sec: &mut Sec, data: &[u8]) -> Result<Vec<u8>> {
    match sec {
        Some(s) => s.unwrap(data),
        None => Ok(data.to_vec()),
    }
}

/// A Standard Security Server Redirection PDU (2.2.13.2.1) as
/// [`StandardSecurity::unwrap`] delivers it: a basic header of exactly
/// SEC_REDIRECTION_PKT, then the redirection packet. Share control PDUs
/// never start so (their pduType word is nonzero).
fn standard_redirection(sec: &Sec, data: &[u8]) -> Option<Result<Redirection>> {
    let header = (crate::cursor::le16(data, 0), crate::cursor::le16(data, 2));
    (sec.is_some() && header == (Some(security::SEC_REDIRECTION_PKT), Some(0)))
        .then(|| Redirection::parse(&data[4..]))
}

/// Share control or channel data on an MCS channel.
fn send_io(f: &mut Framer, sec: &mut Sec, user_id: u16, io: u16, data: &[u8]) -> Result<()> {
    send_user_data(f, sec, user_id, io, data, false)
}

/// A PDU with a basic security header (Client Info, licensing, auto-detect).
fn send_io_headed(f: &mut Framer, sec: &mut Sec, user_id: u16, io: u16, data: &[u8]) -> Result<()> {
    send_user_data(f, sec, user_id, io, data, true)
}

fn send_user_data(
    f: &mut Framer,
    sec: &mut Sec,
    user_id: u16,
    io: u16,
    data: &[u8],
    headed: bool,
) -> Result<()> {
    if crate::log::verbose() {
        // The Client Info PDU (SEC_INFO_PKT) carries the password: never dump it.
        if data.starts_with(&[0x40, 0x00]) {
            trace!(
                "send {} bytes on channel {io}: [client info, redacted]",
                data.len()
            );
        } else if data.starts_with(&[0x80, 0x00]) {
            // Licensing PDUs (SEC_LICENSE_PKT) carry the encrypted
            // premaster secret, the license and the hardware id.
            trace!(
                "send {} bytes on channel {io}: [licensing, redacted]",
                data.len()
            );
        } else {
            let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
            trace!("send {} bytes on channel {io}: {hex}", data.len());
        }
    }
    let data = seal(sec, data, headed);
    f.write(&x224::data(&mcs::send_data_request(user_id, io, &data)))
}

fn read_x224(f: &mut Framer, deadline: Instant) -> Result<Vec<u8>> {
    loop {
        match f.read_frame(Some(deadline))? {
            Some(Frame::X224(v)) => return Ok(v),
            Some(Frame::FastPath(_)) => trace!("fast-path PDU before activation ignored"),
            None => return Err(Error::Timeout),
        }
    }
}

fn read_mcs(f: &mut Framer, deadline: Instant) -> Result<Vec<u8>> {
    Ok(x224::data_payload(&read_x224(f, deadline)?)?.to_vec())
}

/// Reads the next I/O channel PDU during the connection sequence. Virtual
/// channel traffic that arrives this early (for example the device
/// redirection or clipboard handshake) is kept in `early` and delivered to
/// its channel once the session exists; auto-detect requests on the message
/// channel are answered at once (1.3.1.1, connect-time auto-detection).
fn read_io(f: &mut Framer, io: u16, deadline: Instant, early: &mut EarlyIo) -> Result<Vec<u8>> {
    loop {
        let payload = read_mcs(f, deadline)?;
        match mcs::parse_domain_pdu(&payload)? {
            DomainPdu::SendDataIndication { channel, data } => {
                // Every channel's data is in the one decryption stream.
                let data = unseal(&mut early.sec, data)?;
                if channel == io {
                    return Ok(data);
                }
                early.take(f, channel, &data)?;
            }
            DomainPdu::DisconnectProviderUltimatum { reason } => {
                return Err(Error::Disconnected(format!(
                    "MCS disconnect, reason {reason}"
                )));
            }
            DomainPdu::Other(c) => trace!("ignoring MCS PDU choice {c}"),
        }
    }
}

/// The configuration for the next hop of a redirection chain, connect-time
/// or mid-session alike: the redirection, sent by `from`, counted against
/// [`redirect::MAX_REDIRECTS`] (3.2.5.13).
fn next_hop(cfg: &Config, to: Redirection, from: String) -> Result<Config> {
    let hop = cfg.redirects + 1;
    if hop > redirect::MAX_REDIRECTS {
        return Err(Error::Protocol(format!(
            "more than {} server redirections",
            redirect::MAX_REDIRECTS
        )));
    }
    trace!("{}", to.hop_trace(hop));
    let mut next = cfg.clone();
    // A redirection without a target goes back to its sender (1.3.8).
    next.host = from;
    next.redirection = Some(to);
    next.redirects = hop;
    Ok(next)
}

fn split_user(cfg: &Config) -> (String, String) {
    let (mut user, mut domain) = match cfg.username.split_once('\\') {
        Some((d, u)) if cfg.domain.is_empty() => (u.to_string(), d.to_string()),
        _ => (cfg.username.clone(), cfg.domain.clone()),
    };
    // A redirection's UserName and Domain replace the configured ones
    // (LB_DONTSTOREUSERNAME requires the UserName, 2.2.13.1), unless `/admin`
    // console mode disables redirection.
    if !cfg.admin_console
        && let Some(r) = cfg.redirection.as_ref().filter(|r| !r.no_redirect())
    {
        user = r.username.clone().unwrap_or(user);
        domain = r.domain.clone().unwrap_or(domain);
    }
    (user, domain)
}

/// Standard RDP Security set up from the Server Security Data.
struct Legacy {
    sec: Box<StandardSecurity>,
    client_random: [u8; 32],
    /// The Security Exchange PDU to send (2.2.1.10).
    exchange: Vec<u8>,
    certificate_sha256: [u8; 32],
}

/// Sets up Standard RDP Security (5.3.2 to 5.3.5) from the Server Security
/// Data: the method and level (no encryption is refused), the
/// proprietary certificate's signature, then the caller's trust in the
/// certificate, as for a TLS one, before anything secret is sent. The
/// encrypted client random goes in the Security Exchange PDU.
fn standard_security(cfg: &Config, host: &str, server: &gcc::ServerData) -> Result<Legacy> {
    security::check_method(server.encryption_method)?;
    let server_random = server
        .server_random
        .ok_or_else(|| Error::Protocol("Standard RDP Security without a server random".into()))?;
    let cert = &server.server_certificate;
    let key = security::server_key(cert)?;
    let certificate_sha256 = sha256(cert);
    if let Some(check) = &cfg.verify_certificate {
        let c = ServerCertificate {
            host: host.into(),
            port: cfg.port,
            der: cert.clone(),
            sha256: certificate_sha256,
        };
        if !(check.0)(&c) {
            return Err(Error::Auth("the server certificate was not trusted".into()));
        }
    }
    let client_random = crate::crypto::random::<32>();
    let encrypted = security::encrypt_client_random(&key, &client_random)?;
    let sec = StandardSecurity::new(
        server.encryption_method,
        server.encryption_level,
        &client_random,
        &server_random,
    )?;
    trace!(
        "legacy RDP security (no TLS): {}, {}-bit server key",
        sec.describe(),
        key.modulus.len() * 8
    );
    Ok(Legacy {
        sec: Box::new(sec),
        client_random,
        exchange: security::security_exchange_pdu(&encrypted),
        certificate_sha256,
    })
}

impl Client {
    /// Connects without virtual channels.
    pub fn connect(cfg: &Config) -> Result<Client> {
        Self::connect_with(cfg, Vec::new())
    }

    /// Connects and opens the given static virtual channels. A Server
    /// Redirection PDU during the connection sequence (MS-RDPBCGR 3.2.5.13)
    /// is followed here, up to [`redirect::MAX_REDIRECTS`] hops, with the
    /// same handlers: they have seen no traffic before activation.
    pub fn connect_with(cfg: &Config, mut handlers: Vec<Box<dyn StaticChannel>>) -> Result<Client> {
        let gfx =
            (cfg.graphics == crate::Graphics::Gfx).then(|| add_gfx_channel(cfg, &mut handlers));
        // RemoteApp: the rail channel is opened by the client itself.
        let rail = match &cfg.remote_app {
            Some(app) => {
                let (channel, handle) = crate::rail::rail(
                    app.clone(),
                    cfg.width,
                    cfg.height,
                    crate::rail::client_status_flags(cfg.auto_reconnect.is_some()),
                )?;
                handlers.push(Box::new(channel));
                Some(handle)
            }
            None => None,
        };
        let mut cfg = cfg.clone();
        loop {
            match Self::connect_hop(&cfg, handlers, gfx.clone(), rail.clone())? {
                Hop::Done(client) => return Ok(*client),
                Hop::Redirect(to, from, back) => {
                    let target = to.targets().into_iter().next().unwrap_or(from.clone());
                    report(cfg.progress.as_ref(), ConnectStep::Redirected(target));
                    cfg = next_hop(&cfg, *to, from)?;
                    handlers = back;
                }
            }
        }
    }

    /// The configuration that follows the Server Redirection PDU which ended
    /// this session after activation (Enhanced Security Server Redirection,
    /// 2.2.13.3.1, 3.2.5.13): the same settings, with the redirection's
    /// target, routing token, credentials and session id, and the hop count
    /// so far. Connect it with [`Client::connect_with`] and new channel
    /// handlers (these ones have session state); that runs the same hop loop
    /// as a connect-time redirection. `cfg` is the configuration this session
    /// was connected with. None when the session did not end for a
    /// redirection; an error past [`redirect::MAX_REDIRECTS`] hops.
    pub fn follow_redirection(&self, cfg: &Config) -> Option<Result<Config>> {
        if cfg.admin_console {
            return None;
        }
        let to = self.redirection.clone().filter(|_| self.follow)?;
        Some(next_hop(cfg, to, self.host.clone()))
    }

    /// The latest network characteristics the server reported (2.2.14.1.5),
    /// with [`crate::ConnectionType::Auto`]; all None until then.
    pub fn network(&self) -> NetworkCharacteristics {
        self.autodetect.network()
    }

    fn connect_hop(
        cfg: &Config,
        handlers: Vec<Box<dyn StaticChannel>>,
        gfx: Option<crate::gfx::GfxHandle>,
        rail: Option<crate::RailHandle>,
    ) -> Result<Hop> {
        // Several monitors: the desktop is their bounding box (2.2.1.3.6).
        let desktop = match cfg.monitors.as_slice() {
            [] => None,
            m => Some(crate::monitor::VirtualDesktop::new(m)?),
        };
        let mut deadline = Instant::now() + cfg.timeout;
        let (user, domain) = split_user(cfg);
        let redirection = cfg.redirection.as_ref().filter(|_| !cfg.admin_console);
        if cfg.admin_console {
            trace!("requesting /admin console session (MS-RDPBCGR 2.2.1.3.5)");
        }

        let progress = cfg.progress.as_ref();
        let assistance = cfg.assistance.as_ref();

        // 1. X.224 negotiation; a routing token replaces the cookie (3.2.5.3.1).
        // A server that allows only Standard RDP Security refuses TLS
        // (SSL_NOT_ALLOWED_BY_SERVER, 2.2.1.2.2); when this connection
        // allows legacy security, a new connection asks for PROTOCOL_RDP.
        let cookie: String = user.chars().take(9).collect();
        // A sharer authenticates the invitation, not the user: no NLA.
        let mut requested = match assistance {
            Some(_) => x224::PROTOCOL_SSL,
            None if !cfg.nla => x224::PROTOCOL_SSL,
            None => x224::PROTOCOL_SSL | x224::PROTOCOL_HYBRID | x224::PROTOCOL_HYBRID_EX,
        };
        let rdstls = redirection.filter(|r| !r.no_redirect() && r.wants_rdstls());
        if rdstls.is_some() {
            requested |= x224::PROTOCOL_RDSTLS;
        }
        let (mut f, gateway_certificate_sha256, host, confirm) = loop {
            let (mut f, gateway_sha256, host) = open(cfg, deadline)?;
            if cfg.connector.is_some() {
                // The connector may have waited for the user (a new SSH
                // host key); the next steps get their full time.
                deadline = Instant::now() + cfg.timeout;
            }
            f.set_read_timeout(Duration::from_millis(100))?;
            report(progress, ConnectStep::Tls);
            // MS-RDPEPS: the sharer's session id goes before X.224.
            if let Some(id) = assistance.and_then(|a| a.preconnection_id) {
                f.write(&crate::preconnection::pdu_v1(id))?;
            }
            match redirection.and_then(Redirection::routing_token) {
                Some(token) => f.write(&x224::connection_request_routed(&token, requested)?)?,
                None => f.write(&x224::connection_request(&cookie, requested))?,
            }
            let confirm = read_x224(&mut f, deadline)?;
            let tls_refused =
                x224::negotiation_failure(&confirm) == Some(x224::SSL_NOT_ALLOWED_BY_SERVER);
            if tls_refused && requested != x224::PROTOCOL_RDP {
                if !cfg.legacy_security {
                    return Err(security::legacy_refused());
                }
                trace!(
                    "the server refuses TLS; connecting again with legacy RDP security (allowed for this connection)"
                );
                requested = x224::PROTOCOL_RDP;
                continue;
            }
            break (f, gateway_sha256, host, confirm);
        };
        let protocol = x224::parse_connection_confirm(&confirm)?;
        let extended_data =
            x224::negotiation_flags(&confirm) & x224::EXTENDED_CLIENT_DATA_SUPPORTED != 0;
        trace!("negotiated protocol {protocol:#x}");
        let legacy = protocol == x224::PROTOCOL_RDP;
        if legacy && !cfg.legacy_security {
            return Err(security::legacy_refused());
        }
        if !legacy && protocol & requested == 0 {
            return proto(format!(
                "the server chose protocol {protocol:#x}, which was not offered"
            ));
        }

        // 2. TLS, then NLA (Enhanced RDP Security, 5.4); neither under
        // Standard RDP Security, whose keys come with the MCS connect.
        let cert = if legacy {
            Vec::new()
        } else {
            f.upgrade_tls(&host, deadline)?
        };
        let mut certificate_sha256 = sha256(&cert);
        // The target must present the certificate the redirector named (5.4.5.3.1).
        let pinned = redirection.and_then(|r| r.target_certificate.as_ref());
        if pinned.is_some_and(|p| *p != cert) {
            return Err(Error::Auth(
                "the redirection target's certificate differs from the one the broker named".into(),
            ));
        }
        // A sharer whose key the invitation names needs no prompt.
        let pinned_by_invitation =
            !legacy && assistance.is_some_and(|a| a.certificate_matches(&cert));
        if pinned_by_invitation {
            trace!("the shared desktop's certificate carries the invitation's key");
        } else if let Some(check) = cfg.verify_certificate.as_ref().filter(|_| !legacy) {
            let server = ServerCertificate {
                host: host.clone(),
                port: cfg.port,
                der: cert.clone(),
                sha256: certificate_sha256,
            };
            if !(check.0)(&server) {
                return Err(Error::Auth("the server certificate was not trusted".into()));
            }
            // The check may have waited for the user.
            deadline = Instant::now() + cfg.timeout;
        }
        report(progress, ConnectStep::SignIn);
        if let Some(r) = rdstls.filter(|_| protocol == x224::PROTOCOL_RDSTLS) {
            // RDSTLS logon with the redirected credentials (5.4.5.3.1).
            let caps = f.read_exact(redirect::RDSTLS_CAPABILITIES_LEN, deadline)?;
            redirect::parse_rdstls_capabilities(&caps)?;
            f.write(&redirect::rdstls_auth_request(r)?)?;
            let rsp = f.read_exact(redirect::RDSTLS_RESPONSE_LEN, deadline)?;
            let code = redirect::parse_rdstls_response(&rsp)?;
            if code != 0 {
                return Err(Error::Auth(format!("RDSTLS logon refused ({code:#x})")));
            }
        } else if protocol & (x224::PROTOCOL_HYBRID | x224::PROTOCOL_HYBRID_EX) != 0 {
            let public_key = der::subject_public_key(&cert)?;
            let params = credssp::AuthParams {
                host: &cfg.host,
                user: &user,
                domain: &domain,
                password: &cfg.password,
                workstation: &cfg.client_name,
            };
            credssp::authenticate_with_cert(
                &mut f,
                &public_key,
                Some(&cert),
                &params,
                cfg.auth.as_ref(),
                deadline,
            )?;
            if protocol == x224::PROTOCOL_HYBRID_EX {
                let result = f.read_exact(4, deadline)?;
                let code = u32::from_le_bytes(result[..4].try_into().unwrap());
                if code != 0 {
                    return Err(Error::Auth(format!(
                        "early user authorization denied ({code:#x})"
                    )));
                }
            }
        }

        // 3. MCS connect with GCC conference data
        report(progress, ConnectStep::Licensing);
        let defs: Vec<(String, u32)> = handlers
            .iter()
            .map(|h| (h.name().to_string(), h.options()))
            .collect();
        let def_refs: Vec<(&str, u32)> = defs.iter().map(|(n, o)| (n.as_str(), *o)).collect();
        if let Some(d) = &desktop {
            trace!(
                "{} monitors, desktop {}x{}{}",
                d.monitors.len(),
                d.width,
                d.height,
                if extended_data {
                    ""
                } else {
                    " (server takes no monitor data: one spanning monitor)"
                }
            );
        }
        let (width, height) = desktop.as_ref().map_or((cfg.width, cfg.height), |d| {
            (d.width as u16, d.height as u16)
        });
        // UDP (MS-RDPEMT 1.5): a direct connection, the DRDYNVC channel,
        // and a server that takes extended client data (2.2.1.3.8). Not
        // under Standard RDP Security: the tunnel needs TLS.
        let offer_udp = cfg.multitransport
            && !legacy
            && cfg.gateway.is_none()
            && cfg.connector.is_none()
            && extended_data
            && handlers.iter().any(|h| h.name() == crate::dvc::DRDYNVC);
        if cfg.multitransport && !offer_udp {
            trace!(
                "UDP transport not offered (gateway, connector, legacy security, no extended data or no drdynvc)"
            );
        }
        let settings = gcc::ClientSettings {
            width,
            height,
            keyboard: &cfg.keyboard,
            client_name: &cfg.client_name,
            selected_protocol: protocol,
            scale: cfg.scale,
            color_depth: cfg.color_depth,
            connection_type: cfg.connection_type,
            channels: &def_refs,
            gfx: gfx.is_some(),
            monitors: desktop.as_ref().filter(|_| extended_data),
            redirected_session_id: redirection.map(|r| r.session_id),
            redirected_smartcard: redirection.is_some_and(Redirection::smartcard_logon),
            multitransport: if offer_udp {
                multitransport::CLIENT_FLAGS
            } else {
                0
            },
        };
        f.write(&x224::data(&mcs::connect_initial(
            &gcc::conference_create_request_with(&settings, cfg.admin_console),
        )))?;
        let server = gcc::parse_conference_create_response(&mcs::parse_connect_response(
            &read_mcs(&mut f, deadline)?,
        )?)?;
        trace!("server data: {server:?}");
        let legacy = if legacy {
            let l = standard_security(cfg, &host, &server)?;
            certificate_sha256 = l.certificate_sha256;
            // The check may have waited for the user.
            deadline = Instant::now() + cfg.timeout;
            Some(l)
        } else {
            None
        };

        // 4. Domain, user and channels
        f.write(&x224::data(&mcs::erect_domain_request()))?;
        f.write(&x224::data(&mcs::attach_user_request()))?;
        let user_id = mcs::parse_attach_user_confirm(&read_mcs(&mut f, deadline)?)?;
        let mut channels = vec![user_id, server.io_channel];
        // The message channel, if any, is joined too (2.2.1.4.5, 3.2.5.3.8).
        channels.extend(server.message_channel);
        channels.extend(&server.channel_ids);
        for ch in channels {
            f.write(&x224::data(&mcs::channel_join_request(user_id, ch)))?;
            let joined = mcs::parse_channel_join_confirm(&read_mcs(&mut f, deadline)?)?;
            trace!("joined channel {joined}");
        }
        let io = server.io_channel;

        // RDP Security Commencement (1.3.1.1): the Security Exchange PDU,
        // in the clear; everything after it is encrypted (5.3.8).
        let mut sec: Sec = None;
        let mut client_random = pdu::ENHANCED_SECURITY_CLIENT_RANDOM;
        if let Some(l) = legacy {
            send_io(&mut f, &mut None, user_id, io, &l.exchange)?;
            client_random = l.client_random;
            sec = Some(l.sec);
        }

        // 5. Client info and licensing
        let mut early = EarlyIo {
            queued: Vec::new(),
            user_id,
            message_channel: server.message_channel,
            autodetect: AutoDetect::default(),
            sec,
            multitransport: Vec::new(),
        };
        let info = pdu::ClientInfo {
            domain: &domain,
            user: &user,
            password: &cfg.password,
            // The verifier is over the client random: all zeros under
            // Enhanced RDP Security, the exchanged one under Standard (5.5).
            auto_reconnect: cfg
                .auto_reconnect
                .as_ref()
                .map(|c| c.client_packet(&client_random)),
            performance_flags: cfg.experience.performance_flags(),
            compression: cfg.compression.type_code(),
            rail: rail.is_some(),
            alternate_shell: cfg.alternate_shell.as_deref().filter(|s| !s.is_empty()),
            working_dir: cfg.working_dir.as_deref().filter(|s| !s.is_empty()),
        };
        // A redirection's password blob goes to the target unchanged; after
        // an RDSTLS logon the Client Info carries no password.
        let blob = redirection.and_then(Redirection::client_info_password);
        let info_pdu = match (assistance, blob) {
            (Some(a), _) => pdu::client_info_assistance(&info, &a.auth_id, a.password.as_deref()),
            (None, Some(blob)) => pdu::client_info_redirected(&info, blob),
            (None, None) if rdstls.is_some() && protocol == x224::PROTOCOL_RDSTLS => {
                pdu::client_info(&pdu::ClientInfo {
                    password: "",
                    ..info
                })
            }
            (None, None) => pdu::client_info(&info),
        };
        trace!(
            "experience: {:?}, {} bpp, {:?} (performance flags {:#x})",
            cfg.experience,
            cfg.color_depth,
            cfg.connection_type,
            cfg.experience.performance_flags()
        );
        if cfg.auto_reconnect.is_some() {
            trace!("client info carries an auto-reconnect cookie");
        }
        send_io_headed(&mut f, &mut early.sec, user_id, io, &info_pdu)?;
        // With TLS the server answers with one "valid client" licensing PDU.
        let mut pending = None;
        let data = read_io(&mut f, io, deadline, &mut early)?;
        if pdu::looks_like_share_control(&data)
            || redirect::is_enhanced(&data)
            || standard_redirection(&early.sec, &data).is_some()
        {
            pending = Some(data); // server skipped licensing
        } else if redirect::is_standard_security(&data) {
            return Err(Error::Unsupported(
                "Standard Security Server Redirection PDU (needs Standard RDP Security)".into(),
            ));
        } else {
            // Licensing (MS-RDPELE): usually one "valid client" alert, else
            // the full exchange.
            let store = cfg.license_store.as_deref();
            let mut lic = crate::license::Licensing::new(store, &user, &cfg.client_name)
                .with_server_certificate(&server.server_certificate);
            let mut data = data;
            loop {
                let (send, step) = lic.process(&data);
                for msg in send {
                    send_io_headed(&mut f, &mut early.sec, user_id, io, &msg)?;
                }
                if step? == crate::license::Step::Done {
                    break;
                }
                data = read_io(&mut f, io, deadline, &mut early)?;
            }
        }

        // 6. Capability exchange; a Server Redirection PDU may come instead (3.2.5.13.1)
        report(progress, ConnectStep::Capabilities);
        let mut informational = None;
        let demand = loop {
            let data = match pending.take() {
                Some(d) => d,
                None => read_io(&mut f, io, deadline, &mut early)?,
            };
            if let Some(to) = standard_redirection(&early.sec, &data) {
                let to = to?;
                if !to.no_redirect() {
                    if cfg.admin_console {
                        return Err(Error::Protocol(
                            "server attempted to redirect an /admin console session".into(),
                        ));
                    }
                    return Ok(Hop::Redirect(Box::new(to), host, handlers));
                }
                trace!("server redirection info (LB_NOREDIRECT), kept for a reconnect");
                informational = Some(to);
                continue;
            }
            let parts = pdu::split_share_control(&data)?;
            if let Some((_, body)) = parts
                .iter()
                .find(|(t, _)| *t == redirect::PDUTYPE_SERVER_REDIR_PKT)
            {
                let to = Redirection::parse_enhanced(body)?;
                if !to.no_redirect() {
                    if cfg.admin_console {
                        return Err(Error::Protocol(
                            "server attempted to redirect an /admin console session".into(),
                        ));
                    }
                    return Ok(Hop::Redirect(Box::new(to), host, handlers));
                }
                trace!("server redirection info (LB_NOREDIRECT), kept for a reconnect");
                informational = Some(to);
            }
            if let Some((_, body)) = parts.iter().find(|(t, _)| *t == pdu::PDUTYPE_DEMANDACTIVE) {
                break pdu::parse_demand_active(body)?;
            }
            trace!("ignoring PDU while waiting for Demand Active");
        };
        trace!("demand active: {demand:?}");
        if rail.is_some() && !demand.supports_rail() {
            // MS-RDPERP 3.2.5.1.5: the client MUST drop the connection.
            return Err(Error::Unsupported(
                "the server does not offer RemoteApp (no RAIL capability sets)".into(),
            ));
        }
        // The server assigns channel ids in the order the client listed them.
        let slots: Vec<Slot> = handlers
            .into_iter()
            .zip(server.channel_ids.iter().copied())
            .map(|(handler, id)| {
                trace!("virtual channel {} on MCS channel {id}", handler.name());
                Slot {
                    id,
                    handler,
                    defrag: Default::default(),
                    failed: false,
                }
            })
            .collect();

        let mut client = Client {
            f,
            user_id,
            io_channel: io,
            share_id: demand.share_id,
            keyboard: cfg.keyboard.clone(),
            color_depth: crate::experience::valid_color_depth(cfg.color_depth),
            fb: Framebuffer::new(demand.width as usize, demand.height as usize),
            fastpath: Reassembler::default(),
            bulk: Decompressor::new(cfg.compression),
            channel_bulk: Decompressor::new(cfg.compression),
            info: ConnectionInfo {
                protocol,
                certificate_sha256,
                encryption_method: server.encryption_method,
                encryption_level: server.encryption_level,
                gateway_certificate_sha256,
                server_rdp_version: server.version,
                width: demand.width,
                height: demand.height,
                bpp: demand.bpp,
                input_flags: demand.input_flags.unwrap_or(0),
            },
            active: false,
            last_error_info: 0,
            heartbeat: None,
            last_seen: Instant::now(),
            channels: slots,
            pointers: PointerCache::default(),
            // The server regenerates the cookie on every connect (5.5) and
            // sends the new one in the Save Session Info PDU.
            arc_cookie: None,
            gfx,
            monitor_layout: Vec::new(),
            redirection: informational,
            rail,
            message_channel: early.message_channel,
            autodetect: std::mem::take(&mut early.autodetect),
            host,
            follow: false,
            surface: cfg
                .surface_commands
                .then(crate::surfcmd::SurfaceCommands::default),
            orders: cfg
                .drawing_orders
                .then(|| Box::new(crate::orders::Orders::new(cfg.bitmap_cache_dir.as_deref()))),
            sec: early.sec.take(),
            udp: Udp {
                offered: offer_udp,
                server_flags: server.multitransport,
                state: if offer_udp && server.multitransport != 0 {
                    UdpState::Offered
                } else {
                    UdpState::Off
                },
                certificate: cert,
                ..Udp::off()
            },
        };
        // 7. Finalization; the Font Map reply is handled by the session loop.
        report(progress, ConnectStep::FirstPicture);
        client.activate(&demand)?;
        for (channel, data) in early.queued {
            client.channel_data(channel, &data)?;
        }
        for req in early.multitransport {
            client.multitransport_request(req)?;
        }
        Ok(Hop::Done(Box::new(client)))
    }

    /// The last Server Redirection PDU this connection did not follow: an
    /// informational one (LB_NOREDIRECT) or one that ended the session after
    /// activation (the channel handlers have state by then, so the caller
    /// reconnects with new ones). Put it in [`Config::redirection`].
    pub fn redirection(&self) -> Option<&Redirection> {
        self.redirection.as_ref()
    }

    fn send_data(&mut self, pdu_type2: u8, body: &[u8]) -> Result<()> {
        let pdu = pdu::share_data(self.share_id, self.user_id, pdu_type2, body);
        send_io(
            &mut self.f,
            &mut self.sec,
            self.user_id,
            self.io_channel,
            &pdu,
        )
    }

    fn activate(&mut self, demand: &DemandActive) -> Result<()> {
        self.share_id = demand.share_id;
        // Salted MACs once both General Capability Sets say so (5.3.6.1.1;
        // the client's always does).
        if let Some(s) = &mut self.sec {
            s.set_salted_mac(demand.salted_checksum);
        }
        let rail_caps = self
            .rail
            .as_ref()
            .map(|_| crate::rail::client_caps(demand.window_list.as_ref()));
        let confirm = pdu::confirm_active_with(
            demand.share_id,
            self.user_id,
            (demand.width, demand.height),
            &self.keyboard,
            self.color_depth,
            // No VCCAPS_COMPR_SC (RDP-69): channel data stays out of the
            // bulk history, as FreeRDP does; the graphics pipeline
            // compresses its own data already. (The "copy-offset" failures
            // themselves were decoder faults, fixed in mppc and xcrush.)
            false,
            rail_caps.as_ref(),
        );
        let confirm = match &mut self.surface {
            Some(s) => {
                s.frame_ack = demand.frame_ack;
                let sets = crate::surfcmd::client_capability_sets();
                crate::surfcmd::append_capability_sets(confirm, &sets)
            }
            None => confirm,
        };
        let confirm = match &mut self.orders {
            Some(o) => {
                o.set_bpp(demand.bpp);
                crate::orders::caps::patch_confirm_active(&confirm, &o.client_caps())?
            }
            None => confirm,
        };
        send_io(
            &mut self.f,
            &mut self.sec,
            self.user_id,
            self.io_channel,
            &confirm,
        )?;
        self.send_data(pdu::PDUTYPE2_SYNCHRONIZE, &pdu::synchronize())?;
        self.send_data(
            pdu::PDUTYPE2_CONTROL,
            &pdu::control(pdu::CTRLACTION_COOPERATE),
        )?;
        self.send_data(
            pdu::PDUTYPE2_CONTROL,
            &pdu::control(pdu::CTRLACTION_REQUEST_CONTROL),
        )?;
        // Persistent Key List PDUs (2.2.1.17), first activation only.
        let key_lists = self
            .orders
            .as_mut()
            .map(|o| o.persistent_key_lists(demand.bitmap_cache_host))
            .unwrap_or_default();
        for body in key_lists {
            let ty = crate::orders::persist::PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST;
            self.send_data(ty, &body)?;
        }
        self.send_data(pdu::PDUTYPE2_FONTLIST, &pdu::font_list())
    }

    /// The server's monitor layout (MS-RDPBCGR 2.2.12.1) in primary-relative
    /// coordinates; empty until the server sends one.
    pub fn monitor_layout(&self) -> &[crate::Monitor] {
        &self.monitor_layout
    }

    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// Traffic so far, the graphics pipeline's decoding statistics and the
    /// UDP transport, for a statistics display; rates come from comparing
    /// two readings.
    pub fn stats(&self) -> ClientStats {
        let (bytes_in, bytes_out) = self.f.traffic();
        let udp = self.udp_stats();
        ClientStats {
            bytes_in: bytes_in + udp.bytes_in,
            bytes_out: bytes_out + udp.bytes_out,
            gfx: self.gfx.as_ref().map(|g| g.stats()),
            udp,
        }
    }

    fn udp_stats(&self) -> UdpStats {
        let mut s = UdpStats {
            state: self.udp.state,
            channels: self.udp.channels,
            ..UdpStats::default()
        };
        if let Some(t) = &self.udp.tunnel {
            let e = t.stats();
            s.rtt = t.rtt();
            s.bytes_in = e.bytes_in;
            s.bytes_out = e.bytes_out;
            s.retransmits = e.retransmits;
        }
        s
    }

    /// Why the UDP transport could not be set up, if it failed.
    pub fn udp_failure(&self) -> Option<&str> {
        self.udp.failure.as_deref()
    }

    /// An Initiate Multitransport Request (MS-RDPBCGR 2.2.15.1): starts the
    /// UDP tunnel, or declines with E_ABORT (2.2.15.2) and stays on TCP.
    fn multitransport_request(&mut self, req: InitiateRequest) -> Result<()> {
        trace!("multitransport request {req:?}");
        let decline = if !self.udp.offered {
            Some("UDP not offered")
        } else if req.protocol != multitransport::PROTOCOL_UDPFECR {
            Some("lossy UDP needs DTLS, not supported")
        } else if self.udp.server_flags & multitransport::SOFTSYNC_TCP_TO_UDP == 0 {
            // Without Soft-Sync the channels cannot move over in order.
            Some("the server does not do Soft-Sync")
        } else if self.udp.tunnel.is_some() {
            Some("a UDP tunnel was already tried")
        } else {
            None
        };
        if let Some(why) = decline {
            trace!("multitransport request {} declined: {why}", req.request_id);
            return self.multitransport_response(req.request_id, multitransport::E_ABORT);
        }
        let sock = self
            .f
            .tcp()
            .and_then(|t| t.peer_addr().ok())
            .ok_or_else(|| std::io::Error::other("no server address"))
            .and_then(multitransport::udp_socket);
        match sock {
            Ok(sock) => {
                trace!("UDP tunnel to {:?}", sock.peer_addr().ok());
                self.udp.tunnel = Some(Tunnel::start(
                    Box::new(sock),
                    req,
                    &self.host,
                    self.udp.certificate.clone(),
                    Instant::now(),
                ));
                self.udp.state = UdpState::Connecting;
                Ok(())
            }
            Err(e) => {
                self.udp.state = UdpState::Failed;
                self.udp.failure = Some(format!("cannot open a UDP socket: {e}"));
                trace!("multitransport: cannot open a UDP socket: {e}");
                self.multitransport_response(req.request_id, multitransport::E_ABORT)
            }
        }
    }

    /// Initiate Multitransport Response PDU on the message channel (2.2.15.2).
    fn multitransport_response(&mut self, request_id: u32, hr: u32) -> Result<()> {
        let Some(ch) = self.message_channel else {
            return Ok(());
        };
        let pdu = multitransport::initiate_response(request_id, hr);
        // It carries its own basic security header, like auto-detect PDUs.
        send_io_headed(&mut self.f, &mut self.sec, self.user_id, ch, &pdu)
    }

    /// Runs the UDP tunnel: its setup, incoming DVC PDUs and outgoing ones.
    /// A failure before the tunnel is ready declines and stays on TCP; one
    /// after the server was told S_OK ends the session as a network drop,
    /// because channel data already in flight on UDP is lost (reconnect
    /// with [`Config::multitransport`] off, see [`Self::udp_failure`]).
    fn poll_tunnel(&mut self, out: &mut PollOutcome) -> Result<()> {
        let Some(t) = self.udp.tunnel.as_mut() else {
            return Ok(());
        };
        if t.phase() == multitransport::Phase::Failed {
            return Ok(());
        }
        let id = t.request_id();
        let events = t.poll(Instant::now());
        let dvc = self
            .channels
            .iter()
            .position(|s| s.handler.name() == crate::dvc::DRDYNVC);
        for e in events {
            match e {
                TunnelEvent::Ready => {
                    self.multitransport_response(id, multitransport::S_OK)?;
                    self.udp.state = UdpState::Active;
                    if let Some(d) = dvc.and_then(|i| self.channels[i].handler.as_drdynvc()) {
                        d.set_tunnel_ready();
                    }
                }
                TunnelEvent::Data(pdu) => {
                    let Some(i) = dvc.filter(|&i| !self.channels[i].failed) else {
                        continue;
                    };
                    let mut o = ChannelOut::default();
                    let d = self.channels[i].handler.as_drdynvc().expect("drdynvc");
                    if let Err(e) = d.process_tunnel(&pdu, &mut o) {
                        trace!("channel drdynvc (UDP): {e}; channel disabled");
                        self.channels[i].failed = true;
                    }
                    self.flush_channel(i, o)?;
                }
                TunnelEvent::Failed(why) => {
                    let was_active = self.udp.state == UdpState::Active;
                    self.udp.state = UdpState::Failed;
                    self.udp.failure = Some(why.clone());
                    if was_active {
                        let text = format!("the UDP transport failed: {why}");
                        out.closed = Some(close_reason(CloseCause::Transport(&text), 0));
                    } else {
                        self.multitransport_response(id, multitransport::E_ABORT)?;
                    }
                    return Ok(());
                }
            }
        }
        self.flush_tunnel()
    }

    /// Sends what the dynamic channels queued for the tunnel.
    fn flush_tunnel(&mut self) -> Result<()> {
        if self.udp.state != UdpState::Active {
            return Ok(());
        }
        let Some(d) = self
            .channels
            .iter_mut()
            .find_map(|s| s.handler.as_drdynvc())
        else {
            return Ok(());
        };
        let pdus = d.take_tunnel_out();
        self.udp.channels = d.channels_on_tunnel();
        let Some(t) = self.udp.tunnel.as_mut() else {
            return Ok(());
        };
        for pdu in pdus {
            t.send(&pdu)?;
        }
        Ok(())
    }

    /// The TCP connection of a direct session (None through a gateway),
    /// for socket-level measurements such as the round-trip time.
    /// Video redirection statistics, when [`Config::video`] was offered.
    pub fn video_stats(&self) -> Option<crate::video::VideoStats> {
        self.gfx.as_ref().and_then(|g| g.video_stats())
    }

    pub fn tcp_stream(&self) -> Option<&std::net::TcpStream> {
        self.f.tcp()
    }

    pub fn framebuffer(&self) -> &Framebuffer {
        &self.fb
    }

    /// True once the server has finished connection finalization (Font Map received).
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Ends a running [`Client::poll`] early from another thread, so that
    /// what was queued for the session (input above all) goes out at once.
    pub fn waker(&self) -> crate::transport::Waker {
        self.f.waker()
    }

    /// Processes server traffic for up to `budget`. Returns earlier when
    /// there is news for the caller and nothing more has arrived yet, or
    /// when [`Client::waker`] was used.
    pub fn poll(&mut self, budget: Duration) -> Result<PollOutcome> {
        let mut out = PollOutcome::default();
        let end = Instant::now() + budget;
        loop {
            let wait = if out.has_news() {
                Duration::ZERO
            } else {
                POLL_STEP.min(end.saturating_duration_since(Instant::now()))
            };
            self.f.set_read_timeout(wait)?;
            let mut quiet = false;
            match self.f.read_frame(None) {
                Ok(Some(Frame::X224(v))) => {
                    self.last_seen = Instant::now();
                    self.autodetect.received(v.len());
                    self.handle_x224(&v, &mut out)?
                }
                Ok(Some(Frame::FastPath(v))) => {
                    self.last_seen = Instant::now();
                    self.autodetect.received(v.len());
                    self.handle_fastpath(&v, &mut out)?
                }
                Ok(None) => {
                    quiet = true;
                    if let Some(limit) = self.heartbeat.and_then(silence_limit)
                        && self.last_seen.elapsed() > limit
                    {
                        let text = format!(
                            "no data from the server for {} s (heartbeat missed)",
                            limit.as_secs()
                        );
                        out.closed = Some(close_reason(CloseCause::Transport(&text), 0));
                        return Ok(out);
                    }
                }
                Err(Error::ConnectionLost(m)) => {
                    out.closed = Some(close_reason(
                        CloseCause::Transport(&m),
                        self.last_error_info,
                    ));
                    return Ok(out);
                }
                Err(Error::Disconnected(m)) => {
                    out.closed = Some(close_reason(
                        CloseCause::Ultimatum(&m),
                        self.last_error_info,
                    ));
                    return Ok(out);
                }
                Err(e) => return Err(e),
            }
            self.present_gfx(&mut out);
            if let Some(rail) = &self.rail {
                out.rail.extend(rail.take_events());
            }
            if self.active {
                self.tick_channels()?;
            }
            self.poll_tunnel(&mut out)?;
            let woken = self.f.take_woken();
            if out.closed.is_some() || woken || quiet && out.has_news() || Instant::now() >= end {
                return Ok(out);
            }
        }
    }

    /// Copies finished graphics pipeline frames into the framebuffer.
    fn present_gfx(&mut self, out: &mut PollOutcome) {
        let Some(gfx) = &self.gfx else { return };
        let before = out.damage.len();
        if gfx.present(&mut self.fb, &mut out.damage) {
            out.resized = true;
            self.info.width = self.fb.width as u16;
            self.info.height = self.fb.height as u16;
        }
        out.updated |= out.damage.len() > before;
    }

    /// The latest auto-reconnect cookie from the server (MS-RDPBCGR 2.2.4.2),
    /// for [`Config::auto_reconnect`] after a network drop. The server
    /// replaces it at least hourly (5.5); always use the newest one.
    pub fn auto_reconnect_cookie(&self) -> Option<AutoReconnectCookie> {
        self.arc_cookie.clone()
    }

    /// Handles a Save Session Info PDU (2.2.10.1). A malformed one is traced
    /// and dropped; it never ends the session.
    fn save_session_info(&mut self, payload: &[u8]) {
        match pdu::parse_save_session_info(payload) {
            Ok(SaveSessionInfo::Extended { cookie, errors }) => {
                if let Some(c) = cookie {
                    // Logs the session id only, never the random bits.
                    trace!("auto-reconnect cookie for logon id {}", c.logon_id);
                    self.arc_cookie = Some(c);
                }
                if let Some(e) = errors {
                    trace!(
                        "logon notification {:#x}, data {:#x}",
                        e.notification_type, e.notification_data
                    );
                }
            }
            Ok(info) => trace!("logon notification: {info:?}"),
            Err(e) => trace!("save session info ignored: {e}"),
        }
    }

    fn handle_x224(&mut self, frame: &[u8], out: &mut PollOutcome) -> Result<()> {
        let payload = x224::data_payload(frame)?;
        match mcs::parse_domain_pdu(payload)? {
            DomainPdu::SendDataIndication { channel, data } => {
                // One decryption stream for all channels: a bad MAC (or
                // tampering) ends the session, whatever the channel.
                let data = unseal(&mut self.sec, data)?;
                self.indication(channel, &data, out)
            }
            DomainPdu::DisconnectProviderUltimatum { reason } => {
                let text = format!("server disconnected (MCS reason {reason})");
                out.closed = Some(close_reason(
                    CloseCause::Ultimatum(&text),
                    self.last_error_info,
                ));
                Ok(())
            }
            DomainPdu::Other(_) => Ok(()),
        }
    }

    /// Data on an MCS channel after activation, decrypted.
    fn indication(&mut self, channel: u16, data: &[u8], out: &mut PollOutcome) -> Result<()> {
        if channel == self.io_channel {
            if let Some(hb) = pdu::parse_heartbeat(data) {
                if self.heartbeat != Some(hb) {
                    trace!("server heartbeat: {hb:?}");
                }
                self.heartbeat = Some(hb);
                return Ok(());
            }
            if let Some(to) = standard_redirection(&self.sec, data) {
                self.redirected(to, out);
                return Ok(());
            }
            self.handle_share(data, out)
        } else if Some(channel) == self.message_channel {
            self.message_channel_pdu(channel, data, out)
        } else {
            self.channel_data(channel, data)
        }
    }

    /// A Server Redirection PDU after activation (3.2.5.13): kept, and
    /// unless it is informational (LB_NOREDIRECT) the session ends to
    /// follow it. A malformed one is traced and dropped.
    fn redirected(&mut self, to: Result<Redirection>, out: &mut PollOutcome) {
        match to {
            Ok(to) => {
                let follow = !to.no_redirect();
                trace!("{}", to.hop_trace(1));
                self.redirection = Some(to);
                self.follow = follow;
                if follow {
                    let text = "the server redirected the session to another server";
                    let cause = CloseCause::Ultimatum(text);
                    out.closed = Some(close_reason(cause, self.last_error_info));
                }
            }
            Err(e) => trace!("server redirection PDU ignored: {e}"),
        }
    }

    /// A message channel PDU after activation (2.2.1.4.5): a heartbeat
    /// (2.2.16.1) or an auto-detect request (2.2.14.3), answered on the same
    /// channel. Anything else there is ignored.
    fn message_channel_pdu(
        &mut self,
        channel: u16,
        data: &[u8],
        out: &mut PollOutcome,
    ) -> Result<()> {
        if let Some(hb) = pdu::parse_heartbeat(data) {
            if self.heartbeat != Some(hb) {
                trace!("server heartbeat: {hb:?}");
            }
            self.heartbeat = Some(hb);
            return Ok(());
        }
        match multitransport::parse_initiate_request(data) {
            Ok(Some(req)) => return self.multitransport_request(req),
            Ok(None) => {}
            Err(e) => {
                trace!("multitransport request ignored: {e}");
                return Ok(());
            }
        }
        if let Some(rsp) = self.autodetect.on_pdu(data, Instant::now()) {
            send_io_headed(&mut self.f, &mut self.sec, self.user_id, channel, &rsp)?;
        }
        if let Some(n) = self.autodetect.take_update() {
            out.network = Some(n);
        }
        Ok(())
    }

    fn handle_share(&mut self, data: &[u8], out: &mut PollOutcome) -> Result<()> {
        for (ty, body) in pdu::split_share_control(data)? {
            if !self.active {
                let ty2 = if ty == pdu::PDUTYPE_DATA {
                    body.get(8).copied()
                } else {
                    None
                };
                trace!("received share PDU type {ty} (data type {ty2:?})");
            }
            match ty {
                pdu::PDUTYPE_DEMANDACTIVE => {
                    let demand = pdu::parse_demand_active(body)?;
                    trace!("reactivation: {demand:?}");
                    if demand.width != self.info.width || demand.height != self.info.height {
                        self.fb
                            .resize(demand.width as usize, demand.height as usize);
                        out.resized = true;
                    }
                    self.info.width = demand.width;
                    self.info.height = demand.height;
                    self.info.bpp = demand.bpp;
                    self.info.input_flags = demand.input_flags.unwrap_or(0);
                    self.active = false;
                    self.activate(&demand)?;
                }
                pdu::PDUTYPE_DEACTIVATEALL => {
                    trace!("deactivate all");
                    self.active = false;
                }
                pdu::PDUTYPE_DATA => self.handle_data(body, out)?,
                redirect::PDUTYPE_SERVER_REDIR_PKT => {
                    self.redirected(Redirection::parse_enhanced(body), out)
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn handle_data(&mut self, body: &[u8], out: &mut PollOutcome) -> Result<()> {
        let (ty, payload) = pdu::parse_share_data(body)?;
        let compressed_type = body.get(9).copied().unwrap_or(0);
        let payload = self.bulk.decompress(payload, compressed_type)?;
        let payload = &payload[..];
        match ty {
            pdu::PDUTYPE2_UPDATE if crate::cursor::le16(payload, 0) == Some(0) => {
                // UPDATETYPE_ORDERS (MS-RDPEGDI 2.2.2.1): drawing orders and
                // RemoteApp window orders.
                let orders = match self.orders.as_mut() {
                    Some(o) => o.slowpath(payload, &mut self.fb, &mut out.damage),
                    None => crate::rail::orders::parse_slowpath_orders(payload),
                };
                out.updated |= !out.damage.is_empty();
                self.window_orders(orders);
            }
            pdu::PDUTYPE2_UPDATE => {
                codec::draw_bitmap_update(payload, &mut self.fb, &mut out.damage)?;
                out.updated |= !out.damage.is_empty();
            }
            pdu::PDUTYPE2_POINTER => match self.pointers.slow_path(payload) {
                Ok(Some(p)) => out.pointer = Some(p),
                Ok(None) => {}
                Err(e) => trace!("pointer PDU ignored: {e}"),
            },
            pdu::PDUTYPE2_FONTMAP => {
                trace!("connection finalized");
                self.active = true;
            }
            pdu::PDUTYPE2_SET_ERROR_INFO => {
                let code = crate::cursor::le32(payload, 0).unwrap_or(0);
                if code != 0 {
                    trace!("error info {code:#x}: {}", pdu::error_info_name(code));
                    self.last_error_info = code;
                }
            }
            pdu::PDUTYPE2_SAVE_SESSION_INFO => self.save_session_info(payload),
            // 2.2.4.1.1: the server did not accept our cookie and falls back to
            // the Client Info credentials (3.3.5.3.11).
            pdu::PDUTYPE2_ARC_STATUS_PDU => trace!("server rejected the auto-reconnect cookie"),
            pdu::PDUTYPE2_SHUTDOWN_DENIED => trace!("shutdown denied"),
            // A bad layout is traced and dropped; it never ends the session.
            crate::monitor::PDUTYPE2_MONITOR_LAYOUT_PDU => {
                match crate::monitor::parse_monitor_layout(payload) {
                    Ok(m) => {
                        trace!("server monitor layout: {m:?}");
                        self.monitor_layout = m.clone();
                        out.monitors = Some(m);
                    }
                    Err(e) => trace!("monitor layout PDU ignored: {e}"),
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_fastpath(&mut self, frame: &[u8], out: &mut PollOutcome) -> Result<()> {
        let plain;
        let frame = match &mut self.sec {
            Some(s) => {
                plain = s.fastpath_output(frame)?;
                &plain[..]
            }
            None => frame,
        };
        for (code, data) in self.fastpath.feed(frame, &mut self.bulk)? {
            match code {
                fastpath::UPDATETYPE_BITMAP => {
                    codec::draw_bitmap_update(&data, &mut self.fb, &mut out.damage)?;
                    out.updated |= !out.damage.is_empty();
                }
                fastpath::UPDATETYPE_ORDERS => {
                    let orders = match self.orders.as_mut() {
                        Some(o) => o.fastpath(&data, &mut self.fb, &mut out.damage),
                        None => crate::rail::orders::parse_fastpath_orders(&data),
                    };
                    out.updated |= !out.damage.is_empty();
                    self.window_orders(orders)
                }
                crate::surfcmd::UPDATETYPE_SURFCMDS => self.surface_commands(&data, out)?,
                0x5..=0xC => match self.pointers.fast_path(code, &data) {
                    Ok(Some(p)) => out.pointer = Some(p),
                    Ok(None) => {}
                    // A bad cursor shape must never end the session.
                    Err(e) => trace!("pointer update {code:#x} ignored: {e}"),
                },
                _ => {} // pointer, palette, synchronize
            }
        }
        Ok(())
    }

    /// Draws a surface commands update (MS-RDPBCGR 2.2.9.1.2.1.10) and
    /// acknowledges finished frames (MS-RDPRFX 2.2.3.1). A bad update is
    /// traced and dropped; it never ends the session.
    fn surface_commands(&mut self, data: &[u8], out: &mut PollOutcome) -> Result<()> {
        let Some(s) = &mut self.surface else {
            trace!("surface commands not negotiated, update ignored");
            return Ok(());
        };
        let before = out.damage.len();
        let acks = match s.apply(data, &mut self.fb, &mut out.damage) {
            Ok(acks) => acks,
            Err(e) => {
                trace!("surface commands update ignored: {e}");
                Vec::new()
            }
        };
        out.updated |= out.damage.len() > before;
        for id in acks {
            let body = crate::surfcmd::frame_acknowledge(id);
            self.send_data(crate::surfcmd::PDUTYPE2_FRAME_ACKNOWLEDGE, &body)?;
        }
        Ok(())
    }

    /// Applies RemoteApp window orders (MS-RDPERP 2.2.1.3); other drawing
    /// orders are not negotiated and are dropped. Bad orders never end the session.
    fn window_orders(&mut self, orders: Result<Vec<crate::rail::orders::WindowOrder>>) {
        match (orders, &self.rail) {
            (Ok(o), Some(rail)) => rail.apply_orders(o),
            (Ok(o), None) => trace!("{} window orders ignored (not RemoteApp)", o.len()),
            (Err(e), _) => trace!("orders update ignored: {e}"),
        }
    }

    /// The RemoteApp window model and actions, when [`Config::remote_app`] is set.
    pub fn rail(&self) -> Option<crate::RailHandle> {
        self.rail.clone()
    }

    /// Routes one virtual channel chunk to its handler and sends the replies.
    fn channel_data(&mut self, channel: u16, chunk: &[u8]) -> Result<()> {
        let Some(i) = self.channels.iter().position(|s| s.id == channel) else {
            trace!("data on unknown channel {channel}");
            return Ok(());
        };
        let slot = &mut self.channels[i];
        if slot.failed {
            return Ok(());
        }
        let cap = slot.handler.max_message_size();
        let msg = match slot.defrag.feed(chunk, &mut self.channel_bulk, cap) {
            Ok(Some(m)) => m,
            Ok(None) => return Ok(()),
            Err(e) => {
                trace!("channel {}: {e}; channel disabled", slot.handler.name());
                slot.failed = true;
                return Ok(());
            }
        };
        // The first four bytes are each channel's message header (type and
        // flags or component and packet id); never payload data.
        let head: String = msg.iter().take(4).map(|b| format!("{b:02x}")).collect();
        trace!(
            "channel {}: message of {} bytes, header {head}",
            slot.handler.name(),
            msg.len()
        );
        let mut out = ChannelOut::default();
        if let Err(e) = slot.handler.process(&msg, &mut out) {
            // A broken channel must never end the session.
            trace!("channel {}: {e}; channel disabled", slot.handler.name());
            slot.failed = true;
        }
        self.flush_channel(i, out)
    }

    fn tick_channels(&mut self) -> Result<()> {
        for i in 0..self.channels.len() {
            let slot = &mut self.channels[i];
            if slot.failed {
                continue;
            }
            let mut out = ChannelOut::default();
            if let Err(e) = slot.handler.tick(&mut out) {
                trace!("channel {}: {e}; channel disabled", slot.handler.name());
                slot.failed = true;
            }
            self.flush_channel(i, out)?;
        }
        Ok(())
    }

    fn flush_channel(&mut self, i: usize, mut out: ChannelOut) -> Result<()> {
        for msg in out.take() {
            send_channel(
                &mut self.f,
                &mut self.sec,
                self.user_id,
                &self.channels[i],
                &msg,
            )?;
        }
        Ok(())
    }

    /// Names of the virtual channels the server accepted.
    pub fn channel_names(&self) -> Vec<String> {
        self.channels
            .iter()
            .map(|s| s.handler.name().to_string())
            .collect()
    }

    /// Sends input once the session is active; before that the server rejects
    /// input as out of sequence, so events are dropped.
    pub fn send_input(&mut self, events: &[InputEvent]) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        for chunk in events.chunks(15) {
            let pdu = fastpath_input(chunk);
            match &mut self.sec {
                Some(s) => self.f.write(&s.fastpath_input(&pdu))?,
                None => self.f.write(&pdu)?,
            }
        }
        Ok(())
    }

    /// Asks the server to resend the whole screen.
    pub fn request_refresh(&mut self) -> Result<()> {
        if self.info.width == 0 || self.info.height == 0 {
            return proto("no desktop yet");
        }
        let body = pdu::refresh_rect(self.info.width, self.info.height);
        self.send_data(pdu::PDUTYPE2_REFRESH_RECT, &body)
    }

    /// Sends MCS Disconnect Provider Ultimatum; the session stays logged on.
    pub fn disconnect(mut self) {
        let _ = self
            .f
            .write(&x224::data(&mcs::disconnect_provider_ultimatum()));
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
