//! The host's core: accepting connections (one client at a time), the
//! connection sequence over TLS, the logon check, frame pacing and input
//! delivery.

use std::io;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rdp::server::connect;
use rdp::server::credssp::early_user_authorization_result;
use rdp::server::input::{
    PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON2, PTRFLAGS_BUTTON3, PTRFLAGS_DOWN, PTRFLAGS_HWHEEL,
    PTRFLAGS_MOVE, PTRFLAGS_WHEEL, PTRXFLAGS_BUTTON1, PTRXFLAGS_BUTTON2, PTRXFLAGS_DOWN,
    SYNC_CAPS_LOCK, SYNC_KANA_LOCK, SYNC_NUM_LOCK, SYNC_SCROLL_LOCK, wheel_rotation,
};
use rdp::server::pdu::{ERRINFO_RPC_INITIATED_DISCONNECT, ERRINFO_SERVER_DENIED_CONNECTION};
use rdp::server::{
    ClientInput, CredsspServer, Event, HostClipboard, NlaLogon, Rect, ServerCliprdr, ServerNames,
    ServerSession, ServerStep, ServerTransport, SessionConfig, TlsConfig,
};
use rdp::x224::{PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX};

use crate::auth::RateLimiter;
use crate::backend::{Authenticator, Button, Capturer, InputSink, NoopClipboard, Toggles};
use crate::tiles::Shadow;

/// Prints one line of the host's log to stderr.
#[macro_export]
macro_rules! info {
    ($($t:tt)*) => {
        eprintln!("[remora-host] {}", format_args!($($t)*))
    };
}

/// How the host runs its sessions.
#[derive(Clone)]
pub struct HostConfig {
    pub tls: TlsConfig,
    /// At most this many picture updates per second, and only when
    /// something changed.
    pub max_fps: u32,
    /// The connection sequence must reach the active session in this time.
    pub handshake_timeout: Duration,
    /// A client that takes no data for this long is dropped.
    pub write_timeout: Duration,
    /// Whether bidirectional clipboard sharing (`cliprdr`) is enabled.
    pub clipboard: bool,
    /// Whether the picture is compressed (`compression` in `host.toml`).
    pub compression: bool,
    /// What CredSSP needs of the host's identity; None: no NLA is offered.
    /// NLA also needs the authenticator's NT hash
    /// ([`Authenticator::nt_hash`]).
    pub nla: Option<NlaIdentity>,
}

/// The host's identity for CredSSP (MS-CSSP 3.1.5): the public key of the
/// TLS certificate, which clients bind their authentication to, and the
/// names the NTLM CHALLENGE_MESSAGE carries.
#[derive(Clone)]
pub struct NlaIdentity {
    pub public_key: Vec<u8>,
    pub names: ServerNames,
}

impl NlaIdentity {
    /// For a DER certificate and the machine's name.
    pub fn new(certificate: &[u8], host_name: &str) -> rdp::Result<NlaIdentity> {
        Ok(NlaIdentity {
            public_key: rdp::der::subject_public_key(certificate)?,
            names: ServerNames::for_host(host_name),
        })
    }
}

impl HostConfig {
    pub fn new(tls: TlsConfig) -> HostConfig {
        HostConfig {
            tls,
            max_fps: 30,
            handshake_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            nla: None,
            clipboard: false,
            compression: true,
        }
    }

    /// Offers NLA to clients that ask for it, while the authenticator has
    /// the password's NT hash.
    pub fn with_nla(mut self, nla: NlaIdentity) -> HostConfig {
        self.nla = Some(nla);
        self
    }
}

/// How soon to look at the screen again when there was no new picture: a
/// change is on its way after this and not after a whole frame's time.
const QUIET_LOOK: Duration = Duration::from_millis(5);

/// When the session looks at the screen, and when the client's input goes
/// first.
struct Pace {
    /// The time between two pictures.
    interval: Duration,
    next: Instant,
    /// Until then waiting input is handled before the next look, however
    /// late that is: a picture that takes longer than `interval` would
    /// otherwise let only one input PDU through each time.
    input_first: Instant,
}

impl Pace {
    fn new(max_fps: u32, now: Instant) -> Pace {
        Pace {
            interval: Duration::from_secs(1) / max_fps.max(1),
            next: now,
            input_first: now,
        }
    }

    /// Whether to look now; `waiting`: there may be more input to read.
    fn due(&self, now: Instant, waiting: bool) -> bool {
        now >= self.next && (!waiting || now >= self.input_first)
    }

    /// A look that began at `start` is done. `quiet`: the capturer had no
    /// new picture, which costs next to nothing; anything else counts
    /// against the frame rate, sent or not.
    fn looked(&mut self, start: Instant, now: Instant, quiet: bool) {
        self.next = start
            + if quiet {
                QUIET_LOOK.min(self.interval)
            } else {
                self.interval
            };
        self.input_first = now + self.interval;
    }
}

/// The screen and input of the machine, and the last picture sent. It
/// outlives sessions: the next client starts from the same capturer.
pub struct Desktop {
    pub capturer: Box<dyn Capturer>,
    pub input: Box<dyn InputSink>,
    pub clipboard: Box<dyn HostClipboard>,
    shadow: Option<Shadow>,
    /// Keys and buttons the current client holds down.
    held: Held,
    /// True between [`Desktop::begin_session`] and [`Desktop::end_session`].
    session_active: bool,
}

impl Desktop {
    pub fn new(capturer: Box<dyn Capturer>, input: Box<dyn InputSink>) -> Desktop {
        Desktop {
            capturer,
            input,
            clipboard: Box::new(NoopClipboard),
            shadow: None,
            held: Held::default(),
            session_active: false,
        }
    }

    /// Attaches a host clipboard backend for `cliprdr` sharing.
    pub fn with_clipboard(mut self, clipboard: Box<dyn HostClipboard>) -> Self {
        self.clipboard = clipboard;
        self
    }

    /// A client's session became active: the capturer hears of it, once per
    /// session (an activation repeated within the session changes nothing).
    fn begin_session(&mut self) {
        if !std::mem::replace(&mut self.session_active, true) {
            self.capturer.session_started();
        }
    }

    /// The client's session is over, whatever the reason: its keys and
    /// buttons are released and, if it had become active, the capturer
    /// hears that the session ended. Safe to call when no session began.
    fn end_session(&mut self) {
        self.release_held();
        if std::mem::take(&mut self.session_active) {
            self.capturer.session_ended();
        }
    }

    /// Releases whatever the client that just left still held, so that no
    /// key or button stays down on the host (a client that drops with
    /// Shift held would otherwise shift every later keystroke, a held
    /// button turn every later move into a drag).
    fn release_held(&mut self) {
        self.held.release(self.input.as_mut());
    }
}

/// The keys (scancode with its E0/E1 form, as given to
/// [`InputSink::key`]) and mouse buttons that are down, in press order.
#[derive(Debug, Default)]
struct Held {
    keys: Vec<(u16, bool)>,
    buttons: Vec<Button>,
}

impl Held {
    /// Key and button up events for everything held, last pressed first.
    fn release(&mut self, sink: &mut dyn InputSink) {
        for (code, extended) in self.keys.drain(..).rev() {
            sink.key(code, extended, false);
        }
        for b in self.buttons.drain(..).rev() {
            sink.button(b, false);
        }
    }
}

/// An input sink that notes what is held on its way to the real one.
struct Tracking<'a> {
    sink: &'a mut dyn InputSink,
    held: &'a mut Held,
}

impl InputSink for Tracking<'_> {
    fn key(&mut self, scancode: u16, extended: bool, down: bool) {
        let k = (scancode, extended);
        self.held.keys.retain(|h| *h != k);
        if down {
            self.held.keys.push(k);
        }
        self.sink.key(scancode, extended, down);
    }
    fn unicode(&mut self, ch: u16, down: bool) {
        self.sink.unicode(ch, down);
    }
    fn mouse_move(&mut self, x: u16, y: u16) {
        self.sink.mouse_move(x, y);
    }
    fn button(&mut self, b: Button, down: bool) {
        self.held.buttons.retain(|h| *h != b);
        if down {
            self.held.buttons.push(b);
        }
        self.sink.button(b, down);
    }
    fn wheel(&mut self, delta: i16, horizontal: bool) {
        self.sink.wheel(delta, horizontal);
    }
    fn sync(&mut self, toggles: Toggles) {
        self.sink.sync(toggles);
    }
    fn session_started(&mut self) {
        self.sink.session_started();
    }
}

/// How a session ended normally.
#[derive(Debug)]
pub enum SessionEnd {
    /// The client left: Shutdown Request, Disconnect Provider Ultimatum or
    /// the connection closed after activation.
    ClientLeft(String),
    /// The host is stopping.
    Stopped,
}

/// Why a connection failed.
#[derive(Debug)]
pub enum SessionError {
    /// The client offered no TLS (answered with SSL_REQUIRED_BY_SERVER).
    NoTls,
    /// Wrong credentials (answered with Set Error Info and a disconnect).
    LogonFailed,
    /// The capturer failed.
    Capture(io::Error),
    /// Transport or protocol errors, timeouts.
    Rdp(rdp::Error),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::NoTls => f.write_str("the client offered no TLS; refused"),
            SessionError::LogonFailed => f.write_str("wrong password; refused"),
            SessionError::Capture(e) => write!(f, "screen capture failed: {e}"),
            SessionError::Rdp(e) => write!(f, "{e}"),
        }
    }
}

impl From<rdp::Error> for SessionError {
    fn from(e: rdp::Error) -> Self {
        SessionError::Rdp(e)
    }
}

impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> Self {
        SessionError::Rdp(e.into())
    }
}

fn flush(s: &mut ServerSession, t: &mut ServerTransport) -> rdp::Result<()> {
    for pdu in s.take_output() {
        t.write(&pdu)?;
    }
    Ok(())
}

/// Runs one connection to its end on the calling thread. However it ends
/// (the client leaves, the host stops, an error), the keys and buttons the
/// client still held are released and the capturer is told that the session
/// it was told had started has ended.
pub fn serve_connection(
    stream: TcpStream,
    cfg: &HostConfig,
    auth: &dyn Authenticator,
    limiter: &RateLimiter,
    desk: &mut Desktop,
    stop: &AtomicBool,
) -> Result<SessionEnd, SessionError> {
    let r = serve(stream, cfg, auth, limiter, desk, stop);
    desk.end_session();
    r
}

fn serve(
    stream: TcpStream,
    cfg: &HostConfig,
    auth: &dyn Authenticator,
    limiter: &RateLimiter,
    desk: &mut Desktop,
    stop: &AtomicBool,
) -> Result<SessionEnd, SessionError> {
    let ip = stream.peer_addr().map(|a| a.ip()).ok();
    let mut t = ServerTransport::new(stream, cfg.write_timeout)?;
    let handshake_deadline = Instant::now() + cfg.handshake_timeout;

    // X.224 negotiation in the clear (MS-RDPBCGR 3.3.5.3.1), then TLS.
    let frame = t
        .read_frame(handshake_deadline)?
        .ok_or(rdp::Error::Timeout)?;
    let request = connect::parse_connection_request(&frame)?;
    // NLA needs the host's identity and the NT hash of the password.
    let nla = cfg.nla.as_ref().zip(auth.nt_hash());
    let offered = request.requested_protocols.unwrap_or(0);
    if offered & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) != 0 && nla.is_none() {
        info!(
            "{} asks for NLA, which is not available (no NT hash stored: run `remora-host set-password` again); using TLS",
            show(ip)
        );
    }
    let selected = match connect::select_protocol_nla(request.requested_protocols, nla.is_some()) {
        Ok(p) => {
            t.write(&connect::connection_confirm(p, 0))?;
            p
        }
        Err(code) => {
            t.write(&connect::negotiation_failure(code))?;
            t.close();
            return Err(SessionError::NoTls);
        }
    };
    t.accept_tls(cfg.tls.clone(), handshake_deadline)?;

    // CredSSP (MS-RDPBCGR 5.4.5.2) runs inside TLS, before the MCS connect.
    let nla_user = match nla.filter(|_| selected & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) != 0) {
        Some((identity, nt_hash)) => {
            let logon = nla_logon(&mut t, identity, &nt_hash, ip, limiter, handshake_deadline)?;
            if selected == PROTOCOL_HYBRID_EX {
                t.write(&early_user_authorization_result(true))?;
            }
            Some(logon)
        }
        None => None,
    };

    let (width, height) = desk.capturer.size();
    let mut s = ServerSession::new(SessionConfig {
        width,
        height,
        requested_protocols: request.requested_protocols.unwrap_or(0),
        selected_protocol: selected,
        compression: cfg.compression,
    });
    let mut pace = Pace::new(cfg.max_fps, Instant::now());
    let mut next_clipboard = Instant::now();
    let mut pending = Pending::default();
    let mut clip = ServerCliprdr::new(cfg.clipboard);
    let mut mouse = Pointer {
        last: None,
        width,
        height,
    };

    loop {
        if stop.load(Ordering::Relaxed) {
            s.disconnect(ERRINFO_RPC_INITIATED_DISCONNECT);
            let _ = flush(&mut s, &mut t);
            t.close();
            return Ok(SessionEnd::Stopped);
        }
        let now = Instant::now();
        let deadline = if s.is_active() {
            pace.next
        } else {
            if now >= handshake_deadline {
                return Err(rdp::Error::Timeout.into());
            }
            handshake_deadline.min(now + Duration::from_millis(200))
        };
        let frame = match t.read_frame(deadline) {
            Ok(f) => f,
            Err(rdp::Error::ConnectionLost(m)) if s.is_active() => {
                return Ok(SessionEnd::ClientLeft(m));
            }
            Err(e) => return Err(e.into()),
        };
        let waiting = frame.is_some();
        if let Some(frame) = frame {
            for event in s.handle(&frame)? {
                match event {
                    Event::Logon(c) => {
                        // Over NLA the password was proven by CredSSP; the
                        // Client Info PDU's password (mstsc sends none) is
                        // not looked at again.
                        if let Some(logon) = &nla_user {
                            info!(
                                "logon of {:?} from {} accepted (NLA)",
                                logon.authenticated.user,
                                show(ip)
                            );
                            s.accept_logon()?;
                        } else if auth.check(&c.user, &c.domain, &c.password) {
                            if let Some(ip) = ip {
                                limiter.success(ip);
                            }
                            info!("logon of {:?} from {} accepted (TLS)", c.user, show(ip));
                            auth.password_accepted(&c.password);
                            s.accept_logon()?;
                        } else {
                            let delay =
                                ip.map_or(Duration::ZERO, |ip| limiter.failure(ip, Instant::now()));
                            info!(
                                "wrong password for {:?} from {}; refused after {} ms",
                                c.user,
                                show(ip),
                                delay.as_millis()
                            );
                            std::thread::sleep(delay);
                            s.reject_logon(ERRINFO_SERVER_DENIED_CONNECTION);
                            let _ = flush(&mut s, &mut t);
                            t.close();
                            return Err(SessionError::LogonFailed);
                        }
                    }
                    Event::Active => {
                        info!("session active, {width}x{height}");
                        desk.begin_session();
                        desk.input.session_started();
                        pending.full = true;
                        s.send_default_pointer();
                        if cfg.clipboard && s.has_channel("cliprdr") {
                            for msg in clip.start(desk.clipboard.as_mut()) {
                                s.send_channel("cliprdr", &msg);
                            }
                        }
                    }
                    Event::Input(input) => {
                        let mut sink = Tracking {
                            sink: desk.input.as_mut(),
                            held: &mut desk.held,
                        };
                        for e in input {
                            deliver(&mut sink, &mut mouse, e);
                        }
                    }
                    Event::Refresh(rects) => pending.areas.extend(rects),
                    Event::Output { allowed, area } => {
                        pending.suppressed = !allowed;
                        if allowed {
                            pending
                                .areas
                                .push(area.unwrap_or(Rect::new(0, 0, width, height)));
                        }
                    }
                    Event::Channel { name, data } => {
                        if name.eq_ignore_ascii_case("cliprdr") {
                            match clip.handle(&data, desk.clipboard.as_mut()) {
                                Ok(replies) => {
                                    for msg in replies {
                                        s.send_channel("cliprdr", &msg);
                                    }
                                }
                                Err(e) => info!("clipboard protocol error (ignored): {e}"),
                            }
                        }
                    }
                    Event::Closed(why) => {
                        let _ = flush(&mut s, &mut t);
                        t.close();
                        return Ok(SessionEnd::ClientLeft(why));
                    }
                }
            }
        }
        flush(&mut s, &mut t)?;
        let start = Instant::now();
        if s.is_active() && pace.due(start, waiting) {
            if start >= next_clipboard {
                next_clipboard = start + pace.interval;
                if cfg.clipboard && s.has_channel("cliprdr") {
                    for msg in clip.tick(desk.clipboard.as_mut()) {
                        s.send_channel("cliprdr", &msg);
                    }
                }
            }
            let quiet = !pending.suppressed && !send_picture(&mut s, desk, &mut pending)?;
            flush(&mut s, &mut t)?;
            pace.looked(start, Instant::now(), quiet);
        }
    }
}

/// Runs CredSSP as the server (MS-CSSP 3.1.5) over the TLS connection until
/// the client's logon is complete. A refused logon counts in the rate
/// limiter like a wrong Client Info password: the answer waits for the
/// doubling delay, then the connection ends.
fn nla_logon(
    t: &mut ServerTransport,
    identity: &NlaIdentity,
    nt_hash: &[u8; 16],
    ip: Option<IpAddr>,
    limiter: &RateLimiter,
    deadline: Instant,
) -> Result<NlaLogon, SessionError> {
    let mut server =
        CredsspServer::new(nt_hash, identity.names.clone(), identity.public_key.clone())?;
    loop {
        let request = t.read_der(deadline)?.ok_or(rdp::Error::Timeout)?;
        let step = match server.handle(&request) {
            Ok(step) => step,
            Err(e) => {
                // A token we cannot serve: say what kind (first byte and
                // length, nothing more of it), tell the client with a
                // TSRequest errorCode, then close. No password was tried,
                // so the limiter does not count it.
                let token = server
                    .first_token_summary()
                    .map_or_else(String::new, |(b, n)| {
                        format!(" (first negoToken: byte {b:#04x}, {n} bytes)")
                    });
                info!("NLA from {} failed: {e}{token}", show(ip));
                if let Some(reply) = server.error_reply() {
                    let _ = t.write(&reply);
                }
                t.close();
                return Err(e.into());
            }
        };
        match step {
            ServerStep::Reply(reply) => t.write(&reply)?,
            ServerStep::Done(logon) => {
                if let Some(ip) = ip {
                    limiter.success(ip);
                }
                return Ok(*logon);
            }
            ServerStep::Refused {
                reply,
                user,
                reason,
            } => {
                let delay = ip.map_or(Duration::ZERO, |ip| limiter.failure(ip, Instant::now()));
                info!(
                    "NLA logon of {} from {} refused ({reason}); answered after {} ms",
                    user.map_or_else(|| "an unknown user".into(), |u| format!("{u:?}")),
                    show(ip),
                    delay.as_millis()
                );
                std::thread::sleep(delay);
                if let Some(reply) = reply {
                    let _ = t.write(&reply);
                }
                t.close();
                return Err(SessionError::LogonFailed);
            }
        }
    }
}

fn show(ip: Option<IpAddr>) -> String {
    ip.map_or_else(|| "an unknown address".into(), |ip| ip.to_string())
}

/// Picture work waiting for the next frame tick.
#[derive(Default)]
struct Pending {
    /// Send the whole desktop (after activation).
    full: bool,
    /// Areas the client asked for again.
    areas: Vec<Rect>,
    /// Suppress Output is in force.
    suppressed: bool,
}

/// Captures what changed and queues it, with any area the client asked for.
/// False when the capturer had no new picture and none was asked for.
fn send_picture(
    s: &mut ServerSession,
    desk: &mut Desktop,
    p: &mut Pending,
) -> Result<bool, SessionError> {
    let (w, h) = desk.capturer.size();
    let first = desk.shadow.is_none();
    let shadow = desk.shadow.get_or_insert_with(|| Shadow::new(w, h));
    // The very first picture is worth waiting for a moment.
    let wait = if first {
        Duration::from_secs(1)
    } else {
        Duration::ZERO
    };
    let frame = desk
        .capturer
        .next_frame(wait)
        .map_err(SessionError::Capture)?;
    let captured = frame.is_some();
    let mut cells = match frame {
        Some(frame) => shadow.apply(&frame),
        None => Vec::new(),
    };
    if std::mem::take(&mut p.full) {
        cells = shadow.all_cells();
        p.areas.clear();
    } else if !p.areas.is_empty() {
        cells.extend(shadow.cells(&std::mem::take(&mut p.areas)));
        cells.sort_by_key(|c| (c.y, c.x));
        cells.dedup();
    }
    if !cells.is_empty() {
        s.send_tiles(&shadow.tiles(&cells))?;
    }
    Ok(captured || !cells.is_empty())
}

/// The last pointer position given to the sink, and the desktop bounds.
struct Pointer {
    last: Option<(u16, u16)>,
    width: u16,
    height: u16,
}

impl Pointer {
    /// Moves the pointer first when a button event comes from elsewhere.
    fn move_to(&mut self, sink: &mut dyn InputSink, x: u16, y: u16, always: bool) {
        let pos = (
            x.min(self.width.saturating_sub(1)),
            y.min(self.height.saturating_sub(1)),
        );
        if always || self.last != Some(pos) {
            sink.mouse_move(pos.0, pos.1);
            self.last = Some(pos);
        }
    }
}

/// Hands one client input event to the sink (MS-RDPBCGR 2.2.8.1.1.3.1.1).
fn deliver(sink: &mut dyn InputSink, mouse: &mut Pointer, e: ClientInput) {
    match e {
        ClientInput::Key {
            scancode,
            extended,
            extended1,
            down,
        } => {
            let code = if extended1 {
                0xE100 | u16::from(scancode)
            } else {
                u16::from(scancode)
            };
            sink.key(code, extended, down);
        }
        ClientInput::Unicode { code, down } => sink.unicode(code, down),
        ClientInput::Mouse { flags, x, y } => {
            if flags & PTRFLAGS_WHEEL != 0 {
                // The position of a wheel event is not used.
                sink.wheel(wheel_rotation(flags), false);
            } else if flags & PTRFLAGS_HWHEEL != 0 {
                sink.wheel(wheel_rotation(flags), true);
            } else {
                mouse.move_to(sink, x, y, flags & PTRFLAGS_MOVE != 0);
                let down = flags & PTRFLAGS_DOWN != 0;
                for (bit, b) in [
                    (PTRFLAGS_BUTTON1, Button::Left),
                    (PTRFLAGS_BUTTON2, Button::Right),
                    (PTRFLAGS_BUTTON3, Button::Middle),
                ] {
                    if flags & bit != 0 {
                        sink.button(b, down);
                    }
                }
            }
        }
        ClientInput::MouseX { flags, x, y } => {
            mouse.move_to(sink, x, y, false);
            let down = flags & PTRXFLAGS_DOWN != 0;
            if flags & PTRXFLAGS_BUTTON1 != 0 {
                sink.button(Button::X1, down);
            }
            if flags & PTRXFLAGS_BUTTON2 != 0 {
                sink.button(Button::X2, down);
            }
        }
        // Not advertised (no TS_INPUT_FLAG_MOUSE_RELATIVE): ignored.
        ClientInput::RelativeMouse { .. } => {}
        ClientInput::Sync { toggles } => sink.sync(Toggles {
            scroll_lock: toggles & SYNC_SCROLL_LOCK != 0,
            num_lock: toggles & SYNC_NUM_LOCK != 0,
            caps_lock: toggles & SYNC_CAPS_LOCK != 0,
            kana_lock: toggles & SYNC_KANA_LOCK != 0,
        }),
    }
}

/// The accepting side: one session at a time on a worker thread; a second
/// client is refused (its connection is closed at once) while one is
/// active, and addresses over their failure limit are refused before TLS.
pub struct Host {
    pub config: HostConfig,
    pub auth: Arc<dyn Authenticator>,
    pub limiter: Arc<RateLimiter>,
}

impl Host {
    /// Accepts on `listener` until `stop` is set; then ends the running
    /// session (Set Error Info and a disconnect) and returns.
    pub fn run(
        self,
        listener: TcpListener,
        desktop: Desktop,
        stop: Arc<AtomicBool>,
    ) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        let busy = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<TcpStream>();
        let worker = {
            let busy = busy.clone();
            let stop = stop.clone();
            let Host {
                config,
                auth,
                limiter,
            } = self;
            let limiter_w = limiter.clone();
            let mut desktop = desktop;
            let handle = std::thread::Builder::new()
                .name("remora-host-session".into())
                .spawn(move || {
                    for stream in rx {
                        let peer = stream.peer_addr().ok();
                        let r = serve_connection(
                            stream,
                            &config,
                            auth.as_ref(),
                            &limiter_w,
                            &mut desktop,
                            &stop,
                        );
                        match (peer, r) {
                            (Some(p), Ok(end)) => info!("{p}: session ended: {end:?}"),
                            (Some(p), Err(e)) => info!("{p}: {e}"),
                            (None, r) => info!("session ended: {r:?}"),
                        }
                        busy.store(false, Ordering::Release);
                    }
                })?;
            (handle, limiter)
        };
        let (handle, limiter) = worker;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    stream.set_nonblocking(false)?;
                    if !limiter.allowed(peer.ip(), Instant::now()) {
                        info!("{peer}: refused, too many wrong passwords; try again later");
                        drop(stream);
                    } else if busy.swap(true, Ordering::AcqRel) {
                        info!("{peer}: refused, another session is active");
                        drop(stream);
                    } else {
                        info!("{peer}: connected");
                        if tx.send(stream).is_err() {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    info!("accept failed: {e}");
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
        drop(tx);
        let _ = handle.join();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_still_screen_is_watched_closely_and_pictures_keep_the_rate() {
        let t = Instant::now();
        let mut p = Pace::new(25, t);
        assert!(p.due(t, false));
        p.looked(t, t, true);
        assert!(!p.due(t + 4 * MS, false));
        assert!(p.due(t + QUIET_LOOK, false));
        // A picture, sent or found unchanged: a whole frame's time, counted
        // from when the look began.
        p.looked(t, t + 10 * MS, false);
        assert!(!p.due(t + 39 * MS, false));
        assert!(p.due(t + 40 * MS, false));
        // Above 200 pictures per second the rate itself is the shorter wait.
        let mut fast = Pace::new(1000, t);
        fast.looked(t, t, true);
        assert!(fast.due(t + MS, false));
    }

    #[test]
    fn waiting_input_goes_before_an_overdue_picture_but_not_forever() {
        let t = Instant::now();
        let mut p = Pace::new(25, t);
        // The picture took 100 ms, so the next one is overdue at once.
        let done = t + 100 * MS;
        p.looked(t, done, false);
        assert!(p.due(done, false));
        assert!(!p.due(done, true));
        assert!(!p.due(done + 39 * MS, true));
        assert!(p.due(done + 40 * MS, true));
    }

    #[derive(Default)]
    struct Rec(Vec<String>);

    impl InputSink for Rec {
        fn key(&mut self, scancode: u16, extended: bool, down: bool) {
            self.0.push(format!("key {scancode:#x} {extended} {down}"));
        }
        fn unicode(&mut self, ch: u16, down: bool) {
            self.0.push(format!("unicode {ch:#x} {down}"));
        }
        fn mouse_move(&mut self, x: u16, y: u16) {
            self.0.push(format!("move {x} {y}"));
        }
        fn button(&mut self, b: Button, down: bool) {
            self.0.push(format!("{b:?} {down}"));
        }
        fn wheel(&mut self, delta: i16, horizontal: bool) {
            self.0.push(format!("wheel {delta} {horizontal}"));
        }
        fn sync(&mut self, t: Toggles) {
            self.0.push(format!("sync {} {}", t.num_lock, t.caps_lock));
        }
        fn session_started(&mut self) {
            self.0.push("session started".into());
        }
    }

    /// A capturer that counts the session hooks into a shared log.
    struct Hooks(std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>);

    impl Capturer for Hooks {
        fn size(&self) -> (u16, u16) {
            (1, 1)
        }
        fn next_frame(&mut self, _: Duration) -> io::Result<Option<crate::Frame<'_>>> {
            Ok(None)
        }
        fn session_started(&mut self) {
            self.0.lock().unwrap().push("started");
        }
        fn session_ended(&mut self) {
            self.0.lock().unwrap().push("ended");
        }
    }

    #[test]
    fn a_session_is_started_and_ended_once_however_often_it_is_reported() {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut desk = Desktop::new(Box::new(Hooks(log.clone())), Box::new(Rec::default()));
        // Nothing began: nothing to end (a connection that never activated).
        desk.end_session();
        assert!(log.lock().unwrap().is_empty());
        // A repeated activation is the same session.
        desk.begin_session();
        desk.begin_session();
        assert_eq!(*log.lock().unwrap(), ["started"]);
        desk.end_session();
        desk.end_session();
        assert_eq!(*log.lock().unwrap(), ["started", "ended"]);
        // The next client's session is a new one.
        desk.begin_session();
        desk.end_session();
        assert_eq!(
            *log.lock().unwrap(),
            ["started", "ended", "started", "ended"]
        );
    }

    #[test]
    fn the_tracking_sink_passes_the_session_start_on() {
        let mut rec = Rec::default();
        let mut held = Held::default();
        Tracking {
            sink: &mut rec,
            held: &mut held,
        }
        .session_started();
        assert_eq!(rec.0, ["session started"]);
    }

    #[test]
    fn input_events_map_to_the_sink() {
        let mut rec = Rec::default();
        let mut p = Pointer {
            last: None,
            width: 800,
            height: 600,
        };
        for e in [
            ClientInput::Mouse {
                flags: PTRFLAGS_MOVE,
                x: 10,
                y: 20,
            },
            // A click at the same place: no extra move.
            ClientInput::Mouse {
                flags: PTRFLAGS_BUTTON1 | PTRFLAGS_DOWN,
                x: 10,
                y: 20,
            },
            // A release elsewhere (clamped to the desktop): moved first.
            ClientInput::Mouse {
                flags: PTRFLAGS_BUTTON1,
                x: 900,
                y: 30,
            },
            ClientInput::Mouse {
                flags: PTRFLAGS_WHEEL | 0x0100 | 0x88,
                x: 0,
                y: 0,
            },
            ClientInput::Mouse {
                flags: PTRFLAGS_HWHEEL | 0x78,
                x: 0,
                y: 0,
            },
            ClientInput::MouseX {
                flags: PTRXFLAGS_DOWN | PTRXFLAGS_BUTTON2,
                x: 799,
                y: 30,
            },
            ClientInput::Key {
                scancode: 0x1D,
                extended: false,
                extended1: true,
                down: true,
            },
            ClientInput::Key {
                scancode: 0x48,
                extended: true,
                extended1: false,
                down: false,
            },
            ClientInput::Unicode {
                code: 0x20AC,
                down: true,
            },
            ClientInput::Sync {
                toggles: SYNC_NUM_LOCK,
            },
            ClientInput::RelativeMouse {
                flags: PTRFLAGS_MOVE,
                dx: 1,
                dy: 1,
            },
        ] {
            deliver(&mut rec, &mut p, e);
        }
        assert_eq!(
            rec.0,
            [
                "move 10 20",
                "Left true",
                "move 799 30",
                "Left false",
                "wheel -120 false",
                "wheel 120 true",
                "X2 true",
                "key 0xe11d false true",
                "key 0x48 true false",
                "unicode 0x20ac true",
                "sync true false",
            ]
        );
    }

    #[test]
    fn what_a_client_still_holds_is_released_last_pressed_first() {
        let mut rec = Rec::default();
        let mut held = Held::default();
        let mut p = Pointer {
            last: Some((5, 5)),
            width: 800,
            height: 600,
        };
        let key = |scancode, extended, down| ClientInput::Key {
            scancode,
            extended,
            extended1: false,
            down,
        };
        {
            let mut sink = Tracking {
                sink: &mut rec,
                held: &mut held,
            };
            for e in [
                key(0x2A, false, true), // left Shift
                key(0x1E, false, true), // A
                key(0x1E, false, true), // A repeats: still held once
                key(0x48, true, true),  // Up
                key(0x1E, false, false),
                ClientInput::Mouse {
                    flags: PTRFLAGS_BUTTON2 | PTRFLAGS_DOWN,
                    x: 5,
                    y: 5,
                },
                ClientInput::Mouse {
                    flags: PTRFLAGS_BUTTON1 | PTRFLAGS_DOWN,
                    x: 5,
                    y: 5,
                },
                ClientInput::Mouse {
                    flags: PTRFLAGS_BUTTON2,
                    x: 5,
                    y: 5,
                },
            ] {
                deliver(&mut sink, &mut p, e);
            }
        }
        rec.0.clear();
        held.release(&mut rec);
        assert_eq!(
            rec.0,
            ["key 0x48 true false", "key 0x2a false false", "Left false"]
        );
        // Released once: a second end of session sends nothing.
        rec.0.clear();
        held.release(&mut rec);
        assert!(rec.0.is_empty());
    }
}
