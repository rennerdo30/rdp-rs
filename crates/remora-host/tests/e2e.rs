//! End to end over loopback: the host with the demo capturer (static
//! pattern) and a recording input sink, and the `rdp` crate's own client.
//! Every socket is on 127.0.0.1 and every wait has a deadline.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rdp::input::{PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON2};
use rdp::{CertificateCheck, Client, Config, InputEvent};
use remora_host::auth::{PasswordAuthenticator, RateLimit, RateLimiter};
use remora_host::backend::demo;
use remora_host::host::NlaIdentity;
use remora_host::{Button, Capturer, Desktop, Frame, Host, HostConfig, InputSink, Toggles, cert};

const PASSWORD: &str = "correct horse battery";
const W: u16 = 320;
const H: u16 = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rec {
    Key(u16, bool, bool),
    Unicode(u16, bool),
    Move(u16, u16),
    Button(Button, bool),
    Wheel(i16, bool),
    Sync(Toggles),
    SessionStarted,
}

/// Records every event; also forwards it to the demo sink so the picture
/// shows the input.
struct Recorder {
    log: Arc<Mutex<Vec<Rec>>>,
    demo: demo::DemoInput,
}

impl Recorder {
    fn push(&self, r: Rec) {
        self.log.lock().unwrap().push(r);
    }
}

impl InputSink for Recorder {
    fn key(&mut self, scancode: u16, extended: bool, down: bool) {
        self.push(Rec::Key(scancode, extended, down));
        self.demo.key(scancode, extended, down);
    }
    fn unicode(&mut self, ch: u16, down: bool) {
        self.push(Rec::Unicode(ch, down));
        self.demo.unicode(ch, down);
    }
    fn mouse_move(&mut self, x: u16, y: u16) {
        self.push(Rec::Move(x, y));
        self.demo.mouse_move(x, y);
    }
    fn button(&mut self, b: Button, down: bool) {
        self.push(Rec::Button(b, down));
        self.demo.button(b, down);
    }
    fn wheel(&mut self, delta: i16, horizontal: bool) {
        self.push(Rec::Wheel(delta, horizontal));
    }
    fn sync(&mut self, toggles: Toggles) {
        self.push(Rec::Sync(toggles));
    }
    fn session_started(&mut self) {
        self.push(Rec::SessionStarted);
    }
}

/// What the capturer hears of the sessions.
type CaptureLog = Arc<Mutex<Vec<&'static str>>>;

/// The demo capturer that notes the session hooks and fails on demand.
struct Watched {
    inner: demo::DemoCapturer,
    events: CaptureLog,
    fail: Arc<AtomicBool>,
}

impl Capturer for Watched {
    fn size(&self) -> (u16, u16) {
        self.inner.size()
    }
    fn next_frame(&mut self, timeout: Duration) -> std::io::Result<Option<Frame<'_>>> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("the screen went away"));
        }
        self.inner.next_frame(timeout)
    }
    fn session_started(&mut self) {
        self.events.lock().unwrap().push("started");
    }
    fn session_ended(&mut self) {
        self.events.lock().unwrap().push("ended");
    }
}

struct TestHost {
    port: u16,
    fingerprint: String,
    log: Arc<Mutex<Vec<Rec>>>,
    capture: CaptureLog,
    /// Makes the capturer fail its next frame.
    fail_capture: Arc<AtomicBool>,
    limiter: Arc<RateLimiter>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: PathBuf,
}

impl Drop for TestHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// How much of NLA the test host has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Nla {
    /// No NLA identity, as before RDP-95: TLS only.
    Off,
    /// The certificate's identity and the password's NT hash.
    On,
    /// The identity but no NT hash: a data directory from before NLA.
    NoHash,
}

/// The default limits with a short first delay, to keep the tests quick.
fn fast_limit() -> RateLimit {
    RateLimit {
        base_delay: Duration::from_millis(10),
        ..RateLimit::default()
    }
}

fn start_host(name: &str) -> TestHost {
    start_host_custom(name, Nla::Off, fast_limit(), true)
}

fn start_host_with(name: &str, nla: Nla, limit: RateLimit) -> TestHost {
    start_host_custom(name, nla, limit, true)
}

fn start_host_custom(name: &str, nla: Nla, limit: RateLimit, compression: bool) -> TestHost {
    let dir = std::env::temp_dir().join(format!("remora-host-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let id = cert::load_or_create(&dir, &cert::FileModeOnly).unwrap();
    let tls = rdp::server::tls_config(id.certificate.clone(), id.private_key.to_vec()).unwrap();
    let hash = remora_host::auth::hash_password(PASSWORD).unwrap();
    let mut config = HostConfig::new(tls);
    config.handshake_timeout = Duration::from_secs(15);
    config.write_timeout = Duration::from_secs(10);
    config.compression = compression;
    if nla != Nla::Off {
        config = config.with_nla(NlaIdentity::new(&id.certificate, "E2E-HOST").unwrap());
    }
    let mut auth = PasswordAuthenticator::from_hash(&hash).unwrap();
    if nla == Nla::On {
        auth = auth.with_nt_hash(remora_host::auth::nt_hash_of(PASSWORD));
    }
    let limiter = Arc::new(RateLimiter::new(limit));
    let host = Host {
        config,
        auth: Arc::new(auth),
        limiter: limiter.clone(),
    };
    let (capturer, demo_input) = demo::demo(W, H, false, false);
    let log = Arc::new(Mutex::new(Vec::new()));
    let input = Recorder {
        log: log.clone(),
        demo: demo_input,
    };
    let capture = CaptureLog::default();
    let fail_capture = Arc::new(AtomicBool::new(false));
    let capturer = Watched {
        inner: capturer,
        events: capture.clone(),
        fail: fail_capture.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || {
        host.run(
            listener,
            Desktop::new(Box::new(capturer), Box::new(input)),
            stop2,
        )
        .unwrap();
    });
    TestHost {
        port,
        fingerprint: id.fingerprint(),
        log,
        capture,
        fail_capture,
        limiter,
        stop,
        thread: Some(thread),
        dir,
    }
}

fn client_config(h: &TestHost, password: &str) -> Config {
    let mut cfg = Config::new("127.0.0.1", "tester", password);
    cfg.port = h.port;
    cfg.width = 640;
    cfg.height = 480;
    cfg.timeout = Duration::from_secs(15);
    let fp = h.fingerprint.clone();
    cfg.verify_certificate = Some(CertificateCheck(Arc::new(move |c| c.fingerprint() == fp)));
    cfg
}

/// The demo's static pattern as the client's framebuffer holds it.
fn expected_picture() -> Vec<u32> {
    let mut v = Vec::with_capacity(usize::from(W) * usize::from(H));
    for y in 0..H {
        for x in 0..W {
            let [b, g, r, _] = demo::base_pixel(x, y, W, H);
            v.push(u32::from(b) | u32::from(g) << 8 | u32::from(r) << 16);
        }
    }
    v
}

/// Polls the client until `done` or the deadline.
fn poll_until(c: &mut Client, what: &str, mut done: impl FnMut(&Client) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !done(c) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        let out = c.poll(Duration::from_millis(20)).unwrap();
        assert!(out.closed.is_none(), "session closed: {:?}", out.closed);
    }
}

#[test]
fn client_sees_the_desktop_and_its_input_arrives() {
    let host = start_host("full");
    let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
    // The host's size wins over the client's 640 x 480.
    assert_eq!((client.info().width, client.info().height), (W, H));
    assert_eq!(client.info().bpp, 32);
    assert_eq!(client.info().protocol, rdp::x224::PROTOCOL_SSL);
    assert!(client.info().unicode_input());

    // The first full frame, pixel-exact.
    let want = expected_picture();
    poll_until(&mut client, "the first full frame", |c| {
        c.is_active() && c.framebuffer().pixels == want
    });

    // A second client is refused while this one is connected.
    let mut second = TcpStream::connect(("127.0.0.1", host.port)).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = second.write_all(&rdp::x224::connection_request("other", 1));
    let mut buf = [0u8; 64];
    match second.read(&mut buf) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        r => panic!("second client got {r:?}"),
    }

    client
        .send_input(&[
            InputEvent::Key {
                scancode: 0x1E,
                extended: false,
                down: true,
            },
            InputEvent::Key {
                scancode: 0x1E,
                extended: false,
                down: false,
            },
            InputEvent::Key {
                scancode: 0x48,
                extended: true,
                down: true,
            },
            InputEvent::Unicode {
                code: 0x20AC,
                down: true,
            },
            InputEvent::Unicode {
                code: 0x20AC,
                down: false,
            },
            InputEvent::mouse_move(100, 50),
            InputEvent::mouse_button(PTRFLAGS_BUTTON1, true, 100, 50),
            InputEvent::mouse_button(PTRFLAGS_BUTTON1, false, 100, 50),
            InputEvent::mouse_button(PTRFLAGS_BUTTON2, true, 120, 60),
            InputEvent::wheel(-120, 120, 60),
            // Horizontal wheel, 120 to the right (PTRFLAGS_HWHEEL).
            InputEvent::Mouse {
                flags: 0x0400 | 120,
                x: 120,
                y: 60,
            },
        ])
        .unwrap();
    let expected = vec![
        Rec::SessionStarted,
        Rec::Key(0x1E, false, true),
        Rec::Key(0x1E, false, false),
        Rec::Key(0x48, true, true),
        Rec::Unicode(0x20AC, true),
        Rec::Unicode(0x20AC, false),
        Rec::Move(100, 50),
        Rec::Button(Button::Left, true),
        Rec::Button(Button::Left, false),
        Rec::Move(120, 60),
        Rec::Button(Button::Right, true),
        Rec::Wheel(-120, false),
        Rec::Wheel(120, true),
    ];
    let log = host.log.clone();
    poll_until(&mut client, "the input events", |_| {
        log.lock().unwrap().len() >= expected.len()
    });
    assert_eq!(*host.log.lock().unwrap(), expected);

    // The demo draws the input: the crosshair's white centre at the last
    // pointer position reaches the client as a picture update.
    poll_until(&mut client, "the crosshair", |c| {
        c.framebuffer().pixels[60 * usize::from(W) + 120] == 0x00FF_FFFF
    });
    client.disconnect();

    // The client left with Up and the right button held: the host lets go
    // of both, so nothing stays down for the next client.
    let released = [
        Rec::Key(0x48, true, false),
        Rec::Button(Button::Right, false),
    ];
    let deadline = Instant::now() + Duration::from_secs(10);
    while host.log.lock().unwrap().len() < expected.len() + released.len() {
        assert!(Instant::now() < deadline, "held input was not released");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(host.log.lock().unwrap()[expected.len()..], released);
}

/// The same picture arrives with compression on and off, in far fewer bytes
/// with it.
#[test]
fn compression_shrinks_the_picture() {
    let want = expected_picture();
    let received = [true, false].map(|compression| {
        let host = start_host_custom(
            &format!("compression-{compression}"),
            Nla::Off,
            fast_limit(),
            compression,
        );
        let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
        poll_until(&mut client, "the first full frame", |c| {
            c.is_active() && c.framebuffer().pixels == want
        });
        let bytes = client.stats().bytes_in;
        client.disconnect();
        bytes
    });
    let raw = u64::from(W) * u64::from(H) * 4;
    assert!(received[1] > raw, "uncompressed: {received:?}");
    assert!(received[0] < raw / 5, "compressed: {received:?}");
}

#[test]
fn wrong_password_is_refused_without_a_picture() {
    let host = start_host("wrong");
    let err = match Client::connect(&client_config(&host, "not the password")) {
        Ok(_) => panic!("a wrong password connected"),
        Err(e) => e,
    };
    assert!(
        matches!(
            err,
            rdp::Error::Disconnected(_) | rdp::Error::ConnectionLost(_)
        ),
        "{err:?}"
    );
    assert!(host.log.lock().unwrap().is_empty());
    // The right password still gets in afterwards.
    let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
    poll_until(&mut client, "activation", Client::is_active);
    client.disconnect();
}

/// The sink hears of every activated session once, and of none that never
/// became active, so that it can forget what the previous client left.
#[test]
fn the_sink_is_told_when_each_session_starts() {
    let host = start_host("sessions");
    for round in 1..=2 {
        // The host serves one client at a time and frees itself a moment
        // after one leaves: connect again until it accepts.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut client = loop {
            match Client::connect(&client_config(&host, PASSWORD)) {
                Ok(c) => break c,
                Err(e) => {
                    assert!(Instant::now() < deadline, "round {round} refused: {e}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        poll_until(&mut client, "activation", Client::is_active);
        poll_until(&mut client, "the sink's session start", |_| {
            host.log.lock().unwrap().len() == round
        });
        client.disconnect();
        // A refused logon in between is no session.
        let _ = Client::connect(&client_config(&host, "not the password"));
    }
    assert_eq!(
        *host.log.lock().unwrap(),
        [Rec::SessionStarted, Rec::SessionStarted]
    );
}

/// Polls the capturer's log until it holds `want` or the deadline.
fn wait_for_capture_log(log: &CaptureLog, want: &[&str]) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while *log.lock().unwrap() != want {
        assert!(
            Instant::now() < deadline,
            "the capturer heard {:?}, not {want:?}",
            log.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The capturer hears of every activated session once and of its end once,
/// and of nothing for a logon that was refused.
#[test]
fn the_capturer_is_told_when_each_session_starts_and_ends() {
    let host = start_host("capture-sessions");
    for round in 1..=2 {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut client = loop {
            match Client::connect(&client_config(&host, PASSWORD)) {
                Ok(c) => break c,
                Err(e) => {
                    assert!(Instant::now() < deadline, "round {round} refused: {e}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        poll_until(&mut client, "activation", Client::is_active);
        let started = ["started", "ended"].repeat(round - 1);
        let running: Vec<&str> = started.iter().copied().chain(["started"]).collect();
        wait_for_capture_log(&host.capture, &running);
        client.disconnect();
        let done: Vec<&str> = started
            .iter()
            .copied()
            .chain(["started", "ended"])
            .collect();
        wait_for_capture_log(&host.capture, &done);
        // A refused logon in between is no session.
        let _ = Client::connect(&client_config(&host, "not the password"));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        *host.capture.lock().unwrap(),
        ["started", "ended", "started", "ended"]
    );
}

/// The session ends for the capturer on every way out: the capture fails,
/// the connection drops without a goodbye, the host stops.
#[test]
fn the_capturer_hears_the_end_of_a_session_that_fails_or_is_cut() {
    let host = start_host("capture-ends");

    // The capture itself fails.
    let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
    poll_until(&mut client, "activation", Client::is_active);
    wait_for_capture_log(&host.capture, &["started"]);
    host.fail_capture.store(true, Ordering::Relaxed);
    wait_for_capture_log(&host.capture, &["started", "ended"]);
    drop(client);
    host.fail_capture.store(false, Ordering::Relaxed);

    // The connection drops with no goodbye.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client = loop {
        match Client::connect(&client_config(&host, PASSWORD)) {
            Ok(c) => break c,
            Err(e) => {
                assert!(Instant::now() < deadline, "second client refused: {e}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    poll_until(&mut client, "activation", Client::is_active);
    wait_for_capture_log(&host.capture, &["started", "ended", "started"]);
    drop(client);
    wait_for_capture_log(&host.capture, &["started", "ended", "started", "ended"]);

    // The host stops while a client is connected: the end is there by the
    // time the host thread has been joined.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client = loop {
        match Client::connect(&client_config(&host, PASSWORD)) {
            Ok(c) => break c,
            Err(e) => {
                assert!(Instant::now() < deadline, "third client refused: {e}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    poll_until(&mut client, "activation", Client::is_active);
    wait_for_capture_log(
        &host.capture,
        &["started", "ended", "started", "ended", "started"],
    );
    let capture = host.capture.clone();
    drop(host);
    assert_eq!(
        *capture.lock().unwrap(),
        ["started", "ended", "started", "ended", "started", "ended"]
    );
    drop(client);
}

#[test]
fn client_without_tls_is_refused() {
    let host = start_host("notls");
    for protocols in [rdp::x224::PROTOCOL_RDP, rdp::x224::PROTOCOL_HYBRID] {
        let mut s = TcpStream::connect(("127.0.0.1", host.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&rdp::x224::connection_request("plain", protocols))
            .unwrap();
        let mut confirm = vec![0u8; 19];
        s.read_exact(&mut confirm).unwrap();
        let err = rdp::x224::parse_connection_confirm(&confirm).unwrap_err();
        assert!(err.to_string().contains("SSL_REQUIRED_BY_SERVER"), "{err}");
        // And the host closes the connection.
        let mut rest = [0u8; 8];
        assert_eq!(s.read(&mut rest).unwrap_or(0), 0);
        // The host is free for the next client (the session thread ended).
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---- NLA (RDP-95) ----

/// Connects, retrying while the host frees itself from the previous client.
fn connect_when_free(cfg: &Config) -> Client {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::connect(cfg) {
            Ok(c) => return c,
            Err(e) => {
                assert!(Instant::now() < deadline, "the host stayed busy: {e}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// A client with a wrong password until the host answers with the NLA
/// refusal; a connection closed because the host was still busy with the
/// previous client does not count and is tried again.
fn refused_over_nla(cfg: &Config) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::connect(cfg) {
            Ok(_) => panic!("a wrong password connected"),
            Err(rdp::Error::Auth(m)) if m.contains("STATUS_LOGON_FAILURE") => return,
            Err(e) => {
                assert!(Instant::now() < deadline, "no NLA refusal, last: {e:?}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[test]
fn nla_logon_shows_the_desktop_and_its_input_arrives() {
    let host = start_host_with("nla", Nla::On, fast_limit());
    let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
    // mstsc and this client offer all three; the host takes the best.
    assert_eq!(client.info().protocol, rdp::x224::PROTOCOL_HYBRID_EX);
    let want = expected_picture();
    poll_until(&mut client, "the first full frame", |c| {
        c.is_active() && c.framebuffer().pixels == want
    });
    client
        .send_input(&[
            InputEvent::Key {
                scancode: 0x1E,
                extended: false,
                down: true,
            },
            InputEvent::Key {
                scancode: 0x1E,
                extended: false,
                down: false,
            },
            InputEvent::mouse_move(100, 50),
        ])
        .unwrap();
    let expected = vec![
        Rec::SessionStarted,
        Rec::Key(0x1E, false, true),
        Rec::Key(0x1E, false, false),
        Rec::Move(100, 50),
    ];
    let log = host.log.clone();
    poll_until(&mut client, "the input events", |_| {
        log.lock().unwrap().len() >= expected.len()
    });
    assert_eq!(*host.log.lock().unwrap(), expected);
    poll_until(&mut client, "the crosshair", |c| {
        c.framebuffer().pixels[50 * usize::from(W) + 100] == 0x00FF_FFFF
    });
    client.disconnect();
}

/// A client whose NTLM password is `ntlm_password` while the Client Info
/// PDU carries `client_info_password`: mstsc sends none there.
fn split_password_config(host: &TestHost, ntlm_password: &str, info: &str) -> Config {
    let mut cfg = client_config(host, info);
    let ntlm = ntlm_password.to_string();
    cfg.auth = Some(Arc::new(move |p: &rdp::AuthParams<'_>| {
        let p = rdp::AuthParams {
            password: &ntlm,
            ..*p
        };
        Ok(Box::new(rdp::credssp::NtlmPackage::new(&p)) as Box<dyn rdp::AuthPackage>)
    }));
    cfg
}

#[test]
fn nla_logon_does_not_check_the_client_info_password_again() {
    let host = start_host_with("nla-info", Nla::On, fast_limit());
    // The password only in NTLM, an empty one in the Client Info PDU.
    let mut client = Client::connect(&split_password_config(&host, PASSWORD, "")).unwrap();
    assert_eq!(client.info().protocol, rdp::x224::PROTOCOL_HYBRID_EX);
    poll_until(&mut client, "activation", Client::is_active);
    client.disconnect();

    // The right password in the Client Info PDU does not rescue a wrong one
    // in NTLM: the logon is decided by CredSSP.
    let cfg = split_password_config(&host, "not the password", PASSWORD);
    refused_over_nla(&cfg);
    assert!(
        host.log
            .lock()
            .unwrap()
            .iter()
            .all(|r| *r == Rec::SessionStarted)
    );
    assert_eq!(
        host.log.lock().unwrap().len(),
        1,
        "only the first session started"
    );
}

#[test]
fn a_wrong_nla_password_is_refused_and_counted() {
    let limit = RateLimit {
        max_failures: 2,
        ..fast_limit()
    };
    let host = start_host_with("nla-wrong", Nla::On, limit);
    let ip = "127.0.0.1".parse().unwrap();
    assert!(host.limiter.allowed(ip, Instant::now()));
    refused_over_nla(&client_config(&host, "not the password"));
    // One failure: still allowed, and it was counted (the second one
    // reaches the limit).
    assert!(host.limiter.allowed(ip, Instant::now()), "one failure");
    refused_over_nla(&client_config(&host, "not the password"));
    assert!(
        !host.limiter.allowed(ip, Instant::now()),
        "two NLA failures use up the limit"
    );
    // The address is refused now, even with the right password.
    std::thread::sleep(Duration::from_millis(200));
    assert!(Client::connect(&client_config(&host, PASSWORD)).is_err());
    assert!(host.log.lock().unwrap().is_empty(), "no session started");
}

/// The refusal is answered after the limiter's delay, which doubles with
/// each failure, not at once.
#[test]
fn a_refused_nla_logon_is_answered_after_the_delay() {
    let delay = Duration::from_millis(600);
    let limit = RateLimit {
        base_delay: delay,
        ..RateLimit::default()
    };
    let host = start_host_with("nla-delay", Nla::On, limit);
    let cfg = client_config(&host, "not the password");
    let started = Instant::now();
    refused_over_nla(&cfg);
    assert!(
        started.elapsed() >= delay,
        "refused after {:?}, before the {delay:?} delay",
        started.elapsed()
    );
    // The second failure waits twice as long.
    let started = Instant::now();
    refused_over_nla(&cfg);
    assert!(started.elapsed() >= delay * 2, "{:?}", started.elapsed());
}

#[test]
fn a_tls_only_client_still_logs_on_with_the_client_info_password() {
    let host = start_host_with("nla-tls", Nla::On, fast_limit());
    let mut cfg = client_config(&host, PASSWORD);
    cfg.nla = false;
    let mut client = Client::connect(&cfg).unwrap();
    assert_eq!(client.info().protocol, rdp::x224::PROTOCOL_SSL);
    let want = expected_picture();
    poll_until(&mut client, "the first full frame", |c| {
        c.is_active() && c.framebuffer().pixels == want
    });
    client.disconnect();

    // And its wrong password is refused as before.
    let mut wrong = client_config(&host, "not the password");
    wrong.nla = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::connect(&wrong) {
            Err(rdp::Error::Disconnected(_) | rdp::Error::ConnectionLost(_)) => {
                if host.log.lock().unwrap().len() == 1 {
                    break;
                }
            }
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("a wrong password connected"),
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_host_without_the_nt_hash_serves_nla_clients_over_tls_and_learns_it() {
    let host = start_host_with("nla-migrate", Nla::NoHash, fast_limit());
    // The client offers NLA; the host has none to give and uses TLS.
    let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
    assert_eq!(client.info().protocol, rdp::x224::PROTOCOL_SSL);
    poll_until(&mut client, "activation", Client::is_active);
    client.disconnect();
    // The TLS logon with the right password gave the host the NT hash: the
    // next client gets NLA.
    let mut next = connect_when_free(&client_config(&host, PASSWORD));
    assert_eq!(next.info().protocol, rdp::x224::PROTOCOL_HYBRID_EX);
    poll_until(&mut next, "activation", Client::is_active);
    next.disconnect();
}

/// Plays a client up to the end of TLS, sends `bytes` where CredSSP's first
/// TSRequest belongs and returns whether the host closed the connection.
fn send_after_tls(host: &TestHost, bytes: &[u8]) -> bool {
    match send_after_tls_reading(host, bytes) {
        Err(_) => true,
        // A TSRequest that is no more than an error code is the refusal.
        Ok(reply) => rdp::credssp::TsRequest::decode(&reply)
            .is_ok_and(|r| r.error_code.is_some() && r.nego_token.is_none()),
    }
}

/// As [`send_after_tls`], and what the host answered: the first TSRequest,
/// or the error that ended the read.
fn send_after_tls_reading(host: &TestHost, bytes: &[u8]) -> rdp::Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut s = TcpStream::connect(("127.0.0.1", host.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let all =
            rdp::x224::PROTOCOL_SSL | rdp::x224::PROTOCOL_HYBRID | rdp::x224::PROTOCOL_HYBRID_EX;
        s.write_all(&rdp::x224::connection_request("probe", all))
            .unwrap();
        let mut confirm = vec![0u8; 19];
        if s.read_exact(&mut confirm).is_err() {
            // Busy with the previous connection.
            assert!(Instant::now() < deadline, "the host stayed busy");
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        assert_eq!(
            rdp::x224::parse_connection_confirm(&confirm).unwrap(),
            rdp::x224::PROTOCOL_HYBRID_EX
        );
        let mut f = rdp::transport::Framer::new(s);
        f.set_read_timeout(Duration::from_millis(20)).unwrap();
        f.upgrade_tls("127.0.0.1", Instant::now() + Duration::from_secs(10))
            .unwrap();
        f.write(bytes).unwrap();
        return f.read_der(Instant::now() + Duration::from_secs(5));
    }
}

#[test]
fn an_unusable_first_token_gets_an_error_code_before_the_connection_ends() {
    let host = start_host_with("nla-token", Nla::On, fast_limit());
    // A well-formed TSRequest whose negoToken is no NTLM and no SPNEGO.
    let req = rdp::credssp::TsRequest {
        version: 6,
        nego_token: Some(vec![0x42, 1, 2, 3]),
        ..Default::default()
    };
    let reply = send_after_tls_reading(&host, &req.encode()).expect("an error reply");
    let reply = rdp::credssp::TsRequest::decode(&reply).unwrap();
    assert_eq!(reply.error_code, Some(0x8009_0308));
    assert!(reply.nego_token.is_none());
}

#[test]
fn garbage_where_credssp_belongs_ends_the_connection_and_the_host_serves_on() {
    let host = start_host_with("nla-garbage", Nla::On, fast_limit());
    for garbage in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x05\x02\x01\x06",
        b"\x30\x00",
        b"\x00",
    ] {
        assert!(send_after_tls(&host, garbage), "{garbage:?}");
    }
    // Garbage is no password guess: nothing was counted, and a real
    // client logs on.
    let mut client = connect_when_free(&client_config(&host, PASSWORD));
    assert_eq!(client.info().protocol, rdp::x224::PROTOCOL_HYBRID_EX);
    poll_until(&mut client, "activation", Client::is_active);
    client.disconnect();
}

#[derive(Default)]
struct SharedClip {
    seq: u32,
    text: Option<String>,
    png: Option<Vec<u8>>,
    writes: Vec<String>,
    png_writes: Vec<Vec<u8>>,
    last_offer: Option<rdp::cliprdr::RemoteOffer>,
}

struct MemHostClip(Arc<Mutex<SharedClip>>);

impl remora_host::HostClipboard for MemHostClip {
    fn sequence(&mut self) -> u32 {
        self.0.lock().unwrap().seq
    }
    fn available(&mut self) -> rdp::cliprdr::LocalFormats {
        let g = self.0.lock().unwrap();
        rdp::cliprdr::LocalFormats {
            text: g.text.is_some(),
            png: g.png.is_some(),
            dib: false,
            files: false,
        }
    }
    fn read_text(&mut self) -> Option<String> {
        self.0.lock().unwrap().text.clone()
    }
    fn write_text(&mut self, text: &str) -> bool {
        let mut g = self.0.lock().unwrap();
        g.seq += 1;
        g.text = Some(text.to_string());
        g.png = None;
        g.writes.push(text.to_string());
        true
    }
    fn read_png(&mut self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().png.clone()
    }
    fn write_png(&mut self, png: &[u8]) -> bool {
        let mut g = self.0.lock().unwrap();
        g.seq += 1;
        g.text = None;
        g.png = Some(png.to_vec());
        g.png_writes.push(png.to_vec());
        true
    }
}

struct MemClientClip {
    state: Arc<Mutex<SharedClip>>,
    lazy: bool,
}

impl rdp::cliprdr::ClipboardBackend for MemClientClip {
    fn sequence(&mut self) -> u32 {
        self.state.lock().unwrap().seq
    }
    fn available(&mut self) -> rdp::cliprdr::LocalFormats {
        let g = self.state.lock().unwrap();
        rdp::cliprdr::LocalFormats {
            text: g.text.is_some(),
            png: g.png.is_some(),
            dib: false,
            files: false,
        }
    }
    fn read_text(&mut self) -> Option<String> {
        self.state.lock().unwrap().text.clone()
    }
    fn write_text(&mut self, text: &str) -> bool {
        let mut g = self.state.lock().unwrap();
        g.seq += 1;
        g.text = Some(text.to_string());
        g.png = None;
        g.writes.push(text.to_string());
        true
    }
    fn read_png(&mut self) -> Option<Vec<u8>> {
        self.state.lock().unwrap().png.clone()
    }
    fn lazy_remote(&self) -> bool {
        self.lazy
    }
    fn remote_offer(&mut self, offer: Option<rdp::cliprdr::RemoteOffer>) {
        self.state.lock().unwrap().last_offer = offer;
    }
}

fn start_host_with_clipboard(
    name: &str,
    clipboard_enabled: bool,
    clip: Arc<Mutex<SharedClip>>,
) -> TestHost {
    let dir = std::env::temp_dir().join(format!("remora-host-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let id = cert::load_or_create(&dir, &cert::FileModeOnly).unwrap();
    let tls = rdp::server::tls_config(id.certificate.clone(), id.private_key.to_vec()).unwrap();
    let hash = remora_host::auth::hash_password(PASSWORD).unwrap();
    let mut config = HostConfig::new(tls);
    config.handshake_timeout = Duration::from_secs(15);
    config.write_timeout = Duration::from_secs(10);
    config.clipboard = clipboard_enabled;
    let limiter = Arc::new(RateLimiter::new(fast_limit()));
    let host = Host {
        config,
        auth: Arc::new(PasswordAuthenticator::from_hash(&hash).unwrap()),
        limiter: limiter.clone(),
    };
    let (capturer, demo_input) = demo::demo(W, H, false, false);
    let log = Arc::new(Mutex::new(Vec::new()));
    let input = Recorder {
        log: log.clone(),
        demo: demo_input,
    };
    let capture = CaptureLog::default();
    let fail_capture = Arc::new(AtomicBool::new(false));
    let capturer = Watched {
        inner: capturer,
        events: capture.clone(),
        fail: fail_capture.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || {
        let desktop = Desktop::new(Box::new(capturer), Box::new(input))
            .with_clipboard(Box::new(MemHostClip(clip)));
        host.run(listener, desktop, stop2).unwrap();
    });
    TestHost {
        port,
        fingerprint: id.fingerprint(),
        log,
        capture,
        fail_capture,
        limiter,
        stop,
        thread: Some(thread),
        dir,
    }
}

#[test]
fn clipboard_shares_text_and_images_in_both_directions() {
    let host_clip = Arc::new(Mutex::new(SharedClip::default()));
    let host = start_host_with_clipboard("clip-bi", true, host_clip.clone());

    let client_clip = Arc::new(Mutex::new(SharedClip::default()));
    let (chan, handle) = rdp::cliprdr::cliprdr(Box::new(MemClientClip {
        state: client_clip.clone(),
        lazy: false,
    }));
    handle.set_enabled(true);
    let mut client =
        Client::connect_with(&client_config(&host, PASSWORD), vec![Box::new(chan)]).unwrap();
    poll_until(&mut client, "activation", Client::is_active);

    // 1. Client -> Host text.
    {
        let mut g = client_clip.lock().unwrap();
        g.seq += 1;
        g.text = Some("hello from client".into());
    }
    poll_until(&mut client, "client text on host", |_| {
        host_clip.lock().unwrap().writes.as_slice() == ["hello from client"]
    });

    // 2. Host -> Client text.
    {
        let mut g = host_clip.lock().unwrap();
        g.seq += 1;
        g.text = Some("hello from host".into());
        g.png = None;
    }
    poll_until(&mut client, "host text on client", |_| {
        client_clip.lock().unwrap().writes.as_slice() == ["hello from host"]
    });

    // 3. Client -> Host multi-chunk PNG (> 1600 bytes).
    let client_png: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    {
        let mut g = client_clip.lock().unwrap();
        g.seq += 1;
        g.text = None;
        g.png = Some(client_png.clone());
    }
    poll_until(&mut client, "client PNG on host", |_| {
        host_clip.lock().unwrap().png_writes.len() == 1
    });
    assert_eq!(host_clip.lock().unwrap().png_writes[0], client_png);
    client.disconnect();

    // 4. Host -> Client multi-chunk PNG via lazy RemoteOffer (as Windows/macOS Remora uses).
    let host_png: Vec<u8> = (0..4500u32).map(|i| ((i * 7) % 251) as u8).collect();
    {
        let mut g = host_clip.lock().unwrap();
        g.seq += 1;
        g.text = None;
        g.png = Some(host_png.clone());
    }
    let lazy_client_clip = Arc::new(Mutex::new(SharedClip::default()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client2 = loop {
        let (chan2, handle2) = rdp::cliprdr::cliprdr(Box::new(MemClientClip {
            state: lazy_client_clip.clone(),
            lazy: true,
        }));
        handle2.set_enabled(true);
        match Client::connect_with(&client_config(&host, PASSWORD), vec![Box::new(chan2)]) {
            Ok(c) => break c,
            Err(e) => {
                assert!(
                    Instant::now() < deadline,
                    "second clipboard client failed: {e}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    poll_until(&mut client2, "host PNG offer on lazy client", |_| {
        lazy_client_clip
            .lock()
            .unwrap()
            .last_offer
            .as_ref()
            .is_some_and(|o| o.png)
    });
    let offer = lazy_client_clip.lock().unwrap().last_offer.take().unwrap();
    let pending = offer.source.data(rdp::cliprdr::RemoteFormat::Png);
    let fetched = Arc::new(Mutex::new(None));
    let fetched_bg = fetched.clone();
    let fetcher = std::thread::spawn(move || {
        let data = rdp::cliprdr::remote::wait(&pending, Duration::from_secs(10));
        *fetched_bg.lock().unwrap() = data;
    });
    poll_until(&mut client2, "host PNG data transfer", |_| {
        fetched.lock().unwrap().is_some()
    });
    fetcher.join().unwrap();
    assert_eq!(fetched.lock().unwrap().as_ref().unwrap(), &host_png);
    client2.disconnect();
}

#[test]
fn clipboard_disabled_exchanges_nothing() {
    let host_clip = Arc::new(Mutex::new(SharedClip::default()));
    host_clip.lock().unwrap().text = Some("host secret".into());
    let host = start_host_with_clipboard("clip-off", false, host_clip.clone());

    let client_clip = Arc::new(Mutex::new(SharedClip::default()));
    client_clip.lock().unwrap().text = Some("client secret".into());
    client_clip.lock().unwrap().seq = 1;
    let (chan, handle) = rdp::cliprdr::cliprdr(Box::new(MemClientClip {
        state: client_clip.clone(),
        lazy: false,
    }));
    handle.set_enabled(true);
    let mut client =
        Client::connect_with(&client_config(&host, PASSWORD), vec![Box::new(chan)]).unwrap();
    poll_until(&mut client, "activation", Client::is_active);
    for _ in 0..10 {
        let out = client.poll(Duration::from_millis(30)).unwrap();
        assert!(out.closed.is_none());
    }
    assert!(host_clip.lock().unwrap().writes.is_empty());
    assert!(client_clip.lock().unwrap().writes.is_empty());
    client.disconnect();
}

/// How long input waits, as a session has it: another thread hands the event
/// to the thread that polls the client. Prints the time until the host's sink
/// has it, and until the client shows the picture it caused.
#[test]
#[ignore = "a measurement (about 8 s): run with --ignored --nocapture"]
fn input_latency() {
    const ROUNDS: usize = 120;
    let host = start_host("latency");
    let mut client = Client::connect(&client_config(&host, PASSWORD)).unwrap();
    let want = expected_picture();
    poll_until(&mut client, "the first full frame", |c| {
        c.is_active() && c.framebuffer().pixels == want
    });
    let (tx, rx) = std::sync::mpsc::channel::<Vec<InputEvent>>();
    let painted = Arc::new(Mutex::new(None::<Instant>));
    let shown = painted.clone();
    let waker = client.waker();
    let session = std::thread::spawn(move || {
        loop {
            loop {
                match rx.try_recv() {
                    Ok(e) => client.send_input(&e).unwrap(),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                }
            }
            if !client
                .poll(Duration::from_millis(4))
                .unwrap()
                .damage
                .is_empty()
            {
                shown.lock().unwrap().get_or_insert_with(Instant::now);
            }
        }
    });
    let (mut to_host, mut to_picture) = (Vec::new(), Vec::new());
    for i in 0..ROUNDS {
        // Quiet in between, for a time that does not beat with the frames.
        std::thread::sleep(Duration::from_millis(40 + (i * 7 % 23) as u64));
        let before = host.log.lock().unwrap().len();
        *painted.lock().unwrap() = None;
        let start = Instant::now();
        tx.send(vec![InputEvent::Key {
            scancode: 0x1E + (i % 8) as u8,
            extended: false,
            down: true,
        }])
        .unwrap();
        waker.wake();
        while host.log.lock().unwrap().len() == before {
            assert!(start.elapsed() < Duration::from_secs(5), "input lost");
            std::thread::yield_now();
        }
        to_host.push(start.elapsed());
        let at = loop {
            if let Some(t) = *painted.lock().unwrap() {
                break t;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "no picture");
            std::thread::yield_now();
        };
        to_picture.push(at.saturating_duration_since(start));
    }
    drop(tx);
    session.join().unwrap();
    for (what, mut v) in [("host", to_host), ("picture", to_picture)] {
        v.sort();
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        println!(
            "input to {what}: median {:.2} ms, 95 % {:.2} ms, worst {:.2} ms",
            ms(v[v.len() / 2]),
            ms(v[v.len() * 95 / 100]),
            ms(v[v.len() - 1])
        );
    }
}
