//! Loopback tests of the RPC over HTTP transport against a fake gateway:
//! both channels with HTTP NTLM, the RTS virtual connection, the sealed
//! DCE/RPC bind and the TsProxy calls, flow control both ways, the RDP
//! bytes through the pipe, and the fallback from the HTTP transport.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::dcerpc::{self as dce, Header, Security};
use super::rts::{self, Command, Rts};
use super::tests::{header, ntlm_challenge};
use super::tsproxy::{self as tsg, server};
use super::*;
use crate::cursor::Put;
use crate::ntlm::Ntlm;
use crate::transport::Framer;

const TUNNEL: tsg::Handle = [7; 20];
const CHANNEL: tsg::Handle = [
    0, 0, 0, 0, 0x36, 0x41, 0x18, 0x41, 0xdd, 0x2d, 0x84, 0x43, 0x83, 0x63, 0x82, 0xcc, 0xb6, 0xea,
    0xf3, 0xf9,
];
const PAYLOAD_LEN: usize = 40_000;

fn payload() -> Vec<u8> {
    (0..PAYLOAD_LEN).map(|i| (i * 13 % 251) as u8).collect()
}

/// What the fake gateway answers.
#[derive(Clone, Copy)]
struct Script {
    /// Status of the OUT channel's answer to the NTLM AUTHENTICATE.
    out_auth: u16,
    /// HRESULT of TsProxyCreateChannel.
    channel_hresult: u32,
    /// The inbound proxy's receive window (CONN/C2).
    in_window: u32,
    /// A WebSocket upgrade comes first and gets this status.
    websocket_first: Option<u16>,
}

const OK: Script = Script {
    out_auth: 200,
    channel_hresult: 0,
    in_window: 16384,
    websocket_first: None,
};

/// What the fake gateway saw.
#[derive(Debug, Default)]
struct Seen {
    data: Vec<u8>,
    opnums: Vec<u16>,
    /// procIds of the TsProxyMakeTunnelCall requests.
    msg_procs: Vec<u32>,
    /// The client acknowledged OUT channel bytes (FlowControlAckWithDestination).
    client_acks: Vec<rts::Ack>,
    pings: usize,
}

struct Chan {
    sock: TcpStream,
    buf: Vec<u8>,
}

impl Chan {
    fn new(sock: TcpStream) -> Self {
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Self {
            sock,
            buf: Vec::new(),
        }
    }

    /// More bytes; false at the end of the stream.
    fn more(&mut self) -> bool {
        let mut tmp = [0u8; 65536];
        match self.sock.read(&mut tmp) {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                true
            }
        }
    }

    fn head(&mut self) -> String {
        loop {
            if let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return String::from_utf8(self.buf.drain(..end + 4).collect()).unwrap();
            }
            assert!(self.more(), "client closed during a request head");
        }
    }

    fn body(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            assert!(self.more(), "client closed during a body");
        }
        self.buf.drain(..n).collect()
    }

    /// The next PDU; None at the end of the stream.
    fn pdu(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(n) = dce::pdu_len(&self.buf).unwrap()
                && self.buf.len() >= n
            {
                return Some(self.buf.drain(..n).collect());
            }
            if !self.more() {
                return None;
            }
        }
    }

    fn send(&mut self, b: &[u8]) {
        self.sock.write_all(b).unwrap();
    }
}

/// The NTLM token of an HTTP request, with its message type checked.
fn ntlm_message(head: &str, kind: u8) {
    let auth = header(head, "Authorization");
    let token = auth.strip_prefix("NTLM ").expect("NTLM scheme");
    let msg = ws::base64_decode(token).unwrap();
    assert_eq!(&msg[..8], b"NTLMSSP\0");
    assert_eq!(msg[8], kind);
}

/// HTTP NTLM on one channel: 401 with a challenge, then the real request.
fn channel_auth(c: &mut Chan, method: &str) -> String {
    let head = c.head();
    assert!(
        head.starts_with(&format!(
            "{method} /rpc/rpcproxy.dll?localhost:3388 HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert_eq!(header(&head, "Content-Length"), "0");
    ntlm_message(&head, 1);
    let challenge = ws::base64_encode(&ntlm_challenge());
    c.send(
        format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {challenge}\r\n\
             Content-Length: 2\r\n\r\nno"
        )
        .as_bytes(),
    );
    let head = c.head();
    assert!(head.starts_with(method));
    assert_eq!(header(&head, "User-Agent"), "MSRPC");
    ntlm_message(&head, 3);
    head
}

/// The auth token at the end of a bind or rpc_auth_3.
fn auth_token(pdu: &[u8]) -> Vec<u8> {
    let h = Header::parse(pdu).unwrap();
    pdu[pdu.len() - h.auth_length as usize..].to_vec()
}

fn bind_ack(call_id: u32, token: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    Header {
        ptype: dce::PTYPE_BIND_ACK,
        flags: 0x07,
        frag_length: 0,
        auth_length: token.len() as u16,
        call_id,
    }
    .write(&mut b);
    b.put_u16(5840);
    b.put_u16(5840);
    b.put_u32(0x5555);
    b.put_u16(5);
    b.put_bytes(b"3388\0");
    b.put_zeros(1); // align to 4
    b.put_bytes(&[1, 0, 0, 0]);
    b.put_u16(0);
    b.put_u16(0);
    b.put_bytes(&dce::NDR20.uuid);
    b.put_u32(dce::NDR20.version);
    b.put_bytes(&[dce::AUTHN_WINNT, dce::AUTHN_LEVEL_PKT_PRIVACY, 0, 0]);
    b.put_u32(0);
    b.put_bytes(token);
    let n = b.len() as u16;
    b[8..10].copy_from_slice(&n.to_le_bytes());
    b
}

fn fake_gateway(listener: TcpListener, script: Script) -> JoinHandle<Seen> {
    std::thread::spawn(move || {
        let mut seen = Seen::default();
        if let Some(status) = script.websocket_first {
            let (sock, _) = listener.accept().unwrap();
            let mut c = Chan::new(sock);
            let head = c.head();
            assert!(head.starts_with("GET /remoteDesktopGateway/ HTTP/1.1\r\n"));
            c.send(format!("HTTP/1.1 {status} Not Found\r\nContent-Length: 0\r\n\r\n").as_bytes());
        }
        let mut out = Chan::new(listener.accept().unwrap().0);
        let mut inn = Chan::new(listener.accept().unwrap().0);

        // MS-RPCH 2.1.2.1.2: the OUT channel with CONN/A1 as its body.
        let head = channel_auth(&mut out, "RPC_OUT_DATA");
        assert_eq!(header(&head, "Content-Length"), "76");
        if script.out_auth != 200 {
            out.send(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
            // The IN channel is set up meanwhile, as on a real gateway.
            channel_auth(&mut inn, "RPC_IN_DATA");
            inn.pdu();
            return seen;
        }
        let a1 = Rts::parse(&out.body(76)).unwrap();
        let [
            Command::Version(1),
            Command::Cookie(_),
            Command::Cookie(out_cookie),
            Command::ReceiveWindowSize(0x10000),
        ] = a1.commands[..]
        else {
            panic!("not CONN/A1: {a1:?}");
        };

        // 2.1.2.1.1: the IN channel, CONN/B1 first in its body.
        let head = channel_auth(&mut inn, "RPC_IN_DATA");
        assert_eq!(header(&head, "Content-Length"), "1073741824");
        let b1 = Rts::parse(&inn.pdu().unwrap()).unwrap();
        let Command::Cookie(in_cookie) = b1.commands[2] else {
            panic!("not CONN/B1: {b1:?}");
        };
        assert_eq!(b1.commands.len(), 6);

        // 3.2.1.5.3.1: OUT channel response, CONN/A3, CONN/C2.
        let mut opened =
            b"HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: 1073741824\r\n\r\n"
                .to_vec();
        opened.extend(Rts::new(0, vec![Command::ConnectionTimeout(120_000)]).encode());
        opened.extend(
            Rts::new(
                0,
                vec![
                    Command::Version(1),
                    Command::ReceiveWindowSize(script.in_window),
                    Command::ConnectionTimeout(120_000),
                ],
            )
            .encode(),
        );
        out.send(&opened);

        // The bind with NTLM; the session key comes from the AUTHENTICATE.
        let bind = inn.pdu().unwrap();
        assert_eq!(bind[2], dce::PTYPE_BIND);
        assert_eq!(&auth_token(&bind)[8..9], &[1]);
        let mut in_bytes = bind.len() as u64;
        out.send(&bind_ack(1, &ntlm_challenge()));
        let auth3 = inn.pdu().unwrap();
        assert_eq!(auth3[2], dce::PTYPE_AUTH3);
        in_bytes += auth3.len() as u64;
        let exported = Ntlm::exported_key(&auth_token(&auth3), "secret", "alice", "DOM");
        let mut sec = Security {
            ntlm: Ntlm::with_session_key(exported, true),
            level: dce::AUTHN_LEVEL_PKT_PRIVACY,
            header_sign: true,
        };
        let respond = |out: &mut Chan, sec: &mut Security, id: u32, flags: u8, stub: &[u8]| {
            let pdu = sec
                .call_pdu(dce::PTYPE_RESPONSE, id, 0, stub.len() as u32, flags, stub)
                .unwrap();
            out.send(&pdu);
        };
        const WHOLE: u8 = dce::PFC_FIRST_FRAG | dce::PFC_LAST_FRAG;

        let mut pipe = None;
        let mut echoed = false;
        let mut acked = 0u64;
        while let Some(mut pdu) = inn.pdu() {
            if pdu[2] == dce::PTYPE_RTS {
                let r = Rts::parse(&pdu).unwrap();
                if let Some(ack) = r.ack() {
                    assert_eq!(r.commands[0], Command::Destination(rts::FD_OUT_PROXY));
                    assert_eq!(ack.channel_cookie, out_cookie);
                    seen.client_acks.push(ack);
                } else if r.flags == rts::FLAG_PING {
                    seen.pings += 1;
                }
                continue;
            }
            // Flow control for the IN channel: an ack once half the window
            // is used, so the client has to wait for some.
            in_bytes += pdu.len() as u64;
            assert!(
                in_bytes - acked <= script.in_window as u64,
                "the client overran the IN channel window"
            );
            if in_bytes - acked >= script.in_window as u64 / 2 {
                acked = in_bytes;
                let ack = rts::Ack {
                    bytes_received: in_bytes as u32,
                    available_window: script.in_window,
                    channel_cookie: in_cookie,
                };
                out.send(&rts::flow_control_ack(rts::FD_CLIENT, ack));
            }
            let opnum = u16::from_le_bytes([pdu[22], pdu[23]]);
            let req = sec.open_call(dce::PTYPE_REQUEST, &mut pdu).unwrap();
            assert_eq!(req.flags, WHOLE);
            seen.opnums.push(opnum);
            match opnum {
                tsg::OP_CREATE_TUNNEL => {
                    assert_eq!(server::read_create_tunnel(&req.stub).unwrap(), 0x0A);
                    let stub =
                        server::create_tunnel_response(0, &TUNNEL, 1, 0x0A, Some("cert"), None);
                    respond(&mut out, &mut sec, req.call_id, WHOLE, &stub);
                }
                tsg::OP_AUTHORIZE_TUNNEL => {
                    let (h, name) = server::read_authorize_tunnel(&req.stub).unwrap();
                    assert_eq!((h, name.as_str()), (TUNNEL, "CLIENT"));
                    let stub = server::authorize_response(0, Some(30));
                    respond(&mut out, &mut sec, req.call_id, WHOLE, &stub);
                }
                tsg::OP_MAKE_TUNNEL_CALL => {
                    assert_eq!(&req.stub[..20], &TUNNEL);
                    let proc_id = u32::from_le_bytes(req.stub[20..24].try_into().unwrap());
                    seen.msg_procs.push(proc_id);
                    // The first call gets a message at once (it arrives while
                    // the client waits for the channel); the next stays open.
                    if seen.msg_procs.len() == 1 {
                        let stub = server::message_response("Test");
                        respond(&mut out, &mut sec, req.call_id, WHOLE, &stub);
                    }
                }
                tsg::OP_CREATE_CHANNEL => {
                    let (h, host, port) = server::read_create_channel(&req.stub).unwrap();
                    assert_eq!((h, host.as_str(), port), (TUNNEL, "target", 3389));
                    let stub = server::create_channel_response(script.channel_hresult, &CHANNEL, 1);
                    respond(&mut out, &mut sec, req.call_id, WHOLE, &stub);
                    if script.channel_hresult != 0 {
                        return seen;
                    }
                }
                tsg::OP_SETUP_RECEIVE_PIPE => {
                    assert_eq!(req.stub, CHANNEL);
                    pipe = Some(req.call_id);
                }
                tsg::OP_SEND_TO_SERVER => {
                    let (h, data) = server::read_send_to_server(&req.stub).unwrap();
                    assert_eq!(h, CHANNEL);
                    assert!(!data.is_empty());
                    seen.data.extend_from_slice(&data);
                    respond(&mut out, &mut sec, req.call_id, WHOLE, &[0; 4]);
                }
                tsg::OP_CLOSE_CHANNEL | tsg::OP_CLOSE_TUNNEL => {
                    let h = if opnum == tsg::OP_CLOSE_CHANNEL {
                        CHANNEL
                    } else {
                        TUNNEL
                    };
                    assert_eq!(req.stub, h);
                    if opnum == tsg::OP_CLOSE_TUNNEL {
                        return seen;
                    }
                }
                op => panic!("unexpected opnum {op}"),
            }
            if seen.data.len() == PAYLOAD_LEN && !echoed {
                echoed = true;
                // 3.6.5.4: the data back in pipe responses, a ping and the
                // outbound proxy's own traffic in between.
                let id = pipe.expect("receive pipe set up");
                out.send(&rts::ping());
                for (i, part) in seen.data.clone().chunks(5000).enumerate() {
                    let flags = if i == 0 { dce::PFC_FIRST_FRAG } else { 0 };
                    respond(&mut out, &mut sec, id, flags, part);
                }
                // 3.6.5.5: the final response ends the stream.
                let code = tsg::ERROR_GRACEFUL_DISCONNECT.to_le_bytes();
                respond(&mut out, &mut sec, id, dce::PFC_LAST_FRAG, &code);
            }
        }
        seen
    })
}

fn config(transport: GatewayTransport) -> GatewayConfig {
    let mut gw = GatewayConfig::new("127.0.0.1", "DOM\\alice", "secret");
    gw.transport = transport;
    gw
}

fn target() -> Target<'static> {
    Target {
        host: "target",
        port: 3389,
        client_name: "CLIENT",
    }
}

/// The RPC transport on two sockets to a fake gateway.
fn rpc_tunnel(script: Script) -> (Result<Tunnel>, JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = fake_gateway(listener, script);
    let out = TcpStream::connect(addr).unwrap();
    let inn = TcpStream::connect(addr).unwrap();
    let gw = config(GatewayTransport::Rpc);
    let deadline = Instant::now() + Duration::from_secs(10);
    (
        rpc::open(out, inn, &gw, false, &target(), deadline, None, None),
        server,
    )
}

/// Runs RDP bytes both ways through a tunnel and checks the end.
fn carry(t: Tunnel, server: JoinHandle<Seen>) -> Seen {
    assert!(t.certificate.is_none());
    let mut f = Framer::over(Box::new(t.stream), Box::new(t.reader));
    let deadline = Instant::now() + Duration::from_secs(10);
    let data = payload();
    f.write(&data).unwrap();
    assert_eq!(f.read_exact(PAYLOAD_LEN, deadline).unwrap(), data);
    // After the final pipe response the stream ends like a TCP close.
    let end = f.read_frame(Some(deadline));
    assert!(
        matches!(end, Err(Error::ConnectionLost(_))),
        "{:?}",
        end.err()
    );
    drop(f); // shutdown: cancel, close channel, close tunnel
    let seen = server.join().unwrap();
    assert_eq!(seen.data, data);
    seen
}

#[test]
fn rpc_tunnel_carries_rdp_bytes_both_ways() {
    let (t, server) = rpc_tunnel(OK);
    let seen = carry(t.expect("tunnel up"), server);
    assert_eq!(&seen.opnums[..5], &[1, 2, 3, 4, 8], "setup order");
    // Many small calls: the data was split to fit one fragment each.
    let sends = seen.opnums.iter().filter(|&&o| o == 9).count();
    assert!(sends >= PAYLOAD_LEN / 4000, "{sends} sends");
    // The message call: asked, answered, asked again, cancelled on close.
    assert_eq!(seen.msg_procs, vec![1, 1, 2]);
    assert_eq!(&seen.opnums[seen.opnums.len() - 2..], &[6, 7]);
    // The client acknowledged the OUT channel once half its window was used.
    let ack = seen.client_acks.first().expect("a flow control ack");
    assert!(ack.bytes_received >= rpc::RECEIVE_WINDOW / 2);
    assert_eq!(ack.available_window, rpc::RECEIVE_WINDOW);
}

#[test]
fn small_in_window_waits_for_acknowledgments() {
    // The minimum window (8 KiB, MS-RPCH 2.2.3.5.1): two requests fit, the
    // rest waits for the gateway's acks.
    let (t, server) = rpc_tunnel(Script {
        in_window: 8192,
        ..OK
    });
    carry(t.expect("tunnel up"), server);
}

#[test]
fn rejected_channel_credentials_name_the_channel() {
    let (t, server) = rpc_tunnel(Script {
        out_auth: 401,
        ..OK
    });
    match t {
        Err(Error::Auth(m)) => {
            assert!(
                m.contains("RPC OUT channel") && m.contains("rejected"),
                "{m}"
            )
        }
        Err(e) => panic!("wrong error {e}"),
        Ok(_) => panic!("tunnel opened"),
    }
    server.join().unwrap();
}

#[test]
fn refused_channel_names_the_call_and_the_policy() {
    let (t, server) = rpc_tunnel(Script {
        channel_hresult: 0x8007_59DA,
        ..OK
    });
    match t {
        Err(Error::Protocol(m)) => {
            assert!(m.contains("TsProxyCreateChannel"), "{m}");
            assert!(m.contains("resource policy"), "{m}");
        }
        Err(e) => panic!("wrong error {e}"),
        Ok(_) => panic!("tunnel opened"),
    }
    server.join().unwrap();
}

/// Auto: the WebSocket upgrade gets 404, so the client uses RPC over HTTP.
#[test]
fn auto_falls_back_to_rpc_when_http_transport_is_missing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = fake_gateway(
        listener,
        Script {
            websocket_first: Some(404),
            ..OK
        },
    );
    let mut gw = config(GatewayTransport::Auto);
    gw.port = port;
    let deadline = Instant::now() + Duration::from_secs(10);
    let t = connect_with(&gw, &target(), false, deadline, None).expect("tunnel up");
    assert!(matches!(t.stream, GatewayStream::Rpc(_)));
    carry(t, server);
}

/// Forced HTTP: the same gateway is an error that suggests RPC over HTTP.
#[test]
fn forced_http_reports_the_missing_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut c = Chan::new(listener.accept().unwrap().0);
        c.head();
        c.send(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    });
    let mut gw = config(GatewayTransport::Http);
    gw.port = port;
    let deadline = Instant::now() + Duration::from_secs(10);
    match connect_with(&gw, &target(), false, deadline, None) {
        Err(Error::Unsupported(m)) => assert!(m.contains("RPC over HTTP"), "{m}"),
        Err(e) => panic!("wrong error {e}"),
        Ok(_) => panic!("tunnel opened"),
    }
    server.join().unwrap();
}

#[test]
fn rpc_tls_http_auth_sends_rfc5929_channel_bindings() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_der = cert.der().to_vec();
    let cert_hash = crate::crypto::sha256(&cert_der);
    let mut cb_struct = vec![0u8; 16];
    let app = [b"tls-server-end-point:".as_slice(), &cert_hash].concat();
    cb_struct.extend_from_slice(&(app.len() as u32).to_le_bytes());
    cb_struct.extend_from_slice(&app);
    let want_cb = crate::crypto::md5(&cb_struct);

    let tls_cfg =
        crate::server::transport::tls_config(cert_der.clone(), key.serialize_der()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (out_sock, _) = listener.accept().unwrap();
        let (in_sock, _) = listener.accept().unwrap();
        out_sock
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        in_sock
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // Complete OUT then IN TLS handshakes in the same order rpc::setup runs them.
        let mut tls_out = rustls::ServerConnection::new(tls_cfg.clone()).unwrap();
        let mut out_raw = out_sock;
        while tls_out.is_handshaking() {
            tls_out.complete_io(&mut out_raw).unwrap();
        }
        let mut tls_in = rustls::ServerConnection::new(tls_cfg).unwrap();
        let mut in_raw = in_sock;
        while tls_in.is_handshaking() {
            tls_in.complete_io(&mut in_raw).unwrap();
        }

        let mut out = rustls::StreamOwned::new(tls_out, out_raw);
        let mut inn = rustls::StreamOwned::new(tls_in, in_raw);
        let read_auth3 = |stream: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
                          buf: &mut Vec<u8>,
                          method: &str| {
            let read_head =
                |stream: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
                 buf: &mut Vec<u8>| {
                    let mut tmp = [0u8; 4096];
                    loop {
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            return String::from_utf8(buf.drain(..end + 4).collect()).unwrap();
                        }
                        let n = stream.read(&mut tmp).unwrap();
                        assert!(n > 0);
                        buf.extend_from_slice(&tmp[..n]);
                    }
                };
            let h1 = read_head(stream, buf);
            assert!(h1.starts_with(method), "{h1}");
            ntlm_message(&h1, 1);
            let ch = ws::base64_encode(&ntlm_challenge());
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {ch}\r\n\
                             Content-Length: 0\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let h3 = read_head(stream, buf);
            let token = header(&h3, "Authorization").strip_prefix("NTLM ").unwrap();
            let msg = ws::base64_decode(token).unwrap();
            assert_eq!(msg[8], 3);
            Ntlm::extract_channel_bindings(&msg).expect("channel bindings in RPC HTTP Type 3")
        };

        let mut out_buf = Vec::new();
        let mut in_buf = Vec::new();
        let cb_out = read_auth3(&mut out, &mut out_buf, "RPC_OUT_DATA");
        let cb_in = read_auth3(&mut inn, &mut in_buf, "RPC_IN_DATA");
        out.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        (cb_out, cb_in)
    });

    let out = TcpStream::connect(addr).unwrap();
    let inn = TcpStream::connect(addr).unwrap();
    let gw = config(GatewayTransport::Rpc);
    let deadline = Instant::now() + Duration::from_secs(10);
    let res = rpc::open(out, inn, &gw, true, &target(), deadline, None, None);
    assert!(res.is_err());
    let (cb_out, cb_in) = server.join().unwrap();
    assert_eq!(cb_out, want_cb);
    assert_eq!(cb_in, want_cb);
}

#[derive(Clone, Copy)]
enum OutMode {
    R1,
    R2,
}

#[derive(Clone, Copy)]
struct RecyclePlan {
    tls: bool,
    in_lifetime: u32,
    in_window: u32,
    use_in_r2: bool,
    payload_len: usize,
    echo_chunk: usize,
    out_recycles: &'static [(usize, OutMode)],
    live_echo: bool,
    wrong_cert_on_recycle: bool,
}

#[derive(Debug, Default)]
struct RecycleSeen {
    data: Vec<u8>,
    in_recycles: usize,
    out_recycles: usize,
    in_a5_count: usize,
    out_r1_count: usize,
    out_r2_count: usize,
    max_in_wire_bytes: usize,
    out_cbs: Vec<[u8; 16]>,
    in_cbs: Vec<[u8; 16]>,
    client_acks: Vec<rts::Ack>,
}

enum MockIo {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Read for MockIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for MockIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

struct MockChan {
    io: MockIo,
    sock: TcpStream,
    buf: Vec<u8>,
    wire_bytes: usize,
}

impl MockChan {
    fn from_plain(sock: TcpStream) -> Self {
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let handle = sock.try_clone().unwrap();
        Self {
            io: MockIo::Plain(sock),
            sock: handle,
            buf: Vec::new(),
            wire_bytes: 0,
        }
    }

    fn complete_tls(mut sock: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> std::io::Result<Self> {
        sock.set_read_timeout(Some(Duration::from_secs(10)))?;
        let handle = sock.try_clone()?;
        let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)?;
        }
        Ok(Self {
            io: MockIo::Tls(Box::new(rustls::StreamOwned::new(conn, sock))),
            sock: handle,
            buf: Vec::new(),
            wire_bytes: 0,
        })
    }

    fn more(&mut self) -> bool {
        let mut tmp = [0u8; 65536];
        match self.io.read(&mut tmp) {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                true
            }
        }
    }

    fn try_head(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Some(String::from_utf8(self.buf.drain(..end + 4).collect()).unwrap());
            }
            if !self.more() {
                return None;
            }
        }
    }

    fn body(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            assert!(self.more(), "client closed during a body");
        }
        self.wire_bytes += n;
        self.buf.drain(..n).collect()
    }

    fn pdu(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(n) = dce::pdu_len(&self.buf).unwrap()
                && self.buf.len() >= n
            {
                self.wire_bytes += n;
                return Some(self.buf.drain(..n).collect());
            }
            if !self.more() {
                return None;
            }
        }
    }

    fn send(&mut self, b: &[u8]) {
        self.io.write_all(b).unwrap();
        self.io.flush().unwrap();
    }
}

struct TlsMaterial {
    want_cb: [u8; 16],
    cfg: Arc<rustls::ServerConfig>,
}

fn make_tls_material() -> TlsMaterial {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_der = cert.der().to_vec();
    let cert_hash = crate::crypto::sha256(&cert_der);
    let mut cb_struct = vec![0u8; 16];
    let app = [b"tls-server-end-point:".as_slice(), &cert_hash].concat();
    cb_struct.extend_from_slice(&(app.len() as u32).to_le_bytes());
    cb_struct.extend_from_slice(&app);
    let want_cb = crate::crypto::md5(&cb_struct);
    let cfg = crate::server::transport::tls_config(cert_der, key.serialize_der()).unwrap();
    TlsMaterial { want_cb, cfg }
}

fn try_channel_auth(c: &mut MockChan, is_tls: bool) -> Option<(String, Option<[u8; 16]>)> {
    let h1 = c.try_head()?;
    assert_eq!(header(&h1, "Content-Length"), "0");
    ntlm_message(&h1, 1);
    let challenge = ws::base64_encode(&ntlm_challenge());
    c.send(
        format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {challenge}\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    );
    let h3 = c.try_head()?;
    let auth = header(&h3, "Authorization");
    let token = auth.strip_prefix("NTLM ").expect("NTLM scheme");
    let msg = ws::base64_decode(token).unwrap();
    assert_eq!(&msg[..8], b"NTLMSSP\0");
    assert_eq!(msg[8], 3);
    let cb = is_tls.then(|| {
        Ntlm::extract_channel_bindings(&msg).expect("RFC 5929 channel bindings in RPC HTTP Type 3")
    });
    Some((h3, cb))
}

enum GwEvent {
    NewIn {
        idx: usize,
        pdu: Vec<u8>,
        cb: Option<[u8; 16]>,
        sock: TcpStream,
    },
    NewOut {
        chan: MockChan,
        body: Vec<u8>,
        cb: Option<[u8; 16]>,
    },
    InPdu(usize, Vec<u8>),
    InEof(usize, usize),
}

fn spawn_in_reader(idx: usize, mut chan: MockChan, tx: Sender<GwEvent>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while let Some(pdu) = chan.pdu() {
            if tx.send(GwEvent::InPdu(idx, pdu)).is_err() {
                break;
            }
        }
        let _ = tx.send(GwEvent::InEof(idx, chan.wire_bytes));
    })
}

enum MockOutState {
    Idle,
    WaitNewOut,
    WaitA7(MockChan, rts::Cookie, OutMode),
}

struct EchoState {
    pipe_id: Option<u32>,
    next_out_trigger: usize,
    echo_sent: usize,
    final_sent: bool,
}

fn respond_call(out: &mut MockChan, sec: &mut Security, id: u32, flags: u8, stub: &[u8]) {
    let pdu = sec
        .call_pdu(dce::PTYPE_RESPONSE, id, 0, stub.len() as u32, flags, stub)
        .unwrap();
    out.send(&pdu);
}

enum EchoStep {
    MidTransition(usize),
    Full,
}

fn flush_echo_step(
    plan: &RecyclePlan,
    out: &mut MockChan,
    sec: &mut Security,
    seen: &RecycleSeen,
    out_state: &mut MockOutState,
    echo: &mut EchoState,
    step: EchoStep,
) {
    let (max_chunks, allow_trigger) = match step {
        EchoStep::MidTransition(n) => (n, false),
        EchoStep::Full => (usize::MAX, true),
    };
    let Some(id) = echo.pipe_id else {
        return;
    };
    let mut sent_now = 0usize;
    while sent_now < max_chunks && echo.echo_sent + plan.echo_chunk <= seen.data.len() {
        let end = echo.echo_sent + plan.echo_chunk;
        let flags = if echo.echo_sent == 0 {
            dce::PFC_FIRST_FRAG
        } else {
            0
        };
        respond_call(out, sec, id, flags, &seen.data[echo.echo_sent..end]);
        echo.echo_sent = end;
        sent_now += 1;
        if allow_trigger
            && let Some(&(trigger_at, _)) = plan.out_recycles.get(echo.next_out_trigger)
            && matches!(out_state, MockOutState::Idle)
            && echo.echo_sent >= trigger_at
        {
            echo.next_out_trigger += 1;
            out.send(&rts::out_r1_a2());
            *out_state = MockOutState::WaitNewOut;
            break;
        }
    }
    if allow_trigger
        && sent_now < max_chunks
        && seen.data.len() == plan.payload_len
        && echo.echo_sent < seen.data.len()
        && matches!(out_state, MockOutState::Idle)
    {
        let flags = if echo.echo_sent == 0 {
            dce::PFC_FIRST_FRAG
        } else {
            0
        };
        respond_call(out, sec, id, flags, &seen.data[echo.echo_sent..]);
        echo.echo_sent = seen.data.len();
    }
    if allow_trigger
        && !echo.final_sent
        && echo.echo_sent == plan.payload_len
        && echo.next_out_trigger >= plan.out_recycles.len()
        && matches!(out_state, MockOutState::Idle)
    {
        echo.final_sent = true;
        let code = tsg::ERROR_GRACEFUL_DISCONNECT.to_le_bytes();
        respond_call(out, sec, id, dce::PFC_LAST_FRAG, &code);
    }
}

struct RecycleHarness {
    addr: SocketAddr,
    want_cb: [u8; 16],
    server: JoinHandle<RecycleSeen>,
}

fn spawn_recycling_gateway(plan: RecyclePlan) -> RecycleHarness {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_primary = plan.tls.then(make_tls_material);
    let want_cb = tls_primary.as_ref().map(|m| m.want_cb).unwrap_or_default();
    let tls_alt = (plan.tls && plan.wrong_cert_on_recycle).then(make_tls_material);
    let primary_cfg = tls_primary.as_ref().map(|m| m.cfg.clone());
    let alt_cfg = tls_alt.as_ref().map(|m| m.cfg.clone());

    let server = std::thread::spawn(move || {
        let mut seen = RecycleSeen::default();
        let (out_sock, _) = listener.accept().unwrap();
        let (in_sock, _) = listener.accept().unwrap();

        let (mut out, mut inn) = if let Some(ref cfg) = primary_cfg {
            (
                MockChan::complete_tls(out_sock, cfg).unwrap(),
                MockChan::complete_tls(in_sock, cfg).unwrap(),
            )
        } else {
            (
                MockChan::from_plain(out_sock),
                MockChan::from_plain(in_sock),
            )
        };

        let (out_head, out_cb) = try_channel_auth(&mut out, plan.tls).unwrap();
        assert!(out_head.starts_with("RPC_OUT_DATA "));
        assert_eq!(header(&out_head, "Content-Length"), "76");
        if let Some(cb) = out_cb {
            seen.out_cbs.push(cb);
        }
        let a1 = Rts::parse(&out.body(76)).unwrap();
        let [
            Command::Version(1),
            Command::Cookie(vc),
            Command::Cookie(mut current_out_cookie),
            Command::ReceiveWindowSize(0x10000),
        ] = a1.commands[..]
        else {
            panic!("not CONN/A1: {a1:?}");
        };

        let (in_head, in_cb) = try_channel_auth(&mut inn, plan.tls).unwrap();
        assert!(in_head.starts_with("RPC_IN_DATA "));
        assert_eq!(
            header(&in_head, "Content-Length"),
            plan.in_lifetime.to_string()
        );
        if let Some(cb) = in_cb {
            seen.in_cbs.push(cb);
        }
        let b1_raw = inn.pdu().unwrap();
        let b1 = Rts::parse(&b1_raw).unwrap();
        let Command::Cookie(mut current_in_cookie) = b1.commands[2] else {
            panic!("not CONN/B1: {b1:?}");
        };
        assert_eq!(b1.commands.len(), 6);

        let mut opened =
            b"HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: 1073741824\r\n\r\n"
                .to_vec();
        opened.extend(Rts::new(0, vec![Command::ConnectionTimeout(120_000)]).encode());
        opened.extend(
            Rts::new(
                0,
                vec![
                    Command::Version(1),
                    Command::ReceiveWindowSize(plan.in_window),
                    Command::ConnectionTimeout(120_000),
                ],
            )
            .encode(),
        );
        out.send(&opened);

        let bind = inn.pdu().unwrap();
        assert_eq!(bind[2], dce::PTYPE_BIND);
        out.send(&bind_ack(1, &ntlm_challenge()));
        let auth3 = inn.pdu().unwrap();
        assert_eq!(auth3[2], dce::PTYPE_AUTH3);
        let exported = Ntlm::exported_key(&auth_token(&auth3), "secret", "alice", "DOM");
        let mut sec = Security {
            ntlm: Ntlm::with_session_key(exported, true),
            level: dce::AUTHN_LEVEL_PKT_PRIVACY,
            header_sign: true,
        };
        let mut in_bytes_rpc = (bind.len() + auth3.len()) as u64;
        let mut in_acked_rpc = 0u64;

        let stop = Arc::new(AtomicBool::new(false));
        let (ev_tx, ev_rx) = mpsc::channel::<GwEvent>();
        let mut in_handles = Vec::new();
        let mut active_in_socks = vec![inn.sock.try_clone().unwrap()];
        let mut open_in_readers = 1usize;
        in_handles.push(spawn_in_reader(0, inn, ev_tx.clone()));

        let acceptor = {
            let stop = stop.clone();
            let ev_tx = ev_tx.clone();
            let primary_cfg = primary_cfg.clone();
            let alt_cfg = alt_cfg.clone();
            let in_lifetime = plan.in_lifetime;
            let is_tls = plan.tls;
            std::thread::spawn(move || {
                let mut next_in_idx = 1usize;
                loop {
                    let Ok((sock, _)) = listener.accept() else {
                        break;
                    };
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let cfg_opt = alt_cfg.as_ref().or(primary_cfg.as_ref());
                    let mut chan = if let Some(cfg) = cfg_opt {
                        match MockChan::complete_tls(sock, cfg) {
                            Ok(c) => c,
                            Err(_) => continue,
                        }
                    } else {
                        MockChan::from_plain(sock)
                    };
                    let Some((head, cb)) = try_channel_auth(&mut chan, is_tls) else {
                        continue;
                    };
                    if head.starts_with("RPC_IN_DATA ") {
                        assert_eq!(header(&head, "Content-Length"), in_lifetime.to_string());
                        let Some(pdu) = chan.pdu() else {
                            continue;
                        };
                        let idx = next_in_idx;
                        next_in_idx += 1;
                        let sock_handle = chan.sock.try_clone().unwrap();
                        if ev_tx
                            .send(GwEvent::NewIn {
                                idx,
                                pdu,
                                cb,
                                sock: sock_handle,
                            })
                            .is_err()
                        {
                            break;
                        }
                        let _ = spawn_in_reader(idx, chan, ev_tx.clone());
                    } else if head.starts_with("RPC_OUT_DATA ") {
                        assert_eq!(header(&head, "Content-Length"), "120");
                        let body = chan.body(96);
                        if ev_tx.send(GwEvent::NewOut { chan, body, cb }).is_err() {
                            break;
                        }
                    } else {
                        panic!("unexpected method head: {head}");
                    }
                }
            })
        };

        let mut active_out = out;
        let mut retired_outs = Vec::new();
        let mut out_state = MockOutState::Idle;
        let mut echo = EchoState {
            pipe_id: None,
            next_out_trigger: 0,
            echo_sent: 0,
            final_sent: false,
        };
        let mut current_in_idx = 0usize;
        let mut expected_succ_in: Option<(usize, rts::Cookie)> = None;
        let mut buffered_in: HashMap<usize, VecDeque<Vec<u8>>> = HashMap::new();
        const WHOLE: u8 = dce::PFC_FIRST_FRAG | dce::PFC_LAST_FRAG;

        let mut close_tunnel = false;
        while !close_tunnel && open_in_readers > 0 {
            let Ok(ev) = ev_rx.recv() else {
                break;
            };
            match ev {
                GwEvent::NewIn { idx, pdu, cb, sock } => {
                    open_in_readers += 1;
                    active_in_socks.push(sock);
                    if let Some(cb) = cb {
                        seen.in_cbs.push(cb);
                    }
                    let a1 = Rts::parse(&pdu).unwrap();
                    assert_eq!(a1.flags, rts::FLAG_RECYCLE_CHANNEL);
                    let [
                        Command::Version(1),
                        Command::Cookie(a1_vc),
                        Command::Cookie(pred_in),
                        Command::Cookie(succ_in),
                    ] = a1.commands[..]
                    else {
                        panic!("not IN_R1/A1: {a1:?}");
                    };
                    assert_eq!(a1_vc, vc);
                    assert_eq!(pred_in, current_in_cookie);
                    assert_ne!(succ_in, current_in_cookie);
                    assert!(expected_succ_in.is_none());
                    expected_succ_in = Some((idx, succ_in));
                    seen.in_recycles += 1;
                    if plan.use_in_r2 {
                        active_out.send(&rts::in_r2_a4());
                    } else {
                        active_out.send(&rts::in_r1_a4(1, plan.in_window, 120_000));
                    }
                }
                GwEvent::NewOut { chan, body, cb } => {
                    if let Some(cb) = cb {
                        seen.out_cbs.push(cb);
                    }
                    let a3 = Rts::parse(&body).unwrap();
                    assert_eq!(a3.flags, rts::FLAG_RECYCLE_CHANNEL);
                    let [
                        Command::Version(1),
                        Command::Cookie(a3_vc),
                        Command::Cookie(pred_out),
                        Command::Cookie(succ_out),
                        Command::ReceiveWindowSize(0x10000),
                    ] = a3.commands[..]
                    else {
                        panic!("not OUT_R1/A3: {a3:?}");
                    };
                    assert_eq!(a3_vc, vc);
                    assert_eq!(pred_out, current_out_cookie);
                    assert_ne!(succ_out, current_out_cookie);
                    assert!(matches!(out_state, MockOutState::WaitNewOut));

                    let mode = plan.out_recycles[echo.next_out_trigger - 1].1;
                    if !plan.live_echo {
                        flush_echo_step(
                            &plan,
                            &mut active_out,
                            &mut sec,
                            &seen,
                            &mut out_state,
                            &mut echo,
                            EchoStep::MidTransition(2),
                        );
                    }
                    match mode {
                        OutMode::R1 => active_out.send(&rts::out_r1_a6(1, 120_000)),
                        OutMode::R2 => active_out.send(&rts::out_r2_a6()),
                    }
                    out_state = MockOutState::WaitA7(chan, succ_out, mode);
                }
                GwEvent::InEof(idx, wire_bytes) => {
                    open_in_readers = open_in_readers.saturating_sub(1);
                    seen.max_in_wire_bytes = seen.max_in_wire_bytes.max(wire_bytes);
                    assert!(
                        wire_bytes <= plan.in_lifetime as usize,
                        "IN channel {idx} exceeded lifetime: {wire_bytes} > {}",
                        plan.in_lifetime
                    );
                }
                GwEvent::InPdu(idx, raw_pdu) => {
                    if idx != current_in_idx {
                        buffered_in.entry(idx).or_default().push_back(raw_pdu);
                        continue;
                    }
                    let mut queue = VecDeque::from([raw_pdu]);
                    while let Some(mut pdu) = queue.pop_front() {
                        if pdu[2] == dce::PTYPE_RTS {
                            let r = Rts::parse(&pdu).unwrap();
                            if let Some(ack) = r.ack() {
                                assert_eq!(r.commands[0], Command::Destination(rts::FD_OUT_PROXY));
                                seen.client_acks.push(ack);
                            } else if r.flags == rts::FLAG_NONE
                                && let [Command::Cookie(succ)] = r.commands[..]
                            {
                                let (succ_idx, expected_cookie) =
                                    expected_succ_in.take().expect("IN_R1/A5 expected");
                                assert_eq!(succ, expected_cookie);
                                seen.in_a5_count += 1;
                                current_in_idx = succ_idx;
                                current_in_cookie = succ;
                                in_bytes_rpc = 0;
                                in_acked_rpc = 0;
                                if let Some(more) = buffered_in.remove(&succ_idx) {
                                    queue.extend(more);
                                }
                            } else if r.flags == rts::FLAG_OUT_CHANNEL {
                                let MockOutState::WaitA7(mut pending_chan, succ_out, mode) =
                                    std::mem::replace(&mut out_state, MockOutState::Idle)
                                else {
                                    panic!("unexpected OUT A7 RTS PDU: {r:?}");
                                };
                                match mode {
                                    OutMode::R1 => {
                                        assert_eq!(
                                            r.commands,
                                            vec![
                                                Command::Destination(rts::FD_SERVER),
                                                Command::Cookie(succ_out),
                                            ]
                                        );
                                        if !plan.live_echo {
                                            flush_echo_step(
                                                &plan,
                                                &mut active_out,
                                                &mut sec,
                                                &seen,
                                                &mut out_state,
                                                &mut echo,
                                                EchoStep::MidTransition(2),
                                            );
                                        }
                                        active_out.send(&rts::out_r1_a10());
                                        let a11_raw = pending_chan.pdu().unwrap();
                                        assert_eq!(a11_raw.len(), 24);
                                        let a11 = Rts::parse(&a11_raw).unwrap();
                                        assert_eq!(a11.flags, rts::FLAG_NONE);
                                        assert_eq!(a11.commands, vec![Command::Ance]);
                                        seen.out_r1_count += 1;
                                    }
                                    OutMode::R2 => {
                                        assert_eq!(
                                            r.commands,
                                            vec![
                                                Command::Destination(rts::FD_SERVER),
                                                Command::Cookie(succ_out),
                                                Command::Version(1),
                                            ]
                                        );
                                        let c1_raw = pending_chan.pdu().unwrap();
                                        assert_eq!(c1_raw.len(), 24);
                                        let c1 = Rts::parse(&c1_raw).unwrap();
                                        assert_eq!(c1.flags, rts::FLAG_PING);
                                        assert_eq!(c1.commands, vec![Command::Empty]);
                                        if !plan.live_echo {
                                            flush_echo_step(
                                                &plan,
                                                &mut active_out,
                                                &mut sec,
                                                &seen,
                                                &mut out_state,
                                                &mut echo,
                                                EchoStep::MidTransition(2),
                                            );
                                        }
                                        active_out.send(&rts::out_r2_b3());
                                        seen.out_r2_count += 1;
                                    }
                                }
                                pending_chan.send(
                                    b"HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: 1073741824\r\n\r\n",
                                );
                                retired_outs.push(std::mem::replace(&mut active_out, pending_chan));
                                current_out_cookie = succ_out;
                                seen.out_recycles += 1;
                                if !plan.live_echo || seen.data.len() == plan.payload_len {
                                    flush_echo_step(
                                        &plan,
                                        &mut active_out,
                                        &mut sec,
                                        &seen,
                                        &mut out_state,
                                        &mut echo,
                                        EchoStep::Full,
                                    );
                                }
                            }
                            continue;
                        }

                        in_bytes_rpc += pdu.len() as u64;
                        assert!(
                            in_bytes_rpc - in_acked_rpc <= plan.in_window as u64,
                            "client overran IN window: {} - {} > {}",
                            in_bytes_rpc,
                            in_acked_rpc,
                            plan.in_window
                        );
                        if in_bytes_rpc - in_acked_rpc >= plan.in_window as u64 / 2 {
                            in_acked_rpc = in_bytes_rpc;
                            let ack = rts::Ack {
                                bytes_received: in_bytes_rpc as u32,
                                available_window: plan.in_window,
                                channel_cookie: current_in_cookie,
                            };
                            active_out.send(&rts::flow_control_ack(rts::FD_CLIENT, ack));
                        }

                        let opnum = u16::from_le_bytes([pdu[22], pdu[23]]);
                        let req = sec.open_call(dce::PTYPE_REQUEST, &mut pdu).unwrap();
                        assert_eq!(req.flags, WHOLE);
                        match opnum {
                            tsg::OP_CREATE_TUNNEL => {
                                let stub =
                                    server::create_tunnel_response(0, &TUNNEL, 1, 0x0A, None, None);
                                respond_call(&mut active_out, &mut sec, req.call_id, WHOLE, &stub);
                            }
                            tsg::OP_AUTHORIZE_TUNNEL => {
                                let stub = server::authorize_response(0, Some(30));
                                respond_call(&mut active_out, &mut sec, req.call_id, WHOLE, &stub);
                            }
                            tsg::OP_MAKE_TUNNEL_CALL => {}
                            tsg::OP_CREATE_CHANNEL => {
                                let stub = server::create_channel_response(0, &CHANNEL, 1);
                                respond_call(&mut active_out, &mut sec, req.call_id, WHOLE, &stub);
                            }
                            tsg::OP_SETUP_RECEIVE_PIPE => {
                                echo.pipe_id = Some(req.call_id);
                            }
                            tsg::OP_SEND_TO_SERVER => {
                                let (h, data) = server::read_send_to_server(&req.stub).unwrap();
                                assert_eq!(h, CHANNEL);
                                seen.data.extend_from_slice(&data);
                                respond_call(
                                    &mut active_out,
                                    &mut sec,
                                    req.call_id,
                                    WHOLE,
                                    &[0; 4],
                                );
                                if plan.live_echo || seen.data.len() == plan.payload_len {
                                    flush_echo_step(
                                        &plan,
                                        &mut active_out,
                                        &mut sec,
                                        &seen,
                                        &mut out_state,
                                        &mut echo,
                                        EchoStep::Full,
                                    );
                                }
                            }
                            tsg::OP_CLOSE_CHANNEL => {}
                            tsg::OP_CLOSE_TUNNEL => {
                                close_tunnel = true;
                                break;
                            }
                            op => panic!("unexpected opnum {op}"),
                        }
                    }
                }
            }
        }

        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        acceptor.join().unwrap();
        for sock in active_in_socks {
            let _ = sock.shutdown(Shutdown::Both);
        }
        let _ = active_out.sock.shutdown(Shutdown::Both);
        for old in retired_outs {
            let _ = old.sock.shutdown(Shutdown::Both);
        }
        for h in in_handles {
            let _ = h.join();
        }
        seen
    });

    RecycleHarness {
        addr,
        want_cb,
        server,
    }
}

fn open_recycling_tunnel(addr: SocketAddr, tls: bool, in_lifetime: u32) -> Result<Tunnel> {
    let out = TcpStream::connect(addr).unwrap();
    let inn = TcpStream::connect(addr).unwrap();
    let gw = config(GatewayTransport::Rpc);
    let deadline = Instant::now() + Duration::from_secs(10);
    rpc::open_with_lifetime(
        out,
        inn,
        &gw,
        tls,
        &target(),
        deadline,
        None,
        None,
        in_lifetime,
    )
}

fn make_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 17 + 3) % 251) as u8).collect()
}

#[test]
fn in_channel_recycles_over_tls_past_lifetime() {
    let plan = RecyclePlan {
        tls: true,
        in_lifetime: 4096,
        in_window: 16384,
        use_in_r2: false,
        payload_len: 24_000,
        echo_chunk: 2000,
        out_recycles: &[],
        live_echo: false,
        wrong_cert_on_recycle: false,
    };
    let h = spawn_recycling_gateway(plan);
    let t = open_recycling_tunnel(h.addr, true, plan.in_lifetime).expect("tunnel up");
    let mut f = Framer::over(Box::new(t.stream), Box::new(t.reader));
    let deadline = Instant::now() + Duration::from_secs(10);
    let data = make_bytes(plan.payload_len);
    f.write(&data).unwrap();
    assert_eq!(f.read_exact(plan.payload_len, deadline).unwrap(), data);
    assert!(matches!(
        f.read_frame(Some(deadline)),
        Err(Error::ConnectionLost(_))
    ));
    drop(f);
    let seen = h.server.join().unwrap();
    assert_eq!(seen.data, data);
    assert!(seen.in_recycles >= 5, "in_recycles={}", seen.in_recycles);
    assert_eq!(seen.in_a5_count, seen.in_recycles);
    assert!(seen.max_in_wire_bytes <= 4096);
    assert_eq!(seen.in_cbs.len(), 1 + seen.in_recycles);
    for cb in seen.in_cbs.iter().chain(&seen.out_cbs) {
        assert_eq!(cb, &h.want_cb);
    }
}

#[test]
fn in_channel_recycles_with_in_r2_sequence() {
    let plan = RecyclePlan {
        tls: false,
        in_lifetime: 4096,
        in_window: 16384,
        use_in_r2: true,
        payload_len: 20_000,
        echo_chunk: 2000,
        out_recycles: &[],
        live_echo: false,
        wrong_cert_on_recycle: false,
    };
    let h = spawn_recycling_gateway(plan);
    let t = open_recycling_tunnel(h.addr, false, plan.in_lifetime).expect("tunnel up");
    let mut f = Framer::over(Box::new(t.stream), Box::new(t.reader));
    let deadline = Instant::now() + Duration::from_secs(10);
    let data = make_bytes(plan.payload_len);
    f.write(&data).unwrap();
    assert_eq!(f.read_exact(plan.payload_len, deadline).unwrap(), data);
    assert!(matches!(
        f.read_frame(Some(deadline)),
        Err(Error::ConnectionLost(_))
    ));
    drop(f);
    let seen = h.server.join().unwrap();
    assert_eq!(seen.data, data);
    assert!(seen.in_recycles >= 4, "in_recycles={}", seen.in_recycles);
    assert_eq!(seen.in_a5_count, seen.in_recycles);
    assert!(seen.max_in_wire_bytes <= 4096);
}

#[test]
fn out_channel_recycles_with_out_r1_over_tls() {
    // 64-byte fragments carry 112 wire bytes each (625 chunks = 70,000 bytes),
    // ensuring FlowControlAck fires on both OUT #0 and recycled OUT #1.
    let plan = RecyclePlan {
        tls: true,
        in_lifetime: rpc::IN_CHANNEL_LIFETIME,
        in_window: 16384,
        use_in_r2: false,
        payload_len: 40_000,
        echo_chunk: 64,
        out_recycles: &[(20_480, OutMode::R1), (40_000, OutMode::R1)],
        live_echo: false,
        wrong_cert_on_recycle: false,
    };
    let h = spawn_recycling_gateway(plan);
    let t = open_recycling_tunnel(h.addr, true, plan.in_lifetime).expect("tunnel up");
    let mut f = Framer::over(Box::new(t.stream), Box::new(t.reader));
    let deadline = Instant::now() + Duration::from_secs(10);
    let data = make_bytes(plan.payload_len);
    f.write(&data).unwrap();
    assert_eq!(f.read_exact(plan.payload_len, deadline).unwrap(), data);
    assert!(matches!(
        f.read_frame(Some(deadline)),
        Err(Error::ConnectionLost(_))
    ));
    drop(f);
    let seen = h.server.join().unwrap();
    assert_eq!(seen.data, data);
    assert_eq!(seen.out_recycles, 2);
    assert_eq!(seen.out_r1_count, 2);
    assert_eq!(seen.out_cbs.len(), 3);
    for cb in &seen.out_cbs {
        assert_eq!(cb, &h.want_cb);
    }
    assert!(
        seen.client_acks.len() >= 2,
        "client_acks={:?}",
        seen.client_acks
    );
    assert_ne!(
        seen.client_acks[0].channel_cookie,
        seen.client_acks[1].channel_cookie
    );
    assert!(
        seen.client_acks[1].bytes_received >= rpc::RECEIVE_WINDOW / 2
            && seen.client_acks[1].bytes_received < rpc::RECEIVE_WINDOW,
        "OUT BytesReceived did not reset after switch: {:?}",
        seen.client_acks[1]
    );
}

#[test]
fn out_channel_recycles_with_out_r2() {
    let plan = RecyclePlan {
        tls: false,
        in_lifetime: rpc::IN_CHANNEL_LIFETIME,
        in_window: 16384,
        use_in_r2: false,
        payload_len: 40_000,
        echo_chunk: 2000,
        out_recycles: &[(12_000, OutMode::R2), (26_000, OutMode::R2)],
        live_echo: false,
        wrong_cert_on_recycle: false,
    };
    let h = spawn_recycling_gateway(plan);
    let t = open_recycling_tunnel(h.addr, false, plan.in_lifetime).expect("tunnel up");
    let mut f = Framer::over(Box::new(t.stream), Box::new(t.reader));
    let deadline = Instant::now() + Duration::from_secs(10);
    let data = make_bytes(plan.payload_len);
    f.write(&data).unwrap();
    assert_eq!(f.read_exact(plan.payload_len, deadline).unwrap(), data);
    assert!(matches!(
        f.read_frame(Some(deadline)),
        Err(Error::ConnectionLost(_))
    ));
    drop(f);
    let seen = h.server.join().unwrap();
    assert_eq!(seen.data, data);
    assert_eq!(seen.out_recycles, 2);
    assert_eq!(seen.out_r2_count, 2);
}

#[test]
fn concurrent_in_and_out_recycling_under_full_duplex_traffic() {
    let plan = RecyclePlan {
        tls: true,
        in_lifetime: 4096,
        in_window: 8192,
        use_in_r2: false,
        payload_len: 32_000,
        echo_chunk: 1000,
        out_recycles: &[
            (6_000, OutMode::R1),
            (15_000, OutMode::R2),
            (24_000, OutMode::R1),
        ],
        live_echo: true,
        wrong_cert_on_recycle: false,
    };
    let h = spawn_recycling_gateway(plan);
    let t = open_recycling_tunnel(h.addr, true, plan.in_lifetime).expect("tunnel up");
    let mut stream = t.stream;
    let mut reader = t.reader;
    let data = make_bytes(plan.payload_len);
    let send_data = data.clone();

    let writer = std::thread::spawn(move || {
        for chunk in send_data.chunks(1000) {
            stream.write_all(chunk).unwrap();
        }
        stream
    });

    let mut received = Vec::with_capacity(plan.payload_len);
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        received.extend_from_slice(&buf[..n]);
    }

    let mut stream = writer.join().unwrap();
    assert_eq!(received, data);
    stream.shutdown();
    drop(reader);

    let seen = h.server.join().unwrap();
    assert_eq!(seen.data, data);
    assert!(seen.in_recycles >= 5, "in_recycles={}", seen.in_recycles);
    assert_eq!(seen.in_a5_count, seen.in_recycles);
    assert_eq!(seen.out_recycles, 3);
    assert_eq!(seen.out_r1_count, 2);
    assert_eq!(seen.out_r2_count, 1);
    assert!(seen.max_in_wire_bytes <= 4096);
    for cb in seen.in_cbs.iter().chain(&seen.out_cbs) {
        assert_eq!(cb, &h.want_cb);
    }
}

#[test]
fn recycled_channel_rejects_mismatched_tls_cert() {
    let plan = RecyclePlan {
        tls: true,
        in_lifetime: 4096,
        in_window: 16384,
        use_in_r2: false,
        payload_len: 16_000,
        echo_chunk: 2000,
        out_recycles: &[],
        live_echo: false,
        wrong_cert_on_recycle: true,
    };
    let h = spawn_recycling_gateway(plan);
    let t = open_recycling_tunnel(h.addr, true, plan.in_lifetime).expect("tunnel up");
    let mut stream = t.stream;
    let mut reader = t.reader;
    let data = make_bytes(plan.payload_len);

    let reader_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
    });

    let write_err = stream.write_all(&data).unwrap_err();
    let read_res = reader_handle.join().unwrap();
    stream.shutdown();

    let write_msg = write_err.to_string();
    let read_msg = read_res.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        write_msg.contains("certificate changed") || read_msg.contains("certificate changed"),
        "write={write_msg:?} read={read_msg:?}"
    );
    let _ = h.server.join().unwrap();
}
