//! The CredSSP server (MS-CSSP): the crate's own client over loopback, a
//! hand-driven client for every TSRequest version and every way a client
//! can get the binding, the sealing or the credentials wrong.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use super::*;
use crate::credssp::{self, AuthParams, ts_credentials};
use crate::cursor::utf16le;
use crate::der::{self, ctx, integer, octet, seq};
use crate::ntlm::{Ntlm, nt_hash};
use crate::transport::Framer;

use super::super::transport::{MAX_TS_REQUEST_LEN, ts_request_len};

const PASSWORD: &str = "secret";
/// A stand-in for the certificate's subjectPublicKey: a P-256 point starts
/// with 0x04.
const KEY: &[u8] = b"\x04 the host certificate's public key bytes";
const NONCE: [u8; 32] = [0x7A; 32];

fn fresh() -> CredsspServer {
    CredsspServer::new(
        &nt_hash(PASSWORD),
        ServerNames::for_host("Remora-Host"),
        KEY.to_vec(),
    )
    .unwrap()
}

/// What a client binds: the key itself (versions 2 to 4) or the hash with
/// the magic string and nonce (5 and 6).
fn client_binding(version: u32, nonce: &[u8], key: &[u8]) -> Vec<u8> {
    if version >= 5 {
        sha256(&[CLIENT_SERVER_MAGIC, nonce, key].concat()).to_vec()
    } else {
        key.to_vec()
    }
}

fn server_binding(version: u32, nonce: &[u8], key: &[u8]) -> Vec<u8> {
    if version >= 5 {
        sha256(&[SERVER_CLIENT_MAGIC, nonce, key].concat()).to_vec()
    } else {
        let mut k = key.to_vec();
        k[0] = k[0].wrapping_add(1);
        k
    }
}

/// A client driven by hand: the crate's NTLM client with a given TSRequest
/// version.
struct Peer {
    ntlm: Ntlm,
    version: u32,
}

impl Peer {
    fn new(password: &str, version: u32) -> Peer {
        Peer {
            ntlm: Ntlm::new("alice", "EXAMPLE", password, "WS"),
            version,
        }
    }

    fn first(&mut self) -> Vec<u8> {
        TsRequest {
            version: self.version,
            nego_token: Some(self.ntlm.negotiate()),
            ..Default::default()
        }
        .encode()
    }

    /// The AUTHENTICATE message and pubKeyAuth for the server's challenge.
    fn second(&mut self, reply: &[u8], binding: &[u8], nonce: Option<&[u8]>) -> TsRequest {
        let r = TsRequest::decode(reply).unwrap();
        let token = self.ntlm.authenticate(&r.nego_token.unwrap()).unwrap();
        TsRequest {
            version: self.version,
            nego_token: Some(token),
            pub_key_auth: Some(self.ntlm.encrypt(binding).unwrap()),
            client_nonce: nonce.map(<[u8]>::to_vec),
            ..Default::default()
        }
    }

    /// The correct second request.
    fn second_ok(&mut self, reply: &[u8]) -> TsRequest {
        let nonce = (self.version >= 5).then_some(&NONCE[..]);
        let binding = client_binding(self.version, &NONCE, KEY);
        self.second(reply, &binding, nonce)
    }

    fn third(&mut self, credentials: &[u8]) -> Vec<u8> {
        TsRequest {
            version: self.version,
            auth_info: Some(self.ntlm.encrypt(credentials).unwrap()),
            ..Default::default()
        }
        .encode()
    }
}

fn reply_of(step: ServerStep) -> Vec<u8> {
    match step {
        ServerStep::Reply(r) => r,
        other => panic!("expected a reply, got {other:?}"),
    }
}

/// Runs the server up to its answer to the second request.
fn to_second(version: u32, password: &str) -> (CredsspServer, Peer, Vec<u8>, ServerStep) {
    let mut srv = fresh();
    let mut peer = Peer::new(password, version);
    let challenge = reply_of(srv.handle(&peer.first()).unwrap());
    let second = peer.second_ok(&challenge).encode();
    let step = srv.handle(&second).unwrap();
    (srv, peer, second, step)
}

/// The server and a client that have exchanged the binding and wait to
/// send the credentials.
fn to_credentials(version: u32) -> (CredsspServer, Peer) {
    let (srv, mut peer, _, step) = to_second(version, PASSWORD);
    let sealed = TsRequest::decode(&reply_of(step))
        .unwrap()
        .pub_key_auth
        .unwrap();
    peer.ntlm.decrypt(&sealed).unwrap();
    (srv, peer)
}

fn refused(step: ServerStep) -> (Option<Vec<u8>>, Option<String>, &'static str) {
    match step {
        ServerStep::Refused {
            reply,
            user,
            reason,
        } => (reply, user, reason),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A refusal tells v3 and later clients STATUS_LOGON_FAILURE in errorCode.
fn assert_logon_failure(version: u32, reply: Option<Vec<u8>>) {
    if version >= 3 {
        let r = TsRequest::decode(&reply.expect("an errorCode reply")).unwrap();
        assert_eq!(r.error_code, Some(STATUS_LOGON_FAILURE));
        assert_eq!(r.version, version);
        assert!(r.nego_token.is_none() && r.pub_key_auth.is_none() && r.auth_info.is_none());
    } else {
        assert!(reply.is_none(), "version 2 has no errorCode");
    }
}

fn credentials() -> Vec<u8> {
    ts_credentials("EXAMPLE", "alice", "the delegated password").to_vec()
}

#[test]
fn every_version_logs_on() {
    for version in 2..=6 {
        let (mut srv, mut peer, _, step) = to_second(version, PASSWORD);
        let reply = TsRequest::decode(&reply_of(step)).unwrap();
        assert_eq!(reply.version, version);
        assert!(reply.nego_token.is_none(), "step 4 carries no negoToken");
        assert!(reply.error_code.is_none());
        // The server's binding, sealed by its side of the NTLM context.
        let plain = peer.ntlm.decrypt(&reply.pub_key_auth.unwrap()).unwrap();
        assert_eq!(
            plain,
            server_binding(version, &NONCE, KEY),
            "version {version}"
        );
        assert_eq!(srv.version(), version);

        let done = srv.handle(&peer.third(&credentials())).unwrap();
        let ServerStep::Done(logon) = done else {
            panic!("version {version}: {done:?}")
        };
        assert_eq!(logon.authenticated.user, "alice");
        assert_eq!(logon.authenticated.domain, "EXAMPLE");
        assert_eq!(logon.delegated_user, "alice");
        assert_eq!(logon.delegated_domain, "EXAMPLE");
        assert_eq!(&**logon.password, "the delegated password");
        assert!(!format!("{logon:?}").contains("delegated password"));
    }
}

#[test]
fn a_newer_client_is_answered_in_version_6() {
    let mut srv = fresh();
    let mut peer = Peer::new(PASSWORD, 99);
    let challenge = TsRequest::decode(&reply_of(srv.handle(&peer.first()).unwrap())).unwrap();
    assert_eq!(challenge.version, 6);
    assert_eq!(srv.version(), 6);
}

#[test]
fn versions_below_2_are_refused() {
    for v in [0, 1] {
        let mut peer = Peer::new(PASSWORD, v);
        assert!(fresh().handle(&peer.first()).is_err(), "version {v}");
    }
}

/// The crate's own CredSSP client against the server, over loopback.
fn client_against_server(password: &str) -> (Result<()>, Option<ServerStep>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut conn, _) = listener.accept().unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let handle = std::thread::spawn(move || {
        let mut srv = fresh();
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if let Some(n) = der::frame_len(&buf)
                && buf.len() >= n
            {
                match srv.handle(&buf).unwrap() {
                    ServerStep::Reply(r) => conn.write_all(&r).unwrap(),
                    other @ ServerStep::Refused { .. } => {
                        if let ServerStep::Refused { reply: Some(r), .. } = &other {
                            conn.write_all(r).unwrap();
                        }
                        return Some(other);
                    }
                    done => return Some(done),
                }
                buf.clear();
                continue;
            }
            match conn.read(&mut byte) {
                Ok(1) => buf.push(byte[0]),
                _ => return None,
            }
        }
    });
    let mut f = Framer::new(sock);
    f.set_read_timeout(Duration::from_millis(20)).unwrap();
    let params = AuthParams {
        host: "remora-host",
        user: "alice",
        domain: "EXAMPLE",
        password,
        workstation: "WS",
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = credssp::authenticate(&mut f, KEY, &params, None, deadline);
    drop(f);
    (result, handle.join().unwrap())
}

#[test]
fn the_crates_client_logs_on_to_the_server() {
    let (client, server) = client_against_server(PASSWORD);
    client.unwrap();
    let Some(ServerStep::Done(logon)) = server else {
        panic!("{server:?}")
    };
    assert_eq!(logon.authenticated.user, "alice");
    assert_eq!(logon.authenticated.workstation, "WS");
    assert_eq!(&**logon.password, PASSWORD);
}

#[test]
fn the_crates_client_sees_logon_failure_for_a_wrong_password() {
    let (client, server) = client_against_server("not the password");
    match client {
        Err(Error::Auth(m)) => assert!(m.contains("STATUS_LOGON_FAILURE"), "{m}"),
        other => panic!("{other:?}"),
    }
    let (reply, user, reason) = refused(server.unwrap());
    assert!(reply.is_some());
    assert_eq!(user, None);
    assert_eq!(reason, "NTLM authentication failed");
}

#[test]
fn a_wrong_password_is_refused_at_every_version() {
    for version in 2..=6 {
        let (_, _, _, step) = to_second(version, "not the password");
        let (reply, _, reason) = refused(step);
        assert_eq!(reason, "NTLM authentication failed");
        assert_logon_failure(version, reply);
    }
}

#[test]
fn a_changed_pub_key_auth_is_refused_at_every_byte() {
    for version in [4, 6] {
        let probe = to_second(version, PASSWORD);
        let len = TsRequest::decode(&probe.2)
            .unwrap()
            .pub_key_auth
            .unwrap()
            .len();
        for i in 0..len {
            let mut srv = fresh();
            let mut peer = Peer::new(PASSWORD, version);
            let challenge = reply_of(srv.handle(&peer.first()).unwrap());
            let mut req = peer.second_ok(&challenge);
            req.pub_key_auth.as_mut().unwrap()[i] ^= 0x01;
            let (reply, user, _) = refused(srv.handle(&req.encode()).unwrap());
            assert_eq!(user.as_deref(), Some("alice"), "byte {i}");
            assert_logon_failure(version, reply);
        }
    }
}

#[test]
fn a_binding_to_another_public_key_is_refused() {
    // A man in the middle that terminated TLS with its own certificate: the
    // client binds the key it saw, not ours.
    for version in 2..=6 {
        let mut srv = fresh();
        let mut peer = Peer::new(PASSWORD, version);
        let challenge = reply_of(srv.handle(&peer.first()).unwrap());
        let other = b"\x04 another certificate's key";
        let nonce = (version >= 5).then_some(&NONCE[..]);
        let req = peer.second(&challenge, &client_binding(version, &NONCE, other), nonce);
        let (reply, _, reason) = refused(srv.handle(&req.encode()).unwrap());
        assert_eq!(reason, "public key binding mismatch", "version {version}");
        assert_logon_failure(version, reply);
    }
}

#[test]
fn the_wrong_kind_of_binding_for_the_version_is_refused() {
    // Versions 5 and 6 with the bare key, versions 2 to 4 with the hash.
    for (version, bare) in [(6, true), (5, true), (4, false), (3, false), (2, false)] {
        let mut srv = fresh();
        let mut peer = Peer::new(PASSWORD, version);
        let challenge = reply_of(srv.handle(&peer.first()).unwrap());
        let binding = if bare {
            KEY.to_vec()
        } else {
            sha256(&[CLIENT_SERVER_MAGIC, &NONCE, KEY].concat()).to_vec()
        };
        let req = peer.second(&challenge, &binding, Some(&NONCE));
        let (_, _, reason) = refused(srv.handle(&req.encode()).unwrap());
        assert_eq!(reason, "public key binding mismatch", "version {version}");
    }
    // The server-to-client magic is not the client-to-server one.
    let mut srv = fresh();
    let mut peer = Peer::new(PASSWORD, 6);
    let challenge = reply_of(srv.handle(&peer.first()).unwrap());
    let wrong = sha256(&[SERVER_CLIENT_MAGIC, &NONCE, KEY].concat()).to_vec();
    let req = peer.second(&challenge, &wrong, Some(&NONCE));
    refused(srv.handle(&req.encode()).unwrap());
}

#[test]
fn the_nonce_must_be_there_and_be_the_one_hashed() {
    // (what, the nonce sent, the nonce the binding hashes): all but the last
    // are consistent, so that only the nonce itself can be refused.
    let thirty_three = [&NONCE[..], &[0]].concat();
    type Case = (&'static str, Option<Vec<u8>>, Vec<u8>);
    let cases: [Case; 5] = [
        ("missing", None, NONCE.to_vec()),
        ("empty", Some(Vec::new()), Vec::new()),
        ("31 bytes", Some(NONCE[..31].to_vec()), NONCE[..31].to_vec()),
        ("33 bytes", Some(thirty_three.clone()), thirty_three),
        (
            "another nonce than the hashed one",
            Some(vec![0x11; 32]),
            NONCE.to_vec(),
        ),
    ];
    for (what, nonce, hashed) in cases {
        let mut srv = fresh();
        let mut peer = Peer::new(PASSWORD, 6);
        let challenge = reply_of(srv.handle(&peer.first()).unwrap());
        let binding = client_binding(6, &hashed, KEY);
        let req = peer.second(&challenge, &binding, nonce.as_deref());
        let (reply, _, _) = refused(srv.handle(&req.encode()).unwrap());
        assert!(reply.is_some(), "{what}");
        assert_logon_failure(6, reply);
    }
}

#[test]
fn a_changed_auth_info_is_refused_at_every_byte() {
    let (_, mut peer) = to_credentials(6);
    let len = TsRequest::decode(&peer.third(&credentials()))
        .unwrap()
        .auth_info
        .unwrap()
        .len();
    for i in 0..len {
        let (mut srv, mut peer) = to_credentials(6);
        let mut req = TsRequest::decode(&peer.third(&credentials())).unwrap();
        req.auth_info.as_mut().unwrap()[i] ^= 0x01;
        let (reply, user, _) = refused(srv.handle(&req.encode()).unwrap());
        assert_eq!(user.as_deref(), Some("alice"), "byte {i}");
        assert_logon_failure(6, reply);
    }
}

#[test]
fn replayed_requests_do_not_log_on() {
    // The whole conversation replayed against a new server: its challenge
    // is new, so the old AUTHENTICATE proves nothing.
    let (_, _, second, _) = to_second(6, PASSWORD);
    let mut srv = fresh();
    let mut peer = Peer::new(PASSWORD, 6);
    srv.handle(&peer.first()).unwrap();
    let (_, _, reason) = refused(srv.handle(&second).unwrap());
    assert_eq!(reason, "NTLM authentication failed");

    // The second request again on the same server: it asks for authInfo now.
    let (mut srv, _, second, step) = to_second(6, PASSWORD);
    reply_of(step);
    assert!(srv.handle(&second).is_err());

    // The first request again after the challenge.
    let mut srv = fresh();
    let mut peer = Peer::new(PASSWORD, 6);
    let first = peer.first();
    srv.handle(&first).unwrap();
    assert!(srv.handle(&first).is_err());
}

#[test]
fn authinfo_sealed_for_another_position_is_refused() {
    // authInfo sent in place of the second request's sealed key, and the
    // sealed key replayed as authInfo: the sequence numbers differ.
    let (mut srv, mut peer, _, step) = to_second(6, PASSWORD);
    let server_sealed = TsRequest::decode(&reply_of(step))
        .unwrap()
        .pub_key_auth
        .unwrap();
    peer.ntlm.decrypt(&server_sealed).unwrap();
    let again = TsRequest {
        version: 6,
        auth_info: Some(server_sealed),
        ..Default::default()
    };
    refused(srv.handle(&again.encode()).unwrap());
}

#[test]
fn requests_that_are_incomplete_for_their_step_are_errors() {
    // Step 1 without a negoToken, step 2 without pubKeyAuth or token.
    let bare = TsRequest {
        version: 6,
        ..Default::default()
    };
    assert!(fresh().handle(&bare.encode()).is_err());

    for (what, strip) in [("pubKeyAuth", true), ("the AUTHENTICATE token", false)] {
        let mut srv = fresh();
        let mut peer = Peer::new(PASSWORD, 6);
        let challenge = reply_of(srv.handle(&peer.first()).unwrap());
        let mut req = peer.second_ok(&challenge);
        if strip {
            req.pub_key_auth = None;
        } else {
            req.nego_token = None;
        }
        assert!(srv.handle(&req.encode()).is_err(), "without {what}");
    }

    // Step 3 without authInfo; a request after the logon is complete.
    let (mut srv, _) = to_credentials(6);
    assert!(srv.handle(&bare.encode()).is_err());
    let (mut srv, mut peer) = to_credentials(6);
    let done = srv.handle(&peer.third(&credentials())).unwrap();
    assert!(matches!(done, ServerStep::Done(_)));
    assert!(srv.handle(&bare.encode()).is_err());
}

#[test]
fn a_client_error_code_ends_the_exchange() {
    let req = TsRequest {
        version: 6,
        error_code: Some(STATUS_LOGON_FAILURE),
        nego_token: Some(Ntlm::new("a", "", "b", "c").negotiate()),
        ..Default::default()
    };
    assert!(fresh().handle(&req.encode()).is_err());
}

#[test]
fn garbled_requests_are_errors_never_panics() {
    let mut peer = Peer::new(PASSWORD, 6);
    let good = peer.first();
    // Every prefix, and every single changed byte, of a real request.
    for n in 0..good.len() {
        assert!(fresh().handle(&good[..n]).is_err(), "prefix of {n}");
    }
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0xFF;
        let _ = fresh().handle(&bad); // an error or, rarely, a valid other request
    }
    for bad in [
        &b""[..],
        b"\x30",
        b"\x30\x80",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x31\x00",
        b"\x04\x01\x00",
        b"\x30\x03\x02\x01\x06",
        b"GET / HTTP/1.1\r\n\r\n",
    ] {
        assert!(fresh().handle(bad).is_err(), "{bad:?}");
    }
    // Deeply nested and oversized lengths inside a TSRequest.
    let mut c = ctx(0, &integer(6));
    c.extend(ctx(1, &seq(&seq(&ctx(0, &octet(&[0u8; 20]))))));
    let nego_garbage = fresh().handle(&seq(&c));
    assert!(nego_garbage.is_err(), "{nego_garbage:?}");
}

#[test]
fn credentials_of_another_kind_or_shape_are_errors() {
    let smartcard = seq(&[ctx(0, &integer(2)), ctx(1, &octet(&seq(&[])))].concat());
    let truncated = credentials()[..20].to_vec();
    let not_utf16 = {
        let pw = [
            ctx(0, &octet(b"x")),
            ctx(1, &octet(&utf16le("u"))),
            ctx(2, &octet(&utf16le("p"))),
        ]
        .concat();
        seq(&[ctx(0, &integer(1)), ctx(1, &octet(&seq(&pw)))].concat())
    };
    for (what, creds) in [
        ("smart card", smartcard),
        ("truncated", truncated),
        ("odd-length domain", not_utf16),
        ("empty", Vec::new()),
    ] {
        let (mut srv, mut peer) = to_credentials(6);
        let r = srv.handle(&peer.third(&creds));
        assert!(r.is_err(), "{what}: {r:?}");
    }
    assert!(matches!(
        parse_ts_credentials(&seq(&[ctx(0, &integer(2)), ctx(1, &octet(&[]))].concat())),
        Err(Error::Unsupported(_))
    ));
    // Every prefix of a real TSCredentials is an error.
    let good = credentials();
    for n in 0..good.len() {
        assert!(parse_ts_credentials(&good[..n]).is_err(), "prefix of {n}");
    }
    assert!(parse_ts_credentials(&good).is_ok());
}

#[test]
fn the_server_needs_a_public_key() {
    let r = CredsspServer::new(&nt_hash(PASSWORD), ServerNames::for_host("h"), Vec::new());
    assert!(r.is_err());
}

#[test]
fn early_user_authorization_result_pdu() {
    // MS-RDPBCGR 2.2.10.2: four bytes, little-endian.
    assert_eq!(early_user_authorization_result(true), [0, 0, 0, 0]);
    assert_eq!(early_user_authorization_result(false), [5, 0, 0, 0]);
    assert_eq!(AUTHZ_SUCCESS, 0);
    assert_eq!(AUTHZ_ACCESS_DENIED, 5);
}

#[test]
fn tsrequest_framing_is_bounded_and_strict() {
    // Incomplete headers wait for more bytes.
    assert_eq!(ts_request_len(&[]).unwrap(), None);
    assert_eq!(ts_request_len(&[0x30]).unwrap(), None);
    assert_eq!(ts_request_len(&[0x30, 0x82, 0x01]).unwrap(), None);
    // Short and long forms.
    assert_eq!(ts_request_len(&[0x30, 0x05]).unwrap(), Some(7));
    assert_eq!(ts_request_len(&[0x30, 0x81, 0x90]).unwrap(), Some(3 + 0x90));
    assert_eq!(
        ts_request_len(&[0x30, 0x82, 0x01, 0x2C]).unwrap(),
        Some(4 + 300)
    );
    // Not a SEQUENCE, indefinite length, three length bytes, too big.
    assert!(ts_request_len(&[0x04, 0x01]).is_err());
    assert!(ts_request_len(&[0x30, 0x80]).is_err());
    assert!(ts_request_len(&[0x30, 0x83, 1, 0, 0]).is_err());
    assert!(ts_request_len(&[0x30, 0x82, 0xFF, 0xFF]).is_err());
    let max = MAX_TS_REQUEST_LEN - 4;
    assert_eq!(
        ts_request_len(&[0x30, 0x82, (max >> 8) as u8, max as u8]).unwrap(),
        Some(MAX_TS_REQUEST_LEN)
    );
    let over = max + 1;
    assert!(ts_request_len(&[0x30, 0x82, (over >> 8) as u8, over as u8]).is_err());
}

#[test]
fn ts_request_error_code_round_trips() {
    let r = TsRequest {
        version: 6,
        error_code: Some(STATUS_LOGON_FAILURE),
        ..Default::default()
    };
    let back = TsRequest::decode(&r.encode()).unwrap();
    assert_eq!(back.error_code, Some(0xC000_006D));
    // errorCode [4] sits between pubKeyAuth [3] and clientNonce [5].
    let full = TsRequest {
        version: 6,
        pub_key_auth: Some(vec![1]),
        error_code: Some(5),
        client_nonce: Some(vec![2]),
        ..Default::default()
    };
    let bytes = full.encode();
    let tags: Vec<u8> = {
        let mut r = der::DerReader::new(der::DerReader::new(&bytes).expect(0x30).unwrap());
        let mut v = Vec::new();
        while !r.is_empty() {
            v.push(r.read().unwrap().0);
        }
        v
    };
    assert_eq!(tags, [0xA0, 0xA3, 0xA4, 0xA5]);
}

#[cfg(test)]
#[path = "spnego_tests.rs"]
mod spnego_tests;
