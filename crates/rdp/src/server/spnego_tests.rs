//! SPNEGO inside CredSSP (RFC 4178, MS-SPNG 3.3): the tokens against fixed
//! bytes, a hand-driven Windows-style client for every shape of offer, and
//! the refusals: a damaged or missing mechListMIC, damaged tokens.

use super::spnego::{
    ACCEPT_COMPLETED, ACCEPT_INCOMPLETE, NTLM_OID, encode_init, encode_resp, parse_init, parse_resp,
};
use super::*;
use crate::der::tlv;

/// 1.2.840.113554.1.2.2, Kerberos V5.
const KERBEROS_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
/// 1.3.6.1.4.1.311.2.2.30, NegoEx.
const NEGOEX_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e];

fn unhex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn tokens_match_fixed_bytes() {
    // Worked out by hand from RFC 4178 4.2 and X.690: NegTokenInit with
    // mechTypes { NTLMSSP } and mechToken "ABCD".
    let init = unhex(
        "60 24 06 06 2b 06 01 05 05 02 a0 1a 30 18 a0 0e 30 0c 06 0a 2b 06 01 04 01 82 37 02 02 \
         0a a2 06 04 04 41 42 43 44",
    );
    assert_eq!(encode_init(&[NTLM_OID], Some(b"ABCD"), None), init);
    let parsed = parse_init(&init).unwrap();
    assert!(parsed.ntlm_listed && parsed.ntlm_first);
    assert_eq!(parsed.mech_token.as_deref(), Some(&b"ABCD"[..]));
    assert_eq!(parsed.mic, None);
    // What the mechListMIC covers: the SEQUENCE OF OID.
    assert_eq!(
        parsed.mech_types,
        unhex("30 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a")
    );

    // NegTokenResp: accept-incomplete, supportedMech NTLMSSP, responseToken.
    let resp = unhex(
        "a1 1d 30 1b a0 03 0a 01 01 a1 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a a2 06 04 04 41 42 \
         43 44",
    );
    assert_eq!(
        encode_resp(ACCEPT_INCOMPLETE, Some(NTLM_OID), Some(b"ABCD"), None),
        resp
    );
    let r = parse_resp(&resp).unwrap();
    assert_eq!(r.neg_state, Some(ACCEPT_INCOMPLETE));
    assert_eq!(r.supported_mech.as_deref(), Some(NTLM_OID));
    assert_eq!(r.token.as_deref(), Some(&b"ABCD"[..]));
    assert_eq!(r.mic, None);
    // With a mechListMIC at [3].
    let with_mic = encode_resp(ACCEPT_COMPLETED, None, None, Some(&[7; 16]));
    assert_eq!(parse_resp(&with_mic).unwrap().mic, Some(vec![7; 16]));
}

fn mech_list_der(mechs: &[&[u8]]) -> Vec<u8> {
    seq(&mechs.iter().flat_map(|m| tlv(0x06, m)).collect::<Vec<u8>>())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Optimistic {
    /// mechToken is NTLM's NEGOTIATE.
    Ntlm,
    /// mechToken is for another mechanism.
    Other,
    /// No mechToken.
    NoToken,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mic {
    None,
    Valid,
    /// A byte of the signature changed.
    Flip(usize),
    /// Signed over another mechanism list.
    OtherList,
    /// A signature that is too short.
    Short,
}

struct Run {
    srv: CredsspServer,
    peer: Peer,
    mechs: Vec<&'static [u8]>,
    step: ServerStep,
    sent_mic: bool,
}

/// Plays a Windows-style client: NegTokenInit, (a second NegTokenResp if the
/// server asks for NTLM), AUTHENTICATE with the mechListMIC and pubKeyAuth.
fn run(version: u32, mechs: &[&'static [u8]], optimistic: Optimistic, mic: Mic) -> Run {
    let mut srv = fresh();
    let mut peer = Peer::new(PASSWORD, version);
    let negotiate = peer.ntlm.negotiate();
    let token = match optimistic {
        Optimistic::Ntlm => Some(negotiate.clone()),
        Optimistic::Other => Some(b"\x60\x82\x00\x10 a Kerberos AP-REQ".to_vec()),
        Optimistic::NoToken => None,
    };
    let first = TsRequest {
        version,
        nego_token: Some(encode_init(mechs, token.as_deref(), None)),
        ..Default::default()
    };
    let mut reply = TsRequest::decode(&reply_of(srv.handle(&first.encode()).unwrap())).unwrap();
    let mut resp = parse_resp(&reply.nego_token.unwrap()).unwrap();
    if optimistic != Optimistic::Ntlm {
        // NTLM is chosen, with no token yet; the NEGOTIATE comes next.
        assert_eq!(resp.neg_state, Some(ACCEPT_INCOMPLETE));
        assert_eq!(resp.supported_mech.as_deref(), Some(NTLM_OID));
        assert!(resp.token.is_none());
        let second = TsRequest {
            version,
            nego_token: Some(encode_resp(ACCEPT_INCOMPLETE, None, Some(&negotiate), None)),
            ..Default::default()
        };
        reply = TsRequest::decode(&reply_of(srv.handle(&second.encode()).unwrap())).unwrap();
        resp = parse_resp(&reply.nego_token.unwrap()).unwrap();
    }
    // The CHALLENGE in a NegTokenResp: accept-incomplete, supportedMech NTLM.
    assert_eq!(resp.neg_state, Some(ACCEPT_INCOMPLETE));
    assert_eq!(resp.supported_mech.as_deref(), Some(NTLM_OID));
    let challenge = resp.token.unwrap();
    assert_eq!(&challenge[..8], b"NTLMSSP\0");

    let authenticate = peer.ntlm.authenticate(&challenge).unwrap();
    let list = mech_list_der(mechs);
    let signed = match mic {
        Mic::OtherList => mech_list_der(&[NEGOEX_OID]),
        _ => list,
    };
    let signature = match mic {
        Mic::None => None,
        _ => {
            // GSS_GetMICEx: sequence number 0 of the client's direction,
            // before the first sealed message.
            let mut copy = signed.clone();
            let n = copy.len();
            let mut sig = peer.ntlm.wrap_pdu(&mut copy, None, 0..n).unwrap().to_vec();
            match mic {
                Mic::Flip(i) => sig[i] ^= 0x01,
                Mic::Short => sig.truncate(15),
                _ => {}
            }
            Some(sig)
        }
    };
    let nonce = (version >= 5).then(|| NONCE.to_vec());
    let sealed = peer
        .ntlm
        .encrypt(&client_binding(version, &NONCE, KEY))
        .unwrap();
    let third = TsRequest {
        version,
        nego_token: Some(encode_resp(
            ACCEPT_INCOMPLETE,
            None,
            Some(&authenticate),
            signature.as_deref(),
        )),
        pub_key_auth: Some(sealed),
        client_nonce: nonce,
        ..Default::default()
    };
    let step = srv.handle(&third.encode()).unwrap();
    Run {
        srv,
        peer,
        mechs: mechs.to_vec(),
        step,
        sent_mic: mic != Mic::None,
    }
}

/// The server's answer is accept-completed with its own mechListMIC when the
/// client sent one, then the sealed binding; the credentials follow.
fn assert_logs_on(mut r: Run, version: u32) {
    let reply = TsRequest::decode(&reply_of(r.step)).unwrap();
    let resp = parse_resp(&reply.nego_token.expect("SPNEGO completes in this reply")).unwrap();
    assert_eq!(resp.neg_state, Some(ACCEPT_COMPLETED));
    assert_eq!(
        resp.mic.is_some(),
        r.sent_mic,
        "server MIC iff the client's"
    );
    if let Some(sig) = resp.mic {
        // The server's MIC over the same list, server sequence number 0.
        let mut list = mech_list_der(&r.mechs);
        let n = list.len();
        r.peer.ntlm.unwrap_pdu(&mut list, None, 0..n, &sig).unwrap();
    }
    let plain = r.peer.ntlm.decrypt(&reply.pub_key_auth.unwrap()).unwrap();
    assert_eq!(plain, server_binding(version, &NONCE, KEY));
    let done = r.srv.handle(&r.peer.third(&credentials())).unwrap();
    let ServerStep::Done(logon) = done else {
        panic!("{done:?}")
    };
    assert_eq!(logon.authenticated.user, "alice");
    assert_eq!(&**logon.password, "the delegated password");
}

fn refused_reason(r: Run) -> &'static str {
    refused(r.step).2
}

#[test]
fn ntlm_first_with_the_mic_logs_on() {
    for version in [3, 6] {
        let r = run(version, &[NTLM_OID], Optimistic::Ntlm, Mic::Valid);
        assert_logs_on(r, version);
    }
}

#[test]
fn ntlm_first_without_a_mic_logs_on_and_gets_none_back() {
    let r = run(6, &[NTLM_OID], Optimistic::Ntlm, Mic::None);
    assert_logs_on(r, 6);
}

#[test]
fn kerberos_first_with_ntlms_optimistic_token_logs_on_with_a_mic() {
    // As Windows sends it for a target without a Kerberos name: the list
    // names other mechanisms first and the token is NTLM's.
    for mechs in [
        &[KERBEROS_OID, NTLM_OID][..],
        &[NEGOEX_OID, NTLM_OID][..],
        &[KERBEROS_OID, NEGOEX_OID, NTLM_OID][..],
    ] {
        let r = run(6, mechs, Optimistic::Ntlm, Mic::Valid);
        assert_logs_on(r, 6);
    }
    // NTLM was not the first choice, so the MIC is not optional (RFC 4178 5).
    let r = run(6, &[KERBEROS_OID, NTLM_OID], Optimistic::Ntlm, Mic::None);
    assert_eq!(refused_reason(r), "mechListMIC missing");
}

#[test]
fn a_token_for_another_mechanism_is_answered_with_a_request_for_ntlm() {
    for optimistic in [Optimistic::Other, Optimistic::NoToken] {
        let r = run(6, &[KERBEROS_OID, NTLM_OID], optimistic, Mic::Valid);
        assert_logs_on(r, 6);
    }
}

#[test]
fn a_damaged_mechlistmic_is_refused() {
    let mechs = [KERBEROS_OID, NTLM_OID];
    for i in 0..16 {
        let r = run(6, &mechs, Optimistic::Ntlm, Mic::Flip(i));
        let (reply, user, reason) = refused(r.step);
        assert_eq!(reason, "mechListMIC mismatch", "byte {i}");
        assert_eq!(user.as_deref(), Some("alice"));
        assert_logon_failure(6, reply);
    }
    // Also when NTLM was first and the MIC would have been optional.
    let r = run(6, &[NTLM_OID], Optimistic::Ntlm, Mic::Flip(5));
    assert_eq!(refused_reason(r), "mechListMIC mismatch");
    // Signed over another list (a downgrade of the mechanism list), and a
    // signature of the wrong size.
    let r = run(6, &mechs, Optimistic::Ntlm, Mic::OtherList);
    assert_eq!(refused_reason(r), "mechListMIC mismatch");
    let r = run(6, &mechs, Optimistic::Ntlm, Mic::Short);
    assert_eq!(refused_reason(r), "mechListMIC mismatch");
}

#[test]
fn raw_ntlm_gets_raw_ntlm_and_spnego_gets_spnego() {
    let mut srv = fresh();
    let mut peer = Peer::new(PASSWORD, 6);
    let reply = TsRequest::decode(&reply_of(srv.handle(&peer.first()).unwrap())).unwrap();
    assert_eq!(&reply.nego_token.unwrap()[..8], b"NTLMSSP\0");

    let mut srv = fresh();
    let init = TsRequest {
        version: 6,
        nego_token: Some(encode_init(&[NTLM_OID], Some(&peer.ntlm.negotiate()), None)),
        ..Default::default()
    };
    let reply = TsRequest::decode(&reply_of(srv.handle(&init.encode()).unwrap())).unwrap();
    assert_eq!(reply.nego_token.unwrap()[0], spnego::NEG_TOKEN_RESP);
}

#[test]
fn damaged_spnego_offers_are_errors_never_panics() {
    let negotiate = Ntlm::new("a", "", "b", "c").negotiate();
    let good = encode_init(&[KERBEROS_OID, NTLM_OID], Some(&negotiate), None);
    let attempt = |token: &[u8]| {
        let req = TsRequest {
            version: 6,
            nego_token: Some(token.to_vec()),
            ..Default::default()
        };
        fresh().handle(&req.encode())
    };
    assert!(attempt(&good).is_ok(), "the control");
    // Every prefix of the offer.
    for n in 0..good.len() {
        assert!(attempt(&good[..n]).is_err(), "prefix of {n}");
    }
    // Every changed byte: an error or, if it hit something unused, a valid
    // offer; never a panic.
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0xFF;
        let _ = attempt(&bad);
    }
    // Not NTLM: Kerberos only, or an empty list; another GSS-API mechanism.
    let kerberos_only = encode_init(&[KERBEROS_OID], Some(b"k"), None);
    assert!(matches!(
        attempt(&kerberos_only),
        Err(Error::Unsupported(_))
    ));
    let empty = encode_init(&[], None, None);
    assert!(matches!(attempt(&empty), Err(Error::Unsupported(_))));
    let mut other_oid = good.clone();
    other_oid[9] ^= 0x01; // the SPNEGO OID's last byte
    assert!(attempt(&other_oid).is_err());
    // Too many mechanisms, and too long a token.
    let mut many = vec![KERBEROS_OID; 16];
    many.push(NTLM_OID); // NTLM is there, but past the sixteenth
    assert!(attempt(&encode_init(&many, None, None)).is_err());
    let mut huge = good.clone();
    huge.resize(20 * 1024, 0);
    assert!(attempt(&huge).is_err());
    // A NegTokenResp where the offer belongs, and NTLM garbage in a resp.
    let resp = encode_resp(ACCEPT_INCOMPLETE, None, Some(&negotiate), None);
    assert!(attempt(&resp).is_err());
    // A NegTokenInit without mechTypes.
    let no_types = tlv(
        0x60,
        &[
            tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]),
            ctx(0, &seq(&[])),
        ]
        .concat(),
    );
    assert!(attempt(&no_types).is_err());
}

#[test]
fn damaged_responses_after_the_offer_are_errors() {
    // After the server asked for NTLM: a NegTokenResp without a token, with
    // NTLM garbage, or not a NegTokenResp at all.
    let mechs = [KERBEROS_OID, NTLM_OID];
    for bad in [
        encode_resp(ACCEPT_INCOMPLETE, None, None, None),
        encode_resp(ACCEPT_INCOMPLETE, None, Some(b"not ntlm at all"), None),
        b"\x30\x00".to_vec(),
        Vec::new(),
    ] {
        let mut srv = fresh();
        let offer = TsRequest {
            version: 6,
            nego_token: Some(encode_init(&mechs, Some(b"krb"), None)),
            ..Default::default()
        };
        srv.handle(&offer.encode()).unwrap();
        let req = TsRequest {
            version: 6,
            nego_token: Some(bad),
            ..Default::default()
        };
        assert!(srv.handle(&req.encode()).is_err());
    }
    // The AUTHENTICATE step: a raw token where a NegTokenResp belongs, and
    // a NegTokenResp without a responseToken.
    for bad in [b"NTLMSSP\0raw".to_vec(), encode_resp(1, None, None, None)] {
        let mut srv = fresh();
        let mut peer = Peer::new(PASSWORD, 6);
        let init = TsRequest {
            version: 6,
            nego_token: Some(encode_init(&[NTLM_OID], Some(&peer.ntlm.negotiate()), None)),
            ..Default::default()
        };
        srv.handle(&init.encode()).unwrap();
        let req = TsRequest {
            version: 6,
            nego_token: Some(bad),
            pub_key_auth: Some(vec![0; 32]),
            ..Default::default()
        };
        assert!(srv.handle(&req.encode()).is_err());
    }
}

#[test]
fn an_unusable_first_token_is_summarised_and_answered_with_an_error_code() {
    for (version, expects_reply) in [(6, true), (3, true), (2, false)] {
        let mut srv = fresh();
        let req = TsRequest {
            version,
            nego_token: Some(vec![0x42, 1, 2, 3, 4]),
            ..Default::default()
        };
        assert!(srv.handle(&req.encode()).is_err());
        // Only the first byte and the length, never the token.
        assert_eq!(srv.first_token_summary(), Some((0x42, 5)));
        match srv.error_reply() {
            Some(bytes) => {
                assert!(expects_reply, "version {version}");
                let r = TsRequest::decode(&bytes).unwrap();
                assert_eq!(r.error_code, Some(0x8009_0308)); // SEC_E_INVALID_TOKEN
                assert_eq!(r.version, version);
                assert!(r.nego_token.is_none());
            }
            None => assert!(!expects_reply, "version {version}"),
        }
    }
    // Before any token there is nothing to summarise.
    assert_eq!(fresh().first_token_summary(), None);
}

#[test]
fn a_malformed_authenticate_with_the_right_password_is_a_counted_refusal() {
    use crate::server::ntlm::tests as nt;
    let make = || {
        let ntlm = ServerNtlm::with_challenge(
            &nt_hash("Password"),
            ServerNames::for_host("h"),
            nt::SERVER_CHALLENGE,
            nt::TIMESTAMP,
        );
        CredsspServer::with_ntlm(ntlm, KEY.to_vec())
    };
    // Correct for the password, MIC and all; only the AV list is damaged
    // (a pair that claims more bytes than there are).
    let mic_flag = (
        crate::ntlm::AV_FLAGS,
        crate::ntlm::AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec(),
    );
    let attempt = |mic_flag: &[(u16, Vec<u8>)], damage: bool| {
        let mut srv = make();
        let mut peer = Peer::new("Password", 6);
        let first = peer.first();
        let negotiate = TsRequest::decode(&first).unwrap().nego_token.unwrap();
        let challenge = TsRequest::decode(&reply_of(srv.handle(&first).unwrap()))
            .unwrap()
            .nego_token
            .unwrap();
        let msg = nt::build(
            &nt::valid_with("Bob", "Dom", mic_flag, |b| {
                if damage {
                    b.truncate(28);
                    b.extend([7, 0, 0xFF, 0xFF]);
                }
            }),
            &negotiate,
            &challenge,
        );
        let req = TsRequest {
            version: 6,
            nego_token: Some(msg),
            pub_key_auth: Some(vec![0; 32]),
            client_nonce: Some(NONCE.to_vec()),
            ..Default::default()
        };
        srv.handle(&req.encode()).unwrap()
    };
    // The control: a good message gets past NTLM (and fails on the junk
    // pubKeyAuth), the damaged one is refused as an NTLM failure, with the
    // error reply a wrong password gets.
    let (_, user, reason) = refused(attempt(std::slice::from_ref(&mic_flag), false));
    assert_eq!(
        (user.as_deref(), reason),
        (Some("Bob"), "pubKeyAuth could not be opened")
    );
    let (reply, user, reason) = refused(attempt(std::slice::from_ref(&mic_flag), true));
    assert_eq!((user, reason), (None, "NTLM authentication failed"));
    assert_logon_failure(6, reply);
}
