//! The NTLMv2 server: MS-NLMP 4.2.4 vectors, the crate's own client as the
//! peer, and the refusals a server must never get wrong (the class of
//! CVE-2022-24883 in FreeRDP's server: an empty or short response must not
//! authenticate).

use super::*;
use crate::crypto::{hmac_md5, rc4_once};
use crate::ntlm::{self, Ntlm, compute_v2, nt_hash, write_av_pairs};

const PASSWORD: &str = "Password";
/// MS-NLMP 4.2.4: the server challenge of the example.
pub(crate) const SERVER_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
pub(crate) const TIMESTAMP: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x01];
const EXPORTED: [u8; 16] = [0x55; 16];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn names() -> ServerNames {
    ServerNames::for_host("Remora-Host")
}

fn server(password: &str) -> ServerNtlm {
    ServerNtlm::with_challenge(&nt_hash(password), names(), SERVER_CHALLENGE, TIMESTAMP)
}

/// What the crate's NTLM client and a server say to each other.
struct Run {
    server: ServerNtlm,
    client: Ntlm,
    negotiate: Vec<u8>,
    challenge: Vec<u8>,
    authenticate: Vec<u8>,
}

/// A client with `client_password` meets a server that knows `PASSWORD`.
fn run(user: &str, domain: &str, client_password: &str) -> Run {
    let mut server = server(PASSWORD);
    let mut client = Ntlm::new(user, domain, client_password, "WORKSTATION");
    let negotiate = client.negotiate();
    let challenge = server.challenge(&negotiate).unwrap();
    let authenticate = client.authenticate(&challenge).unwrap();
    Run {
        server,
        client,
        negotiate,
        challenge,
        authenticate,
    }
}

fn is_auth_error<T: std::fmt::Debug>(r: Result<T>) -> bool {
    matches!(r, Err(Error::Auth(_)))
}

#[test]
fn spec_vector_verifies_from_the_nt_hash() {
    // MS-NLMP 4.2.4: User, Domain, Password; server challenge 0123456789abcdef;
    // client challenge aa x 8; time 0; target info Domain and Server.
    let target_info = write_av_pairs(&[(2, utf16le("Domain")), (1, utf16le("Server"))]);
    let key = ntlm::ntowf_v2("Password", "User", "Domain");
    let v2 = compute_v2(
        &key,
        &SERVER_CHALLENGE,
        &[0xaa; 8],
        &[0; 8],
        &target_info,
        false,
    );
    assert_eq!(hex(&v2.nt_proof), "68cd0ab851e51c96aabc927bebef6a1c");

    // The server holds only the NT hash (MS-NLMP 4.2.2.1.2 NTOWFv1).
    let stored = nt_hash("Password");
    assert_eq!(hex(&stored), "a4f49c406510bdcab6824ee7c30fd852");
    let base = verify_nt_response(
        &stored,
        "User",
        "Domain",
        &SERVER_CHALLENGE,
        &v2.nt_response,
    )
    .unwrap();
    assert_eq!(hex(&base), "8de40ccadbc14a82f15cb0ad0de95ca3");

    // The user name is upper-cased by NTOWFv2, the domain is not.
    assert!(
        verify_nt_response(
            &stored,
            "user",
            "Domain",
            &SERVER_CHALLENGE,
            &v2.nt_response
        )
        .is_ok()
    );
    assert!(is_auth_error(verify_nt_response(
        &stored,
        "User",
        "domain",
        &SERVER_CHALLENGE,
        &v2.nt_response
    )));
    assert!(is_auth_error(verify_nt_response(
        &nt_hash("password"),
        "User",
        "Domain",
        &SERVER_CHALLENGE,
        &v2.nt_response
    )));
    // Another server challenge: the response is no answer to it.
    assert!(is_auth_error(verify_nt_response(
        &stored,
        "User",
        "Domain",
        &[0; 8],
        &v2.nt_response
    )));
    // Every single changed byte of the response is refused.
    for i in 0..v2.nt_response.len() {
        let mut bad = v2.nt_response.clone();
        bad[i] ^= 0x01;
        assert!(
            verify_nt_response(&stored, "User", "Domain", &SERVER_CHALLENGE, &bad).is_err(),
            "byte {i}"
        );
    }
}

#[test]
fn the_challenge_message_is_well_formed() {
    let mut s = server(PASSWORD);
    let mut c = Ntlm::new("u", "d", "p", "w");
    let msg = s.challenge(&c.negotiate()).unwrap();
    assert_eq!(&msg[..8], b"NTLMSSP\0");
    assert_eq!(u32::from_le_bytes(msg[8..12].try_into().unwrap()), 2);
    let flags = u32::from_le_bytes(msg[20..24].try_into().unwrap());
    for f in [
        NEGOTIATE_UNICODE,
        NEGOTIATE_EXTENDED_SESSIONSECURITY,
        NEGOTIATE_128,
        NEGOTIATE_KEY_EXCH,
        NEGOTIATE_SEAL,
        NEGOTIATE_SIGN,
        0x0080_0000, // NTLMSSP_NEGOTIATE_TARGET_INFO (MS-NLMP 2.2.2.5)
        0x0002_0000, // NTLMSSP_TARGET_TYPE_SERVER
        NEGOTIATE_VERSION,
    ] {
        assert_eq!(flags & f, f, "flag {f:#x}");
    }
    assert_eq!(&msg[24..32], &SERVER_CHALLENGE);
    // TargetName: the NetBIOS computer name (the client asked for a target).
    let name_len = usize::from(u16::from_le_bytes(msg[12..14].try_into().unwrap()));
    let name_off = u32::from_le_bytes(msg[16..20].try_into().unwrap()) as usize;
    assert_eq!(&msg[name_off..name_off + name_len], utf16le("REMORA-HOST"));
    // TargetInfo: names, timestamp, EOL.
    let ti_len = usize::from(u16::from_le_bytes(msg[40..42].try_into().unwrap()));
    let ti_off = u32::from_le_bytes(msg[44..48].try_into().unwrap()) as usize;
    let pairs = parse_av_pairs(&msg[ti_off..ti_off + ti_len]).unwrap();
    let get = |id: u16| pairs.iter().find(|(i, _)| *i == id).map(|(_, v)| v.clone());
    assert_eq!(get(AV_NB_COMPUTER), Some(utf16le("REMORA-HOST")));
    assert_eq!(get(AV_NB_DOMAIN), Some(utf16le("REMORA-HOST")));
    assert_eq!(get(AV_DNS_COMPUTER), Some(utf16le("remora-host")));
    assert_eq!(get(AV_DNS_DOMAIN), Some(utf16le("remora-host")));
    assert_eq!(get(AV_TIMESTAMP), Some(TIMESTAMP.to_vec()));
    assert_eq!(msg.len(), ti_off + ti_len);

    // A random challenge and the clock by default.
    let a = ServerNtlm::new(&nt_hash(PASSWORD), names()).challenge(&c.negotiate());
    let b = ServerNtlm::new(&nt_hash(PASSWORD), names()).challenge(&c.negotiate());
    assert_ne!(a.unwrap()[24..32], b.unwrap()[24..32]);
}

#[test]
fn the_crates_client_authenticates_and_both_sides_seal() {
    let mut r = run("alice", "WORKGROUP", PASSWORD);
    let who = r.server.authenticate(&r.authenticate).unwrap();
    assert_eq!(
        who,
        Authenticated {
            user: "alice".into(),
            domain: "WORKGROUP".into(),
            workstation: "WORKSTATION".into()
        }
    );
    // Client to server, in order; then server to client.
    let first = r.client.encrypt(b"first").unwrap();
    let second = r.client.encrypt(b"second").unwrap();
    assert_eq!(r.server.decrypt(&first).unwrap(), b"first");
    assert_eq!(r.server.decrypt(&second).unwrap(), b"second");
    let reply = r.server.encrypt(b"reply").unwrap();
    assert_eq!(r.client.decrypt(&reply).unwrap(), b"reply");
    assert_eq!(reply.len(), 16 + 5);
    assert_ne!(&reply[16..], b"reply", "sealed, not just signed");
}

#[test]
fn sealed_messages_cannot_be_replayed_reordered_or_changed() {
    let mut r = run("alice", "", PASSWORD);
    r.server.authenticate(&r.authenticate).unwrap();
    r.client.encrypt(b"alpha").unwrap();
    let b = r.client.encrypt(b"bravo").unwrap();
    // Out of order: the signature carries the sequence number.
    assert!(is_auth_error(r.server.decrypt(&b)));

    let mut r = run("alice", "", PASSWORD);
    r.server.authenticate(&r.authenticate).unwrap();
    let a2 = r.client.encrypt(b"alpha").unwrap();
    assert_eq!(r.server.decrypt(&a2).unwrap(), b"alpha");
    // A replay of the same sealed message.
    assert!(r.server.decrypt(&a2).is_err());

    // A changed byte of the sealed data, the checksum or the sequence.
    for i in 0..a2.len() {
        let mut r = run("alice", "", PASSWORD);
        r.server.authenticate(&r.authenticate).unwrap();
        let mut sealed = r.client.encrypt(b"alpha").unwrap();
        sealed[i] ^= 0x80;
        assert!(r.server.decrypt(&sealed).is_err(), "byte {i}");
    }
    // Too short to hold a signature.
    let mut r = run("alice", "", PASSWORD);
    r.server.authenticate(&r.authenticate).unwrap();
    assert!(r.server.decrypt(&[0; 15]).is_err());
    assert!(r.server.decrypt(&[]).is_err());
}

#[test]
fn sealing_needs_an_established_context() {
    let mut s = server(PASSWORD);
    assert!(is_auth_error(s.encrypt(b"x")));
    assert!(is_auth_error(s.decrypt(&[0; 32])));
    // Also after a refused password.
    let mut r = run("alice", "", "not the password");
    assert!(r.server.authenticate(&r.authenticate).is_err());
    assert!(is_auth_error(r.server.encrypt(b"x")));
    assert!(is_auth_error(r.server.decrypt(&[0; 32])));
}

#[test]
fn a_wrong_password_is_refused() {
    for pw in ["password", "Password ", "", "Passwor", "Password1"] {
        let mut r = run("alice", "D", pw);
        let err = r.server.authenticate(&r.authenticate).unwrap_err();
        assert!(
            matches!(&err, Error::Auth(m) if m.contains("wrong user name or password")),
            "{pw:?}: {err:?}"
        );
    }
}

#[test]
fn user_name_case_does_not_matter_but_domain_case_does() {
    // Same password: "alice" and "ALICE" give the same NTOWFv2.
    for user in ["alice", "ALICE", "Alice"] {
        let mut r = run(user, "Dom", PASSWORD);
        assert_eq!(r.server.authenticate(&r.authenticate).unwrap().user, user);
    }
    // The domain is hashed as sent: a message that names another casing
    // than the one the response was made with is no proof.
    let mut r = run("alice", "Dom", PASSWORD);
    let field = 28; // DomainNameFields
    let off = u32::from_le_bytes(r.authenticate[field + 4..field + 8].try_into().unwrap()) as usize;
    r.authenticate[off..off + 6].copy_from_slice(&utf16le("dom"));
    let err = r.server.authenticate(&r.authenticate).unwrap_err();
    assert!(matches!(&err, Error::Auth(m) if m.contains("wrong user name or password")));
}

/// A hand-made AUTHENTICATE_MESSAGE, to change one thing at a time.
pub(crate) struct Msg {
    lm: Vec<u8>,
    nt: Vec<u8>,
    domain: Vec<u8>,
    user: Vec<u8>,
    workstation: Vec<u8>,
    key: Vec<u8>,
    flags: u32,
    /// The key the MIC is made with; None leaves the MIC zero.
    mic_key: Option<[u8; 16]>,
}

const FLAGS: u32 = NEGOTIATE_UNICODE
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_128
    | NEGOTIATE_SEAL
    | NEGOTIATE_SIGN
    | NEGOTIATE_KEY_EXCH
    | NEGOTIATE_VERSION;

/// A complete and correct message for `user` and `domain`, as Windows sends
/// it: NTLMv2 response whose target info says "MIC present", encrypted
/// random session key, MIC.
fn valid(user: &str, domain: &str) -> Msg {
    let mic_flag = (AV_FLAGS, AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec());
    valid_with(user, domain, &[mic_flag], |_| {})
}

/// As [`valid`], with the AV pairs of the client's response and a change to
/// the client challenge blob that is made before the response is signed:
/// the NtProofStr is right for what the blob says, so only the server's own
/// checks of it can refuse the message.
pub(crate) fn valid_with(
    user: &str,
    domain: &str,
    av_pairs: &[(u16, Vec<u8>)],
    tweak: impl FnOnce(&mut Vec<u8>),
) -> Msg {
    let key = ntlm::ntowf_v2(PASSWORD, user, domain);
    let v2 = compute_v2(
        &key,
        &SERVER_CHALLENGE,
        &[0xaa; 8],
        &TIMESTAMP,
        &write_av_pairs(av_pairs),
        true,
    );
    let mut blob = v2.nt_response[16..].to_vec();
    tweak(&mut blob);
    let proof = hmac_md5(&key, &[&SERVER_CHALLENGE[..], &blob].concat());
    let base = hmac_md5(&key, &proof);
    Msg {
        lm: vec![0; 24],
        nt: [&proof[..], &blob].concat(),
        domain: utf16le(domain),
        user: utf16le(user),
        workstation: utf16le("WS"),
        key: rc4_once(&base, &EXPORTED),
        flags: FLAGS,
        mic_key: Some(EXPORTED),
    }
}

pub(crate) fn build(m: &Msg, negotiate: &[u8], challenge: &[u8]) -> Vec<u8> {
    let fields: [&[u8]; 6] = [&m.lm, &m.nt, &m.domain, &m.user, &m.workstation, &m.key];
    let mut msg = b"NTLMSSP\0".to_vec();
    msg.put_u32(3);
    let mut offset = 88u32;
    for f in fields {
        msg.put_u16(f.len() as u16);
        msg.put_u16(f.len() as u16);
        msg.put_u32(offset);
        offset += f.len() as u32;
    }
    msg.put_u32(m.flags);
    msg.put_bytes(&VERSION);
    msg.put_zeros(16);
    for f in fields {
        msg.put_bytes(f);
    }
    if let Some(k) = m.mic_key {
        let mic = hmac_md5(&k, &[negotiate, challenge, &msg].concat());
        msg[72..88].copy_from_slice(&mic);
    }
    msg
}

/// A server that has been through NEGOTIATE with the client's message.
fn challenged() -> (ServerNtlm, Vec<u8>, Vec<u8>) {
    let mut s = server(PASSWORD);
    let negotiate = Ntlm::new("u", "", "p", "w").negotiate();
    let challenge = s.challenge(&negotiate).unwrap();
    (s, negotiate, challenge)
}

#[test]
fn the_hand_made_message_is_accepted() {
    // The control for the refusals below: each changes one thing of this.
    let (mut s, n, c) = challenged();
    let who = s
        .authenticate(&build(&valid("Bob", "Dom"), &n, &c))
        .unwrap();
    assert_eq!((who.user.as_str(), who.domain.as_str()), ("Bob", "Dom"));
    assert_eq!(who.workstation, "WS");
}

/// Applies `f` to a valid message and expects a refusal that is no accident
/// of a malformed layout: the server says no, it does not accept.
fn refuses(what: &str, f: impl FnOnce(&mut Msg)) {
    let mut m = valid("Bob", "Dom");
    f(&mut m);
    refuses_msg(what, &m);
}

fn refuses_msg(what: &str, m: &Msg) {
    let (mut s, n, c) = challenged();
    let r = s.authenticate(&build(m, &n, &c));
    assert!(r.is_err(), "{what}: accepted");
    // And the context is unusable afterwards.
    assert!(s.encrypt(b"x").is_err(), "{what}: sealing after a refusal");
    assert!(
        s.authenticate(&build(&valid("Bob", "Dom"), &n, &c))
            .is_err(),
        "{what}: a second try on the same exchange"
    );
}

#[test]
fn empty_and_short_responses_never_authenticate() {
    // CVE-2022-24883 class: a zero-length response means a zero-length
    // NtProofStr, which must not match anything.
    refuses("empty NtChallengeResponse", |m| m.nt = Vec::new());
    refuses("NTLMv1 response (24 bytes)", |m| m.nt = vec![0; 24]);
    refuses("NTLMv1 response of the right hash", |m| {
        m.nt = vec![0x42; 24];
    });
    refuses("only an NtProofStr", |m| m.nt.truncate(16));
    refuses("one byte short of a client challenge", |m| {
        m.nt.truncate(16 + 27);
    });
    refuses("all-zero proof, full blob", |m| m.nt[..16].fill(0));
    refuses("all-zero response of the right length", |m| {
        let n = m.nt.len();
        m.nt = vec![0; n];
    });
    refuses("LM only", |m| {
        m.nt = Vec::new();
        m.lm = vec![0x11; 24];
    });
}

#[test]
fn anonymous_and_malformed_logons_never_authenticate() {
    // Right for the empty user name, MIC and all: only the refusal of
    // anonymous logons stops it.
    refuses_msg("empty user name", &valid("", "Dom"));
    refuses("odd-length user name", |m| m.user = vec![b'B', 0, b'o']);
    let mic_flag = (AV_FLAGS, AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec());
    refuses_msg(
        "response type 2",
        &valid_with("Bob", "Dom", std::slice::from_ref(&mic_flag), |b| b[0] = 2),
    );
    refuses_msg(
        "high response type 0",
        &valid_with("Bob", "Dom", &[mic_flag], |b| b[1] = 0),
    );
    refuses("no extended session security", |m| {
        m.flags &= !NEGOTIATE_EXTENDED_SESSIONSECURITY;
    });
    refuses("no 128-bit key", |m| m.flags &= !NEGOTIATE_128);
    refuses("no sealing", |m| m.flags &= !NEGOTIATE_SEAL);
    refuses("no Unicode", |m| m.flags &= !NEGOTIATE_UNICODE);
}

#[test]
fn oversized_fields_are_refused() {
    // Each is a complete and correct message but for its size.
    refuses_msg("long user name", &valid(&"u".repeat(257), "Dom"));
    refuses_msg("long domain", &valid("Bob", &"d".repeat(257)));
    refuses("long workstation", |m| {
        m.workstation = utf16le(&"w".repeat(257))
    });
    refuses("long LM response", |m| m.lm = vec![0; 25]);
    let mic_flag = (AV_FLAGS, AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec());
    refuses_msg(
        "huge NT response",
        &valid_with("Bob", "Dom", &[mic_flag], |b| {
            b.resize(MAX_NT_RESPONSE_LEN, 0)
        }),
    );
    // A whole message beyond any sensible size.
    let (mut s, n, c) = challenged();
    let mut msg = build(&valid("Bob", "Dom"), &n, &c);
    msg.resize(MAX_MESSAGE_LEN + 1, 0);
    let err = s.authenticate(&msg).unwrap_err();
    assert!(
        matches!(&err, Error::Protocol(m) if m.contains("too long")),
        "{err:?}"
    );
}

#[test]
fn the_mic_is_required_and_checked() {
    refuses("MIC left zero", |m| m.mic_key = None);
    refuses("MIC of another key", |m| m.mic_key = Some([0x66; 16]));
    // Responses that are right for the password and carry a correct MIC,
    // but say nothing about one in their AV pairs.
    refuses_msg(
        "no MsvAvFlags in the response",
        &valid_with("Bob", "Dom", &[], |_| {}),
    );
    refuses_msg(
        "MsvAvFlags without the MIC bit",
        &valid_with(
            "Bob",
            "Dom",
            &[(AV_FLAGS, 1u32.to_le_bytes().to_vec())],
            |_| {},
        ),
    );
    // The MIC covers NEGOTIATE and CHALLENGE too: a message made for other
    // ones does not fit this exchange.
    let (mut s, _, c) = challenged();
    let other_negotiate = Ntlm::new("x", "", "p", "w").negotiate();
    let mut other = other_negotiate.clone();
    other.push(0);
    assert!(
        s.authenticate(&build(&valid("Bob", "Dom"), &other, &c))
            .is_err()
    );
}

#[test]
fn key_exchange_needs_a_session_key() {
    refuses("empty encrypted session key", |m| m.key = Vec::new());
    refuses("short encrypted session key", |m| m.key.truncate(15));
    refuses("long encrypted session key", |m| m.key.push(0));
    // Without key exchange the session base key is the exported key, and the
    // MIC is made with it.
    let (mut s, n, c) = challenged();
    let mut m = valid("Bob", "Dom");
    let key = ntlm::ntowf_v2(PASSWORD, "Bob", "Dom");
    let ti = write_av_pairs(&[(AV_FLAGS, AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec())]);
    let v2 = compute_v2(&key, &SERVER_CHALLENGE, &[0xaa; 8], &TIMESTAMP, &ti, true);
    m.flags &= !NEGOTIATE_KEY_EXCH;
    m.key = Vec::new();
    m.mic_key = Some(v2.session_base_key);
    assert!(s.authenticate(&build(&m, &n, &c)).is_ok());
}

#[test]
fn a_tampered_message_is_refused_at_every_byte() {
    // Any single changed byte of the AUTHENTICATE_MESSAGE is caught: by the
    // response, by the MIC, or as a malformed message.
    let r = run("alice", "Dom", PASSWORD);
    for i in 0..r.authenticate.len() {
        let mut s = server(PASSWORD);
        s.challenge(&r.negotiate).unwrap();
        // The challenge is the same: fixed server challenge and timestamp.
        let mut bad = r.authenticate.clone();
        bad[i] ^= 0x01;
        assert!(s.authenticate(&bad).is_err(), "byte {i} changed");
    }
    // The untouched message is accepted by the same setup.
    let mut s = server(PASSWORD);
    assert_eq!(s.challenge(&r.negotiate).unwrap(), r.challenge);
    assert!(s.authenticate(&r.authenticate).is_ok());
}

#[test]
fn truncated_and_garbled_messages_are_errors() {
    let r = run("alice", "Dom", PASSWORD);
    for n in 0..r.authenticate.len() {
        let mut s = server(PASSWORD);
        s.challenge(&r.negotiate).unwrap();
        assert!(s.authenticate(&r.authenticate[..n]).is_err(), "{n} bytes");
    }
    let mut s = server(PASSWORD);
    s.challenge(&r.negotiate).unwrap();
    // A field that points outside the message.
    let mut bad = r.authenticate.clone();
    bad[20 + 4..20 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(s.authenticate(&bad).is_err());
    // Not an AUTHENTICATE_MESSAGE.
    let mut s = server(PASSWORD);
    s.challenge(&r.negotiate).unwrap();
    assert!(s.authenticate(&r.negotiate).is_err());
    assert!(server(PASSWORD).challenge(&r.authenticate).is_err());
}

#[test]
fn the_exchange_runs_in_order() {
    let r = run("alice", "", PASSWORD);
    // AUTHENTICATE before NEGOTIATE.
    assert!(server(PASSWORD).authenticate(&r.authenticate).is_err());
    // NEGOTIATE twice.
    let mut s = server(PASSWORD);
    s.challenge(&r.negotiate).unwrap();
    assert!(s.challenge(&r.negotiate).is_err());
}

#[test]
fn negotiate_must_offer_what_credssp_needs() {
    let base = Ntlm::new("u", "", "p", "w").negotiate();
    let with = |flags: u32| {
        let mut m = base.clone();
        m[12..16].copy_from_slice(&flags.to_le_bytes());
        m
    };
    let good = u32::from_le_bytes(base[12..16].try_into().unwrap());
    assert!(server(PASSWORD).challenge(&with(good)).is_ok());
    for (what, flag) in [
        (
            "extended session security",
            NEGOTIATE_EXTENDED_SESSIONSECURITY,
        ),
        ("Unicode", NEGOTIATE_UNICODE),
        ("128-bit", NEGOTIATE_128),
        ("sealing", NEGOTIATE_SEAL),
    ] {
        let err = server(PASSWORD).challenge(&with(good & !flag)).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{what}: {err:?}");
    }
    // Optional flags are echoed only when offered.
    let msg = server(PASSWORD)
        .challenge(&with(good & !(NEGOTIATE_KEY_EXCH | REQUEST_TARGET)))
        .unwrap();
    let flags = u32::from_le_bytes(msg[20..24].try_into().unwrap());
    assert_eq!(flags & (NEGOTIATE_KEY_EXCH | REQUEST_TARGET), 0);
    assert_eq!(u16::from_le_bytes(msg[12..14].try_into().unwrap()), 0);
    // Garbage in all its forms.
    for bad in [
        Vec::new(),
        b"NTLMSSP\0".to_vec(),
        base[..15].to_vec(),
        {
            let mut m = base.clone();
            m[8] = 2;
            m
        },
        {
            let mut m = base.clone();
            m[0] = b'X';
            m
        },
        vec![0u8; MAX_MESSAGE_LEN + 1],
    ] {
        assert!(server(PASSWORD).challenge(&bad).is_err());
    }
}

#[test]
fn a_spnego_wrapped_token_is_named_as_such() {
    // The start of a NegTokenInit: GSS-API tag, SPNEGO OID 1.3.6.1.5.5.2.
    let spnego = [
        0x60, 0x20, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x16,
    ];
    let err = server(PASSWORD).challenge(&spnego).unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("SPNEGO")),
        "{err:?}"
    );
}

#[test]
fn server_names_are_bounded() {
    let n = ServerNames::for_host(&"h".repeat(200));
    assert_eq!(n.nb_computer.chars().count(), 63);
    assert_eq!(n.dns_computer, "h".repeat(63));
    assert_eq!(n.nb_domain, "H".repeat(63));
    // Empty names are left out of the target info instead of sent empty.
    let pairs = ServerNames {
        nb_computer: "A".into(),
        nb_domain: String::new(),
        dns_computer: String::new(),
        dns_domain: String::new(),
    }
    .av_pairs(TIMESTAMP);
    let ids: Vec<u16> = pairs.iter().map(|p| p.0).collect();
    assert_eq!(ids, [AV_NB_COMPUTER, AV_TIMESTAMP]);
}
