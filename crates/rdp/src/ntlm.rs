//! NTLMv2 client (MS-NLMP), connection-oriented with extended session security,
//! key exchange, MIC and sealing as CredSSP requires.

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{Rc4, hmac_md5, md4, md5, random, rc4_once};
use crate::cursor::{Put, Reader, utf16le};
use crate::error::{Error, Result, proto};

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";

pub const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
pub const REQUEST_TARGET: u32 = 0x0000_0004;
pub const NEGOTIATE_SIGN: u32 = 0x0000_0010;
pub const NEGOTIATE_SEAL: u32 = 0x0000_0020;
pub const NEGOTIATE_NTLM: u32 = 0x0000_0200;
pub const NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
pub const NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
pub const NEGOTIATE_VERSION: u32 = 0x0200_0000;
pub const NEGOTIATE_128: u32 = 0x2000_0000;
pub const NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
pub const NEGOTIATE_56: u32 = 0x8000_0000;

const CLIENT_FLAGS: u32 = NEGOTIATE_UNICODE
    | REQUEST_TARGET
    | NEGOTIATE_SIGN
    | NEGOTIATE_SEAL
    | NEGOTIATE_NTLM
    | NEGOTIATE_ALWAYS_SIGN
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_VERSION
    | NEGOTIATE_128
    | NEGOTIATE_KEY_EXCH
    | NEGOTIATE_56;

/// Windows 10.0 build 19041, NTLMSSP revision 15.
const VERSION: [u8; 8] = [10, 0, 0x61, 0x4A, 0, 0, 0, 0x0F];

pub(crate) const AV_EOL: u16 = 0;
pub(crate) const AV_NB_COMPUTER: u16 = 1;
pub(crate) const AV_NB_DOMAIN: u16 = 2;
pub(crate) const AV_DNS_COMPUTER: u16 = 3;
pub(crate) const AV_DNS_DOMAIN: u16 = 4;
pub(crate) const AV_FLAGS: u16 = 6;
pub(crate) const AV_TIMESTAMP: u16 = 7;
const AV_CHANNEL_BINDINGS: u16 = 10;
pub(crate) const AV_FLAG_MIC_PRESENT: u32 = 0x2;

/// NTOWFv2's input, the NT hash: MD4 of the UTF-16LE password (MS-NLMP
/// 3.3.1 NTOWFv1). It is password-equivalent for NTLM.
pub fn nt_hash(password: &str) -> [u8; 16] {
    md4(&Zeroizing::new(utf16le(password)))
}

/// NTOWFv2 (MS-NLMP 3.3.2) from the NT hash:
/// HMAC_MD5(NT hash, UTF-16LE(UPPER(user) + domain)). The user name is
/// upper-cased, the domain is not.
pub fn ntowf_v2_from_hash(nt_hash: &[u8; 16], user: &str, domain: &str) -> [u8; 16] {
    let identity = Zeroizing::new(utf16le(&(user.to_uppercase() + domain)));
    hmac_md5(nt_hash, &identity)
}

pub fn ntowf_v2(password: &str, user: &str, domain: &str) -> [u8; 16] {
    let hash = Zeroizing::new(nt_hash(password));
    ntowf_v2_from_hash(&hash, user, domain)
}

pub struct V2Responses {
    pub nt_proof: [u8; 16],
    pub nt_response: Vec<u8>,
    pub lm_response: Vec<u8>,
    pub session_base_key: [u8; 16],
}

/// NTLMv2 response computation (MS-NLMP 3.3.2).
pub fn compute_v2(
    response_key: &[u8; 16],
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    timestamp: &[u8; 8],
    target_info: &[u8],
    zero_lm: bool,
) -> V2Responses {
    let mut temp = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
    temp.put_bytes(timestamp);
    temp.put_bytes(client_challenge);
    temp.put_zeros(4);
    temp.put_bytes(target_info);
    temp.put_zeros(4);

    let nt_proof = hmac_md5(response_key, &[&server_challenge[..], &temp].concat());
    let nt_response = [&nt_proof[..], &temp].concat();
    let lm_response = if zero_lm {
        vec![0u8; 24]
    } else {
        let lm = hmac_md5(
            response_key,
            &[&server_challenge[..], &client_challenge[..]].concat(),
        );
        [&lm[..], &client_challenge[..]].concat()
    };
    let session_base_key = hmac_md5(response_key, &nt_proof);
    V2Responses {
        nt_proof,
        nt_response,
        lm_response,
        session_base_key,
    }
}

pub(crate) fn filetime_now() -> [u8; 8] {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let ticks = (d.as_secs() + 11_644_473_600) * 10_000_000 + d.subsec_nanos() as u64 / 100;
    ticks.to_le_bytes()
}

pub(crate) fn parse_av_pairs(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut r = Reader::new(data);
    loop {
        if r.remaining() < 4 {
            break; // tolerate a missing MsvAvEOL
        }
        let id = r.u16()?;
        let len = r.u16()? as usize;
        let value = r.bytes(len)?;
        if id == AV_EOL {
            break;
        }
        out.push((id, value.to_vec()));
    }
    Ok(out)
}

pub(crate) fn write_av_pairs(pairs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, v) in pairs {
        out.put_u16(*id);
        out.put_u16(v.len() as u16);
        out.put_bytes(v);
    }
    out.put_u16(AV_EOL);
    out.put_u16(0);
    out
}

// ring 0.17 deprecated `constant_time::verify_slices_are_equal` without a replacement in `ring`.
#[allow(deprecated)]
fn verify_signature(
    checksum: &[u8; 8],
    seq_got: &[u8],
    expected_mac: &[u8; 16],
    seq_want: &[u8; 4],
) -> bool {
    if seq_got.len() != 4 {
        return false;
    }
    let mut got = [0u8; 12];
    got[..8].copy_from_slice(checksum);
    got[8..].copy_from_slice(seq_got);
    let mut want = [0u8; 12];
    want[..8].copy_from_slice(&expected_mac[..8]);
    want[8..].copy_from_slice(seq_want);
    ring::constant_time::verify_slices_are_equal(&got, &want).is_ok()
}

/// Signing and sealing state (MS-NLMP 3.4.5). Seen from the client, the
/// `client_*` keys protect what it sends and the `server_*` keys what it
/// receives; a server holds the same session with the roles swapped.
pub(crate) struct Session {
    key_exch: bool,
    client_sign: [u8; 16],
    server_sign: [u8; 16],
    client_seal: Rc4,
    server_seal: Rc4,
    client_seq: u32,
    server_seq: u32,
}

impl Session {
    /// The keys derived from the exported session key (MS-NLMP 3.4.5.2,
    /// 3.4.5.3), 128-bit. With `server` the send keys are the
    /// server-to-client ones.
    pub(crate) fn from_exported(exported: &[u8; 16], key_exch: bool, server: bool) -> Session {
        let derive = |magic: &[u8]| {
            let buf = Zeroizing::new([&exported[..], magic].concat());
            Zeroizing::new(md5(&buf))
        };
        let c_sign = derive(b"session key to client-to-server signing key magic constant\0");
        let s_sign = derive(b"session key to server-to-client signing key magic constant\0");
        let c_seal = derive(b"session key to client-to-server sealing key magic constant\0");
        let s_seal = derive(b"session key to server-to-client sealing key magic constant\0");
        let (send_sign, recv_sign, send_seal, recv_seal) = if server {
            (s_sign, c_sign, s_seal, c_seal)
        } else {
            (c_sign, s_sign, c_seal, s_seal)
        };
        Session {
            key_exch,
            client_sign: *send_sign,
            server_sign: *recv_sign,
            client_seal: Rc4::new(&*send_seal),
            server_seal: Rc4::new(&*recv_seal),
            client_seq: 0,
            server_seq: 0,
        }
    }

    fn zeroize_secrets(&mut self) {
        self.client_sign.zeroize();
        self.server_sign.zeroize();
        self.client_seal = Rc4::new(&[0]);
        self.server_seal = Rc4::new(&[0]);
        std::hint::black_box(&mut self.client_seal);
        std::hint::black_box(&mut self.server_seal);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

pub struct Ntlm {
    user: String,
    domain: String,
    password: String,
    workstation: String,
    negotiate_msg: Vec<u8>,
    channel_bindings: Option<[u8; 16]>,
    session: Option<Session>,
}

/// Computes the MS-NLMP §3.1.5.1.2 / RFC 5929 §4.1 `tls-server-end-point`
/// channel bindings hash (16-byte MD5 over `gss_channel_bindings_struct`).
pub fn tls_server_end_point_channel_bindings(cert_der: &[u8]) -> [u8; 16] {
    let alg = match crate::der::cert_signature_hash(cert_der)
        .unwrap_or(crate::der::CertHashAlg::Sha256)
    {
        crate::der::CertHashAlg::Sha256 => &ring::digest::SHA256,
        crate::der::CertHashAlg::Sha384 => &ring::digest::SHA384,
        crate::der::CertHashAlg::Sha512 => &ring::digest::SHA512,
    };
    let cert_hash = ring::digest::digest(alg, cert_der);
    let prefix = b"tls-server-end-point:";
    let app_len = prefix.len() + cert_hash.as_ref().len();
    let mut cb = Vec::with_capacity(20 + app_len);
    cb.put_zeros(16);
    cb.put_u32(app_len as u32);
    cb.put_bytes(prefix);
    cb.put_bytes(cert_hash.as_ref());
    md5(&cb)
}

impl Ntlm {
    pub fn new(user: &str, domain: &str, password: &str, workstation: &str) -> Self {
        Self {
            user: user.into(),
            domain: domain.into(),
            password: password.into(),
            workstation: workstation.into(),
            negotiate_msg: Vec::new(),
            channel_bindings: None,
            session: None,
        }
    }

    /// An established security context without the handshake: the server's
    /// sealing and signing for CredSSP ([`crate::server::ntlm`]).
    pub(crate) fn from_session(session: Session) -> Self {
        let mut n = Ntlm::new("", "", "", "");
        n.session = Some(session);
        n
    }

    /// Binds this NTLM authentication to the peer's TLS certificate
    /// (`tls-server-end-point`, RFC 5929 §4.1).
    pub fn with_tls_certificate(mut self, cert_der: &[u8]) -> Self {
        self.channel_bindings = Some(tls_server_end_point_channel_bindings(cert_der));
        self
    }

    /// Sets an explicit 16-byte `MsvAvChannelBindings` digest (MS-NLMP §2.2.2.1).
    pub fn set_channel_bindings(&mut self, bindings: [u8; 16]) {
        self.channel_bindings = Some(bindings);
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        self.password.zeroize();
        self.session = None;
    }

    /// NEGOTIATE_MESSAGE (MS-NLMP 2.2.1.1).
    pub fn negotiate(&mut self) -> Vec<u8> {
        let mut m = Vec::new();
        m.put_bytes(SIGNATURE);
        m.put_u32(1);
        m.put_u32(CLIENT_FLAGS);
        m.put_zeros(8); // DomainNameFields
        m.put_zeros(8); // WorkstationFields
        m.put_bytes(&VERSION);
        self.negotiate_msg = m.clone();
        m
    }

    /// Consumes the CHALLENGE_MESSAGE and produces the AUTHENTICATE_MESSAGE.
    pub fn authenticate(&mut self, challenge: &[u8]) -> Result<Vec<u8>> {
        let mut r = Reader::new(challenge);
        if r.bytes(8)? != SIGNATURE || r.u32()? != 2 {
            return proto("not an NTLM CHALLENGE_MESSAGE");
        }
        r.skip(8)?; // TargetNameFields
        let flags = r.u32()?;
        let server_challenge: [u8; 8] = r.array()?;
        r.skip(8)?;
        let ti_len = r.u16()? as usize;
        r.skip(2)?;
        let ti_off = r.u32()? as usize;
        let ti_end = ti_off
            .checked_add(ti_len)
            .ok_or_else(|| Error::Protocol("NTLM target info out of range".into()))?;
        let target_info = challenge
            .get(ti_off..ti_end)
            .ok_or_else(|| Error::Protocol("NTLM target info out of range".into()))?;

        if flags & NEGOTIATE_EXTENDED_SESSIONSECURITY == 0 {
            return Err(Error::Unsupported(
                "NTLM without extended session security".into(),
            ));
        }

        let mut pairs = parse_av_pairs(target_info)?;
        let timestamp: Option<[u8; 8]> = pairs
            .iter()
            .find(|(id, v)| *id == AV_TIMESTAMP && v.len() == 8)
            .map(|(_, v)| v[..8].try_into().unwrap());
        match pairs.iter_mut().find(|(id, _)| *id == AV_FLAGS) {
            Some((_, v)) if v.len() == 4 => {
                let f = u32::from_le_bytes(v[..4].try_into().unwrap()) | AV_FLAG_MIC_PRESENT;
                *v = f.to_le_bytes().to_vec();
            }
            _ => pairs.push((AV_FLAGS, AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec())),
        }
        let cb = self.channel_bindings.unwrap_or([0u8; 16]).to_vec();
        match pairs.iter_mut().find(|(id, _)| *id == AV_CHANNEL_BINDINGS) {
            Some((_, v)) => *v = cb,
            None => pairs.push((AV_CHANNEL_BINDINGS, cb)),
        }
        let target_info = write_av_pairs(&pairs);

        let key = Zeroizing::new(ntowf_v2(&self.password, &self.user, &self.domain));
        let client_challenge: [u8; 8] = random();
        let mut v2 = compute_v2(
            &key,
            &server_challenge,
            &client_challenge,
            &timestamp.unwrap_or_else(filetime_now),
            &target_info,
            timestamp.is_some(),
        );

        let key_exchange_key = Zeroizing::new(v2.session_base_key);
        v2.session_base_key.zeroize();
        let key_exch = flags & NEGOTIATE_KEY_EXCH != 0;
        let (exported, encrypted_key) = if key_exch {
            let exported = Zeroizing::new(random::<16>());
            let enc = rc4_once(&*key_exchange_key, &*exported);
            (exported, enc)
        } else {
            (Zeroizing::new(*key_exchange_key), Vec::new())
        };

        let domain = utf16le(&self.domain);
        let user = utf16le(&self.user);
        let ws = utf16le(&self.workstation);
        let fields: [&[u8]; 6] = [
            &v2.lm_response,
            &v2.nt_response,
            &domain,
            &user,
            &ws,
            &encrypted_key,
        ];
        let mut msg = Vec::new();
        msg.put_bytes(SIGNATURE);
        msg.put_u32(3);
        let mut offset = 88u32;
        for f in fields {
            msg.put_u16(f.len() as u16);
            msg.put_u16(f.len() as u16);
            msg.put_u32(offset);
            offset += f.len() as u32;
        }
        msg.put_u32(flags);
        msg.put_bytes(&VERSION);
        msg.put_zeros(16); // MIC, filled below
        debug_assert_eq!(msg.len(), 88);
        for f in fields {
            msg.put_bytes(f);
        }
        let mic = hmac_md5(
            &*exported,
            &[&self.negotiate_msg[..], challenge, &msg].concat(),
        );
        msg[72..88].copy_from_slice(&mic);

        self.session = Some(Session::from_exported(&exported, key_exch, false));
        Ok(msg)
    }

    /// Seals a message the way SSPI EncryptMessage does for CredSSP:
    /// 16-byte signature followed by the RC4-encrypted payload.
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?;
        let seq = s.client_seq.to_le_bytes();
        let mut sealed = data.to_vec();
        s.client_seal.process(&mut sealed);
        let mut checksum: [u8; 8] = hmac_md5(&s.client_sign, &[&seq[..], data].concat())[..8]
            .try_into()
            .unwrap();
        if s.key_exch {
            s.client_seal.process(&mut checksum);
        }
        s.client_seq = s.client_seq.wrapping_add(1);
        let mut out = Vec::with_capacity(16 + data.len());
        out.put_u32(1);
        out.put_bytes(&checksum);
        out.put_bytes(&seq);
        out.put_bytes(&sealed);
        Ok(out)
    }

    /// GSS_WrapEx (sealed) or GSS_GetMICEx (signed only) for one DCE/RPC
    /// PDU (MS-NLMP 3.4.3, 3.4.4; MS-RPCE 3.3.1.5.2.2): the signature covers
    /// the plaintext of `sign` (the body, or header, body and sec_trailer
    /// with header signing), then `seal`, if given, is encrypted in place.
    /// Returns the 16-byte NTLMSSP_MESSAGE_SIGNATURE.
    pub fn wrap_pdu(
        &mut self,
        pdu: &mut [u8],
        seal: Option<std::ops::Range<usize>>,
        sign: std::ops::Range<usize>,
    ) -> Result<[u8; 16]> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?;
        let signed = pdu
            .get(sign)
            .ok_or_else(|| Error::Protocol("NTLM signed range out of bounds".into()))?;
        let seq = s.client_seq.to_le_bytes();
        let mut checksum: [u8; 8] = hmac_md5(&s.client_sign, &[&seq[..], signed].concat())[..8]
            .try_into()
            .expect("8 of 16 bytes");
        if let Some(r) = seal {
            let body = pdu
                .get_mut(r)
                .ok_or_else(|| Error::Protocol("NTLM sealed range out of bounds".into()))?;
            s.client_seal.process(body);
        }
        if s.key_exch {
            s.client_seal.process(&mut checksum);
        }
        s.client_seq = s.client_seq.wrapping_add(1);
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&1u32.to_le_bytes());
        out[4..12].copy_from_slice(&checksum);
        out[12..].copy_from_slice(&seq);
        Ok(out)
    }

    /// The receive side of [`Self::wrap_pdu`] (GSS_UnwrapEx / GSS_VerifyMICEx):
    /// decrypts `seal` in place, then checks `signature` over `sign`.
    pub fn unwrap_pdu(
        &mut self,
        pdu: &mut [u8],
        seal: Option<std::ops::Range<usize>>,
        sign: std::ops::Range<usize>,
        signature: &[u8],
    ) -> Result<()> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?;
        if signature.len() < 16 || pdu.get(sign.clone()).is_none() {
            return proto("NTLM signature or signed range out of bounds");
        }
        if let Some(r) = seal {
            let body = pdu
                .get_mut(r)
                .ok_or_else(|| Error::Protocol("NTLM sealed range out of bounds".into()))?;
            s.server_seal.process(body);
        }
        let mut checksum: [u8; 8] = signature[4..12].try_into().expect("checked length");
        if s.key_exch {
            s.server_seal.process(&mut checksum);
        }
        let seq = s.server_seq.to_le_bytes();
        let expected = hmac_md5(&s.server_sign, &[&seq[..], &pdu[sign]].concat());
        if !verify_signature(&checksum, &signature[12..16], &expected, &seq) {
            return Err(Error::Auth("RPC message signature mismatch".into()));
        }
        s.server_seq = s.server_seq.wrapping_add(1);
        Ok(())
    }

    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?;
        if data.len() < 16 {
            return proto("sealed NTLM message too short");
        }
        let mut plain = data[16..].to_vec();
        s.server_seal.process(&mut plain);
        let mut checksum: [u8; 8] = data[4..12].try_into().unwrap();
        if s.key_exch {
            s.server_seal.process(&mut checksum);
        }
        let seq = s.server_seq.to_le_bytes();
        let expected = hmac_md5(&s.server_sign, &[&seq[..], &plain].concat());
        if !verify_signature(&checksum, &data[12..16], &expected, &seq) {
            return Err(Error::Auth("server message signature mismatch".into()));
        }
        s.server_seq = s.server_seq.wrapping_add(1);
        Ok(plain)
    }
}

impl Drop for Ntlm {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// The server's side of a session, for loopback tests that play a peer.
#[cfg(test)]
impl Ntlm {
    /// A session from an exported session key, seen from the client, or
    /// (with `server`) from the server, whose send keys are the client's
    /// receive keys (MS-NLMP 3.4.5).
    pub(crate) fn with_session_key(exported: [u8; 16], server: bool) -> Ntlm {
        Ntlm::from_session(Session::from_exported(&exported, true, server))
    }

    /// What a server learns from an AUTHENTICATE_MESSAGE (MS-NLMP 3.2.5.1.2)
    /// when it knows the password: the exported session key.
    pub(crate) fn exported_key(
        authenticate: &[u8],
        password: &str,
        user: &str,
        domain: &str,
    ) -> [u8; 16] {
        let field = |at: usize| {
            let len = u16::from_le_bytes([authenticate[at], authenticate[at + 1]]) as usize;
            let off = u32::from_le_bytes(authenticate[at + 4..at + 8].try_into().unwrap()) as usize;
            &authenticate[off..off + len]
        };
        let nt_proof = &field(20)[..16];
        let base = hmac_md5(&ntowf_v2(password, user, domain), nt_proof);
        rc4_once(&base, field(52)).try_into().unwrap()
    }

    /// Extracts the 16-byte `MsvAvChannelBindings` AV_PAIR value from an
    /// `AUTHENTICATE_MESSAGE` (MS-NLMP 2.2.1.3 / 2.2.2.1).
    pub(crate) fn extract_channel_bindings(authenticate: &[u8]) -> Option<[u8; 16]> {
        let len = u16::from_le_bytes([authenticate[20], authenticate[21]]) as usize;
        let off = u32::from_le_bytes(authenticate[24..28].try_into().unwrap()) as usize;
        let nt_resp = authenticate.get(off..off + len)?;
        let target_info = nt_resp.get(44..)?;
        let pairs = parse_av_pairs(target_info).ok()?;
        pairs
            .into_iter()
            .find(|(id, _)| *id == AV_CHANNEL_BINDINGS)
            .and_then(|(_, v)| v.try_into().ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn nt_hash_of_password() {
        // MS-NLMP 4.2.2.1.2 NTOWFv1("Password")
        assert_eq!(
            hex(&md4(&utf16le("Password"))),
            "a4f49c406510bdcab6824ee7c30fd852"
        );
    }

    /// MS-NLMP 4.2.4 NTLMv2 authentication test vectors.
    #[test]
    fn ntlmv2_spec_vectors() {
        let key = ntowf_v2("Password", "User", "Domain");
        assert_eq!(hex(&key), "0c868a403bfd7a93a3001ef22ef02e3f");

        let server_challenge = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let client_challenge = [0xaa; 8];
        let target_info = write_av_pairs(&[(2, utf16le("Domain")), (1, utf16le("Server"))]);
        let v2 = compute_v2(
            &key,
            &server_challenge,
            &client_challenge,
            &[0; 8],
            &target_info,
            false,
        );
        assert_eq!(
            hex(&v2.lm_response),
            "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
        );
        assert_eq!(hex(&v2.nt_proof), "68cd0ab851e51c96aabc927bebef6a1c");
        assert_eq!(
            hex(&v2.session_base_key),
            "8de40ccadbc14a82f15cb0ad0de95ca3"
        );
        let encrypted = rc4_once(&v2.session_base_key, &[0x55; 16]);
        assert_eq!(hex(&encrypted), "c5dad2544fc9799094ce1ce90bc9d03e");
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn session_with(sign: &[u8], seal: &[u8]) -> Session {
        let sign: [u8; 16] = sign.try_into().unwrap();
        let seal: [u8; 16] = seal.try_into().unwrap();
        Session {
            key_exch: true,
            client_sign: sign,
            server_sign: sign,
            client_seal: Rc4::new(&seal),
            server_seal: Rc4::new(&seal),
            client_seq: 0,
            server_seq: 0,
        }
    }

    /// MS-NLMP 4.2.4.4 GSS_WrapEx example (NTLMv2, key exchange): the sealed
    /// data and the signature of "Plaintext".
    #[test]
    fn wrap_pdu_matches_the_spec_example() {
        let sealkey = unhex("59 f6 00 97 3c c4 96 0a 25 48 0a 7c 19 6e 4c 58");
        let signkey = unhex("47 88 dc 86 1b 47 82 f3 5d 43 fd 98 fe 1a 2d 39");
        let mut a = Ntlm::new("u", "", "p", "w");
        a.session = Some(session_with(&signkey, &sealkey));
        let mut msg = utf16le("Plaintext");
        let n = msg.len();
        let sig = a.wrap_pdu(&mut msg, Some(0..n), 0..n).unwrap();
        assert_eq!(
            hex(&msg),
            "54e50165bf1936dc996020c1811b0f06fb5f",
            "sealed data"
        );
        assert_eq!(hex(&sig), "010000007fb38ec5c55d497600000000");
    }

    /// The DCE/RPC case: header and trailer are signed but stay clear, only
    /// the body is sealed; the peer with the same keys unwraps it, and a
    /// changed header byte fails the signature.
    #[test]
    fn wrap_pdu_signs_more_than_it_seals() {
        let key = [9u8; 16];
        let pdu0: Vec<u8> = (0..64u8).collect();
        let mut a = Ntlm::new("u", "", "p", "w");
        a.session = Some(session_with(&key, &key));
        let mut pdu = pdu0.clone();
        let sig = a.wrap_pdu(&mut pdu, Some(24..48), 0..56).unwrap();
        assert_eq!(&pdu[..24], &pdu0[..24], "header stays clear");
        assert_ne!(&pdu[24..48], &pdu0[24..48], "body sealed");
        assert_eq!(&pdu[48..], &pdu0[48..]);

        let mut b = Ntlm::new("u", "", "p", "w");
        b.session = Some(session_with(&key, &key));
        let mut got = pdu.clone();
        b.unwrap_pdu(&mut got, Some(24..48), 0..56, &sig).unwrap();
        assert_eq!(got, pdu0);

        let mut c = Ntlm::new("u", "", "p", "w");
        c.session = Some(session_with(&key, &key));
        let mut bad = pdu.clone();
        bad[3] ^= 1;
        assert!(matches!(
            c.unwrap_pdu(&mut bad, Some(24..48), 0..56, &sig),
            Err(Error::Auth(_))
        ));
        assert!(c.unwrap_pdu(&mut bad, Some(24..99), 0..56, &sig).is_err());
    }

    #[test]
    fn seal_round_trip_with_mirrored_keys() {
        // A sealed client message decrypts with the same key schedule on the other side.
        let mut a = Ntlm::new("u", "", "p", "w");
        let key = [7u8; 16];
        a.session = Some(Session {
            key_exch: true,
            client_sign: key,
            server_sign: key,
            client_seal: Rc4::new(&key),
            server_seal: Rc4::new(&key),
            client_seq: 0,
            server_seq: 0,
        });
        let sealed = a.encrypt(b"hello credssp").unwrap();
        assert_eq!(sealed.len(), 16 + 13);
        let mut b = Ntlm::new("u", "", "p", "w");
        b.session = Some(Session {
            key_exch: true,
            client_sign: key,
            server_sign: key,
            client_seal: Rc4::new(&key),
            server_seal: Rc4::new(&key),
            client_seq: 0,
            server_seq: 0,
        });
        assert_eq!(b.decrypt(&sealed).unwrap(), b"hello credssp");
    }

    #[test]
    fn channel_bindings_match_rfc5929_vectors() {
        let vectors = [
            (
                "30183003020101300d06092a864886f70d01010b050003020001",
                "a8addee27463493502d484446edb05ac",
            ),
            (
                "30183003020101300d06092a864886f70d01010c050003020001",
                "59f69a15c7c6d1b32e224bbc85ed4233",
            ),
            (
                "30183003020101300d06092a864886f70d01010d050003020001",
                "c33446bc3d83fe3c8471eed69f650e39",
            ),
            (
                "30183003020101300d06092a864886f70d010104050003020001",
                "a22a9ada7dfbde7fd9bce4eb540f5b92",
            ),
            (
                "30183003020101300d06092a864886f70d010105050003020001",
                "f67e4847353be1339587811849ebe540",
            ),
        ];
        for (cert_hex, want_md5) in vectors {
            let cert = unhex(cert_hex);
            let got = tls_server_end_point_channel_bindings(&cert);
            assert_eq!(hex(&got), want_md5, "cert {cert_hex}");
        }
    }

    #[test]
    fn authenticate_writes_zero_or_tls_channel_bindings() {
        let challenge_with_pairs = |pairs: &[(u16, Vec<u8>)]| {
            let ti = write_av_pairs(pairs);
            let mut m = b"NTLMSSP\0".to_vec();
            m.put_u32(2);
            m.put_zeros(8);
            m.put_u32(NEGOTIATE_EXTENDED_SESSIONSECURITY | NEGOTIATE_SEAL | NEGOTIATE_KEY_EXCH);
            m.put_bytes(&[0x11; 8]);
            m.put_zeros(8);
            m.put_u16(ti.len() as u16);
            m.put_u16(ti.len() as u16);
            m.put_u32(48);
            m.put_bytes(&ti);
            m
        };
        let challenge = challenge_with_pairs(&[(AV_TIMESTAMP, vec![1; 8])]);

        // Default remains 16 zero bytes when no TLS certificate is set.
        let mut default_ntlm = Ntlm::new("alice", "DOM", "secret", "WS");
        default_ntlm.negotiate();
        let auth_default = default_ntlm.authenticate(&challenge).unwrap();
        assert_eq!(
            Ntlm::extract_channel_bindings(&auth_default),
            Some([0u8; 16])
        );

        // With TLS cert, real RFC 5929 digest is emitted and overwrites server-injected AV_CHANNEL_BINDINGS.
        let cert = unhex("30183003020101300d06092a864886f70d01010b050003020001");
        let want: [u8; 16] = unhex("a8addee27463493502d484446edb05ac")
            .try_into()
            .unwrap();
        let injected = challenge_with_pairs(&[
            (AV_TIMESTAMP, vec![1; 8]),
            (AV_CHANNEL_BINDINGS, vec![0xAA; 16]),
        ]);
        let mut bound_ntlm = Ntlm::new("alice", "DOM", "secret", "WS").with_tls_certificate(&cert);
        bound_ntlm.negotiate();
        let auth_bound = bound_ntlm.authenticate(&injected).unwrap();
        assert_eq!(Ntlm::extract_channel_bindings(&auth_bound), Some(want));
    }

    #[test]
    fn challenge_target_info_offset_overflow_is_rejected() {
        let mut m = b"NTLMSSP\0".to_vec();
        m.put_u32(2);
        m.put_zeros(8);
        m.put_u32(NEGOTIATE_EXTENDED_SESSIONSECURITY);
        m.put_bytes(&[0x11; 8]);
        m.put_zeros(8);
        m.put_u16(16); // ti_len
        m.put_u16(16);
        m.put_u32(u32::MAX); // ti_off
        let mut n = Ntlm::new("alice", "DOM", "secret", "WS");
        n.negotiate();
        assert!(matches!(n.authenticate(&m), Err(Error::Protocol(_))));
    }

    #[test]
    fn encrypt_and_decrypt_wrap_sequence_number() {
        let key = [0x42u8; 16];
        let mut client = Ntlm::new("u", "", "p", "w");
        let mut cs = session_with(&key, &key);
        cs.client_seq = u32::MAX;
        client.session = Some(cs);

        let mut server = Ntlm::new("u", "", "p", "w");
        let mut ss = session_with(&key, &key);
        ss.server_seq = u32::MAX;
        server.session = Some(ss);

        let m1 = client.encrypt(b"first").unwrap();
        let m2 = client.encrypt(b"second").unwrap();
        assert_eq!(client.session.as_ref().unwrap().client_seq, 1);

        assert_eq!(server.decrypt(&m1).unwrap(), b"first");
        assert_eq!(server.decrypt(&m2).unwrap(), b"second");
        assert_eq!(server.session.as_ref().unwrap().server_seq, 1);
    }

    #[test]
    fn decrypt_and_unwrap_reject_bad_mac_and_seq() {
        let key = [0x55u8; 16];
        let mut client = Ntlm::new("u", "", "p", "w");
        client.session = Some(session_with(&key, &key));
        let sealed = client.encrypt(b"payload").unwrap();

        let mut bad_mac = sealed.clone();
        bad_mac[5] ^= 1;
        let mut s = Ntlm::new("u", "", "p", "w");
        s.session = Some(session_with(&key, &key));
        assert!(matches!(s.decrypt(&bad_mac), Err(Error::Auth(_))));

        let mut bad_seq = sealed.clone();
        bad_seq[12] ^= 1;
        let mut s = Ntlm::new("u", "", "p", "w");
        s.session = Some(session_with(&key, &key));
        assert!(matches!(s.decrypt(&bad_seq), Err(Error::Auth(_))));

        let mut s = Ntlm::new("u", "", "p", "w");
        s.session = Some(session_with(&key, &key));
        assert!(matches!(s.decrypt(&sealed[..15]), Err(Error::Protocol(_))));

        // unwrap_pdu rejects bad seq too
        let mut pdu = vec![1u8; 32];
        let mut sig = client.wrap_pdu(&mut pdu, Some(8..24), 0..32).unwrap();
        sig[15] ^= 1;
        let mut s = Ntlm::new("u", "", "p", "w");
        s.session = Some(session_with(&key, &key));
        assert!(matches!(
            s.unwrap_pdu(&mut pdu, Some(8..24), 0..32, &sig),
            Err(Error::Auth(_))
        ));
    }

    #[test]
    fn ntlm_zeroize_clears_password_and_session_keys() {
        let mut n = Ntlm::new("u", "DOM", "super-secret-ntlm", "WS");
        n.session = Some(session_with(&[0xAB; 16], &[0xCD; 16]));
        let s = n.session.as_mut().unwrap();
        s.zeroize_secrets();
        assert_eq!(s.client_sign, [0u8; 16]);
        assert_eq!(s.server_sign, [0u8; 16]);
        n.zeroize_secrets();
        assert!(n.password.is_empty());
        assert!(n.session.is_none());
    }
}
