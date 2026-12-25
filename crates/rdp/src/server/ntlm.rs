//! NTLMv2 as the server (MS-NLMP 3.2), for CredSSP: parses the client's
//! NEGOTIATE_MESSAGE, builds the CHALLENGE_MESSAGE, verifies the
//! AUTHENTICATE_MESSAGE against a stored NT hash and then seals and signs
//! (MS-NLMP 3.4) for CredSSP's pubKeyAuth and authInfo.
//!
//! Only what Windows clients (mstsc) and this crate's client use is
//! accepted, and everything else is refused rather than negotiated down:
//! NTLMv2 with extended session security, Unicode, 128-bit sealing and a
//! MIC. LM and NTLMv1 responses, anonymous logons and messages without a
//! MIC never authenticate. The server never needs the plaintext password:
//! NTOWFv2 is computed from the NT hash (MS-NLMP 3.3.2), which is
//! password-equivalent for NTLM and must be stored like a key.
//!
//! Never logged: NT hash, responses, session keys.

use zeroize::Zeroizing;

use crate::crypto::{ct_eq, hmac_md5, random, rc4_once};
use crate::cursor::{Put, Reader, utf16le};
use crate::error::{Error, Result, proto};
use crate::ntlm::{
    AV_DNS_COMPUTER, AV_DNS_DOMAIN, AV_FLAG_MIC_PRESENT, AV_FLAGS, AV_NB_COMPUTER, AV_NB_DOMAIN,
    AV_TIMESTAMP, NEGOTIATE_128, NEGOTIATE_ALWAYS_SIGN, NEGOTIATE_EXTENDED_SESSIONSECURITY,
    NEGOTIATE_KEY_EXCH, NEGOTIATE_NTLM, NEGOTIATE_SEAL, NEGOTIATE_SIGN, NEGOTIATE_UNICODE,
    NEGOTIATE_VERSION, Ntlm, REQUEST_TARGET, Session, filetime_now, ntowf_v2_from_hash,
    parse_av_pairs, write_av_pairs,
};

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const NEGOTIATE_MESSAGE: u32 = 1;
const CHALLENGE_MESSAGE: u32 = 2;
const AUTHENTICATE_MESSAGE: u32 = 3;

/// NTLMSSP_NEGOTIATE_TARGET_INFO and NTLMSSP_TARGET_TYPE_SERVER
/// (MS-NLMP 2.2.2.5).
const NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
const TARGET_TYPE_SERVER: u32 = 0x0002_0000;
/// NTLMSSP_NEGOTIATE_56, offered next to 128 and echoed when the client
/// asked for it.
const NEGOTIATE_56: u32 = 0x8000_0000;

/// The first byte of a GSS-API InitialContextToken (RFC 2743 3.1), what
/// SPNEGO's NegTokenInit starts with.
const GSS_INITIAL_CONTEXT_TOKEN: u8 = 0x60;

/// NTLMSSP_MESSAGE_SIGNATURE Version (MS-NLMP 2.2.2.9.1).
const SIGNATURE_VERSION: u32 = 1;

/// Windows 10.0 build 19041, NTLMSSP revision 15 (MS-NLMP 2.2.2.10).
const VERSION: [u8; 8] = [10, 0, 0x61, 0x4A, 0, 0, 0, 0x0F];

/// The fixed part of a CHALLENGE_MESSAGE with its Version field.
const CHALLENGE_HEADER_LEN: usize = 56;
/// The fixed part of an AUTHENTICATE_MESSAGE with Version and MIC.
const AUTHENTICATE_HEADER_LEN: usize = 88;
/// Where the MIC sits in the AUTHENTICATE_MESSAGE (MS-NLMP 2.2.1.3).
const MIC_OFFSET: usize = 72;
const MIC_LEN: usize = 16;

/// No NTLM message of a CredSSP logon comes near this size.
const MAX_MESSAGE_LEN: usize = 16 * 1024;
/// User, domain and workstation names (UTF-16 bytes): UPN names are
/// limited to 256 characters.
const MAX_NAME_BYTES: usize = 2 * 256;
/// LmChallengeResponse is 24 bytes (LMv2 or zeros); anything longer is no
/// response of ours to look at.
const MAX_LM_RESPONSE_LEN: usize = 24;
/// NtChallengeResponse: NtProofStr and a client challenge with its AV pairs.
const MAX_NT_RESPONSE_LEN: usize = 8 * 1024;
/// The shortest NTLMv2_RESPONSE: NtProofStr (16) and the fixed part of
/// NTLMv2_CLIENT_CHALLENGE (28, MS-NLMP 2.2.2.7); an NTLMv1 response is 24
/// bytes and never gets here.
const NT_PROOF_LEN: usize = 16;
const MIN_NT_RESPONSE_LEN: usize = NT_PROOF_LEN + 28;
/// Names in the CHALLENGE's target information.
const MAX_NAME_CHARS: usize = 63;

/// The names the CHALLENGE's target information carries (MS-NLMP 2.2.2.1:
/// MsvAvNbComputerName, MsvAvNbDomainName, MsvAvDnsComputerName,
/// MsvAvDnsDomainName). A stand-alone machine uses its own name for the
/// domain too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerNames {
    pub nb_computer: String,
    pub nb_domain: String,
    pub dns_computer: String,
    pub dns_domain: String,
}

impl ServerNames {
    /// The names of a machine called `host`: NetBIOS names upper case, DNS
    /// names lower case, the machine as its own domain.
    pub fn for_host(host: &str) -> ServerNames {
        let host: String = host.chars().take(MAX_NAME_CHARS).collect();
        let nb = host.to_uppercase();
        let dns = host.to_lowercase();
        ServerNames {
            nb_computer: nb.clone(),
            nb_domain: nb,
            dns_computer: dns.clone(),
            dns_domain: dns,
        }
    }

    fn av_pairs(&self, timestamp: [u8; 8]) -> Vec<(u16, Vec<u8>)> {
        let names = [
            (AV_NB_DOMAIN, &self.nb_domain),
            (AV_NB_COMPUTER, &self.nb_computer),
            (AV_DNS_DOMAIN, &self.dns_domain),
            (AV_DNS_COMPUTER, &self.dns_computer),
        ];
        let mut pairs: Vec<(u16, Vec<u8>)> = names
            .into_iter()
            .filter(|(_, n)| !n.is_empty())
            .map(|(id, n)| {
                let n: String = n.chars().take(MAX_NAME_CHARS).collect();
                (id, utf16le(&n))
            })
            .collect();
        pairs.push((AV_TIMESTAMP, timestamp.to_vec()));
        pairs
    }
}

/// Who the AUTHENTICATE_MESSAGE proved the password of: the names as the
/// client sent them (the host has one password; any user name is fine).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    pub user: String,
    pub domain: String,
    pub workstation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Challenged,
    Done,
    Failed,
}

/// The server's end of one NTLM exchange.
pub struct ServerNtlm {
    nt_hash: Zeroizing<[u8; 16]>,
    names: ServerNames,
    server_challenge: [u8; 8],
    timestamp: [u8; 8],
    state: State,
    negotiate: Vec<u8>,
    challenge: Vec<u8>,
    sealer: Option<Ntlm>,
}

impl ServerNtlm {
    /// A new exchange for the stored NT hash, with a random server
    /// challenge and the current time.
    pub fn new(nt_hash: &[u8; 16], names: ServerNames) -> ServerNtlm {
        Self::with_challenge(nt_hash, names, random(), filetime_now())
    }

    /// As [`Self::new`] with a given server challenge and timestamp (tests
    /// use the MS-NLMP example values).
    pub(crate) fn with_challenge(
        nt_hash: &[u8; 16],
        names: ServerNames,
        server_challenge: [u8; 8],
        timestamp: [u8; 8],
    ) -> ServerNtlm {
        ServerNtlm {
            nt_hash: Zeroizing::new(*nt_hash),
            names,
            server_challenge,
            timestamp,
            state: State::Start,
            negotiate: Vec::new(),
            challenge: Vec::new(),
            sealer: None,
        }
    }

    /// Parses the NEGOTIATE_MESSAGE (MS-NLMP 2.2.1.1) and returns the
    /// CHALLENGE_MESSAGE (2.2.1.2). A client that cannot do NTLMv2 with
    /// extended session security, Unicode and 128-bit sealing is refused.
    pub fn challenge(&mut self, negotiate: &[u8]) -> Result<Vec<u8>> {
        if self.state != State::Start {
            return proto("NTLM NEGOTIATE_MESSAGE out of order");
        }
        if negotiate.len() > MAX_MESSAGE_LEN {
            return proto("NTLM NEGOTIATE_MESSAGE too long");
        }
        if negotiate.first() == Some(&GSS_INITIAL_CONTEXT_TOKEN) {
            // A client that wraps NTLM in SPNEGO (RFC 4178) is not served
            // yet; say so instead of "not NTLM".
            return Err(Error::Unsupported(
                "the client wrapped NTLM in SPNEGO (GSS-API), which this server does not speak yet"
                    .into(),
            ));
        }
        let mut r = Reader::new(negotiate);
        if r.bytes(8)? != SIGNATURE || r.u32()? != NEGOTIATE_MESSAGE {
            return proto("not an NTLM NEGOTIATE_MESSAGE");
        }
        let client = r.u32()?;
        let needs = NEGOTIATE_UNICODE | NEGOTIATE_EXTENDED_SESSIONSECURITY | NEGOTIATE_128;
        if client & needs != needs || client & NEGOTIATE_SEAL == 0 {
            return Err(Error::Unsupported(
                "the NTLM client offers no extended session security, Unicode, 128-bit key or sealing"
                    .into(),
            ));
        }
        // 2.2.2.5: the flags both sides support; ours, restricted to what
        // the client asked for where it is optional.
        let optional = REQUEST_TARGET
            | NEGOTIATE_SIGN
            | NEGOTIATE_ALWAYS_SIGN
            | NEGOTIATE_KEY_EXCH
            | NEGOTIATE_56;
        let flags = needs
            | NEGOTIATE_SEAL
            | NEGOTIATE_NTLM
            | NEGOTIATE_VERSION
            | NEGOTIATE_TARGET_INFO
            | TARGET_TYPE_SERVER
            | (client & optional);

        let target_name = if client & REQUEST_TARGET != 0 {
            utf16le(&self.names.nb_computer)
        } else {
            Vec::new()
        };
        let target_info = write_av_pairs(&self.names.av_pairs(self.timestamp));
        let mut msg =
            Vec::with_capacity(CHALLENGE_HEADER_LEN + target_name.len() + target_info.len());
        msg.put_bytes(SIGNATURE);
        msg.put_u32(CHALLENGE_MESSAGE);
        let name_offset = CHALLENGE_HEADER_LEN as u32;
        msg.put_u16(target_name.len() as u16);
        msg.put_u16(target_name.len() as u16);
        msg.put_u32(name_offset);
        msg.put_u32(flags);
        msg.put_bytes(&self.server_challenge);
        msg.put_zeros(8); // Reserved
        msg.put_u16(target_info.len() as u16);
        msg.put_u16(target_info.len() as u16);
        msg.put_u32(name_offset + target_name.len() as u32);
        msg.put_bytes(&VERSION);
        debug_assert_eq!(msg.len(), CHALLENGE_HEADER_LEN);
        msg.put_bytes(&target_name);
        msg.put_bytes(&target_info);

        self.negotiate = negotiate.to_vec();
        self.challenge = msg.clone();
        self.state = State::Challenged;
        Ok(msg)
    }

    /// Verifies the AUTHENTICATE_MESSAGE (MS-NLMP 3.2.5.1.2) against the NT
    /// hash and, if it proves the password, sets up sealing. Every refusal
    /// is `Error::Auth`; a malformed message is `Error::Protocol`.
    pub fn authenticate(&mut self, msg: &[u8]) -> Result<Authenticated> {
        if self.state != State::Challenged {
            return proto("NTLM AUTHENTICATE_MESSAGE out of order");
        }
        // One try per exchange, whatever the outcome.
        self.state = State::Failed;
        let (auth, sealer) = self.verify(msg)?;
        self.sealer = Some(sealer);
        self.state = State::Done;
        Ok(auth)
    }

    fn verify(&self, msg: &[u8]) -> Result<(Authenticated, Ntlm)> {
        if msg.len() > MAX_MESSAGE_LEN {
            return proto("NTLM AUTHENTICATE_MESSAGE too long");
        }
        let mut r = Reader::new(msg);
        if r.bytes(8)? != SIGNATURE || r.u32()? != AUTHENTICATE_MESSAGE {
            return proto("not an NTLM AUTHENTICATE_MESSAGE");
        }
        let lm = field(msg, 12)?;
        let nt_response = field(msg, 20)?;
        let domain = field(msg, 28)?;
        let user = field(msg, 36)?;
        let workstation = field(msg, 44)?;
        let encrypted_key = field(msg, 52)?;
        let flags = Reader::new(msg.get(60..).unwrap_or_default()).u32()?;

        let needs = NEGOTIATE_UNICODE | NEGOTIATE_EXTENDED_SESSIONSECURITY | NEGOTIATE_128;
        if flags & needs != needs || flags & NEGOTIATE_SEAL == 0 {
            return Err(Error::Auth(
                "the AUTHENTICATE_MESSAGE drops the security the exchange needs".into(),
            ));
        }
        if lm.len() > MAX_LM_RESPONSE_LEN
            || nt_response.len() > MAX_NT_RESPONSE_LEN
            || domain.len() > MAX_NAME_BYTES
            || user.len() > MAX_NAME_BYTES
            || workstation.len() > MAX_NAME_BYTES
        {
            return proto("oversized field in the NTLM AUTHENTICATE_MESSAGE");
        }
        // No LM-only, NTLMv1 (24 bytes) or empty (anonymous) response: only
        // NTLMv2_RESPONSE, version 1 (2.2.2.8).
        if nt_response.len() < MIN_NT_RESPONSE_LEN {
            return Err(Error::Auth("no NTLMv2 response".into()));
        }
        if nt_response[NT_PROOF_LEN] != 1 || nt_response[NT_PROOF_LEN + 1] != 1 {
            return Err(Error::Auth("not an NTLMv2 response".into()));
        }
        if user.is_empty() {
            return Err(Error::Auth("anonymous NTLM logon refused".into()));
        }
        let user = utf16_name(user)?;
        let domain = utf16_name(domain)?;
        let workstation = utf16_name(workstation)?;

        // Everything about the message's shape is judged before the proof,
        // so that no error after a right password tells it apart from a
        // wrong one: the MIC is required (a client that proves the password
        // but not the exchange is refused), the AV pairs must parse and a
        // key exchange needs its 16-byte key.
        let av = parse_av_pairs(nt_response[NT_PROOF_LEN..].get(28..).unwrap_or_default())?;
        let mic_flagged = av.iter().any(|(id, v)| {
            *id == AV_FLAGS
                && v.len() == 4
                && u32::from_le_bytes([v[0], v[1], v[2], v[3]]) & AV_FLAG_MIC_PRESENT != 0
        });
        if !mic_flagged || msg.len() < AUTHENTICATE_HEADER_LEN {
            return Err(Error::Auth(
                "the AUTHENTICATE_MESSAGE carries no MIC".into(),
            ));
        }
        let key_exch = flags & NEGOTIATE_KEY_EXCH != 0;
        let random_key: Option<[u8; 16]> =
            if key_exch {
                Some(encrypted_key.try_into().map_err(|_| {
                    Error::Auth("key exchange without a 16-byte session key".into())
                })?)
            } else {
                None
            };

        let session_base_key = Zeroizing::new(verify_nt_response(
            &self.nt_hash,
            &user,
            &domain,
            &self.server_challenge,
            nt_response,
        )?);
        // SessionBaseKey = KeyExchangeKey (3.3.2); with key exchange the
        // client's random key is encrypted under it (3.1.5.1.2).
        let exported: Zeroizing<[u8; 16]> = if let Some(key) = random_key {
            let plain = rc4_once(&session_base_key[..], &key);
            Zeroizing::new(plain.try_into().expect("16 bytes in, 16 out"))
        } else {
            session_base_key
        };

        // The MIC protects the three messages (2.2.1.3, 3.2.5.1.2).
        let mut zeroed = msg.to_vec();
        zeroed[MIC_OFFSET..MIC_OFFSET + MIC_LEN].fill(0);
        let mic = hmac_md5(
            &exported[..],
            &[&self.negotiate[..], &self.challenge[..], &zeroed[..]].concat(),
        );
        if !ct_eq(&mic, &msg[MIC_OFFSET..MIC_OFFSET + MIC_LEN]) {
            return Err(Error::Auth("NTLM MIC mismatch".into()));
        }

        let sealer = Ntlm::from_session(Session::from_exported(&exported, key_exch, true));
        Ok((
            Authenticated {
                user,
                domain,
                workstation,
            },
            sealer,
        ))
    }

    /// Checks the client's signature over `data` with its next sequence
    /// number (GSS_VerifyMICEx, MS-NLMP 3.4.4; SPNEGO's mechListMIC, MS-SPNG
    /// 3.3.5.1). It uses a sequence number and so comes before the first
    /// sealed message.
    pub fn verify_mic(&mut self, data: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() != MIC_LEN || signature[..4] != SIGNATURE_VERSION.to_le_bytes() {
            return Err(Error::Auth("bad NTLM signature".into()));
        }
        let mut copy = data.to_vec();
        let range = 0..copy.len();
        self.sealer
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?
            .unwrap_pdu(&mut copy, None, range, signature)
    }

    /// The server's signature over `data` (GSS_GetMICEx, MS-NLMP 3.4.4).
    pub fn make_mic(&mut self, data: &[u8]) -> Result<[u8; 16]> {
        let mut copy = data.to_vec();
        let range = 0..copy.len();
        self.sealer
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?
            .wrap_pdu(&mut copy, None, range)
    }

    /// Seals what the server sends (SSPI EncryptMessage; MS-NLMP 3.4.3):
    /// a 16-byte signature, then the encrypted data.
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.sealer
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?
            .encrypt(data)
    }

    /// Opens what the client sealed, checking its signature and sequence
    /// number (a replayed or reordered message fails).
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        // The signature's Version is 1 (MS-NLMP 2.2.2.9.1); the HMAC does
        // not cover it, so a changed value would otherwise go unnoticed.
        if data.get(..4) != Some(&SIGNATURE_VERSION.to_le_bytes()[..]) {
            return Err(Error::Auth("bad NTLM signature version".into()));
        }
        self.sealer
            .as_mut()
            .ok_or_else(|| Error::Auth("NTLM not established".into()))?
            .decrypt(data)
    }
}

/// NTProofStr check (MS-NLMP 3.3.2) of an NTLMv2_RESPONSE (NtProofStr, then
/// the client challenge blob) from the NT hash; returns the SessionBaseKey.
/// The user name is upper-cased and the domain is used as sent, as in
/// NTOWFv2. The comparison takes the same time wherever it differs.
pub(crate) fn verify_nt_response(
    nt_hash: &[u8; 16],
    user: &str,
    domain: &str,
    server_challenge: &[u8; 8],
    nt_response: &[u8],
) -> Result<[u8; 16]> {
    if nt_response.len() < MIN_NT_RESPONSE_LEN {
        return Err(Error::Auth("no NTLMv2 response".into()));
    }
    let (proof, client_blob) = nt_response.split_at(NT_PROOF_LEN);
    let response_key = Zeroizing::new(ntowf_v2_from_hash(nt_hash, user, domain));
    let expected = hmac_md5(
        &response_key[..],
        &[&server_challenge[..], client_blob].concat(),
    );
    if !ct_eq(&expected, proof) {
        return Err(Error::Auth("wrong user name or password".into()));
    }
    Ok(hmac_md5(&response_key[..], proof))
}

/// A payload field of a message header (MS-NLMP 2.2.2.4): length, maximum
/// length, offset; Err when it points outside the message.
fn field(msg: &[u8], at: usize) -> Result<&[u8]> {
    let mut r = Reader::new(msg.get(at..).unwrap_or_default());
    let len = r.u16()? as usize;
    r.skip(2)?;
    let off = r.u32()? as usize;
    let end = off
        .checked_add(len)
        .ok_or_else(|| Error::Protocol("NTLM field offset overflows".into()))?;
    msg.get(off..end)
        .ok_or_else(|| Error::Protocol("NTLM field outside the message".into()))
}

fn utf16_name(b: &[u8]) -> Result<String> {
    utf16_text(b)
}

/// UTF-16LE text of an even number of bytes (the whole field, not up to a
/// null); invalid units become U+FFFD.
pub(super) fn utf16_text(b: &[u8]) -> Result<String> {
    if !b.len().is_multiple_of(2) {
        return proto("text field is not UTF-16");
    }
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

#[cfg(test)]
#[path = "ntlm_tests.rs"]
pub(super) mod tests;
