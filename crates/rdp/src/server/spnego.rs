//! The SPNEGO tokens (RFC 4178 4.2, GSS-API RFC 2743 3.1) that Windows'
//! Negotiate package puts into CredSSP negoTokens around NTLM, as far as an
//! NTLM-only acceptor needs them (MS-SPNG 3.3): parsing NegTokenInit and
//! NegTokenResp and encoding NegTokenResp.
//!
//! Everything goes through the bounds-checked [`DerReader`]; nothing here
//! panics on peer data. Tokens are never logged.

use crate::der::{DerReader, ctx, seq, tlv};
use crate::error::{Error, Result, proto};

/// 1.3.6.1.4.1.311.2.2.10, NTLMSSP (MS-NLMP 1.9), the OID's content bytes.
pub const NTLM_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
/// 1.3.6.1.5.5.2, SPNEGO (RFC 4178 4.2), the OID's content bytes.
const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

/// The tag of a GSS-API InitialContextToken (RFC 2743 3.1).
pub const GSS_INITIAL_CONTEXT_TOKEN: u8 = 0x60;
/// The tag of a NegTokenResp, `[1]` of NegotiationToken (RFC 4178 4.2).
pub const NEG_TOKEN_RESP: u8 = 0xA1;

/// negState (RFC 4178 4.2.2).
pub const ACCEPT_COMPLETED: u8 = 0;
pub const ACCEPT_INCOMPLETE: u8 = 1;

/// A token is a few hundred bytes; the biggest (an AUTHENTICATE with a long
/// target info) a few KiB.
const MAX_TOKEN_LEN: usize = 16 * 1024;
/// A mechanism list names a handful of mechanisms.
const MAX_MECHS: usize = 16;

/// What an NTLM-only acceptor needs of a NegTokenInit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Init {
    /// The mechTypes list as the DER SEQUENCE the mechListMIC covers
    /// (RFC 4178 5, MS-SPNG 3.3.5.1).
    pub mech_types: Vec<u8>,
    pub ntlm_listed: bool,
    /// NTLM is the client's first choice, so its optimistic token is NTLM's.
    pub ntlm_first: bool,
    pub mech_token: Option<Vec<u8>>,
    pub mic: Option<Vec<u8>>,
}

/// A NegTokenResp (RFC 4178 4.2.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resp {
    pub neg_state: Option<u8>,
    pub supported_mech: Option<Vec<u8>>,
    pub token: Option<Vec<u8>>,
    pub mic: Option<Vec<u8>>,
}

fn octets(c: &[u8]) -> Result<Vec<u8>> {
    Ok(DerReader::new(c).expect(0x04)?.to_vec())
}

/// Parses a GSS-API wrapped NegTokenInit (RFC 4178 4.2.1).
pub fn parse_init(data: &[u8]) -> Result<Init> {
    if data.len() > MAX_TOKEN_LEN {
        return proto("SPNEGO token too long");
    }
    let mut outer = DerReader::new(DerReader::new(data).expect(GSS_INITIAL_CONTEXT_TOKEN)?);
    if outer.expect(0x06)? != SPNEGO_OID {
        return proto("GSS-API token is not SPNEGO");
    }
    // NegotiationToken ::= CHOICE { negTokenInit [0] ... }
    let init = DerReader::new(outer.expect(0xA0)?).expect(0x30)?;
    let mut out = Init {
        mech_types: Vec::new(),
        ntlm_listed: false,
        ntlm_first: false,
        mech_token: None,
        mic: None,
    };
    let mut have_types = false;
    let mut f = DerReader::new(init);
    while !f.is_empty() {
        let (tag, c) = f.read()?;
        match tag {
            0xA0 => {
                let list = DerReader::new(c).expect(0x30)?;
                let mut r = DerReader::new(list);
                let mut n = 0;
                while !r.is_empty() {
                    let oid = r.expect(0x06)?;
                    n += 1;
                    if n > MAX_MECHS {
                        return proto("SPNEGO mechanism list too long");
                    }
                    if oid == NTLM_OID {
                        out.ntlm_listed = true;
                        out.ntlm_first |= n == 1;
                    }
                }
                out.mech_types = seq(list);
                have_types = true;
            }
            0xA2 => out.mech_token = Some(octets(c)?),
            // [3] is mechListMIC; Windows' NegTokenInit2 puts negHints
            // (a SEQUENCE) there and the MIC at [4], which we do not use.
            0xA3 if c.first() == Some(&0x04) => out.mic = Some(octets(c)?),
            _ => {}
        }
    }
    if !have_types {
        return proto("NegTokenInit without mechTypes");
    }
    Ok(out)
}

/// Parses a NegTokenResp (RFC 4178 4.2.2).
pub fn parse_resp(data: &[u8]) -> Result<Resp> {
    if data.len() > MAX_TOKEN_LEN {
        return proto("SPNEGO token too long");
    }
    let body = DerReader::new(DerReader::new(data).expect(NEG_TOKEN_RESP)?).expect(0x30)?;
    let mut out = Resp::default();
    let mut f = DerReader::new(body);
    while !f.is_empty() {
        let (tag, c) = f.read()?;
        match tag {
            0xA0 => {
                let e = DerReader::new(c).expect(0x0A)?;
                out.neg_state = Some(
                    *e.first()
                        .ok_or_else(|| Error::Protocol("empty negState".into()))?,
                );
            }
            0xA1 => out.supported_mech = Some(DerReader::new(c).expect(0x06)?.to_vec()),
            0xA2 => out.token = Some(octets(c)?),
            0xA3 => out.mic = Some(octets(c)?),
            _ => {}
        }
    }
    Ok(out)
}

/// Encodes a NegTokenResp (RFC 4178 4.2.2).
pub fn encode_resp(
    state: u8,
    mech: Option<&[u8]>,
    token: Option<&[u8]>,
    mic: Option<&[u8]>,
) -> Vec<u8> {
    let mut c = ctx(0, &tlv(0x0A, &[state]));
    if let Some(m) = mech {
        c.extend(ctx(1, &tlv(0x06, m)));
    }
    if let Some(t) = token {
        c.extend(ctx(2, &tlv(0x04, t)));
    }
    if let Some(m) = mic {
        c.extend(ctx(3, &tlv(0x04, m)));
    }
    ctx(1, &seq(&c))
}

/// Encodes a GSS-API wrapped NegTokenInit (RFC 4178 4.2.1); the server
/// never sends one, the tests make the client's.
#[cfg(test)]
pub fn encode_init(mechs: &[&[u8]], token: Option<&[u8]>, mic: Option<&[u8]>) -> Vec<u8> {
    let list: Vec<u8> = mechs.iter().flat_map(|m| tlv(0x06, m)).collect();
    let mut c = ctx(0, &seq(&list));
    if let Some(t) = token {
        c.extend(ctx(2, &tlv(0x04, t)));
    }
    if let Some(m) = mic {
        c.extend(ctx(3, &tlv(0x04, m)));
    }
    let mut inner = tlv(0x06, SPNEGO_OID);
    inner.extend(ctx(0, &seq(&c)));
    tlv(GSS_INITIAL_CONTEXT_TOKEN, &inner)
}
