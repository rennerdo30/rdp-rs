//! CredSSP as the server (MS-CSSP 3.1.5, 2.2.1) for network level
//! authentication (MS-RDPBCGR 5.4.5.2), as a sans-IO state machine: it is
//! fed one DER TSRequest at a time and says what to send next.
//!
//! The sequence, server view, with the package [`ServerNtlm`]:
//! 1. TSRequest with the client's NEGOTIATE_MESSAGE -> TSRequest with the
//!    CHALLENGE_MESSAGE.
//! 2. TSRequest with the AUTHENTICATE_MESSAGE and pubKeyAuth: NTLM verifies
//!    the password; pubKeyAuth must open (sealed by the NTLM context) to the
//!    binding of the TLS certificate's public key. Versions 5 and 6: the
//!    SHA-256 hash of "CredSSP Client-To-Server Binding Hash\0", the client's
//!    32-byte nonce and the key; versions 2 to 4: the key itself. The reply
//!    carries the server's binding: the hash with "CredSSP Server-To-Client
//!    Binding Hash\0", or the key with its first byte incremented.
//! 3. TSRequest with authInfo: the sealed TSCredentials (2.2.1.2), the
//!    delegated password credentials.
//!
//! A failure at any step after the password was tried is [`ServerStep::Refused`]
//! with a TSRequest whose errorCode is STATUS_LOGON_FAILURE (versions 3 and
//! later, 2.2.1); the host delays that answer. Malformed requests are
//! errors. Never logged: tokens, keys, the delegated password.

use zeroize::Zeroizing;

use crate::credssp::{CLIENT_SERVER_MAGIC, SERVER_CLIENT_MAGIC, TsRequest};
use crate::crypto::{ct_eq, sha256};
use crate::der::{DerReader, parse_integer};
use crate::error::{Error, Result, proto};

use super::ntlm::{Authenticated, ServerNames, ServerNtlm};

/// The newest TSRequest version spoken (Windows 10 and later).
const MAX_VERSION: u32 = 6;
/// Versions before 2 do not exist; versions 2 to 4 carry the bare key.
const MIN_VERSION: u32 = 2;
/// From this version on the public key binding is a hash with a nonce
/// (2.2.1) and errorCode exists from version 3.
const HASH_BINDING_VERSION: u32 = 5;
const ERROR_CODE_VERSION: u32 = 3;
/// clientNonce is 32 random bytes (2.2.1).
const NONCE_LEN: usize = 32;
/// credType of TSPasswordCreds (2.2.1.2).
const CRED_TYPE_PASSWORD: i64 = 1;

/// NTSTATUS in errorCode: the credentials were refused (MS-ERREF 2.3.1).
pub const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;

/// Early User Authorization Result PDU values (MS-RDPBCGR 2.2.10.2).
pub const AUTHZ_SUCCESS: u32 = 0x0000_0000;
pub const AUTHZ_ACCESS_DENIED: u32 = 0x0000_0005;

/// The Early User Authorization Result PDU (MS-RDPBCGR 2.2.10.2), which a
/// server sends after CredSSP when it selected PROTOCOL_HYBRID_EX: four
/// bytes, little-endian, no framing.
pub fn early_user_authorization_result(allowed: bool) -> [u8; 4] {
    let code = if allowed {
        AUTHZ_SUCCESS
    } else {
        AUTHZ_ACCESS_DENIED
    };
    code.to_le_bytes()
}

/// A completed CredSSP logon.
pub struct NlaLogon {
    /// What NTLM proved: the user and domain of the AUTHENTICATE_MESSAGE.
    pub authenticated: Authenticated,
    /// The domain and user in the delegated TSPasswordCreds (2.2.1.2.1).
    pub delegated_domain: String,
    pub delegated_user: String,
    /// The delegated password; wiped when dropped. NTLM has already
    /// verified the password, so this is for the caller's own use only.
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for NlaLogon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NlaLogon")
            .field("authenticated", &self.authenticated)
            .field("delegated_user", &self.delegated_user)
            .field("password", &"[redacted]")
            .finish()
    }
}

/// What the host does after one TSRequest.
#[derive(Debug)]
pub enum ServerStep {
    /// Send this TSRequest and wait for the next.
    Reply(Vec<u8>),
    /// The logon is complete (after the host has sent nothing more).
    Done(Box<NlaLogon>),
    /// Authentication failed. The host counts the failure, waits, sends
    /// `reply` if there is one and closes. `user` is the user name the
    /// attempt used, if it got that far.
    Refused {
        reply: Option<Vec<u8>>,
        user: Option<String>,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Negotiate,
    Authenticate,
    Credentials,
    Finished,
}

/// The server's end of one CredSSP exchange.
pub struct CredsspServer {
    ntlm: ServerNtlm,
    public_key: Vec<u8>,
    phase: Phase,
    version: u32,
    authenticated: Option<Authenticated>,
}

impl CredsspServer {
    /// `public_key` is the certificate's subjectPublicKey (the BIT STRING
    /// contents of its SubjectPublicKeyInfo, as
    /// [`crate::der::subject_public_key`] returns): the key the client sees
    /// in the TLS handshake and binds the authentication to.
    pub fn new(nt_hash: &[u8; 16], names: ServerNames, public_key: Vec<u8>) -> Result<Self> {
        if public_key.is_empty() {
            return proto("CredSSP needs the server's public key");
        }
        Ok(Self::with_ntlm(ServerNtlm::new(nt_hash, names), public_key))
    }

    pub(crate) fn with_ntlm(ntlm: ServerNtlm, public_key: Vec<u8>) -> Self {
        CredsspServer {
            ntlm,
            public_key,
            phase: Phase::Negotiate,
            version: MAX_VERSION,
            authenticated: None,
        }
    }

    /// The TSRequest version in use (after the first request).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Handles one DER TSRequest from the client.
    pub fn handle(&mut self, data: &[u8]) -> Result<ServerStep> {
        let req = TsRequest::decode(data)?;
        if req.error_code.is_some() {
            return proto("the client sent a CredSSP error");
        }
        if req.version < MIN_VERSION {
            return proto(format!("CredSSP version {} is not supported", req.version));
        }
        match self.phase {
            Phase::Negotiate => self.negotiate(req),
            Phase::Authenticate => self.authenticate(req),
            Phase::Credentials => self.credentials(req),
            Phase::Finished => proto("CredSSP request after the logon was complete"),
        }
    }

    fn negotiate(&mut self, req: TsRequest) -> Result<ServerStep> {
        // MS-CSSP 3.1.5: both sides use the lower of their versions.
        self.version = req.version.min(MAX_VERSION);
        let token = req
            .nego_token
            .ok_or_else(|| Error::Protocol("CredSSP request without a negoToken".into()))?;
        let challenge = self.ntlm.challenge(&token)?;
        self.phase = Phase::Authenticate;
        Ok(ServerStep::Reply(
            TsRequest {
                version: self.version,
                nego_token: Some(challenge),
                ..Default::default()
            }
            .encode(),
        ))
    }

    fn refused(&self, user: Option<String>, reason: &'static str) -> ServerStep {
        let reply = (self.version >= ERROR_CODE_VERSION).then(|| {
            TsRequest {
                version: self.version,
                error_code: Some(STATUS_LOGON_FAILURE),
                ..Default::default()
            }
            .encode()
        });
        ServerStep::Refused {
            reply,
            user,
            reason,
        }
    }

    fn authenticate(&mut self, req: TsRequest) -> Result<ServerStep> {
        let token = req.nego_token.ok_or_else(|| {
            Error::Protocol("CredSSP request without the AUTHENTICATE token".into())
        })?;
        let sealed_key = req
            .pub_key_auth
            .ok_or_else(|| Error::Protocol("CredSSP request without pubKeyAuth".into()))?;
        let auth = match self.ntlm.authenticate(&token) {
            Ok(a) => a,
            Err(Error::Auth(_)) => {
                self.phase = Phase::Finished;
                return Ok(self.refused(None, "NTLM authentication failed"));
            }
            Err(e) => return Err(e),
        };
        self.phase = Phase::Finished;
        let user = Some(auth.user.clone());

        // The client's binding of the public key, sealed by the NTLM context.
        let Ok(opened) = self.ntlm.decrypt(&sealed_key) else {
            return Ok(self.refused(user, "pubKeyAuth could not be opened"));
        };
        let nonce = if self.version >= HASH_BINDING_VERSION {
            match req.client_nonce.as_deref() {
                Some(n) if n.len() == NONCE_LEN => Some(n),
                _ => return Ok(self.refused(user, "clientNonce missing or of the wrong size")),
            }
        } else {
            None
        };
        let expected = match nonce {
            Some(n) => sha256(&[CLIENT_SERVER_MAGIC, n, &self.public_key].concat()).to_vec(),
            None => self.public_key.clone(),
        };
        if !ct_eq(&opened, &expected) {
            return Ok(self.refused(user, "public key binding mismatch"));
        }

        // The server's binding (3.1.5 step 4).
        let reply_key = match nonce {
            Some(n) => sha256(&[SERVER_CLIENT_MAGIC, n, &self.public_key].concat()).to_vec(),
            None => {
                let mut k = self.public_key.clone();
                k[0] = k[0].wrapping_add(1);
                k
            }
        };
        let sealed = self.ntlm.encrypt(&reply_key)?;
        self.authenticated = Some(auth);
        self.phase = Phase::Credentials;
        Ok(ServerStep::Reply(
            TsRequest {
                version: self.version,
                pub_key_auth: Some(sealed),
                ..Default::default()
            }
            .encode(),
        ))
    }

    fn credentials(&mut self, req: TsRequest) -> Result<ServerStep> {
        let sealed = req
            .auth_info
            .ok_or_else(|| Error::Protocol("CredSSP request without authInfo".into()))?;
        let authenticated = self
            .authenticated
            .take()
            .ok_or_else(|| Error::Protocol("CredSSP credentials before authentication".into()))?;
        self.phase = Phase::Finished;
        let Ok(plain) = self.ntlm.decrypt(&sealed) else {
            return Ok(self.refused(Some(authenticated.user), "authInfo could not be opened"));
        };
        let plain = Zeroizing::new(plain);
        let (delegated_domain, delegated_user, password) = parse_ts_credentials(&plain)?;
        Ok(ServerStep::Done(Box::new(NlaLogon {
            authenticated,
            delegated_domain,
            delegated_user,
            password,
        })))
    }
}

/// TSCredentials with TSPasswordCreds (2.2.1.2, 2.2.1.2.1): domain, user,
/// password.
fn parse_ts_credentials(data: &[u8]) -> Result<(String, String, Zeroizing<String>)> {
    let body = DerReader::new(data).expect(0x30)?;
    let mut r = DerReader::new(body);
    let cred_type = {
        let c = r.expect(0xA0)?;
        parse_integer(DerReader::new(c).expect(0x02)?)?
    };
    if cred_type != CRED_TYPE_PASSWORD {
        return Err(Error::Unsupported(format!(
            "CredSSP credential type {cred_type} (only passwords are supported)"
        )));
    }
    let creds = {
        let c = r.expect(0xA1)?;
        DerReader::new(c).expect(0x04)?
    };
    let pw = DerReader::new(creds).expect(0x30)?;
    let mut p = DerReader::new(pw);
    let mut text = |tag: u8| -> Result<Zeroizing<Vec<u8>>> {
        let c = p.expect(tag)?;
        Ok(Zeroizing::new(DerReader::new(c).expect(0x04)?.to_vec()))
    };
    let domain = text(0xA0)?;
    let user = text(0xA1)?;
    let password = text(0xA2)?;
    let utf16 = |b: &[u8]| -> Result<String> {
        if b.len() % 2 != 0 {
            return proto("TSPasswordCreds field is not UTF-16");
        }
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    };
    Ok((
        utf16(&domain)?,
        utf16(&user)?,
        Zeroizing::new(utf16(&password)?),
    ))
}

#[cfg(test)]
#[path = "credssp_tests.rs"]
mod tests;
