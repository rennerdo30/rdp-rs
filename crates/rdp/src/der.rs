//! Minimal ASN.1 DER/BER: enough for CredSSP TSRequest, MCS connect PDUs and
//! pulling the public key out of the server's X.509 certificate.

use crate::error::{Error, Result, proto};

pub fn put_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else if n < 0x1_0000 {
        out.push(0x82);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.extend_from_slice(&(n as u32).to_be_bytes()[1..]);
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    put_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

pub fn integer(v: u32) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut i = 0;
    while i < 3 && b[i] == 0 && b[i + 1] & 0x80 == 0 {
        i += 1;
    }
    let mut c = b[i..].to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

pub fn octet(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn seq(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

/// Context-specific constructed (explicit) tag `[n]`.
pub fn ctx(n: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xA0 | n, content)
}

pub struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Reads one TLV with a single-byte tag and returns (tag, content).
    pub fn read(&mut self) -> Result<(u8, &'a [u8])> {
        let d = &self.data[self.pos..];
        let (hdr, len) = header_len(d).ok_or_else(|| Error::Protocol("bad DER length".into()))?;
        let end = hdr
            .checked_add(len)
            .filter(|&e| e <= d.len())
            .ok_or_else(|| Error::Protocol("DER element exceeds buffer".into()))?;
        let tag = d[0];
        self.pos += end;
        Ok((tag, &d[hdr..end]))
    }

    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let (t, c) = self.read()?;
        if t != tag {
            return proto(format!("expected DER tag {tag:#04x}, got {t:#04x}"));
        }
        Ok(c)
    }
}

/// Returns (header length, content length) for a single-byte-tag element, if complete enough.
fn header_len(d: &[u8]) -> Option<(usize, usize)> {
    let b = *d.get(1)?;
    if b < 0x80 {
        return Some((2, b as usize));
    }
    let n = (b & 0x7F) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | *d.get(2 + i)? as usize;
    }
    Some((2 + n, len))
}

/// Total size of the DER element at the start of `buf`, once its header is complete.
pub fn frame_len(buf: &[u8]) -> Option<usize> {
    header_len(buf).map(|(h, l)| h + l)
}

pub fn parse_integer(c: &[u8]) -> Result<i64> {
    if c.is_empty() || c.len() > 8 {
        return proto("bad DER integer");
    }
    let mut v: i64 = if c[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in c {
        v = (v << 8) | b as i64;
    }
    Ok(v)
}

/// Extracts the `subjectPublicKey` BIT STRING contents (without the unused-bits byte)
/// from a DER X.509 certificate. CredSSP binds authentication to these bytes.
pub fn subject_public_key(cert: &[u8]) -> Result<Vec<u8>> {
    let cert_seq = DerReader::new(cert).expect(0x30)?;
    let tbs = DerReader::new(cert_seq).expect(0x30)?;
    let mut r = DerReader::new(tbs);
    let mut elems = Vec::new();
    while !r.is_empty() {
        elems.push(r.read()?);
    }
    if elems.first().map(|e| e.0) == Some(0xA0) {
        elems.remove(0); // explicit version
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let spki = elems
        .get(5)
        .filter(|e| e.0 == 0x30)
        .ok_or_else(|| Error::Protocol("certificate has no subjectPublicKeyInfo".into()))?;
    let mut r = DerReader::new(spki.1);
    r.expect(0x30)?; // algorithm
    let bits = r.expect(0x03)?;
    if bits.is_empty() {
        return proto("empty subjectPublicKey");
    }
    Ok(bits[1..].to_vec())
}

/// Hash algorithm corresponding to an X.509 certificate's `signatureAlgorithm`
/// for RFC 5929 §4.1 `tls-server-end-point` channel bindings (MD5 and SHA-1 map
/// to SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertHashAlg {
    Sha256,
    Sha384,
    Sha512,
}

/// Extracts the RFC 5929 §4.1 `tls-server-end-point` certificate hash
/// algorithm from the `signatureAlgorithm` field of a DER X.509 `Certificate`
/// (RFC 5280 §4.1.1.2).
pub fn cert_signature_hash(cert: &[u8]) -> Result<CertHashAlg> {
    let cert_seq = DerReader::new(cert).expect(0x30)?;
    let mut r = DerReader::new(cert_seq);
    r.expect(0x30)?; // tbsCertificate
    let sig_alg = r.expect(0x30)?; // signatureAlgorithm
    let mut alg_r = DerReader::new(sig_alg);
    let oid = alg_r.expect(0x06)?;
    match oid {
        // sha384WithRSAEncryption (1.2.840.113549.1.1.12)
        // ecdsa-with-SHA384 (1.2.840.10045.4.3.3)
        // id-dsa-with-sha384 (2.16.840.1.101.3.4.3.3)
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
        | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x03] => Ok(CertHashAlg::Sha384),
        // sha512WithRSAEncryption (1.2.840.113549.1.1.13)
        // ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
        // id-dsa-with-sha512 (2.16.840.1.101.3.4.3.4)
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]
        | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x04] => Ok(CertHashAlg::Sha512),
        // id-RSASSA-PSS (1.2.840.113549.1.1.10, RFC 4055 §3.1)
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => {
            if !alg_r.is_empty() {
                let params = alg_r.expect(0x30)?;
                let mut pr = DerReader::new(params);
                if !pr.is_empty() {
                    let (tag, inner) = pr.read()?;
                    if tag == 0xA0 {
                        let hash_alg = DerReader::new(inner).expect(0x30)?;
                        let hash_oid = DerReader::new(hash_alg).expect(0x06)?;
                        return Ok(match hash_oid {
                            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => {
                                CertHashAlg::Sha384
                            }
                            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => {
                                CertHashAlg::Sha512
                            }
                            _ => CertHashAlg::Sha256,
                        });
                    }
                }
            }
            Ok(CertHashAlg::Sha256)
        }
        // MD5, SHA-1, SHA-256, or unrecognized algorithm -> SHA-256 fallback (RFC 5929 §4.1)
        _ => Ok(CertHashAlg::Sha256),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_cert(sig_alg_inner: &[u8]) -> Vec<u8> {
        let tbs = seq(&integer(1));
        let sig_alg = seq(sig_alg_inner);
        let sig_val = tlv(0x03, &[0x00, 0x01]);
        let mut body = tbs;
        body.extend_from_slice(&sig_alg);
        body.extend_from_slice(&sig_val);
        seq(&body)
    }

    fn oid(bytes: &[u8]) -> Vec<u8> {
        tlv(0x06, bytes)
    }

    #[test]
    fn integers_are_minimal() {
        assert_eq!(integer(0), [2, 1, 0]);
        assert_eq!(integer(6), [2, 1, 6]);
        assert_eq!(integer(0x80), [2, 2, 0, 0x80]);
        assert_eq!(integer(65535), [2, 3, 0, 0xFF, 0xFF]);
        assert_eq!(
            parse_integer(&[0xC0, 0, 0, 0x6D]).unwrap() as u32,
            0xC000_006D
        );
    }

    #[test]
    fn long_lengths_round_trip() {
        let e = octet(&[7u8; 300]);
        assert_eq!(&e[..4], &[0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(frame_len(&e), Some(304));
        let (t, c) = DerReader::new(&e).read().unwrap();
        assert_eq!((t, c.len()), (0x04, 300));
    }

    #[test]
    fn cert_signature_hash_maps_oids_and_pss_params() {
        // MD5-RSA, SHA1-RSA, SHA256-RSA -> Sha256
        for tail in [0x04u8, 0x05, 0x0b] {
            let mut alg = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, tail]);
            alg.extend_from_slice(&tlv(0x05, &[]));
            assert_eq!(
                cert_signature_hash(&synthetic_cert(&alg)).unwrap(),
                CertHashAlg::Sha256
            );
        }
        // SHA384-RSA, SHA512-RSA
        let rsa384 = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]);
        let rsa512 = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]);
        assert_eq!(
            cert_signature_hash(&synthetic_cert(&rsa384)).unwrap(),
            CertHashAlg::Sha384
        );
        assert_eq!(
            cert_signature_hash(&synthetic_cert(&rsa512)).unwrap(),
            CertHashAlg::Sha512
        );
        // ECDSA-SHA1 / SHA256 / SHA384 / SHA512
        assert_eq!(
            cert_signature_hash(&synthetic_cert(&oid(&[
                0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01
            ])))
            .unwrap(),
            CertHashAlg::Sha256
        );
        for (tail, want) in [
            (0x02u8, CertHashAlg::Sha256),
            (0x03, CertHashAlg::Sha384),
            (0x04, CertHashAlg::Sha512),
        ] {
            let ecdsa = oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, tail]);
            assert_eq!(cert_signature_hash(&synthetic_cert(&ecdsa)).unwrap(), want);
        }
        // RSASSA-PSS default (SHA-1 -> Sha256) and explicit SHA-384 / SHA-512
        let pss_oid = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]);
        assert_eq!(
            cert_signature_hash(&synthetic_cert(&pss_oid)).unwrap(),
            CertHashAlg::Sha256
        );
        for (hash_tail, want) in [(0x02u8, CertHashAlg::Sha384), (0x03, CertHashAlg::Sha512)] {
            let mut pss = pss_oid.clone();
            let hash_alg = seq(&oid(&[
                0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, hash_tail,
            ]));
            pss.extend_from_slice(&seq(&ctx(0, &hash_alg)));
            assert_eq!(cert_signature_hash(&synthetic_cert(&pss)).unwrap(), want);
        }
        // Unknown OID falls back to Sha256
        let unknown = oid(&[0x2b, 0x06, 0x01, 0x04, 0x01]);
        assert_eq!(
            cert_signature_hash(&synthetic_cert(&unknown)).unwrap(),
            CertHashAlg::Sha256
        );
        // Real rcgen P-256 and P-384 certs
        let k256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let c256 = rcgen::CertificateParams::new(vec!["a.example".into()])
            .unwrap()
            .self_signed(&k256)
            .unwrap();
        assert_eq!(
            cert_signature_hash(c256.der()).unwrap(),
            CertHashAlg::Sha256
        );
        let k384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let c384 = rcgen::CertificateParams::new(vec!["b.example".into()])
            .unwrap()
            .self_signed(&k384)
            .unwrap();
        assert_eq!(
            cert_signature_hash(c384.der()).unwrap(),
            CertHashAlg::Sha384
        );
        // Malformed DER
        assert!(matches!(
            cert_signature_hash(b"\x04\x01\x00"),
            Err(Error::Protocol(_))
        ));
        assert!(matches!(
            cert_signature_hash(&seq(&integer(1))),
            Err(Error::Protocol(_))
        ));
    }
}
