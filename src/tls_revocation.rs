// SPDX-License-Identifier: Apache-2.0
//! Mandatory CRL verification and optional fail-closed OCSP checking for the
//! TLS transports, ported from `tls_revocation.go` with the Python and
//! TypeScript references consulted where behaviour differs.
//!
//! Revocation checking is mandatory on every TLS handshake in the broker and
//! witness transports. A caller may pass an explicit checker or let the
//! transport derive one from the trusted CA file: the CRL is then read from
//! the sibling path `<ca-file>.crl`. Missing, unreadable, expired,
//! wrong-issuer or signature-invalid CRL data fails closed, and an OCSP
//! failure never falls back to the CRL result.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use ed25519_dalek::{
    Signature as Ed25519Signature, Verifier as DalekVerifier, VerifyingKey as Ed25519VerifyingKey,
};
use num_bigint::{BigInt, BigUint};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use thiserror::Error;

use crate::tls_der::{
    children, content_of, decode_bit_string, decode_integer, decode_oid, encode_integer,
    encode_octet_string, encode_oid, encode_sequence, parse_certificate, parse_time, pem_to_der,
    raw_node, read_node, DerError, DerTime, EcCurve, TlsCertificateInfo, TlsPublicKey,
};
pub use crate::tls_der::{
    MAX_TLS_CERT_BYTES, MAX_TLS_CLOCK_SKEW_SECONDS, MAX_TLS_CRL_BYTES, MAX_TLS_OCSP_RESPONSE_BYTES,
};

const OID_BASIC_OCSP: &str = "1.3.6.1.5.5.7.48.1.1";

/// A clock callback used by the revocation policy.
///
/// `None` represents a non-datetime clock value and fails closed with the
/// reference message.
pub type RevocationClock = Arc<dyn Fn() -> Option<SystemTime> + Send + Sync>;

/// Revocation policy configuration or peer refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct TlsRevocationError {
    /// Human-readable refusal message.
    pub message: String,
}

impl TlsRevocationError {
    /// Constructs a revocation refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

fn rev_err(message: &str) -> TlsRevocationError {
    TlsRevocationError::new(message)
}

/// Acronym-preserving alias for [`TlsRevocationError`].
#[allow(non_camel_case_types)]
pub type TLSRevocationError = TlsRevocationError;
/// Acronym-preserving alias for [`TlsRevocationPolicy`].
#[allow(non_camel_case_types)]
pub type TLSRevocationPolicy = TlsRevocationPolicy;
/// Acronym-preserving alias for [`TlsRevocationPolicyInit`].
#[allow(non_camel_case_types)]
pub type TLSRevocationPolicyInit = TlsRevocationPolicyInit;
/// Acronym-preserving alias for [`TlsRevocationPolicyOptions`].
#[allow(non_camel_case_types)]
pub type TLSRevocationPolicyOptions = TlsRevocationPolicyOptions;

/// Reference-spelled alias for [`MAX_TLS_CERT_BYTES`].
#[allow(non_upper_case_globals)]
pub const MaxTLSCertBytes: usize = MAX_TLS_CERT_BYTES;
/// Reference-spelled alias for [`MAX_TLS_CRL_BYTES`].
#[allow(non_upper_case_globals)]
pub const MaxTLSCRLBytes: usize = MAX_TLS_CRL_BYTES;
/// Reference-spelled alias for [`MAX_TLS_OCSP_RESPONSE_BYTES`].
#[allow(non_upper_case_globals)]
pub const MaxTLSOCSPResponseBytes: usize = MAX_TLS_OCSP_RESPONSE_BYTES;
/// Reference-spelled alias for [`MAX_TLS_CLOCK_SKEW_SECONDS`].
#[allow(non_upper_case_globals)]
pub const MaxTLSClockSkewSeconds: f64 = MAX_TLS_CLOCK_SKEW_SECONDS;

/// Checks a DER peer certificate against a revocation policy.
pub trait WitnessRevocationChecker: Send + Sync {
    /// Validates a DER peer certificate, optionally bounded by a caller
    /// deadline. A zero timeout is treated as no caller deadline.
    fn check_peer_certificate(
        &self,
        der: &[u8],
        timeout: Option<Duration>,
    ) -> Result<(), TlsRevocationError>;
}

fn require_path(path: &Path, name: &str) -> Result<PathBuf, TlsRevocationError> {
    if path.as_os_str().is_empty() {
        return Err(rev_err(&format!("{name} must name an existing file")));
    }
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(path.to_path_buf()),
        _ => Err(rev_err(&format!("{name} must name an existing file"))),
    }
}

fn require_timeout(value: f64, name: &str) -> Result<f64, TlsRevocationError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(rev_err(&format!("{name} must be a positive finite number")));
    }
    if value > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(rev_err(&format!("{name} must not exceed 31536000 seconds")));
    }
    Ok(value)
}

fn require_size(value: usize, name: &str, upper: usize) -> Result<usize, TlsRevocationError> {
    if value < 1 || value > upper {
        return Err(rev_err(&format!("{name} is out of range")));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOcspUrl {
    https: bool,
    host: String,
    host_header: String,
    port: u16,
    target: String,
}

fn parse_ocsp_url(raw: &str) -> Result<ParsedOcspUrl, TlsRevocationError> {
    let bad = || rev_err("ocsp_url must be a bounded HTTP(S) URL");
    if raw.is_empty() || raw.len() > 2048 || raw.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(bad());
    }
    let scheme_sep = raw.find("://").ok_or_else(bad)?;
    let scheme = &raw[..scheme_sep];
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(bad());
    };
    let rest = &raw[scheme_sep + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(bad());
    }
    if authority.contains('@') {
        return Err(rev_err("ocsp_url must not contain credentials"));
    }
    let (host, port_text) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket.find(']').ok_or_else(bad)?;
        let host = &after_bracket[..close];
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        let tail = &after_bracket[close + 1..];
        if tail.is_empty() {
            (host.to_owned(), None)
        } else if let Some(port) = tail.strip_prefix(':') {
            (host.to_owned(), Some(port.to_owned()))
        } else {
            return Err(bad());
        }
    } else if authority.matches(':').count() > 1 {
        return Err(bad());
    } else if let Some(colon) = authority.rfind(':') {
        let host = &authority[..colon];
        if host.is_empty() {
            return Err(bad());
        }
        (host.to_owned(), Some(authority[colon + 1..].to_owned()))
    } else {
        (authority.to_owned(), None)
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(bad());
    }
    let port = match port_text {
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(bad());
            }
            let port = text.parse::<u32>().map_err(|_| bad())?;
            if !(1..=65535).contains(&port) {
                return Err(bad());
            }
            port as u16
        }
        None => {
            if https {
                443
            } else {
                80
            }
        }
    };
    let tail = &rest[authority_end..];
    let before_fragment = tail.split('#').next().unwrap_or("");
    let target = if before_fragment.is_empty() {
        "/".to_owned()
    } else if before_fragment.starts_with('?') {
        format!("/{before_fragment}")
    } else {
        before_fragment.to_owned()
    };
    Ok(ParsedOcspUrl {
        https,
        host,
        host_header: authority.to_owned(),
        port,
        target,
    })
}

fn require_ocsp_url(raw: &str) -> Result<String, TlsRevocationError> {
    parse_ocsp_url(raw)?;
    Ok(raw.to_owned())
}

// ---------------------------------------------------------------------------
// DER-backed certificate, CRL and OCSP profiles
// ---------------------------------------------------------------------------

/// Parsed CRL fields consumed by the revocation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCrlInfo {
    /// Raw DER issuer name.
    pub issuer_der: Vec<u8>,
    /// This-update time.
    pub this_update: DerTime,
    /// Optional next-update time.
    pub next_update: Option<DerTime>,
    /// Revoked serial numbers.
    pub revoked: Vec<BigInt>,
    /// Raw TBS certificate list bytes.
    pub tbs_der: Vec<u8>,
    /// Signature bits.
    pub signature: Vec<u8>,
    /// Outer signature algorithm OID.
    pub signature_oid: String,
}

fn tls_parse_crl(der: &[u8]) -> Result<TlsCrlInfo, DerError> {
    let root = read_node(der, 0, der.len())?;
    if root.tag != 0x30 || root.end != der.len() {
        return Err(DerError::new("CRL is not a single SEQUENCE"));
    }
    let top = children(der, root)?;
    if top.len() != 3 {
        return Err(DerError::new("CRL shape"));
    }
    let tbs = top[0];
    if tbs.tag != 0x30 {
        return Err(DerError::new("tbsCertList shape"));
    }
    let tbs_fields = children(der, tbs)?;
    let index = usize::from(tbs_fields.first().is_some_and(|node| node.tag == 0x02));
    if index + 2 >= tbs_fields.len() {
        return Err(DerError::new("tbsCertList fields"));
    }
    let issuer_node = tbs_fields[index + 1];
    let this_update_node = tbs_fields[index + 2];
    if issuer_node.tag != 0x30 {
        return Err(DerError::new("CRL issuer"));
    }
    let this_update = parse_time(der, this_update_node)?;
    let mut cursor = index + 3;
    let mut next_update = None;
    if let Some(node) = tbs_fields.get(cursor) {
        if node.tag == 0x17 || node.tag == 0x18 {
            next_update = Some(parse_time(der, *node)?);
            cursor += 1;
        }
    }
    let mut revoked = Vec::new();
    if let Some(node) = tbs_fields.get(cursor) {
        if node.tag == 0x30 {
            let entries = children(der, *node)?;
            for entry in entries {
                if entry.tag != 0x30 {
                    return Err(DerError::new("revoked entry shape"));
                }
                let entry_fields = children(der, entry)?;
                let Some(serial_node) = entry_fields.first() else {
                    return Err(DerError::new("revoked entry serial"));
                };
                if serial_node.tag != 0x02 {
                    return Err(DerError::new("revoked entry serial"));
                }
                revoked.push(decode_integer(der, *serial_node)?);
            }
        }
    }
    let sig_alg_node = top[1];
    let sig_value_node = top[2];
    if sig_alg_node.tag != 0x30 || sig_value_node.tag != 0x03 {
        return Err(DerError::new("CRL signature shape"));
    }
    let sig_alg_fields = children(der, sig_alg_node)?;
    let signature_oid = match sig_alg_fields.first() {
        Some(node) => decode_oid(der, *node)?,
        None => String::new(),
    };
    let signature = decode_bit_string(der, sig_value_node)?;
    Ok(TlsCrlInfo {
        issuer_der: raw_node(der, issuer_node),
        this_update,
        next_update,
        revoked,
        tbs_der: raw_node(der, tbs),
        signature,
        signature_oid,
    })
}

/// One parsed OCSP SingleResponse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsOcspSingle {
    /// Certificate serial number.
    pub serial: BigInt,
    /// Status token (`good`, `revoked`, `unknown`, `invalid`).
    pub status: String,
    /// This-update time.
    pub this_update: DerTime,
    /// Whether a this-update time was present.
    pub has_this_update: bool,
    /// Optional next-update time.
    pub next_update: Option<DerTime>,
}

/// Parsed BasicOCSPResponse fields consumed by the revocation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsOcspParsed {
    /// Whether the response status was successful.
    pub successful: bool,
    /// Parsed first SingleResponse.
    pub single: Option<TlsOcspSingle>,
    /// Raw DER TBS response bytes.
    pub tbs_der: Vec<u8>,
    /// Signature bits.
    pub signature: Vec<u8>,
    /// Response signature algorithm OID.
    pub signature_oid: String,
}

fn tls_parse_ocsp_response(der: &[u8]) -> Result<TlsOcspParsed, DerError> {
    let root = read_node(der, 0, der.len())?;
    if root.tag != 0x30 || root.end != der.len() {
        return Err(DerError::new("OCSP response shape"));
    }
    let top = children(der, root)?;
    if top.is_empty() || top[0].tag != 0x0a {
        return Err(DerError::new("OCSP status"));
    }
    let status_value = decode_integer(der, top[0])?;
    if status_value != BigInt::from(0) {
        return Ok(TlsOcspParsed {
            successful: false,
            single: None,
            tbs_der: Vec::new(),
            signature: Vec::new(),
            signature_oid: String::new(),
        });
    }
    if top.len() != 2 || top[1].tag != 0xa0 {
        return Err(DerError::new("OCSP responseBytes"));
    }
    let explicit = children(der, top[1])?;
    if explicit.len() != 1 || explicit[0].tag != 0x30 {
        return Err(DerError::new("responseBytes shape"));
    }
    let response_bytes_fields = children(der, explicit[0])?;
    if response_bytes_fields.len() != 2 {
        return Err(DerError::new("responseBytes shape"));
    }
    let response_type = decode_oid(der, response_bytes_fields[0])?;
    let response_octets = response_bytes_fields[1];
    if response_type != OID_BASIC_OCSP || response_octets.tag != 0x04 {
        return Err(DerError::new("unsupported OCSP response type"));
    }
    let basic_der = content_of(der, response_octets);
    let basic_root = read_node(&basic_der, 0, basic_der.len())?;
    if basic_root.tag != 0x30 || basic_root.end != basic_der.len() {
        return Err(DerError::new("BasicOCSPResponse shape"));
    }
    let basic_fields = children(&basic_der, basic_root)?;
    if basic_fields.len() < 3 {
        return Err(DerError::new("BasicOCSPResponse fields"));
    }
    let tbs_node = basic_fields[0];
    let sig_alg_node = basic_fields[1];
    let sig_value_node = basic_fields[2];
    if tbs_node.tag != 0x30 || sig_alg_node.tag != 0x30 || sig_value_node.tag != 0x03 {
        return Err(DerError::new("BasicOCSPResponse field tags"));
    }
    let sig_alg_fields = children(&basic_der, sig_alg_node)?;
    let signature_oid = match sig_alg_fields.first() {
        Some(node) => decode_oid(&basic_der, *node)?,
        None => String::new(),
    };
    let tbs_fields = children(&basic_der, tbs_node)?;
    // ResponseData: version [0] DEFAULT v1 (often omitted), responderID
    // (byName [1] or byKey [2]), producedAt GeneralizedTime, responses SEQUENCE.
    let mut t_index = 0;
    while t_index < tbs_fields.len() && tbs_fields[t_index].tag != 0x18 {
        t_index += 1;
    }
    if t_index + 1 >= tbs_fields.len() {
        return Err(DerError::new("ResponseData fields"));
    }
    let produced_at_node = tbs_fields[t_index];
    let responses_node = tbs_fields[t_index + 1];
    if responses_node.tag != 0x30 {
        return Err(DerError::new("ResponseData fields"));
    }
    let _ = parse_time(&basic_der, produced_at_node)?;
    let singles = children(&basic_der, responses_node)?;
    if singles.is_empty() || singles[0].tag != 0x30 {
        return Err(DerError::new("SingleResponse shape"));
    }
    let single_fields = children(&basic_der, singles[0])?;
    if single_fields.len() < 3 {
        return Err(DerError::new("SingleResponse fields"));
    }
    let cert_id_node = single_fields[0];
    let cert_status_node = single_fields[1];
    let this_update_node = single_fields[2];
    if cert_id_node.tag != 0x30 {
        return Err(DerError::new("CertID shape"));
    }
    let cert_id_fields = children(&basic_der, cert_id_node)?;
    if cert_id_fields.len() != 4 {
        return Err(DerError::new("CertID fields"));
    }
    let serial = decode_integer(&basic_der, cert_id_fields[3])?;
    let status = match cert_status_node.tag {
        0x80 => "good",
        0xa1 => "revoked",
        0x82 => "unknown",
        _ => "invalid",
    };
    let this_update = parse_time(&basic_der, this_update_node)?;
    let mut next_update = None;
    if let Some(node) = single_fields.get(3) {
        if node.tag == 0xa0 {
            let inner = read_node(&basic_der, node.content_start, node.end)?;
            next_update = Some(parse_time(&basic_der, inner)?);
        }
    }
    let signature = decode_bit_string(&basic_der, sig_value_node)?;
    Ok(TlsOcspParsed {
        successful: true,
        single: Some(TlsOcspSingle {
            serial,
            status: status.to_owned(),
            this_update,
            has_this_update: true,
            next_update,
        }),
        tbs_der: raw_node(&basic_der, tbs_node),
        signature,
        signature_oid,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashKind {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

fn tls_sig_hash_oid(oid: &str) -> Option<HashKind> {
    match oid {
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => Some(HashKind::Sha1),
        "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => Some(HashKind::Sha224),
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => Some(HashKind::Sha256),
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => Some(HashKind::Sha384),
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => Some(HashKind::Sha512),
        _ => None,
    }
}

fn tls_digest(kind: HashKind, data: &[u8]) -> Vec<u8> {
    match kind {
        HashKind::Sha1 => Sha1::digest(data).to_vec(),
        HashKind::Sha224 => Sha224::digest(data).to_vec(),
        HashKind::Sha256 => Sha256::digest(data).to_vec(),
        HashKind::Sha384 => Sha384::digest(data).to_vec(),
        HashKind::Sha512 => Sha512::digest(data).to_vec(),
    }
}

fn hash_oid(kind: HashKind) -> &'static str {
    match kind {
        HashKind::Sha1 => "1.3.14.3.2.26",
        HashKind::Sha224 => "2.16.840.1.101.3.4.2.4",
        HashKind::Sha256 => "2.16.840.1.101.3.4.2.1",
        HashKind::Sha384 => "2.16.840.1.101.3.4.2.2",
        HashKind::Sha512 => "2.16.840.1.101.3.4.2.3",
    }
}

fn digest_info(kind: HashKind, digest: &[u8]) -> Option<Vec<u8>> {
    let oid = encode_oid(hash_oid(kind)).ok()?;
    let alg = encode_sequence(&[oid, vec![0x05, 0x00]]);
    Some(encode_sequence(&[alg, encode_octet_string(digest)]))
}

fn verify_rsa_pkcs1v15(
    modulus: &BigUint,
    exponent: &BigUint,
    digest: &[u8],
    kind: HashKind,
    signature: &[u8],
) -> bool {
    let k = (modulus.bits() as usize).div_ceil(8);
    if k < 11 || signature.len() != k {
        return false;
    }
    let Some(info) = digest_info(kind, digest) else {
        return false;
    };
    if k < info.len() + 11 {
        return false;
    }
    let s = BigUint::from_bytes_be(signature);
    if s >= *modulus {
        return false;
    }
    let m = s.modpow(exponent, modulus);
    let bytes = m.to_bytes_be();
    if bytes.len() > k {
        return false;
    }
    let mut em = vec![0u8; k - bytes.len()];
    em.extend_from_slice(&bytes);
    let ps_len = k - info.len() - 3;
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.extend(std::iter::repeat_n(0xffu8, ps_len));
    expected.push(0x00);
    expected.extend_from_slice(&info);
    crate::core::bytes::constant_time_equal(&em, &expected)
}

fn verify_ecdsa(curve: EcCurve, point: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    match curve {
        EcCurve::P256 => {
            let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return false;
            };
            let Ok(sig) = p256::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            key.verify_prehash(digest, &sig).is_ok()
        }
        EcCurve::P384 => {
            let Ok(key) = p384::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return false;
            };
            let Ok(sig) = p384::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            key.verify_prehash(digest, &sig).is_ok()
        }
        EcCurve::P521 => {
            let Ok(key) = p521::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return false;
            };
            let Ok(sig) = p521::ecdsa::Signature::from_der(signature) else {
                return false;
            };
            key.verify_prehash(digest, &sig).is_ok()
        }
    }
}

fn tls_verify_signature(
    public_key: &TlsPublicKey,
    signature: &[u8],
    data: &[u8],
    signature_oid: &str,
    label: &str,
) -> Result<(), TlsRevocationError> {
    match public_key {
        TlsPublicKey::Rsa { modulus, exponent } => {
            let Some(kind) = tls_sig_hash_oid(signature_oid) else {
                return Err(rev_err(&format!("{label} signature algorithm is missing")));
            };
            let digest = tls_digest(kind, data);
            if !verify_rsa_pkcs1v15(modulus, exponent, &digest, kind, signature) {
                return Err(rev_err(&format!("{label} signature is invalid")));
            }
            Ok(())
        }
        TlsPublicKey::Ec { curve, point } => {
            let Some(kind) = tls_sig_hash_oid(signature_oid) else {
                return Err(rev_err(&format!("{label} signature algorithm is missing")));
            };
            let digest = tls_digest(kind, data);
            if !verify_ecdsa(*curve, point, &digest, signature) {
                return Err(rev_err(&format!("{label} signature is invalid")));
            }
            Ok(())
        }
        TlsPublicKey::Ed25519(key) => {
            let Ok(key_bytes) = <[u8; 32]>::try_from(key.as_slice()) else {
                return Err(rev_err(&format!("{label} signature is invalid")));
            };
            let Ok(verifying_key) = Ed25519VerifyingKey::from_bytes(&key_bytes) else {
                return Err(rev_err(&format!("{label} signature is invalid")));
            };
            let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
                return Err(rev_err(&format!("{label} signature is invalid")));
            };
            let signature = Ed25519Signature::from_bytes(&sig_bytes);
            if <Ed25519VerifyingKey as DalekVerifier<Ed25519Signature>>::verify(
                &verifying_key,
                data,
                &signature,
            )
            .is_err()
            {
                return Err(rev_err(&format!("{label} signature is invalid")));
            }
            Ok(())
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn tls_load_issuer_certs(cert_path: &Path) -> Result<Vec<TlsCertificateInfo>, TlsRevocationError> {
    let data = fs::read(cert_path).map_err(|_| rev_err("issuer certificate file is unreadable"))?;
    let begin = b"-----BEGIN CERTIFICATE-----";
    let end = b"-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = find_subslice(&data[offset..], begin) {
        let start = offset + rel;
        let after = start + begin.len();
        let Some(end_rel) = find_subslice(&data[after..], end) else {
            break;
        };
        let stop = after + end_rel + end.len();
        blocks.push(data[start..stop].to_vec());
        offset = stop;
    }
    let invalid = || rev_err("issuer certificate file is invalid");
    let mut result = Vec::new();
    if !blocks.is_empty() {
        for block in blocks {
            let der = pem_to_der(&block, "CERTIFICATE").ok_or_else(invalid)?;
            let cert = parse_certificate(&der).map_err(|_| invalid())?;
            result.push(cert);
        }
    } else {
        let cert = parse_certificate(&data).map_err(|_| invalid())?;
        result.push(cert);
    }
    if result.is_empty() {
        return Err(invalid());
    }
    Ok(result)
}

fn tls_load_crl(crl_file: &Path) -> Result<TlsCrlInfo, TlsRevocationError> {
    let data = fs::read(crl_file).map_err(|_| rev_err("CRL file is missing or unreadable"))?;
    if data.is_empty() || data.len() > MAX_TLS_CRL_BYTES {
        return Err(rev_err("CRL file is missing or unreadable"));
    }
    let der = pem_to_der(&data, "X509 CRL").unwrap_or(data);
    tls_parse_crl(&der).map_err(|_| rev_err("CRL is malformed"))
}

/// Encodes the DER OCSP request for `cert` against `issuer`.
pub fn build_ocsp_request(
    cert: &TlsCertificateInfo,
    issuer: &TlsCertificateInfo,
) -> Result<Vec<u8>, TlsRevocationError> {
    if cert.der.is_empty() || issuer.der.is_empty() {
        return Err(rev_err("OCSP request is invalid"));
    }
    let name_hash = Sha256::digest(&issuer.subject_der);
    let key_hash = Sha256::digest(&issuer.key_bytes);
    let sha256_oid =
        encode_oid("2.16.840.1.101.3.4.2.1").map_err(|_| rev_err("OCSP request is invalid"))?;
    let sha256_alg = encode_sequence(&[sha256_oid, vec![0x05, 0x00]]);
    let serial_node =
        encode_integer(&cert.serial).map_err(|_| rev_err("OCSP request is invalid"))?;
    let cert_id = encode_sequence(&[
        sha256_alg,
        encode_octet_string(&name_hash),
        encode_octet_string(&key_hash),
        serial_node,
    ]);
    let mut request = cert_id;
    for _ in 0..4 {
        request = encode_sequence(&[request]);
    }
    Ok(request)
}

// ---------------------------------------------------------------------------
// OCSP HTTP POST
// ---------------------------------------------------------------------------

fn tls_is_hex_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn tls_decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, TlsRevocationError> {
    let malformed = || rev_err("OCSP HTTP response is malformed");
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel = find_subslice(&raw[pos..], b"\r\n").ok_or_else(malformed)?;
        let end = pos + rel;
        let token_part = &raw[pos..end];
        let token_text = std::str::from_utf8(token_part).map_err(|_| malformed())?;
        let token = token_text.split(';').next().unwrap_or("").trim();
        if !tls_is_hex_token(token) {
            return Err(malformed());
        }
        let size = u64::from_str_radix(token, 16).map_err(|_| malformed())?;
        if size > u32::MAX as u64 {
            return Err(malformed());
        }
        let size = size as usize;
        pos = end + 2;
        if size == 0 {
            break;
        }
        if pos
            .checked_add(size)
            .and_then(|v| v.checked_add(2))
            .is_none_or(|v| v > raw.len())
        {
            return Err(malformed());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size;
        if raw[pos] != 0x0d || raw[pos + 1] != 0x0a {
            return Err(malformed());
        }
        pos += 2;
    }
    Ok(out)
}

fn tls_parse_ocsp_http_response(
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, TlsRevocationError> {
    let malformed = || rev_err("OCSP HTTP response is malformed");
    let separator = find_subslice(raw, b"\r\n\r\n").ok_or_else(malformed)?;
    let head = std::str::from_utf8(&raw[..separator]).map_err(|_| malformed())?;
    let lines: Vec<&str> = head.split("\r\n").collect();
    let status_parts: Vec<&str> = lines.first().copied().unwrap_or("").split(' ').collect();
    if status_parts.len() < 2 || status_parts[1] != "200" {
        return Err(rev_err("OCSP HTTP status is not 200"));
    }
    let mut chunked = false;
    for line in lines.iter().skip(1) {
        let Some(colon) = line.find(':') else {
            continue;
        };
        if !line[..colon]
            .trim()
            .eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        for part in line[colon + 1..].to_ascii_lowercase().split(',') {
            if part.trim() == "chunked" {
                chunked = true;
            }
        }
    }
    let mut payload = raw[separator + 4..].to_vec();
    if chunked {
        payload = tls_decode_chunked_body(&payload)?;
    }
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(rev_err("OCSP response is empty or too large"));
    }
    Ok(payload)
}

fn ocsp_deadline_remaining(deadline: Instant) -> Result<Duration, TlsRevocationError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(rev_err("OCSP deadline exceeded"));
    }
    Ok(deadline.saturating_duration_since(now))
}

enum OcspConnection {
    Plain(TcpStream),
    Https(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl OcspConnection {
    fn write_request(&mut self, data: &[u8], deadline: Instant) -> Result<(), TlsRevocationError> {
        let request_failed = || rev_err("OCSP request failed");
        match self {
            Self::Plain(stream) => {
                let left = ocsp_deadline_remaining(deadline)?;
                stream
                    .set_write_timeout(Some(left))
                    .map_err(|_| request_failed())?;
                stream.write_all(data).map_err(|_| request_failed())?;
                stream.flush().map_err(|_| request_failed())
            }
            Self::Https(stream) => {
                let mut offset = 0usize;
                loop {
                    while stream.conn.wants_write() {
                        let left = ocsp_deadline_remaining(deadline)?;
                        stream
                            .sock
                            .set_write_timeout(Some(left))
                            .map_err(|_| request_failed())?;
                        match stream.conn.write_tls(&mut stream.sock) {
                            Ok(0) => return Err(request_failed()),
                            Ok(_) => {}
                            Err(_) => return Err(request_failed()),
                        }
                    }
                    if offset == data.len() {
                        return stream.sock.flush().map_err(|_| request_failed());
                    }
                    match stream.conn.writer().write(&data[offset..]) {
                        Ok(0) => return Err(request_failed()),
                        Ok(written) => offset += written,
                        Err(_) => return Err(request_failed()),
                    }
                }
            }
        }
    }

    fn read_response(
        &mut self,
        buffer: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, TlsRevocationError> {
        let request_failed = || rev_err("OCSP request failed");
        match self {
            Self::Plain(stream) => {
                let left = ocsp_deadline_remaining(deadline)?;
                stream
                    .set_read_timeout(Some(left))
                    .map_err(|_| request_failed())?;
                match stream.read(buffer) {
                    Ok(count) => Ok(count),
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                    Err(_) => Err(request_failed()),
                }
            }
            Self::Https(stream) => loop {
                match stream.conn.reader().read(buffer) {
                    Ok(count) => return Ok(count),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                    Err(_) => return Err(request_failed()),
                }
                let left = ocsp_deadline_remaining(deadline)?;
                stream
                    .sock
                    .set_read_timeout(Some(left))
                    .map_err(|_| request_failed())?;
                match stream.conn.read_tls(&mut stream.sock) {
                    Ok(0) => {
                        let _ = stream.conn.process_new_packets();
                        return match stream.conn.reader().read(buffer) {
                            Ok(count) => Ok(count),
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(0),
                            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                            Err(_) => Err(request_failed()),
                        };
                    }
                    Ok(_) => {
                        stream
                            .conn
                            .process_new_packets()
                            .map_err(|_| request_failed())?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(request_failed()),
                }
            },
        }
    }
}

fn tls_https_client_config() -> Result<rustls::ClientConfig, TlsRevocationError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| rev_err("OCSP request failed"))?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

/// Posts a DER OCSP request to `raw_url` and returns the bounded DER response.
pub fn http_post_ocsp(
    raw_url: &str,
    body: &[u8],
    timeout_sec: f64,
    max_bytes: usize,
) -> Result<Vec<u8>, TlsRevocationError> {
    http_post_ocsp_with_config(raw_url, body, timeout_sec, max_bytes, None)
}

fn http_post_ocsp_with_config(
    raw_url: &str,
    body: &[u8],
    timeout_sec: f64,
    max_bytes: usize,
    config_override: Option<rustls::ClientConfig>,
) -> Result<Vec<u8>, TlsRevocationError> {
    let request_failed = || rev_err("OCSP request failed");
    let parsed = parse_ocsp_url(raw_url).map_err(|_| request_failed())?;
    if !timeout_sec.is_finite() || timeout_sec <= 0.0 {
        return Err(rev_err("OCSP deadline exceeded"));
    }
    if timeout_sec > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(rev_err("OCSP deadline exceeded"));
    }
    let deadline = Instant::now()
        .checked_add(Duration::from_secs_f64(timeout_sec))
        .ok_or_else(request_failed)?;
    let host = parsed.host.clone();
    let port = parsed.port;
    let request_head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.target,
        parsed.host_header,
        body.len()
    );
    let mut request_bytes = request_head.into_bytes();
    request_bytes.extend_from_slice(body);

    let left = ocsp_deadline_remaining(deadline)?;
    let addrs = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| request_failed())?;
    let mut raw_conn = None;
    for addr in addrs {
        let Ok(remaining) = ocsp_deadline_remaining(deadline) else {
            return Err(request_failed());
        };
        if remaining.is_zero() {
            return Err(request_failed());
        }
        match TcpStream::connect_timeout(&addr, remaining.min(left)) {
            Ok(stream) => {
                raw_conn = Some(stream);
                break;
            }
            Err(_) => continue,
        }
    }
    let raw_conn = raw_conn.ok_or_else(request_failed)?;

    let mut conn = if parsed.https {
        raw_conn
            .set_read_timeout(Some(ocsp_deadline_remaining(deadline)?))
            .map_err(|_| request_failed())?;
        raw_conn
            .set_write_timeout(Some(ocsp_deadline_remaining(deadline)?))
            .map_err(|_| request_failed())?;
        let config = match config_override.clone() {
            Some(config) => config,
            None => tls_https_client_config()?,
        };
        let server_name =
            rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| request_failed())?;
        let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|_| request_failed())?;
        let mut sock = raw_conn;
        while conn.is_handshaking() {
            let mut progressed = false;
            while conn.wants_write() {
                let left = ocsp_deadline_remaining(deadline)?;
                sock.set_write_timeout(Some(left))
                    .map_err(|_| request_failed())?;
                match conn.write_tls(&mut sock) {
                    Ok(0) => return Err(request_failed()),
                    Ok(_) => progressed = true,
                    Err(_) => return Err(request_failed()),
                }
            }
            if conn.wants_read() {
                let left = ocsp_deadline_remaining(deadline)?;
                sock.set_read_timeout(Some(left))
                    .map_err(|_| request_failed())?;
                match conn.read_tls(&mut sock) {
                    Ok(0) => return Err(request_failed()),
                    Ok(_) => {
                        conn.process_new_packets().map_err(|_| request_failed())?;
                        progressed = true;
                    }
                    Err(_) => return Err(request_failed()),
                }
            }
            if !progressed && !conn.is_handshaking() {
                break;
            }
            if !progressed && !conn.wants_read() && !conn.wants_write() {
                return Err(request_failed());
            }
        }
        OcspConnection::Https(Box::new(rustls::StreamOwned::new(conn, sock)))
    } else {
        OcspConnection::Plain(raw_conn)
    };

    conn.write_request(&request_bytes, deadline)?;

    let mut response = Vec::new();
    let mut total = 0usize;
    let mut buffer = [0u8; 4096];
    loop {
        match conn.read_response(&mut buffer, deadline) {
            Ok(0) => break,
            Ok(count) => {
                total = total
                    .checked_add(count)
                    .ok_or_else(|| rev_err("OCSP HTTP response is too large"))?;
                if total > max_bytes.saturating_add(16_384) {
                    return Err(rev_err("OCSP HTTP response is too large"));
                }
                response.extend_from_slice(&buffer[..count]);
            }
            Err(_) => return Err(request_failed()),
        }
    }
    tls_parse_ocsp_http_response(&response, max_bytes)
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// Configures [`TlsRevocationPolicy::new`].
#[derive(Clone, Default)]
pub struct TlsRevocationPolicyInit {
    /// CRL file path.
    pub crl_file: PathBuf,
    /// Issuer certificate/bundle path.
    pub issuer_cert_file: PathBuf,
    /// Optional OCSP responder URL.
    pub ocsp_url: Option<String>,
    /// OCSP request timeout seconds; defaults to `2.0`.
    pub ocsp_timeout: Option<f64>,
    /// Maximum OCSP response bytes; defaults to 65536.
    pub max_ocsp_response_bytes: Option<usize>,
    /// Optional policy clock.
    pub clock: Option<RevocationClock>,
}

/// Configures [`tls_revocation_policy_for_ca_file`].
#[derive(Clone, Default)]
pub struct TlsRevocationPolicyOptions {
    /// Optional OCSP responder URL.
    pub ocsp_url: Option<String>,
    /// OCSP request timeout seconds; defaults to `2.0`.
    pub ocsp_timeout: Option<f64>,
    /// Maximum OCSP response bytes; defaults to 65536.
    pub max_ocsp_response_bytes: Option<usize>,
    /// Optional policy clock.
    pub clock: Option<RevocationClock>,
}

/// Mandatory CRL check plus optional fail-closed OCSP check.
pub struct TlsRevocationPolicy {
    crl_file: PathBuf,
    issuer_cert_path: PathBuf,
    issuer_certs: Vec<TlsCertificateInfo>,
    ocsp_url: Option<String>,
    ocsp_timeout: f64,
    max_ocsp_bytes: usize,
    clock: Option<RevocationClock>,
}

impl std::fmt::Debug for TlsRevocationPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsRevocationPolicy")
            .field("crl_file", &self.crl_file)
            .field("issuer_cert_path", &self.issuer_cert_path)
            .field("ocsp_url", &self.ocsp_url)
            .field("ocsp_timeout", &self.ocsp_timeout)
            .field("max_ocsp_bytes", &self.max_ocsp_bytes)
            .finish_non_exhaustive()
    }
}

impl TlsRevocationPolicy {
    /// Validates configuration and loads the issuer certificates.
    pub fn new(init: TlsRevocationPolicyInit) -> Result<Self, TlsRevocationError> {
        let crl_file = require_path(&init.crl_file, "crl_file")?;
        let issuer_cert_path = require_path(&init.issuer_cert_file, "issuer_cert_file")?;
        let issuer_certs = tls_load_issuer_certs(&issuer_cert_path)?;
        let ocsp_url = match init.ocsp_url {
            Some(url) => Some(require_ocsp_url(&url)?),
            None => None,
        };
        let ocsp_timeout = require_timeout(init.ocsp_timeout.unwrap_or(2.0), "ocsp_timeout")?;
        let max_ocsp_bytes = require_size(
            init.max_ocsp_response_bytes
                .unwrap_or(MAX_TLS_OCSP_RESPONSE_BYTES),
            "max_ocsp_response_bytes",
            MAX_TLS_OCSP_RESPONSE_BYTES,
        )?;
        Ok(Self {
            crl_file,
            issuer_cert_path,
            issuer_certs,
            ocsp_url,
            ocsp_timeout,
            max_ocsp_bytes,
            clock: init.clock,
        })
    }

    /// Derives the policy from a CA file, reading `<ca-file>.crl`.
    pub fn for_ca_file(
        ca_file: impl AsRef<Path>,
        options: &TlsRevocationPolicyOptions,
    ) -> Result<Self, TlsRevocationError> {
        tls_revocation_policy_for_ca_file(ca_file, options)
    }

    fn now_millis(&self) -> Result<i64, TlsRevocationError> {
        let time = match &self.clock {
            None => SystemTime::now(),
            Some(clock) => clock().ok_or_else(|| rev_err("clock returned a non-datetime value"))?,
        };
        let parsed = DerTime::from_system_time(time)
            .ok_or_else(|| rev_err("clock returned a non-datetime value"))?;
        Ok(parsed.unix_millis())
    }

    fn check_crl(
        &self,
        cert: &TlsCertificateInfo,
        issuer_certs: &[TlsCertificateInfo],
        now: i64,
    ) -> Result<(), TlsRevocationError> {
        let crl = tls_load_crl(&self.crl_file)?;
        if crl.issuer_der != cert.issuer_der {
            return Err(rev_err("CRL issuer does not match peer certificate"));
        }
        let mut signer_found = false;
        for issuer in issuer_certs {
            if issuer.subject_der != crl.issuer_der {
                continue;
            }
            if tls_verify_signature(
                &issuer.public_key,
                &crl.signature,
                &crl.tbs_der,
                &crl.signature_oid,
                "CRL",
            )
            .is_ok()
            {
                signer_found = true;
                break;
            }
        }
        if !signer_found {
            return Err(rev_err("CRL signature or issuer is invalid"));
        }
        tls_check_freshness(
            crl.this_update.unix_millis(),
            crl.next_update.map(DerTime::unix_millis),
            now,
            "CRL",
        )?;
        for serial in &crl.revoked {
            if serial == &cert.serial {
                return Err(rev_err("peer certificate is revoked"));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_ocsp(
        &self,
        cert: &TlsCertificateInfo,
        issuer_certs: &[TlsCertificateInfo],
        now: i64,
        ocsp_url: &str,
        budget: f64,
    ) -> Result<(), TlsRevocationError> {
        let mut request_issuer = None;
        for candidate in issuer_certs {
            if candidate.subject_der == cert.issuer_der {
                request_issuer = Some(candidate);
                break;
            }
        }
        let request_issuer =
            request_issuer.ok_or_else(|| rev_err("no trusted issuer for OCSP request"))?;
        let body =
            build_ocsp_request(cert, request_issuer).map_err(|_| rev_err("OCSP request failed"))?;
        let der = http_post_ocsp(ocsp_url, &body, budget, self.max_ocsp_bytes)?;
        let parsed =
            tls_parse_ocsp_response(&der).map_err(|_| rev_err("OCSP response is malformed"))?;
        if !parsed.successful {
            return Err(rev_err("OCSP response is not successful"));
        }
        let Some(single) = parsed.single.as_ref() else {
            return Err(rev_err("OCSP response is malformed"));
        };
        if single.serial != cert.serial {
            return Err(rev_err("OCSP response serial does not match"));
        }
        if !single.has_this_update {
            return Err(rev_err("OCSP response has no validity window"));
        }
        tls_check_freshness(
            single.this_update.unix_millis(),
            single.next_update.map(DerTime::unix_millis),
            now,
            "OCSP response",
        )?;
        let mut verified = false;
        for candidate in issuer_certs {
            if candidate.subject_der != cert.issuer_der {
                continue;
            }
            if tls_verify_signature(
                &candidate.public_key,
                &parsed.signature,
                &parsed.tbs_der,
                &parsed.signature_oid,
                "OCSP responder",
            )
            .is_ok()
            {
                verified = true;
                break;
            }
        }
        if !verified {
            return Err(rev_err("OCSP responder signature is invalid"));
        }
        match single.status.as_str() {
            "good" => Ok(()),
            "revoked" => Err(rev_err("peer certificate is revoked")),
            "unknown" => Err(rev_err("OCSP certificate status is unknown")),
            _ => Err(rev_err("OCSP certificate status is invalid")),
        }
    }

    /// Validates a DER peer certificate with an optional caller deadline in
    /// seconds (`None` uses the policy budget).
    pub fn check_peer_certificate_der(
        &self,
        der: &[u8],
        timeout_seconds: Option<f64>,
    ) -> Result<(), TlsRevocationError> {
        if let Some(timeout) = timeout_seconds {
            if !timeout.is_finite() || timeout <= 0.0 {
                return Err(rev_err("revocation deadline must be positive and finite"));
            }
        }
        if der.is_empty() || der.len() > MAX_TLS_CERT_BYTES {
            return Err(rev_err("peer certificate is missing or too large"));
        }
        let cert = parse_certificate(der).map_err(|_| rev_err("peer certificate is malformed"))?;
        let issuer_certs: Vec<TlsCertificateInfo> = self
            .issuer_certs
            .iter()
            .filter(|candidate| candidate.subject_der == cert.issuer_der)
            .cloned()
            .collect();
        if issuer_certs.is_empty() {
            return Err(rev_err("no trusted issuer for peer certificate"));
        }
        let now = self.now_millis()?;
        self.check_crl(&cert, &issuer_certs, now)?;
        if let Some(ocsp_url) = &self.ocsp_url {
            let mut budget = self.ocsp_timeout;
            if let Some(timeout) = timeout_seconds {
                if timeout < budget {
                    budget = timeout;
                }
            }
            return self.check_ocsp(&cert, &issuer_certs, now, ocsp_url, budget);
        }
        Ok(())
    }

    /// Validates a DER peer certificate with an optional caller deadline.
    pub fn check_peer_certificate(
        &self,
        der: &[u8],
        timeout: Option<Duration>,
    ) -> Result<(), TlsRevocationError> {
        let timeout_seconds = match timeout {
            Some(duration) if !duration.is_zero() => Some(duration.as_secs_f64()),
            _ => None,
        };
        self.check_peer_certificate_der(der, timeout_seconds)
    }
}

fn tls_check_freshness(
    this_update: i64,
    next_update: Option<i64>,
    now: i64,
    label: &str,
) -> Result<(), TlsRevocationError> {
    let skew = now.saturating_add((MAX_TLS_CLOCK_SKEW_SECONDS * 1000.0) as i64);
    if this_update > skew {
        return Err(rev_err(&format!("{label} is not yet valid")));
    }
    let Some(next_update) = next_update else {
        return Err(rev_err(&format!("{label} has no next-update time")));
    };
    if next_update < now {
        return Err(rev_err(&format!("{label} is stale")));
    }
    Ok(())
}

impl WitnessRevocationChecker for TlsRevocationPolicy {
    fn check_peer_certificate(
        &self,
        der: &[u8],
        timeout: Option<Duration>,
    ) -> Result<(), TlsRevocationError> {
        TlsRevocationPolicy::check_peer_certificate(self, der, timeout)
    }
}

/// Derives a policy from a CA file, reading the sibling `<ca-file>.crl`.
pub fn tls_revocation_policy_for_ca_file(
    ca_file: impl AsRef<Path>,
    options: &TlsRevocationPolicyOptions,
) -> Result<TlsRevocationPolicy, TlsRevocationError> {
    let ca_path = require_path(ca_file.as_ref(), "ca_file")?;
    let mut crl_os = ca_path.as_os_str().to_os_string();
    crl_os.push(".crl");
    let crl_file = PathBuf::from(crl_os);
    TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file,
        issuer_cert_file: ca_path,
        ocsp_url: options.ocsp_url.clone(),
        ocsp_timeout: options.ocsp_timeout,
        max_ocsp_response_bytes: options.max_ocsp_response_bytes,
        clock: options.clock.clone(),
    })
}

/// Builds the default revocation policy for a CA file as a trait object.
pub fn default_revocation_checker_for_ca(
    ca_file: impl AsRef<Path>,
) -> Result<Arc<dyn WitnessRevocationChecker>, TlsRevocationError> {
    let policy =
        tls_revocation_policy_for_ca_file(ca_file, &TlsRevocationPolicyOptions::default())?;
    Ok(Arc::new(policy))
}

/// Resolves an explicit revocation checker or derives the default policy from
/// `ca_file`. Used by the broker and witness transports.
pub fn resolve_revocation_checker(
    explicit: Option<Arc<dyn WitnessRevocationChecker>>,
    ca_file: impl AsRef<Path>,
) -> Result<Arc<dyn WitnessRevocationChecker>, TlsRevocationError> {
    match explicit {
        Some(checker) => Ok(checker),
        None => default_revocation_checker_for_ca(ca_file),
    }
}

/// Witness-compatible revocation wiring helper.
///
/// An absent policy derives the default from `ca_file`; failures map to the
/// reference `"revocation policy unavailable"` message used by
/// `witness_client` / `witness_service`.
pub fn witness_revocation_for_ca(
    explicit: Option<Arc<dyn WitnessRevocationChecker>>,
    ca_file: impl AsRef<Path>,
) -> Result<Arc<dyn WitnessRevocationChecker>, String> {
    match explicit {
        Some(checker) => Ok(checker),
        None => default_revocation_checker_for_ca(ca_file)
            .map_err(|_| "revocation policy unavailable".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test/fixtures/tls")
            .join(name)
    }

    #[test]
    fn ocsp_timeout_covers_trickling_post_handshake_record() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cert_file = File::open(fixture("server.pem")).expect("server cert");
        let certs = rustls_pemfile::certs(&mut BufReader::new(cert_file))
            .collect::<Result<Vec<_>, _>>()
            .expect("parse server cert");
        let key_file = File::open(fixture("server.key")).expect("server key");
        let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))
            .expect("parse server key")
            .expect("private key present");
        let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");

        let ca_file = File::open(fixture("ca.pem")).expect("ca cert");
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut BufReader::new(ca_file)) {
            roots.add(cert.expect("ca cert der")).expect("add root");
        }
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_nonblocking(false);
            let Ok(mut conn) = rustls::ServerConnection::new(Arc::new(server_config)) else {
                return;
            };
            while conn.is_handshaking() {
                if conn.wants_read() {
                    match conn.read_tls(&mut sock) {
                        Ok(0) => return,
                        Ok(_) => {}
                        Err(_) => return,
                    }
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
                while conn.wants_write() {
                    if conn.write_tls(&mut sock).is_err() {
                        return;
                    }
                }
            }
            while !stop_thread.load(Ordering::SeqCst) {
                if conn.wants_read() {
                    match conn.read_tls(&mut sock) {
                        Ok(0) => return,
                        Ok(_) => {}
                        Err(_) => return,
                    }
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
                let mut scratch = [0u8; 1024];
                match conn.reader().read(&mut scratch) {
                    Ok(count) if count > 0 => break,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    _ => {}
                }
                while conn.wants_write() {
                    if conn.write_tls(&mut sock).is_err() {
                        return;
                    }
                }
            }
            let _ = conn
                .writer()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let mut record = Vec::new();
            while conn.wants_write() {
                if conn.write_tls(&mut record).is_err() {
                    return;
                }
            }
            for (index, byte) in record.iter().enumerate() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                if sock.write_all(&[*byte]).is_err() {
                    break;
                }
                if index >= 2 {
                    for _ in 0..5 {
                        if stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
                if index >= 20 {
                    break;
                }
            }
            for _ in 0..40 {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

        let started = Instant::now();
        let result = http_post_ocsp_with_config(
            &format!("https://{addr}/ocsp"),
            &[1, 2, 3],
            0.8,
            16_384,
            Some(client_config),
        );
        let elapsed = started.elapsed();
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        assert!(
            result.is_err(),
            "trickling partial record must fail: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1800),
            "post-handshake trickle extended past deadline: {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(400),
            "deadline fired too early: {elapsed:?}"
        );
    }
}
