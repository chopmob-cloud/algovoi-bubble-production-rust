// SPDX-License-Identifier: Apache-2.0
//! Minimal definite-length DER reader/writer plus the PEM, certificate,
//! SubjectPublicKeyInfo and key-pairing helpers used by the TLS revocation
//! and broker TLS transport layers.
//!
//! Ported from `tls_der.go`, the DER-backed profile helpers in
//! `tls_revocation.go` and the PEM/key helpers in `tls_channel.go`. The
//! accepted profile is the definite-length DER subset the revocation layer
//! needs: TLV walking, INTEGER/OID/time codecs, BIT STRING/OCTET STRING
//! wrappers, PEM certificate/key loading and SPKI public-key extraction.

use std::fmt;
use std::io::BufReader;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use num_bigint::{BigInt, BigUint, Sign};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;

/// Maximum DER peer certificate size accepted by the revocation layer.
pub const MAX_TLS_CERT_BYTES: usize = 1_048_576;
/// Maximum CRL file size accepted by the revocation layer.
pub const MAX_TLS_CRL_BYTES: usize = 4_194_304;
/// Maximum OCSP response size accepted by the revocation layer.
pub const MAX_TLS_OCSP_RESPONSE_BYTES: usize = 65_536;
/// Clock-skew allowance in seconds for CRL and OCSP freshness checks.
pub const MAX_TLS_CLOCK_SKEW_SECONDS: f64 = 60.0;

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_SECP521R1: &str = "1.3.132.0.35";
const OID_ED25519: &str = "1.3.101.112";

/// DER parsing or encoding refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct DerError {
    /// Human-readable refusal message matching the reference taxonomy.
    pub message: String,
}

impl DerError {
    /// Constructs a DER refusal.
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

fn der_error(message: &str) -> DerError {
    DerError::new(message)
}

/// One parsed DER TLV node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerNode {
    /// Tag byte.
    pub tag: u8,
    /// Start offset of the TLV header.
    pub start: usize,
    /// Header length in bytes.
    pub header_len: usize,
    /// Start offset of the content.
    pub content_start: usize,
    /// Content length in bytes.
    pub content_len: usize,
    /// End offset of the TLV.
    pub end: usize,
}

/// Reads one DER TLV node at `offset` bounded by `limit`.
pub fn read_node(buf: &[u8], offset: usize, limit: usize) -> Result<DerNode, DerError> {
    let limit = limit.min(buf.len());
    if offset >= limit || offset.saturating_add(2) > limit {
        return Err(der_error("truncated DER header"));
    }
    let tag = buf[offset];
    if tag & 0x1f == 0x1f {
        return Err(der_error("high-tag-number DER unsupported"));
    }
    let len_byte = buf[offset + 1];
    let mut header_len = 2usize;
    let content_len;
    if len_byte < 0x80 {
        content_len = usize::from(len_byte);
    } else if len_byte == 0x80 {
        return Err(der_error("indefinite DER length"));
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count > 4 {
            return Err(der_error("DER length too large"));
        }
        if offset.saturating_add(2).saturating_add(count) > limit {
            return Err(der_error("truncated DER length"));
        }
        let mut value = 0usize;
        for index in 0..count {
            value = value
                .checked_mul(256)
                .and_then(|v| v.checked_add(usize::from(buf[offset + 2 + index])))
                .ok_or_else(|| der_error("DER length too large"))?;
        }
        content_len = value;
        header_len = 2 + count;
    }
    let content_start = offset
        .checked_add(header_len)
        .ok_or_else(|| der_error("DER value past end of buffer"))?;
    let end = content_start
        .checked_add(content_len)
        .ok_or_else(|| der_error("DER value past end of buffer"))?;
    if end > limit {
        return Err(der_error("DER value past end of buffer"));
    }
    Ok(DerNode {
        tag,
        start: offset,
        header_len,
        content_start,
        content_len,
        end,
    })
}

/// Returns the child nodes of a constructed DER node.
pub fn children(buf: &[u8], node: DerNode) -> Result<Vec<DerNode>, DerError> {
    if node.tag & 0x20 == 0 {
        return Err(der_error("primitive DER node has no children"));
    }
    let mut result = Vec::new();
    let mut offset = node.content_start;
    while offset < node.end {
        let child = read_node(buf, offset, node.end)?;
        result.push(child);
        offset = child.end;
    }
    if offset != node.end {
        return Err(der_error("trailing DER content"));
    }
    Ok(result)
}

/// Returns the raw TLV bytes of a node.
#[must_use]
pub fn raw_node(buf: &[u8], node: DerNode) -> Vec<u8> {
    buf[node.start..node.end].to_vec()
}

/// Returns the content bytes of a node.
#[must_use]
pub fn content_of(buf: &[u8], node: DerNode) -> Vec<u8> {
    buf[node.content_start..node.end].to_vec()
}

/// Encodes a DER length.
#[must_use]
pub fn encode_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let mut bytes = Vec::new();
    let mut remaining = length;
    while remaining > 0 {
        bytes.insert(0, (remaining % 256) as u8);
        remaining /= 256;
    }
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(0x80 | (bytes.len() as u8));
    out.extend_from_slice(&bytes);
    out
}

/// Encodes one DER TLV.
#[must_use]
pub fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = encode_length(content.len());
    let mut out = Vec::with_capacity(1 + length.len() + content.len());
    out.push(tag);
    out.extend_from_slice(&length);
    out.extend_from_slice(content);
    out
}

/// Concatenates byte slices.
#[must_use]
pub fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// Encodes a non-negative DER INTEGER from a signed `BigInt`.
pub fn encode_integer(value: &BigInt) -> Result<Vec<u8>, DerError> {
    if *value < BigInt::from(0) {
        return Err(der_error("negative DER integer unsupported"));
    }
    if *value == BigInt::from(0) {
        return Ok(encode_tlv(0x02, &[0]));
    }
    let (sign, bytes) = value.to_bytes_be();
    if sign == Sign::Minus {
        return Err(der_error("negative DER integer unsupported"));
    }
    if bytes.is_empty() {
        return Ok(encode_tlv(0x02, &[0]));
    }
    let mut content = bytes;
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    Ok(encode_tlv(0x02, &content))
}

/// Decodes a non-negative DER INTEGER.
pub fn decode_integer(buf: &[u8], node: DerNode) -> Result<BigInt, DerError> {
    if (node.tag != 0x02 && node.tag != 0x0a) || node.content_len == 0 {
        return Err(der_error("bad DER integer"));
    }
    if buf[node.content_start] & 0x80 != 0 {
        return Err(der_error("negative DER integer"));
    }
    Ok(BigInt::from_bytes_be(
        Sign::Plus,
        &buf[node.content_start..node.end],
    ))
}

/// Encodes a dotted OID as a DER OBJECT IDENTIFIER.
pub fn encode_oid(oid: &str) -> Result<Vec<u8>, DerError> {
    let parts: Vec<&str> = oid.split('.').collect();
    if parts.len() < 2 {
        return Err(der_error("bad OID"));
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(der_error("bad OID"));
        }
        let value = part
            .parse::<u64>()
            .ok()
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or_else(|| der_error("bad OID"))?;
        numbers.push(value);
    }
    let mut bytes = vec![numbers[0].wrapping_mul(40).wrapping_add(numbers[1]) as u8];
    for &part in &numbers[2..] {
        if part == 0 {
            bytes.push(0);
            continue;
        }
        let mut chunk = Vec::new();
        let mut value = part;
        while value > 0 {
            chunk.insert(0, (value & 0x7f) as u8);
            value >>= 7;
        }
        let last = chunk.len().saturating_sub(1);
        for byte in chunk.iter_mut().take(last) {
            *byte |= 0x80;
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(encode_tlv(0x06, &bytes))
}

/// Decodes a DER OBJECT IDENTIFIER to dotted form.
pub fn decode_oid(buf: &[u8], node: DerNode) -> Result<String, DerError> {
    if node.tag != 0x06 || node.content_len == 0 {
        return Err(der_error("bad DER OID"));
    }
    let first = buf[node.content_start];
    let mut parts = vec![u64::from(first) / 40, u64::from(first) % 40];
    let mut value = 0u64;
    for &byte in &buf[node.content_start + 1..node.end] {
        value = value.wrapping_mul(128) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    Ok(parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

/// Encodes a DER OCTET STRING.
#[must_use]
pub fn encode_octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, bytes)
}

/// Encodes a DER BIT STRING.
#[must_use]
pub fn encode_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut content = Vec::with_capacity(1 + bytes.len());
    content.push(unused_bits);
    content.extend_from_slice(bytes);
    encode_tlv(0x03, &content)
}

/// Encodes a DER SEQUENCE from already-encoded items.
#[must_use]
pub fn encode_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    encode_tlv(0x30, &concat(items))
}

/// Decodes a DER BIT STRING payload (ignoring the padding count).
pub fn decode_bit_string(buf: &[u8], node: DerNode) -> Result<Vec<u8>, DerError> {
    if node.tag != 0x03 || node.content_len == 0 {
        return Err(der_error("bad BIT STRING"));
    }
    let unused = buf[node.content_start];
    if unused > 7 {
        return Err(der_error("bad BIT STRING padding"));
    }
    Ok(buf[node.content_start + 1..node.end].to_vec())
}

/// UTC timestamp parsed from a DER UTCTime/GeneralizedTime, stored as
/// milliseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct DerTime {
    unix_millis: i64,
}

impl DerTime {
    /// Constructs a time from milliseconds since the Unix epoch.
    #[must_use]
    pub fn from_unix_millis(unix_millis: i64) -> Self {
        Self { unix_millis }
    }

    /// Returns milliseconds since the Unix epoch.
    #[must_use]
    pub fn unix_millis(self) -> i64 {
        self.unix_millis
    }

    /// Converts a `SystemTime` to epoch milliseconds.
    ///
    /// Returns `None` when the instant cannot be represented as a signed
    /// millisecond count.
    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Option<Self> {
        match time.duration_since(UNIX_EPOCH) {
            Ok(duration) => i64::try_from(duration.as_millis())
                .ok()
                .map(Self::from_unix_millis),
            Err(error) => {
                let duration = error.duration();
                let millis = i64::try_from(duration.as_millis()).ok()?;
                Some(Self::from_unix_millis(-millis))
            }
        }
    }

    /// Converts back to a `SystemTime`.
    #[must_use]
    pub fn to_system_time(self) -> Option<SystemTime> {
        if self.unix_millis >= 0 {
            UNIX_EPOCH.checked_add(Duration::from_millis(self.unix_millis as u64))
        } else {
            let millis = self.unix_millis.unsigned_abs();
            UNIX_EPOCH.checked_sub(Duration::from_millis(millis))
        }
    }
}

fn parse_digits(text: &[u8], width: usize) -> Option<i64> {
    if text.len() != width || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value = 0i64;
    for &byte in text {
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian civil date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses a DER UTCTime or GeneralizedTime node to epoch milliseconds.
pub fn parse_time(buf: &[u8], node: DerNode) -> Result<DerTime, DerError> {
    if node.tag != 0x17 && node.tag != 0x18 {
        return Err(der_error("bad time tag"));
    }
    let text = std::str::from_utf8(&buf[node.content_start..node.end]).map_err(|_| {
        if node.tag == 0x17 {
            der_error("bad UTCTime")
        } else {
            der_error("bad GeneralizedTime")
        }
    })?;
    let bytes = text.as_bytes();
    // Split the trailing zone (Z or ±HHMM).
    let (body_text, zone): (&str, &str) = if let Some(stripped) = text.strip_suffix('Z') {
        (stripped, "Z")
    } else if bytes.len() >= 5 {
        let sign_index = bytes.len() - 5;
        let sign = bytes[sign_index];
        if (sign == b'+' || sign == b'-') && bytes[sign_index + 1..].iter().all(u8::is_ascii_digit)
        {
            (&text[..sign_index], &text[sign_index..])
        } else {
            return Err(der_error(if node.tag == 0x17 {
                "bad UTCTime"
            } else {
                "bad GeneralizedTime"
            }));
        }
    } else {
        return Err(der_error(if node.tag == 0x17 {
            "bad UTCTime"
        } else {
            "bad GeneralizedTime"
        }));
    };
    let body = body_text.as_bytes();
    let (digits, fraction_ms) = if node.tag == 0x18 {
        if let Some(dot) = body_text.find('.') {
            let (before, after) = body_text.split_at(dot);
            let fraction = &after[1..];
            if fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(der_error("bad GeneralizedTime"));
            }
            let mut millis_digits: String = fraction.chars().take(3).collect();
            while millis_digits.len() < 3 {
                millis_digits.push('0');
            }
            let millis = millis_digits
                .parse::<i64>()
                .map_err(|_| der_error("bad GeneralizedTime"))?;
            (before.as_bytes(), millis)
        } else {
            (body, 0)
        }
    } else {
        (body, 0)
    };

    let (year, month, day, hour, minute, second);
    if node.tag == 0x17 {
        if digits.len() != 10 && digits.len() != 12 {
            return Err(der_error("bad UTCTime"));
        }
        let yy = parse_digits(&digits[0..2], 2).ok_or_else(|| der_error("bad UTCTime"))?;
        year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        month = parse_digits(&digits[2..4], 2).ok_or_else(|| der_error("bad UTCTime"))?;
        day = parse_digits(&digits[4..6], 2).ok_or_else(|| der_error("bad UTCTime"))?;
        hour = parse_digits(&digits[6..8], 2).ok_or_else(|| der_error("bad UTCTime"))?;
        minute = parse_digits(&digits[8..10], 2).ok_or_else(|| der_error("bad UTCTime"))?;
        second = if digits.len() == 12 {
            parse_digits(&digits[10..12], 2).ok_or_else(|| der_error("bad UTCTime"))?
        } else {
            0
        };
    } else {
        if digits.len() != 12 && digits.len() != 14 {
            return Err(der_error("bad GeneralizedTime"));
        }
        year = parse_digits(&digits[0..4], 4).ok_or_else(|| der_error("bad GeneralizedTime"))?;
        month = parse_digits(&digits[4..6], 2).ok_or_else(|| der_error("bad GeneralizedTime"))?;
        day = parse_digits(&digits[6..8], 2).ok_or_else(|| der_error("bad GeneralizedTime"))?;
        hour = parse_digits(&digits[8..10], 2).ok_or_else(|| der_error("bad GeneralizedTime"))?;
        minute =
            parse_digits(&digits[10..12], 2).ok_or_else(|| der_error("bad GeneralizedTime"))?;
        second = if digits.len() == 14 {
            parse_digits(&digits[12..14], 2).ok_or_else(|| der_error("bad GeneralizedTime"))?
        } else {
            0
        };
    }
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(der_error("time out of range"));
    }
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    let mut millis = seconds * 1_000 + fraction_ms;
    if zone != "Z" {
        let sign = if zone.as_bytes()[0] == b'+' {
            1i64
        } else {
            -1i64
        };
        let zone_hours = zone[1..3].parse::<i64>().unwrap_or(0);
        let zone_minutes = zone[3..5].parse::<i64>().unwrap_or(0);
        let offset_millis = (zone_hours * 60 + zone_minutes) * 60 * 1_000;
        millis -= sign * offset_millis;
    }
    Ok(DerTime::from_unix_millis(millis))
}

/// Decodes a PEM block with the given label to DER, matching the reference
/// first-block/whitespace-stripping rules.
#[must_use]
pub fn pem_to_der(data: &[u8], label: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)?;
    let after = start + begin.len();
    let stop_rel = text[after..].find(&end)?;
    let body: String = text[after..after + stop_rel]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("");
    if body.is_empty() {
        return None;
    }
    BASE64_STANDARD.decode(body.as_bytes()).ok()
}

/// The NIST elliptic curves whose ECDSA public keys are supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// NIST P-256 / prime256v1.
    P256,
    /// NIST P-384 / secp384r1.
    P384,
    /// NIST P-521 / secp521r1.
    P521,
}

/// Parsed SubjectPublicKeyInfo public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPublicKey {
    /// RSA public key components.
    Rsa {
        /// Modulus.
        modulus: BigUint,
        /// Public exponent.
        exponent: BigUint,
    },
    /// NIST ECDSA public key with SEC1 point bytes.
    Ec {
        /// Curve.
        curve: EcCurve,
        /// SEC1 point bytes.
        point: Vec<u8>,
    },
    /// Ed25519 public key bytes.
    Ed25519(Vec<u8>),
}

/// Subset of a parsed X.509 DER certificate consumed by the revocation and
/// broker TLS layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificateInfo {
    /// Full DER certificate bytes.
    pub der: Vec<u8>,
    /// Serial number.
    pub serial: BigInt,
    /// Raw DER issuer name.
    pub issuer_der: Vec<u8>,
    /// Raw DER subject name.
    pub subject_der: Vec<u8>,
    /// SubjectPublicKey BIT STRING payload (without the padding count).
    pub key_bytes: Vec<u8>,
    /// Raw DER SubjectPublicKeyInfo.
    pub spki_der: Vec<u8>,
    /// Parsed public key.
    pub public_key: TlsPublicKey,
}

fn parse_rsa_public_key(key_bytes: &[u8]) -> Result<TlsPublicKey, DerError> {
    let malformed = || der_error("malformed public key");
    let root = read_node(key_bytes, 0, key_bytes.len()).map_err(|_| malformed())?;
    if root.tag != 0x30 || root.end != key_bytes.len() {
        return Err(malformed());
    }
    let fields = children(key_bytes, root).map_err(|_| malformed())?;
    if fields.len() != 2 || fields[0].tag != 0x02 || fields[1].tag != 0x02 {
        return Err(malformed());
    }
    let modulus_int = decode_integer(key_bytes, fields[0]).map_err(|_| malformed())?;
    let exponent_int = decode_integer(key_bytes, fields[1]).map_err(|_| malformed())?;
    let modulus = modulus_int.to_biguint().ok_or_else(malformed)?;
    let exponent = exponent_int.to_biguint().ok_or_else(malformed)?;
    if modulus == BigUint::from(0u8) || exponent == BigUint::from(0u8) {
        return Err(malformed());
    }
    Ok(TlsPublicKey::Rsa { modulus, exponent })
}

fn validate_ec_point(curve: EcCurve, point: &[u8]) -> Result<(), DerError> {
    let ok = match curve {
        EcCurve::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok(),
        EcCurve::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok(),
        EcCurve::P521 => p521::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok(),
    };
    if ok {
        Ok(())
    } else {
        Err(der_error("malformed public key"))
    }
}

/// Parses a DER SubjectPublicKeyInfo into a public key.
pub fn parse_spki_public_key(spki_der: &[u8]) -> Result<TlsPublicKey, DerError> {
    let malformed = || der_error("malformed public key");
    let root = read_node(spki_der, 0, spki_der.len()).map_err(|_| malformed())?;
    if root.tag != 0x30 || root.end != spki_der.len() {
        return Err(malformed());
    }
    let fields = children(spki_der, root).map_err(|_| malformed())?;
    if fields.len() != 2 || fields[0].tag != 0x30 || fields[1].tag != 0x03 {
        return Err(malformed());
    }
    let algorithm = children(spki_der, fields[0]).map_err(|_| malformed())?;
    if algorithm.is_empty() {
        return Err(malformed());
    }
    let algorithm_oid = decode_oid(spki_der, algorithm[0]).map_err(|_| malformed())?;
    let key_bytes = decode_bit_string(spki_der, fields[1]).map_err(|_| malformed())?;
    match algorithm_oid.as_str() {
        OID_RSA_ENCRYPTION => parse_rsa_public_key(&key_bytes),
        OID_EC_PUBLIC_KEY => {
            if algorithm.len() != 2 || algorithm[1].tag != 0x06 {
                return Err(malformed());
            }
            let curve_oid = decode_oid(spki_der, algorithm[1]).map_err(|_| malformed())?;
            let curve = match curve_oid.as_str() {
                OID_PRIME256V1 => EcCurve::P256,
                OID_SECP384R1 => EcCurve::P384,
                OID_SECP521R1 => EcCurve::P521,
                _ => return Err(der_error("unsupported public key")),
            };
            validate_ec_point(curve, &key_bytes)?;
            Ok(TlsPublicKey::Ec {
                curve,
                point: key_bytes,
            })
        }
        OID_ED25519 => {
            if key_bytes.len() != 32 {
                return Err(malformed());
            }
            Ok(TlsPublicKey::Ed25519(key_bytes))
        }
        _ => Err(der_error("unsupported public key")),
    }
}

/// Parses a DER certificate into the fields used by the revocation layer.
pub fn parse_certificate(der: &[u8]) -> Result<TlsCertificateInfo, DerError> {
    let root = read_node(der, 0, der.len())?;
    if root.tag != 0x30 || root.end != der.len() {
        return Err(der_error("certificate is not a single SEQUENCE"));
    }
    let top = children(der, root)?;
    if top.len() != 3 {
        return Err(der_error("certificate shape"));
    }
    let tbs = top[0];
    if tbs.tag != 0x30 {
        return Err(der_error("tbsCertificate shape"));
    }
    let fields = children(der, tbs)?;
    let index = usize::from(fields.first().is_some_and(|node| node.tag == 0xa0));
    if index + 5 >= fields.len() {
        return Err(der_error("tbsCertificate fields"));
    }
    let serial_node = fields[index];
    let issuer_node = fields[index + 2];
    let subject_node = fields[index + 4];
    let spki_node = fields[index + 5];
    if serial_node.tag != 0x02
        || issuer_node.tag != 0x30
        || subject_node.tag != 0x30
        || spki_node.tag != 0x30
    {
        return Err(der_error("tbsCertificate field tags"));
    }
    let spki_children = children(der, spki_node)?;
    if spki_children.len() != 2 || spki_children[1].tag != 0x03 {
        return Err(der_error("subjectPublicKeyInfo shape"));
    }
    let key_bytes = decode_bit_string(der, spki_children[1])?;
    let spki_der = raw_node(der, spki_node);
    let public_key = parse_spki_public_key(&spki_der)?;
    let serial = decode_integer(der, serial_node)?;
    Ok(TlsCertificateInfo {
        der: der.to_vec(),
        serial,
        issuer_der: raw_node(der, issuer_node),
        subject_der: raw_node(der, subject_node),
        key_bytes,
        spki_der,
        public_key,
    })
}

/// Loads all PEM certificate blocks from a byte slice into DER certificates.
pub fn load_certificates_pem(data: &[u8]) -> Result<Vec<CertificateDer<'static>>, DerError> {
    let mut reader = BufReader::new(data);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|_| der_error("certificate PEM is invalid"))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(der_error("certificate PEM has no certificates"));
    }
    Ok(certs)
}

/// Loads one PKCS#8, PKCS#1 or SEC1 PEM private key.
pub fn load_private_key_pem(data: &[u8]) -> Result<PrivateKeyDer<'static>, DerError> {
    let mut reader = BufReader::new(data);
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|_| der_error("private key PEM is invalid"))?
        .ok_or_else(|| der_error("private key PEM has no key"))?;
    Ok(key)
}

/// Loads a PEM certificate bundle into a rustls root store.
pub fn load_root_store_pem(data: &[u8]) -> Result<rustls::RootCertStore, DerError> {
    let certs = load_certificates_pem(data)?;
    let mut store = rustls::RootCertStore::empty();
    let (added, _ignored) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(der_error("root certificate PEM has no valid certificates"));
    }
    Ok(store)
}

/// Verifies that the PEM private key matches the first PEM certificate.
pub fn assert_cert_key_match(cert_pem: &[u8], key_pem: &[u8]) -> Result<(), DerError> {
    let mismatch = || der_error("private key does not match certificate");
    let certs = load_certificates_pem(cert_pem).map_err(|_| mismatch())?;
    let first = certs.first().ok_or_else(mismatch)?;
    let info = parse_certificate(first.as_ref()).map_err(|_| mismatch())?;
    let key_der = load_private_key_pem(key_pem).map_err(|_| mismatch())?;
    let provider = rustls::crypto::ring::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|_| mismatch())?;
    let public_spki = signing_key.public_key().ok_or_else(mismatch)?;
    if public_spki.as_ref() != info.spki_der.as_slice() {
        return Err(mismatch());
    }
    Ok(())
}

/// Formats a time for diagnostics/tests.
impl fmt::Display for DerTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.unix_millis)
    }
}

// Re-exported for modules that need the raw DER encoder without importing
// `tls_der` twice.
pub use self::{
    children as der_children, concat as der_concat, content_of as der_content_of,
    decode_bit_string as der_decode_bit_string, decode_integer as der_decode_integer,
    decode_oid as der_decode_oid, encode_bit_string as der_encode_bit_string,
    encode_integer as der_encode_integer, encode_length as der_encode_length,
    encode_octet_string as der_encode_octet_string, encode_oid as der_encode_oid,
    encode_sequence as der_encode_sequence, encode_tlv as der_encode_tlv,
    parse_time as der_parse_time, raw_node as der_raw_node, read_node as der_read_node,
};
