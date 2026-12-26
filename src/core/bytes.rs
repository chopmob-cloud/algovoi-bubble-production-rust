// SPDX-License-Identifier: Apache-2.0
//! Byte helpers ported from `core/bytes.go`.

use thiserror::Error;
use zeroize::Zeroize;

/// Byte-helper refusals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BytesError {
    /// Hex input had an odd number of characters.
    #[error("hex string must have even length")]
    OddHexLength,
    /// Hex input contained a non-hexadecimal character.
    #[error("invalid hex")]
    InvalidHex,
    /// The operating system random source failed.
    #[error("random source failed: {0}")]
    RandomFailed(String),
}

/// Returns the UTF-8 bytes of `s`.
#[must_use]
pub fn utf8(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// Returns lower-case hexadecimal.
#[must_use]
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Decodes a strictly hexadecimal string (even length, no whitespace).
pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, BytesError> {
    if !s.len().is_multiple_of(2) {
        return Err(BytesError::OddHexLength);
    }
    if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(BytesError::InvalidHex);
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or(BytesError::InvalidHex)?;
        let lo = hex_nibble(pair[1]).ok_or(BytesError::InvalidHex)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `hex_to_bytes` for fixed fixture constants.
///
/// # Panics
///
/// Panics when `s` is not valid hexadecimal.
#[must_use]
pub fn must_hex_to_bytes(s: &str) -> Vec<u8> {
    hex_to_bytes(s).expect("invalid hex fixture constant")
}

/// Concatenates byte slices without mutating the inputs.
#[must_use]
pub fn concat_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(n);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// Encodes a `u32` big endian.
#[must_use]
pub fn uint32_be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// Encodes a `u64` big endian.
#[must_use]
pub fn uint64_be(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// Returns `length` cryptographically random bytes.
pub fn random_bytes(length: usize) -> Result<Vec<u8>, BytesError> {
    let mut out = vec![0u8; length];
    getrandom::fill(&mut out).map_err(|e| BytesError::RandomFailed(e.to_string()))?;
    Ok(out)
}

/// Compares equal-length slices without early exit.
#[must_use]
pub fn constant_time_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Wipes a secret buffer with volatile zeroization.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}
