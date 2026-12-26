// SPDX-License-Identifier: Apache-2.0
//! Shamir threshold secret sharing over GF(2^8), ported from
//! `core/shamir_split.go` and `shamir_split.py`.

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::bytes::{bytes_to_hex, concat_bytes, constant_time_equal, random_bytes};

/// AES polynomial: x^8 + x^4 + x^3 + x + 1.
pub const GF_POLY: u16 = 0x11b;
/// Maximum number of shards / x-coordinate ceiling.
pub const SHAMIR_MAX_SHARES: usize = 255;
/// Commitment domain separator.
pub const SHAMIR_COMMITMENT_DOMAIN: &str = "bubble-shamir-v1|";

/// Shamir validation refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShamirValidationError {
    /// Human-readable refusal message.
    pub message: String,
}

impl ShamirValidationError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ShamirValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ShamirValidationError {}

/// Base Shamir refusal; all current refusals are validation refusals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ShamirError {
    /// Validation refusal.
    #[error(transparent)]
    Validation(#[from] ShamirValidationError),
}

impl ShamirError {
    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Validation(inner) => &inner.message,
        }
    }
}

fn val_err(message: impl Into<String>) -> ShamirError {
    ShamirError::Validation(ShamirValidationError::new(message))
}

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut res = 0u8;
    let mut a = a;
    let mut bb = b;
    while bb != 0 {
        if bb & 1 != 0 {
            res ^= a;
        }
        let hi = u16::from(a) << 1;
        let hi = if hi & 0x100 != 0 { hi ^ GF_POLY } else { hi };
        a = (hi & 0xff) as u8;
        bb >>= 1;
    }
    res
}

fn gf_pow(a: u8, mut exponent: u32) -> u8 {
    let mut result = 1u8;
    let mut base = a;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

fn gf_inv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    Some(gf_pow(a, 254))
}

struct ParsedShards<'a> {
    raws: Vec<&'a [u8]>,
    xs: Vec<u8>,
    payloads: Vec<&'a [u8]>,
}

fn parse_shards<S: AsRef<[u8]>>(
    shards: &[S],
    threshold: usize,
) -> Result<ParsedShards<'_>, ShamirError> {
    if !(1..=SHAMIR_MAX_SHARES).contains(&threshold) {
        return Err(val_err(format!(
            "threshold must be between 1 and {SHAMIR_MAX_SHARES}"
        )));
    }
    if shards.len() < threshold {
        return Err(val_err(format!(
            "need at least {threshold} shards to reconstruct, got {}",
            shards.len()
        )));
    }
    if shards.len() > SHAMIR_MAX_SHARES {
        return Err(val_err(format!(
            "too many shards supplied: {} > {SHAMIR_MAX_SHARES}",
            shards.len()
        )));
    }
    let mut raws = Vec::with_capacity(shards.len());
    let mut xs = Vec::with_capacity(shards.len());
    let mut payloads = Vec::with_capacity(shards.len());
    let mut seen = [false; 256];
    let mut share_len: Option<usize> = None;
    for raw in shards {
        let raw = raw.as_ref();
        if raw.len() < 2 {
            return Err(val_err("shard too short: expected x byte plus payload"));
        }
        let x = raw[0];
        if x == 0 {
            return Err(val_err("shard x-coordinate 0 is reserved and refused"));
        }
        if seen[usize::from(x)] {
            return Err(val_err("duplicate x-coordinate in provided shards"));
        }
        seen[usize::from(x)] = true;
        let payload = &raw[1..];
        match share_len {
            None => share_len = Some(payload.len()),
            Some(len) if len != payload.len() => {
                return Err(val_err("inconsistent shard sizes"));
            }
            Some(_) => {}
        }
        raws.push(raw);
        xs.push(x);
        payloads.push(payload);
    }
    Ok(ParsedShards { raws, xs, payloads })
}

fn interpolate(xs: &[u8], payloads: &[&[u8]]) -> Result<Vec<u8>, ShamirError> {
    let share_len = payloads[0].len();
    let mut out = vec![0u8; share_len];
    for (idx, out_byte) in out.iter_mut().enumerate() {
        let mut secret_byte = 0u8;
        for (i, &xi) in xs.iter().enumerate() {
            let mut num = 1u8;
            let mut den = 1u8;
            for (j, &xj) in xs.iter().enumerate() {
                if i == j {
                    continue;
                }
                num = gf_mul(num, xj);
                den = gf_mul(den, xi ^ xj);
            }
            let inv = gf_inv(den).ok_or_else(|| val_err("inverse of 0 does not exist"))?;
            let li = gf_mul(num, inv);
            secret_byte ^= gf_mul(payloads[i][idx], li);
        }
        *out_byte = secret_byte;
    }
    Ok(out)
}

/// Output of [`split_secret`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitResult {
    /// Generated shards (`x || payload`).
    pub shards: Vec<Vec<u8>>,
    /// Hex commitments, one per shard.
    pub commitments: Vec<String>,
    /// Total shard count.
    pub n: usize,
    /// Reconstruction threshold.
    pub k: usize,
    /// Format version (1).
    pub version: u32,
}

/// Splits `secret` into `threshold`-of-`shares` shards.
pub fn split_secret(
    secret: &[u8],
    threshold: usize,
    shares: usize,
) -> Result<SplitResult, ShamirError> {
    if secret.is_empty() {
        return Err(val_err("secret must not be empty"));
    }
    if !(1 <= threshold && threshold <= shares && shares <= SHAMIR_MAX_SHARES) {
        return Err(val_err(format!(
            "invalid parameters: require 1 <= threshold <= shares <= {SHAMIR_MAX_SHARES}"
        )));
    }
    let mut coeffs_per_byte: Vec<Vec<u8>> = Vec::with_capacity(secret.len());
    for &byte in secret {
        let mut coeffs = vec![0u8; threshold];
        coeffs[0] = byte;
        if threshold > 1 {
            let rnd = random_bytes(threshold - 1).map_err(|e| val_err(e.to_string()))?;
            coeffs[1..].copy_from_slice(&rnd);
        }
        coeffs_per_byte.push(coeffs);
    }
    let mut shards = Vec::with_capacity(shares);
    for x in 1..=shares {
        let x_byte = x as u8;
        let mut shard = vec![0u8; 1 + secret.len()];
        shard[0] = x_byte;
        for (i, coeffs) in coeffs_per_byte.iter().enumerate() {
            let mut y = coeffs[coeffs.len() - 1];
            for k in (0..coeffs.len() - 1).rev() {
                y = gf_mul(y, x_byte) ^ coeffs[k];
            }
            shard[i + 1] = y;
        }
        shards.push(shard);
    }
    let commitments = shards
        .iter()
        .map(|shard| shamir_commitment(shard))
        .collect();
    Ok(SplitResult {
        shards,
        commitments,
        n: shares,
        k: threshold,
        version: 1,
    })
}

/// Reconstructs a secret from shards.
pub fn combine_shards<S: AsRef<[u8]>>(
    shards: &[S],
    threshold: usize,
) -> Result<Vec<u8>, ShamirError> {
    let parsed = parse_shards(shards, threshold)?;
    interpolate(&parsed.xs, &parsed.payloads)
}

/// Returns `SHA-256("bubble-shamir-v1|" || shard)` hex.
#[must_use]
pub fn shamir_commitment(shard: &[u8]) -> String {
    let sum = Sha256::digest(concat_bytes(&[SHAMIR_COMMITMENT_DOMAIN.as_bytes(), shard]));
    bytes_to_hex(&sum)
}

/// Checks a shard against an expected hex digest in constant time.
#[must_use]
pub fn verify_shamir_commitment(shard: &[u8], expected: &str) -> bool {
    constant_time_equal(
        shamir_commitment(shard).as_bytes(),
        expected.to_lowercase().as_bytes(),
    )
}

/// Reconstructs only after matching each shard commitment.
pub fn combine_verified<S: AsRef<[u8]>, C: AsRef<str>>(
    shards: &[S],
    threshold: usize,
    commitments: &[C],
) -> Result<Vec<u8>, ShamirError> {
    let parsed = parse_shards(shards, threshold)?;
    if commitments.is_empty() {
        return Err(val_err("commitments must not be empty"));
    }
    for (i, raw) in parsed.raws.iter().enumerate() {
        let x = usize::from(parsed.xs[i]);
        if x > commitments.len() {
            return Err(val_err(format!(
                "shard {x} has no matching commitment at index {}",
                x - 1
            )));
        }
        let expected = commitments[x - 1].as_ref().to_lowercase();
        if !constant_time_equal(shamir_commitment(raw).as_bytes(), expected.as_bytes()) {
            return Err(val_err(format!("commitment mismatch for shard {x}")));
        }
    }
    interpolate(&parsed.xs, &parsed.payloads)
}
