// SPDX-License-Identifier: Apache-2.0
//! Threshold root custody ported from `core/era_custody.go`.
//!
//! A 32-byte era root seed is split into k-of-n shards and reconstructed only
//! inside a short-lived custody context.

use std::fmt;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::bubble_life::{self, LifeError};
use crate::core::bytes::{
    bytes_to_hex, concat_bytes, constant_time_equal, hex_to_bytes, zeroize_bytes,
};
use crate::core::canon::{Object, Value};
use crate::core::era_kdf::{self, KdfError};
use crate::core::shamir_split::{combine_verified, split_secret, ShamirError};

/// Root seed length in bytes.
pub const CUSTODY_SEED_LEN: usize = 32;
/// Custody metadata format version.
pub const CUSTODY_VERSION: i64 = 1;
/// Domain separator for the root commitment.
pub const CUSTODY_ROOT_DOMAIN: &str = "bubble-era-root-v1|";
/// Minimum threshold/shares.
pub const CUSTODY_MIN_SHARES: usize = 1;
/// Maximum shares.
pub const CUSTODY_MAX_SHARES: usize = 255;

/// Root-custody refusals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CustodyError {
    /// Invalid custody metadata or shards.
    #[error("{0}")]
    Validation(String),
    /// Use of a closed root-custody context.
    #[error("{0}")]
    Closed(String),
    /// Bubble life refusal surfaced by the custody context.
    #[error(transparent)]
    Life(#[from] LifeError),
    /// Era-KDF refusal surfaced by the custody context.
    #[error(transparent)]
    Kdf(#[from] KdfError),
}

impl CustodyError {
    fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }

    fn closed(message: impl Into<String>) -> Self {
        Self::Closed(message.into())
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> String {
        self.to_string()
    }
}

impl From<ShamirError> for CustodyError {
    fn from(error: ShamirError) -> Self {
        Self::Validation(error.message().to_owned())
    }
}

/// The validated root-custody metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyMetadata {
    /// Format version (must be 1).
    pub version: i64,
    /// Reconstruction threshold.
    pub k: usize,
    /// Total shares.
    pub n: usize,
    /// Hex commitments, one per shard.
    pub commitments: Vec<String>,
    /// Hex root commitment.
    pub root_commitment: String,
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn int_from_value(value: &Value) -> Option<i64> {
    match value {
        Value::Int(n) => Some(*n),
        Value::BigInt(n) => i64::try_from(n).ok(),
        Value::Float(f) => {
            let v = f.0;
            if !v.is_finite() || v.fract() != 0.0 || v < i64::MIN as f64 || v > i64::MAX as f64 {
                None
            } else {
                Some(v as i64)
            }
        }
        _ => None,
    }
}

fn root_commitment(seed: &[u8], version: i64, k: usize, n: usize) -> Vec<u8> {
    let header = [version as u8, k as u8, n as u8];
    let preimage = concat_bytes(&[CUSTODY_ROOT_DOMAIN.as_bytes(), &header, seed]);
    Sha256::digest(&preimage).to_vec()
}

struct RawMetadata {
    version: i64,
    k: i64,
    n: i64,
    commitments: Vec<String>,
    root_commitment: String,
}

fn validate_raw(raw: RawMetadata) -> Result<CustodyMetadata, CustodyError> {
    if raw.version != CUSTODY_VERSION {
        return Err(CustodyError::validation(format!(
            "unsupported custody version: {}",
            raw.version
        )));
    }
    if !(CUSTODY_MIN_SHARES as i64 <= raw.k && raw.k <= raw.n && raw.n <= CUSTODY_MAX_SHARES as i64)
    {
        return Err(CustodyError::validation("metadata k/n out of range"));
    }
    if raw.commitments.is_empty() {
        return Err(CustodyError::validation(
            "metadata commitments must be a non-empty list",
        ));
    }
    let n = usize::try_from(raw.n)
        .map_err(|_| CustodyError::validation("metadata k/n out of range"))?;
    if raw.commitments.len() != n {
        return Err(CustodyError::validation(
            "metadata commitments length must equal n",
        ));
    }
    for commitment in &raw.commitments {
        if !is_hex64(commitment) {
            return Err(CustodyError::validation(
                "metadata commitments must be 64-character hex strings",
            ));
        }
    }
    if !is_hex64(&raw.root_commitment) {
        return Err(CustodyError::validation(
            "metadata root_commitment must be a 64-character hex string",
        ));
    }
    let k = usize::try_from(raw.k)
        .map_err(|_| CustodyError::validation("metadata k/n out of range"))?;
    Ok(CustodyMetadata {
        version: raw.version,
        k,
        n,
        commitments: raw.commitments,
        root_commitment: raw.root_commitment,
    })
}

/// Validates a custody metadata struct.
pub fn validate_metadata(meta: CustodyMetadata) -> Result<CustodyMetadata, CustodyError> {
    let k = i64::try_from(meta.k).unwrap_or(i64::MAX);
    let n = i64::try_from(meta.n).unwrap_or(i64::MAX);
    let validated = validate_raw(RawMetadata {
        version: meta.version,
        k,
        n,
        commitments: meta.commitments,
        root_commitment: meta.root_commitment,
    })?;
    Ok(validated)
}

/// Validates the JSON-object metadata shape used by Python/Go fixtures.
pub fn validate_metadata_object(obj: &Object) -> Result<CustodyMetadata, CustodyError> {
    const REQUIRED: [&str; 5] = ["version", "k", "n", "commitments", "root_commitment"];
    let missing: Vec<&str> = REQUIRED
        .iter()
        .copied()
        .filter(|key| !obj.contains_key(*key))
        .collect();
    if !missing.is_empty() {
        return Err(CustodyError::validation(format!(
            "metadata missing keys: [{}]",
            missing.join(", ")
        )));
    }
    let version = obj.get("version").and_then(int_from_value);
    let k = obj.get("k").and_then(int_from_value);
    let n = obj.get("n").and_then(int_from_value);
    let (Some(version), Some(k), Some(n)) = (version, k, n) else {
        return Err(CustodyError::validation(
            "metadata version, k and n must be integers",
        ));
    };
    let Some(Value::Array(raw_commitments)) = obj.get("commitments") else {
        return Err(CustodyError::validation(
            "metadata commitments must be a non-empty list",
        ));
    };
    let mut commitments = Vec::with_capacity(raw_commitments.len());
    for item in raw_commitments {
        let Value::Str(text) = item else {
            return Err(CustodyError::validation(
                "metadata commitments must be 64-character hex strings",
            ));
        };
        commitments.push(text.clone());
    }
    let Some(Value::Str(root)) = obj.get("root_commitment") else {
        return Err(CustodyError::validation(
            "metadata root_commitment must be a 64-character hex string",
        ));
    };
    validate_raw(RawMetadata {
        version,
        k,
        n,
        commitments,
        root_commitment: root.clone(),
    })
}

/// Output of [`split_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitRootResult {
    /// Generated shards.
    pub shards: Vec<Vec<u8>>,
    /// Hex commitments, one per shard.
    pub commitments: Vec<String>,
    /// Reconstruction threshold.
    pub k: usize,
    /// Total shares.
    pub n: usize,
    /// Metadata format version.
    pub version: i64,
    /// Hex root commitment.
    pub root_commitment: String,
    /// Validated metadata.
    pub metadata: CustodyMetadata,
}

/// Splits a 32-byte root seed.
pub fn split_root(
    seed: &[u8],
    threshold: i64,
    shares: i64,
) -> Result<SplitRootResult, CustodyError> {
    if seed.len() != CUSTODY_SEED_LEN {
        return Err(CustodyError::validation("seed must be exactly 32 bytes"));
    }
    if !(CUSTODY_MIN_SHARES as i64 <= threshold
        && threshold <= shares
        && shares <= CUSTODY_MAX_SHARES as i64)
    {
        return Err(CustodyError::validation(
            "require 1 <= threshold <= shares <= 255",
        ));
    }
    let threshold_usize = usize::try_from(threshold)
        .map_err(|_| CustodyError::validation("require 1 <= threshold <= shares <= 255"))?;
    let shares_usize = usize::try_from(shares)
        .map_err(|_| CustodyError::validation("require 1 <= threshold <= shares <= 255"))?;
    let parts = split_secret(seed, threshold_usize, shares_usize)?;
    let commit = root_commitment(seed, CUSTODY_VERSION, threshold_usize, shares_usize);
    let hex_commit = bytes_to_hex(&commit);
    let metadata = CustodyMetadata {
        version: CUSTODY_VERSION,
        k: threshold_usize,
        n: shares_usize,
        commitments: parts.commitments.clone(),
        root_commitment: hex_commit.clone(),
    };
    Ok(SplitRootResult {
        shards: parts.shards,
        commitments: parts.commitments,
        k: threshold_usize,
        n: shares_usize,
        version: CUSTODY_VERSION,
        root_commitment: hex_commit,
        metadata,
    })
}

/// Reconstructs and checks the 32-byte root.
pub fn reconstruct_root(
    shards: &[Vec<u8>],
    metadata: &CustodyMetadata,
) -> Result<Vec<u8>, CustodyError> {
    let meta = validate_metadata(metadata.clone())?;
    let raw = combine_verified(shards, meta.k, &meta.commitments)?;
    if raw.len() != CUSTODY_SEED_LEN {
        return Err(CustodyError::validation(
            "reconstructed seed has the wrong length",
        ));
    }
    let commit = root_commitment(&raw, meta.version, meta.k, meta.n);
    let expected = hex_to_bytes(&meta.root_commitment.to_lowercase()).map_err(|_| {
        CustodyError::validation("metadata root_commitment must be a 64-character hex string")
    })?;
    if !constant_time_equal(&commit, &expected) {
        return Err(CustodyError::validation("root commitment mismatch"));
    }
    Ok(raw)
}

/// A short-lived root reconstruction context.
pub struct RootCustody {
    shards: Vec<Vec<u8>>,
    metadata: CustodyMetadata,
    buffer: Option<Vec<u8>>,
    active: bool,
    closed: bool,
}

impl fmt::Display for RootCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RootCustody(active={}, closed={}, root=<redacted>)",
            self.active, self.closed
        )
    }
}

impl RootCustody {
    /// Stores shards and metadata; [`RootCustody::enter`] reconstructs.
    #[must_use]
    pub fn new(shards: &[Vec<u8>], metadata: CustodyMetadata) -> Self {
        Self {
            shards: shards.to_vec(),
            metadata,
            buffer: None,
            active: false,
            closed: false,
        }
    }

    /// Opens the custody context and reconstructs the root.
    pub fn enter(&mut self) -> Result<(), CustodyError> {
        if self.closed || self.active {
            return Err(CustodyError::closed(
                "custody context is closed or already active",
            ));
        }
        self.active = true;
        match reconstruct_root(&self.shards, &self.metadata) {
            Ok(root) => {
                self.buffer = Some(root);
                Ok(())
            }
            Err(err) => {
                self.active = false;
                self.closed = true;
                self.buffer = None;
                Err(err)
            }
        }
    }

    /// Wipes and closes the context.
    pub fn exit(&mut self) {
        if let Some(buffer) = self.buffer.as_mut() {
            zeroize_bytes(buffer);
        }
        self.active = false;
        self.closed = true;
    }

    fn require_open(&self) -> Result<&[u8], CustodyError> {
        if self.closed || !self.active {
            return Err(CustodyError::closed("custody context is not open"));
        }
        match self.buffer.as_deref() {
            Some(buffer) => Ok(buffer),
            None => Err(CustodyError::closed("custody context is not open")),
        }
    }

    /// Returns the root-derived key for an epoch.
    pub fn key_at(&self, era: i64) -> Result<Vec<u8>, CustodyError> {
        let root = self.require_open()?;
        Ok(bubble_life::key_at(root, era)?)
    }

    /// Derives an era key under the open root.
    pub fn derive_era_key(
        &self,
        suite_id: &str,
        era: i64,
        habitat_digest: &[u8],
        mlkem_ct_digest: &[u8],
        purpose: &str,
    ) -> Result<Vec<u8>, CustodyError> {
        let root = self.require_open()?;
        Ok(era_kdf::derive_era_key(
            root,
            suite_id,
            era,
            habitat_digest,
            mlkem_ct_digest,
            purpose,
        )?)
    }

    /// Sealing under a root-derived key is refused in v1.0.0.
    pub fn seal(
        &self,
        _plaintext: &[u8],
        _era: i64,
        _habitat: &[u8],
    ) -> Result<Vec<u8>, CustodyError> {
        self.require_open()?;
        Err(CustodyError::validation(
            "sealing under a root-derived key was removed in v1.0.0 (updated 2026-12-22); use EpochStore.create() and bubble_life.seal()",
        ))
    }

    /// Opens a blob using a root-derived epoch key.
    pub fn open(&self, blob: &[u8], era: i64, habitat: &[u8]) -> Result<Vec<u8>, CustodyError> {
        let key = self.key_at(era)?;
        Ok(bubble_life::open(&key, blob, era, habitat)?)
    }
}

/// Runs `callback` inside an open custody context.
pub fn with_custody<T, F>(
    shards: &[Vec<u8>],
    metadata: CustodyMetadata,
    callback: F,
) -> Result<T, CustodyError>
where
    F: FnOnce(&RootCustody) -> Result<T, CustodyError>,
{
    let mut custody = RootCustody::new(shards, metadata);
    custody.enter()?;
    let result = callback(&custody);
    custody.exit();
    result
}
