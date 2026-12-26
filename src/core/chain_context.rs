// SPDX-License-Identifier: Apache-2.0
//! Habitat digest factories ported from `core/chain_context.go` and
//! `chain_context.py`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::bytes::{concat_bytes, uint64_be};

/// Domain tags reserved by other habitat factories.
pub const RESERVED_GENESIS_IDS: [&str; 2] = ["evm", "named"];

/// Chain-context refusals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChainContextError {
    /// EVM chain id was zero.
    #[error("chain_id must be a positive integer, got {0}")]
    InvalidChainId(u64),
    /// EVM name was empty or contained a NUL byte.
    #[error("name must be a non-empty string without null bytes")]
    InvalidEvmName,
    /// Genesis id was empty.
    #[error("genesis_id must be a non-empty string")]
    EmptyGenesisId,
    /// Genesis id contained a NUL byte.
    #[error(
        "genesis_id must not contain null bytes; the null byte is used as a separator in the preimage and its presence would undermine the collision-resistance argument"
    )]
    GenesisIdContainsNul,
    /// Genesis id was a reserved domain tag.
    #[error("genesis_id {0:?} is reserved as a domain tag by another factory")]
    ReservedGenesisId(String),
    /// Base64 genesis hash could not be decoded strictly.
    #[error("genesis_hash_b64 is not valid base64: {0}")]
    InvalidGenesisHashBase64(String),
    /// Decoded genesis hash was not 32 bytes.
    #[error("genesis hash must decode to 32 bytes, got {0}")]
    WrongGenesisHashLength(usize),
    /// Named canonical name was empty.
    #[error("canonical_name must be a non-empty string")]
    EmptyCanonicalName,
    /// Named canonical name contained a NUL byte.
    #[error("canonical_name must not contain null bytes")]
    CanonicalNameContainsNul,
}

fn contains_nul(s: &str) -> bool {
    s.as_bytes().contains(&0)
}

/// Binds an EVM chain by EIP-155 `chain_id`.
pub fn make_habitat_digest_evm(chain_id: u64, name: &str) -> Result<Vec<u8>, ChainContextError> {
    if chain_id == 0 {
        return Err(ChainContextError::InvalidChainId(chain_id));
    }
    if name.is_empty() || contains_nul(name) {
        return Err(ChainContextError::InvalidEvmName);
    }
    let preimage = concat_bytes(&[b"evm\x00", &uint64_be(chain_id), &[0], name.as_bytes()]);
    Ok(Sha256::digest(&preimage).to_vec())
}

/// Hashes `genesis_id || 0x00 || raw genesis hash`.
pub fn make_habitat_digest(
    genesis_id: &str,
    genesis_hash_b64: &str,
) -> Result<Vec<u8>, ChainContextError> {
    if genesis_id.is_empty() {
        return Err(ChainContextError::EmptyGenesisId);
    }
    if contains_nul(genesis_id) {
        return Err(ChainContextError::GenesisIdContainsNul);
    }
    if RESERVED_GENESIS_IDS.contains(&genesis_id) {
        return Err(ChainContextError::ReservedGenesisId(genesis_id.to_owned()));
    }
    if genesis_hash_b64.is_empty() {
        return Err(ChainContextError::InvalidGenesisHashBase64(
            "empty input".to_owned(),
        ));
    }
    let raw = STANDARD
        .decode(genesis_hash_b64)
        .map_err(|e| ChainContextError::InvalidGenesisHashBase64(e.to_string()))?;
    if raw.len() != 32 {
        return Err(ChainContextError::WrongGenesisHashLength(raw.len()));
    }
    let preimage = concat_bytes(&[genesis_id.as_bytes(), &[0], &raw]);
    Ok(Sha256::digest(&preimage).to_vec())
}

/// Hashes `named || 0x00 || canonicalName`.
pub fn make_habitat_digest_named(canonical_name: &str) -> Result<Vec<u8>, ChainContextError> {
    if canonical_name.is_empty() {
        return Err(ChainContextError::EmptyCanonicalName);
    }
    if contains_nul(canonical_name) {
        return Err(ChainContextError::CanonicalNameContainsNul);
    }
    let preimage = concat_bytes(&[b"named\x00", canonical_name.as_bytes()]);
    Ok(Sha256::digest(&preimage).to_vec())
}
