// SPDX-License-Identifier: Apache-2.0
//! Era key derivation ported from `core/era_kdf.go` and `era_kdf.py`.
//!
//! HKDF-SHA256 over a caller-supplied secret with a five-field,
//! length-prefixed info string: suite_id, era, habitat_digest,
//! mlkem_ct_digest, purpose.

use std::collections::BTreeMap;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Derived era key length in bytes.
pub const KDF_KEY_LEN: usize = 32;
/// Per-field input cap: bounds HKDF memory use.
pub const KDF_MAX_FIELD: usize = 65536;
/// Era index ceiling.
pub const KDF_MAX_ERA: i64 = 1024;

/// Era-KDF refusals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KdfError {
    /// Era was negative.
    #[error("era must be non-negative, got {0}")]
    NegativeEra(i64),
    /// Era exceeded the ceiling.
    #[error("era must be <= {max}, got {era}")]
    EraTooLarge {
        /// Allowed ceiling.
        max: i64,
        /// Supplied era.
        era: i64,
    },
    /// One info field exceeded the per-field cap.
    #[error("KDF info field too large: {size} bytes (max {max})")]
    FieldTooLarge {
        /// Supplied field size.
        size: usize,
        /// Allowed field size.
        max: usize,
    },
    /// The habitat digest field was empty.
    #[error("habitat_digest must be non-empty")]
    EmptyHabitatDigest,
    /// The ML-KEM ciphertext digest field was empty.
    #[error("mlkem_ct_digest must be non-empty")]
    EmptyMlkemCtDigest,
    /// HKDF expand failed (unreachable for a 32-byte output).
    #[error("HKDF expand failed")]
    HkdfExpand,
}

fn check_era(era: i64) -> Result<(), KdfError> {
    if era < 0 {
        return Err(KdfError::NegativeEra(era));
    }
    if era > KDF_MAX_ERA {
        return Err(KdfError::EraTooLarge {
            max: KDF_MAX_ERA,
            era,
        });
    }
    Ok(())
}

fn check_field(value: &[u8]) -> Result<(), KdfError> {
    if value.len() > KDF_MAX_FIELD {
        return Err(KdfError::FieldTooLarge {
            size: value.len(),
            max: KDF_MAX_FIELD,
        });
    }
    Ok(())
}

/// Derives a 32-byte era key with the five-field length-prefixed HKDF-SHA256
/// info string.
pub fn derive_era_key(
    secret: &[u8],
    suite_id: &str,
    era: i64,
    habitat_digest: &[u8],
    mlkem_ct_digest: &[u8],
    purpose: &str,
) -> Result<Vec<u8>, KdfError> {
    check_era(era)?;
    if habitat_digest.is_empty() {
        return Err(KdfError::EmptyHabitatDigest);
    }
    if mlkem_ct_digest.is_empty() {
        return Err(KdfError::EmptyMlkemCtDigest);
    }
    let era_text = era.to_string();
    let fields: [&[u8]; 5] = [
        suite_id.as_bytes(),
        era_text.as_bytes(),
        habitat_digest,
        mlkem_ct_digest,
        purpose.as_bytes(),
    ];
    let mut info = Vec::new();
    for field in fields {
        check_field(field)?;
        info.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        info.extend_from_slice(field);
    }
    let hkdf = Hkdf::<Sha256>::new(None, secret);
    let mut out = vec![0u8; KDF_KEY_LEN];
    hkdf.expand(&info, &mut out)
        .map_err(|_| KdfError::HkdfExpand)?;
    Ok(out)
}

/// Advances a key with `HKDF(salt=prev, ikm=empty, info=purpose:era)`.
pub fn ratchet_step(prev: &[u8], era: i64, purpose: &str) -> Result<Vec<u8>, KdfError> {
    let purpose = if purpose.is_empty() { "era" } else { purpose };
    check_era(era)?;
    let info = format!("{purpose}:{era}");
    let hkdf = Hkdf::<Sha256>::new(Some(prev), &[]);
    let mut out = vec![0u8; KDF_KEY_LEN];
    hkdf.expand(info.as_bytes(), &mut out)
        .map_err(|_| KdfError::HkdfExpand)?;
    Ok(out)
}

/// Derives a forward chain beginning with [`derive_era_key`] and then
/// [`ratchet_step`] for each subsequent era.
pub fn era_key_chain(
    secret: &[u8],
    eras: &[i64],
    suite_id: &str,
    habitat_digest: &[u8],
    mlkem_ct_digest: &[u8],
    purpose: &str,
) -> Result<BTreeMap<i64, Vec<u8>>, KdfError> {
    let purpose = if purpose.is_empty() { "era" } else { purpose };
    let mut out = BTreeMap::new();
    let mut prev: Option<Vec<u8>> = None;
    for &era in eras {
        let key = match prev {
            None => derive_era_key(
                secret,
                suite_id,
                era,
                habitat_digest,
                mlkem_ct_digest,
                purpose,
            )?,
            Some(ref prior) => ratchet_step(prior, era, purpose)?,
        };
        prev = Some(key.clone());
        out.insert(era, key);
    }
    Ok(out)
}

/// Returns the lower-case SHA-256 hex digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let sum = Sha256::digest(data);
    crate::core::bytes::bytes_to_hex(&sum)
}
