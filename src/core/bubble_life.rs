// SPDX-License-Identifier: Apache-2.0
//! Bubble life-policy and epoch seal primitives ported from
//! `core/bubble_life.go`.
//!
//! AES-256-GCM seal/open with an epoch+habitat AAD and the forward-only HKDF
//! ratchet. The sealed blob layout is `nonce(12) || ciphertext || tag(16)`.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;

use crate::core::bytes::{concat_bytes, random_bytes, uint32_be, uint64_be};

/// HKDF label used by the epoch ratchet.
pub const LIFE_RATCHET_LABEL: &str = "bubble ratchet";
/// Key size in bytes.
pub const LIFE_KEY_BYTES: usize = 32;
/// Nonce size in bytes.
pub const LIFE_NONCE_BYTES: usize = 12;
/// Authentication tag size in bytes.
pub const LIFE_TAG_BYTES: usize = 16;
/// Maximum supported epoch.
pub const LIFE_MAX_EPOCH: i64 = 100_000;

/// Reports a Bubble life-policy or seal refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct LifeError {
    /// Human-readable refusal message.
    pub message: String,
}

impl LifeError {
    /// Constructs a life error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn life_err(message: impl Into<String>) -> LifeError {
    LifeError::new(message)
}

fn check_life_key(key: &[u8]) -> Result<(), LifeError> {
    if key.len() != LIFE_KEY_BYTES {
        return Err(life_err(format!("Key must be {LIFE_KEY_BYTES} bytes")));
    }
    Ok(())
}

type GcmNonce = Nonce<U12>;

fn gcm_nonce(bytes: &[u8]) -> Result<GcmNonce, ()> {
    let array: [u8; LIFE_NONCE_BYTES] = bytes.try_into().map_err(|_| ())?;
    Ok(GcmNonce::from(array))
}

/// AES-256-GCM encryption returning `ciphertext || tag`.
pub(crate) fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ()> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ())?;
    let nonce = gcm_nonce(nonce)?;
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ())
}

/// AES-256-GCM decryption of `ciphertext || tag`.
pub(crate) fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ()> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ())?;
    let nonce = gcm_nonce(nonce)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| ())
}

/// Advances the key for `epoch >= 2`.
pub fn ratchet(dek: &[u8], epoch: i64) -> Result<Vec<u8>, LifeError> {
    check_life_key(dek)?;
    if epoch < 2 {
        return Err(life_err("epoch must be an integer >= 2 for ratchet"));
    }
    if epoch > LIFE_MAX_EPOCH {
        return Err(life_err("epoch exceeds the supported maximum"));
    }
    let mut info = Vec::with_capacity(LIFE_RATCHET_LABEL.len() + 8);
    info.extend_from_slice(LIFE_RATCHET_LABEL.as_bytes());
    info.extend_from_slice(&uint64_be(epoch as u64));
    let hkdf = Hkdf::<Sha256>::new(None, dek);
    let mut out = vec![0u8; LIFE_KEY_BYTES];
    hkdf.expand(&info, &mut out)
        .map_err(|_| life_err("ratchet expansion failed"))?;
    Ok(out)
}

/// Returns the epoch key for `epoch >= 1`.
pub fn key_at(seed: &[u8], epoch: i64) -> Result<Vec<u8>, LifeError> {
    check_life_key(seed)?;
    if epoch < 1 {
        return Err(life_err("epoch must be an integer >= 1 for key_at"));
    }
    if epoch > LIFE_MAX_EPOCH {
        return Err(life_err("epoch exceeds the supported maximum"));
    }
    let mut key = seed.to_vec();
    if epoch == 1 {
        return Ok(key);
    }
    for e in 2..=epoch {
        key = ratchet(&key, e)?;
    }
    Ok(key)
}

fn make_aad(epoch: i64, habitat: &[u8]) -> Result<Vec<u8>, LifeError> {
    if !(1..=LIFE_MAX_EPOCH).contains(&epoch) {
        return Err(life_err(
            "epoch must be an integer in [1, MAX_EPOCH] for AAD",
        ));
    }
    if habitat.len() > u32::MAX as usize {
        return Err(life_err("habitat is too long for AAD"));
    }
    let len = u32::try_from(habitat.len()).unwrap_or(u32::MAX);
    Ok(concat_bytes(&[
        &uint64_be(epoch as u64),
        &uint32_be(len),
        habitat,
    ]))
}

/// Encrypts plaintext as `nonce(12) || ciphertext || tag(16)`.
pub fn seal(
    key: &[u8],
    plaintext: &[u8],
    epoch: i64,
    habitat: &[u8],
) -> Result<Vec<u8>, LifeError> {
    check_life_key(key)?;
    let aad = make_aad(epoch, habitat)?;
    let nonce = random_bytes(LIFE_NONCE_BYTES).map_err(|e| life_err(e.to_string()))?;
    let ciphertext = aes_gcm_encrypt(key, &nonce, plaintext, &aad)
        .map_err(|()| life_err("encryption failed"))?;
    let mut out = Vec::with_capacity(LIFE_NONCE_BYTES + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a seal blob for `epoch` and `habitat`.
pub fn open(key: &[u8], blob: &[u8], epoch: i64, habitat: &[u8]) -> Result<Vec<u8>, LifeError> {
    check_life_key(key)?;
    if blob.len() < LIFE_NONCE_BYTES + LIFE_TAG_BYTES {
        return Err(life_err("blob is too short"));
    }
    let aad = make_aad(epoch, habitat)?;
    let nonce = &blob[..LIFE_NONCE_BYTES];
    let ciphertext = &blob[LIFE_NONCE_BYTES..];
    aes_gcm_decrypt(key, nonce, ciphertext, &aad).map_err(|()| life_err("decryption failed"))
}

/// The Python reference's death/dormancy policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifePolicy {
    /// Policy name: `death` or `dormancy`.
    pub name: String,
    /// Days before a blob is considered stale.
    pub stale_after_days: i64,
    /// Optional days before a blob is considered destroyed.
    pub destroy_after_days: Option<i64>,
    /// Whether past epochs remain readable.
    pub retains_past: bool,
}

/// Validates a policy.
pub fn make_policy(policy: LifePolicy) -> Result<LifePolicy, LifeError> {
    if policy.name != "death" && policy.name != "dormancy" {
        return Err(life_err("unknown policy"));
    }
    if policy.stale_after_days < 0 {
        return Err(life_err("stale_after_days must be a non-negative integer"));
    }
    if let Some(destroy) = policy.destroy_after_days {
        if destroy < 0 {
            return Err(life_err(
                "destroy_after_days must be a non-negative integer",
            ));
        }
        if destroy < policy.stale_after_days {
            return Err(life_err("destroy_after_days must be >= stale_after_days"));
        }
    } else if policy.name == "dormancy" {
        return Err(life_err("dormancy requires destroy_after_days"));
    }
    if policy.name == "death" && policy.retains_past {
        return Err(life_err("death policy cannot retain past epochs"));
    }
    Ok(policy)
}

/// Builds a death policy (the caller supplies `stale_after_days`).
pub fn death_policy(stale_after_days: i64) -> Result<LifePolicy, LifeError> {
    if stale_after_days < 0 {
        return Err(life_err("stale_after_days must be a non-negative integer"));
    }
    make_policy(LifePolicy {
        name: "death".to_owned(),
        stale_after_days,
        destroy_after_days: Some(stale_after_days),
        retains_past: false,
    })
}

/// Builds a dormancy policy.
pub fn dormancy_policy(
    stale_after_days: i64,
    destroy_after_days: i64,
) -> Result<LifePolicy, LifeError> {
    if stale_after_days < 0 || destroy_after_days < 0 {
        return Err(life_err("day counts must be non-negative"));
    }
    if destroy_after_days < stale_after_days {
        return Err(life_err("destroy_after_days must be >= stale_after_days"));
    }
    make_policy(LifePolicy {
        name: "dormancy".to_owned(),
        stale_after_days,
        destroy_after_days: Some(destroy_after_days),
        retains_past: true,
    })
}

/// Returns `alive`, `starving` or `dead`.
pub fn life_health(policy: &LifePolicy, days_idle: i64) -> Result<String, LifeError> {
    if days_idle < 0 {
        return Err(life_err("days_idle cannot be negative"));
    }
    match policy.name.as_str() {
        "death" => {
            if days_idle <= policy.stale_after_days {
                Ok("alive".to_owned())
            } else {
                Ok("dead".to_owned())
            }
        }
        "dormancy" => {
            if days_idle <= policy.stale_after_days {
                return Ok("alive".to_owned());
            }
            let Some(destroy) = policy.destroy_after_days else {
                return Err(life_err("dormancy requires destroy_after_days"));
            };
            if days_idle <= destroy {
                Ok("starving".to_owned())
            } else {
                Ok("dead".to_owned())
            }
        }
        _ => Err(life_err("unknown policy")),
    }
}

/// Reports whether a blob at `blob_epoch` remains openable.
pub fn life_openable(
    policy: &LifePolicy,
    blob_epoch: i64,
    current_epoch: i64,
    days_idle: i64,
) -> Result<bool, LifeError> {
    if !(1..=LIFE_MAX_EPOCH).contains(&blob_epoch) || !(1..=LIFE_MAX_EPOCH).contains(&current_epoch)
    {
        return Err(life_err(
            "epoch arguments must be integers in [1, MAX_EPOCH]",
        ));
    }
    if blob_epoch > current_epoch {
        return Ok(false);
    }
    let state = life_health(policy, days_idle)?;
    if state == "dead" {
        return Ok(false);
    }
    if policy.name == "death" {
        return Ok(blob_epoch == current_epoch);
    }
    if policy.name == "dormancy" {
        let Some(destroy) = policy.destroy_after_days else {
            return Ok(false);
        };
        return Ok(current_epoch - blob_epoch <= destroy);
    }
    Err(life_err("unknown policy"))
}

/// Returns the next epoch, refusing past `MAX_EPOCH`.
pub fn advance(current_epoch: i64) -> Result<i64, LifeError> {
    if current_epoch < 1 {
        return Err(life_err("current_epoch must be a positive integer"));
    }
    if current_epoch >= LIFE_MAX_EPOCH {
        return Err(life_err("current_epoch cannot advance past MAX_EPOCH"));
    }
    Ok(current_epoch + 1)
}
