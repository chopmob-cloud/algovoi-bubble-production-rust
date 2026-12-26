// SPDX-License-Identifier: Apache-2.0
//! Era verify front door ported from `core/era_verify.go`.
//!
//! Seal under an era key held in an [`EpochStore`], open while the era is
//! present, shred the era, and refuse the same seal afterwards.

use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::bubble_life::{self, LifeError, LIFE_MAX_EPOCH, LIFE_NONCE_BYTES, LIFE_TAG_BYTES};
use crate::core::bytes::{bytes_to_hex, hex_to_bytes};
use crate::core::canon::{self, Object, Value};
use crate::core::chain_context::make_habitat_digest_evm;
use crate::core::epoch_store::{EpochStore, StoreError};

/// Seal record format identifier.
pub const ERA_VERIFY_FORMAT: &str = "bubble-era-seal-v1";
/// Demo era used by the lifecycle checks.
pub const ERA_DEMO_ERA: i64 = 7;
/// Demo plaintext sealed under era 7.
pub const ERA_DEMO_MESSAGE: &[u8] =
    b"this message is sealed under era 7 and dies when era 7 is shredded";

/// Returns the demo vault key derived from the reference domain string.
#[must_use]
pub fn era_demo_vault_key() -> Vec<u8> {
    Sha256::digest(b"bubble-era-verify-demo-vault-key").to_vec()
}

/// Returns the demo SEPOLIA habitat digest.
#[must_use]
pub fn era_demo_habitat() -> Vec<u8> {
    make_habitat_digest_evm(11_155_111, "sepolia").expect("demo habitat digest is valid")
}

/// Reports a seal record or vault-key refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct EraVerifyError {
    /// Human-readable refusal message.
    pub message: String,
}

impl EraVerifyError {
    /// Constructs an era-verify error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn era_verify_err(message: impl Into<String>) -> EraVerifyError {
    EraVerifyError::new(message)
}

/// Errors surfaced by verification and shred operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerifyError {
    /// Record or vault-key validation refusal.
    #[error(transparent)]
    Verify(#[from] EraVerifyError),
    /// Epoch-store refusal.
    #[error(transparent)]
    Store(#[from] StoreError),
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

fn is_hex_even(value: Option<&Value>, length: usize) -> Option<String> {
    let Some(Value::Str(text)) = value else {
        return None;
    };
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    if length != 0 && text.len() != length {
        return None;
    }
    if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(text.clone())
}

fn check_era_value(name: &str, value: Option<&Value>) -> Result<i64, EraVerifyError> {
    let Some(number) = value.and_then(int_from_value) else {
        return Err(era_verify_err(format!("{name} must be an integer")));
    };
    if !(1..=LIFE_MAX_EPOCH).contains(&number) {
        return Err(era_verify_err(format!(
            "{name} must be in [1, {LIFE_MAX_EPOCH}]"
        )));
    }
    Ok(number)
}

fn decode_base64_strict(text: &str) -> Result<Vec<u8>, EraVerifyError> {
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return Err(era_verify_err("blob must be valid base64"));
    }
    let allowed = text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'=');
    if !allowed {
        return Err(era_verify_err("blob must be valid base64"));
    }
    let raw = STANDARD
        .decode(text)
        .map_err(|_| era_verify_err("blob must be valid base64"))?;
    if STANDARD.encode(&raw) != text {
        return Err(era_verify_err("blob must be valid base64"));
    }
    Ok(raw)
}

/// A validated seal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRecord {
    /// Era number.
    pub era: i64,
    /// Epoch number.
    pub epoch: i64,
    /// Habitat digest bytes.
    pub habitat: Vec<u8>,
    /// Sealed blob bytes.
    pub blob: Vec<u8>,
    /// Lower-case expected plaintext digest.
    pub expected: String,
}

fn value_display(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "<nil>".to_owned(),
        Some(Value::Str(text)) => text.clone(),
        Some(other) => canon::dumps(other).unwrap_or_else(|_| "<invalid>".to_owned()),
    }
}

/// Validates a seal record JSON value.
pub fn parse_record_value(record: &Value) -> Result<ParsedRecord, EraVerifyError> {
    let Value::Object(obj) = record else {
        return Err(era_verify_err("seal record must be a JSON object"));
    };
    parse_record(obj)
}

/// Validates a seal record object.
pub fn parse_record(record: &Object) -> Result<ParsedRecord, EraVerifyError> {
    let format = record.get("format");
    match format {
        Some(Value::Str(text)) if text == ERA_VERIFY_FORMAT => {}
        _ => {
            return Err(era_verify_err(format!(
                "unsupported seal format: {}",
                value_display(format)
            )));
        }
    }
    let era = check_era_value("era", record.get("era"))?;
    let epoch = check_era_value("epoch", record.get("epoch"))?;
    let Some(habitat_hex) = is_hex_even(record.get("habitat"), 0) else {
        return Err(era_verify_err("habitat must be an even-length hex string"));
    };
    let habitat = hex_to_bytes(&habitat_hex)
        .map_err(|_| era_verify_err("habitat must be an even-length hex string"))?;
    let Some(Value::Str(blob_text)) = record.get("blob") else {
        return Err(era_verify_err("blob must be a non-empty base64 string"));
    };
    if blob_text.is_empty() {
        return Err(era_verify_err("blob must be a non-empty base64 string"));
    }
    let blob = decode_base64_strict(blob_text)?;
    if blob.len() < LIFE_NONCE_BYTES + LIFE_TAG_BYTES {
        return Err(era_verify_err("blob is too short"));
    }
    let Some(expected) = is_hex_even(record.get("plaintext_sha256"), 64) else {
        return Err(era_verify_err("plaintext_sha256 must be 64 hex characters"));
    };
    Ok(ParsedRecord {
        era,
        epoch,
        habitat,
        blob,
        expected: expected.to_lowercase(),
    })
}

fn vault_key_or_throw(value: &[u8]) -> Result<(), EraVerifyError> {
    if value.len() != 32 {
        return Err(era_verify_err("vault key must be exactly 32 bytes"));
    }
    Ok(())
}

/// The status of a seal verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    /// `OPENED` or `REFUSED`.
    pub status: String,
    /// Human-readable reason.
    pub reason: String,
    /// Era number.
    pub era: i64,
}

/// Attempts to open a seal from the store.
pub fn verify_seal(
    record: &Object,
    store_root: &str,
    vault_key: Option<&[u8]>,
    window: i64,
) -> Result<VerifyResult, VerifyError> {
    let default_key = era_demo_vault_key();
    let vault = vault_key.unwrap_or(&default_key);
    vault_key_or_throw(vault)?;
    let window = if window == 0 { 1 } else { window };
    let parsed = parse_record(record)?;
    let mut store = EpochStore::new(store_root, window)?;
    let key = match store.get(parsed.era, vault, Some(parsed.epoch)) {
        Ok(key) => key,
        Err(error) => {
            return Ok(VerifyResult {
                status: "REFUSED".to_owned(),
                reason: error.message,
                era: parsed.era,
            });
        }
    };
    let plain = match bubble_life::open(&key, &parsed.blob, parsed.epoch, &parsed.habitat) {
        Ok(plain) => plain,
        Err(error) => {
            return Ok(VerifyResult {
                status: "REFUSED".to_owned(),
                reason: error.message,
                era: parsed.era,
            });
        }
    };
    let actual = bytes_to_hex(&Sha256::digest(&plain));
    if actual != parsed.expected {
        return Ok(VerifyResult {
            status: "REFUSED".to_owned(),
            reason: "plaintext digest mismatch".to_owned(),
            era: parsed.era,
        });
    }
    Ok(VerifyResult {
        status: "OPENED".to_owned(),
        reason: "era key present and message recovered".to_owned(),
        era: parsed.era,
    })
}

/// Prunes the store so `era` is destroyed.
pub fn shred_era(
    store_root: &str,
    era: i64,
    vault_key: Option<&[u8]>,
    window: i64,
) -> Result<Vec<u64>, VerifyError> {
    if !(1..=LIFE_MAX_EPOCH).contains(&era) {
        return Err(VerifyError::Verify(era_verify_err(format!(
            "era must be in [1, {LIFE_MAX_EPOCH}]"
        ))));
    }
    let default_key = era_demo_vault_key();
    let vault = vault_key.unwrap_or(&default_key);
    vault_key_or_throw(vault)?;
    let window = if window == 0 { 1 } else { window };
    let mut store = EpochStore::new(store_root, window)?;
    Ok(store.prune(era + window + 1, vault)?)
}

/// Builds a seal record object.
pub fn make_demo_seal(
    store_root: &str,
    era: i64,
    message: Option<&[u8]>,
    vault_key: Option<&[u8]>,
) -> Result<Object, EraVerifyError> {
    let era = if era == 0 { ERA_DEMO_ERA } else { era };
    if !(1..=LIFE_MAX_EPOCH).contains(&era) {
        return Err(era_verify_err(format!(
            "era must be in [1, {LIFE_MAX_EPOCH}]"
        )));
    }
    let message = match message {
        None => ERA_DEMO_MESSAGE,
        Some(bytes) => {
            if bytes.is_empty() {
                return Err(era_verify_err("message must be non-empty bytes"));
            }
            bytes
        }
    };
    let default_key = era_demo_vault_key();
    let vault = vault_key.unwrap_or(&default_key);
    vault_key_or_throw(vault)?;
    let mut store =
        EpochStore::new(store_root, 1).map_err(|error| era_verify_err(error.message))?;
    let key = store
        .create(era, vault)
        .map_err(|error| era_verify_err(error.message))?;
    let blob = bubble_life::seal(&key, message, era, &era_demo_habitat())
        .map_err(|error: LifeError| era_verify_err(error.message))?;
    let mut record = Object::new();
    record.insert(
        "format".to_owned(),
        Value::Str(ERA_VERIFY_FORMAT.to_owned()),
    );
    record.insert("era".to_owned(), Value::Int(era));
    record.insert("epoch".to_owned(), Value::Int(era));
    record.insert(
        "habitat".to_owned(),
        Value::Str(bytes_to_hex(&era_demo_habitat())),
    );
    record.insert("blob".to_owned(), Value::Str(STANDARD.encode(&blob)));
    record.insert(
        "plaintext_sha256".to_owned(),
        Value::Str(bytes_to_hex(&Sha256::digest(message))),
    );
    Ok(record)
}

/// Captures the four lifecycle checks.
#[derive(Debug, Clone, PartialEq)]
pub struct DemoResult {
    /// Generated seal record.
    pub record: Object,
    /// Verification before shredding.
    pub before: VerifyResult,
    /// Eras destroyed by the shred.
    pub destroyed: Vec<u64>,
    /// Verification after shredding.
    pub after: VerifyResult,
    /// Named lifecycle checks.
    pub checks: Vec<(String, bool)>,
}

/// Runs the ERA lifecycle demo.
pub fn run_demo(store_root: &str) -> Result<DemoResult, VerifyError> {
    let record = make_demo_seal(store_root, ERA_DEMO_ERA, None, None)?;
    let before = verify_seal(&record, store_root, None, 0)?;
    let record_era = record.get("era").and_then(int_from_value).unwrap_or(0);
    let destroyed = shred_era(store_root, record_era, None, 0)?;
    let after = verify_seal(&record, store_root, None, 0)?;
    let listed = destroyed.contains(&(record_era as u64));
    let checks = vec![
        (
            "message opened before shred".to_owned(),
            before.status == "OPENED",
        ),
        ("era listed as destroyed".to_owned(), listed),
        (
            "message refused after shred".to_owned(),
            after.status == "REFUSED",
        ),
        (
            "refusal names the destroyed era".to_owned(),
            after.reason.to_lowercase().contains("destroyed"),
        ),
    ];
    Ok(DemoResult {
        record,
        before,
        destroyed,
        after,
        checks,
    })
}

/// Reads a 64-hex vault key file.
pub fn load_vault_key(file_path: &str) -> Result<Vec<u8>, EraVerifyError> {
    let raw = fs::read_to_string(file_path)
        .map_err(|_| era_verify_err("vault key file must contain exactly 64 hex characters"))?;
    let text = raw.trim();
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(era_verify_err(
            "vault key file must contain exactly 64 hex characters",
        ));
    }
    hex_to_bytes(text)
        .map_err(|_| era_verify_err("vault key file must contain exactly 64 hex characters"))
}
