// SPDX-License-Identifier: Apache-2.0
//! Isolated ceremony worker (stdin JSON, stdout JSON), ported from
//! `ceremony_worker.go` with the TypeScript/Python references consulted.
//!
//! The worker reconstructs the root only for the duration of one requested
//! operation, never accepts a root-return action, and returns only scoped
//! material. Software memory wiping is best effort; this is not HSM
//! equivalence.

use std::io::{Read as _, Write as _};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use thiserror::Error;

use crate::core::bubble_life::LIFE_MAX_EPOCH;
use crate::core::bytes::{bytes_to_hex, hex_to_bytes};
use crate::core::canon::{dumps, loads, Object, Value};
use crate::core::era_custody::{validate_metadata_object, CustodyError, RootCustody};
use crate::era_vault::{open_with_shares, seal_with_shares};
use crate::helpers::int_from_value;

/// Worker marker argument dispatched by an embedding binary.
pub const CEREMONY_WORKER_MARKER: &str = "--algovoi-ceremony-worker";
/// Worker request schema expected from the coordinator.
const CEREMONY_SCHEMA: &str = "bubble-production-ceremony-request-v1";

fn is_allowed_action(action: &str) -> bool {
    matches!(action, "derive_era_key" | "seal" | "open")
}

/// Ceremony worker refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CeremonyWorkerError {
    /// Human-readable refusal message.
    pub message: String,
}

impl CeremonyWorkerError {
    #[must_use]
    fn new(message: impl Into<String>) -> Self {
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

fn cw_err(message: impl Into<String>) -> CeremonyWorkerError {
    CeremonyWorkerError::new(message)
}

fn hex_bytes(value: Option<&Value>, name: &str) -> Result<Vec<u8>, CeremonyWorkerError> {
    let Some(text) = value.and_then(Value::as_str) else {
        return Err(cw_err(format!("{name} must be lowercase hex")));
    };
    if text.len() % 2 != 0
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(cw_err(format!("{name} must be lowercase hex")));
    }
    hex_to_bytes(text).map_err(|_| cw_err(format!("{name} must be lowercase hex")))
}

fn is_hex64(value: Option<&Value>) -> bool {
    let Some(text) = value.and_then(Value::as_str) else {
        return false;
    };
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_base64_shape(encoded: &str) -> bool {
    if !encoded.len().is_multiple_of(4) {
        return false;
    }
    let bytes = encoded.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    let groups = bytes.len() / 4;
    for group in 0..groups.saturating_sub(1) {
        let slice = &bytes[group * 4..group * 4 + 4];
        if !slice.iter().all(|byte| is_base64_char(*byte)) {
            return false;
        }
    }
    let last = &bytes[(groups - 1) * 4..];
    match last {
        [a, b, b'=', b'='] => is_base64_char(*a) && is_base64_char(*b),
        [a, b, c, b'='] => is_base64_char(*a) && is_base64_char(*b) && is_base64_char(*c),
        [a, b, c, d] => {
            is_base64_char(*a) && is_base64_char(*b) && is_base64_char(*c) && is_base64_char(*d)
        }
        _ => false,
    }
}

fn is_base64_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

fn decode_base64_strict(encoded: &str) -> Result<Vec<u8>, CeremonyWorkerError> {
    if !valid_base64_shape(encoded) {
        return Err(cw_err("invalid base64"));
    }
    STANDARD
        .decode(encoded)
        .map_err(|_| cw_err("invalid base64"))
}

fn error_output(message: &str) -> Object {
    let message = if message.is_empty() {
        "ceremony worker failed"
    } else {
        message
    };
    let mut out = Object::new();
    out.insert("error".to_owned(), Value::Str(message.to_owned()));
    out.insert("ok".to_owned(), Value::Bool(false));
    out.insert("result".to_owned(), Value::Object(Object::new()));
    out
}

/// Executes one worker request payload and returns `{error, ok, result}`.
#[must_use]
pub fn run_worker_request(payload: &Value) -> Object {
    match run_worker_inner(payload) {
        Ok(result) => {
            let mut out = Object::new();
            out.insert("error".to_owned(), Value::Str(String::new()));
            out.insert("ok".to_owned(), Value::Bool(true));
            out.insert("result".to_owned(), Value::Object(result));
            out
        }
        Err(error) => error_output(error.message()),
    }
}

fn run_worker_inner(payload: &Value) -> Result<Object, CeremonyWorkerError> {
    let Some(body) = payload.as_object() else {
        return Err(cw_err("worker payload must contain request and operation"));
    };
    if body.len() != 2 || !body.contains_key("request") || !body.contains_key("operation") {
        return Err(cw_err("worker payload must contain request and operation"));
    }
    let Some(request) = body.get("request").and_then(Value::as_object) else {
        return Err(cw_err("worker request and operation must be objects"));
    };
    let Some(operation) = body.get("operation").and_then(Value::as_object) else {
        return Err(cw_err("worker request and operation must be objects"));
    };
    let Some(action) = request.get("action").and_then(Value::as_str) else {
        return Err(cw_err("unsupported ceremony action"));
    };
    if !is_allowed_action(action) {
        return Err(cw_err("unsupported ceremony action"));
    }
    if request.get("schema").and_then(Value::as_str) != Some(CEREMONY_SCHEMA) {
        return Err(cw_err("ceremony request schema mismatch"));
    }
    let Some(root_commitment) = request.get("root_commitment") else {
        return Err(cw_err("root_commitment must be 64 lowercase hex"));
    };
    if !is_hex64(Some(root_commitment)) {
        return Err(cw_err("root_commitment must be 64 lowercase hex"));
    }
    let root_commitment = root_commitment.as_str().unwrap_or("");
    let Some(target_era) = request.get("target_era").and_then(int_from_value) else {
        return Err(cw_err("target_era is out of range"));
    };
    if !(1..=LIFE_MAX_EPOCH).contains(&target_era) {
        return Err(cw_err("target_era is out of range"));
    }
    let suite_id = request.get("suite_id").and_then(Value::as_str);
    let purpose = request.get("purpose").and_then(Value::as_str);
    let (Some(suite_id), Some(purpose)) = (suite_id, purpose) else {
        return Err(cw_err("suite_id and purpose are required"));
    };
    if suite_id.is_empty() || purpose.is_empty() {
        return Err(cw_err("suite_id and purpose are required"));
    }
    let Some(metadata) = operation.get("metadata").and_then(Value::as_object) else {
        return Err(cw_err("operation metadata must be an object"));
    };
    if metadata.get("root_commitment").and_then(Value::as_str) != Some(root_commitment) {
        return Err(cw_err("root commitment mismatch"));
    }
    let Some(Value::Array(raw_shards)) = operation.get("shards") else {
        return Err(cw_err("operation shards are required"));
    };
    if raw_shards.is_empty() {
        return Err(cw_err("operation shards are required"));
    }
    let mut shards = Vec::with_capacity(raw_shards.len());
    for encoded_raw in raw_shards {
        let Some(encoded) = encoded_raw.as_str() else {
            return Err(cw_err("shard encoding must be a string"));
        };
        let shard =
            decode_base64_strict(encoded).map_err(|_| cw_err("shard encoding is invalid"))?;
        shards.push(shard);
    }
    let habitat = hex_bytes(operation.get("habitat"), "habitat")?;
    let habitat_digest = hex_bytes(operation.get("habitat_digest"), "habitat_digest")?;
    let mlkem_ct_digest = hex_bytes(operation.get("mlkem_ct_digest"), "mlkem_ct_digest")?;
    if habitat_digest.len() != 32 || mlkem_ct_digest.len() != 32 {
        return Err(cw_err("ERA KDF digests must be 32 bytes"));
    }
    let metadata = validate_metadata_object(metadata).map_err(|error| cw_err(error.message()))?;
    let mut custody = RootCustody::new(&shards, metadata.clone());
    custody.enter().map_err(cw_custody_error)?;
    let outcome = (|| -> Result<Object, CeremonyWorkerError> {
        match action {
            "derive_era_key" => {
                let key = custody
                    .derive_era_key(
                        suite_id,
                        target_era,
                        &habitat_digest,
                        &mlkem_ct_digest,
                        purpose,
                    )
                    .map_err(cw_custody_error)?;
                let mut result = Object::new();
                result.insert("era_key".to_owned(), Value::Str(bytes_to_hex(&key)));
                Ok(result)
            }
            "seal" => {
                let plaintext = hex_bytes(operation.get("plaintext"), "plaintext")?;
                let Some(store_path) = operation
                    .get("vault_store")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty() && !path.contains('\0'))
                else {
                    return Err(cw_err("vault_store is required for seal"));
                };
                let blob = seal_with_shares(
                    &plaintext, store_path, &shards, &metadata, target_era, &habitat,
                )
                .map_err(|error| cw_err(error.message()))?;
                let mut result = Object::new();
                result.insert("blob".to_owned(), Value::Str(bytes_to_hex(&blob)));
                Ok(result)
            }
            "open" => {
                let blob = hex_bytes(operation.get("blob"), "blob")?;
                let Some(store_path) = operation
                    .get("vault_store")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty() && !path.contains('\0'))
                else {
                    return Err(cw_err("vault_store is required for open"));
                };
                let plaintext = match custody.open(&blob, target_era, &habitat) {
                    Ok(plaintext) => plaintext,
                    Err(CustodyError::Life(_)) => open_with_shares(
                        &blob, store_path, &shards, &metadata, target_era, &habitat,
                    )
                    .map_err(|error| cw_err(error.message()))?,
                    Err(error) => return Err(cw_custody_error(error)),
                };
                let mut result = Object::new();
                result.insert("plaintext".to_owned(), Value::Str(bytes_to_hex(&plaintext)));
                Ok(result)
            }
            _ => Err(cw_err("unsupported ceremony action")),
        }
    })();
    custody.exit();
    outcome
}

fn cw_custody_error(error: CustodyError) -> CeremonyWorkerError {
    cw_err(error.message())
}

/// Renders a worker output mapping as sorted JSON.
#[must_use]
pub fn worker_output_json(output: &Value) -> String {
    let mut out = Object::new();
    if let Some(map) = output.as_object() {
        for key in ["error", "ok", "result"] {
            if let Some(value) = map.get(key) {
                out.insert(key.to_owned(), value.clone());
            }
        }
    }
    dumps(&Value::Object(out)).unwrap_or_else(|_| {
        "{\"error\":\"ceremony worker failed\",\"ok\":false,\"result\":{}}".to_owned()
    })
}

/// Runs the stdin/stdout worker protocol and returns 0 on success, 1 otherwise.
pub fn ceremony_worker_main() -> i32 {
    let mut raw = Vec::new();
    if std::io::stdin().read_to_end(&mut raw).is_err() {
        let line = worker_output_json(&Value::Object(error_output(
            "invalid worker input: read failed",
        )));
        let _ = writeln!(std::io::stdout(), "{line}");
        return 1;
    }
    let text = match String::from_utf8(raw) {
        Ok(text) => text,
        Err(_) => {
            let line = worker_output_json(&Value::Object(error_output(
                "invalid worker input: invalid utf8",
            )));
            let _ = writeln!(std::io::stdout(), "{line}");
            return 1;
        }
    };
    let payload = match loads(&text) {
        Ok(payload) => Value::Object(payload),
        Err(error) => {
            let line = worker_output_json(&Value::Object(error_output(&format!(
                "invalid worker input: {}",
                error.message
            ))));
            let _ = writeln!(std::io::stdout(), "{line}");
            return 1;
        }
    };
    let output = run_worker_request(&payload);
    let ok = output.get("ok").and_then(Value::as_bool) == Some(true);
    let line = worker_output_json(&Value::Object(output));
    let _ = writeln!(std::io::stdout(), "{line}");
    if ok {
        0
    } else {
        1
    }
}

/// Dispatches the worker when started with the worker marker argument.
///
/// Returns `(handled, exit_code)`.
#[must_use]
pub fn run_ceremony_worker_cli(args: &[String]) -> (bool, i32) {
    if args.first().map(String::as_str) != Some(CEREMONY_WORKER_MARKER) {
        return (false, 0);
    }
    (true, ceremony_worker_main())
}
