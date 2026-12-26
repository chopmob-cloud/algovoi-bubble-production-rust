// SPDX-License-Identifier: Apache-2.0
//! Phase 2 out-of-process custody broker engine and Unix socket service,
//! ported from `broker_service.go` with the Python/TypeScript references
//! consulted where behaviour differs.
//!
//! The broker authenticates signed caller requests, enforces
//! caller/operation/algorithm policy, persists nonce and rate state, appends
//! audit records before authority is returned, and signs responses bound to
//! the request digest.
//!
//! Deviations from the Go reference required by the Rust port boundary:
//! - The signed audit log lives behind the [`BrokerAuditSink`] seam until the
//!   audit-log module is ported; every append request and failure preserves
//!   the reference ordering and fail-closed semantics.
//! - `handle_request` / `handle_request_value` return [`BrokerError`] (the
//!   shared broker taxonomy) rather than a heterogeneous error union.
//! - Unix domain sockets are supported on POSIX hosts. On Linux SO_PEERCRED
//!   (through `rustix::net::sockopt::socket_peercred`, no unsafe code) is used
//!   to enforce `allowed_uids`; on non-Linux POSIX hosts a non-null
//!   `allowed_uids` is refused at construction and socket ownership checks
//!   fail closed; Windows refuses AF_UNIX matching the reference platform
//!   guard.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::core::bytes::{bytes_to_hex, constant_time_equal, hex_to_bytes, random_bytes};
use crate::core::canon::{canonical_bytes, dumps, loads, Object, Value};
use crate::core::era_kdf::sha256_hex;
use crate::helpers::{contains_string, same_public, strict_int_from_value};
use crate::production_common::{
    fsync_directory, payload_digest, sign_payload, verify_signed_statement, HybridKeyPair,
    HybridPublicKey, SignOptions, SignedStatement, VerifyOptions,
};
use crate::production_metrics::{
    MetricNumber, MetricOptions, ProductionMetrics, MAX_METRIC_ABS_VALUE,
};
use crate::signer_adapter::{KeyRef, SignerProvider, SIGNER_ALGORITHM};
use crate::write_all::write_all_sync;

/// Broker request/response protocol identifier.
pub const BROKER_PROTOCOL: &str = "bubble-production-broker-v1";
/// Broker version reported in health and response payloads.
pub const BROKER_VERSION: &str = "0.1.0";
/// Signing algorithm required by the broker and its clients.
pub const SIGN_ALGORITHM: &str = SIGNER_ALGORITHM;
/// Maximum framed request line accepted by the Unix socket server.
pub const BROKER_MAX_REQUEST_BYTES: usize = 65_536;
/// Maximum canonical request body size.
pub const BROKER_MAX_BODY_BYTES: usize = 32_768;
/// Default allowed clock skew in seconds.
pub const BROKER_DEFAULT_CLOCK_SKEW: i64 = 60;
/// Default per-caller request limit.
pub const BROKER_DEFAULT_RATE_LIMIT: i64 = 10;
/// Default rate window in seconds.
pub const BROKER_DEFAULT_RATE_WINDOW: i64 = 60;
/// Default nonce replay window in seconds.
pub const BROKER_DEFAULT_NONCE_TTL: i64 = 86_400;
/// Persistent broker state schema identifier.
pub const BROKER_STATE_SCHEMA: &str = "bubble-production-broker-state-v1";
/// Supported broker operations.
pub const BROKER_OPERATIONS: [&str; 4] = ["health", "public_key", "sign", "ceremony"];
/// Exact signed-request payload keys.
pub const BROKER_REQUEST_PAYLOAD_KEYS: [&str; 9] = [
    "protocol",
    "caller_id",
    "operation",
    "key_id",
    "algorithm",
    "nonce",
    "created_at",
    "body",
    "body_digest",
];
/// Exact signed-response payload keys.
pub const BROKER_RESPONSE_PAYLOAD_KEYS: [&str; 7] = [
    "protocol",
    "broker_version",
    "request_digest",
    "ok",
    "result",
    "error",
    "created_at",
];
/// Exact statement keys.
pub const BROKER_STATEMENT_KEYS: [&str; 5] = [
    "payload",
    "suite_id",
    "era",
    "classical_signature",
    "pqc_signature",
];

const BROKER_BAD_AUTH_REASONS: [&str; 7] = [
    "unknown caller",
    "invalid request signature",
    "caller mismatch",
    "stale request",
    "invalid request timestamp",
    "nonce must be 64 lowercase hex characters",
    "replayed nonce",
];

const BROKER_MAX_TOKEN_LEN: usize = 64;
const BROKER_HEX64_LEN: usize = 64;
#[cfg(not(unix))]
const AF_UNIX_UNAVAILABLE: &str = "AF_UNIX is unavailable on this platform";
#[cfg(unix)]
const SO_PEERCRED_UNAVAILABLE: &str =
    "allowed_uids requires SO_PEERCRED, which is unavailable on this platform; refusing to start";

/// Broker refusal, policy, state or transport failure taxonomy.
///
/// The reference hierarchy is `BrokerError` at the root with
/// `BrokerPolicyError`, `BrokerStateError`, `BrokerClientError` and
/// `BrokerAuthError` (`BrokerAuthError` extends `BrokerClientError`). Rust
/// keeps the same classification in matchable variants:
/// [`BrokerError::Base`] is the root, [`BrokerError::Auth`] is also a client
/// error (`is_client` returns true for both).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrokerError {
    /// Base broker refusal and transport failure.
    #[error("{0}")]
    Base(String),
    /// Malformed policy or unsupported operations.
    #[error("{0}")]
    Policy(String),
    /// Persistent nonce or rate state unreadable or unwritable.
    #[error("{0}")]
    State(String),
    /// Local client configuration or transport failure.
    #[error("{0}")]
    Client(String),
    /// Broker response failed pinning or signed binding checks.
    #[error("{0}")]
    Auth(String),
}

impl BrokerError {
    /// Constructs a base broker error.
    #[must_use]
    pub fn base(message: impl Into<String>) -> Self {
        Self::Base(message.into())
    }

    /// Constructs a broker policy error.
    #[must_use]
    pub fn policy(message: impl Into<String>) -> Self {
        Self::Policy(message.into())
    }

    /// Constructs a broker state error.
    #[must_use]
    pub fn state(message: impl Into<String>) -> Self {
        Self::State(message.into())
    }

    /// Constructs a broker client error.
    #[must_use]
    pub fn client(message: impl Into<String>) -> Self {
        Self::Client(message.into())
    }

    /// Constructs a broker authentication error.
    #[must_use]
    pub fn auth(message: impl Into<String>) -> Self {
        Self::Auth(message.into())
    }

    /// Returns the error message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Base(message)
            | Self::Policy(message)
            | Self::State(message)
            | Self::Client(message)
            | Self::Auth(message) => message,
        }
    }

    /// Reports whether this is the base broker error variant.
    #[must_use]
    pub fn is_base(&self) -> bool {
        matches!(self, Self::Base(_))
    }

    /// Reports whether this is a policy refusal.
    #[must_use]
    pub fn is_policy(&self) -> bool {
        matches!(self, Self::Policy(_))
    }

    /// Reports whether this is a persistent state refusal.
    #[must_use]
    pub fn is_state(&self) -> bool {
        matches!(self, Self::State(_))
    }

    /// Reports whether this is a client error (`BrokerClientError` or its
    /// `BrokerAuthError` subclass).
    #[must_use]
    pub fn is_client(&self) -> bool {
        matches!(self, Self::Client(_) | Self::Auth(_))
    }

    /// Reports whether this is an authentication/pinning refusal.
    #[must_use]
    pub fn is_auth(&self) -> bool {
        matches!(self, Self::Auth(_))
    }
}

/// Reports whether `text` is a bounded audit/broker token matching
/// `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`.
#[must_use]
pub fn is_valid_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > BROKER_MAX_TOKEN_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}

/// Reports whether `text` is exactly 64 lowercase hexadecimal characters.
#[must_use]
pub fn is_hex64(text: &str) -> bool {
    text.len() == BROKER_HEX64_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Reports whether `map` has exactly the keys in `keys`.
#[must_use]
pub fn has_exact_keys(map: &Object, keys: &[&str]) -> bool {
    map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))
}

/// Reports whether `value` is an object with exactly the keys in `keys`.
#[must_use]
pub fn has_exact_keys_value(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| has_exact_keys(map, keys))
}

/// Parses one JSON value preserving integers, mirroring `brokerParseJSONAny`.
///
/// The strict canonical parser is used through a one-field wrapper object so
/// duplicate keys, lone surrogates and trailing data fail closed.
pub fn parse_json_value(text: &str) -> Result<Value, String> {
    let wrapped = format!("{{\"v\":{text}}}");
    let mut object = loads(&wrapped).map_err(|error| error.message)?;
    object
        .remove("v")
        .ok_or_else(|| "missing parsed value".to_owned())
}

/// Returns the stable 64-hex broker-key fingerprint used for pinning.
#[must_use]
pub fn key_fingerprint(public_key: &HybridPublicKey) -> String {
    let mut material = Vec::with_capacity(
        "bubble-production-broker-key-v1".len() + public_key.classical.len() + public_key.pqc.len(),
    );
    material.extend_from_slice(b"bubble-production-broker-key-v1");
    material.extend_from_slice(&public_key.classical);
    material.extend_from_slice(&public_key.pqc);
    sha256_hex(&material)
}

/// One audit append request (mirrors `AuditEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrokerAuditEntry {
    /// Record type token (`policy_refusal`, `sign`, ...).
    pub record_type: String,
    /// Sanitized caller token.
    pub caller: String,
    /// Sanitized operation token.
    pub operation: String,
    /// Sanitized key id token.
    pub key_id: String,
    /// Sanitized algorithm token.
    pub algorithm: String,
    /// Request payload digest (64 hex).
    pub request_digest: String,
    /// Outcome token (`authorized` or `refused`).
    pub outcome: String,
    /// Optional message digest (64 hex or empty).
    pub message_digest: String,
}

/// Audit sink seam used by [`BrokerEngine`].
///
/// The signed audit log module implements this trait by writing, fsyncing and
/// anchoring one record. Any error blocks authority and is returned unchanged
/// from request handling.
pub trait BrokerAuditSink: Send + Sync {
    /// Appends one audit entry and returns the stored record mapping.
    fn append(&self, entry: BrokerAuditEntry) -> Result<Object, BrokerError>;
}

/// One authenticated broker caller's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerPolicy {
    /// Caller identifier.
    pub caller_id: String,
    /// Caller hybrid public key used to verify signed requests.
    pub public_key: HybridPublicKey,
    /// Allowed operations (non-empty, unique tokens).
    pub operations: Vec<String>,
    /// Allowed algorithms (non-empty, unique tokens).
    pub algorithms: Vec<String>,
    /// Allowed signer key ids (unique tokens; empty means none for
    /// `public_key`/`sign`).
    pub key_ids: Vec<String>,
}

fn string_list(
    value: &[String],
    field_name: &str,
    allow_empty: bool,
) -> Result<Vec<String>, BrokerError> {
    if !allow_empty && value.is_empty() {
        return Err(BrokerError::policy(format!(
            "{field_name} must be a non-empty tuple"
        )));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(value.len());
    for item in value {
        if !is_valid_token(item) {
            return Err(BrokerError::policy(format!(
                "{field_name} must be a bounded token"
            )));
        }
        if !seen.insert(item.as_str()) {
            return Err(BrokerError::policy(format!("{field_name} must be unique")));
        }
        out.push(item.clone());
    }
    Ok(out)
}

impl CallerPolicy {
    /// Validates and builds a caller policy.
    pub fn new(
        caller_id: impl Into<String>,
        public_key: HybridPublicKey,
        operations: Vec<String>,
        algorithms: Vec<String>,
        key_ids: Vec<String>,
    ) -> Result<Self, BrokerError> {
        let caller_id = caller_id.into();
        if !is_valid_token(&caller_id) {
            return Err(BrokerError::policy("caller_id must be a bounded token"));
        }
        let operations = string_list(&operations, "operations", false)?;
        let algorithms = string_list(&algorithms, "algorithms", false)?;
        let key_ids = if key_ids.is_empty() {
            Vec::new()
        } else {
            string_list(&key_ids, "key_ids", true)?
        };
        for operation in &operations {
            if !BROKER_OPERATIONS.contains(&operation.as_str()) {
                return Err(BrokerError::policy(format!(
                    "unsupported caller operation: {operation}"
                )));
            }
        }
        Ok(Self {
            caller_id,
            public_key,
            operations,
            algorithms,
            key_ids,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct BrokerStateData {
    nonces: BTreeMap<String, i64>,
    rate: BTreeMap<String, Vec<i64>>,
}

/// Durable nonce replay and caller rate state with atomic file updates.
pub struct BrokerState {
    path: PathBuf,
    state: std::sync::Mutex<BrokerStateData>,
}

impl fmt::Debug for BrokerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerState")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn lock_state(
    state: &std::sync::Mutex<BrokerStateData>,
) -> std::sync::MutexGuard<'_, BrokerStateData> {
    state.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn serialize_state(state: &BrokerStateData) -> Result<Vec<u8>, String> {
    let mut nonces = Object::new();
    for (key, value) in &state.nonces {
        nonces.insert(key.clone(), Value::Int(*value));
    }
    let mut rate = Object::new();
    for (key, stamps) in &state.rate {
        rate.insert(
            key.clone(),
            Value::Array(stamps.iter().map(|stamp| Value::Int(*stamp)).collect()),
        );
    }
    let mut root = Object::new();
    root.insert("nonces".to_owned(), Value::Object(nonces));
    root.insert("rate".to_owned(), Value::Object(rate));
    root.insert(
        "schema".to_owned(),
        Value::Str(BROKER_STATE_SCHEMA.to_owned()),
    );
    let text = dumps(&Value::Object(root)).map_err(|error| error.message)?;
    Ok(text.into_bytes())
}

impl BrokerState {
    /// Loads or initialises persistent broker state.
    pub fn new(state_path: impl AsRef<Path>) -> Result<Self, BrokerError> {
        let path = state_path.as_ref().to_path_buf();
        let state = Self {
            path,
            state: std::sync::Mutex::new(BrokerStateData::default()),
        };
        let loaded = state.load()?;
        *lock_state(&state.state) = loaded;
        Ok(state)
    }

    fn load(&self) -> Result<BrokerStateData, BrokerError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BrokerStateData::default());
            }
            Err(_) => return Err(BrokerError::state("broker state is unreadable")),
        };
        let object = match loads(&raw) {
            Ok(object) => object,
            Err(error) => {
                if error.message == "top level JSON value must be an object" {
                    return Err(BrokerError::state("broker state is malformed"));
                }
                return Err(BrokerError::state("broker state is unreadable"));
            }
        };
        if object.len() != 3
            || !object.contains_key("schema")
            || !object.contains_key("nonces")
            || !object.contains_key("rate")
        {
            return Err(BrokerError::state("broker state is malformed"));
        }
        let schema_ok = matches!(
            object.get("schema"),
            Some(Value::Str(schema)) if schema == BROKER_STATE_SCHEMA
        );
        let (Some(Value::Object(raw_nonces)), Some(Value::Object(raw_rate))) =
            (object.get("nonces"), object.get("rate"))
        else {
            return Err(BrokerError::state("broker state is malformed"));
        };
        if !schema_ok {
            return Err(BrokerError::state("broker state is malformed"));
        }
        let mut nonces = BTreeMap::new();
        for (nonce, expiry_raw) in raw_nonces {
            if !is_hex64(nonce) {
                return Err(BrokerError::state("broker state nonce entry is malformed"));
            }
            let Some(expiry) = strict_int_from_value(expiry_raw) else {
                return Err(BrokerError::state("broker state nonce entry is malformed"));
            };
            if expiry < 0 {
                return Err(BrokerError::state("broker state nonce entry is malformed"));
            }
            nonces.insert(nonce.clone(), expiry);
        }
        let mut rate = BTreeMap::new();
        for (caller, stamps_raw) in raw_rate {
            if !is_valid_token(caller) {
                return Err(BrokerError::state("broker state rate entry is malformed"));
            }
            let Value::Array(items) = stamps_raw else {
                return Err(BrokerError::state("broker state rate entry is malformed"));
            };
            let mut stamps = Vec::with_capacity(items.len());
            for stamp_raw in items {
                let Some(stamp) = strict_int_from_value(stamp_raw) else {
                    return Err(BrokerError::state("broker state rate entry is malformed"));
                };
                if stamp < 0 {
                    return Err(BrokerError::state("broker state rate entry is malformed"));
                }
                stamps.push(stamp);
            }
            rate.insert(caller.clone(), stamps);
        }
        Ok(BrokerStateData { nonces, rate })
    }

    fn save(&self, state: &BrokerStateData) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
        }
        let mut temp_name = self.path.as_os_str().to_os_string();
        temp_name.push(".tmp");
        let temp = PathBuf::from(temp_name);
        let data = serialize_state(state)?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            options.mode(0o600);
        }
        let mut file = options.open(&temp).map_err(|error| error.to_string())?;
        let write_result = (|| -> Result<(), String> {
            write_all_sync(&mut file, &data).map_err(|error| error.message().to_owned())?;
            file.sync_all().map_err(|error| error.to_string())
        })();
        let close_result = file.sync_all().map_err(|error| error.to_string());
        drop(file);
        let final_result = write_result.and(close_result);
        if let Err(message) = final_result {
            let _ = fs::remove_file(&temp);
            return Err(message);
        }
        if let Err(error) = fs::rename(&temp, &self.path) {
            let _ = fs::remove_file(&temp);
            return Err(error.to_string());
        }
        let _ = fsync_directory(
            self.path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Returns the in-memory state in its serialised mapping shape.
    #[must_use]
    pub fn snapshot(&self) -> Object {
        let state = lock_state(&self.state);
        let mut nonces = Object::new();
        for (key, value) in &state.nonces {
            nonces.insert(key.clone(), Value::Int(*value));
        }
        let mut rate = Object::new();
        for (key, stamps) in &state.rate {
            rate.insert(
                key.clone(),
                Value::Array(stamps.iter().map(|stamp| Value::Int(*stamp)).collect()),
            );
        }
        let mut out = Object::new();
        out.insert(
            "schema".to_owned(),
            Value::Str(BROKER_STATE_SCHEMA.to_owned()),
        );
        out.insert("nonces".to_owned(), Value::Object(nonces));
        out.insert("rate".to_owned(), Value::Object(rate));
        out
    }
}

/// Configures [`BrokerState::check_and_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerStateCheckArgs {
    /// Caller token owning the rate bucket.
    pub caller_id: String,
    /// Request nonce (64 lowercase hex).
    pub nonce: String,
    /// Current clock value in seconds.
    pub now: i64,
    /// Maximum accepted requests per window.
    pub limit: i64,
    /// Rate window in seconds.
    pub window: i64,
    /// Nonce replay TTL in seconds.
    pub nonce_ttl: i64,
}

impl BrokerState {
    /// Validates replay and rate limits and persists the new state.
    ///
    /// Returns an empty string when the request is accepted, or the refusal
    /// reason (`replayed nonce`, `rate limit exceeded`).
    pub fn check_and_record(&self, args: &BrokerStateCheckArgs) -> Result<String, BrokerError> {
        let mut guard = lock_state(&self.state);
        let mut nonces = BTreeMap::new();
        for (key, expiry) in &guard.nonces {
            if *expiry > args.now {
                nonces.insert(key.clone(), *expiry);
            }
        }
        let cutoff = args.now.wrapping_sub(args.window);
        let mut rate = BTreeMap::new();
        for (caller, stamps) in &guard.rate {
            let filtered: Vec<i64> = stamps
                .iter()
                .copied()
                .filter(|stamp| *stamp > cutoff)
                .collect();
            rate.insert(caller.clone(), filtered);
        }
        if nonces.contains_key(&args.nonce) {
            let next = BrokerStateData { nonces, rate };
            let save_error = self.save(&next).err();
            *guard = next;
            if save_error.is_some() {
                return Err(BrokerError::state("broker state could not be persisted"));
            }
            return Ok("replayed nonce".to_owned());
        }
        let entries = rate.entry(args.caller_id.clone()).or_default();
        if entries.len() as i64 >= args.limit {
            let next = BrokerStateData { nonces, rate };
            let save_error = self.save(&next).err();
            *guard = next;
            if save_error.is_some() {
                return Err(BrokerError::state("broker state could not be persisted"));
            }
            return Ok("rate limit exceeded".to_owned());
        }
        nonces.insert(args.nonce.clone(), args.now.wrapping_add(args.nonce_ttl));
        entries.push(args.now);
        let next = BrokerStateData { nonces, rate };
        if self.save(&next).is_err() {
            return Err(BrokerError::state("broker state could not be persisted"));
        }
        *guard = next;
        Ok(String::new())
    }
}

/// Handles the ceremony broker operation.
pub trait BrokerCeremonyHandler: Send + Sync {
    /// Handles one ceremony request for `caller_id` with the signed body.
    fn handle(&self, caller_id: &str, body: &Object) -> Result<Value, String>;
}

impl<F> BrokerCeremonyHandler for F
where
    F: Fn(&str, &Object) -> Result<Value, String> + Send + Sync,
{
    fn handle(&self, caller_id: &str, body: &Object) -> Result<Value, String> {
        self(caller_id, body)
    }
}

/// Transport-independent broker engine seam used by `transport_tls`.
pub trait BrokerTLSRequestHandler: Send + Sync {
    /// Validates and handles one decoded broker request object.
    fn handle_request(&self, request: &Object) -> Result<SignedStatement, BrokerError>;
}

/// Configures [`BrokerEngine::new`].
#[derive(Default)]
pub struct BrokerEngineOptions {
    /// Signed audit sink (required at construction).
    pub audit: Option<Arc<dyn BrokerAuditSink>>,
    /// Persistent nonce/rate state path (required).
    pub state_path: PathBuf,
    /// Signer key id to provider mapping.
    pub signers: BTreeMap<String, Arc<dyn SignerProvider>>,
    /// Optional ceremony handler.
    pub ceremony_handler: Option<Arc<dyn BrokerCeremonyHandler>>,
    /// Positive rate limit override.
    pub rate_limit: Option<i64>,
    /// Positive rate window override.
    pub rate_window: Option<i64>,
    /// Positive max clock skew override.
    pub max_clock_skew: Option<i64>,
    /// Positive nonce TTL override.
    pub nonce_ttl: Option<i64>,
    /// Clock returning Unix seconds; defaults to the system clock.
    pub clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    /// Optional metrics registry.
    pub metrics: Option<Arc<ProductionMetrics>>,
}

#[derive(Debug, Clone)]
struct BrokerSignerBinding {
    key_id: String,
    version: String,
    algorithm_id: String,
    public_key: Option<HybridPublicKey>,
}

impl fmt::Debug for BrokerEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerEngine")
            .field("callers", &self.callers.keys().collect::<Vec<_>>())
            .field("signers", &self.signers.keys().collect::<Vec<_>>())
            .field("rate_limit", &self.rate_limit)
            .field("rate_window", &self.rate_window)
            .field("max_clock_skew", &self.max_clock_skew)
            .field("nonce_ttl", &self.nonce_ttl)
            .finish_non_exhaustive()
    }
}

fn system_clock_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn safe_signer_algorithm(signer: &dyn SignerProvider) -> Option<String> {
    catch_unwind(AssertUnwindSafe(|| signer.algorithm_id().to_owned())).ok()
}

fn safe_signer_key_id(signer: &dyn SignerProvider) -> Option<String> {
    catch_unwind(AssertUnwindSafe(|| signer.key_id().to_owned())).ok()
}

fn safe_signer_key_ref(signer: &dyn SignerProvider) -> Option<KeyRef> {
    catch_unwind(AssertUnwindSafe(|| signer.key_ref().clone())).ok()
}

fn safe_signer_public(signer: &dyn SignerProvider) -> Option<HybridPublicKey> {
    catch_unwind(AssertUnwindSafe(|| signer.public().clone())).ok()
}

fn safe_signer_health(signer: &dyn SignerProvider) -> bool {
    catch_unwind(AssertUnwindSafe(|| signer.health())).unwrap_or(false)
}

fn safe_signer_sign(signer: &dyn SignerProvider, message: &[u8]) -> Option<SignedStatement> {
    catch_unwind(AssertUnwindSafe(|| signer.sign(message)))
        .ok()
        .and_then(Result::ok)
}

fn positive_option(value: Option<i64>, fallback: i64, name: &str) -> Result<i64, BrokerError> {
    match value {
        None => Ok(fallback),
        Some(parsed) if parsed > 0 => Ok(parsed),
        Some(_) => Err(BrokerError::policy(format!(
            "{name} must be a positive int"
        ))),
    }
}

/// The transport-independent signed-request broker engine.
pub struct BrokerEngine {
    broker_keypair: HybridKeyPair,
    public: HybridPublicKey,
    callers: BTreeMap<String, CallerPolicy>,
    audit: Arc<dyn BrokerAuditSink>,
    state: BrokerState,
    signers: BTreeMap<String, Arc<dyn SignerProvider>>,
    signer_bindings: BTreeMap<String, BrokerSignerBinding>,
    ceremony_handler: Option<Arc<dyn BrokerCeremonyHandler>>,
    rate_limit: i64,
    rate_window: i64,
    max_clock_skew: i64,
    nonce_ttl: i64,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    metrics: Option<Arc<ProductionMetrics>>,
    request_lock: std::sync::Mutex<()>,
}

#[derive(Debug, Clone)]
struct RefuseBase {
    caller: String,
    operation: String,
    key_id: String,
    algorithm: String,
    request_digest: Option<String>,
    message_digest: String,
}

impl Default for RefuseBase {
    fn default() -> Self {
        Self {
            caller: "unknown".to_owned(),
            operation: "unknown".to_owned(),
            key_id: "unknown".to_owned(),
            algorithm: "unknown".to_owned(),
            request_digest: None,
            message_digest: String::new(),
        }
    }
}

fn sanitize_token_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::Str(text)) if is_valid_token(text) => text.clone(),
        _ => "unknown".to_owned(),
    }
}

fn sanitize_digest(value: Option<&str>) -> String {
    match value {
        Some(text) if is_hex64(text) => text.to_owned(),
        _ => sha256_hex(b"malformed-request"),
    }
}

impl RefuseBase {
    fn from_payload(payload: &Object, request_digest: Option<String>) -> Self {
        Self {
            caller: sanitize_token_value(payload.get("caller_id")),
            operation: sanitize_token_value(payload.get("operation")),
            key_id: sanitize_token_value(payload.get("key_id")),
            algorithm: sanitize_token_value(payload.get("algorithm")),
            request_digest,
            message_digest: String::new(),
        }
    }

    fn with_message_digest(&self, message_digest: &str) -> Self {
        let mut next = self.clone();
        next.message_digest = message_digest.to_owned();
        next
    }
}

impl BrokerEngine {
    /// Validates configuration and constructs a broker engine.
    pub fn new(
        broker_keypair: &HybridKeyPair,
        callers: Vec<CallerPolicy>,
        options: BrokerEngineOptions,
    ) -> Result<Self, BrokerError> {
        let Some(audit) = options.audit else {
            return Err(BrokerError::policy("audit must be an AuditLog"));
        };
        let rate_limit =
            positive_option(options.rate_limit, BROKER_DEFAULT_RATE_LIMIT, "rate_limit")?;
        let rate_window = positive_option(
            options.rate_window,
            BROKER_DEFAULT_RATE_WINDOW,
            "rate_window",
        )?;
        let max_clock_skew = positive_option(
            options.max_clock_skew,
            BROKER_DEFAULT_CLOCK_SKEW,
            "max_clock_skew",
        )?;
        let nonce_ttl = positive_option(options.nonce_ttl, BROKER_DEFAULT_NONCE_TTL, "nonce_ttl")?;
        if options.state_path.as_os_str().is_empty() {
            return Err(BrokerError::policy("state_path is required"));
        }
        let mut callers_map = BTreeMap::new();
        for caller in callers {
            if callers_map.contains_key(&caller.caller_id) {
                return Err(BrokerError::policy("duplicate caller_id"));
            }
            callers_map.insert(caller.caller_id.clone(), caller);
        }
        let mut signer_bindings = BTreeMap::new();
        for (key_id, signer) in &options.signers {
            if !is_valid_token(key_id) {
                return Err(BrokerError::policy("signer key_id is invalid"));
            }
            let algorithm = safe_signer_algorithm(signer.as_ref());
            if algorithm.as_deref() != Some(SIGN_ALGORITHM) {
                return Err(BrokerError::policy("signer algorithm is not supported"));
            }
            let Some(reference) = safe_signer_key_ref(signer.as_ref()) else {
                return Err(BrokerError::policy("signer key reference is invalid"));
            };
            if reference.key_id() != key_id {
                return Err(BrokerError::policy(
                    "signer key reference key_id does not match",
                ));
            }
            if safe_signer_key_id(signer.as_ref()).as_deref() != Some(key_id.as_str()) {
                return Err(BrokerError::policy("signer must match its key_id"));
            }
            let public_key = safe_signer_public(signer.as_ref());
            signer_bindings.insert(
                key_id.clone(),
                BrokerSignerBinding {
                    key_id: key_id.clone(),
                    version: reference.version().to_owned(),
                    algorithm_id: algorithm.unwrap_or_default(),
                    public_key,
                },
            );
        }
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = match options.clock {
            Some(clock) => clock,
            None => Arc::new(system_clock_seconds),
        };
        let state = BrokerState::new(&options.state_path)?;
        Ok(Self {
            broker_keypair: broker_keypair.clone(),
            public: broker_keypair.public().clone(),
            callers: callers_map,
            audit,
            state,
            signers: options.signers,
            signer_bindings,
            ceremony_handler: options.ceremony_handler,
            rate_limit,
            rate_window,
            max_clock_skew,
            nonce_ttl,
            clock,
            metrics: options.metrics,
            request_lock: std::sync::Mutex::new(()),
        })
    }

    /// Returns the broker public key.
    #[must_use]
    pub fn broker_public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Returns the pinned fingerprint for the broker public key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.public)
    }

    fn signer_binding_current(&self, key_id: &str, signer: &dyn SignerProvider) -> bool {
        let Some(binding) = self.signer_bindings.get(key_id) else {
            return false;
        };
        let Some(pinned) = binding.public_key.as_ref() else {
            return false;
        };
        if safe_signer_algorithm(signer).as_deref() != Some(binding.algorithm_id.as_str()) {
            return false;
        }
        if safe_signer_key_id(signer).as_deref() != Some(binding.key_id.as_str()) {
            return false;
        }
        let Some(reference) = safe_signer_key_ref(signer) else {
            return false;
        };
        if reference.key_id() != binding.key_id || reference.version() != binding.version {
            return false;
        }
        let Some(live_public) = safe_signer_public(signer) else {
            return false;
        };
        same_public(Some(&live_public), Some(pinned))
    }

    fn signer_public_for(&self, key_id: &str) -> Option<HybridPublicKey> {
        self.signer_bindings
            .get(key_id)
            .and_then(|binding| binding.public_key.clone())
    }

    fn statement_binds_message(
        &self,
        statement: &Object,
        public_key: Option<&HybridPublicKey>,
        message: &[u8],
    ) -> bool {
        let Some(public_key) = public_key else {
            return false;
        };
        if !verify_signed_statement(
            statement,
            public_key,
            &VerifyOptions {
                expected_suite: None,
                expected_era: 0,
            },
        ) {
            return false;
        }
        let Some(payload) = statement.get("payload").and_then(Value::as_object) else {
            return false;
        };
        if payload.len() != 1 {
            return false;
        }
        let Some(Value::Str(value)) = payload.get("message_hex") else {
            return false;
        };
        value == &bytes_to_hex(message)
    }

    fn response(
        &self,
        ok: bool,
        result: Object,
        error_text: &str,
        request_digest: &str,
    ) -> Result<SignedStatement, BrokerError> {
        let mut payload = Object::new();
        payload.insert(
            "protocol".to_owned(),
            Value::Str(BROKER_PROTOCOL.to_owned()),
        );
        payload.insert(
            "broker_version".to_owned(),
            Value::Str(BROKER_VERSION.to_owned()),
        );
        payload.insert(
            "request_digest".to_owned(),
            Value::Str(request_digest.to_owned()),
        );
        payload.insert("ok".to_owned(), Value::Bool(ok));
        payload.insert("result".to_owned(), Value::Object(result));
        payload.insert("error".to_owned(), Value::Str(error_text.to_owned()));
        payload.insert("created_at".to_owned(), Value::Int((self.clock)()));
        sign_payload(
            &self.broker_keypair,
            &payload,
            &SignOptions {
                era: 0,
                suite_id: None,
            },
        )
        .map_err(|error| BrokerError::base(error.message().to_owned()))
    }

    fn refuse(&self, reason: &str, base: &RefuseBase) -> Result<SignedStatement, BrokerError> {
        let request_digest = sanitize_digest(base.request_digest.as_deref());
        self.audit.append(BrokerAuditEntry {
            record_type: "policy_refusal".to_owned(),
            caller: base.caller.clone(),
            operation: base.operation.clone(),
            key_id: base.key_id.clone(),
            algorithm: base.algorithm.clone(),
            request_digest: request_digest.clone(),
            outcome: "refused".to_owned(),
            message_digest: base.message_digest.clone(),
        })?;
        if let Some(metrics) = &self.metrics {
            let lower = reason.to_lowercase();
            let label = if lower.contains("rate limit") {
                "rate_limit"
            } else if BROKER_BAD_AUTH_REASONS.contains(&reason) {
                "bad_auth"
            } else {
                "bad_policy"
            };
            let _ = metrics.inc(
                "broker_refusals_total",
                Some(MetricNumber::Int(1)),
                MetricOptions::with_reason(label),
            );
            if label == "rate_limit" {
                let _ = metrics.inc(
                    "broker_rate_limit_hits_total",
                    Some(MetricNumber::Int(1)),
                    MetricOptions::with_reason(label),
                );
            }
        }
        self.response(false, Object::new(), reason, &request_digest)
    }

    fn audit_authorized(
        &self,
        record_type: &str,
        base: &RefuseBase,
        message_digest: &str,
    ) -> Result<(), BrokerError> {
        let request_digest = base.request_digest.as_deref().unwrap_or_default();
        self.audit
            .append(BrokerAuditEntry {
                record_type: record_type.to_owned(),
                caller: base.caller.clone(),
                operation: base.operation.clone(),
                key_id: base.key_id.clone(),
                algorithm: base.algorithm.clone(),
                request_digest: request_digest.to_owned(),
                outcome: "authorized".to_owned(),
                message_digest: message_digest.to_owned(),
            })
            .map(|_| ())
    }

    /// Validates and handles one broker request mapping.
    pub fn handle_request(&self, request: &Object) -> Result<SignedStatement, BrokerError> {
        self.handle_request_value(&Value::Object(request.clone()))
    }

    /// Validates and handles any decoded JSON request value.
    pub fn handle_request_value(&self, request: &Value) -> Result<SignedStatement, BrokerError> {
        let _guard = self
            .request_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let now = (self.clock)();
        if !has_exact_keys_value(request, &BROKER_STATEMENT_KEYS) {
            return self.refuse("malformed request", &RefuseBase::default());
        }
        let Some(req) = request.as_object() else {
            return self.refuse("malformed request", &RefuseBase::default());
        };
        let Some(payload_value) = req.get("payload") else {
            return self.refuse("malformed request payload", &RefuseBase::default());
        };
        let Some(payload) = payload_value.as_object() else {
            return self.refuse("malformed request payload", &RefuseBase::default());
        };
        let request_digest = payload_digest(payload).ok();
        let mut base = RefuseBase::from_payload(payload, request_digest.clone());
        let Some(Value::Str(caller_text)) = payload.get("caller_id") else {
            return self.refuse("malformed request payload", &base);
        };
        if !is_valid_token(caller_text) {
            return self.refuse("malformed request payload", &base);
        }
        let Some(policy) = self.callers.get(caller_text) else {
            return self.refuse("unknown caller", &base);
        };
        if !verify_signed_statement(
            req,
            &policy.public_key,
            &VerifyOptions {
                expected_suite: None,
                expected_era: 0,
            },
        ) {
            return self.refuse("invalid request signature", &base);
        }
        if !has_exact_keys(payload, &BROKER_REQUEST_PAYLOAD_KEYS) {
            return self.refuse("malformed request payload", &base);
        }
        if payload.get("protocol").and_then(Value::as_str) != Some(BROKER_PROTOCOL) {
            return self.refuse("protocol mismatch", &base);
        }
        let Some(operation_text) = payload.get("operation").and_then(Value::as_str) else {
            return self.refuse("operation not allowed", &base);
        };
        if !contains_string(&policy.operations, operation_text)
            || !BROKER_OPERATIONS.contains(&operation_text)
        {
            return self.refuse("operation not allowed", &base);
        }
        let Some(algorithm_text) = payload.get("algorithm").and_then(Value::as_str) else {
            return self.refuse("algorithm not allowed", &base);
        };
        if !contains_string(&policy.algorithms, algorithm_text) || algorithm_text != SIGN_ALGORITHM
        {
            return self.refuse("algorithm not allowed", &base);
        }
        let Some(key_id_text) = payload.get("key_id").and_then(Value::as_str) else {
            return self.refuse("invalid key id", &base);
        };
        if !is_valid_token(key_id_text) {
            return self.refuse("invalid key id", &base);
        }
        let Some(nonce) = payload.get("nonce").and_then(Value::as_str) else {
            return self.refuse("nonce must be 64 lowercase hex characters", &base);
        };
        if !is_hex64(nonce) {
            return self.refuse("nonce must be 64 lowercase hex characters", &base);
        }
        let Some(created_at) = payload.get("created_at").and_then(strict_int_from_value) else {
            return self.refuse("invalid request timestamp", &base);
        };
        let skew = (i128::from(now) - i128::from(created_at)).unsigned_abs();
        if let Some(metrics) = &self.metrics {
            let bounded = skew.min(MAX_METRIC_ABS_VALUE as u128) as f64;
            let _ = metrics.set_value(
                "clock_skew_seconds",
                MetricNumber::Float(bounded),
                MetricOptions::none(),
            );
        }
        if skew > self.max_clock_skew as u128 {
            return self.refuse("stale request", &base);
        }
        let Some(body) = payload.get("body").and_then(Value::as_object) else {
            return self.refuse("request body must be an object", &base);
        };
        let Ok(body_bytes) = canonical_bytes(&Value::Object(body.clone())) else {
            return self.refuse("request body is not canonicalizable", &base);
        };
        if body_bytes.len() > BROKER_MAX_BODY_BYTES {
            return self.refuse("request body too large", &base);
        }
        let body_digest = sha256_hex(&body_bytes);
        let Some(Value::Str(claimed_body_digest)) = payload.get("body_digest") else {
            return self.refuse("body digest mismatch", &base);
        };
        if !constant_time_equal(claimed_body_digest.as_bytes(), body_digest.as_bytes()) {
            return self.refuse("body digest mismatch", &base);
        }
        let Some(request_digest) = request_digest else {
            return self.refuse("malformed request payload", &base);
        };
        base.request_digest = Some(request_digest.clone());
        let mut signer: Option<Arc<dyn SignerProvider>> = None;
        let mut message: Option<Vec<u8>> = None;
        let mut message_digest = String::new();
        match operation_text {
            "public_key" | "sign" => {
                let Some(found) = self.signers.get(key_id_text) else {
                    return self.refuse("unknown key", &base);
                };
                signer = Some(Arc::clone(found));
                if !contains_string(&policy.key_ids, key_id_text) {
                    return self.refuse("key not allowed", &base);
                }
                if operation_text == "sign" {
                    if !has_exact_keys(body, &["message_hex"]) {
                        return self.refuse("invalid sign body", &base);
                    }
                    let Some(Value::Str(message_hex)) = body.get("message_hex") else {
                        return self.refuse("invalid sign body", &base);
                    };
                    if message_hex.is_empty()
                        || message_hex.len() % 2 != 0
                        || !message_hex
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    {
                        return self.refuse("invalid sign body", &base);
                    }
                    let Ok(decoded) = hex_to_bytes(message_hex) else {
                        return self.refuse("invalid sign body", &base);
                    };
                    message_digest = sha256_hex(&decoded);
                    message = Some(decoded);
                }
            }
            "ceremony" if self.ceremony_handler.is_none() => {
                return self.refuse("ceremony unavailable", &base);
            }
            _ => {}
        }
        let state_result = self.state.check_and_record(&BrokerStateCheckArgs {
            caller_id: caller_text.clone(),
            nonce: nonce.to_owned(),
            now,
            limit: self.rate_limit,
            window: self.rate_window,
            nonce_ttl: self.nonce_ttl,
        })?;
        if !state_result.is_empty() {
            return self.refuse(&state_result, &base);
        }
        if let Some(found) = signer.as_ref() {
            if !self.signer_binding_current(key_id_text, found.as_ref()) {
                return self.refuse("sign provider binding changed", &base);
            }
            if !safe_signer_health(found.as_ref()) {
                return self.refuse("sign provider unavailable", &base);
            }
        }
        match operation_text {
            "health" => {
                self.audit_authorized("capability_request", &base, "")?;
                let mut result = Object::new();
                result.insert("status".to_owned(), Value::Str("ok".to_owned()));
                result.insert(
                    "broker_version".to_owned(),
                    Value::Str(BROKER_VERSION.to_owned()),
                );
                self.response(true, result, "", &request_digest)
            }
            "public_key" => {
                if signer.is_none() {
                    return self.refuse("unknown key", &base);
                }
                let Some(public_key) = self.signer_public_for(key_id_text) else {
                    return self.refuse("sign provider unavailable", &base);
                };
                self.audit_authorized("public_key", &base, "")?;
                let mut result = Object::new();
                result.insert("key_id".to_owned(), Value::Str(key_id_text.to_owned()));
                result.insert(
                    "algorithm".to_owned(),
                    Value::Str(algorithm_text.to_owned()),
                );
                result.insert("public_key".to_owned(), Value::Object(public_key.to_dict()));
                self.response(true, result, "", &request_digest)
            }
            "sign" => {
                let (Some(found), Some(message)) = (signer.as_ref(), message.as_ref()) else {
                    return self.refuse("unknown key", &base);
                };
                let Some(statement) = safe_signer_sign(found.as_ref(), message) else {
                    let sign_base = base.with_message_digest(&message_digest);
                    return self.refuse("sign provider failed", &sign_base);
                };
                if !self.signer_binding_current(key_id_text, found.as_ref()) {
                    let sign_base = base.with_message_digest(&message_digest);
                    return self.refuse("sign provider binding changed", &sign_base);
                }
                let public_key = self.signer_public_for(key_id_text);
                if !self.statement_binds_message(&statement, public_key.as_ref(), message) {
                    let sign_base = base.with_message_digest(&message_digest);
                    return self.refuse("sign provider returned invalid statement", &sign_base);
                }
                self.audit_authorized("sign", &base, &message_digest)?;
                let mut result = Object::new();
                result.insert("key_id".to_owned(), Value::Str(key_id_text.to_owned()));
                result.insert(
                    "algorithm".to_owned(),
                    Value::Str(algorithm_text.to_owned()),
                );
                result.insert("statement".to_owned(), Value::Object(statement));
                self.response(true, result, "", &request_digest)
            }
            "ceremony" => {
                self.audit_authorized("ceremony_request", &base, "")?;
                let Some(handler) = self.ceremony_handler.as_ref() else {
                    return self.refuse("ceremony unavailable", &base);
                };
                let result =
                    match catch_unwind(AssertUnwindSafe(|| handler.handle(caller_text, body))) {
                        Ok(Ok(value)) => value,
                        _ => return self.refuse("ceremony refused", &base),
                    };
                let Some(result_map) = result.as_object() else {
                    return self.refuse("ceremony result is invalid", &base);
                };
                self.response(true, result_map.clone(), "", &request_digest)
            }
            _ => self.refuse("operation not allowed", &base),
        }
    }
}

impl BrokerTLSRequestHandler for BrokerEngine {
    fn handle_request(&self, request: &Object) -> Result<SignedStatement, BrokerError> {
        BrokerEngine::handle_request(self, request)
    }
}

/// Configures [`BrokerUnixServer::new`].
#[derive(Default)]
pub struct BrokerUnixServerOptions {
    /// Allowed peer UIDs; `None` disables the peer check.
    pub allowed_uids: Option<BTreeSet<i64>>,
    /// Socket permission bits (owner read/write only, default `0600`).
    pub mode: Option<i64>,
    /// Maximum framed request bytes (default 65536).
    pub max_request_bytes: Option<i64>,
    /// Per-connection deadline seconds (default 10.0).
    pub max_connection_seconds: Option<f64>,
    /// Maximum concurrent connections (default 32).
    pub max_connections: Option<i64>,
    /// Accepted for parity with the reference options; unused by the server.
    pub clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

/// Parses an `allowed_uids` JSON value: `null`, an object of `uid -> bool`
/// (false entries ignored), or a list of integer UIDs.
pub fn parse_allowed_uids(value: &Value) -> Result<Option<BTreeSet<i64>>, BrokerError> {
    match value {
        Value::Null => Ok(None),
        Value::Object(map) => {
            let mut out = BTreeSet::new();
            for (key, raw) in map {
                let Some(uid) = parse_decimal_i64(key) else {
                    return Err(BrokerError::policy(
                        "allowed_uids must be a frozenset or None",
                    ));
                };
                let Some(allowed) = raw.as_bool() else {
                    return Err(BrokerError::policy(
                        "allowed_uids must be a frozenset or None",
                    ));
                };
                if allowed {
                    out.insert(uid);
                }
            }
            Ok(Some(out))
        }
        Value::Array(items) => {
            let mut out = BTreeSet::new();
            for item in items {
                let Some(uid) = strict_int_from_value(item) else {
                    return Err(BrokerError::policy(
                        "allowed_uids must be a frozenset or None",
                    ));
                };
                out.insert(uid);
            }
            Ok(Some(out))
        }
        _ => Err(BrokerError::policy(
            "allowed_uids must be a frozenset or None",
        )),
    }
}

fn parse_decimal_i64(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

/// Returns the platform refusal for the Unix socket transport, if any.
///
/// Windows refuses AF_UNIX matching `broker_socket_windows.go`.
#[must_use]
pub fn broker_socket_platform_error() -> Option<BrokerError> {
    #[cfg(windows)]
    {
        Some(BrokerError::base(AF_UNIX_UNAVAILABLE))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Reports whether SO_PEERCRED peer credential checks are available.
#[must_use]
pub fn broker_peer_credentials_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Checks socket path ownership against the current effective UID.
///
/// Linux compares `st_uid` with `geteuid`; other POSIX hosts fail closed;
/// Windows returns true matching `broker_socket_windows.go` (AF_UNIX is
/// refused earlier on Windows).
#[must_use]
pub fn broker_path_owned_by_current_user(metadata: Option<&fs::Metadata>) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(metadata) = metadata else {
            return false;
        };
        let uid = rustix::process::geteuid().as_raw();
        metadata.uid() == uid
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = metadata;
        false
    }
    #[cfg(windows)]
    {
        let _ = metadata;
        true
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = metadata;
        false
    }
}

/// Returns the current effective UID when the platform exposes one.
#[must_use]
pub fn broker_current_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        Some(rustix::process::geteuid().as_raw())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Checks whether the peer of a Unix socket connection is allowed by
/// `allowed_uids`.
///
/// A `None` allowlist permits every peer. On Linux a SO_PEERCRED failure or
/// missing credential fails closed; on non-Linux POSIX hosts a non-null
/// allowlist fails closed.
#[cfg(unix)]
#[must_use]
pub fn broker_peer_allowed(
    conn: &std::os::unix::net::UnixStream,
    allowed_uids: Option<&BTreeSet<i64>>,
) -> bool {
    let Some(allowed) = allowed_uids else {
        return true;
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        let Ok(credentials) = rustix::net::sockopt::socket_peercred(conn.as_fd()) else {
            return false;
        };
        let uid = i64::from(credentials.uid.as_raw());
        allowed.contains(&uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (conn, allowed);
        false
    }
}

/// Validated Unix-domain socket broker server configuration.
#[cfg(unix)]
pub struct BrokerUnixServer {
    engine: Arc<BrokerEngine>,
    path: PathBuf,
    mode: u32,
    max_request_bytes: usize,
    max_connection_seconds: f64,
    slots: usize,
    allowed_uids: Option<BTreeSet<i64>>,
    metrics: Option<Arc<ProductionMetrics>>,
    state: std::sync::Mutex<unix_server::ServerState>,
}

#[cfg(unix)]
impl fmt::Debug for BrokerUnixServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerUnixServer")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Unix-domain socket broker transport (platform shell; refuses on Windows).
#[cfg(not(unix))]
pub struct BrokerUnixServer {
    metrics: Option<Arc<ProductionMetrics>>,
}

#[cfg(not(unix))]
impl fmt::Debug for BrokerUnixServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerUnixServer").finish_non_exhaustive()
    }
}

#[cfg(unix)]
mod unix_server {
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use crate::core::canon::{canonical_bytes, Value};

    use super::{
        broker_path_owned_by_current_user, broker_peer_allowed, parse_json_value, BrokerEngine,
        BrokerError, BROKER_MAX_REQUEST_BYTES,
    };

    pub(super) struct Shared {
        pub(super) closed: AtomicBool,
        pub(super) conns: Mutex<HashMap<u64, UnixStream>>,
        pub(super) next_id: AtomicU64,
    }

    #[derive(Default)]
    pub(super) struct ServerState {
        pub(super) started: bool,
        pub(super) shared: Option<Arc<Shared>>,
        pub(super) accept_handle: Option<JoinHandle<()>>,
    }

    pub(super) fn lock_conns(
        conns: &Mutex<HashMap<u64, UnixStream>>,
    ) -> MutexGuard<'_, HashMap<u64, UnixStream>> {
        conns.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    struct ConnGuard {
        shared: Arc<Shared>,
        id: u64,
    }

    impl Drop for ConnGuard {
        fn drop(&mut self) {
            lock_conns(&self.shared.conns).remove(&self.id);
        }
    }

    pub(super) fn start_listener(
        path: &std::path::Path,
        mode: u32,
        max_request_bytes: usize,
        max_connection_seconds: f64,
        slots: usize,
        allowed_uids: Option<BTreeSet<i64>>,
        engine: Arc<BrokerEngine>,
    ) -> Result<(Arc<Shared>, JoinHandle<()>), BrokerError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(BrokerError::base(
                        "broker socket path exists and is not a socket",
                    ));
                }
                if !broker_path_owned_by_current_user(Some(&metadata)) {
                    return Err(BrokerError::base(
                        "broker socket path is owned by another account",
                    ));
                }
                if fs::remove_file(path).is_err() {
                    return Err(BrokerError::base(
                        "stale broker socket could not be removed",
                    ));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(BrokerError::base("broker socket path is not inspectable"));
            }
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        if fs::create_dir_all(parent).is_err() {
            return Err(BrokerError::base("broker listener failed"));
        }
        let listener =
            UnixListener::bind(path).map_err(|_| BrokerError::base("broker listener failed"))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        if listener.set_nonblocking(true).is_err() {
            let _ = fs::remove_file(path);
            return Err(BrokerError::base("broker listener failed"));
        }
        let shared = Arc::new(Shared {
            closed: AtomicBool::new(false),
            conns: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        });
        let thread_shared = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            accept_loop(
                listener,
                thread_shared,
                engine,
                max_request_bytes,
                max_connection_seconds,
                slots,
                allowed_uids,
            );
        });
        Ok((shared, handle))
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_loop(
        listener: UnixListener,
        shared: Arc<Shared>,
        engine: Arc<BrokerEngine>,
        max_request_bytes: usize,
        max_connection_seconds: f64,
        slots: usize,
        allowed_uids: Option<BTreeSet<i64>>,
    ) {
        loop {
            if shared.closed.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    if shared.closed.load(Ordering::SeqCst) {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        break;
                    }
                    let tracked = match stream.try_clone() {
                        Ok(tracked) => tracked,
                        Err(_) => {
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                            continue;
                        }
                    };
                    let mut conns = lock_conns(&shared.conns);
                    if shared.closed.load(Ordering::SeqCst) || conns.len() >= slots {
                        drop(conns);
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
                    conns.insert(id, tracked);
                    drop(conns);
                    let guard = ConnGuard {
                        shared: Arc::clone(&shared),
                        id,
                    };
                    let thread_engine = Arc::clone(&engine);
                    let thread_allowed = allowed_uids.clone();
                    thread::spawn(move || {
                        let _guard = guard;
                        let _ = stream.set_nonblocking(false);
                        let deadline =
                            Instant::now() + Duration::from_secs_f64(max_connection_seconds);
                        handle_connection(
                            stream,
                            &thread_engine,
                            thread_allowed.as_ref(),
                            max_request_bytes,
                            deadline,
                        );
                    });
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    if shared.closed.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    pub(super) fn active_connections(shared: &Arc<Shared>) -> usize {
        lock_conns(&shared.conns).len()
    }

    pub(super) fn shutdown(shared: &Arc<Shared>) {
        shared.closed.store(true, Ordering::SeqCst);
        let conns = lock_conns(&shared.conns);
        for stream in conns.values() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    pub(super) fn wait_for_handlers(shared: &Arc<Shared>, max_connection_seconds: f64) {
        let deadline = Instant::now() + Duration::from_secs_f64(max_connection_seconds + 1.0);
        loop {
            let empty = {
                let conns = lock_conns(&shared.conns);
                conns.is_empty()
            };
            if empty || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        lock_conns(&shared.conns).clear();
    }

    fn handle_connection(
        mut stream: UnixStream,
        engine: &Arc<BrokerEngine>,
        allowed_uids: Option<&BTreeSet<i64>>,
        max_request_bytes: usize,
        deadline: Instant,
    ) {
        if !broker_peer_allowed(&stream, allowed_uids) {
            return;
        }
        let Some(data) = read_line(&mut stream, deadline, max_request_bytes) else {
            return;
        };
        let line = match data.iter().position(|&byte| byte == b'\n') {
            Some(index) => &data[..index],
            None => &data[..],
        };
        if line.is_empty() {
            return;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            return;
        };
        let Ok(request) = parse_json_value(text) else {
            return;
        };
        let Ok(response) = engine.handle_request_value(&request) else {
            return;
        };
        let Ok(payload) = canonical_bytes(&Value::Object(response)) else {
            return;
        };
        let mut out = payload;
        out.push(b'\n');
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let remaining = deadline.saturating_duration_since(now);
        if stream.set_write_timeout(Some(remaining)).is_err() {
            return;
        }
        let mut offset = 0usize;
        while offset < out.len() {
            match stream.write(&out[offset..]) {
                Ok(0) => return,
                Ok(written) => offset += written,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
    }

    fn read_line(
        stream: &mut UnixStream,
        deadline: Instant,
        max_request_bytes: usize,
    ) -> Option<Vec<u8>> {
        let mut data: Vec<u8> = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline.saturating_duration_since(now);
            if stream.set_read_timeout(Some(remaining)).is_err() {
                return None;
            }
            match stream.read(&mut buffer) {
                Ok(0) => {
                    if data.is_empty() || data.len() > max_request_bytes {
                        return None;
                    }
                    return Some(data);
                }
                Ok(count) => {
                    let chunk = &buffer[..count];
                    data.extend_from_slice(chunk);
                    if chunk.contains(&b'\n') {
                        if data.len() > max_request_bytes {
                            return None;
                        }
                        return Some(data);
                    }
                    if data.len() > max_request_bytes {
                        return None;
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }

    pub(super) fn validate_new(
        options: &super::BrokerUnixServerOptions,
    ) -> Result<(u32, usize, f64, usize), BrokerError> {
        if let Some(error) = super::broker_socket_platform_error() {
            return Err(error);
        }
        if options.allowed_uids.is_some() && !super::broker_peer_credentials_supported() {
            return Err(BrokerError::policy(super::SO_PEERCRED_UNAVAILABLE));
        }
        let max_connection_seconds = match options.max_connection_seconds {
            None => 10.0,
            Some(value) => {
                if !value.is_finite() || value <= 0.0 {
                    return Err(BrokerError::policy(
                        "max_connection_seconds must be positive",
                    ));
                }
                if value > crate::helpers::MAX_TIMEOUT_SECONDS {
                    return Err(BrokerError::policy(
                        "max_connection_seconds must not exceed 31536000 seconds",
                    ));
                }
                value
            }
        };
        let max_connections = match options.max_connections {
            None => 32,
            Some(value) => {
                if value <= 0 {
                    return Err(BrokerError::policy(
                        "max_connections must be a positive int",
                    ));
                }
                usize::try_from(value).unwrap_or(usize::MAX)
            }
        };
        let mode = match options.mode {
            None => 0o600,
            Some(value) => {
                if value < 0 || (value as u32) & !0o600 != 0 {
                    return Err(BrokerError::policy(
                        "mode must permit owner read/write only",
                    ));
                }
                value as u32
            }
        };
        let max_request_bytes = match options.max_request_bytes {
            None => BROKER_MAX_REQUEST_BYTES,
            Some(value) => {
                if value <= 0 || value as usize > BROKER_MAX_REQUEST_BYTES {
                    return Err(BrokerError::policy("max_request_bytes is out of range"));
                }
                value as usize
            }
        };
        Ok((
            mode,
            max_request_bytes,
            max_connection_seconds,
            max_connections,
        ))
    }
}

#[cfg(unix)]
impl BrokerUnixServer {
    /// Validates configuration and constructs a broker server.
    pub fn new(
        engine: Arc<BrokerEngine>,
        socket_path: impl Into<PathBuf>,
        options: BrokerUnixServerOptions,
    ) -> Result<Self, BrokerError> {
        if let Some(error) = broker_socket_platform_error() {
            return Err(error);
        }
        let (mode, max_request_bytes, max_connection_seconds, slots) =
            unix_server::validate_new(&options)?;
        Ok(Self {
            engine,
            path: socket_path.into(),
            mode,
            max_request_bytes,
            max_connection_seconds,
            slots,
            allowed_uids: options.allowed_uids,
            metrics: None,
            state: std::sync::Mutex::new(unix_server::ServerState::default()),
        })
    }

    /// Sets the metrics registry exposed for the optional metrics endpoint.
    pub fn set_metrics(&mut self, metrics: Arc<ProductionMetrics>) {
        self.metrics = Some(metrics);
    }

    /// Returns the attached metrics registry.
    #[must_use]
    pub fn metrics(&self) -> Option<&Arc<ProductionMetrics>> {
        self.metrics.as_ref()
    }

    /// Returns the number of client connections currently tracked by the server.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        state
            .shared
            .as_ref()
            .map_or(0, unix_server::active_connections)
    }

    /// Removes a stale socket, binds the socket path and begins accepting.
    pub fn start(&self) -> Result<(), BrokerError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if state.started {
            return Err(BrokerError::base("broker server already started"));
        }
        let (shared, handle) = unix_server::start_listener(
            &self.path,
            self.mode,
            self.max_request_bytes,
            self.max_connection_seconds,
            self.slots,
            self.allowed_uids.clone(),
            Arc::clone(&self.engine),
        )?;
        state.started = true;
        state.shared = Some(shared);
        state.accept_handle = Some(handle);
        Ok(())
    }

    /// Closes the listener and active connections and removes the socket.
    pub fn stop(&self) -> Result<(), BrokerError> {
        let (shared, handle, was_started) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let was_started = state.started;
            state.started = false;
            (state.shared.take(), state.accept_handle.take(), was_started)
        };
        if let Some(shared) = &shared {
            unix_server::shutdown(shared);
        }
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        if let Some(shared) = &shared {
            unix_server::wait_for_handlers(shared, self.max_connection_seconds);
        }
        if was_started && fs::symlink_metadata(&self.path).is_ok() {
            let _ = fs::remove_file(&self.path);
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for BrokerUnixServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(not(unix))]
impl BrokerUnixServer {
    /// Refuses AF_UNIX construction on platforms without Unix domain sockets.
    pub fn new(
        _engine: Arc<BrokerEngine>,
        _socket_path: impl Into<PathBuf>,
        _options: BrokerUnixServerOptions,
    ) -> Result<Self, BrokerError> {
        Err(broker_socket_platform_error()
            .unwrap_or_else(|| BrokerError::base(AF_UNIX_UNAVAILABLE)))
    }

    /// Sets the metrics registry exposed for the optional metrics endpoint.
    pub fn set_metrics(&mut self, metrics: Arc<ProductionMetrics>) {
        self.metrics = Some(metrics);
    }

    /// Returns the attached metrics registry.
    #[must_use]
    pub fn metrics(&self) -> Option<&Arc<ProductionMetrics>> {
        self.metrics.as_ref()
    }

    /// Returns zero because Unix domain sockets are unavailable here.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        0
    }

    /// Refuses to start on platforms without Unix domain sockets.
    pub fn start(&self) -> Result<(), BrokerError> {
        Err(BrokerError::base(AF_UNIX_UNAVAILABLE))
    }

    /// Idempotent no-op stop on platforms without Unix domain sockets.
    pub fn stop(&self) -> Result<(), BrokerError> {
        Ok(())
    }
}

/// Generates a default 64-hex request nonce for broker clients.
#[must_use]
pub fn default_broker_nonce() -> String {
    random_bytes(32).map_or_else(|_| String::new(), |raw| bytes_to_hex(&raw))
}

/// Returns the generated broker auth/state error module version marker.
#[must_use]
pub const fn broker_version() -> &'static str {
    BROKER_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_and_hex_helpers_match_reference() {
        assert!(is_valid_token("A0_.:-z"));
        assert!(is_valid_token(&"a".repeat(64)));
        assert!(!is_valid_token(&"a".repeat(65)));
        assert!(!is_valid_token("-bad"));
        assert!(!is_valid_token(""));
        assert!(is_hex64(&"ab".repeat(32)));
        assert!(!is_hex64(&"AB".repeat(32)));
        assert!(!is_hex64("bad"));
    }

    #[test]
    fn parse_json_value_preserves_integers_and_rejects_trailing_data() {
        assert_eq!(
            parse_json_value("{\"a\":1}").expect("object"),
            Value::Object({
                let mut map = Object::new();
                map.insert("a".to_owned(), Value::Int(1));
                map
            })
        );
        assert_eq!(
            parse_json_value("[1,2.5]").expect("array"),
            Value::Array(vec![Value::Int(1), Value::Float(2.5.into())])
        );
        assert!(parse_json_value("1 2").is_err());
        assert!(parse_json_value("").is_err());
    }

    #[test]
    fn int_from_value_compat_used_for_uid_lists() {
        let mut map = Object::new();
        map.insert("1000".to_owned(), Value::Bool(false));
        map.insert("1001".to_owned(), Value::Bool(true));
        let allowed = parse_allowed_uids(&Value::Object(map))
            .expect("valid uid map")
            .expect("set");
        assert!(!allowed.contains(&1000));
        assert!(allowed.contains(&1001));
        let bad = parse_allowed_uids(&Value::Object({
            let mut map = Object::new();
            map.insert("1000".to_owned(), Value::Str("yes".to_owned()));
            map
        }));
        assert!(matches!(bad, Err(BrokerError::Policy(_))));
        assert_eq!(crate::helpers::int_from_value(&Value::Int(7)), Some(7));
        assert_eq!(parse_allowed_uids(&Value::Null).expect("null"), None);
    }
}
