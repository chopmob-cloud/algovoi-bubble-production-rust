// SPDX-License-Identifier: Apache-2.0
//! Durable append-only signed hash-chained audit log ported from
//! `audit_log.go`, the Python reference `audit_log.py` and the TypeScript
//! reference `audit_log.ts`.
//!
//! Each record is a hybrid-signed statement over a canonical payload carrying
//! the sequence, previous hash, caller, operation, key, request digest and
//! outcome. Records are written and fsynced, then the head is anchored before
//! append returns. If anchoring fails the record is rolled back by truncation
//! so no authority is returned without an anchor. A pending anchor file
//! documents an in-flight append across crashes and is recovered on reload.

use std::fs::{self, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::core::canon::{canonical_bytes, dumps, loads, Object, Value};
use crate::core::era_kdf::sha256_hex;
use crate::helpers::int_from_value;
use crate::production_common::{
    fsync_directory, sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey,
    SignOptions, VerifyOptions, PRODUCTION_SUITE,
};
use crate::production_metrics::{MetricNumber, MetricOptions, ProductionMetrics};
use crate::witness::verify_receipt_object;
use crate::write_all::write_all_sync;

/// Audit record schema identifier.
pub const AUDIT_SCHEMA: &str = "bubble-production-audit-v1";
/// Default broker version recorded in each payload.
pub const BROKER_VERSION: &str = "0.1.0";
/// Default policy version recorded in each payload.
pub const POLICY_VERSION: &str = "bubble-production-profile-v1";
/// Genesis previous-hash value (64 zero characters).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_RECORD_KEYS: [&str; 6] = [
    "classical_signature",
    "era",
    "payload",
    "pqc_signature",
    "record_hash",
    "suite_id",
];

/// Audit log refusal.
///
/// The Go references distinguish `*AuditError` from the `*AuditAnchorError`
/// wrapper that unwraps to it. Rust keeps both in one matchable enum so every
/// refusal is an [`AuditError`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditError {
    /// Base audit-chain or input refusal.
    #[error("{0}")]
    Base(String),
    /// External anchor or anchor-receipt refusal.
    #[error("{0}")]
    Anchor(String),
}

impl AuditError {
    /// Constructs a base refusal.
    #[must_use]
    pub fn base(message: impl Into<String>) -> Self {
        Self::Base(message.into())
    }

    /// Constructs an anchor refusal.
    #[must_use]
    pub fn anchor(message: impl Into<String>) -> Self {
        Self::Anchor(message.into())
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Base(message) | Self::Anchor(message) => message,
        }
    }

    /// Reports whether this refusal is an anchor refusal.
    #[must_use]
    pub fn is_anchor(&self) -> bool {
        matches!(self, Self::Anchor(_))
    }
}

/// Anchors a log head and returns a receipt.
///
/// Errors returned as [`AuditError::Anchor`] are propagated unchanged; any
/// other error is wrapped with the `audit anchor failed: ` prefix.
pub type AuditAnchorFn = Arc<dyn Fn(&str, i64, &str) -> Result<Value, AuditError> + Send + Sync>;

/// Verifies an anchor receipt.
pub type AuditAnchorVerifier = Arc<dyn Fn(&Object) -> bool + Send + Sync>;

/// Clock returning Unix seconds.
pub type AuditClock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Injectable file-removal hook used to exercise pending-cleanup failures.
pub type AuditRemoveFileFn = Arc<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;

/// Read-only view over an external anchor owner (for example a witness).
pub trait AuditHeadOwner: Send + Sync {
    /// Returns the owner's head for `stream_id`, or `None` when absent.
    fn head(&self, stream_id: &str) -> Result<Option<Object>, String>;
}

/// Configures [`AuditLog::new`].
#[derive(Clone, Default)]
pub struct AuditLogOptions {
    /// Anchor callback; required.
    pub anchor: Option<AuditAnchorFn>,
    /// Verification key for witness receipts when no verifier is supplied.
    pub anchor_public: Option<HybridPublicKey>,
    /// Optional receipt verifier; takes precedence over `anchor_public`.
    pub anchor_verifier: Option<AuditAnchorVerifier>,
    /// Optional anchor owner whose head is checked for alignment on load.
    pub anchor_owner: Option<Arc<dyn AuditHeadOwner>>,
    /// Stream identifier; `None` or an empty string selects `broker-audit`.
    pub stream_id: Option<String>,
    /// Clock returning Unix seconds; defaults to the system clock.
    pub clock: Option<AuditClock>,
    /// Policy version; `None` or an empty string selects [`POLICY_VERSION`].
    pub policy_version: Option<String>,
    /// Broker version; `None` or an empty string selects [`BROKER_VERSION`].
    pub broker_version: Option<String>,
    /// Optional metrics registry for chain and anchor failures.
    pub metrics: Option<Arc<ProductionMetrics>>,
    /// Optional file-removal hook; defaults to `std::fs::remove_file`.
    pub remove_file: Option<AuditRemoveFileFn>,
}

impl std::fmt::Debug for AuditLogOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogOptions")
            .field("anchor", &self.anchor.is_some())
            .field("anchor_public", &self.anchor_public.is_some())
            .field("anchor_verifier", &self.anchor_verifier.is_some())
            .field("anchor_owner", &self.anchor_owner.is_some())
            .field("stream_id", &self.stream_id)
            .field("clock", &self.clock.is_some())
            .field("policy_version", &self.policy_version)
            .field("broker_version", &self.broker_version)
            .field("metrics", &self.metrics.is_some())
            .field("remove_file", &self.remove_file.is_some())
            .finish()
    }
}

/// One append request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditEntry {
    /// Lowercase record type token.
    pub record_type: String,
    /// Caller token.
    pub caller: String,
    /// Operation token.
    pub operation: String,
    /// Key identifier token.
    pub key_id: String,
    /// Algorithm token.
    pub algorithm: String,
    /// 64 lowercase hex request digest.
    pub request_digest: String,
    /// Outcome token.
    pub outcome: String,
    /// Optional 64 lowercase hex message digest or empty.
    pub message_digest: String,
}

struct AuditState {
    sequence: i64,
    head: String,
}

/// Durable append-only signed hash-chained audit log.
pub struct AuditLog {
    metrics: Option<Arc<ProductionMetrics>>,
    keypair: HybridKeyPair,
    public: HybridPublicKey,
    path: PathBuf,
    anchor: AuditAnchorFn,
    anchor_owner: Option<Arc<dyn AuditHeadOwner>>,
    anchor_public: Option<HybridPublicKey>,
    anchor_verifier: Option<AuditAnchorVerifier>,
    stream_id: String,
    clock: AuditClock,
    policy_version: String,
    broker_version: String,
    state: Mutex<AuditState>,
    remove_file: AuditRemoveFileFn,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditLog(<private key hidden>)")
    }
}

fn system_clock_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn is_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..].iter().all(|&byte| {
        byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b':' || byte == b'-'
    })
}

fn is_record_type(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Reports whether `value` is 64 lowercase hex characters.
#[must_use]
pub fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn require_hex64(value: &str, name: &str, allow_empty: bool) -> Result<(), AuditError> {
    if allow_empty && value.is_empty() {
        return Ok(());
    }
    if !is_hex64(value) {
        return Err(AuditError::base(format!(
            "{name} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn require_token(value: &str, name: &str) -> Result<(), AuditError> {
    if !is_token(value) {
        return Err(AuditError::base(format!("{name} must be a bounded token")));
    }
    Ok(())
}

/// Returns the hex SHA-256 of the canonical payload.
pub fn record_hash(payload: &Object) -> Result<String, AuditError> {
    let encoded = canonical_bytes(&Value::Object(payload.clone()))
        .map_err(|error| AuditError::base(error.message))?;
    Ok(sha256_hex(&encoded))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

#[cfg(unix)]
fn set_private(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_private(_path: &Path) {}

fn open_append_private(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

fn open_create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

// ---------------------------------------------------------------------------
// Permissive JSON syntax probe
// ---------------------------------------------------------------------------

/// Classification of a JSON probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonProbe {
    /// Syntactically valid JSON with an object at top level.
    Object,
    /// Syntactically valid JSON with a non-object value at top level.
    NonObject,
    /// Not valid JSON.
    Invalid,
}

struct Probe<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Probe<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<()> {
        if depth > 1000 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string(),
            b't' => self.parse_literal(b"true"),
            b'f' => self.parse_literal(b"false"),
            b'n' => self.parse_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn parse_literal(&mut self, literal: &[u8]) -> Option<()> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<()> {
        self.pos += 1;
        self.skip_ws();
        if self.consume(b'}') {
            return Some(());
        }
        loop {
            self.skip_ws();
            if self.peek()? != b'"' {
                return None;
            }
            self.parse_string()?;
            self.skip_ws();
            if !self.consume(b':') {
                return None;
            }
            self.parse_value(depth)?;
            self.skip_ws();
            if self.consume(b'}') {
                return Some(());
            }
            if !self.consume(b',') {
                return None;
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<()> {
        self.pos += 1;
        self.skip_ws();
        if self.consume(b']') {
            return Some(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            if self.consume(b']') {
                return Some(());
            }
            if !self.consume(b',') {
                return None;
            }
        }
    }

    fn parse_string(&mut self) -> Option<()> {
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(());
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = self.peek()?;
                    self.pos += 1;
                    match escape {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            if self.pos + 4 > self.bytes.len()
                                || !self.bytes[self.pos..self.pos + 4]
                                    .iter()
                                    .all(u8::is_ascii_hexdigit)
                            {
                                return None;
                            }
                            self.pos += 4;
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => self.pos += 1,
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => {
                self.pos += 1;
            }
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Some(())
    }
}

/// Classifies `text` as valid JSON object, valid non-object JSON or invalid.
pub(crate) fn probe_json(text: &str) -> JsonProbe {
    let mut probe = Probe::new(text);
    if probe.parse_value(0).is_none() {
        return JsonProbe::Invalid;
    }
    probe.skip_ws();
    if probe.pos != probe.bytes.len() {
        return JsonProbe::Invalid;
    }
    let mut first = 0;
    while first < probe.bytes.len() && matches!(probe.bytes[first], b' ' | b'\t' | b'\n' | b'\r') {
        first += 1;
    }
    if probe.bytes.get(first) == Some(&b'{') {
        JsonProbe::Object
    } else {
        JsonProbe::NonObject
    }
}

impl AuditLog {
    /// Validates options, loads and verifies an existing log.
    pub fn new(
        file_path: impl AsRef<Path>,
        keypair: &HybridKeyPair,
        options: AuditLogOptions,
    ) -> Result<Self, AuditError> {
        let Some(anchor) = options.anchor else {
            return Err(AuditError::base("audit anchor callback is required"));
        };
        let stream_id = match options.stream_id.as_deref() {
            Some(value) if !value.is_empty() => value.to_owned(),
            _ => "broker-audit".to_owned(),
        };
        require_token(&stream_id, "stream_id")?;
        let policy_version = match options.policy_version.as_deref() {
            Some(value) if !value.is_empty() => value.to_owned(),
            _ => POLICY_VERSION.to_owned(),
        };
        require_token(&policy_version, "policy_version")?;
        let broker_version = match options.broker_version.as_deref() {
            Some(value) if !value.is_empty() => value.to_owned(),
            _ => BROKER_VERSION.to_owned(),
        };
        require_token(&broker_version, "broker_version")?;
        let abs_path = std::path::absolute(file_path.as_ref())
            .unwrap_or_else(|_| file_path.as_ref().to_path_buf());
        let clock: AuditClock = match options.clock {
            Some(clock) => clock,
            None => Arc::new(system_clock_seconds),
        };
        let remove_file: AuditRemoveFileFn = match options.remove_file {
            Some(remove) => remove,
            None => Arc::new(|path: &Path| fs::remove_file(path)),
        };
        let log = Self {
            metrics: options.metrics,
            keypair: keypair.clone(),
            public: keypair.public().clone(),
            path: abs_path,
            anchor,
            anchor_owner: options.anchor_owner,
            anchor_public: options.anchor_public,
            anchor_verifier: options.anchor_verifier,
            stream_id,
            clock,
            policy_version,
            broker_version,
            state: Mutex::new(AuditState {
                sequence: 0,
                head: GENESIS_HASH.to_owned(),
            }),
            remove_file,
        };
        if fs::metadata(&log.path).is_ok() {
            let records = match log.read_and_verify() {
                Ok(records) => records,
                Err(error) => {
                    log.count_chain_failure();
                    return Err(error);
                }
            };
            {
                let mut state = log
                    .state
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if let Some(last) = records.last() {
                    if let Some(Value::Object(payload)) = last.get("payload") {
                        if let Some(sequence) = payload.get("sequence").and_then(int_from_value) {
                            state.sequence = sequence;
                        }
                        if let Some(Value::Str(hash)) = payload.get("_record_hash") {
                            state.head = hash.clone();
                        }
                    }
                }
            }
            {
                let mut state = log
                    .state
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                log.recover_pending(&mut state)?;
            }
        }
        log.check_witness_alignment()?;
        Ok(log)
    }

    /// Returns the audit signing public key.
    #[must_use]
    pub fn keypair_public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Returns the configured stream identifier.
    #[must_use]
    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    /// Returns the local sequence and head hash.
    #[must_use]
    pub fn head(&self) -> (i64, String) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        (state.sequence, state.head.clone())
    }

    fn count_chain_failure(&self) {
        if let Some(metrics) = &self.metrics {
            let _ = metrics.inc(
                "audit_chain_failures_total",
                Some(MetricNumber::Int(1)),
                MetricOptions::with_reason("audit_chain_failure"),
            );
        }
    }

    fn count_anchor_failure(&self) {
        if let Some(metrics) = &self.metrics {
            let _ = metrics.inc(
                "anchor_failures_total",
                Some(MetricNumber::Int(1)),
                MetricOptions::with_reason("anchor_failure"),
            );
        }
    }

    fn read_lines(&self) -> Result<Vec<Object>, AuditError> {
        let raw = match fs::read(&self.path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(AuditError::base("audit log is unreadable")),
        };
        let text = String::from_utf8_lossy(&raw);
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        let mut lines: Vec<&str> = normalized.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let mut records = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            let line_number = index + 1;
            if line.trim().is_empty() {
                return Err(AuditError::base(format!(
                    "audit log line {line_number} is blank"
                )));
            }
            match probe_json(line) {
                JsonProbe::Invalid => {
                    return Err(AuditError::base(format!(
                        "audit log line {line_number} is not JSON"
                    )));
                }
                JsonProbe::NonObject => {
                    return Err(AuditError::base(format!(
                        "audit log line {line_number} is not an object"
                    )));
                }
                JsonProbe::Object => {
                    let record = loads(line).map_err(|_| {
                        AuditError::base(format!("audit log line {line_number} is not JSON"))
                    })?;
                    records.push(record);
                }
            }
        }
        Ok(records)
    }

    fn read_and_verify(&self) -> Result<Vec<Object>, AuditError> {
        let mut records = self.read_lines()?;
        let mut previous = GENESIS_HASH.to_owned();
        for (expected_sequence, record) in (1_i64..).zip(records.iter_mut()) {
            let keys: Vec<&str> = record.keys().map(String::as_str).collect();
            if keys != AUDIT_RECORD_KEYS {
                return Err(AuditError::base("audit record has an unexpected shape"));
            }
            let Some(Value::Object(payload)) = record.get("payload") else {
                return Err(AuditError::base("audit record payload is not an object"));
            };
            let schema = payload.get("schema").and_then(Value::as_str).unwrap_or("");
            if schema != AUDIT_SCHEMA {
                return Err(AuditError::base("audit record schema is not supported"));
            }
            let sequence = payload.get("sequence").and_then(int_from_value);
            if sequence != Some(expected_sequence) {
                return Err(AuditError::base("audit sequence is not contiguous"));
            }
            let previous_hash = payload
                .get("previous_hash")
                .and_then(Value::as_str)
                .unwrap_or("");
            if previous_hash != previous {
                return Err(AuditError::base("audit previous hash mismatch"));
            }
            let record_hash_text = record
                .get("record_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let computed =
                record_hash(payload).map_err(|_| AuditError::base("audit record hash mismatch"))?;
            if record_hash_text != computed {
                return Err(AuditError::base("audit record hash mismatch"));
            }
            let mut statement_only = record.clone();
            statement_only.remove("record_hash");
            if !verify_signed_statement(
                &statement_only,
                &self.public,
                &VerifyOptions {
                    expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                    expected_era: 0,
                },
            ) {
                return Err(AuditError::base("audit record signature is invalid"));
            }
            let mut with_hash = payload.clone();
            with_hash.insert(
                "_record_hash".to_owned(),
                Value::Str(record_hash_text.clone()),
            );
            record.insert("payload".to_owned(), Value::Object(with_hash));
            previous = record_hash_text;
        }
        Ok(records)
    }

    /// Re-verifies the whole chain against the in-memory head.
    pub fn verify(&self) -> Result<Vec<Object>, AuditError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let records = match self.read_and_verify() {
            Ok(records) => records,
            Err(error) => {
                self.count_chain_failure();
                return Err(error);
            }
        };
        if i64::try_from(records.len()).ok() != Some(state.sequence) {
            self.count_chain_failure();
            return Err(AuditError::base("audit log truncation detected"));
        }
        let last_hash = records
            .last()
            .and_then(|record| record.get("record_hash"))
            .and_then(Value::as_str)
            .unwrap_or(GENESIS_HASH);
        if last_hash != state.head {
            self.count_chain_failure();
            return Err(AuditError::base("audit head mismatch"));
        }
        Ok(records)
    }

    fn validate_anchor(
        &self,
        receipt: &Value,
        stream_id: &str,
        sequence: i64,
        digest: &str,
    ) -> Result<(), AuditError> {
        let Some(map) = receipt.as_object() else {
            return Err(AuditError::anchor("anchor receipt must be a mapping"));
        };
        if map.get("stream_id").and_then(Value::as_str).unwrap_or("") != stream_id {
            return Err(AuditError::anchor("anchor receipt stream mismatch"));
        }
        if map.get("sequence").and_then(int_from_value) != Some(sequence) {
            return Err(AuditError::anchor("anchor receipt sequence mismatch"));
        }
        if map.get("digest").and_then(Value::as_str).unwrap_or("") != digest {
            return Err(AuditError::anchor("anchor receipt digest mismatch"));
        }
        let anchor_id = map.get("anchor_id").and_then(Value::as_str).unwrap_or("");
        if !is_token(anchor_id) {
            return Err(AuditError::anchor("anchor receipt id is invalid"));
        }
        let verified = if let Some(verifier) = &self.anchor_verifier {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verifier(map)))
                .unwrap_or(false)
        } else if let Some(public) = &self.anchor_public {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                verify_receipt_object(map, public)
            }))
            .unwrap_or(false)
        } else {
            return Err(AuditError::anchor(
                "anchor receipt verification key is unavailable",
            ));
        };
        if !verified {
            return Err(AuditError::anchor("anchor receipt signature is invalid"));
        }
        Ok(())
    }

    fn pending_path(&self) -> PathBuf {
        with_suffix(&self.path, ".pending")
    }

    fn clear_pending(&self) -> Result<(), AuditError> {
        let pending = self.pending_path();
        match (self.remove_file)(&pending) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(AuditError::anchor(
                    "audit pending anchor file could not be cleared",
                ));
            }
        }
        let _ = fsync_directory(parent_dir(&self.path));
        Ok(())
    }

    fn write_pending(&self, line: &[u8], sequence: i64, digest: &str) -> Result<(), AuditError> {
        let pending = self.pending_path();
        let line_text = std::str::from_utf8(line)
            .map_err(|_| AuditError::anchor("audit pending anchor file could not be written"))?;
        let mut payload = Object::new();
        payload.insert("digest".to_owned(), Value::Str(digest.to_owned()));
        payload.insert("line".to_owned(), Value::Str(line_text.to_owned()));
        payload.insert("sequence".to_owned(), Value::Int(sequence));
        let data = dumps(&Value::Object(payload))
            .map_err(|_| AuditError::anchor("audit pending anchor file could not be written"))?;
        let dir = parent_dir(&pending);
        if fs::create_dir_all(&dir).is_err() {
            return Err(AuditError::anchor(
                "audit pending anchor file could not be written",
            ));
        }
        let temp = with_suffix(&pending, ".tmp");
        let mut file = match open_create_private(&temp) {
            Ok(file) => file,
            Err(_) => {
                return Err(AuditError::anchor(
                    "audit pending anchor file could not be written",
                ));
            }
        };
        let write_result = write_all_sync(&mut file, data.as_bytes())
            .map_err(|error| error.message().to_owned())
            .and_then(|()| file.sync_all().map_err(|error| error.to_string()));
        drop(file);
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
            return Err(AuditError::anchor(
                "audit pending anchor file could not be written",
            ));
        }
        if fs::rename(&temp, &pending).is_err() {
            let _ = fs::remove_file(&temp);
            return Err(AuditError::anchor(
                "audit pending anchor file could not be written",
            ));
        }
        set_private(&pending);
        if fsync_directory(&dir).is_err() {
            return Err(AuditError::anchor(
                "audit pending anchor file could not be written",
            ));
        }
        Ok(())
    }

    fn recover_pending(&self, state: &mut AuditState) -> Result<(), AuditError> {
        let pending = self.pending_path();
        match fs::metadata(&pending) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => {
                return Err(AuditError::anchor(
                    "audit pending anchor file is unreadable",
                ));
            }
        }
        let raw = fs::read(&pending)
            .map_err(|_| AuditError::anchor("audit pending anchor file is unreadable"))?;
        let text = String::from_utf8_lossy(&raw);
        let record = match probe_json(&text) {
            JsonProbe::Invalid => {
                return Err(AuditError::anchor(
                    "audit pending anchor file is unreadable",
                ));
            }
            JsonProbe::NonObject => {
                return Err(AuditError::anchor("audit pending anchor file is malformed"));
            }
            JsonProbe::Object => loads(&text)
                .map_err(|_| AuditError::anchor("audit pending anchor file is malformed"))?,
        };
        let keys: Vec<&str> = record.keys().map(String::as_str).collect();
        if keys != ["digest", "line", "sequence"] {
            return Err(AuditError::anchor("audit pending anchor file is malformed"));
        }
        let sequence = record.get("sequence").and_then(int_from_value);
        let digest = record.get("digest").and_then(Value::as_str).unwrap_or("");
        let line = record.get("line").and_then(Value::as_str);
        let Some(sequence) = sequence else {
            return Err(AuditError::anchor("audit pending anchor file is malformed"));
        };
        let Some(line) = line else {
            return Err(AuditError::anchor("audit pending anchor file is malformed"));
        };
        if !is_hex64(digest) || !line.ends_with('\n') {
            return Err(AuditError::anchor("audit pending anchor file is malformed"));
        }
        if sequence != state.sequence && sequence != state.sequence + 1 {
            return Err(AuditError::anchor(
                "audit pending anchor sequence does not follow local head",
            ));
        }
        if sequence == state.sequence && digest != state.head {
            return Err(AuditError::anchor(
                "audit pending anchor does not match local head",
            ));
        }
        let line_record = match probe_json(line) {
            JsonProbe::Invalid => {
                return Err(AuditError::anchor("audit pending anchor line is not JSON"));
            }
            JsonProbe::NonObject => {
                return Err(AuditError::anchor(
                    "audit pending anchor line does not match digest",
                ));
            }
            JsonProbe::Object => loads(line)
                .map_err(|_| AuditError::anchor("audit pending anchor line is not JSON"))?,
        };
        if line_record
            .get("record_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            != digest
        {
            return Err(AuditError::anchor(
                "audit pending anchor line does not match digest",
            ));
        }
        let receipt = match (self.anchor)(&self.stream_id, sequence, digest) {
            Ok(receipt) => receipt,
            Err(error) => {
                if error.is_anchor() {
                    return Err(error);
                }
                return Err(AuditError::anchor(format!(
                    "audit anchor failed: {}",
                    error.message()
                )));
            }
        };
        self.validate_anchor(&receipt, &self.stream_id, sequence, digest)?;
        if sequence == state.sequence + 1 {
            let dir = parent_dir(&self.path);
            if fs::create_dir_all(&dir).is_err() {
                return Err(AuditError::anchor(
                    "audit pending anchor line could not be appended",
                ));
            }
            let mut file = match open_append_private(&self.path) {
                Ok(file) => file,
                Err(_) => {
                    return Err(AuditError::anchor(
                        "audit pending anchor line could not be appended",
                    ));
                }
            };
            let result = write_all_sync(&mut file, line.as_bytes())
                .map_err(|error| error.message().to_owned())
                .and_then(|()| file.sync_all().map_err(|error| error.to_string()));
            drop(file);
            if result.is_err() {
                return Err(AuditError::anchor(
                    "audit pending anchor line could not be appended",
                ));
            }
            let _ = fsync_directory(&dir);
            state.sequence = sequence;
            state.head = digest.to_owned();
        }
        self.clear_pending()
    }

    fn check_witness_alignment(&self) -> Result<(), AuditError> {
        let Some(owner) = &self.anchor_owner else {
            return Ok(());
        };
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let head_result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| owner.head(&self.stream_id)));
        let remote = match head_result {
            Ok(Ok(remote)) => remote,
            Ok(Err(error)) => {
                return Err(AuditError::anchor(format!(
                    "audit anchor head could not be read: {error}"
                )));
            }
            Err(payload) => {
                let message = if let Some(text) = payload.downcast_ref::<&str>() {
                    (*text).to_owned()
                } else if let Some(text) = payload.downcast_ref::<String>() {
                    text.clone()
                } else {
                    "panic".to_owned()
                };
                return Err(AuditError::anchor(format!(
                    "audit anchor head panicked: {message}"
                )));
            }
        };
        let Some(remote) = remote else {
            if state.sequence != 0 {
                return Err(AuditError::anchor(
                    "audit anchor has no head for a non-empty local log",
                ));
            }
            return Ok(());
        };
        let seq = remote.get("sequence").and_then(int_from_value);
        let digest = remote.get("digest").and_then(Value::as_str);
        let (Some(seq), Some(digest)) = (seq, digest) else {
            return Err(AuditError::anchor("audit anchor head is malformed"));
        };
        if seq != state.sequence || digest != state.head {
            return Err(AuditError::anchor(
                "audit anchor head does not match local audit head",
            ));
        }
        Ok(())
    }

    fn ensure_anchor_current(&self, state: &AuditState) -> Result<(), AuditError> {
        if state.sequence == 0 {
            return Ok(());
        }
        let result = match (self.anchor)(&self.stream_id, state.sequence, &state.head) {
            Ok(receipt) => {
                self.validate_anchor(&receipt, &self.stream_id, state.sequence, &state.head)
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                self.count_anchor_failure();
                if error.is_anchor() {
                    Err(error)
                } else {
                    Err(AuditError::anchor(format!(
                        "audit anchor failed: {}",
                        error.message()
                    )))
                }
            }
        }
    }

    /// Re-anchors the current local head.
    pub fn reconcile_anchor(&self) -> Result<(), AuditError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.ensure_anchor_current(&state)
    }

    fn append_locked(
        &self,
        state: &mut AuditState,
        entry: &AuditEntry,
    ) -> Result<Object, AuditError> {
        if !is_record_type(&entry.record_type) {
            return Err(AuditError::base("record_type must be a lowercase token"));
        }
        require_token(&entry.caller, "caller")?;
        require_token(&entry.operation, "operation")?;
        require_token(&entry.key_id, "key_id")?;
        require_token(&entry.algorithm, "algorithm")?;
        require_token(&entry.outcome, "outcome")?;
        require_hex64(&entry.request_digest, "request_digest", false)?;
        require_hex64(&entry.message_digest, "message_digest", true)?;
        let timestamp = (self.clock)();
        if timestamp < 0 {
            return Err(AuditError::base(
                "audit timestamp must be a non-negative int",
            ));
        }
        self.recover_pending(state)?;
        let sequence = state.sequence + 1;
        let mut payload = Object::new();
        payload.insert("schema".to_owned(), Value::Str(AUDIT_SCHEMA.to_owned()));
        payload.insert("version".to_owned(), Value::Int(1));
        payload.insert("sequence".to_owned(), Value::Int(sequence));
        payload.insert("previous_hash".to_owned(), Value::Str(state.head.clone()));
        payload.insert("timestamp".to_owned(), Value::Int(timestamp));
        payload.insert(
            "record_type".to_owned(),
            Value::Str(entry.record_type.clone()),
        );
        payload.insert("caller".to_owned(), Value::Str(entry.caller.clone()));
        payload.insert("operation".to_owned(), Value::Str(entry.operation.clone()));
        payload.insert("key_id".to_owned(), Value::Str(entry.key_id.clone()));
        payload.insert("algorithm".to_owned(), Value::Str(entry.algorithm.clone()));
        payload.insert(
            "request_digest".to_owned(),
            Value::Str(entry.request_digest.clone()),
        );
        payload.insert(
            "message_digest".to_owned(),
            Value::Str(entry.message_digest.clone()),
        );
        payload.insert("outcome".to_owned(), Value::Str(entry.outcome.clone()));
        payload.insert(
            "policy_version".to_owned(),
            Value::Str(self.policy_version.clone()),
        );
        payload.insert(
            "broker_version".to_owned(),
            Value::Str(self.broker_version.clone()),
        );
        let statement = sign_payload(
            &self.keypair,
            &payload,
            &SignOptions {
                era: 0,
                suite_id: Some(PRODUCTION_SUITE.to_owned()),
            },
        )
        .map_err(|error| AuditError::base(error.message().to_owned()))?;
        let digest =
            record_hash(&payload).map_err(|_| AuditError::base("audit record hash mismatch"))?;
        let mut record = statement;
        record.insert("record_hash".to_owned(), Value::Str(digest.clone()));
        let canonical = canonical_bytes(&Value::Object(record.clone()))
            .map_err(|_| AuditError::base("audit record could not be encoded"))?;
        let mut line = canonical;
        line.push(b'\n');
        let dir = parent_dir(&self.path);
        if fs::create_dir_all(&dir).is_err() {
            return Err(AuditError::anchor("audit log could not be written"));
        }
        let size = fs::metadata(&self.path).map_or(0, |metadata| metadata.len());
        self.write_pending(&line, sequence, &digest)?;
        let append_result = (|| -> Result<(), String> {
            let mut file = open_append_private(&self.path).map_err(|error| error.to_string())?;
            set_private(&self.path);
            write_all_sync(&mut file, &line).map_err(|error| error.message().to_owned())?;
            file.sync_all().map_err(|error| error.to_string())?;
            Ok(())
        })();
        if let Err(error) = append_result {
            if let Ok(file) = OpenOptions::new().read(true).write(true).open(&self.path) {
                if file.set_len(size).is_ok() {
                    let _ = file.sync_all();
                }
                drop(file);
                let _ = fsync_directory(&dir);
            }
            let _ = self.clear_pending();
            return Err(AuditError::base(error));
        }
        let _ = fsync_directory(&dir);
        let anchor_result = match (self.anchor)(&self.stream_id, sequence, &digest) {
            Ok(receipt) => self.validate_anchor(&receipt, &self.stream_id, sequence, &digest),
            Err(error) => Err(error),
        };
        if let Err(error) = anchor_result {
            self.count_anchor_failure();
            if let Ok(file) = OpenOptions::new().read(true).write(true).open(&self.path) {
                if file.set_len(size).is_ok() {
                    let _ = file.sync_all();
                }
                drop(file);
                let _ = fsync_directory(&dir);
            }
            let _ = self.clear_pending();
            if error.is_anchor() {
                return Err(error);
            }
            return Err(AuditError::anchor(format!(
                "audit anchor failed: {}",
                error.message()
            )));
        }
        state.sequence = sequence;
        state.head = digest;
        self.clear_pending()?;
        Ok(record)
    }

    /// Writes, fsyncs and anchors one audit record.
    pub fn append(&self, entry: &AuditEntry) -> Result<Object, AuditError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.append_locked(&mut state, entry)
    }
}
