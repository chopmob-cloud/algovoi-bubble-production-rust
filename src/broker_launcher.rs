// SPDX-License-Identifier: Apache-2.0
//! Reference broker launcher configuration helpers, ported from
//! `broker_launcher.go` with the Python/TypeScript references consulted where
//! behaviour differs.
//!
//! The witness client and signed audit log modules land in a separate wave;
//! [`build_broker_server`] therefore accepts a [`BrokerAuditRuntime`] seam that
//! constructs the audit sink (anchored by the witness client) and supplies the
//! shutdown wait for the CLI loop. Configuration validation, endpoint parsing,
//! callers/anchor loaders, error taxonomy and server wiring mirror the
//! reference.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use thiserror::Error;

use crate::broker_service::{
    BrokerAuditSink, BrokerEngine, BrokerEngineOptions, BrokerUnixServer, BrokerUnixServerOptions,
    CallerPolicy, BROKER_MAX_REQUEST_BYTES,
};
use crate::core::bytes::hex_to_bytes;
use crate::core::canon::{dumps, Object, Value};
use crate::key_store::load_hybrid_keypair;
use crate::metrics_http::{MetricsHTTPServer, MetricsHTTPServerOptions};
use crate::production_common::{HybridKeyPair, HybridPublicKey};
use crate::production_metrics::ProductionMetrics;

/// Mandatory broker launcher environment keys.
pub const BROKER_LAUNCHER_REQUIRED_ENV: [&str; 11] = [
    "BUBBLE_BROKER_KEY_FILE",
    "BUBBLE_BROKER_STATE",
    "BUBBLE_BROKER_AUDIT",
    "BUBBLE_BROKER_SOCKET",
    "BUBBLE_BROKER_ALLOWED_UID",
    "BUBBLE_BROKER_CALLERS_FILE",
    "BUBBLE_WITNESS_ENDPOINT",
    "BUBBLE_WITNESS_CA_FILE",
    "BUBBLE_WITNESS_CERTFILE",
    "BUBBLE_WITNESS_KEYFILE",
    "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE",
];

/// Reports broker launcher configuration or startup refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct LauncherError {
    /// Human-readable refusal message.
    pub message: String,
}

impl LauncherError {
    /// Constructs a launcher refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Startup failure classification: configuration refusals exit with code 2,
/// all other startup failures exit with code 3.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrokerStartupError {
    /// Launcher configuration or startup refusal (exit code 2).
    #[error("{0}")]
    Launcher(#[from] LauncherError),
    /// Non-launcher startup failure (exit code 3).
    #[error("{0}")]
    Other(String),
}

impl BrokerStartupError {
    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Launcher(error) => &error.message,
            Self::Other(message) => message,
        }
    }

    /// Reports whether this failure is a launcher configuration refusal.
    #[must_use]
    pub fn is_launcher(&self) -> bool {
        matches!(self, Self::Launcher(_))
    }
}

/// The parsed broker launcher configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    /// Owner-only hybrid key seed file.
    pub key_file: String,
    /// Persistent broker nonce/rate state path.
    pub state_path: String,
    /// Audit log path.
    pub audit_path: String,
    /// Unix-domain socket path.
    pub socket_path: String,
    /// Allowed peer UID.
    pub allowed_uid: i64,
    /// Callers policy file.
    pub callers_file: String,
    /// Witness host (normalized IP literal or hostname).
    pub witness_host: String,
    /// Witness TLS port.
    pub witness_port: i64,
    /// Witness TLS server name.
    pub witness_server_name: String,
    /// Witness CA bundle file.
    pub witness_ca_file: String,
    /// Broker client certificate file.
    pub witness_certfile: String,
    /// Broker client private key file.
    pub witness_keyfile: String,
    /// Pinned witness anchor public key file.
    pub witness_anchor_file: String,
    /// Caller id presented to the witness.
    pub caller_id: String,
    /// Maximum framed request bytes.
    pub max_request_bytes: i64,
    /// Whether the launcher requires memory locking.
    pub memlock: bool,
    /// Optional metrics HTTP host.
    pub metrics_host: String,
    /// Optional metrics HTTP port.
    pub metrics_port: i64,
}

impl fmt::Display for BrokerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrokerConfig(<paths, key material and environment hidden>)")
    }
}

impl fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Runtime dependencies not yet ported into this wave: the witness client and
/// the signed audit log that anchors through it.
pub trait BrokerAuditRuntime: Send + Sync {
    /// Builds the signed audit sink for `config` anchored by the witness
    /// client configured from the witness fields.
    fn build_audit(
        &self,
        config: &BrokerConfig,
        keypair: &HybridKeyPair,
        anchor_public: &HybridPublicKey,
        metrics: Arc<ProductionMetrics>,
    ) -> Result<Arc<dyn BrokerAuditSink>, BrokerStartupError>;

    /// Blocks until shutdown is requested by the host (SIGTERM/SIGINT in the
    /// broker binary).
    fn wait_for_shutdown(&self);
}

fn env_text<'a>(env: &'a Object, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

fn parse_py_int_value(value: Option<&Value>) -> Option<i64> {
    let Value::Str(text) = value? else {
        return None;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let start = usize::from(matches!(bytes[0], b'+' | b'-'));
    if start >= bytes.len() {
        return None;
    }
    if !bytes[start..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let parsed = trimmed.parse::<i64>().ok()?;
    if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&parsed) {
        return None;
    }
    Some(parsed)
}

fn ascii_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn has_whitespace(text: &str) -> bool {
    text.chars().any(char::is_whitespace)
}

fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        out[index] = value as u8;
    }
    Some(out)
}

fn parse_ipv6_side(side: &str, allow_ipv4_tail: bool) -> Option<Vec<u16>> {
    if side.is_empty() {
        return Some(Vec::new());
    }
    let groups: Vec<&str> = side.split(':').collect();
    let mut out = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        if group.contains('.') {
            if !allow_ipv4_tail || index + 1 != groups.len() {
                return None;
            }
            let v4 = parse_ipv4(group)?;
            out.push((u16::from(v4[0]) << 8) | u16::from(v4[1]));
            out.push((u16::from(v4[2]) << 8) | u16::from(v4[3]));
            continue;
        }
        if group.is_empty() || group.len() > 4 {
            return None;
        }
        let mut value: u16 = 0;
        for byte in group.bytes() {
            let digit = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a') + 10,
                b'A'..=b'F' => u16::from(byte - b'A') + 10,
                _ => return None,
            };
            value = value * 16 + digit;
        }
        out.push(value);
    }
    Some(out)
}

fn parse_ipv6(text: &str) -> Option<[u8; 16]> {
    let double_colon = text.find("::");
    if let Some(index) = double_colon {
        if text[index + 2..].contains("::") {
            return None;
        }
    }
    let groups: Vec<u16> = match double_colon {
        None => {
            let all = parse_ipv6_side(text, true)?;
            if all.len() != 8 {
                return None;
            }
            all
        }
        Some(index) => {
            let left = parse_ipv6_side(&text[..index], false)?;
            let right = parse_ipv6_side(&text[index + 2..], true)?;
            if left.len() + right.len() >= 8 {
                return None;
            }
            let mut combined = left;
            combined.resize(8 - right.len(), 0);
            combined.extend(right);
            if combined.len() != 8 {
                return None;
            }
            combined
        }
    };
    let mut out = [0u8; 16];
    for (index, group) in groups.iter().enumerate() {
        out[index * 2] = (group >> 8) as u8;
        out[index * 2 + 1] = (group & 0xff) as u8;
    }
    Some(out)
}

fn ipv6_to_string(bytes: &[u8; 16]) -> String {
    let all_zero_prefix = bytes[..10].iter().all(|&byte| byte == 0);
    if all_zero_prefix && bytes[10] == 0xff && bytes[11] == 0xff {
        return format!(
            "::ffff:{}.{}.{}.{}",
            bytes[12], bytes[13], bytes[14], bytes[15]
        );
    }
    let mut groups = [0u16; 8];
    for index in 0..8 {
        groups[index] = (u16::from(bytes[index * 2]) << 8) | u16::from(bytes[index * 2 + 1]);
    }
    let mut best_start: Option<usize> = None;
    let mut best_len = 0usize;
    let mut start: Option<usize> = None;
    for index in 0..=groups.len() {
        if index < groups.len() && groups[index] == 0 {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(run_start) = start {
            let length = index - run_start;
            if length > best_len {
                best_start = Some(run_start);
                best_len = length;
            }
            start = None;
        }
    }
    let hex_groups: Vec<String> = groups.iter().map(|group| format!("{group:x}")).collect();
    if best_len < 2 {
        return hex_groups.join(":");
    }
    let best_start = best_start.unwrap_or(0);
    let head = hex_groups[..best_start].join(":");
    let tail = hex_groups[best_start + best_len..].join(":");
    format!("{head}::{tail}")
}

fn parse_witness_endpoint(endpoint: &str) -> Result<(String, i64), LauncherError> {
    if endpoint.is_empty() || has_whitespace(endpoint) {
        return Err(LauncherError::new(
            "witness endpoint must not contain whitespace",
        ));
    }
    let bracketed = endpoint.starts_with('[');
    let (raw_host, port_text) = if bracketed {
        let Some(close) = endpoint[1..].find(']') else {
            return Err(LauncherError::new("witness endpoint must be host:port"));
        };
        let close_index = close + 1;
        let host = &endpoint[1..close_index];
        let rest = &endpoint[close_index + 1..];
        if !rest.starts_with(':') {
            return Err(LauncherError::new("witness endpoint must be host:port"));
        }
        if host.is_empty() || !host.contains(':') {
            return Err(LauncherError::new(
                "bracketed endpoint must be an IPv6 address",
            ));
        }
        (host, &rest[1..])
    } else {
        let Some(colon) = endpoint.rfind(':') else {
            return Err(LauncherError::new("witness endpoint must be host:port"));
        };
        if colon == 0 {
            return Err(LauncherError::new("witness endpoint must be host:port"));
        }
        let host = &endpoint[..colon];
        let port_text = &endpoint[colon + 1..];
        if host.contains(':') || host.contains('[') || host.contains(']') {
            return Err(LauncherError::new("witness endpoint must be host:port"));
        }
        (host, port_text)
    };
    if !ascii_digits(port_text) {
        return Err(LauncherError::new("witness endpoint must be host:port"));
    }
    let port = port_text.parse::<i64>().ok();
    let Some(port) = port.filter(|port| (1..=65535).contains(port)) else {
        return Err(LauncherError::new("witness port out of range"));
    };
    if matches!(raw_host, "*" | "0.0.0.0" | "::") {
        return Err(LauncherError::new(
            "wildcard witness endpoints are not allowed",
        ));
    }
    let host = if bracketed {
        let Some(bytes) = parse_ipv6(raw_host) else {
            return Err(LauncherError::new(
                "bracketed endpoint must be an IPv6 address",
            ));
        };
        let unspecified = bytes.iter().all(|&byte| byte == 0);
        let mapped_unspecified = bytes[..10].iter().all(|&byte| byte == 0)
            && bytes[10] == 0xff
            && bytes[11] == 0xff
            && bytes[12..].iter().all(|&byte| byte == 0);
        if unspecified || mapped_unspecified {
            return Err(LauncherError::new(
                "wildcard witness endpoints are not allowed",
            ));
        }
        ipv6_to_string(&bytes)
    } else if let Some(v4) = parse_ipv4(raw_host) {
        if v4.iter().all(|&byte| byte == 0) {
            return Err(LauncherError::new(
                "wildcard witness endpoints are not allowed",
            ));
        }
        format!("{}.{}.{}.{}", v4[0], v4[1], v4[2], v4[3])
    } else {
        raw_host.to_owned()
    };
    if has_whitespace(&host) {
        return Err(LauncherError::new(
            "witness host must not contain whitespace",
        ));
    }
    Ok((host, port))
}

/// Validates launcher environment configuration from a JSON value.
pub fn parse_broker_config_value(environ: &Value) -> Result<BrokerConfig, LauncherError> {
    let Some(env) = environ.as_object() else {
        return Err(LauncherError::new("environment must be a mapping"));
    };
    parse_broker_config(env)
}

/// Validates launcher environment configuration.
pub fn parse_broker_config(environ: &Object) -> Result<BrokerConfig, LauncherError> {
    for name in BROKER_LAUNCHER_REQUIRED_ENV {
        let value = env_text(environ, name);
        if value.is_none_or(|text| text.trim().is_empty()) {
            return Err(LauncherError::new(format!("missing configuration: {name}")));
        }
    }
    for (key, value) in environ {
        if (key.starts_with("BUBBLE_BROKER_PKCS11_") || key == "BUBBLE_BROKER_SIGNER_BACKEND")
            && value.as_str().is_some_and(|text| !text.trim().is_empty())
        {
            return Err(LauncherError::new(
                "signer backend configuration is not wired in this launcher",
            ));
        }
    }
    let Some(uid) = parse_py_int_value(environ.get("BUBBLE_BROKER_ALLOWED_UID")) else {
        return Err(LauncherError::new("invalid numeric configuration"));
    };
    let max_bytes = match environ.get("BUBBLE_BROKER_MAX_REQUEST_BYTES") {
        Some(value) if !matches!(value, Value::Null) => parse_py_int_value(Some(value)),
        _ => Some(65_536),
    };
    let Some(max_bytes) = max_bytes else {
        return Err(LauncherError::new("invalid numeric configuration"));
    };
    if uid < 0 || max_bytes <= 0 || max_bytes > BROKER_MAX_REQUEST_BYTES as i64 {
        return Err(LauncherError::new("invalid UID or request bound"));
    }
    let endpoint = env_text(environ, "BUBBLE_WITNESS_ENDPOINT")
        .unwrap_or("")
        .trim();
    let (host, witness_port) = parse_witness_endpoint(endpoint)?;
    let server_name = match environ.get("BUBBLE_WITNESS_SERVER_NAME") {
        Some(Value::Str(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                host.clone()
            } else {
                trimmed.to_owned()
            }
        }
        _ => host.clone(),
    };
    let caller_id = match environ.get("BUBBLE_BROKER_CALLER_ID") {
        Some(Value::Str(text)) => text.trim().to_owned(),
        _ => "bubble-broker".to_owned(),
    };
    if caller_id.is_empty() {
        return Err(LauncherError::new("caller id must not be empty"));
    }
    let metrics_host_raw = match environ.get("BUBBLE_BROKER_METRICS_HOST") {
        Some(Value::Null) | None => Value::Str(String::new()),
        Some(value) => value.clone(),
    };
    let metrics_port_raw = match environ.get("BUBBLE_BROKER_METRICS_PORT") {
        Some(Value::Null) | None => Value::Str(String::new()),
        Some(value) => value.clone(),
    };
    let (Some(metrics_host_text), Some(metrics_port_text)) =
        (metrics_host_raw.as_str(), metrics_port_raw.as_str())
    else {
        return Err(LauncherError::new(
            "metrics host and port must be set together",
        ));
    };
    let metrics_host = metrics_host_text.trim().to_owned();
    let metrics_port_text = metrics_port_text.trim();
    let mut metrics_port = 0i64;
    if !metrics_host.is_empty() || !metrics_port_text.is_empty() {
        if metrics_host.is_empty() || metrics_port_text.is_empty() {
            return Err(LauncherError::new(
                "metrics host and port must be set together",
            ));
        }
        if !ascii_digits(metrics_port_text) {
            return Err(LauncherError::new("metrics port must be numeric"));
        }
        let parsed = metrics_port_text.parse::<i64>().ok();
        let Some(parsed) = parsed.filter(|port| (1..=65535).contains(port)) else {
            return Err(LauncherError::new("metrics port out of range"));
        };
        metrics_port = parsed;
    }
    let memlock = match environ.get("BUBBLE_BROKER_MEMLOCK") {
        Some(Value::Str(text)) => !matches!(text.as_str(), "0" | "false" | "False"),
        _ => true,
    };
    let field_trimmed =
        |name: &str| -> String { env_text(environ, name).unwrap_or("").trim().to_owned() };
    Ok(BrokerConfig {
        key_file: field_trimmed("BUBBLE_BROKER_KEY_FILE"),
        state_path: field_trimmed("BUBBLE_BROKER_STATE"),
        audit_path: field_trimmed("BUBBLE_BROKER_AUDIT"),
        socket_path: field_trimmed("BUBBLE_BROKER_SOCKET"),
        allowed_uid: uid,
        callers_file: field_trimmed("BUBBLE_BROKER_CALLERS_FILE"),
        witness_host: host,
        witness_port,
        witness_server_name: server_name,
        witness_ca_file: field_trimmed("BUBBLE_WITNESS_CA_FILE"),
        witness_certfile: field_trimmed("BUBBLE_WITNESS_CERTFILE"),
        witness_keyfile: field_trimmed("BUBBLE_WITNESS_KEYFILE"),
        witness_anchor_file: field_trimmed("BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE"),
        caller_id,
        max_request_bytes: max_bytes,
        memlock,
        metrics_host,
        metrics_port,
    })
}

fn lstat_regular_not_symlink(
    file_path: &Path,
    missing_message: &str,
) -> Result<fs::Metadata, LauncherError> {
    let Ok(metadata) = fs::symlink_metadata(file_path) else {
        return Err(LauncherError::new(missing_message));
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(LauncherError::new(missing_message));
    }
    Ok(metadata)
}

fn read_utf8_file(file_path: &Path) -> Option<String> {
    let data = fs::read(file_path).ok()?;
    String::from_utf8(data).ok()
}

/// Reads and validates the pinned witness anchor public key.
pub fn load_anchor_public(file_path: impl AsRef<Path>) -> Result<HybridPublicKey, LauncherError> {
    let file_path = file_path.as_ref();
    let _ = lstat_regular_not_symlink(file_path, "anchor public file is missing or unsafe")?;
    let invalid = || LauncherError::new("anchor public file is invalid");
    let Some(text) = read_utf8_file(file_path) else {
        return Err(LauncherError::new("anchor public file is invalid"));
    };
    let Ok(raw) = crate::broker_service::parse_json_value(&text) else {
        return Err(LauncherError::new("anchor public file is invalid"));
    };
    let Some(object) = raw.as_object() else {
        return Err(LauncherError::new(
            "anchor public file has unexpected fields",
        ));
    };
    if object.len() != 3
        || !object.contains_key("schema")
        || !object.contains_key("classical_public_hex")
        || !object.contains_key("pqc_public_hex")
    {
        return Err(LauncherError::new(
            "anchor public file has unexpected fields",
        ));
    }
    if object.get("schema").and_then(Value::as_str) != Some("bubble-production-anchor-public-v1") {
        return Err(LauncherError::new(
            "anchor public file schema is not supported",
        ));
    }
    let (Some(Value::Str(classical_hex)), Some(Value::Str(pqc_hex))) = (
        object.get("classical_public_hex"),
        object.get("pqc_public_hex"),
    ) else {
        return Err(invalid());
    };
    let Ok(classical) = hex_to_bytes(classical_hex) else {
        return Err(invalid());
    };
    let Ok(pqc) = hex_to_bytes(pqc_hex) else {
        return Err(invalid());
    };
    HybridPublicKey::new(&classical, &pqc).map_err(|_| invalid())
}

fn strict_string_list(value: Option<&Value>) -> Option<Vec<String>> {
    let Some(Value::Array(items)) = value else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::Str(text) = item else {
            return None;
        };
        out.push(text.clone());
    }
    Some(out)
}

/// Reads and validates the callers policy file.
pub fn load_callers(
    file_path: impl AsRef<Path>,
) -> Result<BTreeMap<String, CallerPolicy>, LauncherError> {
    let file_path = file_path.as_ref();
    let _ = lstat_regular_not_symlink(file_path, "callers file is missing or unsafe")?;
    let Some(text) = read_utf8_file(file_path) else {
        return Err(LauncherError::new(
            "callers file is unreadable or malformed",
        ));
    };
    let Ok(raw) = crate::broker_service::parse_json_value(&text) else {
        return Err(LauncherError::new(
            "callers file is unreadable or malformed",
        ));
    };
    let Some(object) = raw.as_object() else {
        return Err(LauncherError::new("callers file has unexpected fields"));
    };
    if object.len() != 2 || !object.contains_key("schema") || !object.contains_key("callers") {
        return Err(LauncherError::new("callers file has unexpected fields"));
    }
    if object.get("schema").and_then(Value::as_str) != Some("bubble-production-callers-v1") {
        return Err(LauncherError::new("callers file schema is not supported"));
    }
    let Some(Value::Array(callers_raw)) = object.get("callers") else {
        return Err(LauncherError::new("callers must be a non-empty list"));
    };
    if callers_raw.is_empty() {
        return Err(LauncherError::new("callers must be a non-empty list"));
    }
    const ENTRY_KEYS: [&str; 6] = [
        "caller_id",
        "classical_public_hex",
        "pqc_public_hex",
        "operations",
        "algorithms",
        "key_ids",
    ];
    let mut result = BTreeMap::new();
    for item in callers_raw {
        let Some(entry) = item.as_object() else {
            return Err(LauncherError::new("caller entry has unexpected fields"));
        };
        if !crate::broker_service::has_exact_keys(entry, &ENTRY_KEYS) {
            return Err(LauncherError::new("caller entry has unexpected fields"));
        }
        let (Some(operations), Some(algorithms), Some(key_ids)) = (
            strict_string_list(entry.get("operations")),
            strict_string_list(entry.get("algorithms")),
            strict_string_list(entry.get("key_ids")),
        ) else {
            return Err(LauncherError::new("caller entry has unexpected fields"));
        };
        let (
            Some(Value::Str(caller_id)),
            Some(Value::Str(classical_hex)),
            Some(Value::Str(pqc_hex)),
        ) = (
            entry.get("caller_id"),
            entry.get("classical_public_hex"),
            entry.get("pqc_public_hex"),
        )
        else {
            return Err(LauncherError::new("caller entry is invalid"));
        };
        let invalid = || LauncherError::new("caller entry is invalid");
        let Ok(classical) = hex_to_bytes(classical_hex) else {
            return Err(invalid());
        };
        let Ok(pqc) = hex_to_bytes(pqc_hex) else {
            return Err(invalid());
        };
        let Ok(public_key) = HybridPublicKey::new(&classical, &pqc) else {
            return Err(invalid());
        };
        let Ok(policy) = CallerPolicy::new(
            caller_id.clone(),
            public_key,
            operations,
            algorithms,
            key_ids,
        ) else {
            return Err(invalid());
        };
        if result.contains_key(&policy.caller_id) {
            return Err(LauncherError::new("duplicate caller_id"));
        }
        result.insert(policy.caller_id.clone(), policy);
    }
    Ok(result)
}

/// Constructs a broker Unix socket server from config and a runtime seam.
pub fn build_broker_server(
    config: &BrokerConfig,
    metrics: Option<Arc<ProductionMetrics>>,
    runtime: &dyn BrokerAuditRuntime,
) -> Result<BrokerUnixServer, BrokerStartupError> {
    let resolved_metrics = metrics.unwrap_or_else(|| Arc::new(ProductionMetrics::new()));
    let keypair = load_hybrid_keypair(&config.key_file)
        .map_err(|error| BrokerStartupError::Other(error.message))?;
    let callers = load_callers(Path::new(&config.callers_file))?;
    let anchor_public = load_anchor_public(Path::new(&config.witness_anchor_file))?;
    let audit = runtime.build_audit(
        config,
        &keypair,
        &anchor_public,
        Arc::clone(&resolved_metrics),
    )?;
    let caller_list: Vec<CallerPolicy> = callers.into_values().collect();
    let engine = BrokerEngine::new(
        &keypair,
        caller_list,
        BrokerEngineOptions {
            audit: Some(audit),
            state_path: Path::new(&config.state_path).to_path_buf(),
            metrics: Some(Arc::clone(&resolved_metrics)),
            ..BrokerEngineOptions::default()
        },
    )
    .map_err(|error| BrokerStartupError::Other(error.message().to_owned()))?;
    let options = BrokerUnixServerOptions {
        allowed_uids: Some(std::collections::BTreeSet::from([config.allowed_uid])),
        max_request_bytes: Some(config.max_request_bytes),
        ..BrokerUnixServerOptions::default()
    };
    let mut server = BrokerUnixServer::new(
        Arc::new(engine),
        Path::new(&config.socket_path).to_path_buf(),
        options,
    )
    .map_err(|error| {
        if error.is_policy() {
            BrokerStartupError::Launcher(LauncherError::new(error.message()))
        } else {
            BrokerStartupError::Other(error.message().to_owned())
        }
    })?;
    server.set_metrics(resolved_metrics);
    Ok(server)
}

fn lock_memory() -> Result<(), LauncherError> {
    #[cfg(windows)]
    {
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(LauncherError::new(
            "memory locking failed; refusing to start",
        ))
    }
}

fn os_environment_value() -> Value {
    let mut object = Object::new();
    for (key, value) in std::env::vars_os() {
        object.insert(
            key.to_string_lossy().into_owned(),
            Value::Str(value.to_string_lossy().into_owned()),
        );
    }
    Value::Object(object)
}

fn run_broker_main(
    environ: Option<&Value>,
    runtime: Option<&dyn BrokerAuditRuntime>,
) -> Result<(), BrokerStartupError> {
    let owned;
    let environment = match environ {
        Some(value) => value,
        None => {
            owned = os_environment_value();
            &owned
        }
    };
    let config = parse_broker_config_value(environment).map_err(BrokerStartupError::Launcher)?;
    if config.memlock {
        lock_memory().map_err(BrokerStartupError::Launcher)?;
    }
    let Some(runtime) = runtime else {
        return Err(BrokerStartupError::Other(
            "broker launcher runtime is unavailable".to_owned(),
        ));
    };
    let server = build_broker_server(&config, None, runtime)?;
    let mut metrics_server = None;
    if !config.metrics_host.is_empty() {
        let metrics = server.metrics().cloned();
        let server_metrics = MetricsHTTPServer::new(
            metrics,
            &config.metrics_host,
            config.metrics_port,
            MetricsHTTPServerOptions::default(),
        )
        .map_err(|error| BrokerStartupError::Other(error.message))?;
        server_metrics
            .start()
            .map_err(|error| BrokerStartupError::Other(error.message))?;
        metrics_server = Some(server_metrics);
    }
    if let Err(error) = server.start() {
        let _ = server.stop();
        if let Some(metrics_server) = &metrics_server {
            let _ = metrics_server.stop();
        }
        return Err(BrokerStartupError::Other(error.message().to_owned()));
    }
    runtime.wait_for_shutdown();
    let mut outcome = Ok(());
    if let Err(error) = server.stop() {
        outcome = Err(BrokerStartupError::Other(error.message().to_owned()));
    }
    if let Some(metrics_server) = metrics_server {
        let _ = metrics_server.stop();
    }
    outcome
}

/// Renders the broker launcher exit code and JSON message line without
/// printing, used by tests and the CLI wrapper.
pub fn broker_main_report(
    environ: Option<&Value>,
    runtime: Option<&dyn BrokerAuditRuntime>,
) -> (i32, String) {
    match run_broker_main(environ, runtime) {
        Ok(()) => (0, String::new()),
        Err(BrokerStartupError::Launcher(error)) => {
            let mut map = Object::new();
            map.insert("error".to_owned(), Value::Str(error.message));
            map.insert("ok".to_owned(), Value::Bool(false));
            let text = dumps(&Value::Object(map)).unwrap_or_default();
            (2, text)
        }
        Err(BrokerStartupError::Other(_)) => {
            let mut map = Object::new();
            map.insert(
                "error".to_owned(),
                Value::Str("broker startup failed".to_owned()),
            );
            map.insert("ok".to_owned(), Value::Bool(false));
            let text = dumps(&Value::Object(map)).unwrap_or_default();
            (3, text)
        }
    }
}

/// Runs the broker launcher and returns the process exit code.
pub fn broker_main(environ: Option<&Value>, runtime: Option<&dyn BrokerAuditRuntime>) -> i32 {
    let (code, output) = broker_main_report(environ, runtime);
    if !output.is_empty() {
        println!("{output}");
    }
    code
}

/// Runs the broker launcher using the process environment.
pub fn run_broker_cli(runtime: Option<&dyn BrokerAuditRuntime>) -> i32 {
    broker_main(None, runtime)
}
