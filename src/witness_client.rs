// SPDX-License-Identifier: Apache-2.0
//! Authenticated TLS 1.3 client for a separately operated witness anchor,
//! ported from `witness_client.go` with the Python and TypeScript references
//! consulted where behaviour differs.
//!
//! The client pins one witness public key, requires a mutual-auth TLS 1.3
//! connection, runs the mandatory revocation checker after the handshake,
//! bounds every exchange by a total deadline and a maximum response size, and
//! verifies that every returned receipt binds the stream, sequence and digest
//! requested. Failures use [`WitnessClientError`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use thiserror::Error;

use crate::broker_service::{is_valid_token, parse_json_value};
use crate::core::canon::{canonical_bytes, loads, Object, Value};
use crate::helpers::int_from_value;
use crate::production_common::HybridPublicKey;
use crate::tls_channel::{load_client_tls_config, tls_exchange, TlsClientChannelConfig};
use crate::tls_revocation::{witness_revocation_for_ca, WitnessRevocationChecker};
use crate::witness::verify_receipt_object;

/// Witness RPC schema identifier.
pub const WITNESS_RPC_SCHEMA: &str = "bubble-production-witness-rpc-v1";
/// Maximum witness response bytes accepted by the client.
pub const MAX_WITNESS_RESPONSE_BYTES: usize = 32768;
/// Default client exchange timeout in seconds.
pub const DEFAULT_WITNESS_CLIENT_TIMEOUT: f64 = 5.0;

/// Reference-spelled alias for [`WITNESS_RPC_SCHEMA`].
#[allow(non_upper_case_globals)]
pub const WitnessRPCSchema: &str = WITNESS_RPC_SCHEMA;
/// Reference-spelled alias for [`MAX_WITNESS_RESPONSE_BYTES`].
#[allow(non_upper_case_globals)]
pub const MaxWitnessResponseBytes: usize = MAX_WITNESS_RESPONSE_BYTES;

/// Witness client configuration or transport refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct WitnessClientError {
    /// Human-readable refusal message.
    pub message: String,
}

impl WitnessClientError {
    /// Constructs a client refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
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

fn client_err(message: impl Into<String>) -> WitnessClientError {
    WitnessClientError::new(message)
}

fn require_exact_str(value: &str, name: &str) -> Result<String, WitnessClientError> {
    let invalid = || {
        client_err(format!(
            "{name} must be a bounded string without control characters"
        ))
    };
    if value.is_empty()
        || value.chars().count() > 255
        || value != value.trim()
        || value
            .chars()
            .any(|character| (character as u32) < 0x20 || character == '\u{7f}')
    {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

fn require_token(value: &str, name: &str) -> Result<String, WitnessClientError> {
    if !is_valid_token(value) {
        return Err(client_err(format!("{name} must be a bounded token")));
    }
    Ok(value.to_owned())
}

fn require_path(path: &Path, name: &str) -> Result<PathBuf, WitnessClientError> {
    let invalid = || client_err(format!("{name} must name an existing file"));
    if path.as_os_str().is_empty() {
        return Err(invalid());
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| invalid())?;
    let file_type = metadata.file_type();
    if !file_type.is_file() || file_type.is_symlink() {
        return Err(invalid());
    }
    Ok(path.to_path_buf())
}

#[cfg(unix)]
fn private_key_mode_ok(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.permissions().mode() & 0o077 == 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn private_key_mode_ok(_path: &Path) -> bool {
    true
}

fn require_private_key_path(path: &Path, name: &str) -> Result<PathBuf, WitnessClientError> {
    let path = require_path(path, name)?;
    if !private_key_mode_ok(&path) {
        return Err(client_err(format!("{name} must be owner-only")));
    }
    Ok(path)
}

fn require_port(port: i64, name: &str, allow_zero: bool) -> Result<u16, WitnessClientError> {
    let lower = if allow_zero { 0 } else { 1 };
    if !(lower..=65535).contains(&port) {
        return Err(client_err(format!("{name} is out of range")));
    }
    Ok(port as u16)
}

fn require_timeout(value: f64, name: &str) -> Result<f64, WitnessClientError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(client_err(format!(
            "{name} must be a positive finite number"
        )));
    }
    if value > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(client_err(format!(
            "{name} must not exceed 31536000 seconds"
        )));
    }
    Ok(value)
}

/// Configures [`WitnessClient::new`].
#[derive(Clone)]
pub struct WitnessClientOptions {
    /// Expected server name; defaults to the host.
    pub server_name: Option<String>,
    /// Trusted CA certificate PEM file.
    pub ca_file: PathBuf,
    /// Client certificate chain PEM file.
    pub cert_file: PathBuf,
    /// Client private key PEM file.
    pub key_file: PathBuf,
    /// Pinned witness hybrid public key.
    pub anchor_public: HybridPublicKey,
    /// Caller token presented to the witness.
    pub caller_id: String,
    /// Positive finite exchange timeout seconds; defaults to `5.0`.
    pub timeout: Option<f64>,
    /// Explicit revocation checker; defaults to the policy derived from
    /// `ca_file` (`<ca_file>.crl`).
    pub revocation: Option<Arc<dyn WitnessRevocationChecker>>,
}

impl fmt::Debug for WitnessClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessClientOptions")
            .field("server_name", &self.server_name)
            .field("ca_file", &self.ca_file)
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("caller_id", &self.caller_id)
            .field("timeout", &self.timeout)
            .field("revocation", &self.revocation.is_some())
            .finish_non_exhaustive()
    }
}

/// Acronym-preserving alias for [`WitnessClientOptions`].
#[allow(non_camel_case_types)]
pub type WitnessClientInit = WitnessClientOptions;

/// Authenticated TLS 1.3 client pinned to one witness key.
pub struct WitnessClient {
    host: String,
    port: u16,
    server_name: String,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    caller_id: String,
    anchor_public: HybridPublicKey,
    timeout: f64,
    revocation: Arc<dyn WitnessRevocationChecker>,
}

impl fmt::Debug for WitnessClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessClient")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("caller_id", &self.caller_id)
            .finish_non_exhaustive()
    }
}

/// Decodes a raw witness response line, failing closed on every malformed
/// shape.
pub fn decode_witness_response(raw: &[u8]) -> Result<Object, WitnessClientError> {
    if raw.len() > MAX_WITNESS_RESPONSE_BYTES {
        return Err(client_err("witness response is too large"));
    }
    let line = match raw.iter().position(|&byte| byte == 0x0a) {
        Some(index) => &raw[..index],
        None => raw,
    };
    if line.is_empty() {
        return Err(client_err("witness returned no response"));
    }
    let Ok(text) = std::str::from_utf8(line) else {
        return Err(client_err("witness response is not JSON"));
    };
    let probe = parse_json_value(text).map_err(|_| client_err("witness response is not JSON"))?;
    if !matches!(probe, Value::Object(_)) {
        return Err(client_err("witness response is not an object"));
    }
    let response = loads(text).map_err(|_| client_err("witness response is not JSON"))?;
    if response.get("schema").and_then(Value::as_str) != Some(WITNESS_RPC_SCHEMA) {
        return Err(client_err("witness response schema is invalid"));
    }
    let Some(Value::Bool(ok)) = response.get("ok") else {
        return Err(client_err("witness response outcome is invalid"));
    };
    if *ok {
        if !crate::broker_service::has_exact_keys(&response, &["schema", "ok", "receipt"]) {
            return Err(client_err("witness response has an unexpected shape"));
        }
        if let Some(receipt) = response.get("receipt") {
            if !matches!(receipt, Value::Null) && receipt.as_object().is_none() {
                return Err(client_err("witness receipt is not an object"));
            }
        }
        return Ok(response);
    }
    if !crate::broker_service::has_exact_keys(&response, &["schema", "ok", "error"]) {
        return Err(client_err("witness response has an unexpected shape"));
    }
    let Some(Value::Str(error_text)) = response.get("error") else {
        return Err(client_err("witness error is invalid"));
    };
    if error_text.is_empty() || error_text.chars().count() > 255 {
        return Err(client_err("witness error is invalid"));
    }
    Err(client_err("witness refused request"))
}

impl WitnessClient {
    /// Validates configuration, loads TLS material and resolves revocation.
    pub fn new(
        host: &str,
        port: i64,
        options: WitnessClientOptions,
    ) -> Result<Self, WitnessClientError> {
        let host_value = require_exact_str(host, "host")?;
        let port_value = require_port(port, "port", false)?;
        let server_name = match options.server_name.as_deref() {
            Some(value) => require_exact_str(value, "server_name")?,
            None => host_value.clone(),
        };
        let ca_file = require_path(&options.ca_file, "ca_file")?;
        let cert_file = require_path(&options.cert_file, "certfile")?;
        let key_file = require_private_key_path(&options.key_file, "keyfile")?;
        let caller_id = require_token(&options.caller_id, "caller_id")?;
        let timeout = require_timeout(
            options.timeout.unwrap_or(DEFAULT_WITNESS_CLIENT_TIMEOUT),
            "timeout",
        )?;
        load_client_tls_config(&ca_file, &cert_file, &key_file)
            .map_err(|_| client_err("witness TLS client configuration failed"))?;
        let revocation = witness_revocation_for_ca(options.revocation, &ca_file)
            .map_err(|_| client_err("witness TLS client revocation configuration failed"))?;
        Ok(Self {
            host: host_value,
            port: port_value,
            server_name,
            ca_file,
            cert_file,
            key_file,
            caller_id,
            anchor_public: options.anchor_public,
            timeout,
            revocation,
        })
    }

    /// Returns the pinned witness public key.
    #[must_use]
    pub fn anchor_public(&self) -> &HybridPublicKey {
        &self.anchor_public
    }

    /// Returns the configured caller identifier.
    #[must_use]
    pub fn caller_id(&self) -> &str {
        &self.caller_id
    }

    /// Sends one canonical request mapping and returns the raw response bytes.
    pub fn exchange_raw(&self, request: &Object) -> Result<Vec<u8>, WitnessClientError> {
        let payload = canonical_bytes(&Value::Object(request.clone()))
            .map_err(|_| client_err("witness TLS transport failed"))?;
        let mut data = payload;
        data.push(0x0a);
        let config = TlsClientChannelConfig {
            host: self.host.clone(),
            port: self.port,
            server_name: self.server_name.clone(),
            ca_file: self.ca_file.clone(),
            cert_file: self.cert_file.clone(),
            key_file: self.key_file.clone(),
            timeout: self.timeout,
            max_response_bytes: MAX_WITNESS_RESPONSE_BYTES,
            stop_at_newline: true,
        };
        tls_exchange(&config, &data, self.revocation.as_ref())
            .map_err(|_| client_err("witness TLS transport failed"))
    }

    /// Sends one canonical request mapping and decodes the response.
    pub fn exchange(&self, request: &Object) -> Result<Object, WitnessClientError> {
        let raw = self.exchange_raw(request)?;
        decode_witness_response(&raw)
    }

    fn verify_receipt(
        &self,
        receipt: Option<&Value>,
        stream_id: &str,
        sequence: Option<i64>,
        digest: Option<&str>,
    ) -> Result<Object, WitnessClientError> {
        let Some(Value::Object(receipt)) = receipt else {
            return Err(client_err("witness receipt is not an object"));
        };
        if !verify_receipt_object(receipt, &self.anchor_public) {
            return Err(client_err("witness receipt is invalid"));
        }
        if receipt.get("stream_id").and_then(Value::as_str) != Some(stream_id) {
            return Err(client_err("witness receipt does not bind request"));
        }
        if let Some(sequence) = sequence {
            if receipt.get("sequence").and_then(int_from_value) != Some(sequence) {
                return Err(client_err("witness receipt does not bind request"));
            }
        }
        if let Some(digest) = digest {
            if receipt.get("digest").and_then(Value::as_str) != Some(digest) {
                return Err(client_err("witness receipt does not bind request"));
            }
        }
        Ok(receipt.clone())
    }

    /// Submits an anchor RPC and verifies the receipt binding.
    pub fn anchor(
        &self,
        stream_id: &str,
        sequence: i64,
        digest: &str,
    ) -> Result<Object, WitnessClientError> {
        let mut request = Object::new();
        request.insert(
            "schema".to_owned(),
            Value::Str(WITNESS_RPC_SCHEMA.to_owned()),
        );
        request.insert("operation".to_owned(), Value::Str("anchor".to_owned()));
        request.insert("caller_id".to_owned(), Value::Str(self.caller_id.clone()));
        request.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
        request.insert("sequence".to_owned(), Value::Int(sequence));
        request.insert("digest".to_owned(), Value::Str(digest.to_owned()));
        let response = self.exchange(&request)?;
        self.verify_receipt(
            response.get("receipt"),
            stream_id,
            Some(sequence),
            Some(digest),
        )
    }

    /// Fetches the current stream receipt, or `None` when absent.
    pub fn checkpoint(&self, stream_id: &str) -> Result<Option<Object>, WitnessClientError> {
        let mut request = Object::new();
        request.insert(
            "schema".to_owned(),
            Value::Str(WITNESS_RPC_SCHEMA.to_owned()),
        );
        request.insert("operation".to_owned(), Value::Str("checkpoint".to_owned()));
        request.insert("caller_id".to_owned(), Value::Str(self.caller_id.clone()));
        request.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
        let response = self.exchange(&request)?;
        match response.get("receipt") {
            None | Some(Value::Null) => Ok(None),
            Some(receipt) => self
                .verify_receipt(Some(receipt), stream_id, None, None)
                .map(Some),
        }
    }
}
