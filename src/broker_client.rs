// SPDX-License-Identifier: Apache-2.0
//! Phase 2 signed broker client with pinned broker key and response binding,
//! ported from `broker_client.go` with the Python/TypeScript references
//! consulted where behaviour differs.

use std::path::PathBuf;
use std::sync::Arc;
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::broker_service::{
    default_broker_nonce, has_exact_keys, has_exact_keys_value, is_hex64, is_valid_token,
    key_fingerprint, parse_json_value, BrokerEngine, BrokerError, BROKER_MAX_BODY_BYTES,
    BROKER_PROTOCOL, BROKER_RESPONSE_PAYLOAD_KEYS, BROKER_STATEMENT_KEYS, SIGN_ALGORITHM,
};
use crate::core::canon::{canonical_bytes, Object, Value};
use crate::core::era_kdf::sha256_hex;
use crate::helpers::strict_int_from_value;
use crate::production_common::{
    payload_digest, sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey,
    SignOptions, VerifyOptions,
};

/// Maximum broker response bytes accepted by transports.
pub const MAX_BROKER_RESPONSE_BYTES: usize = 131_072;

/// Exchanges one canonical request mapping for a response.
pub trait BrokerTransport: Send + Sync {
    /// Sends one signed request mapping and returns the decoded response
    /// mapping.
    fn exchange(&self, request: &Object) -> Result<Object, BrokerError>;
}

/// In-process transport used by unit tests; no socket is opened.
pub struct DirectTransport {
    engine: Arc<BrokerEngine>,
}

impl DirectTransport {
    /// Constructs an in-process transport over `engine`.
    #[must_use]
    pub fn new(engine: Arc<BrokerEngine>) -> Self {
        Self { engine }
    }
}

impl BrokerTransport for DirectTransport {
    fn exchange(&self, request: &Object) -> Result<Object, BrokerError> {
        self.engine.handle_request(request)
    }
}

/// Configures [`UnixTransport::new`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct UnixTransportOptions {
    /// Positive finite timeout in seconds; defaults to `5.0`.
    pub timeout: Option<f64>,
}

/// Transport client that talks to a broker over an AF_UNIX socket.
#[cfg(unix)]
#[derive(Debug)]
pub struct UnixTransport {
    path: PathBuf,
    timeout: f64,
}

/// Transport client shell on platforms without AF_UNIX (refuses at creation).
#[cfg(not(unix))]
#[derive(Debug)]
pub struct UnixTransport;

#[cfg(unix)]
fn positive_timeout(timeout: Option<f64>) -> Result<f64, BrokerError> {
    match timeout {
        None => Ok(5.0),
        Some(value)
            if value.is_finite() && value > 0.0 && value <= crate::helpers::MAX_TIMEOUT_SECONDS =>
        {
            Ok(value)
        }
        Some(value) if value.is_finite() && value > crate::helpers::MAX_TIMEOUT_SECONDS => Err(
            BrokerError::client("timeout must not exceed 31536000 seconds"),
        ),
        Some(_) => Err(BrokerError::client(
            "timeout must be a positive finite number",
        )),
    }
}

#[cfg(unix)]
impl UnixTransport {
    /// Validates configuration and constructs a socket transport.
    pub fn new(
        socket_path: impl Into<PathBuf>,
        options: UnixTransportOptions,
    ) -> Result<Self, BrokerError> {
        let timeout = positive_timeout(options.timeout)?;
        Ok(Self {
            path: socket_path.into(),
            timeout,
        })
    }
}

#[cfg(not(unix))]
impl UnixTransport {
    /// Refuses AF_UNIX construction on platforms without Unix domain sockets.
    pub fn new(
        _socket_path: impl Into<PathBuf>,
        _options: UnixTransportOptions,
    ) -> Result<Self, BrokerError> {
        Err(BrokerError::client(
            "AF_UNIX is unavailable on this platform",
        ))
    }
}

/// Decodes a framed broker response line, mapping refusals to
/// `BrokerAuthError`.
pub fn decode_client_response(raw: &[u8]) -> Result<Object, BrokerError> {
    if raw.len() > MAX_BROKER_RESPONSE_BYTES {
        return Err(BrokerError::auth("broker response is too large"));
    }
    let line = match raw.iter().position(|&byte| byte == b'\n') {
        Some(index) => &raw[..index],
        None => raw,
    };
    if line.is_empty() {
        return Err(BrokerError::auth("broker returned no response"));
    }
    let Ok(text) = std::str::from_utf8(line) else {
        return Err(BrokerError::auth("broker response is not JSON"));
    };
    let value =
        parse_json_value(text).map_err(|_| BrokerError::auth("broker response is not JSON"))?;
    let Value::Object(response) = value else {
        return Err(BrokerError::auth("broker response is not an object"));
    };
    Ok(response)
}

#[cfg(unix)]
impl BrokerTransport for UnixTransport {
    fn exchange(&self, request: &Object) -> Result<Object, BrokerError> {
        use std::io::{ErrorKind, Read, Write};
        use std::os::unix::net::UnixStream;

        let payload = canonical_bytes(&Value::Object(request.clone()))
            .map_err(|_| BrokerError::client("broker transport failed"))?;
        let mut data = payload;
        data.push(b'\n');
        let total_timeout = Duration::from_secs_f64(self.timeout);
        let deadline = Instant::now() + total_timeout;
        let mut stream = UnixStream::connect(&self.path)
            .map_err(|_| BrokerError::client("broker transport failed"))?;
        let _ = stream.set_write_timeout(Some(total_timeout));
        let _ = stream.set_read_timeout(Some(total_timeout));
        let mut offset = 0usize;
        while offset < data.len() {
            match stream.write(&data[offset..]) {
                Ok(0) => return Err(BrokerError::client("broker transport failed")),
                Ok(written) => offset += written,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(BrokerError::client("broker transport failed")),
            }
        }
        let mut raw: Vec<u8> = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(BrokerError::client("broker transport failed"));
            }
            let remaining = deadline.saturating_duration_since(now);
            if stream.set_read_timeout(Some(remaining)).is_err() {
                return Err(BrokerError::client("broker transport failed"));
            }
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let chunk = &buffer[..count];
                    raw.extend_from_slice(chunk);
                    if chunk.contains(&b'\n') || raw.len() > MAX_BROKER_RESPONSE_BYTES {
                        break;
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(BrokerError::client("broker transport failed")),
            }
        }
        decode_client_response(&raw)
    }
}

#[cfg(not(unix))]
impl BrokerTransport for UnixTransport {
    fn exchange(&self, _request: &Object) -> Result<Object, BrokerError> {
        Err(BrokerError::client(
            "AF_UNIX is unavailable on this platform",
        ))
    }
}

fn system_clock_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Configures [`BrokerClient::new`].
pub struct BrokerClientOptions {
    /// Caller token.
    pub caller_id: String,
    /// Caller hybrid key pair used to sign requests.
    pub caller_keypair: HybridKeyPair,
    /// Pinned broker public key.
    pub broker_public: HybridPublicKey,
    /// Pinned broker key fingerprint (64 lowercase hex).
    pub pinned_fingerprint: String,
    /// Optional transport; takes precedence over `endpoint`.
    pub transport: Option<Arc<dyn BrokerTransport>>,
    /// Optional `unix://` endpoint used when `transport` is absent.
    pub endpoint: Option<String>,
    /// Clock returning Unix seconds; defaults to the system clock.
    pub clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    /// Nonce factory; defaults to 32 random bytes as lowercase hex.
    pub nonce_factory: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

/// Configures [`BrokerClient::request`].
#[derive(Debug, Clone, PartialEq)]
pub struct BrokerRequestOptions {
    /// Signer key id requested from the broker.
    pub key_id: String,
    /// Request body object.
    pub body: Object,
    /// Optional algorithm override; defaults to [`SIGN_ALGORITHM`].
    pub algorithm: Option<String>,
}

/// A pinned signed broker client.
pub struct BrokerClient {
    caller_id: String,
    caller_keypair: HybridKeyPair,
    broker_public: HybridPublicKey,
    pinned_fingerprint: String,
    transport: Arc<dyn BrokerTransport>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    nonce_factory: Arc<dyn Fn() -> String + Send + Sync>,
}

impl std::fmt::Debug for BrokerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerClient")
            .field("caller_id", &self.caller_id)
            .field("pinned_fingerprint", &self.pinned_fingerprint)
            .finish_non_exhaustive()
    }
}

impl BrokerClient {
    /// Validates configuration and constructs a broker client.
    pub fn new(options: BrokerClientOptions) -> Result<Self, BrokerError> {
        let caller_id = options.caller_id;
        if !is_valid_token(&caller_id) {
            return Err(BrokerError::client("caller_id must be a bounded token"));
        }
        let pinned = options.pinned_fingerprint;
        if !is_hex64(&pinned) {
            return Err(BrokerError::client(
                "pinned fingerprint must be 64 lowercase hex",
            ));
        }
        let fingerprint = key_fingerprint(&options.broker_public);
        if fingerprint != pinned {
            return Err(BrokerError::client(
                "pinned broker key fingerprint mismatch",
            ));
        }
        let transport: Arc<dyn BrokerTransport> = match options.transport {
            Some(transport) => transport,
            None => {
                let Some(endpoint) = options.endpoint else {
                    return Err(BrokerError::client(
                        "a unix:// endpoint or transport is required",
                    ));
                };
                if !endpoint.starts_with("unix://") {
                    return Err(BrokerError::client(
                        "a unix:// endpoint or transport is required",
                    ));
                }
                let unix = UnixTransport::new(
                    endpoint["unix://".len()..].to_owned(),
                    UnixTransportOptions::default(),
                )?;
                Arc::new(unix)
            }
        };
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = match options.clock {
            Some(clock) => clock,
            None => Arc::new(system_clock_seconds),
        };
        let nonce_factory: Arc<dyn Fn() -> String + Send + Sync> = match options.nonce_factory {
            Some(factory) => factory,
            None => Arc::new(default_broker_nonce),
        };
        Ok(Self {
            caller_id,
            caller_keypair: options.caller_keypair,
            broker_public: options.broker_public,
            pinned_fingerprint: pinned,
            transport,
            clock,
            nonce_factory,
        })
    }

    /// Returns the configured caller identifier.
    #[must_use]
    pub fn caller_id(&self) -> &str {
        &self.caller_id
    }

    /// Returns the configured broker key fingerprint.
    #[must_use]
    pub fn pinned_fingerprint(&self) -> &str {
        &self.pinned_fingerprint
    }

    /// Builds, signs and sends one broker operation request.
    pub fn request(
        &self,
        operation: &str,
        options: BrokerRequestOptions,
    ) -> Result<Object, BrokerError> {
        if !is_valid_token(operation) {
            return Err(BrokerError::client("operation must be a bounded token"));
        }
        if !is_valid_token(&options.key_id) {
            return Err(BrokerError::client("key_id must be a bounded token"));
        }
        let algorithm = match options.algorithm {
            Some(value) => {
                if !is_valid_token(&value) {
                    return Err(BrokerError::client("algorithm must be a bounded token"));
                }
                value
            }
            None => SIGN_ALGORITHM.to_owned(),
        };
        let body = options.body;
        let body_bytes = canonical_bytes(&Value::Object(body.clone()))
            .map_err(|_| BrokerError::client("body is not canonicalizable"))?;
        if body_bytes.len() > BROKER_MAX_BODY_BYTES {
            return Err(BrokerError::client("body is too large"));
        }
        let nonce = (self.nonce_factory)();
        if !is_hex64(&nonce) {
            return Err(BrokerError::client("nonce must be 64 lowercase hex"));
        }
        let body_digest = sha256_hex(&body_bytes);
        let mut payload = Object::new();
        payload.insert(
            "protocol".to_owned(),
            Value::Str(BROKER_PROTOCOL.to_owned()),
        );
        payload.insert("caller_id".to_owned(), Value::Str(self.caller_id.clone()));
        payload.insert("operation".to_owned(), Value::Str(operation.to_owned()));
        payload.insert("key_id".to_owned(), Value::Str(options.key_id));
        payload.insert("algorithm".to_owned(), Value::Str(algorithm));
        payload.insert("nonce".to_owned(), Value::Str(nonce));
        payload.insert("created_at".to_owned(), Value::Int((self.clock)()));
        payload.insert("body".to_owned(), Value::Object(body));
        payload.insert("body_digest".to_owned(), Value::Str(body_digest));
        let request = sign_payload(
            &self.caller_keypair,
            &payload,
            &SignOptions {
                era: 0,
                suite_id: None,
            },
        )
        .map_err(|_| BrokerError::client("broker transport failed"))?;
        let response = match self.transport.exchange(&request) {
            Ok(response) => response,
            Err(error) if error.is_client() => return Err(error),
            Err(_) => {
                return Err(BrokerError::client("broker transport failed"));
            }
        };
        if !has_exact_keys(&response, &BROKER_STATEMENT_KEYS) {
            return Err(BrokerError::auth("broker response has an unexpected shape"));
        }
        if !verify_signed_statement(
            &response,
            &self.broker_public,
            &VerifyOptions {
                expected_suite: None,
                expected_era: 0,
            },
        ) {
            return Err(BrokerError::auth("broker response signature is invalid"));
        }
        let Some(response_payload_value) = response.get("payload") else {
            return Err(BrokerError::auth(
                "broker response payload has an unexpected shape",
            ));
        };
        if !has_exact_keys_value(response_payload_value, &BROKER_RESPONSE_PAYLOAD_KEYS) {
            return Err(BrokerError::auth(
                "broker response payload has an unexpected shape",
            ));
        }
        let Some(response_payload) = response_payload_value.as_object() else {
            return Err(BrokerError::auth(
                "broker response payload has an unexpected shape",
            ));
        };
        if response_payload.get("protocol").and_then(Value::as_str) != Some(BROKER_PROTOCOL) {
            return Err(BrokerError::auth("broker response protocol mismatch"));
        }
        let Ok(expected_digest) = payload_digest(&payload) else {
            return Err(BrokerError::auth(
                "broker response does not bind this request",
            ));
        };
        if response_payload
            .get("request_digest")
            .and_then(Value::as_str)
            != Some(expected_digest.as_str())
        {
            return Err(BrokerError::auth(
                "broker response does not bind this request",
            ));
        }
        if response_payload
            .get("ok")
            .and_then(Value::as_bool)
            .is_none()
        {
            return Err(BrokerError::auth("broker response ok is not boolean"));
        }
        if response_payload
            .get("result")
            .and_then(Value::as_object)
            .is_none()
        {
            return Err(BrokerError::auth("broker response result is not an object"));
        }
        if response_payload
            .get("error")
            .and_then(Value::as_str)
            .is_none()
        {
            return Err(BrokerError::auth("broker response error is not a string"));
        }
        if response_payload
            .get("created_at")
            .and_then(strict_int_from_value)
            .is_none()
        {
            return Err(BrokerError::auth("broker response timestamp is invalid"));
        }
        Ok(response_payload.clone())
    }
}
