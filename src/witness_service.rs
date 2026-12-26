// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mutual-authentication witness service over one durable [`Witness`]
//! store, ported from `witness_service.go` with the Python and TypeScript
//! references consulted where behaviour differs.
//!
//! The listener pins TLS 1.3, requires and verifies client certificates
//! against the configured client CA, disables session tickets, runs the
//! mandatory revocation checker for every client certificate, bounds the
//! connection slots, request bytes and total request deadline, and enforces
//! the caller allowlist plus per-caller stream grants.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::server::NoServerSessionStorage;
use rustls::{ServerConfig, ServerConnection};
use thiserror::Error;

use crate::broker_service::{has_exact_keys, is_hex64, is_valid_token, parse_json_value};
use crate::core::canon::{canonical_bytes, loads, Object, Value};
use crate::helpers::strict_int_from_value;
use crate::production_metrics::ProductionMetrics;
use crate::tls_channel::common_name_from_der;
use crate::tls_der::{
    assert_cert_key_match, load_certificates_pem, load_private_key_pem, load_root_store_pem,
};
use crate::tls_revocation::{witness_revocation_for_ca, WitnessRevocationChecker};
use crate::witness::{Witness, WitnessError};
pub use crate::witness_client::{MAX_WITNESS_RESPONSE_BYTES, WITNESS_RPC_SCHEMA};

/// Maximum witness request bytes.
pub const MAX_WITNESS_REQUEST_BYTES: usize = 4096;
/// Maximum concurrent witness TLS connections.
pub const MAX_WITNESS_CONNECTIONS: i64 = 128;

/// Reference-spelled alias for [`MAX_WITNESS_REQUEST_BYTES`].
#[allow(non_upper_case_globals)]
pub const MaxWitnessRequestBytes: usize = MAX_WITNESS_REQUEST_BYTES;
/// Reference-spelled alias for [`MAX_WITNESS_CONNECTIONS`].
#[allow(non_upper_case_globals)]
pub const MaxWitnessConnections: i64 = MAX_WITNESS_CONNECTIONS;

const DEFAULT_REQUEST_TIMEOUT_SECONDS: f64 = 5.0;
const DEFAULT_MAX_CONNECTIONS: i64 = 16;

/// Witness service configuration or lifecycle refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct WitnessServiceError {
    /// Human-readable refusal message.
    pub message: String,
}

impl WitnessServiceError {
    /// Constructs a service refusal.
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

fn service_err(message: impl Into<String>) -> WitnessServiceError {
    WitnessServiceError::new(message)
}

/// One validated witness RPC request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedWitnessRequest {
    /// RPC schema identifier.
    pub schema: String,
    /// `anchor` or `checkpoint`.
    pub operation: String,
    /// Caller token bound to the peer certificate common name.
    pub caller_id: String,
    /// Stream token.
    pub stream_id: String,
    /// Sequence for `anchor`; `0` for `checkpoint`.
    pub sequence: i64,
    /// Digest for `anchor`; empty for `checkpoint`.
    pub digest: String,
}

/// Validates a raw request line and caller binding.
#[must_use]
pub fn decode_witness_request(raw: &[u8], peer_common_name: &str) -> Option<DecodedWitnessRequest> {
    if raw.len() > MAX_WITNESS_REQUEST_BYTES {
        return None;
    }
    let line = match raw.iter().position(|&byte| byte == 0x0a) {
        Some(index) => &raw[..index],
        None => raw,
    };
    if line.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?;
    let probe = parse_json_value(text).ok()?;
    if !matches!(probe, Value::Object(_)) {
        return None;
    }
    let request = loads(text).ok()?;
    if request.get("schema").and_then(Value::as_str) != Some(WITNESS_RPC_SCHEMA) {
        return None;
    }
    let operation = request.get("operation").and_then(Value::as_str)?;
    let caller_id = request.get("caller_id").and_then(Value::as_str)?;
    let stream_id = request.get("stream_id").and_then(Value::as_str)?;
    if operation != "anchor" && operation != "checkpoint" {
        return None;
    }
    if !is_valid_token(caller_id) || caller_id != peer_common_name {
        return None;
    }
    if !is_valid_token(stream_id) {
        return None;
    }
    if operation == "anchor" {
        if !has_exact_keys(
            &request,
            &[
                "schema",
                "operation",
                "caller_id",
                "stream_id",
                "sequence",
                "digest",
            ],
        ) {
            return None;
        }
        let sequence = request.get("sequence").and_then(strict_int_from_value)?;
        let digest = request.get("digest").and_then(Value::as_str)?;
        if sequence < 1 || !is_hex64(digest) {
            return None;
        }
        return Some(DecodedWitnessRequest {
            schema: WITNESS_RPC_SCHEMA.to_owned(),
            operation: operation.to_owned(),
            caller_id: caller_id.to_owned(),
            stream_id: stream_id.to_owned(),
            sequence,
            digest: digest.to_owned(),
        });
    }
    if !has_exact_keys(&request, &["schema", "operation", "caller_id", "stream_id"]) {
        return None;
    }
    Some(DecodedWitnessRequest {
        schema: WITNESS_RPC_SCHEMA.to_owned(),
        operation: operation.to_owned(),
        caller_id: caller_id.to_owned(),
        stream_id: stream_id.to_owned(),
        sequence: 0,
        digest: String::new(),
    })
}

/// Configures [`WitnessTlsServer::new`].
#[derive(Clone, Default)]
pub struct WitnessTlsServerOptions {
    /// Server certificate chain PEM file.
    pub cert_file: PathBuf,
    /// Server private key PEM file.
    pub key_file: PathBuf,
    /// Trusted client CA certificate PEM file.
    pub client_ca_file: PathBuf,
    /// Caller tokens allowed to connect.
    pub allowed_callers: Vec<String>,
    /// Optional per-caller stream grants.
    pub stream_grants: Option<BTreeMap<String, Vec<String>>>,
    /// Maximum request bytes; defaults to 4096 (bound 1..=4096).
    pub max_request_bytes: Option<i64>,
    /// Request deadline seconds; defaults to `5.0`.
    pub request_timeout: Option<f64>,
    /// Maximum concurrent connections; defaults to 16 (bound 1..=128).
    pub max_connections: Option<i64>,
    /// Explicit revocation checker; defaults to the policy derived from
    /// `client_ca_file` (`<client_ca_file>.crl`).
    pub revocation: Option<Arc<dyn WitnessRevocationChecker>>,
}

impl fmt::Debug for WitnessTlsServerOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessTlsServerOptions")
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("client_ca_file", &self.client_ca_file)
            .field("allowed_callers", &self.allowed_callers)
            .field("stream_grants", &self.stream_grants)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("request_timeout", &self.request_timeout)
            .field("max_connections", &self.max_connections)
            .field("revocation", &self.revocation.is_some())
            .finish()
    }
}

/// Acronym-preserving alias for [`WitnessTlsServerOptions`].
#[allow(non_camel_case_types)]
pub type WitnessTLSServerOptions = WitnessTlsServerOptions;
/// Reference-spelled alias for [`WitnessTlsServerOptions`].
#[allow(non_camel_case_types)]
pub type WitnessTLSServerInit = WitnessTlsServerOptions;

fn require_exact_str(value: &str, name: &str) -> Result<String, WitnessServiceError> {
    let invalid = || {
        service_err(format!(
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

fn require_token(value: &str, name: &str) -> Result<String, WitnessServiceError> {
    if !is_valid_token(value) {
        return Err(service_err(format!("{name} must be a bounded token")));
    }
    Ok(value.to_owned())
}

fn require_path(path: &Path, name: &str) -> Result<PathBuf, WitnessServiceError> {
    let invalid = || service_err(format!("{name} must name an existing file"));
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

fn require_private_key_path(path: &Path, name: &str) -> Result<PathBuf, WitnessServiceError> {
    let path = require_path(path, name)?;
    if !private_key_mode_ok(&path) {
        return Err(service_err(format!("{name} must be owner-only")));
    }
    Ok(path)
}

fn require_port(port: i64, name: &str) -> Result<u16, WitnessServiceError> {
    if !(0..=65535).contains(&port) {
        return Err(service_err(format!("{name} is out of range")));
    }
    Ok(port as u16)
}

fn require_timeout(value: f64, name: &str) -> Result<f64, WitnessServiceError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(service_err(format!(
            "{name} must be a positive finite number"
        )));
    }
    if value > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(service_err(format!(
            "{name} must not exceed 31536000 seconds"
        )));
    }
    Ok(value)
}

fn require_int_bound(
    value: i64,
    name: &str,
    lower: i64,
    upper: i64,
) -> Result<usize, WitnessServiceError> {
    if value < lower || value > upper {
        return Err(service_err(format!("{name} is out of range")));
    }
    Ok(value as usize)
}

fn build_server_tls_config(
    cert_file: &Path,
    key_file: &Path,
    client_ca_file: &Path,
) -> Result<Arc<ServerConfig>, WitnessServiceError> {
    let failed = || service_err("witness TLS server configuration failed");
    let cert_pem = fs::read(cert_file).map_err(|_| failed())?;
    let key_pem = fs::read(key_file).map_err(|_| failed())?;
    let client_ca_pem = fs::read(client_ca_file).map_err(|_| failed())?;
    let roots = load_root_store_pem(&client_ca_pem).map_err(|_| failed())?;
    let certs = load_certificates_pem(&cert_pem).map_err(|_| failed())?;
    let key = load_private_key_pem(&key_pem).map_err(|_| failed())?;
    assert_cert_key_match(&cert_pem, &key_pem).map_err(|_| failed())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|_| failed())?;
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| failed())?;
    let mut config = builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|_| failed())?;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
}

fn error_response() -> Object {
    let mut response = Object::new();
    response.insert(
        "schema".to_owned(),
        Value::Str(WITNESS_RPC_SCHEMA.to_owned()),
    );
    response.insert("ok".to_owned(), Value::Bool(false));
    response.insert(
        "error".to_owned(),
        Value::Str("witness refused request".to_owned()),
    );
    response
}

fn encode_response(response: &Object) -> Option<Vec<u8>> {
    let mut payload = canonical_bytes(&Value::Object(response.clone())).ok()?;
    if payload.len() + 1 > MAX_WITNESS_RESPONSE_BYTES {
        payload = canonical_bytes(&Value::Object(error_response())).ok()?;
    }
    payload.push(0x0a);
    Some(payload)
}

struct WitnessServerStats {
    slots: usize,
    active_workers: usize,
    conns: HashMap<u64, TcpStream>,
    next_id: u64,
}

struct WitnessServerShared {
    config: Arc<ServerConfig>,
    witness: Arc<Witness>,
    allowed_callers: HashSet<String>,
    stream_grants: BTreeMap<String, HashSet<String>>,
    max_request_bytes: usize,
    request_timeout: Duration,
    max_connections: usize,
    revocation: Arc<dyn WitnessRevocationChecker>,
    stopping: AtomicBool,
    stats: Mutex<WitnessServerStats>,
    stats_cv: Condvar,
    witness_lock: Mutex<()>,
}

struct WitnessServerLifecycle {
    actual_port: Option<u16>,
    accept_handle: Option<JoinHandle<()>>,
}

/// TLS 1.3 mutual-auth witness listener over one durable store.
pub struct WitnessTlsServer {
    shared: Arc<WitnessServerShared>,
    host: String,
    port: u16,
    lifecycle: Mutex<WitnessServerLifecycle>,
    /// Optional metrics registry surfaced for the launcher's metrics server.
    pub metrics: Option<Arc<ProductionMetrics>>,
}

/// Acronym-preserving alias for [`WitnessTlsServer`].
#[allow(non_camel_case_types)]
pub type WitnessTLSServer = WitnessTlsServer;

impl fmt::Debug for WitnessTlsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessTlsServer")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("metrics", &self.metrics.is_some())
            .finish_non_exhaustive()
    }
}

fn remaining_for(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(now))
    }
}

fn server_handshake(conn: &mut ServerConnection, sock: &mut TcpStream, deadline: Instant) -> bool {
    loop {
        while conn.wants_write() {
            let Some(left) = remaining_for(deadline) else {
                return false;
            };
            if sock.set_write_timeout(Some(left)).is_err() {
                return false;
            }
            match conn.write_tls(sock) {
                Ok(0) => return false,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        if !conn.is_handshaking() {
            return true;
        }
        if !conn.wants_read() {
            return false;
        }
        let Some(left) = remaining_for(deadline) else {
            return false;
        };
        if sock.set_read_timeout(Some(left)).is_err() {
            return false;
        }
        match conn.read_tls(sock) {
            Ok(0) => return false,
            Ok(_) => {
                if conn.process_new_packets().is_err() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
}

fn server_read_request(
    conn: &mut ServerConnection,
    sock: &mut TcpStream,
    deadline: Instant,
    max_request_bytes: usize,
) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        loop {
            match conn.reader().read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    data.extend_from_slice(&buffer[..count]);
                    if buffer[..count].contains(&0x0a) {
                        if data.len() > max_request_bytes {
                            return None;
                        }
                        return Some(data);
                    }
                    if data.len() > max_request_bytes {
                        return None;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return if data.len() > max_request_bytes {
                        None
                    } else {
                        Some(data)
                    };
                }
                Err(_) => return None,
            }
        }
        if !conn.wants_read() {
            return if data.len() > max_request_bytes {
                None
            } else {
                Some(data)
            };
        }
        let left = remaining_for(deadline)?;
        if sock.set_read_timeout(Some(left)).is_err() {
            return None;
        }
        match conn.read_tls(sock) {
            Ok(0) => return None,
            Ok(_) => {
                conn.process_new_packets().ok()?;
            }
            Err(_) => return None,
        }
    }
}

fn server_write_all(
    conn: &mut ServerConnection,
    sock: &mut TcpStream,
    data: &[u8],
    deadline: Instant,
) -> bool {
    let mut offset = 0usize;
    while offset < data.len() {
        let written = match conn.writer().write(&data[offset..]) {
            Ok(0) | Err(_) => return false,
            Ok(written) => written,
        };
        offset += written;
        while conn.wants_write() {
            let Some(left) = remaining_for(deadline) else {
                return false;
            };
            if sock.set_write_timeout(Some(left)).is_err() {
                return false;
            }
            match conn.write_tls(sock) {
                Ok(0) | Err(_) => return false,
                Ok(_) => {}
            }
        }
    }
    while conn.wants_write() {
        let Some(left) = remaining_for(deadline) else {
            return false;
        };
        if sock.set_write_timeout(Some(left)).is_err() {
            return false;
        }
        match conn.write_tls(sock) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
    }
    true
}

fn server_close_notify(conn: &mut ServerConnection, sock: &mut TcpStream, deadline: Instant) {
    conn.send_close_notify();
    while conn.wants_write() {
        let Some(left) = remaining_for(deadline) else {
            break;
        };
        if sock.set_write_timeout(Some(left)).is_err() {
            break;
        }
        match conn.write_tls(sock) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn send_response(
    conn: &mut ServerConnection,
    sock: &mut TcpStream,
    response: &Object,
    deadline: Instant,
) {
    let Some(data) = encode_response(response) else {
        return;
    };
    if remaining_for(deadline).is_none() {
        return;
    }
    if server_write_all(conn, sock, &data, deadline) {
        server_close_notify(conn, sock, deadline);
    }
}

fn handle_connection(sock: &mut TcpStream, shared: Arc<WitnessServerShared>) {
    let deadline = Instant::now() + shared.request_timeout;
    let mut conn = match ServerConnection::new(Arc::clone(&shared.config)) {
        Ok(conn) => conn,
        Err(_) => return,
    };
    if !server_handshake(&mut conn, sock, deadline) {
        return;
    }
    let Some(peer_cert) = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .cloned()
    else {
        return;
    };
    let Some(left) = remaining_for(deadline) else {
        return;
    };
    if shared
        .revocation
        .check_peer_certificate(peer_cert.as_ref(), Some(left))
        .is_err()
    {
        return;
    }
    let Some(peer_common_name) = common_name_from_der(peer_cert.as_ref()) else {
        return;
    };
    if !shared.allowed_callers.contains(&peer_common_name) {
        return;
    }
    let Some(data) = server_read_request(&mut conn, sock, deadline, shared.max_request_bytes)
    else {
        return;
    };
    let Some(request) = decode_witness_request(&data, &peer_common_name) else {
        return;
    };
    let granted = shared.stream_grants.get(&request.caller_id);
    if !granted.is_some_and(|streams| streams.contains(&request.stream_id)) {
        send_response(&mut conn, sock, &error_response(), deadline);
        return;
    }
    let result: Result<Value, WitnessError> = {
        let _guard = shared
            .witness_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if request.operation == "anchor" {
            shared
                .witness
                .anchor(&request.stream_id, request.sequence, &request.digest)
                .map(Value::Object)
        } else {
            shared.witness.head(&request.stream_id).map(|head| {
                head.and_then(|entry| entry.get("receipt").cloned())
                    .unwrap_or(Value::Null)
            })
        }
    };
    let response = match result {
        Ok(receipt) => {
            let mut response = Object::new();
            response.insert(
                "schema".to_owned(),
                Value::Str(WITNESS_RPC_SCHEMA.to_owned()),
            );
            response.insert("ok".to_owned(), Value::Bool(true));
            response.insert("receipt".to_owned(), receipt);
            response
        }
        Err(_) => error_response(),
    };
    send_response(&mut conn, sock, &response, deadline);
}

fn accept_loop(listener: TcpListener, shared: Arc<WitnessServerShared>) {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_nonblocking(false).is_err() {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                if shared.stopping.load(Ordering::SeqCst) {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let mut stats = shared
                    .stats
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if shared.stopping.load(Ordering::SeqCst) || stats.slots >= shared.max_connections {
                    drop(stats);
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let tracked = match stream.try_clone() {
                    Ok(clone) => clone,
                    Err(_) => {
                        drop(stats);
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                let worker_stream = match stream.try_clone() {
                    Ok(clone) => clone,
                    Err(_) => {
                        drop(stats);
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                let id = stats.next_id;
                stats.next_id = stats.next_id.wrapping_add(1);
                stats.slots += 1;
                stats.active_workers += 1;
                stats.conns.insert(id, tracked);
                drop(stats);
                let shared_worker = Arc::clone(&shared);
                let spawned = thread::Builder::new()
                    .name(format!("witness-tls-conn-{id}"))
                    .spawn(move || {
                        let mut worker_stream = worker_stream;
                        handle_connection(&mut worker_stream, Arc::clone(&shared_worker));
                        let mut stats = shared_worker
                            .stats
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        stats.conns.remove(&id);
                        if stats.slots > 0 {
                            stats.slots -= 1;
                        }
                        if stats.active_workers > 0 {
                            stats.active_workers -= 1;
                        }
                        shared_worker.stats_cv.notify_all();
                        drop(stats);
                        drop(worker_stream);
                    });
                if spawned.is_err() {
                    drop(stream);
                    let mut stats = shared
                        .stats
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    stats.conns.remove(&id);
                    if stats.slots > 0 {
                        stats.slots -= 1;
                    }
                    if stats.active_workers > 0 {
                        stats.active_workers -= 1;
                    }
                    shared.stats_cv.notify_all();
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if shared.stopping.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if shared.stopping.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

impl WitnessTlsServer {
    /// Validates configuration, loads TLS material and resolves revocation.
    pub fn new(
        witness: Arc<Witness>,
        host: &str,
        port: i64,
        options: WitnessTlsServerOptions,
    ) -> Result<Self, WitnessServiceError> {
        let host_value = require_exact_str(host, "host")?;
        let port_value = require_port(port, "port")?;
        let cert_file = require_path(&options.cert_file, "certfile")?;
        let key_file = require_private_key_path(&options.key_file, "keyfile")?;
        let client_ca_file = require_path(&options.client_ca_file, "client_ca_file")?;
        if options.allowed_callers.is_empty() {
            return Err(service_err("allowed_callers must not be empty"));
        }
        let mut allowed_callers = HashSet::new();
        for caller in &options.allowed_callers {
            let caller = require_token(caller, "allowed_callers")?;
            allowed_callers.insert(caller);
        }
        let mut stream_grants = BTreeMap::new();
        if let Some(grants) = &options.stream_grants {
            for (caller, streams) in grants {
                let caller_token = require_token(caller, "stream_grants")?;
                if !allowed_callers.contains(&caller_token) {
                    return Err(service_err("stream_grants caller is not allowed"));
                }
                let mut set = HashSet::new();
                for stream in streams {
                    set.insert(require_token(stream, "stream_grants")?);
                }
                stream_grants.insert(caller_token, set);
            }
        }
        let max_request_bytes = require_int_bound(
            options
                .max_request_bytes
                .unwrap_or(MAX_WITNESS_REQUEST_BYTES as i64),
            "max_request_bytes",
            1,
            MAX_WITNESS_REQUEST_BYTES as i64,
        )?;
        let request_timeout = require_timeout(
            options
                .request_timeout
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECONDS),
            "request_timeout",
        )?;
        let max_connections = require_int_bound(
            options.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
            "max_connections",
            1,
            MAX_WITNESS_CONNECTIONS,
        )?;
        let config = build_server_tls_config(&cert_file, &key_file, &client_ca_file)?;
        let revocation = witness_revocation_for_ca(options.revocation, &client_ca_file)
            .map_err(|_| service_err("witness TLS server revocation configuration failed"))?;
        let shared = Arc::new(WitnessServerShared {
            config,
            witness,
            allowed_callers,
            stream_grants,
            max_request_bytes,
            request_timeout: Duration::from_secs_f64(request_timeout),
            max_connections,
            revocation,
            stopping: AtomicBool::new(false),
            stats: Mutex::new(WitnessServerStats {
                slots: 0,
                active_workers: 0,
                conns: HashMap::new(),
                next_id: 1,
            }),
            stats_cv: Condvar::new(),
            witness_lock: Mutex::new(()),
        });
        Ok(Self {
            shared,
            host: host_value,
            port: port_value,
            lifecycle: Mutex::new(WitnessServerLifecycle {
                actual_port: None,
                accept_handle: None,
            }),
            metrics: None,
        })
    }

    /// Returns the bound port, or an error when not started.
    pub fn port(&self) -> Result<i64, WitnessServiceError> {
        let lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match lifecycle.actual_port {
            Some(port) => Ok(i64::from(port)),
            None => Err(service_err("witness TLS server is not started")),
        }
    }

    /// Begins listening on the configured address.
    pub fn start(&self) -> Result<(), WitnessServiceError> {
        let mut lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if lifecycle.actual_port.is_some() || lifecycle.accept_handle.is_some() {
            return Err(service_err("witness TLS server already started"));
        }
        let listener = TcpListener::bind((self.host.as_str(), self.port))
            .map_err(|_| service_err("witness TLS listener failed"))?;
        if listener.set_nonblocking(true).is_err() {
            return Err(service_err("witness TLS listener failed"));
        }
        let actual_port = listener
            .local_addr()
            .map_err(|_| service_err("witness TLS listener failed"))?
            .port();
        self.shared.stopping.store(false, Ordering::SeqCst);
        {
            let mut stats = self
                .shared
                .stats
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stats.slots = 0;
            stats.conns.clear();
        }
        let shared = Arc::clone(&self.shared);
        let accept_handle = thread::Builder::new()
            .name("witness-tls-accept".to_owned())
            .spawn(move || accept_loop(listener, shared))
            .map_err(|_| service_err("witness TLS listener failed"))?;
        lifecycle.actual_port = Some(actual_port);
        lifecycle.accept_handle = Some(accept_handle);
        Ok(())
    }

    /// Closes the listener and active connections; idempotent.
    pub fn stop(&self) -> Result<(), WitnessServiceError> {
        self.shared.stopping.store(true, Ordering::SeqCst);
        let accept_handle = {
            let mut lifecycle = self
                .lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            lifecycle.accept_handle.take()
        };
        if let Some(handle) = accept_handle {
            let _ = handle.join();
        }
        {
            let stats = self
                .shared
                .stats
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for stream in stats.conns.values() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        let wait_deadline = Instant::now() + self.shared.request_timeout + Duration::from_secs(1);
        let mut stats = self
            .shared
            .stats
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while stats.active_workers > 0 {
            let Some(left) = remaining_for(wait_deadline) else {
                break;
            };
            let (guard, _) = self
                .shared
                .stats_cv
                .wait_timeout(stats, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stats = guard;
        }
        stats.slots = 0;
        stats.conns.clear();
        drop(stats);
        let mut lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        lifecycle.actual_port = None;
        Ok(())
    }
}

impl Drop for WitnessTlsServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
