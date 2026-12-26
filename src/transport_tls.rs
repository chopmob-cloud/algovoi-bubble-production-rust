// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mutual-authentication broker transport, ported from
//! `transport_tls.go` / `transport_tls.ts` / `transport_tls.py`.
//!
//! The broker engine stays transport-independent through the existing
//! [`BrokerTLSRequestHandler`] seam. Configuration failures use the root
//! [`BrokerError::Base`] variant (the Go `BrokerTLSConfigError`), malformed
//! responses use [`BrokerError::Auth`], transport failures use
//! [`BrokerError::Client`], and lifecycle failures use [`BrokerError::Base`].
//! TLS 1.3 session tickets are disabled, client certificates are mandatory
//! and verified through the mandatory revocation checker, and both request
//! and response sizes are bounded.

use std::collections::HashMap;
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

use crate::broker_client::BrokerTransport;
use crate::broker_service::{parse_json_value, BrokerError, BrokerTLSRequestHandler};
use crate::core::canon::{canonical_bytes, loads, Object, Value};
use crate::tls_channel::{
    common_name_from_der, load_client_tls_config, tls_exchange, TlsChannelError,
    TlsClientChannelConfig,
};
use crate::tls_der::{
    assert_cert_key_match, load_certificates_pem, load_private_key_pem, load_root_store_pem,
};
use crate::tls_revocation::{default_revocation_checker_for_ca, WitnessRevocationChecker};

/// Maximum broker TLS request bytes.
pub const BROKER_TLS_MAX_REQUEST_BYTES: usize = 65_536;
/// Maximum broker TLS response bytes.
pub const BROKER_TLS_MAX_RESPONSE_BYTES: usize = 131_072;
/// Reference-spelled alias for [`BROKER_TLS_MAX_REQUEST_BYTES`].
#[allow(non_upper_case_globals)]
pub const BrokerTLSMaxRequestBytes: usize = BROKER_TLS_MAX_REQUEST_BYTES;
/// Reference-spelled alias for [`BROKER_TLS_MAX_RESPONSE_BYTES`].
#[allow(non_upper_case_globals)]
pub const BrokerTLSMaxResponseBytes: usize = BROKER_TLS_MAX_RESPONSE_BYTES;

const DEFAULT_TIMEOUT_SECONDS: f64 = 5.0;
const DEFAULT_MAX_CONNECTIONS: i64 = 16;
const MAX_CONNECTIONS_UPPER: i64 = 128;

fn config_error(message: impl Into<String>) -> BrokerError {
    BrokerError::base(message)
}

fn require_exact_str(value: &str, name: &str) -> Result<String, BrokerError> {
    let invalid = || {
        config_error(format!(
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

fn require_path(path: &Path, name: &str) -> Result<PathBuf, BrokerError> {
    let invalid = || config_error(format!("{name} must name an existing file"));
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

fn require_private_key_path(path: &Path, name: &str) -> Result<PathBuf, BrokerError> {
    let path = require_path(path, name)?;
    if !private_key_mode_ok(&path) {
        return Err(config_error(format!("{name} must be owner-only")));
    }
    Ok(path)
}

fn require_port(port: i64, name: &str, allow_zero: bool) -> Result<u16, BrokerError> {
    let lower = if allow_zero { 0 } else { 1 };
    if !(lower..=65535).contains(&port) {
        return Err(config_error(format!("{name} is out of range")));
    }
    Ok(port as u16)
}

fn require_int_bound(value: i64, name: &str, lower: i64, upper: i64) -> Result<usize, BrokerError> {
    if value < lower || value > upper {
        return Err(config_error(format!("{name} is out of range")));
    }
    Ok(value as usize)
}

fn require_timeout(value: f64, name: &str) -> Result<f64, BrokerError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(config_error(format!(
            "{name} must be a positive finite number"
        )));
    }
    if value > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(config_error(format!(
            "{name} must not exceed 31536000 seconds"
        )));
    }
    Ok(value)
}

fn decode_response(raw: &[u8]) -> Result<Object, BrokerError> {
    if raw.len() > BROKER_TLS_MAX_RESPONSE_BYTES {
        return Err(BrokerError::auth("broker response is too large"));
    }
    let line = match raw.iter().position(|byte| *byte == 0x0a) {
        Some(index) => &raw[..index],
        None => raw,
    };
    if line.is_empty() {
        return Err(BrokerError::auth("broker returned no response"));
    }
    let text =
        std::str::from_utf8(line).map_err(|_| BrokerError::auth("broker response is not JSON"))?;
    let probe =
        parse_json_value(text).map_err(|_| BrokerError::auth("broker response is not JSON"))?;
    if !matches!(probe, Value::Object(_)) {
        return Err(BrokerError::auth("broker response is not an object"));
    }
    loads(text).map_err(|_| BrokerError::auth("broker response is not JSON"))
}

/// Configures [`BrokerTlsClientTransport::new`].
#[derive(Clone, Default)]
pub struct BrokerTlsClientOptions {
    /// Expected server name; defaults to the host.
    pub server_name: Option<String>,
    /// Trusted CA certificate PEM file.
    pub ca_file: PathBuf,
    /// Client certificate chain PEM file.
    pub cert_file: PathBuf,
    /// Client private key PEM file.
    pub key_file: PathBuf,
    /// Exchange timeout seconds; defaults to `5.0`.
    pub timeout: Option<f64>,
    /// Explicit revocation checker; defaults to the policy derived from
    /// `ca_file` (`<ca_file>.crl`).
    pub revocation: Option<Arc<dyn WitnessRevocationChecker>>,
}

/// Length-bounded newline-framed broker client over TLS 1.3 mutual auth.
pub struct BrokerTlsClientTransport {
    host: String,
    port: u16,
    server_name: String,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    timeout: f64,
    revocation: Arc<dyn WitnessRevocationChecker>,
}

impl BrokerTlsClientTransport {
    /// Validates configuration and TLS material.
    pub fn new(
        host: &str,
        port: i64,
        options: BrokerTlsClientOptions,
    ) -> Result<Self, BrokerError> {
        let host_value = require_exact_str(host, "host")?;
        let port_value = require_port(port, "port", false)?;
        let server_name = match options.server_name.as_deref() {
            Some(value) => require_exact_str(value, "server_name")?,
            None => host_value.clone(),
        };
        let ca_file = require_path(&options.ca_file, "ca_file")?;
        let cert_file = require_path(&options.cert_file, "certfile")?;
        let key_file = require_private_key_path(&options.key_file, "keyfile")?;
        let timeout = require_timeout(
            options.timeout.unwrap_or(DEFAULT_TIMEOUT_SECONDS),
            "timeout",
        )?;
        load_client_tls_config(&ca_file, &cert_file, &key_file)
            .map_err(|_| config_error("TLS client configuration failed"))?;
        let revocation = match options.revocation {
            Some(checker) => checker,
            None => default_revocation_checker_for_ca(&ca_file)
                .map_err(|_| config_error("TLS client revocation configuration failed"))?,
        };
        Ok(Self {
            host: host_value,
            port: port_value,
            server_name,
            ca_file,
            cert_file,
            key_file,
            timeout,
            revocation,
        })
    }

    /// Sends a canonical broker request and returns the decoded response.
    pub fn exchange(&self, request: &Object) -> Result<Object, BrokerError> {
        let payload = canonical_bytes(&Value::Object(request.clone()))
            .map_err(|_| BrokerError::client("broker TLS transport failed"))?;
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
            max_response_bytes: BROKER_TLS_MAX_RESPONSE_BYTES,
            stop_at_newline: true,
        };
        let raw = tls_exchange(&config, &data, self.revocation.as_ref())
            .map_err(|_| BrokerError::client("broker TLS transport failed"))?;
        decode_response(&raw)
    }
}

impl BrokerTransport for BrokerTlsClientTransport {
    fn exchange(&self, request: &Object) -> Result<Object, BrokerError> {
        BrokerTlsClientTransport::exchange(self, request)
    }
}

/// Acronym-preserving alias for [`BrokerTlsClientTransport`].
#[allow(non_camel_case_types)]
pub type BrokerTLSClientTransport = BrokerTlsClientTransport;
/// Acronym-preserving alias for [`BrokerTlsClientOptions`].
#[allow(non_camel_case_types)]
pub type BrokerTLSClientOptions = BrokerTlsClientOptions;
/// Reference-spelled alias for [`BrokerTlsClientOptions`].
#[allow(non_camel_case_types)]
pub type BrokerTLSClientInit = BrokerTlsClientOptions;
/// Acronym-preserving alias for [`BrokerTlsServer`].
#[allow(non_camel_case_types)]
pub type BrokerTLSServer = BrokerTlsServer;
/// Acronym-preserving alias for [`BrokerTlsServerOptions`].
#[allow(non_camel_case_types)]
pub type BrokerTLSServerOptions = BrokerTlsServerOptions;
/// Reference-spelled alias for [`BrokerTlsServerOptions`].
#[allow(non_camel_case_types)]
pub type BrokerTLSServerInit = BrokerTlsServerOptions;

fn build_server_tls_config(
    cert_file: &Path,
    key_file: &Path,
    client_ca_file: &Path,
) -> Result<Arc<ServerConfig>, TlsChannelError> {
    let failed = || TlsChannelError::new("TLS server configuration failed");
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

/// Configures [`BrokerTlsServer::new`].
#[derive(Clone, Default)]
pub struct BrokerTlsServerOptions {
    /// Server certificate chain PEM file.
    pub cert_file: PathBuf,
    /// Server private key PEM file.
    pub key_file: PathBuf,
    /// Trusted client CA certificate PEM file.
    pub client_ca_file: PathBuf,
    /// Maximum request bytes; defaults to 65536.
    pub max_request_bytes: Option<i64>,
    /// Request deadline seconds; defaults to `5.0`.
    pub request_timeout: Option<f64>,
    /// Maximum concurrent connections; defaults to 16 (bound 1..=128).
    pub max_connections: Option<i64>,
    /// Explicit revocation checker; defaults to the policy derived from
    /// `client_ca_file` (`<client_ca_file>.crl`).
    pub revocation: Option<Arc<dyn WitnessRevocationChecker>>,
}

struct TlsServerStats {
    slots: usize,
    active_workers: usize,
    conns: HashMap<u64, TcpStream>,
    next_id: u64,
}

struct TlsServerShared {
    config: Arc<ServerConfig>,
    handler: Arc<dyn BrokerTLSRequestHandler>,
    engine_lock: Mutex<()>,
    max_request_bytes: usize,
    request_timeout: Duration,
    max_connections: usize,
    revocation: Arc<dyn WitnessRevocationChecker>,
    stopping: AtomicBool,
    stats: Mutex<TlsServerStats>,
    stats_cv: Condvar,
}

struct ServerLifecycle {
    actual_port: Option<u16>,
    accept_handle: Option<JoinHandle<()>>,
}

/// TLS 1.3 mutual-auth broker listener.
pub struct BrokerTlsServer {
    shared: Arc<TlsServerShared>,
    host: String,
    port: u16,
    lifecycle: Mutex<ServerLifecycle>,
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

fn request_caller_matches(request: &Object, peer_common_name: &str) -> bool {
    let Some(Value::Object(payload)) = request.get("payload") else {
        return false;
    };
    let Some(Value::Str(caller_id)) = payload.get("caller_id") else {
        return false;
    };
    !caller_id.is_empty() && caller_id == peer_common_name
}

fn handle_server_connection(mut sock: TcpStream, shared: Arc<TlsServerShared>) {
    let deadline = Instant::now() + shared.request_timeout;
    let mut conn = match ServerConnection::new(Arc::clone(&shared.config)) {
        Ok(conn) => conn,
        Err(_) => return,
    };
    if !server_handshake(&mut conn, &mut sock, deadline) {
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
    let Some(data) = server_read_request(&mut conn, &mut sock, deadline, shared.max_request_bytes)
    else {
        return;
    };
    let line = match data.iter().position(|byte| *byte == 0x0a) {
        Some(index) => &data[..index],
        None => &data[..],
    };
    if line.is_empty() {
        return;
    }
    let Ok(text) = std::str::from_utf8(line) else {
        return;
    };
    if parse_json_value(text).is_err() {
        return;
    }
    let Ok(request) = loads(text) else {
        return;
    };
    if !request_caller_matches(&request, &peer_common_name) {
        return;
    }
    let response = {
        let _guard = shared
            .engine_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        shared.handler.handle_request(&request)
    };
    let Ok(response) = response else {
        return;
    };
    let Ok(payload) = canonical_bytes(&Value::Object(response)) else {
        return;
    };
    let mut out = payload;
    out.push(0x0a);
    if remaining_for(deadline).is_none() {
        return;
    }
    if server_write_all(&mut conn, &mut sock, &out, deadline) {
        server_close_notify(&mut conn, &mut sock, deadline);
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<TlsServerShared>) {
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
                    .name(format!("broker-tls-conn-{id}"))
                    .spawn(move || {
                        handle_server_connection(worker_stream, Arc::clone(&shared_worker));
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

impl BrokerTlsServer {
    /// Validates configuration, loads TLS material and resolves revocation.
    pub fn new(
        handler: Arc<dyn BrokerTLSRequestHandler>,
        host: &str,
        port: i64,
        options: BrokerTlsServerOptions,
    ) -> Result<Self, BrokerError> {
        let host_value = require_exact_str(host, "host")?;
        let port_value = require_port(port, "port", true)?;
        let cert_file = require_path(&options.cert_file, "certfile")?;
        let key_file = require_private_key_path(&options.key_file, "keyfile")?;
        let client_ca_file = require_path(&options.client_ca_file, "client_ca_file")?;
        let max_request_bytes = require_int_bound(
            options
                .max_request_bytes
                .unwrap_or(BROKER_TLS_MAX_REQUEST_BYTES as i64),
            "max_request_bytes",
            1,
            BROKER_TLS_MAX_REQUEST_BYTES as i64,
        )?;
        let request_timeout = require_timeout(
            options.request_timeout.unwrap_or(DEFAULT_TIMEOUT_SECONDS),
            "request_timeout",
        )?;
        let max_connections = require_int_bound(
            options.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
            "max_connections",
            1,
            MAX_CONNECTIONS_UPPER,
        )?;
        let config = build_server_tls_config(&cert_file, &key_file, &client_ca_file)
            .map_err(|_| config_error("TLS server configuration failed"))?;
        let revocation = match options.revocation {
            Some(checker) => checker,
            None => default_revocation_checker_for_ca(&client_ca_file)
                .map_err(|_| config_error("TLS server revocation configuration failed"))?,
        };
        let shared = Arc::new(TlsServerShared {
            config,
            handler,
            engine_lock: Mutex::new(()),
            max_request_bytes,
            request_timeout: Duration::from_secs_f64(request_timeout),
            max_connections,
            revocation,
            stopping: AtomicBool::new(false),
            stats: Mutex::new(TlsServerStats {
                slots: 0,
                active_workers: 0,
                conns: HashMap::new(),
                next_id: 1,
            }),
            stats_cv: Condvar::new(),
        });
        Ok(Self {
            shared,
            host: host_value,
            port: port_value,
            lifecycle: Mutex::new(ServerLifecycle {
                actual_port: None,
                accept_handle: None,
            }),
        })
    }

    /// Returns the bound port, or an error when the server is not started.
    pub fn port(&self) -> Result<i64, BrokerError> {
        let lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match lifecycle.actual_port {
            Some(port) => Ok(i64::from(port)),
            None => Err(config_error("broker TLS server is not started")),
        }
    }

    /// Begins listening on the configured address.
    pub fn start(&self) -> Result<(), BrokerError> {
        let mut lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if lifecycle.actual_port.is_some() || lifecycle.accept_handle.is_some() {
            return Err(config_error("broker TLS server already started"));
        }
        let listener = TcpListener::bind((self.host.as_str(), self.port))
            .map_err(|_| config_error("broker TLS listener failed"))?;
        if listener.set_nonblocking(true).is_err() {
            return Err(config_error("broker TLS listener failed"));
        }
        let actual_port = listener
            .local_addr()
            .map_err(|_| config_error("broker TLS listener failed"))?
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
            .name("broker-tls-accept".to_owned())
            .spawn(move || accept_loop(listener, shared))
            .map_err(|_| config_error("broker TLS listener failed"))?;
        lifecycle.actual_port = Some(actual_port);
        lifecycle.accept_handle = Some(accept_handle);
        Ok(())
    }

    /// Closes the listener and active connections; idempotent.
    pub fn stop(&self) -> Result<(), BrokerError> {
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

impl Drop for BrokerTlsServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
