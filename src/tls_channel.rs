// SPDX-License-Identifier: Apache-2.0
//! Shared TLS 1.3 mutual-authentication channel used by the broker and
//! witness transports, ported from `tls_channel.go` / `tls_channel.ts`.
//!
//! Every exchange negotiates TLS 1.3 only, verifies the peer certificate
//! against the configured CA bundle, runs the mandatory revocation checker
//! after the handshake and before any payload is written, and bounds both the
//! total time and the response bytes.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use thiserror::Error;

use crate::tls_der::{
    assert_cert_key_match as der_assert_cert_key_match, children, decode_oid,
    load_certificates_pem, load_private_key_pem, load_root_store_pem, parse_certificate, read_node,
};
use crate::tls_revocation::WitnessRevocationChecker;

/// TLS channel configuration or exchange failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct TlsChannelError {
    /// Human-readable refusal message.
    pub message: String,
}

impl TlsChannelError {
    /// Constructs a TLS channel refusal.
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

fn channel_err(message: &str) -> TlsChannelError {
    TlsChannelError::new(message)
}

/// Acronym-preserving alias for [`TlsChannelError`].
#[allow(non_camel_case_types)]
pub type TLSChannelError = TlsChannelError;
/// Acronym-preserving alias for [`TlsClientChannelConfig`].
#[allow(non_camel_case_types)]
pub type TLSClientChannelConfig = TlsClientChannelConfig;

/// Configures one bounded TLS exchange.
#[derive(Debug, Clone)]
pub struct TlsClientChannelConfig {
    /// Peer host to connect to.
    pub host: String,
    /// Peer port.
    pub port: u16,
    /// Expected peer server name (hostname/IP for certificate verification).
    pub server_name: String,
    /// Trusted CA certificate PEM file.
    pub ca_file: PathBuf,
    /// Client certificate chain PEM file.
    pub cert_file: PathBuf,
    /// Client private key PEM file.
    pub key_file: PathBuf,
    /// Total exchange timeout in seconds.
    pub timeout: f64,
    /// Maximum response bytes.
    pub max_response_bytes: usize,
    /// Whether to stop reading at the first newline byte.
    pub stop_at_newline: bool,
}

/// Verifies that the PEM private key matches the first PEM certificate.
pub fn assert_cert_key_match(cert_pem: &[u8], key_pem: &[u8]) -> Result<(), TlsChannelError> {
    der_assert_cert_key_match(cert_pem, key_pem)
        .map_err(|_| channel_err("private key does not match certificate"))
}

fn channel_remaining(deadline: Instant) -> Result<Duration, TlsChannelError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(channel_err("TLS deadline exceeded"));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn is_timeout_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// Loads the client TLS material and builds a TLS 1.3-only rustls config.
///
/// The configuration is rebuilt for every exchange, mirroring the reference.
pub(crate) fn load_client_tls_config(
    ca_file: &Path,
    cert_file: &Path,
    key_file: &Path,
) -> Result<Arc<ClientConfig>, TlsChannelError> {
    let failed = || channel_err("TLS client configuration failed");
    let ca_pem = fs::read(ca_file).map_err(|_| failed())?;
    let cert_pem = fs::read(cert_file).map_err(|_| failed())?;
    let key_pem = fs::read(key_file).map_err(|_| failed())?;
    let roots: RootCertStore = load_root_store_pem(&ca_pem).map_err(|_| failed())?;
    let certs = load_certificates_pem(&cert_pem).map_err(|_| failed())?;
    let key = load_private_key_pem(&key_pem).map_err(|_| failed())?;
    der_assert_cert_key_match(&cert_pem, &key_pem).map_err(|_| failed())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| failed())?;
    let config = builder
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|_| failed())?;
    Ok(Arc::new(config))
}

fn tls_channel_config(
    config: &TlsClientChannelConfig,
) -> Result<Arc<ClientConfig>, TlsChannelError> {
    load_client_tls_config(&config.ca_file, &config.cert_file, &config.key_file)
}

fn write_client_tls_all(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    data: &[u8],
    deadline: Instant,
) -> Result<(), TlsChannelError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let written = conn
            .writer()
            .write(&data[offset..])
            .map_err(|_| channel_err("TLS exchange failed"))?;
        if written == 0 {
            return Err(channel_err("TLS exchange failed"));
        }
        offset += written;
        while conn.wants_write() {
            let left = channel_remaining(deadline)?;
            sock.set_write_timeout(Some(left))
                .map_err(|_| channel_err("TLS exchange failed"))?;
            match conn.write_tls(sock) {
                Ok(0) => return Err(channel_err("TLS exchange failed")),
                Ok(_) => {}
                Err(error) => {
                    if is_timeout_error(&error) {
                        return Err(channel_err("TLS deadline exceeded"));
                    }
                    return Err(channel_err("TLS exchange failed"));
                }
            }
        }
    }
    while conn.wants_write() {
        let left = channel_remaining(deadline)?;
        sock.set_write_timeout(Some(left))
            .map_err(|_| channel_err("TLS exchange failed"))?;
        match conn.write_tls(sock) {
            Ok(0) => return Err(channel_err("TLS exchange failed")),
            Ok(_) => {}
            Err(error) => {
                if is_timeout_error(&error) {
                    return Err(channel_err("TLS deadline exceeded"));
                }
                return Err(channel_err("TLS exchange failed"));
            }
        }
    }
    Ok(())
}

fn read_client_tls_response(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    deadline: Instant,
    max_response_bytes: usize,
    stop_at_newline: bool,
) -> Result<Vec<u8>, TlsChannelError> {
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        loop {
            match conn.reader().read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    response.extend_from_slice(&buffer[..count]);
                    if stop_at_newline && buffer[..count].contains(&0x0a) {
                        return Ok(response);
                    }
                    if response.len() > max_response_bytes {
                        return Ok(response);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(channel_err("TLS exchange failed")),
            }
        }
        if !conn.wants_read() {
            break;
        }
        let left = channel_remaining(deadline)?;
        sock.set_read_timeout(Some(left))
            .map_err(|_| channel_err("TLS exchange failed"))?;
        match conn.read_tls(sock) {
            Ok(0) => {
                if Instant::now() >= deadline {
                    return Err(channel_err("TLS deadline exceeded"));
                }
                return Err(channel_err("TLS exchange failed"));
            }
            Ok(_) => {
                conn.process_new_packets()
                    .map_err(|_| channel_err("TLS exchange failed"))?;
            }
            Err(error) => {
                if is_timeout_error(&error) || Instant::now() >= deadline {
                    return Err(channel_err("TLS deadline exceeded"));
                }
                return Err(channel_err("TLS exchange failed"));
            }
        }
    }
    Ok(response)
}

/// Opens a TLS 1.3 mutual-auth connection, checks the peer certificate
/// against revocation, writes `payload` and returns the bounded response
/// bytes.
pub fn tls_exchange(
    config: &TlsClientChannelConfig,
    payload: &[u8],
    revocation: &dyn WitnessRevocationChecker,
) -> Result<Vec<u8>, TlsChannelError> {
    let tls_config = tls_channel_config(config)?;
    if !config.timeout.is_finite() || config.timeout <= 0.0 {
        return Err(channel_err("TLS deadline exceeded"));
    }
    if config.timeout > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(channel_err("TLS deadline exceeded"));
    }
    let deadline = Instant::now()
        .checked_add(Duration::from_secs_f64(config.timeout))
        .ok_or_else(|| channel_err("TLS deadline exceeded"))?;
    let _ = channel_remaining(deadline)?;
    let addrs = (config.host.as_str(), config.port)
        .to_socket_addrs()
        .map_err(|_| channel_err("TLS handshake failed"))?;
    let mut raw_conn = None;
    let mut last_timed_out = false;
    for addr in addrs {
        let left = channel_remaining(deadline)?;
        match TcpStream::connect_timeout(&addr, left) {
            Ok(stream) => {
                raw_conn = Some(stream);
                break;
            }
            Err(error) => {
                last_timed_out = is_timeout_error(&error) || Instant::now() >= deadline;
                if last_timed_out {
                    break;
                }
            }
        }
    }
    let Some(mut sock) = raw_conn else {
        if last_timed_out {
            return Err(channel_err("TLS deadline exceeded"));
        }
        return Err(channel_err("TLS handshake failed"));
    };
    let handshake_failed = || channel_err("TLS handshake failed");
    let server_name_text = if config.server_name.is_empty() {
        config.host.clone()
    } else {
        config.server_name.clone()
    };
    let server_name = ServerName::try_from(server_name_text).map_err(|_| handshake_failed())?;
    let mut conn =
        ClientConnection::new(tls_config, server_name).map_err(|_| handshake_failed())?;
    loop {
        while conn.wants_write() {
            let left = channel_remaining(deadline)?;
            sock.set_write_timeout(Some(left))
                .map_err(|_| handshake_failed())?;
            match conn.write_tls(&mut sock) {
                Ok(0) => return Err(handshake_failed()),
                Ok(_) => {}
                Err(error) => {
                    if is_timeout_error(&error) || Instant::now() >= deadline {
                        return Err(channel_err("TLS deadline exceeded"));
                    }
                    return Err(handshake_failed());
                }
            }
        }
        if !conn.is_handshaking() {
            break;
        }
        if !conn.wants_read() {
            return Err(handshake_failed());
        }
        let left = channel_remaining(deadline)?;
        sock.set_read_timeout(Some(left))
            .map_err(|_| handshake_failed())?;
        match conn.read_tls(&mut sock) {
            Ok(0) => return Err(handshake_failed()),
            Ok(_) => {
                conn.process_new_packets().map_err(|_| handshake_failed())?;
            }
            Err(error) => {
                if is_timeout_error(&error) || Instant::now() >= deadline {
                    return Err(channel_err("TLS deadline exceeded"));
                }
                return Err(handshake_failed());
            }
        }
    }
    let peer_cert = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| channel_err("TLS peer certificate is missing"))?;
    let left = channel_remaining(deadline)?;
    revocation
        .check_peer_certificate(peer_cert.as_ref(), Some(left))
        .map_err(|_| channel_err("TLS exchange failed"))?;
    if !payload.is_empty() {
        write_client_tls_all(&mut conn, &mut sock, payload, deadline)?;
    }
    read_client_tls_response(
        &mut conn,
        &mut sock,
        deadline,
        config.max_response_bytes,
        config.stop_at_newline,
    )
}

fn decode_directory_string(tag: u8, raw: &[u8]) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x16 => String::from_utf8(raw.to_vec()).ok(),
        0x14 => Some(raw.iter().map(|byte| char::from(*byte)).collect()),
        0x1e => {
            if !raw.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|pair| u16::from(pair[0]) << 8 | u16::from(pair[1]))
                .collect();
            Some(
                char::decode_utf16(units)
                    .map(|result| result.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect(),
            )
        }
        0x1c => {
            if !raw.len().is_multiple_of(4) {
                return None;
            }
            let mut out = String::new();
            for chunk in raw.chunks_exact(4) {
                let code = (u32::from(chunk[0]) << 24)
                    | (u32::from(chunk[1]) << 16)
                    | (u32::from(chunk[2]) << 8)
                    | u32::from(chunk[3]);
                if code > 0x10ffff {
                    return None;
                }
                out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            Some(out)
        }
        _ => None,
    }
}

/// Returns the single commonName of a DER certificate, or `None` when the
/// subject has zero or several commonName attributes.
#[must_use]
pub fn common_name_from_der(der: &[u8]) -> Option<String> {
    let info = parse_certificate(der).ok()?;
    let subject_der = info.subject_der;
    let root = read_node(&subject_der, 0, subject_der.len()).ok()?;
    if root.tag != 0x30 {
        return None;
    }
    let rdns = children(&subject_der, root).ok()?;
    let mut names = Vec::new();
    for rdn in rdns {
        if rdn.tag != 0x31 {
            return None;
        }
        let atvs = children(&subject_der, rdn).ok()?;
        for atv in atvs {
            if atv.tag != 0x30 {
                return None;
            }
            let fields = children(&subject_der, atv).ok()?;
            if fields.len() != 2 {
                return None;
            }
            let oid = decode_oid(&subject_der, fields[0]).ok()?;
            if oid != "2.5.4.3" {
                continue;
            }
            let value = fields[1];
            let text =
                decode_directory_string(value.tag, &subject_der[value.content_start..value.end])?;
            names.push(text);
        }
    }
    if names.len() != 1 || names[0].is_empty() {
        return None;
    }
    Some(names[0].clone())
}
