// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{canonical_bytes, loads, Object, Value};
use algovoi_bubble_production::production_common::{HybridKeyPair, HybridPublicKey};
use algovoi_bubble_production::tls_der::{
    assert_cert_key_match, load_certificates_pem, load_private_key_pem, load_root_store_pem,
};
use algovoi_bubble_production::tls_revocation::{
    RevocationClock, TlsRevocationError, TlsRevocationPolicy, TlsRevocationPolicyInit,
    WitnessRevocationChecker,
};
use algovoi_bubble_production::witness::{Witness, WitnessOptions};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};

use super::common;

pub const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

pub fn fixture_path(name: &str) -> PathBuf {
    common::fixture_dir("tls").join(name)
}

pub fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).expect("read tls fixture")
}

/// Stages fixture private keys into a temporary directory with owner-only
/// permissions on Unix (directly from fixtures on Windows).
pub struct Keys {
    dir: common::TempDir,
}

impl Keys {
    pub fn new() -> Self {
        let dir = common::temp_dir();
        for entry in fs::read_dir(common::fixture_dir("tls")).expect("read fixtures") {
            let entry = entry.expect("entry");
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("key") {
                continue;
            }
            let target = dir.join(entry.file_name());
            fs::copy(&path, &target).expect("stage key");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod key");
            }
        }
        Self { dir }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

pub fn witness_keypair() -> HybridKeyPair {
    let fx = common::fixture();
    let witness = common::as_map(fx.get("witness").expect("witness fixture"));
    let classical = must_hex_to_bytes(common::as_str(
        witness.get("classical_seed").expect("classical_seed"),
    ));
    let pqc = must_hex_to_bytes(common::as_str(witness.get("pqc_seed").expect("pqc_seed")));
    HybridKeyPair::from_private_seeds(&classical, &pqc).expect("keypair")
}

pub fn witness_options() -> WitnessOptions {
    WitnessOptions {
        host: "witness.test".to_owned(),
        broker_host: "broker.test".to_owned(),
        ..WitnessOptions::default()
    }
}

pub fn new_witness(dir: &Path) -> Witness {
    Witness::new(
        &witness_keypair(),
        dir.join("witness.json"),
        witness_options(),
    )
    .expect("witness store")
}

pub fn witness_public(dir: &Path) -> HybridPublicKey {
    new_witness(dir).public().clone()
}

pub fn grants() -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    map.insert(
        "app-a".to_owned(),
        vec![
            "broker-audit".to_owned(),
            format!("stream-{}", "a".repeat(40)),
            "other-stream".to_owned(),
        ],
    );
    map
}

pub struct AllowAll;

impl WitnessRevocationChecker for AllowAll {
    fn check_peer_certificate(
        &self,
        _der: &[u8],
        _timeout: Option<Duration>,
    ) -> Result<(), TlsRevocationError> {
        Ok(())
    }
}

pub fn allow_all() -> Arc<dyn WitnessRevocationChecker> {
    Arc::new(AllowAll)
}

pub fn manifest_epoch() -> i64 {
    let raw = fs::read_to_string(fixture_path("manifest.json")).expect("manifest");
    let parsed = loads(&raw).expect("parse manifest");
    match parsed.get("generated_at_epoch") {
        Some(Value::Int(value)) => *value,
        Some(Value::BigInt(value)) => i64::try_from(value).expect("epoch"),
        other => panic!("manifest generated_at_epoch missing: {other:?}"),
    }
}

pub fn fixed_clock() -> RevocationClock {
    let epoch = manifest_epoch();
    Arc::new(move || Some(UNIX_EPOCH + Duration::from_secs(epoch as u64)))
}

pub fn tls_policy(
    crl_name: &str,
    mutate: impl FnOnce(&mut TlsRevocationPolicyInit),
) -> Arc<dyn WitnessRevocationChecker> {
    let mut init = TlsRevocationPolicyInit {
        crl_file: fixture_path(crl_name),
        issuer_cert_file: fixture_path("ca.pem"),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(fixed_clock()),
    };
    mutate(&mut init);
    Arc::new(TlsRevocationPolicy::new(init).expect("policy"))
}

pub fn canonical_bytes_of(value: &Value) -> Vec<u8> {
    canonical_bytes(value).expect("canonical bytes")
}

pub fn canonical_object(object: &Object) -> Vec<u8> {
    canonical_bytes_of(&Value::Object(object.clone()))
}

pub fn base_request(operation: &str) -> Object {
    let mut request = Object::new();
    request.insert(
        "schema".to_owned(),
        Value::Str("bubble-production-witness-rpc-v1".to_owned()),
    );
    request.insert("operation".to_owned(), Value::Str(operation.to_owned()));
    request.insert("caller_id".to_owned(), Value::Str("app-a".to_owned()));
    request.insert(
        "stream_id".to_owned(),
        Value::Str("broker-audit".to_owned()),
    );
    if operation == "anchor" {
        request.insert("sequence".to_owned(), Value::Int(1));
        request.insert("digest".to_owned(), Value::Str(D1.to_owned()));
    }
    request
}

pub fn response_for_receipt(receipt: &Value) -> Vec<u8> {
    let mut response = Object::new();
    response.insert(
        "schema".to_owned(),
        Value::Str("bubble-production-witness-rpc-v1".to_owned()),
    );
    response.insert("ok".to_owned(), Value::Bool(true));
    response.insert("receipt".to_owned(), receipt.clone());
    let mut bytes = canonical_object(&response);
    bytes.push(0x0a);
    bytes
}

// ---------------------------------------------------------------------------
// Raw rustls client helpers
// ---------------------------------------------------------------------------

pub fn rustls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn remaining(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(now))
    }
}

pub fn raw_client_config(
    cert: Option<(&str, &str)>,
    keys: &Keys,
    versions: &[&'static rustls::SupportedProtocolVersion],
    resumption_sessions: Option<usize>,
) -> Arc<ClientConfig> {
    let roots = load_root_store_pem(&fixture_bytes("ca.pem")).expect("roots");
    let builder = ClientConfig::builder_with_provider(rustls_provider())
        .with_protocol_versions(versions)
        .expect("versions");
    let mut config = match cert {
        Some((cert_name, key_name)) => {
            let certs = load_certificates_pem(&fixture_bytes(cert_name)).expect("client certs");
            let key = load_private_key_pem(&fs::read(keys.path(key_name)).expect("client key"))
                .expect("client key parse");
            builder
                .with_root_certificates(roots)
                .with_client_auth_cert(certs, key)
                .expect("client auth config")
        }
        None => builder.with_root_certificates(roots).with_no_client_auth(),
    };
    if let Some(sessions) = resumption_sessions {
        config.resumption = rustls::client::Resumption::in_memory_sessions(sessions);
    }
    Arc::new(config)
}

pub fn raw_client_handshake(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    deadline: Instant,
) -> bool {
    loop {
        while conn.wants_write() {
            let Some(left) = remaining(deadline) else {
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
        if !conn.is_handshaking() {
            return true;
        }
        if !conn.wants_read() {
            return false;
        }
        let Some(left) = remaining(deadline) else {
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

pub fn raw_handshake(
    port: u16,
    cert: Option<(&str, &str)>,
    keys: &Keys,
    versions: &[&'static rustls::SupportedProtocolVersion],
    timeout: Duration,
) -> Option<(TcpStream, ClientConnection)> {
    let config = raw_client_config(cert, keys, versions, None);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut sock = TcpStream::connect_timeout(&addr, timeout).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;
    let server_name = ServerName::try_from("127.0.0.1".to_owned()).ok()?;
    let mut conn = ClientConnection::new(config, server_name).ok()?;
    let deadline = Instant::now() + timeout;
    if !raw_client_handshake(&mut conn, &mut sock, deadline) {
        return None;
    }
    Some((sock, conn))
}

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[derive(Clone)]
pub struct RawTlsOptions<'a> {
    pub cert: Option<(&'a str, &'a str)>,
    pub no_cert: bool,
    pub server_name: &'a str,
    pub timeout: Duration,
    pub terminate: bool,
    pub trickle_ms: Option<u64>,
    pub versions: Option<&'a [&'static rustls::SupportedProtocolVersion]>,
}

impl Default for RawTlsOptions<'_> {
    fn default() -> Self {
        Self {
            cert: None,
            no_cert: false,
            server_name: "127.0.0.1",
            timeout: Duration::from_secs(4),
            terminate: false,
            trickle_ms: None,
            versions: None,
        }
    }
}

pub fn raw_tls_attempt(port: u16, payload: &[u8], keys: &Keys, opts: RawTlsOptions<'_>) -> Vec<u8> {
    let cert = if opts.no_cert {
        None
    } else {
        Some(opts.cert.unwrap_or(("client.pem", "client.key")))
    };
    let versions = opts.versions.unwrap_or(TLS13_ONLY);
    let Some((sock, conn)) = raw_handshake(port, cert, keys, versions, opts.timeout) else {
        return Vec::new();
    };
    let mut stream = StreamOwned::new(conn, sock);
    let _ = stream.sock.set_read_timeout(Some(opts.timeout));
    let _ = stream.sock.set_write_timeout(Some(opts.timeout));
    if !payload.is_empty() {
        let mut wire = payload.to_vec();
        if !opts.terminate && wire.last() != Some(&0x0a) {
            wire.push(0x0a);
        }
        if let Some(delay) = opts.trickle_ms {
            for byte in wire {
                if stream.write_all(&[byte]).is_err() || stream.flush().is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(delay));
            }
        } else {
            let _ = stream.write_all(&wire);
            let _ = stream.flush();
        }
    }
    let deadline = Instant::now() + opts.timeout;
    let mut out = Vec::new();
    let mut buffer = [0u8; 4096];
    while let Some(left) = remaining(deadline) {
        let _ = stream.sock.set_read_timeout(Some(left));
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => out.extend_from_slice(&buffer[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    out
}

// ---------------------------------------------------------------------------
// One-shot TLS responder used to exercise client receipt/response handling
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct OneshotOptions<'a> {
    pub cert_file: &'a str,
    pub key_file: &'a str,
    pub tls12_only: bool,
    pub silent: bool,
    pub keep_alive: Option<Duration>,
}

impl Default for OneshotOptions<'_> {
    fn default() -> Self {
        Self {
            cert_file: "server.pem",
            key_file: "server.key",
            tls12_only: false,
            silent: false,
            keep_alive: None,
        }
    }
}

fn flush_server_writes(conn: &mut ServerConnection, sock: &mut TcpStream) -> bool {
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
    }
    true
}

pub fn oneshot_server(response: Vec<u8>, keys: &Keys, options: OneshotOptions<'_>) -> u16 {
    let cert_pem = fixture_bytes(options.cert_file);
    let key_pem = fs::read(keys.path(options.key_file)).expect("server key");
    let certs = load_certificates_pem(&cert_pem).expect("server certs");
    let key = load_private_key_pem(&key_pem).expect("server key parse");
    assert_cert_key_match(&cert_pem, &key_pem).expect("server key match");
    let roots = load_root_store_pem(&fixture_bytes("ca.pem")).expect("roots");
    let provider = rustls_provider();
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("client verifier");
    let versions: &[&'static rustls::SupportedProtocolVersion] = if options.tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let builder =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .expect("versions");
    let mut config = builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .expect("server cert");
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let config = Arc::new(config);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("oneshot listen");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(mut conn) = ServerConnection::new(config) else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        // Handshake.
        loop {
            if !flush_server_writes(&mut conn, &mut sock) {
                return;
            }
            if !conn.is_handshaking() {
                break;
            }
            if !conn.wants_read() || remaining(deadline).is_none() {
                return;
            }
            match conn.read_tls(&mut sock) {
                Ok(0) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
        // Read request until newline, close_notify or deadline.
        let mut buffer = [0u8; 4096];
        let mut data = Vec::new();
        let mut request_complete = false;
        while !request_complete && remaining(deadline).is_some() {
            loop {
                match conn.reader().read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        data.extend_from_slice(&buffer[..count]);
                        if buffer[..count].contains(&0x0a) {
                            request_complete = true;
                            break;
                        }
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            || error.kind() == std::io::ErrorKind::UnexpectedEof =>
                    {
                        break;
                    }
                    Err(_) => {
                        request_complete = true;
                        break;
                    }
                }
            }
            if request_complete || !conn.wants_read() {
                break;
            }
            let Some(left) = remaining(deadline) else {
                break;
            };
            let _ = sock.set_read_timeout(Some(left));
            match conn.read_tls(&mut sock) {
                Ok(0) => break,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = data;
        if options.silent {
            thread::sleep(Duration::from_secs(6));
            return;
        }
        if !response.is_empty() {
            if conn.writer().write_all(&response).is_err() {
                return;
            }
            if !flush_server_writes(&mut conn, &mut sock) {
                return;
            }
        }
        conn.send_close_notify();
        let _ = flush_server_writes(&mut conn, &mut sock);
        if let Some(keep_alive) = options.keep_alive {
            thread::sleep(keep_alive);
        }
    });
    port
}

// ---------------------------------------------------------------------------
// OCSP hang server
// ---------------------------------------------------------------------------

pub struct StalledServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl StalledServer {
    pub fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind stalled server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut sockets: Vec<TcpStream> = Vec::new();
            loop {
                match listener.accept() {
                    Ok((stream, _)) => sockets.push(stream),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(sockets);
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}/ocsp", self.addr)
    }
}

impl Drop for StalledServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub fn witness_options_with_metrics(
    metrics: Arc<algovoi_bubble_production::production_metrics::ProductionMetrics>,
) -> WitnessOptions {
    WitnessOptions {
        host: "witness.test".to_owned(),
        broker_host: "broker.test".to_owned(),
        metrics: Some(metrics),
        ..WitnessOptions::default()
    }
}
