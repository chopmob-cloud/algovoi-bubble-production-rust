// SPDX-License-Identifier: Apache-2.0
mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use algovoi_bubble_production::broker_client::{
    BrokerClient, BrokerClientOptions, BrokerRequestOptions,
};
use algovoi_bubble_production::broker_service::{
    key_fingerprint, BrokerAuditEntry, BrokerAuditSink, BrokerEngine, BrokerEngineOptions,
    BrokerError, BrokerTLSRequestHandler, CallerPolicy, SIGN_ALGORITHM,
};
use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::canon::{loads, Object, Value};
use algovoi_bubble_production::production_common::{
    verify_signed_statement, HybridKeyPair, SignedStatement, VerifyOptions,
};
use algovoi_bubble_production::signer_adapter::{SignerProvider, SoftwareSigner};
use algovoi_bubble_production::tls_channel::{
    assert_cert_key_match, common_name_from_der, tls_exchange, TlsClientChannelConfig,
};
use algovoi_bubble_production::tls_der::{
    load_certificates_pem, load_private_key_pem, load_root_store_pem,
};
use algovoi_bubble_production::tls_revocation::{
    TlsRevocationPolicy, TlsRevocationPolicyInit, WitnessRevocationChecker,
};
use algovoi_bubble_production::transport_tls::{
    BrokerTlsClientOptions, BrokerTlsClientTransport, BrokerTlsServer, BrokerTlsServerOptions,
    BROKER_TLS_MAX_REQUEST_BYTES, BROKER_TLS_MAX_RESPONSE_BYTES,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};

fn fixture_path(name: &str) -> PathBuf {
    common::fixture_dir("tls").join(name)
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).expect("read tls fixture")
}

fn manifest_epoch() -> i64 {
    let raw = fs::read_to_string(fixture_path("manifest.json")).expect("manifest");
    let parsed = loads(&raw).expect("parse manifest");
    match parsed.get("generated_at_epoch") {
        Some(Value::Int(value)) => *value,
        Some(Value::BigInt(value)) => i64::try_from(value).expect("epoch"),
        other => panic!("missing epoch: {other:?}"),
    }
}

fn fixed_clock() -> Arc<dyn Fn() -> Option<SystemTime> + Send + Sync> {
    let epoch = manifest_epoch();
    Arc::new(move || Some(UNIX_EPOCH + Duration::from_secs(epoch as u64)))
}

fn test_policy(crl_name: &str) -> Arc<dyn WitnessRevocationChecker> {
    Arc::new(
        TlsRevocationPolicy::new(TlsRevocationPolicyInit {
            crl_file: fixture_path(crl_name),
            issuer_cert_file: fixture_path("ca.pem"),
            ocsp_url: None,
            ocsp_timeout: None,
            max_ocsp_response_bytes: None,
            clock: Some(fixed_clock()),
        })
        .expect("policy"),
    )
}

struct Keys {
    dir: common::TempDir,
}

impl Keys {
    fn new() -> Self {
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

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

struct TestHandler {
    calls: AtomicUsize,
}

impl TestHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl BrokerTLSRequestHandler for TestHandler {
    fn handle_request(&self, _request: &Object) -> Result<SignedStatement, BrokerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut payload = Object::new();
        payload.insert("ok".to_owned(), Value::Bool(true));
        let mut response = Object::new();
        response.insert("ok".to_owned(), Value::Bool(true));
        response.insert("error".to_owned(), Value::Str(String::new()));
        response.insert("payload".to_owned(), Value::Object(payload));
        Ok(response)
    }
}

fn handler_arc(handler: Arc<TestHandler>) -> Arc<dyn BrokerTLSRequestHandler> {
    handler
}

fn server_options(
    keys: &Keys,
    mutate: impl FnOnce(&mut BrokerTlsServerOptions),
) -> BrokerTlsServerOptions {
    let mut options = BrokerTlsServerOptions {
        cert_file: fixture_path("server.pem"),
        key_file: keys.path("server.key"),
        client_ca_file: fixture_path("ca.pem"),
        max_request_bytes: None,
        request_timeout: None,
        max_connections: None,
        revocation: Some(test_policy("crl-good.pem")),
    };
    mutate(&mut options);
    options
}

fn make_server(
    handler: &Arc<TestHandler>,
    keys: &Keys,
    mutate: impl FnOnce(&mut BrokerTlsServerOptions),
) -> BrokerTlsServer {
    BrokerTlsServer::new(
        handler_arc(Arc::clone(handler)),
        "127.0.0.1",
        0,
        server_options(keys, mutate),
    )
    .expect("server")
}

fn client_options(
    keys: &Keys,
    mutate: impl FnOnce(&mut BrokerTlsClientOptions),
) -> BrokerTlsClientOptions {
    let mut options = BrokerTlsClientOptions {
        server_name: Some("127.0.0.1".to_owned()),
        ca_file: fixture_path("ca.pem"),
        cert_file: fixture_path("client.pem"),
        key_file: keys.path("client.key"),
        timeout: None,
        revocation: Some(test_policy("crl-good.pem")),
    };
    mutate(&mut options);
    options
}

fn make_transport(
    port: i64,
    keys: &Keys,
    mutate: impl FnOnce(&mut BrokerTlsClientOptions),
) -> Result<BrokerTlsClientTransport, BrokerError> {
    BrokerTlsClientTransport::new("127.0.0.1", port, client_options(keys, mutate))
}

fn btl_request(caller: &str, body: &str) -> Object {
    let mut body_object = Object::new();
    body_object.insert(
        "message_hex".to_owned(),
        Value::Str(bytes_to_hex(body.as_bytes())),
    );
    let mut payload = Object::new();
    payload.insert("caller_id".to_owned(), Value::Str(caller.to_owned()));
    payload.insert("operation".to_owned(), Value::Str("sign".to_owned()));
    payload.insert("key_id".to_owned(), Value::Str("k1".to_owned()));
    payload.insert("body".to_owned(), Value::Object(body_object));
    let mut request = Object::new();
    request.insert(
        "protocol".to_owned(),
        Value::Str("bubble-broker-v1".to_owned()),
    );
    request.insert("payload".to_owned(), Value::Object(payload));
    request
}

fn canonical_request(caller: &str, body: &str) -> Vec<u8> {
    let request = btl_request(caller, body);
    algovoi_bubble_production::core::canon::canonical_bytes(&Value::Object(request))
        .expect("canonical bytes")
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(now))
    }
}

fn rustls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn raw_client_config(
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
            let key =
                load_private_key_pem(&fs::read(keys.path(key_name)).expect("client key file"))
                    .expect("client key");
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

fn raw_client_handshake(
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

fn raw_client_connect(
    port: u16,
    cert: Option<(&str, &str)>,
    keys: &Keys,
    timeout: Duration,
    resumption_sessions: Option<usize>,
) -> Option<(TcpStream, ClientConnection)> {
    let config = raw_client_config(
        cert,
        keys,
        &[&rustls::version::TLS13, &rustls::version::TLS12],
        resumption_sessions,
    );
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

fn raw_tls_request(
    port: u16,
    payload: Option<&[u8]>,
    cert: Option<(&str, &str)>,
    keys: &Keys,
    timeout: Duration,
) -> Vec<u8> {
    let Some((sock, conn)) = raw_client_connect(port, cert, keys, timeout, None) else {
        return Vec::new();
    };
    let mut stream = StreamOwned::new(conn, sock);
    let _ = stream.sock.set_read_timeout(Some(timeout));
    let _ = stream.sock.set_write_timeout(Some(timeout));
    if let Some(payload) = payload {
        let mut data = payload.to_vec();
        data.push(0x0a);
        if stream.write_all(&data).is_err() || stream.flush().is_err() {
            return Vec::new();
        }
    }
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut buffer = [0u8; 4096];
    while let Some(left) = remaining(deadline) {
        let _ = stream.sock.set_read_timeout(Some(left));
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => out.extend_from_slice(&buffer[..count]),
            Err(_) => break,
        }
    }
    out
}

fn raw_tricle_request(port: u16, payload: &[u8], keys: &Keys) -> (Vec<u8>, Duration) {
    let started = Instant::now();
    let Some((sock, conn)) = raw_client_connect(
        port,
        Some(("client.pem", "client.key")),
        keys,
        Duration::from_secs(5),
        None,
    ) else {
        return (Vec::new(), started.elapsed());
    };
    let mut stream = StreamOwned::new(conn, sock);
    let mut out = Vec::new();
    let _ = stream.write_all(payload);
    let _ = stream.flush();
    let deadline = Instant::now() + Duration::from_millis(2500);
    while remaining(deadline).is_some() {
        thread::sleep(Duration::from_millis(50));
        let _ = stream
            .sock
            .set_write_timeout(Some(Duration::from_millis(200)));
        if stream.write_all(payload).is_err() || stream.flush().is_err() {
            break;
        }
        let _ = stream
            .sock
            .set_read_timeout(Some(Duration::from_millis(20)));
        let mut buffer = [0u8; 64];
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => out.extend_from_slice(&buffer[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    (out, started.elapsed())
}

fn raw_server_handshake(
    conn: &mut ServerConnection,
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

fn raw_server_config(keys: &Keys, tls12: bool, require_client: bool) -> Arc<ServerConfig> {
    let certs = load_certificates_pem(&fixture_bytes("server.pem")).expect("server certs");
    let key = load_private_key_pem(&fs::read(keys.path("server.key")).expect("server key"))
        .expect("server key parse");
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12 {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let builder = ServerConfig::builder_with_provider(rustls_provider())
        .with_protocol_versions(versions)
        .expect("versions");
    let config = if tls12 || !require_client {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert")
    } else {
        let roots = load_root_store_pem(&fixture_bytes("ca.pem")).expect("roots");
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            rustls_provider(),
        )
        .build()
        .expect("client verifier");
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .expect("server cert")
    };
    Arc::new(config)
}

#[derive(Clone)]
enum RawServerMode {
    Responding(Vec<u8>),
    Silent,
    Trickle,
}

struct RawTlsServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    handshake_result: Option<Arc<Mutex<Option<bool>>>>,
}

impl RawTlsServer {
    fn start(
        mode: RawServerMode,
        tls12: bool,
        require_client: bool,
        record_handshake: bool,
    ) -> Self {
        let keys = Keys::new();
        let config = raw_server_config(&keys, tls12, require_client);
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind raw tls server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handshake_result = if record_handshake {
            Some(Arc::new(Mutex::new(None)))
        } else {
            None
        };
        let handshake_clone = handshake_result.clone();
        let handle = thread::spawn(move || loop {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                    let mut sock = sock;
                    let mut conn = match ServerConnection::new(Arc::clone(&config)) {
                        Ok(conn) => conn,
                        Err(_) => continue,
                    };
                    let ok = raw_server_handshake(
                        &mut conn,
                        &mut sock,
                        Instant::now() + Duration::from_secs(5),
                    );
                    if let Some(slot) = &handshake_clone {
                        *slot.lock().expect("handshake slot") = Some(ok);
                    }
                    if !ok {
                        drop(sock);
                        continue;
                    }
                    match &mode {
                        RawServerMode::Responding(response) => {
                            let mut stream = StreamOwned::new(conn, sock);
                            let _ = stream.sock.set_read_timeout(Some(Duration::from_secs(3)));
                            let mut buffer = [0u8; 4096];
                            let mut data = Vec::new();
                            loop {
                                match stream.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(count) => {
                                        data.extend_from_slice(&buffer[..count]);
                                        if buffer[..count].contains(&0x0a) {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            if !response.is_empty() {
                                let _ = stream.write_all(response);
                                let _ = stream.flush();
                            }
                            stream.conn.send_close_notify();
                            let _ = stream.flush();
                        }
                        RawServerMode::Silent => {
                            let mut stream = StreamOwned::new(conn, sock);
                            let _ = stream.sock.set_read_timeout(Some(Duration::from_secs(10)));
                            let mut buffer = [0u8; 1024];
                            loop {
                                match stream.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(_) => {}
                                    Err(_) => break,
                                }
                            }
                        }
                        RawServerMode::Trickle => {
                            let mut stream = StreamOwned::new(conn, sock);
                            let _ = stream.write_all(b"x");
                            let _ = stream.flush();
                            for _ in 0..30 {
                                thread::sleep(Duration::from_millis(50));
                                if stream.write_all(b"x").is_err() || stream.flush().is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
            handshake_result,
        }
    }

    fn wait_handshake_result(&self, timeout: Duration) -> Option<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(value) = *self.handshake_result.as_ref()?.lock().expect("slot") {
                return Some(value);
            }
            remaining(deadline)?;
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for RawTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn expect_client_failure(result: Result<Object, BrokerError>, label: &str) {
    let error = result.expect_err(label);
    assert!(
        error.is_client(),
        "{label}: expected client error, got {error:?}"
    );
}

#[test]
fn round_trip_lifecycle() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |_| {});
    let error = server.port().expect_err("not started");
    assert!(error.message().contains("broker TLS server is not started"));
    server.start().expect("start");
    let port = server.port().expect("port");
    assert!(port > 0);
    let error = server.start().expect_err("already started");
    assert!(error
        .message()
        .contains("broker TLS server already started"));
    let transport = make_transport(port, &keys, |_| {}).expect("transport");
    let response = transport
        .exchange(&btl_request("app-a", "hello"))
        .expect("exchange");
    assert_eq!(response.get("ok"), Some(&Value::Bool(true)));
    assert_eq!(response.get("error"), Some(&Value::Str(String::new())));
    match response.get("payload") {
        Some(Value::Object(payload)) => {
            assert_eq!(payload.get("ok"), Some(&Value::Bool(true)));
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    assert_eq!(handler.calls(), 1);
    server.stop().expect("stop");
    server.stop().expect("second stop");
    let error = server.port().expect_err("not started after stop");
    assert!(error.message().contains("broker TLS server is not started"));
}

#[test]
fn refuses_plaintext_missing_and_untrusted_client_cert() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |_| {});
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port u16");
    let payload = canonical_request("app-a", "hello");

    // Plaintext to a TLS listener: either an alert record or empty.
    let mut plain = TcpStream::connect(("127.0.0.1", port)).expect("plain connect");
    let _ = plain.set_read_timeout(Some(Duration::from_secs(2)));
    let mut with_newline = payload.clone();
    with_newline.push(0x0a);
    let _ = plain.write_all(&with_newline);
    let mut answer = Vec::new();
    let mut buffer = [0u8; 1024];
    while let Ok(count) = plain.read(&mut buffer) {
        if count == 0 {
            break;
        }
        answer.extend_from_slice(&buffer[..count]);
    }
    assert!(
        answer.is_empty() || answer[0] == 0x15,
        "plaintext answer {answer:02x?}"
    );

    let no_cert = raw_tls_request(port, Some(&payload), None, &keys, Duration::from_secs(4));
    assert!(
        no_cert.is_empty(),
        "missing client cert answer {no_cert:02x?}"
    );
    let untrusted = raw_tls_request(
        port,
        Some(&payload),
        Some(("wrong-client.pem", "wrong-client.key")),
        &keys,
        Duration::from_secs(4),
    );
    assert!(untrusted.is_empty(), "untrusted client cert answer");
    assert_eq!(handler.calls(), 0);
    let live = make_transport(i64::from(port), &keys, |_| {})
        .expect("transport")
        .exchange(&btl_request("app-a", "probe"))
        .expect("live exchange");
    assert_eq!(live.get("ok"), Some(&Value::Bool(true)));
    server.stop().expect("stop");
}

#[test]
fn refuses_bad_client_cert_cn_eku_dup_and_expiry() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |_| {});
    server.start().expect("start");
    let port = server.port().expect("port");
    let raw_port = u16::try_from(port).expect("port");
    let payload = canonical_request("app-a", "hello");
    let pairs = [
        ("client-wrong-eku.pem", "client-wrong-eku.key"),
        ("client-expired.pem", "client-expired.key"),
        ("client-no-cn.pem", "client-no-cn.key"),
        ("client-dup-cn.pem", "client-dup-cn.key"),
        ("client-wrong-cn.pem", "client-wrong-cn.key"),
    ];
    for (cert, key) in pairs {
        let cert_path = fixture_path(cert);
        let key_path = keys.path(key);
        let transport = make_transport(port, &keys, move |options| {
            options.cert_file = cert_path.clone();
            options.key_file = key_path.clone();
        })
        .expect("transport");
        expect_client_failure(transport.exchange(&btl_request("app-a", "hello")), cert);
        let raw = raw_tls_request(
            raw_port,
            Some(&payload),
            Some((cert, key)),
            &keys,
            Duration::from_secs(4),
        );
        assert!(raw.is_empty(), "{cert}: raw answer = {raw:02x?}");
    }
    assert_eq!(handler.calls(), 0);
    let live = make_transport(port, &keys, |_| {})
        .expect("transport")
        .exchange(&btl_request("app-a", "probe"))
        .expect("live exchange");
    assert_eq!(live.get("ok"), Some(&Value::Bool(true)));
    server.stop().expect("stop");
}

#[test]
fn caller_must_match_peer_common_name() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |_| {});
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    let payload = canonical_request("app-a", "hello");
    let raw = raw_tls_request(
        port,
        Some(&payload),
        Some(("client-wrong-cn.pem", "client-wrong-cn.key")),
        &keys,
        Duration::from_secs(4),
    );
    assert!(raw.is_empty(), "wrong CN answer = {raw:02x?}");
    let spoofed = canonical_request("app-b", "hello");
    let answer = raw_tls_request(
        port,
        Some(&spoofed),
        Some(("client.pem", "client.key")),
        &keys,
        Duration::from_secs(4),
    );
    assert!(answer.is_empty(), "spoofed caller answer = {answer:02x?}");
    assert_eq!(handler.calls(), 0);
    let live = make_transport(i64::from(port), &keys, |_| {})
        .expect("transport")
        .exchange(&btl_request("app-a", "probe"))
        .expect("live exchange");
    assert_eq!(live.get("ok"), Some(&Value::Bool(true)));
    server.stop().expect("stop");
}

#[test]
fn refuses_malformed_and_oversized_requests() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |options| {
        options.max_request_bytes = Some(256);
    });
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    for bad in [
        "not json",
        "[]",
        "{\"payload\":\"not-an-object\"}",
        "{\"payload\":{}}",
        "{\"payload\":{\"caller_id\":\"\"}}",
        "{\"payload\":{\"caller_id\":5}}",
        "{\"unrelated\":true}",
    ] {
        let answer = raw_tls_request(
            port,
            Some(bad.as_bytes()),
            Some(("client.pem", "client.key")),
            &keys,
            Duration::from_secs(4),
        );
        assert!(answer.is_empty(), "{bad}: answer = {answer:02x?}");
    }
    let big = canonical_request("app-a", &"a".repeat(400));
    assert!(big.len() > 256);
    let answer = raw_tls_request(
        port,
        Some(&big),
        Some(("client.pem", "client.key")),
        &keys,
        Duration::from_secs(4),
    );
    assert!(answer.is_empty(), "oversized answer = {answer:02x?}");
    assert_eq!(handler.calls(), 0);
    server.stop().expect("stop");
}

#[test]
fn refuses_revoked_server_and_client_certificates() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |_| {});
    server.start().expect("start");
    let port = server.port().expect("port");
    let revoked_server = make_transport(port, &keys, |options| {
        options.revocation = Some(test_policy("crl-revoked.pem"));
    })
    .expect("transport");
    expect_client_failure(
        revoked_server.exchange(&btl_request("app-a", "hello")),
        "revoked server",
    );
    server.stop().expect("stop");

    let second = make_server(&handler, &keys, |options| {
        options.revocation = Some(test_policy("crl-revoked-client.pem"));
    });
    second.start().expect("second start");
    let second_port = second.port().expect("second port");
    let client = make_transport(second_port, &keys, |_| {}).expect("client");
    expect_client_failure(
        client.exchange(&btl_request("app-a", "hello")),
        "revoked client",
    );
    assert_eq!(handler.calls(), 0);
    second.stop().expect("second stop");
}

#[test]
fn refuses_bad_server_certificates_and_tls12() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    for (cert, key) in [
        ("server-wrong-san.pem", "server-wrong-san.key"),
        ("server-wrong-eku.pem", "server-wrong-eku.key"),
        ("server-expired.pem", "server-expired.key"),
    ] {
        let cert_path = fixture_path(cert);
        let keys_for_server = Keys::new();
        let key_path = keys_for_server.path(key);
        let server = make_server(&handler, &keys_for_server, move |options| {
            options.cert_file = cert_path.clone();
            options.key_file = key_path.clone();
        });
        server.start().expect("start");
        let port = server.port().expect("port");
        let transport = make_transport(port, &keys, |_| {}).expect("transport");
        expect_client_failure(transport.exchange(&btl_request("app-a", "hello")), cert);
        server.stop().expect("stop");
    }

    let tls12_server = RawTlsServer::start(RawServerMode::Silent, true, false, true);
    let port = tls12_server.port;
    let transport = make_transport(i64::from(port), &keys, |_| {}).expect("transport");
    expect_client_failure(
        transport.exchange(&btl_request("app-a", "hello")),
        "tls12 server",
    );
    match tls12_server.wait_handshake_result(Duration::from_secs(3)) {
        Some(false) => {}
        Some(true) => panic!("tls12 server handshake succeeded"),
        None => panic!("tls12 server did not report its handshake result"),
    }

    // A TLS 1.2 client is refused by the broker TLS server.
    let server = make_server(&handler, &keys, |_| {});
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    let tls12_config = raw_client_config(
        Some(("client.pem", "client.key")),
        &keys,
        &[&rustls::version::TLS12],
        None,
    );
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("dial");
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    sock.set_write_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let server_name = ServerName::try_from("127.0.0.1".to_owned()).expect("name");
    let mut conn = ClientConnection::new(tls12_config, server_name).expect("tls12 client");
    assert!(
        !raw_client_handshake(
            &mut conn,
            &mut sock,
            Instant::now() + Duration::from_secs(3)
        ),
        "tls12 client handshake succeeded"
    );
    drop(sock);
    server.stop().expect("stop");
    assert_eq!(handler.calls(), 0);
}

#[test]
fn refuses_bad_response_shapes() {
    let keys = Keys::new();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"not json\n".to_vec(), "broker response is not JSON"),
        (b"[1,2]\n".to_vec(), "broker response is not an object"),
        (Vec::new(), "broker returned no response"),
        (
            vec![b'a'; BROKER_TLS_MAX_RESPONSE_BYTES + 1],
            "broker response is too large",
        ),
    ];
    for (response, want) in cases {
        let server = RawTlsServer::start(RawServerMode::Responding(response), false, true, false);
        let transport = make_transport(i64::from(server.port), &keys, |_| {}).expect("transport");
        let error = transport
            .exchange(&btl_request("app-a", "hello"))
            .expect_err(want);
        assert!(
            error.is_auth(),
            "{want}: expected auth error, got {error:?}"
        );
        assert!(
            error.message().contains(want),
            "error {:?} does not contain {:?}",
            error.message(),
            want
        );
    }
}

#[test]
fn exchange_enforces_deadline_against_trickled_bytes() {
    let keys = Keys::new();
    let server = RawTlsServer::start(RawServerMode::Trickle, false, true, false);
    let config = TlsClientChannelConfig {
        host: "127.0.0.1".to_owned(),
        port: server.port,
        server_name: "127.0.0.1".to_owned(),
        ca_file: fixture_path("ca.pem"),
        cert_file: fixture_path("client.pem"),
        key_file: keys.path("client.key"),
        timeout: 0.5,
        max_response_bytes: 4096,
        stop_at_newline: true,
    };
    let started = Instant::now();
    let error = tls_exchange(&config, b"x", test_policy("crl-good.pem").as_ref())
        .expect_err("deadline failure");
    assert!(
        error.message().contains("deadline"),
        "unexpected error {error:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1200),
        "deadline not enforced: {elapsed:?}"
    );
}

#[test]
fn client_and_server_enforce_deadlines() {
    let keys = Keys::new();
    let silent = RawTlsServer::start(RawServerMode::Silent, false, true, false);
    let client = make_transport(i64::from(silent.port), &keys, |options| {
        options.timeout = Some(0.6);
    })
    .expect("client");
    let started = Instant::now();
    let error = client
        .exchange(&btl_request("app-a", "hello"))
        .expect_err("silent server");
    assert!(error.message().contains("broker TLS transport failed"));
    assert!(started.elapsed() < Duration::from_secs(5));

    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |options| {
        options.request_timeout = Some(0.5);
    });
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    let started = Instant::now();
    let raw = raw_tls_request(
        port,
        None,
        Some(("client.pem", "client.key")),
        &keys,
        Duration::from_secs(5),
    );
    assert!(raw.is_empty(), "idle answer = {raw:02x?}");
    assert!(started.elapsed() < Duration::from_secs(4));

    let (trickled, elapsed) = raw_tricle_request(port, b"x", &keys);
    assert!(trickled.is_empty(), "trickled answer = {trickled:02x?}");
    assert!(
        elapsed < Duration::from_millis(1500),
        "trickled bytes extended deadline: {elapsed:?}"
    );
    server.stop().expect("stop");
}

#[test]
fn releases_connection_slots() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |options| {
        options.max_connections = Some(1);
        options.request_timeout = Some(0.3);
    });
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    let valid = canonical_request("app-a", "hello");
    let ok = raw_tls_request(
        port,
        Some(&valid),
        Some(("client.pem", "client.key")),
        &keys,
        Duration::from_secs(4),
    );
    let trimmed: Vec<u8> = ok.iter().copied().filter(|byte| *byte != b'\n').collect();
    let parsed = loads(std::str::from_utf8(&trimmed).expect("utf8")).expect("response json");
    assert_eq!(parsed.get("ok"), Some(&Value::Bool(true)));
    let bad = raw_tls_request(
        port,
        Some(b"not json"),
        Some(("client.pem", "client.key")),
        &keys,
        Duration::from_secs(3),
    );
    assert!(bad.is_empty());
    let idle = raw_tls_request(
        port,
        None,
        Some(("client.pem", "client.key")),
        &keys,
        Duration::from_secs(2),
    );
    assert!(idle.is_empty());
    let response = make_transport(i64::from(port), &keys, |_| {})
        .expect("transport")
        .exchange(&btl_request("app-a", "slot-release"))
        .expect("live exchange after slot release");
    assert_eq!(response.get("ok"), Some(&Value::Bool(true)));
    server.stop().expect("stop");
}

#[test]
fn refused_connections_hold_slots() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |options| {
        options.max_connections = Some(1);
        options.request_timeout = Some(5.0);
    });
    server.start().expect("start");
    let port = server.port().expect("port");
    let addr = format!("127.0.0.1:{port}");
    let mut sockets = Vec::new();
    let connect = || -> TcpStream { TcpStream::connect(&addr).expect("raw connect") };
    let wait_closed = |conn: &TcpStream| -> bool {
        let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
        let mut buffer = [0u8; 1];
        match (&*conn).read(&mut buffer) {
            Ok(0) => true,
            Ok(_) => false,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(_) => true,
        }
    };
    let first = connect();
    thread::sleep(Duration::from_millis(50));
    assert!(
        !wait_closed(&first),
        "first connection should hold the slot"
    );
    sockets.push(first);
    let second = connect();
    thread::sleep(Duration::from_millis(50));
    assert!(wait_closed(&second), "second connection should be refused");
    sockets.push(second);
    let third = connect();
    thread::sleep(Duration::from_millis(50));
    assert!(wait_closed(&third), "third connection should be refused");
    sockets.push(third);
    for socket in &sockets {
        let _ = socket.shutdown(Shutdown::Both);
    }
    drop(sockets);
    server.stop().expect("stop");
}

#[test]
fn server_pins_tls13_and_disables_session_tickets() {
    let keys = Keys::new();
    let handler = TestHandler::new();
    let server = make_server(&handler, &keys, |_| {});
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    let config = raw_client_config(
        Some(("client.pem", "client.key")),
        &keys,
        &[&rustls::version::TLS13],
        Some(8),
    );
    for attempt in 0..2 {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("dial");
        sock.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let server_name = ServerName::try_from("127.0.0.1".to_owned()).expect("name");
        let mut conn = ClientConnection::new(Arc::clone(&config), server_name).expect("client");
        assert!(
            raw_client_handshake(
                &mut conn,
                &mut sock,
                Instant::now() + Duration::from_secs(3)
            ),
            "handshake {attempt}"
        );
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_ne!(
            conn.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "attempt {attempt} resumed despite disabled session tickets"
        );
        drop(sock);
    }
    assert_eq!(handler.calls(), 0);
    server.stop().expect("stop");
}

#[test]
fn hostile_configuration_refused() {
    let keys = Keys::new();
    let base_client = || client_options(&keys, |_| {});
    let client_error =
        |host: &str, port: i64, mutate: &dyn Fn(&mut BrokerTlsClientOptions), want: &str| {
            let mut options = base_client();
            mutate(&mut options);
            let error = BrokerTlsClientTransport::new(host, port, options)
                .err()
                .expect("client error");
            assert!(error.is_base(), "expected config/base error, got {error:?}");
            assert!(
                error.message().contains(want),
                "error {:?} does not contain {:?}",
                error.message(),
                want
            );
        };
    client_error(
        "bad\thost",
        443,
        &|_| {},
        "host must be a bounded string without control characters",
    );
    client_error("127.0.0.1", 0, &|_| {}, "port is out of range");
    client_error("127.0.0.1", 70000, &|_| {}, "port is out of range");
    client_error(
        "127.0.0.1",
        443,
        &|o| o.server_name = Some(" bad".to_owned()),
        "server_name must be a bounded string",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.ca_file = fixture_path("missing.pem"),
        "ca_file must name an existing file",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.cert_file = fixture_path("missing.pem"),
        "certfile must name an existing file",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.key_file = fixture_path("missing.pem"),
        "keyfile must name an existing file",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.timeout = Some(0.0),
        "timeout must be a positive finite number",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.timeout = Some(1e30),
        "timeout must not exceed 31536000 seconds",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.revocation = None,
        "TLS client revocation configuration failed",
    );
    client_error(
        "127.0.0.1",
        443,
        &|o| o.key_file = keys.path("server.key"),
        "TLS client configuration failed",
    );

    let handler = TestHandler::new();
    let base_server = || server_options(&keys, |_| {});
    let server_error =
        |host: &str, port: i64, mutate: &dyn Fn(&mut BrokerTlsServerOptions), want: &str| {
            let mut options = base_server();
            mutate(&mut options);
            let error =
                BrokerTlsServer::new(handler_arc(Arc::clone(&handler)), host, port, options)
                    .err()
                    .expect("server error");
            assert!(error.is_base(), "expected config/base error, got {error:?}");
            assert!(
                error.message().contains(want),
                "error {:?} does not contain {:?}",
                error.message(),
                want
            );
        };
    server_error(
        "bad\thost",
        0,
        &|_| {},
        "host must be a bounded string without control characters",
    );
    server_error("127.0.0.1", -1, &|_| {}, "port is out of range");
    server_error("127.0.0.1", 70000, &|_| {}, "port is out of range");
    server_error(
        "127.0.0.1",
        0,
        &|o| o.cert_file = fixture_path("missing.pem"),
        "certfile must name an existing file",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.key_file = fixture_path("missing.pem"),
        "keyfile must name an existing file",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.client_ca_file = fixture_path("missing.pem"),
        "client_ca_file must name an existing file",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.max_request_bytes = Some(0),
        "max_request_bytes is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.max_request_bytes = Some(BROKER_TLS_MAX_REQUEST_BYTES as i64 + 1),
        "max_request_bytes is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.request_timeout = Some(1e30),
        "request_timeout must not exceed 31536000 seconds",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.request_timeout = Some(0.0),
        "request_timeout must be a positive finite number",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.max_connections = Some(0),
        "max_connections is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.max_connections = Some(129),
        "max_connections is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.revocation = None,
        "TLS server revocation configuration failed",
    );
    server_error(
        "127.0.0.1",
        0,
        &|o| o.key_file = keys.path("client.key"),
        "TLS server configuration failed",
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::temp_dir();
        let loose_key = dir.join("loose-server.key");
        fs::copy(keys.path("server.key"), &loose_key).expect("copy loose key");
        fs::set_permissions(&loose_key, fs::Permissions::from_mode(0o644)).expect("chmod loose");
        server_error(
            "127.0.0.1",
            0,
            &|o| o.key_file = loose_key.clone(),
            "keyfile must be owner-only",
        );
        client_error(
            "127.0.0.1",
            443,
            &|o| o.key_file = loose_key.clone(),
            "keyfile must be owner-only",
        );

        let ca_link = dir.join("ca-link.pem");
        if std::os::unix::fs::symlink(fixture_path("ca.pem"), &ca_link).is_ok() {
            client_error(
                "127.0.0.1",
                443,
                &|o| o.ca_file = ca_link.clone(),
                "ca_file must name an existing file",
            );
        }
        let key_link = dir.join("key-link.pem");
        if std::os::unix::fs::symlink(keys.path("client.key"), &key_link).is_ok() {
            client_error(
                "127.0.0.1",
                443,
                &|o| o.key_file = key_link.clone(),
                "keyfile must name an existing file",
            );
        }
        let cert_link = dir.join("cert-link.pem");
        if std::os::unix::fs::symlink(fixture_path("server.pem"), &cert_link).is_ok() {
            server_error(
                "127.0.0.1",
                0,
                &|o| o.cert_file = cert_link.clone(),
                "certfile must name an existing file",
            );
        }
    }
}

#[test]
fn channel_helpers_and_common_name() {
    let client_pem = fixture_bytes("client.pem");
    let client_key = keys_bytes("client.key");
    assert_cert_key_match(&client_pem, &client_key).expect("matching pair");
    let error = assert_cert_key_match(&client_pem, &fixture_bytes("server.key"))
        .expect_err("mismatched key");
    assert!(error
        .message()
        .contains("private key does not match certificate"));

    let policy = test_policy("crl-good.pem");
    let config = TlsClientChannelConfig {
        host: "127.0.0.1".to_owned(),
        port: 1,
        server_name: "127.0.0.1".to_owned(),
        ca_file: fixture_path("missing.pem"),
        cert_file: fixture_path("client.pem"),
        key_file: fixture_path("client.key"),
        timeout: 1.0,
        max_response_bytes: 1024,
        stop_at_newline: true,
    };
    let error = tls_exchange(&config, b"x", policy.as_ref()).expect_err("missing ca");
    assert!(error.message().contains("TLS client configuration failed"));

    let cases = [
        ("server.der", Some("broker.test")),
        ("client.der", Some("app-a")),
        ("client-wrong-cn.pem", Some("app-b")),
        ("client-no-cn.pem", None),
        ("client-dup-cn.pem", None),
    ];
    for (name, want) in cases {
        let bytes = fixture_bytes(name);
        let der = if name.ends_with(".pem") {
            algovoi_bubble_production::tls_der::pem_to_der(&bytes, "CERTIFICATE").expect("pem")
        } else {
            bytes
        };
        let got = common_name_from_der(&der);
        assert_eq!(got.as_deref(), want, "{name}");
    }
    assert_eq!(common_name_from_der(&[1, 2, 3]), None);
}

fn keys_bytes(name: &str) -> Vec<u8> {
    fixture_bytes(name)
}

struct CountingAudit {
    entries: AtomicUsize,
    fail: AtomicBool,
}

impl CountingAudit {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
        })
    }

    fn entries(&self) -> usize {
        self.entries.load(Ordering::SeqCst)
    }
}

impl BrokerAuditSink for CountingAudit {
    fn append(&self, _entry: BrokerAuditEntry) -> Result<Object, BrokerError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(BrokerError::base("audit sink unavailable"));
        }
        self.entries.fetch_add(1, Ordering::SeqCst);
        Ok(Object::new())
    }
}

#[test]
fn real_engine_round_trip_over_broker_tls() {
    let keys = Keys::new();
    let temp = common::temp_dir();
    let broker = HybridKeyPair::from_private_seeds(&[1u8; 32], &[2u8; 32]).expect("broker keypair");
    let caller = HybridKeyPair::from_private_seeds(&[3u8; 32], &[4u8; 32]).expect("caller keypair");
    let signer = HybridKeyPair::from_private_seeds(&[5u8; 32], &[6u8; 32]).expect("signer keypair");
    let audit = CountingAudit::new();
    let policy = CallerPolicy::new(
        "app-a",
        caller.public().clone(),
        vec![
            "health".to_owned(),
            "public_key".to_owned(),
            "sign".to_owned(),
            "ceremony".to_owned(),
        ],
        vec![SIGN_ALGORITHM.to_owned()],
        vec!["key-1".to_owned()],
    )
    .expect("caller policy");
    let software = SoftwareSigner::new("key-1", &signer).expect("software signer");
    let mut signers: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
    signers.insert("key-1".to_owned(), Arc::new(software));
    let engine = Arc::new(
        BrokerEngine::new(
            &broker,
            vec![policy],
            BrokerEngineOptions {
                audit: Some(Arc::clone(&audit) as Arc<dyn BrokerAuditSink>),
                state_path: temp.join("state.json"),
                signers,
                clock: Some(Arc::new(|| 1_700_000_000)),
                ..BrokerEngineOptions::default()
            },
        )
        .expect("engine"),
    );

    let handler: Arc<dyn BrokerTLSRequestHandler> = Arc::clone(&engine) as _;
    let server = BrokerTlsServer::new(
        handler,
        "127.0.0.1",
        0,
        BrokerTlsServerOptions {
            cert_file: fixture_path("server.pem"),
            key_file: keys.path("server.key"),
            client_ca_file: fixture_path("ca.pem"),
            max_request_bytes: None,
            request_timeout: None,
            max_connections: None,
            revocation: Some(test_policy("crl-good.pem")),
        },
    )
    .expect("server");
    server.start().expect("start");
    let port = i64::from(u16::try_from(server.port().expect("port")).expect("port u16"));
    let transport = make_transport(port, &keys, |_| {}).expect("transport");
    let client = BrokerClient::new(BrokerClientOptions {
        caller_id: "app-a".to_owned(),
        caller_keypair: caller,
        broker_public: broker.public().clone(),
        pinned_fingerprint: key_fingerprint(broker.public()),
        transport: Some(Arc::new(transport)),
        endpoint: None,
        clock: Some(Arc::new(|| 1_700_000_000)),
        nonce_factory: Some(Arc::new(|| "ab".repeat(32))),
    })
    .expect("client");
    let mut body = Object::new();
    body.insert("message_hex".to_owned(), Value::Str(bytes_to_hex(b"tls")));
    let response = client
        .request(
            "sign",
            BrokerRequestOptions {
                key_id: "key-1".to_owned(),
                body,
                algorithm: None,
            },
        )
        .expect("tls request");
    assert_eq!(response.get("ok").and_then(Value::as_bool), Some(true));
    let statement = response
        .get("result")
        .and_then(Value::as_object)
        .and_then(|result| result.get("statement"))
        .and_then(Value::as_object)
        .expect("signed statement");
    assert!(verify_signed_statement(
        statement,
        signer.public(),
        &VerifyOptions {
            expected_suite: None,
            expected_era: 0,
        }
    ));
    assert_eq!(audit.entries(), 1);
    server.stop().expect("stop");
}
