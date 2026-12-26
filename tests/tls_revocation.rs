// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use algovoi_bubble_production::core::bytes::{bytes_to_hex, hex_to_bytes};
use algovoi_bubble_production::core::canon::{loads, Object, Value};
use algovoi_bubble_production::tls_der::{
    encode_bit_string, encode_integer, encode_octet_string, encode_oid, encode_sequence,
    encode_tlv, parse_certificate, MAX_TLS_CERT_BYTES, MAX_TLS_CRL_BYTES,
};
use algovoi_bubble_production::tls_revocation::{
    build_ocsp_request, http_post_ocsp, resolve_revocation_checker,
    tls_revocation_policy_for_ca_file, witness_revocation_for_ca, RevocationClock,
    TlsRevocationError, TlsRevocationPolicy, TlsRevocationPolicyInit, TlsRevocationPolicyOptions,
    WitnessRevocationChecker, MAX_TLS_OCSP_RESPONSE_BYTES,
};
use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use num_bigint::BigInt;

fn fixture_path(name: &str) -> PathBuf {
    common::fixture_dir("tls").join(name)
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).expect("read tls fixture")
}

fn manifest() -> Object {
    let raw = fs::read_to_string(fixture_path("manifest.json")).expect("read manifest");
    loads(&raw).expect("parse manifest")
}

fn manifest_epoch() -> i64 {
    match manifest().get("generated_at_epoch") {
        Some(Value::Int(value)) => *value,
        Some(Value::BigInt(value)) => i64::try_from(value).expect("epoch fits i64"),
        other => panic!("manifest generated_at_epoch missing: {other:?}"),
    }
}

fn manifest_request_hex() -> String {
    manifest()
        .get("ocsp_request_der_hex")
        .and_then(Value::as_str)
        .expect("ocsp request hex")
        .to_owned()
}

fn clock_at(seconds: i64) -> RevocationClock {
    Arc::new(move || Some(UNIX_EPOCH + Duration::from_secs(seconds as u64)))
}

fn fixed_clock() -> RevocationClock {
    clock_at(manifest_epoch())
}

fn base_init(crl_name: &str) -> TlsRevocationPolicyInit {
    TlsRevocationPolicyInit {
        crl_file: fixture_path(crl_name),
        issuer_cert_file: fixture_path("ca.pem"),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(fixed_clock()),
    }
}

fn make_policy(crl_name: &str) -> TlsRevocationPolicy {
    TlsRevocationPolicy::new(base_init(crl_name)).expect("policy")
}

fn policy_with(
    crl_name: &str,
    mutate: impl FnOnce(&mut TlsRevocationPolicyInit),
) -> TlsRevocationPolicy {
    let mut init = base_init(crl_name);
    mutate(&mut init);
    TlsRevocationPolicy::new(init).expect("policy")
}

fn expect_rev_exact(result: Result<(), TlsRevocationError>, want: &str) {
    let error = result.expect_err("expected revocation error");
    assert_eq!(error.message(), want);
}

fn expect_rev_contains(result: Result<(), TlsRevocationError>, want: &str) {
    let error = result.expect_err("expected revocation error");
    assert!(
        error.message().contains(want),
        "error {:?} does not contain {:?}",
        error.message(),
        want
    );
}

fn expect_construction(result: Result<TlsRevocationPolicy, TlsRevocationError>, want: &str) {
    let error = result.expect_err("expected construction error");
    assert!(
        error.message().contains(want),
        "error {:?} does not contain {:?}",
        error.message(),
        want
    );
}

fn http_body(status: u16, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|window| window == b"\r\n\r\n")
}

type HttpHandler = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

struct HttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpServer {
    fn start(handler: HttpHandler) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind http server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 4096];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(count) => {
                                request.extend_from_slice(&buffer[..count]);
                                if let Some(head_end) = find_header_end(&request) {
                                    let head = String::from_utf8_lossy(&request[..head_end]);
                                    let content_length = head
                                        .lines()
                                        .find_map(|line| {
                                            let (name, value) = line.split_once(':')?;
                                            if name.trim().eq_ignore_ascii_case("content-length") {
                                                value.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    if request.len() >= head_end + 4 + content_length {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let response = handler(&request);
                    let _ = stream.write_all(&response);
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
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
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/ocsp", self.addr)
    }

    fn addr_string(&self) -> String {
        self.addr.to_string()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn ocsp_server(body: Vec<u8>, status: u16) -> HttpServer {
    HttpServer::start(Arc::new(move |_request| http_body(status, &body)))
}

fn raw_server(response: Vec<u8>) -> HttpServer {
    HttpServer::start(Arc::new(move |_request| response.clone()))
}

struct StalledServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl StalledServer {
    fn start() -> Self {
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
}

impl Drop for StalledServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct TrickleServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TrickleServer {
    fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind trickle server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut accepted: Option<TcpStream> = None;
            while !stop_thread.load(Ordering::SeqCst) {
                if accepted.is_none() {
                    if let Ok((stream, _)) = listener.accept() {
                        let _ = stream.set_nonblocking(false);
                        accepted = Some(stream);
                    }
                }
                if let Some(stream) = accepted.as_mut() {
                    let _ = stream.write_all(&[0x16]);
                    for _ in 0..18 {
                        if stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TrickleServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn policy_construction_refuses_bad_configuration() {
    let dir = common::temp_dir();
    let missing = dir.join("nope.pem");
    let junk = dir.join("junk.pem");
    fs::write(&junk, b"not a certificate").expect("write junk");
    let crl = fixture_path("crl-good.pem");
    let base = || TlsRevocationPolicyInit {
        crl_file: crl.clone(),
        issuer_cert_file: fixture_path("ca.pem"),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(fixed_clock()),
    };
    let check = |mutate: &dyn Fn(&mut TlsRevocationPolicyInit), want: &str| {
        let mut init = base();
        mutate(&mut init);
        expect_construction(TlsRevocationPolicy::new(init), want);
    };
    check(
        &|i| i.crl_file = missing.clone(),
        "crl_file must name an existing file",
    );
    check(
        &|i| i.crl_file = dir.path().to_path_buf(),
        "crl_file must name an existing file",
    );
    check(
        &|i| i.crl_file = PathBuf::new(),
        "crl_file must name an existing file",
    );
    check(
        &|i| i.issuer_cert_file = missing.clone(),
        "issuer_cert_file must name an existing file",
    );
    check(
        &|i| i.issuer_cert_file = junk.clone(),
        "issuer certificate file is invalid",
    );
    check(
        &|i| i.issuer_cert_file = fixture_path("server.key"),
        "issuer certificate file is invalid",
    );
    for url in [
        "ftp://x",
        "http://",
        "http://h/a b",
        "http://h:99999/ocsp",
        "http://:80/ocsp",
        "https://[::1/ocsp",
    ] {
        let url = url.to_owned();
        check(&|i| i.ocsp_url = Some(url.clone()), "bounded HTTP(S) URL");
    }
    check(
        &|i| i.ocsp_url = Some("http://user:pw@127.0.0.1/x".to_owned()),
        "must not contain credentials",
    );
    check(&|i| i.ocsp_timeout = Some(0.0), "positive finite number");
    check(&|i| i.ocsp_timeout = Some(-1.0), "positive finite number");
    check(
        &|i| i.ocsp_timeout = Some(f64::NAN),
        "positive finite number",
    );
    check(
        &|i| i.ocsp_timeout = Some(1e30),
        "ocsp_timeout must not exceed 31536000 seconds",
    );
    check(&|i| i.max_ocsp_response_bytes = Some(0), "out of range");
    check(
        &|i| i.max_ocsp_response_bytes = Some(MAX_TLS_OCSP_RESPONSE_BYTES + 1),
        "out of range",
    );
}

#[test]
fn issuer_files_accept_der_and_pem_bundles() {
    let policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: fixture_path("crl-good.pem"),
        issuer_cert_file: fixture_path("ca.der"),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(fixed_clock()),
    })
    .expect("der issuer policy");
    policy
        .check_peer_certificate_der(&fixture_bytes("server.der"), None)
        .expect("der issuer check");

    let dir = common::temp_dir();
    let bundle = dir.join("bundle.pem");
    let mut combined = fixture_bytes("rogue-ca.pem");
    combined.extend_from_slice(&fixture_bytes("ca.pem"));
    fs::write(&bundle, combined).expect("write bundle");
    let bundle_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: fixture_path("crl-good.pem"),
        issuer_cert_file: bundle,
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(fixed_clock()),
    })
    .expect("bundle policy");
    bundle_policy
        .check_peer_certificate_der(&fixture_bytes("server.der"), None)
        .expect("bundle check");
}

#[test]
fn for_ca_file_reads_sibling_crl() {
    let dir = common::temp_dir();
    let ca_copy = dir.join("ca.pem");
    fs::write(&ca_copy, fixture_bytes("ca.pem")).expect("write ca");
    let error = tls_revocation_policy_for_ca_file(
        &ca_copy,
        &TlsRevocationPolicyOptions {
            clock: Some(fixed_clock()),
            ..Default::default()
        },
    )
    .expect_err("missing sibling crl");
    assert!(error
        .message()
        .contains("crl_file must name an existing file"));
    let mut crl_os = ca_copy.as_os_str().to_os_string();
    crl_os.push(".crl");
    fs::write(PathBuf::from(crl_os), fixture_bytes("crl-good.pem")).expect("write crl");
    let policy = tls_revocation_policy_for_ca_file(
        &ca_copy,
        &TlsRevocationPolicyOptions {
            clock: Some(fixed_clock()),
            ..Default::default()
        },
    )
    .expect("for ca file");
    policy
        .check_peer_certificate_der(&fixture_bytes("server.der"), None)
        .expect("check");
    let missing = dir.join("missing.pem");
    let error = tls_revocation_policy_for_ca_file(missing, &TlsRevocationPolicyOptions::default())
        .expect_err("missing ca");
    assert!(error
        .message()
        .contains("ca_file must name an existing file"));
}

#[test]
fn certificate_input_validation() {
    let policy = make_policy("crl-good.pem");
    expect_rev_exact(
        policy.check_peer_certificate_der(&[], None),
        "peer certificate is missing or too large",
    );
    expect_rev_exact(
        policy.check_peer_certificate_der(&vec![0u8; MAX_TLS_CERT_BYTES + 1], None),
        "peer certificate is missing or too large",
    );
    expect_rev_exact(
        policy.check_peer_certificate_der(&[1, 2, 3, 4], None),
        "peer certificate is malformed",
    );
    let server = fixture_bytes("server.der");
    expect_rev_exact(
        policy.check_peer_certificate_der(&server, Some(0.0)),
        "revocation deadline must be positive and finite",
    );
    expect_rev_exact(
        policy.check_peer_certificate_der(&server, Some(f64::NAN)),
        "revocation deadline must be positive and finite",
    );
    expect_rev_exact(
        policy.check_peer_certificate(&[], Some(Duration::from_secs(2))),
        "peer certificate is missing or too large",
    );
}

#[test]
fn good_crl_and_revoked_certificate() {
    make_policy("crl-good.pem")
        .check_peer_certificate_der(&fixture_bytes("server.der"), None)
        .expect("good crl");
    expect_rev_exact(
        make_policy("crl-revoked.pem")
            .check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "peer certificate is revoked",
    );
    make_policy("crl-revoked.pem")
        .check_peer_certificate_der(&fixture_bytes("client.der"), None)
        .expect("client cert not revoked");
}

#[test]
fn crl_freshness_issuer_and_signature() {
    let cases = [
        ("crl-stale.pem", "CRL is stale"),
        ("crl-future.pem", "CRL is not yet valid"),
        (
            "crl-wrong-issuer.pem",
            "CRL issuer does not match peer certificate",
        ),
        ("crl-bad-sig.pem", "CRL signature or issuer is invalid"),
    ];
    for (crl, want) in cases {
        expect_rev_exact(
            make_policy(crl).check_peer_certificate_der(&fixture_bytes("server.der"), None),
            want,
        );
    }
}

#[test]
fn crl_file_and_issuer_failures() {
    let dir = common::temp_dir();
    let garbage = dir.join("garbage.pem");
    fs::write(&garbage, b"definitely not a CRL").expect("garbage");
    let garbage_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: garbage,
        issuer_cert_file: fixture_path("ca.pem"),
        ..base_init("crl-good.pem")
    })
    .expect("garbage policy");
    expect_rev_exact(
        garbage_policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "CRL is malformed",
    );

    let empty = dir.join("empty.crl");
    fs::write(&empty, b"").expect("empty");
    let empty_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: empty,
        issuer_cert_file: fixture_path("ca.pem"),
        ..base_init("crl-good.pem")
    })
    .expect("empty policy");
    expect_rev_exact(
        empty_policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "CRL file is missing or unreadable",
    );

    let oversized = dir.join("oversized.crl");
    fs::write(&oversized, vec![0u8; MAX_TLS_CRL_BYTES + 1]).expect("oversized");
    let oversized_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: oversized,
        issuer_cert_file: fixture_path("ca.pem"),
        ..base_init("crl-good.pem")
    })
    .expect("oversized policy");
    expect_rev_exact(
        oversized_policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "CRL file is missing or unreadable",
    );

    let rotating = dir.join("missing-after-construct.crl");
    fs::write(&rotating, fixture_bytes("crl-good.pem")).expect("rotating");
    let rotating_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: rotating.clone(),
        issuer_cert_file: fixture_path("ca.pem"),
        ..base_init("crl-good.pem")
    })
    .expect("rotating policy");
    fs::remove_file(&rotating).expect("remove crl");
    expect_rev_exact(
        rotating_policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "CRL file is missing or unreadable",
    );

    let wrong_issuer = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: fixture_path("crl-good.pem"),
        issuer_cert_file: fixture_path("rogue-ca.pem"),
        ..base_init("crl-good.pem")
    })
    .expect("wrong issuer policy");
    expect_rev_exact(
        wrong_issuer.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "no trusted issuer for peer certificate",
    );

    let bad_clock = policy_with("crl-good.pem", |init| {
        init.clock = Some(Arc::new(|| None));
    });
    expect_rev_exact(
        bad_clock.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "clock returned a non-datetime value",
    );
}

#[test]
fn crl_reloads_on_rotation() {
    let dir = common::temp_dir();
    let crl_path = dir.join("rotating.crl");
    fs::write(&crl_path, fixture_bytes("crl-good.pem")).expect("write crl");
    let policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: crl_path.clone(),
        issuer_cert_file: fixture_path("ca.pem"),
        ..base_init("crl-good.pem")
    })
    .expect("policy");
    let server = fixture_bytes("server.der");
    policy
        .check_peer_certificate_der(&server, None)
        .expect("good crl");
    fs::write(&crl_path, fixture_bytes("crl-revoked.pem")).expect("rotate");
    expect_rev_exact(
        policy.check_peer_certificate_der(&server, None),
        "peer certificate is revoked",
    );
}

#[test]
fn ocsp_request_matches_reference_bytes() {
    let ca = parse_certificate(&fixture_bytes("ca.der")).expect("ca");
    let server = parse_certificate(&fixture_bytes("server.der")).expect("server");
    let request = build_ocsp_request(&server, &ca).expect("request");
    assert_eq!(bytes_to_hex(&request), manifest_request_hex());
}

#[test]
fn good_ocsp_response_passes() {
    let server = ocsp_server(fixture_bytes("ocsp-good.der"), 200);
    let policy = policy_with("crl-good.pem", |init| {
        init.ocsp_url = Some(server.url());
    });
    policy
        .check_peer_certificate_der(&fixture_bytes("server.der"), None)
        .expect("good ocsp");
    policy
        .check_peer_certificate_der(&fixture_bytes("server.der"), Some(2.0))
        .expect("good ocsp budget");
    policy
        .check_peer_certificate(&fixture_bytes("server.der"), Some(Duration::from_secs(2)))
        .expect("good ocsp trait");
}

#[test]
fn ocsp_status_responses_enforced() {
    let cases = [
        ("ocsp-revoked.der", "peer certificate is revoked"),
        ("ocsp-unknown.der", "OCSP certificate status is unknown"),
        ("ocsp-stale.der", "OCSP response is stale"),
        ("ocsp-future.der", "OCSP response is not yet valid"),
        (
            "ocsp-wrong-serial.der",
            "OCSP response serial does not match",
        ),
        ("ocsp-bad-sig.der", "OCSP responder signature is invalid"),
        ("ocsp-unsuccessful.der", "OCSP response is not successful"),
    ];
    for (fixture, want) in cases {
        let server = ocsp_server(fixture_bytes(fixture), 200);
        let policy = policy_with("crl-good.pem", |init| {
            init.ocsp_url = Some(server.url());
        });
        expect_rev_exact(
            policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
            want,
        );
    }
}

#[test]
fn ocsp_http_failures_refused() {
    let server_der = fixture_bytes("server.der");
    let check = |url: String,
                 mutate: &dyn Fn(&mut TlsRevocationPolicyInit)|
     -> Result<(), TlsRevocationError> {
        let mut init = base_init("crl-good.pem");
        init.ocsp_url = Some(url);
        mutate(&mut init);
        TlsRevocationPolicy::new(init)
            .expect("policy")
            .check_peer_certificate_der(&server_der, None)
    };
    expect_rev_contains(
        check(ocsp_server(b"not der".to_vec(), 200).url(), &|_| {}),
        "OCSP response is malformed",
    );
    expect_rev_contains(
        check(
            ocsp_server(fixture_bytes("ocsp-good.der"), 500).url(),
            &|_| {},
        ),
        "OCSP HTTP status is not 200",
    );
    expect_rev_contains(
        check(ocsp_server(Vec::new(), 200).url(), &|_| {}),
        "OCSP response is empty or too large",
    );
    expect_rev_contains(
        check(
            ocsp_server(fixture_bytes("ocsp-good.der"), 200).url(),
            &|i| {
                i.max_ocsp_response_bytes = Some(16);
            },
        ),
        "OCSP response is empty or too large",
    );
    expect_rev_contains(
        check(raw_server(b"HTTP/1.1 200 OK\r\n".to_vec()).url(), &|_| {}),
        "OCSP HTTP response is malformed",
    );
    let closed = TcpListener::bind(("127.0.0.1", 0)).expect("bind closed");
    let closed_addr = closed.local_addr().expect("closed addr");
    drop(closed);
    expect_rev_contains(
        check(format!("http://{closed_addr}/ocsp"), &|_| {}),
        "OCSP request failed",
    );
    let huge = vec![b'a'; 20_000];
    let huge_server = ocsp_server(huge, 200);
    let error = http_post_ocsp(&huge_server.url(), &[1, 2, 3], 2.0, 16).expect_err("too large");
    assert_eq!(error.message(), "OCSP HTTP response is too large");
}

#[test]
fn ocsp_http_chunked_and_host_header() {
    let body = fixture_bytes("ocsp-good.der");
    let mut chunked = format!("{:x}\r\n", body.len()).into_bytes();
    chunked.extend_from_slice(&body);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    response.extend_from_slice(&chunked);
    let server = raw_server(response);
    let raw = http_post_ocsp(&server.url(), &[1, 2, 3], 2.0, 16_384).expect("chunked");
    assert_eq!(raw, body);

    let got_host = Arc::new(Mutex::new(String::new()));
    let got_host_clone = Arc::clone(&got_host);
    let server = HttpServer::start(Arc::new(move |request| {
        let head = String::from_utf8_lossy(request);
        let host = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("host") {
                    Some(value.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        *got_host_clone.lock().expect("host lock") = host;
        http_body(200, &[0x01])
    }));
    let raw = http_post_ocsp(&server.url(), &[1, 2, 3], 2.0, 16_384).expect("host post");
    assert_eq!(raw, vec![0x01]);
    let want = server.addr_string();
    assert_eq!(*got_host.lock().expect("host lock"), want);
}

#[test]
fn ocsp_ipv6_literal_urls() {
    let body = fixture_bytes("ocsp-good.der");
    let listener = match TcpListener::bind("[::1]:0") {
        Ok(listener) => listener,
        Err(_) => {
            eprintln!("skipping IPv6 loopback test: unavailable");
            return;
        }
    };
    let addr = listener.local_addr().expect("ipv6 addr");
    let body_thread = body.clone();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let response = http_body(200, &body_thread);
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        }
    });
    let url = format!("http://{addr}/ocsp");
    let raw = http_post_ocsp(&url, &[1, 2, 3], 2.0, 16_384).expect("ipv6 post");
    assert_eq!(raw, body);
}

#[test]
fn ocsp_failure_never_falls_back_to_good_crl() {
    let server = ocsp_server(fixture_bytes("ocsp-revoked.der"), 200);
    let policy = policy_with("crl-good.pem", |init| {
        init.ocsp_url = Some(server.url());
    });
    expect_rev_exact(
        policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "peer certificate is revoked",
    );
    let malformed = ocsp_server(b"not der".to_vec(), 200);
    let policy = policy_with("crl-good.pem", |init| {
        init.ocsp_url = Some(malformed.url());
    });
    expect_rev_contains(
        policy.check_peer_certificate_der(&fixture_bytes("server.der"), None),
        "OCSP response is malformed",
    );
}

#[test]
fn ocsp_timeout_covers_stalled_tls_handshake() {
    let stalled = StalledServer::start();
    let started = Instant::now();
    let error = http_post_ocsp(
        &format!("https://{}/ocsp", stalled.addr),
        &[1, 2, 3],
        0.3,
        16_384,
    )
    .expect_err("stalled handshake");
    assert!(error.message().contains("OCSP request failed"));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200),
        "too fast: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "too slow: {elapsed:?}"
    );
}

#[test]
fn ocsp_timeout_covers_trickling_tls_handshake() {
    let trickle = TrickleServer::start();
    let started = Instant::now();
    let error = http_post_ocsp(
        &format!("https://{}/ocsp", trickle.addr),
        &[1, 2, 3],
        0.6,
        16_384,
    )
    .expect_err("trickling handshake");
    assert!(error.message().contains("OCSP request failed"));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(450),
        "too fast: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(800),
        "trickle extended past deadline: {elapsed:?}"
    );
}

#[test]
fn ocsp_budget_honours_caller_deadline() {
    let stalled = StalledServer::start();
    let policy = policy_with("crl-good.pem", |init| {
        init.ocsp_url = Some(format!("http://{}/ocsp", stalled.addr));
        init.ocsp_timeout = Some(5.0);
    });
    let started = Instant::now();
    let error = policy
        .check_peer_certificate_der(&fixture_bytes("server.der"), Some(0.3))
        .expect_err("policy budget");
    assert!(error.message().contains("OCSP request failed"));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(150),
        "too fast: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "too slow: {elapsed:?}"
    );

    let started = Instant::now();
    let error = policy
        .check_peer_certificate(
            &fixture_bytes("server.der"),
            Some(Duration::from_millis(300)),
        )
        .expect_err("trait budget");
    assert!(error.message().contains("OCSP request failed"));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(150),
        "too fast: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "too slow: {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// Generated DER fixtures built in-test (not repository fixtures)
// ---------------------------------------------------------------------------

fn ed25519_spki(public: &[u8; 32]) -> Vec<u8> {
    encode_sequence(&[
        encode_sequence(&[encode_oid("1.3.101.112").expect("ed25519 oid")]),
        encode_bit_string(public, 0),
    ])
}

fn ed25519_name(common_name: &str) -> Vec<u8> {
    let atv = encode_sequence(&[
        encode_oid("2.5.4.3").expect("cn oid"),
        encode_tlv(0x0c, common_name.as_bytes()),
    ]);
    encode_sequence(&[encode_tlv(0x31, &atv)])
}

fn ed25519_certificate(
    serial: i64,
    issuer: &[u8],
    subject: &[u8],
    spki: &[u8],
    signing_key: &SigningKey,
) -> Vec<u8> {
    let sig_alg = encode_sequence(&[encode_oid("1.3.101.112").expect("ed25519 oid")]);
    let validity = encode_sequence(&[
        encode_tlv(0x18, b"20260101000000Z"),
        encode_tlv(0x18, b"20360101000000Z"),
    ]);
    let tbs = encode_sequence(&[
        encode_integer(&BigInt::from(serial)).expect("serial"),
        sig_alg.clone(),
        issuer.to_vec(),
        validity,
        subject.to_vec(),
        spki.to_vec(),
    ]);
    let signature = signing_key.sign(&tbs).to_bytes();
    encode_sequence(&[tbs, sig_alg, encode_bit_string(&signature, 0)])
}

fn ed25519_crl(
    ca_subject: &[u8],
    signing_key: &SigningKey,
    next_update: Option<&str>,
    revoked_serial: Option<i64>,
    corrupt_signature: bool,
) -> Vec<u8> {
    let sig_alg = encode_sequence(&[encode_oid("1.3.101.112").expect("ed25519 oid")]);
    let mut fields = vec![
        encode_integer(&BigInt::from(1)).expect("version"),
        sig_alg.clone(),
        ca_subject.to_vec(),
        encode_tlv(0x18, b"20261123120000Z"),
    ];
    if let Some(next) = next_update {
        fields.push(encode_tlv(0x18, next.as_bytes()));
    }
    if let Some(serial) = revoked_serial {
        let entry = encode_sequence(&[
            encode_integer(&BigInt::from(serial)).expect("revoked serial"),
            encode_tlv(0x18, b"20261123120000Z"),
        ]);
        fields.push(encode_sequence(&[entry]));
    }
    let tbs = encode_sequence(&fields);
    let mut signature = signing_key.sign(&tbs).to_bytes().to_vec();
    if corrupt_signature {
        signature[0] ^= 0xff;
    }
    encode_sequence(&[tbs, sig_alg, encode_bit_string(&signature, 0)])
}

fn write_policy_issuer(dir: &common::TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write generated fixture");
    path
}

#[test]
fn ed25519_signed_generated_crl_and_missing_next_update() {
    let ca_key = SigningKey::from_bytes(&[7u8; 32]);
    let ca_public = ca_key.verifying_key().to_bytes();
    let ca_spki = ed25519_spki(&ca_public);
    let ca_subject = ed25519_name("Ed Test CA");
    let ca_cert = ed25519_certificate(1, &ca_subject, &ca_subject, &ca_spki, &ca_key);
    let leaf_subject = ed25519_name("ed-peer");
    let leaf_cert = ed25519_certificate(7, &ca_subject, &leaf_subject, &ca_spki, &ca_key);
    let dir = common::temp_dir();
    let issuer_path = write_policy_issuer(&dir, "ed-ca.der", &ca_cert);
    let clock = Some(clock_at(1_795_435_200));

    let good_crl = write_policy_issuer(
        &dir,
        "ed-good.crl",
        &ed25519_crl(&ca_subject, &ca_key, Some("20261130120000Z"), None, false),
    );
    let policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: good_crl,
        issuer_cert_file: issuer_path.clone(),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: clock.clone(),
    })
    .expect("ed policy");
    policy
        .check_peer_certificate_der(&leaf_cert, None)
        .expect("ed25519 crl verifies");

    let revoked_crl = write_policy_issuer(
        &dir,
        "ed-revoked.crl",
        &ed25519_crl(
            &ca_subject,
            &ca_key,
            Some("20261130120000Z"),
            Some(7),
            false,
        ),
    );
    let revoked_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: revoked_crl,
        issuer_cert_file: issuer_path.clone(),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: clock.clone(),
    })
    .expect("ed revoked policy");
    expect_rev_exact(
        revoked_policy.check_peer_certificate_der(&leaf_cert, None),
        "peer certificate is revoked",
    );

    let no_next_crl = write_policy_issuer(
        &dir,
        "ed-no-next.crl",
        &ed25519_crl(&ca_subject, &ca_key, None, None, false),
    );
    let no_next_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: no_next_crl,
        issuer_cert_file: issuer_path.clone(),
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: clock.clone(),
    })
    .expect("ed no-next policy");
    expect_rev_exact(
        no_next_policy.check_peer_certificate_der(&leaf_cert, None),
        "CRL has no next-update time",
    );

    let bad_sig_crl = write_policy_issuer(
        &dir,
        "ed-bad-sig.crl",
        &ed25519_crl(&ca_subject, &ca_key, Some("20261130120000Z"), None, true),
    );
    let bad_sig_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: bad_sig_crl,
        issuer_cert_file: issuer_path,
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock,
    })
    .expect("ed bad-sig policy");
    expect_rev_exact(
        bad_sig_policy.check_peer_certificate_der(&leaf_cert, None),
        "CRL signature or issuer is invalid",
    );
    // The generated leaf uses the same CN/SPKI parsing path; verify the CA
    // certificate itself parses as Ed25519.
    let parsed_ca = parse_certificate(&ca_cert).expect("generated ca");
    assert!(matches!(
        parsed_ca.public_key,
        algovoi_bubble_production::tls_der::TlsPublicKey::Ed25519(_)
    ));
}

const RSA_CA_HEX: &str = "308201f730820160a003020102021473e22be2253713b8d967f54b0aa2cfec7b71b236300d06092a864886f70d01010b050030163114301206035504030c0b5253412054657374204341301e170d3236313232353232353835325a170d3336313232323232353835325a30163114301206035504030c0b525341205465737420434130819f300d06092a864886f70d010101050003818d0030818902818100f262ebb7c36d952bf3467d60e8ee071de205d7395449ae8f49d39a79f8783cc2f4c2ff7c9ee69980b4f0c8f0fc6862a01284ecfc3855067947a593d7a7e2d4517aefe6d109c5e30d67f4f2f0d12e7c601ea02109e596b283bafc1d6b37d9d5a67508c09520c31183106dbb88ccd473d5eeb8ea1b49341a7da29941e8187536af0203010001a3423040300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e041604147d900a73a08c1f6db44b0132a6d0f60a9017c8b5300d06092a864886f70d01010b050003818100383fceea7efa5a9db94321e7936970b73cd6c8c01e875795f780f8f6a033ce246ef094867ed91a9c7a115528f6a805607622454a90e72fe54508ae1d26d94e8739d1ad3e46f56b80156c923650f3f76e1952785d68366deffba893871f866a63f6f15d1b658954e1841ff86db415a2ca6af02f867245abb7a622d6c87a49a92f";
const RSA_LEAF_HEX: &str = "308202123082017ba00302010202021000300d06092a864886f70d01010b050030163114301206035504030c0b5253412054657374204341301e170d3236313232353232353835325a170d3336313232323232353835325a30133111300f06035504030c087273612d7065657230819f300d06092a864886f70d010101050003818d0030818902818100ad5d4e4879b8822aba0430f03ed455c85e435882aedfca548c59d6d7c0639c15570fb85db58dbe841daf14672347ad2557de88b4b82cfabf57485122427fc8e2146c7432a280e1550f6e8c1dbdb157a0591a48aa163a656a6a39e1c38a5183c4bbf5fd5107586d9d1631f355370f9b2ba4f7bc2c8b5e3ed12eed392d455208070203010001a372307030090603551d1304023000300e0603551d0f0101ff04040302078030130603551d25040c300a06082b06010505070302301d0603551d0e04160414acb184c8f5b752be218b5e402507282fa621f671301f0603551d230418301680147d900a73a08c1f6db44b0132a6d0f60a9017c8b5300d06092a864886f70d01010b0500038181006d1242d4cbc201540ae981f51888045fb9eb1736bd0837f6b11b5db38a499c371cc00b48bcdc0a73162906a124e7e2a22b8e472ebe7151b98486a640ca3161955b5460be35dec59ab25420f36a8ae8a76c3cd1fd674fa3814cf4b9a8687ba24866a720e1c0790a5967e05312c89c888eed0006afd9dcdf5f11df696fa0d61640";
const RSA_CRL_HEX: &str = "30820129308193020101300d06092a864886f70d01010b050030163114301206035504030c0b5253412054657374204341170d3236313232353232353835395a180f32313236313230313232353835395a3015301302021000170d3236313232353232353835325aa030302e301f0603551d230418301680147d900a73a08c1f6db44b0132a6d0f60a9017c8b5300b0603551d14040402021001300d06092a864886f70d01010b05000381810080fb82f9907f39e41fcc54d890f673d37c94410d7ae8a16acbac5654a1ff2a10e31648be710d113f9ae799035eddd6725fa10a1acc0bab5bc5430c036d26cddf4f3627b1965c5d956d9c68b0b2ff407564d4c5efc6c78f0e91a8cf3283a8829d6d74b07997898e8c3039facca569f588b16d7b5dabb4743edece4ac686090cb6";

#[test]
fn rsa_signed_crl_verifies_and_reports_revocation() {
    let ca = hex_to_bytes(RSA_CA_HEX).expect("rsa ca hex");
    let leaf = hex_to_bytes(RSA_LEAF_HEX).expect("rsa leaf hex");
    let crl = hex_to_bytes(RSA_CRL_HEX).expect("rsa crl hex");
    let dir = common::temp_dir();
    let issuer_path = write_policy_issuer(&dir, "rsa-ca.der", &ca);
    let crl_path = write_policy_issuer(&dir, "rsa.crl", &crl);
    let policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: crl_path,
        issuer_cert_file: issuer_path,
        ocsp_url: None,
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(clock_at(1_798_241_400)),
    })
    .expect("rsa policy");
    // The RSA CRL signature verifies (otherwise the error would be
    // "CRL signature or issuer is invalid"), then the revoked serial hits.
    expect_rev_exact(
        policy.check_peer_certificate_der(&leaf, None),
        "peer certificate is revoked",
    );
}

fn ed25519_ocsp_response(
    signing_key: &SigningKey,
    serial: i64,
    next_update: Option<&str>,
) -> Vec<u8> {
    let hash_alg = encode_sequence(&[
        encode_oid("2.16.840.1.101.3.4.2.1").expect("sha256 oid"),
        vec![0x05, 0x00],
    ]);
    let cert_id = encode_sequence(&[
        hash_alg,
        encode_octet_string(&[0u8; 32]),
        encode_octet_string(&[0u8; 32]),
        encode_integer(&BigInt::from(serial)).expect("serial"),
    ]);
    let mut single_fields = vec![
        cert_id,
        encode_tlv(0x80, &[]),
        encode_tlv(0x18, b"20261123120000Z"),
    ];
    if let Some(next) = next_update {
        let encoded = encode_tlv(0x18, next.as_bytes());
        single_fields.push(encode_tlv(0xa0, &encoded));
    }
    let single_response = encode_sequence(&single_fields);
    let responses = encode_sequence(&[single_response]);
    let response_data = encode_sequence(&[
        encode_tlv(0x82, &[0u8; 32]),
        encode_tlv(0x18, b"20261123120000Z"),
        responses,
    ]);
    let sig_alg = encode_sequence(&[encode_oid("1.3.101.112").expect("ed25519 oid")]);
    let signature = signing_key.sign(&response_data).to_bytes();
    let basic = encode_sequence(&[response_data, sig_alg, encode_bit_string(&signature, 0)]);
    let response_bytes = encode_sequence(&[
        encode_oid("1.3.6.1.5.5.7.48.1.1").expect("basic ocsp oid"),
        encode_octet_string(&basic),
    ]);
    encode_sequence(&[encode_tlv(0x0a, &[0x00]), encode_tlv(0xa0, &response_bytes)])
}

#[test]
fn ed25519_generated_ocsp_missing_next_update_and_good() {
    let ca_key = SigningKey::from_bytes(&[9u8; 32]);
    let ca_public = ca_key.verifying_key().to_bytes();
    let ca_spki = ed25519_spki(&ca_public);
    let ca_subject = ed25519_name("Ed OCSP CA");
    let ca_cert = ed25519_certificate(1, &ca_subject, &ca_subject, &ca_spki, &ca_key);
    let leaf_subject = ed25519_name("ed-ocsp-peer");
    let leaf_cert = ed25519_certificate(7, &ca_subject, &leaf_subject, &ca_spki, &ca_key);
    let dir = common::temp_dir();
    let issuer_path = write_policy_issuer(&dir, "ed-ocsp-ca.der", &ca_cert);
    let crl_path = write_policy_issuer(
        &dir,
        "ed-ocsp.crl",
        &ed25519_crl(&ca_subject, &ca_key, Some("20261130120000Z"), None, false),
    );

    let no_next = ocsp_server(ed25519_ocsp_response(&ca_key, 7, None), 200);
    let policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: crl_path.clone(),
        issuer_cert_file: issuer_path.clone(),
        ocsp_url: Some(no_next.url()),
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(clock_at(1_795_435_200)),
    })
    .expect("ed ocsp policy");
    expect_rev_exact(
        policy.check_peer_certificate_der(&leaf_cert, None),
        "OCSP response has no next-update time",
    );

    let good = ocsp_server(
        ed25519_ocsp_response(&ca_key, 7, Some("20261130120000Z")),
        200,
    );
    let good_policy = TlsRevocationPolicy::new(TlsRevocationPolicyInit {
        crl_file: crl_path,
        issuer_cert_file: issuer_path,
        ocsp_url: Some(good.url()),
        ocsp_timeout: None,
        max_ocsp_response_bytes: None,
        clock: Some(clock_at(1_795_435_200)),
    })
    .expect("ed ocsp good policy");
    good_policy
        .check_peer_certificate_der(&leaf_cert, None)
        .expect("generated ocsp verifies");
}

#[test]
fn revocation_wiring_helpers() {
    let dir = common::temp_dir();
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, fixture_bytes("ca.pem")).expect("write ca");
    let error = match witness_revocation_for_ca(None, &ca_path) {
        Ok(_) => panic!("expected revocation policy unavailable"),
        Err(error) => error,
    };
    assert_eq!(error, "revocation policy unavailable");
    let mut crl_os = ca_path.as_os_str().to_os_string();
    crl_os.push(".crl");
    fs::write(PathBuf::from(crl_os), fixture_bytes("crl-good.pem")).expect("write crl");
    let checker = witness_revocation_for_ca(None, &ca_path).expect("wired witness checker");
    checker
        .check_peer_certificate(&fixture_bytes("server.der"), Some(Duration::from_secs(2)))
        .expect("wired witness check");

    let explicit: Arc<dyn WitnessRevocationChecker> = Arc::new(make_policy("crl-revoked.pem"));
    let resolved = resolve_revocation_checker(Some(explicit), &ca_path).expect("explicit");
    expect_rev_exact(
        resolved.check_peer_certificate(&fixture_bytes("server.der"), None),
        "peer certificate is revoked",
    );
    let derived = resolve_revocation_checker(None, &ca_path).expect("derived");
    derived
        .check_peer_certificate(&fixture_bytes("server.der"), None)
        .expect("derived check");
}
