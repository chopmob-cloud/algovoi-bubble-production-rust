// SPDX-License-Identifier: Apache-2.0
//! Witness client/service transport tests ported from
//! `witness_transport_test.go` and the Python/TypeScript suites.

mod common;
mod support;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use algovoi_bubble_production::audit_log::{AuditEntry, AuditError, AuditLog, AuditLogOptions};
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::production_common::{HybridKeyPair, HybridPublicKey};
use algovoi_bubble_production::witness::{verify_receipt, Witness};
use algovoi_bubble_production::witness_client::{
    decode_witness_response, WitnessClient, WitnessClientError, WitnessClientOptions,
};
use algovoi_bubble_production::witness_service::{WitnessTlsServer, WitnessTlsServerOptions};
use rustls::pki_types::ServerName;
use rustls::ClientConnection;

use support::{
    allow_all, base_request, canonical_bytes_of, canonical_object, fixture_path, grants,
    new_witness, oneshot_server, raw_handshake, raw_tls_attempt, response_for_receipt,
    witness_keypair, witness_options, Keys, OneshotOptions, RawTlsOptions, D1, D2,
};

struct Running {
    server: WitnessTlsServer,
    port: u16,
    public: HybridPublicKey,
}

impl Running {
    fn stop(&self) {
        let _ = self.server.stop();
    }
}

fn server_options(keys: &Keys) -> WitnessTlsServerOptions {
    WitnessTlsServerOptions {
        cert_file: fixture_path("server.pem"),
        key_file: keys.path("server.key"),
        client_ca_file: fixture_path("ca.pem"),
        allowed_callers: vec!["app-a".to_owned()],
        stream_grants: Some(grants()),
        max_request_bytes: None,
        request_timeout: Some(5.0),
        max_connections: Some(16),
        revocation: Some(allow_all()),
    }
}

fn start_server(
    dir: &Path,
    keys: &Keys,
    mutate: impl FnOnce(&mut WitnessTlsServerOptions),
) -> Running {
    let keypair = witness_keypair();
    let witness =
        Witness::new(&keypair, dir.join("witness.json"), witness_options()).expect("witness store");
    let public = witness.public().clone();
    let mut options = server_options(keys);
    mutate(&mut options);
    let server = WitnessTlsServer::new(Arc::new(witness), "127.0.0.1", 0, options).expect("server");
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port fits");
    Running {
        server,
        port,
        public,
    }
}

fn client_options(keys: &Keys, public: &HybridPublicKey) -> WitnessClientOptions {
    WitnessClientOptions {
        server_name: None,
        ca_file: fixture_path("ca.pem"),
        cert_file: fixture_path("client.pem"),
        key_file: keys.path("client.key"),
        anchor_public: public.clone(),
        caller_id: "app-a".to_owned(),
        timeout: None,
        revocation: Some(allow_all()),
    }
}

fn make_client(
    port: u16,
    keys: &Keys,
    public: &HybridPublicKey,
    mutate: impl FnOnce(&mut WitnessClientOptions),
) -> WitnessClient {
    let mut options = client_options(keys, public);
    mutate(&mut options);
    WitnessClient::new("127.0.0.1", i64::from(port), options).expect("client")
}

#[test]
fn witness_transport_round_trip() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let client = make_client(running.port, &keys, &running.public, |_| {});
    assert!(client
        .checkpoint("broker-audit")
        .expect("checkpoint before anchor")
        .is_none());
    let receipt = client.anchor("broker-audit", 1, D1).expect("anchor");
    assert_eq!(receipt.get("digest").and_then(Value::as_str), Some(D1));
    assert!(verify_receipt(
        &Value::Object(receipt.clone()),
        &running.public
    ));
    let head = client
        .checkpoint("broker-audit")
        .expect("checkpoint")
        .expect("present");
    assert_eq!(head.get("sequence").and_then(Value::as_i64), Some(1));
    assert_eq!(head.get("digest").and_then(Value::as_str), Some(D1));
    let store = Witness::new(
        &witness_keypair(),
        dir.join("witness.json"),
        witness_options(),
    )
    .expect("store");
    let stored = store.head("broker-audit").expect("head").expect("present");
    common::assert_canon_equal(
        stored.get("receipt").expect("receipt"),
        &Value::Object(receipt),
    );
    let named = make_client(running.port, &keys, &running.public, |options| {
        options.server_name = Some("broker.test".to_owned());
    });
    let head = named
        .checkpoint("broker-audit")
        .expect("named checkpoint")
        .expect("present");
    assert_eq!(head.get("sequence").and_then(Value::as_i64), Some(1));
}

#[test]
fn witness_transport_client_as_audit_anchor() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let client = make_client(running.port, &keys, &running.public, |_| {});
    let audit_keypair = HybridKeyPair::generate().expect("audit keypair");
    let anchor_public = running.public.clone();
    let audit = AuditLog::new(
        dir.join("audit.jsonl"),
        &audit_keypair,
        AuditLogOptions {
            anchor: Some(Arc::new(
                move |stream_id: &str, sequence: i64, digest: &str| {
                    client
                        .anchor(stream_id, sequence, digest)
                        .map(Value::Object)
                        .map_err(|error| AuditError::anchor(error.message()))
                },
            )),
            anchor_public: Some(anchor_public),
            clock: Some(Arc::new(|| 1_700_000_000)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    audit
        .append(&AuditEntry {
            record_type: "sign".to_owned(),
            caller: "app-a".to_owned(),
            operation: "health".to_owned(),
            key_id: "k1".to_owned(),
            algorithm: "bubble-production-hybrid-v1".to_owned(),
            request_digest: "ab".repeat(32),
            outcome: "authorized".to_owned(),
            message_digest: String::new(),
        })
        .expect("append");
    let records = audit.verify().expect("verify");
    assert_eq!(records.len(), 1);
    let store = Witness::new(
        &witness_keypair(),
        dir.join("witness.json"),
        witness_options(),
    )
    .expect("store");
    let head = store.head("broker-audit").expect("head").expect("present");
    assert_eq!(head.get("sequence").and_then(Value::as_i64), Some(1));
}

#[test]
fn witness_transport_server_refuses_plaintext() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let payload = canonical_object(&base_request("anchor"));
    let mut conn = TcpStream::connect(("127.0.0.1", running.port)).expect("dial");
    let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = conn.write_all(&payload);
    let _ = conn.write_all(b"\n");
    let mut answer = Vec::new();
    let _ = conn.read_to_end(&mut answer);
    assert!(answer.is_empty() || answer[0] == 0x15);
    let store = new_witness(dir.path());
    assert!(store.head("broker-audit").expect("head absent").is_none());
}

#[test]
fn witness_transport_server_requires_trusted_client_cert() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let payload = canonical_object(&base_request("anchor"));
    let no_cert = raw_tls_attempt(
        running.port,
        &payload,
        &keys,
        RawTlsOptions {
            no_cert: true,
            ..RawTlsOptions::default()
        },
    );
    assert!(no_cert.is_empty(), "unexpected answer without cert");
    let untrusted = raw_tls_attempt(
        running.port,
        &payload,
        &keys,
        RawTlsOptions {
            cert: Some(("wrong-client.pem", "wrong-client.key")),
            ..RawTlsOptions::default()
        },
    );
    assert!(
        untrusted.is_empty(),
        "unexpected answer with untrusted cert"
    );
    let store = new_witness(dir.path());
    assert!(store.head("broker-audit").expect("head absent").is_none());
}

#[test]
fn witness_transport_server_allowlist_and_caller_mismatch() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let mut request = base_request("anchor");
    request.insert("caller_id".to_owned(), Value::Str("app-b".to_owned()));
    let payload = canonical_object(&request);
    let answer = raw_tls_attempt(
        running.port,
        &payload,
        &keys,
        RawTlsOptions {
            cert: Some(("client-wrong-cn.pem", "client-wrong-cn.key")),
            ..RawTlsOptions::default()
        },
    );
    assert!(
        answer.is_empty(),
        "unexpected answer for non-allowlisted caller"
    );
    running.stop();
    let second = start_server(dir.path(), &keys, |options| {
        options.allowed_callers = vec!["app-a".to_owned(), "app-b".to_owned()];
        let mut grants = BTreeMap::new();
        grants.insert("app-a".to_owned(), vec!["broker-audit".to_owned()]);
        grants.insert("app-b".to_owned(), vec!["broker-audit".to_owned()]);
        options.stream_grants = Some(grants);
    });
    let client = make_client(second.port, &keys, &second.public, |options| {
        options.caller_id = "app-b".to_owned();
    });
    let error = client
        .checkpoint("broker-audit")
        .expect_err("caller mismatch refusal");
    assert!(error.message().contains("witness TLS transport failed"));
}

#[test]
fn witness_transport_server_refuses_malformed_requests() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    payloads.push(b"not json".to_vec());
    payloads.push(canonical_bytes_of(&Value::Array(Vec::new())));
    let mut wrong_schema = base_request("anchor");
    wrong_schema.insert("schema".to_owned(), Value::Str("wrong".to_owned()));
    payloads.push(canonical_object(&wrong_schema));
    payloads.push(canonical_object(&base_request("bogus")));
    let mut zero_sequence = base_request("anchor");
    zero_sequence.insert("sequence".to_owned(), Value::Int(0));
    payloads.push(canonical_object(&zero_sequence));
    let mut bool_sequence = base_request("anchor");
    bool_sequence.insert("sequence".to_owned(), Value::Bool(true));
    payloads.push(canonical_object(&bool_sequence));
    let mut bad_digest = base_request("anchor");
    bad_digest.insert("digest".to_owned(), Value::Str("zz".to_owned()));
    payloads.push(canonical_object(&bad_digest));
    let mut extra = base_request("anchor");
    extra.insert("extra".to_owned(), Value::Int(1));
    payloads.push(canonical_object(&extra));
    let mut missing_stream = Object::new();
    missing_stream.insert(
        "schema".to_owned(),
        Value::Str("bubble-production-witness-rpc-v1".to_owned()),
    );
    missing_stream.insert("operation".to_owned(), Value::Str("checkpoint".to_owned()));
    missing_stream.insert("caller_id".to_owned(), Value::Str("app-a".to_owned()));
    payloads.push(canonical_object(&missing_stream));
    payloads.push(format!("{{{}}}", " ".repeat(5000)).into_bytes());
    for payload in &payloads {
        let answer = raw_tls_attempt(running.port, payload, &keys, RawTlsOptions::default());
        assert!(answer.is_empty(), "malformed request got answer");
    }
    running.stop();
    let small = start_server(dir.path(), &keys, |options| {
        options.max_request_bytes = Some(64);
    });
    let long_stream = format!("stream-{}", "a".repeat(40));
    let mut request = base_request("anchor");
    request.insert("stream_id".to_owned(), Value::Str(long_stream.clone()));
    let payload = canonical_object(&request);
    assert!(payload.len() > 64);
    let answer = raw_tls_attempt(
        small.port,
        &payload,
        &keys,
        RawTlsOptions {
            terminate: true,
            ..RawTlsOptions::default()
        },
    );
    assert!(answer.is_empty(), "oversized request got answer");
    let store = new_witness(dir.path());
    assert!(store.head(&long_stream).expect("head absent").is_none());
}

#[test]
fn witness_transport_rejects_bad_client_certificates() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let pairs = [
        ("client-wrong-eku.pem", "client-wrong-eku.key"),
        ("client-expired.pem", "client-expired.key"),
        ("client-no-cn.pem", "client-no-cn.key"),
        ("client-dup-cn.pem", "client-dup-cn.key"),
        ("client-wrong-cn.pem", "client-wrong-cn.key"),
    ];
    for (cert, key) in pairs {
        let client = make_client(running.port, &keys, &running.public, |options| {
            options.cert_file = fixture_path(cert);
            options.key_file = keys.path(key);
        });
        let error = client
            .anchor("broker-audit", 1, D1)
            .expect_err("bad client certificate should be refused");
        let _: WitnessClientError = error;
    }
    let store = new_witness(dir.path());
    assert!(store.head("broker-audit").expect("head absent").is_none());
}

#[test]
fn witness_transport_client_rejects_substituted_key_and_unbound_receipts() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let store = new_witness(dir.path());
    let receipt1 = store.anchor("broker-audit", 1, D1).expect("anchor1");
    let receipt2 = store.anchor("broker-audit", 2, D2).expect("anchor2");
    let receipt_other = store.anchor("other-stream", 1, D1).expect("other");
    let reply = |receipt: &Object| response_for_receipt(&Value::Object(receipt.clone()));

    let port = oneshot_server(reply(&receipt2), &keys, OneshotOptions::default());
    let client = make_client(port, &keys, store.public(), |_| {});
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("sequence bind");
    assert!(error
        .message()
        .contains("witness receipt does not bind request"));

    let port = oneshot_server(reply(&receipt1), &keys, OneshotOptions::default());
    let client = make_client(port, &keys, store.public(), |_| {});
    let error = client
        .anchor("broker-audit", 1, D2)
        .expect_err("digest bind");
    assert!(error
        .message()
        .contains("witness receipt does not bind request"));

    let port = oneshot_server(reply(&receipt_other), &keys, OneshotOptions::default());
    let client = make_client(port, &keys, store.public(), |_| {});
    let error = client.checkpoint("broker-audit").expect_err("stream bind");
    assert!(error
        .message()
        .contains("witness receipt does not bind request"));

    let port = oneshot_server(reply(&receipt1), &keys, OneshotOptions::default());
    let substituted = HybridKeyPair::generate().expect("keypair");
    let client = make_client(port, &keys, substituted.public(), |_| {});
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("substituted anchor key");
    assert!(error.message().contains("witness receipt is invalid"));
}

#[test]
fn witness_transport_client_rejects_bad_reply_shapes() {
    let keys = Keys::new();
    let anchor_public = witness_keypair().public().clone();
    let schema = "bubble-production-witness-rpc-v1";
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (Vec::new(), "witness returned no response"),
        (b"not json".to_vec(), "witness response is not JSON"),
        (b"[1,2]".to_vec(), "witness response is not an object"),
        (
            br#"{"schema":"wrong","ok":true,"receipt":null}"#.to_vec(),
            "witness response schema is invalid",
        ),
        (
            format!("{{\"schema\":\"{schema}\",\"ok\":\"yes\",\"receipt\":null}}").into_bytes(),
            "witness response outcome is invalid",
        ),
        (
            format!("{{\"schema\":\"{schema}\",\"ok\":true,\"receipt\":null,\"extra\":1}}")
                .into_bytes(),
            "witness response has an unexpected shape",
        ),
        (
            format!("{{\"schema\":\"{schema}\",\"ok\":true,\"receipt\":5}}").into_bytes(),
            "witness receipt is not an object",
        ),
        (
            format!("{{\"schema\":\"{schema}\",\"ok\":false,\"error\":\"x\",\"extra\":1}}")
                .into_bytes(),
            "witness response has an unexpected shape",
        ),
        (
            format!("{{\"schema\":\"{schema}\",\"ok\":false,\"error\":\"\"}}").into_bytes(),
            "witness error is invalid",
        ),
        (
            format!("{{\"schema\":\"{schema}\",\"ok\":false,\"error\":\"no\"}}").into_bytes(),
            "witness refused request",
        ),
        (
            "[".repeat(2000).into_bytes(),
            "witness response is not JSON",
        ),
        (
            "a".repeat(32769).into_bytes(),
            "witness response is too large",
        ),
    ];
    for (body, want) in cases {
        let port = oneshot_server(body, &keys, OneshotOptions::default());
        let client = make_client(port, &keys, &anchor_public, |_| {});
        let error = client.anchor("broker-audit", 1, D1).expect_err("bad reply");
        assert!(
            error.message().contains(want),
            "expected {want:?}, got {:?}",
            error.message()
        );
    }
    assert!(decode_witness_response(b"").is_err());
}

#[test]
fn witness_transport_server_refuses_rollback_gap_conflict() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |_| {});
    let client = make_client(running.port, &keys, &running.public, |_| {});
    let receipt = client.anchor("broker-audit", 1, D1).expect("anchor1");
    assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(1));
    let error = client.anchor("broker-audit", 3, D2).expect_err("gap");
    assert!(error.message().contains("witness refused request"));
    let error = client.anchor("broker-audit", 1, D2).expect_err("rollback");
    assert!(error.message().contains("witness refused request"));
    let receipt = client.anchor("broker-audit", 2, D2).expect("anchor2");
    assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(2));
}

#[test]
fn witness_transport_server_persists_across_restart() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let first = start_server(dir.path(), &keys, |_| {});
    let public = first.public.clone();
    make_client(first.port, &keys, &public, |_| {})
        .anchor("broker-audit", 1, D1)
        .expect("anchor");
    first.stop();
    let second = start_server(dir.path(), &keys, |_| {});
    let client = make_client(second.port, &keys, &public, |_| {});
    let head = client
        .checkpoint("broker-audit")
        .expect("checkpoint")
        .expect("present");
    assert_eq!(head.get("sequence").and_then(Value::as_i64), Some(1));
    assert_eq!(head.get("digest").and_then(Value::as_str), Some(D1));
    let receipt = client.anchor("broker-audit", 2, D2).expect("anchor2");
    assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(2));
    second.stop();
    let store = new_witness(dir.path());
    let head = store.head("broker-audit").expect("head").expect("present");
    assert_eq!(head.get("sequence").and_then(Value::as_i64), Some(2));
}

#[test]
fn witness_transport_deadlines() {
    let keys = Keys::new();
    let anchor_public = witness_keypair().public().clone();
    let port = oneshot_server(
        Vec::new(),
        &keys,
        OneshotOptions {
            silent: true,
            ..OneshotOptions::default()
        },
    );
    let client = make_client(port, &keys, &anchor_public, |options| {
        options.timeout = Some(0.6);
    });
    let started = Instant::now();
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("transport timeout");
    assert!(error.message().contains("witness TLS transport failed"));
    assert!(started.elapsed() < Duration::from_secs(5));

    let dir = common::temp_dir();
    let running = start_server(dir.path(), &keys, |options| {
        options.request_timeout = Some(0.5);
    });
    let started = Instant::now();
    let answer = raw_tls_attempt(
        running.port,
        b"x",
        &keys,
        RawTlsOptions {
            terminate: true,
            timeout: Duration::from_secs(5),
            ..RawTlsOptions::default()
        },
    );
    assert!(answer.is_empty());
    assert!(started.elapsed() < Duration::from_secs(4));
    let trickle_start = Instant::now();
    let trickled = raw_tls_attempt(
        running.port,
        b"x",
        &keys,
        RawTlsOptions {
            terminate: true,
            trickle_ms: Some(50),
            timeout: Duration::from_millis(2500),
            ..RawTlsOptions::default()
        },
    );
    assert!(trickled.is_empty());
    assert!(trickle_start.elapsed() < Duration::from_millis(1500));
}

#[test]
fn witness_transport_client_rejects_tls12_and_bad_server_certs() {
    let keys = Keys::new();
    let anchor_public = witness_keypair().public().clone();
    let port = oneshot_server(
        Vec::new(),
        &keys,
        OneshotOptions {
            tls12_only: true,
            ..OneshotOptions::default()
        },
    );
    let error = make_client(port, &keys, &anchor_public, |_| {})
        .anchor("broker-audit", 1, D1)
        .expect_err("TLS 1.2 server");
    assert!(error.message().contains("witness TLS transport failed"));
    for (cert, key) in [
        ("server-wrong-san.pem", "server-wrong-san.key"),
        ("server-wrong-eku.pem", "server-wrong-eku.key"),
        ("server-expired.pem", "server-expired.key"),
    ] {
        let port = oneshot_server(
            Vec::new(),
            &keys,
            OneshotOptions {
                cert_file: cert,
                key_file: key,
                ..OneshotOptions::default()
            },
        );
        let error = make_client(port, &keys, &anchor_public, |_| {})
            .anchor("broker-audit", 1, D1)
            .expect_err("bad server certificate");
        assert!(error.message().contains("witness TLS transport failed"));
    }
}

#[test]
fn witness_transport_hostile_configuration() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let storage = new_witness(dir.path());
    let public = storage.public().clone();
    let client_base = || client_options(&keys, &public);
    let client_error =
        |host: &str, port: i64, mutate: &dyn Fn(&mut WitnessClientOptions), want: &str| {
            let mut options = client_base();
            mutate(&mut options);
            let error = WitnessClient::new(host, port, options).expect_err("client error");
            assert!(
                error.message().contains(want),
                "expected {want:?}, got {:?}",
                error.message()
            );
        };
    client_error(
        "",
        443,
        &|_| {},
        "host must be a bounded string without control characters",
    );
    client_error(
        "bad\thost",
        443,
        &|_| {},
        "host must be a bounded string without control characters",
    );
    client_error(
        " padded",
        443,
        &|_| {},
        "host must be a bounded string without control characters",
    );
    let long_host = "a".repeat(256);
    client_error(
        &long_host,
        443,
        &|_| {},
        "host must be a bounded string without control characters",
    );
    client_error("127.0.0.1", 0, &|_| {}, "port is out of range");
    client_error("127.0.0.1", 70000, &|_| {}, "port is out of range");
    client_error(
        "127.0.0.1",
        443,
        &|options| options.server_name = Some(" bad".to_owned()),
        "server_name must be a bounded string",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.ca_file = fixture_path("missing.pem"),
        "ca_file must name an existing file",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.cert_file = fixture_path("missing.pem"),
        "certfile must name an existing file",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.key_file = fixture_path("missing.pem"),
        "keyfile must name an existing file",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.caller_id = "bad caller".to_owned(),
        "caller_id must be a bounded token",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.timeout = Some(0.0),
        "timeout must be a positive finite number",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.timeout = Some(1e30),
        "timeout must not exceed 31536000 seconds",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.timeout = Some(f64::INFINITY),
        "timeout must be a positive finite number",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.revocation = None,
        "witness TLS client revocation configuration failed",
    );
    client_error(
        "127.0.0.1",
        443,
        &|options| options.key_file = keys.path("server.key"),
        "witness TLS client configuration failed",
    );

    let server_base = || server_options(&keys);
    let server_error =
        |host: &str, port: i64, mutate: &dyn Fn(&mut WitnessTlsServerOptions), want: &str| {
            let mut options = server_base();
            mutate(&mut options);
            let error =
                WitnessTlsServer::new(Arc::new(new_witness(dir.path())), host, port, options)
                    .expect_err("server error");
            assert!(
                error.message().contains(want),
                "expected {want:?}, got {:?}",
                error.message()
            );
        };
    server_error("bad\thost", 0, &|_| {}, "host must be a bounded string");
    server_error("127.0.0.1", -1, &|_| {}, "port is out of range");
    server_error("127.0.0.1", 70000, &|_| {}, "port is out of range");
    server_error(
        "127.0.0.1",
        0,
        &|options| options.cert_file = fixture_path("missing.pem"),
        "certfile must name an existing file",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.key_file = fixture_path("missing.pem"),
        "keyfile must name an existing file",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.client_ca_file = fixture_path("missing.pem"),
        "client_ca_file must name an existing file",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.allowed_callers = Vec::new(),
        "allowed_callers must not be empty",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.allowed_callers = vec!["bad caller".to_owned()],
        "allowed_callers must be a bounded token",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| {
            let mut map = BTreeMap::new();
            map.insert("unknown".to_owned(), vec!["x".to_owned()]);
            options.stream_grants = Some(map);
        },
        "stream_grants caller is not allowed",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| {
            let mut map = BTreeMap::new();
            map.insert("app-a".to_owned(), vec!["bad stream".to_owned()]);
            options.stream_grants = Some(map);
        },
        "stream_grants must be a bounded token",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.max_request_bytes = Some(0),
        "max_request_bytes is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.max_request_bytes = Some(4097),
        "max_request_bytes is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.request_timeout = Some(0.0),
        "request_timeout must be a positive finite number",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.request_timeout = Some(1e30),
        "request_timeout must not exceed 31536000 seconds",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.max_connections = Some(0),
        "max_connections is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.max_connections = Some(129),
        "max_connections is out of range",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.revocation = None,
        "witness TLS server revocation configuration failed",
    );
    server_error(
        "127.0.0.1",
        0,
        &|options| options.key_file = keys.path("client.key"),
        "witness TLS server configuration failed",
    );

    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        use support::fixture_bytes as unix_fixture_bytes;
        let loose_key = dir.join("loose-server.key");
        fs::write(&loose_key, unix_fixture_bytes("server.key")).expect("write loose key");
        fs::set_permissions(&loose_key, fs::Permissions::from_mode(0o644))
            .expect("chmod loose key");
        let loose_key_owned = loose_key.clone();
        server_error(
            "127.0.0.1",
            0,
            &move |options| options.key_file = loose_key_owned.clone(),
            "keyfile must be owner-only",
        );
        let loose_key_owned = loose_key.clone();
        client_error(
            "127.0.0.1",
            443,
            &move |options| options.key_file = loose_key_owned.clone(),
            "keyfile must be owner-only",
        );
        let link = dir.join("client-key-link.pem");
        std::os::unix::fs::symlink(fixture_path("client.key"), &link).expect("symlink");
        client_error(
            "127.0.0.1",
            443,
            &move |options| options.key_file = link.clone(),
            "keyfile must name an existing file",
        );
    }
}

#[test]
fn witness_transport_slot_release_and_refused_slots() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |options| {
        options.max_connections = Some(1);
        options.request_timeout = Some(0.3);
    });
    let ok = raw_tls_attempt(
        running.port,
        &canonical_object(&base_request("anchor")),
        &keys,
        RawTlsOptions {
            timeout: Duration::from_secs(4),
            ..RawTlsOptions::default()
        },
    );
    assert!(!ok.is_empty(), "expected anchor response");
    let bad = raw_tls_attempt(
        running.port,
        b"not json",
        &keys,
        RawTlsOptions {
            timeout: Duration::from_secs(3),
            ..RawTlsOptions::default()
        },
    );
    assert!(bad.is_empty());
    let idle = raw_tls_attempt(
        running.port,
        b"x",
        &keys,
        RawTlsOptions {
            terminate: true,
            timeout: Duration::from_secs(2),
            ..RawTlsOptions::default()
        },
    );
    assert!(idle.is_empty());
    let client = make_client(running.port, &keys, &running.public, |_| {});
    let receipt = client
        .anchor("broker-audit", 2, D1)
        .expect("anchor after slots");
    assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(2));
    running.stop();

    let dir2 = common::temp_dir();
    let limited = start_server(dir2.path(), &keys, |options| {
        options.max_connections = Some(1);
        options.request_timeout = Some(2.0);
    });
    let first = TcpStream::connect(("127.0.0.1", limited.port)).expect("dial first");
    thread::sleep(Duration::from_millis(50));
    let closed_quickly = || -> bool {
        let Ok(conn) = TcpStream::connect(("127.0.0.1", limited.port)) else {
            return true;
        };
        let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
        let mut buffer = [0u8; 1];
        match (&conn).read(&mut buffer) {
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
    assert!(closed_quickly(), "second connection was not closed");
    assert!(closed_quickly(), "third connection was not closed");
    drop(first);
    limited.stop();
}

#[test]
fn witness_transport_server_stop_idempotent_and_tls13() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let witness = Arc::new(new_witness(dir.path()));
    let server =
        WitnessTlsServer::new(witness, "127.0.0.1", 0, server_options(&keys)).expect("server");
    let error = server.port().expect_err("not started");
    assert!(error
        .message()
        .contains("witness TLS server is not started"));
    server.start().expect("start");
    let port = u16::try_from(server.port().expect("port")).expect("port");
    assert!(port > 0);
    let error = server.start().expect_err("already started");
    assert!(error
        .message()
        .contains("witness TLS server already started"));

    let tls12 = raw_handshake(
        port,
        Some(("client.pem", "client.key")),
        &keys,
        &[&rustls::version::TLS12],
        Duration::from_secs(3),
    );
    assert!(tls12.is_none(), "TLS 1.2 connection should be refused");

    let config = support::raw_client_config(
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
            support::raw_client_handshake(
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
    server.stop().expect("stop");
    server.stop().expect("second stop");
    let error = server.port().expect_err("not started after stop");
    assert!(error
        .message()
        .contains("witness TLS server is not started"));
    server.start().expect("restart");
    assert!(server.port().expect("restart port") > 0);
    server.stop().expect("final stop");
}

#[test]
fn witness_transport_per_caller_stream_grants() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let running = start_server(dir.path(), &keys, |options| {
        let mut map = BTreeMap::new();
        map.insert("app-a".to_owned(), vec!["other-stream".to_owned()]);
        options.stream_grants = Some(map);
    });
    let client = make_client(running.port, &keys, &running.public, |_| {});
    let error = client
        .anchor("broker-audit", 1, D1)
        .expect_err("grant refusal");
    assert!(error.message().contains("witness refused request"));
    let error = client
        .checkpoint("broker-audit")
        .expect_err("checkpoint grant refusal");
    assert!(error.message().contains("witness refused request"));
    let receipt = client.anchor("other-stream", 1, D1).expect("other stream");
    assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(1));
}

#[test]
fn witness_transport_decode_rejects_duplicate_and_oversized() {
    let schema = "bubble-production-witness-rpc-v1";
    assert!(decode_witness_response(
        format!("{{\"schema\":\"{schema}\",\"schema\":\"{schema}\",\"ok\":true,\"receipt\":null}}")
            .as_bytes()
    )
    .is_err());
    let oversized = format!(
        "{{\"schema\":\"{schema}\",\"ok\":true,\"receipt\":null}}{}",
        " ".repeat(40000)
    );
    let error = decode_witness_response(oversized.as_bytes()).expect_err("too large");
    assert!(error.message().contains("witness response is too large"));
}
