// SPDX-License-Identifier: Apache-2.0
//! Broker client, transport and response-binding tests ported from
//! `broker_test.go` and the Python/TypeScript broker client suites.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use algovoi_bubble_production::broker_client::{
    decode_client_response, BrokerClient, BrokerClientOptions, BrokerRequestOptions,
    BrokerTransport, DirectTransport, UnixTransport, UnixTransportOptions,
    MAX_BROKER_RESPONSE_BYTES,
};
use algovoi_bubble_production::broker_service::{
    key_fingerprint, BrokerAuditEntry, BrokerAuditSink, BrokerEngine, BrokerEngineOptions,
    BrokerError, CallerPolicy, BROKER_PROTOCOL, SIGN_ALGORITHM,
};
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::production_common::{
    payload_digest, sign_payload, verify_signed_statement, HybridKeyPair, SignOptions,
    VerifyOptions,
};
use algovoi_bubble_production::signer_adapter::{SignerProvider, SoftwareSigner};
use common::temp_dir;

const NOW: i64 = 1_700_000_000;

struct MemoryAudit;

impl BrokerAuditSink for MemoryAudit {
    fn append(&self, _entry: BrokerAuditEntry) -> Result<Object, BrokerError> {
        Ok(Object::new())
    }
}

fn keypair(classical: u8, pqc: u8) -> HybridKeyPair {
    HybridKeyPair::from_private_seeds(&[classical; 32], &[pqc; 32]).expect("deterministic keypair")
}

fn fixed_nonce(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn nonce_generator() -> Arc<dyn Fn() -> String + Send + Sync> {
    let counter = Arc::new(AtomicU8::new(1));
    Arc::new(move || format!("{:02x}", counter.fetch_add(1, Ordering::SeqCst)).repeat(32))
}

struct BrokerFixture {
    _temp: common::TempDir,
    broker: HybridKeyPair,
    caller: HybridKeyPair,
    signer: HybridKeyPair,
    engine: Arc<BrokerEngine>,
}

fn broker_fixture() -> BrokerFixture {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let signer = keypair(5, 6);
    let audit = Arc::new(MemoryAudit);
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
    let engine = BrokerEngine::new(
        &broker,
        vec![policy],
        BrokerEngineOptions {
            audit: Some(audit as Arc<dyn BrokerAuditSink>),
            state_path: temp.join("state.json"),
            signers,
            clock: Some(Arc::new(|| NOW)),
            ..BrokerEngineOptions::default()
        },
    )
    .expect("engine");
    BrokerFixture {
        _temp: temp,
        broker,
        caller,
        signer,
        engine: Arc::new(engine),
    }
}

fn base_options(fixture: &BrokerFixture) -> BrokerClientOptions {
    BrokerClientOptions {
        caller_id: "app-a".to_owned(),
        caller_keypair: fixture.caller.clone(),
        broker_public: fixture.broker.public().clone(),
        pinned_fingerprint: key_fingerprint(fixture.broker.public()),
        transport: Some(Arc::new(DirectTransport::new(Arc::clone(&fixture.engine)))),
        endpoint: None,
        clock: Some(Arc::new(|| NOW)),
        nonce_factory: Some(nonce_generator()),
    }
}

fn direct_client(fixture: &BrokerFixture) -> BrokerClient {
    BrokerClient::new(base_options(fixture)).expect("direct client")
}

fn client_with_transport(
    fixture: &BrokerFixture,
    transport: Arc<dyn BrokerTransport>,
) -> BrokerClient {
    let mut options = base_options(fixture);
    options.transport = Some(transport);
    BrokerClient::new(options).expect("client")
}

fn health_options() -> BrokerRequestOptions {
    BrokerRequestOptions {
        key_id: "key-1".to_owned(),
        body: Object::new(),
        algorithm: None,
    }
}

struct StaticTransport {
    response: Object,
}

impl BrokerTransport for StaticTransport {
    fn exchange(&self, _request: &Object) -> Result<Object, BrokerError> {
        Ok(self.response.clone())
    }
}

type Mutator = Box<dyn Fn(&mut Object) + Send + Sync>;

struct ResponderTransport {
    key: HybridKeyPair,
    mutate: Option<Mutator>,
}

impl BrokerTransport for ResponderTransport {
    fn exchange(&self, request: &Object) -> Result<Object, BrokerError> {
        let request_payload = request
            .get("payload")
            .and_then(Value::as_object)
            .expect("request payload");
        let digest = payload_digest(request_payload).expect("request digest");
        let mut payload = Object::new();
        payload.insert(
            "protocol".to_owned(),
            Value::Str(BROKER_PROTOCOL.to_owned()),
        );
        payload.insert("broker_version".to_owned(), Value::Str("0.1.0".to_owned()));
        payload.insert("request_digest".to_owned(), Value::Str(digest));
        payload.insert("ok".to_owned(), Value::Bool(true));
        payload.insert("result".to_owned(), Value::Object(Object::new()));
        payload.insert("error".to_owned(), Value::Str(String::new()));
        payload.insert("created_at".to_owned(), Value::Int(NOW));
        if let Some(mutate) = &self.mutate {
            mutate(&mut payload);
        }
        sign_payload(
            &self.key,
            &payload,
            &SignOptions {
                era: 0,
                suite_id: None,
            },
        )
        .map_err(|_| BrokerError::client("responder signing failed"))
    }
}

struct ErrorTransport {
    error: BrokerError,
}

impl BrokerTransport for ErrorTransport {
    fn exchange(&self, _request: &Object) -> Result<Object, BrokerError> {
        Err(self.error.clone())
    }
}

fn auth_message(fixture: &BrokerFixture, transport: Arc<dyn BrokerTransport>) -> String {
    let client = client_with_transport(fixture, transport);
    match client.request("health", health_options()) {
        Err(BrokerError::Auth(message)) => message,
        other => panic!("expected BrokerAuthError, got {other:?}"),
    }
}

#[test]
fn fingerprint_is_stable_and_key_bound() {
    let broker = keypair(1, 2);
    let other = keypair(7, 8);
    let fingerprint = key_fingerprint(broker.public());
    assert_eq!(fingerprint, key_fingerprint(broker.public()));
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_ne!(fingerprint, key_fingerprint(other.public()));
}

#[test]
fn client_construction_validation() {
    let fixture = broker_fixture();
    let error = |options: BrokerClientOptions| {
        BrokerClient::new(options)
            .expect_err("client refusal")
            .message()
            .to_owned()
    };

    let mut options = base_options(&fixture);
    options.caller_id = "bad caller".to_owned();
    assert_eq!(error(options), "caller_id must be a bounded token");

    let mut options = base_options(&fixture);
    options.pinned_fingerprint = "xyz".to_owned();
    assert_eq!(
        error(options),
        "pinned fingerprint must be 64 lowercase hex"
    );

    let mut options = base_options(&fixture);
    options.pinned_fingerprint = fixed_nonce(0xab).to_uppercase();
    assert_eq!(
        error(options),
        "pinned fingerprint must be 64 lowercase hex"
    );

    let mut options = base_options(&fixture);
    options.pinned_fingerprint = key_fingerprint(keypair(9, 10).public());
    assert_eq!(error(options), "pinned broker key fingerprint mismatch");

    let mut options = base_options(&fixture);
    options.transport = None;
    assert_eq!(
        error(options),
        "a unix:// endpoint or transport is required"
    );

    let mut options = base_options(&fixture);
    options.transport = None;
    options.endpoint = Some("http://localhost/broker".to_owned());
    assert_eq!(
        error(options),
        "a unix:// endpoint or transport is required"
    );

    // A transport takes precedence over any endpoint.
    let mut options = base_options(&fixture);
    options.endpoint = Some("not-a-unix-endpoint".to_owned());
    let client = BrokerClient::new(options).expect("transport wins");
    assert_eq!(client.caller_id(), "app-a");
    assert_eq!(
        client.pinned_fingerprint(),
        key_fingerprint(fixture.broker.public())
    );

    // A unix:// endpoint builds a transport on Unix and fails closed on
    // Windows.
    let mut options = base_options(&fixture);
    options.transport = None;
    options.endpoint = Some(format!(
        "unix://{}",
        fixture._temp.join("broker.sock").display()
    ));
    #[cfg(unix)]
    {
        let client = BrokerClient::new(options).expect("unix endpoint transport");
        assert_eq!(client.caller_id(), "app-a");
    }
    #[cfg(not(unix))]
    {
        assert_eq!(error(options), "AF_UNIX is unavailable on this platform");
    }
}

#[test]
fn direct_transport_round_trips_all_operations() {
    let fixture = broker_fixture();
    let client = direct_client(&fixture);

    let health = client.request("health", health_options()).expect("health");
    assert_eq!(health.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        health
            .get("result")
            .and_then(Value::as_object)
            .and_then(|result| result.get("status"))
            .and_then(Value::as_str),
        Some("ok")
    );
    assert_eq!(
        health.get("broker_version").and_then(Value::as_str),
        Some("0.1.0")
    );

    let public_key = client
        .request("public_key", health_options())
        .expect("public_key");
    assert_eq!(public_key.get("ok").and_then(Value::as_bool), Some(true));
    let result = public_key
        .get("result")
        .and_then(Value::as_object)
        .expect("result");
    assert_eq!(result.get("key_id").and_then(Value::as_str), Some("key-1"));
    assert_eq!(
        result.get("public_key").and_then(Value::as_object),
        Some(&fixture.signer.public().to_dict())
    );

    let sign_body = {
        let mut map = Object::new();
        map.insert("message_hex".to_owned(), Value::Str("0102".to_owned()));
        map
    };
    let signed_response = client
        .request(
            "sign",
            BrokerRequestOptions {
                key_id: "key-1".to_owned(),
                body: sign_body,
                algorithm: None,
            },
        )
        .expect("sign response");
    assert_eq!(
        signed_response.get("ok").and_then(Value::as_bool),
        Some(true)
    );
    let statement = signed_response
        .get("result")
        .and_then(Value::as_object)
        .and_then(|result| result.get("statement"))
        .and_then(Value::as_object)
        .expect("signed statement");
    assert!(verify_signed_statement(
        statement,
        fixture.signer.public(),
        &VerifyOptions {
            expected_suite: None,
            expected_era: 0,
        }
    ));

    // A broker refusal is a signed payload with ok=false, not a transport
    // error.
    let refused = client
        .request(
            "sign",
            BrokerRequestOptions {
                key_id: "key-1".to_owned(),
                body: {
                    let mut map = Object::new();
                    map.insert("message_hex".to_owned(), Value::Str("zz".to_owned()));
                    map
                },
                algorithm: None,
            },
        )
        .expect("refusal payload");
    assert_eq!(refused.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        refused.get("error").and_then(Value::as_str),
        Some("invalid sign body")
    );

    let unknown_key = client
        .request(
            "public_key",
            BrokerRequestOptions {
                key_id: "missing".to_owned(),
                body: Object::new(),
                algorithm: None,
            },
        )
        .expect("refusal payload");
    assert_eq!(unknown_key.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        unknown_key.get("error").and_then(Value::as_str),
        Some("unknown key")
    );
}

#[test]
fn client_request_argument_validation() {
    let fixture = broker_fixture();
    let client = direct_client(&fixture);
    let error = |result: Result<Object, BrokerError>| {
        result.expect_err("client error").message().to_owned()
    };
    assert_eq!(
        error(client.request("bad op", health_options())),
        "operation must be a bounded token"
    );
    assert_eq!(
        error(client.request(
            "health",
            BrokerRequestOptions {
                key_id: "bad key".to_owned(),
                body: Object::new(),
                algorithm: None,
            },
        )),
        "key_id must be a bounded token"
    );
    assert_eq!(
        error(client.request(
            "health",
            BrokerRequestOptions {
                key_id: "key-1".to_owned(),
                body: Object::new(),
                algorithm: Some("bad alg".to_owned()),
            },
        )),
        "algorithm must be a bounded token"
    );
    let mut big_body = Object::new();
    big_body.insert("blob".to_owned(), Value::Str("a".repeat(33_000)));
    assert_eq!(
        error(client.request(
            "health",
            BrokerRequestOptions {
                key_id: "key-1".to_owned(),
                body: big_body,
                algorithm: None,
            },
        )),
        "body is too large"
    );

    let mut options = base_options(&fixture);
    options.nonce_factory = Some(Arc::new(|| "not-a-nonce".to_owned()));
    let bad_nonce = BrokerClient::new(options).expect("client");
    assert_eq!(
        error(bad_nonce.request("health", health_options())),
        "nonce must be 64 lowercase hex"
    );
    let mut options = base_options(&fixture);
    options.nonce_factory = Some(Arc::new(|| fixed_nonce(0xab).to_uppercase()));
    let upper_nonce = BrokerClient::new(options).expect("client");
    assert_eq!(
        error(upper_nonce.request("health", health_options())),
        "nonce must be 64 lowercase hex"
    );
}

#[test]
fn client_accepts_valid_signed_response_from_custom_transport() {
    let fixture = broker_fixture();
    let transport = Arc::new(ResponderTransport {
        key: fixture.broker.clone(),
        mutate: None,
    });
    let client = client_with_transport(&fixture, transport);
    let response = client
        .request("health", health_options())
        .expect("response");
    assert_eq!(response.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        response.get("protocol").and_then(Value::as_str),
        Some(BROKER_PROTOCOL)
    );
}

#[test]
fn client_rejects_rogue_misdirecting_and_malformed_responses() {
    let fixture = broker_fixture();

    // Signed by a key other than the pinned broker key.
    let rogue = ResponderTransport {
        key: keypair(9, 10),
        mutate: None,
    };
    assert_eq!(
        auth_message(&fixture, Arc::new(rogue)),
        "broker response signature is invalid"
    );

    // Missing statement keys fails before signature verification.
    let shape = StaticTransport {
        response: Object::new(),
    };
    assert_eq!(
        auth_message(&fixture, Arc::new(shape)),
        "broker response has an unexpected shape"
    );

    let cases: Vec<(Option<Mutator>, &str)> = vec![
        (
            Some(Box::new(|payload| {
                payload.insert("request_digest".to_owned(), Value::Str("00".repeat(32)));
            })),
            "broker response does not bind this request",
        ),
        (
            Some(Box::new(|payload| {
                payload.insert(
                    "protocol".to_owned(),
                    Value::Str("other-protocol".to_owned()),
                );
            })),
            "broker response protocol mismatch",
        ),
        (
            Some(Box::new(|payload| {
                payload.insert("ok".to_owned(), Value::Str("yes".to_owned()));
            })),
            "broker response ok is not boolean",
        ),
        (
            Some(Box::new(|payload| {
                payload.insert("result".to_owned(), Value::Str("not an object".to_owned()));
            })),
            "broker response result is not an object",
        ),
        (
            Some(Box::new(|payload| {
                payload.insert("error".to_owned(), Value::Int(1));
            })),
            "broker response error is not a string",
        ),
        (
            Some(Box::new(|payload| {
                payload.insert("created_at".to_owned(), Value::Str("now".to_owned()));
            })),
            "broker response timestamp is invalid",
        ),
        (
            Some(Box::new(|payload| {
                payload.remove("created_at");
            })),
            "broker response payload has an unexpected shape",
        ),
        (
            Some(Box::new(|payload| {
                payload.insert("extra".to_owned(), Value::Int(1));
            })),
            "broker response payload has an unexpected shape",
        ),
    ];
    for (mutate, expected) in cases {
        let transport = ResponderTransport {
            key: fixture.broker.clone(),
            mutate,
        };
        assert_eq!(
            auth_message(&fixture, Arc::new(transport)),
            expected,
            "unexpected message for {expected}"
        );
    }
}

#[test]
fn client_transport_error_mapping() {
    let fixture = broker_fixture();
    let error = |transport_error: BrokerError| {
        let client = client_with_transport(
            &fixture,
            Arc::new(ErrorTransport {
                error: transport_error,
            }),
        );
        client
            .request("health", health_options())
            .expect_err("transport error")
    };
    assert_eq!(
        error(BrokerError::client("custom client failure")),
        BrokerError::Client("custom client failure".to_owned())
    );
    assert_eq!(
        error(BrokerError::auth("custom auth failure")),
        BrokerError::Auth("custom auth failure".to_owned())
    );
    assert_eq!(
        error(BrokerError::base("broker failure")),
        BrokerError::Client("broker transport failed".to_owned())
    );
    assert_eq!(
        error(BrokerError::state("state failure")),
        BrokerError::Client("broker transport failed".to_owned())
    );
    assert_eq!(
        error(BrokerError::policy("policy failure")),
        BrokerError::Client("broker transport failed".to_owned())
    );
}

#[test]
fn response_decoder_messages() {
    assert_eq!(
        decode_client_response(&vec![b'a'; MAX_BROKER_RESPONSE_BYTES + 1]).expect_err("too large"),
        BrokerError::Auth("broker response is too large".to_owned())
    );
    assert_eq!(
        decode_client_response(b"").expect_err("empty"),
        BrokerError::Auth("broker returned no response".to_owned())
    );
    assert_eq!(
        decode_client_response(b"\n").expect_err("newline only"),
        BrokerError::Auth("broker returned no response".to_owned())
    );
    assert_eq!(
        decode_client_response(&[0xff, b'\n']).expect_err("invalid utf8"),
        BrokerError::Auth("broker response is not JSON".to_owned())
    );
    assert_eq!(
        decode_client_response(b"not json\n").expect_err("bad json"),
        BrokerError::Auth("broker response is not JSON".to_owned())
    );
    assert_eq!(
        decode_client_response(b"[]\n").expect_err("array"),
        BrokerError::Auth("broker response is not an object".to_owned())
    );
    assert_eq!(
        decode_client_response(b"{\"a\":1} trailing\n").expect_err("trailing"),
        BrokerError::Auth("broker response is not JSON".to_owned())
    );
    let parsed = decode_client_response(b"{\"a\":1}\ntrailing").expect("first line");
    assert_eq!(parsed.get("a"), Some(&Value::Int(1)));
    let parsed = decode_client_response(b"{\"a\":1}").expect("no newline");
    assert_eq!(parsed.get("a"), Some(&Value::Int(1)));
    assert_eq!(
        decode_client_response(b"{}\n").expect("empty object"),
        Object::new()
    );
}

#[cfg(unix)]
#[test]
fn unix_transport_timeout_validation() {
    let temp = temp_dir();
    let path = temp.join("broker.sock");
    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let error = UnixTransport::new(&path, UnixTransportOptions { timeout: Some(bad) })
            .expect_err("bad timeout");
        assert!(error.is_client());
        assert_eq!(error.message(), "timeout must be a positive finite number");
    }
    assert!(UnixTransport::new(&path, UnixTransportOptions { timeout: Some(1.5) },).is_ok());
    let error = UnixTransport::new(
        &path,
        UnixTransportOptions {
            timeout: Some(1e30),
        },
    )
    .expect_err("huge timeout");
    assert!(error.is_client());
    assert_eq!(error.message(), "timeout must not exceed 31536000 seconds");
    assert!(UnixTransport::new(&path, UnixTransportOptions::default()).is_ok());

    // Connecting to a missing socket maps to the generic client transport
    // error.
    let transport = UnixTransport::new(&path, UnixTransportOptions::default()).expect("transport");
    let fixture = broker_fixture();
    let client = client_with_transport(&fixture, Arc::new(transport));
    assert_eq!(
        client
            .request("health", health_options())
            .expect_err("connect fail"),
        BrokerError::Client("broker transport failed".to_owned())
    );
}

#[cfg(not(unix))]
#[test]
fn unix_transport_refuses_on_windows() {
    let temp = temp_dir();
    let error = UnixTransport::new(
        temp.join("broker.sock"),
        UnixTransportOptions { timeout: Some(0.0) },
    )
    .expect_err("AF_UNIX unavailable");
    assert!(error.is_client());
    assert_eq!(error.message(), "AF_UNIX is unavailable on this platform");
}
