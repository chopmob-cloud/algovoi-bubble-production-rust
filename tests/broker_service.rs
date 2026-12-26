// SPDX-License-Identifier: Apache-2.0
//! Broker engine, state and Unix-socket service integration tests ported from
//! `broker_test.go` and the Python/TypeScript broker test suites.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use algovoi_bubble_production::broker_service::{
    broker_current_uid, broker_path_owned_by_current_user, broker_peer_credentials_supported,
    broker_socket_platform_error, has_exact_keys, is_hex64, is_valid_token, key_fingerprint,
    parse_allowed_uids, parse_json_value, BrokerAuditEntry, BrokerAuditSink, BrokerCeremonyHandler,
    BrokerEngine, BrokerEngineOptions, BrokerError, BrokerState, BrokerStateCheckArgs,
    BrokerTLSRequestHandler, BrokerUnixServer, BrokerUnixServerOptions, CallerPolicy,
    BROKER_PROTOCOL, BROKER_VERSION, SIGN_ALGORITHM,
};
use algovoi_bubble_production::core::canon::{canonical_bytes, Object, Value};
use algovoi_bubble_production::core::era_kdf::sha256_hex;
use algovoi_bubble_production::production_common::{
    payload_digest, sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey,
    SignOptions, VerifyOptions,
};
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use algovoi_bubble_production::signer_adapter::{
    KeyRef, SignerAdapterError, SignerProvider, SoftwareSigner,
};
use common::temp_dir;

const NOW: i64 = 1_700_000_000;

#[derive(Default)]
struct MemoryAudit {
    entries: Mutex<Vec<BrokerAuditEntry>>,
    fail: AtomicBool,
}

impl MemoryAudit {
    fn entries(&self) -> Vec<BrokerAuditEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }
}

impl BrokerAuditSink for MemoryAudit {
    fn append(&self, entry: BrokerAuditEntry) -> Result<Object, BrokerError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(BrokerError::base("audit sink unavailable"));
        }
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .push(entry);
        Ok(Object::new())
    }
}

fn keypair(classical: u8, pqc: u8) -> HybridKeyPair {
    HybridKeyPair::from_private_seeds(&[classical; 32], &[pqc; 32]).expect("deterministic keypair")
}

fn nonce(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn default_callers(caller: &HybridKeyPair) -> Vec<CallerPolicy> {
    vec![CallerPolicy::new(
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
    .expect("valid caller policy")]
}

fn default_signers(signer_keypair: &HybridKeyPair) -> BTreeMap<String, Arc<dyn SignerProvider>> {
    let signer = SoftwareSigner::new("key-1", signer_keypair).expect("software signer");
    let mut signers: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
    signers.insert("key-1".to_owned(), Arc::new(signer));
    signers
}

fn engine_with(
    state_path: &std::path::Path,
    audit: Arc<MemoryAudit>,
    callers: Vec<CallerPolicy>,
    signers: BTreeMap<String, Arc<dyn SignerProvider>>,
    rate_limit: Option<i64>,
    ceremony_handler: Option<Arc<dyn BrokerCeremonyHandler>>,
) -> Result<Arc<BrokerEngine>, BrokerError> {
    let broker = keypair(1, 2);
    BrokerEngine::new(
        &broker,
        callers,
        BrokerEngineOptions {
            audit: Some(audit),
            state_path: state_path.to_path_buf(),
            signers,
            ceremony_handler,
            rate_limit,
            clock: Some(Arc::new(|| NOW)),
            ..BrokerEngineOptions::default()
        },
    )
    .map(Arc::new)
}

struct Fixture {
    temp: common::TempDir,
    broker: HybridKeyPair,
    caller: HybridKeyPair,
    signer: HybridKeyPair,
    audit: Arc<MemoryAudit>,
    engine: Arc<BrokerEngine>,
}

fn fixture() -> Fixture {
    fixture_with(None, None)
}

fn fixture_with(
    rate_limit: Option<i64>,
    ceremony_handler: Option<Arc<dyn BrokerCeremonyHandler>>,
) -> Fixture {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let signer = keypair(5, 6);
    let audit = Arc::new(MemoryAudit::default());
    let callers = default_callers(&caller);
    let signers = default_signers(&signer);
    let engine = BrokerEngine::new(
        &broker,
        callers,
        BrokerEngineOptions {
            audit: Some(Arc::clone(&audit) as Arc<dyn BrokerAuditSink>),
            state_path: temp.join("state.json"),
            signers,
            ceremony_handler,
            rate_limit,
            clock: Some(Arc::new(|| NOW)),
            ..BrokerEngineOptions::default()
        },
    )
    .expect("engine");
    Fixture {
        temp,
        broker,
        caller,
        signer,
        audit,
        engine: Arc::new(engine),
    }
}

#[allow(clippy::too_many_arguments)]
fn payload_object(
    caller_id: &str,
    operation: &str,
    key_id: &str,
    algorithm: &str,
    nonce: &str,
    created_at: Value,
    body: Value,
    body_digest: &str,
) -> Object {
    let mut payload = Object::new();
    payload.insert(
        "protocol".to_owned(),
        Value::Str(BROKER_PROTOCOL.to_owned()),
    );
    payload.insert("caller_id".to_owned(), Value::Str(caller_id.to_owned()));
    payload.insert("operation".to_owned(), Value::Str(operation.to_owned()));
    payload.insert("key_id".to_owned(), Value::Str(key_id.to_owned()));
    payload.insert("algorithm".to_owned(), Value::Str(algorithm.to_owned()));
    payload.insert("nonce".to_owned(), Value::Str(nonce.to_owned()));
    payload.insert("created_at".to_owned(), created_at);
    payload.insert("body".to_owned(), body);
    payload.insert("body_digest".to_owned(), Value::Str(body_digest.to_owned()));
    payload
}

fn sign_request(caller: &HybridKeyPair, payload: &Object) -> Object {
    sign_payload(
        caller,
        payload,
        &SignOptions {
            era: 0,
            suite_id: None,
        },
    )
    .expect("sign request")
}

fn body_digest(body: &Object) -> String {
    let bytes = canonical_bytes(&Value::Object(body.clone())).expect("canonical body");
    sha256_hex(&bytes)
}

fn request(
    caller: &HybridKeyPair,
    caller_id: &str,
    operation: &str,
    key_id: &str,
    nonce_value: &str,
    created_at: i64,
    body: Object,
) -> Object {
    let payload = payload_object(
        caller_id,
        operation,
        key_id,
        SIGN_ALGORITHM,
        nonce_value,
        Value::Int(created_at),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    sign_request(caller, &payload)
}

fn response_payload(statement: &Object, broker: &HybridKeyPair) -> Object {
    assert!(
        verify_signed_statement(
            statement,
            broker.public(),
            &VerifyOptions {
                expected_suite: None,
                expected_era: 0,
            },
        ),
        "broker response signature must verify"
    );
    statement
        .get("payload")
        .and_then(Value::as_object)
        .expect("response payload")
        .clone()
}

fn response_result(payload: &Object) -> Object {
    payload
        .get("result")
        .and_then(Value::as_object)
        .expect("result object")
        .clone()
}

fn request_digest_of(request: &Object) -> String {
    let payload = request
        .get("payload")
        .and_then(Value::as_object)
        .expect("request payload");
    payload_digest(payload).expect("request digest")
}

fn expect_refusal(fixture: &Fixture, statement: &Object, reason: &str) {
    let payload = response_payload(statement, &fixture.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some(reason),
        "unexpected refusal reason"
    );
    assert_eq!(
        payload.get("protocol").and_then(Value::as_str),
        Some(BROKER_PROTOCOL)
    );
    assert_eq!(
        payload.get("broker_version").and_then(Value::as_str),
        Some(BROKER_VERSION)
    );
    assert!(matches!(payload.get("result"), Some(Value::Object(map)) if map.is_empty()));
    let audit = fixture.audit.entries();
    let last = audit.last().expect("refusal audit entry");
    assert_eq!(last.record_type, "policy_refusal");
    assert_eq!(last.outcome, "refused");
}

#[test]
fn token_and_hex_helpers() {
    assert!(is_valid_token("key-1"));
    assert!(is_valid_token("app_a.b:c-1"));
    assert!(!is_valid_token(""));
    assert!(!is_valid_token("-key"));
    assert!(!is_valid_token(&"a".repeat(65)));
    assert!(is_hex64(&nonce(0xab)));
    assert!(!is_hex64(&"AB".repeat(32)));
    assert!(!is_hex64("abc"));
    assert_eq!(parse_allowed_uids(&Value::Null).expect("null"), None);
    let allowed =
        parse_allowed_uids(&parse_json_value("{\"1001\":true,\"1002\":false}").expect("json"))
            .expect("allowed uids")
            .expect("set");
    assert_eq!(allowed, BTreeSet::from([1001]));
    let list = parse_allowed_uids(&parse_json_value("[7, 8]").expect("json"))
        .expect("list")
        .expect("set");
    assert_eq!(list, BTreeSet::from([7, 8]));
    assert!(matches!(
        parse_allowed_uids(&Value::Str("1000".to_owned())),
        Err(BrokerError::Policy(_))
    ));
}

#[test]
fn caller_policy_validation_messages() {
    let caller = keypair(3, 4);
    let public = caller.public().clone();
    let ok_ops = vec!["health".to_owned()];
    let ok_algs = vec![SIGN_ALGORITHM.to_owned()];
    let err = |result: Result<CallerPolicy, BrokerError>| {
        result.expect_err("policy refusal").message().to_owned()
    };
    assert_eq!(
        err(CallerPolicy::new(
            "bad caller",
            public.clone(),
            ok_ops.clone(),
            ok_algs.clone(),
            vec![]
        )),
        "caller_id must be a bounded token"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            vec![],
            ok_algs.clone(),
            vec![]
        )),
        "operations must be a non-empty tuple"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            vec!["bad op".to_owned()],
            ok_algs.clone(),
            vec![]
        )),
        "operations must be a bounded token"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            vec!["health".to_owned(), "health".to_owned()],
            ok_algs.clone(),
            vec![],
        )),
        "operations must be unique"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            vec!["rotate".to_owned()],
            ok_algs.clone(),
            vec![]
        )),
        "unsupported caller operation: rotate"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            ok_ops.clone(),
            vec![],
            vec![]
        )),
        "algorithms must be a non-empty tuple"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            ok_ops.clone(),
            vec![SIGN_ALGORITHM.to_owned(), SIGN_ALGORITHM.to_owned()],
            vec![],
        )),
        "algorithms must be unique"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            ok_ops.clone(),
            ok_algs.clone(),
            vec!["bad key".to_owned()],
        )),
        "key_ids must be a bounded token"
    );
    assert_eq!(
        err(CallerPolicy::new(
            "app-a",
            public.clone(),
            ok_ops.clone(),
            ok_algs.clone(),
            vec!["key-1".to_owned(), "key-1".to_owned()],
        )),
        "key_ids must be unique"
    );
    let policy = CallerPolicy::new("app-a", public, ok_ops, ok_algs, vec![]).expect("valid");
    assert!(policy.key_ids.is_empty());
}

#[test]
fn engine_construction_validation() {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let callers = default_callers(&caller);
    let audit: Arc<dyn BrokerAuditSink> = Arc::new(MemoryAudit::default());
    let policy_error = |options: BrokerEngineOptions| {
        BrokerEngine::new(&broker, callers.clone(), options)
            .expect_err("policy error")
            .message()
            .to_owned()
    };
    assert_eq!(
        policy_error(BrokerEngineOptions {
            state_path: temp.join("state.json"),
            ..BrokerEngineOptions::default()
        }),
        "audit must be an AuditLog"
    );
    let base = || BrokerEngineOptions {
        audit: Some(Arc::clone(&audit)),
        state_path: temp.join("state.json"),
        ..BrokerEngineOptions::default()
    };
    let mut options = base();
    options.rate_limit = Some(0);
    assert_eq!(policy_error(options), "rate_limit must be a positive int");
    let mut options = base();
    options.rate_window = Some(-1);
    assert_eq!(policy_error(options), "rate_window must be a positive int");
    let mut options = base();
    options.max_clock_skew = Some(0);
    assert_eq!(
        policy_error(options),
        "max_clock_skew must be a positive int"
    );
    let mut options = base();
    options.nonce_ttl = Some(0);
    assert_eq!(policy_error(options), "nonce_ttl must be a positive int");
    let mut options = base();
    options.state_path = std::path::PathBuf::new();
    assert_eq!(policy_error(options), "state_path is required");
    let mut options = base();
    let mut bad_key_signers: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
    bad_key_signers.insert(
        "bad key".to_owned(),
        Arc::new(SoftwareSigner::new("key-1", &keypair(5, 6)).expect("signer")),
    );
    options.signers = bad_key_signers;
    assert_eq!(policy_error(options), "signer key_id is invalid");

    // Duplicate caller ids.
    let mut duplicate = callers.clone();
    duplicate.push(callers[0].clone());
    let error = BrokerEngine::new(
        &broker,
        duplicate,
        BrokerEngineOptions {
            audit: Some(Arc::clone(&audit)),
            state_path: temp.join("state.json"),
            ..BrokerEngineOptions::default()
        },
    )
    .expect_err("duplicate caller")
    .message()
    .to_owned();
    assert_eq!(error, "duplicate caller_id");

    // Signer bound to a different key id.
    let mut wrong_key_id: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
    wrong_key_id.insert(
        "key-1".to_owned(),
        Arc::new(SoftwareSigner::new("key-2", &keypair(5, 6)).expect("signer")),
    );
    let error = BrokerEngine::new(
        &broker,
        callers.clone(),
        BrokerEngineOptions {
            audit: Some(Arc::clone(&audit)),
            state_path: temp.join("state.json"),
            signers: wrong_key_id,
            ..BrokerEngineOptions::default()
        },
    )
    .expect_err("mismatched signer")
    .message()
    .to_owned();
    assert_eq!(error, "signer key reference key_id does not match");

    // Signer algorithm mismatch.
    let mismatched_algorithm =
        TestSigner::new("key-1", &keypair(5, 6), "bubble-production-v1", None);
    let mut signers: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
    signers.insert("key-1".to_owned(), Arc::new(mismatched_algorithm));
    let error = BrokerEngine::new(
        &broker,
        callers.clone(),
        BrokerEngineOptions {
            audit: Some(Arc::clone(&audit)),
            state_path: temp.join("state.json"),
            signers,
            ..BrokerEngineOptions::default()
        },
    )
    .expect_err("mismatched algorithm")
    .message()
    .to_owned();
    assert_eq!(error, "signer algorithm is not supported");

    // Signer trait key_id mismatch.
    let mismatched_key_id = TestSigner::new("key-1", &keypair(5, 6), SIGN_ALGORITHM, Some("other"));
    let mut signers: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
    signers.insert("key-1".to_owned(), Arc::new(mismatched_key_id));
    let error = BrokerEngine::new(
        &broker,
        callers,
        BrokerEngineOptions {
            audit: Some(audit),
            state_path: temp.join("state.json"),
            signers,
            ..BrokerEngineOptions::default()
        },
    )
    .expect_err("mismatched trait key id")
    .message()
    .to_owned();
    assert_eq!(error, "signer must match its key_id");
}

struct TestSigner {
    inner: SoftwareSigner,
    algorithm: &'static str,
    key_id: Option<&'static str>,
    healthy: bool,
    fail_sign: bool,
    bad_statement: bool,
}

impl TestSigner {
    fn new(
        key_id: &str,
        keypair: &HybridKeyPair,
        algorithm: &'static str,
        override_key_id: Option<&'static str>,
    ) -> Self {
        Self {
            inner: SoftwareSigner::new(key_id, keypair).expect("inner signer"),
            algorithm,
            key_id: override_key_id,
            healthy: true,
            fail_sign: false,
            bad_statement: false,
        }
    }
}

impl SignerProvider for TestSigner {
    fn algorithm_id(&self) -> &str {
        self.algorithm
    }

    fn key_id(&self) -> &str {
        self.key_id.unwrap_or_else(|| self.inner.key_id())
    }

    fn key_ref(&self) -> &KeyRef {
        self.inner.key_ref()
    }

    fn public(&self) -> &HybridPublicKey {
        self.inner.public()
    }

    fn health(&self) -> bool {
        self.healthy
    }

    fn sign(&self, message: &[u8]) -> Result<Object, SignerAdapterError> {
        if self.fail_sign {
            return Err(SignerAdapterError::new("signer failed"));
        }
        if self.bad_statement {
            return self.inner.sign(b"different-message");
        }
        self.inner.sign(message)
    }
}

#[test]
fn authorized_operations_append_audit_and_bind_responses() {
    let fixture = fixture();
    let request_health = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x01),
        NOW,
        Object::new(),
    );
    let digest = request_digest_of(&request_health);
    let statement = fixture
        .engine
        .handle_request_value(&Value::Object(request_health))
        .expect("health");
    let payload = response_payload(&statement, &fixture.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(payload.get("error").and_then(Value::as_str), Some(""));
    assert_eq!(
        payload.get("request_digest").and_then(Value::as_str),
        Some(digest.as_str())
    );
    let result = response_result(&payload);
    assert_eq!(result.get("status").and_then(Value::as_str), Some("ok"));
    assert_eq!(
        result.get("broker_version").and_then(Value::as_str),
        Some(BROKER_VERSION)
    );
    let audit = fixture.audit.entries();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].record_type, "capability_request");
    assert_eq!(audit[0].caller, "app-a");
    assert_eq!(audit[0].operation, "health");
    assert_eq!(audit[0].key_id, "key-1");
    assert_eq!(audit[0].algorithm, SIGN_ALGORITHM);
    assert_eq!(audit[0].request_digest, digest);
    assert_eq!(audit[0].outcome, "authorized");
    assert_eq!(audit[0].message_digest, "");

    let request_key = request(
        &fixture.caller,
        "app-a",
        "public_key",
        "key-1",
        &nonce(0x02),
        NOW,
        Object::new(),
    );
    let statement = fixture
        .engine
        .handle_request_value(&Value::Object(request_key))
        .expect("public_key");
    let payload = response_payload(&statement, &fixture.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(true));
    let result = response_result(&payload);
    assert_eq!(result.get("key_id").and_then(Value::as_str), Some("key-1"));
    assert_eq!(
        result.get("algorithm").and_then(Value::as_str),
        Some(SIGN_ALGORITHM)
    );
    assert_eq!(
        result.get("public_key").and_then(Value::as_object),
        Some(&fixture.signer.public().to_dict())
    );
    assert_eq!(
        fixture.audit.entries().last().expect("audit").record_type,
        "public_key"
    );

    let mut sign_body = Object::new();
    sign_body.insert("message_hex".to_owned(), Value::Str("0102".to_owned()));
    let request_sign = request(
        &fixture.caller,
        "app-a",
        "sign",
        "key-1",
        &nonce(0x03),
        NOW,
        sign_body,
    );
    let sign_request_digest = request_digest_of(&request_sign);
    let statement = fixture
        .engine
        .handle_request_value(&Value::Object(request_sign))
        .expect("sign");
    let payload = response_payload(&statement, &fixture.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(true));
    let result = response_result(&payload);
    assert_eq!(result.get("key_id").and_then(Value::as_str), Some("key-1"));
    let signed = result
        .get("statement")
        .and_then(Value::as_object)
        .expect("signed statement");
    assert!(verify_signed_statement(
        signed,
        fixture.signer.public(),
        &VerifyOptions {
            expected_suite: None,
            expected_era: 0,
        }
    ));
    let signed_payload = signed
        .get("payload")
        .and_then(Value::as_object)
        .expect("statement payload");
    assert_eq!(
        signed_payload.get("message_hex").and_then(Value::as_str),
        Some("0102")
    );
    let audit = fixture.audit.entries();
    let last = audit.last().expect("audit");
    assert_eq!(last.record_type, "sign");
    assert_eq!(last.outcome, "authorized");
    assert_eq!(last.message_digest, sha256_hex(&[1, 2]));
    assert_eq!(last.request_digest, sign_request_digest);
}

#[test]
fn malformed_and_bad_auth_refusals() {
    let fixture = fixture();

    // Non-object and missing/extra statement keys.
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Int(1))
            .expect("refusal"),
        "malformed request",
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(Object::new()))
            .expect("refusal"),
        "malformed request",
    );
    let mut extra_key = Object::new();
    extra_key.insert("payload".to_owned(), Value::Object(Object::new()));
    extra_key.insert("extra".to_owned(), Value::Int(1));
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(extra_key))
            .expect("refusal"),
        "malformed request",
    );

    let mut missing_payload = Object::new();
    for key in ["suite_id", "era", "classical_signature", "pqc_signature"] {
        missing_payload.insert(
            key.to_owned(),
            if key == "era" {
                Value::Int(0)
            } else {
                Value::Str(String::new())
            },
        );
    }
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(missing_payload))
            .expect("refusal"),
        "malformed request",
    );

    // Payload not an object.
    let mut not_object = Object::new();
    not_object.insert("payload".to_owned(), Value::Str("x".to_owned()));
    not_object.insert("suite_id".to_owned(), Value::Str(String::new()));
    not_object.insert("era".to_owned(), Value::Int(0));
    not_object.insert("classical_signature".to_owned(), Value::Str(String::new()));
    not_object.insert("pqc_signature".to_owned(), Value::Str(String::new()));
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(not_object))
            .expect("refusal"),
        "malformed request payload",
    );

    // Invalid caller token.
    let body = Object::new();
    let payload = payload_object(
        "bad caller",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x11),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload)))
            .expect("refusal"),
        "malformed request payload",
    );

    // Unknown caller (signed by that key).
    let payload = payload_object(
        "app-b",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x12),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload)))
            .expect("refusal"),
        "unknown caller",
    );

    // Invalid signature (signed by another key).
    let payload = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x13),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    let impostor = keypair(9, 10);
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&impostor, &payload)))
            .expect("refusal"),
        "invalid request signature",
    );

    // Extra payload key after a valid signature.
    let mut payload_extra = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x14),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    payload_extra.insert("extra".to_owned(), Value::Int(1));
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(
                &fixture.caller,
                &payload_extra,
            )))
            .expect("refusal"),
        "malformed request payload",
    );

    // Protocol mismatch.
    let mut payload_proto = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x15),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    payload_proto.insert(
        "protocol".to_owned(),
        Value::Str("bubble-production-broker-v0".to_owned()),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(
                &fixture.caller,
                &payload_proto,
            )))
            .expect("refusal"),
        "protocol mismatch",
    );

    // Operation not allowed by policy.
    let payload_op = payload_object(
        "app-a",
        "rotate",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x16),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload_op)))
            .expect("refusal"),
        "operation not allowed",
    );

    // Algorithm not allowed.
    let payload_alg = payload_object(
        "app-a",
        "health",
        "key-1",
        "bubble-production-v1",
        &nonce(0x17),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload_alg)))
            .expect("refusal"),
        "algorithm not allowed",
    );

    // Invalid key id token.
    let payload_key = payload_object(
        "app-a",
        "health",
        "bad key",
        SIGN_ALGORITHM,
        &nonce(0x18),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload_key)))
            .expect("refusal"),
        "invalid key id",
    );

    // Nonce shape.
    let payload_nonce = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        "not-a-nonce",
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(
                &fixture.caller,
                &payload_nonce,
            )))
            .expect("refusal"),
        "nonce must be 64 lowercase hex characters",
    );
}

#[test]
fn timestamp_body_digest_and_body_size_refusals() {
    let fixture = fixture();
    let body = Object::new();

    // Invalid timestamp type.
    let payload = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x21),
        Value::Str("1700000000".to_owned()),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload)))
            .expect("refusal"),
        "invalid request timestamp",
    );

    // Stale timestamp one second past skew.
    let stale = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x22),
        NOW - 61,
        body.clone(),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(stale))
            .expect("refusal"),
        "stale request",
    );

    // Boundary skew is accepted (nonce consumed).
    let boundary = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x23),
        NOW - 60,
        body.clone(),
    );
    let statement = fixture
        .engine
        .handle_request_value(&Value::Object(boundary))
        .expect("boundary request");
    assert_eq!(
        response_payload(&statement, &fixture.broker)
            .get("ok")
            .and_then(Value::as_bool),
        Some(true)
    );

    // Future skew also enforced.
    let future = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x24),
        NOW + 61,
        body.clone(),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(future))
            .expect("refusal"),
        "stale request",
    );

    // Body not an object.
    let payload = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x25),
        Value::Int(NOW),
        Value::Array(vec![Value::Int(1)]),
        &sha256_hex(b"[1]"),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload)))
            .expect("refusal"),
        "request body must be an object",
    );

    // Body digest mismatch.
    let payload = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x26),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &nonce(0x00),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(&fixture.caller, &payload)))
            .expect("refusal"),
        "body digest mismatch",
    );

    // Non-string body digest is refused before comparison.
    let mut non_string_digest = payload_object(
        "app-a",
        "health",
        "key-1",
        SIGN_ALGORITHM,
        &nonce(0x28),
        Value::Int(NOW),
        Value::Object(body.clone()),
        &body_digest(&body),
    );
    non_string_digest.insert("body_digest".to_owned(), Value::Int(1));
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(sign_request(
                &fixture.caller,
                &non_string_digest,
            )))
            .expect("refusal"),
        "body digest mismatch",
    );

    // Body too large.
    let mut big_body = Object::new();
    big_body.insert("blob".to_owned(), Value::Str("a".repeat(33_000)));
    let big = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x27),
        NOW,
        big_body,
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(big))
            .expect("refusal"),
        "request body too large",
    );
}

#[test]
fn key_operation_and_sign_body_refusals() {
    let fixture = fixture();
    let body = Object::new();

    // Unknown key.
    let unknown = request(
        &fixture.caller,
        "app-a",
        "public_key",
        "missing",
        &nonce(0x31),
        NOW,
        body.clone(),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(unknown))
            .expect("refusal"),
        "unknown key",
    );

    // Key not allowed by policy.
    let temp = temp_dir();
    let caller = keypair(3, 4);
    let signer = keypair(5, 6);
    let audit = Arc::new(MemoryAudit::default());
    let policy = CallerPolicy::new(
        "app-a",
        caller.public().clone(),
        vec![
            "health".to_owned(),
            "public_key".to_owned(),
            "sign".to_owned(),
        ],
        vec![SIGN_ALGORITHM.to_owned()],
        vec![],
    )
    .expect("policy");
    let engine = engine_with(
        &temp.join("state.json"),
        Arc::clone(&audit),
        vec![policy],
        default_signers(&signer),
        None,
        None,
    )
    .expect("engine");
    let key_request = request(
        &caller,
        "app-a",
        "public_key",
        "key-1",
        &nonce(0x32),
        NOW,
        body.clone(),
    );
    let statement = engine
        .handle_request_value(&Value::Object(key_request))
        .expect("refusal");
    let payload = response_payload(&statement, &keypair(1, 2));
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("key not allowed")
    );

    // Sign body validation.
    for bad_body in [
        Object::new(),
        {
            let mut map = Object::new();
            map.insert("message_hex".to_owned(), Value::Str("".to_owned()));
            map
        },
        {
            let mut map = Object::new();
            map.insert("message_hex".to_owned(), Value::Str("a".to_owned()));
            map
        },
        {
            let mut map = Object::new();
            map.insert("message_hex".to_owned(), Value::Str("AB".to_owned()));
            map
        },
        {
            let mut map = Object::new();
            map.insert("message_hex".to_owned(), Value::Str("zz".to_owned()));
            map
        },
        {
            let mut map = Object::new();
            map.insert("message_hex".to_owned(), Value::Str("01".to_owned()));
            map.insert("extra".to_owned(), Value::Int(1));
            map
        },
    ] {
        let sign_req = request(
            &fixture.caller,
            "app-a",
            "sign",
            "key-1",
            &nonce(0x33),
            NOW,
            bad_body,
        );
        expect_refusal(
            &fixture,
            &fixture
                .engine
                .handle_request_value(&Value::Object(sign_req))
                .expect("refusal"),
            "invalid sign body",
        );
    }

    // Ceremony unavailable.
    let ceremony = request(
        &fixture.caller,
        "app-a",
        "ceremony",
        "key-1",
        &nonce(0x34),
        NOW,
        body,
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(ceremony))
            .expect("refusal"),
        "ceremony unavailable",
    );
}

#[test]
fn signer_failures_and_ceremony_handlers() {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let signer_pair = keypair(5, 6);
    let audit = Arc::new(MemoryAudit::default());
    let state_index = std::sync::atomic::AtomicUsize::new(0);

    let run_with_signer = |signer: TestSigner, operation: &str, body: Object| {
        let mut signers: BTreeMap<String, Arc<dyn SignerProvider>> = BTreeMap::new();
        signers.insert("key-1".to_owned(), Arc::new(signer));
        let index = state_index.fetch_add(1, Ordering::SeqCst);
        let engine = BrokerEngine::new(
            &broker,
            default_callers(&caller),
            BrokerEngineOptions {
                audit: Some(Arc::clone(&audit) as Arc<dyn BrokerAuditSink>),
                state_path: temp.join(format!("state-{index}.json")),
                signers,
                clock: Some(Arc::new(|| NOW)),
                ..BrokerEngineOptions::default()
            },
        )
        .expect("engine");
        let request = request(
            &caller,
            "app-a",
            operation,
            "key-1",
            &nonce(0x41),
            NOW,
            body,
        );
        response_payload(
            &engine
                .handle_request_value(&Value::Object(request))
                .expect("response"),
            &broker,
        )
    };

    let mut unhealthy = TestSigner::new("key-1", &signer_pair, SIGN_ALGORITHM, None);
    unhealthy.healthy = false;
    let payload = run_with_signer(unhealthy, "public_key", Object::new());
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("sign provider unavailable")
    );

    let mut failing = TestSigner::new("key-1", &signer_pair, SIGN_ALGORITHM, None);
    failing.fail_sign = true;
    let mut sign_body = Object::new();
    sign_body.insert("message_hex".to_owned(), Value::Str("0102".to_owned()));
    let payload = run_with_signer(failing, "sign", sign_body.clone());
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("sign provider failed")
    );

    let mut invalid = TestSigner::new("key-1", &signer_pair, SIGN_ALGORITHM, None);
    invalid.bad_statement = true;
    let payload = run_with_signer(invalid, "sign", sign_body);
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("sign provider returned invalid statement")
    );

    // Ceremony handlers.
    let handler_ok = Arc::new(|caller_id: &str, body: &Object| {
        let mut result = Object::new();
        result.insert("caller".to_owned(), Value::Str(caller_id.to_owned()));
        result.insert("body".to_owned(), Value::Object(body.clone()));
        Ok(Value::Object(result))
    });
    let fixture_ok = fixture_with(None, Some(handler_ok));
    let ceremony_body = {
        let mut map = Object::new();
        map.insert("step".to_owned(), Value::Str("begin".to_owned()));
        map
    };
    let request_ceremony = request(
        &fixture_ok.caller,
        "app-a",
        "ceremony",
        "key-1",
        &nonce(0x42),
        NOW,
        ceremony_body.clone(),
    );
    let statement = fixture_ok
        .engine
        .handle_request_value(&Value::Object(request_ceremony))
        .expect("ceremony");
    let payload = response_payload(&statement, &fixture_ok.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(true));
    let result = response_result(&payload);
    assert_eq!(result.get("caller").and_then(Value::as_str), Some("app-a"));
    assert_eq!(
        result.get("body").and_then(Value::as_object),
        Some(&ceremony_body)
    );
    assert_eq!(
        fixture_ok.audit.entries()[0].record_type,
        "ceremony_request"
    );

    let handler_invalid = Arc::new(|_: &str, _: &Object| Ok(Value::Str("bad".to_owned())));
    let fixture_invalid = fixture_with(None, Some(handler_invalid));
    let request_ceremony = request(
        &fixture_invalid.caller,
        "app-a",
        "ceremony",
        "key-1",
        &nonce(0x43),
        NOW,
        ceremony_body.clone(),
    );
    expect_refusal(
        &fixture_invalid,
        &fixture_invalid
            .engine
            .handle_request_value(&Value::Object(request_ceremony))
            .expect("refusal"),
        "ceremony result is invalid",
    );

    let handler_err = Arc::new(|_: &str, _: &Object| Err("nope".to_owned()));
    let fixture_err = fixture_with(None, Some(handler_err));
    let request_ceremony = request(
        &fixture_err.caller,
        "app-a",
        "ceremony",
        "key-1",
        &nonce(0x44),
        NOW,
        ceremony_body.clone(),
    );
    expect_refusal(
        &fixture_err,
        &fixture_err
            .engine
            .handle_request_value(&Value::Object(request_ceremony))
            .expect("refusal"),
        "ceremony refused",
    );

    let handler_panic: Arc<dyn BrokerCeremonyHandler + Send + Sync> =
        Arc::new(|_: &str, _: &Object| -> Result<Value, String> {
            panic!("ceremony handler panicked");
        });
    let fixture_panic = fixture_with(None, Some(handler_panic));
    let request_ceremony = request(
        &fixture_panic.caller,
        "app-a",
        "ceremony",
        "key-1",
        &nonce(0x45),
        NOW,
        ceremony_body,
    );
    let statement = fixture_panic
        .engine
        .handle_request_value(&Value::Object(request_ceremony))
        .expect("refusal");
    let payload = response_payload(&statement, &fixture_panic.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("ceremony refused")
    );
}

#[test]
fn audit_failure_blocks_authority_and_refusals() {
    let fixture = fixture();
    fixture.audit.set_fail(true);
    let health = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x51),
        NOW,
        Object::new(),
    );
    let error = fixture
        .engine
        .handle_request_value(&Value::Object(health))
        .expect_err("audit failure");
    assert_eq!(
        error,
        BrokerError::Base("audit sink unavailable".to_owned())
    );
    let error = fixture
        .engine
        .handle_request_value(&Value::Int(1))
        .expect_err("audit failure on refusal");
    assert_eq!(
        error,
        BrokerError::Base("audit sink unavailable".to_owned())
    );
}

#[test]
fn replay_nonce_and_rate_limit_refusals() {
    let fixture = fixture_with(Some(2), None);
    let first = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x61),
        NOW,
        Object::new(),
    );
    let statement = fixture
        .engine
        .handle_request_value(&Value::Object(first.clone()))
        .expect("first");
    assert_eq!(
        response_payload(&statement, &fixture.broker)
            .get("ok")
            .and_then(Value::as_bool),
        Some(true)
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(first))
            .expect("replay"),
        "replayed nonce",
    );
    assert_eq!(
        fixture.audit.entries().last().expect("audit").caller,
        "app-a"
    );

    let second = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x62),
        NOW,
        Object::new(),
    );
    let statement = fixture
        .engine
        .handle_request_value(&Value::Object(second))
        .expect("second");
    assert_eq!(
        response_payload(&statement, &fixture.broker)
            .get("ok")
            .and_then(Value::as_bool),
        Some(true)
    );
    let third = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x63),
        NOW,
        Object::new(),
    );
    expect_refusal(
        &fixture,
        &fixture
            .engine
            .handle_request_value(&Value::Object(third))
            .expect("rate"),
        "rate limit exceeded",
    );
    let audit = fixture.audit.entries();
    assert_eq!(audit.len(), 4);
    assert_eq!(audit[1].record_type, "policy_refusal");
    assert_eq!(audit[1].caller, "app-a");
    assert_eq!(audit[2].outcome, "authorized");
    assert_eq!(audit[3].record_type, "policy_refusal");
    assert_eq!(audit[3].outcome, "refused");
}

#[test]
fn engine_restart_preserves_replay_and_rate_state() {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let signer_pair = keypair(5, 6);
    let audit = Arc::new(MemoryAudit::default());
    let state_path = temp.join("state.json");
    let make_engine = |rate_limit: i64| -> Arc<BrokerEngine> {
        BrokerEngine::new(
            &broker,
            default_callers(&caller),
            BrokerEngineOptions {
                audit: Some(Arc::clone(&audit) as Arc<dyn BrokerAuditSink>),
                state_path: state_path.clone(),
                signers: default_signers(&signer_pair),
                rate_limit: Some(rate_limit),
                clock: Some(Arc::new(|| NOW)),
                ..BrokerEngineOptions::default()
            },
        )
        .expect("engine")
        .into()
    };
    let engine = make_engine(2);
    let first = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x11),
        NOW,
        Object::new(),
    );
    let first_response = engine.handle_request(&first).expect("first");
    assert_eq!(
        response_payload(&first_response, &broker)
            .get("ok")
            .and_then(Value::as_bool),
        Some(true)
    );
    let replay = engine.handle_request(&first).expect("replay");
    assert_eq!(
        response_payload(&replay, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("replayed nonce")
    );
    let second = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x22),
        NOW,
        Object::new(),
    );
    let second_response = engine.handle_request(&second).expect("second");
    assert_eq!(
        response_payload(&second_response, &broker)
            .get("ok")
            .and_then(Value::as_bool),
        Some(true)
    );
    let third = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x33),
        NOW,
        Object::new(),
    );
    let limited = engine.handle_request(&third).expect("limited");
    assert_eq!(
        response_payload(&limited, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("rate limit exceeded")
    );
    drop(engine);

    let engine2 = make_engine(10);
    let replay_after = engine2
        .handle_request(&first)
        .expect("replay after restart");
    assert_eq!(
        response_payload(&replay_after, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("replayed nonce")
    );
    drop(engine2);

    let engine3 = make_engine(2);
    let fourth = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x44),
        NOW,
        Object::new(),
    );
    let limited_after = engine3
        .handle_request(&fourth)
        .expect("limited after restart");
    assert_eq!(
        response_payload(&limited_after, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("rate limit exceeded")
    );
}

#[test]
fn refusals_increment_metrics() {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let signer_pair = keypair(5, 6);
    let audit = Arc::new(MemoryAudit::default());
    let metrics = Arc::new(ProductionMetrics::new());
    let engine = BrokerEngine::new(
        &broker,
        default_callers(&caller),
        BrokerEngineOptions {
            audit: Some(audit as Arc<dyn BrokerAuditSink>),
            state_path: temp.join("state.json"),
            signers: default_signers(&signer_pair),
            rate_limit: Some(1),
            clock: Some(Arc::new(|| NOW)),
            metrics: Some(Arc::clone(&metrics)),
            ..BrokerEngineOptions::default()
        },
    )
    .expect("engine");
    let malformed = engine
        .handle_request_value(&Value::Str("not-an-object".to_owned()))
        .expect("signed refusal");
    assert_eq!(
        response_payload(&malformed, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("malformed request")
    );
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("broker_refusals_total{reason=\"bad_policy\"} 1"),
        "missing bad_policy refusal: {rendered}"
    );

    let stale = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x51),
        NOW - 61,
        Object::new(),
    );
    let stale_response = engine.handle_request(&stale).expect("stale refusal");
    assert_eq!(
        response_payload(&stale_response, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("stale request")
    );
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("broker_refusals_total{reason=\"bad_auth\"} 1"),
        "missing bad_auth refusal: {rendered}"
    );
    assert!(
        rendered.contains("clock_skew_seconds 61"),
        "missing clock skew metric: {rendered}"
    );

    let first = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x52),
        NOW,
        Object::new(),
    );
    let first_response = engine.handle_request(&first).expect("first");
    assert_eq!(
        response_payload(&first_response, &broker)
            .get("ok")
            .and_then(Value::as_bool),
        Some(true)
    );
    let second = request(
        &caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x53),
        NOW,
        Object::new(),
    );
    let limited = engine.handle_request(&second).expect("rate limited");
    assert_eq!(
        response_payload(&limited, &broker)
            .get("error")
            .and_then(Value::as_str),
        Some("rate limit exceeded")
    );
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("broker_refusals_total{reason=\"rate_limit\"} 1"),
        "missing rate limit refusal: {rendered}"
    );
    assert!(
        rendered.contains("broker_rate_limit_hits_total{reason=\"rate_limit\"} 1"),
        "missing rate limit hit: {rendered}"
    );
}

#[test]
fn state_persistence_and_validation() {
    let temp = temp_dir();
    let path = temp.join("state.json");
    let state = BrokerState::new(&path).expect("new state");
    let args = |byte: u8, now: i64, limit: i64| BrokerStateCheckArgs {
        caller_id: "app-a".to_owned(),
        nonce: nonce(byte),
        now,
        limit,
        window: 60,
        nonce_ttl: 100,
    };
    assert_eq!(
        state.check_and_record(&args(0x71, NOW, 2)).expect("accept"),
        ""
    );
    let snapshot = state.snapshot();
    assert_eq!(
        snapshot.get("schema").and_then(Value::as_str),
        Some("bubble-production-broker-state-v1")
    );
    let nonces = snapshot
        .get("nonces")
        .and_then(Value::as_object)
        .expect("nonces");
    assert_eq!(nonces.get(&nonce(0x71)), Some(&Value::Int(NOW + 100)));
    assert_eq!(
        state
            .check_and_record(&args(0x71, NOW + 1, 2))
            .expect("replay"),
        "replayed nonce"
    );
    assert_eq!(
        state
            .check_and_record(&args(0x72, NOW + 1, 2))
            .expect("accept"),
        ""
    );
    assert_eq!(
        state
            .check_and_record(&args(0x73, NOW + 1, 2))
            .expect("rate"),
        "rate limit exceeded"
    );
    // Rejections are persisted as well.
    let reloaded = BrokerState::new(&path).expect("reloaded");
    assert_eq!(
        reloaded
            .check_and_record(&args(0x71, NOW + 2, 2))
            .expect("replay"),
        "replayed nonce"
    );
    // Rate window expired, nonce still live.
    assert_eq!(
        reloaded
            .check_and_record(&args(0x73, NOW + 62, 2))
            .expect("accept"),
        ""
    );
    // Nonce TTL expired too.
    assert_eq!(
        reloaded
            .check_and_record(&args(0x71, NOW + 102, 2))
            .expect("accept"),
        ""
    );

    // Malformed state files.
    let bad_json = temp.join("bad.json");
    std::fs::write(&bad_json, b"{not json").expect("write");
    let error = BrokerState::new(&bad_json).expect_err("error");
    assert_eq!(error.message(), "broker state is unreadable");
    let wrong_schema = temp.join("schema.json");
    std::fs::write(
        &wrong_schema,
        br#"{"schema":"wrong","nonces":{},"rate":{}}"#,
    )
    .expect("write");
    let error = BrokerState::new(&wrong_schema).expect_err("error");
    assert_eq!(error.message(), "broker state is malformed");
    let top_level_list = temp.join("list.json");
    std::fs::write(&top_level_list, b"[]").expect("write");
    let error = BrokerState::new(&top_level_list).expect_err("error");
    assert_eq!(error.message(), "broker state is malformed");
    let bad_nonce = temp.join("nonce.json");
    std::fs::write(
        &bad_nonce,
        br#"{"schema":"bubble-production-broker-state-v1","nonces":{"zz":1},"rate":{}}"#,
    )
    .expect("write");
    let error = BrokerState::new(&bad_nonce).expect_err("error");
    assert_eq!(error.message(), "broker state nonce entry is malformed");
    let bad_rate = temp.join("rate.json");
    std::fs::write(
        &bad_rate,
        br#"{"schema":"bubble-production-broker-state-v1","nonces":{},"rate":{"app-a":[1,"x"]}}"#,
    )
    .expect("write");
    let error = BrokerState::new(&bad_rate).expect_err("error");
    assert_eq!(error.message(), "broker state rate entry is malformed");
    let extra_field = temp.join("extra.json");
    std::fs::write(
        &extra_field,
        br#"{"schema":"bubble-production-broker-state-v1","nonces":{},"rate":{},"extra":1}"#,
    )
    .expect("write");
    let error = BrokerState::new(&extra_field).expect_err("error");
    assert_eq!(error.message(), "broker state is malformed");

    // State that cannot be persisted returns a State error.
    let blocked_dir = temp.join("blocked");
    std::fs::create_dir_all(&blocked_dir).expect("blocked dir");
    let blocked = BrokerState::new(blocked_dir.join("state.json")).expect("empty state");
    std::fs::remove_dir_all(&blocked_dir).expect("replace dir");
    std::fs::write(&blocked_dir, b"x").expect("write blocker file");
    let error = blocked
        .check_and_record(&args(0x74, NOW, 2))
        .expect_err("persist error");
    assert!(error.is_state());
    assert_eq!(error.message(), "broker state could not be persisted");
}

#[test]
fn tls_handler_trait_seam_matches_engine() {
    let fixture = fixture();
    let handler: &dyn BrokerTLSRequestHandler = fixture.engine.as_ref();
    let request_value = request(
        &fixture.caller,
        "app-a",
        "health",
        "key-1",
        &nonce(0x81),
        NOW,
        Object::new(),
    );
    let statement = handler
        .handle_request(&request_value)
        .expect("handler response");
    let response = response_payload(&statement, &fixture.broker);
    assert_eq!(response.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        fixture.engine.fingerprint(),
        key_fingerprint(fixture.broker.public())
    );
    assert_eq!(fixture.engine.broker_public(), fixture.broker.public());
    assert_eq!(fixture.engine.fingerprint().len(), 64);
}

#[test]
fn platform_socket_helpers_match_reference() {
    assert!(is_valid_token("health"));
    assert_eq!(
        broker_peer_credentials_supported(),
        cfg!(target_os = "linux")
    );
    if cfg!(windows) {
        let error = broker_socket_platform_error().expect("windows refuses AF_UNIX");
        assert_eq!(error.message(), "AF_UNIX is unavailable on this platform");
        assert_eq!(broker_current_uid(), None);
        assert!(broker_path_owned_by_current_user(None));
    } else if cfg!(target_os = "linux") {
        assert!(broker_socket_platform_error().is_none());
        assert!(broker_current_uid().is_some());
        assert!(!broker_path_owned_by_current_user(None));
        let metadata = std::fs::metadata(".").expect("cwd metadata");
        assert!(broker_path_owned_by_current_user(Some(&metadata)));
    } else if cfg!(unix) {
        assert!(broker_socket_platform_error().is_none());
        assert_eq!(broker_current_uid(), None);
        assert!(!broker_path_owned_by_current_user(None));
    }
    // parse_allowed_uids strictness.
    assert!(has_exact_keys(&Object::new(), &[]));
    assert!(!has_exact_keys(&Object::new(), &["allowed_uids"]));
    let mut extra_key_object = Object::new();
    extra_key_object.insert("extra".to_owned(), Value::Int(1));
    assert!(!has_exact_keys(&extra_key_object, &[]));
}

#[cfg(windows)]
#[test]
fn unix_domain_socket_tests_skipped_on_windows() {
    eprintln!(
        "SKIP: Unix-domain socket broker tests require AF_UNIX; \
         Windows refuses the Unix transport with 'AF_UNIX is unavailable on this platform'"
    );
    assert!(!broker_peer_credentials_supported());
    assert_eq!(
        broker_socket_platform_error()
            .expect("platform refusal")
            .message(),
        "AF_UNIX is unavailable on this platform"
    );
}

#[cfg(windows)]
#[test]
fn af_unix_unavailable_on_windows() {
    use algovoi_bubble_production::broker_client::{UnixTransport, UnixTransportOptions};

    let fixture = fixture();
    let socket_path = fixture.temp.join("broker.sock");
    let error = BrokerUnixServer::new(
        Arc::clone(&fixture.engine),
        socket_path.clone(),
        BrokerUnixServerOptions::default(),
    )
    .expect_err("server refused");
    assert_eq!(error.message(), "AF_UNIX is unavailable on this platform");
    assert!(error.is_base());
    let error = UnixTransport::new(&socket_path, UnixTransportOptions::default())
        .expect_err("transport refused");
    assert_eq!(error.message(), "AF_UNIX is unavailable on this platform");
    assert!(error.is_client());
    let statement = fixture
        .engine
        .handle_request_value(&Value::Int(0))
        .expect("refusal response");
    let payload = response_payload(&statement, &fixture.broker);
    assert_eq!(payload.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("malformed request")
    );
}

#[cfg(unix)]
mod unix_socket_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn server_with(
        fixture: &Fixture,
        options: BrokerUnixServerOptions,
    ) -> Result<BrokerUnixServer, BrokerError> {
        BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            fixture.temp.join("broker.sock"),
            options,
        )
    }

    #[test]
    fn unix_server_options_validation() {
        let fixture = fixture();
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                mode: Some(0o644),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("mode refused");
        assert_eq!(error.message(), "mode must permit owner read/write only");
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                max_connection_seconds: Some(0.0),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("timeout refused");
        assert_eq!(error.message(), "max_connection_seconds must be positive");
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                max_connection_seconds: Some(1e30),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("huge timeout refused");
        assert_eq!(
            error.message(),
            "max_connection_seconds must not exceed 31536000 seconds"
        );
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                max_connections: Some(0),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("connections refused");
        assert_eq!(error.message(), "max_connections must be a positive int");
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                max_request_bytes: Some(0),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("request bytes refused");
        assert_eq!(error.message(), "max_request_bytes is out of range");
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                max_request_bytes: Some(65_537),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("request bytes refused");
        assert_eq!(error.message(), "max_request_bytes is out of range");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn allowed_uids_refused_without_peer_credentials() {
        let fixture = fixture();
        let error = server_with(
            &fixture,
            BrokerUnixServerOptions {
                allowed_uids: Some(BTreeSet::from([0])),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect_err("allowed uids refused");
        assert!(matches!(error, BrokerError::Policy(_)));
    }

    #[test]
    fn unix_round_trip_and_lifecycle() {
        use algovoi_bubble_production::broker_client::{
            BrokerClient, BrokerClientOptions, UnixTransport, UnixTransportOptions,
        };

        let fixture = fixture();
        let socket_path = fixture.temp.join("broker.sock");
        let server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            socket_path.clone(),
            BrokerUnixServerOptions::default(),
        )
        .expect("server");
        server.start().expect("start");
        let mode = std::fs::metadata(&socket_path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let error = server.start().expect_err("double start");
        assert_eq!(error.message(), "broker server already started");

        let transport =
            UnixTransport::new(&socket_path, UnixTransportOptions::default()).expect("transport");
        let client = BrokerClient::new(BrokerClientOptions {
            caller_id: "app-a".to_owned(),
            caller_keypair: fixture.caller.clone(),
            broker_public: fixture.broker.public().clone(),
            pinned_fingerprint: key_fingerprint(fixture.broker.public()),
            transport: Some(Arc::new(transport)),
            endpoint: None,
            clock: Some(Arc::new(|| NOW)),
            nonce_factory: Some(Arc::new(|| nonce(0x91))),
        })
        .expect("client");
        let response = client
            .request(
                "health",
                algovoi_bubble_production::broker_client::BrokerRequestOptions {
                    key_id: "key-1".to_owned(),
                    body: Object::new(),
                    algorithm: None,
                },
            )
            .expect("health response");
        assert_eq!(response.get("ok").and_then(Value::as_bool), Some(true));

        server.stop().expect("stop");
        assert!(!socket_path.exists());
        server.stop().expect("idempotent stop");
    }

    #[test]
    fn unix_server_refuses_non_socket_and_removes_stale_socket() {
        let fixture = fixture();
        let regular = fixture.temp.join("regular");
        std::fs::write(&regular, b"x").expect("write regular");
        let error = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            regular.clone(),
            BrokerUnixServerOptions::default(),
        )
        .expect("server")
        .start()
        .expect_err("non socket refused");
        assert_eq!(
            error.message(),
            "broker socket path exists and is not a socket"
        );

        let stale = fixture.temp.join("stale.sock");
        let listener = std::os::unix::net::UnixListener::bind(&stale).expect("stale socket");
        drop(listener);
        assert!(stale.exists());
        let server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            stale.clone(),
            BrokerUnixServerOptions::default(),
        )
        .expect("server");
        server.start().expect("stale removed and bound");
        server.stop().expect("stop");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_peer_credentials_gate_allowed_uids() {
        use algovoi_bubble_production::broker_client::{
            BrokerClient, BrokerClientOptions, BrokerRequestOptions, UnixTransport,
            UnixTransportOptions,
        };
        let fixture = fixture();
        let uid = i64::from(broker_current_uid().expect("uid"));

        // The peer's own UID is admitted when allowlisted.
        let allowed_socket = fixture.temp.join("gated-allowed.sock");
        let allowed_server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            allowed_socket.clone(),
            BrokerUnixServerOptions {
                allowed_uids: Some(BTreeSet::from([uid])),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect("allowed server");
        allowed_server.start().expect("allowed start");
        let allowed_transport =
            UnixTransport::new(&allowed_socket, UnixTransportOptions::default())
                .expect("allowed transport");
        let allowed_client = BrokerClient::new(BrokerClientOptions {
            caller_id: "app-a".to_owned(),
            caller_keypair: fixture.caller.clone(),
            broker_public: fixture.broker.public().clone(),
            pinned_fingerprint: key_fingerprint(fixture.broker.public()),
            transport: Some(Arc::new(allowed_transport)),
            endpoint: None,
            clock: Some(Arc::new(|| NOW)),
            nonce_factory: Some(Arc::new(|| nonce(0x95))),
        })
        .expect("allowed client");
        let response = allowed_client
            .request(
                "health",
                BrokerRequestOptions {
                    key_id: "key-1".to_owned(),
                    body: Object::new(),
                    algorithm: None,
                },
            )
            .expect("allowed uid request");
        assert_eq!(response.get("ok").and_then(Value::as_bool), Some(true));
        allowed_server.stop().expect("allowed stop");
        assert!(!allowed_socket.exists());

        let socket_path = fixture.temp.join("gated.sock");
        let server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            socket_path.clone(),
            BrokerUnixServerOptions {
                allowed_uids: Some(BTreeSet::from([uid + 1])),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect("server");
        server.start().expect("start");
        let transport =
            UnixTransport::new(&socket_path, UnixTransportOptions::default()).expect("transport");
        let client = BrokerClient::new(BrokerClientOptions {
            caller_id: "app-a".to_owned(),
            caller_keypair: fixture.caller.clone(),
            broker_public: fixture.broker.public().clone(),
            pinned_fingerprint: key_fingerprint(fixture.broker.public()),
            transport: Some(Arc::new(transport)),
            endpoint: None,
            clock: Some(Arc::new(|| NOW)),
            nonce_factory: Some(Arc::new(|| nonce(0x92))),
        })
        .expect("client");
        let error = client
            .request(
                "health",
                BrokerRequestOptions {
                    key_id: "key-1".to_owned(),
                    body: Object::new(),
                    algorithm: None,
                },
            )
            .expect_err("disallowed peer gets no response");
        assert!(error.is_client());
        assert!(error.message().contains("broker transport failed"));
        server.stop().expect("stop");
    }

    #[test]
    fn unix_socket_survives_aborting_and_half_closing_clients() {
        use algovoi_bubble_production::broker_client::{
            BrokerClient, BrokerClientOptions, BrokerRequestOptions, UnixTransport,
            UnixTransportOptions,
        };
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let fixture = fixture();
        let socket_path = fixture.temp.join("abort.sock");
        let server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            socket_path.clone(),
            BrokerUnixServerOptions::default(),
        )
        .expect("server");
        server.start().expect("start");

        let abort_request = request(
            &fixture.caller,
            "app-a",
            "health",
            "key-1",
            &nonce(0x93),
            NOW,
            Object::new(),
        );
        let mut payload = canonical_bytes(&Value::Object(abort_request)).expect("canonical");
        payload.push(b'\n');
        let mut conn = UnixStream::connect(&socket_path).expect("dial abort");
        conn.write_all(&payload).expect("write abort");
        drop(conn);

        let mut half_closing = UnixStream::connect(&socket_path).expect("dial half-close");
        half_closing.write_all(b"{}").expect("write half-close");
        let _ = half_closing.shutdown(std::net::Shutdown::Write);
        drop(half_closing);

        let transport =
            UnixTransport::new(&socket_path, UnixTransportOptions::default()).expect("transport");
        let client = BrokerClient::new(BrokerClientOptions {
            caller_id: "app-a".to_owned(),
            caller_keypair: fixture.caller.clone(),
            broker_public: fixture.broker.public().clone(),
            pinned_fingerprint: key_fingerprint(fixture.broker.public()),
            transport: Some(Arc::new(transport)),
            endpoint: None,
            clock: Some(Arc::new(|| NOW)),
            nonce_factory: Some(Arc::new(|| nonce(0x94))),
        })
        .expect("client");
        let mut sign_body = Object::new();
        sign_body.insert("message_hex".to_owned(), Value::Str("0102".to_owned()));
        let response = client
            .request(
                "sign",
                BrokerRequestOptions {
                    key_id: "key-1".to_owned(),
                    body: sign_body,
                    algorithm: None,
                },
            )
            .expect("after abort request");
        assert_eq!(response.get("ok").and_then(Value::as_bool), Some(true));
        server.stop().expect("stop");
    }

    #[test]
    fn unix_socket_closes_answered_connections() {
        use algovoi_bubble_production::broker_client::decode_client_response;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let fixture = fixture_with(Some(100), None);
        let socket_path = fixture.temp.join("answered.sock");
        let server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            socket_path.clone(),
            BrokerUnixServerOptions {
                max_connections: Some(2),
                max_connection_seconds: Some(5.0),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect("server");
        server.start().expect("start");
        let mut held = Vec::new();
        for index in 1u8..=10 {
            let request_value = request(
                &fixture.caller,
                "app-a",
                "health",
                "key-1",
                &nonce(index),
                NOW,
                Object::new(),
            );
            let mut payload = canonical_bytes(&Value::Object(request_value)).expect("canonical");
            payload.push(b'\n');
            let mut conn = UnixStream::connect(&socket_path).expect("dial");
            conn.set_read_timeout(Some(Duration::from_secs(4)))
                .expect("deadline");
            conn.write_all(&payload).expect("write");
            let mut data = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let count = conn.read(&mut buffer).expect("read response");
                if count == 0 {
                    break;
                }
                data.extend_from_slice(&buffer[..count]);
                if data.contains(&b'\n') {
                    break;
                }
            }
            let response = decode_client_response(&data).expect("decode response");
            let payload = response_payload(&response, &fixture.broker);
            assert_eq!(
                payload.get("ok").and_then(Value::as_bool),
                Some(true),
                "response {index} was refused"
            );
            held.push(conn);
        }
        drop(held);
        server.stop().expect("stop");
    }

    fn send_health(fixture: &Fixture, socket_path: &std::path::Path, nonce_byte: u8) -> bool {
        use algovoi_bubble_production::broker_client::decode_client_response;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let request_value = request(
            &fixture.caller,
            "app-a",
            "health",
            "key-1",
            &nonce(nonce_byte),
            NOW,
            Object::new(),
        );
        let mut payload = canonical_bytes(&Value::Object(request_value)).expect("canonical");
        payload.push(b'\n');
        let mut conn = UnixStream::connect(socket_path).expect("dial");
        conn.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("deadline");
        if conn.write_all(&payload).is_err() {
            return false;
        }
        let mut data = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match conn.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    data.extend_from_slice(&buffer[..count]);
                    if data.contains(&b'\n') {
                        break;
                    }
                }
                Err(_) => return false,
            }
        }
        decode_client_response(&data)
            .map(|response| {
                response_payload(&response, &fixture.broker)
                    .get("ok")
                    .and_then(Value::as_bool)
                    == Some(true)
            })
            .unwrap_or(false)
    }

    #[test]
    fn unix_socket_enforces_connection_cap_concurrently() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        let fixture = fixture_with(Some(100), None);
        let socket_path = fixture.temp.join("cap.sock");
        let server = BrokerUnixServer::new(
            Arc::clone(&fixture.engine),
            socket_path.clone(),
            BrokerUnixServerOptions {
                max_connections: Some(2),
                max_connection_seconds: Some(5.0),
                ..BrokerUnixServerOptions::default()
            },
        )
        .expect("server");
        server.start().expect("start");

        // Hold both slots with idle connections and wait for the server's
        // tracked connection count to reach the cap.
        let mut held = Vec::new();
        for _ in 0..2 {
            let conn = UnixStream::connect(&socket_path).expect("hold dial");
            conn.set_read_timeout(Some(Duration::from_secs(2)))
                .expect("deadline");
            held.push(conn);
        }
        let accept_deadline = Instant::now() + Duration::from_secs(2);
        while server.active_connections() < 2 && Instant::now() < accept_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            server.active_connections(),
            2,
            "server did not track both held connections"
        );

        // A third concurrent connection must be refused without consuming a
        // slot: the server shuts it down without answering the request.
        let request_value = request(
            &fixture.caller,
            "app-a",
            "health",
            "key-1",
            &nonce(0x81),
            NOW,
            Object::new(),
        );
        let mut payload = canonical_bytes(&Value::Object(request_value)).expect("canonical");
        payload.push(b'\n');
        let mut third = UnixStream::connect(&socket_path).expect("third dial");
        third
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("deadline");
        let _ = third.write_all(&payload);
        let mut response_data = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match third.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    response_data.extend_from_slice(&buffer[..count]);
                    if response_data.contains(&b'\n') {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break;
                }
                Err(error) => panic!("third connection neither served nor closed: {error:?}"),
            }
        }
        if !response_data.is_empty() {
            let response =
                algovoi_bubble_production::broker_client::decode_client_response(&response_data)
                    .expect("decode response past cap");
            let payload = response_payload(&response, &fixture.broker);
            panic!("third connection was served past the cap: {payload:?}");
        }
        let refused_deadline = Instant::now() + Duration::from_secs(2);
        while server.active_connections() > 2 && Instant::now() < refused_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            server.active_connections(),
            2,
            "a refused connection must not consume a slot"
        );
        drop(third);

        // Releasing one held slot restores capacity.
        drop(held.remove(0));
        let release_deadline = Instant::now() + Duration::from_secs(2);
        while server.active_connections() > 1 && Instant::now() < release_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            server.active_connections(),
            1,
            "closed connection slot was not released"
        );
        assert!(
            send_health(&fixture, &socket_path, 0x90),
            "connection slot was not released after close"
        );

        drop(held);
        server.stop().expect("stop");
    }
}
