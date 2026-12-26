// SPDX-License-Identifier: Apache-2.0
//! Broker launcher configuration, loaders, wiring and exit-code tests ported
//! from `broker_launcher_test.go` and the Python/TypeScript launcher suites.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use algovoi_bubble_production::broker_launcher::{
    broker_main_report, build_broker_server, load_anchor_public, load_callers, parse_broker_config,
    parse_broker_config_value, BrokerAuditRuntime, BrokerConfig, BrokerStartupError, LauncherError,
    BROKER_LAUNCHER_REQUIRED_ENV,
};
use algovoi_bubble_production::broker_service::{BrokerAuditEntry, BrokerAuditSink, BrokerError};
use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::canon::{dumps, Object, Value};
use algovoi_bubble_production::key_store::save_hybrid_keypair;
use algovoi_bubble_production::production_common::{HybridKeyPair, HybridPublicKey};
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use algovoi_bubble_production::signer_adapter::SIGNER_ALGORITHM;
use common::temp_dir;

const ANCHOR_SCHEMA: &str = "bubble-production-anchor-public-v1";
const CALLERS_SCHEMA: &str = "bubble-production-callers-v1";

struct NoopAudit;

impl BrokerAuditSink for NoopAudit {
    fn append(&self, _entry: BrokerAuditEntry) -> Result<Object, BrokerError> {
        Ok(Object::new())
    }
}

struct FakeRuntime {
    audit: Arc<NoopAudit>,
    fail_launcher: bool,
    fail_other: bool,
}

impl FakeRuntime {
    fn ok() -> Self {
        Self {
            audit: Arc::new(NoopAudit),
            fail_launcher: false,
            fail_other: false,
        }
    }
}

impl BrokerAuditRuntime for FakeRuntime {
    fn build_audit(
        &self,
        _config: &BrokerConfig,
        _keypair: &HybridKeyPair,
        _anchor_public: &HybridPublicKey,
        _metrics: Arc<ProductionMetrics>,
    ) -> Result<Arc<dyn BrokerAuditSink>, BrokerStartupError> {
        if self.fail_launcher {
            return Err(BrokerStartupError::Launcher(LauncherError::new(
                "runtime launcher failure",
            )));
        }
        if self.fail_other {
            return Err(BrokerStartupError::Other(
                "runtime other failure".to_owned(),
            ));
        }
        Ok(Arc::clone(&self.audit) as Arc<dyn BrokerAuditSink>)
    }

    fn wait_for_shutdown(&self) {}
}

fn keypair(classical: u8, pqc: u8) -> HybridKeyPair {
    HybridKeyPair::from_private_seeds(&[classical; 32], &[pqc; 32]).expect("deterministic keypair")
}

fn base_env() -> Object {
    let mut env = Object::new();
    let entries = [
        ("BUBBLE_BROKER_KEY_FILE", "/etc/bubble-broker/broker.key"),
        (
            "BUBBLE_BROKER_STATE",
            "/var/lib/bubble-broker/broker-state.json",
        ),
        ("BUBBLE_BROKER_AUDIT", "/var/lib/bubble-broker/audit.jsonl"),
        ("BUBBLE_BROKER_SOCKET", "/run/bubble-broker/broker.sock"),
        ("BUBBLE_BROKER_ALLOWED_UID", "983"),
        (
            "BUBBLE_BROKER_CALLERS_FILE",
            "/etc/bubble-broker/callers.json",
        ),
        ("BUBBLE_WITNESS_ENDPOINT", "witness.example:8443"),
        (
            "BUBBLE_WITNESS_CA_FILE",
            "/etc/bubble-broker/tls/witness-ca.pem",
        ),
        (
            "BUBBLE_WITNESS_CERTFILE",
            "/etc/bubble-broker/tls/broker-client.pem",
        ),
        (
            "BUBBLE_WITNESS_KEYFILE",
            "/etc/bubble-broker/tls/broker-client.key",
        ),
        (
            "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE",
            "/etc/bubble-broker/tls/witness-anchor.json",
        ),
    ];
    for (key, value) in entries {
        env.insert(key.to_owned(), Value::Str(value.to_owned()));
    }
    env
}

fn parse(env: &Object) -> Result<BrokerConfig, LauncherError> {
    parse_broker_config(env)
}

fn parse_error(env: &Object) -> String {
    parse(env).expect_err("launcher refusal").message
}

fn env_with(key: &str, value: Value) -> Object {
    let mut env = base_env();
    env.insert(key.to_owned(), value);
    env
}

fn env_without(key: &str) -> Object {
    let mut env = base_env();
    env.remove(key);
    env
}

#[test]
fn defaults_and_display_hide_paths() {
    let config = parse(&base_env()).expect("default config");
    assert_eq!(config.witness_host, "witness.example");
    assert_eq!(config.witness_port, 8443);
    assert_eq!(config.witness_server_name, "witness.example");
    assert_eq!(config.caller_id, "bubble-broker");
    assert_eq!(config.allowed_uid, 983);
    assert_eq!(config.max_request_bytes, 65_536);
    assert!(config.memlock);
    assert_eq!(config.metrics_host, "");
    assert_eq!(config.metrics_port, 0);
    assert_eq!(config.key_file, "/etc/bubble-broker/broker.key");
    assert_eq!(
        config.state_path,
        "/var/lib/bubble-broker/broker-state.json"
    );
    assert_eq!(config.audit_path, "/var/lib/bubble-broker/audit.jsonl");
    assert_eq!(config.socket_path, "/run/bubble-broker/broker.sock");
    assert_eq!(config.callers_file, "/etc/bubble-broker/callers.json");
    assert_eq!(
        config.witness_ca_file,
        "/etc/bubble-broker/tls/witness-ca.pem"
    );
    assert_eq!(
        config.witness_certfile,
        "/etc/bubble-broker/tls/broker-client.pem"
    );
    assert_eq!(
        config.witness_keyfile,
        "/etc/bubble-broker/tls/broker-client.key"
    );
    assert_eq!(
        config.witness_anchor_file,
        "/etc/bubble-broker/tls/witness-anchor.json"
    );
    assert_eq!(
        config.to_string(),
        "BrokerConfig(<paths, key material and environment hidden>)"
    );
    assert_eq!(
        format!("{config:?}"),
        "BrokerConfig(<paths, key material and environment hidden>)"
    );

    let error = parse_broker_config_value(&Value::Str("not a mapping".to_owned()))
        .expect_err("mapping required");
    assert_eq!(error.message, "environment must be a mapping");
}

#[test]
fn env_example_is_accepted() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("deploy")
        .join("reference")
        .join("bubble-broker.env.example");
    let text = std::fs::read_to_string(path).expect("read env example");
    let mut env = Object::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').expect("env assignment");
        env.insert(key.trim().to_owned(), Value::Str(value.trim().to_owned()));
    }
    let config = parse(&env).expect("env example accepted");
    assert_eq!(config.allowed_uid, 983);
    assert!(config.key_file.ends_with("broker.key"));
    assert_eq!(config.witness_host, "witness.example");
    assert_eq!(config.witness_port, 8443);
    assert_eq!(config.witness_server_name, "witness.example");
    assert_eq!(config.caller_id, "bubble-broker");
    assert_eq!(config.max_request_bytes, 65_536);
    assert!(config.memlock);
    assert_eq!(config.metrics_host, "127.0.0.1");
    assert_eq!(config.metrics_port, 9101);
}

#[test]
fn missing_and_empty_required_env_refused() {
    for name in BROKER_LAUNCHER_REQUIRED_ENV {
        let error = parse_error(&env_without(name));
        assert_eq!(error, format!("missing configuration: {name}"));
        for blank in ["", "   ", "\t\n"] {
            let error = parse_error(&env_with(name, Value::Str(blank.to_owned())));
            assert_eq!(error, format!("missing configuration: {name}"));
        }
        let error = parse_error(&env_with(name, Value::Int(1)));
        assert_eq!(error, format!("missing configuration: {name}"));
    }
    // The witness server name is optional.
    for value in [
        Value::Str("".to_owned()),
        Value::Str("   ".to_owned()),
        Value::Null,
        Value::Int(1),
    ] {
        let config =
            parse(&env_with("BUBBLE_WITNESS_SERVER_NAME", value)).expect("optional server name");
        assert_eq!(config.witness_server_name, "witness.example");
    }
    let config = parse(&env_with(
        "BUBBLE_WITNESS_SERVER_NAME",
        Value::Str("  custom.example  ".to_owned()),
    ))
    .expect("custom server name");
    assert_eq!(config.witness_server_name, "custom.example");
}

#[test]
fn witness_endpoint_matrix() {
    for (endpoint, expected_host) in [
        ("witness.example:8443", "witness.example"),
        ("[::1]:8443", "::1"),
        ("[0:0:0:0:0:0:0:1]:8443", "::1"),
        ("[::ffff:192.0.2.1]:8443", "::ffff:192.0.2.1"),
        ("[2001:db8::1]:8443", "2001:db8::1"),
        ("192.0.2.1:8443", "192.0.2.1"),
        ("127.0.0.1:8443", "127.0.0.1"),
        ("  witness.example:8443  ", "witness.example"),
    ] {
        let config = parse(&env_with(
            "BUBBLE_WITNESS_ENDPOINT",
            Value::Str(endpoint.to_owned()),
        ))
        .unwrap_or_else(|error| panic!("endpoint {endpoint} refused: {}", error.message));
        assert_eq!(config.witness_host, expected_host, "endpoint {endpoint}");
        assert_eq!(config.witness_port, 8443);
        assert_eq!(config.witness_server_name, expected_host);
    }

    let bad = [
        ("no-port", "witness endpoint must be host:port"),
        ("host:0", "witness port out of range"),
        ("host:70000", "witness port out of range"),
        (":8443", "witness endpoint must be host:port"),
        ("host:abc", "witness endpoint must be host:port"),
        ("host:²", "witness endpoint must be host:port"),
        ("*:8443", "wildcard witness endpoints are not allowed"),
        ("0.0.0.0:8443", "wildcard witness endpoints are not allowed"),
        ("[::]:8443", "wildcard witness endpoints are not allowed"),
        (
            "[0:0:0:0:0:0:0:0]:8443",
            "wildcard witness endpoints are not allowed",
        ),
        (
            "[::ffff:0.0.0.0]:8443",
            "wildcard witness endpoints are not allowed",
        ),
        ("host:1:2", "witness endpoint must be host:port"),
        ("::1", "witness endpoint must be host:port"),
        ("host :8443", "witness endpoint must not contain whitespace"),
        (
            "host:8443 extra",
            "witness endpoint must not contain whitespace",
        ),
        ("[::1:8443", "witness endpoint must be host:port"),
        ("[::1]8443", "witness endpoint must be host:port"),
        ("[]:8443", "bracketed endpoint must be an IPv6 address"),
        ("[host]:8443", "bracketed endpoint must be an IPv6 address"),
        (
            "[::1%eth0]:8443",
            "bracketed endpoint must be an IPv6 address",
        ),
        (
            "[2001:db8:::1]:8443",
            "bracketed endpoint must be an IPv6 address",
        ),
    ];
    for (endpoint, expected) in bad {
        let error = parse_error(&env_with(
            "BUBBLE_WITNESS_ENDPOINT",
            Value::Str(endpoint.to_owned()),
        ));
        assert_eq!(error, expected, "endpoint {endpoint:?}");
    }
}

#[test]
fn numeric_and_signer_backend_configuration() {
    for (value, expected) in [
        ("-1", "invalid UID or request bound"),
        ("abc", "invalid numeric configuration"),
        ("1.5", "invalid numeric configuration"),
        ("9007199254740992", "invalid numeric configuration"),
    ] {
        let error = parse_error(&env_with(
            "BUBBLE_BROKER_ALLOWED_UID",
            Value::Str(value.to_owned()),
        ));
        assert_eq!(error, expected, "uid {value:?}");
    }
    let config = parse(&env_with(
        "BUBBLE_BROKER_ALLOWED_UID",
        Value::Str(" 983 ".to_owned()),
    ))
    .expect("trimmed uid");
    assert_eq!(config.allowed_uid, 983);
    let config = parse(&env_with(
        "BUBBLE_BROKER_ALLOWED_UID",
        Value::Str("+5".to_owned()),
    ))
    .expect("signed uid");
    assert_eq!(config.allowed_uid, 5);
    let error = parse_error(&env_with("BUBBLE_BROKER_ALLOWED_UID", Value::Int(983)));
    assert_eq!(error, "missing configuration: BUBBLE_BROKER_ALLOWED_UID");

    for missing in [
        env_without("BUBBLE_BROKER_MAX_REQUEST_BYTES"),
        env_with("BUBBLE_BROKER_MAX_REQUEST_BYTES", Value::Null),
    ] {
        let config = parse(&missing).expect("default max request bytes");
        assert_eq!(config.max_request_bytes, 65_536);
    }
    let config = parse(&env_with(
        "BUBBLE_BROKER_MAX_REQUEST_BYTES",
        Value::Str(" 65536 ".to_owned()),
    ))
    .expect("trimmed max");
    assert_eq!(config.max_request_bytes, 65_536);
    for (value, expected) in [
        ("0", "invalid UID or request bound"),
        ("65537", "invalid UID or request bound"),
        ("-5", "invalid UID or request bound"),
        ("abc", "invalid numeric configuration"),
        ("9007199254740992", "invalid numeric configuration"),
        ("", "invalid numeric configuration"),
    ] {
        let error = parse_error(&env_with(
            "BUBBLE_BROKER_MAX_REQUEST_BYTES",
            Value::Str(value.to_owned()),
        ));
        assert_eq!(error, expected, "max {value:?}");
    }

    for (key, value) in [
        ("BUBBLE_BROKER_SIGNER_BACKEND", "pkcs11"),
        ("BUBBLE_BROKER_SIGNER_BACKEND", "software"),
        ("BUBBLE_BROKER_PKCS11_MODULE", "/usr/lib/pkcs11.so"),
    ] {
        let error = parse_error(&env_with(key, Value::Str(value.to_owned())));
        assert_eq!(
            error,
            "signer backend configuration is not wired in this launcher"
        );
    }
    for value in ["", "  ", "\t"] {
        parse(&env_with(
            "BUBBLE_BROKER_SIGNER_BACKEND",
            Value::Str(value.to_owned()),
        ))
        .expect("blank signer backend ignored");
        parse(&env_with(
            "BUBBLE_BROKER_PKCS11_MODULE",
            Value::Str(value.to_owned()),
        ))
        .expect("blank pkcs11 module ignored");
    }
    let config = parse(&env_with(
        "BUBBLE_BROKER_MEMLOCK",
        Value::Str("1".to_owned()),
    ))
    .expect("memlock enabled");
    assert!(config.memlock);
}

#[test]
fn metrics_caller_id_and_memlock_configuration() {
    let error = parse_error(&env_with(
        "BUBBLE_BROKER_METRICS_HOST",
        Value::Str("127.0.0.1".to_owned()),
    ));
    assert_eq!(error, "metrics host and port must be set together");
    let error = parse_error(&env_with(
        "BUBBLE_BROKER_METRICS_PORT",
        Value::Str("9101".to_owned()),
    ));
    assert_eq!(error, "metrics host and port must be set together");
    let error = parse_error(&env_with(
        "BUBBLE_BROKER_METRICS_HOST",
        Value::Str("127.0.0.1".to_owned()),
    ));
    assert_eq!(error, "metrics host and port must be set together");
    let mut env = base_env();
    env.insert(
        "BUBBLE_BROKER_METRICS_HOST".to_owned(),
        Value::Str("127.0.0.1".to_owned()),
    );
    env.insert(
        "BUBBLE_BROKER_METRICS_PORT".to_owned(),
        Value::Str(" 9101 ".to_owned()),
    );
    let config = parse(&env).expect("metrics configured");
    assert_eq!(config.metrics_host, "127.0.0.1");
    assert_eq!(config.metrics_port, 9101);
    let mut env = base_env();
    env.insert(
        "BUBBLE_BROKER_METRICS_HOST".to_owned(),
        Value::Str("127.0.0.1".to_owned()),
    );
    env.insert(
        "BUBBLE_BROKER_METRICS_PORT".to_owned(),
        Value::Str("abc".to_owned()),
    );
    assert_eq!(parse_error(&env), "metrics port must be numeric");
    for port in ["0", "65536"] {
        let mut env = base_env();
        env.insert(
            "BUBBLE_BROKER_METRICS_HOST".to_owned(),
            Value::Str("127.0.0.1".to_owned()),
        );
        env.insert(
            "BUBBLE_BROKER_METRICS_PORT".to_owned(),
            Value::Str(port.to_owned()),
        );
        assert_eq!(
            parse_error(&env),
            "metrics port out of range",
            "port {port}"
        );
    }
    let mut negative_port = base_env();
    negative_port.insert(
        "BUBBLE_BROKER_METRICS_HOST".to_owned(),
        Value::Str("127.0.0.1".to_owned()),
    );
    negative_port.insert(
        "BUBBLE_BROKER_METRICS_PORT".to_owned(),
        Value::Str("-1".to_owned()),
    );
    assert_eq!(parse_error(&negative_port), "metrics port must be numeric");
    let mut env = base_env();
    env.insert("BUBBLE_BROKER_METRICS_HOST".to_owned(), Value::Null);
    env.insert("BUBBLE_BROKER_METRICS_PORT".to_owned(), Value::Null);
    let config = parse(&env).expect("null metrics disabled");
    assert_eq!(config.metrics_host, "");
    assert_eq!(config.metrics_port, 0);
    let error = parse_error(&env_with("BUBBLE_BROKER_METRICS_HOST", Value::Int(1)));
    assert_eq!(error, "metrics host and port must be set together");

    for value in ["0", "false", "False"] {
        let config = parse(&env_with(
            "BUBBLE_BROKER_MEMLOCK",
            Value::Str(value.to_owned()),
        ))
        .expect("memlock disabled");
        assert!(!config.memlock, "value {value}");
    }
    for value in ["1", "true", "yes", "True", "on"] {
        let config = parse(&env_with(
            "BUBBLE_BROKER_MEMLOCK",
            Value::Str(value.to_owned()),
        ))
        .expect("memlock enabled");
        assert!(config.memlock, "value {value}");
    }
    let config = parse(&env_with("BUBBLE_BROKER_MEMLOCK", Value::Null)).expect("null memlock");
    assert!(config.memlock);

    let config = parse(&env_with(
        "BUBBLE_BROKER_CALLER_ID",
        Value::Str("  app-client  ".to_owned()),
    ))
    .expect("caller id");
    assert_eq!(config.caller_id, "app-client");
    for value in ["", "   "] {
        let error = parse_error(&env_with(
            "BUBBLE_BROKER_CALLER_ID",
            Value::Str(value.to_owned()),
        ));
        assert_eq!(error, "caller id must not be empty");
    }
}

fn write_anchor(path: &Path, public: &HybridPublicKey) {
    let mut map = Object::new();
    map.insert("schema".to_owned(), Value::Str(ANCHOR_SCHEMA.to_owned()));
    map.insert(
        "classical_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&public.classical)),
    );
    map.insert(
        "pqc_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&public.pqc)),
    );
    std::fs::write(path, dumps(&Value::Object(map)).expect("dump anchor")).expect("write anchor");
}

fn caller_entry(
    caller_id: &str,
    public: &HybridPublicKey,
    operations: Vec<&str>,
    algorithms: Vec<&str>,
    key_ids: Vec<&str>,
) -> Object {
    let mut entry = Object::new();
    entry.insert("caller_id".to_owned(), Value::Str(caller_id.to_owned()));
    entry.insert(
        "classical_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&public.classical)),
    );
    entry.insert(
        "pqc_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&public.pqc)),
    );
    entry.insert(
        "operations".to_owned(),
        Value::Array(
            operations
                .into_iter()
                .map(|text| Value::Str(text.to_owned()))
                .collect(),
        ),
    );
    entry.insert(
        "algorithms".to_owned(),
        Value::Array(
            algorithms
                .into_iter()
                .map(|text| Value::Str(text.to_owned()))
                .collect(),
        ),
    );
    entry.insert(
        "key_ids".to_owned(),
        Value::Array(
            key_ids
                .into_iter()
                .map(|text| Value::Str(text.to_owned()))
                .collect(),
        ),
    );
    entry
}

fn write_callers(path: &Path, callers: Vec<Value>) {
    let mut map = Object::new();
    map.insert("schema".to_owned(), Value::Str(CALLERS_SCHEMA.to_owned()));
    map.insert("callers".to_owned(), Value::Array(callers));
    std::fs::write(path, dumps(&Value::Object(map)).expect("dump callers")).expect("write callers");
}

#[test]
fn anchor_public_loader_validation() {
    let temp = temp_dir();
    let witness = keypair(11, 12);
    let path = temp.join("anchor.json");
    write_anchor(&path, witness.public());
    let loaded = load_anchor_public(&path).expect("valid anchor");
    assert_eq!(&loaded, witness.public());

    let missing = load_anchor_public(temp.join("missing.json")).expect_err("missing anchor");
    assert_eq!(missing.message, "anchor public file is missing or unsafe");
    let directory = load_anchor_public(&*temp).expect_err("directory anchor");
    assert_eq!(directory.message, "anchor public file is missing or unsafe");

    let invalid = temp.join("invalid.json");
    std::fs::write(&invalid, b"{not json").expect("write");
    assert_eq!(
        load_anchor_public(&invalid).expect_err("invalid").message,
        "anchor public file is invalid"
    );
    std::fs::write(&invalid, [0xff, 0xfe]).expect("write non utf8");
    assert_eq!(
        load_anchor_public(&invalid)
            .expect_err("invalid utf8")
            .message,
        "anchor public file is invalid"
    );
    std::fs::write(&invalid, b"[]").expect("write array");
    assert_eq!(
        load_anchor_public(&invalid).expect_err("array").message,
        "anchor public file has unexpected fields"
    );
    let mut map = Object::new();
    map.insert("schema".to_owned(), Value::Str(ANCHOR_SCHEMA.to_owned()));
    std::fs::write(&invalid, dumps(&Value::Object(map)).expect("dump")).expect("write");
    assert_eq!(
        load_anchor_public(&invalid)
            .expect_err("missing fields")
            .message,
        "anchor public file has unexpected fields"
    );

    let mut wrong_schema = Object::new();
    wrong_schema.insert("schema".to_owned(), Value::Str("other".to_owned()));
    wrong_schema.insert(
        "classical_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&witness.public().classical)),
    );
    wrong_schema.insert(
        "pqc_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&witness.public().pqc)),
    );
    std::fs::write(&invalid, dumps(&Value::Object(wrong_schema)).expect("dump")).expect("write");
    assert_eq!(
        load_anchor_public(&invalid).expect_err("schema").message,
        "anchor public file schema is not supported"
    );

    let mut wrong_type = Object::new();
    wrong_type.insert("schema".to_owned(), Value::Str(ANCHOR_SCHEMA.to_owned()));
    wrong_type.insert("classical_public_hex".to_owned(), Value::Int(1));
    wrong_type.insert(
        "pqc_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&witness.public().pqc)),
    );
    std::fs::write(&invalid, dumps(&Value::Object(wrong_type)).expect("dump")).expect("write");
    assert_eq!(
        load_anchor_public(&invalid).expect_err("type").message,
        "anchor public file is invalid"
    );

    let mut bad_hex = Object::new();
    bad_hex.insert("schema".to_owned(), Value::Str(ANCHOR_SCHEMA.to_owned()));
    bad_hex.insert(
        "classical_public_hex".to_owned(),
        Value::Str("zz".to_owned()),
    );
    bad_hex.insert(
        "pqc_public_hex".to_owned(),
        Value::Str(bytes_to_hex(&witness.public().pqc)),
    );
    std::fs::write(&invalid, dumps(&Value::Object(bad_hex)).expect("dump")).expect("write");
    assert_eq!(
        load_anchor_public(&invalid).expect_err("bad hex").message,
        "anchor public file is invalid"
    );

    let mut bad_length = Object::new();
    bad_length.insert("schema".to_owned(), Value::Str(ANCHOR_SCHEMA.to_owned()));
    bad_length.insert(
        "classical_public_hex".to_owned(),
        Value::Str("00".to_owned()),
    );
    bad_length.insert("pqc_public_hex".to_owned(), Value::Str("00".to_owned()));
    std::fs::write(&invalid, dumps(&Value::Object(bad_length)).expect("dump")).expect("write");
    assert_eq!(
        load_anchor_public(&invalid).expect_err("length").message,
        "anchor public file is invalid"
    );

    #[cfg(unix)]
    {
        let link = temp.join("anchor-link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert_eq!(
            load_anchor_public(&link).expect_err("symlink").message,
            "anchor public file is missing or unsafe"
        );
    }
}

#[test]
fn callers_file_loader_validation() {
    let temp = temp_dir();
    let caller_a = keypair(21, 22);
    let caller_b = keypair(23, 24);
    let path = temp.join("callers.json");
    write_callers(
        &path,
        vec![
            Value::Object(caller_entry(
                "app-a",
                caller_a.public(),
                vec!["health", "sign"],
                vec![SIGNER_ALGORITHM],
                vec!["key-1"],
            )),
            Value::Object(caller_entry(
                "app-b",
                caller_b.public(),
                vec!["public_key"],
                vec![SIGNER_ALGORITHM],
                vec![],
            )),
        ],
    );
    let loaded = load_callers(&path).expect("valid callers");
    assert_eq!(loaded.len(), 2);
    let a = loaded.get("app-a").expect("app-a");
    assert_eq!(a.public_key, *caller_a.public());
    assert_eq!(a.operations, vec!["health".to_owned(), "sign".to_owned()]);
    assert_eq!(a.key_ids, vec!["key-1".to_owned()]);
    let b = loaded.get("app-b").expect("app-b");
    assert!(b.key_ids.is_empty());

    let missing = load_callers(temp.join("missing.json")).expect_err("missing");
    assert_eq!(missing.message, "callers file is missing or unsafe");
    let directory = load_callers(&*temp).expect_err("directory");
    assert_eq!(directory.message, "callers file is missing or unsafe");

    let bad_path = temp.join("bad.json");
    std::fs::write(&bad_path, b"{not json").expect("write");
    assert_eq!(
        load_callers(&bad_path).expect_err("bad json").message,
        "callers file is unreadable or malformed"
    );
    std::fs::write(&bad_path, [0xff]).expect("write");
    assert_eq!(
        load_callers(&bad_path).expect_err("utf8").message,
        "callers file is unreadable or malformed"
    );
    std::fs::write(&bad_path, b"[]").expect("write");
    assert_eq!(
        load_callers(&bad_path).expect_err("array").message,
        "callers file has unexpected fields"
    );
    let mut wrong_schema = Object::new();
    wrong_schema.insert("schema".to_owned(), Value::Str("other".to_owned()));
    wrong_schema.insert("callers".to_owned(), Value::Array(vec![]));
    std::fs::write(
        &bad_path,
        dumps(&Value::Object(wrong_schema)).expect("dump"),
    )
    .expect("write");
    assert_eq!(
        load_callers(&bad_path).expect_err("schema").message,
        "callers file schema is not supported"
    );
    let mut wrong_keys = Object::new();
    wrong_keys.insert("schema".to_owned(), Value::Str(CALLERS_SCHEMA.to_owned()));
    wrong_keys.insert("callers".to_owned(), Value::Array(vec![]));
    wrong_keys.insert("extra".to_owned(), Value::Int(1));
    std::fs::write(&bad_path, dumps(&Value::Object(wrong_keys)).expect("dump")).expect("write");
    assert_eq!(
        load_callers(&bad_path).expect_err("keys").message,
        "callers file has unexpected fields"
    );

    write_callers(&bad_path, vec![]);
    assert_eq!(
        load_callers(&bad_path).expect_err("empty").message,
        "callers must be a non-empty list"
    );
    let mut non_list = Object::new();
    non_list.insert("schema".to_owned(), Value::Str(CALLERS_SCHEMA.to_owned()));
    non_list.insert("callers".to_owned(), Value::Int(1));
    std::fs::write(&bad_path, dumps(&Value::Object(non_list)).expect("dump")).expect("write");
    assert_eq!(
        load_callers(&bad_path).expect_err("non list").message,
        "callers must be a non-empty list"
    );

    write_callers(&bad_path, vec![Value::Str("not an object".to_owned())]);
    assert_eq!(
        load_callers(&bad_path).expect_err("entry").message,
        "caller entry has unexpected fields"
    );

    let valid_entry = caller_entry(
        "app-a",
        caller_a.public(),
        vec!["health"],
        vec![SIGNER_ALGORITHM],
        vec![],
    );
    let mut extra_entry = valid_entry.clone();
    extra_entry.insert("extra".to_owned(), Value::Int(1));
    write_callers(&bad_path, vec![Value::Object(extra_entry)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("entry keys").message,
        "caller entry has unexpected fields"
    );

    let mut bad_ops = valid_entry.clone();
    bad_ops.insert("operations".to_owned(), Value::Str("health".to_owned()));
    write_callers(&bad_path, vec![Value::Object(bad_ops)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("ops").message,
        "caller entry has unexpected fields"
    );
    let mut bad_op_item = valid_entry.clone();
    bad_op_item.insert(
        "operations".to_owned(),
        Value::Array(vec![Value::Str("health".to_owned()), Value::Int(1)]),
    );
    write_callers(&bad_path, vec![Value::Object(bad_op_item)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("op item").message,
        "caller entry has unexpected fields"
    );

    let mut bad_hex = valid_entry.clone();
    bad_hex.insert(
        "classical_public_hex".to_owned(),
        Value::Str("zz".to_owned()),
    );
    write_callers(&bad_path, vec![Value::Object(bad_hex)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("hex").message,
        "caller entry is invalid"
    );
    let mut bad_key = valid_entry.clone();
    bad_key.insert("pqc_public_hex".to_owned(), Value::Str("00".to_owned()));
    write_callers(&bad_path, vec![Value::Object(bad_key)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("pqc").message,
        "caller entry is invalid"
    );

    let mut bad_id = valid_entry.clone();
    bad_id.insert("caller_id".to_owned(), Value::Str("bad caller".to_owned()));
    write_callers(&bad_path, vec![Value::Object(bad_id)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("caller id").message,
        "caller entry is invalid"
    );
    let mut bad_operation = valid_entry.clone();
    bad_operation.insert(
        "operations".to_owned(),
        Value::Array(vec![Value::Str("rotate".to_owned())]),
    );
    write_callers(&bad_path, vec![Value::Object(bad_operation)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("operation").message,
        "caller entry is invalid"
    );
    let mut bad_types = valid_entry.clone();
    bad_types.insert("caller_id".to_owned(), Value::Int(1));
    write_callers(&bad_path, vec![Value::Object(bad_types)]);
    assert_eq!(
        load_callers(&bad_path).expect_err("caller id type").message,
        "caller entry is invalid"
    );

    let duplicate = valid_entry.clone();
    write_callers(
        &bad_path,
        vec![Value::Object(valid_entry), Value::Object(duplicate)],
    );
    assert_eq!(
        load_callers(&bad_path).expect_err("duplicate").message,
        "duplicate caller_id"
    );
}

struct TestEnv {
    temp: common::TempDir,
    env: Object,
}

fn setup_env() -> TestEnv {
    let temp = temp_dir();
    let broker = keypair(1, 2);
    let caller = keypair(3, 4);
    let witness = keypair(5, 6);
    let key_path = temp.join("broker.key");
    save_hybrid_keypair(&broker, &key_path).expect("save key");
    let anchor_path = temp.join("anchor.json");
    write_anchor(&anchor_path, witness.public());
    let callers_path = temp.join("callers.json");
    write_callers(
        &callers_path,
        vec![Value::Object(caller_entry(
            "app-a",
            caller.public(),
            vec!["health", "public_key", "sign"],
            vec![SIGNER_ALGORITHM],
            vec!["key-1"],
        ))],
    );
    let mut env = base_env();
    env.insert(
        "BUBBLE_BROKER_KEY_FILE".to_owned(),
        Value::Str(key_path.display().to_string()),
    );
    env.insert(
        "BUBBLE_BROKER_STATE".to_owned(),
        Value::Str(temp.join("state.json").display().to_string()),
    );
    env.insert(
        "BUBBLE_BROKER_AUDIT".to_owned(),
        Value::Str(temp.join("audit.jsonl").display().to_string()),
    );
    env.insert(
        "BUBBLE_BROKER_SOCKET".to_owned(),
        Value::Str(temp.join("broker.sock").display().to_string()),
    );
    env.insert(
        "BUBBLE_BROKER_CALLERS_FILE".to_owned(),
        Value::Str(callers_path.display().to_string()),
    );
    env.insert(
        "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE".to_owned(),
        Value::Str(anchor_path.display().to_string()),
    );
    env.insert(
        "BUBBLE_BROKER_MEMLOCK".to_owned(),
        Value::Str("0".to_owned()),
    );
    TestEnv { temp, env }
}

#[test]
fn build_broker_server_wiring_and_error_classification() {
    let setup = setup_env();
    let config = parse(&setup.env).expect("config");
    let runtime = FakeRuntime::ok();

    let mut fail_launcher = FakeRuntime::ok();
    fail_launcher.fail_launcher = true;
    let error =
        build_broker_server(&config, None, &fail_launcher).expect_err("launcher runtime failure");
    assert!(error.is_launcher());
    assert_eq!(error.message(), "runtime launcher failure");

    let mut fail_other = FakeRuntime::ok();
    fail_other.fail_other = true;
    let error = build_broker_server(&config, None, &fail_other).expect_err("other runtime failure");
    assert!(!error.is_launcher());
    assert_eq!(error.message(), "runtime other failure");

    let mut missing_callers = config.clone();
    missing_callers.callers_file = setup.temp.join("missing.json").display().to_string();
    let error = build_broker_server(&missing_callers, None, &runtime).expect_err("missing callers");
    assert!(error.is_launcher());
    assert_eq!(error.message(), "callers file is missing or unsafe");

    let mut missing_anchor = config.clone();
    missing_anchor.witness_anchor_file =
        setup.temp.join("missing-anchor.json").display().to_string();
    let error = build_broker_server(&missing_anchor, None, &runtime).expect_err("missing anchor");
    assert!(error.is_launcher());
    assert_eq!(error.message(), "anchor public file is missing or unsafe");

    let mut missing_key = config.clone();
    missing_key.key_file = setup.temp.join("missing.key").display().to_string();
    let error = build_broker_server(&missing_key, None, &runtime).expect_err("missing key");
    assert!(!error.is_launcher());

    #[cfg(unix)]
    {
        let server = build_broker_server(&config, None, &runtime).expect("build server");
        assert!(server.metrics().is_some());
        let socket_path = PathBuf::from(&config.socket_path);
        server.start().expect("start");
        assert!(socket_path.exists());
        server.stop().expect("stop");
        assert!(!socket_path.exists());

        let metrics = Arc::new(ProductionMetrics::new());
        let server = build_broker_server(&config, Some(Arc::clone(&metrics)), &runtime)
            .expect("build with metrics");
        assert!(Arc::ptr_eq(server.metrics().expect("metrics"), &metrics));
    }
    #[cfg(not(unix))]
    {
        let error = build_broker_server(&config, None, &runtime).expect_err("AF_UNIX unavailable");
        assert!(!error.is_launcher());
        assert_eq!(error.message(), "AF_UNIX is unavailable on this platform");
    }
}

#[test]
fn main_report_exit_codes_and_messages() {
    let invalid = env_without("BUBBLE_BROKER_KEY_FILE");
    let (code, output) = broker_main_report(Some(&Value::Object(invalid)), None);
    assert_eq!(code, 2);
    assert_eq!(
        output,
        "{\"error\": \"missing configuration: BUBBLE_BROKER_KEY_FILE\", \"ok\": false}"
    );

    let setup = setup_env();
    let runtime = FakeRuntime::ok();

    // Runtime build failures map launcher failures to code 2 and other
    // failures to code 3.
    let mut fail_launcher = FakeRuntime::ok();
    fail_launcher.fail_launcher = true;
    let (code, output) = broker_main_report(
        Some(&Value::Object(setup.env.clone())),
        Some(&fail_launcher),
    );
    assert_eq!(code, 2);
    assert_eq!(
        output,
        "{\"error\": \"runtime launcher failure\", \"ok\": false}"
    );
    let mut fail_other = FakeRuntime::ok();
    fail_other.fail_other = true;
    let (code, output) =
        broker_main_report(Some(&Value::Object(setup.env.clone())), Some(&fail_other));
    assert_eq!(code, 3);
    assert_eq!(
        output,
        "{\"error\": \"broker startup failed\", \"ok\": false}"
    );

    // Missing runtime after a successful config parse is a startup failure.
    let (code, output) = broker_main_report(Some(&Value::Object(setup.env.clone())), None);
    assert_eq!(code, 3);
    assert_eq!(
        output,
        "{\"error\": \"broker startup failed\", \"ok\": false}"
    );

    // Successful startup/shutdown when the platform supports Unix sockets and
    // the platform guard message otherwise.
    let (code, output) =
        broker_main_report(Some(&Value::Object(setup.env.clone())), Some(&runtime));
    #[cfg(unix)]
    {
        assert_eq!(code, 0);
        assert_eq!(output, "");
    }
    #[cfg(not(unix))]
    {
        assert_eq!(code, 3);
        assert_eq!(
            output,
            "{\"error\": \"broker startup failed\", \"ok\": false}"
        );
    }

    // Memory locking refusal happens before runtime construction on Unix;
    // Windows treats memory locking as a no-op and reaches the AF_UNIX guard.
    // src/broker_launcher.rs::lock_memory() is fail-closed on every non-Windows
    // platform: it returns Err("memory locking failed; refusing to start")
    // without calling mlockall, so this outcome does not depend on the host's
    // RLIMIT_MEMLOCK or CAP_IPC_LOCK.
    let mut locked = setup.env.clone();
    locked.insert(
        "BUBBLE_BROKER_MEMLOCK".to_owned(),
        Value::Str("1".to_owned()),
    );
    let (code, output) = broker_main_report(Some(&Value::Object(locked)), Some(&runtime));
    #[cfg(unix)]
    {
        assert_eq!(code, 2);
        assert_eq!(
            output,
            "{\"error\": \"memory locking failed; refusing to start\", \"ok\": false}"
        );
    }
    #[cfg(not(unix))]
    {
        assert_eq!(code, 3);
        assert_eq!(
            output,
            "{\"error\": \"broker startup failed\", \"ok\": false}"
        );
    }
    let _ = &setup.temp;
}
