// SPDX-License-Identifier: Apache-2.0
//! Witness launcher configuration, wiring, exit-code and graceful-shutdown
//! tests ported from `witness_launcher_test.go` and the Python suite.

mod common;
mod support;

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::key_store::save_hybrid_keypair;
use algovoi_bubble_production::production_common::{HybridKeyPair, HybridPublicKey};
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use algovoi_bubble_production::witness::{Witness, WitnessOptions};
use algovoi_bubble_production::witness_client::{WitnessClient, WitnessClientOptions};
use algovoi_bubble_production::witness_launcher::{
    build_witness_server, lock_memory, parse_witness_config, parse_witness_config_value,
    witness_main_report, WitnessShutdown, WITNESS_LAUNCHER_REQUIRED_ENV,
};

use support::{allow_all, fixture_bytes, fixture_path, Keys, D1};

fn base_env() -> Object {
    let mut env = Object::new();
    let entries = [
        ("BUBBLE_WITNESS_KEY_FILE", "/etc/bubble-witness/witness.key"),
        (
            "BUBBLE_WITNESS_STATE_PATH",
            "/var/lib/bubble-witness/witness.json",
        ),
        ("BUBBLE_WITNESS_HOST", "witness-host"),
        ("BUBBLE_WITNESS_BROKER_HOST", "broker-host"),
        ("BUBBLE_WITNESS_BIND_HOST", "0.0.0.0"),
        ("BUBBLE_WITNESS_PORT", "8443"),
        (
            "BUBBLE_WITNESS_CERTFILE",
            "/etc/bubble-witness/tls/server.pem",
        ),
        (
            "BUBBLE_WITNESS_KEYFILE",
            "/etc/bubble-witness/tls/server.key",
        ),
        (
            "BUBBLE_WITNESS_CLIENT_CA_FILE",
            "/etc/bubble-witness/tls/client-ca.pem",
        ),
        ("BUBBLE_WITNESS_ALLOWED_CALLERS", "app-a, app-b"),
        (
            "BUBBLE_WITNESS_STREAM_GRANTS",
            "app-a:broker-audit, app-b:broker-audit",
        ),
    ];
    for (key, value) in entries {
        env.insert(key.to_owned(), Value::Str(value.to_owned()));
    }
    env
}

fn set(env: &mut Object, key: &str, value: &str) {
    env.insert(key.to_owned(), Value::Str(value.to_owned()));
}

#[test]
fn witness_launcher_parse_config() {
    let env = base_env();
    let cfg = parse_witness_config(&env).expect("parse");
    assert_eq!(cfg.port, 8443);
    assert_eq!(cfg.allowed_callers, vec!["app-a", "app-b"]);
    assert_eq!(cfg.request_timeout, 5.0);
    assert_eq!(cfg.max_connections, 16);
    assert!(cfg.memlock);
    assert!(cfg.to_string().contains("hidden"));
    assert_eq!(cfg.key_id, "witness-1");
    assert_eq!(cfg.metrics_host, "");
    assert_eq!(cfg.metrics_port, 0);
    assert!(cfg.tls_key_file().ends_with("server.key"));
    assert_eq!(cfg.stream_grants.len(), 2);
    assert_eq!(cfg.stream_grants[0].0, "app-a");
    assert_eq!(cfg.stream_grants[1].0, "app-b");
    assert_eq!(cfg.stream_grants[0].1, vec!["broker-audit"]);
    assert_eq!(cfg.stream_grants[1].1, vec!["broker-audit"]);
}

#[test]
fn witness_launcher_parse_config_refuses_bad_values() {
    let base = base_env();
    for key in WITNESS_LAUNCHER_REQUIRED_ENV {
        let mut bad = base.clone();
        set(&mut bad, key, "");
        let error = parse_witness_config(&bad).expect_err("missing config");
        assert!(
            error.message.contains("missing configuration"),
            "{key}: {}",
            error.message
        );
    }
    let cases = [
        (
            "BUBBLE_WITNESS_PORT",
            "not-a-port",
            "invalid numeric configuration",
        ),
        ("BUBBLE_WITNESS_PORT", "-1", "witness port out of range"),
        ("BUBBLE_WITNESS_PORT", "65536", "witness port out of range"),
        (
            "BUBBLE_WITNESS_REQUEST_TIMEOUT",
            "0",
            "request timeout must be a positive finite number",
        ),
        (
            "BUBBLE_WITNESS_REQUEST_TIMEOUT",
            "inf",
            "request timeout must be a positive finite number",
        ),
        (
            "BUBBLE_WITNESS_REQUEST_TIMEOUT",
            "1e30",
            "request timeout out of range",
        ),
        (
            "BUBBLE_WITNESS_MAX_CONNECTIONS",
            "0",
            "max connections out of range",
        ),
        (
            "BUBBLE_WITNESS_MAX_CONNECTIONS",
            "129",
            "max connections out of range",
        ),
        (
            "BUBBLE_WITNESS_ALLOWED_CALLERS",
            " , ",
            "allowed callers must not be empty",
        ),
        (
            "BUBBLE_WITNESS_STREAM_GRANTS",
            "ghost:broker-audit",
            "stream grant names an unknown caller or stream",
        ),
        (
            "BUBBLE_WITNESS_STREAM_GRANTS",
            "app-a-broker-audit",
            "stream grants must be caller:stream pairs",
        ),
        (
            "BUBBLE_WITNESS_METRICS_HOST",
            "127.0.0.1",
            "metrics host and port must be set together",
        ),
    ];
    for (key, value, want) in cases {
        let mut bad = base.clone();
        set(&mut bad, key, value);
        let error = parse_witness_config(&bad).expect_err("bad config");
        assert!(
            error.message.contains(want),
            "{key}={value:?}: expected {want:?}, got {:?}",
            error.message
        );
    }
    let error =
        parse_witness_config_value(&Value::Array(Vec::new())).expect_err("non-mapping environment");
    assert!(error.message.contains("environment must be a mapping"));
    let mut with_metrics = base.clone();
    set(
        &mut with_metrics,
        "BUBBLE_WITNESS_METRICS_HOST",
        "127.0.0.1",
    );
    set(&mut with_metrics, "BUBBLE_WITNESS_METRICS_PORT", "9102");
    let cfg = parse_witness_config(&with_metrics).expect("metrics parse");
    assert_eq!(cfg.metrics_port, 9102);
    let mut bad_metrics = with_metrics.clone();
    set(&mut bad_metrics, "BUBBLE_WITNESS_METRICS_PORT", "0");
    let error = parse_witness_config(&bad_metrics).expect_err("metrics port");
    assert!(error.message.contains("metrics port out of range"));
    let mut bad_metrics_text = with_metrics.clone();
    set(&mut bad_metrics_text, "BUBBLE_WITNESS_METRICS_PORT", "abc");
    let error = parse_witness_config(&bad_metrics_text).expect_err("metrics numeric");
    assert!(error.message.contains("metrics port must be numeric"));
    let mut key_id_env = base.clone();
    set(&mut key_id_env, "BUBBLE_WITNESS_KEY_ID", "  ");
    let cfg = parse_witness_config(&key_id_env).expect("default key id");
    assert_eq!(cfg.key_id, "witness-1");
    let mut memlock_off = base.clone();
    set(&mut memlock_off, "BUBBLE_WITNESS_MEMLOCK", "false");
    let cfg = parse_witness_config(&memlock_off).expect("memlock off");
    assert!(!cfg.memlock);
}

#[test]
fn witness_launcher_main_missing_configuration_cli_contract() {
    let empty = Value::Object(Object::new());
    let (code, out) = witness_main_report(Some(&empty), None);
    assert_eq!(code, 2);
    assert!(out.to_lowercase().contains("missing configuration"));
    assert!(out.contains("\"ok\": false"), "unexpected output: {out}");
}

#[test]
fn witness_launcher_lock_memory() {
    #[cfg(windows)]
    {
        assert!(lock_memory().is_ok(), "expected Windows no-op");
    }
    #[cfg(not(windows))]
    {
        let error = lock_memory().expect_err("POSIX lock memory must fail closed");
        assert!(error
            .message
            .contains("memory locking failed; refusing to start"));
    }
}

#[test]
fn witness_launcher_build_validates_key_and_metrics() {
    let cfg = parse_witness_config(&base_env()).expect("parse");
    let error = build_witness_server(&cfg, None).expect_err("key error");
    assert!(
        error.message().contains("key file is missing or unsafe"),
        "unexpected error: {}",
        error.message()
    );
    let error = build_witness_server(&cfg, Some(Arc::new(ProductionMetrics::new())))
        .expect_err("key error");
    assert!(error.message().contains("key file is missing or unsafe"));
}

fn launcher_environment(
    dir: &common::TempDir,
    keys: &Keys,
    keypair: &HybridKeyPair,
    bind_host: &str,
    port: u16,
) -> Object {
    let key_path = dir.join("witness.key");
    save_hybrid_keypair(keypair, &key_path).expect("save witness key");
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, fixture_bytes("ca.pem")).expect("write ca");
    fs::write(dir.join("ca.pem.crl"), fixture_bytes("crl-good.pem")).expect("write crl");
    let mut env = base_env();
    set(
        &mut env,
        "BUBBLE_WITNESS_KEY_FILE",
        &key_path.to_string_lossy(),
    );
    set(
        &mut env,
        "BUBBLE_WITNESS_STATE_PATH",
        &dir.join("witness.json").to_string_lossy(),
    );
    set(&mut env, "BUBBLE_WITNESS_HOST", "witness.test");
    set(&mut env, "BUBBLE_WITNESS_BROKER_HOST", "broker.test");
    set(&mut env, "BUBBLE_WITNESS_BIND_HOST", bind_host);
    set(&mut env, "BUBBLE_WITNESS_PORT", &port.to_string());
    set(
        &mut env,
        "BUBBLE_WITNESS_CERTFILE",
        &fixture_path("server.pem").to_string_lossy(),
    );
    set(
        &mut env,
        "BUBBLE_WITNESS_KEYFILE",
        &keys.path("server.key").to_string_lossy(),
    );
    set(
        &mut env,
        "BUBBLE_WITNESS_CLIENT_CA_FILE",
        &ca_path.to_string_lossy(),
    );
    set(&mut env, "BUBBLE_WITNESS_ALLOWED_CALLERS", "app-a");
    set(
        &mut env,
        "BUBBLE_WITNESS_STREAM_GRANTS",
        "app-a:broker-audit",
    );
    set(&mut env, "BUBBLE_WITNESS_MEMLOCK", "0");
    env
}

#[test]
fn witness_launcher_main_stops_metrics_when_server_start_fails() {
    let dir = common::temp_dir();
    let keys = Keys::new();
    let blocked = TcpListener::bind(("127.0.0.1", 0)).expect("blocked listen");
    let busy_port = blocked.local_addr().expect("addr").port();
    let probe = TcpListener::bind(("127.0.0.1", 0)).expect("probe listen");
    let metrics_port = probe.local_addr().expect("addr").port();
    drop(probe);
    let keypair = HybridKeyPair::generate().expect("keypair");
    let mut env = launcher_environment(&dir, &keys, &keypair, "127.0.0.1", busy_port);
    set(&mut env, "BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1");
    set(
        &mut env,
        "BUBBLE_WITNESS_METRICS_PORT",
        &metrics_port.to_string(),
    );
    let value = Value::Object(env);
    let (code, out) = witness_main_report(Some(&value), None);
    assert_eq!(code, 3, "unexpected output: {out}");
    assert!(
        out.contains("\"error\": \"witness startup failed\""),
        "unexpected output: {out}"
    );
    assert!(
        TcpListener::bind(("127.0.0.1", metrics_port)).is_ok(),
        "metrics port was not freed"
    );
    drop(blocked);
}

struct AnchorOnShutdown {
    port: u16,
    keys: Arc<Keys>,
    public: HybridPublicKey,
    ran: Arc<AtomicBool>,
}

impl WitnessShutdown for AnchorOnShutdown {
    fn wait_for_shutdown(&self) {
        let options = WitnessClientOptions {
            server_name: None,
            ca_file: fixture_path("ca.pem"),
            cert_file: fixture_path("client.pem"),
            key_file: self.keys.path("client.key"),
            anchor_public: self.public.clone(),
            caller_id: "app-a".to_owned(),
            timeout: None,
            revocation: Some(allow_all()),
        };
        let client =
            WitnessClient::new("127.0.0.1", i64::from(self.port), options).expect("client");
        let receipt = client.anchor("broker-audit", 1, D1).expect("live anchor");
        assert_eq!(receipt.get("sequence").and_then(Value::as_i64), Some(1));
        self.ran.store(true, Ordering::SeqCst);
    }
}

#[test]
fn witness_launcher_graceful_shutdown() {
    let dir = common::temp_dir();
    let keys = Arc::new(Keys::new());
    let probe = TcpListener::bind(("127.0.0.1", 0)).expect("probe");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);
    let metrics_probe = TcpListener::bind(("127.0.0.1", 0)).expect("metrics probe");
    let metrics_port = metrics_probe.local_addr().expect("addr").port();
    drop(metrics_probe);
    let keypair = HybridKeyPair::generate().expect("keypair");
    let public = keypair.public().clone();
    let mut env = launcher_environment(&dir, &keys, &keypair, "127.0.0.1", port);
    set(&mut env, "BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1");
    set(
        &mut env,
        "BUBBLE_WITNESS_METRICS_PORT",
        &metrics_port.to_string(),
    );
    let ran = Arc::new(AtomicBool::new(false));
    let shutdown = AnchorOnShutdown {
        port,
        keys: Arc::clone(&keys),
        public,
        ran: Arc::clone(&ran),
    };
    let value = Value::Object(env);
    let (code, out) = witness_main_report(Some(&value), Some(&shutdown));
    assert_eq!(code, 0, "unexpected output: {out}");
    assert!(out.is_empty());
    assert!(ran.load(Ordering::SeqCst), "shutdown hook did not run");
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err(),
        "witness listener still accepting after stop"
    );
    assert!(
        TcpListener::bind(("127.0.0.1", metrics_port)).is_ok(),
        "metrics port was not freed"
    );
    let store = Witness::new(
        &keypair,
        dir.join("witness.json"),
        WitnessOptions {
            host: "witness.test".to_owned(),
            broker_host: "broker.test".to_owned(),
            key_id: Some("witness-1".to_owned()),
            ..WitnessOptions::default()
        },
    )
    .expect("store");
    let head = store.head("broker-audit").expect("head").expect("present");
    assert_eq!(head.get("sequence").and_then(Value::as_i64), Some(1));
}
