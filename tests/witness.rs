// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{loads, Object, Value};
use algovoi_bubble_production::production_common::HybridKeyPair;
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use algovoi_bubble_production::witness::{
    verify_receipt, verify_receipt_object, witness_process_alive_platform, Witness, WitnessError,
    WitnessOptions, WITNESS_SCHEMA,
};

fn ops_keypair(fx: &Object) -> HybridKeyPair {
    let witness = common::as_map(fx.get("witness").expect("witness fixture"));
    let classical = must_hex_to_bytes(common::as_str(
        witness.get("classical_seed").expect("classical_seed"),
    ));
    let pqc = must_hex_to_bytes(common::as_str(witness.get("pqc_seed").expect("pqc_seed")));
    HybridKeyPair::from_private_seeds(&classical, &pqc).expect("keypair")
}

fn witness_options() -> WitnessOptions {
    WitnessOptions {
        host: "h-witness".to_owned(),
        broker_host: "h-broker".to_owned(),
        ..WitnessOptions::default()
    }
}

fn expect_message<T>(result: Result<T, WitnessError>, want: &str) -> WitnessError {
    let Err(error) = result else {
        panic!("expected WitnessError {want:?}");
    };
    assert_eq!(error.message(), want);
    error
}

#[test]
fn witness_inherited_object_names_not_entries() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let w = Witness::new(&ops_keypair(&fx), dir.join("state.json"), witness_options())
        .expect("witness");
    assert!(w.head("constructor").expect("head absent").is_none());
    w.anchor("constructor", 1, &"2".repeat(64)).expect("anchor");
    let head = w.head("constructor").expect("head").expect("present");
    assert_eq!(common::as_i64(head.get("sequence").expect("sequence")), 1);
    assert!(w.head("toString").expect("head absent").is_none());
}

#[test]
fn witness_live_lock_not_stolen_by_age() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let state_path = dir.join("state.json");
    let counter = Arc::new(AtomicU64::new(0));
    let clock_counter = Arc::clone(&counter);
    let w = Witness::new(
        &ops_keypair(&fx),
        &state_path,
        WitnessOptions {
            host: "h-witness".to_owned(),
            broker_host: "h-broker".to_owned(),
            clock: Some(Arc::new(move || {
                let step = clock_counter.fetch_add(1, Ordering::SeqCst) + 1;
                UNIX_EPOCH + Duration::from_secs(1000 + step * 20)
            })),
            process_alive: Some(Arc::new(|_pid| true)),
            ..WitnessOptions::default()
        },
    )
    .expect("witness");
    let lock_path = dir.join("state.json.lock.go");
    fs::write(
        &lock_path,
        "{\"pid\":424242,\"ts\":1,\"token\":\"foreign\"}",
    )
    .expect("write lock");
    let error = expect_message(
        w.anchor("s1", 1, &"3".repeat(64)),
        "witness state lock could not be acquired",
    );
    assert!(!error.is_rollback());
    assert!(!error.is_conflict());
}

#[test]
fn witness_eperm_liveness_keeps_lock_protected() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let state_path = dir.join("state.json");
    let counter = Arc::new(AtomicU64::new(0));
    let clock_counter = Arc::clone(&counter);
    let w = Witness::new(
        &ops_keypair(&fx),
        &state_path,
        WitnessOptions {
            host: "h-witness".to_owned(),
            broker_host: "h-broker".to_owned(),
            clock: Some(Arc::new(move || {
                let step = clock_counter.fetch_add(1, Ordering::SeqCst) + 1;
                UNIX_EPOCH + Duration::from_secs(1000 + step * 20)
            })),
            // EPERM semantics: the foreign owner exists but belongs to
            // another user, so it is treated as alive.
            process_alive: Some(Arc::new(|_pid| true)),
            ..WitnessOptions::default()
        },
    )
    .expect("witness");
    let lock_path = dir.join("state.json.lock.go");
    fs::write(
        &lock_path,
        "{\"pid\":424243,\"ts\":1,\"token\":\"foreign\"}",
    )
    .expect("write lock");
    expect_message(
        w.anchor("s2", 1, &"4".repeat(64)),
        "witness state lock could not be acquired",
    );
}

#[test]
fn witness_lock_previous_process_same_pid_stale() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let state_path = dir.join("state.json");
    let w = Witness::new(&ops_keypair(&fx), &state_path, witness_options()).expect("witness");
    let lock_path = dir.join("state.json.lock.go");
    let payload = format!(
        "{{\"pid\":{},\"ts\":0,\"token\":\"old\",\"proc\":\"another-instance\"}}",
        std::process::id()
    );
    fs::write(&lock_path, payload).expect("write lock");
    let receipt = w.anchor("s3", 1, &"5".repeat(64)).expect("anchor");
    assert_eq!(
        common::as_i64(receipt.get("sequence").expect("sequence")),
        1
    );
    assert!(!lock_path.exists());
}

#[test]
fn witness_loads_python_state_enforces_heads() {
    let fx = common::fixture();
    let witness_fixture = common::as_map(fx.get("witness").expect("witness"));
    let dir = common::temp_dir();
    let work = dir.join("witness");
    common::copy_dir_all(&common::fixture_dir("witness"), &work);
    let kp = ops_keypair(&fx);
    let w = Witness::new(&kp, work.join("state.json"), witness_options()).expect("witness");
    assert_eq!(w.to_string(), "Witness(<private key hidden>)");
    assert_eq!(w.anchor_id(), "witness-1");
    let stream = common::as_str(witness_fixture.get("stream").expect("stream"));
    let head = w.head(stream).expect("head").expect("present");
    common::assert_canon_equal(
        &Value::Object(head),
        witness_fixture.get("head").expect("head"),
    );
    let first_receipt = witness_fixture.get("first_receipt").expect("first_receipt");
    assert!(verify_receipt(first_receipt, w.public()));
    assert!(common::as_bool(
        witness_fixture.get("verify_first").expect("verify_first")
    ));
    assert!(w.head("no-such-stream").expect("absent").is_none());

    let errors = common::as_map(witness_fixture.get("errors").expect("errors"));
    let d1 = "1".repeat(64);
    let d2 = "2".repeat(64);
    let d3 = "3".repeat(64);
    let d4 = "4".repeat(64);
    let error = expect_message(w.anchor("s1", 1, &d2), "witness head rollback refused");
    assert!(error.is_rollback());
    let error = expect_message(
        w.anchor("s1", 4, &d2),
        common::as_str(errors.get("gap").expect("gap")),
    );
    assert!(error.is_rollback());
    expect_message(
        w.anchor("s1", 0, &d1),
        common::as_str(errors.get("bad_seq").expect("bad_seq")),
    );
    expect_message(
        w.anchor("s1", 2, &"zz".repeat(32)),
        common::as_str(errors.get("bad_digest").expect("bad_digest")),
    );
    let error = expect_message(
        w.anchor("s2", 2, &d1),
        common::as_str(errors.get("genesis").expect("genesis")),
    );
    assert!(error.is_rollback());

    // Torn lock left by a crashed writer must not wedge the witness.
    let lock_path = work.join("state.json.lock.go");
    fs::write(&lock_path, "{partial").expect("write lock");
    let r3 = w.anchor("s1", 3, &d3).expect("anchor 3");
    assert!(!lock_path.exists());
    assert!(verify_receipt_object(&r3, w.public()));
    let again = w.anchor("s1", 3, &d3).expect("idempotent");
    common::assert_canon_equal(&Value::Object(again), &Value::Object(r3.clone()));
    let error = expect_message(
        w.anchor("s1", 3, &d4),
        common::as_str(errors.get("conflict").expect("conflict")),
    );
    assert!(error.is_conflict());
    let head_after = w.head("s1").expect("head").expect("present");
    assert_eq!(
        common::as_i64(head_after.get("sequence").expect("sequence")),
        3
    );

    let mut bad = r3.clone();
    bad.insert("digest".to_owned(), Value::Str("9".repeat(64)));
    assert!(!verify_receipt_object(&bad, w.public()));
    let mut bad2 = r3.clone();
    let mut statement = bad2
        .get("statement")
        .and_then(Value::as_object)
        .expect("statement")
        .clone();
    let mut payload = statement
        .get("payload")
        .and_then(Value::as_object)
        .expect("payload")
        .clone();
    payload.insert("sequence".to_owned(), Value::Int(4));
    statement.insert("payload".to_owned(), Value::Object(payload));
    bad2.insert("statement".to_owned(), Value::Object(statement));
    assert!(!verify_receipt_object(&bad2, w.public()));

    let error = expect_message(
        Witness::new(
            &kp,
            dir.join("x.json"),
            WitnessOptions {
                host: "h-broker".to_owned(),
                broker_host: "h-broker.".to_owned(),
                ..WitnessOptions::default()
            },
        ),
        "witness must be on a separate host from the broker",
    );
    assert!(!error.is_rollback());
    let error = Witness::new(
        &kp,
        dir.join("x.json"),
        WitnessOptions {
            host: "h!w".to_owned(),
            broker_host: "h-broker".to_owned(),
            ..WitnessOptions::default()
        },
    )
    .expect_err("bad token");
    assert_eq!(error.message(), "witness host must be a bounded token");
}

#[test]
fn witness_null_and_dead_locks_reclaimed() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let state_path = dir.join("state.json");
    let w = Witness::new(&ops_keypair(&fx), &state_path, witness_options()).expect("witness");
    let lock_path = dir.join("state.json.lock.go");
    fs::write(&lock_path, "null").expect("write null lock");
    let receipt = w.anchor("stream-1", 1, &"2".repeat(64)).expect("anchor");
    assert_eq!(
        common::as_i64(receipt.get("sequence").expect("sequence")),
        1
    );
    assert!(!lock_path.exists());
    assert_eq!(
        common::as_i64(
            w.head("stream-1")
                .expect("head")
                .expect("present")
                .get("sequence")
                .expect("sequence")
        ),
        1
    );

    let dead_path = dir.join("dead.json");
    let dead = Witness::new(
        &ops_keypair(&fx),
        &dead_path,
        WitnessOptions {
            host: "h-witness".to_owned(),
            broker_host: "h-broker".to_owned(),
            process_alive: Some(Arc::new(|_pid| false)),
            ..WitnessOptions::default()
        },
    )
    .expect("dead witness");
    let dead_lock = dir.join("dead.json.lock.go");
    fs::write(
        &dead_lock,
        "{\"pid\":424243,\"ts\":1,\"token\":\"foreign\"}",
    )
    .expect("write dead lock");
    dead.anchor("s", 1, &"3".repeat(64))
        .expect("reclaimed anchor");
    assert!(!dead_lock.exists());
    assert!(!dir.join("dead.json.lock.go.reclaim").exists());
}

#[test]
fn witness_lock_publish_failure_honours_timeout() {
    if cfg!(windows) {
        // Mirrors the Go test skip: long-basename name limit differs on Windows.
        return;
    }
    let fx = common::fixture();
    let dir = common::temp_dir();
    let state_path = dir.join("a".repeat(225));
    let counter = Arc::new(AtomicU64::new(0));
    let clock_counter = Arc::clone(&counter);
    let w = Witness::new(
        &ops_keypair(&fx),
        &state_path,
        WitnessOptions {
            host: "h-witness".to_owned(),
            broker_host: "h-broker".to_owned(),
            clock: Some(Arc::new(move || {
                let step = clock_counter.fetch_add(1, Ordering::SeqCst) + 1;
                UNIX_EPOCH + Duration::from_secs(1000 + step * 20)
            })),
            ..WitnessOptions::default()
        },
    )
    .expect("witness");
    expect_message(
        w.anchor("s1", 1, &"7".repeat(64)),
        "witness state lock could not be acquired",
    );
}

#[test]
fn witness_metrics_and_ordered_heads() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let metrics = Arc::new(ProductionMetrics::new());
    let w = Witness::new(
        &kp,
        dir.join("witness.json"),
        WitnessOptions {
            host: "h-witness".to_owned(),
            broker_host: "h-broker".to_owned(),
            key_id: Some("witness-1".to_owned()),
            metrics: Some(Arc::clone(&metrics)),
            ..WitnessOptions::default()
        },
    )
    .expect("witness");
    let first = w
        .anchor("broker-audit", 1, &"11".repeat(32))
        .expect("first");
    let second = w
        .anchor("broker-audit", 2, &"22".repeat(32))
        .expect("second");
    assert_eq!(common::as_i64(first.get("sequence").expect("seq")), 1);
    assert_eq!(
        common::as_str(first.get("digest").expect("digest")),
        "11".repeat(32)
    );
    assert_eq!(common::as_i64(second.get("sequence").expect("seq")), 2);
    assert!(verify_receipt_object(&first, w.public()));
    assert!(verify_receipt(&Value::Object(first.clone()), w.public()));
    assert!(verify_receipt_object(&second, w.public()));
    let head = w.head("broker-audit").expect("head").expect("present");
    assert_eq!(
        common::as_str(head.get("digest").expect("digest")),
        "22".repeat(32)
    );
    let retry = w
        .anchor("broker-audit", 2, &"22".repeat(32))
        .expect("retry");
    common::assert_canon_equal(
        &Value::Object(retry.clone()),
        &Value::Object(second.clone()),
    );
    assert_eq!(
        common::as_i64(
            w.head("broker-audit")
                .expect("head")
                .expect("present")
                .get("sequence")
                .expect("sequence")
        ),
        2
    );
    assert!(matches!(
        w.anchor("broker-audit", 2, &"33".repeat(32)),
        Err(WitnessError::Conflict(ref message)) if message == "witness head conflict at sequence"
    ));
    assert!(matches!(
        w.anchor("broker-audit", 4, &"44".repeat(32)),
        Err(WitnessError::Rollback(ref message)) if message == "witness sequence gap refused"
    ));
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("witness_conflicts_total{reason=\"witness_conflict\"} 1"),
        "rendered: {rendered}"
    );
    assert!(
        rendered.contains("witness_conflicts_total{reason=\"head_conflict\"} 1"),
        "rendered: {rendered}"
    );

    let mut tampered = second.clone();
    tampered.insert("digest".to_owned(), Value::Str("99".repeat(32)));
    assert!(!verify_receipt_object(&tampered, w.public()));
    let other = HybridKeyPair::generate().expect("other");
    assert!(!verify_receipt_object(&retry, other.public()));
}

#[test]
fn witness_persists_and_validates_state() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let path = dir.join("w.json");
    let first = Witness::new(&kp, &path, witness_options()).expect("first");
    first.anchor("s", 1, &"aa".repeat(32)).expect("anchor");
    let second = Witness::new(&kp, &path, witness_options()).expect("second");
    assert_eq!(
        common::as_i64(
            second
                .head("s")
                .expect("head")
                .expect("present")
                .get("sequence")
                .expect("sequence")
        ),
        1
    );
    assert!(matches!(
        second.anchor("s", 1, &"bb".repeat(32)),
        Err(WitnessError::Conflict(_))
    ));

    // A stale instance reloads state under the lock and cannot overwrite.
    let live = Witness::new(&kp, &path, witness_options()).expect("live");
    let stale = Witness::new(&kp, &path, witness_options()).expect("stale");
    live.anchor("s", 2, &"22".repeat(32)).expect("live anchor");
    assert!(matches!(
        stale.anchor("s", 2, &"33".repeat(32)),
        Err(WitnessError::Conflict(_))
    ));
    let fresh = Witness::new(&kp, &path, witness_options()).expect("fresh");
    let head = fresh.head("s").expect("head").expect("present");
    assert_eq!(common::as_i64(head.get("sequence").expect("seq")), 2);
    assert_eq!(
        common::as_str(head.get("digest").expect("digest")),
        "22".repeat(32)
    );

    // Host separation normalises case and trailing dots.
    for (host, broker) in [
        ("h-broker", "h-broker"),
        ("H-BROKER", "h-broker"),
        ("h-broker.", "h-broker"),
    ] {
        let error = Witness::new(
            &kp,
            dir.join("case.json"),
            WitnessOptions {
                host: host.to_owned(),
                broker_host: broker.to_owned(),
                ..WitnessOptions::default()
            },
        )
        .expect_err("same host");
        assert_eq!(
            error.message(),
            "witness must be on a separate host from the broker"
        );
    }
    let error = Witness::new(
        &kp,
        dir.join("keyid.json"),
        WitnessOptions {
            host: "h-witness".to_owned(),
            broker_host: "h-broker".to_owned(),
            key_id: Some("bad!".to_owned()),
            ..WitnessOptions::default()
        },
    )
    .expect_err("bad key id");
    assert_eq!(error.message(), "witness key_id must be a bounded token");

    // Malformed anchor inputs.
    let w = Witness::new(&kp, path.clone(), witness_options()).expect("w");
    expect_message(
        w.anchor("", 1, &"11".repeat(32)),
        "stream_id must be a bounded token",
    );
    expect_message(
        w.anchor("s", 0, &"11".repeat(32)),
        "sequence must be an integer >= 1",
    );
    expect_message(
        w.anchor("s", 1, "not-a-digest"),
        "digest must be 64 lowercase hex characters",
    );
    expect_message(w.head("bad!"), "stream_id must be a bounded token");

    // Malformed state files.
    let cases: [(&str, &str); 5] = [
        ("{partial", "witness state is unreadable"),
        ("[]", "witness state is malformed"),
        (
            "{\"schema\":\"wrong\",\"streams\":{}}",
            "witness state is malformed",
        ),
        (
            "{\"schema\":\"bubble-production-witness-v1\",\"streams\":{\"s1\":{\"sequence\":0,\"digest\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"receipt\":{}}}}",
            "witness state entry is malformed",
        ),
        (
            "{\"extra\":1,\"schema\":\"bubble-production-witness-v1\",\"streams\":{}}",
            "witness state is malformed",
        ),
    ];
    for (index, (body, message)) in cases.iter().enumerate() {
        let state_path = dir.join(format!("bad-{index}.json"));
        fs::write(&state_path, body).expect("write state");
        let error = Witness::new(&kp, &state_path, witness_options()).expect_err("malformed state");
        assert_eq!(error.message(), *message, "case {index}");
    }

    // Fixture state schema is accepted when loaded through the public gate.
    assert_eq!(WITNESS_SCHEMA, "bubble-production-witness-v1");
    let parsed =
        loads("{\"schema\":\"bubble-production-witness-v1\",\"streams\":{}}").expect("parse");
    assert_eq!(parsed.len(), 2);
}

#[test]
fn witness_process_alive_platform_probe() {
    assert!(!witness_process_alive_platform(0));
    assert!(!witness_process_alive_platform(-1));
    assert!(witness_process_alive_platform(
        i64::from(std::process::id())
    ));
}
