// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use algovoi_bubble_production::audit_log::{
    AuditAnchorFn, AuditAnchorVerifier, AuditEntry, AuditError, AuditHeadOwner, AuditLog,
    AuditLogOptions, GENESIS_HASH,
};
use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{dumps, Object, Value};
use algovoi_bubble_production::production_common::{HybridKeyPair, PRODUCTION_SUITE};
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use algovoi_bubble_production::witness::{
    verify_receipt, verify_receipt_object, Witness, WitnessOptions,
};

fn ops_keypair(fx: &Object) -> HybridKeyPair {
    let witness = common::as_map(fx.get("witness").expect("witness fixture"));
    let classical = must_hex_to_bytes(common::as_str(
        witness.get("classical_seed").expect("classical_seed"),
    ));
    let pqc = must_hex_to_bytes(common::as_str(witness.get("pqc_seed").expect("pqc_seed")));
    HybridKeyPair::from_private_seeds(&classical, &pqc).expect("keypair")
}

fn witness_for(keypair: &HybridKeyPair, path: impl AsRef<Path>) -> Arc<Witness> {
    Arc::new(
        Witness::new(
            keypair,
            path,
            WitnessOptions {
                host: "h-witness".to_owned(),
                broker_host: "h-broker".to_owned(),
                ..WitnessOptions::default()
            },
        )
        .expect("witness"),
    )
}

fn witness_anchor(witness: &Arc<Witness>) -> AuditAnchorFn {
    let witness = Arc::clone(witness);
    Arc::new(move |stream_id, sequence, digest| {
        witness
            .anchor(stream_id, sequence, digest)
            .map(Value::Object)
            .map_err(|error| AuditError::base(error.message().to_owned()))
    })
}

fn witness_verifier(witness: &Arc<Witness>) -> AuditAnchorVerifier {
    let witness = Arc::clone(witness);
    Arc::new(move |receipt: &Object| verify_receipt_object(receipt, witness.public()))
}

fn stub_anchor() -> AuditAnchorFn {
    Arc::new(|stream_id, sequence, digest| {
        let mut map = Object::new();
        map.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
        map.insert("sequence".to_owned(), Value::Int(sequence));
        map.insert("digest".to_owned(), Value::Str(digest.to_owned()));
        map.insert("anchor_id".to_owned(), Value::Str("test-anchor".to_owned()));
        map.insert(
            "signature".to_owned(),
            Value::Str("verified-by-stub".to_owned()),
        );
        Ok(Value::Object(map))
    })
}

fn true_verifier() -> AuditAnchorVerifier {
    Arc::new(|_: &Object| true)
}

fn entry(caller: &str, request_digest: String) -> AuditEntry {
    AuditEntry {
        record_type: "broker_request".to_owned(),
        caller: caller.to_owned(),
        operation: "sign".to_owned(),
        key_id: "key-1".to_owned(),
        algorithm: PRODUCTION_SUITE.to_owned(),
        request_digest,
        outcome: "ok".to_owned(),
        message_digest: String::new(),
    }
}

fn records_value(records: &[Object]) -> Value {
    Value::Array(records.iter().cloned().map(Value::Object).collect())
}

fn clone_map(map: &Object) -> Object {
    let text = dumps(&Value::Object(map.clone())).expect("dump");
    algovoi_bubble_production::core::canon::loads(&text).expect("loads")
}

fn write_json(path: &Path, value: &Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    let text = dumps(value).expect("dump json");
    fs::write(path, text).expect("write json");
}

#[test]
fn audit_log_loads_verifies_extends() {
    let fx = common::fixture();
    let audit_fixture = common::as_map(fx.get("audit_log").expect("audit_log"));
    let dir = common::temp_dir();
    let work = dir.join("audit");
    common::copy_dir_all(&common::fixture_dir("audit"), &work);
    let kp = ops_keypair(&fx);
    let witness = witness_for(&kp, work.join("witness.json"));
    let stream_id = common::as_str(audit_fixture.get("stream_id").expect("stream_id"));
    let log = AuditLog::new(
        work.join("audit.jsonl"),
        &kp,
        AuditLogOptions {
            anchor: Some(witness_anchor(&witness)),
            anchor_verifier: Some(witness_verifier(&witness)),
            stream_id: Some(stream_id.to_owned()),
            clock: Some(Arc::new(|| 1002)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    assert_eq!(log.stream_id(), stream_id);
    let expected_head = common::as_list(audit_fixture.get("head").expect("head"));
    let (seq, head_hash) = log.head();
    assert_eq!(seq, common::as_i64(&expected_head[0]));
    assert_eq!(head_hash, common::as_str(&expected_head[1]));
    let records = log.verify().expect("verify");
    common::assert_canon_equal(
        &records_value(&records),
        audit_fixture.get("records").expect("records"),
    );

    let fixture_records = common::as_list(audit_fixture.get("records").expect("records"));
    let first_record = common::as_map(&fixture_records[0]);
    let first_payload = common::as_map(first_record.get("payload").expect("payload"));
    let algorithm = common::as_str(first_payload.get("algorithm").expect("algorithm"));
    let third = log
        .append(&AuditEntry {
            record_type: "broker_request".to_owned(),
            caller: "app-c".to_owned(),
            operation: "sign".to_owned(),
            key_id: "key-1".to_owned(),
            algorithm: algorithm.to_owned(),
            request_digest: "d".repeat(64),
            outcome: "ok".to_owned(),
            message_digest: String::new(),
        })
        .expect("append");
    let records = log.verify().expect("verify after append");
    assert_eq!(records.len(), 3);
    let payload = common::as_map(records[2].get("payload").expect("payload"));
    assert_eq!(
        common::as_i64(payload.get("sequence").expect("sequence")),
        3
    );
    assert_eq!(
        common::as_str(payload.get("previous_hash").expect("previous_hash")),
        common::as_str(&expected_head[1])
    );
    assert_eq!(
        common::as_i64(payload.get("timestamp").expect("timestamp")),
        1002
    );
    assert_eq!(records[2].get("record_hash"), third.get("record_hash"));
    let head = witness
        .head(stream_id)
        .expect("witness head")
        .expect("present");
    assert_eq!(common::as_i64(head.get("sequence").expect("sequence")), 3);
    assert_eq!(head.get("digest"), third.get("record_hash"));

    let error = log
        .append(&AuditEntry {
            record_type: "Bad-Type".to_owned(),
            caller: "app-a".to_owned(),
            operation: "sign".to_owned(),
            key_id: "key-1".to_owned(),
            algorithm: algorithm.to_owned(),
            request_digest: "a".repeat(64),
            outcome: "ok".to_owned(),
            message_digest: String::new(),
        })
        .expect_err("bad record type");
    let errors = common::as_map(audit_fixture.get("errors").expect("errors"));
    assert_eq!(
        error.message(),
        common::as_str(errors.get("bad_record_type").expect("bad_record_type"))
    );
    assert!(!error.is_anchor());
}

#[test]
fn audit_log_refuses_rolled_back_and_missing_log() {
    let fx = common::fixture();
    let audit_fixture = common::as_map(fx.get("audit_log").expect("audit_log"));
    let dir = common::temp_dir();
    let kp = ops_keypair(&fx);
    let witness = witness_for(&kp, dir.join("witness.json"));
    let log_path = dir.join("audit.jsonl");
    let stream_id = common::as_str(audit_fixture.get("stream_id").expect("stream_id"));
    let options = || AuditLogOptions {
        anchor: Some(witness_anchor(&witness)),
        anchor_verifier: Some(witness_verifier(&witness)),
        anchor_owner: Some(Arc::clone(&witness) as Arc<dyn AuditHeadOwner>),
        stream_id: Some(stream_id.to_owned()),
        clock: Some(Arc::new(|| 1002)),
        ..AuditLogOptions::default()
    };
    let log = AuditLog::new(&log_path, &kp, options()).expect("audit log");
    let fixture_records = common::as_list(audit_fixture.get("records").expect("records"));
    let first_payload = common::as_map(
        common::as_map(&fixture_records[0])
            .get("payload")
            .expect("payload"),
    );
    let algorithm = common::as_str(first_payload.get("algorithm").expect("algorithm"));
    for caller in ["app-a", "app-b", "app-c"] {
        let mut item = entry(caller, "e".repeat(64));
        item.algorithm = algorithm.to_owned();
        log.append(&item).expect("append");
    }
    let head = witness.head(stream_id).expect("head").expect("present");
    assert_eq!(common::as_i64(head.get("sequence").expect("sequence")), 3);
    let log = AuditLog::new(&log_path, &kp, options()).expect("reload");
    assert_eq!(log.verify().expect("verify").len(), 3);

    let raw = fs::read_to_string(&log_path).expect("read log");
    let first_line = raw
        .split('\n')
        .find(|line| !line.is_empty())
        .expect("first line");
    fs::write(&log_path, format!("{first_line}\n")).expect("truncate");
    let error = AuditLog::new(&log_path, &kp, options()).expect_err("rollback");
    assert_eq!(
        error.message(),
        "audit anchor head does not match local audit head"
    );

    let missing_witness = witness_for(&kp, dir.join("witness-missing.json"));
    let missing_path = dir.join("missing.jsonl");
    let missing_options = || AuditLogOptions {
        anchor: Some(witness_anchor(&missing_witness)),
        anchor_verifier: Some(witness_verifier(&missing_witness)),
        anchor_owner: Some(Arc::clone(&missing_witness) as Arc<dyn AuditHeadOwner>),
        stream_id: Some(stream_id.to_owned()),
        clock: Some(Arc::new(|| 1002)),
        ..AuditLogOptions::default()
    };
    let missing_log = AuditLog::new(&missing_path, &kp, missing_options()).expect("missing log");
    let mut item = entry("app-a", "a".repeat(64));
    item.algorithm = algorithm.to_owned();
    missing_log.append(&item).expect("append");
    fs::remove_file(&missing_path).expect("remove");
    let error =
        AuditLog::new(&missing_path, &kp, missing_options()).expect_err("missing log refused");
    assert_eq!(
        error.message(),
        "audit anchor head does not match local audit head"
    );
}

#[test]
fn audit_log_pending_cleanup_failure_keeps_head() {
    let fx = common::fixture();
    let audit_fixture = common::as_map(fx.get("audit_log").expect("audit_log"));
    let dir = common::temp_dir();
    let kp = ops_keypair(&fx);
    let witness = witness_for(&kp, dir.join("witness.json"));
    let log_path = dir.join("audit.jsonl");
    let fail_pending = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&fail_pending);
    let remove_file = Arc::new(move |path: &Path| -> io::Result<()> {
        if flag.load(Ordering::SeqCst) && path.to_string_lossy().ends_with(".pending") {
            flag.store(false, Ordering::SeqCst);
            return Err(io::Error::other("simulated EPERM"));
        }
        fs::remove_file(path)
    });
    let stream_id = common::as_str(audit_fixture.get("stream_id").expect("stream_id"));
    let log = AuditLog::new(
        &log_path,
        &kp,
        AuditLogOptions {
            anchor: Some(witness_anchor(&witness)),
            anchor_verifier: Some(witness_verifier(&witness)),
            anchor_owner: Some(Arc::clone(&witness) as Arc<dyn AuditHeadOwner>),
            stream_id: Some(stream_id.to_owned()),
            clock: Some(Arc::new(|| 1002)),
            remove_file: Some(remove_file),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    let error = log
        .append(&entry("app-a", "f".repeat(64)))
        .expect_err("pending clear");
    assert_eq!(
        error.message(),
        "audit pending anchor file could not be cleared"
    );
    assert_eq!(log.head().0, 1);
    log.append(&entry("app-b", "f".repeat(64)))
        .expect("second append");
    let records = log.verify().expect("verify");
    assert_eq!(records.len(), 2);
}

#[test]
fn audit_log_anchor_failure_rolls_back_and_tampering_detected() {
    let fx = common::fixture();
    let audit_fixture = common::as_map(fx.get("audit_log").expect("audit_log"));
    let errors = common::as_map(audit_fixture.get("errors").expect("errors"));
    let dir = common::temp_dir();
    let kp = ops_keypair(&fx);
    let log_path = dir.join("fail.jsonl");
    let log = AuditLog::new(
        &log_path,
        &kp,
        AuditLogOptions {
            anchor: Some(Arc::new(|_, _, _| Err(AuditError::base("anchor down")))),
            anchor_verifier: Some(true_verifier()),
            stream_id: Some("broker-audit".to_owned()),
            clock: Some(Arc::new(|| 1234)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    let error = log
        .append(&AuditEntry {
            record_type: "broker_request".to_owned(),
            caller: "app-a".to_owned(),
            operation: "sign".to_owned(),
            key_id: "key-1".to_owned(),
            algorithm: "bubble-production-v1".to_owned(),
            request_digest: "a".repeat(64),
            outcome: "ok".to_owned(),
            message_digest: String::new(),
        })
        .expect_err("anchor error");
    assert!(error.is_anchor());
    assert_eq!(
        error.message(),
        common::as_str(errors.get("anchor_failed").expect("anchor_failed"))
    );
    assert_eq!(log.verify().expect("verify").len(), 0);
    let (seq, head) = log.head();
    assert_eq!(
        seq,
        common::as_i64(errors.get("anchor_fail_head").expect("head"))
    );
    assert_eq!(head, GENESIS_HASH);
    let size = fs::metadata(&log_path).expect("stat").len();
    assert_eq!(
        size,
        common::as_i64(errors.get("anchor_fail_size").expect("size")) as u64
    );

    let raw =
        fs::read_to_string(common::fixture_dir("audit").join("audit.jsonl")).expect("read fixture");
    let replaced = raw.replacen("\"sequence\": 2", "\"sequence\": 3", 1);
    let tampered = dir.join("tampered.jsonl");
    fs::write(&tampered, replaced).expect("write tampered");
    let error = AuditLog::new(
        &tampered,
        &kp,
        AuditLogOptions {
            anchor: Some(Arc::new(|_, _, _| Ok(Value::Object(Object::new())))),
            anchor_verifier: Some(true_verifier()),
            stream_id: Some("broker-audit".to_owned()),
            ..AuditLogOptions::default()
        },
    )
    .expect_err("tampered");
    assert_eq!(
        error.message(),
        common::as_str(errors.get("tampered").expect("tampered"))
    );
}

#[test]
fn audit_log_rejects_unsigned_forged_anchor_receipt_and_rolls_back() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let path = dir.join("audit.jsonl");
    let log = AuditLog::new(
        &path,
        &kp,
        AuditLogOptions {
            anchor: Some(Arc::new(|stream_id, sequence, digest| {
                let mut map = Object::new();
                map.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
                map.insert("sequence".to_owned(), Value::Int(sequence));
                map.insert("digest".to_owned(), Value::Str(digest.to_owned()));
                map.insert("anchor_id".to_owned(), Value::Str("forged".to_owned()));
                Ok(Value::Object(map))
            })),
            clock: Some(Arc::new(|| 1_700_000_000)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    let error = log
        .append(&entry("app-a", "ab".repeat(32)))
        .expect_err("forged receipt");
    assert_eq!(
        error.message(),
        "anchor receipt verification key is unavailable"
    );
    assert!(error.is_anchor());
    assert!(!path.exists() || fs::metadata(&path).expect("stat").len() == 0);
    assert_eq!(log.head(), (0, GENESIS_HASH.to_owned()));
}

#[test]
fn audit_log_shape_checks_precede_permissive_verifier() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let path = dir.join("audit.jsonl");
    let log = AuditLog::new(
        &path,
        &kp,
        AuditLogOptions {
            anchor: Some(Arc::new(|stream_id, sequence, _digest| {
                let mut map = Object::new();
                map.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
                map.insert("sequence".to_owned(), Value::Int(sequence));
                map.insert("digest".to_owned(), Value::Str("00".repeat(32)));
                map.insert("anchor_id".to_owned(), Value::Str("x".to_owned()));
                Ok(Value::Object(map))
            })),
            anchor_verifier: Some(Arc::new(|_: &Object| true)),
            clock: Some(Arc::new(|| 1_700_000_000)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    let error = log
        .append(&entry("app-a", "ab".repeat(32)))
        .expect_err("digest mismatch");
    assert_eq!(error.message(), "anchor receipt digest mismatch");
    assert!(error.is_anchor());
    assert!(!path.exists() || fs::metadata(&path).expect("stat").len() == 0);
    assert!(!dir.join("audit.jsonl.pending").exists());
}

#[test]
fn audit_log_pending_recovery_accepts_line_already_in_log() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let kp = ops_keypair(&fx);
    let witness = witness_for(&kp, dir.join("witness.json"));
    let path = dir.join("audit.jsonl");
    let options = || AuditLogOptions {
        anchor: Some(witness_anchor(&witness)),
        anchor_verifier: Some(witness_verifier(&witness)),
        clock: Some(Arc::new(|| 1)),
        ..AuditLogOptions::default()
    };
    let log = AuditLog::new(&path, &kp, options()).expect("audit log");
    let record = log
        .append(&entry("app-a", "ab".repeat(32)))
        .expect("append");
    let digest = common::as_str(record.get("record_hash").expect("record_hash"));
    let line = fs::read_to_string(&path).expect("read log");
    let mut pending = Object::new();
    pending.insert("sequence".to_owned(), Value::Int(1));
    pending.insert("digest".to_owned(), Value::Str(digest.to_owned()));
    pending.insert("line".to_owned(), Value::Str(line));
    let pending_path = dir.join("audit.jsonl.pending");
    write_json(&pending_path, &Value::Object(pending));
    let restarted = AuditLog::new(&path, &kp, options()).expect("restart");
    assert!(!pending_path.exists());
    assert_eq!(restarted.head(), (1, digest.to_owned()));
    assert_eq!(restarted.verify().expect("verify").len(), 1);
}

#[test]
fn audit_log_concurrent_appends_serialise() {
    let dir = common::temp_dir();
    let log_path = dir.join("audit.jsonl");
    let kp = HybridKeyPair::generate().expect("keypair");
    let witness = Arc::new(
        Witness::new(
            &kp,
            dir.join("witness.json"),
            WitnessOptions {
                host: "h-witness".to_owned(),
                broker_host: "h-broker".to_owned(),
                ..WitnessOptions::default()
            },
        )
        .expect("witness"),
    );
    let log = Arc::new(
        AuditLog::new(
            &log_path,
            &kp,
            AuditLogOptions {
                anchor: Some(witness_anchor(&witness)),
                anchor_verifier: Some(witness_verifier(&witness)),
                stream_id: Some("broker-audit".to_owned()),
                clock: Some(Arc::new(|| 1000)),
                ..AuditLogOptions::default()
            },
        )
        .expect("audit log"),
    );
    const WORKERS: usize = 8;
    const PER_WORKER: usize = 8;
    let mut handles = Vec::new();
    for worker in 0..WORKERS {
        let log = Arc::clone(&log);
        handles.push(std::thread::spawn(move || {
            let mut errors = Vec::new();
            for i in 0..PER_WORKER {
                let number = worker * PER_WORKER + i + 1;
                let result = log.append(&AuditEntry {
                    record_type: "broker_request".to_owned(),
                    caller: "app-a".to_owned(),
                    operation: "health".to_owned(),
                    key_id: "key-1".to_owned(),
                    algorithm: PRODUCTION_SUITE.to_owned(),
                    request_digest: format!("{number:064x}"),
                    outcome: "authorized".to_owned(),
                    message_digest: String::new(),
                });
                if let Err(error) = result {
                    errors.push(error.message().to_owned());
                }
            }
            errors
        }));
    }
    let mut errors = Vec::new();
    for handle in handles {
        errors.extend(handle.join().expect("join"));
    }
    assert!(
        errors.is_empty(),
        "concurrent appends produced {} errors, first: {:?}",
        errors.len(),
        errors.first()
    );
    let reopened = AuditLog::new(
        &log_path,
        &kp,
        AuditLogOptions {
            anchor: Some(witness_anchor(&witness)),
            anchor_verifier: Some(witness_verifier(&witness)),
            stream_id: Some("broker-audit".to_owned()),
            clock: Some(Arc::new(|| 1000)),
            ..AuditLogOptions::default()
        },
    )
    .expect("reopen");
    assert_eq!(reopened.head().0, (WORKERS * PER_WORKER) as i64);
    let records = reopened.verify().expect("verify");
    assert_eq!(records.len(), WORKERS * PER_WORKER);
}

struct HeadErrorOwner;

impl AuditHeadOwner for HeadErrorOwner {
    fn head(&self, _stream_id: &str) -> Result<Option<Object>, String> {
        Err("witness unreadable".to_owned())
    }
}

struct HeadPanicOwner;

impl AuditHeadOwner for HeadPanicOwner {
    fn head(&self, _stream_id: &str) -> Result<Option<Object>, String> {
        panic!("witness panicked");
    }
}

struct HeadNoneOwner;

impl AuditHeadOwner for HeadNoneOwner {
    fn head(&self, _stream_id: &str) -> Result<Option<Object>, String> {
        Ok(None)
    }
}

#[test]
fn audit_log_refuses_anchor_owner_head_error_and_panic() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let log_path = dir.join("audit.jsonl");
    let base = || AuditLogOptions {
        anchor: Some(stub_anchor()),
        anchor_verifier: Some(true_verifier()),
        stream_id: Some("broker-audit".to_owned()),
        clock: Some(Arc::new(|| 1000)),
        ..AuditLogOptions::default()
    };
    let log = AuditLog::new(&log_path, &kp, base()).expect("audit log");
    log.append(&entry("app-a", format!("{:064x}", 1)))
        .expect("append");
    let mut with_error = base();
    with_error.anchor_owner = Some(Arc::new(HeadErrorOwner));
    let error = AuditLog::new(&log_path, &kp, with_error).expect_err("error owner");
    assert_eq!(
        error.message(),
        "audit anchor head could not be read: witness unreadable"
    );
    assert!(error.is_anchor());

    let mut with_panic = base();
    with_panic.anchor_owner = Some(Arc::new(HeadPanicOwner));
    let error = AuditLog::new(dir.join("panic.jsonl"), &kp, with_panic).expect_err("panic owner");
    assert!(error.message().starts_with("audit anchor head panicked: "));
    assert!(error.is_anchor());

    let mut with_none = base();
    with_none.anchor_owner = Some(Arc::new(HeadNoneOwner));
    let error = AuditLog::new(&log_path, &kp, with_none).expect_err("empty owner");
    assert_eq!(
        error.message(),
        "audit anchor has no head for a non-empty local log"
    );
}

#[test]
fn audit_log_strict_json_refusal_taxonomy() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let options = || AuditLogOptions {
        anchor: Some(stub_anchor()),
        anchor_verifier: Some(true_verifier()),
        stream_id: Some("broker-audit".to_owned()),
        ..AuditLogOptions::default()
    };
    let cases: [(&str, &str); 5] = [
        ("   \n", "audit log line 1 is blank"),
        ("{partial\n", "audit log line 1 is not JSON"),
        ("[]\n", "audit log line 1 is not an object"),
        ("null\n", "audit log line 1 is not an object"),
        ("{\"a\":1,\"a\":2}\n", "audit log line 1 is not JSON"),
    ];
    for (index, (body, message)) in cases.iter().enumerate() {
        let path = dir.join(format!("bad-{index}.jsonl"));
        fs::write(&path, body).expect("write log");
        let error = AuditLog::new(&path, &kp, options()).expect_err("bad log");
        assert_eq!(error.message(), *message, "case {index}");
    }
}

#[test]
fn audit_log_pending_refusal_taxonomy() {
    let dir = common::temp_dir();
    let kp = HybridKeyPair::generate().expect("keypair");
    let options = || AuditLogOptions {
        anchor: Some(stub_anchor()),
        anchor_verifier: Some(true_verifier()),
        stream_id: Some("broker-audit".to_owned()),
        ..AuditLogOptions::default()
    };
    let path = dir.join("audit.jsonl");
    let pending = dir.join("audit.jsonl.pending");
    fs::write(&path, "").expect("write empty log");

    let cases: [(&str, &str); 4] = [
        ("{partial", "audit pending anchor file is unreadable"),
        ("[]", "audit pending anchor file is malformed"),
        ("{}", "audit pending anchor file is malformed"),
        (
            "{\"digest\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"line\":\"{}\\n\",\"sequence\":5}",
            "audit pending anchor sequence does not follow local head",
        ),
    ];
    for (index, (body, message)) in cases.iter().enumerate() {
        fs::write(&pending, body).expect("write pending");
        let error = AuditLog::new(&path, &kp, options())
            .err()
            .unwrap_or_else(|| panic!("case {index} accepted"));
        assert_eq!(error.message(), *message, "case {index}");
        let _ = fs::remove_file(&pending);
    }

    let digest = "1".repeat(64);
    let pending_map = |sequence: i64, digest: &str, line: &str| {
        let mut map = Object::new();
        map.insert("sequence".to_owned(), Value::Int(sequence));
        map.insert("digest".to_owned(), Value::Str(digest.to_owned()));
        map.insert("line".to_owned(), Value::Str(line.to_owned()));
        Value::Object(map)
    };
    fs::write(
        &pending,
        dumps(&pending_map(1, &"2".repeat(64), "notjson\n")).expect("dumps"),
    )
    .expect("write pending");
    let error = AuditLog::new(&path, &kp, options()).expect_err("line json");
    assert_eq!(error.message(), "audit pending anchor line is not JSON");
    let _ = fs::remove_file(&pending);

    fs::write(
        &pending,
        dumps(&pending_map(1, &digest, "{}\n")).expect("dumps"),
    )
    .expect("write pending");
    let error = AuditLog::new(&path, &kp, options()).expect_err("line digest");
    assert_eq!(
        error.message(),
        "audit pending anchor line does not match digest"
    );
    let _ = fs::remove_file(&pending);

    let log = AuditLog::new(&path, &kp, options()).expect("empty log");
    log.append(&entry("app-a", "a".repeat(64))).expect("append");
    let current_digest = log.head().1;
    let line = format!("{{\"record_hash\":\"{}\"}}\n", "3".repeat(64));
    fs::write(
        &pending,
        dumps(&pending_map(1, &"3".repeat(64), &line)).expect("dumps"),
    )
    .expect("write pending");
    let error = AuditLog::new(&path, &kp, options()).expect_err("head mismatch");
    assert_eq!(
        error.message(),
        "audit pending anchor does not match local head"
    );
    let _ = fs::remove_file(&pending);
    assert_eq!(current_digest.len(), 64);
}

#[test]
fn audit_log_metrics_and_pending_state() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let kp = ops_keypair(&fx);
    let witness = witness_for(&kp, dir.join("witness.json"));
    let path = dir.join("audit.jsonl");
    let metrics = Arc::new(ProductionMetrics::new());
    let log = AuditLog::new(
        &path,
        &kp,
        AuditLogOptions {
            anchor: Some(witness_anchor(&witness)),
            anchor_verifier: Some(witness_verifier(&witness)),
            clock: Some(Arc::new(|| 1)),
            metrics: Some(Arc::clone(&metrics)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    log.append(&entry("app-a", "ab".repeat(32)))
        .expect("append1");
    log.append(&entry("app-a", "cd".repeat(32)))
        .expect("append2");
    let text = fs::read_to_string(&path).expect("read");
    let mut lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
    let mut first =
        clone_map(&algovoi_bubble_production::core::canon::loads(lines[0]).expect("parse"));
    let mut payload = first
        .get("payload")
        .and_then(Value::as_object)
        .expect("payload")
        .clone();
    payload.insert("caller".to_owned(), Value::Str("attacker".to_owned()));
    first.insert("payload".to_owned(), Value::Object(payload));
    fs::write(
        &path,
        format!(
            "{}\n{}\n",
            dumps(&Value::Object(first)).expect("dumps"),
            lines[1]
        ),
    )
    .expect("write tampered");
    assert!(log.verify().is_err());
    lines.truncate(1);
    fs::write(&path, format!("{}\n", lines[0])).expect("truncate");
    assert!(log.verify().is_err());
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("audit_chain_failures_total{reason=\"audit_chain_failure\"} 2"),
        "rendered metrics: {rendered}"
    );

    let before = fs::read(&path).expect("bytes");
    let failing_metrics = Arc::new(ProductionMetrics::new());
    let failing = AuditLog::new(
        &path,
        &kp,
        AuditLogOptions {
            anchor: Some(Arc::new(|_, _, _| {
                Err(AuditError::base("witness unavailable"))
            })),
            anchor_verifier: Some(true_verifier()),
            clock: Some(Arc::new(|| 1)),
            metrics: Some(Arc::clone(&failing_metrics)),
            ..AuditLogOptions::default()
        },
    )
    .expect("failing log");
    let error = failing
        .append(&entry("app-a", "ef".repeat(32)))
        .expect_err("anchor failure");
    assert_eq!(error.message(), "audit anchor failed: witness unavailable");
    assert_eq!(fs::read(&path).expect("bytes after"), before);
    let rendered = failing_metrics.render_prometheus();
    assert!(
        rendered.contains("anchor_failures_total{reason=\"anchor_failure\"} 1"),
        "rendered metrics: {rendered}"
    );

    let wrong_receipt = AuditLog::new(
        &path,
        &kp,
        AuditLogOptions {
            anchor: Some(Arc::new(|stream_id, sequence, _digest| {
                let mut map = Object::new();
                map.insert("anchor_id".to_owned(), Value::Str("w1".to_owned()));
                map.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
                map.insert("sequence".to_owned(), Value::Int(sequence));
                map.insert("digest".to_owned(), Value::Str("00".repeat(32)));
                Ok(Value::Object(map))
            })),
            anchor_verifier: Some(true_verifier()),
            clock: Some(Arc::new(|| 1)),
            ..AuditLogOptions::default()
        },
    )
    .expect("wrong receipt log");
    assert!(wrong_receipt
        .append(&entry("app-a", "ab".repeat(32)))
        .is_err());
    assert_eq!(fs::read(&path).expect("bytes unchanged"), before);
    assert!(!dir.join("audit.jsonl.pending").exists());
}

#[test]
fn audit_log_witness_receipt_public_key_verifies() {
    let fx = common::fixture();
    let dir = common::temp_dir();
    let kp = ops_keypair(&fx);
    let witness = witness_for(&kp, dir.join("witness.json"));
    let path = dir.join("audit.jsonl");
    let log = AuditLog::new(
        &path,
        &kp,
        AuditLogOptions {
            anchor: Some(witness_anchor(&witness)),
            anchor_public: Some(witness.public().clone()),
            clock: Some(Arc::new(|| 1_700_000_000)),
            ..AuditLogOptions::default()
        },
    )
    .expect("audit log");
    log.append(&entry("app-a", "ab".repeat(32)))
        .expect("append");
    let head = witness
        .head("broker-audit")
        .expect("head")
        .expect("present");
    let receipt = head.get("receipt").expect("receipt");
    assert!(verify_receipt(receipt, witness.public()));
    log.reconcile_anchor().expect("reconcile");

    let wrong = AuditLog::new(
        dir.join("wrong.jsonl"),
        &kp,
        AuditLogOptions {
            anchor: Some(witness_anchor(&witness)),
            anchor_public: Some(HybridKeyPair::generate().expect("other").public().clone()),
            clock: Some(Arc::new(|| 1_700_000_000)),
            ..AuditLogOptions::default()
        },
    )
    .expect("wrong log");
    let error = wrong
        .append(&entry("app-a", "ab".repeat(32)))
        .expect_err("wrong key");
    assert_eq!(error.message(), "anchor receipt signature is invalid");
}

#[cfg(unix)]
fn rollback_log(path: &Path, kp: &HybridKeyPair) -> AuditLog {
    AuditLog::new(
        path,
        kp,
        AuditLogOptions {
            anchor: Some(stub_anchor()),
            anchor_verifier: Some(true_verifier()),
            stream_id: Some("broker-audit".to_owned()),
            clock: Some(Arc::new(|| 1234)),
            ..AuditLogOptions::default()
        },
    )
    .expect("rollback log")
}

#[cfg(unix)]
#[test]
fn audit_log_append_write_failure_rolls_back() {
    if let Ok(path) = std::env::var("BUBBLE_AUDIT_APPEND_CHILD_LOG") {
        let fx = common::fixture();
        let kp = ops_keypair(&fx);
        let log = rollback_log(Path::new(&path), &kp);
        let error = log
            .append(&entry("app-b", "b".repeat(64)))
            .expect_err("write failure");
        assert!(
            !error.is_anchor(),
            "write failure mapped to anchor: {}",
            error.message()
        );
        return;
    }

    let fx = common::fixture();
    let kp = ops_keypair(&fx);
    let dir = common::temp_dir();
    let log_path = dir.join("write-fail.jsonl");
    let log = rollback_log(&log_path, &kp);
    log.append(&entry("app-a", "a".repeat(64)))
        .expect("first append");
    let before = fs::read(&log_path).expect("read before");
    let blocks = before.len().div_ceil(512).max(1);
    let exe = std::env::current_exe().expect("current exe");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "trap '' XFSZ; ulimit -f {blocks}; exec \"$0\" --exact audit_log_append_write_failure_rolls_back --nocapture"
        ))
        .arg(exe)
        .env("BUBBLE_AUDIT_APPEND_CHILD_LOG", &log_path)
        .status()
        .expect("run child");
    assert!(status.success(), "child write failure test failed");
    let after = fs::read(&log_path).expect("read after");
    assert_eq!(after, before, "partial append line was not rolled back");
    let reopened = rollback_log(&log_path, &kp);
    assert_eq!(reopened.verify().expect("verify").len(), 1);
    reopened
        .append(&entry("app-c", "c".repeat(64)))
        .expect("append after rollback");
    assert_eq!(reopened.verify().expect("verify").len(), 2);
}
