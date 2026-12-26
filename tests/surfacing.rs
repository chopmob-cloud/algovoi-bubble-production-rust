// SPDX-License-Identifier: Apache-2.0
mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;

use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::production_common::{
    sign_payload, HybridKeyPair, SignOptions, PRODUCTION_SUITE,
};
use algovoi_bubble_production::surfacing::{
    make_burst_receipt, make_surfacing_record, register_custodian, verify_burst_receipt,
    verify_surfacing_record, BurstVerifyOptions, Custodian, CustodianRegistry, SurfacingAnchor,
    SurfacingError, SurfacingMonitor, SURFACING_BURST_TYPE, SURFACING_SCHEMA, SURFACING_TYPE,
};

use common::{as_map, as_str, assert_canon_equal, strings_from};

fn keypair_from_fixture(raw: &Value) -> HybridKeyPair {
    let map = as_map(raw);
    HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(as_str(&map["classical_seed"])),
        &must_hex_to_bytes(as_str(&map["pqc_seed"])),
    )
    .expect("keypair from fixture")
}

fn mutate_payload(statement: &Value, key: &str, value: Value) -> Value {
    let mut map = as_map(statement).clone();
    let mut payload = map
        .get("payload")
        .and_then(Value::as_object)
        .expect("payload object")
        .clone();
    payload.insert(key.to_owned(), value);
    map.insert("payload".to_owned(), Value::Object(payload));
    Value::Object(map)
}

fn expect_surfacing_error<T>(result: Result<T, SurfacingError>, contains: &str) -> SurfacingError {
    let Err(error) = result else {
        panic!("expected SurfacingError containing {contains:?}");
    };
    assert!(
        error.message.contains(contains),
        "error {:?} missing {contains:?}",
        error.message
    );
    error
}

fn ok_anchor(digest: &str) -> Result<Value, String> {
    let mut map = Object::new();
    map.insert("digest".to_owned(), Value::Str(digest.to_owned()));
    map.insert("anchor_id".to_owned(), Value::Str("a".to_owned()));
    Ok(Value::Object(map))
}

fn submit_ok(monitor: &SurfacingMonitor, record: &Value) -> Result<String, SurfacingError> {
    let anchor_fn: &dyn Fn(&str) -> Result<Value, String> = &ok_anchor;
    let anchor = SurfacingAnchor::Callable(anchor_fn);
    monitor.submit(record, Some(&anchor))
}

fn monitor_with(cust: &Custodian) -> SurfacingMonitor {
    SurfacingMonitor::new(&CustodianRegistry::List(vec![cust.clone()]), true).expect("monitor")
}

#[test]
fn surfacing_monitor_accepts_python_record() {
    let fx = common::fixture();
    let s = as_map(&fx["surfacing"]);
    let cust = Custodian::from_value(&s["custodian"]).expect("custodian from fixture");
    let monitor = monitor_with(&cust);
    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let anchor = |digest: &str| -> Result<Value, String> {
        seen.borrow_mut().push(digest.to_owned());
        ok_anchor(digest)
    };
    let anchor = SurfacingAnchor::Callable(&anchor);
    let digest = monitor
        .submit(&s["record"], Some(&anchor))
        .expect("submit fixture record");
    assert_eq!(digest, as_str(&s["digest"]));
    assert_eq!(seen.into_inner(), strings_from(&s["anchor_calls"]));

    let report = monitor.evaluate(5).expect("evaluate era 5");
    assert!(report.ok);
    assert!(!report.requires_rotation);
    assert!(!report.shares_destroyed);
    assert!(report.destruction_independent);
    assert_eq!(
        report.surfaced,
        strings_from(&as_map(&s["report"])["surfaced"])
    );
    assert_canon_equal(&Value::Object(report.to_dict()), &s["report"]);

    let later = monitor.evaluate(6).expect("evaluate era 6");
    assert!(!later.ok);
    assert!(later.requires_rotation);
    assert!(!later.shares_destroyed);
    assert!(later.destruction_independent);
    assert_canon_equal(&Value::Object(later.to_dict()), &s["report_later"]);
}

#[test]
fn surfacing_counter_strict_and_anchor_binding() {
    let fx = common::fixture();
    let s = as_map(&fx["surfacing"]);
    let cust = Custodian::from_value(&s["custodian"]).expect("custodian");
    let monitor = monitor_with(&cust);
    submit_ok(&monitor, &s["record"]).expect("first submit");
    expect_surfacing_error(submit_ok(&monitor, &s["record"]), "strictly increasing");
    let second = submit_ok(&monitor, &s["record2"]).expect("second submit");
    assert_ne!(second, as_str(&s["digest"]));
    expect_surfacing_error(submit_ok(&monitor, &s["record2"]), "strictly increasing");

    let breaking = monitor_with(&cust);
    expect_surfacing_error(
        breaking.submit(&s["record"], None),
        "external anchor is required",
    );
    let not_callable = SurfacingAnchor::NotCallable;
    expect_surfacing_error(
        breaking.submit(&s["record"], Some(&not_callable)),
        "anchor must be callable",
    );
    let non_mapping = |_: &str| -> Result<Value, String> { Ok(Value::Str("nope".to_owned())) };
    let non_mapping = SurfacingAnchor::Callable(&non_mapping);
    expect_surfacing_error(
        breaking.submit(&s["record"], Some(&non_mapping)),
        "anchor receipt must be a mapping",
    );
    let wrong_digest = |_: &str| -> Result<Value, String> {
        let mut map = Object::new();
        map.insert("digest".to_owned(), Value::Str("00".repeat(32)));
        map.insert("anchor_id".to_owned(), Value::Str("a".to_owned()));
        Ok(Value::Object(map))
    };
    let wrong_digest = SurfacingAnchor::Callable(&wrong_digest);
    expect_surfacing_error(
        breaking.submit(&s["record"], Some(&wrong_digest)),
        "does not bind this record",
    );
    let empty_id = |digest: &str| -> Result<Value, String> {
        let mut map = Object::new();
        map.insert("digest".to_owned(), Value::Str(digest.to_owned()));
        map.insert("anchor_id".to_owned(), Value::Str("  ".to_owned()));
        Ok(Value::Object(map))
    };
    let empty_id = SurfacingAnchor::Callable(&empty_id);
    expect_surfacing_error(
        breaking.submit(&s["record"], Some(&empty_id)),
        "must identify its anchor",
    );
    let failing = |_: &str| -> Result<Value, String> { Err("down".to_owned()) };
    let failing = SurfacingAnchor::Callable(&failing);
    expect_surfacing_error(
        breaking.submit(&s["record"], Some(&failing)),
        "anchor failed",
    );

    let relaxed =
        SurfacingMonitor::new(&CustodianRegistry::List(vec![cust]), false).expect("relaxed");
    let digest = relaxed.submit(&s["record"], None).expect("relaxed submit");
    assert_eq!(digest, as_str(&s["digest"]));
}

#[test]
fn surfacing_malformed_records_and_registries_fail_closed() {
    let fx = common::fixture();
    let s = as_map(&fx["surfacing"]);
    let cust = Custodian::from_value(&s["custodian"]).expect("custodian");
    let monitor = monitor_with(&cust);

    expect_surfacing_error(
        monitor.submit(&Value::Str("nope".to_owned()), None),
        "signed statement",
    );
    expect_surfacing_error(
        submit_ok(
            &monitor,
            &mutate_payload(&s["record"], "extra", Value::Int(1)),
        ),
        "malformed surfacing record payload",
    );
    expect_surfacing_error(
        submit_ok(
            &monitor,
            &mutate_payload(&s["record"], "custodian_id", Value::Str("other".to_owned())),
        ),
        "unregistered custodian",
    );
    expect_surfacing_error(
        submit_ok(
            &monitor,
            &mutate_payload(&s["record"], "era", Value::Int(0)),
        ),
        "era must be",
    );
    expect_surfacing_error(
        submit_ok(
            &monitor,
            &mutate_payload(&s["record"], "type", Value::Str("x".to_owned())),
        ),
        "wrong surfacing schema or type",
    );
    expect_surfacing_error(
        submit_ok(
            &monitor,
            &mutate_payload(&s["record"], "domain", Value::Str("dom-b".to_owned())),
        ),
        "does not match registered custodian",
    );
    expect_surfacing_error(
        submit_ok(
            &monitor,
            &mutate_payload(&s["record"], "counter", Value::Int(2)),
        ),
        "surfacing signature is invalid",
    );
    expect_surfacing_error(monitor.evaluate(0), "era must be");

    expect_surfacing_error(
        SurfacingMonitor::new(&CustodianRegistry::List(Vec::new()), true),
        "must not be empty",
    );
    expect_surfacing_error(
        SurfacingMonitor::from_json_registry(&Value::Str("x".to_owned()), true),
        "mapping or iterable",
    );
    expect_surfacing_error(
        SurfacingMonitor::new(
            &CustodianRegistry::List(vec![cust.clone(), cust.clone()]),
            true,
        ),
        "duplicate custodian: cust-1",
    );
    let other_same_public = Custodian::new(
        "cust-2",
        "dom-b",
        &cust.share_commitment,
        cust.public.clone(),
    )
    .expect("other");
    expect_surfacing_error(
        SurfacingMonitor::new(
            &CustodianRegistry::List(vec![cust.clone(), other_same_public]),
            true,
        ),
        "duplicate custodian public key across registry entries",
    );
    let (fresh_same_domain, _) =
        register_custodian("cust-3", &cust.domain, &"ab".repeat(32)).expect("fresh custodian");
    expect_surfacing_error(
        SurfacingMonitor::new(
            &CustodianRegistry::List(vec![cust.clone(), fresh_same_domain]),
            true,
        ),
        "duplicate custodian domain",
    );
    let mut bad_map = BTreeMap::new();
    bad_map.insert("k".to_owned(), cust.clone());
    expect_surfacing_error(
        SurfacingMonitor::new(&CustodianRegistry::Map(bad_map), true),
        "registry keys must match",
    );
    let bad_entries = Value::Array(vec![Value::Object({
        let mut map = Object::new();
        map.insert("not".to_owned(), Value::Str("custodian".to_owned()));
        map
    })]);
    expect_surfacing_error(
        SurfacingMonitor::from_json_registry(&bad_entries, true),
        "Custodian objects",
    );
    let valid_json = Value::Array(vec![s["custodian"].clone()]);
    assert!(SurfacingMonitor::from_json_registry(&valid_json, true).is_ok());
}

#[test]
fn surfacing_records_and_burst_receipts_match_python() {
    let fx = common::fixture();
    let s = as_map(&fx["surfacing"]);
    let cust = Custodian::from_value(&s["custodian"]).expect("custodian");
    let kp = keypair_from_fixture(&s["key"]);
    assert_eq!(kp.public(), &cust.public);
    let fixture_record = as_map(&s["record"]);
    let fixture_payload = as_map(&fixture_record["payload"]);

    let record = make_surfacing_record(&cust, &kp, 5, 1).expect("make record");
    assert_eq!(
        record.get("classical_signature"),
        fixture_record.get("classical_signature"),
        "record classical signature mismatch"
    );
    assert_canon_equal(
        &Value::Object(
            record
                .get("payload")
                .and_then(Value::as_object)
                .unwrap()
                .clone(),
        ),
        &Value::Object(fixture_payload.clone()),
    );
    assert!(verify_surfacing_record(&s["record"], &cust));
    assert!(verify_surfacing_record(&Value::Object(record), &cust));
    let (_, other_kp) = register_custodian("cust-9", "dom-9", &"cd".repeat(32)).expect("other");
    let other_cust = Custodian::new(
        "cust-9",
        "dom-9",
        &"cd".repeat(32),
        other_kp.public().clone(),
    )
    .expect("other cust");
    assert!(!verify_surfacing_record(&s["record"], &other_cust));

    let fixture_burst = as_map(&s["burst"]);
    let burst = make_burst_receipt(&cust, &kp, 5, 2, "authority ended").expect("burst");
    assert_eq!(
        burst.get("classical_signature"),
        fixture_burst.get("classical_signature"),
        "burst classical signature mismatch"
    );
    assert_canon_equal(
        &Value::Object(
            burst
                .get("payload")
                .and_then(Value::as_object)
                .unwrap()
                .clone(),
        ),
        &fixture_burst["payload"],
    );
    assert!(verify_burst_receipt(&s["burst"], &cust, None));
    assert!(verify_burst_receipt(
        &s["burst"],
        &cust,
        Some(&BurstVerifyOptions {
            expected_era: Some(5)
        })
    ));
    assert!(!verify_burst_receipt(
        &s["burst"],
        &cust,
        Some(&BurstVerifyOptions {
            expected_era: Some(4)
        })
    ));
    assert!(verify_burst_receipt(&Value::Object(burst), &cust, None));
    let tampered = mutate_payload(&s["burst"], "reason", Value::Str("x".to_owned()));
    assert!(!verify_burst_receipt(&tampered, &cust, None));
    assert!(!verify_burst_receipt(&s["burst"], &other_cust, None));
    assert!(!verify_burst_receipt(
        &Value::Str("x".to_owned()),
        &cust,
        None
    ));

    let mut forged_payload = fixture_payload.clone();
    forged_payload.insert(
        "type".to_owned(),
        Value::Str(SURFACING_BURST_TYPE.to_owned()),
    );
    forged_payload.insert("last_counter".to_owned(), Value::Int(2));
    forged_payload.insert("reason".to_owned(), Value::Str(String::new()));
    let forged = sign_payload(
        &kp,
        &forged_payload,
        &SignOptions {
            era: 5,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .expect("forged burst");
    assert!(!verify_burst_receipt(&Value::Object(forged), &cust, None));
    let _ = (SURFACING_SCHEMA, SURFACING_TYPE);

    expect_surfacing_error(make_surfacing_record(&cust, &kp, 0, 1), "era must be");
    expect_surfacing_error(make_surfacing_record(&cust, &kp, 1, 0), "counter must be");
    expect_surfacing_error(
        make_burst_receipt(&cust, &kp, 1, -1, "x"),
        "last_counter must be",
    );
    expect_surfacing_error(make_burst_receipt(&cust, &kp, 1, 1, " "), "reason must be");
    assert!(make_burst_receipt(&cust, &kp, 1, 0, "x").is_ok());
    let fresh = HybridKeyPair::generate().expect("fresh");
    expect_surfacing_error(
        make_surfacing_record(&cust, &fresh, 1, 1),
        "does not match custodian",
    );

    let (registered, registered_kp) =
        register_custodian("cust-new", "dom-new", &"ef".repeat(32)).expect("register");
    assert_eq!(registered.custodian_id, "cust-new");
    assert_eq!(registered.domain, "dom-new");
    assert_eq!(registered.public, *registered_kp.public());
    expect_surfacing_error(
        register_custodian("-bad", "dom", &"ef".repeat(32)),
        "custodian_id",
    );
    expect_surfacing_error(
        register_custodian("ok", "bad domain", &"ef".repeat(32)),
        "domain",
    );
    expect_surfacing_error(register_custodian("ok", "dom", "abcd"), "share_commitment");
}
