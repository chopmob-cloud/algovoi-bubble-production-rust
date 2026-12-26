// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;

use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::canon::{self, Object, Value};
use algovoi_bubble_production::core::era_verify::{
    era_demo_habitat, era_demo_vault_key, load_vault_key, make_demo_seal, parse_record,
    parse_record_value, run_demo, shred_era, verify_seal, VerifyError, ERA_DEMO_MESSAGE,
};

#[test]
fn era_verify_fixture_and_demo() {
    let fx = common::fixture();
    let f = common::as_map(fx.get("era_verify").expect("era_verify fixture"));
    let temp = common::temp_dir();
    let work = temp.join("store");
    common::copy_dir_all(&common::fixture_dir("era_verify_store"), &work);
    let work_text = work.to_string_lossy().into_owned();
    let record = common::as_map(f.get("record").expect("record"));
    let before = verify_seal(record, &work_text, None, 0).expect("verify before");
    assert_eq!(before.status, "OPENED");
    assert_eq!(
        bytes_to_hex(&era_demo_habitat()),
        common::as_str(f.get("demo_habitat").expect("demo_habitat"))
    );
    assert_eq!(
        bytes_to_hex(&era_demo_vault_key()),
        common::as_str(f.get("demo_vault_key").expect("demo_vault_key"))
    );
    let wrong = verify_seal(record, &work_text, Some(&[0u8; 32]), 0).expect("wrong key");
    assert_eq!(wrong.status, "REFUSED");
    let era = common::as_i64(record.get("era").expect("era"));
    let destroyed = shred_era(&work_text, era, None, 0).expect("shred");
    assert_eq!(destroyed, vec![era as u64]);
    let after = verify_seal(record, &work_text, None, 0).expect("verify after");
    assert_eq!(after.status, "REFUSED");
    assert!(after.reason.to_lowercase().contains("destroyed"));

    let demo_temp = common::temp_dir();
    let demo = run_demo(&demo_temp.to_string_lossy()).expect("run demo");
    assert_eq!(demo.checks.len(), 4);
    for (name, ok) in &demo.checks {
        assert!(ok, "demo check failed: {name}");
    }
    assert_eq!(demo.before.status, "OPENED");
    assert_eq!(demo.after.status, "REFUSED");
}

#[test]
fn era_verify_record_and_key_refusals() {
    let fx = common::fixture();
    let f = common::as_map(fx.get("era_verify").expect("era_verify fixture"));
    let record = common::as_map(f.get("record").expect("record")).clone();
    let bad = |mutate: &dyn Fn(&mut Object)| -> String {
        let mut candidate = record.clone();
        mutate(&mut candidate);
        parse_record(&candidate).unwrap_err().message
    };
    assert_eq!(
        bad(&|r| {
            r.insert("format".to_owned(), Value::Str("other".to_owned()));
        }),
        "unsupported seal format: other"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("era".to_owned(), Value::Int(0));
        }),
        "era must be in [1, 100000]"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("epoch".to_owned(), Value::Str("7".to_owned()));
        }),
        "epoch must be an integer"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("habitat".to_owned(), Value::Str("zz".to_owned()));
        }),
        "habitat must be an even-length hex string"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("habitat".to_owned(), Value::Str(String::new()));
        }),
        "habitat must be an even-length hex string"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("blob".to_owned(), Value::Str("!!!".to_owned()));
        }),
        "blob must be valid base64"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("blob".to_owned(), Value::Str(String::new()));
        }),
        "blob must be a non-empty base64 string"
    );
    assert_eq!(
        bad(&|r| {
            r.insert("plaintext_sha256".to_owned(), Value::Str("00".to_owned()));
        }),
        "plaintext_sha256 must be 64 hex characters"
    );
    assert_eq!(
        parse_record_value(&Value::Array(Vec::new()))
            .unwrap_err()
            .message,
        "seal record must be a JSON object"
    );
    let short_blob = {
        let mut candidate = record.clone();
        candidate.insert(
            "blob".to_owned(),
            Value::Str("AAAAAAAAAAAAAAAAAAAAAA==".to_owned()),
        );
        candidate
    };
    assert_eq!(
        parse_record(&short_blob).unwrap_err().message,
        "blob is too short"
    );

    let bad_key = load_vault_key(
        &common::fixture_dir("..")
            .join("core_vectors.json")
            .to_string_lossy(),
    )
    .unwrap_err();
    assert_eq!(
        bad_key.message,
        "vault key file must contain exactly 64 hex characters"
    );
    let temp = common::temp_dir();
    let key_path = temp.join("vault.key");
    fs::write(&key_path, format!("{}\n", "ab".repeat(32))).expect("write key");
    let loaded = load_vault_key(&key_path.to_string_lossy()).expect("load key");
    assert_eq!(loaded, vec![0xabu8; 32]);
    fs::write(&key_path, "zz").expect("write bad key");
    assert!(load_vault_key(&key_path.to_string_lossy()).is_err());

    let err = verify_seal(&record, &temp.to_string_lossy(), Some(&[0u8; 31]), 0).unwrap_err();
    assert_eq!(
        err,
        VerifyError::Verify(
            algovoi_bubble_production::core::era_verify::EraVerifyError::new(
                "vault key must be exactly 32 bytes"
            )
        )
    );
    let err = shred_era(&temp.to_string_lossy(), 0, None, 0).unwrap_err();
    assert!(err.to_string().contains("era must be in [1, 100000]"));
    let err = shred_era(&temp.to_string_lossy(), 1, Some(&[0u8; 5]), 0).unwrap_err();
    assert!(err
        .to_string()
        .contains("vault key must be exactly 32 bytes"));
}

#[test]
fn era_verify_make_demo_seal_refusals_and_custom_message() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    assert!(!ERA_DEMO_MESSAGE.is_empty());
    assert_eq!(
        make_demo_seal(&root, -1, None, None).unwrap_err().message,
        "era must be in [1, 100000]"
    );
    assert_eq!(
        make_demo_seal(&root, 1, Some(&[]), None)
            .unwrap_err()
            .message,
        "message must be non-empty bytes"
    );
    assert_eq!(
        make_demo_seal(&root, 1, Some(b"x"), Some(&[1u8; 31]))
            .unwrap_err()
            .message,
        "vault key must be exactly 32 bytes"
    );
    let record = make_demo_seal(&root, 0, Some(b"custom"), None).expect("demo seal");
    let parsed = parse_record(&record).expect("parse record");
    assert_eq!(parsed.era, 7);
    assert_eq!(parsed.epoch, 7);
    assert_eq!(
        record.get("format"),
        Some(&Value::Str("bubble-era-seal-v1".to_owned()))
    );
    let dumped = canon::dumps(&Value::Object(record.clone())).expect("canonical dump");
    assert!(dumped.contains("\"era\": 7"));
    let verified = verify_seal(&record, &root, None, 0).expect("verify");
    assert_eq!(verified.status, "OPENED");
}
