// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::production_common::{
    fsync_directory, payload_digest, sign_payload, verify_signed_statement, CryptoError,
    HybridKeyPair, HybridPublicKey, SignOptions, VerifyOptions, PRODUCTION_SUITE,
};

fn string_object(pairs: &[(&str, Value)]) -> Object {
    let mut map = Object::new();
    for (key, value) in pairs {
        map.insert((*key).to_owned(), value.clone());
    }
    map
}

#[test]
fn production_common_verifies_python_statement() {
    let fx = common::fixture();
    let pc = common::as_map(fx.get("production_common").expect("production_common"));
    let public =
        HybridPublicKey::from_dict(pc.get("public").expect("public")).expect("public dict");
    let statement = common::as_map(pc.get("statement").expect("statement"));
    assert!(verify_signed_statement(
        statement,
        &public,
        &VerifyOptions {
            expected_era: 7,
            expected_suite: None,
        }
    ));
    assert!(!verify_signed_statement(
        statement,
        &public,
        &VerifyOptions {
            expected_era: 8,
            expected_suite: None,
        }
    ));
    assert!(!verify_signed_statement(
        statement,
        &public,
        &VerifyOptions {
            expected_era: 7,
            expected_suite: Some("other".to_owned()),
        }
    ));
}

#[test]
fn production_common_roundtrip_and_tamper() {
    let fx = common::fixture();
    let pc = common::as_map(fx.get("production_common").expect("production_common"));
    let kp = HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(common::as_str(pc.get("classical_seed").expect("seed"))),
        &must_hex_to_bytes(common::as_str(pc.get("pqc_seed").expect("seed"))),
    )
    .expect("keypair");
    let payload = string_object(&[
        ("action", Value::Str("rotate".to_owned())),
        ("era", Value::Int(3)),
        ("note", Value::Str("hi".to_owned())),
    ]);
    let statement = sign_payload(
        &kp,
        &payload,
        &SignOptions {
            era: 3,
            suite_id: None,
        },
    )
    .expect("sign");
    assert!(verify_signed_statement(
        &statement,
        kp.public(),
        &VerifyOptions {
            expected_era: 3,
            expected_suite: None,
        }
    ));

    let mut era_changed = statement.clone();
    era_changed.insert("era".to_owned(), Value::Int(4));
    assert!(!verify_signed_statement(
        &era_changed,
        kp.public(),
        &VerifyOptions {
            expected_era: 4,
            expected_suite: None,
        }
    ));

    let mut changed_payload = payload.clone();
    changed_payload.insert("era".to_owned(), Value::Int(4));
    let mut payload_changed = statement.clone();
    payload_changed.insert("payload".to_owned(), Value::Object(changed_payload));
    assert!(!verify_signed_statement(
        &payload_changed,
        kp.public(),
        &VerifyOptions {
            expected_era: 3,
            expected_suite: None,
        }
    ));

    let mut with_extra = statement.clone();
    with_extra.insert("extra".to_owned(), Value::Int(1));
    assert!(!verify_signed_statement(
        &with_extra,
        kp.public(),
        &VerifyOptions {
            expected_era: 3,
            expected_suite: None,
        }
    ));
    assert!(!verify_signed_statement(
        &statement,
        kp.public(),
        &VerifyOptions {
            expected_era: -1,
            expected_suite: None,
        }
    ));
}

#[test]
fn production_common_payload_digest_matches_python() {
    let fx = common::fixture();
    let pc = common::as_map(fx.get("production_common").expect("production_common"));
    let statement = common::as_map(pc.get("statement").expect("statement"));
    let payload = common::as_map(statement.get("payload").expect("payload"));
    let digest = payload_digest(payload).expect("payload digest");
    assert_eq!(
        digest,
        common::as_str(pc.get("payload_digest").expect("payload_digest"))
    );
}

#[test]
fn production_common_validation() {
    let short_classical = HybridPublicKey::new(&[0u8; 31], &[0u8; 1952]).unwrap_err();
    assert!(matches!(short_classical, CryptoError::Invalid(_)));
    assert_eq!(
        short_classical.message(),
        "classical public key must be 32 bytes"
    );
    let short_pqc = HybridPublicKey::new(&[0u8; 32], &[0u8; 1951]).unwrap_err();
    assert!(matches!(short_pqc, CryptoError::Invalid(_)));
    assert_eq!(
        short_pqc.message(),
        "ML-DSA-65 public key must be 1952 bytes"
    );

    let missing = string_object(&[("classical", Value::Str("zz".to_owned()))]);
    let err = HybridPublicKey::from_dict(&Value::Object(missing)).unwrap_err();
    assert!(matches!(err, CryptoError::Invalid(_)));
    assert_eq!(
        err.message(),
        "public key mapping must have classical and pqc"
    );

    let malformed = string_object(&[
        ("classical", Value::Str("zz".to_owned())),
        ("pqc", Value::Str("00".repeat(1952))),
    ]);
    let err = HybridPublicKey::from_dict(&Value::Object(malformed)).unwrap_err();
    assert!(matches!(err, CryptoError::Invalid(_)));
    assert_eq!(err.message(), "malformed public key hex");

    let short_classical = HybridKeyPair::from_private_seeds(&[0u8; 31], &[0u8; 32]).unwrap_err();
    assert!(matches!(short_classical, CryptoError::Invalid(_)));
    assert_eq!(short_classical.message(), "classical seed must be 32 bytes");
    let short_pqc = HybridKeyPair::from_private_seeds(&[0u8; 32], &[0u8; 31]).unwrap_err();
    assert!(matches!(short_pqc, CryptoError::Invalid(_)));
    assert_eq!(short_pqc.message(), "PQC seed must be 32 bytes");

    let kp = HybridKeyPair::generate().expect("generate");
    assert_eq!(kp.public().classical.len(), 32);
    assert_eq!(kp.public().pqc.len(), 1952);

    // Signing refuses invalid suite/era options fail-closed.
    let err = sign_payload(
        &kp,
        &Object::new(),
        &SignOptions {
            era: 0,
            suite_id: Some("bad suite".to_owned()),
        },
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::Invalid(_)));
    let err = sign_payload(
        &kp,
        &Object::new(),
        &SignOptions {
            era: -1,
            suite_id: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::Invalid(_)));

    let unavailable = CryptoError::unavailable("primitive unavailable");
    assert!(unavailable.is_unavailable());
    assert_eq!(unavailable.message(), "primitive unavailable");
    assert_eq!(PRODUCTION_SUITE, "bubble-production-v1");
}

#[test]
fn production_common_verify_rejects_malformed_statements() {
    let fx = common::fixture();
    let pc = common::as_map(fx.get("production_common").expect("production_common"));
    let public =
        HybridPublicKey::from_dict(pc.get("public").expect("public")).expect("public dict");
    let statement = common::as_map(pc.get("statement").expect("statement"));
    let options = VerifyOptions {
        expected_era: 7,
        expected_suite: None,
    };

    let mut wrong_era_type = statement.clone();
    wrong_era_type.insert("era".to_owned(), Value::Str("7".to_owned()));
    assert!(!verify_signed_statement(&wrong_era_type, &public, &options));

    let mut empty_sig = statement.clone();
    empty_sig.insert("classical_signature".to_owned(), Value::Str(String::new()));
    assert!(!verify_signed_statement(&empty_sig, &public, &options));

    let mut bad_hex = statement.clone();
    bad_hex.insert("pqc_signature".to_owned(), Value::Str("zz".to_owned()));
    assert!(!verify_signed_statement(&bad_hex, &public, &options));

    let mut payload_not_map = statement.clone();
    payload_not_map.insert("payload".to_owned(), Value::Array(Vec::new()));
    assert!(!verify_signed_statement(
        &payload_not_map,
        &public,
        &options
    ));

    let mut missing = statement.clone();
    missing.remove("suite_id");
    assert!(!verify_signed_statement(&missing, &public, &options));

    let mut integral_float_era = statement.clone();
    integral_float_era.insert("era".to_owned(), Value::Float(7.0.into()));
    assert!(verify_signed_statement(
        &integral_float_era,
        &public,
        &options
    ));

    let other_kp = HybridKeyPair::generate().expect("generate");
    assert!(!verify_signed_statement(
        statement,
        other_kp.public(),
        &options
    ));
}

#[test]
fn production_common_fsync_directory() {
    fsync_directory(env!("CARGO_MANIFEST_DIR")).expect("fsync directory");
}
