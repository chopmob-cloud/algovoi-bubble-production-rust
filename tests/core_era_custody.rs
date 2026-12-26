// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::canon::Value;
use algovoi_bubble_production::core::era_custody::{
    reconstruct_root, split_root, validate_metadata_object, with_custody, CustodyError,
    RootCustody, CUSTODY_VERSION,
};
use algovoi_bubble_production::core::era_kdf::derive_era_key;

fn custody_fixture() -> (Vec<Vec<u8>>, algovoi_bubble_production::core::canon::Object) {
    let fx = common::fixture();
    let custody = common::as_map(fx.get("era_custody").expect("era_custody fixture"));
    let shards = common::hex_list(custody.get("shards").expect("shards"));
    let metadata = common::as_map(custody.get("metadata").expect("metadata")).clone();
    (shards, metadata)
}

#[test]
fn era_custody_matches_fixture() {
    let fx = common::fixture();
    let custody = common::as_map(fx.get("era_custody").expect("era_custody fixture"));
    let (shards, metadata_obj) = custody_fixture();
    let meta = validate_metadata_object(&metadata_obj).expect("valid metadata");
    assert_eq!(meta.version, CUSTODY_VERSION);
    assert_eq!(meta.k, 2);
    assert_eq!(meta.n, 3);
    assert_eq!(
        meta.commitments,
        common::as_list(metadata_obj.get("commitments").expect("commitments"))
            .iter()
            .map(common::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    );
    let root = reconstruct_root(&shards[..2], &meta).expect("reconstruct");
    assert_eq!(
        bytes_to_hex(&root),
        common::as_str(custody.get("root").expect("root"))
    );

    let mut bad = meta.clone();
    bad.root_commitment = "00".repeat(32);
    let err = reconstruct_root(&shards[..2], &bad).unwrap_err();
    assert_eq!(
        err,
        CustodyError::Validation("root commitment mismatch".to_owned())
    );

    let mut bad_comm = metadata_obj.clone();
    let mut commitments =
        common::as_list(bad_comm.get("commitments").expect("commitments")).to_vec();
    commitments[0] = Value::Str("zz".repeat(32));
    bad_comm.insert("commitments".to_owned(), Value::Array(commitments));
    let err = validate_metadata_object(&bad_comm).unwrap_err();
    assert!(err.message().contains("64-character hex strings"));

    assert_eq!(
        validate_metadata_object(&algovoi_bubble_production::core::canon::Object::new())
            .unwrap_err()
            .message(),
        "metadata missing keys: [version, k, n, commitments, root_commitment]"
    );

    let fresh_root = vec![0xaau8; 32];
    let split = split_root(&fresh_root, 2, 3).expect("split root");
    assert_eq!(split.k, 2);
    assert_eq!(split.n, 3);
    assert_eq!(split.version, 1);
    assert_eq!(split.shards.len(), 3);
    assert_eq!(
        reconstruct_root(&split.shards[1..], &split.metadata).expect("reconstruct fresh"),
        fresh_root
    );
    let tampered = vec![vec![0u8; 8], vec![0u8; 8]];
    assert!(reconstruct_root(&tampered, &meta).is_err());
}

#[test]
fn era_custody_metadata_refusals() {
    let (_, metadata) = custody_fixture();
    let mut obj = metadata.clone();
    obj.insert("version".to_owned(), Value::Int(2));
    assert_eq!(
        validate_metadata_object(&obj).unwrap_err().message(),
        "unsupported custody version: 2"
    );
    obj = metadata.clone();
    obj.insert("k".to_owned(), Value::Int(0));
    assert_eq!(
        validate_metadata_object(&obj).unwrap_err().message(),
        "metadata k/n out of range"
    );
    obj = metadata.clone();
    obj.insert("k".to_owned(), Value::Str("2".to_owned()));
    assert_eq!(
        validate_metadata_object(&obj).unwrap_err().message(),
        "metadata version, k and n must be integers"
    );
    obj = metadata.clone();
    obj.insert("commitments".to_owned(), Value::Str("x".to_owned()));
    assert_eq!(
        validate_metadata_object(&obj).unwrap_err().message(),
        "metadata commitments must be a non-empty list"
    );
    obj = metadata.clone();
    let mut list = common::as_list(obj.get("commitments").expect("commitments")).to_vec();
    list.pop();
    obj.insert("commitments".to_owned(), Value::Array(list));
    assert_eq!(
        validate_metadata_object(&obj).unwrap_err().message(),
        "metadata commitments length must equal n"
    );
    obj = metadata.clone();
    obj.insert("root_commitment".to_owned(), Value::Int(1));
    assert_eq!(
        validate_metadata_object(&obj).unwrap_err().message(),
        "metadata root_commitment must be a 64-character hex string"
    );

    let err = split_root(&[0u8; 31], 2, 3).unwrap_err();
    assert_eq!(err.message(), "seed must be exactly 32 bytes");
    let err = split_root(&[0u8; 32], 4, 3).unwrap_err();
    assert_eq!(err.message(), "require 1 <= threshold <= shares <= 255");
    let err = split_root(&[0u8; 32], 0, 3).unwrap_err();
    assert_eq!(err.message(), "require 1 <= threshold <= shares <= 255");
}

#[test]
fn root_custody_context_lifecycle_and_refusals() {
    let fx = common::fixture();
    let custody = common::as_map(fx.get("era_custody").expect("era_custody fixture"));
    let (shards, metadata_obj) = custody_fixture();
    let meta = validate_metadata_object(&metadata_obj).expect("metadata");
    let expected_root = must_hex_to_bytes(common::as_str(custody.get("root").expect("root")));

    let mut ctx = RootCustody::new(&shards, meta.clone());
    assert!(ctx.to_string().contains("root=<redacted>"));
    assert_eq!(
        ctx.key_at(1).unwrap_err(),
        CustodyError::Closed("custody context is not open".to_owned())
    );
    ctx.enter().expect("enter");
    let key = ctx.key_at(1).expect("key_at 1");
    assert_eq!(key, expected_root);
    let derived = ctx
        .derive_era_key("bubble-production-v1", 7, &[1u8; 32], &[2u8; 32], "era")
        .expect("derive");
    assert_eq!(
        derived,
        derive_era_key(
            &expected_root,
            "bubble-production-v1",
            7,
            &[1u8; 32],
            &[2u8; 32],
            "era"
        )
        .expect("direct derive")
    );
    let err = ctx.seal(b"x", 1, b"h").unwrap_err();
    assert!(err
        .message()
        .contains("sealing under a root-derived key was removed"));
    assert_eq!(
        ctx.enter().unwrap_err(),
        CustodyError::Closed("custody context is closed or already active".to_owned())
    );
    ctx.exit();
    assert_eq!(
        ctx.key_at(1).unwrap_err(),
        CustodyError::Closed("custody context is not open".to_owned())
    );
    assert_eq!(
        ctx.enter().unwrap_err(),
        CustodyError::Closed("custody context is closed or already active".to_owned())
    );

    let blob =
        algovoi_bubble_production::core::bubble_life::seal(&expected_root, b"hello", 1, b"hab")
            .expect("seal");
    let opened = with_custody(&shards, meta.clone(), |custody| {
        custody.open(&blob, 1, b"hab")
    })
    .expect("with_custody open");
    assert_eq!(opened, b"hello");

    let mut bad_meta = meta.clone();
    bad_meta.k = 4;
    let mut failing = RootCustody::new(&shards, bad_meta);
    let err = failing.enter().unwrap_err();
    assert!(matches!(err, CustodyError::Validation(_)));
    assert_eq!(
        failing.enter().unwrap_err(),
        CustodyError::Closed("custody context is closed or already active".to_owned())
    );
    assert_eq!(
        failing.key_at(1).unwrap_err(),
        CustodyError::Closed("custody context is not open".to_owned())
    );
}
