// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::bubble_life;
use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::core::era_custody::{reconstruct_root, split_root};
use algovoi_bubble_production::germline_soma::{
    apply_rotation, approval_digest, approve_rotation, create_germline, create_soma,
    create_soma_root, sign_veto, verify_veto, GermlineSomaError, SomaOptions, SomaState,
    VetoVerifyOptions, GERMLINE_MAX_REASON_LEN,
};
use algovoi_bubble_production::production_common::{
    HybridKeyPair, HybridPublicKey, PRODUCTION_SUITE,
};

use common::{as_i64, as_map, as_str, assert_canon_equal};

fn keypair_from_fixture(pc: &Object) -> HybridKeyPair {
    HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(as_str(&pc["classical_seed"])),
        &must_hex_to_bytes(as_str(&pc["pqc_seed"])),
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

fn expect_germline_error<T>(
    result: Result<T, GermlineSomaError>,
    contains: &str,
) -> GermlineSomaError {
    let Err(error) = result else {
        panic!("expected germline refusal containing {contains:?}");
    };
    assert!(
        error.message().contains(contains),
        "error {:?} missing {contains:?}",
        error.message()
    );
    error
}

#[test]
fn germline_soma_opens_python_approval_and_rotates() {
    let fx = common::fixture();
    let g = as_map(&fx["germline_soma"]);
    let pc = as_map(&fx["production_common"]);
    let fixture_public = HybridPublicKey::from_dict(&g["germline_public"]).expect("public key");
    let keypair = HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(as_str(&pc["classical_seed"])),
        &must_hex_to_bytes(as_str(&pc["pqc_seed"])),
    )
    .expect("keypair");
    let germline = create_germline(Some(&keypair)).expect("create germline");
    assert_eq!(germline.public(), &fixture_public);
    assert_eq!(
        format!("{germline:?}"),
        "GermlineAuthority(<governance key hidden>)"
    );
    assert_eq!(
        germline.to_string(),
        "GermlineAuthority(<governance key hidden>)"
    );

    let random_root = create_soma_root().expect("soma root");
    assert_eq!(random_root.len(), 32);

    let soma = create_soma(Some(&SomaOptions {
        root: Some(must_hex_to_bytes(as_str(&g["soma_root"]))),
        generation: Some(as_i64(&g["generation"])),
        era: Some(as_i64(&g["era"])),
    }))
    .expect("create soma");
    assert_eq!(soma.generation, as_i64(&g["generation"]));
    assert_eq!(soma.era, as_i64(&g["era"]));
    assert_eq!(soma.commitment(), as_str(&g["commitment"]));
    assert_eq!(
        bytes_to_hex(&soma.era_key().expect("era key")),
        as_str(&g["era_key"])
    );
    assert_eq!(
        bytes_to_hex(&soma.era_key_at(as_i64(&g["era"])).expect("era key at era")),
        as_str(&g["era_key"])
    );
    assert_eq!(
        bytes_to_hex(
            &bubble_life::key_at(&soma.root(), as_i64(&g["era"])).expect("bubble life key")
        ),
        as_str(&g["era_key"])
    );

    let new_root = must_hex_to_bytes(as_str(&g["new_root"]));
    let approval = approve_rotation(&germline, &soma, &new_root, "rotating the soma")
        .expect("approve rotation");
    let fixture_approval = as_map(&g["approval"]);
    let fixture_payload = as_map(&fixture_approval["payload"]);
    let approval_payload = approval
        .get("payload")
        .and_then(Value::as_object)
        .expect("approval payload");
    assert_canon_equal(
        &Value::Object(approval_payload.clone()),
        &Value::Object(fixture_payload.clone()),
    );
    assert_eq!(
        approval.get("classical_signature"),
        fixture_approval.get("classical_signature"),
        "classical signature mismatch"
    );
    assert_eq!(
        approval.get("suite_id").and_then(Value::as_str),
        Some(PRODUCTION_SUITE)
    );
    assert_eq!(
        approval_digest(&Value::Object(approval.clone())).expect("approval digest"),
        as_str(&g["approval_digest"])
    );
    assert_eq!(
        approval_digest(&g["approval"]).expect("fixture approval digest"),
        as_str(&g["approval_digest"])
    );
    assert!(approval_digest(&Value::Str("nope".to_owned())).is_err());

    assert!(
        algovoi_bubble_production::production_common::verify_signed_statement(
            &approval,
            &fixture_public,
            &algovoi_bubble_production::production_common::VerifyOptions {
                expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                expected_era: as_i64(&g["era"]),
            },
        )
    );
    assert!(
        algovoi_bubble_production::production_common::verify_signed_statement(
            &as_map(&g["approval"]).clone(),
            &fixture_public,
            &algovoi_bubble_production::production_common::VerifyOptions {
                expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                expected_era: as_i64(&g["era"]),
            },
        )
    );

    let rotated = apply_rotation(&soma, &g["approval"], &new_root, &fixture_public, None)
        .expect("apply fixture approval");
    let fixture_rotated = as_map(&g["rotated"]);
    assert_eq!(rotated.generation, as_i64(&fixture_rotated["generation"]));
    assert_eq!(rotated.era, as_i64(&fixture_rotated["era"]));
    assert_eq!(rotated.commitment(), as_str(&fixture_rotated["commitment"]));
    assert_eq!(
        bytes_to_hex(&rotated.era_key().expect("rotated era key")),
        as_str(&fixture_rotated["era_key"])
    );
    assert_eq!(
        bytes_to_hex(
            &rotated
                .era_key_at(rotated.era)
                .expect("rotated era key at era")
        ),
        as_str(&fixture_rotated["era_key"])
    );
    assert_eq!(rotated.root(), must_hex_to_bytes(as_str(&g["new_root"])));
    assert_eq!(
        bytes_to_hex(&bubble_life::key_at(&soma.root(), as_i64(&g["era"])).expect("old key")),
        as_str(&g["era_key"])
    );

    let fresh_rotated = apply_rotation(
        &soma,
        &Value::Object(approval),
        &new_root,
        germline.public(),
        None,
    )
    .expect("apply fresh approval");
    assert_eq!(fresh_rotated.era, as_i64(&fixture_rotated["era"]));
    assert_eq!(
        fresh_rotated.generation,
        as_i64(&fixture_rotated["generation"])
    );
}

#[test]
fn germline_soma_rotation_refusals() {
    let fx = common::fixture();
    let g = as_map(&fx["germline_soma"]);
    let pc = as_map(&fx["production_common"]);
    let keypair = keypair_from_fixture(pc);
    let germline = create_germline(Some(&keypair)).expect("germline");
    let soma = create_soma(Some(&SomaOptions {
        root: Some(must_hex_to_bytes(as_str(&g["soma_root"]))),
        generation: Some(as_i64(&g["generation"])),
        era: Some(as_i64(&g["era"])),
    }))
    .expect("soma");
    let new_root = must_hex_to_bytes(as_str(&g["new_root"]));
    let approval = &g["approval"];

    let err = expect_germline_error(
        apply_rotation(
            &soma,
            approval,
            &must_hex_to_bytes(as_str(&g["soma_root"])),
            germline.public(),
            None,
        )
        .map(|_| ()),
        "new soma root does not match",
    );
    assert!(err.is_rotation());
    let err = expect_germline_error(
        apply_rotation(&soma, approval, &[0u8; 31], germline.public(), None).map(|_| ()),
        "new soma root",
    );
    assert!(!err.is_rotation());
    expect_germline_error(
        apply_rotation(&soma, approval, &new_root, germline.public(), Some("other")).map(|_| ()),
        "unsupported approval type",
    );
    let other_germline = create_germline(None).expect("other germline");
    expect_germline_error(
        apply_rotation(&soma, approval, &new_root, other_germline.public(), None).map(|_| ()),
        "signature is invalid",
    );
    let older = create_soma(Some(&SomaOptions {
        root: Some(must_hex_to_bytes(as_str(&g["soma_root"]))),
        generation: Some(as_i64(&g["generation"])),
        era: Some(as_i64(&g["era"]) - 1),
    }))
    .expect("older soma");
    expect_germline_error(
        apply_rotation(&older, approval, &new_root, germline.public(), None).map(|_| ()),
        "signature is invalid",
    );
    let tampered = mutate_payload(approval, "generation", Value::Int(99));
    expect_germline_error(
        apply_rotation(&soma, &tampered, &new_root, germline.public(), None).map(|_| ()),
        "signature is invalid",
    );
    let wrong_suite = mutate_payload(approval, "type", Value::Str("other".to_owned()));
    expect_germline_error(
        apply_rotation(&soma, &wrong_suite, &new_root, germline.public(), None).map(|_| ()),
        "signature is invalid",
    );

    expect_germline_error(
        approve_rotation(&germline, &soma, &new_root, "  ").map(|_| ()),
        "reason",
    );
    let long_reason = "x".repeat(GERMLINE_MAX_REASON_LEN + 1);
    expect_germline_error(
        approve_rotation(&germline, &soma, &new_root, &long_reason).map(|_| ()),
        "reason",
    );
    expect_germline_error(
        approve_rotation(&germline, &soma, &[0u8; 33], "ok").map(|_| ()),
        "new soma root",
    );

    // Python replay / cross-soma refusals.
    let rotated =
        apply_rotation(&soma, approval, &new_root, germline.public(), None).expect("rotate");
    expect_germline_error(
        apply_rotation(&rotated, approval, &new_root, germline.public(), None).map(|_| ()),
        "signature is invalid",
    );
    let other_soma = SomaState::new(
        &create_soma_root().expect("other root"),
        soma.generation,
        soma.era,
    )
    .expect("other soma");
    expect_germline_error(
        apply_rotation(&other_soma, approval, &new_root, germline.public(), None).map(|_| ()),
        "different old soma",
    );
    expect_germline_error(
        apply_rotation(
            &soma,
            approval,
            &new_root,
            germline.public(),
            Some("operational-sign"),
        )
        .map(|_| ()),
        "unsupported approval type",
    );
}

#[test]
fn germline_soma_veto() {
    let fx = common::fixture();
    let g = as_map(&fx["germline_soma"]);
    let pc = as_map(&fx["production_common"]);
    let keypair = keypair_from_fixture(pc);
    let germline = create_germline(Some(&keypair)).expect("germline");
    let fixture_public = HybridPublicKey::from_dict(&g["germline_public"]).expect("public key");
    let digest = as_str(&g["veto_action_digest"]);
    let era = as_i64(&as_map(&as_map(&g["veto"])["payload"])["era"]);

    let veto = sign_veto(&germline, digest, era, "veto action").expect("sign veto");
    let fixture_veto = as_map(&g["veto"]);
    assert_eq!(
        veto.get("classical_signature"),
        fixture_veto.get("classical_signature")
    );
    assert_canon_equal(
        &Value::Object(
            veto.get("payload")
                .and_then(Value::as_object)
                .unwrap()
                .clone(),
        ),
        &fixture_veto["payload"],
    );
    assert!(verify_veto(&g["veto"], &fixture_public, None));
    assert!(verify_veto(&Value::Object(veto), &fixture_public, None));
    assert!(verify_veto(
        &g["veto"],
        &fixture_public,
        Some(&VetoVerifyOptions {
            expected_action_digest: Some(digest.to_owned()),
            expected_era: None,
        })
    ));
    assert!(verify_veto(
        &g["veto"],
        &fixture_public,
        Some(&VetoVerifyOptions {
            expected_action_digest: None,
            expected_era: Some(era),
        })
    ));
    assert!(!verify_veto(
        &g["veto"],
        &fixture_public,
        Some(&VetoVerifyOptions {
            expected_action_digest: Some("00".repeat(32)),
            expected_era: None,
        })
    ));
    assert!(!verify_veto(
        &g["veto"],
        &fixture_public,
        Some(&VetoVerifyOptions {
            expected_action_digest: None,
            expected_era: Some(era + 1),
        })
    ));

    let tampered = mutate_payload(&g["veto"], "reason", Value::Str("changed".to_owned()));
    assert!(!verify_veto(&tampered, &fixture_public, None));
    let extra = mutate_payload(&g["veto"], "extra", Value::Int(1));
    assert!(!verify_veto(&extra, &fixture_public, None));
    let mut changed_statement = as_map(&g["veto"]).clone();
    changed_statement.insert("era".to_owned(), Value::Int(era + 1));
    assert!(!verify_veto(
        &Value::Object(changed_statement),
        &fixture_public,
        None
    ));
    assert!(!verify_veto(
        &Value::Str("nope".to_owned()),
        &fixture_public,
        None
    ));
    assert!(!verify_veto(&g["approval"], &fixture_public, None));
    let other_germline = create_germline(None).expect("other germline");
    assert!(!verify_veto(&g["veto"], other_germline.public(), None));

    expect_germline_error(
        sign_veto(&germline, &"A".repeat(64), era, "veto").map(|_| ()),
        "action_digest",
    );
    expect_germline_error(
        sign_veto(&germline, digest, 0, "veto").map(|_| ()),
        "era must be",
    );
    expect_germline_error(sign_veto(&germline, digest, era, " ").map(|_| ()), "reason");
}

#[test]
fn germline_soma_state_validation() {
    let fx = common::fixture();
    let g = as_map(&fx["germline_soma"]);
    let root = must_hex_to_bytes(as_str(&g["soma_root"]));
    expect_germline_error(SomaState::new(&[0u8; 31], 0, 1).map(|_| ()), "32 bytes");
    expect_germline_error(SomaState::new(&root, -1, 1).map(|_| ()), "generation");
    expect_germline_error(SomaState::new(&root, 0, 0).map(|_| ()), "era must be");
    let soma = SomaState::new(&root, 0, 2).expect("soma");
    expect_germline_error(soma.era_key_at(0), "era must be");
    // Input mutation and exposed-root mutation do not change the soma commitment.
    let mut caller_root = root.clone();
    let copied = SomaState::new(&caller_root, 0, 1).expect("copied");
    assert_eq!(copied.commitment(), as_str(&g["commitment"]));
    caller_root[0] ^= 0xff;
    assert_eq!(copied.commitment(), as_str(&g["commitment"]));
    let mut exposed = copied.root();
    exposed[0] ^= 0xff;
    assert_eq!(copied.commitment(), as_str(&g["commitment"]));
    assert_eq!(copied.root(), root);
    assert_ne!(copied.root(), exposed);
}

#[test]
fn germline_soma_random_root_and_custody_split() {
    let first = create_soma(None).expect("random soma");
    let second = create_soma(None).expect("random soma 2");
    assert_eq!(first.root().len(), 32);
    assert_ne!(first.root(), second.root());
    assert_ne!(first.commitment(), second.commitment());

    let root = create_soma_root().expect("root");
    let split = split_root(&root, 2, 3).expect("split");
    assert_eq!(
        reconstruct_root(&split.shards[..2], &split.metadata).expect("reconstruct"),
        root
    );
    let soma4 = SomaState::new(&root, 0, 4).expect("soma4");
    assert_eq!(
        bytes_to_hex(&soma4.era_key().expect("era4")),
        bytes_to_hex(&bubble_life::key_at(&root, 4).expect("life4"))
    );
}
