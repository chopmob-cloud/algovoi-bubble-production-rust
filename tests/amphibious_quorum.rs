// SPDX-License-Identifier: Apache-2.0
mod common;

use std::collections::BTreeMap;

use algovoi_bubble_production::amphibious_quorum::{
    assert_foam_margin, assert_foam_margin_value, assess_foam_margin, create_request,
    evaluate_quorum, register_approver, sign_approval, AmphibiousError, Approver, ApproverRegistry,
    FoamOptions, FoamPolicyError, QuorumOptions, AMPHIBIOUS_APPROVAL_TYPE, AMPHIBIOUS_PHASES,
    AMPHIBIOUS_REQUEST_TYPE, AMPHIBIOUS_SCHEMA,
};
use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::production_common::{
    verify_signed_statement, HybridKeyPair, HybridPublicKey, VerifyOptions, PRODUCTION_SUITE,
};

use common::{as_i64, as_list, as_map, as_str, assert_canon_equal};

fn registry_from_fixture(a: &Object) -> BTreeMap<String, Approver> {
    let mut registry = BTreeMap::new();
    for item in as_list(&a["approvers"]) {
        let map = as_map(item);
        let public = HybridPublicKey::from_dict(&map["public"]).expect("approver public");
        let approver = Approver::new(
            as_str(&map["approver_id"]),
            as_str(&map["domain"]),
            as_str(&map["phase"]),
            public,
        )
        .expect("approver");
        registry.insert(approver.approver_id.clone(), approver);
    }
    registry
}

fn keypair_from_fixture(key: &Value) -> HybridKeyPair {
    let map = as_map(key);
    HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(as_str(&map["classical_seed"])),
        &must_hex_to_bytes(as_str(&map["pqc_seed"])),
    )
    .expect("keypair")
}

fn mutate_payload(statement: &Value, key: &str, value: Value) -> Value {
    let mut map = as_map(statement).clone();
    let mut payload = map
        .get("payload")
        .and_then(Value::as_object)
        .expect("payload")
        .clone();
    payload.insert(key.to_owned(), value);
    map.insert("payload".to_owned(), Value::Object(payload));
    Value::Object(map)
}

fn expect_amphibious<T>(result: Result<T, AmphibiousError>, contains: &str) -> AmphibiousError {
    let Err(error) = result else {
        panic!("expected AmphibiousError containing {contains:?}");
    };
    assert!(
        error.message.contains(contains),
        "error {:?} missing {contains:?}",
        error.message
    );
    error
}

#[test]
fn amphibious_quorum_evaluates_python_approvals() {
    let fx = common::fixture();
    let a = as_map(&fx["amphibious_quorum"]);
    let registry = registry_from_fixture(a);
    let request = as_map(&a["request"]);
    let created = create_request(
        as_str(&request["request_id"]),
        as_str(&request["action_digest"]),
        as_i64(&request["era"]),
        as_str(&request["nonce"]),
    )
    .expect("create request");
    assert_canon_equal(&Value::Object(created.clone()), &a["request"]);
    assert_eq!(
        created.get("type").and_then(Value::as_str),
        Some(AMPHIBIOUS_REQUEST_TYPE)
    );
    assert_eq!(
        created.get("schema").and_then(Value::as_str),
        Some(AMPHIBIOUS_SCHEMA)
    );

    let decision = evaluate_quorum(
        &a["request"],
        &a["approvals"],
        &ApproverRegistry::Map(registry.clone()),
        &QuorumOptions {
            threshold: 2,
            min_domains: None,
            required_phases: None,
        },
    )
    .expect("evaluate");
    assert!(decision.ok);
    assert_canon_equal(&Value::Object(decision.to_dict()), &a["decision"]);

    let water_only = Value::Array(vec![a["approvals"].as_array().unwrap()[0].clone()]);
    let decision = evaluate_quorum(
        &a["request"],
        &water_only,
        &ApproverRegistry::Map(registry),
        &QuorumOptions {
            threshold: 2,
            min_domains: None,
            required_phases: None,
        },
    )
    .expect("evaluate water only");
    assert!(!decision.ok);
    assert_eq!(
        decision.reasons,
        vec!["missing_phase:air", "insufficient_domains:1<2"]
    );
    assert_canon_equal(
        &Value::Object(decision.to_dict()),
        &a["water_only_decision"],
    );
    assert_eq!(AMPHIBIOUS_PHASES, ["water", "air"]);
}

#[test]
fn amphibious_quorum_sign_approval() {
    let fx = common::fixture();
    let a = as_map(&fx["amphibious_quorum"]);
    let registry = registry_from_fixture(a);
    let approver = registry.get("water-1").expect("water-1");
    let kp = keypair_from_fixture(&as_map(&a["keys"])["water-1"]);
    let signed = sign_approval(approver, &kp, &a["request"]).expect("sign approval");
    let fixture_approval = as_map(&as_list(&a["approvals"])[0]);
    assert_eq!(
        signed.get("classical_signature"),
        fixture_approval.get("classical_signature"),
        "classical signature mismatch"
    );
    assert_canon_equal(
        &Value::Object(
            signed
                .get("payload")
                .and_then(Value::as_object)
                .unwrap()
                .clone(),
        ),
        &fixture_approval["payload"],
    );
    assert_eq!(
        signed
            .get("payload")
            .and_then(Value::as_object)
            .and_then(|p| p.get("type"))
            .and_then(Value::as_str),
        Some(AMPHIBIOUS_APPROVAL_TYPE)
    );
    assert!(verify_signed_statement(
        &signed,
        &approver.public,
        &VerifyOptions {
            expected_suite: Some(PRODUCTION_SUITE.to_owned()),
            expected_era: as_i64(&as_map(&a["request"])["era"]),
        }
    ));
    let mut single = BTreeMap::new();
    single.insert(approver.approver_id.clone(), approver.clone());
    let decision = evaluate_quorum(
        &a["request"],
        &Value::Array(vec![Value::Object(signed)]),
        &ApproverRegistry::Map(single),
        &QuorumOptions {
            threshold: 1,
            min_domains: Some(1),
            required_phases: Some(vec![approver.phase.clone()]),
        },
    )
    .expect("evaluate single");
    assert!(decision.ok);

    let wrong_key = keypair_from_fixture(&as_map(&a["keys"])["air-1"]);
    expect_amphibious(
        sign_approval(approver, &wrong_key, &a["request"]).map(|_| ()),
        "does not match approver public key",
    );
    let mut bad_request = as_map(&a["request"]).clone();
    bad_request.insert("nonce".to_owned(), Value::Str("bad nonce!".to_owned()));
    expect_amphibious(
        sign_approval(approver, &kp, &Value::Object(bad_request)).map(|_| ()),
        "token",
    );

    let (registered, keypair) =
        register_approver("air-9", "dom-z", "air").expect("register approver");
    assert_eq!(registered.approver_id, "air-9");
    assert_eq!(registered.domain, "dom-z");
    assert_eq!(registered.phase, "air");
    assert_canon_equal(
        &Value::Object(registered.public.to_dict()),
        &Value::Object(keypair.public().to_dict()),
    );
    expect_amphibious(register_approver("x", "dom", "fire").map(|_| ()), "phase");
    expect_amphibious(
        register_approver("-bad", "dom", "air").map(|_| ()),
        "approver_id",
    );
}

#[test]
fn amphibious_quorum_evaluation_rejections_fail_closed() {
    let fx = common::fixture();
    let a = as_map(&fx["amphibious_quorum"]);
    let registry = registry_from_fixture(a);
    let options = QuorumOptions {
        threshold: 2,
        min_domains: None,
        required_phases: None,
    };
    let mut extra_request = as_map(&a["request"]).clone();
    extra_request.insert("extra".to_owned(), Value::Int(1));
    let decision = evaluate_quorum(
        &Value::Object(extra_request),
        &a["approvals"],
        &ApproverRegistry::Map(registry.clone()),
        &options,
    )
    .expect("malformed request");
    assert_eq!(decision.reasons, vec!["malformed_request"]);

    let dup_registry = vec![
        registry.get("air-1").unwrap().clone(),
        registry.get("air-1").unwrap().clone(),
    ];
    let decision = evaluate_quorum(
        &a["request"],
        &a["approvals"],
        &ApproverRegistry::List(dup_registry),
        &options,
    )
    .expect("dup registry");
    assert_eq!(decision.reasons, vec!["malformed_registry"]);

    let decision = evaluate_quorum(
        &a["request"],
        &Value::Str("nope".to_owned()),
        &ApproverRegistry::Map(registry.clone()),
        &options,
    )
    .expect("malformed approvals string");
    assert_eq!(decision.reasons, vec!["malformed_approvals"]);
    let mut approval_map = Object::new();
    approval_map.insert("0".to_owned(), as_list(&a["approvals"])[0].clone());
    let decision = evaluate_quorum(
        &a["request"],
        &Value::Object(approval_map),
        &ApproverRegistry::Map(registry.clone()),
        &options,
    )
    .expect("malformed approvals map");
    assert_eq!(decision.reasons, vec!["malformed_approvals"]);

    let stranger = mutate_payload(
        &as_list(&a["approvals"])[0],
        "approver_id",
        Value::Str("ghost".to_owned()),
    );
    let decision = evaluate_quorum(
        &a["request"],
        &Value::Array(vec![stranger]),
        &ApproverRegistry::Map(registry.clone()),
        &options,
    )
    .expect("stranger");
    assert_eq!(decision.reasons[0], "unregistered_approver:ghost");

    let approval = as_list(&a["approvals"])[0].clone();
    let decision = evaluate_quorum(
        &a["request"],
        &Value::Array(vec![approval.clone(), approval.clone()]),
        &ApproverRegistry::Map(registry.clone()),
        &options,
    )
    .expect("duplicate");
    assert!(decision
        .reasons
        .contains(&"duplicate_approver:water-1".to_owned()));

    let tampered = mutate_payload(&approval, "nonce", Value::Str("other".to_owned()));
    let decision = evaluate_quorum(
        &a["request"],
        &Value::Array(vec![tampered]),
        &ApproverRegistry::Map(registry.clone()),
        &options,
    )
    .expect("tampered");
    assert!(decision
        .reasons
        .contains(&"invalid_approval:water-1".to_owned()));

    for bad in [
        Value::Null,
        Value::Str("x".to_owned()),
        Value::Int(42),
        Value::Object(Object::new()),
        Value::Array(Vec::new()),
    ] {
        let mut registry_map = Object::new();
        registry_map.insert("w1".to_owned(), bad);
        let decision = evaluate_quorum(
            &a["request"],
            &Value::Array(Vec::new()),
            &ApproverRegistry::Json(Value::Object(registry_map)),
            &QuorumOptions {
                threshold: 1,
                min_domains: None,
                required_phases: None,
            },
        )
        .expect("bad json registry decision");
        assert_eq!(decision.reasons, vec!["malformed_registry"]);
    }
    let json_decision = evaluate_quorum(
        &a["request"],
        &a["approvals"],
        &ApproverRegistry::Json(a["approvers"].clone()),
        &options,
    )
    .expect("json registry decision");
    assert!(json_decision.ok);

    // Python extra: same-domain approvals do not satisfy domain distinctness.
    let same_domain_registry = ApproverRegistry::Map(registry);
    let same_domain_decision = evaluate_quorum(
        &a["request"],
        &a["approvals"],
        &same_domain_registry,
        &QuorumOptions {
            threshold: 3,
            min_domains: None,
            required_phases: None,
        },
    )
    .expect("same domains");
    assert!(!same_domain_decision.ok);
    assert!(same_domain_decision
        .reasons
        .contains(&"insufficient_domains:2<3".to_owned()));

    let bad_options = [
        QuorumOptions {
            threshold: 0,
            min_domains: None,
            required_phases: None,
        },
        QuorumOptions {
            threshold: 2,
            min_domains: Some(0),
            required_phases: None,
        },
        QuorumOptions {
            threshold: 1,
            min_domains: None,
            required_phases: Some(Vec::new()),
        },
        QuorumOptions {
            threshold: 1,
            min_domains: None,
            required_phases: Some(vec!["water".to_owned(), "water".to_owned()]),
        },
    ];
    for options in bad_options {
        let result = evaluate_quorum(
            &a["request"],
            &a["approvals"],
            &same_domain_registry,
            &options,
        );
        assert!(result.is_err(), "options should be refused: {options:?}");
    }
}

#[test]
fn amphibious_quorum_foam_margin_matches_python() {
    let fx = common::fixture();
    let a = as_map(&fx["amphibious_quorum"]);
    let options = FoamOptions {
        threshold: 0.6,
        ..FoamOptions::default()
    };
    let mut ok_weights = Object::new();
    ok_weights.insert("dom-a".to_owned(), Value::Float(0.4.into()));
    ok_weights.insert("dom-b".to_owned(), Value::Float(0.35.into()));
    ok_weights.insert("dom-c".to_owned(), Value::Float(0.25.into()));
    let ok_report = assess_foam_margin(&ok_weights, &options).expect("foam ok");
    assert_canon_equal(&Value::Object(ok_report.to_dict()), &a["foam_ok"]);
    assert!(ok_report.ok);
    assert_foam_margin(&ok_report).expect("assert ok");

    let mut coarse_weights = Object::new();
    coarse_weights.insert("dom-a".to_owned(), Value::Float(0.7.into()));
    coarse_weights.insert("dom-b".to_owned(), Value::Float(0.3.into()));
    let coarse = assess_foam_margin(&coarse_weights, &options).expect("foam coarse");
    assert_canon_equal(&Value::Object(coarse.to_dict()), &a["foam_coarse"]);
    assert!(!coarse.ok);
    let error: FoamPolicyError = assert_foam_margin(&coarse).expect_err("coarse assert");
    assert!(error
        .message
        .contains("foam margin refused: thin_margin, coarsened"));

    let mut short_weights = Object::new();
    short_weights.insert("dom-a".to_owned(), Value::Float(0.2.into()));
    short_weights.insert("dom-b".to_owned(), Value::Float(0.2.into()));
    let short = assess_foam_margin(&short_weights, &options).expect("foam short");
    assert_canon_equal(&Value::Object(short.to_dict()), &a["foam_short"]);
    assert_eq!(short.reasons, vec!["insufficient_shares"]);

    let mut bad_map = Object::new();
    bad_map.insert("nope".to_owned(), Value::Bool(true));
    assert!(assert_foam_margin_value(&Value::Object(bad_map)).is_err());
    assert!(assert_foam_margin_value(&Value::Null).is_err());
    assert!(assert_foam_margin_value(&a["foam_ok"]).is_ok());

    // Python weighted margin cases.
    let mut even_weights = Object::new();
    for domain in ["d1", "d2", "d3", "d4", "d5"] {
        even_weights.insert(domain.to_owned(), Value::Int(1));
    }
    let good = assess_foam_margin(
        &even_weights,
        &FoamOptions {
            threshold: 3.0,
            max_domain_weight: Some(0.4),
            min_margin: Some(3),
            min_domains: Some(4),
        },
    )
    .expect("good");
    assert!(good.ok);
    assert_eq!(good.margin, 3);
    assert_eq!(good.domains_to_threshold, Some(3));
    assert!((good.max_domain_weight - 0.2).abs() < 1e-12);

    let mut fractional_weights = Object::new();
    fractional_weights.insert("d1".to_owned(), Value::Float(0.5.into()));
    fractional_weights.insert("d2".to_owned(), Value::Float(0.5.into()));
    fractional_weights.insert("d3".to_owned(), Value::Float(1.0.into()));
    fractional_weights.insert("d4".to_owned(), Value::Float(1.5.into()));
    let fractional = assess_foam_margin(
        &fractional_weights,
        &FoamOptions {
            threshold: 2.0,
            max_domain_weight: Some(0.5),
            min_margin: Some(2),
            min_domains: Some(3),
        },
    )
    .expect("fractional");
    assert!(fractional.ok);
    assert_eq!(fractional.margin, 2);
    assert!((fractional.total - 3.5).abs() < 1e-12);
    assert!((fractional.max_domain_weight - 1.5 / 3.5).abs() < 1e-12);

    expect_amphibious(
        assess_foam_margin(&Object::new(), &options),
        "non-empty mapping",
    );
    let mut one = Object::new();
    one.insert("a".to_owned(), Value::Int(1));
    expect_amphibious(
        assess_foam_margin(
            &one,
            &FoamOptions {
                threshold: 0.0,
                ..FoamOptions::default()
            },
        ),
        "threshold",
    );
    expect_amphibious(
        assess_foam_margin(
            &one,
            &FoamOptions {
                threshold: 0.5,
                max_domain_weight: Some(0.0),
                ..FoamOptions::default()
            },
        ),
        "max_domain_weight",
    );
    let mut zero = Object::new();
    zero.insert("a".to_owned(), Value::Int(0));
    expect_amphibious(
        assess_foam_margin(
            &zero,
            &FoamOptions {
                threshold: 0.5,
                ..FoamOptions::default()
            },
        ),
        "positive and finite",
    );
    let mut bad_domain = Object::new();
    bad_domain.insert("bad domain".to_owned(), Value::Int(1));
    expect_amphibious(
        assess_foam_margin(
            &bad_domain,
            &FoamOptions {
                threshold: 0.5,
                ..FoamOptions::default()
            },
        ),
        "domain",
    );
    let mut nan_weights = Object::new();
    nan_weights.insert("d1".to_owned(), Value::Float(f64::NAN.into()));
    expect_amphibious(
        assess_foam_margin(
            &nan_weights,
            &FoamOptions {
                threshold: 1.0,
                ..FoamOptions::default()
            },
        ),
        "positive and finite",
    );
    let mut bool_weights = Object::new();
    bool_weights.insert("d1".to_owned(), Value::Bool(true));
    expect_amphibious(
        assess_foam_margin(
            &bool_weights,
            &FoamOptions {
                threshold: 1.0,
                ..FoamOptions::default()
            },
        ),
        "positive and finite",
    );
    let mut overflow = Object::new();
    overflow.insert("d1".to_owned(), Value::Float(1e308.into()));
    overflow.insert("d2".to_owned(), Value::Float(1e308.into()));
    expect_amphibious(
        assess_foam_margin(
            &overflow,
            &FoamOptions {
                threshold: 1e308,
                max_domain_weight: Some(0.4),
                min_margin: Some(1),
                min_domains: Some(2),
            },
        ),
        "total domain weight",
    );
}
