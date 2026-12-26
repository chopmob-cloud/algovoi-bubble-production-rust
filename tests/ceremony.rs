// SPDX-License-Identifier: Apache-2.0
//! Ceremony coordinator, worker and lock tests ported from `ceremony_test.go`,
//! `ceremony_concurrency_test.go` and the TypeScript/Python reference suites.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use algovoi_bubble_production::ceremony::{
    make_ceremony_request, sign_ceremony_approval, with_ceremony_file_lock, worker_environment,
    CeremonyCoordinator, CeremonyCoordinatorOptions, CeremonyError, CeremonyPolicy,
    CeremonyPolicyOptions, CeremonyRequestArgs,
};
use algovoi_bubble_production::ceremony_worker::{
    run_ceremony_worker_cli, run_worker_request, worker_output_json, CEREMONY_WORKER_MARKER,
};
use algovoi_bubble_production::core::bubble_life;
use algovoi_bubble_production::core::bytes::must_hex_to_bytes;
use algovoi_bubble_production::core::canon::{loads, Object, Value};
use algovoi_bubble_production::core::era_custody::RootCustody;
use algovoi_bubble_production::production_common::HybridKeyPair;
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use algovoi_bubble_production::rotation::metadata_from_value;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use common::{as_map, as_str, temp_dir};

const NOW: i64 = 1_700_000_000;
const SUITE: &str = "bubble-production-ceremony-v1";
const WORKER_BIN: &str = env!("CARGO_BIN_EXE_algovoi-ceremony-worker");

fn sha256_hex(data: &[u8]) -> String {
    algovoi_bubble_production::core::bytes::bytes_to_hex(&Sha256::digest(data))
}

fn deterministic_kp(label: &str) -> HybridKeyPair {
    let seed = Sha256::digest(format!("ceremony-test-key-{label}").as_bytes());
    HybridKeyPair::from_private_seeds(&seed, &seed).expect("keypair")
}

fn nonce_for(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

struct CeremonyFixture {
    policy: CeremonyPolicy,
    keys: Vec<HybridKeyPair>,
    root_commitment: String,
    shards: Vec<Vec<u8>>,
    metadata: Object,
    habitat: Vec<u8>,
}

fn fixture_policy() -> (CeremonyPolicy, Vec<HybridKeyPair>) {
    let keys: Vec<HybridKeyPair> = ["d1", "d2", "d3"]
        .iter()
        .map(|label| deterministic_kp(label))
        .collect();
    let mut domain_keys = BTreeMap::new();
    for (label, key) in ["d1", "d2", "d3"].iter().zip(keys.iter()) {
        domain_keys.insert((*label).to_owned(), key.public().clone());
    }
    let policy = CeremonyPolicy::new(CeremonyPolicyOptions {
        k: 2,
        n: 3,
        domain_keys,
        allowed_actions: vec![
            "derive_era_key".to_owned(),
            "seal".to_owned(),
            "open".to_owned(),
        ],
        max_clock_skew: None,
        max_era: None,
    })
    .expect("policy");
    (policy, keys)
}

fn ceremony_fixture() -> CeremonyFixture {
    let (policy, keys) = fixture_policy();
    let fx = common::fixture();
    let f = as_map(&fx["rotation"]).clone();
    let old_split = as_map(&f["old_split"]);
    let metadata = old_split["metadata"].as_object().expect("metadata").clone();
    let shards = common::hex_list(&old_split["shards"]);
    let root_commitment = as_str(&metadata["root_commitment"]).to_owned();
    let habitat = algovoi_bubble_production::core::bytes::must_hex_to_bytes(as_str(&f["habitat"]));
    CeremonyFixture {
        policy,
        keys,
        root_commitment,
        shards,
        metadata,
        habitat,
    }
}

fn topology() -> Object {
    let mut topology = Object::new();
    topology.insert("k".to_owned(), Value::Int(2));
    topology.insert("n".to_owned(), Value::Int(3));
    topology.insert(
        "domains".to_owned(),
        Value::Array(vec![
            Value::Str("d1".to_owned()),
            Value::Str("d2".to_owned()),
            Value::Str("d3".to_owned()),
        ]),
    );
    topology
}

fn make_request(
    fixture: &CeremonyFixture,
    action: &str,
    cert: &str,
    nonce: &str,
    created_at: i64,
) -> Object {
    make_ceremony_request(&CeremonyRequestArgs {
        action: action.to_owned(),
        root_commitment: fixture.root_commitment.clone(),
        target_era: 4,
        purpose: "era-use".to_owned(),
        suite_id: SUITE.to_owned(),
        certificate_id: cert.to_owned(),
        topology: topology(),
        nonce: nonce.to_owned(),
        created_at,
    })
    .expect("request")
}

fn approvals(keys: &[HybridKeyPair], request: &Object, domains: &[(&str, usize)]) -> Value {
    let mut list = Vec::new();
    for (domain, index) in domains {
        let approval = sign_ceremony_approval(&keys[*index], request, domain).expect("approval");
        list.push(Value::Object(approval));
    }
    Value::Array(list)
}

fn operation(fixture: &CeremonyFixture) -> Object {
    let shards = fixture
        .shards
        .iter()
        .map(|shard| Value::Str(STANDARD.encode(shard)))
        .collect();
    let mut op = Object::new();
    op.insert("shards".to_owned(), Value::Array(shards));
    op.insert(
        "metadata".to_owned(),
        Value::Object(fixture.metadata.clone()),
    );
    op.insert(
        "habitat".to_owned(),
        Value::Str(algovoi_bubble_production::core::bytes::bytes_to_hex(
            &fixture.habitat,
        )),
    );
    op.insert(
        "habitat_digest".to_owned(),
        Value::Str(sha256_hex(&fixture.habitat)),
    );
    op.insert("mlkem_ct_digest".to_owned(), Value::Str(sha256_hex(b"ct")));
    op.insert("purpose".to_owned(), Value::Str("era-use".to_owned()));
    op
}

fn coordinator_options(worker: Vec<String>) -> CeremonyCoordinatorOptions {
    CeremonyCoordinatorOptions {
        clock: Some(Arc::new(move || NOW)),
        worker_command: Some(worker),
        worker_timeout: Some(5.0),
        metrics: Some(Arc::new(ProductionMetrics::new())),
    }
}

fn worker_command() -> Vec<String> {
    vec![WORKER_BIN.to_owned(), CEREMONY_WORKER_MARKER.to_owned()]
}

fn options_with_operation(op: &Object) -> Value {
    let mut options = Object::new();
    options.insert("operation".to_owned(), Value::Object(op.clone()));
    Value::Object(options)
}

fn expect_ceremony_message<T>(result: Result<T, CeremonyError>, needle: &str) {
    let Err(error) = result else {
        panic!("expected ceremony refusal containing {needle:?}");
    };
    assert!(
        error.message().contains(needle),
        "error {:?} missing {needle:?}",
        error.message()
    );
}

#[test]
fn ceremony_seal_open_roundtrip_and_replay() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let metrics = Arc::new(ProductionMetrics::new());
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &CeremonyCoordinatorOptions {
            clock: Some(Arc::new(|| NOW)),
            worker_command: Some(worker_command()),
            worker_timeout: Some(5.0),
            metrics: Some(metrics.clone()),
        },
    )
    .expect("coordinator");
    assert_eq!(coordinator.vault_store_path(), dir.join("state.json.vault"));
    assert_eq!(coordinator.state_path(), state_path.as_path());

    let seal_request = make_request(&fixture, "seal", "cert-seal-1", &nonce_for("seal-1"), NOW);
    let seal_approvals = approvals(&fixture.keys, &seal_request, &[("d1", 0), ("d2", 1)]);
    let hostile_vault = dir.join("caller-vault");
    let hostile_vault_text = hostile_vault.to_string_lossy().into_owned();
    let mut seal_op = operation(&fixture);
    seal_op.insert(
        "plaintext".to_owned(),
        Value::Str(algovoi_bubble_production::core::bytes::bytes_to_hex(
            b"ceremony-secret",
        )),
    );
    // A caller-supplied vault_store must be overwritten with the coordinator's own.
    seal_op.insert(
        "vault_store".to_owned(),
        Value::Str(hostile_vault_text.clone()),
    );
    let sealed = coordinator
        .execute(
            &Value::Object(seal_request.clone()),
            &seal_approvals,
            &options_with_operation(&seal_op),
        )
        .expect("seal ceremony");
    let blob = sealed
        .get("blob")
        .and_then(Value::as_str)
        .expect("blob")
        .to_owned();
    assert_eq!(blob.len() % 2, 0);
    assert!(coordinator.vault_store_path().exists());
    let state = loads(&fs::read_to_string(&state_path).expect("state text")).expect("state");
    assert_eq!(
        state["schema"].as_str(),
        Some("bubble-production-ceremony-state-v1")
    );
    assert_eq!(
        state["certificates"].as_array().map(|list| list.len()),
        Some(1)
    );
    assert_eq!(state["nonces"].as_array().map(|list| list.len()), Some(1));
    let prompt = metrics.render_prometheus();
    assert!(
        prompt.contains("ceremony_latency_seconds"),
        "metrics prompt missing latency: {prompt}"
    );

    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(seal_request.clone()),
            &seal_approvals,
            &options_with_operation(&seal_op),
        ),
        "certificate already used",
    );
    let error = coordinator
        .execute(
            &Value::Object(seal_request.clone()),
            &seal_approvals,
            &options_with_operation(&seal_op),
        )
        .expect_err("replay");
    assert!(error.is_replay());

    let open_request = make_request(&fixture, "open", "cert-open-1", &nonce_for("open-1"), NOW);
    let open_approvals = approvals(&fixture.keys, &open_request, &[("d2", 1), ("d3", 2)]);
    let mut open_op = operation(&fixture);
    open_op.insert("blob".to_owned(), Value::Str(blob));
    open_op.insert("vault_store".to_owned(), Value::Str(hostile_vault_text));
    let opened = coordinator
        .execute(
            &Value::Object(open_request),
            &open_approvals,
            &options_with_operation(&open_op),
        )
        .expect("open ceremony");
    assert_eq!(
        opened.get("plaintext").and_then(Value::as_str),
        Some(algovoi_bubble_production::core::bytes::bytes_to_hex(b"ceremony-secret").as_str())
    );
    // The coordinator wrote to its own vault and ignored both caller vault_store paths.
    assert!(coordinator.vault_store_path().exists());
    assert!(!hostile_vault.exists());
}

#[test]
fn ceremony_replay_nonce_and_deleted_state_refused() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &coordinator_options(worker_command()),
    )
    .expect("coordinator");
    let request = make_request(&fixture, "derive_era_key", "cert-1", &nonce_for("n1"), NOW);
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let op = operation(&fixture);
    let op_options = options_with_operation(&op);
    coordinator
        .execute(&Value::Object(request.clone()), &approval, &op_options)
        .expect("first run");

    let same_cert = make_request(&fixture, "derive_era_key", "cert-1", &nonce_for("n2"), NOW);
    let same_cert_approval = approvals(&fixture.keys, &same_cert, &[("d1", 0), ("d2", 1)]);
    expect_ceremony_message(
        coordinator.execute(&Value::Object(same_cert), &same_cert_approval, &op_options),
        "certificate already used",
    );
    let same_nonce = make_request(&fixture, "derive_era_key", "cert-2", &nonce_for("n1"), NOW);
    let same_nonce_approval = approvals(&fixture.keys, &same_nonce, &[("d1", 0), ("d2", 1)]);
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(same_nonce),
            &same_nonce_approval,
            &op_options,
        ),
        "nonce already used",
    );

    fs::remove_file(&state_path).expect("remove state");
    assert!(dir.join("state.json.lock").exists());
    let fresh = make_request(&fixture, "derive_era_key", "cert-3", &nonce_for("n3"), NOW);
    let fresh_approval = approvals(&fixture.keys, &fresh, &[("d1", 0), ("d2", 1)]);
    let error = coordinator
        .execute(&Value::Object(fresh), &fresh_approval, &op_options)
        .expect_err("deleted state refused");
    assert!(error
        .message()
        .contains("ceremony state is missing after prior use"));
    assert!(matches!(error, CeremonyError::Base(_)));
}

#[test]
fn ceremony_validation_refusals() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &coordinator_options(worker_command()),
    )
    .expect("coordinator");
    let request = make_request(&fixture, "derive_era_key", "cert-v", &nonce_for("nv"), NOW);
    let op = operation(&fixture);
    let op_options = options_with_operation(&op);

    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &approvals(&fixture.keys, &request, &[("d1", 0)]),
            &op_options,
        ),
        "insufficient ceremony approvals",
    );
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d1", 0)]),
            &op_options,
        ),
        "duplicate approval domain",
    );
    let forged = sign_ceremony_approval(&fixture.keys[1], &request, "d1").expect("sign");
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &Value::Array(vec![
                Value::Object(forged),
                Value::Object(
                    sign_ceremony_approval(&fixture.keys[1], &request, "d2").expect("sign"),
                ),
            ]),
            &op_options,
        ),
        "approval signature is invalid",
    );
    let unregistered = sign_ceremony_approval(&fixture.keys[0], &request, "d4").expect("sign");
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &Value::Array(vec![
                Value::Object(unregistered),
                Value::Object(
                    sign_ceremony_approval(&fixture.keys[1], &request, "d2").expect("sign"),
                ),
            ]),
            &op_options,
        ),
        "unregistered domain",
    );
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &Value::Str("not-a-list".to_owned()),
            &op_options,
        ),
        "approvals must be a list",
    );

    let mut bad_schema = request.clone();
    bad_schema.insert("schema".to_owned(), Value::Str("bad".to_owned()));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(bad_schema),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "ceremony request schema mismatch",
    );

    let mut not_allowed = request.clone();
    not_allowed.insert("action".to_owned(), Value::Str("root".to_owned()));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(not_allowed),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "ceremony action is not allowed",
    );

    let mut bad_root = request.clone();
    bad_root.insert("root_commitment".to_owned(), Value::Str("zz".to_owned()));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(bad_root),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "root_commitment must be 64 lowercase hex",
    );

    let mut bad_era = request.clone();
    bad_era.insert("target_era".to_owned(), Value::Int(0));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(bad_era),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "target_era is out of range",
    );

    let mut skew = request.clone();
    skew.insert("created_at".to_owned(), Value::Int(NOW - 61));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(skew),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "stale or not yet valid",
    );

    let mut bad_topology = request.clone();
    let mut topology = topology();
    topology.insert("k".to_owned(), Value::Int(3));
    bad_topology.insert("topology".to_owned(), Value::Object(topology));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(bad_topology),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "topology threshold does not match policy",
    );

    let mut extra = request.clone();
    extra.insert("extra".to_owned(), Value::Int(1));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(extra),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &op_options,
        ),
        "unexpected shape",
    );

    // Approval payload extra field and request binding mismatch.
    let valid = sign_ceremony_approval(&fixture.keys[0], &request, "d1").expect("sign");
    let mut bad_approval = valid.clone();
    let mut payload = bad_approval["payload"]
        .as_object()
        .expect("payload")
        .clone();
    payload.insert("extra".to_owned(), Value::Int(1));
    bad_approval.insert("payload".to_owned(), Value::Object(payload));
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &Value::Array(vec![Value::Object(bad_approval)]),
            &op_options,
        ),
        "approval payload has an unexpected shape",
    );
    let other_request = make_request(&fixture, "seal", "cert-other", &nonce_for("no"), NOW);
    let mismatch = sign_ceremony_approval(&fixture.keys[0], &other_request, "d1").expect("sign");
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &Value::Array(vec![
                Value::Object(mismatch),
                Value::Object(
                    sign_ceremony_approval(&fixture.keys[1], &request, "d2").expect("sign"),
                ),
            ]),
            &op_options,
        ),
        "approval is not bound to this request",
    );

    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &Value::Str("not-options".to_owned()),
        ),
        "operation must be a dict",
    );
    expect_ceremony_message(
        coordinator.execute(
            &Value::Object(request.clone()),
            &approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]),
            &Value::Object(Object::new()),
        ),
        "operation must be a dict",
    );
    assert!(!state_path.exists());
}

#[test]
fn ceremony_policy_validation() {
    let keys: Vec<HybridKeyPair> = ["d1", "d2", "d3"]
        .iter()
        .map(|label| deterministic_kp(label))
        .collect();
    let mut domain_keys = BTreeMap::new();
    for (label, key) in ["d1", "d2", "d3"].iter().zip(keys.iter()) {
        domain_keys.insert((*label).to_owned(), key.public().clone());
    }
    let base = CeremonyPolicyOptions {
        k: 2,
        n: 3,
        domain_keys: domain_keys.clone(),
        allowed_actions: vec!["seal".to_owned()],
        max_clock_skew: None,
        max_era: None,
    };
    let check = |options: CeremonyPolicyOptions, needle: &str| match CeremonyPolicy::new(options) {
        Ok(_) => panic!("expected policy refusal {needle:?}"),
        Err(error) => assert!(
            error.message().contains(needle),
            "error {:?} missing {needle:?}",
            error.message()
        ),
    };
    check(
        CeremonyPolicyOptions {
            k: 1,
            ..base.clone()
        },
        "2 <= k <= n",
    );
    check(
        CeremonyPolicyOptions {
            k: 4,
            n: 3,
            ..base.clone()
        },
        "2 <= k <= n",
    );
    let mut too_few = domain_keys.clone();
    too_few.remove("d3");
    check(
        CeremonyPolicyOptions {
            n: 3,
            domain_keys: too_few,
            ..base.clone()
        },
        "at least n registered domains",
    );
    let mut bad_name = BTreeMap::new();
    bad_name.insert("bad name".to_owned(), keys[0].public().clone());
    bad_name.insert("d2".to_owned(), keys[1].public().clone());
    bad_name.insert("d3".to_owned(), keys[2].public().clone());
    check(
        CeremonyPolicyOptions {
            domain_keys: bad_name,
            ..base.clone()
        },
        "domain names must be bounded tokens",
    );
    check(
        CeremonyPolicyOptions {
            allowed_actions: Vec::new(),
            ..base.clone()
        },
        "allowed_actions must be a non-empty tuple",
    );
    check(
        CeremonyPolicyOptions {
            allowed_actions: vec!["bad action".to_owned()],
            ..base.clone()
        },
        "actions must be bounded tokens",
    );
    check(
        CeremonyPolicyOptions {
            allowed_actions: vec!["root".to_owned()],
            ..base.clone()
        },
        "root-return actions are never allowed",
    );
    check(
        CeremonyPolicyOptions {
            allowed_actions: vec!["seal".to_owned(), "seal".to_owned()],
            ..base.clone()
        },
        "allowed_actions must be unique",
    );
    check(
        CeremonyPolicyOptions {
            max_clock_skew: Some(0),
            ..base.clone()
        },
        "max_clock_skew must be a positive int",
    );
    check(
        CeremonyPolicyOptions {
            max_era: Some(0),
            ..base.clone()
        },
        "max_era is out of range",
    );
    check(
        CeremonyPolicyOptions {
            max_era: Some(algovoi_bubble_production::core::bubble_life::LIFE_MAX_EPOCH + 1),
            ..base.clone()
        },
        "max_era is out of range",
    );
    let valid = CeremonyPolicy::new(base).expect("valid");
    assert_eq!(valid.max_clock_skew, 60);
    assert_eq!(
        valid.max_era,
        algovoi_bubble_production::core::bubble_life::LIFE_MAX_EPOCH
    );
}

#[test]
fn ceremony_make_request_and_approval_validation() {
    let fixture = ceremony_fixture();
    let base = CeremonyRequestArgs {
        action: "derive_era_key".to_owned(),
        root_commitment: fixture.root_commitment.clone(),
        target_era: 4,
        purpose: "era-use".to_owned(),
        suite_id: SUITE.to_owned(),
        certificate_id: "cert-1".to_owned(),
        topology: topology(),
        nonce: nonce_for("n"),
        created_at: NOW,
    };
    let check = |args: CeremonyRequestArgs, needle: &str| match make_ceremony_request(&args) {
        Ok(_) => panic!("expected request refusal {needle:?}"),
        Err(error) => assert!(
            error.message().contains(needle),
            "error {:?} missing {needle:?}",
            error.message()
        ),
    };
    check(
        CeremonyRequestArgs {
            action: "bad action".to_owned(),
            ..base.clone()
        },
        "action must be a bounded token",
    );
    check(
        CeremonyRequestArgs {
            root_commitment: "abc".to_owned(),
            ..base.clone()
        },
        "root_commitment must be 64 lowercase hex",
    );
    check(
        CeremonyRequestArgs {
            target_era: 0,
            ..base.clone()
        },
        "target_era is out of range",
    );
    check(
        CeremonyRequestArgs {
            purpose: String::new(),
            ..base.clone()
        },
        "purpose must be a bounded token",
    );
    check(
        CeremonyRequestArgs {
            suite_id: "bad suite".to_owned(),
            ..base.clone()
        },
        "suite_id must be a bounded token",
    );
    check(
        CeremonyRequestArgs {
            certificate_id: String::new(),
            ..base.clone()
        },
        "certificate_id must be a bounded token",
    );
    check(
        CeremonyRequestArgs {
            nonce: "zz".to_owned(),
            ..base.clone()
        },
        "nonce must be 64 lowercase hex",
    );
    check(
        CeremonyRequestArgs {
            created_at: -1,
            ..base.clone()
        },
        "created_at must be a non-negative int",
    );
    let mut extra_topology = topology();
    extra_topology.insert("extra".to_owned(), Value::Int(1));
    check(
        CeremonyRequestArgs {
            topology: extra_topology,
            ..base.clone()
        },
        "topology must contain k, n and domains",
    );
    let mut bad_k = topology();
    bad_k.insert("k".to_owned(), Value::Int(1));
    check(
        CeremonyRequestArgs {
            topology: bad_k,
            ..base.clone()
        },
        "topology threshold is invalid",
    );
    let mut bad_domains = topology();
    bad_domains.insert(
        "domains".to_owned(),
        Value::Array(vec![Value::Str("d1".to_owned())]),
    );
    check(
        CeremonyRequestArgs {
            topology: bad_domains,
            ..base.clone()
        },
        "topology domains must match n",
    );
    let mut duplicate_domains = topology();
    duplicate_domains.insert(
        "domains".to_owned(),
        Value::Array(vec![
            Value::Str("d1".to_owned()),
            Value::Str("d1".to_owned()),
            Value::Str("d3".to_owned()),
        ]),
    );
    check(
        CeremonyRequestArgs {
            topology: duplicate_domains,
            ..base.clone()
        },
        "topology domains must be unique",
    );
    let request = make_ceremony_request(&base).expect("request");
    assert_eq!(request.len(), 10);
    expect_ceremony_message(
        sign_ceremony_approval(&fixture.keys[0], &request, "bad domain"),
        "domain must be a bounded token",
    );
}

#[test]
fn ceremony_state_validation_and_deleted_state() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state-bad.json");
    let coordinator_options = coordinator_options(worker_command());

    let cases: Vec<(&str, String)> = vec![
        (
            "malformed-certificates",
            "ceremony state is malformed".to_owned(),
        ),
        ("unknown-key", "ceremony state is malformed".to_owned()),
        ("bad-nonce", "ceremony state is malformed".to_owned()),
        ("unreadable", "ceremony state is unreadable".to_owned()),
    ];
    for (label, needle) in cases {
        let raw = match label {
            "malformed-certificates" => {
                "{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":\"bad\",\"nonces\":[]}".to_owned()
            }
            "unknown-key" => {
                "{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":[],\"nonces\":[],\"extra\":1}".to_owned()
            }
            "bad-nonce" => {
                "{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":[],\"nonces\":[\"bad\"]}".to_owned()
            }
            _ => "{not json".to_owned(),
        };
        fs::write(&state_path, raw).expect("write");
        expect_ceremony_message(
            CeremonyCoordinator::new(&fixture.policy, &state_path, &coordinator_options),
            &needle,
        );
    }

    fs::write(
        &state_path,
        "{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":[\"cert-prior\"],\"nonces\":[]}",
    )
    .expect("write valid state");
    let coordinator = CeremonyCoordinator::new(&fixture.policy, &state_path, &coordinator_options)
        .expect("coordinator");
    let request = make_request(
        &fixture,
        "derive_era_key",
        "cert-prior",
        &nonce_for("prior"),
        NOW,
    );
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let op_options = options_with_operation(&operation(&fixture));
    expect_ceremony_message(
        coordinator.execute(&Value::Object(request), &approval, &op_options),
        "certificate already used",
    );
}

fn spawn_worker(input: &str) -> (i32, String) {
    let mut child = Command::new(WORKER_BIN)
        .arg(CEREMONY_WORKER_MARKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn worker");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write worker input");
    let output = child.wait_with_output().expect("wait worker");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn ceremony_worker_direct_validation_and_derive_key() {
    let fixture = ceremony_fixture();
    let mut request = make_request(&fixture, "derive_era_key", "cert-1", &nonce_for("n"), NOW);
    let op = operation(&fixture);
    let mut payload = Object::new();
    payload.insert("request".to_owned(), Value::Object(request.clone()));
    payload.insert("operation".to_owned(), Value::Object(op.clone()));
    let output = run_worker_request(&Value::Object(payload.clone()));
    assert_eq!(output.get("ok").and_then(Value::as_bool), Some(true));
    let era_key = output["result"].as_object().expect("result object")["era_key"]
        .as_str()
        .expect("era_key")
        .to_owned();
    assert_eq!(era_key.len(), 64);
    // Compare with direct custody derivation.
    let metadata = metadata_from_value(&Value::Object(fixture.metadata.clone())).expect("meta");
    let mut custody = RootCustody::new(&fixture.shards, metadata);
    custody.enter().expect("custody");
    let direct = custody
        .derive_era_key(
            SUITE,
            4,
            &algovoi_bubble_production::core::bytes::must_hex_to_bytes(&sha256_hex(
                &fixture.habitat,
            )),
            &algovoi_bubble_production::core::bytes::must_hex_to_bytes(&sha256_hex(b"ct")),
            "era-use",
        )
        .expect("derive");
    custody.exit();
    assert_eq!(
        era_key,
        algovoi_bubble_production::core::bytes::bytes_to_hex(&direct)
    );

    let bad_action = Object::new();
    let mut bad_payload = payload.clone();
    let mut bad_request = request.clone();
    bad_request.insert("action".to_owned(), Value::Str("root".to_owned()));
    bad_payload.insert("request".to_owned(), Value::Object(bad_request));
    let output = run_worker_request(&Value::Object(bad_payload));
    assert_eq!(output.get("ok").and_then(Value::as_bool), Some(false));
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("unsupported ceremony action")
    );
    assert_eq!(output.get("result"), Some(&Value::Object(bad_action)));

    let output = run_worker_request(&Value::Str("bad".to_owned()));
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("worker payload must contain request and operation")
    );
    let mut missing = Object::new();
    missing.insert("request".to_owned(), Value::Object(request.clone()));
    let output = run_worker_request(&Value::Object(missing));
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("worker payload must contain request and operation")
    );
    let mut non_object = Object::new();
    non_object.insert("request".to_owned(), Value::Str("bad".to_owned()));
    non_object.insert("operation".to_owned(), Value::Object(op.clone()));
    let output = run_worker_request(&Value::Object(non_object));
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("worker request and operation must be objects")
    );

    let run_bad_op = |mutate: &dyn Fn(&mut Object)| {
        let mut local_request = request.clone();
        let mut local_op = op.clone();
        mutate(&mut local_op);
        if local_request.get("action").and_then(Value::as_str) == Some("derive_era_key") {
            // keep valid request for operation-focused error cases
            local_request.insert("action".to_owned(), Value::Str("derive_era_key".to_owned()));
        }
        let mut local_payload = Object::new();
        local_payload.insert("request".to_owned(), Value::Object(local_request));
        local_payload.insert("operation".to_owned(), Value::Object(local_op));
        run_worker_request(&Value::Object(local_payload))
    };
    let output = run_bad_op(&|op| {
        op.remove("metadata");
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("operation metadata must be an object")
    );
    let output = run_bad_op(&|op| {
        let meta = op["metadata"].as_object().expect("meta").clone();
        let mut meta = meta;
        meta.insert("root_commitment".to_owned(), Value::Str("00".repeat(32)));
        op.insert("metadata".to_owned(), Value::Object(meta));
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("root commitment mismatch")
    );
    let output = run_bad_op(&|op| {
        op.insert("shards".to_owned(), Value::Array(Vec::new()));
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("operation shards are required")
    );
    let output = run_bad_op(&|op| {
        op.insert("shards".to_owned(), Value::Array(vec![Value::Int(1)]));
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("shard encoding must be a string")
    );
    let output = run_bad_op(&|op| {
        op.insert(
            "shards".to_owned(),
            Value::Array(vec![Value::Str("!!!!".to_owned())]),
        );
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("shard encoding is invalid")
    );
    let output = run_bad_op(&|op| {
        op.insert("habitat_digest".to_owned(), Value::Str("00".to_owned()));
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("ERA KDF digests must be 32 bytes")
    );
    let output = run_bad_op(&|op| {
        op.insert("habitat".to_owned(), Value::Str("ZZ".to_owned()));
    });
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("habitat must be lowercase hex")
    );

    let mut schema_bad = request.clone();
    schema_bad.insert("schema".to_owned(), Value::Str("bad".to_owned()));
    let mut p = Object::new();
    p.insert("request".to_owned(), Value::Object(schema_bad));
    p.insert("operation".to_owned(), Value::Object(op));
    let output = run_worker_request(&Value::Object(p));
    assert_eq!(
        output.get("error").and_then(Value::as_str),
        Some("ceremony request schema mismatch")
    );
    request.clear();
}

#[test]
fn ceremony_worker_cli_protocol_and_errors() {
    let (handled, _) = run_ceremony_worker_cli(&[]);
    assert!(!handled);
    let (handled, code) = run_ceremony_worker_cli(&["other".to_owned()]);
    assert!(!handled);
    assert_eq!(code, 0);

    let (code, stdout) = spawn_worker("not json");
    assert_eq!(code, 1);
    let parsed = loads(stdout.trim()).expect("worker output json");
    assert_eq!(parsed["ok"].as_bool(), Some(false));
    assert!(parsed["error"]
        .as_str()
        .unwrap_or("")
        .contains("invalid worker input"));

    let (code, stdout) = spawn_worker("{\"request\":{\"action\":\"root\"},\"operation\":{}}");
    assert_eq!(code, 1);
    let parsed = loads(stdout.trim()).expect("worker output json");
    assert_eq!(parsed["ok"].as_bool(), Some(false));
    assert_eq!(
        parsed["error"].as_str(),
        Some("unsupported ceremony action")
    );

    let output = worker_output_json(&Value::Object(Object::new()));
    assert_eq!(output, "{}");
    let mut out = Object::new();
    out.insert("ok".to_owned(), Value::Bool(true));
    out.insert("result".to_owned(), Value::Object(Object::new()));
    out.insert("error".to_owned(), Value::Str(String::new()));
    assert_eq!(
        worker_output_json(&Value::Object(out)),
        "{\"error\": \"\", \"ok\": true, \"result\": {}}"
    );
}

#[test]
fn ceremony_worker_errors_and_timeout() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let request = make_request(&fixture, "derive_era_key", "cert-w", &nonce_for("w"), NOW);
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let mut op = operation(&fixture);
    op.insert("shards".to_owned(), Value::Array(Vec::new()));
    let op_options = options_with_operation(&op);

    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &coordinator_options(worker_command()),
    )
    .expect("coordinator");
    let error = coordinator
        .execute(&Value::Object(request.clone()), &approval, &op_options)
        .expect_err("worker refusal");
    assert!(error.is_worker());
    assert!(error.message().contains("ceremony worker refused"));
    assert!(
        state_path.exists(),
        "state consumed before worker invocation"
    );

    // Missing worker command.
    let state_missing = dir.join("state-missing.json");
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_missing,
        &coordinator_options(vec!["definitely-not-a-real-worker-binary-xyz".to_owned()]),
    )
    .expect("coordinator");
    let request2 = make_request(&fixture, "derive_era_key", "cert-w2", &nonce_for("w2"), NOW);
    let approval2 = approvals(&fixture.keys, &request2, &[("d1", 0), ("d2", 1)]);
    let op_options2 = options_with_operation(&operation(&fixture));
    let error = coordinator
        .execute(&Value::Object(request2.clone()), &approval2, &op_options2)
        .expect_err("spawn failure");
    assert!(error.message().contains("failed to start or timed out"));

    // Timeout path.
    let slow_command: Vec<String> = if cfg!(windows) {
        vec![
            "cmd".to_owned(),
            "/c".to_owned(),
            "ping -n 3 127.0.0.1 >nul".to_owned(),
        ]
    } else {
        vec!["sh".to_owned(), "-c".to_owned(), "sleep 2".to_owned()]
    };
    let state_slow = dir.join("state-slow.json");
    let slow = CeremonyCoordinator::new(
        &fixture.policy,
        &state_slow,
        &CeremonyCoordinatorOptions {
            clock: Some(Arc::new(|| NOW)),
            worker_command: Some(slow_command),
            worker_timeout: Some(0.1),
            metrics: None,
        },
    )
    .expect("slow coordinator");
    let request3 = make_request(&fixture, "derive_era_key", "cert-w3", &nonce_for("w3"), NOW);
    let approval3 = approvals(&fixture.keys, &request3, &[("d1", 0), ("d2", 1)]);
    let error = slow
        .execute(&Value::Object(request3), &approval3, &op_options2)
        .expect_err("timeout");
    assert!(error.message().contains("failed to start or timed out"));
}

#[test]
fn ceremony_worker_timeout_covers_blocked_stdin_write() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state-stdin.json");
    let slow_command: Vec<String> = if cfg!(windows) {
        vec![
            "ping".to_owned(),
            "-n".to_owned(),
            "3".to_owned(),
            "127.0.0.1".to_owned(),
        ]
    } else {
        vec!["sleep".to_owned(), "2".to_owned()]
    };
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &CeremonyCoordinatorOptions {
            clock: Some(Arc::new(|| NOW)),
            worker_command: Some(slow_command),
            worker_timeout: Some(0.3),
            metrics: None,
        },
    )
    .expect("coordinator");
    let request = make_request(&fixture, "seal", "cert-stdin", &nonce_for("stdin"), NOW);
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let mut op = operation(&fixture);
    op.insert(
        "plaintext".to_owned(),
        Value::Str(algovoi_bubble_production::core::bytes::bytes_to_hex(&vec![
            7u8;
            200_000
        ])),
    );
    let started = std::time::Instant::now();
    let error = coordinator
        .execute(
            &Value::Object(request),
            &approval,
            &options_with_operation(&op),
        )
        .expect_err("blocked stdin timeout");
    let elapsed = started.elapsed();
    assert!(error.is_worker());
    assert!(error.message().contains("failed to start or timed out"));
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "stdin write outlived worker timeout: {elapsed:?}"
    );
}

#[test]
fn ceremony_concurrency_single_use() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let request = make_request(&fixture, "seal", "cert-c", &nonce_for("c"), NOW);
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let mut op = operation(&fixture);
    op.insert(
        "plaintext".to_owned(),
        Value::Str(algovoi_bubble_production::core::bytes::bytes_to_hex(
            b"concurrent-secret",
        )),
    );
    let op_options = options_with_operation(&op);
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let policy = fixture.policy.clone();
        let state_path = state_path.clone();
        let request = Value::Object(request.clone());
        let approval = approval.clone();
        let op_options = op_options.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let coordinator = CeremonyCoordinator::new(
                &policy,
                &state_path,
                &coordinator_options(worker_command()),
            )
            .expect("coordinator");
            barrier.wait();
            coordinator.execute(&request, &approval, &op_options)
        }));
    }
    let mut successes = 0usize;
    let mut replays = 0usize;
    for handle in handles {
        match handle.join().expect("join") {
            Ok(_) => successes += 1,
            Err(error) if error.is_replay() => {
                assert!(error.message().contains("certificate already used"));
                replays += 1;
            }
            Err(error) => panic!("unexpected error {error}"),
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(replays, 3);
    let state = loads(&fs::read_to_string(&state_path).expect("state")).expect("state");
    assert_eq!(
        state["certificates"].as_array().map(|list| list.len()),
        Some(1)
    );
    assert_eq!(state["nonces"].as_array().map(|list| list.len()), Some(1));
}

#[test]
fn ceremony_lock_marker_and_callback_error_release() {
    let dir = temp_dir();
    let state_path = dir.join("state.json");
    let lock_path = dir.join("state.json.lock");
    let first = with_ceremony_file_lock(&state_path, |existed| {
        assert!(!existed);
        Ok(1)
    })
    .expect("first lock");
    assert_eq!(first, 1);
    assert!(lock_path.exists());
    let second = with_ceremony_file_lock(&state_path, |existed| {
        assert!(existed);
        Ok(2)
    })
    .expect("second lock");
    assert_eq!(second, 2);
    let failed: Result<(), CeremonyError> = with_ceremony_file_lock(&state_path, |existed| {
        assert!(existed);
        Err(CeremonyError::base("callback failure"))
    });
    assert!(failed.is_err());
    let third = with_ceremony_file_lock(&state_path, |existed| {
        assert!(existed);
        Ok(3)
    })
    .expect("lock released after error");
    assert_eq!(third, 3);
    assert!(lock_path.exists());
}

#[test]
fn ceremony_worker_environment_allowlist() {
    struct SecretGuard;
    impl Drop for SecretGuard {
        fn drop(&mut self) {
            std::env::remove_var("BUBBLE_TEST_SECRET");
        }
    }

    let _guard = SecretGuard;
    std::env::set_var("BUBBLE_TEST_SECRET", "must-not-leak");
    let env = worker_environment();
    assert_eq!(
        env,
        algovoi_bubble_production::ceremony::ceremony_worker_environment()
    );
    let allow = [
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "PATHEXT",
        "TEMP",
        "TMP",
        "HOME",
        "LANG",
        "LC_ALL",
    ];
    for key in env.keys() {
        assert!(allow.contains(&key.as_str()), "unexpected env key {key}");
    }
    assert!(!env.contains_key("BUBBLE_TEST_SECRET"));
}

#[cfg(unix)]
#[test]
fn ceremony_lock_file_permissions_unix() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = temp_dir();
    let state_path = dir.join("state.json");
    with_ceremony_file_lock(&state_path, |_| Ok(())).expect("lock");
    let mode = fs::metadata(dir.join("state.json.lock"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix mode bits"]
fn ceremony_lock_file_permissions_unix() {}

#[test]
fn ceremony_state_path_relative_is_absolute() {
    let fixture = ceremony_fixture();
    let relative = format!("rel-state-{}.json", std::process::id());
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &relative,
        &coordinator_options(worker_command()),
    )
    .expect("coordinator");
    assert!(coordinator.state_path().is_absolute());
    assert_eq!(
        coordinator.state_path(),
        std::env::current_dir()
            .expect("cwd")
            .join(&relative)
            .as_path()
    );
    assert_eq!(
        coordinator
            .vault_store_path()
            .file_name()
            .and_then(|name| name.to_str()),
        Some(format!("{relative}.vault").as_str())
    );
}

#[test]
fn ceremony_open_reads_legacy_root_derived_blob() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let coordinator = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &coordinator_options(worker_command()),
    )
    .expect("coordinator");
    let fx = common::fixture();
    let rotation = as_map(&fx["rotation"]);
    let old_root = must_hex_to_bytes(as_str(&rotation["old_root"]));
    let key = bubble_life::key_at(&old_root, 4).expect("legacy key");
    let blob = bubble_life::seal(&key, b"legacy-secret", 4, &fixture.habitat).expect("seal");
    let request = make_request(&fixture, "open", "cert-legacy", &nonce_for("legacy"), NOW);
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let mut op = operation(&fixture);
    op.insert(
        "blob".to_owned(),
        Value::Str(algovoi_bubble_production::core::bytes::bytes_to_hex(&blob)),
    );
    let opened = coordinator
        .execute(
            &Value::Object(request),
            &approval,
            &options_with_operation(&op),
        )
        .expect("open legacy");
    assert_eq!(
        opened.get("plaintext").and_then(Value::as_str),
        Some(algovoi_bubble_production::core::bytes::bytes_to_hex(b"legacy-secret").as_str())
    );
}

#[test]
fn ceremony_coordinator_construction_refusals() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    for timeout in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        expect_ceremony_message(
            CeremonyCoordinator::new(
                &fixture.policy,
                &state_path,
                &CeremonyCoordinatorOptions {
                    clock: Some(Arc::new(|| NOW)),
                    worker_command: Some(worker_command()),
                    worker_timeout: Some(timeout),
                    metrics: None,
                },
            ),
            "worker_timeout must be positive",
        );
    }
    fs::write(&state_path, "[]").expect("write array");
    expect_ceremony_message(
        CeremonyCoordinator::new(
            &fixture.policy,
            &state_path,
            &coordinator_options(worker_command()),
        ),
        "ceremony state is malformed",
    );
}

#[test]
fn ceremony_cross_coordinator_replay_refused() {
    let dir = temp_dir();
    let fixture = ceremony_fixture();
    let state_path = dir.join("state.json");
    let request = make_request(
        &fixture,
        "derive_era_key",
        "cert-cross",
        &nonce_for("cross"),
        NOW,
    );
    let approval = approvals(&fixture.keys, &request, &[("d1", 0), ("d2", 1)]);
    let op_options = options_with_operation(&operation(&fixture));
    let first = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &coordinator_options(worker_command()),
    )
    .expect("first coordinator");
    first
        .execute(&Value::Object(request.clone()), &approval, &op_options)
        .expect("first execute");
    let second = CeremonyCoordinator::new(
        &fixture.policy,
        &state_path,
        &coordinator_options(worker_command()),
    )
    .expect("second coordinator");
    let error = second
        .execute(&Value::Object(request), &approval, &op_options)
        .expect_err("cross coordinator replay");
    assert!(error.is_replay());
    assert!(error.message().contains("certificate already used"));
}

#[test]
fn ceremony_file_lock_excludes_concurrent_threads() {
    let dir = temp_dir();
    let state_path = dir.join("state.json");
    let barrier = Arc::new(Barrier::new(4));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let state_path = state_path.clone();
        let barrier = Arc::clone(&barrier);
        let active = Arc::clone(&active);
        let max_active = Arc::clone(&max_active);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..3 {
                with_ceremony_file_lock(&state_path, |_| {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(current, Ordering::SeqCst);
                    thread::sleep(std::time::Duration::from_millis(2));
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                })
                .expect("lock");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("join");
    }
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
}

#[cfg(unix)]
#[test]
fn ceremony_worker_symlinked_entrypoint_unix() {
    let dir = temp_dir();
    let link = dir.join("ceremony-worker-link");
    if std::os::unix::fs::symlink(WORKER_BIN, &link).is_err() {
        eprintln!("SKIP: could not create symlinked worker entrypoint");
        return;
    }
    let mut child = Command::new(&link)
        .arg(CEREMONY_WORKER_MARKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn symlinked worker");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"{\"request\":{\"action\":\"root\"},\"operation\":{}}")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed = loads(text.trim()).expect("json");
    assert_eq!(
        parsed["error"].as_str(),
        Some("unsupported ceremony action")
    );
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix symlinks"]
fn ceremony_worker_symlinked_entrypoint_unix() {}
