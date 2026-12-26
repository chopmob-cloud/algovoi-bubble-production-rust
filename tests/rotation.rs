// SPDX-License-Identifier: Apache-2.0
//! Rotation tests ported from `rotation_test.go` and the TypeScript/Python
//! reference suites.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use algovoi_bubble_production::core::bubble_life;
use algovoi_bubble_production::core::bytes::{bytes_to_hex, must_hex_to_bytes};
use algovoi_bubble_production::core::canon::{dumps, loads, Object, Value};
use algovoi_bubble_production::core::era_custody::split_root;
use algovoi_bubble_production::germline_soma::{
    approval_digest, approve_rotation, create_germline, sign_veto, verify_veto, SomaState,
    VetoVerifyOptions,
};
use algovoi_bubble_production::production_common::HybridKeyPair;
use algovoi_bubble_production::rotation::{
    metadata_from_value, new_revocation_policy, plan_rotation, sign_owner_authorization,
    sign_quorum_authorization, FinalizeOptions, ResealBatchOptions, ResealItem, RevocationPolicy,
    RevocationPolicyOptions, RotationError, RotationManager, RotationManagerOptions, RotationPlan,
    RotationPlanOptions,
};

use common::{
    as_i64, as_list, as_map, as_str, assert_canon_equal, copy_dir_all, fixture_dir, temp_dir,
};

struct Setup {
    germline: algovoi_bubble_production::germline_soma::GermlineAuthority,
    old_soma: SomaState,
    new_root: Vec<u8>,
    plan: RotationPlan,
    owner_kp: HybridKeyPair,
    quorum_kps: BTreeMap<String, HybridKeyPair>,
    policy: RevocationPolicy,
    options: RotationManagerOptions,
    f: Object,
}

fn kp_from_seeds(seeds: &Value) -> HybridKeyPair {
    let list = as_list(seeds);
    assert_eq!(list.len(), 2);
    HybridKeyPair::from_private_seeds(
        &must_hex_to_bytes(as_str(&list[0])),
        &must_hex_to_bytes(as_str(&list[1])),
    )
    .expect("keypair")
}

fn hex_shards(value: &Value) -> Vec<Vec<u8>> {
    common::hex_list(value)
}

fn setup(dir: &Path, mode: &str) -> Setup {
    let fx = common::fixture();
    let f = as_map(&fx["rotation"]).clone();
    let germline = create_germline(Some(&kp_from_seeds(&f["germline_seeds"]))).expect("germline");
    let old_soma = SomaState::new(
        &must_hex_to_bytes(as_str(&f["old_root"])),
        as_i64(&f["generation"]),
        as_i64(&f["era"]),
    )
    .expect("soma");
    let new_root = must_hex_to_bytes(as_str(&f["new_root"]));
    let plan = plan_rotation(
        &old_soma,
        &new_root,
        &germline,
        &RotationPlanOptions {
            reason: "rotate".to_owned(),
            mode: mode.to_owned(),
        },
    )
    .expect("plan");
    let owner_kp = kp_from_seeds(&f["owner_seeds"]);
    let mut quorum_kps = BTreeMap::new();
    let mut quorum_pubs = BTreeMap::new();
    for (name, seeds) in as_map(&f["quorum_seeds"]) {
        let kp = kp_from_seeds(seeds);
        quorum_pubs.insert(name.clone(), kp.public().clone());
        quorum_kps.insert(name.clone(), kp);
    }
    let policy = new_revocation_policy(RevocationPolicyOptions {
        owner_public: Some(owner_kp.public().clone()),
        quorum_publics: quorum_pubs,
        quorum_threshold: Some(2),
    })
    .expect("policy");
    let old_split = as_map(&f["old_split"]);
    let new_split = as_map(&f["new_split"]);
    let options = RotationManagerOptions {
        old_shards: hex_shards(&old_split["shards"]),
        old_metadata: metadata_from_value(&old_split["metadata"]).expect("old metadata"),
        new_shards: hex_shards(&new_split["shards"]),
        new_metadata: metadata_from_value(&new_split["metadata"]).expect("new metadata"),
        germline_public: germline.public().clone(),
        revocation_policy: Some(policy.clone()),
        state_path: dir.join("state.json"),
        new_vault_path: None,
    };
    Setup {
        germline,
        old_soma,
        new_root,
        plan,
        owner_kp,
        quorum_kps,
        policy,
        options,
        f,
    }
}

fn read_state(path: &Path) -> Object {
    let raw = fs::read_to_string(path).expect("read state");
    loads(&raw).expect("parse state")
}

fn write_state(path: &Path, state: &Object) {
    fs::write(
        path,
        dumps(&Value::Object(state.clone())).expect("dump state"),
    )
    .expect("write state");
}

fn expect_rotation_err<T>(result: Result<T, RotationError>, needle: &str) {
    let Err(error) = result else {
        panic!("expected rotation refusal containing {needle:?}");
    };
    assert!(
        error.message().contains(needle),
        "error {:?} missing {needle:?}",
        error.message()
    );
}

fn old_blob_for(setup: &Setup, plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let habitat = must_hex_to_bytes(as_str(&setup.f["habitat"]));
    let era = as_i64(&setup.f["era"]);
    let root = must_hex_to_bytes(as_str(&setup.f["old_root"]));
    let key = bubble_life::key_at(&root, era).expect("key");
    let blob = bubble_life::seal(&key, plaintext, era, &habitat).expect("seal");
    (blob, habitat)
}

#[test]
fn rotation_resumes_verifies_finalizes_retires() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let s = setup(&work, "routine");
    let f = &s.f;

    assert_eq!(
        s.plan.action_digest,
        as_str(&as_map(&f["plan"])["action_digest"])
    );
    assert_eq!(s.plan.old_commitment(), s.old_soma.commitment());
    assert_eq!(
        s.plan.new_commitment(),
        bytes_to_hex(&{
            use sha2::{Digest, Sha256};
            Sha256::digest(&s.new_root).to_vec()
        })
    );
    let plan_text = s.plan.to_string();
    assert!(plan_text.contains("new_root=<redacted>"));
    assert!(plan_text.contains("mode=\"routine\""));
    let veto = f["veto"].clone();
    let verify_options = VetoVerifyOptions {
        expected_action_digest: Some(s.plan.action_digest.clone()),
        expected_era: Some(as_i64(&f["era"])),
    };
    assert!(verify_veto(
        &veto,
        s.germline.public(),
        Some(&verify_options)
    ));

    let manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    assert_eq!(manager.to_string(), "RotationManager(<roots hidden>)");
    let verified = manager.verify_reseal().expect("verify");
    assert_eq!(
        verified.get("verified").and_then(Value::as_i64),
        as_map(&f["verified"])
            .get("verified")
            .and_then(Value::as_i64)
    );
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![veto.clone()],
            ..FinalizeOptions::default()
        }),
        "rotation vetoed by governance",
    );
    let new_soma = manager
        .finalize(&FinalizeOptions::default())
        .expect("finalize");
    assert_eq!(new_soma.era, as_i64(&f["era"]) + 1);
    assert_eq!(new_soma.generation, as_i64(&f["generation"]) + 1);
    assert_eq!(new_soma.commitment(), s.plan.new_commitment());
    let retired = manager.retire_old_root().expect("retire");
    assert_eq!(retired.get("retired").and_then(Value::as_bool), Some(true));
    assert_eq!(
        retired.get("old_shards_destroyed").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        retired.get("old_commitment").and_then(Value::as_str),
        Some(s.plan.old_commitment().as_str())
    );
    let again = manager
        .finalize(&FinalizeOptions::default())
        .expect("idempotent finalize");
    assert_eq!(again.commitment(), new_soma.commitment());
    let mut extra = BTreeMap::new();
    extra.insert(
        "extra".to_owned(),
        ResealItem {
            old_blob: vec![1],
            habitat: must_hex_to_bytes(as_str(&f["habitat"])),
        },
    );
    expect_rotation_err(
        manager.reseal_batch(
            &extra,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        ),
        "rotation is already finalized",
    );
    let raw = fs::read_to_string(work.join("state.json")).expect("read state text");
    assert!(!raw.contains(as_str(&f["old_root"])));
    assert!(!raw.contains(as_str(&f["new_root"])));
    let state = read_state(&work.join("state.json"));
    let want_final = as_map(&f["state_final"]);
    assert_canon_equal(&state["items"], &want_final["items"]);
    assert_canon_equal(&state["expected_items"], &want_final["expected_items"]);
    assert_eq!(state["expected_mac"], want_final["expected_mac"]);
    assert_eq!(state["finalized"].as_bool(), Some(true));
    assert_eq!(state["retired"].as_bool(), Some(true));
}

#[test]
fn rotation_empty_mac_refused() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let state_path = work.join("state.json");
    let s = setup(&work, "routine");
    let mut forged = read_state(&state_path);
    forged.insert("expected_items".to_owned(), Value::Array(Vec::new()));
    forged.insert("expected_mac".to_owned(), Value::Str(String::new()));
    write_state(&state_path, &forged);
    let manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    expect_rotation_err(manager.verify_reseal(), "unauthenticated");
    expect_rotation_err(
        manager.finalize(&FinalizeOptions::default()),
        "unauthenticated",
    );
}

#[test]
fn rotation_legacy_downgrade_refused() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let state_path = work.join("state.json");
    let s = setup(&work, "routine");
    let mut forged = read_state(&state_path);
    forged.remove("expected_items");
    forged.remove("expected_mac");
    let mut items = forged["items"].as_object().expect("items").clone();
    items.remove("item-1");
    forged.insert("items".to_owned(), Value::Object(items));
    write_state(&state_path, &forged);
    expect_rotation_err(
        RotationManager::new(&s.plan, &s.options),
        "rotation state is malformed or for another plan",
    );
}

#[test]
fn rotation_copied_item_entry_refused() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let state_path = work.join("state.json");
    let s = setup(&work, "routine");
    let mut state = read_state(&state_path);
    let mut items = state["items"].as_object().expect("items").clone();
    let item0 = items["item-0"].clone();
    items.insert("item-1".to_owned(), item0);
    state.insert("items".to_owned(), Value::Object(items));
    write_state(&state_path, &state);
    let manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    let error = manager.verify_reseal().expect_err("verify refusal");
    assert!(
        error.message().contains("unauthenticated") || error.message().contains("duplicated"),
        "unexpected error {error}"
    );
    let error = manager
        .finalize(&FinalizeOptions::default())
        .expect_err("finalize refusal");
    assert!(
        error.message().contains("unauthenticated") || error.message().contains("duplicated"),
        "unexpected error {error}"
    );
}

#[test]
fn rotation_forged_finalized_flag_rechecks() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let state_path = work.join("state.json");
    let s = setup(&work, "routine");
    let mut bad_mac = read_state(&state_path);
    bad_mac.insert("finalized".to_owned(), Value::Bool(true));
    bad_mac.insert("expected_mac".to_owned(), Value::Str("0".repeat(64)));
    write_state(&state_path, &bad_mac);
    let forged_mac = RotationManager::new(&s.plan, &s.options).expect("manager");
    expect_rotation_err(
        forged_mac.finalize(&FinalizeOptions::default()),
        "unauthenticated",
    );
    assert!(matches!(
        forged_mac.retire_old_root(),
        Err(RotationError { .. })
    ));

    copy_dir_all(&fixture_dir("rotation"), &work);
    let mut forged_flag = read_state(&state_path);
    forged_flag.insert("finalized".to_owned(), Value::Bool(true));
    write_state(&state_path, &forged_flag);
    let vetoed = RotationManager::new(&s.plan, &s.options).expect("manager");
    let veto = s.f["veto"].clone();
    expect_rotation_err(
        vetoed.finalize(&FinalizeOptions {
            vetoes: vec![veto],
            ..FinalizeOptions::default()
        }),
        "vetoed",
    );
    assert!(matches!(
        vetoed.retire_old_root(),
        Err(RotationError { .. })
    ));
}

#[test]
fn rotation_forged_or_tampered_state_refused() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    let state_path = work.join("state.json");

    copy_dir_all(&fixture_dir("rotation"), &work);
    let s = setup(&work, "routine");
    let mut forged = read_state(&state_path);
    forged.insert(
        "expected_items".to_owned(),
        Value::Array(vec![Value::Str("item-0".to_owned())]),
    );
    write_state(&state_path, &forged);
    let bad = RotationManager::new(&s.plan, &s.options).expect("manager");
    expect_rotation_err(
        bad.verify_reseal(),
        "rotation expected item set is unauthenticated",
    );
    expect_rotation_err(
        bad.finalize(&FinalizeOptions::default()),
        "rotation expected item set is unauthenticated",
    );
    assert!(matches!(bad.retire_old_root(), Err(RotationError { .. })));
    let items = forged["items"].as_object().expect("items");
    let entry = as_map(&items["item-1"]);
    let mut data = BTreeMap::new();
    data.insert(
        "item-1".to_owned(),
        ResealItem {
            old_blob: must_hex_to_bytes(as_str(&entry["old_blob"])),
            habitat: must_hex_to_bytes(as_str(&entry["habitat"])),
        },
    );
    expect_rotation_err(
        bad.reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        ),
        "rotation expected item set is unauthenticated",
    );
    let after = read_state(&state_path);
    assert_canon_equal(
        &after["expected_items"],
        &Value::Array(vec![Value::Str("item-0".to_owned())]),
    );
    expect_rotation_err(
        bad.verify_reseal(),
        "rotation expected item set is unauthenticated",
    );

    copy_dir_all(&fixture_dir("rotation"), &work);
    let mut state = read_state(&state_path);
    let mut items = state["items"].as_object().expect("items").clone();
    let mut item0 = items["item-0"].as_object().expect("item0").clone();
    let mut blob = must_hex_to_bytes(as_str(&item0["new_blob"]));
    let last = blob.len() - 1;
    blob[last] ^= 1;
    item0.insert("new_blob".to_owned(), Value::Str(bytes_to_hex(&blob)));
    items.insert("item-0".to_owned(), Value::Object(item0));
    state.insert("items".to_owned(), Value::Object(items));
    write_state(&state_path, &state);
    let tampered = RotationManager::new(&s.plan, &s.options).expect("manager");
    let error = tampered.verify_reseal().expect_err("verify refusal");
    assert!(
        error.message().contains("unauthenticated")
            || error.message().contains("verification failed"),
        "unexpected error {error}"
    );
    let error = tampered
        .finalize(&FinalizeOptions::default())
        .expect_err("finalize refusal");
    assert!(
        error.message().contains("unauthenticated")
            || error.message().contains("verification failed"),
        "unexpected error {error}"
    );
    assert!(matches!(
        tampered.retire_old_root(),
        Err(RotationError { .. })
    ));

    let mut other_root = vec![9u8; 32];
    let other_plan = plan_rotation(
        &s.old_soma,
        &other_root,
        &s.germline,
        &RotationPlanOptions {
            reason: "rotate".to_owned(),
            mode: String::new(),
        },
    )
    .expect("other plan");
    let other_split = split_root(&other_root, 2, 3).expect("other split");
    other_root[0] = 9;
    let mut other_options = s.options.clone();
    other_options.new_shards = other_split.shards.clone();
    other_options.new_metadata = other_split.metadata.clone();
    expect_rotation_err(
        RotationManager::new(&other_plan, &other_options),
        "rotation state is malformed or for another plan",
    );
    let mut mismatch_options = s.options.clone();
    mismatch_options.new_shards = other_split.shards;
    mismatch_options.new_metadata = other_split.metadata;
    expect_rotation_err(
        RotationManager::new(&s.plan, &mismatch_options),
        "rotation new shards do not match the approved root",
    );
    fs::write(&state_path, "{not json").expect("write bad state");
    expect_rotation_err(
        RotationManager::new(&s.plan, &s.options),
        "rotation state is unreadable",
    );
}

#[test]
fn rotation_finalized_branch_rechecks_approval_and_reseal_data() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    let s = setup(&work, "routine");
    let other_keypair = HybridKeyPair::generate().expect("generate");
    let other_germline = create_germline(Some(&other_keypair)).expect("germline");
    let other_approval =
        approve_rotation(&other_germline, &s.old_soma, &s.new_root, "rotate").expect("approve");
    let other_digest = approval_digest(&Value::Object(other_approval.clone())).expect("digest");
    let bad_plan = RotationPlan::from_parts(
        s.old_soma.clone(),
        s.new_root.clone(),
        other_approval,
        "routine",
        other_digest,
    );
    let rec = as_map(&as_map(&s.f["state_final"])["items"]);
    let rec_item = as_map(&rec["item-0"]);
    let old_blob = must_hex_to_bytes(as_str(&rec_item["old_blob"]));
    let habitat = must_hex_to_bytes(as_str(&rec_item["habitat"]));
    let manager = RotationManager::new(&bad_plan, &s.options).expect("manager");
    let mut data = BTreeMap::new();
    data.insert(
        "item-0".to_owned(),
        ResealItem {
            old_blob: old_blob.clone(),
            habitat: habitat.clone(),
        },
    );
    let done = manager
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        )
        .expect("reseal");
    assert_eq!(done, vec!["item-0".to_owned()]);
    let state_path = work.join("state.json");
    let mut forged = read_state(&state_path);
    forged.insert("finalized".to_owned(), Value::Bool(true));
    write_state(&state_path, &forged);
    let reloaded = RotationManager::new(&bad_plan, &s.options).expect("reload");
    expect_rotation_err(
        reloaded.finalize(&FinalizeOptions::default()),
        "approval signature is invalid",
    );
    assert!(matches!(
        reloaded.retire_old_root(),
        Err(RotationError { .. })
    ));

    let mut good_options = s.options.clone();
    good_options.state_path = dir.join("good-state.json");
    let good = RotationManager::new(&s.plan, &good_options).expect("good manager");
    let done = good
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        )
        .expect("good reseal");
    assert_eq!(done, vec!["item-0".to_owned()]);
    let mut flipped = old_blob;
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let mut flipped_data = BTreeMap::new();
    flipped_data.insert(
        "item-0".to_owned(),
        ResealItem {
            old_blob: flipped,
            habitat: habitat.clone(),
        },
    );
    expect_rotation_err(
        good.reseal_batch(
            &flipped_data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        ),
        "rotation existing item does not match supplied data",
    );

    let other_root = vec![9u8; 32];
    let other_split = split_root(&other_root, 2, 3).expect("split");
    let mut bad_old_options = s.options.clone();
    bad_old_options.old_shards = other_split.shards;
    bad_old_options.old_metadata = other_split.metadata;
    expect_rotation_err(
        RotationManager::new(&s.plan, &bad_old_options),
        "rotation old shards do not match the plan",
    );
}

#[test]
fn rotation_proto_item_persists_reloads_verifies() {
    let dir = temp_dir();
    let s = setup(&dir, "revocation");
    let manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    let (old_blob, habitat) = old_blob_for(&s, b"payload-proto");
    let mut data = BTreeMap::new();
    data.insert(
        "__proto__".to_owned(),
        ResealItem {
            old_blob: old_blob.clone(),
            habitat: habitat.clone(),
        },
    );
    let done = manager
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        )
        .expect("reseal");
    assert_eq!(done, vec!["__proto__".to_owned()]);
    let verified = manager.verify_reseal().expect("verify");
    assert_eq!(verified.get("verified").and_then(Value::as_i64), Some(1));
    let state_path = dir.join("state.json");
    let state = read_state(&state_path);
    let items = state["items"].as_object().expect("items");
    assert!(items.contains_key("__proto__"));
    let reloaded = RotationManager::new(&s.plan, &s.options).expect("reload");
    let verified = reloaded.verify_reseal().expect("reloaded verify");
    assert_eq!(verified.get("verified").and_then(Value::as_i64), Some(1));
    let mut tampered = read_state(&state_path);
    let mut items = tampered["items"].as_object().expect("items").clone();
    let mut entry = items["__proto__"].as_object().expect("entry").clone();
    let mut blob = must_hex_to_bytes(as_str(&entry["new_blob"]));
    let last = blob.len() - 1;
    blob[last] ^= 1;
    entry.insert("new_blob".to_owned(), Value::Str(bytes_to_hex(&blob)));
    items.insert("__proto__".to_owned(), Value::Object(entry));
    tampered.insert("items".to_owned(), Value::Object(items));
    write_state(&state_path, &tampered);
    let bad = RotationManager::new(&s.plan, &s.options).expect("bad manager");
    expect_rotation_err(bad.verify_reseal(), "unauthenticated");
}

#[test]
fn rotation_revocation_needs_signed_proofs() {
    let dir = temp_dir();
    let s = setup(&dir, "revocation");
    assert_eq!(
        s.plan.action_digest,
        as_str(&as_map(&s.f["resumed_plan"])["action_digest"])
    );
    let manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    let (old_blob, habitat) = old_blob_for(&s, b"payload-rev");
    let mut data = BTreeMap::new();
    data.insert(
        "item-0".to_owned(),
        ResealItem {
            old_blob: old_blob.clone(),
            habitat: habitat.clone(),
        },
    );
    expect_rotation_err(
        manager.reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(0),
            },
        ),
        "batch_size must be a positive int",
    );
    let empty = BTreeMap::new();
    assert_eq!(
        manager
            .reseal_batch(
                &empty,
                &ResealBatchOptions {
                    batch_size: Some(1),
                },
            )
            .expect("empty batch"),
        Vec::<String>::new()
    );
    let done = manager
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        )
        .expect("reseal");
    assert_eq!(done, vec!["item-0".to_owned()]);
    let verified = manager.verify_reseal().expect("verify");
    assert_eq!(verified.get("verified").and_then(Value::as_i64), Some(1));
    expect_rotation_err(
        manager.retire_old_root(),
        "old root cannot be retired before finalize",
    );
    expect_rotation_err(
        manager.finalize(&FinalizeOptions::default()),
        "revocation requires signed owner authorization",
    );
    let era = as_i64(&s.f["era"]);
    let veto = sign_veto(
        &s.germline,
        &s.plan.action_digest,
        era,
        "cannot block revocation",
    )
    .expect("veto");
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto.clone())],
            owner_approval: true,
            revocation_quorum: true,
            ..FinalizeOptions::default()
        }),
        "not caller booleans",
    );
    let owner_proof =
        sign_owner_authorization(&s.owner_kp, &s.plan, "owner approves").expect("owner");
    let mut quorum_proofs = Vec::new();
    for signer in ["q1", "q2"] {
        let proof =
            sign_quorum_authorization(&s.quorum_kps[signer], &s.plan, signer, "quorum approves")
                .expect("quorum");
        quorum_proofs.push(Value::Object(proof));
    }
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto.clone())],
            owner_authorization: Some(Value::Object(owner_proof.clone())),
            ..FinalizeOptions::default()
        }),
        "revocation requires signed quorum authorizations",
    );
    let forged_keypair = HybridKeyPair::generate().expect("generate");
    let forged_owner =
        sign_owner_authorization(&forged_keypair, &s.plan, "forged").expect("forged");
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto.clone())],
            owner_authorization: Some(Value::Object(forged_owner)),
            quorum_authorizations: Some(Value::Array(quorum_proofs.clone())),
            ..FinalizeOptions::default()
        }),
        "revocation owner authorization is invalid",
    );
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto.clone())],
            owner_authorization: Some(Value::Object(owner_proof.clone())),
            quorum_authorizations: Some(Value::Array(quorum_proofs[..1].to_vec())),
            ..FinalizeOptions::default()
        }),
        "revocation quorum authorization threshold not met",
    );
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto.clone())],
            owner_authorization: Some(Value::Object(owner_proof.clone())),
            quorum_authorizations: Some(Value::Array(vec![
                quorum_proofs[0].clone(),
                quorum_proofs[0].clone(),
            ])),
            ..FinalizeOptions::default()
        }),
        "revocation quorum authorization duplicates a signer",
    );
    expect_rotation_err(
        manager.finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto.clone())],
            owner_authorization: Some(Value::Object(owner_proof.clone())),
            quorum_authorizations: Some(Value::Str("not-a-sequence".to_owned())),
            ..FinalizeOptions::default()
        }),
        "revocation quorum authorizations must be a sequence",
    );
    let new_soma = manager
        .finalize(&FinalizeOptions {
            vetoes: vec![Value::Object(veto)],
            owner_authorization: Some(Value::Object(owner_proof)),
            quorum_authorizations: Some(Value::Array(quorum_proofs)),
            ..FinalizeOptions::default()
        })
        .expect("finalize");
    assert_eq!(new_soma.commitment(), s.plan.new_commitment());
    assert_eq!(new_soma.era, era + 1);
    let retired = manager.retire_old_root().expect("retire");
    assert_eq!(retired.get("retired").and_then(Value::as_bool), Some(true));
}

#[test]
fn rotation_policy_and_constructor_validation() {
    let dir = temp_dir();
    let s = setup(&dir, "routine");
    let owner_pub = s.owner_kp.public().clone();
    let mut one = BTreeMap::new();
    one.insert("q1".to_owned(), owner_pub.clone());
    let mut empty = BTreeMap::new();
    empty.clear();
    let mut bad_id = BTreeMap::new();
    bad_id.insert("bad id".to_owned(), owner_pub.clone());
    let mut duplicate = BTreeMap::new();
    duplicate.insert("q1".to_owned(), owner_pub.clone());
    duplicate.insert("q2".to_owned(), owner_pub.clone());
    expect_rotation_err(
        new_revocation_policy(RevocationPolicyOptions {
            owner_public: None,
            quorum_publics: one.clone(),
            quorum_threshold: Some(1),
        }),
        "owner_public must be a HybridPublicKey",
    );
    expect_rotation_err(
        new_revocation_policy(RevocationPolicyOptions {
            owner_public: Some(owner_pub.clone()),
            quorum_publics: empty,
            quorum_threshold: Some(1),
        }),
        "quorum_publics must be a non-empty map",
    );
    expect_rotation_err(
        new_revocation_policy(RevocationPolicyOptions {
            owner_public: Some(owner_pub.clone()),
            quorum_publics: bad_id,
            quorum_threshold: Some(1),
        }),
        "signer id is invalid",
    );
    expect_rotation_err(
        new_revocation_policy(RevocationPolicyOptions {
            owner_public: Some(owner_pub.clone()),
            quorum_publics: one.clone(),
            quorum_threshold: Some(2),
        }),
        "threshold is invalid",
    );
    expect_rotation_err(
        new_revocation_policy(RevocationPolicyOptions {
            owner_public: Some(owner_pub),
            quorum_publics: duplicate,
            quorum_threshold: Some(1),
        }),
        "must be distinct",
    );
    expect_rotation_err(
        plan_rotation(
            &s.old_soma,
            &[0u8; 31],
            &s.germline,
            &RotationPlanOptions {
                reason: "x".to_owned(),
                mode: String::new(),
            },
        ),
        "new_root must be exactly 32 bytes",
    );
    expect_rotation_err(
        plan_rotation(
            &s.old_soma,
            &s.new_root,
            &s.germline,
            &RotationPlanOptions {
                reason: "x".to_owned(),
                mode: "bogus".to_owned(),
            },
        ),
        "mode must be routine or revocation",
    );
    let routine_manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    expect_rotation_err(
        routine_manager.finalize(&FinalizeOptions::default()),
        "rotation has no re-sealed items",
    );
    expect_rotation_err(
        routine_manager.retire_old_root(),
        "old root cannot be retired before finalize",
    );
    expect_rotation_err(
        sign_owner_authorization(&s.owner_kp, &s.plan, "x"),
        "revocation authorization requires a revocation plan",
    );
    expect_rotation_err(
        sign_quorum_authorization(&s.quorum_kps["q1"], &s.plan, "bad id", "x"),
        "revocation authorization requires a revocation plan",
    );
}

#[test]
fn rotation_resumes_batches_after_restart_and_is_idempotent() {
    let dir = temp_dir();
    let s = setup(&dir, "routine");
    let mut data = BTreeMap::new();
    for id in ["item-0", "item-1"] {
        let plaintext_hex = as_str(&as_map(&s.f["plaintexts"])[id]);
        let plaintext = must_hex_to_bytes(plaintext_hex);
        let (old_blob, habitat) = old_blob_for(&s, &plaintext);
        data.insert(id.to_owned(), ResealItem { old_blob, habitat });
    }
    let manager = RotationManager::new(&s.plan, &s.options).expect("manager");
    let done = manager
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        )
        .expect("first batch");
    assert_eq!(done, vec!["item-0".to_owned()]);
    let state = read_state(&dir.join("state.json"));
    assert_eq!(state["items"].as_object().map(|items| items.len()), Some(1));
    let resumed = RotationManager::new(&s.plan, &s.options).expect("resumed");
    let done = resumed
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(1),
            },
        )
        .expect("second batch");
    assert_eq!(done, vec!["item-1".to_owned()]);
    let done = resumed
        .reseal_batch(
            &data,
            &ResealBatchOptions {
                batch_size: Some(5),
            },
        )
        .expect("repeat batch");
    assert!(done.is_empty());
    let verified = resumed.verify_reseal().expect("verify");
    assert_eq!(verified.get("verified").and_then(Value::as_i64), Some(2));
    let new_soma = resumed
        .finalize(&FinalizeOptions::default())
        .expect("finalize");
    assert_eq!(new_soma.commitment(), s.plan.new_commitment());
    assert_eq!(new_soma.era, s.old_soma.era + 1);
    assert_eq!(new_soma.generation, s.old_soma.generation + 1);
    let retired = resumed.retire_old_root().expect("retire");
    assert_eq!(retired.get("retired").and_then(Value::as_bool), Some(true));
    assert_eq!(
        retired.get("old_shards_destroyed").and_then(Value::as_bool),
        Some(false)
    );
    let state_text = fs::read_to_string(dir.join("state.json")).expect("state text");
    assert!(!state_text.contains(as_str(&s.f["old_root"])));
    assert!(!state_text.contains(as_str(&s.f["new_root"])));
    let state = read_state(&dir.join("state.json"));
    let items = state["items"].as_object().expect("items");
    assert_eq!(items.len(), 2);
    let new_vault = dir.join("state.json.vault");
    let new_metadata = metadata_from_value(&as_map(&s.f["new_split"])["metadata"]).expect("meta");
    let new_shards = hex_shards(&as_map(&s.f["new_split"])["shards"]);
    for (id, entry) in items {
        let entry = entry.as_object().expect("entry");
        let blob = must_hex_to_bytes(as_str(&entry["new_blob"]));
        let habitat = must_hex_to_bytes(as_str(&entry["habitat"]));
        let opened = algovoi_bubble_production::era_vault::open_with_shares(
            &blob,
            &new_vault.to_string_lossy(),
            &new_shards,
            &new_metadata,
            new_soma.era,
            &habitat,
        )
        .expect("open new blob");
        let plaintext_hex = as_str(&as_map(&s.f["plaintexts"])[id.as_str()]);
        assert_eq!(bytes_to_hex(&opened), plaintext_hex);
    }
}

#[test]
fn rotation_concurrent_state_writes_keep_consistent_state() {
    let dir = temp_dir();
    let s = setup(&dir, "routine");
    let mut data = BTreeMap::new();
    for id in ["item-0", "item-1"] {
        let plaintext = must_hex_to_bytes(as_str(&as_map(&s.f["plaintexts"])[id]));
        let (old_blob, habitat) = old_blob_for(&s, &plaintext);
        data.insert(id.to_owned(), ResealItem { old_blob, habitat });
    }
    let manager = Arc::new(RotationManager::new(&s.plan, &s.options).expect("manager"));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let manager = Arc::clone(&manager);
        let barrier = Arc::clone(&barrier);
        let data = data.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            manager.reseal_batch(
                &data,
                &ResealBatchOptions {
                    batch_size: Some(1),
                },
            )
        }));
    }
    let mut resealed = Vec::new();
    for handle in handles {
        let done = handle.join().expect("join").expect("reseal");
        resealed.extend(done);
    }
    resealed.sort();
    resealed.dedup();
    assert_eq!(resealed, vec!["item-0".to_owned(), "item-1".to_owned()]);
    let verified = manager.verify_reseal().expect("verify");
    assert_eq!(verified.get("verified").and_then(Value::as_i64), Some(2));
    let state = read_state(&dir.join("state.json"));
    assert_eq!(state["items"].as_object().map(|items| items.len()), Some(2));
    assert_eq!(
        state["expected_items"].as_array().map(|items| items.len()),
        Some(2)
    );
}

#[test]
fn rotation_malformed_state_items_refused() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let state_path = work.join("state.json");
    let s = setup(&work, "routine");
    let mut state = read_state(&state_path);
    let mut items = state["items"].as_object().expect("items").clone();
    let mut item0 = items["item-0"].as_object().expect("item0").clone();
    item0.insert("old_blob".to_owned(), Value::Str("zz".to_owned()));
    items.insert("item-0".to_owned(), Value::Object(item0));
    state.insert("items".to_owned(), Value::Object(items));
    write_state(&state_path, &state);
    expect_rotation_err(
        RotationManager::new(&s.plan, &s.options),
        "rotation state item is malformed",
    );
}

#[test]
fn rotation_unknown_keys_and_duplicate_expected_items_refused() {
    let dir = temp_dir();
    let work = dir.join("rotation");
    copy_dir_all(&fixture_dir("rotation"), &work);
    let state_path = work.join("state.json");
    let s = setup(&work, "routine");
    let mut state = read_state(&state_path);
    state.insert("extra".to_owned(), Value::Int(1));
    write_state(&state_path, &state);
    expect_rotation_err(
        RotationManager::new(&s.plan, &s.options),
        "rotation state is malformed or for another plan",
    );

    copy_dir_all(&fixture_dir("rotation"), &work);
    let mut state = read_state(&state_path);
    state.insert(
        "expected_items".to_owned(),
        Value::Array(vec![
            Value::Str("item-0".to_owned()),
            Value::Str("item-0".to_owned()),
        ]),
    );
    write_state(&state_path, &state);
    expect_rotation_err(
        RotationManager::new(&s.plan, &s.options),
        "rotation state is malformed or for another plan",
    );
}

#[test]
fn rotation_policy_option_threshold_bounds_and_signer_tokens() {
    let dir = temp_dir();
    let s = setup(&dir, "routine");
    let mut one = BTreeMap::new();
    one.insert("q1".to_owned(), s.policy.owner_public.clone());
    let threshold_zero = new_revocation_policy(RevocationPolicyOptions {
        owner_public: Some(s.policy.owner_public.clone()),
        quorum_publics: one.clone(),
        quorum_threshold: Some(0),
    });
    assert!(threshold_zero.is_err());
    let missing_threshold = new_revocation_policy(RevocationPolicyOptions {
        owner_public: Some(s.policy.owner_public.clone()),
        quorum_publics: one,
        quorum_threshold: None,
    });
    assert!(missing_threshold.is_err());
    let mut signer_ids = BTreeMap::new();
    signer_ids.insert("_bad".to_owned(), s.policy.owner_public.clone());
    assert!(new_revocation_policy(RevocationPolicyOptions {
        owner_public: Some(s.policy.owner_public.clone()),
        quorum_publics: signer_ids,
        quorum_threshold: Some(1),
    })
    .is_err());
    let _ = as_list;
}
