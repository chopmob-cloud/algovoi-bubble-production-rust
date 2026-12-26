// SPDX-License-Identifier: Apache-2.0
//! Ceremony launcher tests ported from `ceremony_launcher_test.go` and the
//! Python/TypeScript reference suites.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use algovoi_bubble_production::ceremony::CeremonyCoordinatorOptions;
use algovoi_bubble_production::ceremony::{
    make_ceremony_request, sign_ceremony_approval, CeremonyRequestArgs,
};
use algovoi_bubble_production::ceremony_launcher::{
    build_ceremony, ceremony_main_report, load_ceremony_policy, run_ceremony, CeremonyBuildOptions,
    CeremonyLauncherError, CeremonyRunError, CeremonyRunParams, CEREMONY_LAUNCHER_MAX_INPUT_BYTES,
};
use algovoi_bubble_production::core::bytes::bytes_to_hex;
use algovoi_bubble_production::core::canon::{dumps, loads, Object, Value};
use algovoi_bubble_production::production_common::HybridKeyPair;
use algovoi_bubble_production::production_metrics::ProductionMetrics;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use common::{as_map, as_str, temp_dir};

const LAUNCHER_BIN: &str = env!("CARGO_BIN_EXE_algovoi-ceremony-launcher");
const SUITE: &str = "bubble-production-ceremony-v1";

fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&Sha256::digest(data))
}

fn deterministic_kp(label: &str) -> HybridKeyPair {
    let seed = Sha256::digest(format!("ceremony-launcher-test-{label}").as_bytes());
    HybridKeyPair::from_private_seeds(&seed, &seed).expect("keypair")
}

fn policy_keys() -> Vec<HybridKeyPair> {
    ["d1", "d2", "d3"]
        .iter()
        .map(|label| deterministic_kp(label))
        .collect()
}

fn policy_object(keys: &[HybridKeyPair]) -> Object {
    let mut domain_keys = Object::new();
    for (label, key) in ["d1", "d2", "d3"].iter().zip(keys.iter()) {
        domain_keys.insert((*label).to_owned(), Value::Object(key.public().to_dict()));
    }
    let mut policy = Object::new();
    policy.insert("k".to_owned(), Value::Int(2));
    policy.insert("n".to_owned(), Value::Int(3));
    policy.insert("domain_keys".to_owned(), Value::Object(domain_keys));
    policy.insert(
        "allowed_actions".to_owned(),
        Value::Array(vec![
            Value::Str("derive_era_key".to_owned()),
            Value::Str("seal".to_owned()),
        ]),
    );
    policy
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, dumps(value).expect("dump json")).expect("write json");
}

fn write_object(path: &Path, value: &Object) {
    write_json(path, &Value::Object(value.clone()));
}

fn now_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("time")
}

struct LauncherInputs {
    policy_file: PathBuf,
    request_file: PathBuf,
    approvals_file: PathBuf,
    operation_file: PathBuf,
    state_path: PathBuf,
}

fn launcher_inputs(dir: &Path) -> LauncherInputs {
    launcher_inputs_with_operation(dir, None)
}

fn launcher_inputs_with_operation(
    dir: &Path,
    mutate_operation: Option<&dyn Fn(&mut Object)>,
) -> LauncherInputs {
    fs::create_dir_all(dir).expect("mkdir");
    let keys = policy_keys();
    let policy = policy_object(&keys);
    let fx = common::fixture();
    let rotation = as_map(&fx["rotation"]);
    let old_split = as_map(&rotation["old_split"]);
    let metadata = old_split["metadata"].as_object().expect("metadata").clone();
    let shards = common::hex_list(&old_split["shards"]);
    let root_commitment = as_str(&metadata["root_commitment"]).to_owned();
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
    let request = make_ceremony_request(&CeremonyRequestArgs {
        action: "derive_era_key".to_owned(),
        root_commitment,
        target_era: 4,
        purpose: "era-use".to_owned(),
        suite_id: SUITE.to_owned(),
        certificate_id: "cert-launch-1".to_owned(),
        topology,
        nonce: sha256_hex(b"launch-nonce-1"),
        created_at: now_secs(),
    })
    .expect("request");
    let approval1 = sign_ceremony_approval(&keys[0], &request, "d1").expect("approval");
    let approval2 = sign_ceremony_approval(&keys[1], &request, "d2").expect("approval");
    let habitat = b"ceremony-habitat";
    let mut operation = Object::new();
    operation.insert(
        "shards".to_owned(),
        Value::Array(
            shards
                .iter()
                .map(|shard| Value::Str(STANDARD.encode(shard)))
                .collect(),
        ),
    );
    operation.insert("metadata".to_owned(), Value::Object(metadata));
    operation.insert("habitat".to_owned(), Value::Str(bytes_to_hex(habitat)));
    operation.insert("habitat_digest".to_owned(), Value::Str(sha256_hex(habitat)));
    operation.insert("mlkem_ct_digest".to_owned(), Value::Str(sha256_hex(b"ct")));
    operation.insert("purpose".to_owned(), Value::Str("era-use".to_owned()));
    operation.insert(
        "plaintext".to_owned(),
        Value::Str(bytes_to_hex(b"ceremony-secret")),
    );
    operation.insert("blob".to_owned(), Value::Str(String::new()));
    if let Some(mutate) = mutate_operation {
        mutate(&mut operation);
    }
    let policy_file = dir.join("policy.json");
    let request_file = dir.join("request.json");
    let approvals_file = dir.join("approvals.json");
    let operation_file = dir.join("operation.json");
    write_object(&policy_file, &policy);
    write_object(&request_file, &request);
    let mut approvals = Object::new();
    approvals.insert(
        "approvals".to_owned(),
        Value::Array(vec![Value::Object(approval1), Value::Object(approval2)]),
    );
    write_object(&approvals_file, &approvals);
    write_object(&operation_file, &operation);
    LauncherInputs {
        policy_file,
        request_file,
        approvals_file,
        operation_file,
        state_path: dir.join("state.json"),
    }
}

fn launcher_args(inputs: &LauncherInputs) -> Vec<String> {
    vec![
        "--policy".to_owned(),
        inputs.policy_file.to_string_lossy().into_owned(),
        "--state".to_owned(),
        inputs.state_path.to_string_lossy().into_owned(),
        "--request".to_owned(),
        inputs.request_file.to_string_lossy().into_owned(),
        "--approvals".to_owned(),
        inputs.approvals_file.to_string_lossy().into_owned(),
        "--operation".to_owned(),
        inputs.operation_file.to_string_lossy().into_owned(),
    ]
}

fn run_launcher(args: &[String]) -> (i32, String, String) {
    let output = Command::new(LAUNCHER_BIN)
        .args(args)
        .output()
        .expect("run launcher");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn expect_launcher_message<T>(result: Result<T, CeremonyLauncherError>, needle: &str) {
    let Err(error) = result else {
        panic!("expected launcher refusal containing {needle:?}");
    };
    assert!(
        error.message.contains(needle),
        "error {:?} missing {needle:?}",
        error.message
    );
}

fn expect_run_launcher_message<T>(result: Result<T, CeremonyRunError>, needle: &str) {
    let Err(error) = result else {
        panic!("expected run refusal containing {needle:?}");
    };
    assert!(
        error.message().contains(needle),
        "error {:?} missing {needle:?}",
        error.message()
    );
}

#[test]
fn launcher_load_policy_valid_and_defaults() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let policy = load_ceremony_policy(&policy_file).expect("policy");
    assert_eq!(policy.k, 2);
    assert_eq!(policy.n, 3);
    assert_eq!(policy.max_clock_skew, 60);
    assert_eq!(
        policy.max_era,
        algovoi_bubble_production::core::bubble_life::LIFE_MAX_EPOCH
    );
    assert_eq!(
        policy.allowed_actions,
        vec!["derive_era_key".to_owned(), "seal".to_owned()]
    );

    let mut explicit = policy_object(&keys);
    explicit.insert("max_clock_skew".to_owned(), Value::Int(120));
    explicit.insert("max_era".to_owned(), Value::Int(9));
    write_object(&policy_file, &explicit);
    let policy = load_ceremony_policy(&policy_file).expect("policy explicit");
    assert_eq!(policy.max_clock_skew, 120);
    assert_eq!(policy.max_era, 9);
}

#[test]
fn launcher_load_policy_refusals() {
    let dir = temp_dir();
    let keys = policy_keys();
    let base = policy_object(&keys);
    let file = dir.join("policy.json");
    let expect = |value: Value, needle: &str| {
        write_json(&file, &value);
        expect_launcher_message(load_ceremony_policy(&file), needle);
    };
    let mut with = base.clone();
    with.insert("unexpected".to_owned(), Value::Int(1));
    expect(Value::Object(with), "policy contains unknown fields");
    let mut missing = base.clone();
    missing.remove("allowed_actions");
    expect(Value::Object(missing), "policy is missing required fields");
    let mut root_action = base.clone();
    root_action.insert(
        "allowed_actions".to_owned(),
        Value::Array(vec![Value::Str("root".to_owned())]),
    );
    expect(
        Value::Object(root_action),
        "root-return actions are never allowed",
    );
    let mut bad_keys = base.clone();
    bad_keys.insert("domain_keys".to_owned(), Value::Array(Vec::new()));
    expect(
        Value::Object(bad_keys),
        "policy domain_keys must be an object",
    );
    let mut empty_keys = base.clone();
    let mut empty_map = Object::new();
    for label in ["d1", "d2", "d3"] {
        empty_map.insert(label.to_owned(), Value::Object(Object::new()));
    }
    empty_keys.insert("domain_keys".to_owned(), Value::Object(empty_map));
    expect(Value::Object(empty_keys), "policy domain key is invalid");
    let mut bad_actions = base.clone();
    bad_actions.insert(
        "allowed_actions".to_owned(),
        Value::Str("derive_era_key".to_owned()),
    );
    expect(
        Value::Object(bad_actions),
        "policy allowed_actions must be a list of strings",
    );
    expect_launcher_message(
        load_ceremony_policy(&dir.join("missing-policy.json")),
        "policy is unreadable",
    );
    fs::write(&file, "[]").expect("write array");
    expect_launcher_message(load_ceremony_policy(&file), "policy must be a JSON object");
    fs::write(&file, "not json").expect("write bad json");
    expect_launcher_message(load_ceremony_policy(&file), "policy is not JSON");
    fs::write(&file, "x".repeat(CEREMONY_LAUNCHER_MAX_INPUT_BYTES + 1)).expect("write huge");
    expect_launcher_message(load_ceremony_policy(&file), "policy is too large");
}

#[cfg(unix)]
#[test]
fn launcher_load_policy_symlink_refused_unix() {
    let dir = temp_dir();
    let keys = policy_keys();
    let file = dir.join("policy.json");
    write_object(&file, &policy_object(&keys));
    let link = dir.join("policy-link.json");
    if std::os::unix::fs::symlink(&file, &link).is_err() {
        eprintln!("SKIP: policy symlink test could not create symlink");
        return;
    }
    expect_launcher_message(load_ceremony_policy(&link), "policy is unreadable");
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix symlink semantics"]
fn launcher_load_policy_symlink_refused_unix() {}

#[test]
fn launcher_build_validates_and_returns_coordinator() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let state_path = dir.join("state.json");
    let metrics = Arc::new(ProductionMetrics::new());
    let built = build_ceremony(
        &policy_file,
        &state_path,
        Some(&CeremonyBuildOptions {
            metrics: Some(metrics.clone()),
        }),
    )
    .expect("build");
    assert!(Arc::ptr_eq(&built.metrics, &metrics));
    assert_eq!(
        built.coordinator.vault_store_path(),
        dir.join("state.json.vault")
    );
    assert_eq!(built.coordinator.state_path(), state_path.as_path());
    let default_built = build_ceremony(&policy_file, &state_path, None).expect("default build");
    assert_eq!(
        default_built.coordinator.vault_store_path(),
        dir.join("state.json.vault")
    );
    let bad_policy = dir.join("bad-policy.json");
    write_object(&bad_policy, &Object::new());
    assert!(matches!(
        build_ceremony(&bad_policy, &state_path, None),
        Err(CeremonyRunError::Launcher(_))
    ));
    let _ = CeremonyCoordinatorOptions::default();
}

#[test]
fn launcher_destination_failures_refused_before_execution() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let request_file = dir.join("request.json");
    let approvals_file = dir.join("approvals.json");
    let operation_file = dir.join("operation.json");
    write_object(&request_file, &Object::new());
    let mut approvals = Object::new();
    approvals.insert("approvals".to_owned(), Value::Array(Vec::new()));
    write_object(&approvals_file, &approvals);
    write_object(&operation_file, &Object::new());
    let state_path = dir.join("state.json");
    let base = CeremonyRunParams {
        policy_path: policy_file.to_string_lossy().into_owned(),
        state_path: state_path.to_string_lossy().into_owned(),
        request_path: request_file.to_string_lossy().into_owned(),
        approvals_path: approvals_file.to_string_lossy().into_owned(),
        operation_path: operation_file.to_string_lossy().into_owned(),
        metrics_snapshot: String::new(),
        result_file: String::new(),
    };
    let existing = dir.join("existing.json");
    fs::write(&existing, "x").expect("write existing");
    expect_run_launcher_message(
        run_ceremony(&CeremonyRunParams {
            result_file: existing.to_string_lossy().into_owned(),
            ..base.clone()
        }),
        "result file is not writable",
    );
    expect_run_launcher_message(
        run_ceremony(&CeremonyRunParams {
            metrics_snapshot: dir
                .join("missing")
                .join("metrics.prom")
                .to_string_lossy()
                .into_owned(),
            ..base.clone()
        }),
        "metrics snapshot is not writable",
    );
    expect_run_launcher_message(
        run_ceremony(&CeremonyRunParams {
            metrics_snapshot: dir.to_string_lossy().into_owned(),
            ..base.clone()
        }),
        "metrics snapshot is not writable",
    );
    let same = dir.join("same.out");
    expect_run_launcher_message(
        run_ceremony(&CeremonyRunParams {
            metrics_snapshot: same.to_string_lossy().into_owned(),
            result_file: same.to_string_lossy().into_owned(),
            ..base.clone()
        }),
        "result and snapshot destinations must differ",
    );
    assert!(!state_path.exists());
}

#[cfg(unix)]
#[test]
fn launcher_destination_symlink_parent_refusal_unix() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let request_file = dir.join("request.json");
    let approvals_file = dir.join("approvals.json");
    let operation_file = dir.join("operation.json");
    write_object(&request_file, &Object::new());
    let mut approvals = Object::new();
    approvals.insert("approvals".to_owned(), Value::Array(Vec::new()));
    write_object(&approvals_file, &approvals);
    write_object(&operation_file, &Object::new());
    let real_parent = dir.join("real-parent");
    let link_parent = dir.join("link-parent");
    fs::create_dir_all(&real_parent).expect("mkdir");
    if std::os::unix::fs::symlink(&real_parent, &link_parent).is_err() {
        eprintln!("SKIP: could not create symlinked parent directory");
        return;
    }
    let base = CeremonyRunParams {
        policy_path: policy_file.to_string_lossy().into_owned(),
        state_path: dir.join("state.json").to_string_lossy().into_owned(),
        request_path: request_file.to_string_lossy().into_owned(),
        approvals_path: approvals_file.to_string_lossy().into_owned(),
        operation_path: operation_file.to_string_lossy().into_owned(),
        metrics_snapshot: String::new(),
        result_file: String::new(),
    };
    expect_run_launcher_message(
        run_ceremony(&CeremonyRunParams {
            metrics_snapshot: link_parent.join("out").to_string_lossy().into_owned(),
            result_file: real_parent.join("out").to_string_lossy().into_owned(),
            ..base
        }),
        "result and snapshot destinations must differ",
    );
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix symlink semantics"]
fn launcher_destination_symlink_parent_refusal_unix() {}

#[test]
fn launcher_bad_approvals_shape() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let request_file = dir.join("request.json");
    let approvals_file = dir.join("approvals.json");
    let operation_file = dir.join("operation.json");
    write_object(&request_file, &Object::new());
    let mut approvals = Object::new();
    approvals.insert("approvals".to_owned(), Value::Str("bad".to_owned()));
    write_object(&approvals_file, &approvals);
    write_object(&operation_file, &Object::new());
    let state_path = dir.join("state.json");
    let error = run_ceremony(&CeremonyRunParams {
        policy_path: policy_file.to_string_lossy().into_owned(),
        state_path: state_path.to_string_lossy().into_owned(),
        request_path: request_file.to_string_lossy().into_owned(),
        approvals_path: approvals_file.to_string_lossy().into_owned(),
        operation_path: operation_file.to_string_lossy().into_owned(),
        metrics_snapshot: String::new(),
        result_file: String::new(),
    })
    .expect_err("bad approvals");
    assert!(
        error
            .message()
            .contains("approvals file must contain an approvals list"),
        "unexpected error {error}"
    );
    assert!(matches!(error, CeremonyRunError::Launcher(_)));
    assert!(!state_path.exists());
}

fn has_hex64(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 64 {
        return false;
    }
    for window in bytes.windows(64) {
        if window
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return true;
        }
    }
    false
}

#[test]
fn launcher_cli_writes_snapshot_and_result_file_and_never_prints_secret() {
    let dir = temp_dir();
    let inputs = launcher_inputs(&dir);
    let snapshot = dir.join("metrics.prom");
    let result_file = dir.join("result.json");
    let mut args = launcher_args(&inputs);
    args.push("--metrics-snapshot".to_owned());
    args.push(snapshot.to_string_lossy().into_owned());
    args.push("--result-file".to_owned());
    args.push(result_file.to_string_lossy().into_owned());
    let (code, stdout, stderr) = run_launcher(&args);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stderr.is_empty());
    let parsed = loads(stdout.trim()).expect("main output json");
    assert_eq!(parsed["ok"].as_bool(), Some(true));
    assert_eq!(parsed["result_written"].as_bool(), Some(true));
    assert!(!has_hex64(&stdout), "main printed secret hex: {stdout}");

    let snapshot_data = fs::read_to_string(&snapshot).expect("snapshot");
    assert!(
        snapshot_data.contains("ceremony_latency_seconds"),
        "snapshot = {snapshot_data}"
    );
    let written = loads(&fs::read_to_string(&result_file).expect("result")).expect("result json");
    assert_eq!(written["ok"].as_bool(), Some(true));
    let result = written["result"].as_object().expect("result object");
    let era_key = result["era_key"].as_str().expect("era_key");
    assert_eq!(era_key.len(), 64);

    // Replay through the CLI must fail with coordinator exit code 1 and no secret.
    let (replay_code, replay_out, replay_err) = run_launcher(&launcher_args(&inputs));
    assert_eq!(replay_code, 1, "out={replay_out} err={replay_err}");
    assert!(replay_err.is_empty());
    let replay_json = loads(replay_out.trim()).expect("replay json");
    assert_eq!(replay_json["ok"].as_bool(), Some(false));
    assert!(!replay_json["error"].as_str().unwrap_or("").is_empty());
    assert!(
        !has_hex64(&replay_out),
        "replay printed secret hex: {replay_out}"
    );
    assert!(!has_hex64(&replay_out));
}

#[test]
fn launcher_cli_result_keys_without_result_file() {
    let dir = temp_dir();
    let inputs = launcher_inputs(&dir);
    let (code, stdout, stderr) = run_launcher(&launcher_args(&inputs));
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stderr.is_empty());
    let parsed = loads(stdout.trim()).expect("main output json");
    assert_eq!(parsed["ok"].as_bool(), Some(true));
    assert_eq!(
        parsed["result_keys"],
        Value::Array(vec![Value::Str("era_key".to_owned())])
    );
    assert!(!has_hex64(&stdout), "main printed secret hex: {stdout}");
    assert!(inputs.state_path.exists());
    assert!(!dir.join("result.json").exists());
}

#[test]
fn launcher_cli_usage_and_exit_codes() {
    let report = ceremony_main_report(&[]);
    assert_eq!(report.exit_code, 2);
    assert!(report.stdout.is_empty());
    assert!(report
        .stderr
        .contains("the following arguments are required"));
    for flag in [
        "--policy",
        "--state",
        "--request",
        "--approvals",
        "--operation",
    ] {
        assert!(report.stderr.contains(flag), "missing flag {flag}");
    }
    let report = ceremony_main_report(&["--bogus".to_owned(), "1".to_owned()]);
    assert_eq!(report.exit_code, 2);
    assert!(report.stdout.is_empty());
    assert!(report.stderr.contains("unrecognized arguments: --bogus"));
    let report = ceremony_main_report(&["--policy".to_owned()]);
    assert_eq!(report.exit_code, 2);
    assert!(report.stdout.is_empty());
    assert!(report
        .stderr
        .contains("argument --policy: expected one argument"));

    let dir = temp_dir();
    let missing = dir.join("missing").to_string_lossy().into_owned();
    let args = vec![
        format!("--policy={missing}"),
        format!("--state={missing}"),
        format!("--request={missing}"),
        format!("--approvals={missing}"),
        format!("--operation={missing}"),
    ];
    let report = ceremony_main_report(&args);
    assert_eq!(report.exit_code, 2);
    assert!(report.stderr.is_empty());
    let parsed = loads(report.stdout.trim()).expect("error output json");
    assert_eq!(parsed["ok"].as_bool(), Some(false));
    assert_eq!(parsed["error"].as_str(), Some("policy is unreadable"));

    // Launcher configuration error (bad approvals shape) exits with code 2.
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let request_file = dir.join("request.json");
    let approvals_file = dir.join("approvals.json");
    let operation_file = dir.join("operation.json");
    write_object(&request_file, &Object::new());
    write_object(&operation_file, &Object::new());
    let mut approvals = Object::new();
    approvals.insert("approvals".to_owned(), Value::Str("bad".to_owned()));
    write_object(&approvals_file, &approvals);
    let args = vec![
        "--policy".to_owned(),
        policy_file.to_string_lossy().into_owned(),
        "--state".to_owned(),
        dir.join("state.json").to_string_lossy().into_owned(),
        "--request".to_owned(),
        request_file.to_string_lossy().into_owned(),
        "--approvals".to_owned(),
        approvals_file.to_string_lossy().into_owned(),
        "--operation".to_owned(),
        operation_file.to_string_lossy().into_owned(),
    ];
    let report = ceremony_main_report(&args);
    assert_eq!(report.exit_code, 2);
    assert!(report.stderr.is_empty());
    let parsed = loads(report.stdout.trim()).expect("error json");
    assert_eq!(parsed["ok"].as_bool(), Some(false));
    assert!(parsed["error"]
        .as_str()
        .unwrap_or("")
        .contains("approvals file must contain an approvals list"));
}

#[test]
fn launcher_worker_refusal_exit_one_and_cleanup() {
    let dir = temp_dir();
    let inputs = launcher_inputs_with_operation(
        &dir,
        Some(&|op: &mut Object| {
            let mut metadata = op["metadata"].as_object().expect("metadata").clone();
            metadata.insert("root_commitment".to_owned(), Value::Str("00".repeat(32)));
            op.insert("metadata".to_owned(), Value::Object(metadata));
        }),
    );
    let snapshot = dir.join("metrics.prom");
    let result_file = dir.join("result.json");
    let params = CeremonyRunParams {
        policy_path: inputs.policy_file.to_string_lossy().into_owned(),
        state_path: inputs.state_path.to_string_lossy().into_owned(),
        request_path: inputs.request_file.to_string_lossy().into_owned(),
        approvals_path: inputs.approvals_file.to_string_lossy().into_owned(),
        operation_path: inputs.operation_file.to_string_lossy().into_owned(),
        metrics_snapshot: snapshot.to_string_lossy().into_owned(),
        result_file: result_file.to_string_lossy().into_owned(),
    };
    let error = match run_ceremony(&params) {
        Ok(_) => panic!("expected worker refusal"),
        Err(error) => error,
    };
    assert!(matches!(error, CeremonyRunError::Ceremony(_)));
    assert!(error.message().contains("ceremony worker"));
    assert!(!result_file.exists(), "result file was not cleaned up");
    assert!(!snapshot.exists(), "snapshot must not exist on failure");
    let leftovers: Vec<String> = fs::read_dir(&*dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".metrics.prom."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "snapshot temp leftovers: {leftovers:?}"
    );
    assert!(inputs.state_path.exists(), "state consumed before worker");
    let result = run_launcher(&launcher_args(&inputs));
    assert_eq!(result.0, 1, "out={} err={}", result.1, result.2);
    let parsed = loads(result.1.trim()).expect("error json");
    assert_eq!(parsed["ok"].as_bool(), Some(false));
    assert!(!parsed["error"].as_str().unwrap_or("").is_empty());
}

#[cfg(unix)]
#[test]
fn launcher_metrics_snapshot_existing_symlink_refused_unix() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let request_file = dir.join("request.json");
    let approvals_file = dir.join("approvals.json");
    let operation_file = dir.join("operation.json");
    write_object(&request_file, &Object::new());
    let mut approvals = Object::new();
    approvals.insert("approvals".to_owned(), Value::Array(Vec::new()));
    write_object(&approvals_file, &approvals);
    write_object(&operation_file, &Object::new());
    let target = dir.join("target.prom");
    fs::write(&target, "x").expect("write target");
    let link = dir.join("metrics-link.prom");
    if std::os::unix::fs::symlink(&target, &link).is_err() {
        eprintln!("SKIP: could not create snapshot symlink");
        return;
    }
    let base = CeremonyRunParams {
        policy_path: policy_file.to_string_lossy().into_owned(),
        state_path: dir.join("state.json").to_string_lossy().into_owned(),
        request_path: request_file.to_string_lossy().into_owned(),
        approvals_path: approvals_file.to_string_lossy().into_owned(),
        operation_path: operation_file.to_string_lossy().into_owned(),
        metrics_snapshot: link.to_string_lossy().into_owned(),
        result_file: String::new(),
    };
    expect_run_launcher_message(run_ceremony(&base), "metrics snapshot is not writable");
}

#[cfg(not(unix))]
#[test]
#[ignore = "requires Unix symlinks"]
fn launcher_metrics_snapshot_existing_symlink_refused_unix() {}

#[test]
fn launcher_cli_equals_and_repeatable_flags() {
    let dir = temp_dir();
    let keys = policy_keys();
    let policy_file = dir.join("policy.json");
    write_object(&policy_file, &policy_object(&keys));
    let report = ceremony_main_report(&[
        format!("--policy={}", policy_file.to_string_lossy()),
        "--state=x".to_owned(),
        "--request=y".to_owned(),
        "--approvals=z".to_owned(),
        "--operation=w".to_owned(),
        "--metrics-snapshot=".to_owned(),
        "--result-file=".to_owned(),
    ]);
    // The policy loads, then the missing request file fails as a launcher error.
    assert_eq!(report.exit_code, 2);
    let parsed = loads(report.stdout.trim()).expect("json");
    assert_eq!(parsed["ok"].as_bool(), Some(false));
    assert!(parsed["error"]
        .as_str()
        .unwrap_or("")
        .contains("request is unreadable"));
}
