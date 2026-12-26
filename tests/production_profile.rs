// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;

use algovoi_bubble_production::core::canon::{dumps, loads, Object, Value};
use algovoi_bubble_production::production_profile::{
    assert_production_ready, assert_production_ready_values, production_profile_main_io,
    production_report_to_dict, validate_production_profile, validate_production_profile_values,
    ProductionPolicyError, ProductionProfile, ProductionReport, ProfileBrokerConfig,
    ProfileDeploymentConfig, Topology,
};

fn clone_map(map: &Object) -> Object {
    let text = dumps(&Value::Object(map.clone())).expect("clone dumps");
    loads(&text).expect("clone loads")
}

fn object_mut(value: &mut Value) -> &mut Object {
    match value {
        Value::Object(map) => map,
        _ => panic!("expected object"),
    }
}

fn array_mut(value: &mut Value) -> &mut Vec<Value> {
    match value {
        Value::Array(items) => items,
        _ => panic!("expected array"),
    }
}

fn nested_object_mut<'a>(map: &'a mut Object, key: &str) -> &'a mut Object {
    object_mut(map.get_mut(key).unwrap_or_else(|| panic!("missing {key}")))
}

fn envelope_mut(topology: &mut Object) -> &mut Object {
    let shares = array_mut(topology.get_mut("shares").expect("shares"));
    let first = object_mut(&mut shares[0]);
    object_mut(first.get_mut("envelope").expect("envelope"))
}

fn contains(list: &[String], needle: &str) -> bool {
    list.iter().any(|item| item == needle)
}

type ProfileMutation = (&'static str, Box<dyn Fn(&mut Object, &mut Object)>);
type TopologyMutation = (&'static str, Box<dyn Fn(&mut Object)>);

fn malformed(
    profile_map: &Object,
    topology_map: &Object,
    mutate: impl FnOnce(&mut Object, &mut Object),
) -> Result<ProductionReport, ProductionPolicyError> {
    let mut profile = clone_map(profile_map);
    let mut topology = clone_map(topology_map);
    mutate(&mut profile, &mut topology);
    validate_production_profile_values(
        &Value::Object(profile),
        &Value::Object(topology),
        None,
        None,
    )
}

fn assert_policy(result: Result<ProductionReport, ProductionPolicyError>, name: &str) {
    if let Ok(report) = result {
        panic!("{name}: expected ProductionPolicyError, got {report:?}");
    }
}

#[test]
fn production_profile_scenarios_match_python() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let scenarios = common::as_map(p.get("scenarios").expect("scenarios"));
    for (name, raw) in scenarios {
        let scenario = common::as_map(raw);
        let profile = scenario.get("profile").expect("profile");
        let topology = scenario.get("topology").expect("topology");
        let report =
            validate_production_profile_values(profile, topology, None, None).expect("validate");
        let want_ok = common::as_bool(scenario.get("ok").expect("ok"));
        let want_refusals = common::strings_from(scenario.get("refusals").expect("refusals"));
        assert_eq!(
            report.ok, want_ok,
            "{name}: ok mismatch (refusals {:?})",
            report.refusals
        );
        assert_eq!(report.refusals, want_refusals, "{name}: refusals mismatch");
        assert!(
            report.refusals.windows(2).all(|pair| pair[0] <= pair[1]),
            "{name}: refusals not sorted: {:?}",
            report.refusals
        );
        let again = validate_production_profile_values(profile, topology, None, None)
            .expect("validate repeat");
        assert_eq!(again.refusals, report.refusals, "{name}: repeat mismatch");
        assert_eq!(again.ok, report.ok, "{name}: repeat ok mismatch");
    }
    let profile_map = common::as_map(p.get("profile").expect("profile"));
    let topology_map = common::as_map(p.get("topology").expect("topology"));
    let report = validate_production_profile_values(
        &Value::Object(profile_map.clone()),
        &Value::Object(topology_map.clone()),
        None,
        None,
    )
    .expect("base profile");
    let mut expected = Object::new();
    expected.insert("ok".to_owned(), Value::Bool(true));
    expected.insert("refusals".to_owned(), Value::Array(Vec::new()));
    common::assert_canon_equal(
        &Value::Object(report.to_dict()),
        &Value::Object(expected.clone()),
    );
    common::assert_canon_equal(
        &Value::Object(production_report_to_dict(&report)),
        &Value::Object(expected),
    );
}

#[test]
fn production_profile_coercion_and_overrides() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let profile_map = common::as_map(p.get("profile").expect("profile"));
    let topology_map = common::as_map(p.get("topology").expect("topology"));
    let parsed_profile = ProductionProfile::from_mapping(profile_map).expect("parse profile");
    let parsed_topology = Topology::from_mapping(topology_map).expect("parse topology");
    let report = validate_production_profile(&parsed_profile, &parsed_topology, None, None);
    assert!(report.ok && report.refusals.is_empty(), "{report:?}");

    let broker = ProfileBrokerConfig::from_mapping(common::as_map(
        profile_map.get("broker").expect("broker"),
    ))
    .expect("parse broker");
    let deployment = ProfileDeploymentConfig::from_mapping(common::as_map(
        profile_map.get("deployment").expect("deployment"),
    ))
    .expect("parse deployment");
    let report = validate_production_profile(
        &parsed_profile,
        &parsed_topology,
        Some(&broker),
        Some(&deployment),
    );
    assert!(report.ok && report.refusals.is_empty(), "{report:?}");

    let mut bad_broker = clone_map(common::as_map(profile_map.get("broker").expect("broker")));
    bad_broker.insert("host".to_owned(), Value::Str("h1".to_owned()));
    let report = validate_production_profile_values(
        &Value::Object(profile_map.clone()),
        &Value::Object(topology_map.clone()),
        Some(&Value::Object(bad_broker)),
        None,
    )
    .expect("bad broker");
    assert!(
        contains(&report.refusals, "broker_on_custodian_host:h1"),
        "missing broker refusal: {:?}",
        report.refusals
    );

    let mut bad_deployment = clone_map(common::as_map(
        profile_map.get("deployment").expect("deployment"),
    ));
    bad_deployment.insert("platform".to_owned(), Value::Str("windows".to_owned()));
    let report = validate_production_profile_values(
        &Value::Object(profile_map.clone()),
        &Value::Object(topology_map.clone()),
        None,
        Some(&Value::Object(bad_deployment)),
    )
    .expect("bad deployment");
    assert!(
        contains(&report.refusals, "unsupported_platform"),
        "missing platform refusal: {:?}",
        report.refusals
    );

    let err = ProfileBrokerConfig::from_value(&Value::Null).unwrap_err();
    assert_eq!(err.message, "broker must be a mapping");
    let err = ProfileDeploymentConfig::from_value(&Value::Null).unwrap_err();
    assert_eq!(err.message, "deployment must be a mapping");
    let err = ProductionProfile::from_value(&Value::Null).unwrap_err();
    assert_eq!(err.message, "profile must be a mapping");
    let err = Topology::from_value(&Value::Null).unwrap_err();
    assert_eq!(err.message, "topology must be a mapping");
}

#[test]
fn production_profile_assert_message() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let scenario = common::as_map(
        common::as_map(p.get("scenarios").expect("scenarios"))
            .get("audit_unreachable")
            .expect("audit_unreachable"),
    );
    let err = assert_production_ready_values(
        scenario.get("profile").expect("profile"),
        scenario.get("topology").expect("topology"),
        None,
        None,
    )
    .expect_err("audit_unreachable must refuse");
    assert_eq!(
        err.message,
        common::as_str(
            p.get("assert_message_example")
                .expect("assert_message_example")
        )
    );
    for refusal in common::strings_from(scenario.get("refusals").expect("refusals")) {
        assert!(err.message.contains(&refusal), "message missing {refusal}");
    }
    assert_production_ready_values(
        p.get("profile").expect("profile"),
        p.get("topology").expect("topology"),
        None,
        None,
    )
    .expect("valid profile");

    // Typed assert path agrees with the values path.
    let profile =
        ProductionProfile::from_mapping(common::as_map(p.get("profile").expect("profile")))
            .expect("profile");
    let topology = Topology::from_mapping(common::as_map(p.get("topology").expect("topology")))
        .expect("topology");
    assert_production_ready(&profile, &topology, None, None).expect("typed valid profile");
}

#[test]
fn production_profile_malformed_inputs() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let profile_map = common::as_map(p.get("profile").expect("profile"));
    let topology_map = common::as_map(p.get("topology").expect("topology"));

    let profile_mutations: Vec<ProfileMutation> = vec![
        (
            "unexpected",
            Box::new(|profile, _| {
                profile.insert("unexpected".to_owned(), Value::Int(1));
            }),
        ),
        (
            "schema",
            Box::new(|profile, _| {
                profile.insert("schema".to_owned(), Value::Str("wrong".to_owned()));
            }),
        ),
        (
            "schema missing",
            Box::new(|profile, _| {
                profile.remove("schema");
            }),
        ),
        (
            "version bool",
            Box::new(|profile, _| {
                profile.insert("version".to_owned(), Value::Bool(true));
            }),
        ),
        (
            "version float",
            Box::new(|profile, _| {
                profile.insert("version".to_owned(), Value::Float(1.0.into()));
            }),
        ),
        (
            "threshold extra",
            Box::new(|profile, _| {
                nested_object_mut(profile, "threshold").insert("extra".to_owned(), Value::Int(1));
            }),
        ),
        (
            "threshold k 0",
            Box::new(|profile, _| {
                nested_object_mut(profile, "threshold").insert("k".to_owned(), Value::Int(0));
            }),
        ),
        (
            "threshold k 4",
            Box::new(|profile, _| {
                nested_object_mut(profile, "threshold").insert("k".to_owned(), Value::Int(4));
            }),
        ),
        (
            "threshold k float",
            Box::new(|profile, _| {
                nested_object_mut(profile, "threshold")
                    .insert("k".to_owned(), Value::Float(3.0.into()));
            }),
        ),
        (
            "threshold n 65",
            Box::new(|profile, _| {
                nested_object_mut(profile, "threshold").insert("n".to_owned(), Value::Int(65));
            }),
        ),
        (
            "threshold k bool",
            Box::new(|profile, _| {
                nested_object_mut(profile, "threshold").insert("k".to_owned(), Value::Bool(true));
            }),
        ),
        (
            "caller too long",
            Box::new(|profile, _| {
                nested_object_mut(profile, "broker").insert(
                    "caller_allowlist".to_owned(),
                    Value::Array(vec![Value::Str("x".repeat(65))]),
                );
            }),
        ),
        (
            "broker extra",
            Box::new(|profile, _| {
                nested_object_mut(profile, "broker")
                    .insert("extra".to_owned(), Value::Str("x".to_owned()));
            }),
        ),
        (
            "empty providers",
            Box::new(|profile, _| {
                profile.insert("providers".to_owned(), Value::Array(Vec::new()));
            }),
        ),
    ];
    for (name, mutate) in &profile_mutations {
        assert_policy(
            malformed(profile_map, topology_map, |profile, topology| {
                mutate(profile, topology);
            }),
            name,
        );
    }

    let topology_mutations: Vec<TopologyMutation> = vec![
        (
            "version 0",
            Box::new(|topology| {
                envelope_mut(topology).insert("version".to_owned(), Value::Int(0));
            }),
        ),
        (
            "kdf md5",
            Box::new(|topology| {
                envelope_mut(topology).insert("kdf".to_owned(), Value::Str("md5".to_owned()));
            }),
        ),
        (
            "kdf floor",
            Box::new(|topology| {
                envelope_mut(topology).insert("kdf_floor".to_owned(), Value::Int(22));
            }),
        ),
        (
            "kdf floor float",
            Box::new(|topology| {
                envelope_mut(topology).insert("kdf_floor".to_owned(), Value::Float(19.0.into()));
            }),
        ),
        (
            "kdf ceiling",
            Box::new(|topology| {
                envelope_mut(topology).insert("kdf_ceiling".to_owned(), Value::Int(10_000_001));
            }),
        ),
        (
            "salt short",
            Box::new(|topology| {
                envelope_mut(topology).insert("salt".to_owned(), Value::Str("11".repeat(31)));
            }),
        ),
        (
            "nonce short",
            Box::new(|topology| {
                envelope_mut(topology).insert("nonce".to_owned(), Value::Str("a1".repeat(11)));
            }),
        ),
        (
            "salt uppercase",
            Box::new(|topology| {
                envelope_mut(topology).insert("salt".to_owned(), Value::Str("AA".repeat(32)));
            }),
        ),
    ];
    for (name, mutate) in &topology_mutations {
        assert_policy(
            malformed(profile_map, topology_map, |_, topology| {
                mutate(topology);
            }),
            name,
        );
    }

    for bad_path in ["relative/key", "/etc/../key", "/etc//key"] {
        let result = malformed(profile_map, topology_map, |profile, _| {
            let files = array_mut(profile.get_mut("files").expect("files"));
            object_mut(&mut files[0]).insert("path".to_owned(), Value::Str(bad_path.to_owned()));
        });
        assert_policy(result, &format!("file path {bad_path}"));
    }
    assert_policy(
        malformed(profile_map, topology_map, |profile, _| {
            let files = array_mut(profile.get_mut("files").expect("files"));
            let duplicate = files[0].clone();
            files.push(duplicate);
        }),
        "duplicate file",
    );
    for mode in [
        Value::Array(Vec::new()),
        Value::Object(Object::new()),
        Value::Array(vec![Value::Str("production".to_owned())]),
    ] {
        let mode_value = mode.clone();
        assert_policy(
            malformed(profile_map, topology_map, move |profile, _| {
                nested_object_mut(profile, "deployment")
                    .insert("mode".to_owned(), mode_value.clone());
            }),
            "deployment mode",
        );
    }
    for bad_key in [
        "   ".to_owned(),
        "\n".to_owned(),
        "a\0b".to_owned(),
        "x".repeat(65),
    ] {
        let key_value = bad_key.clone();
        assert_policy(
            malformed(profile_map, topology_map, move |profile, _| {
                nested_object_mut(profile, "anchor")
                    .insert("key_id".to_owned(), Value::Str(key_value.clone()));
            }),
            &format!("anchor key {bad_key}"),
        );
    }
    assert_policy(
        malformed(profile_map, topology_map, |profile, _| {
            profile.insert(
                "optional_controls".to_owned(),
                Value::Array(vec![
                    Value::Str("tpm".to_owned()),
                    Value::Str("tpm".to_owned()),
                ]),
            );
        }),
        "duplicate optional controls",
    );
    assert_policy(
        malformed(profile_map, topology_map, |profile, _| {
            profile.insert("optional_controls".to_owned(), Value::Str("tpm".to_owned()));
        }),
        "optional controls string",
    );
    assert_policy(
        malformed(profile_map, topology_map, |profile, _| {
            profile.insert(
                "optional_controls".to_owned(),
                Value::Array(vec![Value::Int(1)]),
            );
        }),
        "optional control non-string",
    );
    assert_policy(
        malformed(profile_map, topology_map, |profile, _| {
            let providers = array_mut(profile.get_mut("providers").expect("providers"));
            object_mut(&mut providers[0]).insert(
                "hardware_verifier".to_owned(),
                Value::Str("attestor-without-hardware".to_owned()),
            );
        }),
        "verifier without hardware",
    );
}

#[test]
fn production_profile_optional_controls() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let mut profile = clone_map(common::as_map(p.get("profile").expect("profile")));
    profile.insert(
        "optional_controls".to_owned(),
        Value::Array(vec![
            Value::Str("os_keystore".to_owned()),
            Value::Str("tpm".to_owned()),
        ]),
    );
    let report = validate_production_profile_values(
        &Value::Object(profile.clone()),
        p.get("topology").expect("topology"),
        None,
        None,
    )
    .expect("optional controls");
    assert!(report.ok && report.refusals.is_empty(), "{report:?}");
    let parsed = ProductionProfile::from_mapping(&profile).expect("parse optional controls");
    assert_eq!(parsed.optional_controls, vec!["os_keystore", "tpm"]);
}

#[test]
fn production_profile_endpoint_shapes() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let profile_map = common::as_map(p.get("profile").expect("profile"));
    let topology_value = p.get("topology").expect("topology");
    let audit_report = |sink: &str| -> ProductionReport {
        let mut profile = clone_map(profile_map);
        nested_object_mut(&mut profile, "audit")
            .insert("sink".to_owned(), Value::Str(sink.to_owned()));
        validate_production_profile_values(&Value::Object(profile), topology_value, None, None)
            .expect("validate sink")
    };
    for bad_sink in [
        "https://",
        "tls://",
        "https:///path",
        "unix://relative",
        "unix:///",
        "tls://[::1",
    ] {
        let report = audit_report(bad_sink);
        assert!(!report.ok, "sink {bad_sink:?} should be refused");
        assert!(
            contains(&report.refusals, "audit_sink_invalid"),
            "sink {bad_sink:?} refusals {:?} missing audit_sink_invalid",
            report.refusals
        );
    }
    let report = audit_report("unix:///run/audit.sock");
    assert!(report.ok, "unix sink refused: {:?}", report.refusals);
    let report = audit_report("tls://audit.example:8443/sink");
    assert!(report.ok, "tls sink refused: {:?}", report.refusals);
    let report = audit_report("tls://[::1]:8443/sink");
    assert!(report.ok, "ipv6 tls sink refused: {:?}", report.refusals);
}

fn run_cli(argv: &[String]) -> (i32, Object, String) {
    let mut buffer: Vec<u8> = Vec::new();
    let code = production_profile_main_io(argv, &mut buffer);
    let text = String::from_utf8(buffer).expect("CLI output UTF-8");
    (code, loads(&text).expect("parse CLI payload"), text)
}

fn payload_refusals(payload: &Object) -> Vec<String> {
    payload
        .get("refusals")
        .map(common::strings_from)
        .unwrap_or_default()
}

fn contains_refusal(payload: &Object, needle: &str) -> bool {
    payload_refusals(payload)
        .iter()
        .any(|item| item.contains(needle))
}

#[test]
fn production_profile_cli() {
    let fx = common::fixture();
    let p = common::as_map(fx.get("production_profile").expect("production_profile"));
    let profile_map = common::as_map(p.get("profile").expect("profile"));
    let topology_map = common::as_map(p.get("topology").expect("topology"));
    let dir = common::temp_dir();
    let profile_file = dir.join("profile.json");
    let topology_file = dir.join("topology.json");
    let write_value = |path: &std::path::Path, text: &str| {
        fs::write(path, text).expect("write fixture file");
    };
    write_value(
        &profile_file,
        &dumps(&Value::Object(profile_map.clone())).expect("dump profile"),
    );
    write_value(
        &topology_file,
        &dumps(&Value::Object(topology_map.clone())).expect("dump topology"),
    );
    let profile_arg = profile_file.to_string_lossy().into_owned();
    let topology_arg = topology_file.to_string_lossy().into_owned();

    let argv = vec![
        "--profile".to_owned(),
        profile_arg.clone(),
        "--topology".to_owned(),
        topology_arg.clone(),
        "--json".to_owned(),
    ];
    let (code, payload, _) = run_cli(&argv);
    assert_eq!(code, 0, "valid CLI run payload: {payload:?}");
    assert!(common::as_bool(payload.get("ok").expect("ok")));
    assert!(payload_refusals(&payload).is_empty());

    let mut bad_profile = clone_map(profile_map);
    nested_object_mut(&mut bad_profile, "audit").insert("reachable".to_owned(), Value::Bool(false));
    write_value(
        &profile_file,
        &dumps(&Value::Object(bad_profile)).expect("dump bad profile"),
    );
    let (code, payload, _) = run_cli(&argv);
    assert_eq!(code, 1, "refused CLI run payload: {payload:?}");
    assert!(!common::as_bool(payload.get("ok").expect("ok")));
    assert!(contains_refusal(&payload, "audit_unreachable"));

    write_value(&profile_file, "{not json");
    let (code, payload, _) = run_cli(&argv);
    assert_eq!(code, 2, "bad JSON CLI run payload: {payload:?}");
    assert!(!common::as_bool(payload.get("ok").expect("ok")));
    assert!(!payload_refusals(&payload).is_empty());

    let encoded_profile = dumps(&Value::Object(profile_map.clone())).expect("dump profile");
    let duplicate = encoded_profile.replacen(
        "\"schema\": \"bubble-production-profile-v1\"",
        "\"schema\": \"bubble-production-profile-v1\",\"schema\": \"bubble-production-profile-v1\"",
        1,
    );
    assert_ne!(duplicate, encoded_profile, "duplicate mutation applied");
    write_value(&profile_file, &duplicate);
    let (code, payload, _) = run_cli(&argv);
    assert_eq!(code, 2, "duplicate key CLI run payload: {payload:?}");
    assert!(!common::as_bool(payload.get("ok").expect("ok")));
    assert!(contains_refusal(&payload, "duplicate JSON key"));

    let (code, payload, _) = run_cli(&["--json".to_owned()]);
    assert_eq!(code, 2, "missing args payload: {payload:?}");
    assert!(!common::as_bool(payload.get("ok").expect("ok")));

    let (code, payload, _) = run_cli(&["--json".to_owned(), "--profile".to_owned()]);
    assert_eq!(code, 2, "missing value payload: {payload:?}");
    assert!(contains_refusal(&payload, "--profile requires a value"));

    // Text mode: ready and refused messages.
    write_value(
        &profile_file,
        &dumps(&Value::Object(profile_map.clone())).expect("dump profile"),
    );
    let text_argv = vec![
        "--profile".to_owned(),
        profile_arg,
        "--topology".to_owned(),
        topology_arg,
    ];
    let (code, _, text) = run_cli_no_json(&text_argv);
    assert_eq!(code, 0);
    assert_eq!(text, "production profile ready\n");
    write_value(&profile_file, "{not json");
    let (code, _, text) = run_cli_no_json(&text_argv);
    assert_eq!(code, 2);
    assert!(text.starts_with("production profile refused: "));
    assert!(text.ends_with('\n'));
}

fn run_cli_no_json(argv: &[String]) -> (i32, String, String) {
    let mut buffer: Vec<u8> = Vec::new();
    let code = production_profile_main_io(argv, &mut buffer);
    let text = String::from_utf8(buffer).expect("CLI output UTF-8");
    (code, text.clone(), text)
}
