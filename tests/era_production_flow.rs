// SPDX-License-Identifier: Apache-2.0
mod common;

use std::sync::Arc;

use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::core::era_destroy::{
    EraDestroyCustodian, EraDestroyError, ReferenceCustodian, ReferenceCustodianOptions,
};
use algovoi_bubble_production::era_production_flow::{
    assert_era_flow, assert_era_flow_value, run_era_flow, EraFlowError, EraFlowOptions,
};
use algovoi_bubble_production::production_profile::ProductionProfile;

use common::{as_list, as_map, as_str, assert_canon_equal};

fn profile_from_fixture(fx: &Object) -> Value {
    as_map(&fx["production_profile"])["profile"].clone()
}

fn expect_flow_error<T>(result: Result<T, EraFlowError>, want_message: &str) -> EraFlowError {
    let Err(error) = result else {
        panic!("expected EraFlowError {want_message:?}");
    };
    assert_eq!(error.message, want_message);
    error
}

fn expect_flow_prefix<T>(result: Result<T, EraFlowError>, prefix: &str) -> EraFlowError {
    let Err(error) = result else {
        panic!("expected EraFlowError with prefix {prefix:?}");
    };
    assert!(
        error.message.starts_with(prefix),
        "message {:?} missing prefix {prefix:?}",
        error.message
    );
    error
}

struct NoCapCustodian;

impl EraDestroyCustodian for NoCapCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        Vec::new()
    }

    fn create(&self, _: &[u8], _: i64) -> Result<(), EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn seal(
        &self,
        _: &[u8],
        _: i64,
        _: &[u8],
        _: i64,
        _: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn open(
        &self,
        _: &[u8],
        _: i64,
        _: &[u8],
        _: i64,
        _: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn destroy(&self, _: &[u8], _: i64) -> Result<bool, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn status(&self, _: &[u8], _: i64) -> Result<String, EraDestroyError> {
        Err(EraDestroyError::Unsupported("not supported".to_owned()))
    }

    fn close(&self) -> Result<(), EraDestroyError> {
        Ok(())
    }
}

#[test]
fn era_production_flow_matches_python() {
    let fx = common::fixture();
    let f = as_map(&fx["era_production_flow"]);
    let profile = profile_from_fixture(&fx);
    let report = run_era_flow(&profile, None).expect("run flow");
    assert_canon_equal(&Value::Object(report.to_dict()), &f["report"]);
    assert!(report.ok);
    assert_eq!(report.checks.len(), 23);
    assert_eq!(report.initial_era, 1);
    assert_eq!(report.rotated_era, 2);
    assert_eq!(report.initial_generation, 0);
    assert_eq!(report.rotated_generation, 1);
    assert_eq!(report.threshold, 3);
    assert_eq!(report.shares, 3);
    assert!(report.profile_refusals.is_empty());
    assert_era_flow(&report).expect("assert era flow");
    assert_era_flow_value(&Value::Object(report.to_dict())).expect("assert value");
}

#[test]
fn era_production_flow_input_refusals() {
    let fx = common::fixture();
    let f = as_map(&fx["era_production_flow"]);
    let errors_fixture = as_map(&f["errors"]);
    let profile = profile_from_fixture(&fx);
    let profile_map = as_map(&profile);

    let options = EraFlowOptions {
        habitat: Some(Vec::new()),
        ..EraFlowOptions::default()
    };
    expect_flow_error(
        run_era_flow(&profile, Some(&options)).map(|_| ()),
        as_str(&errors_fixture["empty_habitat"]),
    );
    let options = EraFlowOptions {
        payload: Some(Vec::new()),
        ..EraFlowOptions::default()
    };
    expect_flow_error(
        run_era_flow(&profile, Some(&options)).map(|_| ()),
        as_str(&errors_fixture["empty_payload"]),
    );
    let options = EraFlowOptions {
        era: Some(0),
        ..EraFlowOptions::default()
    };
    expect_flow_error(
        run_era_flow(&profile, Some(&options)).map(|_| ()),
        as_str(&errors_fixture["era_zero"]),
    );

    let mut low = profile_map.clone();
    let mut threshold = Object::new();
    threshold.insert("k".to_owned(), Value::Int(1));
    threshold.insert("n".to_owned(), Value::Int(2));
    threshold.insert("min_domains".to_owned(), Value::Int(1));
    low.insert("threshold".to_owned(), Value::Object(threshold));
    expect_flow_error(
        run_era_flow(&low, None).map(|_| ()),
        as_str(&errors_fixture["threshold_below_two"]),
    );

    let mut refused = profile_map.clone();
    let mut audit = as_map(&profile_map["audit"]).clone();
    audit.insert("reachable".to_owned(), Value::Bool(false));
    refused.insert("audit".to_owned(), Value::Object(audit));
    let error = expect_flow_prefix(
        run_era_flow(&refused, None).map(|_| ()),
        "production profile refused: ",
    );
    assert!(error.message.contains("audit_unreachable"));

    let mut malformed = profile_map.clone();
    malformed.insert("extra".to_owned(), Value::Int(1));
    expect_flow_prefix(
        run_era_flow(&malformed, None).map(|_| ()),
        "production profile refused: profile must have exactly",
    );

    let options = EraFlowOptions {
        era: Some(100_001),
        ..EraFlowOptions::default()
    };
    let error = run_era_flow(&profile, Some(&options)).expect_err("era max");
    assert!(error.message.contains("era exceeds supported maximum"));

    let mut typed = ProductionProfile::from_mapping(profile_map).expect("typed profile");
    typed.providers.clear();
    expect_flow_error(
        run_era_flow(&typed, None).map(|_| ()),
        "production profile refused: providers must be a non-empty bounded list",
    );
}

#[test]
fn era_production_flow_assert_fails_closed() {
    let fx = common::fixture();
    let f = as_map(&fx["era_production_flow"]);
    let profile = profile_from_fixture(&fx);
    expect_flow_error(
        assert_era_flow_value(&Value::Null),
        as_str(&as_map(&f["errors"])["assert_invalid"]),
    );
    let options = EraFlowOptions {
        era: Some(2),
        ..EraFlowOptions::default()
    };
    let report = run_era_flow(&profile, Some(&options)).expect("run era 2");
    assert!(report.ok);
    assert_eq!(report.initial_era, 2);
    assert_eq!(report.rotated_era, 3);
    let mut broken = report.to_dict();
    broken.insert("ok".to_owned(), Value::Bool(false));
    let Some(Value::Array(checks)) = broken.get_mut("checks") else {
        panic!("checks array");
    };
    let Some(Value::Object(first)) = checks.first_mut() else {
        panic!("first check object");
    };
    first.insert("ok".to_owned(), Value::Bool(false));
    let error = assert_era_flow_value(&Value::Object(broken)).expect_err("broken assert");
    assert!(error
        .message
        .contains("ERA production flow refused: production_profile_ready"));
    let mut typed_broken = report.clone();
    typed_broken.ok = false;
    typed_broken.checks[0].ok = false;
    assert!(assert_era_flow(&typed_broken).is_err());
}

#[test]
fn era_production_flow_terminal_custodian_path() {
    let fx = common::fixture();
    let profile = profile_from_fixture(&fx);
    let custodian = Arc::new(
        ReferenceCustodian::new(ReferenceCustodianOptions {
            allow_insecure_sandbox: true,
        })
        .expect("sandbox custodian"),
    );
    let options = EraFlowOptions {
        terminal_custodian: Some(custodian),
        ..EraFlowOptions::default()
    };
    let report = run_era_flow(&profile, Some(&options)).expect("run terminal flow");
    assert!(report.ok);
    assert_eq!(report.checks.len(), 26);
    for name in [
        "terminal_era_custodian_round_trip",
        "terminal_era_destroy_refused",
        "terminal_era_backup_cannot_resurrect",
    ] {
        let check = report
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("missing terminal check {name}"));
        assert!(check.ok, "terminal check {name} failed");
    }
    assert_era_flow(&report).expect("assert terminal flow");

    let invalid = EraFlowOptions {
        terminal_custodian: Some(Arc::new(NoCapCustodian)),
        ..EraFlowOptions::default()
    };
    let error = run_era_flow(&profile, Some(&invalid)).expect_err("invalid custodian");
    assert!(error.message.contains("terminal era flow refused"));
}

#[test]
fn era_production_flow_three_of_five_and_custom_inputs() {
    let fx = common::fixture();
    let profile = profile_from_fixture(&fx);
    let mut map = as_map(&profile).clone();
    let mut threshold = as_map(&map["threshold"]).clone();
    threshold.insert("k".to_owned(), Value::Int(3));
    threshold.insert("n".to_owned(), Value::Int(5));
    threshold.insert("min_domains".to_owned(), Value::Int(3));
    map.insert("threshold".to_owned(), Value::Object(threshold));
    let mut providers = as_list(&map["providers"]).to_vec();
    let base_provider = as_map(&providers[0]).clone();
    for id in ["p4", "p5"] {
        let mut provider = base_provider.clone();
        provider.insert("id".to_owned(), Value::Str(id.to_owned()));
        providers.push(Value::Object(provider));
    }
    map.insert("providers".to_owned(), Value::Array(providers));
    let options = EraFlowOptions {
        habitat: Some(b"five-share-habitat".to_vec()),
        payload: Some(b"five share payload".to_vec()),
        era: Some(7),
        terminal_custodian: None,
    };
    let report = run_era_flow(&map, Some(&options)).expect("run 3-of-5 flow");
    assert!(report.ok);
    assert_eq!(report.checks.len(), 23);
    assert_eq!(report.initial_era, 7);
    assert_eq!(report.rotated_era, 8);
    assert_eq!(report.threshold, 3);
    assert_eq!(report.shares, 5);
    assert_era_flow(&report).expect("assert 3-of-5 flow");
}
