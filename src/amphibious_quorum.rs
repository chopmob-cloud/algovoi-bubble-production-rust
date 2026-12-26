// SPDX-License-Identifier: Apache-2.0
//! Amphibious (water + air) quorum and foam-margin policy ported from
//! `amphibious_quorum.py`, `amphibious_quorum.go` and the TypeScript reference.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::core::canon::{Object, Value};
use crate::helpers::{finite_number, int_from_value, same_public, unique_sorted, values_equal};
use crate::production_common::{
    sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey, SignOptions,
    SignedStatement, VerifyOptions, PRODUCTION_SUITE,
};

/// Amphibious quorum schema identifier.
pub const AMPHIBIOUS_SCHEMA: &str = "bubble-amphibious-quorum-v1";
/// Approval payload type.
pub const AMPHIBIOUS_APPROVAL_TYPE: &str = "bubble-amphibious-approval-v1";
/// Request payload type.
pub const AMPHIBIOUS_REQUEST_TYPE: &str = "bubble-amphibious-request-v1";
/// Required quorum phases.
pub const AMPHIBIOUS_PHASES: [&str; 2] = ["water", "air"];
/// Default foam-margin threshold.
pub const FOAM_DEFAULT_THRESHOLD: f64 = 0.6;
/// Default maximum single-domain weight.
pub const FOAM_DEFAULT_MAX_DOMAIN_WEIGHT: f64 = 0.5;
/// Default minimum domain margin.
pub const FOAM_DEFAULT_MIN_MARGIN: i64 = 2;
/// Default minimum distinct domains.
pub const FOAM_DEFAULT_MIN_DOMAINS: i64 = 2;

const REQUEST_KEYS: [&str; 6] = [
    "schema",
    "type",
    "request_id",
    "action_digest",
    "era",
    "nonce",
];
const APPROVAL_KEYS: [&str; 9] = [
    "schema",
    "type",
    "request_id",
    "action_digest",
    "era",
    "nonce",
    "approver_id",
    "domain",
    "phase",
];
const BOUND_REQUEST_KEYS: [&str; 5] = ["schema", "request_id", "action_digest", "era", "nonce"];
const PHASE_ERROR: &str = "phase must be one of ('water', 'air')";

/// Amphibious quorum refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct AmphibiousError {
    /// Human-readable refusal message.
    pub message: String,
}

impl AmphibiousError {
    /// Constructs a refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Foam-margin policy refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct FoamPolicyError {
    /// Human-readable refusal message.
    pub message: String,
}

impl FoamPolicyError {
    /// Constructs a refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn is_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn require_token(value: &str, name: &str) -> Result<(), AmphibiousError> {
    if !is_token(value) {
        return Err(AmphibiousError::new(format!(
            "{name} must be a token of 1-64 safe characters"
        )));
    }
    Ok(())
}

fn require_hex64(value: &str, name: &str) -> Result<(), AmphibiousError> {
    if !is_hex64(value) {
        return Err(AmphibiousError::new(format!(
            "{name} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn require_phase(phase: &str) -> Result<(), AmphibiousError> {
    if !AMPHIBIOUS_PHASES.contains(&phase) {
        return Err(AmphibiousError::new(PHASE_ERROR));
    }
    Ok(())
}

/// Registered amphibious approver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approver {
    /// Bounded approver identifier.
    pub approver_id: String,
    /// Bounded domain identifier.
    pub domain: String,
    /// `water` or `air`.
    pub phase: String,
    /// Hybrid public key used to sign approvals.
    pub public: HybridPublicKey,
}

impl Approver {
    /// Validates and constructs an approver binding.
    pub fn new(
        approver_id: &str,
        domain: &str,
        phase: &str,
        public: HybridPublicKey,
    ) -> Result<Self, AmphibiousError> {
        require_token(approver_id, "approver_id")?;
        require_token(domain, "domain")?;
        require_phase(phase)?;
        Ok(Self {
            approver_id: approver_id.to_owned(),
            domain: domain.to_owned(),
            phase: phase.to_owned(),
            public,
        })
    }

    /// Parses an `{approver_id, domain, phase, public}` mapping.
    pub fn from_value(value: &Value) -> Result<Self, AmphibiousError> {
        let Some(raw) = value.as_object() else {
            return Err(AmphibiousError::new(
                "registry entries must be Approver objects",
            ));
        };
        let keys = ["approver_id", "domain", "phase", "public"];
        if raw.len() != keys.len() || !raw.keys().all(|key| keys.contains(&key.as_str())) {
            return Err(AmphibiousError::new(
                "registry entries must be Approver objects",
            ));
        }
        let Some(approver_id) = raw.get("approver_id").and_then(Value::as_str) else {
            return Err(AmphibiousError::new(
                "approver_id must be a token of 1-64 safe characters",
            ));
        };
        let Some(domain) = raw.get("domain").and_then(Value::as_str) else {
            return Err(AmphibiousError::new(
                "domain must be a token of 1-64 safe characters",
            ));
        };
        let Some(phase) = raw.get("phase").and_then(Value::as_str) else {
            return Err(AmphibiousError::new(PHASE_ERROR));
        };
        let public = HybridPublicKey::from_dict(raw.get("public").unwrap_or(&Value::Null))
            .map_err(|_| AmphibiousError::new("approver public key is invalid"))?;
        Self::new(approver_id, domain, phase, public)
    }
}

/// Registers a fresh approver and its hybrid key pair.
pub fn register_approver(
    approver_id: &str,
    domain: &str,
    phase: &str,
) -> Result<(Approver, HybridKeyPair), AmphibiousError> {
    require_phase(phase)?;
    let keypair =
        HybridKeyPair::generate().map_err(|error| AmphibiousError::new(error.message()))?;
    let approver = Approver::new(approver_id, domain, phase, keypair.public().clone())?;
    Ok((approver, keypair))
}

/// Creates a canonical amphibious quorum request mapping.
pub fn create_request(
    request_id: &str,
    action_digest: &str,
    era: i64,
    nonce: &str,
) -> Result<Object, AmphibiousError> {
    if era < 1 {
        return Err(AmphibiousError::new("era must be an integer >= 1"));
    }
    require_token(request_id, "request_id")?;
    require_hex64(action_digest, "action_digest")?;
    require_token(nonce, "nonce")?;
    let mut request = Object::new();
    request.insert(
        "schema".to_owned(),
        Value::Str(AMPHIBIOUS_SCHEMA.to_owned()),
    );
    request.insert(
        "type".to_owned(),
        Value::Str(AMPHIBIOUS_REQUEST_TYPE.to_owned()),
    );
    request.insert("request_id".to_owned(), Value::Str(request_id.to_owned()));
    request.insert(
        "action_digest".to_owned(),
        Value::Str(action_digest.to_owned()),
    );
    request.insert("era".to_owned(), Value::Int(era));
    request.insert("nonce".to_owned(), Value::Str(nonce.to_owned()));
    Ok(request)
}

fn check_request(request: &Value) -> Result<Object, AmphibiousError> {
    let Some(raw) = request.as_object() else {
        return Err(AmphibiousError::new("request must be a mapping"));
    };
    if raw.len() != REQUEST_KEYS.len()
        || !raw.keys().all(|key| REQUEST_KEYS.contains(&key.as_str()))
    {
        return Err(AmphibiousError::new("malformed request shape"));
    }
    if raw.get("schema").and_then(Value::as_str) != Some(AMPHIBIOUS_SCHEMA)
        || raw.get("type").and_then(Value::as_str) != Some(AMPHIBIOUS_REQUEST_TYPE)
    {
        return Err(AmphibiousError::new("wrong request schema or type"));
    }
    let Some(era) = raw.get("era").and_then(int_from_value) else {
        return Err(AmphibiousError::new("era must be an integer >= 1"));
    };
    let request_id = raw.get("request_id").and_then(Value::as_str).unwrap_or("");
    let action_digest = raw
        .get("action_digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let nonce = raw.get("nonce").and_then(Value::as_str).unwrap_or("");
    create_request(request_id, action_digest, era, nonce)
}

/// Signs an approval for a request with a registered approver.
pub fn sign_approval(
    approver: &Approver,
    keypair: &HybridKeyPair,
    request: &Value,
) -> Result<SignedStatement, AmphibiousError> {
    if !same_public(Some(keypair.public()), Some(&approver.public)) {
        return Err(AmphibiousError::new(
            "keypair does not match approver public key",
        ));
    }
    let checked = check_request(request)?;
    let era = checked
        .get("era")
        .and_then(int_from_value)
        .ok_or_else(|| AmphibiousError::new("era must be an integer >= 1"))?;
    let mut payload = checked;
    payload.insert(
        "type".to_owned(),
        Value::Str(AMPHIBIOUS_APPROVAL_TYPE.to_owned()),
    );
    payload.insert(
        "approver_id".to_owned(),
        Value::Str(approver.approver_id.clone()),
    );
    payload.insert("domain".to_owned(), Value::Str(approver.domain.clone()));
    payload.insert("phase".to_owned(), Value::Str(approver.phase.clone()));
    sign_payload(
        keypair,
        &payload,
        &SignOptions {
            era,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| AmphibiousError::new(error.message()))
}

/// Registered approver collection, as a typed list/mapping or JSON value.
#[derive(Debug, Clone)]
pub enum ApproverRegistry {
    /// List form.
    List(Vec<Approver>),
    /// Mapping keyed by approver identifier.
    Map(BTreeMap<String, Approver>),
    /// Untyped JSON list or mapping, validated during evaluation.
    Json(Value),
}

fn registry_map(
    registry: &ApproverRegistry,
) -> Result<BTreeMap<String, Approver>, AmphibiousError> {
    let entries: Vec<(Option<String>, Approver)> = match registry {
        ApproverRegistry::Map(map) => map
            .iter()
            .map(|(key, value)| (Some(key.clone()), value.clone()))
            .collect(),
        ApproverRegistry::List(items) => items.iter().map(|item| (None, item.clone())).collect(),
        ApproverRegistry::Json(value) => match value {
            Value::Object(map) => {
                let mut entries = Vec::with_capacity(map.len());
                for (key, item) in map {
                    let approver = Approver::from_value(item).map_err(|_| {
                        AmphibiousError::new("registry entries must be Approver objects")
                    })?;
                    entries.push((Some(key.clone()), approver));
                }
                entries
            }
            Value::Array(items) => {
                let mut entries = Vec::with_capacity(items.len());
                for item in items {
                    let approver = Approver::from_value(item).map_err(|_| {
                        AmphibiousError::new("registry entries must be Approver objects")
                    })?;
                    entries.push((None, approver));
                }
                entries
            }
            _ => {
                return Err(AmphibiousError::new(
                    "registry must be a mapping or iterable",
                ))
            }
        },
    };
    let mut out: BTreeMap<String, Approver> = BTreeMap::new();
    for (key, approver) in entries {
        if let Some(key) = key {
            if key != approver.approver_id {
                return Err(AmphibiousError::new("registry keys must match approver_id"));
            }
        } else if out.contains_key(&approver.approver_id) {
            return Err(AmphibiousError::new(format!(
                "duplicate registry approver: {}",
                approver.approver_id
            )));
        }
        for prior in out.values() {
            if same_public(Some(&prior.public), Some(&approver.public)) {
                return Err(AmphibiousError::new(
                    "duplicate approver public key across registry entries",
                ));
            }
        }
        out.insert(approver.approver_id.clone(), approver.clone());
    }
    Ok(out)
}

/// Quorum evaluation options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuorumOptions {
    /// Threshold for domain distinctness.
    pub threshold: i64,
    /// Optional independent minimum domain count (defaults to threshold).
    pub min_domains: Option<i64>,
    /// Optional required phases (defaults to `AMPHIBIOUS_PHASES`).
    pub required_phases: Option<Vec<String>>,
}

/// Quorum evaluation decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumDecision {
    /// Whether the request is approved.
    pub ok: bool,
    /// Refusal reasons in evaluation order.
    pub reasons: Vec<String>,
    /// Accepted approver identifiers.
    pub approvers: Vec<String>,
    /// Accepted domains.
    pub domains: Vec<String>,
    /// Accepted phases.
    pub phases: Vec<String>,
}

impl QuorumDecision {
    fn failed(reason: &str) -> Self {
        Self {
            ok: false,
            reasons: vec![reason.to_owned()],
            approvers: Vec::new(),
            domains: Vec::new(),
            phases: Vec::new(),
        }
    }

    /// Returns the canonical mapping representation.
    #[must_use]
    pub fn to_dict(&self) -> Object {
        let mut map = Object::new();
        map.insert("ok".to_owned(), Value::Bool(self.ok));
        map.insert(
            "reasons".to_owned(),
            Value::Array(self.reasons.iter().cloned().map(Value::Str).collect()),
        );
        map.insert(
            "approvers".to_owned(),
            Value::Array(self.approvers.iter().cloned().map(Value::Str).collect()),
        );
        map.insert(
            "domains".to_owned(),
            Value::Array(self.domains.iter().cloned().map(Value::Str).collect()),
        );
        map.insert(
            "phases".to_owned(),
            Value::Array(self.phases.iter().cloned().map(Value::Str).collect()),
        );
        map
    }
}

fn validate_options(options: &QuorumOptions) -> Result<(i64, Vec<String>), AmphibiousError> {
    if options.threshold < 1 {
        return Err(AmphibiousError::new("threshold must be an integer >= 1"));
    }
    let min_domains = options.min_domains.unwrap_or(options.threshold);
    if min_domains < 1 {
        return Err(AmphibiousError::new("min_domains must be an integer >= 1"));
    }
    let required: Vec<String> = match &options.required_phases {
        Some(phases) => phases.clone(),
        None => AMPHIBIOUS_PHASES
            .iter()
            .map(|phase| (*phase).to_owned())
            .collect(),
    };
    if required.is_empty()
        || required
            .iter()
            .any(|phase| !AMPHIBIOUS_PHASES.contains(&phase.as_str()))
    {
        return Err(AmphibiousError::new(
            "required_phases must be a non-empty subset of PHASES",
        ));
    }
    let mut seen = BTreeSet::new();
    for phase in &required {
        if !seen.insert(phase.as_str()) {
            return Err(AmphibiousError::new(
                "required_phases must not contain duplicates",
            ));
        }
    }
    Ok((min_domains, required))
}

/// Evaluates an amphibious quorum over a request and its approvals.
pub fn evaluate_quorum(
    request: &Value,
    approvals: &Value,
    registry: &ApproverRegistry,
    options: &QuorumOptions,
) -> Result<QuorumDecision, AmphibiousError> {
    let (min_domains, required) = validate_options(options)?;
    let Ok(checked) = check_request(request) else {
        return Ok(QuorumDecision::failed("malformed_request"));
    };
    let Ok(registry_map) = registry_map(registry) else {
        return Ok(QuorumDecision::failed("malformed_registry"));
    };
    let Value::Array(supplied) = approvals else {
        return Ok(QuorumDecision::failed("malformed_approvals"));
    };
    let request_era = checked.get("era").and_then(int_from_value).unwrap_or(0);
    let mut reasons: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut accepted: Vec<Approver> = Vec::new();
    for approval in supplied {
        let payload = approval
            .as_object()
            .and_then(|map| map.get("payload"))
            .and_then(Value::as_object);
        let approver_id = payload
            .and_then(|map| map.get("approver_id"))
            .and_then(Value::as_str);
        let label = approver_id.unwrap_or("unknown");
        let Some(approver_id) = approver_id else {
            reasons.push(format!("unregistered_approver:{label}"));
            continue;
        };
        let Some(approver) = registry_map.get(approver_id) else {
            reasons.push(format!("unregistered_approver:{label}"));
            continue;
        };
        if seen.contains(approver_id) {
            reasons.push(format!("duplicate_approver:{approver_id}"));
            continue;
        }
        seen.insert(approver_id.to_owned());
        let Some(approval_map) = approval.as_object() else {
            reasons.push(format!("invalid_approval:{approver_id}"));
            continue;
        };
        if !verify_signed_statement(
            approval_map,
            &approver.public,
            &VerifyOptions {
                expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                expected_era: request_era,
            },
        ) {
            reasons.push(format!("invalid_approval:{approver_id}"));
            continue;
        }
        let Some(payload) = approval_map.get("payload").and_then(Value::as_object) else {
            reasons.push(format!("invalid_approval:{approver_id}"));
            continue;
        };
        if payload.len() != APPROVAL_KEYS.len()
            || !payload
                .keys()
                .all(|key| APPROVAL_KEYS.contains(&key.as_str()))
        {
            reasons.push(format!("invalid_approval:{approver_id}"));
            continue;
        }
        let mut mismatch = false;
        for key in BOUND_REQUEST_KEYS {
            let left = payload.get(key);
            let right = checked.get(key);
            match (left, right) {
                (Some(left), Some(right)) if values_equal(left, right) => {}
                _ => mismatch = true,
            }
        }
        if mismatch {
            reasons.push(format!("invalid_approval:{approver_id}"));
            continue;
        }
        if payload.get("schema").and_then(Value::as_str) != Some(AMPHIBIOUS_SCHEMA)
            || payload.get("type").and_then(Value::as_str) != Some(AMPHIBIOUS_APPROVAL_TYPE)
            || payload.get("approver_id").and_then(Value::as_str)
                != Some(approver.approver_id.as_str())
            || payload.get("domain").and_then(Value::as_str) != Some(approver.domain.as_str())
            || payload.get("phase").and_then(Value::as_str) != Some(approver.phase.as_str())
        {
            reasons.push(format!("invalid_approval:{approver_id}"));
            continue;
        }
        accepted.push(approver.clone());
    }
    let phases: Vec<String> = unique_sorted(
        &accepted
            .iter()
            .map(|approver| approver.phase.clone())
            .collect::<Vec<_>>(),
    );
    let domains: Vec<String> = unique_sorted(
        &accepted
            .iter()
            .map(|approver| approver.domain.clone())
            .collect::<Vec<_>>(),
    );
    let mut required_sorted = required;
    required_sorted.sort();
    for phase in required_sorted {
        if !phases.contains(&phase) {
            reasons.push(format!("missing_phase:{phase}"));
        }
    }
    let need_domains = options.threshold.max(min_domains);
    if i64::try_from(domains.len()).unwrap_or(i64::MAX) < need_domains {
        reasons.push(format!(
            "insufficient_domains:{}<{need_domains}",
            domains.len()
        ));
    }
    let approvers: Vec<String> = unique_sorted(
        &accepted
            .iter()
            .map(|approver| approver.approver_id.clone())
            .collect::<Vec<_>>(),
    );
    Ok(QuorumDecision {
        ok: reasons.is_empty(),
        reasons,
        approvers,
        domains,
        phases,
    })
}

/// Foam-margin policy options.
#[derive(Debug, Clone, PartialEq)]
pub struct FoamOptions {
    /// Weight threshold in (0, 1].
    pub threshold: f64,
    /// Optional maximum single-domain share of total weight.
    pub max_domain_weight: Option<f64>,
    /// Optional minimum margin.
    pub min_margin: Option<i64>,
    /// Optional minimum distinct domains.
    pub min_domains: Option<i64>,
}

impl Default for FoamOptions {
    fn default() -> Self {
        Self {
            threshold: FOAM_DEFAULT_THRESHOLD,
            max_domain_weight: None,
            min_margin: None,
            min_domains: None,
        }
    }
}

/// Foam-margin assessment report.
#[derive(Debug, Clone, PartialEq)]
pub struct FoamReport {
    /// Whether the foam policy passed.
    pub ok: bool,
    /// Refusal reasons in evaluation order.
    pub reasons: Vec<String>,
    /// Total positive domain weight.
    pub total: f64,
    /// Distinct domain count.
    pub distinct_domains: i64,
    /// Maximum single-domain weight divided by total weight.
    pub max_domain_weight: f64,
    /// Domains needed to reach threshold, if reachable.
    pub domains_to_threshold: Option<i64>,
    /// Threshold domains minus minimum margin (0 when insufficient).
    pub margin: i64,
}

impl FoamReport {
    /// Returns the canonical mapping representation.
    #[must_use]
    pub fn to_dict(&self) -> Object {
        let mut map = Object::new();
        map.insert("ok".to_owned(), Value::Bool(self.ok));
        map.insert(
            "reasons".to_owned(),
            Value::Array(self.reasons.iter().cloned().map(Value::Str).collect()),
        );
        map.insert("total".to_owned(), Value::Float(self.total.into()));
        map.insert(
            "distinct_domains".to_owned(),
            Value::Int(self.distinct_domains),
        );
        map.insert(
            "max_domain_weight".to_owned(),
            Value::Float(self.max_domain_weight.into()),
        );
        map.insert(
            "domains_to_threshold".to_owned(),
            match self.domains_to_threshold {
                Some(value) => Value::Int(value),
                None => Value::Null,
            },
        );
        map.insert("margin".to_owned(), Value::Int(self.margin));
        map
    }
}

/// Assesses foam-margin policy over positive domain weights.
pub fn assess_foam_margin(
    domain_weights: &Object,
    options: &FoamOptions,
) -> Result<FoamReport, AmphibiousError> {
    if domain_weights.is_empty() {
        return Err(AmphibiousError::new(
            "domain_weights must be a non-empty mapping",
        ));
    }
    if !options.threshold.is_finite() || options.threshold <= 0.0 {
        return Err(AmphibiousError::new(
            "threshold must be a positive finite number",
        ));
    }
    let max_domain = options
        .max_domain_weight
        .unwrap_or(FOAM_DEFAULT_MAX_DOMAIN_WEIGHT);
    if !max_domain.is_finite() || max_domain <= 0.0 || max_domain > 1.0 {
        return Err(AmphibiousError::new("max_domain_weight must be in (0, 1]"));
    }
    let min_margin = options.min_margin.unwrap_or(FOAM_DEFAULT_MIN_MARGIN);
    if min_margin < 0 {
        return Err(AmphibiousError::new(
            "min_margin must be a non-negative int",
        ));
    }
    let min_domains = options.min_domains.unwrap_or(FOAM_DEFAULT_MIN_DOMAINS);
    if min_domains < 1 {
        return Err(AmphibiousError::new("min_domains must be an integer >= 1"));
    }
    let mut weights: Vec<(String, f64)> = Vec::with_capacity(domain_weights.len());
    for (domain, weight) in domain_weights {
        if !is_token(domain) {
            return Err(AmphibiousError::new(
                "domain must be a token of 1-64 safe characters",
            ));
        }
        let Some(number) = finite_number(weight) else {
            return Err(AmphibiousError::new(
                "every domain weight must be positive and finite",
            ));
        };
        if !number.is_finite() || number <= 0.0 {
            return Err(AmphibiousError::new(
                "every domain weight must be positive and finite",
            ));
        }
        weights.push((domain.clone(), number));
    }
    let total: f64 = weights.iter().map(|(_, weight)| *weight).sum();
    if !total.is_finite() {
        return Err(AmphibiousError::new("total domain weight must be finite"));
    }
    let max_value = weights
        .iter()
        .map(|(_, weight)| *weight)
        .fold(f64::NEG_INFINITY, f64::max);
    let max_weight = max_value / total;
    let mut ordered: Vec<f64> = weights.iter().map(|(_, weight)| *weight).collect();
    ordered.sort_by(|left, right| right.partial_cmp(left).unwrap_or(std::cmp::Ordering::Equal));
    let mut running = 0.0;
    let mut domains_to_threshold: Option<i64> = None;
    for (index, weight) in ordered.iter().enumerate() {
        running += weight;
        if running >= options.threshold {
            domains_to_threshold = Some(i64::try_from(index + 1).unwrap_or(i64::MAX));
            break;
        }
    }
    let mut reasons: Vec<String> = Vec::new();
    let margin;
    if total < options.threshold || domains_to_threshold.is_none() {
        reasons.push("insufficient_shares".to_owned());
        margin = 0;
    } else {
        margin = domains_to_threshold.unwrap_or(0);
        if margin < min_margin {
            reasons.push("thin_margin".to_owned());
        }
    }
    if max_weight > max_domain {
        reasons.push("coarsened".to_owned());
    }
    if i64::try_from(weights.len()).unwrap_or(i64::MAX) < min_domains {
        reasons.push("too_few_domains".to_owned());
    }
    Ok(FoamReport {
        ok: reasons.is_empty(),
        reasons,
        total,
        distinct_domains: i64::try_from(weights.len()).unwrap_or(i64::MAX),
        max_domain_weight: max_weight,
        domains_to_threshold,
        margin,
    })
}

/// Asserts that a typed foam report is accepted.
pub fn assert_foam_margin(report: &FoamReport) -> Result<(), FoamPolicyError> {
    if report.ok {
        Ok(())
    } else {
        Err(FoamPolicyError::new(format!(
            "foam margin refused: {}",
            report.reasons.join(", ")
        )))
    }
}

/// Asserts that an untyped foam report mapping is accepted, failing closed.
pub fn assert_foam_margin_value(report: &Value) -> Result<(), FoamPolicyError> {
    let Some(map) = report.as_object() else {
        return Err(FoamPolicyError::new("foam margin refused: invalid report"));
    };
    let required = [
        "ok",
        "reasons",
        "total",
        "distinct_domains",
        "max_domain_weight",
        "domains_to_threshold",
        "margin",
    ];
    if !required.iter().all(|key| map.contains_key(*key)) {
        return Err(FoamPolicyError::new("foam margin refused: invalid report"));
    }
    let Some(ok) = map.get("ok").and_then(Value::as_bool) else {
        return Err(FoamPolicyError::new("foam margin refused: invalid report"));
    };
    if ok {
        return Ok(());
    }
    let Some(raw_reasons) = map.get("reasons").and_then(Value::as_array) else {
        return Err(FoamPolicyError::new("foam margin refused: invalid report"));
    };
    let reasons: Vec<&str> = raw_reasons.iter().filter_map(Value::as_str).collect();
    Err(FoamPolicyError::new(format!(
        "foam margin refused: {}",
        reasons.join(", ")
    )))
}
