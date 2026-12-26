// SPDX-License-Identifier: Apache-2.0
//! Independent surfacing monitor ported from `surfacing.go` and the Python
//! reference.
//!
//! Surfacing is the surveillance overlay for custodian share use: each share
//! use is recorded, anchored externally, and evaluated per era. Quarantine is
//! observational only; the monitor never destroys shares.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use thiserror::Error;

use crate::core::canon::{Object, Value};
use crate::helpers::{same_public, strict_int_from_value};
use crate::production_common::{
    payload_digest, sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey,
    SignOptions, SignedStatement, VerifyOptions, PRODUCTION_SUITE,
};

/// Surfacing schema identifier.
pub const SURFACING_SCHEMA: &str = "bubble-surfacing-v1";
/// Record payload type.
pub const SURFACING_TYPE: &str = "bubble-surfacing-record-v1";
/// Burst receipt payload type.
pub const SURFACING_BURST_TYPE: &str = "bubble-burst-receipt-v1";
/// Maximum reason length in code points.
pub const SURFACING_MAX_REASON_LEN: usize = 256;

const SURFACING_KEYS: [&str; 7] = [
    "schema",
    "type",
    "custodian_id",
    "domain",
    "share_commitment",
    "era",
    "counter",
];
const BURST_KEYS: [&str; 8] = [
    "schema",
    "type",
    "custodian_id",
    "domain",
    "share_commitment",
    "era",
    "last_counter",
    "reason",
];
const CUSTODIAN_KEYS: [&str; 4] = ["custodian_id", "domain", "share_commitment", "public"];

/// Surfacing refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct SurfacingError {
    /// Human-readable refusal message.
    pub message: String,
}

impl SurfacingError {
    /// Constructs a refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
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

fn require_token(value: &str, name: &str) -> Result<(), SurfacingError> {
    if !is_token(value) {
        return Err(SurfacingError::new(format!(
            "{name} must be a token of 1-64 safe characters"
        )));
    }
    Ok(())
}

fn reason_valid(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= SURFACING_MAX_REASON_LEN
}

/// Registered custodian share authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custodian {
    /// Bounded custodian identifier.
    pub custodian_id: String,
    /// Bounded domain identifier.
    pub domain: String,
    /// 64-character lower-case hex share commitment.
    pub share_commitment: String,
    /// Hybrid public key used to sign surfacing records.
    pub public: HybridPublicKey,
}

impl Custodian {
    /// Validates and constructs a custodian binding.
    pub fn new(
        custodian_id: &str,
        domain: &str,
        share_commitment: &str,
        public: HybridPublicKey,
    ) -> Result<Self, SurfacingError> {
        require_token(custodian_id, "custodian_id")?;
        require_token(domain, "domain")?;
        if !is_hex64(share_commitment) {
            return Err(SurfacingError::new(
                "share_commitment must be 64 lowercase hex characters",
            ));
        }
        Ok(Self {
            custodian_id: custodian_id.to_owned(),
            domain: domain.to_owned(),
            share_commitment: share_commitment.to_owned(),
            public,
        })
    }

    /// Parses a `{custodian_id, domain, share_commitment, public}` mapping.
    pub fn from_value(value: &Value) -> Result<Self, SurfacingError> {
        let Some(raw) = value.as_object() else {
            return Err(SurfacingError::new(
                "custodian must be a mapping with custodian_id, domain, share_commitment and public",
            ));
        };
        if raw.len() != CUSTODIAN_KEYS.len()
            || !raw.keys().all(|key| CUSTODIAN_KEYS.contains(&key.as_str()))
        {
            return Err(SurfacingError::new(
                "custodian must be a mapping with custodian_id, domain, share_commitment and public",
            ));
        }
        let Some(custodian_id) = raw.get("custodian_id").and_then(Value::as_str) else {
            return Err(SurfacingError::new(
                "custodian_id must be a token of 1-64 safe characters",
            ));
        };
        let Some(domain) = raw.get("domain").and_then(Value::as_str) else {
            return Err(SurfacingError::new(
                "domain must be a token of 1-64 safe characters",
            ));
        };
        let Some(share_commitment) = raw.get("share_commitment").and_then(Value::as_str) else {
            return Err(SurfacingError::new(
                "share_commitment must be 64 lowercase hex characters",
            ));
        };
        let public = HybridPublicKey::from_dict(raw.get("public").unwrap_or(&Value::Null))
            .map_err(|_| SurfacingError::new("custodian public key is invalid"))?;
        Self::new(custodian_id, domain, share_commitment, public)
    }
}

/// Registers a fresh custodian and its hybrid key pair.
pub fn register_custodian(
    custodian_id: &str,
    domain: &str,
    share_commitment: &str,
) -> Result<(Custodian, HybridKeyPair), SurfacingError> {
    let keypair =
        HybridKeyPair::generate().map_err(|error| SurfacingError::new(error.message()))?;
    let custodian = Custodian::new(
        custodian_id,
        domain,
        share_commitment,
        keypair.public().clone(),
    )?;
    Ok((custodian, keypair))
}

/// Registered custodian collection, either as an ordered list or a mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodianRegistry {
    /// List form.
    List(Vec<Custodian>),
    /// Mapping keyed by custodian identifier.
    Map(BTreeMap<String, Custodian>),
}

impl CustodianRegistry {
    /// Parses a JSON registry list or mapping.
    pub fn from_value(value: &Value) -> Result<Self, SurfacingError> {
        match value {
            Value::Array(items) => {
                let mut custodians = Vec::with_capacity(items.len());
                for item in items {
                    let custodian = Custodian::from_value(item).map_err(|_| {
                        SurfacingError::new("registry entries must be Custodian objects")
                    })?;
                    custodians.push(custodian);
                }
                Ok(Self::List(custodians))
            }
            Value::Object(map) => {
                let mut custodians = BTreeMap::new();
                for (key, item) in map {
                    let custodian = Custodian::from_value(item).map_err(|_| {
                        SurfacingError::new("registry entries must be Custodian objects")
                    })?;
                    if custodian.custodian_id != *key {
                        return Err(SurfacingError::new("registry keys must match custodian_id"));
                    }
                    custodians.insert(key.clone(), custodian);
                }
                Ok(Self::Map(custodians))
            }
            _ => Err(SurfacingError::new(
                "registry must be a mapping or iterable",
            )),
        }
    }
}

fn registry_map(
    registry: &CustodianRegistry,
) -> Result<BTreeMap<String, Custodian>, SurfacingError> {
    let entries: Vec<(Option<String>, &Custodian)> = match registry {
        CustodianRegistry::List(items) => {
            if items.is_empty() {
                return Err(SurfacingError::new("registry must not be empty"));
            }
            items.iter().map(|item| (None, item)).collect()
        }
        CustodianRegistry::Map(map) => {
            if map.is_empty() {
                return Err(SurfacingError::new("registry must not be empty"));
            }
            map.iter()
                .map(|(key, item)| (Some(key.clone()), item))
                .collect()
        }
    };
    let mut out: BTreeMap<String, Custodian> = BTreeMap::new();
    let mut seen: Vec<Custodian> = Vec::new();
    for (key, custodian) in entries {
        if let Some(key) = key {
            if key != custodian.custodian_id {
                return Err(SurfacingError::new("registry keys must match custodian_id"));
            }
        }
        if out.contains_key(&custodian.custodian_id) {
            return Err(SurfacingError::new(format!(
                "duplicate custodian: {}",
                custodian.custodian_id
            )));
        }
        for prior in &seen {
            if prior.domain == custodian.domain {
                return Err(SurfacingError::new(format!(
                    "duplicate custodian domain: {}",
                    custodian.domain
                )));
            }
            if same_public(Some(&prior.public), Some(&custodian.public)) {
                return Err(SurfacingError::new(
                    "duplicate custodian public key across registry entries",
                ));
            }
        }
        seen.push(custodian.clone());
        out.insert(custodian.custodian_id.clone(), custodian.clone());
    }
    Ok(out)
}

/// External anchor callback source for [`SurfacingMonitor::submit`].
pub enum SurfacingAnchor<'a> {
    /// A callable anchor function.
    Callable(&'a dyn Fn(&str) -> Result<Value, String>),
    /// A non-callable anchor supplied by an untyped caller.
    NotCallable,
}

struct MonitorState {
    registry: BTreeMap<String, Custodian>,
    require_anchor: bool,
    surfaced: BTreeSet<(String, i64)>,
    counters: BTreeMap<String, i64>,
}

/// Monotonic surfacing monitor.
pub struct SurfacingMonitor {
    state: Mutex<MonitorState>,
}

impl SurfacingMonitor {
    /// Builds a monitor from a validated registry.
    pub fn new(registry: &CustodianRegistry, require_anchor: bool) -> Result<Self, SurfacingError> {
        let registry = registry_map(registry)?;
        Ok(Self {
            state: Mutex::new(MonitorState {
                registry,
                require_anchor,
                surfaced: BTreeSet::new(),
                counters: BTreeMap::new(),
            }),
        })
    }

    /// Builds a monitor from an untyped JSON registry.
    pub fn from_json_registry(
        registry: &Value,
        require_anchor: bool,
    ) -> Result<Self, SurfacingError> {
        let parsed = CustodianRegistry::from_value(registry)?;
        Self::new(&parsed, require_anchor)
    }

    /// Submits a signed surfacing record and returns its payload digest.
    pub fn submit(
        &self,
        record: &Value,
        anchor: Option<&SurfacingAnchor<'_>>,
    ) -> Result<String, SurfacingError> {
        let Some(record_map) = record.as_object() else {
            return Err(SurfacingError::new("record must be a signed statement"));
        };
        let Some(payload) = record_map.get("payload").and_then(Value::as_object) else {
            return Err(SurfacingError::new("malformed surfacing record payload"));
        };
        if payload.len() != SURFACING_KEYS.len()
            || !payload
                .keys()
                .all(|key| SURFACING_KEYS.contains(&key.as_str()))
        {
            return Err(SurfacingError::new("malformed surfacing record payload"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| SurfacingError::new("monitor lock poisoned"))?;
        let custodian_id = payload
            .get("custodian_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let Some(custodian) = state.registry.get(custodian_id).cloned() else {
            return Err(SurfacingError::new("unregistered custodian"));
        };
        let Some(era) = payload.get("era").and_then(strict_int_from_value) else {
            return Err(SurfacingError::new("era must be an integer >= 1"));
        };
        if era < 1 {
            return Err(SurfacingError::new("era must be an integer >= 1"));
        }
        let Some(counter) = payload.get("counter").and_then(strict_int_from_value) else {
            return Err(SurfacingError::new("counter must be an integer >= 1"));
        };
        if counter < 1 {
            return Err(SurfacingError::new("counter must be an integer >= 1"));
        }
        if payload.get("schema").and_then(Value::as_str) != Some(SURFACING_SCHEMA)
            || payload.get("type").and_then(Value::as_str) != Some(SURFACING_TYPE)
        {
            return Err(SurfacingError::new("wrong surfacing schema or type"));
        }
        if payload.get("domain").and_then(Value::as_str) != Some(custodian.domain.as_str())
            || payload.get("share_commitment").and_then(Value::as_str)
                != Some(custodian.share_commitment.as_str())
        {
            return Err(SurfacingError::new(
                "record does not match registered custodian binding",
            ));
        }
        if !verify_signed_statement(
            record_map,
            &custodian.public,
            &VerifyOptions {
                expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                expected_era: era,
            },
        ) {
            return Err(SurfacingError::new("surfacing signature is invalid"));
        }
        if let Some(previous) = state.counters.get(custodian_id).copied() {
            if counter <= previous {
                return Err(SurfacingError::new(
                    "surfacing counter is not strictly increasing",
                ));
            }
        }
        let digest =
            payload_digest(payload).map_err(|error| SurfacingError::new(error.message()))?;
        match anchor {
            None => {
                if state.require_anchor {
                    return Err(SurfacingError::new(
                        "an external anchor is required before acceptance",
                    ));
                }
            }
            Some(SurfacingAnchor::NotCallable) => {
                return Err(SurfacingError::new("anchor must be callable"));
            }
            Some(SurfacingAnchor::Callable(func)) => {
                let receipt = func(&digest)
                    .map_err(|_| SurfacingError::new("anchor failed; record refused"))?;
                let Some(receipt_map) = receipt.as_object() else {
                    return Err(SurfacingError::new("anchor receipt must be a mapping"));
                };
                if receipt_map.get("digest").and_then(Value::as_str) != Some(digest.as_str()) {
                    return Err(SurfacingError::new(
                        "anchor receipt does not bind this record",
                    ));
                }
                let anchor_id = receipt_map
                    .get("anchor_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if anchor_id.trim().is_empty() {
                    return Err(SurfacingError::new(
                        "anchor receipt must identify its anchor",
                    ));
                }
            }
        }
        state.counters.insert(custodian_id.to_owned(), counter);
        state.surfaced.insert((custodian.domain.clone(), era));
        Ok(digest)
    }

    /// Evaluates surfacing completeness for an era.
    pub fn evaluate(&self, era: i64) -> Result<SurfacingReport, SurfacingError> {
        if era < 1 {
            return Err(SurfacingError::new("era must be an integer >= 1"));
        }
        let state = self
            .state
            .lock()
            .map_err(|_| SurfacingError::new("monitor lock poisoned"))?;
        let mut domains: Vec<String> = state
            .registry
            .values()
            .map(|custodian| custodian.domain.clone())
            .collect();
        domains.sort();
        domains.dedup();
        let mut surfaced = Vec::new();
        let mut missing = Vec::new();
        for domain in domains {
            if state.surfaced.contains(&(domain.clone(), era)) {
                surfaced.push(domain);
            } else {
                missing.push(domain);
            }
        }
        let quarantined = missing.clone();
        let requires_rotation = !quarantined.is_empty();
        Ok(SurfacingReport {
            era,
            ok: missing.is_empty(),
            surfaced,
            missing,
            quarantined,
            requires_rotation,
            shares_destroyed: false,
            destruction_independent: true,
        })
    }
}

/// Surfacing completeness report for one era.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfacingReport {
    /// Evaluated era.
    pub era: i64,
    /// Whether every registered custodian surfaced for the era.
    pub ok: bool,
    /// Domains that surfaced.
    pub surfaced: Vec<String>,
    /// Registered custodian identifiers that did not surface.
    pub missing: Vec<String>,
    /// Quarantined custodian identifiers (equal to `missing`).
    pub quarantined: Vec<String>,
    /// Whether rotation is required.
    pub requires_rotation: bool,
    /// Always false: the monitor never destroys shares.
    pub shares_destroyed: bool,
    /// Always true: destruction is independent of surfacing.
    pub destruction_independent: bool,
}

impl SurfacingReport {
    /// Returns the canonical mapping representation.
    #[must_use]
    pub fn to_dict(&self) -> Object {
        let mut map = Object::new();
        map.insert("era".to_owned(), Value::Int(self.era));
        map.insert("ok".to_owned(), Value::Bool(self.ok));
        map.insert(
            "surfaced".to_owned(),
            Value::Array(self.surfaced.iter().cloned().map(Value::Str).collect()),
        );
        map.insert(
            "missing".to_owned(),
            Value::Array(self.missing.iter().cloned().map(Value::Str).collect()),
        );
        map.insert(
            "quarantined".to_owned(),
            Value::Array(self.quarantined.iter().cloned().map(Value::Str).collect()),
        );
        map.insert(
            "requires_rotation".to_owned(),
            Value::Bool(self.requires_rotation),
        );
        map.insert(
            "shares_destroyed".to_owned(),
            Value::Bool(self.shares_destroyed),
        );
        map.insert(
            "destruction_independent".to_owned(),
            Value::Bool(self.destruction_independent),
        );
        map
    }
}

/// Builds and signs a surfacing record.
pub fn make_surfacing_record(
    custodian: &Custodian,
    keypair: &HybridKeyPair,
    era: i64,
    counter: i64,
) -> Result<SignedStatement, SurfacingError> {
    if !same_public(Some(keypair.public()), Some(&custodian.public)) {
        return Err(SurfacingError::new(
            "keypair does not match custodian public key",
        ));
    }
    if era < 1 {
        return Err(SurfacingError::new("era must be an integer >= 1"));
    }
    if counter < 1 {
        return Err(SurfacingError::new("counter must be an integer >= 1"));
    }
    let mut payload = Object::new();
    payload.insert("schema".to_owned(), Value::Str(SURFACING_SCHEMA.to_owned()));
    payload.insert("type".to_owned(), Value::Str(SURFACING_TYPE.to_owned()));
    payload.insert(
        "custodian_id".to_owned(),
        Value::Str(custodian.custodian_id.clone()),
    );
    payload.insert("domain".to_owned(), Value::Str(custodian.domain.clone()));
    payload.insert(
        "share_commitment".to_owned(),
        Value::Str(custodian.share_commitment.clone()),
    );
    payload.insert("era".to_owned(), Value::Int(era));
    payload.insert("counter".to_owned(), Value::Int(counter));
    sign_payload(
        keypair,
        &payload,
        &SignOptions {
            era,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| SurfacingError::new(error.message()))
}

/// Verifies a surfacing record, failing closed.
#[must_use]
pub fn verify_surfacing_record(record: &Value, custodian: &Custodian) -> bool {
    let Some(record_map) = record.as_object() else {
        return false;
    };
    let Some(payload) = record_map.get("payload").and_then(Value::as_object) else {
        return false;
    };
    if payload.len() != SURFACING_KEYS.len()
        || !payload
            .keys()
            .all(|key| SURFACING_KEYS.contains(&key.as_str()))
    {
        return false;
    }
    if payload.get("schema").and_then(Value::as_str) != Some(SURFACING_SCHEMA)
        || payload.get("type").and_then(Value::as_str) != Some(SURFACING_TYPE)
    {
        return false;
    }
    if payload.get("custodian_id").and_then(Value::as_str) != Some(custodian.custodian_id.as_str())
        || payload.get("domain").and_then(Value::as_str) != Some(custodian.domain.as_str())
        || payload.get("share_commitment").and_then(Value::as_str)
            != Some(custodian.share_commitment.as_str())
    {
        return false;
    }
    let Some(era) = payload.get("era").and_then(strict_int_from_value) else {
        return false;
    };
    if era < 1 {
        return false;
    }
    let Some(counter) = payload.get("counter").and_then(strict_int_from_value) else {
        return false;
    };
    if counter < 1 {
        return false;
    }
    verify_signed_statement(
        record_map,
        &custodian.public,
        &VerifyOptions {
            expected_suite: Some(PRODUCTION_SUITE.to_owned()),
            expected_era: era,
        },
    )
}

/// Builds and signs a burst receipt for a custodian.
pub fn make_burst_receipt(
    custodian: &Custodian,
    keypair: &HybridKeyPair,
    era: i64,
    last_counter: i64,
    reason: &str,
) -> Result<SignedStatement, SurfacingError> {
    if !same_public(Some(keypair.public()), Some(&custodian.public)) {
        return Err(SurfacingError::new(
            "keypair does not match custodian public key",
        ));
    }
    if era < 1 {
        return Err(SurfacingError::new("era must be an integer >= 1"));
    }
    if last_counter < 0 {
        return Err(SurfacingError::new("last_counter must be an integer >= 0"));
    }
    if !reason_valid(reason) {
        return Err(SurfacingError::new(
            "reason must be a non-empty bounded string",
        ));
    }
    let mut payload = Object::new();
    payload.insert("schema".to_owned(), Value::Str(SURFACING_SCHEMA.to_owned()));
    payload.insert(
        "type".to_owned(),
        Value::Str(SURFACING_BURST_TYPE.to_owned()),
    );
    payload.insert(
        "custodian_id".to_owned(),
        Value::Str(custodian.custodian_id.clone()),
    );
    payload.insert("domain".to_owned(), Value::Str(custodian.domain.clone()));
    payload.insert(
        "share_commitment".to_owned(),
        Value::Str(custodian.share_commitment.clone()),
    );
    payload.insert("era".to_owned(), Value::Int(era));
    payload.insert("last_counter".to_owned(), Value::Int(last_counter));
    payload.insert("reason".to_owned(), Value::Str(reason.to_owned()));
    sign_payload(
        keypair,
        &payload,
        &SignOptions {
            era,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| SurfacingError::new(error.message()))
}

/// Optional checks applied by [`verify_burst_receipt`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BurstVerifyOptions {
    /// Expected era.
    pub expected_era: Option<i64>,
}

/// Verifies a burst receipt, failing closed.
#[must_use]
pub fn verify_burst_receipt(
    receipt: &Value,
    custodian: &Custodian,
    options: Option<&BurstVerifyOptions>,
) -> bool {
    let Some(receipt_map) = receipt.as_object() else {
        return false;
    };
    let Some(payload) = receipt_map.get("payload").and_then(Value::as_object) else {
        return false;
    };
    if payload.len() != BURST_KEYS.len()
        || !payload.keys().all(|key| BURST_KEYS.contains(&key.as_str()))
    {
        return false;
    }
    if payload.get("schema").and_then(Value::as_str) != Some(SURFACING_SCHEMA)
        || payload.get("type").and_then(Value::as_str) != Some(SURFACING_BURST_TYPE)
    {
        return false;
    }
    if payload.get("custodian_id").and_then(Value::as_str) != Some(custodian.custodian_id.as_str())
        || payload.get("domain").and_then(Value::as_str) != Some(custodian.domain.as_str())
        || payload.get("share_commitment").and_then(Value::as_str)
            != Some(custodian.share_commitment.as_str())
    {
        return false;
    }
    let Some(era) = payload.get("era").and_then(strict_int_from_value) else {
        return false;
    };
    if era < 1 {
        return false;
    }
    let Some(last_counter) = payload.get("last_counter").and_then(strict_int_from_value) else {
        return false;
    };
    if last_counter < 0 {
        return false;
    }
    let Some(reason) = payload.get("reason").and_then(Value::as_str) else {
        return false;
    };
    if !reason_valid(reason) {
        return false;
    }
    if let Some(options) = options {
        if let Some(expected) = options.expected_era {
            if era != expected {
                return false;
            }
        }
    }
    verify_signed_statement(
        receipt_map,
        &custodian.public,
        &VerifyOptions {
            expected_suite: Some(PRODUCTION_SUITE.to_owned()),
            expected_era: era,
        },
    )
}
