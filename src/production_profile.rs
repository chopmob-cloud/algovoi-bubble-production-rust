// SPDX-License-Identifier: Apache-2.0
//! Fail-closed production deployment profile ported from
//! `production_profile.go` and the Python reference `production_profile.py`.
//!
//! This is the production gate validator: a strict, deterministic validator
//! for the deployment declaration around threshold custody, broker, audit,
//! anchor and private key storage. It performs no network probes; callers
//! supply the observed preflight booleans and any false required property is a
//! refusal. The topology, provider and independence fields are declarations
//! checked for internal consistency, not remote attestation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use thiserror::Error;

use crate::core::canon::{dumps, loads, CanonError, Object, Value};
use crate::helpers::strict_int_from_value;

/// Production profile schema identifier.
pub const PROFILE_SCHEMA: &str = "bubble-production-profile-v1";
/// Topology schema identifier.
pub const TOPOLOGY_SCHEMA: &str = "bubble-production-topology-v1";
/// Only supported schema version.
pub const PROFILE_SUPPORTED_VERSION: i64 = 1;
/// Maximum list/map entries in profile blocks.
pub const PROFILE_MAX_ITEMS: usize = 64;
/// Maximum token length.
pub const PROFILE_MAX_TOKEN_LEN: usize = 64;
/// Maximum path length.
pub const PROFILE_MAX_PATH_LEN: usize = 512;
/// Maximum endpoint/string length.
pub const PROFILE_MAX_ENDPOINT_LEN: usize = 512;
/// Maximum KDF parameter bound.
pub const PROFILE_MAX_KDF_PARAM: i64 = 10_000_000;
/// Maximum optional controls.
pub const PROFILE_MAX_OPTIONAL_CONTROLS: usize = 16;
/// Production deployment mode.
pub const PROFILE_PRODUCTION_MODE: &str = "production";
/// Diagnostic-only deployment mode.
pub const PROFILE_DIAGNOSTIC_MODE: &str = "read_only_diagnostic";

/// Supported KDF identifiers.
pub const PROFILE_KDFS: [&str; 1] = ["argon2id"];
/// Supported broker transports.
pub const PROFILE_TRANSPORTS: [&str; 2] = ["unix", "tls"];
/// Supported deployment modes.
pub const PROFILE_DEPLOYMENT_MODES: [&str; 2] = [PROFILE_PRODUCTION_MODE, PROFILE_DIAGNOSTIC_MODE];
/// Private file modes accepted for private material.
pub const PROFILE_PRIVATE_FILE_MODES: [&str; 2] = ["0400", "0600"];

const PROFILE_KEYS: [&str; 10] = [
    "schema",
    "version",
    "threshold",
    "providers",
    "broker",
    "audit",
    "anchor",
    "files",
    "deployment",
    "optional_controls",
];
const THRESHOLD_KEYS: [&str; 3] = ["k", "n", "min_domains"];
const PROVIDER_KEYS: [&str; 6] = [
    "id",
    "kind",
    "sandbox_only",
    "in_process",
    "hardware",
    "hardware_verifier",
];
const BROKER_KEYS: [&str; 8] = [
    "endpoint",
    "transport",
    "authentication",
    "caller_allowlist",
    "pinned_key_fingerprint",
    "host",
    "envelopes_held",
    "unlock_factors_held",
];
const AUDIT_KEYS: [&str; 4] = ["sink", "reachable", "append_only", "signed"];
const ANCHOR_KEYS: [&str; 5] = [
    "endpoint",
    "host",
    "reachable",
    "independent_host",
    "key_id",
];
const FILE_KEYS: [&str; 3] = ["path", "mode", "private_material"];
const DEPLOYMENT_KEYS: [&str; 3] = ["mode", "platform", "project_root"];
const TOPOLOGY_KEYS: [&str; 4] = ["schema", "version", "domain_aliases", "shares"];
const SHARE_KEYS: [&str; 7] = [
    "share_id",
    "custodian_id",
    "domain",
    "host",
    "provider",
    "unlock_factor_id",
    "envelope",
];
const ENVELOPE_KEYS: [&str; 6] = [
    "version",
    "kdf",
    "kdf_floor",
    "kdf_ceiling",
    "salt",
    "nonce",
];

static NULL_VALUE: Value = Value::Null;

fn field<'a>(map: &'a Object, key: &str) -> &'a Value {
    map.get(key).unwrap_or(&NULL_VALUE)
}

/// Production profile refusal or malformed input.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct ProductionPolicyError {
    /// Human-readable refusal message.
    pub message: String,
}

impl ProductionPolicyError {
    /// Constructs a policy error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// The `k`/`n`/`min_domains` threshold block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileThreshold {
    /// Required shares.
    pub k: i64,
    /// Declared shares.
    pub n: i64,
    /// Minimum independent domains.
    pub min_domains: i64,
}

/// A declared provider entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileProvider {
    /// Provider id.
    pub id: String,
    /// Provider kind.
    pub kind: String,
    /// Declares sandbox-only custody.
    pub sandbox_only: bool,
    /// Declares an in-process provider.
    pub in_process: bool,
    /// Declares hardware custody.
    pub hardware: bool,
    /// Optional independent hardware verifier token.
    pub hardware_verifier: Option<String>,
}

/// Broker configuration block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBrokerConfig {
    /// Endpoint URI.
    pub endpoint: String,
    /// `unix` or `tls`.
    pub transport: String,
    /// Authentication mode.
    pub authentication: String,
    /// Caller allowlist tokens.
    pub caller_allowlist: Vec<String>,
    /// Pinned key fingerprint hex.
    pub pinned_key_fingerprint: String,
    /// Broker host token.
    pub host: String,
    /// Envelopes held by the broker.
    pub envelopes_held: i64,
    /// Unlock factors held by the broker.
    pub unlock_factors_held: i64,
}

/// Audit configuration block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileAuditConfig {
    /// Audit sink URI.
    pub sink: String,
    /// Declared reachability observation.
    pub reachable: bool,
    /// Declares append-only storage.
    pub append_only: bool,
    /// Declares signed records.
    pub signed: bool,
}

/// Anchor configuration block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileAnchorConfig {
    /// Anchor endpoint URI.
    pub endpoint: String,
    /// Anchor host token.
    pub host: String,
    /// Declared reachability observation.
    pub reachable: bool,
    /// Declares an independent host.
    pub independent_host: bool,
    /// Anchor key id token.
    pub key_id: String,
}

/// A private file declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePrivateFile {
    /// Normalized absolute path.
    pub path: String,
    /// Four octal digits.
    pub mode: String,
    /// Declares private material.
    pub private_material: bool,
}

/// Deployment configuration block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileDeploymentConfig {
    /// Deployment mode.
    pub mode: String,
    /// Target platform.
    pub platform: String,
    /// Normalized absolute project root.
    pub project_root: String,
}

/// The parsed production deployment profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionProfile {
    /// Schema identifier.
    pub schema: String,
    /// Schema version.
    pub version: i64,
    /// Threshold block.
    pub threshold: ProfileThreshold,
    /// Declared providers.
    pub providers: Vec<ProfileProvider>,
    /// Broker block.
    pub broker: ProfileBrokerConfig,
    /// Audit block.
    pub audit: ProfileAuditConfig,
    /// Anchor block.
    pub anchor: ProfileAnchorConfig,
    /// Private file declarations.
    pub files: Vec<ProfilePrivateFile>,
    /// Deployment block.
    pub deployment: ProfileDeploymentConfig,
    /// Optional controls.
    pub optional_controls: Vec<String>,
}

/// Share envelope declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileEnvelope {
    /// Envelope version.
    pub version: i64,
    /// KDF identifier.
    pub kdf: String,
    /// KDF floor.
    pub kdf_floor: i64,
    /// KDF ceiling.
    pub kdf_ceiling: i64,
    /// 32-byte lowercase hex salt.
    pub salt: String,
    /// 12-byte lowercase hex nonce.
    pub nonce: String,
}

/// One topology share entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileShare {
    /// Share id.
    pub share_id: String,
    /// Custodian id.
    pub custodian_id: String,
    /// Domain token.
    pub domain: String,
    /// Host token.
    pub host: String,
    /// Provider id.
    pub provider: String,
    /// Unlock factor id.
    pub unlock_factor_id: String,
    /// Share envelope.
    pub envelope: ProfileEnvelope,
}

/// The parsed share topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    /// Schema identifier.
    pub schema: String,
    /// Schema version.
    pub version: i64,
    /// Domain aliases as sorted `(alias, target)` pairs.
    pub domain_aliases: Vec<(String, String)>,
    /// Declared shares.
    pub shares: Vec<ProfileShare>,
}

/// Validation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionReport {
    /// True only when no refusal was recorded.
    pub ok: bool,
    /// Sorted refusal tokens.
    pub refusals: Vec<String>,
}

impl ProductionReport {
    /// Returns the fixture-compatible mapping shape.
    #[must_use]
    pub fn to_dict(&self) -> Object {
        let mut map = Object::new();
        map.insert("ok".to_owned(), Value::Bool(self.ok));
        map.insert(
            "refusals".to_owned(),
            Value::Array(
                self.refusals
                    .iter()
                    .map(|refusal| Value::Str(refusal.clone()))
                    .collect(),
            ),
        );
        map
    }
}

/// Function form of [`ProductionReport::to_dict`].
#[must_use]
pub fn production_report_to_dict(report: &ProductionReport) -> Object {
    report.to_dict()
}

fn mapping_error(map: &Object, keys: &[&str], name: &str) -> ProductionPolicyError {
    let mut missing: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|key| !map.contains_key(*key))
        .collect();
    missing.sort_unstable();
    let mut unknown: Vec<&str> = map
        .keys()
        .filter(|key| !keys.contains(&key.as_str()))
        .map(String::as_str)
        .collect();
    unknown.sort_unstable();
    ProductionPolicyError::new(format!(
        "{name} must have exactly the allowed fields; missing={} unknown={}",
        missing.join(","),
        unknown.join(",")
    ))
}

fn mapping_of<'a>(
    value: &'a Value,
    keys: &[&str],
    name: &str,
) -> Result<&'a Object, ProductionPolicyError> {
    let Some(map) = value.as_object() else {
        return Err(ProductionPolicyError::new(format!(
            "{name} must be a mapping"
        )));
    };
    if map.len() != keys.len() || map.keys().any(|key| !keys.contains(&key.as_str())) {
        return Err(mapping_error(map, keys, name));
    }
    Ok(map)
}

fn int_of(
    value: &Value,
    name: &str,
    minimum: i64,
    maximum: Option<i64>,
) -> Result<i64, ProductionPolicyError> {
    let Some(number) = strict_int_from_value(value) else {
        return Err(ProductionPolicyError::new(format!(
            "{name} is outside its integer bounds"
        )));
    };
    if number < minimum || maximum.is_some_and(|max| number > max) {
        return Err(ProductionPolicyError::new(format!(
            "{name} is outside its integer bounds"
        )));
    }
    Ok(number)
}

fn bool_of(value: &Value, name: &str) -> Result<bool, ProductionPolicyError> {
    value
        .as_bool()
        .ok_or_else(|| ProductionPolicyError::new(format!("{name} must be a boolean")))
}

fn valid_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > PROFILE_MAX_TOKEN_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-')
}

fn token_of(value: &Value, name: &str) -> Result<String, ProductionPolicyError> {
    let Some(text) = value.as_str() else {
        return Err(ProductionPolicyError::new(format!(
            "{name} must be a safe token of bounded length"
        )));
    };
    if text.chars().count() > PROFILE_MAX_TOKEN_LEN || !valid_token(text) {
        return Err(ProductionPolicyError::new(format!(
            "{name} must be a safe token of bounded length"
        )));
    }
    Ok(text.to_owned())
}

fn endpoint_valid(text: &str) -> bool {
    text.chars()
        .all(|ch| !(ch.is_whitespace() || (ch as u32) <= 0x1f || ch as u32 == 0x7f))
}

fn text_of(value: &Value, name: &str, allow_empty: bool) -> Result<String, ProductionPolicyError> {
    let Some(text) = value.as_str() else {
        return Err(ProductionPolicyError::new(format!(
            "{name} must be a bounded string"
        )));
    };
    if text.chars().count() > PROFILE_MAX_ENDPOINT_LEN {
        return Err(ProductionPolicyError::new(format!(
            "{name} must be a bounded string"
        )));
    }
    if !endpoint_valid(text) {
        return Err(ProductionPolicyError::new(format!(
            "{name} contains control characters or whitespace"
        )));
    }
    if !allow_empty && text.is_empty() {
        return Err(ProductionPolicyError::new(format!(
            "{name} must not be empty"
        )));
    }
    Ok(text.to_owned())
}

fn path_of(value: &Value, name: &str) -> Result<String, ProductionPolicyError> {
    let invalid =
        || ProductionPolicyError::new(format!("{name} must be a normalized absolute path"));
    let Some(text) = value.as_str() else {
        return Err(invalid());
    };
    let bytes = text.as_bytes();
    if text.is_empty()
        || text.chars().count() > PROFILE_MAX_PATH_LEN
        || bytes.len() < 2
        || bytes[0] != b'/'
        || !bytes[1..].iter().all(|&byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'.'
                || byte == b'_'
                || byte == b'-'
                || byte == b'/'
        })
        || text.contains("//")
    {
        return Err(invalid());
    }
    let parts: Vec<&str> = text.split('/').skip(1).collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(invalid());
    }
    Ok(text.to_owned())
}

fn check_version(value: &Value, name: &str) -> Result<i64, ProductionPolicyError> {
    if strict_int_from_value(value) != Some(PROFILE_SUPPORTED_VERSION) {
        return Err(ProductionPolicyError::new(format!(
            "{name} version must be {PROFILE_SUPPORTED_VERSION}"
        )));
    }
    Ok(PROFILE_SUPPORTED_VERSION)
}

fn hex_exact(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_threshold(value: &Value) -> Result<ProfileThreshold, ProductionPolicyError> {
    let raw = mapping_of(value, &THRESHOLD_KEYS, "threshold")?;
    let max_items = PROFILE_MAX_ITEMS as i64;
    let k = int_of(field(raw, "k"), "threshold.k", 1, Some(max_items))?;
    let n = int_of(field(raw, "n"), "threshold.n", 1, Some(max_items))?;
    let min_domains = int_of(
        field(raw, "min_domains"),
        "threshold.min_domains",
        1,
        Some(max_items),
    )?;
    if k > n {
        return Err(ProductionPolicyError::new(
            "threshold.k must not exceed threshold.n",
        ));
    }
    Ok(ProfileThreshold { k, n, min_domains })
}

fn parse_providers(value: &Value) -> Result<Vec<ProfileProvider>, ProductionPolicyError> {
    let Some(list) = value.as_array() else {
        return Err(ProductionPolicyError::new(
            "providers must be a non-empty bounded list",
        ));
    };
    if list.is_empty() || list.len() > PROFILE_MAX_ITEMS {
        return Err(ProductionPolicyError::new(
            "providers must be a non-empty bounded list",
        ));
    }
    let mut providers = Vec::with_capacity(list.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for item in list {
        let raw = mapping_of(item, &PROVIDER_KEYS, "provider")?;
        let id = token_of(field(raw, "id"), "provider.id")?;
        if !seen.insert(id.clone()) {
            return Err(ProductionPolicyError::new(format!(
                "duplicate provider id: {id}"
            )));
        }
        let kind = token_of(field(raw, "kind"), "provider.kind")?;
        let sandbox_only = bool_of(field(raw, "sandbox_only"), "provider.sandbox_only")?;
        let in_process = bool_of(field(raw, "in_process"), "provider.in_process")?;
        let hardware = bool_of(field(raw, "hardware"), "provider.hardware")?;
        let verifier_value = field(raw, "hardware_verifier");
        let hardware_verifier = match verifier_value {
            Value::Null => None,
            _ => {
                let token = token_of(verifier_value, "provider.hardware_verifier")?;
                if !hardware {
                    return Err(ProductionPolicyError::new(
                        "provider.hardware_verifier requires hardware=true",
                    ));
                }
                Some(token)
            }
        };
        providers.push(ProfileProvider {
            id,
            kind,
            sandbox_only,
            in_process,
            hardware,
            hardware_verifier,
        });
    }
    Ok(providers)
}

fn parse_broker(value: &Value) -> Result<ProfileBrokerConfig, ProductionPolicyError> {
    let raw = mapping_of(value, &BROKER_KEYS, "broker")?;
    let endpoint = text_of(field(raw, "endpoint"), "broker.endpoint", true)?;
    let transport = token_of(field(raw, "transport"), "broker.transport")?;
    let authentication = token_of(field(raw, "authentication"), "broker.authentication")?;
    let Some(allowlist) = field(raw, "caller_allowlist").as_array() else {
        return Err(ProductionPolicyError::new(
            "broker.caller_allowlist must be a bounded list",
        ));
    };
    if allowlist.len() > PROFILE_MAX_ITEMS {
        return Err(ProductionPolicyError::new(
            "broker.caller_allowlist must be a bounded list",
        ));
    }
    let mut callers = Vec::with_capacity(allowlist.len());
    for item in allowlist {
        callers.push(token_of(item, "broker.caller")?);
    }
    let Some(fingerprint) = field(raw, "pinned_key_fingerprint").as_str() else {
        return Err(ProductionPolicyError::new(
            "broker.pinned_key_fingerprint must be a string",
        ));
    };
    if fingerprint.chars().count() > 128 {
        return Err(ProductionPolicyError::new(
            "broker.pinned_key_fingerprint must be a string",
        ));
    }
    let fingerprint = fingerprint.to_owned();
    let host = token_of(field(raw, "host"), "broker.host")?;
    let max_items = PROFILE_MAX_ITEMS as i64;
    let envelopes_held = int_of(
        field(raw, "envelopes_held"),
        "broker.envelopes_held",
        0,
        Some(max_items),
    )?;
    let unlock_factors_held = int_of(
        field(raw, "unlock_factors_held"),
        "broker.unlock_factors_held",
        0,
        Some(max_items),
    )?;
    Ok(ProfileBrokerConfig {
        endpoint,
        transport,
        authentication,
        caller_allowlist: callers,
        pinned_key_fingerprint: fingerprint,
        host,
        envelopes_held,
        unlock_factors_held,
    })
}

fn parse_audit(value: &Value) -> Result<ProfileAuditConfig, ProductionPolicyError> {
    let raw = mapping_of(value, &AUDIT_KEYS, "audit")?;
    let sink = text_of(field(raw, "sink"), "audit.sink", true)?;
    let reachable = bool_of(field(raw, "reachable"), "audit.reachable")?;
    let append_only = bool_of(field(raw, "append_only"), "audit.append_only")?;
    let signed = bool_of(field(raw, "signed"), "audit.signed")?;
    Ok(ProfileAuditConfig {
        sink,
        reachable,
        append_only,
        signed,
    })
}

fn parse_anchor(value: &Value) -> Result<ProfileAnchorConfig, ProductionPolicyError> {
    let raw = mapping_of(value, &ANCHOR_KEYS, "anchor")?;
    let endpoint = text_of(field(raw, "endpoint"), "anchor.endpoint", true)?;
    let Some(key_id) = field(raw, "key_id").as_str() else {
        return Err(ProductionPolicyError::new(
            "anchor.key_id must be a bounded string",
        ));
    };
    if key_id.chars().count() > PROFILE_MAX_TOKEN_LEN {
        return Err(ProductionPolicyError::new(
            "anchor.key_id must be a bounded string",
        ));
    }
    if !key_id.is_empty() && !valid_token(key_id) {
        return Err(ProductionPolicyError::new(
            "anchor.key_id must be a safe token",
        ));
    }
    let key_id = key_id.to_owned();
    let host = token_of(field(raw, "host"), "anchor.host")?;
    let reachable = bool_of(field(raw, "reachable"), "anchor.reachable")?;
    let independent_host = bool_of(field(raw, "independent_host"), "anchor.independent_host")?;
    Ok(ProfileAnchorConfig {
        endpoint,
        host,
        reachable,
        independent_host,
        key_id,
    })
}

fn parse_files(value: &Value) -> Result<Vec<ProfilePrivateFile>, ProductionPolicyError> {
    let Some(list) = value.as_array() else {
        return Err(ProductionPolicyError::new("files must be a bounded list"));
    };
    if list.len() > PROFILE_MAX_ITEMS {
        return Err(ProductionPolicyError::new("files must be a bounded list"));
    }
    let mut files = Vec::with_capacity(list.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for item in list {
        let raw = mapping_of(item, &FILE_KEYS, "file")?;
        let path = path_of(field(raw, "path"), "file.path")?;
        if !seen.insert(path.clone()) {
            return Err(ProductionPolicyError::new(format!(
                "duplicate file path: {path}"
            )));
        }
        let Some(mode) = field(raw, "mode").as_str() else {
            return Err(ProductionPolicyError::new(
                "file.mode must be four octal digits",
            ));
        };
        if mode.len() != 4 || !mode.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return Err(ProductionPolicyError::new(
                "file.mode must be four octal digits",
            ));
        }
        let private_material = bool_of(field(raw, "private_material"), "file.private_material")?;
        files.push(ProfilePrivateFile {
            path,
            mode: mode.to_owned(),
            private_material,
        });
    }
    Ok(files)
}

fn parse_deployment(value: &Value) -> Result<ProfileDeploymentConfig, ProductionPolicyError> {
    let raw = mapping_of(value, &DEPLOYMENT_KEYS, "deployment")?;
    let Some(mode) = field(raw, "mode").as_str() else {
        return Err(ProductionPolicyError::new(
            "deployment.mode is not supported",
        ));
    };
    if !PROFILE_DEPLOYMENT_MODES.contains(&mode) {
        return Err(ProductionPolicyError::new(
            "deployment.mode is not supported",
        ));
    }
    let platform = token_of(field(raw, "platform"), "deployment.platform")?;
    let project_root = path_of(field(raw, "project_root"), "deployment.project_root")?;
    Ok(ProfileDeploymentConfig {
        mode: mode.to_owned(),
        platform,
        project_root,
    })
}

impl ProfileBrokerConfig {
    /// Parses a broker mapping.
    pub fn from_mapping(map: &Object) -> Result<Self, ProductionPolicyError> {
        parse_broker(&Value::Object(map.clone()))
    }

    /// Parses a broker JSON value, refusing non-mappings.
    pub fn from_value(value: &Value) -> Result<Self, ProductionPolicyError> {
        if !matches!(value, Value::Object(_)) {
            return Err(ProductionPolicyError::new("broker must be a mapping"));
        }
        parse_broker(value)
    }
}

impl ProfileDeploymentConfig {
    /// Parses a deployment mapping.
    pub fn from_mapping(map: &Object) -> Result<Self, ProductionPolicyError> {
        parse_deployment(&Value::Object(map.clone()))
    }

    /// Parses a deployment JSON value, refusing non-mappings.
    pub fn from_value(value: &Value) -> Result<Self, ProductionPolicyError> {
        if !matches!(value, Value::Object(_)) {
            return Err(ProductionPolicyError::new("deployment must be a mapping"));
        }
        parse_deployment(value)
    }
}

impl ProductionProfile {
    /// Parses and validates a profile mapping.
    pub fn from_mapping(map: &Object) -> Result<Self, ProductionPolicyError> {
        Self::from_value(&Value::Object(map.clone()))
    }

    /// Parses and validates a profile JSON value, refusing non-mappings.
    pub fn from_value(value: &Value) -> Result<Self, ProductionPolicyError> {
        let raw = mapping_of(value, &PROFILE_KEYS, "profile")?;
        if field(raw, "schema").as_str() != Some(PROFILE_SCHEMA) {
            return Err(ProductionPolicyError::new(
                "profile schema is not supported",
            ));
        }
        let version = check_version(field(raw, "version"), "profile")?;
        let threshold = parse_threshold(field(raw, "threshold"))?;
        let providers = parse_providers(field(raw, "providers"))?;
        let broker = parse_broker(field(raw, "broker"))?;
        let audit = parse_audit(field(raw, "audit"))?;
        let anchor = parse_anchor(field(raw, "anchor"))?;
        let files = parse_files(field(raw, "files"))?;
        let deployment = parse_deployment(field(raw, "deployment"))?;
        let Some(options_raw) = field(raw, "optional_controls").as_array() else {
            return Err(ProductionPolicyError::new(
                "optional_controls must be a bounded list",
            ));
        };
        if options_raw.len() > PROFILE_MAX_OPTIONAL_CONTROLS {
            return Err(ProductionPolicyError::new(
                "optional_controls must be a bounded list",
            ));
        }
        let mut optional_controls = Vec::with_capacity(options_raw.len());
        for item in options_raw {
            optional_controls.push(token_of(item, "optional_control")?);
        }
        let unique: BTreeSet<&String> = optional_controls.iter().collect();
        if unique.len() != optional_controls.len() {
            return Err(ProductionPolicyError::new(
                "optional_controls must be unique",
            ));
        }
        Ok(Self {
            schema: PROFILE_SCHEMA.to_owned(),
            version,
            threshold,
            providers,
            broker,
            audit,
            anchor,
            files,
            deployment,
            optional_controls,
        })
    }
}

fn parse_share(value: &Value) -> Result<ProfileShare, ProductionPolicyError> {
    let raw = mapping_of(value, &SHARE_KEYS, "share")?;
    let env_raw = mapping_of(field(raw, "envelope"), &ENVELOPE_KEYS, "envelope")?;
    let version = int_of(field(env_raw, "version"), "envelope.version", 1, Some(1000))?;
    let Some(kdf) = field(env_raw, "kdf").as_str() else {
        return Err(ProductionPolicyError::new("envelope.kdf is not supported"));
    };
    if !PROFILE_KDFS.contains(&kdf) {
        return Err(ProductionPolicyError::new("envelope.kdf is not supported"));
    }
    let kdf = kdf.to_owned();
    let kdf_floor = int_of(
        field(env_raw, "kdf_floor"),
        "envelope.kdf_floor",
        1,
        Some(PROFILE_MAX_KDF_PARAM),
    )?;
    let kdf_ceiling = int_of(
        field(env_raw, "kdf_ceiling"),
        "envelope.kdf_ceiling",
        1,
        Some(PROFILE_MAX_KDF_PARAM),
    )?;
    if kdf_floor > kdf_ceiling {
        return Err(ProductionPolicyError::new(
            "envelope.kdf_floor must not exceed kdf_ceiling",
        ));
    }
    let Some(salt) = field(env_raw, "salt").as_str() else {
        return Err(ProductionPolicyError::new(
            "envelope.salt must be 32-byte lowercase hex",
        ));
    };
    if !hex_exact(salt, 64) {
        return Err(ProductionPolicyError::new(
            "envelope.salt must be 32-byte lowercase hex",
        ));
    }
    let Some(nonce) = field(env_raw, "nonce").as_str() else {
        return Err(ProductionPolicyError::new(
            "envelope.nonce must be 12-byte lowercase hex",
        ));
    };
    if !hex_exact(nonce, 24) {
        return Err(ProductionPolicyError::new(
            "envelope.nonce must be 12-byte lowercase hex",
        ));
    }
    let share_id = token_of(field(raw, "share_id"), "share_id")?;
    let custodian_id = token_of(field(raw, "custodian_id"), "custodian_id")?;
    let domain = token_of(field(raw, "domain"), "domain")?;
    let host = token_of(field(raw, "host"), "host")?;
    let provider = token_of(field(raw, "provider"), "provider")?;
    let unlock_factor_id = token_of(field(raw, "unlock_factor_id"), "unlock_factor_id")?;
    Ok(ProfileShare {
        share_id,
        custodian_id,
        domain,
        host,
        provider,
        unlock_factor_id,
        envelope: ProfileEnvelope {
            version,
            kdf,
            kdf_floor,
            kdf_ceiling,
            salt: salt.to_owned(),
            nonce: nonce.to_owned(),
        },
    })
}

impl Topology {
    /// Parses and validates a topology mapping.
    pub fn from_mapping(map: &Object) -> Result<Self, ProductionPolicyError> {
        Self::from_value(&Value::Object(map.clone()))
    }

    /// Parses and validates a topology JSON value, refusing non-mappings.
    pub fn from_value(value: &Value) -> Result<Self, ProductionPolicyError> {
        let raw = mapping_of(value, &TOPOLOGY_KEYS, "topology")?;
        if field(raw, "schema").as_str() != Some(TOPOLOGY_SCHEMA) {
            return Err(ProductionPolicyError::new(
                "topology schema is not supported",
            ));
        }
        let version = check_version(field(raw, "version"), "topology")?;
        let Some(aliases_raw) = field(raw, "domain_aliases").as_object() else {
            return Err(ProductionPolicyError::new(
                "domain_aliases must be a bounded mapping",
            ));
        };
        if aliases_raw.len() > PROFILE_MAX_ITEMS {
            return Err(ProductionPolicyError::new(
                "domain_aliases must be a bounded mapping",
            ));
        }
        let mut aliases = Vec::with_capacity(aliases_raw.len());
        for (alias, target) in aliases_raw {
            let alias_token = token_of(&Value::Str(alias.clone()), "domain_alias")?;
            let target_token = token_of(target, "domain_alias_target")?;
            aliases.push((alias_token, target_token));
        }
        let Some(shares_raw) = field(raw, "shares").as_array() else {
            return Err(ProductionPolicyError::new(
                "shares must be a non-empty bounded list",
            ));
        };
        if shares_raw.is_empty() || shares_raw.len() > PROFILE_MAX_ITEMS {
            return Err(ProductionPolicyError::new(
                "shares must be a non-empty bounded list",
            ));
        }
        let mut shares = Vec::with_capacity(shares_raw.len());
        for item in shares_raw {
            shares.push(parse_share(item)?);
        }
        type ShareFieldGetter = for<'a> fn(&'a ProfileShare) -> &'a str;
        let fields: [(&str, ShareFieldGetter); 3] = [
            ("share_id", |share| share.share_id.as_str()),
            ("custodian_id", |share| share.custodian_id.as_str()),
            ("unlock_factor_id", |share| share.unlock_factor_id.as_str()),
        ];
        for (field_name, getter) in fields {
            let mut seen = BTreeSet::new();
            for share in &shares {
                if !seen.insert(getter(share)) {
                    return Err(ProductionPolicyError::new(format!(
                        "duplicate {field_name}"
                    )));
                }
            }
        }
        Ok(Self {
            schema: TOPOLOGY_SCHEMA.to_owned(),
            version,
            domain_aliases: aliases,
            shares,
        })
    }
}

fn validate_providers(profile: &ProductionProfile, refusals: &mut BTreeSet<String>) {
    let local_names = [
        "local_broker_client",
        "localbrokerclient",
        "local_broker",
        "localbroker",
    ];
    for provider in &profile.providers {
        let normalized_kind = provider.kind.to_lowercase().replace('-', "_");
        let normalized_id = provider.id.to_lowercase().replace('-', "_");
        if provider.sandbox_only || normalized_kind.contains("sandbox") {
            refusals.insert(format!("sandbox_provider:{}", provider.id));
        }
        if local_names.contains(&normalized_kind.as_str())
            || local_names.contains(&normalized_id.as_str())
        {
            refusals.insert(format!("local_broker_client:{}", provider.id));
        }
        if provider.in_process {
            refusals.insert(format!("in_process_provider:{}", provider.id));
        }
        if provider.hardware {
            match &provider.hardware_verifier {
                None => {
                    refusals.insert(format!("hardware_without_verifier:{}", provider.id));
                }
                Some(verifier) if *verifier == provider.id => {
                    refusals.insert(format!("hardware_verifier_not_independent:{}", provider.id));
                }
                Some(_) => {}
            }
        }
    }
}

fn auth_allowed(transport: &str, authentication: &str) -> bool {
    match transport {
        "unix" => matches!(authentication, "peer_credentials" | "signed_request"),
        "tls" => matches!(authentication, "mtls" | "signed_request"),
        _ => false,
    }
}

fn validate_broker(
    broker: &ProfileBrokerConfig,
    threshold: &ProfileThreshold,
    refusals: &mut BTreeSet<String>,
) {
    if broker.endpoint.is_empty() {
        refusals.insert("broker_endpoint_missing".to_owned());
    }
    if !PROFILE_TRANSPORTS.contains(&broker.transport.as_str()) {
        refusals.insert("unsupported_transport".to_owned());
    } else {
        let prefix = if broker.transport == "unix" {
            "unix://"
        } else {
            "tls://"
        };
        let rest = broker.endpoint.strip_prefix(prefix).unwrap_or_default();
        if !broker.endpoint.starts_with(prefix) || broker.endpoint.len() <= prefix.len() {
            refusals.insert("broker_endpoint_transport_mismatch".to_owned());
        } else if (broker.transport == "unix" && !rest.starts_with('/'))
            || (broker.transport == "tls" && rest.trim_matches('/').is_empty())
        {
            refusals.insert("broker_endpoint_invalid".to_owned());
        }
        if !auth_allowed(&broker.transport, &broker.authentication) {
            refusals.insert("broker_unauthenticated".to_owned());
        }
    }
    if broker.caller_allowlist.is_empty() {
        refusals.insert("empty_caller_allowlist".to_owned());
    }
    let mut seen = BTreeSet::new();
    for caller in &broker.caller_allowlist {
        if !seen.insert(caller.as_str()) {
            refusals.insert(format!("duplicate_caller:{caller}"));
        }
    }
    if !hex_exact(&broker.pinned_key_fingerprint, 64) {
        refusals.insert("unpinned_broker_key".to_owned());
    }
    if broker.envelopes_held >= threshold.k {
        refusals.insert(format!(
            "broker_holds_k_envelopes:{}",
            broker.envelopes_held
        ));
    }
    if broker.unlock_factors_held >= threshold.k {
        refusals.insert(format!(
            "broker_holds_k_unlock_factors:{}",
            broker.unlock_factors_held
        ));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrlParts {
    scheme: String,
    netloc: String,
    path: String,
}

fn valid_scheme_prefix(text: &str) -> bool {
    let mut bytes = text.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'.' || byte == b'-')
}

fn url_split(value: &str) -> UrlParts {
    let mut rest = value;
    let mut scheme = String::new();
    if let Some(index) = rest.find(':') {
        let candidate = &rest[..index];
        if valid_scheme_prefix(candidate) {
            scheme = candidate.to_ascii_lowercase();
            rest = &rest[index + 1..];
        }
    }
    let mut netloc = String::new();
    if let Some(after) = rest.strip_prefix("//") {
        match after.find(['/', '?', '#']) {
            None => {
                netloc = after.to_owned();
                rest = "";
            }
            Some(end) => {
                netloc = after[..end].to_owned();
                rest = &after[end..];
            }
        }
    }
    let path = match rest.find(['?', '#']) {
        None => rest.to_owned(),
        Some(end) => rest[..end].to_owned(),
    };
    UrlParts {
        scheme,
        netloc,
        path,
    }
}

fn netloc_brackets_valid(netloc: &str) -> bool {
    let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, host)| host);
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if inside.contains('[') || inside.contains(']') {
            return false;
        }
        after.is_empty()
            || (after.starts_with(':') && !after[1..].contains('[') && !after[1..].contains(']'))
    } else {
        !host_port.contains('[') && !host_port.contains(']')
    }
}

fn secure_endpoint_valid(endpoint: &str, schemes: &[&str]) -> bool {
    let parts = url_split(endpoint);
    if !schemes.contains(&parts.scheme.as_str()) {
        return false;
    }
    if !netloc_brackets_valid(&parts.netloc) {
        return false;
    }
    if parts.scheme == "unix" {
        return parts.netloc.is_empty()
            && parts.path.starts_with('/')
            && parts.path.chars().count() > 1;
    }
    !parts.netloc.is_empty()
}

fn validate_audit_anchor(profile: &ProductionProfile, refusals: &mut BTreeSet<String>) {
    let audit = &profile.audit;
    if audit.sink.is_empty() {
        refusals.insert("audit_sink_missing".to_owned());
    } else if !(audit.sink.starts_with("https://")
        || audit.sink.starts_with("tls://")
        || audit.sink.starts_with("unix://"))
    {
        refusals.insert("audit_sink_insecure".to_owned());
    } else if !secure_endpoint_valid(&audit.sink, &["https", "tls", "unix"]) {
        refusals.insert("audit_sink_invalid".to_owned());
    }
    if !audit.reachable {
        refusals.insert("audit_unreachable".to_owned());
    }
    if !audit.append_only {
        refusals.insert("audit_not_append_only".to_owned());
    }
    if !audit.signed {
        refusals.insert("audit_not_signed".to_owned());
    }
    let anchor = &profile.anchor;
    if anchor.endpoint.is_empty() {
        refusals.insert("anchor_endpoint_missing".to_owned());
    } else if !(anchor.endpoint.starts_with("tls://") || anchor.endpoint.starts_with("https://")) {
        refusals.insert("anchor_endpoint_insecure".to_owned());
    } else if !secure_endpoint_valid(&anchor.endpoint, &["tls", "https"]) {
        refusals.insert("anchor_endpoint_invalid".to_owned());
    }
    if !anchor.reachable {
        refusals.insert("anchor_unreachable".to_owned());
    }
    if !anchor.independent_host {
        refusals.insert("anchor_not_independent".to_owned());
    }
    if anchor.key_id.is_empty() {
        refusals.insert("anchor_key_missing".to_owned());
    }
}

fn is_under(path: &str, root: &str) -> bool {
    let trimmed = root.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

fn insert_set_map(map: &mut BTreeMap<String, BTreeSet<String>>, key: &str, value: &str) {
    map.entry(key.to_owned())
        .or_default()
        .insert(value.to_owned());
}

fn validate_topology(
    profile: &ProductionProfile,
    topology: &Topology,
    broker: &ProfileBrokerConfig,
    deployment: &ProfileDeploymentConfig,
    refusals: &mut BTreeSet<String>,
) {
    let threshold = &profile.threshold;
    if topology.shares.len() as i64 != threshold.n {
        refusals.insert("share_count_mismatch".to_owned());
    }
    let aliases: BTreeMap<&str, &str> = topology
        .domain_aliases
        .iter()
        .map(|(alias, target)| (alias.as_str(), target.as_str()))
        .collect();
    for (alias, target) in &aliases {
        if alias == target {
            refusals.insert(format!("self_domain_alias:{alias}"));
        }
        if aliases.contains_key(target) {
            refusals.insert(format!("chained_domain_alias:{alias}"));
        }
    }
    let provider_ids: BTreeSet<&str> = profile
        .providers
        .iter()
        .map(|provider| provider.id.as_str())
        .collect();
    let mut domain_hosts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut host_domains: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut host_envelopes: BTreeMap<String, i64> = BTreeMap::new();
    let mut host_unlocks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut provider_envelopes: BTreeMap<String, i64> = BTreeMap::new();
    let mut provider_unlocks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut salts: BTreeSet<&str> = BTreeSet::new();
    let mut nonces: BTreeSet<&str> = BTreeSet::new();
    for share in &topology.shares {
        if !provider_ids.contains(share.provider.as_str()) {
            refusals.insert(format!("unknown_provider:{}", share.provider));
        }
        let canonical = aliases
            .get(share.domain.as_str())
            .copied()
            .unwrap_or(share.domain.as_str());
        insert_set_map(&mut domain_hosts, canonical, &share.host);
        insert_set_map(&mut host_domains, &share.host, canonical);
        *host_envelopes.entry(share.host.clone()).or_insert(0) += 1;
        insert_set_map(&mut host_unlocks, &share.host, &share.unlock_factor_id);
        *provider_envelopes
            .entry(share.provider.clone())
            .or_insert(0) += 1;
        insert_set_map(
            &mut provider_unlocks,
            &share.provider,
            &share.unlock_factor_id,
        );
        if !salts.insert(share.envelope.salt.as_str()) {
            refusals.insert(format!("duplicate_salt:{}", share.share_id));
        }
        if !nonces.insert(share.envelope.nonce.as_str()) {
            refusals.insert(format!("duplicate_nonce:{}", share.share_id));
        }
    }
    for (domain, hosts) in &domain_hosts {
        if hosts.len() > 1 {
            refusals.insert(format!("domain_spans_hosts:{domain}"));
        }
    }
    for (host, domains) in &host_domains {
        if domains.len() > 1 {
            refusals.insert(format!("host_shared_between_domains:{host}"));
        }
    }
    let need_domains = threshold.k.max(threshold.min_domains);
    if (domain_hosts.len() as i64) < need_domains {
        refusals.insert(format!(
            "insufficient_domains:{}<{need_domains}",
            domain_hosts.len()
        ));
    }
    if (host_domains.len() as i64) < need_domains {
        refusals.insert(format!(
            "insufficient_hosts:{}<{need_domains}",
            host_domains.len()
        ));
    }
    for (host, count) in &host_envelopes {
        if *count >= threshold.k {
            refusals.insert(format!("host_holds_k_envelopes:{host}"));
        }
    }
    for (host, unlock_ids) in &host_unlocks {
        if unlock_ids.len() as i64 >= threshold.k {
            refusals.insert(format!("host_holds_k_unlock_factors:{host}"));
        }
    }
    for (provider, count) in &provider_envelopes {
        if *count >= threshold.k {
            refusals.insert(format!("provider_holds_k_envelopes:{provider}"));
        }
    }
    for (provider, unlock_ids) in &provider_unlocks {
        if unlock_ids.len() as i64 >= threshold.k {
            refusals.insert(format!("provider_holds_k_unlock_factors:{provider}"));
        }
    }
    if host_domains.contains_key(&broker.host) {
        refusals.insert(format!("broker_on_custodian_host:{}", broker.host));
    }
    if host_domains.contains_key(&profile.anchor.host) {
        refusals.insert(format!("anchor_on_custodian_host:{}", profile.anchor.host));
    }
    if profile.anchor.host == broker.host {
        refusals.insert(format!("anchor_on_broker_host:{}", broker.host));
    }
    for item in &profile.files {
        if !item.private_material {
            continue;
        }
        if !PROFILE_PRIVATE_FILE_MODES.contains(&item.mode.as_str()) {
            refusals.insert(format!("private_file_permissions:{}", item.path));
        }
        if is_under(&item.path, &deployment.project_root) {
            refusals.insert(format!("private_file_in_project_tree:{}", item.path));
        }
    }
}

/// Validates a parsed profile against a parsed topology and optional
/// broker/deployment overrides.
#[must_use]
pub fn validate_production_profile(
    profile: &ProductionProfile,
    topology: &Topology,
    broker: Option<&ProfileBrokerConfig>,
    deployment: Option<&ProfileDeploymentConfig>,
) -> ProductionReport {
    let broker = broker.unwrap_or(&profile.broker);
    let deployment = deployment.unwrap_or(&profile.deployment);
    let mut refusals: BTreeSet<String> = BTreeSet::new();
    let threshold = &profile.threshold;
    if threshold.min_domains < threshold.k {
        refusals.insert("min_domains_below_threshold".to_owned());
    }
    if threshold.min_domains > threshold.n {
        refusals.insert("min_domains_above_n".to_owned());
    }
    validate_providers(profile, &mut refusals);
    validate_broker(broker, threshold, &mut refusals);
    validate_audit_anchor(profile, &mut refusals);
    validate_topology(profile, topology, broker, deployment, &mut refusals);
    if deployment.mode == PROFILE_DIAGNOSTIC_MODE {
        refusals.insert("diagnostic_only".to_owned());
    }
    if deployment.platform != "linux" {
        refusals.insert("unsupported_platform".to_owned());
    }
    let refusals: Vec<String> = refusals.into_iter().collect();
    ProductionReport {
        ok: refusals.is_empty(),
        refusals,
    }
}

/// Validates raw profile and topology JSON values with optional broker and
/// deployment overrides, coercing mappings exactly like the references.
pub fn validate_production_profile_values(
    profile: &Value,
    topology: &Value,
    broker: Option<&Value>,
    deployment: Option<&Value>,
) -> Result<ProductionReport, ProductionPolicyError> {
    let parsed_profile = ProductionProfile::from_value(profile)?;
    let parsed_topology = Topology::from_value(topology)?;
    let parsed_broker = match broker {
        None => parsed_profile.broker.clone(),
        Some(value) => ProfileBrokerConfig::from_value(value)?,
    };
    let parsed_deployment = match deployment {
        None => parsed_profile.deployment.clone(),
        Some(value) => ProfileDeploymentConfig::from_value(value)?,
    };
    Ok(validate_production_profile(
        &parsed_profile,
        &parsed_topology,
        Some(&parsed_broker),
        Some(&parsed_deployment),
    ))
}

/// Refuses with [`ProductionPolicyError`] unless the parsed profile validates.
pub fn assert_production_ready(
    profile: &ProductionProfile,
    topology: &Topology,
    broker: Option<&ProfileBrokerConfig>,
    deployment: Option<&ProfileDeploymentConfig>,
) -> Result<(), ProductionPolicyError> {
    let report = validate_production_profile(profile, topology, broker, deployment);
    if !report.ok {
        return Err(ProductionPolicyError::new(format!(
            "production profile refused: {}",
            report.refusals.join(", ")
        )));
    }
    Ok(())
}

/// Refuses with [`ProductionPolicyError`] unless the raw profile values
/// validate.
pub fn assert_production_ready_values(
    profile: &Value,
    topology: &Value,
    broker: Option<&Value>,
    deployment: Option<&Value>,
) -> Result<(), ProductionPolicyError> {
    let report = validate_production_profile_values(profile, topology, broker, deployment)?;
    if !report.ok {
        return Err(ProductionPolicyError::new(format!(
            "production profile refused: {}",
            report.refusals.join(", ")
        )));
    }
    Ok(())
}

/// Strict JSON load refusal for the profile CLI.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LoadJsonStrictError {
    /// Duplicate keys are reported as a policy refusal with a stable message.
    #[error("{0}")]
    Policy(#[from] ProductionPolicyError),
    /// Other canonical JSON refusals.
    #[error("{0}")]
    Canon(#[from] CanonError),
    /// File-system read failure.
    #[error("{0}")]
    Io(String),
    /// The file is not valid UTF-8.
    #[error("invalid UTF-8 in JSON input")]
    InvalidUtf8,
}

/// Reads a strict canonical JSON object file.
///
/// Duplicate keys are refused with `duplicate JSON key: <key>` to match the
/// other references.
pub fn load_json_strict(path: impl AsRef<Path>) -> Result<Object, LoadJsonStrictError> {
    let raw = std::fs::read(path).map_err(|error| LoadJsonStrictError::Io(error.to_string()))?;
    let text = String::from_utf8(raw).map_err(|_| LoadJsonStrictError::InvalidUtf8)?;
    match loads(&text) {
        Ok(object) => Ok(object),
        Err(error) => {
            if let Some(key) = error.message.strip_prefix("duplicate key: ") {
                return Err(LoadJsonStrictError::Policy(ProductionPolicyError::new(
                    format!("duplicate JSON key: {key}"),
                )));
            }
            Err(LoadJsonStrictError::Canon(error))
        }
    }
}

fn error_payload(message: &str) -> Object {
    let mut map = Object::new();
    map.insert("ok".to_owned(), Value::Bool(false));
    map.insert(
        "refusals".to_owned(),
        Value::Array(vec![Value::Str(format!("input_error:{message}"))]),
    );
    map
}

fn emit(out: &mut dyn Write, payload: &Object, as_json: bool) {
    if as_json {
        if let Ok(data) = dumps(&Value::Object(payload.clone())) {
            let _ = out.write_all(data.as_bytes());
            let _ = out.write_all(b"\n");
        }
        return;
    }
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if ok {
        let _ = out.write_all(b"production profile ready\n");
        return;
    }
    let refusals: Vec<&str> = payload
        .get("refusals")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut line = String::from("production profile refused: ");
    line.push_str(&refusals.join("; "));
    line.push('\n');
    let _ = out.write_all(line.as_bytes());
}

/// Runs the profile CLI against stdout.
#[must_use]
pub fn production_profile_main(argv: &[String]) -> i32 {
    let mut out = std::io::stdout().lock();
    production_profile_main_io(argv, &mut out)
}

/// Runs the profile CLI with an explicit output writer.
///
/// Exit codes: `0` ready, `1` refused report, `2` malformed input/usage.
pub fn production_profile_main_io(argv: &[String], out: &mut dyn Write) -> i32 {
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    let mut as_json = false;
    let mut index = 0usize;
    while index < argv.len() {
        let arg = &argv[index];
        if arg == "--json" {
            as_json = true;
        } else if let Some(name) = arg.strip_prefix("--") {
            index += 1;
            if index >= argv.len() {
                emit(
                    out,
                    &error_payload(&format!("--{name} requires a value")),
                    as_json,
                );
                return 2;
            }
            args.insert(name.to_owned(), argv[index].clone());
        }
        index += 1;
    }
    let profile_path = args
        .get("profile")
        .map(String::as_str)
        .filter(|value| !value.is_empty());
    let topology_path = args
        .get("topology")
        .map(String::as_str)
        .filter(|value| !value.is_empty());
    let (Some(profile_path), Some(topology_path)) = (profile_path, topology_path) else {
        emit(
            out,
            &error_payload("--profile and --topology are required"),
            as_json,
        );
        return 2;
    };
    let profile = match load_json_strict(profile_path) {
        Ok(value) => value,
        Err(error) => {
            emit(out, &error_payload(&error.to_string()), as_json);
            return 2;
        }
    };
    let topology = match load_json_strict(topology_path) {
        Ok(value) => value,
        Err(error) => {
            emit(out, &error_payload(&error.to_string()), as_json);
            return 2;
        }
    };
    let mut broker: Option<Value> = None;
    if let Some(path) = args.get("broker").filter(|value| !value.is_empty()) {
        match load_json_strict(path) {
            Ok(value) => broker = Some(Value::Object(value)),
            Err(error) => {
                emit(out, &error_payload(&error.to_string()), as_json);
                return 2;
            }
        }
    }
    let mut deployment: Option<Value> = None;
    if let Some(path) = args.get("deployment").filter(|value| !value.is_empty()) {
        match load_json_strict(path) {
            Ok(value) => deployment = Some(Value::Object(value)),
            Err(error) => {
                emit(out, &error_payload(&error.to_string()), as_json);
                return 2;
            }
        }
    }
    let report = match validate_production_profile_values(
        &Value::Object(profile),
        &Value::Object(topology),
        broker.as_ref(),
        deployment.as_ref(),
    ) {
        Ok(report) => report,
        Err(error) => {
            emit(out, &error_payload(&error.message), as_json);
            return 2;
        }
    };
    let payload = report.to_dict();
    emit(out, &payload, as_json);
    if report.ok {
        0
    } else {
        1
    }
}
