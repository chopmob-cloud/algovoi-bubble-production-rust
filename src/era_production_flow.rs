// SPDX-License-Identifier: Apache-2.0
//! Complete ERA production flow ported from `era_production_flow.go` and the
//! Python reference `era_production_flow.py`.
//!
//! The flow exercises every overlay primitive through the pinned core
//! primitives: profile validation, root splitting/custody, era keys and KDF
//! binding, legacy vault sealing, amphibious quorum, surfacing quarantine,
//! germline rotation, domain separation, shredding, and optional terminal
//! custodian destruction.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::amphibious_quorum::{
    create_request, evaluate_quorum, register_approver, sign_approval, Approver, ApproverRegistry,
    QuorumOptions,
};
use crate::core::bubble_life;
use crate::core::bubble_life::LIFE_MAX_EPOCH;
use crate::core::bytes::{bytes_to_hex, concat_bytes, random_bytes};
use crate::core::canon::{Object, Value};
use crate::core::era_custody::{
    reconstruct_root, split_root, with_custody, CustodyError, SplitRootResult,
};
use crate::core::era_destroy::{EraDestroyCustodian, STATUS_DESTROYED};
use crate::core::era_kdf::{self, sha256_hex};
use crate::core::era_verify::{shred_era, verify_seal, VerifyError, ERA_VERIFY_FORMAT};
use crate::era_vault::{
    open_with_shares, seal_with_shares, vault_key_from_shares, EraVaultError, TerminalEraVault,
    VAULT_WINDOW,
};
use crate::germline_soma::{
    apply_rotation, approve_rotation, create_germline, create_soma, create_soma_root,
    GermlineSomaError, SomaOptions, SomaState,
};
use crate::helpers::contains_string;
use crate::production_common::HybridKeyPair;
use crate::production_profile::{
    validate_production_profile, ProductionPolicyError, ProductionProfile, ProfileEnvelope,
    ProfileShare, Topology, TOPOLOGY_SCHEMA,
};
use crate::surfacing::{
    make_surfacing_record, register_custodian, Custodian, CustodianRegistry, SurfacingAnchor,
    SurfacingError, SurfacingMonitor, SurfacingReport,
};

/// Flow error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct EraFlowError {
    /// Human-readable refusal message.
    pub message: String,
}

impl EraFlowError {
    /// Constructs a flow refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// One named flow check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraFlowCheck {
    /// Check name.
    pub name: String,
    /// Whether the check passed.
    pub ok: bool,
}

/// Complete ERA production flow report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraFlowReport {
    /// True only when every check passed.
    pub ok: bool,
    /// Named checks in execution order.
    pub checks: Vec<EraFlowCheck>,
    /// Initial soma generation.
    pub initial_generation: i64,
    /// Rotated soma generation.
    pub rotated_generation: i64,
    /// Initial era.
    pub initial_era: i64,
    /// Rotated era.
    pub rotated_era: i64,
    /// Profile threshold.
    pub threshold: i64,
    /// Profile share count.
    pub shares: i64,
    /// Profile refusal list (empty on a complete flow).
    pub profile_refusals: Vec<String>,
}

impl EraFlowReport {
    /// Returns the fixture-compatible mapping shape.
    #[must_use]
    pub fn to_dict(&self) -> Object {
        let mut map = Object::new();
        map.insert("ok".to_owned(), Value::Bool(self.ok));
        map.insert(
            "checks".to_owned(),
            Value::Array(
                self.checks
                    .iter()
                    .map(|check| {
                        let mut item = Object::new();
                        item.insert("name".to_owned(), Value::Str(check.name.clone()));
                        item.insert("ok".to_owned(), Value::Bool(check.ok));
                        Value::Object(item)
                    })
                    .collect(),
            ),
        );
        map.insert(
            "initial_generation".to_owned(),
            Value::Int(self.initial_generation),
        );
        map.insert(
            "rotated_generation".to_owned(),
            Value::Int(self.rotated_generation),
        );
        map.insert("initial_era".to_owned(), Value::Int(self.initial_era));
        map.insert("rotated_era".to_owned(), Value::Int(self.rotated_era));
        map.insert("threshold".to_owned(), Value::Int(self.threshold));
        map.insert("shares".to_owned(), Value::Int(self.shares));
        map.insert(
            "profile_refusals".to_owned(),
            Value::Array(
                self.profile_refusals
                    .iter()
                    .cloned()
                    .map(Value::Str)
                    .collect(),
            ),
        );
        map
    }
}

/// Returns the fixture-compatible report mapping.
#[must_use]
pub fn era_flow_report_to_dict(report: &EraFlowReport) -> Object {
    report.to_dict()
}

/// Flow options.
#[derive(Clone, Default)]
pub struct EraFlowOptions {
    /// Optional habitat; defaults to `b"flow-habitat"` when absent.
    pub habitat: Option<Vec<u8>>,
    /// Optional payload; defaults to the reference flow payload when absent.
    pub payload: Option<Vec<u8>>,
    /// Optional era; defaults to 1 when absent.
    pub era: Option<i64>,
    /// Optional terminal custodial store used to add the terminal checks.
    pub terminal_custodian: Option<Arc<dyn EraDestroyCustodian>>,
}

impl fmt::Debug for EraFlowOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EraFlowOptions")
            .field("habitat", &self.habitat)
            .field("payload", &self.payload)
            .field("era", &self.era)
            .field("terminal_custodian", &self.terminal_custodian.is_some())
            .finish()
    }
}

/// Profile source accepted by [`run_era_flow`].
pub trait EraFlowProfile {
    /// Parses a profile, mapping policy refusals into the flow taxonomy.
    fn parse_for_flow(&self) -> Result<ProductionProfile, EraFlowError>;
}

impl EraFlowProfile for Value {
    fn parse_for_flow(&self) -> Result<ProductionProfile, EraFlowError> {
        ProductionProfile::from_value(self).map_err(|error: ProductionPolicyError| {
            EraFlowError::new(format!("production profile refused: {}", error.message))
        })
    }
}

impl EraFlowProfile for Object {
    fn parse_for_flow(&self) -> Result<ProductionProfile, EraFlowError> {
        ProductionProfile::from_mapping(self).map_err(|error: ProductionPolicyError| {
            EraFlowError::new(format!("production profile refused: {}", error.message))
        })
    }
}

impl EraFlowProfile for ProductionProfile {
    fn parse_for_flow(&self) -> Result<ProductionProfile, EraFlowError> {
        Ok(self.clone())
    }
}

struct TempVault {
    path: PathBuf,
}

impl TempVault {
    fn new(prefix: &str) -> Result<Self, EraFlowError> {
        let random = random_bytes(8)
            .map_err(|_| EraFlowError::new("temporary vault random source failed"))?;
        let mut path = std::env::temp_dir();
        path.push(format!(
            "{prefix}{}-{}",
            std::process::id(),
            bytes_to_hex(&random)
        ));
        fs::create_dir_all(&path)
            .map_err(|error| EraFlowError::new(format!("create flow vault: {error}")))?;
        Ok(Self { path })
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn push_check(checks: &mut Vec<EraFlowCheck>, name: &str, ok: bool) {
    checks.push(EraFlowCheck {
        name: name.to_owned(),
        ok,
    });
}

fn build_topology(
    profile: &ProductionProfile,
    split: &SplitRootResult,
) -> Result<Topology, EraFlowError> {
    if profile.providers.is_empty() {
        return Err(EraFlowError::new(
            "production profile refused: providers must be a non-empty bounded list",
        ));
    }
    let count = usize::try_from(profile.threshold.n)
        .map_err(|_| EraFlowError::new("invalid share count"))?;
    let mut shares = Vec::with_capacity(count);
    for index in 0..count {
        let commitment = split.commitments.get(index).cloned().unwrap_or_default();
        let salt = sha256_hex(format!("flow-salt-{index}-{commitment}").as_bytes());
        let nonce_digest = sha256_hex(format!("flow-nonce-{index}-{commitment}").as_bytes());
        let nonce = nonce_digest[..24].to_owned();
        shares.push(ProfileShare {
            share_id: format!("s{}", index + 1),
            custodian_id: format!("c{}", index + 1),
            domain: format!("d{}", index + 1),
            host: format!("h{}", index + 1),
            provider: profile.providers[index % profile.providers.len()]
                .id
                .clone(),
            unlock_factor_id: format!("u{}", index + 1),
            envelope: ProfileEnvelope {
                version: 1,
                kdf: "argon2id".to_owned(),
                kdf_floor: 19,
                kdf_ceiling: 21,
                salt,
                nonce,
            },
        });
    }
    Ok(Topology {
        schema: TOPOLOGY_SCHEMA.to_owned(),
        version: 1,
        domain_aliases: Vec::new(),
        shares,
    })
}

fn flow_anchor(digest: &str) -> Result<Value, String> {
    let mut map = Object::new();
    map.insert("anchor_id".to_owned(), Value::Str("flow-anchor".to_owned()));
    map.insert("digest".to_owned(), Value::Str(digest.to_owned()));
    Ok(Value::Object(map))
}

fn submit_flow_record(
    monitor: &SurfacingMonitor,
    record: &Value,
) -> Result<String, SurfacingError> {
    let anchor_fn: &dyn Fn(&str) -> Result<Value, String> = &flow_anchor;
    let anchor = SurfacingAnchor::Callable(anchor_fn);
    monitor.submit(record, Some(&anchor))
}

struct QuorumResult {
    positive_ok: bool,
    phases_bind: bool,
    registry_len: usize,
}

fn flow_quorum(
    action_digest: &str,
    era: i64,
    threshold: i64,
    count: i64,
    request_id: &str,
    nonce: &str,
) -> Result<QuorumResult, EraFlowError> {
    let count = usize::try_from(count).map_err(|_| EraFlowError::new("invalid approver count"))?;
    let mut entries: Vec<(Approver, HybridKeyPair)> = Vec::with_capacity(count);
    for index in 0..count {
        let phase = if index % 2 == 0 { "water" } else { "air" };
        let (approver, keypair) = register_approver(
            &format!("ap{}", index + 1),
            &format!("d{}", index + 1),
            phase,
        )
        .map_err(|error| EraFlowError::new(error.message))?;
        entries.push((approver, keypair));
    }
    let mut registry = BTreeMap::new();
    for (approver, _) in &entries {
        registry.insert(approver.approver_id.clone(), approver.clone());
    }
    let request = create_request(request_id, action_digest, era, nonce)
        .map_err(|error| EraFlowError::new(error.message))?;
    let request_value = Value::Object(request.clone());
    let mut approvals = Vec::with_capacity(entries.len());
    for (approver, keypair) in &entries {
        let signed = sign_approval(approver, keypair, &request_value)
            .map_err(|error| EraFlowError::new(error.message))?;
        approvals.push(Value::Object(signed));
    }
    let positive = evaluate_quorum(
        &request_value,
        &Value::Array(approvals),
        &ApproverRegistry::Map(registry.clone()),
        &QuorumOptions {
            threshold,
            min_domains: Some(threshold),
            required_phases: None,
        },
    )
    .map_err(|error| EraFlowError::new(error.message))?;
    let water: Vec<(Approver, HybridKeyPair)> = entries
        .iter()
        .filter(|(approver, _)| approver.phase == "water")
        .cloned()
        .collect();
    let mut water_registry = BTreeMap::new();
    for (approver, _) in &water {
        water_registry.insert(approver.approver_id.clone(), approver.clone());
    }
    let mut water_approvals = Vec::with_capacity(water.len());
    for (approver, keypair) in &water {
        let signed = sign_approval(approver, keypair, &request_value)
            .map_err(|error| EraFlowError::new(error.message))?;
        water_approvals.push(Value::Object(signed));
    }
    let negative = evaluate_quorum(
        &request_value,
        &Value::Array(water_approvals),
        &ApproverRegistry::Map(water_registry),
        &QuorumOptions {
            threshold: 1,
            min_domains: Some(1),
            required_phases: None,
        },
    )
    .map_err(|error| EraFlowError::new(error.message))?;
    let phases_bind = !negative.ok && contains_string(&negative.reasons, "missing_phase:air");
    Ok(QuorumResult {
        positive_ok: positive.ok,
        phases_bind,
        registry_len: registry.len(),
    })
}

struct CustodianEntry {
    custodian: Custodian,
    keypair: HybridKeyPair,
}

fn flow_custodians(commitments: &[String]) -> Result<Vec<CustodianEntry>, EraFlowError> {
    let mut entries = Vec::with_capacity(commitments.len());
    for (index, commitment) in commitments.iter().enumerate() {
        let (custodian, keypair) = register_custodian(
            &format!("c{}", index + 1),
            &format!("d{}", index + 1),
            commitment,
        )
        .map_err(|error| EraFlowError::new(error.message))?;
        entries.push(CustodianEntry { custodian, keypair });
    }
    Ok(entries)
}

fn all_custodians_map(entries: &[CustodianEntry]) -> BTreeMap<String, Custodian> {
    entries
        .iter()
        .map(|entry| {
            (
                entry.custodian.custodian_id.clone(),
                entry.custodian.clone(),
            )
        })
        .collect()
}

fn flow_surface(entries: &[CustodianEntry], era: i64) -> Result<SurfacingReport, EraFlowError> {
    let registry = CustodianRegistry::Map(all_custodians_map(entries));
    let monitor =
        SurfacingMonitor::new(&registry, true).map_err(|error| EraFlowError::new(error.message))?;
    for entry in entries {
        let record = make_surfacing_record(&entry.custodian, &entry.keypair, era, 1)
            .map_err(|error| EraFlowError::new(error.message))?;
        submit_flow_record(&monitor, &Value::Object(record))
            .map_err(|error| EraFlowError::new(error.message))?;
    }
    monitor
        .evaluate(era)
        .map_err(|error| EraFlowError::new(error.message))
}

fn flow_raises_life_or_vault(result: Result<Vec<u8>, EraVaultError>) -> bool {
    result.is_err()
}

fn flow_raises_rotation(result: Result<SomaState, GermlineSomaError>) -> bool {
    matches!(result, Err(GermlineSomaError::Rotation(_)))
}

fn wrap_terminal_flow(error: EraVaultError) -> EraFlowError {
    EraFlowError::new(format!("terminal era flow refused: {}", error.message))
}

fn flow_err_from_display(error: impl fmt::Display) -> EraFlowError {
    EraFlowError::new(error.to_string())
}

/// Runs the complete ERA production flow and returns a named check report.
pub fn run_era_flow<P: EraFlowProfile + ?Sized>(
    profile: &P,
    options: Option<&EraFlowOptions>,
) -> Result<EraFlowReport, EraFlowError> {
    let habitat = options
        .and_then(|opts| opts.habitat.clone())
        .unwrap_or_else(|| b"flow-habitat".to_vec());
    let payload = options
        .and_then(|opts| opts.payload.clone())
        .unwrap_or_else(|| b"complete ERA production flow payload".to_vec());
    let era = options.and_then(|opts| opts.era).unwrap_or(1);
    let terminal_custodian = options.and_then(|opts| opts.terminal_custodian.clone());
    if habitat.is_empty() {
        return Err(EraFlowError::new("habitat must be non-empty bytes"));
    }
    if payload.is_empty() {
        return Err(EraFlowError::new("payload must be non-empty bytes"));
    }
    let parsed = profile.parse_for_flow()?;
    let k_i64 = parsed.threshold.k;
    let n_i64 = parsed.threshold.n;
    if k_i64 < 2 || n_i64 < 2 {
        return Err(EraFlowError::new(
            "complete flow requires threshold and share count >= 2",
        ));
    }
    if parsed.providers.is_empty() {
        return Err(EraFlowError::new(
            "production profile refused: providers must be a non-empty bounded list",
        ));
    }
    if era < 1 {
        return Err(EraFlowError::new("era must be an integer >= 1"));
    }
    if era > LIFE_MAX_EPOCH {
        return Err(EraFlowError::new(format!(
            "era exceeds supported maximum {LIFE_MAX_EPOCH}"
        )));
    }
    let k = usize::try_from(k_i64).map_err(|_| EraFlowError::new("invalid threshold"))?;
    let n = usize::try_from(n_i64).map_err(|_| EraFlowError::new("invalid share count"))?;

    let mut checks: Vec<EraFlowCheck> = Vec::with_capacity(26);

    let germline = create_germline(None).map_err(flow_err_from_display)?;
    let soma = create_soma(Some(&SomaOptions {
        root: None,
        generation: None,
        era: Some(era),
    }))
    .map_err(flow_err_from_display)?;
    let soma_root = soma.root();
    let split = split_root(&soma_root, k_i64, n_i64).map_err(flow_err_from_display)?;
    let topology = build_topology(&parsed, &split)?;
    let profile_report = validate_production_profile(&parsed, &topology, None, None);
    push_check(&mut checks, "production_profile_ready", profile_report.ok);
    if !profile_report.ok {
        return Err(EraFlowError::new(format!(
            "production profile refused: {}",
            profile_report.refusals.join(", ")
        )));
    }

    let split_matches = split.k == k
        && split.n == n
        && split.shards.len() == n
        && split.commitments.len() == n
        && split.metadata.k == k
        && split.metadata.n == n
        && split.metadata.root_commitment == split.root_commitment;
    push_check(&mut checks, "root_split_matches_metadata", split_matches);

    let below_threshold_refused = matches!(
        reconstruct_root(&split.shards[..k - 1], &split.metadata),
        Err(CustodyError::Validation(_))
    );
    push_check(
        &mut checks,
        "below_threshold_refused",
        below_threshold_refused,
    );

    let mut tampered_shards: Vec<Vec<u8>> = Vec::with_capacity(k);
    let mut tampered = split.shards[0].clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 1;
    } else {
        tampered.push(1);
    }
    tampered_shards.push(tampered);
    tampered_shards.extend_from_slice(&split.shards[1..k]);
    let tampered_refused = matches!(
        reconstruct_root(&tampered_shards, &split.metadata),
        Err(CustodyError::Validation(_))
    );
    push_check(&mut checks, "tampered_shard_refused", tampered_refused);

    let reconstructed =
        reconstruct_root(&split.shards[..k], &split.metadata).map_err(flow_err_from_display)?;
    push_check(
        &mut checks,
        "reconstruct_matches_soma_root",
        reconstructed == soma_root,
    );

    let soma_era_key = soma.era_key_at(era).map_err(flow_err_from_display)?;
    let life_key = bubble_life::key_at(&soma_root, era).map_err(flow_err_from_display)?;
    let habitat_digest = Sha256::digest(&habitat).to_vec();
    let ct_digest = Sha256::digest(b"flow-ct").to_vec();
    with_custody(&split.shards[..k], split.metadata.clone(), |custody| {
        let era_key = custody.key_at(era)?;
        let key_ok = era_key == soma_era_key && era_key == life_key;
        push_check(&mut checks, "era_key_matches_soma_and_bubble_life", key_ok);
        let suite_id = "bubble-production-flow-v1";
        let purpose = "era";
        let derived =
            custody.derive_era_key(suite_id, era, &habitat_digest, &ct_digest, purpose)?;
        let expected_derived = era_kdf::derive_era_key(
            &soma_root,
            suite_id,
            era,
            &habitat_digest,
            &ct_digest,
            purpose,
        )?;
        let other_habitat = Sha256::digest(b"other-habitat").to_vec();
        let other_ct = Sha256::digest(b"other-ct").to_vec();
        let altered_ok =
            custody.derive_era_key("other-suite", era, &habitat_digest, &ct_digest, purpose)?
                != derived
                && custody.derive_era_key(
                    suite_id,
                    era + 1,
                    &habitat_digest,
                    &ct_digest,
                    purpose,
                )? != derived
                && custody.derive_era_key(suite_id, era, &other_habitat, &ct_digest, purpose)?
                    != derived
                && custody.derive_era_key(suite_id, era, &habitat_digest, &other_ct, purpose)?
                    != derived
                && custody.derive_era_key(
                    suite_id,
                    era,
                    &habitat_digest,
                    &ct_digest,
                    "other-purpose",
                )? != derived;
        push_check(
            &mut checks,
            "era_kdf_fields_bound",
            derived == expected_derived && altered_ok,
        );
        Ok(())
    })
    .map_err(flow_err_from_display)?;

    let vault_dir = TempVault::new("bubble-era-flow-vault-")?;
    let sealed = seal_with_shares(
        &payload,
        &vault_dir.path_str(),
        &split.shards[..k],
        &split.metadata,
        era,
        &habitat,
    )
    .map_err(flow_err_from_display)?;
    let opened = open_with_shares(
        &sealed,
        &vault_dir.path_str(),
        &split.shards[..k],
        &split.metadata,
        era,
        &habitat,
    )
    .map_err(flow_err_from_display)?;
    push_check(&mut checks, "era_seal_open_round_trip", opened == payload);
    let wrong_era_refused = flow_raises_life_or_vault(open_with_shares(
        &sealed,
        &vault_dir.path_str(),
        &split.shards[..k],
        &split.metadata,
        era + 1,
        &habitat,
    ));
    let wrong_habitat_refused = flow_raises_life_or_vault(open_with_shares(
        &sealed,
        &vault_dir.path_str(),
        &split.shards[..k],
        &split.metadata,
        era,
        b"wrong-habitat",
    ));
    push_check(
        &mut checks,
        "wrong_era_and_habitat_refused",
        wrong_era_refused && wrong_habitat_refused,
    );
    let other_root = create_soma_root().map_err(flow_err_from_display)?;
    let other_split = split_root(&other_root, k_i64, n_i64).map_err(flow_err_from_display)?;
    let cross_root_refused = flow_raises_life_or_vault(open_with_shares(
        &sealed,
        &vault_dir.path_str(),
        &other_split.shards[..k],
        &other_split.metadata,
        era,
        &habitat,
    ));
    push_check(&mut checks, "cross_root_open_refused", cross_root_refused);

    let payload_digest = sha256_hex(&payload);
    let quorum = flow_quorum(
        &payload_digest,
        era,
        k_i64,
        n_i64,
        "flow-action",
        "flow-action-nonce",
    )?;
    if !(quorum.positive_ok && quorum.phases_bind) {
        return Err(EraFlowError::new("action quorum refused"));
    }
    push_check(
        &mut checks,
        "quorum_requires_both_phases",
        quorum.positive_ok && quorum.phases_bind && quorum.registry_len == n,
    );

    let entries = flow_custodians(&split.commitments)?;
    let surfacing_report = flow_surface(&entries, era)?;
    push_check(
        &mut checks,
        "surfacing_complete_for_era",
        surfacing_report.ok && surfacing_report.missing.is_empty(),
    );
    let partial_registry = CustodianRegistry::Map(all_custodians_map(&entries));
    let partial_monitor =
        SurfacingMonitor::new(&partial_registry, true).map_err(flow_err_from_display)?;
    for entry in &entries[..entries.len() - 1] {
        let record = make_surfacing_record(&entry.custodian, &entry.keypair, era, 1)
            .map_err(flow_err_from_display)?;
        submit_flow_record(&partial_monitor, &Value::Object(record))
            .map_err(flow_err_from_display)?;
    }
    let partial_report = partial_monitor
        .evaluate(era)
        .map_err(flow_err_from_display)?;
    let expected_missing = format!("d{n}");
    let parallel_ok = !partial_report.ok
        && partial_report.missing == vec![expected_missing]
        && partial_report.quarantined == partial_report.missing
        && partial_report.requires_rotation
        && !partial_report.shares_destroyed
        && partial_report.destruction_independent;
    push_check(
        &mut checks,
        "missing_surfacing_quarantines_without_destroying",
        parallel_ok,
    );

    let new_root = create_soma_root().map_err(flow_err_from_display)?;
    let approval = approve_rotation(&germline, &soma, &new_root, "complete flow rotation")
        .map_err(flow_err_from_display)?;
    let rotation_digest = sha256_hex(&concat_bytes(&[b"rotation:", &new_root]));
    let rotation_quorum = flow_quorum(
        &rotation_digest,
        soma.era,
        k_i64,
        n_i64,
        "flow-rotation",
        "flow-rotation-nonce",
    )?;
    if !(rotation_quorum.positive_ok && rotation_quorum.phases_bind) {
        return Err(EraFlowError::new("rotation quorum refused"));
    }
    push_check(
        &mut checks,
        "rotation_requires_quorum",
        rotation_quorum.positive_ok && rotation_quorum.phases_bind,
    );
    let approval_value = Value::Object(approval.clone());
    let wrong_root_refused = flow_raises_rotation(apply_rotation(
        &soma,
        &approval_value,
        &create_soma_root().map_err(flow_err_from_display)?,
        germline.public(),
        None,
    ));
    let wrong_germline = create_germline(None).map_err(flow_err_from_display)?;
    let wrong_germline_refused = flow_raises_rotation(apply_rotation(
        &soma,
        &approval_value,
        &new_root,
        wrong_germline.public(),
        None,
    ));
    push_check(
        &mut checks,
        "rotation_approved_by_germline",
        wrong_root_refused && wrong_germline_refused,
    );
    let rotated = apply_rotation(&soma, &approval_value, &new_root, germline.public(), None)
        .map_err(|error| flow_err_from_display(error.message().to_owned()))?;
    let rotated_era_key = rotated
        .era_key_at(rotated.era)
        .map_err(flow_err_from_display)?;
    let rotated_root = rotated.root();
    let rotated_life_key =
        bubble_life::key_at(&rotated_root, rotated.era).map_err(flow_err_from_display)?;
    push_check(
        &mut checks,
        "rotation_advances_lineage",
        rotated.generation == soma.generation + 1
            && rotated.era == soma.era + 1
            && rotated.commitment() != soma.commitment()
            && rotated_era_key == rotated_life_key,
    );

    let rotated_split = split_root(&rotated_root, k_i64, n_i64).map_err(flow_err_from_display)?;
    let rotated_vault_dir = TempVault::new("bubble-era-flow-rotated-vault-")?;
    let rotated_topology = build_topology(&parsed, &rotated_split)?;
    let rotated_profile_report =
        validate_production_profile(&parsed, &rotated_topology, None, None);
    push_check(
        &mut checks,
        "production_profile_ready_after_rotation",
        rotated_profile_report.ok,
    );
    let rotated_entries = flow_custodians(&rotated_split.commitments)?;
    let rotated_surfacing = flow_surface(&rotated_entries, rotated.era)?;
    let rotated_payload = concat_bytes(&[&payload, b"|rotated"]);
    let rotated_blob = seal_with_shares(
        &rotated_payload,
        &rotated_vault_dir.path_str(),
        &rotated_split.shards[..k],
        &rotated_split.metadata,
        rotated.era,
        &habitat,
    )
    .map_err(flow_err_from_display)?;
    let rotated_open = open_with_shares(
        &rotated_blob,
        &rotated_vault_dir.path_str(),
        &rotated_split.shards[..k],
        &rotated_split.metadata,
        rotated.era,
        &habitat,
    )
    .map_err(flow_err_from_display)?;
    push_check(
        &mut checks,
        "rotated_split_and_seal_round_trip",
        rotated_surfacing.ok
            && rotated_open == rotated_payload
            && rotated_split.root_commitment != split.root_commitment,
    );
    let old_opens_new = flow_raises_life_or_vault(open_with_shares(
        &rotated_blob,
        &rotated_vault_dir.path_str(),
        &split.shards[..k],
        &split.metadata,
        rotated.era,
        &habitat,
    ));
    let new_opens_old = flow_raises_life_or_vault(open_with_shares(
        &sealed,
        &vault_dir.path_str(),
        &rotated_split.shards[..k],
        &rotated_split.metadata,
        era,
        &habitat,
    ));
    let old_opens_old = open_with_shares(
        &sealed,
        &vault_dir.path_str(),
        &split.shards[..k],
        &split.metadata,
        era,
        &habitat,
    )
    .map_err(flow_err_from_display)?
        == payload;
    push_check(
        &mut checks,
        "old_and_new_roots_are_domain_separated",
        old_opens_new && new_opens_old,
    );
    push_check(&mut checks, "old_ciphertext_old_root_limit", old_opens_old);

    let rotated_payload_digest = sha256_hex(&rotated_payload);
    let rotated_quorum = flow_quorum(
        &rotated_payload_digest,
        rotated.era,
        k_i64,
        n_i64,
        "flow-action-rotated",
        "flow-action-rotated-nonce",
    )?;
    push_check(
        &mut checks,
        "rotated_era_quorum_ok",
        rotated_quorum.positive_ok,
    );

    let vault_key = vault_key_from_shares(
        &rotated_split.shards[..k],
        &rotated_split.metadata,
        &habitat,
    )
    .map_err(flow_err_from_display)?;
    let mut record = Object::new();
    record.insert(
        "format".to_owned(),
        Value::Str(ERA_VERIFY_FORMAT.to_owned()),
    );
    record.insert("era".to_owned(), Value::Int(rotated.era));
    record.insert("epoch".to_owned(), Value::Int(rotated.era));
    record.insert("habitat".to_owned(), Value::Str(bytes_to_hex(&habitat)));
    record.insert(
        "blob".to_owned(),
        Value::Str(STANDARD.encode(&rotated_blob)),
    );
    record.insert(
        "plaintext_sha256".to_owned(),
        Value::Str(rotated_payload_digest.clone()),
    );
    let before = verify_seal(
        &record,
        &rotated_vault_dir.path_str(),
        Some(&vault_key),
        VAULT_WINDOW,
    )
    .map_err(|error: VerifyError| flow_err_from_display(error))?;
    let destroyed = shred_era(
        &rotated_vault_dir.path_str(),
        rotated.era,
        Some(&vault_key),
        VAULT_WINDOW,
    )
    .map_err(|error: VerifyError| flow_err_from_display(error))?;
    let after = verify_seal(
        &record,
        &rotated_vault_dir.path_str(),
        Some(&vault_key),
        VAULT_WINDOW,
    )
    .map_err(|error: VerifyError| flow_err_from_display(error))?;
    let era_u64 = u64::try_from(rotated.era).unwrap_or(u64::MAX);
    push_check(
        &mut checks,
        "era_store_shred_refuses_open",
        before.status == "OPENED"
            && destroyed.contains(&era_u64)
            && after.status == "REFUSED"
            && after.reason.to_lowercase().contains("destroyed"),
    );
    let after_shred_refused = flow_raises_life_or_vault(open_with_shares(
        &rotated_blob,
        &rotated_vault_dir.path_str(),
        &rotated_split.shards[..k],
        &rotated_split.metadata,
        rotated.era,
        &habitat,
    ));
    push_check(
        &mut checks,
        "shred_removes_store_copy_and_shares_cannot_rederive",
        after_shred_refused,
    );

    if let Some(custodian) = terminal_custodian {
        let terminal_dir = TempVault::new("bubble-era-flow-terminal-vault-")?;
        let terminal_vault = TerminalEraVault::new(
            &terminal_dir.path_str(),
            custodian.clone(),
            Some(VAULT_WINDOW),
        )
        .map_err(wrap_terminal_flow)?;
        let terminal_blob = terminal_vault
            .seal(&rotated_payload, rotated.era, &habitat, None)
            .map_err(wrap_terminal_flow)?;
        let terminal_opened = terminal_vault
            .open(&terminal_blob, rotated.era, &habitat, None)
            .map_err(wrap_terminal_flow)?;
        push_check(
            &mut checks,
            "terminal_era_custodian_round_trip",
            terminal_opened == rotated_payload,
        );
        let index_path = terminal_dir.path.join("index.json");
        let index_backup = fs::read(&index_path)
            .map_err(|error| EraFlowError::new(format!("read terminal index: {error}")))?;
        let destroyed_terminal = terminal_vault
            .destroy(rotated.era)
            .map_err(wrap_terminal_flow)?;
        let refused_after_destroy = terminal_vault
            .open(&terminal_blob, rotated.era, &habitat, None)
            .is_err();
        let second_destroy = terminal_vault
            .destroy(rotated.era)
            .map_err(wrap_terminal_flow)?;
        push_check(
            &mut checks,
            "terminal_era_destroy_refused",
            destroyed_terminal && !second_destroy && refused_after_destroy,
        );
        fs::write(&index_path, &index_backup)
            .map_err(|error| EraFlowError::new(format!("restore terminal index: {error}")))?;
        let restored_terminal = TerminalEraVault::new(
            &terminal_dir.path_str(),
            custodian.clone(),
            Some(VAULT_WINDOW),
        )
        .map_err(wrap_terminal_flow)?;
        let restored_open_refused = restored_terminal
            .open(&terminal_blob, rotated.era, &habitat, None)
            .is_err();
        let restored_status = restored_terminal
            .status(rotated.era)
            .map_err(wrap_terminal_flow)?;
        push_check(
            &mut checks,
            "terminal_era_backup_cannot_resurrect",
            restored_open_refused && restored_status == STATUS_DESTROYED,
        );
    }

    let ok = checks.iter().all(|check| check.ok);
    Ok(EraFlowReport {
        ok,
        checks,
        initial_generation: soma.generation,
        rotated_generation: rotated.generation,
        initial_era: era,
        rotated_era: rotated.era,
        threshold: k_i64,
        shares: n_i64,
        profile_refusals: Vec::new(),
    })
}

fn assert_flow_failed(names: &[String]) -> EraFlowError {
    let detail = if names.is_empty() {
        "not ok".to_owned()
    } else {
        names.join(", ")
    };
    EraFlowError::new(format!("ERA production flow refused: {detail}"))
}

/// Asserts that a typed flow report is ok.
pub fn assert_era_flow(report: &EraFlowReport) -> Result<(), EraFlowError> {
    if report.ok {
        return Ok(());
    }
    let failed: Vec<String> = report
        .checks
        .iter()
        .filter(|check| !check.ok)
        .map(|check| check.name.clone())
        .collect();
    Err(assert_flow_failed(&failed))
}

/// Asserts that an untyped flow report mapping is ok, failing closed.
pub fn assert_era_flow_value(report: &Value) -> Result<(), EraFlowError> {
    let Some(map) = report.as_object() else {
        return Err(EraFlowError::new(
            "ERA production flow refused: invalid report",
        ));
    };
    let Some(ok) = map.get("ok").and_then(Value::as_bool) else {
        return Err(EraFlowError::new(
            "ERA production flow refused: invalid report",
        ));
    };
    let Some(checks) = map.get("checks").and_then(Value::as_array) else {
        return Err(EraFlowError::new(
            "ERA production flow refused: invalid report",
        ));
    };
    if ok {
        return Ok(());
    }
    let mut failed = Vec::new();
    for check in checks {
        let Some(check_map) = check.as_object() else {
            continue;
        };
        let check_ok = check_map
            .get("ok")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !check_ok {
            let name = check_map.get("name").and_then(Value::as_str).unwrap_or("");
            failed.push(name.to_owned());
        }
    }
    Err(assert_flow_failed(&failed))
}
