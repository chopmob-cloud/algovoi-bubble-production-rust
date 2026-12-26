// SPDX-License-Identifier: Apache-2.0
//! Resumable rotation re-seal with verify-before-retire, ported from
//! `rotation.go` (the validated 0.1.2 baseline) with `rotation.ts` consulted
//! where behaviour differs.
//!
//! Persisted state holds plans, commitments and ciphertexts, never root
//! material. Old shares are retired logically, not physically destroyed. The
//! expected item set and the re-sealed item table are authenticated together
//! by an HMAC keyed from the new shards; legacy states without the MAC are
//! refused rather than migrated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::bytes::{bytes_to_hex, hex_to_bytes, random_bytes};
use crate::core::canon::{loads, Object, Value};
use crate::core::era_custody::{
    reconstruct_root, validate_metadata_object, CustodyMetadata, RootCustody,
};
use crate::era_vault::{open_with_shares, seal_with_shares};
use crate::germline_soma::{
    apply_rotation, approval_digest, approve_rotation, verify_veto, GermlineAuthority, SomaState,
    VetoVerifyOptions,
};
use crate::production_common::{
    sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey, SignOptions,
    SignedStatement, VerifyOptions, PRODUCTION_SUITE,
};
use crate::write_all::write_all_sync;

/// Persisted rotation state schema.
pub const ROTATION_STATE_SCHEMA: &str = "bubble-production-rotation-state-v1";
/// Revocation authorization payload schema.
pub const REVOCATION_SCHEMA: &str = "bubble-production-revocation-v1";
/// Owner authorization payload type.
pub const REVOCATION_OWNER_TYPE: &str = "revocation-owner";
/// Quorum authorization payload type.
pub const REVOCATION_QUORUM_TYPE: &str = "revocation-quorum";

const ROTATION_EXPECTED_PREFIX: &[u8] = b"bubble-production-rotation-expected-v1|";
const ROTATION_STATE_KEYS: [&str; 9] = [
    "expected_items",
    "expected_mac",
    "finalized",
    "items",
    "new_commitment",
    "old_commitment",
    "plan_id",
    "retired",
    "schema",
];

/// Rotation refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct RotationError {
    /// Human-readable refusal message.
    pub message: String,
}

impl RotationError {
    /// Constructs a rotation refusal.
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

fn rot_err(message: impl Into<String>) -> RotationError {
    RotationError::new(message)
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
        .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(byte))
}

fn is_hex_value(value: &str) -> bool {
    value.len().is_multiple_of(2)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn require_bounded_text(value: &str, name: &str) -> Result<String, RotationError> {
    if value.is_empty() || value.len() > 256 || value.chars().any(|ch| (ch as u32) < 0x20) {
        return Err(rot_err(format!("{name} must be bounded non-empty text")));
    }
    Ok(value.to_owned())
}

fn go_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    bytes_to_hex(&Sha256::digest(data))
}

fn rot_uuid() -> String {
    random_bytes(16)
        .map(|bytes| bytes_to_hex(&bytes))
        .unwrap_or_else(|_| "00000000000000000000000000000000".to_owned())
}

fn absolute_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn chmod_600(path: &Path) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Options for [`new_revocation_policy`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationPolicyOptions {
    /// Owner hybrid public key.
    pub owner_public: Option<HybridPublicKey>,
    /// Distinct quorum signer public keys keyed by signer id.
    pub quorum_publics: BTreeMap<String, HybridPublicKey>,
    /// Minimum distinct quorum signers required.
    pub quorum_threshold: Option<i64>,
}

/// The owner key plus distinct quorum signers allowed to authorise revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationPolicy {
    /// Owner hybrid public key.
    pub owner_public: HybridPublicKey,
    /// Distinct quorum public keys keyed by signer id.
    pub quorum_publics: BTreeMap<String, HybridPublicKey>,
    /// Minimum quorum signers required.
    pub quorum_threshold: i64,
}

/// Validates and constructs a revocation policy.
pub fn new_revocation_policy(
    options: RevocationPolicyOptions,
) -> Result<RevocationPolicy, RotationError> {
    let Some(owner_public) = options.owner_public else {
        return Err(rot_err("revocation owner_public must be a HybridPublicKey"));
    };
    if options.quorum_publics.is_empty() {
        return Err(rot_err("revocation quorum_publics must be a non-empty map"));
    }
    let mut seen = BTreeSet::new();
    let mut quorum_publics = BTreeMap::new();
    for (key_id, public) in options.quorum_publics {
        if !is_token(&key_id) {
            return Err(rot_err("revocation quorum signer id is invalid"));
        }
        let represented = format!(
            "{}:{}",
            bytes_to_hex(&public.classical),
            bytes_to_hex(&public.pqc)
        );
        if !seen.insert(represented) {
            return Err(rot_err("revocation quorum public keys must be distinct"));
        }
        quorum_publics.insert(key_id, public);
    }
    let count = i64::try_from(quorum_publics.len()).unwrap_or(i64::MAX);
    let Some(threshold) = options.quorum_threshold else {
        return Err(rot_err("revocation quorum threshold is invalid"));
    };
    if threshold < 1 || threshold > count {
        return Err(rot_err("revocation quorum threshold is invalid"));
    }
    Ok(RevocationPolicy {
        owner_public,
        quorum_publics,
        quorum_threshold: threshold,
    })
}

/// Options for [`plan_rotation`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationPlanOptions {
    /// Approval reason.
    pub reason: String,
    /// `routine` (default when empty) or `revocation`.
    pub mode: String,
}

/// Rotation plan binding an old soma to a new root with a germline approval.
#[derive(Clone)]
pub struct RotationPlan {
    /// Old soma state.
    pub old_soma: SomaState,
    /// Rotation mode (`routine` or `revocation`).
    pub mode: String,
    /// Action digest of the germline approval payload.
    pub action_digest: String,
    new_root: Vec<u8>,
    approval: SignedStatement,
}

impl fmt::Debug for RotationPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string())
    }
}

impl fmt::Display for RotationPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RotationPlan(mode={}, old_era={}, new_root=<redacted>)",
            go_json_string(&self.mode),
            self.old_soma.era
        )
    }
}

impl RotationPlan {
    /// Constructs a plan from explicit parts.
    ///
    /// Normal callers use [`plan_rotation`]; this constructor mirrors the
    /// reference field construction used to test re-validation.
    #[must_use]
    pub fn from_parts(
        old_soma: SomaState,
        new_root: Vec<u8>,
        approval: SignedStatement,
        mode: impl Into<String>,
        action_digest: impl Into<String>,
    ) -> Self {
        Self {
            old_soma,
            mode: mode.into(),
            action_digest: action_digest.into(),
            new_root,
            approval,
        }
    }

    /// Returns the old soma commitment.
    #[must_use]
    pub fn old_commitment(&self) -> String {
        self.old_soma.commitment()
    }

    /// Returns the commitment of the new root.
    #[must_use]
    pub fn new_commitment(&self) -> String {
        sha256_hex_bytes(&self.new_root)
    }

    /// Returns a copy of the new root.
    #[must_use]
    pub fn new_root(&self) -> Vec<u8> {
        self.new_root.clone()
    }

    /// Returns the signed germline approval.
    #[must_use]
    pub fn approval(&self) -> &SignedStatement {
        &self.approval
    }
}

/// Creates a rotation plan and germline approval.
pub fn plan_rotation(
    old_soma: &SomaState,
    new_root: &[u8],
    germline: &GermlineAuthority,
    options: &RotationPlanOptions,
) -> Result<RotationPlan, RotationError> {
    if new_root.len() != 32 {
        return Err(rot_err("new_root must be exactly 32 bytes"));
    }
    let mode = if options.mode.is_empty() {
        "routine".to_owned()
    } else {
        options.mode.clone()
    };
    if mode != "routine" && mode != "revocation" {
        return Err(rot_err("mode must be routine or revocation"));
    }
    let approval = approve_rotation(germline, old_soma, new_root, &options.reason)
        .map_err(|error| rot_err(error.message()))?;
    let digest = approval_digest(&Value::Object(approval.clone()))
        .map_err(|error| rot_err(error.message()))?;
    Ok(RotationPlan {
        old_soma: old_soma.clone(),
        mode,
        action_digest: digest,
        new_root: new_root.to_vec(),
        approval,
    })
}

fn revocation_payload(
    plan: &RotationPlan,
    statement_type: &str,
    reason: &str,
    signer_id: Option<&str>,
) -> Result<Object, RotationError> {
    if plan.mode != "revocation" {
        return Err(rot_err(
            "revocation authorization requires a revocation plan",
        ));
    }
    let reason = require_bounded_text(reason, "reason")?;
    let mut payload = Object::new();
    payload.insert(
        "schema".to_owned(),
        Value::Str(REVOCATION_SCHEMA.to_owned()),
    );
    payload.insert("type".to_owned(), Value::Str(statement_type.to_owned()));
    payload.insert(
        "action_digest".to_owned(),
        Value::Str(plan.action_digest.clone()),
    );
    payload.insert(
        "old_commitment".to_owned(),
        Value::Str(plan.old_commitment()),
    );
    payload.insert(
        "new_commitment".to_owned(),
        Value::Str(plan.new_commitment()),
    );
    payload.insert("mode".to_owned(), Value::Str("revocation".to_owned()));
    payload.insert("reason".to_owned(), Value::Str(reason));
    if let Some(signer_id) = signer_id {
        if !is_token(signer_id) {
            return Err(rot_err("revocation signer_id is invalid"));
        }
        payload.insert("signer_id".to_owned(), Value::Str(signer_id.to_owned()));
    }
    Ok(payload)
}

/// Signs a revocation owner authorization.
pub fn sign_owner_authorization(
    owner_keypair: &HybridKeyPair,
    plan: &RotationPlan,
    reason: &str,
) -> Result<SignedStatement, RotationError> {
    let payload = revocation_payload(plan, REVOCATION_OWNER_TYPE, reason, None)?;
    sign_payload(
        owner_keypair,
        &payload,
        &SignOptions {
            era: 0,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| rot_err(error.message()))
}

/// Signs a revocation quorum authorization.
pub fn sign_quorum_authorization(
    quorum_keypair: &HybridKeyPair,
    plan: &RotationPlan,
    signer_id: &str,
    reason: &str,
) -> Result<SignedStatement, RotationError> {
    let payload = revocation_payload(plan, REVOCATION_QUORUM_TYPE, reason, Some(signer_id))?;
    sign_payload(
        quorum_keypair,
        &payload,
        &SignOptions {
            era: 0,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| rot_err(error.message()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RotationItem {
    old_blob: String,
    new_blob: String,
    habitat: String,
}

#[derive(Debug, Clone)]
struct RotationState {
    schema: String,
    plan_id: String,
    old_commitment: String,
    new_commitment: String,
    items: BTreeMap<String, RotationItem>,
    expected_items: Vec<String>,
    expected_mac: String,
    finalized: bool,
    retired: bool,
}

/// Input item for [`RotationManager::reseal_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResealItem {
    /// Ciphertext sealed under the old era.
    pub old_blob: Vec<u8>,
    /// Bound habitat bytes.
    pub habitat: Vec<u8>,
}

/// Options for [`RotationManager::reseal_batch`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResealBatchOptions {
    /// Maximum number of new items to re-seal; defaults to 1.
    pub batch_size: Option<i64>,
}

/// Options for [`RotationManager::finalize`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FinalizeOptions {
    /// Veto statements (only verified, never trusted as booleans).
    pub vetoes: Vec<Value>,
    /// Signed owner authorization for revocation plans.
    pub owner_authorization: Option<Value>,
    /// Signed quorum authorization sequence for revocation plans.
    pub quorum_authorizations: Option<Value>,
    /// Caller boolean; refused for revocation plans.
    pub owner_approval: bool,
    /// Caller boolean; refused for revocation plans.
    pub revocation_quorum: bool,
}

/// Options for [`RotationManager::new`].
#[derive(Clone)]
pub struct RotationManagerOptions {
    /// Old era root shares.
    pub old_shards: Vec<Vec<u8>>,
    /// Old era custody metadata.
    pub old_metadata: CustodyMetadata,
    /// New era root shares.
    pub new_shards: Vec<Vec<u8>>,
    /// New era custody metadata.
    pub new_metadata: CustodyMetadata,
    /// Germline public key that verifies rotation approvals and vetoes.
    pub germline_public: HybridPublicKey,
    /// Optional revocation policy.
    pub revocation_policy: Option<RevocationPolicy>,
    /// Rotation state file path.
    pub state_path: PathBuf,
    /// Optional new vault store path; defaults to `<state>.vault`.
    pub new_vault_path: Option<PathBuf>,
}

struct InnerState {
    state: RotationState,
    state_mac_ok: bool,
    finalize_checked: bool,
}

/// Performs resumable per-item re-seal with verification before retirement.
pub struct RotationManager {
    plan: RotationPlan,
    old_shards: Vec<Vec<u8>>,
    old_metadata: CustodyMetadata,
    new_shards: Vec<Vec<u8>>,
    new_metadata: CustodyMetadata,
    germline_public: HybridPublicKey,
    revocation_policy: Option<RevocationPolicy>,
    state_path: PathBuf,
    new_vault_path: PathBuf,
    inner: Mutex<InnerState>,
}

impl fmt::Debug for RotationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RotationManager(<roots hidden>)")
    }
}

impl fmt::Display for RotationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RotationManager(<roots hidden>)")
    }
}

impl RotationManager {
    /// Validates shards against the plan and loads persisted state.
    pub fn new(
        plan: &RotationPlan,
        options: &RotationManagerOptions,
    ) -> Result<Self, RotationError> {
        let old_root = reconstruct_root(&options.old_shards, &options.old_metadata)
            .map_err(|_| rot_err("rotation shards do not match the plan"))?;
        if sha256_hex_bytes(&old_root) != plan.old_commitment() {
            return Err(rot_err("rotation old shards do not match the plan"));
        }
        let new_root = reconstruct_root(&options.new_shards, &options.new_metadata)
            .map_err(|_| rot_err("rotation shards do not match the plan"))?;
        if sha256_hex_bytes(&new_root) != plan.new_commitment() {
            return Err(rot_err(
                "rotation new shards do not match the approved root",
            ));
        }
        let state_path = absolute_path(&options.state_path);
        let new_vault_path = match &options.new_vault_path {
            None => {
                let mut os = state_path.as_os_str().to_os_string();
                os.push(".vault");
                PathBuf::from(os)
            }
            Some(path) => absolute_path(path),
        };
        let initial = RotationState {
            schema: ROTATION_STATE_SCHEMA.to_owned(),
            plan_id: plan.action_digest.clone(),
            old_commitment: plan.old_commitment(),
            new_commitment: plan.new_commitment(),
            items: BTreeMap::new(),
            expected_items: Vec::new(),
            expected_mac: String::new(),
            finalized: false,
            retired: false,
        };
        let manager = Self {
            plan: plan.clone(),
            old_shards: options.old_shards.clone(),
            old_metadata: options.old_metadata.clone(),
            new_shards: options.new_shards.clone(),
            new_metadata: options.new_metadata.clone(),
            germline_public: options.germline_public.clone(),
            revocation_policy: options.revocation_policy.clone(),
            state_path,
            new_vault_path,
            inner: Mutex::new(InnerState {
                state: initial,
                state_mac_ok: true,
                finalize_checked: false,
            }),
        };
        let (state, state_mac_ok) = manager.load()?;
        {
            let mut inner = manager.lock();
            inner.state = state;
            inner.state_mac_ok = state_mac_ok;
            inner.finalize_checked = false;
        }
        Ok(manager)
    }

    /// Returns the state file path.
    #[must_use]
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Returns the new vault store path.
    #[must_use]
    pub fn new_vault_path(&self) -> &Path {
        &self.new_vault_path
    }

    /// Returns the rotation plan.
    #[must_use]
    pub fn plan(&self) -> &RotationPlan {
        &self.plan
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InnerState> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn initial_state(&self) -> RotationState {
        RotationState {
            schema: ROTATION_STATE_SCHEMA.to_owned(),
            plan_id: self.plan.action_digest.clone(),
            old_commitment: self.plan.old_commitment(),
            new_commitment: self.plan.new_commitment(),
            items: BTreeMap::new(),
            expected_items: Vec::new(),
            expected_mac: String::new(),
            finalized: false,
            retired: false,
        }
    }

    fn expected_mac(
        &self,
        expected_items: &[String],
        items: &BTreeMap<String, RotationItem>,
    ) -> String {
        let mut joined = Vec::new();
        joined.extend_from_slice(ROTATION_EXPECTED_PREFIX);
        for (index, shard) in self.new_shards.iter().enumerate() {
            if index > 0 {
                joined.push(b'|');
            }
            joined.extend_from_slice(shard);
        }
        let key = Sha256::digest(&joined);
        let mut sorted_expected = expected_items.to_vec();
        sorted_expected.sort();

        let mut payload = String::from("{\"expected_items\":[");
        for (index, id) in sorted_expected.iter().enumerate() {
            if index > 0 {
                payload.push(',');
            }
            payload.push_str(&go_json_string(id));
        }
        payload.push_str("],\"items\":{");
        for (index, (id, entry)) in items.iter().enumerate() {
            if index > 0 {
                payload.push(',');
            }
            payload.push_str(&go_json_string(id));
            payload.push_str(":{\"habitat\":");
            payload.push_str(&go_json_string(&entry.habitat));
            payload.push_str(",\"new_blob\":");
            payload.push_str(&go_json_string(&entry.new_blob));
            payload.push_str(",\"old_blob\":");
            payload.push_str(&go_json_string(&entry.old_blob));
            payload.push('}');
        }
        payload.push_str("},\"plan_id\":");
        payload.push_str(&go_json_string(&self.plan.action_digest));
        payload.push('}');

        let mut mac =
            Hmac::<Sha256>::new_from_slice(&key).expect("HMAC-SHA256 accepts any key length");
        mac.update(payload.as_bytes());
        bytes_to_hex(&mac.finalize().into_bytes())
    }

    fn load(&self) -> Result<(RotationState, bool), RotationError> {
        let raw = match fs::read(&self.state_path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((self.initial_state(), true));
            }
            Err(_) => return Err(rot_err("rotation state is unreadable")),
        };
        let Ok(text) = String::from_utf8(raw) else {
            return Err(rot_err("rotation state is unreadable"));
        };
        let Ok(record) = loads(&text) else {
            return Err(rot_err("rotation state is unreadable"));
        };
        let keys: Vec<&str> = record.keys().map(String::as_str).collect();
        if keys != ROTATION_STATE_KEYS {
            return Err(rot_err("rotation state is malformed or for another plan"));
        }
        let schema = record.get("schema").and_then(Value::as_str).unwrap_or("");
        let plan_id = record.get("plan_id").and_then(Value::as_str).unwrap_or("");
        let old_commit = record
            .get("old_commitment")
            .and_then(Value::as_str)
            .unwrap_or("");
        let new_commit = record
            .get("new_commitment")
            .and_then(Value::as_str)
            .unwrap_or("");
        let items_raw = record.get("items").and_then(Value::as_object);
        let expected_raw = record.get("expected_items").and_then(Value::as_array);
        let expected_mac = record.get("expected_mac").and_then(Value::as_str);
        let finalized = record.get("finalized").and_then(Value::as_bool);
        let retired = record.get("retired").and_then(Value::as_bool);
        let (
            Some(items_raw),
            Some(expected_raw),
            Some(expected_mac),
            Some(finalized),
            Some(retired),
        ) = (items_raw, expected_raw, expected_mac, finalized, retired)
        else {
            return Err(rot_err("rotation state is malformed or for another plan"));
        };
        if schema != ROTATION_STATE_SCHEMA
            || plan_id != self.plan.action_digest
            || old_commit != self.plan.old_commitment()
            || new_commit != self.plan.new_commitment()
        {
            return Err(rot_err("rotation state is malformed or for another plan"));
        }
        let mut expected_items = Vec::with_capacity(expected_raw.len());
        let mut seen_expected = BTreeSet::new();
        for raw_item in expected_raw {
            let Some(item) = raw_item.as_str() else {
                return Err(rot_err("rotation state is malformed or for another plan"));
            };
            if !seen_expected.insert(item.to_owned()) {
                return Err(rot_err("rotation state is malformed or for another plan"));
            }
            expected_items.push(item.to_owned());
        }
        let mut items = BTreeMap::new();
        for (item_id, raw_entry) in items_raw {
            let Some(entry) = raw_entry.as_object() else {
                return Err(rot_err("rotation state item is malformed"));
            };
            if entry.len() != 3
                || !entry.contains_key("habitat")
                || !entry.contains_key("new_blob")
                || !entry.contains_key("old_blob")
            {
                return Err(rot_err("rotation state item is malformed"));
            }
            let Some(old_blob) = entry
                .get("old_blob")
                .and_then(Value::as_str)
                .filter(|text| is_hex_value(text))
            else {
                return Err(rot_err("rotation state item is malformed"));
            };
            let Some(new_blob) = entry
                .get("new_blob")
                .and_then(Value::as_str)
                .filter(|text| is_hex_value(text))
            else {
                return Err(rot_err("rotation state item is malformed"));
            };
            let Some(habitat) = entry
                .get("habitat")
                .and_then(Value::as_str)
                .filter(|text| is_hex_value(text))
            else {
                return Err(rot_err("rotation state item is malformed"));
            };
            items.insert(
                item_id.clone(),
                RotationItem {
                    old_blob: old_blob.to_owned(),
                    new_blob: new_blob.to_owned(),
                    habitat: habitat.to_owned(),
                },
            );
        }
        let computed_mac = self.expected_mac(&expected_items, &items);
        let expected_mac_ok = expected_mac == computed_mac;
        let state = RotationState {
            schema: schema.to_owned(),
            plan_id: plan_id.to_owned(),
            old_commitment: old_commit.to_owned(),
            new_commitment: new_commit.to_owned(),
            items,
            expected_items,
            expected_mac: expected_mac.to_owned(),
            finalized,
            retired,
        };
        Ok((state, expected_mac_ok))
    }

    fn state_json(&self, state: &RotationState) -> Value {
        let mut items = Object::new();
        for (id, entry) in &state.items {
            let mut item = Object::new();
            item.insert("habitat".to_owned(), Value::Str(entry.habitat.clone()));
            item.insert("new_blob".to_owned(), Value::Str(entry.new_blob.clone()));
            item.insert("old_blob".to_owned(), Value::Str(entry.old_blob.clone()));
            items.insert(id.clone(), Value::Object(item));
        }
        let expected = state
            .expected_items
            .iter()
            .map(|item| Value::Str(item.clone()))
            .collect();
        let mut record = Object::new();
        record.insert("schema".to_owned(), Value::Str(state.schema.clone()));
        record.insert("plan_id".to_owned(), Value::Str(state.plan_id.clone()));
        record.insert(
            "old_commitment".to_owned(),
            Value::Str(state.old_commitment.clone()),
        );
        record.insert(
            "new_commitment".to_owned(),
            Value::Str(state.new_commitment.clone()),
        );
        record.insert("items".to_owned(), Value::Object(items));
        record.insert("expected_items".to_owned(), Value::Array(expected));
        record.insert(
            "expected_mac".to_owned(),
            Value::Str(state.expected_mac.clone()),
        );
        record.insert("finalized".to_owned(), Value::Bool(state.finalized));
        record.insert("retired".to_owned(), Value::Bool(state.retired));
        Value::Object(record)
    }

    fn save(&self, state: &mut RotationState) -> Result<(), RotationError> {
        let save_err = || rot_err("rotation state could not be saved");
        state.expected_mac = self.expected_mac(&state.expected_items, &state.items);
        let Some(parent) = self.state_path.parent() else {
            return Err(save_err());
        };
        fs::create_dir_all(parent).map_err(|_| save_err())?;
        let mut temp_os = self.state_path.as_os_str().to_os_string();
        temp_os.push(".");
        temp_os.push(rot_uuid());
        temp_os.push(".tmp");
        let temp = PathBuf::from(temp_os);
        let data = crate::core::canon::dumps(&self.state_json(state)).map_err(|_| save_err())?;
        let mut open = OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        open.mode(0o600);
        let mut file = open.open(&temp).map_err(|_| save_err())?;
        let write_result = (|| -> Result<(), RotationError> {
            write_all_sync(&mut file, data.as_bytes()).map_err(|_| save_err())?;
            file.sync_all().map_err(|_| save_err())?;
            Ok(())
        })();
        drop(file);
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
            return Err(save_err());
        }
        if fs::rename(&temp, &self.state_path).is_err() {
            let _ = fs::remove_file(&temp);
            return Err(save_err());
        }
        let _ = crate::production_common::fsync_directory(parent);
        chmod_600(&self.state_path);
        Ok(())
    }

    fn open_with_shares(&self, blob: &[u8], habitat: &[u8]) -> Result<Vec<u8>, RotationError> {
        let mut custody = RootCustody::new(&self.old_shards, self.old_metadata.clone());
        custody
            .enter()
            .map_err(|_| rot_err("rotation re-seal failed"))?;
        let result = custody.open(blob, self.plan.old_soma.era, habitat);
        custody.exit();
        result.map_err(|_| rot_err("rotation re-seal failed"))
    }

    /// Re-seals up to `batch_size` new items and returns their ids.
    pub fn reseal_batch(
        &self,
        data: &BTreeMap<String, ResealItem>,
        options: &ResealBatchOptions,
    ) -> Result<Vec<String>, RotationError> {
        let batch_size = match options.batch_size {
            None => 1,
            Some(value) if value >= 1 => value,
            Some(_) => return Err(rot_err("batch_size must be a positive int")),
        };
        let batch_size = usize::try_from(batch_size).unwrap_or(usize::MAX);
        let mut inner = self.lock();
        if inner.state.finalized {
            return Err(rot_err("rotation is already finalized"));
        }
        if inner.state.retired {
            return Err(rot_err("rotation is already retired"));
        }
        if !inner.state_mac_ok {
            return Err(rot_err("rotation expected item set is unauthenticated"));
        }
        let expected_items: Vec<String> = data.keys().cloned().collect();
        let merged_set: BTreeSet<String> = inner
            .state
            .expected_items
            .iter()
            .cloned()
            .chain(expected_items.iter().cloned())
            .collect();
        let merged: Vec<String> = merged_set.into_iter().collect();
        let mut state = inner.state.clone();
        if merged != state.expected_items {
            state.expected_items = merged;
            self.save(&mut state)?;
            inner.state = state.clone();
            inner.state_mac_ok = true;
        }
        let mut done = Vec::new();
        for item_id in &expected_items {
            if done.len() >= batch_size {
                break;
            }
            let input = &data[item_id];
            if let Some(existing) = state.items.get(item_id) {
                if existing.old_blob != bytes_to_hex(&input.old_blob)
                    || existing.habitat != bytes_to_hex(&input.habitat)
                {
                    return Err(rot_err(
                        "rotation existing item does not match supplied data",
                    ));
                }
                continue;
            }
            let plaintext = self
                .open_with_shares(&input.old_blob, &input.habitat)
                .map_err(|_| rot_err("rotation re-seal failed"))?;
            let store_path = self.new_vault_path.to_string_lossy().into_owned();
            let new_blob = seal_with_shares(
                &plaintext,
                &store_path,
                &self.new_shards,
                &self.new_metadata,
                self.plan.old_soma.era + 1,
                &input.habitat,
            )
            .map_err(|_| rot_err("rotation re-seal failed"))?;
            state.items.insert(
                item_id.clone(),
                RotationItem {
                    old_blob: bytes_to_hex(&input.old_blob),
                    new_blob: bytes_to_hex(&new_blob),
                    habitat: bytes_to_hex(&input.habitat),
                },
            );
            self.save(&mut state)?;
            inner.state = state.clone();
            inner.state_mac_ok = true;
            done.push(item_id.clone());
        }
        Ok(done)
    }

    fn verify_reseal_state(&self, state: &RotationState) -> Result<usize, RotationError> {
        if state.items.is_empty() {
            return Err(rot_err("no re-sealed items to verify"));
        }
        let expected: BTreeSet<&String> = state.expected_items.iter().collect();
        if expected.is_empty() || expected.len() != state.items.len() {
            return Err(rot_err("rotation item set is incomplete or unexpected"));
        }
        for id in state.items.keys() {
            if !expected.contains(id) {
                return Err(rot_err("rotation item set is incomplete or unexpected"));
            }
        }
        let mut seen_entries = BTreeSet::new();
        for entry in state.items.values() {
            let key = format!("{}|{}|{}", entry.old_blob, entry.new_blob, entry.habitat);
            if !seen_entries.insert(key) {
                return Err(rot_err("rotation item entries are duplicated"));
            }
        }
        let store_path = self.new_vault_path.to_string_lossy().into_owned();
        for entry in state.items.values() {
            let old_blob = hex_to_bytes(&entry.old_blob)
                .map_err(|_| rot_err("rotation verification failed"))?;
            let habitat = hex_to_bytes(&entry.habitat)
                .map_err(|_| rot_err("rotation verification failed"))?;
            let old_plain = self
                .open_with_shares(&old_blob, &habitat)
                .map_err(|_| rot_err("rotation verification failed"))?;
            let new_blob = hex_to_bytes(&entry.new_blob)
                .map_err(|_| rot_err("rotation verification failed"))?;
            let new_plain = open_with_shares(
                &new_blob,
                &store_path,
                &self.new_shards,
                &self.new_metadata,
                self.plan.old_soma.era + 1,
                &habitat,
            )
            .map_err(|_| rot_err("rotation verification failed"))?;
            if old_plain != new_plain {
                return Err(rot_err("rotation plaintext mismatch"));
            }
        }
        Ok(state.items.len())
    }

    /// Opens every re-sealed item with both old and new shards.
    pub fn verify_reseal(&self) -> Result<Object, RotationError> {
        let inner = self.lock();
        if !inner.state_mac_ok {
            return Err(rot_err("rotation expected item set is unauthenticated"));
        }
        let verified = self.verify_reseal_state(&inner.state)?;
        let mut out = Object::new();
        out.insert(
            "verified".to_owned(),
            Value::Int(i64::try_from(verified).unwrap_or(i64::MAX)),
        );
        Ok(out)
    }

    fn verify_revocation_statement(
        &self,
        statement: &Value,
        public_key: &HybridPublicKey,
        statement_type: &str,
        signer_id: Option<&str>,
    ) -> bool {
        let Some(stmt) = statement.as_object() else {
            return false;
        };
        if !verify_signed_statement(
            stmt,
            public_key,
            &VerifyOptions {
                expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                expected_era: 0,
            },
        ) {
            return false;
        }
        let Some(payload) = stmt.get("payload").and_then(Value::as_object) else {
            return false;
        };
        let mut expected_keys = vec![
            "schema",
            "type",
            "action_digest",
            "old_commitment",
            "new_commitment",
            "mode",
            "reason",
        ];
        if signer_id.is_some() {
            expected_keys.push("signer_id");
        }
        expected_keys.sort_unstable();
        let keys: Vec<&str> = payload.keys().map(String::as_str).collect();
        if keys != expected_keys {
            return false;
        }
        let schema = payload.get("schema").and_then(Value::as_str);
        let typ = payload.get("type").and_then(Value::as_str);
        let action_digest = payload.get("action_digest").and_then(Value::as_str);
        let old_commit = payload.get("old_commitment").and_then(Value::as_str);
        let new_commit = payload.get("new_commitment").and_then(Value::as_str);
        let mode = payload.get("mode").and_then(Value::as_str);
        if schema != Some(REVOCATION_SCHEMA)
            || typ != Some(statement_type)
            || action_digest != Some(self.plan.action_digest.as_str())
            || old_commit != Some(self.plan.old_commitment().as_str())
            || new_commit != Some(self.plan.new_commitment().as_str())
            || mode != Some("revocation")
        {
            return false;
        }
        if let Some(signer_id) = signer_id {
            if payload.get("signer_id").and_then(Value::as_str) != Some(signer_id) {
                return false;
            }
        }
        true
    }

    fn check_revocation_authorization(
        &self,
        owner_authorization: Option<&Value>,
        quorum_authorizations: Option<&Value>,
    ) -> Result<(), RotationError> {
        let Some(policy) = self.revocation_policy.as_ref() else {
            return Err(rot_err("revocation policy is not configured"));
        };
        let Some(owner_authorization) = owner_authorization else {
            return Err(rot_err("revocation owner authorization is invalid"));
        };
        if !self.verify_revocation_statement(
            owner_authorization,
            &policy.owner_public,
            REVOCATION_OWNER_TYPE,
            None,
        ) {
            return Err(rot_err("revocation owner authorization is invalid"));
        }
        let Some(Value::Array(quorum)) = quorum_authorizations else {
            return Err(rot_err(
                "revocation quorum authorizations must be a sequence",
            ));
        };
        let mut seen = BTreeSet::new();
        for statement in quorum {
            let signer_id = statement
                .as_object()
                .and_then(|stmt| stmt.get("payload"))
                .and_then(Value::as_object)
                .and_then(|payload| payload.get("signer_id"))
                .and_then(Value::as_str);
            let Some(signer_id) = signer_id else {
                return Err(rot_err("revocation quorum authorization signer is invalid"));
            };
            let Some(public) = policy.quorum_publics.get(signer_id) else {
                return Err(rot_err("revocation quorum authorization signer is invalid"));
            };
            if seen.contains(signer_id) {
                return Err(rot_err(
                    "revocation quorum authorization duplicates a signer",
                ));
            }
            if !self.verify_revocation_statement(
                statement,
                public,
                REVOCATION_QUORUM_TYPE,
                Some(signer_id),
            ) {
                return Err(rot_err("revocation quorum authorization is invalid"));
            }
            seen.insert(signer_id.to_owned());
        }
        let seen_count = i64::try_from(seen.len()).unwrap_or(i64::MAX);
        if seen_count < policy.quorum_threshold {
            return Err(rot_err("revocation quorum authorization threshold not met"));
        }
        Ok(())
    }

    fn check_vetoes(&self, options: &FinalizeOptions) -> Result<(), RotationError> {
        let expected_digest = self.plan.action_digest.clone();
        let expected_era = self.plan.old_soma.era;
        let verify_options = VetoVerifyOptions {
            expected_action_digest: Some(expected_digest),
            expected_era: Some(expected_era),
        };
        let mut valid_vetoes = 0usize;
        for veto in &options.vetoes {
            if !verify_veto(veto, &self.germline_public, Some(&verify_options)) {
                return Err(rot_err("veto signature or binding is invalid"));
            }
            valid_vetoes += 1;
        }
        if self.plan.mode == "revocation" {
            if options.owner_approval || options.revocation_quorum {
                return Err(rot_err(
                    "revocation requires signed owner and quorum proof, not caller booleans",
                ));
            }
            if options.owner_authorization.is_none() {
                return Err(rot_err("revocation requires signed owner authorization"));
            }
            let quorum_empty = match options.quorum_authorizations.as_ref() {
                None => true,
                Some(Value::Array(list)) => list.is_empty(),
                Some(_) => false,
            };
            if quorum_empty {
                return Err(rot_err("revocation requires signed quorum authorizations"));
            }
            return self.check_revocation_authorization(
                options.owner_authorization.as_ref(),
                options.quorum_authorizations.as_ref(),
            );
        }
        if valid_vetoes > 0 {
            return Err(rot_err("rotation vetoed by governance"));
        }
        Ok(())
    }

    fn apply_rotation_locked(&self) -> Result<SomaState, RotationError> {
        apply_rotation(
            &self.plan.old_soma,
            &Value::Object(self.plan.approval.clone()),
            &self.plan.new_root,
            &self.germline_public,
            None,
        )
        .map_err(|error| rot_err(error.message()))
    }

    /// Verifies the re-sealed items and applies the germline rotation.
    pub fn finalize(&self, options: &FinalizeOptions) -> Result<SomaState, RotationError> {
        let mut inner = self.lock();
        if inner.state.finalized {
            if !inner.state_mac_ok {
                return Err(rot_err("rotation expected item set is unauthenticated"));
            }
            self.check_vetoes(options)?;
            self.verify_reseal_state(&inner.state)?;
            let new_soma = self.apply_rotation_locked()?;
            inner.finalize_checked = true;
            return Ok(new_soma);
        }
        if inner.state.retired {
            return Err(rot_err("rotation is already retired"));
        }
        if inner.state.items.is_empty() {
            return Err(rot_err("rotation has no re-sealed items"));
        }
        self.check_vetoes(options)?;
        if !inner.state_mac_ok {
            return Err(rot_err("rotation expected item set is unauthenticated"));
        }
        self.verify_reseal_state(&inner.state)?;
        let new_soma = self.apply_rotation_locked()?;
        let mut state = inner.state.clone();
        state.finalized = true;
        self.save(&mut state)?;
        inner.state = state;
        inner.state_mac_ok = true;
        inner.finalize_checked = true;
        Ok(new_soma)
    }

    /// Logically retires the old root after finalize verification.
    pub fn retire_old_root(&self) -> Result<Object, RotationError> {
        let mut inner = self.lock();
        if !inner.state.finalized || !inner.finalize_checked {
            return Err(rot_err(
                "old root cannot be retired before finalize verification",
            ));
        }
        if !inner.state_mac_ok {
            return Err(rot_err("rotation expected item set is unauthenticated"));
        }
        self.verify_reseal_state(&inner.state)?;
        let mut state = inner.state.clone();
        state.retired = true;
        self.save(&mut state)?;
        inner.state = state;
        inner.state_mac_ok = true;
        let mut out = Object::new();
        out.insert("retired".to_owned(), Value::Bool(true));
        out.insert("old_shards_destroyed".to_owned(), Value::Bool(false));
        out.insert(
            "old_commitment".to_owned(),
            Value::Str(self.plan.old_commitment()),
        );
        Ok(out)
    }
}

/// Parses a `{version, k, n, commitments, root_commitment}` metadata object.
pub fn metadata_from_value(value: &Value) -> Result<CustodyMetadata, RotationError> {
    let Some(map) = value.as_object() else {
        return Err(rot_err("rotation shards do not match the plan"));
    };
    validate_metadata_object(map).map_err(|_| rot_err("rotation shards do not match the plan"))
}
