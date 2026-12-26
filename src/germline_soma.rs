// SPDX-License-Identifier: Apache-2.0
//! Germline/soma split overlay ported from `germline_soma.go`, the Python
//! reference `germline_soma.py` and the TypeScript reference.
//!
//! The germline key signs rotation approvals and vetoes; it has no derivation
//! path to the somatic root or any era key. The soma is the working 32-byte
//! root consumed by the frozen `bubble_life` epoch ratchet.

use std::fmt;

use thiserror::Error;

use crate::core::bubble_life;
use crate::core::bytes::random_bytes;
use crate::core::canon::{Object, Value};
use crate::core::era_kdf::sha256_hex;
use crate::helpers::int_from_value;
use crate::production_common::{
    payload_digest as common_payload_digest, sign_payload, verify_signed_statement, HybridKeyPair,
    HybridPublicKey, SignOptions, SignedStatement, VerifyOptions, PRODUCTION_SUITE,
};

/// Germline/soma schema identifier.
pub const GERMLINE_SCHEMA: &str = "bubble-germline-soma-v1";
/// Soma root length in bytes.
pub const GERMLINE_ROOT_BYTES: usize = 32;
/// Maximum reason length in code points.
pub const GERMLINE_MAX_REASON_LEN: usize = 256;
/// Rotation approval payload type.
pub const GERMLINE_ROTATION_TYPE: &str = "germline-soma-rotation-v1";
/// Veto payload type.
pub const GERMLINE_VETO_TYPE: &str = "germline-soma-veto-v1";

const VETO_KEYS: [&str; 5] = ["schema", "type", "action_digest", "era", "reason"];

/// Germline/soma refusal.
///
/// The references model `RotationError` as a `GermlineSomaError` subclass (or
/// wrapped error); Rust keeps both in one matchable enum.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GermlineSomaError {
    /// Base germline/soma refusal.
    #[error("{0}")]
    Germline(String),
    /// Rotation approval refusal.
    #[error("{0}")]
    Rotation(String),
}

impl GermlineSomaError {
    /// Constructs a base refusal.
    #[must_use]
    pub fn germline(message: impl Into<String>) -> Self {
        Self::Germline(message.into())
    }

    /// Constructs a rotation refusal.
    #[must_use]
    pub fn rotation(message: impl Into<String>) -> Self {
        Self::Rotation(message.into())
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Germline(message) | Self::Rotation(message) => message,
        }
    }

    /// Reports whether this refusal is a rotation-approval refusal.
    #[must_use]
    pub fn is_rotation(&self) -> bool {
        matches!(self, Self::Rotation(_))
    }
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn gs_commitment(root: &[u8]) -> String {
    sha256_hex(root)
}

fn gs_require_root(value: &[u8], name: &str) -> Result<Vec<u8>, GermlineSomaError> {
    if value.len() != GERMLINE_ROOT_BYTES {
        return Err(GermlineSomaError::germline(format!(
            "{name} must be exactly 32 bytes"
        )));
    }
    Ok(value.to_vec())
}

fn reason_valid(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= GERMLINE_MAX_REASON_LEN
}

fn gs_require_reason(value: &str) -> Result<String, GermlineSomaError> {
    if !reason_valid(value) {
        return Err(GermlineSomaError::germline(
            "reason must be a non-empty bounded string",
        ));
    }
    Ok(value.to_owned())
}

/// Operational soma root state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SomaState {
    root: Vec<u8>,
    /// Monotonic lineage generation.
    pub generation: i64,
    /// Current era (>= 1).
    pub era: i64,
}

impl SomaState {
    /// Validates and constructs a soma state.
    pub fn new(root: &[u8], generation: i64, era: i64) -> Result<Self, GermlineSomaError> {
        let copied = gs_require_root(root, "soma root")?;
        if generation < 0 {
            return Err(GermlineSomaError::germline(
                "generation must be a non-negative int",
            ));
        }
        if era < 1 {
            return Err(GermlineSomaError::germline("era must be an integer >= 1"));
        }
        Ok(Self {
            root: copied,
            generation,
            era,
        })
    }

    /// Returns a copy of the soma root.
    #[must_use]
    pub fn root(&self) -> Vec<u8> {
        self.root.clone()
    }

    /// Returns the hex SHA-256 commitment of the soma root.
    #[must_use]
    pub fn commitment(&self) -> String {
        gs_commitment(&self.root)
    }

    /// Returns the era key for the current era.
    pub fn era_key(&self) -> Result<Vec<u8>, GermlineSomaError> {
        self.era_key_at(self.era)
    }

    /// Returns the era key for an explicit era argument.
    pub fn era_key_at(&self, era: i64) -> Result<Vec<u8>, GermlineSomaError> {
        if era < 1 {
            return Err(GermlineSomaError::germline("era must be an integer >= 1"));
        }
        bubble_life::key_at(&self.root, era)
            .map_err(|error| GermlineSomaError::germline(error.message))
    }
}

/// Options for [`create_soma`]; `None` fields select defaults.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SomaOptions {
    /// Explicit 32-byte soma root; random when absent.
    pub root: Option<Vec<u8>>,
    /// Generation defaulting to 0.
    pub generation: Option<i64>,
    /// Era defaulting to 1.
    pub era: Option<i64>,
}

/// Returns 32 random soma root bytes.
pub fn create_soma_root() -> Result<Vec<u8>, GermlineSomaError> {
    random_bytes(GERMLINE_ROOT_BYTES)
        .map_err(|_| GermlineSomaError::germline("soma root generation failed"))
}

/// Creates a soma state, generating a random root when omitted.
pub fn create_soma(options: Option<&SomaOptions>) -> Result<SomaState, GermlineSomaError> {
    let mut generation = 0;
    let mut era = 1;
    let mut root: Option<Vec<u8>> = None;
    if let Some(options) = options {
        root = options.root.clone();
        if let Some(value) = options.generation {
            generation = value;
        }
        if let Some(value) = options.era {
            era = value;
        }
    }
    let root = match root {
        Some(root) => root,
        None => create_soma_root()?,
    };
    SomaState::new(&root, generation, era)
}

/// Governance authority holding the hybrid key that signs rotations and vetoes.
#[derive(Clone)]
pub struct GermlineAuthority {
    keypair: HybridKeyPair,
}

impl fmt::Debug for GermlineAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GermlineAuthority(<governance key hidden>)")
    }
}

impl fmt::Display for GermlineAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GermlineAuthority(<governance key hidden>)")
    }
}

/// Builds a germline authority, generating a random key pair when omitted.
pub fn create_germline(
    keypair: Option<&HybridKeyPair>,
) -> Result<GermlineAuthority, GermlineSomaError> {
    let keypair = match keypair {
        Some(keypair) => keypair.clone(),
        None => HybridKeyPair::generate()
            .map_err(|error| GermlineSomaError::germline(error.message()))?,
    };
    if keypair.public().classical.len() != 32 || keypair.public().pqc.len() != 1952 {
        return Err(GermlineSomaError::germline("germline keypair is invalid"));
    }
    Ok(GermlineAuthority { keypair })
}

impl GermlineAuthority {
    /// Returns the governance public key.
    #[must_use]
    pub fn public(&self) -> &HybridPublicKey {
        self.keypair.public()
    }

    /// Returns the underlying hybrid key pair.
    #[must_use]
    pub fn inner_keypair(&self) -> &HybridKeyPair {
        &self.keypair
    }
}

/// Signs a germline rotation approval for the next soma root.
pub fn approve_rotation(
    germline: &GermlineAuthority,
    soma: &SomaState,
    new_soma_root: &[u8],
    reason: &str,
) -> Result<SignedStatement, GermlineSomaError> {
    let new_root = gs_require_root(new_soma_root, "new soma root")?;
    let _ = gs_require_reason(reason)?;
    let mut payload = Object::new();
    payload.insert("schema".to_owned(), Value::Str(GERMLINE_SCHEMA.to_owned()));
    payload.insert(
        "type".to_owned(),
        Value::Str(GERMLINE_ROTATION_TYPE.to_owned()),
    );
    payload.insert("generation".to_owned(), Value::Int(soma.generation + 1));
    payload.insert("old_commitment".to_owned(), Value::Str(soma.commitment()));
    payload.insert(
        "new_commitment".to_owned(),
        Value::Str(gs_commitment(&new_root)),
    );
    payload.insert("old_era".to_owned(), Value::Int(soma.era));
    payload.insert("new_era".to_owned(), Value::Int(soma.era + 1));
    payload.insert("reason".to_owned(), Value::Str(reason.to_owned()));
    sign_payload(
        &germline.keypair,
        &payload,
        &SignOptions {
            era: soma.era,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| GermlineSomaError::germline(error.message()))
}

/// Verifies a rotation approval and returns the rotated soma state.
pub fn apply_rotation(
    soma: &SomaState,
    approval: &Value,
    new_soma_root: &[u8],
    germline_public: &HybridPublicKey,
    expected_type: Option<&str>,
) -> Result<SomaState, GermlineSomaError> {
    let expected = expected_type.unwrap_or(GERMLINE_ROTATION_TYPE);
    if expected != GERMLINE_ROTATION_TYPE {
        return Err(GermlineSomaError::rotation("unsupported approval type"));
    }
    let new_root = gs_require_root(new_soma_root, "new soma root")?;
    let Some(approval_map) = approval.as_object() else {
        return Err(GermlineSomaError::rotation(
            "rotation approval signature is invalid",
        ));
    };
    if !verify_signed_statement(
        approval_map,
        germline_public,
        &VerifyOptions {
            expected_suite: Some(PRODUCTION_SUITE.to_owned()),
            expected_era: soma.era,
        },
    ) {
        return Err(GermlineSomaError::rotation(
            "rotation approval signature is invalid",
        ));
    }
    let Some(payload) = approval_map.get("payload").and_then(Value::as_object) else {
        return Err(GermlineSomaError::rotation(
            "malformed rotation approval payload",
        ));
    };
    if payload.get("schema").and_then(Value::as_str) != Some(GERMLINE_SCHEMA)
        || payload.get("type").and_then(Value::as_str) != Some(GERMLINE_ROTATION_TYPE)
    {
        return Err(GermlineSomaError::rotation("wrong approval schema or type"));
    }
    let generation = payload.get("generation").and_then(int_from_value);
    if generation != Some(soma.generation + 1) {
        return Err(GermlineSomaError::rotation(
            "rotation generation is not the next generation",
        ));
    }
    let old_commitment = payload
        .get("old_commitment")
        .and_then(Value::as_str)
        .unwrap_or("");
    if old_commitment != soma.commitment() {
        return Err(GermlineSomaError::rotation(
            "rotation approval names a different old soma",
        ));
    }
    let new_commitment = payload
        .get("new_commitment")
        .and_then(Value::as_str)
        .unwrap_or("");
    if new_commitment != gs_commitment(&new_root) {
        return Err(GermlineSomaError::rotation(
            "new soma root does not match approved commitment",
        ));
    }
    let old_era = payload.get("old_era").and_then(int_from_value);
    let new_era = payload.get("new_era").and_then(int_from_value);
    if old_era != Some(soma.era) || new_era != Some(soma.era + 1) {
        return Err(GermlineSomaError::rotation(
            "rotation era transition is invalid",
        ));
    }
    let Some(reason) = payload.get("reason").and_then(Value::as_str) else {
        return Err(GermlineSomaError::rotation("rotation reason is invalid"));
    };
    if !reason_valid(reason) {
        return Err(GermlineSomaError::rotation("rotation reason is invalid"));
    }
    SomaState::new(&new_root, soma.generation + 1, soma.era + 1)
}

/// Returns the payload digest of a rotation approval.
pub fn approval_digest(approval: &Value) -> Result<String, GermlineSomaError> {
    let Some(approval_map) = approval.as_object() else {
        return Err(GermlineSomaError::germline(
            "malformed rotation approval payload",
        ));
    };
    let Some(payload) = approval_map.get("payload").and_then(Value::as_object) else {
        return Err(GermlineSomaError::germline(
            "malformed rotation approval payload",
        ));
    };
    common_payload_digest(payload).map_err(|error| GermlineSomaError::germline(error.message()))
}

/// Signs a germline veto statement over an action digest.
pub fn sign_veto(
    germline: &GermlineAuthority,
    action_digest: &str,
    era: i64,
    reason: &str,
) -> Result<SignedStatement, GermlineSomaError> {
    if !is_hex64(action_digest) {
        return Err(GermlineSomaError::germline(
            "action_digest must be 64 lowercase hex characters",
        ));
    }
    if era < 1 {
        return Err(GermlineSomaError::germline("era must be an integer >= 1"));
    }
    let _ = gs_require_reason(reason)?;
    let mut payload = Object::new();
    payload.insert("schema".to_owned(), Value::Str(GERMLINE_SCHEMA.to_owned()));
    payload.insert("type".to_owned(), Value::Str(GERMLINE_VETO_TYPE.to_owned()));
    payload.insert(
        "action_digest".to_owned(),
        Value::Str(action_digest.to_owned()),
    );
    payload.insert("era".to_owned(), Value::Int(era));
    payload.insert("reason".to_owned(), Value::Str(reason.to_owned()));
    sign_payload(
        &germline.keypair,
        &payload,
        &SignOptions {
            era,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| GermlineSomaError::germline(error.message()))
}

/// Optional checks applied by [`verify_veto`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VetoVerifyOptions {
    /// Expected action digest.
    pub expected_action_digest: Option<String>,
    /// Expected era.
    pub expected_era: Option<i64>,
}

/// Verifies a germline veto statement, failing closed.
#[must_use]
pub fn verify_veto(
    statement: &Value,
    germline_public: &HybridPublicKey,
    options: Option<&VetoVerifyOptions>,
) -> bool {
    let Some(stmt) = statement.as_object() else {
        return false;
    };
    let Some(payload) = stmt.get("payload").and_then(Value::as_object) else {
        return false;
    };
    if payload.len() != VETO_KEYS.len()
        || !payload.keys().all(|key| VETO_KEYS.contains(&key.as_str()))
    {
        return false;
    }
    if payload.get("schema").and_then(Value::as_str) != Some(GERMLINE_SCHEMA)
        || payload.get("type").and_then(Value::as_str) != Some(GERMLINE_VETO_TYPE)
    {
        return false;
    }
    let Some(action_digest) = payload.get("action_digest").and_then(Value::as_str) else {
        return false;
    };
    if !is_hex64(action_digest) {
        return false;
    }
    let Some(era) = payload.get("era").and_then(int_from_value) else {
        return false;
    };
    if era < 1 {
        return false;
    }
    let Some(reason) = payload.get("reason").and_then(Value::as_str) else {
        return false;
    };
    if !reason_valid(reason) {
        return false;
    }
    if let Some(options) = options {
        if let Some(expected) = options.expected_action_digest.as_deref() {
            if action_digest != expected {
                return false;
            }
        }
        if let Some(expected) = options.expected_era {
            if era != expected {
                return false;
            }
        }
    }
    verify_signed_statement(
        stmt,
        germline_public,
        &VerifyOptions {
            expected_suite: Some(PRODUCTION_SUITE.to_owned()),
            expected_era: era,
        },
    )
}
