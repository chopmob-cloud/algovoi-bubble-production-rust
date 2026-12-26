// SPDX-License-Identifier: Apache-2.0
//! Shared hybrid-signature statements for the production overlays, ported
//! from `production_common.go` (with the Python reference taking precedence
//! where behaviour differs).
//!
//! Uses the frozen Bubble v1.0.1 `sign_binding` construction and canonical
//! JSON. Statement verification fails closed: any malformed field, signature
//! or key is a `false` answer rather than an error.

use std::fmt;
use std::io;
use std::path::Path;

use thiserror::Error;

use crate::core::bytes::{bytes_to_hex, hex_to_bytes};
use crate::core::canon::{canonical_bytes, Object, Value};
use crate::core::era_kdf::sha256_hex;
use crate::core::sign_binding::{
    bundle_for, Ed25519PrivateKey, Ed25519PublicKey, MLDSA65PrivateKey, MLDSA65PublicKey,
    PublicKey, SignatureBundle,
};
use crate::helpers::int_from_value;

/// Hybrid-signature suite for the production overlays.
pub const PRODUCTION_SUITE: &str = "bubble-production-v1";

/// Ed25519 public key length.
pub const CLASSICAL_PUBLIC_KEY_LEN: usize = 32;
/// ML-DSA-65 public key length.
pub const PQC_PUBLIC_KEY_LEN: usize = 1952;

const STATEMENT_KEYS: [&str; 5] = [
    "payload",
    "suite_id",
    "era",
    "classical_signature",
    "pqc_signature",
];

/// Hybrid-key or statement refusal.
///
/// The Go reference distinguishes `*CryptoError` from the
/// `*CryptoUnavailableError` wrapper that unwraps to it. Rust keeps the same
/// taxonomy in one matchable enum so every refusal is a `CryptoError`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// A malformed key, seed, payload or statement refusal.
    #[error("{0}")]
    Invalid(String),
    /// Required cryptographic material is unavailable (no classical-only
    /// fallback is permitted).
    #[error("{0}")]
    Unavailable(String),
}

impl CryptoError {
    /// Constructs an invalid-material refusal.
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    /// Constructs an unavailable-material refusal.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable(message.into())
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(message) | Self::Unavailable(message) => message,
        }
    }

    /// Reports whether this refusal is an unavailable-primitive refusal.
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

/// Ed25519 + ML-DSA-65 public key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    /// 32-byte Ed25519 public key.
    pub classical: Vec<u8>,
    /// 1952-byte ML-DSA-65 public key.
    pub pqc: Vec<u8>,
}

impl HybridPublicKey {
    /// Validates and copies raw public key bytes.
    pub fn new(classical: &[u8], pqc: &[u8]) -> Result<Self, CryptoError> {
        if classical.len() != CLASSICAL_PUBLIC_KEY_LEN {
            return Err(CryptoError::invalid(
                "classical public key must be 32 bytes",
            ));
        }
        if pqc.len() != PQC_PUBLIC_KEY_LEN {
            return Err(CryptoError::invalid(
                "ML-DSA-65 public key must be 1952 bytes",
            ));
        }
        Ok(Self {
            classical: classical.to_vec(),
            pqc: pqc.to_vec(),
        })
    }

    /// Returns the hex mapping shape used by fixtures and statements.
    #[must_use]
    pub fn to_dict(&self) -> Object {
        let mut map = Object::new();
        map.insert(
            "classical".to_owned(),
            Value::Str(bytes_to_hex(&self.classical)),
        );
        map.insert("pqc".to_owned(), Value::Str(bytes_to_hex(&self.pqc)));
        map
    }

    /// Parses a `{classical, pqc}` hex mapping from a JSON value.
    pub fn from_dict(value: &Value) -> Result<Self, CryptoError> {
        let Some(map) = value.as_object() else {
            return Err(CryptoError::invalid(
                "public key mapping must have classical and pqc",
            ));
        };
        Self::from_mapping(map)
    }

    /// Parses a `{classical, pqc}` hex mapping.
    pub fn from_mapping(map: &Object) -> Result<Self, CryptoError> {
        if map.len() != 2 || !map.contains_key("classical") || !map.contains_key("pqc") {
            return Err(CryptoError::invalid(
                "public key mapping must have classical and pqc",
            ));
        }
        let (Some(Value::Str(classical)), Some(Value::Str(pqc))) =
            (map.get("classical"), map.get("pqc"))
        else {
            return Err(CryptoError::invalid("malformed public key hex"));
        };
        let classical_bytes = hex_to_bytes(classical)
            .map_err(|_| CryptoError::invalid("malformed public key hex"))?;
        let pqc_bytes =
            hex_to_bytes(pqc).map_err(|_| CryptoError::invalid("malformed public key hex"))?;
        Self::new(&classical_bytes, &pqc_bytes)
            .map_err(|_| CryptoError::invalid("malformed public key hex"))
    }
}

/// Ed25519 and ML-DSA-65 private keys plus the derived hybrid public key.
#[derive(Clone)]
pub struct HybridKeyPair {
    classical_key: Ed25519PrivateKey,
    pqc_key: MLDSA65PrivateKey,
    public: HybridPublicKey,
}

impl fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridKeyPair(<private material hidden>)")
    }
}

impl HybridKeyPair {
    /// Builds a key pair from existing private keys.
    pub fn new(classical: Ed25519PrivateKey, pqc: MLDSA65PrivateKey) -> Result<Self, CryptoError> {
        let public = HybridPublicKey::new(
            &classical.public_key().public_bytes_raw(),
            &pqc.public_key().public_bytes_raw(),
        )?;
        Ok(Self {
            classical_key: classical,
            pqc_key: pqc,
            public,
        })
    }

    /// Creates fresh random keys.
    pub fn generate() -> Result<Self, CryptoError> {
        let classical = Ed25519PrivateKey::generate()
            .map_err(|_| CryptoError::unavailable("classical key generation failed"))?;
        let pqc = MLDSA65PrivateKey::generate()
            .map_err(|_| CryptoError::unavailable("PQC key generation failed"))?;
        Self::new(classical, pqc)
    }

    /// Derives keys from 32-byte seeds.
    pub fn from_private_seeds(classical_seed: &[u8], pqc_seed: &[u8]) -> Result<Self, CryptoError> {
        if classical_seed.len() != 32 {
            return Err(CryptoError::invalid("classical seed must be 32 bytes"));
        }
        if pqc_seed.len() != 32 {
            return Err(CryptoError::invalid("PQC seed must be 32 bytes"));
        }
        let classical = Ed25519PrivateKey::from_private_bytes(classical_seed)
            .map_err(|_| CryptoError::invalid("classical seed must be 32 bytes"))?;
        let pqc = MLDSA65PrivateKey::from_seed(pqc_seed)
            .map_err(|_| CryptoError::invalid("PQC seed must be 32 bytes"))?;
        Self::new(classical, pqc)
    }

    /// Returns the hybrid public key.
    #[must_use]
    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Returns the Ed25519 private key.
    #[must_use]
    pub fn classical_key(&self) -> &Ed25519PrivateKey {
        &self.classical_key
    }

    /// Returns the ML-DSA-65 private key.
    #[must_use]
    pub fn pqc_key(&self) -> &MLDSA65PrivateKey {
        &self.pqc_key
    }
}

/// Hybrid-signed statement mapping shape; keys are exactly the five statement
/// fields.
pub type SignedStatement = Object;

/// Configures [`sign_payload`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignOptions {
    /// Era bound into the signature context.
    pub era: i64,
    /// Suite override; `None` or an empty string selects [`PRODUCTION_SUITE`].
    pub suite_id: Option<String>,
}

/// Configures [`verify_signed_statement`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyOptions {
    /// Expected suite; `None` or an empty string selects [`PRODUCTION_SUITE`].
    pub expected_suite: Option<String>,
    /// Expected era; negative values fail closed.
    pub expected_era: i64,
}

fn canonical_payload(payload: &Object) -> Result<Vec<u8>, CryptoError> {
    canonical_bytes(&Value::Object(payload.clone()))
        .map_err(|error| CryptoError::invalid(error.to_string()))
}

/// Signs a payload with a hybrid key pair.
pub fn sign_payload(
    keypair: &HybridKeyPair,
    payload: &Object,
    options: &SignOptions,
) -> Result<SignedStatement, CryptoError> {
    let suite_id = match options.suite_id.as_deref() {
        Some(suite) if !suite.is_empty() => suite.to_owned(),
        _ => PRODUCTION_SUITE.to_owned(),
    };
    let encoded = canonical_payload(payload)?;
    let bundle = bundle_for(
        &keypair.classical_key,
        &keypair.pqc_key,
        &suite_id,
        options.era,
        &encoded,
    )
    .map_err(|error| CryptoError::invalid(error.to_string()))?;
    let (Some(classical_sig), Some(pqc_sig)) = (bundle.classical_sig, bundle.pqc_sig) else {
        return Err(CryptoError::invalid(
            "hybrid signature bundle is incomplete",
        ));
    };
    let mut statement = SignedStatement::new();
    statement.insert("payload".to_owned(), Value::Object(payload.clone()));
    statement.insert("suite_id".to_owned(), Value::Str(suite_id));
    statement.insert("era".to_owned(), Value::Int(options.era));
    statement.insert(
        "classical_signature".to_owned(),
        Value::Str(bytes_to_hex(&classical_sig)),
    );
    statement.insert(
        "pqc_signature".to_owned(),
        Value::Str(bytes_to_hex(&pqc_sig)),
    );
    Ok(statement)
}

/// Verifies a hybrid-signed statement, failing closed on every malformed or
/// mismatched input.
#[must_use]
pub fn verify_signed_statement(
    statement: &SignedStatement,
    public_key: &HybridPublicKey,
    options: &VerifyOptions,
) -> bool {
    let expected_suite = match options.expected_suite.as_deref() {
        Some(suite) if !suite.is_empty() => suite,
        _ => PRODUCTION_SUITE,
    };
    if statement.len() != STATEMENT_KEYS.len()
        || !statement
            .keys()
            .all(|key| STATEMENT_KEYS.contains(&key.as_str()))
    {
        return false;
    }
    if options.expected_era < 0 {
        return false;
    }
    let Some(Value::Str(suite)) = statement.get("suite_id") else {
        return false;
    };
    if suite != expected_suite {
        return false;
    }
    let Some(era) = statement.get("era").and_then(int_from_value) else {
        return false;
    };
    if era != options.expected_era {
        return false;
    }
    let Some(payload) = statement.get("payload").and_then(Value::as_object) else {
        return false;
    };
    let Ok(encoded) = canonical_payload(payload) else {
        return false;
    };
    let (Some(Value::Str(classical_text)), Some(Value::Str(pqc_text))) = (
        statement.get("classical_signature"),
        statement.get("pqc_signature"),
    ) else {
        return false;
    };
    let Ok(classical_sig) = hex_to_bytes(classical_text) else {
        return false;
    };
    let Ok(pqc_sig) = hex_to_bytes(pqc_text) else {
        return false;
    };
    if classical_sig.is_empty() || pqc_sig.is_empty() {
        return false;
    }
    let Ok(ed_public) = Ed25519PublicKey::from_bytes(&public_key.classical) else {
        return false;
    };
    let Ok(pqc_public) = MLDSA65PublicKey::from_bytes(&public_key.pqc) else {
        return false;
    };
    let bundle = SignatureBundle::new(Some(classical_sig), Some(pqc_sig));
    bundle.verify(
        &PublicKey::Ed25519(ed_public),
        &PublicKey::MlDsa65(pqc_public),
        expected_suite,
        options.expected_era,
        &encoded,
    )
}

/// Returns the hex SHA-256 of the canonical payload.
pub fn payload_digest(payload: &Object) -> Result<String, CryptoError> {
    let encoded = canonical_payload(payload)?;
    Ok(sha256_hex(&encoded))
}

/// Fsyncs a directory; a no-op on Windows as in the references.
pub fn fsync_directory(path: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(unix)]
    {
        let file = std::fs::File::open(path.as_ref())?;
        file.sync_all()
            .map_err(|error| io::Error::other(format!("fsync directory failed: {error}")))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}
