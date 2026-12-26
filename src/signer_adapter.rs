// SPDX-License-Identifier: Apache-2.0
//! Signer provider adapter contract ported from `signer_adapter.go`, the
//! Python reference and the TypeScript reference.
//!
//! An adapter holds or references a hybrid signing key and exposes only public
//! key material, an opaque key reference, a health check and a sign operation.
//! Private key material never crosses this boundary.

use std::fmt;

use thiserror::Error;

use crate::core::bytes::bytes_to_hex;
use crate::core::canon::{Object, Value};
use crate::production_common::{
    sign_payload, HybridKeyPair, HybridPublicKey, SignOptions, SignedStatement, PRODUCTION_SUITE,
};

/// Hybrid signer algorithm identifier.
pub const SIGNER_ALGORITHM: &str = "bubble-production-hybrid-v1";

const MAX_KEY_ID_LEN: usize = 64;
const MAX_KEY_VERSION_LEN: usize = 32;

/// Signer adapter refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct SignerAdapterError {
    /// Human-readable refusal message.
    pub message: String,
}

impl SignerAdapterError {
    /// Constructs a signer adapter refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn valid_key_token(text: &str, max_len: usize) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..].iter().all(|&byte| {
        byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b':' || byte == b'-'
    })
}

/// Opaque bounded key reference carrying no private material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRef {
    key_id: String,
    version: String,
}

impl KeyRef {
    /// Validates a key id and uses version `"1"`.
    pub fn new(key_id: &str) -> Result<Self, SignerAdapterError> {
        Self::with_version(key_id, "1")
    }

    /// Validates a key id and an explicit key version.
    pub fn with_version(key_id: &str, version: &str) -> Result<Self, SignerAdapterError> {
        if !valid_key_token(key_id, MAX_KEY_ID_LEN) {
            return Err(SignerAdapterError::new("key_id must be a bounded token"));
        }
        if !valid_key_token(version, MAX_KEY_VERSION_LEN) {
            return Err(SignerAdapterError::new(
                "key version must be a bounded token",
            ));
        }
        Ok(Self {
            key_id: key_id.to_owned(),
            version: version.to_owned(),
        })
    }

    /// Returns the key identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the key version.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}

/// Common hybrid signer contract.
pub trait SignerProvider: Send + Sync {
    /// Hybrid signer algorithm identifier.
    fn algorithm_id(&self) -> &str;
    /// Stable key identifier used in broker policy.
    fn key_id(&self) -> &str;
    /// Opaque key reference; never private key bytes.
    fn key_ref(&self) -> &KeyRef;
    /// Hybrid public key used by callers to verify statements.
    fn public(&self) -> &HybridPublicKey;
    /// Returns true only when the adapter is ready to sign.
    fn health(&self) -> bool;
    /// Returns a hybrid-signed statement over `message`.
    fn sign(&self, message: &[u8]) -> Result<SignedStatement, SignerAdapterError>;
}

/// In-process hybrid signer fixture; not an HSM or custody claim.
#[derive(Clone)]
pub struct SoftwareSigner {
    key_ref: KeyRef,
    keypair: HybridKeyPair,
}

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareSigner(<private material hidden>)")
    }
}

impl fmt::Display for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareSigner(<private material hidden>)")
    }
}

impl SoftwareSigner {
    /// Builds a software signer for a hybrid key pair using version `"1"`.
    pub fn new(key_id: &str, keypair: &HybridKeyPair) -> Result<Self, SignerAdapterError> {
        Self::with_version(key_id, keypair, "1")
    }

    /// Builds a software signer for a hybrid key pair with an explicit version.
    pub fn with_version(
        key_id: &str,
        keypair: &HybridKeyPair,
        key_version: &str,
    ) -> Result<Self, SignerAdapterError> {
        let key_ref = KeyRef::with_version(key_id, key_version)?;
        Ok(Self {
            key_ref,
            keypair: keypair.clone(),
        })
    }
}

impl SignerProvider for SoftwareSigner {
    fn algorithm_id(&self) -> &str {
        SIGNER_ALGORITHM
    }

    fn key_id(&self) -> &str {
        self.key_ref.key_id()
    }

    fn key_ref(&self) -> &KeyRef {
        &self.key_ref
    }

    fn public(&self) -> &HybridPublicKey {
        self.keypair.public()
    }

    fn health(&self) -> bool {
        true
    }

    fn sign(&self, message: &[u8]) -> Result<SignedStatement, SignerAdapterError> {
        if message.is_empty() {
            return Err(SignerAdapterError::new("message must be non-empty bytes"));
        }
        let mut payload = Object::new();
        payload.insert("message_hex".to_owned(), Value::Str(bytes_to_hex(message)));
        sign_payload(
            &self.keypair,
            &payload,
            &SignOptions {
                era: 0,
                suite_id: Some(PRODUCTION_SUITE.to_owned()),
            },
        )
        .map_err(|error| SignerAdapterError::new(error.message()))
    }
}
