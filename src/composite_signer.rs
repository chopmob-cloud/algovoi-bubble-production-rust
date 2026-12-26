// SPDX-License-Identifier: Apache-2.0
//! Composite hybrid signer facade ported from `composite_signer.go` and the
//! Python/TypeScript references.
//!
//! The broker sees one [`SignerProvider`]. Internally the facade requires two
//! signing halves, one Ed25519 classical half and one ML-DSA-65 PQC half, each
//! supplied by a backend (PKCS#11 token or cloud KMS). Private key material and
//! provider session handles never cross the half or facade boundary.
//!
//! Backend calls are isolated with `catch_unwind` as the Go reference isolates
//! them with `recover`: a panicking backend is an unavailable provider, never a
//! crash that escapes the facade.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use crate::core::bytes::{bytes_to_hex, constant_time_equal};
use crate::core::canon::{canonical_bytes, Object, Value};
use crate::core::sign_binding::context_message;
use crate::production_common::{
    verify_signed_statement, HybridPublicKey, SignedStatement, VerifyOptions, PRODUCTION_SUITE,
};
use crate::signer_adapter::{KeyRef, SignerAdapterError, SignerProvider, SIGNER_ALGORITHM};

/// Low-level provider boundary implemented by PKCS#11 or KMS clients.
///
/// Fallible calls return `Result`; panics are additionally caught by the
/// facade and mapped to the same fail-closed refusals as the references.
pub trait SigningBackend: Send + Sync {
    /// Reports whether the backend supports `role` for `key_ref`.
    fn capability(&self, key_ref: &KeyRef, role: &str) -> Result<bool, SignerAdapterError>;
    /// Reports backend health.
    fn health(&self) -> Result<bool, SignerAdapterError>;
    /// Returns the raw public key bytes for `key_ref`.
    fn public_bytes(&self, key_ref: &KeyRef) -> Result<Vec<u8>, SignerAdapterError>;
    /// Signs `message` with `key_ref`.
    fn sign(&self, key_ref: &KeyRef, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError>;
}

/// One role-bound half of a composite signer.
pub trait SigningHalf: Send + Sync {
    /// Returns `classical` or `pqc`.
    fn role(&self) -> &str;
    /// Returns the opaque key reference.
    fn key_ref(&self) -> &KeyRef;
    /// Returns a copy of the pinned public key bytes.
    fn public_bytes(&self) -> Vec<u8>;
    /// Reports whether the half is ready to sign.
    fn health(&self) -> bool;
    /// Signs `message` with the backend half.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError>;
}

/// Configuration for a backend signing half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HalfConfig {
    /// `classical` or `pqc`.
    pub role: String,
    /// Required public key byte length.
    pub expected_bytes: usize,
}

impl HalfConfig {
    /// Constructs a half configuration.
    #[must_use]
    pub fn new(role: impl Into<String>, expected_bytes: usize) -> Self {
        Self {
            role: role.into(),
            expected_bytes,
        }
    }
}

fn safe_capability(
    backend: &dyn SigningBackend,
    key_ref: &KeyRef,
    role: &str,
) -> Result<bool, SignerAdapterError> {
    match catch_unwind(AssertUnwindSafe(|| backend.capability(key_ref, role))) {
        Ok(result) => result,
        Err(_) => Err(SignerAdapterError::new("capability panic")),
    }
}

fn safe_backend_health(backend: &dyn SigningBackend) -> bool {
    match catch_unwind(AssertUnwindSafe(|| backend.health())) {
        Ok(Ok(healthy)) => healthy,
        _ => false,
    }
}

fn safe_public_bytes(
    backend: &dyn SigningBackend,
    key_ref: &KeyRef,
) -> Result<Vec<u8>, SignerAdapterError> {
    match catch_unwind(AssertUnwindSafe(|| backend.public_bytes(key_ref))) {
        Ok(result) => result,
        Err(_) => Err(SignerAdapterError::new("public key panic")),
    }
}

fn safe_backend_sign(
    backend: &dyn SigningBackend,
    key_ref: &KeyRef,
    message: &[u8],
) -> Result<Vec<u8>, SignerAdapterError> {
    match catch_unwind(AssertUnwindSafe(|| backend.sign(key_ref, message))) {
        Ok(result) => result,
        Err(_) => Err(SignerAdapterError::new("sign panic")),
    }
}

fn safe_half_health(half: &dyn SigningHalf) -> bool {
    catch_unwind(AssertUnwindSafe(|| half.health())).unwrap_or(false)
}

fn safe_half_sign(half: &dyn SigningHalf, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
    match catch_unwind(AssertUnwindSafe(|| half.sign(message))) {
        Ok(result) => result,
        Err(_) => Err(SignerAdapterError::new("half sign panic")),
    }
}

/// Adapts a [`SigningBackend`] for one hybrid half.
#[derive(Clone)]
pub struct BackendSigningHalf {
    role: String,
    name: &'static str,
    backend: Arc<dyn SigningBackend>,
    key_ref: KeyRef,
    public: Vec<u8>,
}

impl fmt::Debug for BackendSigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}(<provider hidden>)", self.name)
    }
}

impl fmt::Display for BackendSigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}(<provider hidden>)", self.name)
    }
}

impl BackendSigningHalf {
    /// Validates and binds a backend half.
    pub fn new<B: SigningBackend + 'static>(
        backend: B,
        key_ref: &KeyRef,
        config: HalfConfig,
    ) -> Result<Self, SignerAdapterError> {
        Self::from_arc(Arc::new(backend), key_ref, config, "BackendSigningHalf")
    }

    fn from_arc(
        backend: Arc<dyn SigningBackend>,
        key_ref: &KeyRef,
        config: HalfConfig,
        name: &'static str,
    ) -> Result<Self, SignerAdapterError> {
        let supported = safe_capability(backend.as_ref(), key_ref, &config.role)
            .map_err(|_| SignerAdapterError::new("signing provider capability check failed"))?;
        if !supported {
            return Err(SignerAdapterError::new(
                "signing provider does not support the required half",
            ));
        }
        let raw = safe_public_bytes(backend.as_ref(), key_ref)
            .map_err(|_| SignerAdapterError::new("signing provider public key unavailable"))?;
        if raw.len() != config.expected_bytes {
            return Err(SignerAdapterError::new(
                "signing provider public key has wrong length",
            ));
        }
        Ok(Self {
            role: config.role,
            name,
            backend,
            key_ref: key_ref.clone(),
            public: raw,
        })
    }
}

impl SigningHalf for BackendSigningHalf {
    fn role(&self) -> &str {
        &self.role
    }

    fn key_ref(&self) -> &KeyRef {
        &self.key_ref
    }

    fn public_bytes(&self) -> Vec<u8> {
        self.public.clone()
    }

    fn health(&self) -> bool {
        safe_backend_health(self.backend.as_ref())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
        if message.is_empty() {
            return Err(SignerAdapterError::new(
                "half signing message must be non-empty bytes",
            ));
        }
        let signature = safe_backend_sign(self.backend.as_ref(), &self.key_ref, message)
            .map_err(|_| SignerAdapterError::new("signing provider unavailable"))?;
        if signature.is_empty() {
            return Err(SignerAdapterError::new(
                "signing provider returned no signature",
            ));
        }
        Ok(signature)
    }
}

fn half_role_config(role: &str, label: &str) -> Result<(String, usize), SignerAdapterError> {
    if role != "classical" && role != "pqc" {
        return Err(SignerAdapterError::new(format!(
            "{label} half role must be classical or pqc"
        )));
    }
    let expected = if role == "classical" { 32 } else { 1952 };
    Ok((role.to_owned(), expected))
}

/// PKCS#11-backed signing half.
#[derive(Clone)]
pub struct PKCS11SigningHalf {
    inner: BackendSigningHalf,
}

impl fmt::Debug for PKCS11SigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for PKCS11SigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PKCS11SigningHalf(<provider hidden>)")
    }
}

impl PKCS11SigningHalf {
    /// Builds a PKCS#11 half with the default `classical` role.
    pub fn new<B: SigningBackend + 'static>(
        backend: B,
        key_ref: &KeyRef,
    ) -> Result<Self, SignerAdapterError> {
        Self::with_role(backend, key_ref, "classical")
    }

    /// Builds a PKCS#11 half with an explicit role.
    pub fn with_role<B: SigningBackend + 'static>(
        backend: B,
        key_ref: &KeyRef,
        role: &str,
    ) -> Result<Self, SignerAdapterError> {
        let (role, expected) = half_role_config(role, "PKCS#11")?;
        let inner = BackendSigningHalf::from_arc(
            Arc::new(backend),
            key_ref,
            HalfConfig {
                role,
                expected_bytes: expected,
            },
            "PKCS11SigningHalf",
        )?;
        Ok(Self { inner })
    }
}

impl SigningHalf for PKCS11SigningHalf {
    fn role(&self) -> &str {
        self.inner.role()
    }

    fn key_ref(&self) -> &KeyRef {
        self.inner.key_ref()
    }

    fn public_bytes(&self) -> Vec<u8> {
        self.inner.public_bytes()
    }

    fn health(&self) -> bool {
        self.inner.health()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
        self.inner.sign(message)
    }
}

/// Cloud-KMS-backed signing half.
#[derive(Clone)]
pub struct KmsSigningHalf {
    inner: BackendSigningHalf,
}

impl fmt::Debug for KmsSigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for KmsSigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KmsSigningHalf(<provider hidden>)")
    }
}

impl KmsSigningHalf {
    /// Builds a KMS half with the default `pqc` role.
    pub fn new<B: SigningBackend + 'static>(
        backend: B,
        key_ref: &KeyRef,
    ) -> Result<Self, SignerAdapterError> {
        Self::with_role(backend, key_ref, "pqc")
    }

    /// Builds a KMS half with an explicit role.
    pub fn with_role<B: SigningBackend + 'static>(
        backend: B,
        key_ref: &KeyRef,
        role: &str,
    ) -> Result<Self, SignerAdapterError> {
        let (role, expected) = half_role_config(role, "KMS")?;
        let inner = BackendSigningHalf::from_arc(
            Arc::new(backend),
            key_ref,
            HalfConfig {
                role,
                expected_bytes: expected,
            },
            "KmsSigningHalf",
        )?;
        Ok(Self { inner })
    }
}

impl SigningHalf for KmsSigningHalf {
    fn role(&self) -> &str {
        self.inner.role()
    }

    fn key_ref(&self) -> &KeyRef {
        self.inner.key_ref()
    }

    fn public_bytes(&self) -> Vec<u8> {
        self.inner.public_bytes()
    }

    fn health(&self) -> bool {
        self.inner.health()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerAdapterError> {
        self.inner.sign(message)
    }
}

/// Presents one [`SignerProvider`] over two backend halves.
pub struct CompositeHybridSigner {
    key_ref: KeyRef,
    classical: Box<dyn SigningHalf>,
    pqc: Box<dyn SigningHalf>,
    public: HybridPublicKey,
}

impl fmt::Debug for CompositeHybridSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompositeHybridSigner(<provider handles and private material hidden>)")
    }
}

impl fmt::Display for CompositeHybridSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompositeHybridSigner(<provider handles and private material hidden>)")
    }
}

impl CompositeHybridSigner {
    /// Validates and combines the classical and PQC halves using version `"1"`.
    pub fn new<C, P>(key_id: &str, classical: C, pqc: P) -> Result<Self, SignerAdapterError>
    where
        C: SigningHalf + 'static,
        P: SigningHalf + 'static,
    {
        Self::with_version(key_id, classical, pqc, "1")
    }

    /// Validates and combines the classical and PQC halves with an explicit
    /// key version.
    pub fn with_version<C, P>(
        key_id: &str,
        classical: C,
        pqc: P,
        key_version: &str,
    ) -> Result<Self, SignerAdapterError>
    where
        C: SigningHalf + 'static,
        P: SigningHalf + 'static,
    {
        let key_ref = KeyRef::with_version(key_id, key_version)?;
        if classical.role() != "classical" {
            return Err(SignerAdapterError::new("classical half has the wrong role"));
        }
        if pqc.role() != "pqc" {
            return Err(SignerAdapterError::new("PQC half has the wrong role"));
        }
        let public = HybridPublicKey::new(&classical.public_bytes(), &pqc.public_bytes())
            .map_err(|_| SignerAdapterError::new("hybrid public key is invalid"))?;
        if constant_time_equal(&public.classical, &public.pqc) {
            return Err(SignerAdapterError::new(
                "classical and PQC halves must use distinct keys",
            ));
        }
        Ok(Self {
            key_ref,
            classical: Box::new(classical),
            pqc: Box::new(pqc),
            public,
        })
    }
}

impl SignerProvider for CompositeHybridSigner {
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
        &self.public
    }

    fn health(&self) -> bool {
        safe_half_health(self.classical.as_ref()) && safe_half_health(self.pqc.as_ref())
    }

    fn sign(&self, message: &[u8]) -> Result<SignedStatement, SignerAdapterError> {
        if message.is_empty() {
            return Err(SignerAdapterError::new("message must be non-empty bytes"));
        }
        if !self.health() {
            return Err(SignerAdapterError::new("sign provider unavailable"));
        }
        let mut payload = Object::new();
        payload.insert("message_hex".to_owned(), Value::Str(bytes_to_hex(message)));
        let encoded = canonical_bytes(&Value::Object(payload.clone()))
            .map_err(|_| SignerAdapterError::new("signing provider unavailable"))?;
        let signed_message = context_message(PRODUCTION_SUITE, 0, &encoded)
            .map_err(|_| SignerAdapterError::new("signing provider unavailable"))?;
        let classical_sig = safe_half_sign(self.classical.as_ref(), &signed_message)
            .map_err(|_| SignerAdapterError::new("signing provider unavailable"))?;
        let pqc_sig = safe_half_sign(self.pqc.as_ref(), &signed_message)
            .map_err(|_| SignerAdapterError::new("signing provider unavailable"))?;
        let mut statement = SignedStatement::new();
        statement.insert("payload".to_owned(), Value::Object(payload));
        statement.insert(
            "suite_id".to_owned(),
            Value::Str(PRODUCTION_SUITE.to_owned()),
        );
        statement.insert("era".to_owned(), Value::Int(0));
        statement.insert(
            "classical_signature".to_owned(),
            Value::Str(bytes_to_hex(&classical_sig)),
        );
        statement.insert(
            "pqc_signature".to_owned(),
            Value::Str(bytes_to_hex(&pqc_sig)),
        );
        if !verify_signed_statement(
            &statement,
            &self.public,
            &VerifyOptions {
                expected_suite: None,
                expected_era: 0,
            },
        ) {
            return Err(SignerAdapterError::new("signer returned invalid statement"));
        }
        Ok(statement)
    }
}
