// SPDX-License-Identifier: Apache-2.0
//! Dual-signature binding over Ed25519 and ML-DSA-65, ported from
//! `core/sign_binding.go` and `sign_binding.py`.
//!
//! The signed message is `context_bytes || sha256(payload)` where
//! `context = "bubble-sig-v1|suite|era=N"`.

use std::fmt;

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as DalekSigner, SigningKey as Ed25519SigningKey,
    Verifier as DalekVerifier, VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature as MlDsaSignature,
    Signer as MlDsaSigner, SigningKey as MlDsaSigningKey, Verifier as MlDsaVerifier,
    VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

use crate::core::bytes::{concat_bytes, constant_time_equal, random_bytes};

/// Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// ML-DSA-65 public key length.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Signing/verification refusals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignError {
    /// Ed25519 public key was not 32 bytes.
    #[error("Ed25519 public key must be 32 bytes")]
    Ed25519PublicKeyLength,
    /// Ed25519 private key seed was not 32 bytes.
    #[error("Ed25519 private key must be 32 bytes")]
    Ed25519PrivateKeyLength,
    /// ML-DSA-65 public key was not 1952 bytes.
    #[error("ML-DSA-65 public key must be 1952 bytes")]
    MlDsa65PublicKeyLength,
    /// ML-DSA-65 public key could not be decoded.
    #[error("invalid ML-DSA-65 public key: {0}")]
    InvalidMlDsa65PublicKey(String),
    /// ML-DSA-65 seed was not 32 bytes.
    #[error("ML-DSA-65 seed must be exactly 32 bytes")]
    MlDsa65SeedLength,
    /// ML-DSA-65 signing failed.
    #[error("ML-DSA-65 signing failed")]
    MlDsa65SignFailed,
    /// Suite id failed the token grammar.
    #[error(
        "suite_id is not a valid token (allowed: [A-Za-z0-9._-], 1-64 chars; separators are not permitted inside fields)"
    )]
    InvalidSuiteId,
    /// Era was negative.
    #[error("era must be a non-negative int")]
    NegativeEra,
    /// Signing half public key bytes were empty.
    #[error("signing half publicKeyBytes() must return non-empty bytes")]
    EmptySigningHalfPublicKey,
    /// The two signature halves used the same public key.
    #[error("classical and PQC keys must be distinct: one key cannot occupy both roles")]
    DuplicateKeys,
    /// An HSM signing half was absent.
    #[error("hsm_key must expose publicKeyBytes() and sign()")]
    InvalidHsmKey,
    /// The operating system random source failed.
    #[error("{0}")]
    Random(String),
}

/// A 32-byte Ed25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519PublicKey {
    raw: [u8; 32],
}

impl Ed25519PublicKey {
    /// Constructs a public key from raw bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, SignError> {
        let raw: [u8; 32] = b
            .try_into()
            .map_err(|_| SignError::Ed25519PublicKeyLength)?;
        Ok(Self { raw })
    }

    /// Returns a copy of the public key bytes.
    #[must_use]
    pub fn public_bytes_raw(&self) -> Vec<u8> {
        self.raw.to_vec()
    }

    /// Checks a 64-byte signature over `message`.
    #[must_use]
    pub fn verify(&self, sig: &[u8], message: &[u8]) -> bool {
        let Ok(sig_bytes) = <[u8; ED25519_SIGNATURE_LEN]>::try_from(sig) else {
            return false;
        };
        let signature = Ed25519Signature::from_bytes(&sig_bytes);
        let Ok(verifying_key) = Ed25519VerifyingKey::from_bytes(&self.raw) else {
            return false;
        };
        <Ed25519VerifyingKey as DalekVerifier<Ed25519Signature>>::verify(
            &verifying_key,
            message,
            &signature,
        )
        .is_ok()
    }
}

/// An Ed25519 private key retaining its 32-byte seed.
#[derive(Clone)]
pub struct Ed25519PrivateKey {
    seed: [u8; 32],
    public: Ed25519PublicKey,
}

impl fmt::Debug for Ed25519PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519PrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Drop for Ed25519PrivateKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl Ed25519PrivateKey {
    /// Generates a random Ed25519 key.
    pub fn generate() -> Result<Self, SignError> {
        let seed = random_bytes(32).map_err(|e| SignError::Random(e.to_string()))?;
        Self::from_seed(&seed)
    }

    /// Constructs a key from a 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, SignError> {
        let seed_array: [u8; 32] = seed
            .try_into()
            .map_err(|_| SignError::Ed25519PrivateKeyLength)?;
        let signing_key = Ed25519SigningKey::from_bytes(&seed_array);
        let public = Ed25519PublicKey {
            raw: signing_key.verifying_key().to_bytes(),
        };
        Ok(Self {
            seed: seed_array,
            public,
        })
    }

    /// Constructs a key from a 32-byte private seed.
    pub fn from_private_bytes(seed: &[u8]) -> Result<Self, SignError> {
        Self::from_seed(seed)
    }

    /// Returns the public half.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public
    }

    /// Returns a copy of the seed.
    #[must_use]
    pub fn private_bytes_raw(&self) -> Vec<u8> {
        self.seed.to_vec()
    }

    /// Returns the raw 64-byte Ed25519 signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signing_key = Ed25519SigningKey::from_bytes(&self.seed);
        let signature: Ed25519Signature =
            <Ed25519SigningKey as DalekSigner<Ed25519Signature>>::sign(&signing_key, message);
        signature.to_bytes().to_vec()
    }
}

/// A 1952-byte ML-DSA-65 public key.
#[derive(Clone, Debug)]
pub struct MLDSA65PublicKey {
    public: MlDsaVerifyingKey<MlDsa65>,
}

impl MLDSA65PublicKey {
    /// Constructs a public key from raw FIPS 204 encoded bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, SignError> {
        if b.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(SignError::MlDsa65PublicKeyLength);
        }
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(b)
            .map_err(|_| SignError::InvalidMlDsa65PublicKey("invalid encoded key".to_owned()))?;
        Ok(Self {
            public: MlDsaVerifyingKey::<MlDsa65>::decode(&encoded),
        })
    }

    /// Returns the 1952-byte public key.
    #[must_use]
    pub fn public_bytes_raw(&self) -> Vec<u8> {
        let encoded = self.public.encode();
        let bytes: &[u8] = encoded.as_ref();
        bytes.to_vec()
    }

    /// Checks a 3309-byte ML-DSA-65 signature.
    #[must_use]
    pub fn verify(&self, sig: &[u8], message: &[u8]) -> bool {
        if sig.len() != MLDSA65_SIGNATURE_LEN {
            return false;
        }
        let Ok(signature) = MlDsaSignature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        <MlDsaVerifyingKey<MlDsa65> as MlDsaVerifier<MlDsaSignature<MlDsa65>>>::verify(
            &self.public,
            message,
            &signature,
        )
        .is_ok()
    }
}

/// An ML-DSA-65 private key retaining its 32-byte seed.
#[derive(Clone)]
pub struct MLDSA65PrivateKey {
    sk: MlDsaSigningKey<MlDsa65>,
    public: MlDsaVerifyingKey<MlDsa65>,
    seed: [u8; 32],
}

impl fmt::Debug for MLDSA65PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MLDSA65PrivateKey")
            .field("public", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl Drop for MLDSA65PrivateKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl MLDSA65PrivateKey {
    /// Generates a random ML-DSA-65 key.
    pub fn generate() -> Result<Self, SignError> {
        let seed = random_bytes(32).map_err(|e| SignError::Random(e.to_string()))?;
        Self::from_seed(&seed)
    }

    /// Builds the key from a 32-byte FIPS 204 seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, SignError> {
        if seed.len() != 32 {
            return Err(SignError::MlDsa65SeedLength);
        }
        let seed_array: [u8; 32] = seed.try_into().map_err(|_| SignError::MlDsa65SeedLength)?;
        let seed_value = Seed::try_from(seed).map_err(|_| SignError::MlDsa65SeedLength)?;
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_value);
        let public = sk.verifying_key();
        Ok(Self {
            sk,
            public,
            seed: seed_array,
        })
    }

    /// Returns the public half.
    #[must_use]
    pub fn public_key(&self) -> MLDSA65PublicKey {
        MLDSA65PublicKey {
            public: self.public.clone(),
        }
    }

    /// Returns the 32-byte seed.
    #[must_use]
    pub fn private_bytes_raw(&self) -> Vec<u8> {
        self.seed.to_vec()
    }

    /// Returns a 3309-byte ML-DSA-65 signature.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let signature =
            <MlDsaSigningKey<MlDsa65> as MlDsaSigner<MlDsaSignature<MlDsa65>>>::try_sign(
                &self.sk, message,
            )
            .map_err(|_| SignError::MlDsa65SignFailed)?;
        let encoded = signature.encode();
        let bytes: &[u8] = encoded.as_ref();
        Ok(bytes.to_vec())
    }
}

/// Constructs an ML-DSA-65 private key from a seed.
pub fn ml_dsa65_from_seed(seed: &[u8]) -> Result<MLDSA65PrivateKey, SignError> {
    MLDSA65PrivateKey::from_seed(seed)
}

/// Constructs an ML-DSA-65 private key from a seed.
pub fn pqc_key_from_seed(seed: &[u8]) -> Result<MLDSA65PrivateKey, SignError> {
    MLDSA65PrivateKey::from_seed(seed)
}

fn valid_suite_id(suite_id: &str) -> bool {
    let bytes = suite_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b'-')
}

/// Returns `bubble-sig-v1|suite|era=N`.
pub fn context_string(suite_id: &str, era: i64) -> Result<String, SignError> {
    if !valid_suite_id(suite_id) {
        return Err(SignError::InvalidSuiteId);
    }
    if era < 0 {
        return Err(SignError::NegativeEra);
    }
    Ok(format!("bubble-sig-v1|{suite_id}|era={era}"))
}

/// Returns context bytes `|| sha256(payload)`.
pub fn context_message(suite_id: &str, era: i64, payload: &[u8]) -> Result<Vec<u8>, SignError> {
    let ctx = context_string(suite_id, era)?;
    let digest = Sha256::digest(payload);
    Ok(concat_bytes(&[ctx.as_bytes(), &digest]))
}

/// A public key usable for signature verification.
#[derive(Clone, Debug)]
pub enum PublicKey {
    /// Ed25519 public key.
    Ed25519(Ed25519PublicKey),
    /// ML-DSA-65 public key.
    MlDsa65(MLDSA65PublicKey),
}

impl PublicKey {
    /// Returns the raw public key bytes.
    #[must_use]
    pub fn public_bytes_raw(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.public_bytes_raw(),
            Self::MlDsa65(key) => key.public_bytes_raw(),
        }
    }
}

impl From<Ed25519PublicKey> for PublicKey {
    fn from(key: Ed25519PublicKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<MLDSA65PublicKey> for PublicKey {
    fn from(key: MLDSA65PublicKey) -> Self {
        Self::MlDsa65(key)
    }
}

/// Verifies one signature over the context message.
#[must_use]
pub fn verify(
    public_key: &PublicKey,
    signature: &[u8],
    suite_id: &str,
    era: i64,
    payload: &[u8],
) -> bool {
    let Ok(msg) = context_message(suite_id, era, payload) else {
        return false;
    };
    match public_key {
        PublicKey::Ed25519(key) => key.verify(signature, &msg),
        PublicKey::MlDsa65(key) => key.verify(signature, &msg),
    }
}

/// A private key usable for signing.
#[derive(Clone, Debug)]
pub enum PrivateKey {
    /// Ed25519 private key.
    Ed25519(Ed25519PrivateKey),
    /// ML-DSA-65 private key.
    MlDsa65(MLDSA65PrivateKey),
}

impl PrivateKey {
    /// Returns the public key bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.public_key().public_bytes_raw(),
            Self::MlDsa65(key) => key.public_key().public_bytes_raw(),
        }
    }

    /// Signs a message with the underlying key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::Ed25519(key) => Ok(key.sign(message)),
            Self::MlDsa65(key) => key.sign(message),
        }
    }
}

impl From<Ed25519PrivateKey> for PrivateKey {
    fn from(key: Ed25519PrivateKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<MLDSA65PrivateKey> for PrivateKey {
    fn from(key: MLDSA65PrivateKey) -> Self {
        Self::MlDsa65(key)
    }
}

/// Signs a payload in a signature context.
pub fn sign(
    key: &PrivateKey,
    suite_id: &str,
    era: i64,
    payload: &[u8],
) -> Result<Vec<u8>, SignError> {
    let msg = context_message(suite_id, era, payload)?;
    key.sign(&msg)
}

/// A dual signature: classical half plus PQC half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureBundle {
    /// Ed25519 signature bytes.
    pub classical_sig: Option<Vec<u8>>,
    /// ML-DSA-65 signature bytes.
    pub pqc_sig: Option<Vec<u8>>,
}

impl SignatureBundle {
    /// Constructs a bundle from optional halves.
    #[must_use]
    pub fn new(classical_sig: Option<Vec<u8>>, pqc_sig: Option<Vec<u8>>) -> Self {
        Self {
            classical_sig,
            pqc_sig,
        }
    }

    /// Checks both halves with distinct keys.
    #[must_use]
    pub fn verify(
        &self,
        classical_public_key: &PublicKey,
        pqc_public_key: &PublicKey,
        suite_id: &str,
        era: i64,
        payload: &[u8],
    ) -> bool {
        let (Some(classical_sig), Some(pqc_sig)) = (&self.classical_sig, &self.pqc_sig) else {
            return false;
        };
        let left = classical_public_key.public_bytes_raw();
        let right = pqc_public_key.public_bytes_raw();
        if constant_time_equal(&left, &right) {
            return false;
        }
        verify(classical_public_key, classical_sig, suite_id, era, payload)
            && verify(pqc_public_key, pqc_sig, suite_id, era, payload)
    }
}

/// Implemented by software and HSM signing keys.
pub trait SigningHalf {
    /// Returns the raw public key bytes.
    fn public_key_bytes(&self) -> Vec<u8>;
    /// Signs a message.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;
}

impl SigningHalf for Ed25519PrivateKey {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key().public_bytes_raw()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(Ed25519PrivateKey::sign(self, message))
    }
}

impl SigningHalf for MLDSA65PrivateKey {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key().public_bytes_raw()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        MLDSA65PrivateKey::sign(self, message)
    }
}

/// A signing half backed by a software key.
#[derive(Clone, Debug)]
pub struct SoftwareSigningHalf {
    key: PrivateKey,
}

impl SoftwareSigningHalf {
    /// Adapts an Ed25519 or ML-DSA-65 private key.
    #[must_use]
    pub fn new(private_key: impl Into<PrivateKey>) -> Self {
        Self {
            key: private_key.into(),
        }
    }

    /// Adapts an Ed25519 private key.
    #[must_use]
    pub fn from_ed25519(private_key: &Ed25519PrivateKey) -> Self {
        Self::new(private_key.clone())
    }

    /// Adapts an ML-DSA-65 private key.
    #[must_use]
    pub fn from_ml_dsa65(private_key: &MLDSA65PrivateKey) -> Self {
        Self::new(private_key.clone())
    }
}

impl SigningHalf for SoftwareSigningHalf {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.key.public_key_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.key.sign(message)
    }
}

/// A signing half backed by a caller-supplied HSM handle.
pub struct HsmSigningHalf {
    key: Box<dyn SigningHalf>,
}

impl fmt::Debug for HsmSigningHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HsmSigningHalf").finish_non_exhaustive()
    }
}

impl HsmSigningHalf {
    /// Wraps a caller-supplied signing half.
    #[must_use]
    pub fn new<K: SigningHalf + 'static>(key: K) -> Self {
        Self { key: Box::new(key) }
    }

    /// Wraps a caller-supplied boxed signing half.
    #[must_use]
    pub fn from_boxed(key: Box<dyn SigningHalf>) -> Self {
        Self { key }
    }

    /// Wraps an optional signing half, refusing `None`.
    pub fn from_option(key: Option<Box<dyn SigningHalf>>) -> Result<Self, SignError> {
        key.map(|key| Self { key }).ok_or(SignError::InvalidHsmKey)
    }
}

impl SigningHalf for HsmSigningHalf {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.key.public_key_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.key.sign(message)
    }
}

/// Signs with two distinct signing halves.
pub fn bundle_from_halves<C: SigningHalf + ?Sized, P: SigningHalf + ?Sized>(
    classical_half: &C,
    pqc_half: &P,
    suite_id: &str,
    era: i64,
    payload: &[u8],
) -> Result<SignatureBundle, SignError> {
    let classical_pub = classical_half.public_key_bytes();
    let pqc_pub = pqc_half.public_key_bytes();
    if classical_pub.is_empty() || pqc_pub.is_empty() {
        return Err(SignError::EmptySigningHalfPublicKey);
    }
    if constant_time_equal(&classical_pub, &pqc_pub) {
        return Err(SignError::DuplicateKeys);
    }
    let msg = context_message(suite_id, era, payload)?;
    let classical_sig = classical_half.sign(&msg)?;
    let pqc_sig = pqc_half.sign(&msg)?;
    Ok(SignatureBundle {
        classical_sig: Some(classical_sig),
        pqc_sig: Some(pqc_sig),
    })
}

/// Signs using software keys.
pub fn bundle_for<P: SigningHalf + ?Sized>(
    classical_key: &Ed25519PrivateKey,
    pqc_key: &P,
    suite_id: &str,
    era: i64,
    payload: &[u8],
) -> Result<SignatureBundle, SignError> {
    bundle_from_halves(classical_key, pqc_key, suite_id, era, payload)
}
