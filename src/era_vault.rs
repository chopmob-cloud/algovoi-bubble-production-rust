// SPDX-License-Identifier: Apache-2.0
//! Era vault bindings ported from `era_vault.go`, the Python reference
//! `era_vault.py` and the TypeScript reference.
//!
//! The share-derived functions are the legacy `EpochStore` path: they derive
//! a per-root, per-habitat vault key from root shares and cannot make terminal
//! destruction claims against a retained root. [`TerminalEraVault`] is the
//! custodian-bound path that keeps per-era keys only inside an injected
//! [`EraDestroyCustodian`] and writes just a random store id, era sets and
//! tombstones to the vault directory.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::bubble_life;
use crate::core::bytes::concat_bytes;
use crate::core::epoch_store::{EpochStore, StoreError};
use crate::core::era_custody::{with_custody, CustodyMetadata};
use crate::core::era_destroy::{DestroyableEraStore, EraDestroyCustodian, EraDestroyError};

/// Vault key suite identifier.
pub const VAULT_SUITE: &str = "bubble-production-era-vault-v1";
/// Vault key purpose.
pub const VAULT_PURPOSE: &str = "era-vault";
/// Default vault retention window.
pub const VAULT_WINDOW: i64 = 64;

/// Era vault refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct EraVaultError {
    /// Human-readable refusal message.
    pub message: String,
    /// Partial destruction progress when a prune refused partway through.
    ///
    /// The Go baseline returns `(destroyed, error)`; Rust carries the partial
    /// list on the refusal so no progress information is lost.
    pub destroyed: Option<Vec<i64>>,
}

impl EraVaultError {
    /// Constructs a refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            destroyed: None,
        }
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

fn vault_key(
    shards: &[Vec<u8>],
    metadata: &CustodyMetadata,
    habitat: &[u8],
) -> Result<Vec<u8>, EraVaultError> {
    // Era identity is bound by the EpochStore AAD and bubble_life AAD; the
    // vault key is per root and habitat so a wrong habitat cannot destroy or
    // open an era in the same store.
    let digest = Sha256::digest(concat_bytes(&[b"bubble-production-era-vault|", habitat])).to_vec();
    with_custody(shards, metadata.clone(), |custody| {
        custody.derive_era_key(VAULT_SUITE, 1, &digest, &digest, VAULT_PURPOSE)
    })
    .map_err(|_| EraVaultError::new("era vault key derivation failed"))
}

/// Derives the legacy share-derived vault key for a root and habitat.
pub fn vault_key_from_shares(
    shards: &[Vec<u8>],
    metadata: &CustodyMetadata,
    habitat: &[u8],
) -> Result<Vec<u8>, EraVaultError> {
    vault_key(shards, metadata, habitat)
}

fn open_store(store_path: &str) -> Result<EpochStore, EraVaultError> {
    EpochStore::new(store_path, VAULT_WINDOW)
        .map_err(|error| EraVaultError::new(format!("era vault store refused: {}", error.message)))
}

fn era_key(store: &mut EpochStore, era: i64, key: &[u8]) -> Result<Vec<u8>, StoreError> {
    match store.get(era, key, None) {
        Ok(value) => Ok(value),
        Err(error) if error.message == "unknown era" => match store.create(era, key) {
            Ok(value) => Ok(value),
            Err(_) => store.get(era, key, None),
        },
        Err(error) => Err(error),
    }
}

/// Seals plaintext in the legacy share-derived vault.
pub fn seal_with_shares(
    plaintext: &[u8],
    store_path: &str,
    shards: &[Vec<u8>],
    metadata: &CustodyMetadata,
    era: i64,
    habitat: &[u8],
) -> Result<Vec<u8>, EraVaultError> {
    let key = vault_key(shards, metadata, habitat)?;
    let mut store = open_store(store_path)?;
    let era_key = era_key(&mut store, era, &key)
        .map_err(|error| EraVaultError::new(format!("era vault seal failed: {}", error.message)))?;
    bubble_life::seal(&era_key, plaintext, era, habitat)
        .map_err(|error| EraVaultError::new(format!("era vault seal failed: {}", error.message)))
}

/// Opens a blob from the legacy share-derived vault.
pub fn open_with_shares(
    blob: &[u8],
    store_path: &str,
    shards: &[Vec<u8>],
    metadata: &CustodyMetadata,
    era: i64,
    habitat: &[u8],
) -> Result<Vec<u8>, EraVaultError> {
    let key = vault_key(shards, metadata, habitat)?;
    let mut store = open_store(store_path)?;
    let era_key = era_key(&mut store, era, &key)
        .map_err(|error| EraVaultError::new(format!("era vault open failed: {}", error.message)))?;
    bubble_life::open(&era_key, blob, era, habitat)
        .map_err(|error| EraVaultError::new(format!("era vault open failed: {}", error.message)))
}

/// Legacy share-derived vault destroy; not terminal against a retained root.
pub fn destroy_era(
    store_path: &str,
    shards: &[Vec<u8>],
    metadata: &CustodyMetadata,
    era: i64,
    habitat: &[u8],
) -> Result<bool, EraVaultError> {
    let key = vault_key(shards, metadata, habitat)?;
    let mut store = open_store(store_path)?;
    store
        .destroy(era, &key)
        .map_err(|error| EraVaultError::new(format!("era vault destroy failed: {}", error.message)))
}

fn wrap_terminal(error: EraDestroyError, prefix: &str) -> EraVaultError {
    EraVaultError::new(format!("{prefix}: {}", error.message()))
}

/// Custodian-bound era vault with terminal destroy support.
///
/// The vault directory holds only `index.json` (store id, era sets and
/// tombstones). The custodian is the sole key boundary. Supply a real
/// non-exportable custodian with no restorable key backup for a destruction
/// guarantee; [`ReferenceCustodian`](crate::core::era_destroy::ReferenceCustodian)
/// is for tests and demos only.
pub struct TerminalEraVault {
    store: DestroyableEraStore,
    /// Effective retention window.
    pub window: i64,
}

impl TerminalEraVault {
    /// Opens or creates a custodian-bound vault; `window` defaults to
    /// [`VAULT_WINDOW`].
    pub fn new(
        store_path: &str,
        custodian: Arc<dyn EraDestroyCustodian>,
        window: Option<i64>,
    ) -> Result<Self, EraVaultError> {
        let window = window.unwrap_or(VAULT_WINDOW);
        let store = DestroyableEraStore::new(store_path, custodian, Some(window))
            .map_err(|error| wrap_terminal(error, "era vault store refused"))?;
        Ok(Self { store, window })
    }

    /// Returns the random store identifier.
    pub fn store_id(&self) -> Result<Vec<u8>, EraVaultError> {
        self.store
            .store_id()
            .map_err(|error| wrap_terminal(error, "era vault store refused"))
    }

    /// Explicitly creates an era key slot.
    pub fn create(&self, era: i64) -> Result<(), EraVaultError> {
        self.store
            .create(era)
            .map_err(|error| wrap_terminal(error, "era vault create failed"))
    }

    /// Seals plaintext, auto-creating an unknown era under the custodian.
    pub fn seal(
        &self,
        plaintext: &[u8],
        era: i64,
        habitat: &[u8],
        epoch: Option<i64>,
    ) -> Result<Vec<u8>, EraVaultError> {
        let epoch_value = epoch.unwrap_or(era);
        match self.store.seal(era, plaintext, epoch_value, habitat) {
            Ok(blob) => Ok(blob),
            Err(EraDestroyError::Unknown(_)) => {
                if let Err(error) = self.store.create(era) {
                    return Err(wrap_terminal(error, "era vault seal failed"));
                }
                self.store
                    .seal(era, plaintext, epoch_value, habitat)
                    .map_err(|error| wrap_terminal(error, "era vault seal failed"))
            }
            Err(error) => Err(wrap_terminal(error, "era vault seal failed")),
        }
    }

    /// Opens a blob under the custodian-held era key.
    pub fn open(
        &self,
        blob: &[u8],
        era: i64,
        habitat: &[u8],
        epoch: Option<i64>,
    ) -> Result<Vec<u8>, EraVaultError> {
        let epoch_value = epoch.unwrap_or(era);
        self.store
            .open(era, blob, epoch_value, habitat)
            .map_err(|error| wrap_terminal(error, "era vault open failed"))
    }

    /// Terminally destroys the custodian-held era key and writes a tombstone.
    pub fn destroy(&self, era: i64) -> Result<bool, EraVaultError> {
        self.store
            .destroy(era)
            .map_err(|error| wrap_terminal(error, "era vault destroy failed"))
    }

    /// Returns the era status (`alive`, `destroyed`, `pending` or `unknown`).
    pub fn status(&self, era: i64) -> Result<String, EraVaultError> {
        self.store
            .status(era)
            .map_err(|error| wrap_terminal(error, "era vault status failed"))
    }

    /// Lists eras known to the store index.
    pub fn eras(&self) -> Result<Vec<i64>, EraVaultError> {
        self.store
            .eras()
            .map_err(|error| wrap_terminal(error, "era vault eras failed"))
    }

    /// Destroys eras outside the retention window.
    ///
    /// On an incomplete prune the returned refusal carries the destroyed eras
    /// in [`EraVaultError::destroyed`].
    pub fn prune(&self, current: i64) -> Result<Vec<i64>, EraVaultError> {
        match self.store.prune(current) {
            Ok(destroyed) => Ok(destroyed),
            Err(EraDestroyError::PruneIncomplete(detail)) => Err(EraVaultError {
                message: format!("era vault prune failed: {}", detail.message),
                destroyed: Some(detail.destroyed.clone()),
            }),
            Err(error) => Err(wrap_terminal(error, "era vault prune failed")),
        }
    }
}
