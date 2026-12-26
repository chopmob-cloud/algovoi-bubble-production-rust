// SPDX-License-Identifier: Apache-2.0
//! Custodian-bound era store with terminal destruction, ported from
//! `core/era_destroy.go` (frozen Bubble v1.0.1 additions).
//!
//! Era keys live only in an [`EraDestroyCustodian`]; the store directory holds
//! a random `store_id`, era sets and tombstones, never key material.
//! [`ReferenceCustodian`] is an in-process test double only and requires
//! `allow_insecure_sandbox`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use thiserror::Error;

use crate::core::bubble_life::{aes_gcm_decrypt, aes_gcm_encrypt, LIFE_MAX_EPOCH};
use crate::core::bytes::{
    bytes_to_hex, concat_bytes, constant_time_equal, hex_to_bytes, random_bytes, uint32_be,
    uint64_be, zeroize_bytes,
};
use crate::core::canon::{self, Value};
use crate::core::epoch_store::{
    atomic_write, lock_key, with_store_lock, StoreError, EPOCH_INDEX_NAME,
};

const INDEX_VERSION: i64 = 1;
const STORE_ID_BYTES: usize = 32;
const SEAL_MAGIC: &[u8] = b"BUBBLE-ERA-DESTROY-V1\0";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// Status: the era key is alive.
pub const STATUS_ALIVE: &str = "alive";
/// Status: the era key has been terminally destroyed.
pub const STATUS_DESTROYED: &str = "destroyed";
/// Status: destruction is pending or was interrupted.
pub const STATUS_PENDING: &str = "pending";
/// Status: the era is unknown to this store/custodian.
pub const STATUS_UNKNOWN: &str = "unknown";

/// Capabilities every custodian must provide.
pub const REQUIRED_CAPABILITIES: [&str; 2] = ["era-bound-key", "terminal-destroy"];

/// Base error for the custodian-bound era store and its typed subclasses.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EraDestroyError {
    /// Base era-store refusal.
    #[error("{0}")]
    Base(String),
    /// The store or custodian has no key for an era.
    #[error("{0}")]
    Unknown(String),
    /// The era key has been terminally destroyed.
    #[error("{0}")]
    Destroyed(String),
    /// A destroy is pending or was interrupted.
    #[error("{0}")]
    Pending(String),
    /// A custodian is missing required capabilities.
    #[error("{0}")]
    Unsupported(String),
    /// The custodian failed or refused an operation.
    #[error("{0}")]
    Custodian(String),
    /// An epoch-store or lock refusal surfaced by the store lock.
    #[error("{0}")]
    Store(String),
    /// An operating-system error raised while preparing the store root.
    #[error("{0}")]
    Io(String),
    /// Prune destroyed some eras but failed on others.
    #[error("{0}")]
    PruneIncomplete(Box<PruneIncompleteError>),
}

/// Details for [`EraDestroyError::PruneIncomplete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneIncompleteError {
    /// Reference message, e.g. `prune incomplete: destroyed 2; failed 1 (CustodianError)`.
    pub message: String,
    /// Eras destroyed before the failure.
    pub destroyed: Vec<i64>,
    /// Failed eras mapped to their refusal.
    pub failures: BTreeMap<i64, EraDestroyError>,
}

impl fmt::Display for PruneIncompleteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PruneIncompleteError {}

impl EraDestroyError {
    /// Returns the human-readable refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Base(message)
            | Self::Unknown(message)
            | Self::Destroyed(message)
            | Self::Pending(message)
            | Self::Unsupported(message)
            | Self::Custodian(message)
            | Self::Store(message)
            | Self::Io(message) => message,
            Self::PruneIncomplete(detail) => &detail.message,
        }
    }

    /// Returns the reference error class name.
    #[must_use]
    pub fn error_name(&self) -> &'static str {
        match self {
            Self::PruneIncomplete(_) => "PruneIncompleteError",
            Self::Unknown(_) => "EraUnknownError",
            Self::Destroyed(_) => "EraDestroyedError",
            Self::Pending(_) => "EraDestroyPendingError",
            Self::Unsupported(_) => "CustodianUnsupported",
            Self::Base(_) => "EraDestroyError",
            Self::Custodian(_) => "CustodianError",
            Self::Store(_) => "StoreError",
            Self::Io(_) => "PathError",
        }
    }

    /// Matches Go's `isEraDestroyError` classification.
    #[must_use]
    pub fn is_era_destroy_error(&self) -> bool {
        matches!(
            self,
            Self::Base(_)
                | Self::Unknown(_)
                | Self::Destroyed(_)
                | Self::Pending(_)
                | Self::Unsupported(_)
                | Self::PruneIncomplete(_)
        )
    }

    /// Reports whether this is an unknown-era refusal.
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }

    /// Reports whether this is a destroyed-era refusal.
    #[must_use]
    pub fn is_destroyed(&self) -> bool {
        matches!(self, Self::Destroyed(_))
    }

    /// Reports whether this is a custodian failure.
    #[must_use]
    pub fn is_custodian(&self) -> bool {
        matches!(self, Self::Custodian(_))
    }

    /// Builds a base refusal.
    #[must_use]
    pub fn base(message: impl Into<String>) -> Self {
        Self::Base(message.into())
    }

    /// Builds the composite prune-incomplete refusal with reference formatting.
    #[must_use]
    pub fn prune_incomplete(destroyed: Vec<i64>, failures: BTreeMap<i64, EraDestroyError>) -> Self {
        let destroyed_text = if destroyed.is_empty() {
            "none".to_owned()
        } else {
            destroyed
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut failure_parts = Vec::with_capacity(failures.len());
        for (era, error) in &failures {
            failure_parts.push(format!("{era} ({})", error.error_name()));
        }
        let message = format!(
            "prune incomplete: destroyed {destroyed_text}; failed {}",
            failure_parts.join(", ")
        );
        Self::PruneIncomplete(Box::new(PruneIncompleteError {
            message,
            destroyed,
            failures,
        }))
    }
}

impl From<StoreError> for EraDestroyError {
    fn from(error: StoreError) -> Self {
        Self::Store(error.message)
    }
}

fn check_era(era: i64) -> Result<(), EraDestroyError> {
    if era <= 0 {
        return Err(EraDestroyError::Base(
            "era must be an integer in [1, 2**64 - 1]".to_owned(),
        ));
    }
    Ok(())
}

fn check_epoch_habitat(epoch: i64, habitat: &[u8]) -> Result<(), EraDestroyError> {
    if !(1..=LIFE_MAX_EPOCH).contains(&epoch) {
        return Err(EraDestroyError::Base(
            "epoch must be an integer in [1, MAX_EPOCH]".to_owned(),
        ));
    }
    if habitat.len() > u32::MAX as usize {
        return Err(EraDestroyError::Base("habitat is too long".to_owned()));
    }
    Ok(())
}

fn check_store_id(store_id: &[u8]) -> Result<Vec<u8>, EraDestroyError> {
    if store_id.len() != STORE_ID_BYTES {
        return Err(EraDestroyError::Base(
            "store_id must be exactly 32 bytes".to_owned(),
        ));
    }
    Ok(store_id.to_vec())
}

fn seal_aad(store_id: &[u8], era: i64, epoch: i64, habitat: &[u8]) -> Vec<u8> {
    let len = u32::try_from(habitat.len()).unwrap_or(u32::MAX);
    concat_bytes(&[
        b"bubble-era-destroy-v1|",
        store_id,
        &uint64_be(era as u64),
        &uint64_be(epoch as u64),
        &uint32_be(len),
        habitat,
    ])
}

/// The boundary that holds per-era keys and destroys them terminally.
pub trait EraDestroyCustodian: Send + Sync {
    /// Returns the capability names this custodian provides.
    fn capabilities(&self) -> Vec<&'static str>;
    /// Creates a fresh independent era key.
    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError>;
    /// Encrypts plaintext under the custodian-held era key.
    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError>;
    /// Decrypts a blob under the custodian-held era key.
    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError>;
    /// Terminally destroys the era key; returns true only if this call did it.
    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError>;
    /// Reports the custodian-authoritative status.
    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError>;
    /// Wipes and closes the custodian.
    fn close(&self) -> Result<(), EraDestroyError>;
}

#[derive(Debug, Clone)]
struct EraDestroyIndex {
    store_id: Vec<u8>,
    eras: BTreeSet<i64>,
    destroyed: BTreeSet<i64>,
    pending: BTreeSet<i64>,
}

impl EraDestroyIndex {
    fn new(store_id: Vec<u8>) -> Self {
        Self {
            store_id,
            eras: BTreeSet::new(),
            destroyed: BTreeSet::new(),
            pending: BTreeSet::new(),
        }
    }
}

fn join_eras(set: &BTreeSet<i64>) -> String {
    set.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
}

fn index_to_json(index: &EraDestroyIndex) -> Vec<u8> {
    format!(
        "{{\"version\":{INDEX_VERSION},\"store_id\":\"{}\",\"eras\":[{}],\"destroyed\":[{}],\"pending\":[{}]}}",
        bytes_to_hex(&index.store_id),
        join_eras(&index.eras),
        join_eras(&index.destroyed),
        join_eras(&index.pending)
    )
    .into_bytes()
}

fn json_number_is_one(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Int(1)) => true,
        Some(Value::BigInt(n)) => i64::try_from(n).is_ok_and(|v| v == 1),
        Some(Value::Float(f)) => f.0 == 1.0,
        _ => false,
    }
}

fn index_read_set(obj: &canon::Object, name: &str) -> Result<BTreeSet<i64>, EraDestroyError> {
    let Some(Value::Array(items)) = obj.get(name) else {
        return Err(EraDestroyError::Base(format!(
            "store index field {name} is invalid"
        )));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let Value::Int(value) = item else {
            return Err(EraDestroyError::Base(format!(
                "store index field {name} has an invalid era"
            )));
        };
        if *value <= 0 {
            return Err(EraDestroyError::Base(format!(
                "store index field {name} has an invalid era"
            )));
        }
        if !out.insert(*value) {
            return Err(EraDestroyError::Base(format!(
                "store index field {name} has a duplicate"
            )));
        }
    }
    Ok(out)
}

fn index_from_bytes(raw: &[u8]) -> Result<EraDestroyIndex, EraDestroyError> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Err(EraDestroyError::Base("store index is corrupt".to_owned()));
    };
    let obj = match canon::loads(text) {
        Ok(obj) => obj,
        Err(error) if error.message == "top level JSON value must be an object" => {
            return Err(EraDestroyError::Base(
                "store index has an unsupported version".to_owned(),
            ));
        }
        Err(_) => {
            return Err(EraDestroyError::Base("store index is corrupt".to_owned()));
        }
    };
    if !json_number_is_one(obj.get("version")) {
        return Err(EraDestroyError::Base(
            "store index has an unsupported version".to_owned(),
        ));
    }
    let Some(Value::Str(store_hex_raw)) = obj.get("store_id") else {
        return Err(EraDestroyError::Base(
            "store index has an invalid store_id".to_owned(),
        ));
    };
    let store_hex = store_hex_raw.to_lowercase();
    if store_hex.len() != 2 * STORE_ID_BYTES
        || !store_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(EraDestroyError::Base(
            "store index has an invalid store_id".to_owned(),
        ));
    }
    let store_id = hex_to_bytes(&store_hex)
        .map_err(|_| EraDestroyError::Base("store index has an invalid store_id".to_owned()))?;
    let eras = index_read_set(&obj, "eras")?;
    let destroyed = index_read_set(&obj, "destroyed")?;
    let pending = index_read_set(&obj, "pending")?;
    for era in &eras {
        if destroyed.contains(era) {
            return Err(EraDestroyError::Base(
                "store index has inconsistent era sets".to_owned(),
            ));
        }
    }
    for era in &pending {
        if destroyed.contains(era) || !eras.contains(era) {
            return Err(EraDestroyError::Base(
                "store index has inconsistent era sets".to_owned(),
            ));
        }
    }
    Ok(EraDestroyIndex {
        store_id,
        eras,
        destroyed,
        pending,
    })
}

type EdLockTable = HashMap<String, &'static Mutex<()>>;

fn ed_store_locks() -> &'static Mutex<EdLockTable> {
    static LOCKS: OnceLock<Mutex<EdLockTable>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ed_store_lock_for(key: &str) -> &'static Mutex<()> {
    let mut table = ed_store_locks()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = table.get(key) {
        return existing;
    }
    let leaked: &'static Mutex<()> = Box::leak(Box::new(Mutex::new(())));
    table.insert(key.to_owned(), leaked);
    leaked
}

fn with_ed_store_lock<T>(root: &str, callback: impl FnOnce() -> T) -> T {
    let mutex = ed_store_lock_for(&lock_key(root));
    let _guard: MutexGuard<'static, ()> = mutex.lock().unwrap_or_else(PoisonError::into_inner);
    callback()
}

type SaveOverride = Box<dyn Fn(&EraDestroyIndex) -> Result<(), EraDestroyError> + Send + Sync>;

/// An era store backed by an [`EraDestroyCustodian`].
pub struct DestroyableEraStore {
    /// Store root directory.
    pub root: String,
    /// Retained window in eras.
    pub window: i64,
    custodian: Arc<dyn EraDestroyCustodian>,
    index_path: PathBuf,
    save_override: Option<SaveOverride>,
}

fn is_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.file_type().is_symlink(),
        Err(_) => false,
    }
}

impl DestroyableEraStore {
    /// Opens or creates a custodian-bound store (window defaults to 64).
    pub fn new(
        root: impl Into<String>,
        custodian: Arc<dyn EraDestroyCustodian>,
        window: Option<i64>,
    ) -> Result<Self, EraDestroyError> {
        let window = window.unwrap_or(64);
        if window < 1 {
            return Err(EraDestroyError::Base(
                "window must be an integer >= 1".to_owned(),
            ));
        }
        let caps = custodian.capabilities();
        let has_all = REQUIRED_CAPABILITIES
            .iter()
            .all(|required| caps.iter().any(|cap| cap == required));
        if !has_all {
            return Err(EraDestroyError::Unsupported(
                "custodian does not provide the required capabilities: era-bound-key, terminal-destroy"
                    .to_owned(),
            ));
        }
        let root = root.into();
        let root_path = Path::new(&root).to_path_buf();
        if is_symlink(&root_path) {
            return Err(EraDestroyError::Base(
                "store root must not be a symlink".to_owned(),
            ));
        }
        fs::create_dir_all(&root_path).map_err(|error| EraDestroyError::Io(error.to_string()))?;
        if is_symlink(&root_path) {
            return Err(EraDestroyError::Base(
                "store root must not be a symlink".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root_path, fs::Permissions::from_mode(0o700)).map_err(|_| {
                EraDestroyError::Base("cannot restrict store root permissions".to_owned())
            })?;
        }
        let store = Self {
            root,
            window,
            custodian,
            index_path: root_path.join(EPOCH_INDEX_NAME),
            save_override: None,
        };
        with_ed_store_lock(&store.root, || -> Result<(), EraDestroyError> {
            with_store_lock(&store.root, || {
                match fs::symlink_metadata(&store.index_path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        let store_id = random_bytes(STORE_ID_BYTES).map_err(|_| {
                            EraDestroyError::Base("random source failed".to_owned())
                        })?;
                        store.save_direct(&EraDestroyIndex::new(store_id))
                    }
                    _ => {
                        store.load()?;
                        Ok(())
                    }
                }
            })
        })?;
        Ok(store)
    }

    fn load(&self) -> Result<EraDestroyIndex, EraDestroyError> {
        let raw = match fs::read(&self.index_path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(EraDestroyError::Base("store index is missing".to_owned()));
            }
            Err(_) => {
                return Err(EraDestroyError::Base("cannot read store index".to_owned()));
            }
        };
        index_from_bytes(&raw)
    }

    fn save_direct(&self, index: &EraDestroyIndex) -> Result<(), EraDestroyError> {
        save_index_file(&self.index_path, index)
    }

    fn save(&self, index: &EraDestroyIndex) -> Result<(), EraDestroyError> {
        let Some(override_hook) = self.save_override.as_ref() else {
            return self.save_direct(index);
        };
        match override_hook(index) {
            Ok(()) => Ok(()),
            Err(error) if error.is_era_destroy_error() => Err(error),
            Err(_) => Err(EraDestroyError::Base("cannot save store index".to_owned())),
        }
    }

    fn require_readable(index: &EraDestroyIndex, era: i64) -> Result<(), EraDestroyError> {
        if index.destroyed.contains(&era) {
            return Err(EraDestroyError::Destroyed(
                "era has been destroyed".to_owned(),
            ));
        }
        if index.pending.contains(&era) {
            return Err(EraDestroyError::Pending(
                "era destruction is pending".to_owned(),
            ));
        }
        if !index.eras.contains(&era) {
            return Err(EraDestroyError::Unknown("unknown era".to_owned()));
        }
        Ok(())
    }

    /// Repairs a local tombstone after the custodian reports the era destroyed.
    fn record_custodian_destroyed(&self, era: i64) {
        let Ok(mut index) = self.load() else {
            return;
        };
        let mut changed = false;
        if index.eras.remove(&era) {
            changed = true;
        }
        if index.pending.remove(&era) {
            changed = true;
        }
        if index.destroyed.insert(era) {
            changed = true;
        }
        if changed {
            let _ = self.save(&index);
        }
    }

    /// Returns the random store id persisted in the index.
    pub fn store_id(&self) -> Result<Vec<u8>, EraDestroyError> {
        with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || {
                let index = self.load()?;
                Ok(index.store_id.clone())
            })
        })
    }

    /// Reports the custodian-authoritative status of an era.
    pub fn status(&self, era: i64) -> Result<String, EraDestroyError> {
        check_era(era)?;
        with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || {
                let index = self.load()?;
                if index.destroyed.contains(&era) {
                    return Ok(STATUS_DESTROYED.to_owned());
                }
                if index.pending.contains(&era) {
                    return Ok(STATUS_PENDING.to_owned());
                }
                if !index.eras.contains(&era) {
                    return Ok(STATUS_UNKNOWN.to_owned());
                }
                let custodian_status = match self.custodian.status(&index.store_id, era) {
                    Ok(status) => status,
                    Err(error) if error.is_unknown() => {
                        return Ok(STATUS_UNKNOWN.to_owned());
                    }
                    Err(_) => {
                        return Err(EraDestroyError::Custodian(
                            "custodian status failed".to_owned(),
                        ));
                    }
                };
                match custodian_status.as_str() {
                    STATUS_ALIVE => Ok(STATUS_ALIVE.to_owned()),
                    STATUS_PENDING => Ok(STATUS_PENDING.to_owned()),
                    STATUS_DESTROYED => {
                        self.record_custodian_destroyed(era);
                        Ok(STATUS_DESTROYED.to_owned())
                    }
                    STATUS_UNKNOWN => Ok(STATUS_UNKNOWN.to_owned()),
                    _ => Err(EraDestroyError::Custodian(
                        "custodian returned an unknown status value".to_owned(),
                    )),
                }
            })
        })
    }

    /// Returns the index eras whose custodian status is alive.
    pub fn eras(&self) -> Result<Vec<i64>, EraDestroyError> {
        let candidates = with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || -> Result<Vec<i64>, EraDestroyError> {
                let index = self.load()?;
                Ok(index
                    .eras
                    .iter()
                    .copied()
                    .filter(|era| !index.pending.contains(era))
                    .collect())
            })
        })?;
        let mut out = Vec::new();
        for era in candidates {
            let status = self.status(era)?;
            if status == STATUS_ALIVE {
                out.push(era);
            }
        }
        Ok(out)
    }

    /// Asks the custodian for a fresh independent era key and records the era.
    pub fn create(&self, era: i64) -> Result<(), EraDestroyError> {
        check_era(era)?;
        with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || {
                let mut index = self.load()?;
                if index.destroyed.contains(&era) {
                    return Err(EraDestroyError::Destroyed(
                        "cannot re-create a destroyed era".to_owned(),
                    ));
                }
                if index.pending.contains(&era) {
                    return Err(EraDestroyError::Pending(
                        "era destruction is pending".to_owned(),
                    ));
                }
                if index.eras.contains(&era) {
                    return Err(EraDestroyError::Base("era already exists".to_owned()));
                }
                if let Err(error) = self.custodian.create(&index.store_id, era) {
                    if error.is_era_destroy_error() {
                        return Err(error);
                    }
                    return Err(EraDestroyError::Custodian(
                        "custodian create failed".to_owned(),
                    ));
                }
                index.eras.insert(era);
                if let Err(error) = self.save(&index) {
                    if error.is_era_destroy_error() {
                        return Err(error);
                    }
                    return Err(EraDestroyError::Base("cannot save store index".to_owned()));
                }
                Ok(())
            })
        })
    }

    /// Encrypts plaintext under the custodian-held era key.
    pub fn seal(
        &self,
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        check_era(era)?;
        check_epoch_habitat(epoch, habitat)?;
        with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || {
                let index = self.load()?;
                Self::require_readable(&index, era)?;
                match self
                    .custodian
                    .seal(&index.store_id, era, plaintext, epoch, habitat)
                {
                    Ok(blob) => Ok(blob),
                    Err(error) => {
                        if error.is_destroyed() {
                            self.record_custodian_destroyed(era);
                        }
                        if error.is_era_destroy_error() {
                            return Err(error);
                        }
                        Err(EraDestroyError::Custodian(
                            "custodian seal failed".to_owned(),
                        ))
                    }
                }
            })
        })
    }

    /// Decrypts a blob under the custodian-held era key.
    pub fn open(
        &self,
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        check_era(era)?;
        check_epoch_habitat(epoch, habitat)?;
        with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || {
                let index = self.load()?;
                Self::require_readable(&index, era)?;
                match self
                    .custodian
                    .open(&index.store_id, era, blob, epoch, habitat)
                {
                    Ok(plaintext) => Ok(plaintext),
                    Err(error) => {
                        if error.is_destroyed() {
                            self.record_custodian_destroyed(era);
                        }
                        if error.is_era_destroy_error() {
                            return Err(error);
                        }
                        Err(EraDestroyError::Custodian(
                            "custodian open failed".to_owned(),
                        ))
                    }
                }
            })
        })
    }

    /// Terminally destroys the era key and records a tombstone.
    pub fn destroy(&self, era: i64) -> Result<bool, EraDestroyError> {
        check_era(era)?;
        let mut destroyed_now = false;
        with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || {
                let mut index = self.load()?;
                if index.destroyed.contains(&era) {
                    destroyed_now = false;
                    return Ok(());
                }
                if !index.eras.contains(&era) && !index.pending.contains(&era) {
                    let custodian_status = match self.custodian.status(&index.store_id, era) {
                        Ok(status) => status,
                        Err(error) if error.is_unknown() => STATUS_UNKNOWN.to_owned(),
                        Err(_) => {
                            return Err(EraDestroyError::Custodian(
                                "custodian status failed".to_owned(),
                            ));
                        }
                    };
                    if custodian_status == STATUS_DESTROYED {
                        index.destroyed.insert(era);
                        return self.save(&index);
                    }
                    if custodian_status == STATUS_ALIVE || custodian_status == STATUS_PENDING {
                        index.eras.insert(era);
                    } else if custodian_status == STATUS_UNKNOWN {
                        return Err(EraDestroyError::Unknown("unknown era".to_owned()));
                    } else {
                        return Err(EraDestroyError::Custodian(
                            "custodian returned an unknown status value".to_owned(),
                        ));
                    }
                }
                if !index.pending.contains(&era) {
                    index.pending.insert(era);
                    self.save(&index)?;
                }
                match self.custodian.destroy(&index.store_id, era) {
                    Ok(did_destroy) => destroyed_now = did_destroy,
                    Err(error) => {
                        if error.is_unknown() {
                            destroyed_now = false;
                        } else if error.is_era_destroy_error() {
                            return Err(error);
                        } else {
                            return Err(EraDestroyError::Custodian(
                                "custodian destroy failed".to_owned(),
                            ));
                        }
                    }
                }
                let status = match self.custodian.status(&index.store_id, era) {
                    Ok(status) => status,
                    Err(error) if error.is_unknown() => STATUS_UNKNOWN.to_owned(),
                    Err(_) => {
                        return Err(EraDestroyError::Custodian(
                            "custodian status failed".to_owned(),
                        ));
                    }
                };
                if status == STATUS_ALIVE || status == STATUS_PENDING {
                    return Err(EraDestroyError::Custodian(
                        "custodian did not report the era as destroyed after destroy".to_owned(),
                    ));
                }
                if status != STATUS_DESTROYED && status != STATUS_UNKNOWN {
                    return Err(EraDestroyError::Custodian(
                        "custodian returned an unknown status value".to_owned(),
                    ));
                }
                if status == STATUS_UNKNOWN && !destroyed_now {
                    return Err(EraDestroyError::Custodian(
                        "custodian did not confirm destruction; era left pending".to_owned(),
                    ));
                }
                index.eras.remove(&era);
                index.pending.remove(&era);
                index.destroyed.insert(era);
                self.save(&index)
            })
        })?;
        Ok(destroyed_now)
    }

    /// Destroys eras older than `current - window`, attempting every candidate.
    pub fn prune(&self, current: i64) -> Result<Vec<i64>, EraDestroyError> {
        if current < 0 {
            return Err(EraDestroyError::Base(
                "current must be a non-negative integer".to_owned(),
            ));
        }
        let threshold = current.saturating_sub(self.window);
        if threshold <= 1 {
            return Ok(Vec::new());
        }
        let candidates = with_ed_store_lock(&self.root, || {
            with_store_lock(&self.root, || -> Result<Vec<i64>, EraDestroyError> {
                let index = self.load()?;
                Ok(index
                    .eras
                    .iter()
                    .copied()
                    .filter(|era| *era < threshold)
                    .collect())
            })
        })?;
        let mut destroyed = Vec::new();
        let mut failures = BTreeMap::new();
        for era in candidates {
            match self.destroy(era) {
                Ok(true) => destroyed.push(era),
                Ok(false) => {}
                Err(error) if error.is_era_destroy_error() || error.is_custodian() => {
                    failures.insert(era, error);
                }
                Err(error) => return Err(error),
            }
        }
        if !failures.is_empty() {
            return Err(EraDestroyError::prune_incomplete(destroyed, failures));
        }
        Ok(destroyed)
    }

    /// Test seam: installs a custom save override.
    #[cfg(test)]
    fn set_save_override(&mut self, hook: Option<SaveOverride>) {
        self.save_override = hook;
    }
}

fn save_index_file(index_path: &Path, index: &EraDestroyIndex) -> Result<(), EraDestroyError> {
    let raw = index_to_json(index);
    atomic_write(index_path, &raw)
        .map_err(|_| EraDestroyError::Base("cannot save store index".to_owned()))
}

/// Options for [`ReferenceCustodian`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReferenceCustodianOptions {
    /// Must be true to acknowledge the custodian is an in-process test double.
    pub allow_insecure_sandbox: bool,
}

struct ReferenceState {
    keys: HashMap<String, Vec<u8>>,
    destroyed: HashSet<String>,
    closed: bool,
}

/// In-memory custodian for tests and demos only.
pub struct ReferenceCustodian {
    state: Mutex<ReferenceState>,
}

impl ReferenceCustodian {
    /// Constructs the in-process test custodian; refuses unless
    /// `allow_insecure_sandbox` is true.
    pub fn new(options: ReferenceCustodianOptions) -> Result<Self, EraDestroyError> {
        if !options.allow_insecure_sandbox {
            return Err(EraDestroyError::Custodian(
                "ReferenceCustodian is a test double; pass allowInsecureSandbox=True".to_owned(),
            ));
        }
        Ok(Self {
            state: Mutex::new(ReferenceState {
                keys: HashMap::new(),
                destroyed: HashSet::new(),
                closed: false,
            }),
        })
    }

    fn require_open(state: &ReferenceState) -> Result<(), EraDestroyError> {
        if state.closed {
            return Err(EraDestroyError::Custodian("custodian is closed".to_owned()));
        }
        Ok(())
    }

    fn entry_key(store_id: &[u8], era: i64) -> Result<(Vec<u8>, String), EraDestroyError> {
        let id = check_store_id(store_id)?;
        check_era(era)?;
        let key = format!("{}:{era}", bytes_to_hex(&id));
        Ok((id, key))
    }

    fn key_for<'a>(state: &'a ReferenceState, key: &str) -> Result<&'a Vec<u8>, EraDestroyError> {
        if state.destroyed.contains(key) {
            return Err(EraDestroyError::Destroyed(
                "era has been destroyed".to_owned(),
            ));
        }
        state.keys.get(key).ok_or_else(|| {
            EraDestroyError::Unknown("era key does not exist in the custodian".to_owned())
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, ReferenceState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EraDestroyCustodian for ReferenceCustodian {
    fn capabilities(&self) -> Vec<&'static str> {
        vec!["era-bound-key", "terminal-destroy", "reference-sandbox"]
    }

    fn create(&self, store_id: &[u8], era: i64) -> Result<(), EraDestroyError> {
        let mut state = self.lock_state();
        Self::require_open(&state)?;
        let (_, key) = Self::entry_key(store_id, era)?;
        if state.destroyed.contains(&key) {
            return Err(EraDestroyError::Destroyed(
                "cannot re-create a destroyed era".to_owned(),
            ));
        }
        if state.keys.contains_key(&key) {
            return Ok(());
        }
        let key_bytes = random_bytes(32)
            .map_err(|_| EraDestroyError::Custodian("random source failed".to_owned()))?;
        state.keys.insert(key, key_bytes);
        Ok(())
    }

    fn seal(
        &self,
        store_id: &[u8],
        era: i64,
        plaintext: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        let state = self.lock_state();
        Self::require_open(&state)?;
        let (id, key) = Self::entry_key(store_id, era)?;
        let key_bytes = Self::key_for(&state, &key)?;
        if let Err(error) = check_epoch_habitat(epoch, habitat) {
            return Err(EraDestroyError::Custodian(format!(
                "seal refused: {}",
                error.message()
            )));
        }
        let aad = seal_aad(&id, era, epoch, habitat);
        let nonce = random_bytes(NONCE_BYTES).map_err(|_| {
            EraDestroyError::Custodian("seal refused: random source failed".to_owned())
        })?;
        let ciphertext = aes_gcm_encrypt(key_bytes, &nonce, plaintext, &aad).map_err(|()| {
            EraDestroyError::Custodian("seal refused: encryption failed".to_owned())
        })?;
        let mut out = Vec::with_capacity(SEAL_MAGIC.len() + NONCE_BYTES + ciphertext.len());
        out.extend_from_slice(SEAL_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn open(
        &self,
        store_id: &[u8],
        era: i64,
        blob: &[u8],
        epoch: i64,
        habitat: &[u8],
    ) -> Result<Vec<u8>, EraDestroyError> {
        let state = self.lock_state();
        Self::require_open(&state)?;
        let (id, key) = Self::entry_key(store_id, era)?;
        let key_bytes = Self::key_for(&state, &key)?;
        if let Err(error) = check_epoch_habitat(epoch, habitat) {
            return Err(EraDestroyError::Custodian(format!(
                "open refused: {}",
                error.message()
            )));
        }
        if blob.len() < SEAL_MAGIC.len() + NONCE_BYTES + TAG_BYTES
            || !constant_time_equal(&blob[..SEAL_MAGIC.len()], SEAL_MAGIC)
        {
            return Err(EraDestroyError::Custodian(
                "open refused: blob is not a valid era-destroy seal".to_owned(),
            ));
        }
        let nonce = &blob[SEAL_MAGIC.len()..SEAL_MAGIC.len() + NONCE_BYTES];
        let ciphertext = &blob[SEAL_MAGIC.len() + NONCE_BYTES..];
        let aad = seal_aad(&id, era, epoch, habitat);
        aes_gcm_decrypt(key_bytes, nonce, ciphertext, &aad)
            .map_err(|()| EraDestroyError::Custodian("open refused: decryption failed".to_owned()))
    }

    fn destroy(&self, store_id: &[u8], era: i64) -> Result<bool, EraDestroyError> {
        let mut state = self.lock_state();
        Self::require_open(&state)?;
        let (_, key) = Self::entry_key(store_id, era)?;
        if state.destroyed.contains(&key) {
            return Ok(false);
        }
        let Some(mut key_bytes) = state.keys.remove(&key) else {
            return Err(EraDestroyError::Unknown(
                "era key does not exist in the custodian".to_owned(),
            ));
        };
        zeroize_bytes(&mut key_bytes);
        state.destroyed.insert(key);
        Ok(true)
    }

    fn status(&self, store_id: &[u8], era: i64) -> Result<String, EraDestroyError> {
        let state = self.lock_state();
        Self::require_open(&state)?;
        let (_, key) = Self::entry_key(store_id, era)?;
        if state.destroyed.contains(&key) {
            return Ok(STATUS_DESTROYED.to_owned());
        }
        if state.keys.contains_key(&key) {
            return Ok(STATUS_ALIVE.to_owned());
        }
        Ok(STATUS_UNKNOWN.to_owned())
    }

    fn close(&self) -> Result<(), EraDestroyError> {
        let mut state = self.lock_state();
        if state.closed {
            return Ok(());
        }
        for key_bytes in state.keys.values_mut() {
            zeroize_bytes(key_bytes);
        }
        state.keys.clear();
        state.closed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_root() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir();
        loop {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = base.join(format!(
                "algovoi-bp-era-destroy-unit-{}-{nanos}-{n}",
                std::process::id()
            ));
            if fs::create_dir_all(&path).is_ok() {
                return path;
            }
        }
    }

    fn sandbox() -> ReferenceCustodian {
        ReferenceCustodian::new(ReferenceCustodianOptions {
            allow_insecure_sandbox: true,
        })
        .expect("sandbox custodian")
    }

    fn expect_custodian(err: EraDestroyError, label: &str) -> String {
        match err {
            EraDestroyError::Custodian(message) => message,
            other => panic!("{label}: expected CustodianError, got {other:?}"),
        }
    }

    #[test]
    fn store_holds_no_key_material() {
        let cust = Arc::new(sandbox());
        let temp = temp_root();
        let root = temp.join("store");
        let root_text = root.to_string_lossy().into_owned();
        let store = DestroyableEraStore::new(&root_text, cust.clone(), Some(3)).expect("store");
        let plaintext = b"terminal secret";
        store.create(1).expect("create 1");
        let blob = store.seal(1, plaintext, 1, b"h").expect("seal");
        assert_eq!(
            blob.len(),
            SEAL_MAGIC.len() + NONCE_BYTES + TAG_BYTES + plaintext.len()
        );
        let store_id = store.store_id().expect("store id");
        let (_, key) = ReferenceCustodian::entry_key(&store_id, 1).expect("entry key");
        let raw_key = {
            let state = cust.lock_state();
            state.keys.get(&key).cloned().expect("key stored")
        };
        assert_eq!(raw_key.len(), 32);
        let index_raw = fs::read(&store.index_path).expect("read index");
        assert!(!index_raw
            .windows(raw_key.len())
            .any(|w| w == raw_key.as_slice()));
        assert!(!index_raw
            .windows(plaintext.len())
            .any(|w| w == plaintext.as_slice()));
        let text = String::from_utf8(index_raw).expect("utf8");
        assert!(!text.contains(&bytes_to_hex(&raw_key)));
        assert!(!text.contains("vault_key"));
        assert!(!text.contains("key"));
        let parsed = canon::loads(&text).expect("parse index");
        let keys: Vec<&str> = parsed.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["destroyed", "eras", "pending", "store_id", "version"]
        );
        for entry in fs::read_dir(&root).expect("read root") {
            let entry = entry.expect("entry");
            let name = entry.file_name();
            let name_text = name.to_string_lossy();
            let raw = fs::read(entry.path()).expect("read entry");
            assert!(!raw.windows(raw_key.len()).any(|w| w == raw_key.as_slice()));
            let entry_text = String::from_utf8_lossy(&raw);
            assert!(!entry_text.contains(&bytes_to_hex(&raw_key)));
            assert!(!entry_text.contains(&bytes_to_hex(plaintext)));
            let _ = name_text;
        }
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn destroy_when_custodian_key_lost_leaves_pending() {
        let cust = Arc::new(sandbox());
        let temp = temp_root();
        let store =
            DestroyableEraStore::new(temp.join("store").to_string_lossy(), cust.clone(), Some(3))
                .expect("store");
        store.create(7).expect("create 7");
        let blob = store.seal(7, b"orphaned", 7, b"h").expect("seal");
        let store_id = store.store_id().expect("store id");
        let (_, key) = ReferenceCustodian::entry_key(&store_id, 7).expect("entry key");
        cust.lock_state().keys.remove(&key);
        let message = expect_custodian(store.destroy(7).unwrap_err(), "key lost");
        assert!(message.contains("did not confirm destruction"));
        assert_eq!(store.status(7).expect("status"), STATUS_PENDING);
        assert!(matches!(
            store.open(7, &blob, 7, b"h").unwrap_err(),
            EraDestroyError::Pending(_)
        ));
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn closed_custodian_wipes_keys_and_refuses() {
        let cust = Arc::new(sandbox());
        let temp = temp_root();
        let store =
            DestroyableEraStore::new(temp.join("store").to_string_lossy(), cust.clone(), Some(3))
                .expect("store");
        store.create(1).expect("create 1");
        let blob = store.seal(1, b"x", 1, b"h").expect("seal");
        let store_id = store.store_id().expect("store id");
        assert_eq!(cust.lock_state().keys.len(), 1);
        cust.close().expect("close");
        assert!(cust.lock_state().keys.is_empty());
        let message = expect_custodian(cust.status(&store_id, 1).unwrap_err(), "closed status");
        assert_eq!(message, "custodian is closed");
        let message = expect_custodian(store.open(1, &blob, 1, b"h").unwrap_err(), "closed open");
        assert_eq!(message, "custodian open failed");
        let message = expect_custodian(store.seal(1, b"x", 1, b"h").unwrap_err(), "closed seal");
        assert_eq!(message, "custodian seal failed");
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn failed_create_index_save_can_be_retried() {
        let cust = Arc::new(sandbox());
        let temp = temp_root();
        let mut store =
            DestroyableEraStore::new(temp.join("store").to_string_lossy(), cust, Some(3))
                .expect("store");
        let index_path = store.index_path.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_hook = attempts.clone();
        store.set_save_override(Some(Box::new(move |index: &EraDestroyIndex| {
            let attempt = attempts_hook.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                return Err(EraDestroyError::Base(
                    "simulated create save failure".to_owned(),
                ));
            }
            save_index_file(&index_path, index)
        })));
        let err = store.create(1).unwrap_err();
        assert!(err.message().contains("simulated create save failure"));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        store.create(1).expect("retry create");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let blob = store.seal(1, b"adopted key", 1, b"h").expect("seal");
        assert_eq!(store.open(1, &blob, 1, b"h").expect("open"), b"adopted key");
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn final_index_save_failure_leaves_destroy_pending_and_retryable() {
        let cust = Arc::new(sandbox());
        let temp = temp_root();
        let mut store =
            DestroyableEraStore::new(temp.join("store").to_string_lossy(), cust, Some(3))
                .expect("store");
        store.create(7).expect("create 7");
        let blob = store.seal(7, b"retry destroy", 7, b"h").expect("seal");
        let index_path = store.index_path.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_hook = attempts.clone();
        store.set_save_override(Some(Box::new(move |index: &EraDestroyIndex| {
            let attempt = attempts_hook.fetch_add(1, Ordering::SeqCst);
            if attempt == 1 {
                return Err(EraDestroyError::Base(
                    "simulated final save failure".to_owned(),
                ));
            }
            save_index_file(&index_path, index)
        })));
        let err = store.destroy(7).unwrap_err();
        assert!(err.message().contains("simulated final save failure"));
        assert_eq!(store.status(7).expect("status"), STATUS_PENDING);
        assert!(matches!(
            store.open(7, &blob, 7, b"h").unwrap_err(),
            EraDestroyError::Pending(_)
        ));
        assert!(!store.destroy(7).expect("retry destroy"));
        assert_eq!(store.status(7).expect("status"), STATUS_DESTROYED);
        assert!(matches!(
            store.open(7, &blob, 7, b"h").unwrap_err(),
            EraDestroyError::Destroyed(_)
        ));
        let _ = fs::remove_dir_all(&temp);
    }
}
