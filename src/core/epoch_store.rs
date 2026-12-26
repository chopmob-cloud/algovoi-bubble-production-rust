// SPDX-License-Identifier: Apache-2.0
//! Encrypted at-rest era key store ported from `core/epoch_store.go`.
//!
//! Per-era keys are AES-256-GCM encrypted with the era as AAD. Destruction is
//! tombstoned with a two-phase pending index, and [`with_store_lock`]
//! serialises cooperating threads and processes over a store root.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use thiserror::Error;

use crate::core::bubble_life::{aes_gcm_decrypt, aes_gcm_encrypt};
use crate::core::bytes::{bytes_to_hex, constant_time_equal, random_bytes, uint64_be};
use crate::core::canon::{self, Value};

/// Lock file name inside a store root.
pub const EPOCH_LOCK_NAME: &str = ".epoch-store.lock";
/// Index file name inside a store root.
pub const EPOCH_INDEX_NAME: &str = "index.json";

/// Reports an epoch-store refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct StoreError {
    /// Human-readable refusal message.
    pub message: String,
}

impl StoreError {
    /// Constructs a store error.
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

fn store_err(message: impl Into<String>) -> StoreError {
    StoreError::new(message)
}

type LockTable = HashMap<String, &'static Mutex<()>>;

fn store_locks() -> &'static Mutex<LockTable> {
    static LOCKS: OnceLock<Mutex<LockTable>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn lock_key(root: &str) -> String {
    let abs = std::path::absolute(root).unwrap_or_else(|_| PathBuf::from(root));
    let text = abs.to_string_lossy().into_owned();
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text
    }
}

fn store_lock_for(key: &str) -> &'static Mutex<()> {
    let mut table = store_locks().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = table.get(key) {
        return existing;
    }
    let leaked: &'static Mutex<()> = Box::leak(Box::new(Mutex::new(())));
    table.insert(key.to_owned(), leaked);
    leaked
}

fn store_lock_payload() -> String {
    let token = match random_bytes(8) {
        Ok(bytes) => bytes_to_hex(&bytes),
        Err(_) => "0".to_owned(),
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    format!("{} {} {}\n", std::process::id(), nanos, token)
}

fn store_lock_stale(raw: &str, mtime: SystemTime) -> bool {
    let text = raw.trim();
    if text.is_empty() {
        let elapsed = SystemTime::now().duration_since(mtime).unwrap_or_default();
        return elapsed > Duration::from_secs(5);
    }
    let Some(first) = text.split_whitespace().next() else {
        return true;
    };
    let Ok(pid) = first.parse::<i64>() else {
        return true;
    };
    if pid <= 0 || pid == i64::from(std::process::id()) {
        return true;
    }
    !process_alive(pid)
}

fn process_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(raw) = i32::try_from(pid) else {
            return false;
        };
        let Some(pid) = rustix::process::Pid::from_raw(raw) else {
            return false;
        };
        match rustix::process::test_kill_process(pid) {
            Ok(()) => true,
            Err(rustix::io::Errno::PERM) => true,
            Err(_) => false,
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = std::process::Command::new("tasklist");
        command
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW);
        match command.output() {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout);
                let pid_text = pid.to_string();
                for line in text.lines() {
                    let line = line.trim();
                    if !line.starts_with('"') {
                        continue;
                    }
                    let fields: Vec<&str> = line.split("\",\"").collect();
                    if fields.len() >= 2 && fields[1].trim_matches('"') == pid_text {
                        return true;
                    }
                }
                false
            }
            _ => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Fail closed on unknown platforms: treat a foreign pid as alive.
        true
    }
}

fn store_remove_if_matches(path: &Path, expected: &str) -> bool {
    let Ok(raw) = fs::read(path) else {
        return false;
    };
    if raw != expected.as_bytes() {
        return false;
    }
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn open_new_exclusive(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn store_try_publish_exclusive(target: &Path, payload: &str) -> io::Result<bool> {
    let rnd = random_bytes(8).map_err(io::Error::other)?;
    let temp_path = append_suffix(target, &format!(".{}.tmp", bytes_to_hex(&rnd)));
    let mut file = open_new_exclusive(&temp_path)?;
    let write_result = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    let link_result = fs::hard_link(&temp_path, target);
    let _ = fs::remove_file(&temp_path);
    match link_result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

struct StoreLockGuard {
    lock_path: PathBuf,
    payload: String,
    _root_guard: MutexGuard<'static, ()>,
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        let _ = store_remove_if_matches(&self.lock_path, &self.payload);
    }
}

fn acquire_store_lock(root: &str) -> Result<StoreLockGuard, StoreError> {
    let key = lock_key(root);
    let mutex = store_lock_for(&key);
    let root_guard = mutex.lock().unwrap_or_else(PoisonError::into_inner);

    let info = fs::symlink_metadata(root).map_err(|error| store_err(error.to_string()))?;
    if info.file_type().is_symlink() {
        return Err(store_err("store root must not be a symlink"));
    }
    let lock_path = Path::new(root).join(EPOCH_LOCK_NAME);
    let deadline = Instant::now() + Duration::from_secs(60);
    let payload = store_lock_payload();
    loop {
        match open_new_exclusive(&lock_path) {
            Ok(mut file) => {
                let write_result = file
                    .write_all(payload.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if write_result.is_err() {
                    let _ = fs::remove_file(&lock_path);
                    return Err(store_err("cannot open store lock"));
                }
                return Ok(StoreLockGuard {
                    lock_path,
                    payload,
                    _root_guard: root_guard,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(store_err("cannot open store lock")),
        }
        // Reclaim a stale owner only through an exclusive reclaim marker and a
        // compare-before-remove check, so a waiter cannot delete a live lock
        // another waiter created after the stale one was removed.
        if let Ok(raw) = fs::read(&lock_path) {
            let content = String::from_utf8_lossy(&raw).into_owned();
            let mtime = fs::metadata(&lock_path)
                .and_then(|metadata| metadata.modified())
                .unwrap_or(UNIX_EPOCH);
            if store_lock_stale(&content, mtime) {
                let reclaim_path = append_suffix(&lock_path, ".reclaim");
                let claim = store_lock_payload();
                let claimed =
                    matches!(store_try_publish_exclusive(&reclaim_path, &claim), Ok(true));
                if claimed {
                    if let Ok(current) = fs::read(&lock_path) {
                        if current == raw {
                            let _ = store_remove_if_matches(&lock_path, &content);
                        }
                    }
                    let _ = store_remove_if_matches(&reclaim_path, &claim);
                    continue;
                }
                if let Ok(raw_reclaim) = fs::read(&reclaim_path) {
                    let reclaim_mtime = fs::metadata(&reclaim_path)
                        .and_then(|metadata| metadata.modified())
                        .unwrap_or(UNIX_EPOCH);
                    let reclaim_text = String::from_utf8_lossy(&raw_reclaim).into_owned();
                    if store_lock_stale(&reclaim_text, reclaim_mtime) {
                        let _ = store_remove_if_matches(&reclaim_path, &reclaim_text);
                    }
                }
            }
        }
        if Instant::now() > deadline {
            return Err(store_err("cannot lock store"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Serialises access to a store root across threads and cooperating processes.
///
/// The lock is not reentrant; callers must not nest calls on the same root.
pub fn with_store_lock<T, E, F>(root: &str, callback: F) -> Result<T, E>
where
    E: From<StoreError>,
    F: FnOnce() -> Result<T, E>,
{
    let _guard = acquire_store_lock(root)?;
    callback()
}

fn check_vault_key(vault_key: &[u8]) -> Result<(), StoreError> {
    if vault_key.len() != 32 {
        return Err(store_err("vault_key must be exactly 32 bytes"));
    }
    Ok(())
}

fn pending_proof(vault_key: &[u8], era: u64) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(vault_key).expect("HMAC accepts any key length");
    mac.update(b"epoch-store-pending-v1:");
    mac.update(&uint64_be(era));
    bytes_to_hex(&mac.finalize().into_bytes())
}

fn constant_time_string_equal(a: &str, b: &str) -> bool {
    constant_time_equal(a.as_bytes(), b.as_bytes())
}

#[derive(Default)]
struct IndexState {
    destroyed: BTreeSet<u64>,
    pending: BTreeSet<u64>,
    pending_proof: BTreeMap<u64, String>,
}

fn uint_from_value(value: &Value) -> Option<u64> {
    match value {
        Value::Int(n) if *n >= 0 => Some(*n as u64),
        Value::BigInt(n) => u64::try_from(n).ok(),
        Value::Float(f) => {
            let v = f.0;
            if !v.is_finite() || v < 0.0 || v.fract() != 0.0 || v > u64::MAX as f64 {
                None
            } else {
                Some(v as u64)
            }
        }
        _ => None,
    }
}

fn read_index_file(index_path: &Path) -> Result<IndexState, StoreError> {
    let raw = match fs::read(index_path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(IndexState::default());
        }
        Err(_) => return Err(store_err("Failed to load index")),
    };
    let text = String::from_utf8(raw).map_err(|_| store_err("Failed to load index"))?;
    let data = canon::loads(&text).map_err(|_| store_err("Failed to load index"))?;
    let mut state = IndexState::default();

    if let Some(value) = data.get("destroyed") {
        match value {
            Value::Null => {}
            Value::Array(items) => {
                for item in items {
                    let era =
                        uint_from_value(item).ok_or_else(|| store_err("Failed to load index"))?;
                    state.destroyed.insert(era);
                }
            }
            _ => return Err(store_err("Failed to load index")),
        }
    }
    if let Some(value) = data.get("pending") {
        match value {
            Value::Null => {}
            Value::Array(items) => {
                for item in items {
                    let era =
                        uint_from_value(item).ok_or_else(|| store_err("Failed to load index"))?;
                    state.pending.insert(era);
                }
            }
            _ => return Err(store_err("Failed to load index")),
        }
    }
    if let Some(value) = data.get("pending_proofs") {
        match value {
            Value::Null => {}
            Value::Object(proofs) => {
                for (key, entry) in proofs {
                    let Value::Str(proof) = entry else {
                        continue;
                    };
                    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(store_err("Failed to load index"));
                    }
                    let Ok(era) = key.parse::<u64>() else {
                        return Err(store_err("Failed to load index"));
                    };
                    if state.pending.contains(&era) {
                        state.pending_proof.insert(era, proof.clone());
                    }
                }
            }
            _ => return Err(store_err("Failed to load index")),
        }
    }
    Ok(state)
}

/// Writes `data` atomically via an exclusive temporary file and rename.
pub(crate) fn atomic_write(file_path: &Path, data: &[u8]) -> io::Result<()> {
    let root = file_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = None;
    let mut file = None;
    for _ in 0..128 {
        let rnd = random_bytes(8).map_err(io::Error::other)?;
        let candidate = root.join(format!(".tmp-{}", bytes_to_hex(&rnd)));
        match open_new_exclusive(&candidate) {
            Ok(opened) => {
                tmp = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    let (Some(tmp_path), Some(mut handle)) = (tmp, file) else {
        return Err(io::Error::other("cannot create temporary file"));
    };
    let write_result = (|| -> io::Result<()> {
        handle.write_all(data)?;
        handle.sync_all()?;
        Ok(())
    })();
    drop(handle);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    if let Err(error) = fs::rename(&tmp_path, file_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Ok(directory) = File::open(root) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// Error returned by [`open_regular_file`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OpenRegularFileError {
    /// The path does not exist.
    #[error("not found")]
    NotFound,
    /// The path was not a regular file, or changed during opening.
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[cfg(unix)]
fn same_metadata(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_metadata(_left: &fs::Metadata, _right: &fs::Metadata) -> bool {
    true
}

/// Opens a regular file without following symlinks.
pub fn open_regular_file(file_path: &Path) -> Result<(File, fs::Metadata), OpenRegularFileError> {
    let lst = match fs::symlink_metadata(file_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(OpenRegularFileError::NotFound);
        }
        Err(_) => {
            return Err(OpenRegularFileError::Store(store_err(
                "cannot stat era file",
            )));
        }
    };
    if !lst.file_type().is_file() {
        return Err(OpenRegularFileError::Store(store_err(
            "era path must be a regular file",
        )));
    }
    #[cfg(windows)]
    let path_handle = match same_file::Handle::from_path(file_path) {
        Ok(handle) => Some(handle),
        Err(_) => {
            return Err(OpenRegularFileError::Store(store_err(
                "cannot stat era file",
            )));
        }
    };
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(file_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(OpenRegularFileError::NotFound);
        }
        Err(_) => {
            return Err(OpenRegularFileError::Store(store_err(
                "cannot open era file",
            )));
        }
    };
    let fst = match file.metadata() {
        Ok(metadata) if metadata.file_type().is_file() => metadata,
        _ => {
            return Err(OpenRegularFileError::Store(store_err(
                "era path must be a regular file",
            )));
        }
    };
    if !same_metadata(&lst, &fst) {
        return Err(OpenRegularFileError::Store(store_err(
            "era path changed while opening",
        )));
    }
    #[cfg(windows)]
    {
        let file_handle = match file
            .try_clone()
            .map_err(|_| ())
            .and_then(|clone| same_file::Handle::from_file(clone).map_err(|_| ()))
        {
            Ok(handle) => handle,
            Err(()) => {
                return Err(OpenRegularFileError::Store(store_err(
                    "era path changed while opening",
                )));
            }
        };
        match path_handle {
            Some(path_handle) if path_handle == file_handle => {}
            _ => {
                return Err(OpenRegularFileError::Store(store_err(
                    "era path changed while opening",
                )));
            }
        }
    }
    Ok((file, fst))
}

thread_local! {
    static ERA_KEY_AFTER_OPEN_HOOK: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
}

fn run_after_open_hook() {
    ERA_KEY_AFTER_OPEN_HOOK.with(|slot| {
        let borrowed = slot.borrow();
        if let Some(hook) = borrowed.as_ref() {
            hook();
        }
    });
}

/// The encrypted at-rest era key store.
pub struct EpochStore {
    /// Store root directory.
    pub root: String,
    /// Retained window in eras.
    pub window: i64,
    index_path: PathBuf,
    destroyed: BTreeSet<u64>,
    pending: BTreeSet<u64>,
    pending_proof: BTreeMap<u64, String>,
}

fn is_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.file_type().is_symlink(),
        Err(_) => false,
    }
}

fn era_file_path(root: &str, era: u64) -> PathBuf {
    Path::new(root).join(format!("{era:012}"))
}

fn ensure_valid_era(era: i64) -> Result<u64, StoreError> {
    if era <= 0 {
        return Err(store_err("era must be a positive integer"));
    }
    Ok(era as u64)
}

impl EpochStore {
    /// Creates or opens a store.
    pub fn new(root: &str, window: i64) -> Result<Self, StoreError> {
        if root.is_empty() {
            return Err(store_err("root must be a non-empty path"));
        }
        if window < 1 {
            return Err(store_err("window must be >= 1"));
        }
        if is_symlink(Path::new(root)) {
            return Err(store_err("store root must not be a symlink"));
        }
        fs::create_dir_all(root).map_err(|_| store_err("cannot create store root"))?;
        if is_symlink(Path::new(root)) {
            return Err(store_err("store root must not be a symlink"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
        }
        let mut store = Self {
            root: root.to_owned(),
            window,
            index_path: Path::new(root).join(EPOCH_INDEX_NAME),
            destroyed: BTreeSet::new(),
            pending: BTreeSet::new(),
            pending_proof: BTreeMap::new(),
        };
        store.load_index()?;
        Ok(store)
    }

    fn run_locked<T, F>(&mut self, callback: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Self) -> Result<T, StoreError>,
    {
        let root = self.root.clone();
        with_store_lock(&root, || callback(self))
    }

    fn load_index(&mut self) -> Result<(), StoreError> {
        let state = read_index_file(&self.index_path)?;
        self.destroyed = state.destroyed;
        self.pending = state.pending;
        self.pending_proof = state.pending_proof;
        Ok(())
    }

    fn save_index(&mut self) -> Result<(), StoreError> {
        let destroyed: Vec<String> = self.destroyed.iter().map(u64::to_string).collect();
        let pending_list: Vec<u64> = self.pending.iter().copied().collect();
        let pending: Vec<String> = pending_list.iter().map(u64::to_string).collect();
        let mut proofs_parts = Vec::new();
        for era in &pending_list {
            if let Some(proof) = self.pending_proof.get(era) {
                proofs_parts.push(format!("\"{era}\":\"{proof}\""));
            }
        }
        let payload = format!(
            "{{\"destroyed\":[{}],\"pending\":[{}],\"pending_proofs\":{{{}}}}}",
            destroyed.join(","),
            pending.join(","),
            proofs_parts.join(",")
        );
        atomic_write(&self.index_path, payload.as_bytes())
            .map_err(|_| store_err("Failed to save index"))?;
        Ok(())
    }

    /// Returns stored eras excluding destroyed and pending ones.
    pub fn eras(&mut self) -> Result<Vec<u64>, StoreError> {
        let mut out = Vec::new();
        self.run_locked(|store| {
            store.load_index()?;
            out = store.eras_locked()?;
            Ok(())
        })?;
        out.sort_unstable();
        Ok(out)
    }

    fn eras_locked(&self) -> Result<Vec<u64>, StoreError> {
        let entries = fs::read_dir(&self.root).map_err(|_| store_err("cannot read store root"))?;
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name == EPOCH_INDEX_NAME {
                continue;
            }
            if !(12..=20).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(era) = name.parse::<u64>() else {
                continue;
            };
            if era == 0 || name != format!("{era:012}") {
                continue;
            }
            if !self.destroyed.contains(&era) && !self.pending.contains(&era) {
                out.push(era);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Stores an era key encrypted under `vault_key`.
    pub fn put(&mut self, era: i64, key: &[u8], vault_key: &[u8]) -> Result<(), StoreError> {
        let era_num = ensure_valid_era(era)?;
        check_vault_key(vault_key)?;
        if key.len() != 32 {
            return Err(store_err("key must be exactly 32 bytes"));
        }
        self.run_locked(|store| {
            store.load_index()?;
            store.put_locked(era_num, key, vault_key)
        })
    }

    fn put_locked(&mut self, era: u64, key: &[u8], vault_key: &[u8]) -> Result<(), StoreError> {
        if self.destroyed.contains(&era) || self.pending.contains(&era) {
            return Err(store_err(
                "cannot resurrect a destroyed or pending-destroy era",
            ));
        }
        let file_path = era_file_path(&self.root, era);
        if fs::symlink_metadata(&file_path).is_ok() {
            return Err(store_err("era already stored"));
        }
        let nonce = random_bytes(12).map_err(|_| store_err("failed to write era file"))?;
        let ciphertext = aes_gcm_encrypt(vault_key, &nonce, key, &uint64_be(era))
            .map_err(|()| store_err("failed to write era file"))?;
        let mut data = Vec::with_capacity(nonce.len() + ciphertext.len());
        data.extend_from_slice(&nonce);
        data.extend_from_slice(&ciphertext);
        atomic_write(&file_path, &data).map_err(|_| store_err("failed to write era file"))?;
        Ok(())
    }

    /// Generates and stores a random era key.
    pub fn create(&mut self, era: i64, vault_key: &[u8]) -> Result<Vec<u8>, StoreError> {
        let key = random_bytes(32).map_err(|_| store_err("random source failed"))?;
        self.put(era, &key, vault_key)?;
        Ok(key)
    }

    /// Wipes one era's stored bytes and tombstones it.
    pub fn destroy(&mut self, era: i64, vault_key: &[u8]) -> Result<bool, StoreError> {
        let era_num = ensure_valid_era(era)?;
        check_vault_key(vault_key)?;
        let mut destroyed = false;
        self.run_locked(|store| {
            store.load_index()?;
            if store.destroyed.contains(&era_num) {
                destroyed = false;
                return Ok(());
            }
            let out = store.destroy_locked(&[era_num], vault_key)?;
            destroyed = out.len() == 1;
            Ok(())
        })?;
        Ok(destroyed)
    }

    /// Decrypts an era key, enforcing `current`/window when supplied.
    pub fn get(
        &mut self,
        era: i64,
        vault_key: &[u8],
        current: Option<i64>,
    ) -> Result<Vec<u8>, StoreError> {
        let era_num = ensure_valid_era(era)?;
        check_vault_key(vault_key)?;
        let mut out = Vec::new();
        self.run_locked(|store| {
            store.load_index()?;
            let current_u64 = match current {
                Some(value) => {
                    if value < 0 {
                        return Err(store_err("invalid current value"));
                    }
                    Some(value as u64)
                }
                None => None,
            };
            out = store.get_locked(era_num, vault_key, current_u64)?;
            Ok(())
        })?;
        Ok(out)
    }

    fn get_locked(
        &self,
        era: u64,
        vault_key: &[u8],
        current: Option<u64>,
    ) -> Result<Vec<u8>, StoreError> {
        if self.destroyed.contains(&era) {
            return Err(store_err("era has been destroyed"));
        }
        if self.pending.contains(&era) {
            return Err(store_err("era destruction is pending"));
        }
        if let Some(current) = current {
            if era > current {
                return Err(store_err("era is in the future"));
            }
            if (era as i64) < (current as i64) - self.window {
                return Err(store_err("era outside retained window"));
            }
        }
        self.read_era_key(era, vault_key)
    }

    fn read_era_key(&self, era: u64, vault_key: &[u8]) -> Result<Vec<u8>, StoreError> {
        let file_path = era_file_path(&self.root, era);
        let (mut file, _) = match open_regular_file(&file_path) {
            Ok(opened) => opened,
            Err(OpenRegularFileError::NotFound) => return Err(store_err("unknown era")),
            Err(OpenRegularFileError::Store(error)) => return Err(error),
        };
        run_after_open_hook();
        read_era_key_from_handle(&mut file, era, vault_key)
    }

    /// Destroys eras older than `current - window`.
    pub fn prune(&mut self, current: i64, vault_key: &[u8]) -> Result<Vec<u64>, StoreError> {
        if current < 0 {
            return Err(store_err("invalid current value"));
        }
        check_vault_key(vault_key)?;
        let threshold = current.saturating_sub(self.window);
        if threshold <= 1 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.run_locked(|store| {
            store.load_index()?;
            let eras = store.eras_locked()?;
            let mut candidates = BTreeSet::new();
            for era in eras {
                if (era as i64) < threshold {
                    candidates.insert(era);
                }
            }
            for era in &store.pending {
                if (*era as i64) < threshold {
                    candidates.insert(*era);
                }
            }
            let list: Vec<u64> = candidates.into_iter().collect();
            if list.is_empty() {
                out = Vec::new();
                return Ok(());
            }
            out = store.destroy_locked(&list, vault_key)?;
            Ok(())
        })?;
        Ok(out)
    }

    fn destroy_locked(&mut self, eras: &[u64], vault_key: &[u8]) -> Result<Vec<u64>, StoreError> {
        for era in eras {
            if self.pending.contains(era) {
                let Some(proof) = self.pending_proof.get(era) else {
                    return Err(store_err("pending era has no completion proof"));
                };
                if !constant_time_string_equal(proof, &pending_proof(vault_key, *era)) {
                    return Err(store_err("invalid pending completion proof"));
                }
            } else {
                self.get_locked(*era, vault_key, None)?;
            }
        }
        let mut destroyed_now = Vec::new();
        for era in eras {
            let file_path = era_file_path(&self.root, *era);
            if !self.pending.contains(era) {
                self.pending.insert(*era);
                self.pending_proof
                    .insert(*era, pending_proof(vault_key, *era));
                if let Err(error) = self.save_index() {
                    self.pending.remove(era);
                    self.pending_proof.remove(era);
                    return Err(error);
                }
            }
            if fs::symlink_metadata(&file_path).is_ok() {
                let (mut file, _) = match open_regular_file(&file_path) {
                    Ok(opened) => opened,
                    Err(_) => return Err(store_err("failed to delete era file")),
                };
                let size = file.metadata().map_or(0, |metadata| metadata.len());
                let zeros = vec![0u8; usize::try_from(size).unwrap_or(usize::MAX)];
                let zero_result = (|| -> io::Result<()> {
                    file.seek(SeekFrom::Start(0))?;
                    file.write_all(&zeros)?;
                    file.sync_all()
                })();
                drop(file);
                if zero_result.is_err() {
                    return Err(store_err("zero-progress write while destroying era data"));
                }
                match fs::remove_file(&file_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return Err(store_err("failed to delete era file")),
                }
            }
            self.destroyed.insert(*era);
            self.pending.remove(era);
            self.pending_proof.remove(era);
            if let Err(error) = self.save_index() {
                self.destroyed.remove(era);
                self.pending.insert(*era);
                self.pending_proof
                    .insert(*era, pending_proof(vault_key, *era));
                return Err(error);
            }
            destroyed_now.push(*era);
        }
        destroyed_now.sort_unstable();
        Ok(destroyed_now)
    }
}

fn read_era_key_from_handle(
    file: &mut File,
    era: u64,
    vault_key: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|_| store_err("cannot read era file"))?;
    if data.len() < 12 {
        return Err(store_err("corrupt era file"));
    }
    let nonce = &data[..12];
    let ciphertext = &data[12..];
    let key = aes_gcm_decrypt(vault_key, nonce, ciphertext, &uint64_be(era))
        .map_err(|()| store_err("decryption failed"))?;
    if key.len() != 32 {
        return Err(store_err("decrypted key has invalid length"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    fn temp_root() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir();
        loop {
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = base.join(format!(
                "algovoi-bp-epoch-unit-{}-{nanos}-{n}",
                std::process::id()
            ));
            if fs::create_dir_all(&path).is_ok() {
                return path;
            }
        }
    }

    #[test]
    fn store_remove_if_matches_requires_exact_content() {
        let root = temp_root();
        let lock_path = root.join(EPOCH_LOCK_NAME);
        fs::write(&lock_path, b"owner-a\n").expect("write lock");
        assert!(!store_remove_if_matches(&lock_path, "owner-b\n"));
        assert!(lock_path.exists());
        assert!(store_remove_if_matches(&lock_path, "owner-a\n"));
        assert!(!lock_path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_era_key_uses_opened_handle() {
        let vault = [9u8; 32];
        let red_root = temp_root();
        let red_root_text = red_root.to_string_lossy().into_owned();
        let mut red = EpochStore::new(&red_root_text, 10).expect("red store");
        let key_a = [1u8; 32];
        red.put(1, &key_a, &vault).expect("put red key");
        let green_root = temp_root();
        let green_root_text = green_root.to_string_lossy().into_owned();
        let mut green = EpochStore::new(&green_root_text, 10).expect("green store");
        let key_b = [2u8; 32];
        green.put(1, &key_b, &vault).expect("put green key");
        let path = era_file_path(&red_root_text, 1);
        let replacement = fs::read(era_file_path(&green_root_text, 1)).expect("read replacement");

        let swap_err: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let swap_err_hook = swap_err.clone();
        let path_hook = path.clone();
        ERA_KEY_AFTER_OPEN_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let temp_path = append_suffix(&path_hook, ".replacement");
                let outcome = fs::write(&temp_path, &replacement)
                    .and_then(|()| fs::rename(&temp_path, &path_hook));
                if let Err(error) = outcome {
                    *swap_err_hook.borrow_mut() = Some(error.to_string());
                    let _ = fs::remove_file(&temp_path);
                }
            }));
        });
        let got = red.read_era_key(1, &vault);
        ERA_KEY_AFTER_OPEN_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
        if let Some(error) = swap_err.borrow().as_ref() {
            eprintln!("skipping opened-handle swap test on this platform: {error}");
            let _ = fs::remove_dir_all(&red_root);
            let _ = fs::remove_dir_all(&green_root);
            return;
        }
        assert_eq!(got.expect("read via opened handle"), key_a);
        let via_path = red.read_era_key(1, &vault).expect("read via replaced path");
        assert_eq!(via_path, key_b);
        let _ = fs::remove_dir_all(&red_root);
        let _ = fs::remove_dir_all(&green_root);
    }
}
