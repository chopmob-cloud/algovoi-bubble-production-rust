// SPDX-License-Identifier: Apache-2.0
//! Durable witness anchor ported from `witness.go`, the Python reference
//! `witness.py` and the TypeScript reference `witness.ts`.
//!
//! The witness is a durable monotonic head anchor signed by a separate witness
//! key. Host separation is enforced on declared host names; it is not remote
//! attestation. State mutations are serialised across processes with an
//! exclusive link-published lock file carrying the owner PID and a per-process
//! token, so a crashed writer's lock is reclaimed while a live writer's lock is
//! never stolen by age. The socket/TLS witness service is a separate module.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::audit_log::{is_hex64, probe_json, AuditHeadOwner, JsonProbe};
use crate::core::bytes::random_bytes;
use crate::core::canon::{dumps, loads, Object, Value};
use crate::helpers::{finite_number, int_from_value};
use crate::production_common::{
    fsync_directory, sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey,
    SignOptions, VerifyOptions, PRODUCTION_SUITE,
};
use crate::production_metrics::{MetricNumber, MetricOptions, ProductionMetrics};
use crate::write_all::write_all_sync;

/// Witness state and receipt schema identifier.
pub const WITNESS_SCHEMA: &str = "bubble-production-witness-v1";
/// Genesis previous-digest value (64 zero characters).
pub const GENESIS_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_SLEEP: Duration = Duration::from_millis(10);

/// Witness refusal.
///
/// The Go references distinguish `*WitnessError`, `*WitnessRollbackError` and
/// `*WitnessConflictError`; Rust keeps all three in one matchable enum so every
/// refusal is a [`WitnessError`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WitnessError {
    /// Base witness refusal.
    #[error("{0}")]
    Base(String),
    /// Rollback or sequence-gap refusal.
    #[error("{0}")]
    Rollback(String),
    /// Conflicting head at the same sequence.
    #[error("{0}")]
    Conflict(String),
}

impl WitnessError {
    /// Constructs a base refusal.
    #[must_use]
    pub fn base(message: impl Into<String>) -> Self {
        Self::Base(message.into())
    }

    /// Constructs a rollback refusal.
    #[must_use]
    pub fn rollback(message: impl Into<String>) -> Self {
        Self::Rollback(message.into())
    }

    /// Constructs a conflict refusal.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Base(message) | Self::Rollback(message) | Self::Conflict(message) => message,
        }
    }

    /// Reports whether this refusal is a rollback/gap refusal.
    #[must_use]
    pub fn is_rollback(&self) -> bool {
        matches!(self, Self::Rollback(_))
    }

    /// Reports whether this refusal is a same-sequence conflict refusal.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }
}

/// Clock returning wall-clock time for lock timestamps and timeouts.
pub type WitnessClock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Reports whether a foreign PID is alive; defaults to the platform check.
pub type WitnessProcessAliveFn = Arc<dyn Fn(i64) -> bool + Send + Sync>;

/// Configures [`Witness::new`].
#[derive(Clone, Default)]
pub struct WitnessOptions {
    /// Declared host running the witness (bounded token).
    pub host: String,
    /// Declared host running the broker (bounded token, distinct from `host`).
    pub broker_host: String,
    /// Anchor id; `None` or an empty string selects `witness-1`.
    pub key_id: Option<String>,
    /// Optional metrics registry for conflict counters.
    pub metrics: Option<Arc<ProductionMetrics>>,
    /// Optional clock override; defaults to [`SystemTime::now`].
    pub clock: Option<WitnessClock>,
    /// Optional process-liveness override; defaults to the platform probe.
    pub process_alive: Option<WitnessProcessAliveFn>,
}

impl fmt::Debug for WitnessOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessOptions")
            .field("host", &self.host)
            .field("broker_host", &self.broker_host)
            .field("key_id", &self.key_id)
            .field("metrics", &self.metrics.is_some())
            .field("clock", &self.clock.is_some())
            .field("process_alive", &self.process_alive.is_some())
            .finish()
    }
}

fn is_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..].iter().all(|&byte| {
        byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b':' || byte == b'-'
    })
}

fn require_hex64(value: &str, name: &str) -> Result<(), WitnessError> {
    if !is_hex64(value) {
        return Err(WitnessError::base(format!(
            "{name} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn host_key(value: &str) -> String {
    value.trim_end_matches('.').to_lowercase()
}

#[cfg(unix)]
fn set_private(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_private(_path: &Path) {}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn format_uuid(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    if hex.len() != 32 {
        return hex;
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn rot_uuid() -> String {
    let bytes = random_bytes(16).unwrap_or_else(|_| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let mut fallback = vec![0u8; 16];
        fallback[..8].copy_from_slice(&(nanos as u64).to_be_bytes());
        fallback[8..].copy_from_slice(&((nanos >> 64) as u64).to_be_bytes());
        fallback
    });
    format_uuid(&bytes)
}

fn process_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(rot_uuid)
}

fn now_millis(now: SystemTime) -> i64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as i64)
}

/// Reports whether `pid` refers to a live process using the platform probe.
///
/// Unix uses `kill(pid, 0)` with `EPERM` treated as alive. Windows mirrors the
/// `OpenProcess`/`GetExitCodeProcess` liveness check through the safe
/// `tasklist` probe already used by the epoch store, because raw Win32 calls
/// require `unsafe`.
#[must_use]
pub fn witness_process_alive_platform(pid: i64) -> bool {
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
            // Fail closed on probe failure: treat a foreign pid as alive.
            _ => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

fn try_publish_exclusive(target: &Path, payload: &str) -> io::Result<bool> {
    let temp = with_suffix(
        target,
        &format!(".{}.{}.tmp", std::process::id(), rot_uuid()),
    );
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp)?;
    let write_result = write_all_sync(&mut file, payload.as_bytes())
        .map_err(|error| io::Error::other(error.message().to_owned()))
        .and_then(|()| file.sync_all());
    drop(file);
    let outcome = match write_result {
        Err(error) => Err(error),
        Ok(()) => match fs::hard_link(&temp, target) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        },
    };
    let _ = fs::remove_file(&temp);
    outcome
}

fn lock_owner_state(text: &str, process_alive: &WitnessProcessAliveFn) -> &'static str {
    let record = match probe_json(text) {
        JsonProbe::Object => match loads(text) {
            Ok(record) => record,
            Err(_) => return "dead",
        },
        _ => return "dead",
    };
    let Some(raw_pid) = record.get("pid") else {
        return "dead";
    };
    let Some(pid_number) = finite_number(raw_pid) else {
        return "dead";
    };
    let pid = pid_number as i64;
    if pid == i64::from(std::process::id()) {
        let proc_matches = record.get("proc").and_then(Value::as_str) == Some(process_token());
        return if proc_matches { "alive" } else { "dead" };
    }
    if process_alive(pid) {
        "alive"
    } else {
        "dead"
    }
}

fn lock_payload(now: SystemTime) -> String {
    let mut map = Object::new();
    map.insert("pid".to_owned(), Value::Int(i64::from(std::process::id())));
    map.insert("proc".to_owned(), Value::Str(process_token().to_owned()));
    map.insert("token".to_owned(), Value::Str(rot_uuid()));
    map.insert("ts".to_owned(), Value::Int(now_millis(now)));
    dumps(&Value::Object(map)).unwrap_or_default()
}

struct LockRelease {
    path: PathBuf,
    payload: String,
}

impl Drop for LockRelease {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read(&self.path) {
            if raw == self.payload.as_bytes() {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[derive(Clone)]
struct StreamEntry {
    sequence: i64,
    digest: String,
    receipt: Object,
}

struct WitnessState {
    streams: BTreeMap<String, StreamEntry>,
}

/// Durable monotonic head anchor.
pub struct Witness {
    keypair: HybridKeyPair,
    public: HybridPublicKey,
    path: PathBuf,
    key_id: String,
    metrics: Option<Arc<ProductionMetrics>>,
    clock: WitnessClock,
    process_alive: WitnessProcessAliveFn,
}

impl fmt::Debug for Witness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Witness(<private key hidden>)")
    }
}

impl fmt::Display for Witness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Witness(<private key hidden>)")
    }
}

impl Witness {
    /// Validates options and loads witness state.
    pub fn new(
        keypair: &HybridKeyPair,
        file_path: impl AsRef<Path>,
        options: WitnessOptions,
    ) -> Result<Self, WitnessError> {
        if !is_token(&options.host) {
            return Err(WitnessError::base("witness host must be a bounded token"));
        }
        if !is_token(&options.broker_host) {
            return Err(WitnessError::base("broker host must be a bounded token"));
        }
        if host_key(&options.host) == host_key(&options.broker_host) {
            return Err(WitnessError::base(
                "witness must be on a separate host from the broker",
            ));
        }
        let key_id = match options.key_id.as_deref() {
            Some(value) if !value.is_empty() => value.to_owned(),
            _ => "witness-1".to_owned(),
        };
        if !is_token(&key_id) {
            return Err(WitnessError::base("witness key_id must be a bounded token"));
        }
        let abs_path = std::path::absolute(file_path.as_ref())
            .unwrap_or_else(|_| file_path.as_ref().to_path_buf());
        let clock: WitnessClock = match options.clock {
            Some(clock) => clock,
            None => Arc::new(SystemTime::now),
        };
        let process_alive: WitnessProcessAliveFn = match options.process_alive {
            Some(probe) => probe,
            None => Arc::new(witness_process_alive_platform),
        };
        let witness = Self {
            keypair: keypair.clone(),
            public: keypair.public().clone(),
            path: abs_path,
            key_id,
            metrics: options.metrics,
            clock,
            process_alive,
        };
        witness.load()?;
        Ok(witness)
    }

    /// Returns the witness verification public key.
    #[must_use]
    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Returns the witness anchor identifier.
    #[must_use]
    pub fn anchor_id(&self) -> &str {
        &self.key_id
    }

    fn count_conflict(&self, label: &str) {
        if let Some(metrics) = &self.metrics {
            let _ = metrics.inc(
                "witness_conflicts_total",
                Some(MetricNumber::Int(1)),
                MetricOptions::with_reason(label),
            );
        }
    }

    fn load(&self) -> Result<WitnessState, WitnessError> {
        let raw = match fs::read(&self.path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(WitnessState {
                    streams: BTreeMap::new(),
                });
            }
            Err(_) => {
                return Err(WitnessError::base("witness state is unreadable"));
            }
        };
        let text = String::from_utf8_lossy(&raw);
        let record = match probe_json(&text) {
            JsonProbe::Invalid => {
                return Err(WitnessError::base("witness state is unreadable"));
            }
            JsonProbe::NonObject => {
                return Err(WitnessError::base("witness state is malformed"));
            }
            JsonProbe::Object => {
                loads(&text).map_err(|_| WitnessError::base("witness state is malformed"))?
            }
        };
        let keys: Vec<&str> = record.keys().map(String::as_str).collect();
        if keys != ["schema", "streams"] {
            return Err(WitnessError::base("witness state is malformed"));
        }
        let schema = record.get("schema").and_then(Value::as_str).unwrap_or("");
        let Some(Value::Object(streams_raw)) = record.get("streams") else {
            return Err(WitnessError::base("witness state is malformed"));
        };
        if schema != WITNESS_SCHEMA {
            return Err(WitnessError::base("witness state is malformed"));
        }
        let mut streams = BTreeMap::new();
        for (stream_id, raw_entry) in streams_raw {
            if !is_token(stream_id) {
                return Err(WitnessError::base("witness state entry is malformed"));
            }
            let Some(entry) = raw_entry.as_object() else {
                return Err(WitnessError::base("witness state entry is malformed"));
            };
            let sequence = entry.get("sequence").and_then(int_from_value);
            let digest = entry.get("digest").and_then(Value::as_str).unwrap_or("");
            let receipt = entry.get("receipt").and_then(Value::as_object);
            let (Some(sequence), Some(receipt)) = (sequence, receipt) else {
                return Err(WitnessError::base("witness state entry is malformed"));
            };
            if sequence < 1 || !is_hex64(digest) {
                return Err(WitnessError::base("witness state entry is malformed"));
            }
            streams.insert(
                stream_id.clone(),
                StreamEntry {
                    sequence,
                    digest: digest.to_owned(),
                    receipt: receipt.clone(),
                },
            );
        }
        Ok(WitnessState { streams })
    }

    fn state_to_map(state: &WitnessState) -> Object {
        let mut streams = Object::new();
        for (stream_id, entry) in &state.streams {
            let mut item = Object::new();
            item.insert("sequence".to_owned(), Value::Int(entry.sequence));
            item.insert("digest".to_owned(), Value::Str(entry.digest.clone()));
            item.insert("receipt".to_owned(), Value::Object(entry.receipt.clone()));
            streams.insert(stream_id.clone(), Value::Object(item));
        }
        let mut root = Object::new();
        root.insert("schema".to_owned(), Value::Str(WITNESS_SCHEMA.to_owned()));
        root.insert("streams".to_owned(), Value::Object(streams));
        root
    }

    fn save(&self, state: &WitnessState) -> Result<(), WitnessError> {
        let dir = parent_dir(&self.path);
        if fs::create_dir_all(&dir).is_err() {
            return Err(WitnessError::base("witness state could not be saved"));
        }
        let temp = with_suffix(&self.path, &format!(".{}.tmp", rot_uuid()));
        let data = dumps(&Value::Object(Self::state_to_map(state)))
            .map_err(|_| WitnessError::base("witness state could not be saved"))?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(_) => {
                return Err(WitnessError::base("witness state could not be saved"));
            }
        };
        let write_result = write_all_sync(&mut file, data.as_bytes())
            .map_err(|error| error.message().to_owned())
            .and_then(|()| file.sync_all().map_err(|error| error.to_string()));
        drop(file);
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
            return Err(WitnessError::base("witness state could not be saved"));
        }
        if fs::rename(&temp, &self.path).is_err() {
            let _ = fs::remove_file(&temp);
            return Err(WitnessError::base("witness state could not be saved"));
        }
        let _ = fsync_directory(&dir);
        set_private(&self.path);
        Ok(())
    }

    fn with_file_lock<T, F>(&self, f: F) -> Result<T, WitnessError>
    where
        F: FnOnce() -> Result<T, WitnessError>,
    {
        let lock_path = with_suffix(&self.path, ".lock.go");
        let reclaim_path = with_suffix(&lock_path, ".reclaim");
        if fs::create_dir_all(parent_dir(&lock_path)).is_err() {
            return Err(WitnessError::base(
                "witness state lock could not be acquired",
            ));
        }
        let started = (self.clock)();
        let payload = lock_payload((self.clock)());
        loop {
            if let Ok(true) = try_publish_exclusive(&lock_path, &payload) {
                break;
            }
            let text = fs::read(&lock_path)
                .ok()
                .map(|raw| String::from_utf8_lossy(&raw).into_owned());
            // If publish failed and the lock does not exist, fall through to the
            // deadline check and sleep; spinning here would bypass the timeout.
            let stale = text
                .as_deref()
                .is_some_and(|value| lock_owner_state(value, &self.process_alive) == "dead");
            if stale {
                let reclaim_payload = lock_payload((self.clock)());
                let claimed = matches!(
                    try_publish_exclusive(&reclaim_path, &reclaim_payload),
                    Ok(true)
                );
                if claimed {
                    if let Ok(raw) = fs::read(&lock_path) {
                        let current = String::from_utf8_lossy(&raw);
                        if Some(current.as_ref()) == text.as_deref() {
                            let _ = fs::remove_file(&lock_path);
                        }
                    }
                    if let Ok(raw) = fs::read(&reclaim_path) {
                        if raw == reclaim_payload.as_bytes() {
                            let _ = fs::remove_file(&reclaim_path);
                        }
                    }
                    continue;
                }
                match fs::read(&reclaim_path) {
                    Ok(raw) => {
                        let reclaim_text = String::from_utf8_lossy(&raw);
                        if lock_owner_state(&reclaim_text, &self.process_alive) == "dead" {
                            let _ = fs::remove_file(&reclaim_path);
                            continue;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(_) => {}
                }
            }
            let now = (self.clock)();
            if now
                .duration_since(started)
                .is_ok_and(|elapsed| elapsed > LOCK_TIMEOUT)
            {
                return Err(WitnessError::base(
                    "witness state lock could not be acquired",
                ));
            }
            std::thread::sleep(LOCK_SLEEP);
        }
        let _guard = LockRelease {
            path: lock_path,
            payload,
        };
        f()
    }

    /// Returns the stored head for a stream, or `None` when absent.
    pub fn head(&self, stream_id: &str) -> Result<Option<Object>, WitnessError> {
        if !is_token(stream_id) {
            return Err(WitnessError::base("stream_id must be a bounded token"));
        }
        self.with_file_lock(|| {
            let state = self.load()?;
            let Some(entry) = state.streams.get(stream_id) else {
                return Ok(None);
            };
            let mut result = Object::new();
            result.insert("sequence".to_owned(), Value::Int(entry.sequence));
            result.insert("digest".to_owned(), Value::Str(entry.digest.clone()));
            result.insert("receipt".to_owned(), Value::Object(entry.receipt.clone()));
            Ok(Some(result))
        })
    }

    /// Records a monotonic head and returns the signed receipt.
    pub fn anchor(
        &self,
        stream_id: &str,
        sequence: i64,
        digest: &str,
    ) -> Result<Object, WitnessError> {
        if !is_token(stream_id) {
            return Err(WitnessError::base("stream_id must be a bounded token"));
        }
        if sequence < 1 {
            return Err(WitnessError::base("sequence must be an integer >= 1"));
        }
        require_hex64(digest, "digest")?;
        self.with_file_lock(|| {
            let state = self.load()?;
            let mut previous_digest = GENESIS_DIGEST.to_owned();
            if let Some(current) = state.streams.get(stream_id) {
                if sequence < current.sequence {
                    self.count_conflict("head_conflict");
                    return Err(WitnessError::rollback("witness head rollback refused"));
                }
                if sequence == current.sequence {
                    if digest == current.digest {
                        return Ok(current.receipt.clone());
                    }
                    self.count_conflict("witness_conflict");
                    return Err(WitnessError::conflict("witness head conflict at sequence"));
                }
                if sequence != current.sequence + 1 {
                    self.count_conflict("head_conflict");
                    return Err(WitnessError::rollback("witness sequence gap refused"));
                }
                previous_digest = current.digest.clone();
            } else if sequence != 1 {
                self.count_conflict("head_conflict");
                return Err(WitnessError::rollback(
                    "witness requires genesis sequence 1",
                ));
            }
            let mut payload = Object::new();
            payload.insert("schema".to_owned(), Value::Str(WITNESS_SCHEMA.to_owned()));
            payload.insert("stream_id".to_owned(), Value::Str(stream_id.to_owned()));
            payload.insert("sequence".to_owned(), Value::Int(sequence));
            payload.insert("digest".to_owned(), Value::Str(digest.to_owned()));
            payload.insert("previous_digest".to_owned(), Value::Str(previous_digest));
            payload.insert("anchor_id".to_owned(), Value::Str(self.key_id.clone()));
            let statement = sign_payload(
                &self.keypair,
                &payload,
                &SignOptions {
                    era: 0,
                    suite_id: Some(PRODUCTION_SUITE.to_owned()),
                },
            )
            .map_err(|error| WitnessError::base(error.message().to_owned()))?;
            let mut receipt = payload;
            receipt.insert("statement".to_owned(), Value::Object(statement));
            let mut next_streams = state.streams.clone();
            next_streams.insert(
                stream_id.to_owned(),
                StreamEntry {
                    sequence,
                    digest: digest.to_owned(),
                    receipt: receipt.clone(),
                },
            );
            let next_state = WitnessState {
                streams: next_streams,
            };
            self.save(&next_state)?;
            Ok(receipt)
        })
    }
}

impl AuditHeadOwner for Witness {
    fn head(&self, stream_id: &str) -> Result<Option<Object>, String> {
        Witness::head(self, stream_id).map_err(|error| error.message().to_owned())
    }
}

/// Verifies a witness receipt object against a hybrid public key.
#[must_use]
pub fn verify_receipt_object(receipt: &Object, public_key: &HybridPublicKey) -> bool {
    let keys: Vec<&str> = receipt.keys().map(String::as_str).collect();
    let expected_keys = [
        "anchor_id",
        "digest",
        "previous_digest",
        "schema",
        "sequence",
        "statement",
        "stream_id",
    ];
    if keys != expected_keys {
        return false;
    }
    if receipt.get("schema").and_then(Value::as_str) != Some(WITNESS_SCHEMA) {
        return false;
    }
    let Some(stream_id) = receipt.get("stream_id").and_then(Value::as_str) else {
        return false;
    };
    if !is_token(stream_id) {
        return false;
    }
    let Some(sequence) = receipt.get("sequence").and_then(int_from_value) else {
        return false;
    };
    if sequence < 1 {
        return false;
    }
    let Some(digest) = receipt.get("digest").and_then(Value::as_str) else {
        return false;
    };
    if !is_hex64(digest) {
        return false;
    }
    let Some(previous_digest) = receipt.get("previous_digest").and_then(Value::as_str) else {
        return false;
    };
    if !is_hex64(previous_digest) {
        return false;
    }
    let Some(anchor_id) = receipt.get("anchor_id").and_then(Value::as_str) else {
        return false;
    };
    if !is_token(anchor_id) {
        return false;
    }
    let Some(statement) = receipt.get("statement").and_then(Value::as_object) else {
        return false;
    };
    if !verify_signed_statement(
        statement,
        public_key,
        &VerifyOptions {
            expected_suite: Some(PRODUCTION_SUITE.to_owned()),
            expected_era: 0,
        },
    ) {
        return false;
    }
    let Some(payload) = statement.get("payload").and_then(Value::as_object) else {
        return false;
    };
    let payload_keys: Vec<&str> = payload.keys().map(String::as_str).collect();
    let expected_payload_keys = [
        "anchor_id",
        "digest",
        "previous_digest",
        "schema",
        "sequence",
        "stream_id",
    ];
    if payload_keys != expected_payload_keys {
        return false;
    }
    if payload.get("schema").and_then(Value::as_str) != Some(WITNESS_SCHEMA) {
        return false;
    }
    if payload.get("stream_id").and_then(Value::as_str) != Some(stream_id) {
        return false;
    }
    if payload.get("sequence").and_then(int_from_value) != Some(sequence) {
        return false;
    }
    if payload.get("digest").and_then(Value::as_str) != Some(digest) {
        return false;
    }
    if payload.get("previous_digest").and_then(Value::as_str) != Some(previous_digest) {
        return false;
    }
    if payload.get("anchor_id").and_then(Value::as_str) != Some(anchor_id) {
        return false;
    }
    true
}

/// Verifies a witness receipt value against a hybrid public key (fail-closed).
#[must_use]
pub fn verify_receipt(receipt: &Value, public_key: &HybridPublicKey) -> bool {
    let Some(map) = receipt.as_object() else {
        return false;
    };
    verify_receipt_object(map, public_key)
}
