// SPDX-License-Identifier: Apache-2.0
//! Transient ceremony coordinator ported from `ceremony.go` (validated 0.1.2
//! baseline) with the TypeScript/Python references consulted where behaviour
//! differs.
//!
//! The coordinator validates a short-lived ceremony request and signed domain
//! approvals, consumes the one-time certificate and nonce under an in-process
//! per-path mutex plus an OS file lock, then performs the requested operation
//! in a separate worker subprocess. The coordinator never reconstructs the
//! root; the worker does so transiently and returns only scoped material.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

use thiserror::Error;

use crate::ceremony_worker::CEREMONY_WORKER_MARKER;
use crate::core::bubble_life::LIFE_MAX_EPOCH;
use crate::core::canon::{dumps, loads, Object, Value};
use crate::helpers::{contains_string, int_from_value};
use crate::production_common::{
    payload_digest, sign_payload, verify_signed_statement, HybridKeyPair, HybridPublicKey,
    SignOptions, VerifyOptions, PRODUCTION_SUITE,
};
use crate::production_metrics::{MetricNumber, MetricOptions, ProductionMetrics};
use crate::write_all::write_all_sync;

/// Ceremony request schema.
pub const CEREMONY_SCHEMA: &str = "bubble-production-ceremony-request-v1";
/// Ceremony approval payload type.
pub const CEREMONY_APPROVAL_TYPE: &str = "bubble-production-ceremony-approval-v1";
/// Ceremony state schema.
pub const CEREMONY_STATE_SCHEMA: &str = "bubble-production-ceremony-state-v1";
/// Default permitted clock skew in seconds.
pub const CEREMONY_DEFAULT_MAX_CLOCK_SKEW: i64 = 60;

const CEREMONY_REQUEST_KEYS: [&str; 10] = [
    "schema",
    "action",
    "root_commitment",
    "target_era",
    "purpose",
    "suite_id",
    "certificate_id",
    "topology",
    "nonce",
    "created_at",
];
const CEREMONY_APPROVAL_PAYLOAD_KEYS: [&str; 4] = ["schema", "type", "request_digest", "domain"];
const CEREMONY_WORKER_ENV_KEYS: [&str; 9] = [
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "TEMP",
    "TMP",
    "HOME",
    "LANG",
    "LC_ALL",
];

/// Ceremony refusal taxonomy.
///
/// The Go reference distinguishes base, policy, replay and worker errors that
/// all unwrap to `CeremonyError`. Rust keeps the taxonomy in one matchable
/// enum so every refusal is a `CeremonyError`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CeremonyError {
    /// Base coordinator refusal.
    #[error("{0}")]
    Base(String),
    /// Malformed request, policy or approval refusal.
    #[error("{0}")]
    Policy(String),
    /// Reused certificate or nonce refusal.
    #[error("{0}")]
    Replay(String),
    /// Worker refusal or malformed worker output.
    #[error("{0}")]
    Worker(String),
}

impl CeremonyError {
    /// Constructs a base refusal.
    #[must_use]
    pub fn base(message: impl Into<String>) -> Self {
        Self::Base(message.into())
    }

    /// Constructs a policy refusal.
    #[must_use]
    pub fn policy(message: impl Into<String>) -> Self {
        Self::Policy(message.into())
    }

    /// Constructs a replay refusal.
    #[must_use]
    pub fn replay(message: impl Into<String>) -> Self {
        Self::Replay(message.into())
    }

    /// Constructs a worker refusal.
    #[must_use]
    pub fn worker(message: impl Into<String>) -> Self {
        Self::Worker(message.into())
    }

    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Base(message)
            | Self::Policy(message)
            | Self::Replay(message)
            | Self::Worker(message) => message,
        }
    }

    /// Reports whether this refusal is a policy refusal.
    #[must_use]
    pub fn is_policy(&self) -> bool {
        matches!(self, Self::Policy(_))
    }

    /// Reports whether this refusal is a replay refusal.
    #[must_use]
    pub fn is_replay(&self) -> bool {
        matches!(self, Self::Replay(_))
    }

    /// Reports whether this refusal is a worker refusal.
    #[must_use]
    pub fn is_worker(&self) -> bool {
        matches!(self, Self::Worker(_))
    }
}

fn is_hex64_value(value: &Value) -> bool {
    is_hex64(value.as_str())
}

fn is_hex64(text: Option<&str>) -> bool {
    let Some(text) = text else {
        return false;
    };
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_token_value(value: &Value) -> bool {
    value.as_str().is_some_and(is_token)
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

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))
}

/// Returns the allowlisted child environment.
#[must_use]
pub fn worker_environment() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in CEREMONY_WORKER_ENV_KEYS {
        if let Ok(value) = std::env::var(key) {
            env.insert(key.to_owned(), value);
        }
    }
    env
}

/// Alias for [`worker_environment`].
#[must_use]
pub fn ceremony_worker_environment() -> BTreeMap<String, String> {
    worker_environment()
}

/// Options for [`CeremonyPolicy::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyPolicyOptions {
    /// Approval threshold.
    pub k: i64,
    /// Number of registered domains.
    pub n: i64,
    /// Registered domain public keys.
    pub domain_keys: BTreeMap<String, HybridPublicKey>,
    /// Allowed ceremony actions.
    pub allowed_actions: Vec<String>,
    /// Optional maximum clock skew; defaults to 60.
    pub max_clock_skew: Option<i64>,
    /// Optional maximum target era; defaults to `LIFE_MAX_EPOCH`.
    pub max_era: Option<i64>,
}

/// A validated ceremony threshold policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyPolicy {
    /// Approval threshold.
    pub k: i64,
    /// Number of registered domains.
    pub n: i64,
    /// Registered domain public keys.
    pub domain_keys: BTreeMap<String, HybridPublicKey>,
    /// Allowed ceremony actions.
    pub allowed_actions: Vec<String>,
    /// Maximum permitted clock skew in seconds.
    pub max_clock_skew: i64,
    /// Maximum permitted target era.
    pub max_era: i64,
}

impl CeremonyPolicy {
    /// Validates and constructs a ceremony policy.
    pub fn new(options: CeremonyPolicyOptions) -> Result<Self, CeremonyError> {
        if options.k < 2 || options.n < options.k {
            return Err(CeremonyError::policy("ceremony requires 2 <= k <= n"));
        }
        let n_usize = usize::try_from(options.n)
            .map_err(|_| CeremonyError::policy("ceremony requires 2 <= k <= n"))?;
        if options.domain_keys.len() < n_usize {
            return Err(CeremonyError::policy(
                "ceremony needs at least n registered domains",
            ));
        }
        for name in options.domain_keys.keys() {
            if !is_token(name) {
                return Err(CeremonyError::policy("domain names must be bounded tokens"));
            }
        }
        if options.allowed_actions.is_empty() {
            return Err(CeremonyError::policy(
                "allowed_actions must be a non-empty tuple",
            ));
        }
        let mut seen = BTreeSet::new();
        for action in &options.allowed_actions {
            if !is_token(action) {
                return Err(CeremonyError::policy("actions must be bounded tokens"));
            }
            if action == "root" {
                return Err(CeremonyError::policy(
                    "root-return actions are never allowed",
                ));
            }
            if !seen.insert(action.clone()) {
                return Err(CeremonyError::policy("allowed_actions must be unique"));
            }
        }
        let max_clock_skew = match options.max_clock_skew {
            None => CEREMONY_DEFAULT_MAX_CLOCK_SKEW,
            Some(value) if value > 0 => value,
            Some(_) => {
                return Err(CeremonyError::policy(
                    "max_clock_skew must be a positive int",
                ));
            }
        };
        let max_era = match options.max_era {
            None => LIFE_MAX_EPOCH,
            Some(value) if (1..=LIFE_MAX_EPOCH).contains(&value) => value,
            Some(_) => {
                return Err(CeremonyError::policy("max_era is out of range"));
            }
        };
        Ok(Self {
            k: options.k,
            n: options.n,
            domain_keys: options.domain_keys,
            allowed_actions: options.allowed_actions,
            max_clock_skew,
            max_era,
        })
    }
}

/// Arguments for [`make_ceremony_request`].
#[derive(Debug, Clone, PartialEq)]
pub struct CeremonyRequestArgs {
    /// Bounded action token.
    pub action: String,
    /// 64 lower-case hex root commitment.
    pub root_commitment: String,
    /// Target era (1..=LIFE_MAX_EPOCH).
    pub target_era: i64,
    /// Bounded purpose token.
    pub purpose: String,
    /// Bounded suite identifier.
    pub suite_id: String,
    /// Bounded one-time certificate identifier.
    pub certificate_id: String,
    /// Topology object with `k`, `n` and `domains`.
    pub topology: Object,
    /// 64 lower-case hex nonce.
    pub nonce: String,
    /// Non-negative creation time.
    pub created_at: i64,
}

/// Validates fields and builds a ceremony request mapping.
pub fn make_ceremony_request(args: &CeremonyRequestArgs) -> Result<Object, CeremonyError> {
    if !is_token(&args.action) {
        return Err(CeremonyError::policy("action must be a bounded token"));
    }
    if !is_hex64(Some(&args.root_commitment)) {
        return Err(CeremonyError::policy(
            "root_commitment must be 64 lowercase hex",
        ));
    }
    if !(1..=LIFE_MAX_EPOCH).contains(&args.target_era) {
        return Err(CeremonyError::policy("target_era is out of range"));
    }
    if !is_token(&args.purpose) {
        return Err(CeremonyError::policy("purpose must be a bounded token"));
    }
    if !is_token(&args.suite_id) {
        return Err(CeremonyError::policy("suite_id must be a bounded token"));
    }
    if !is_token(&args.certificate_id) {
        return Err(CeremonyError::policy(
            "certificate_id must be a bounded token",
        ));
    }
    if !is_hex64(Some(&args.nonce)) {
        return Err(CeremonyError::policy("nonce must be 64 lowercase hex"));
    }
    if args.created_at < 0 {
        return Err(CeremonyError::policy(
            "created_at must be a non-negative int",
        ));
    }
    let topology_value = Value::Object(args.topology.clone());
    if !exact_keys(&topology_value, &["k", "n", "domains"]) {
        return Err(CeremonyError::policy(
            "topology must contain k, n and domains",
        ));
    }
    let topo_k = args.topology.get("k").and_then(int_from_value);
    let topo_n = args.topology.get("n").and_then(int_from_value);
    let (Some(topo_k), Some(topo_n)) = (topo_k, topo_n) else {
        return Err(CeremonyError::policy("topology threshold is invalid"));
    };
    if topo_k < 2 || topo_n < topo_k {
        return Err(CeremonyError::policy("topology threshold is invalid"));
    }
    let Some(Value::Array(raw_domains)) = args.topology.get("domains") else {
        return Err(CeremonyError::policy("topology domains must match n"));
    };
    if i64::try_from(raw_domains.len()).ok() != Some(topo_n) {
        return Err(CeremonyError::policy("topology domains must match n"));
    }
    let mut domains = Vec::with_capacity(raw_domains.len());
    let mut seen = BTreeSet::new();
    for raw_domain in raw_domains {
        let Some(domain) = raw_domain.as_str().filter(|text| is_token(text)) else {
            return Err(CeremonyError::policy(
                "topology domains must be bounded tokens",
            ));
        };
        if !seen.insert(domain.to_owned()) {
            return Err(CeremonyError::policy("topology domains must be unique"));
        }
        domains.push(Value::Str(domain.to_owned()));
    }
    let mut topology = Object::new();
    topology.insert("k".to_owned(), Value::Int(topo_k));
    topology.insert("n".to_owned(), Value::Int(topo_n));
    topology.insert("domains".to_owned(), Value::Array(domains));

    let mut request = Object::new();
    request.insert("schema".to_owned(), Value::Str(CEREMONY_SCHEMA.to_owned()));
    request.insert("action".to_owned(), Value::Str(args.action.clone()));
    request.insert(
        "root_commitment".to_owned(),
        Value::Str(args.root_commitment.clone()),
    );
    request.insert("target_era".to_owned(), Value::Int(args.target_era));
    request.insert("purpose".to_owned(), Value::Str(args.purpose.clone()));
    request.insert("suite_id".to_owned(), Value::Str(args.suite_id.clone()));
    request.insert(
        "certificate_id".to_owned(),
        Value::Str(args.certificate_id.clone()),
    );
    request.insert("topology".to_owned(), Value::Object(topology));
    request.insert("nonce".to_owned(), Value::Str(args.nonce.clone()));
    request.insert("created_at".to_owned(), Value::Int(args.created_at));
    Ok(request)
}

/// Signs one domain approval for a request.
pub fn sign_ceremony_approval(
    keypair: &HybridKeyPair,
    request: &Object,
    domain: &str,
) -> Result<Object, CeremonyError> {
    if !is_token(domain) {
        return Err(CeremonyError::policy("domain must be a bounded token"));
    }
    let digest = payload_digest(request).map_err(|error| CeremonyError::policy(error.message()))?;
    let mut payload = Object::new();
    payload.insert("schema".to_owned(), Value::Str(CEREMONY_SCHEMA.to_owned()));
    payload.insert(
        "type".to_owned(),
        Value::Str(CEREMONY_APPROVAL_TYPE.to_owned()),
    );
    payload.insert("request_digest".to_owned(), Value::Str(digest));
    payload.insert("domain".to_owned(), Value::Str(domain.to_owned()));
    sign_payload(
        keypair,
        &payload,
        &SignOptions {
            era: 0,
            suite_id: Some(PRODUCTION_SUITE.to_owned()),
        },
    )
    .map_err(|error| CeremonyError::policy(error.message()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CeremonyState {
    schema: String,
    certificates: Vec<String>,
    nonces: Vec<String>,
}

impl Default for CeremonyState {
    fn default() -> Self {
        Self {
            schema: CEREMONY_STATE_SCHEMA.to_owned(),
            certificates: Vec::new(),
            nonces: Vec::new(),
        }
    }
}

fn ceremony_lock_for(key: PathBuf) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|poison| poison.into_inner());
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn ceremony_abs_path(path: &Path) -> PathBuf {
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

/// Runs `callback` while holding the per-path ceremony marker lock.
///
/// The `<state>.lock` file is created and left in place as the reference
/// marker. Exclusion uses an in-process mutex plus an exclusive OS file lock so
/// concurrent threads and cooperating processes serialise the one-time guard.
pub fn with_ceremony_file_lock<T, F>(state_path: &Path, callback: F) -> Result<T, CeremonyError>
where
    F: FnOnce(bool) -> Result<T, CeremonyError>,
{
    let lock_path = {
        let parent = state_path.parent().unwrap_or_else(|| Path::new(""));
        let base = state_path
            .file_name()
            .map(|name| {
                let mut os = name.to_os_string();
                os.push(".lock");
                os
            })
            .unwrap_or_else(|| ".lock".into());
        ceremony_abs_path(&parent.join(base))
    };
    let mu = ceremony_lock_for(lock_path.clone());
    let guard = mu.lock().unwrap_or_else(|poison| poison.into_inner());
    let Some(parent) = lock_path.parent() else {
        return Err(CeremonyError::base("ceremony lock is unreadable"));
    };
    fs::create_dir_all(parent).map_err(|error| CeremonyError::base(error.to_string()))?;
    let existed = lock_path.exists();
    let mut open = OpenOptions::new();
    open.read(true).write(true).create(true);
    #[cfg(unix)]
    open.mode(0o600);
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut file = open
        .open(&lock_path)
        .map_err(|error| CeremonyError::base(error.to_string()))?;
    chmod_600(&lock_path);
    #[cfg(windows)]
    {
        use std::io::{Seek as _, SeekFrom};
        if file.metadata().map(|meta| meta.len() == 0).unwrap_or(false) {
            file.seek(SeekFrom::Start(0))
                .map_err(|error| CeremonyError::base(error.to_string()))?;
            file.write_all(&[0])
                .map_err(|error| CeremonyError::base(error.to_string()))?;
            file.sync_all()
                .map_err(|error| CeremonyError::base(error.to_string()))?;
        }
    }
    file.lock()
        .map_err(|error| CeremonyError::base(error.to_string()))?;
    let result = callback(existed);
    let _ = file.unlock();
    drop(guard);
    result
}

/// Options for [`CeremonyCoordinator::new`].
#[derive(Default)]
pub struct CeremonyCoordinatorOptions {
    /// Optional clock returning Unix seconds; defaults to the system clock.
    pub clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    /// Optional explicit worker command; defaults to this executable with the
    /// worker marker argument.
    pub worker_command: Option<Vec<String>>,
    /// Optional worker timeout in seconds; defaults to 30.0.
    pub worker_timeout: Option<f64>,
    /// Optional metrics registry updated after each worker invocation.
    pub metrics: Option<Arc<ProductionMetrics>>,
}

impl fmt::Debug for CeremonyCoordinatorOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CeremonyCoordinatorOptions")
            .field("worker_command", &self.worker_command)
            .field("worker_timeout", &self.worker_timeout)
            .field("metrics", &self.metrics.is_some())
            .finish_non_exhaustive()
    }
}

fn system_clock() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// Validates and executes one short-lived ceremony request at a time.
pub struct CeremonyCoordinator {
    policy: CeremonyPolicy,
    state_path: PathBuf,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    worker_command: Option<Vec<String>>,
    worker_timeout: f64,
    metrics: Option<Arc<ProductionMetrics>>,
    state: Mutex<CeremonyState>,
}

impl fmt::Debug for CeremonyCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CeremonyCoordinator(<policy and state hidden>)")
    }
}

impl CeremonyCoordinator {
    /// Validates configuration and loads existing state.
    pub fn new(
        policy: &CeremonyPolicy,
        state_path: impl AsRef<Path>,
        options: &CeremonyCoordinatorOptions,
    ) -> Result<Self, CeremonyError> {
        let worker_timeout = match options.worker_timeout {
            None => 30.0,
            Some(value) if value.is_finite() && value > 0.0 => value,
            Some(_) => {
                return Err(CeremonyError::policy("worker_timeout must be positive"));
            }
        };
        let state_path = ceremony_abs_path(state_path.as_ref());
        let clock = options
            .clock
            .clone()
            .unwrap_or_else(|| Arc::new(system_clock));
        let coordinator = Self {
            policy: policy.clone(),
            state_path,
            clock,
            worker_command: options.worker_command.clone(),
            worker_timeout,
            metrics: options.metrics.clone(),
            state: Mutex::new(CeremonyState::default()),
        };
        let loaded = coordinator.load_state()?;
        *coordinator
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = loaded;
        Ok(coordinator)
    }

    fn load_state(&self) -> Result<CeremonyState, CeremonyError> {
        let raw = match fs::read(&self.state_path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(CeremonyState::default());
            }
            Err(_) => return Err(CeremonyError::base("ceremony state is unreadable")),
        };
        let Ok(text) = String::from_utf8(raw) else {
            return Err(CeremonyError::base("ceremony state is unreadable"));
        };
        let raw = match loads(&text) {
            Ok(value) => value,
            Err(error) => {
                if error
                    .message
                    .contains("top level JSON value must be an object")
                {
                    return Err(CeremonyError::base("ceremony state is malformed"));
                }
                return Err(CeremonyError::base("ceremony state is unreadable"));
            }
        };
        if raw.len() != 3
            || !raw.contains_key("schema")
            || !raw.contains_key("certificates")
            || !raw.contains_key("nonces")
        {
            return Err(CeremonyError::base("ceremony state is malformed"));
        }
        if raw.get("schema").and_then(Value::as_str) != Some(CEREMONY_STATE_SCHEMA) {
            return Err(CeremonyError::base("ceremony state is malformed"));
        }
        let Some(Value::Array(raw_certificates)) = raw.get("certificates") else {
            return Err(CeremonyError::base("ceremony state is malformed"));
        };
        let Some(Value::Array(raw_nonces)) = raw.get("nonces") else {
            return Err(CeremonyError::base("ceremony state is malformed"));
        };
        let mut certificates = Vec::with_capacity(raw_certificates.len());
        for raw_cert in raw_certificates {
            let Some(cert) = raw_cert.as_str().filter(|text| is_token(text)) else {
                return Err(CeremonyError::base("ceremony state is malformed"));
            };
            certificates.push(cert.to_owned());
        }
        let mut nonces = Vec::with_capacity(raw_nonces.len());
        for raw_nonce in raw_nonces {
            let Some(nonce) = raw_nonce.as_str().filter(|text| is_hex64(Some(text))) else {
                return Err(CeremonyError::base("ceremony state is malformed"));
            };
            nonces.push(nonce.to_owned());
        }
        Ok(CeremonyState {
            schema: CEREMONY_STATE_SCHEMA.to_owned(),
            certificates,
            nonces,
        })
    }

    fn save_state(&self, state: &CeremonyState) -> Result<(), CeremonyError> {
        let Some(parent) = self.state_path.parent() else {
            return Err(CeremonyError::base("ceremony state is unreadable"));
        };
        fs::create_dir_all(parent).map_err(|error| CeremonyError::base(error.to_string()))?;
        let mut temp_os = self.state_path.as_os_str().to_os_string();
        temp_os.push(".tmp");
        let temp = PathBuf::from(temp_os);
        let certificates = state
            .certificates
            .iter()
            .map(|item| Value::Str(item.clone()))
            .collect();
        let nonces = state
            .nonces
            .iter()
            .map(|item| Value::Str(item.clone()))
            .collect();
        let mut record = Object::new();
        record.insert("certificates".to_owned(), Value::Array(certificates));
        record.insert("nonces".to_owned(), Value::Array(nonces));
        record.insert("schema".to_owned(), Value::Str(state.schema.clone()));
        let data =
            dumps(&Value::Object(record)).map_err(|error| CeremonyError::base(error.message))?;
        let mut open = OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        open.mode(0o600);
        let mut file = open
            .open(&temp)
            .map_err(|error| CeremonyError::base(error.to_string()))?;
        let result = (|| -> Result<(), CeremonyError> {
            write_all_sync(&mut file, data.as_bytes())
                .map_err(|error| CeremonyError::base(error.message().to_owned()))?;
            file.sync_all()
                .map_err(|error| CeremonyError::base(error.to_string()))?;
            Ok(())
        })();
        drop(file);
        result?;
        fs::rename(&temp, &self.state_path)
            .map_err(|error| CeremonyError::base(error.to_string()))?;
        let _ = crate::production_common::fsync_directory(parent);
        chmod_600(&self.state_path);
        Ok(())
    }

    fn validate_request(
        &self,
        request: &Value,
        approvals: &Value,
    ) -> Result<Object, CeremonyError> {
        if !exact_keys(request, &CEREMONY_REQUEST_KEYS) {
            return Err(CeremonyError::policy(
                "ceremony request has an unexpected shape",
            ));
        }
        let Some(req) = request.as_object() else {
            return Err(CeremonyError::policy(
                "ceremony request has an unexpected shape",
            ));
        };
        if req.get("schema").and_then(Value::as_str) != Some(CEREMONY_SCHEMA) {
            return Err(CeremonyError::policy("ceremony request schema mismatch"));
        }
        let action_ok = req.get("action").is_some_and(is_token_value);
        let action = req.get("action").and_then(Value::as_str).unwrap_or("");
        if !action_ok || !contains_string(&self.policy.allowed_actions, action) {
            return Err(CeremonyError::policy("ceremony action is not allowed"));
        }
        if !req.get("root_commitment").is_some_and(is_hex64_value) {
            return Err(CeremonyError::policy(
                "root_commitment must be 64 lowercase hex",
            ));
        }
        let target_era = req.get("target_era").and_then(int_from_value);
        if !matches!(target_era, Some(era) if (1..=self.policy.max_era).contains(&era)) {
            return Err(CeremonyError::policy("target_era is out of range"));
        }
        for (field, label) in [
            ("purpose", "purpose must be a bounded token"),
            ("suite_id", "suite_id must be a bounded token"),
            ("certificate_id", "certificate_id must be a bounded token"),
        ] {
            if !req.get(field).is_some_and(is_token_value) {
                return Err(CeremonyError::policy(label));
            }
        }
        if !req.get("nonce").is_some_and(is_hex64_value) {
            return Err(CeremonyError::policy("nonce must be 64 lowercase hex"));
        }
        let Some(created_at) = req.get("created_at").and_then(int_from_value) else {
            return Err(CeremonyError::policy("created_at must be an integer"));
        };
        let now = (self.clock)();
        let skew = (now as i128 - created_at as i128).abs();
        if skew > i128::from(self.policy.max_clock_skew) {
            return Err(CeremonyError::policy(
                "ceremony request is stale or not yet valid",
            ));
        }
        let Some(topology_value) = req.get("topology") else {
            return Err(CeremonyError::policy(
                "topology must contain k, n and domains",
            ));
        };
        if !exact_keys(topology_value, &["k", "n", "domains"]) {
            return Err(CeremonyError::policy(
                "topology must contain k, n and domains",
            ));
        }
        let Some(topology) = topology_value.as_object() else {
            return Err(CeremonyError::policy(
                "topology must contain k, n and domains",
            ));
        };
        let topo_k = topology.get("k").and_then(int_from_value);
        let topo_n = topology.get("n").and_then(int_from_value);
        if topo_k != Some(self.policy.k) || topo_n != Some(self.policy.n) {
            return Err(CeremonyError::policy(
                "topology threshold does not match policy",
            ));
        }
        let Some(Value::Array(domains_raw)) = topology.get("domains") else {
            return Err(CeremonyError::policy(
                "topology domains do not match registered domains",
            ));
        };
        let policy_domain_count = self.policy.domain_keys.len();
        if i64::try_from(domains_raw.len()).ok() != Some(self.policy.n)
            || domains_raw.len() != policy_domain_count
        {
            return Err(CeremonyError::policy(
                "topology domains do not match registered domains",
            ));
        }
        let mut seen_domains = BTreeSet::new();
        for raw_domain in domains_raw {
            let Some(domain) = raw_domain.as_str() else {
                return Err(CeremonyError::policy(
                    "topology domains do not match registered domains",
                ));
            };
            if !self.policy.domain_keys.contains_key(domain)
                || !seen_domains.insert(domain.to_owned())
            {
                return Err(CeremonyError::policy(
                    "topology domains do not match registered domains",
                ));
            }
        }
        let Value::Array(approvals_list) = approvals else {
            return Err(CeremonyError::policy("approvals must be a list"));
        };
        let digest = payload_digest(req).map_err(|error| CeremonyError::policy(error.message()))?;
        let mut seen_approval_domains = BTreeSet::new();
        let mut verified = Vec::new();
        for approval_raw in approvals_list {
            let Some(approval) = approval_raw.as_object() else {
                return Err(CeremonyError::policy("approval must be a signed statement"));
            };
            let Some(payload_raw) = approval.get("payload") else {
                return Err(CeremonyError::policy(
                    "approval payload has an unexpected shape",
                ));
            };
            if !exact_keys(payload_raw, &CEREMONY_APPROVAL_PAYLOAD_KEYS) {
                return Err(CeremonyError::policy(
                    "approval payload has an unexpected shape",
                ));
            }
            let Some(payload) = payload_raw.as_object() else {
                return Err(CeremonyError::policy(
                    "approval payload has an unexpected shape",
                ));
            };
            let Some(domain) = payload
                .get("domain")
                .and_then(Value::as_str)
                .filter(|text| is_token(text))
            else {
                return Err(CeremonyError::policy(
                    "approval names an unregistered domain",
                ));
            };
            let Some(domain_key) = self.policy.domain_keys.get(domain) else {
                return Err(CeremonyError::policy(
                    "approval names an unregistered domain",
                ));
            };
            if seen_approval_domains.contains(domain) {
                return Err(CeremonyError::policy("duplicate approval domain"));
            }
            if !verify_signed_statement(
                approval,
                domain_key,
                &VerifyOptions {
                    expected_suite: Some(PRODUCTION_SUITE.to_owned()),
                    expected_era: 0,
                },
            ) {
                return Err(CeremonyError::policy("approval signature is invalid"));
            }
            let payload_schema = payload.get("schema").and_then(Value::as_str);
            let payload_type = payload.get("type").and_then(Value::as_str);
            let payload_digest = payload.get("request_digest").and_then(Value::as_str);
            if payload_schema != Some(CEREMONY_SCHEMA)
                || payload_type != Some(CEREMONY_APPROVAL_TYPE)
                || payload_digest != Some(digest.as_str())
            {
                return Err(CeremonyError::policy(
                    "approval is not bound to this request",
                ));
            }
            seen_approval_domains.insert(domain.to_owned());
            verified.push(domain.to_owned());
        }
        if i64::try_from(verified.len()).unwrap_or(i64::MAX) < self.policy.k {
            return Err(CeremonyError::policy("insufficient ceremony approvals"));
        }
        Ok(req.clone())
    }

    fn consume(&self, request: &Object) -> Result<(), CeremonyError> {
        with_ceremony_file_lock(&self.state_path, |lock_existed| {
            let current = match fs::metadata(&self.state_path) {
                Ok(_) => self.load_state()?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if lock_existed {
                        return Err(CeremonyError::base(
                            "ceremony state is missing after prior use",
                        ));
                    }
                    CeremonyState::default()
                }
                Err(_) => {
                    return Err(CeremonyError::base("ceremony state is unreadable"));
                }
            };
            let mut certificates: BTreeSet<String> = current.certificates.into_iter().collect();
            let mut nonces: BTreeSet<String> = current.nonces.into_iter().collect();
            let certificate_id = request
                .get("certificate_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let nonce = request.get("nonce").and_then(Value::as_str).unwrap_or("");
            if certificates.contains(certificate_id) {
                return Err(CeremonyError::replay("certificate already used"));
            }
            if nonces.contains(nonce) {
                return Err(CeremonyError::replay("nonce already used"));
            }
            certificates.insert(certificate_id.to_owned());
            nonces.insert(nonce.to_owned());
            let next_state = CeremonyState {
                schema: CEREMONY_STATE_SCHEMA.to_owned(),
                certificates: certificates.into_iter().collect(),
                nonces: nonces.into_iter().collect(),
            };
            self.save_state(&next_state)?;
            *self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()) = next_state;
            Ok(())
        })
    }

    fn update_metrics(&self, started: Instant) {
        if let Some(metrics) = &self.metrics {
            let elapsed = started.elapsed().as_secs_f64();
            let _ = metrics.set_value(
                "ceremony_latency_seconds",
                MetricNumber::Float(elapsed),
                MetricOptions::none(),
            );
        }
    }

    fn invoke_worker_inner(
        &self,
        request: &Object,
        operation: &Object,
    ) -> Result<Object, CeremonyError> {
        let worker_err = |message: &str| CeremonyError::worker(message);
        let command = match &self.worker_command {
            Some(command) => command.clone(),
            None => {
                let Ok(executable) = std::env::current_exe() else {
                    return Err(worker_err("ceremony worker failed to start or timed out"));
                };
                vec![
                    executable.to_string_lossy().into_owned(),
                    CEREMONY_WORKER_MARKER.to_owned(),
                ]
            }
        };
        if command.is_empty() || command[0].is_empty() {
            return Err(worker_err("ceremony worker failed to start or timed out"));
        }
        let mut payload = Object::new();
        payload.insert("request".to_owned(), Value::Object(request.clone()));
        payload.insert("operation".to_owned(), Value::Object(operation.clone()));
        let payload_text = dumps(&Value::Object(payload))
            .map_err(|_| worker_err("ceremony worker failed to start or timed out"))?;
        let timeout = Duration::try_from_secs_f64(self.worker_timeout)
            .unwrap_or_else(|_| Duration::from_secs(30));
        let deadline = Instant::now() + timeout;
        let env = worker_environment();
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear();
        for (key, value) in &env {
            cmd.env(key, value);
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| worker_err("ceremony worker failed to start or timed out"))?;
        let writer = child.stdin.take().map(|mut stdin| {
            let payload = payload_text.into_bytes();
            thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            })
        });
        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| worker_err("ceremony worker failed to start or timed out"))?;
        let reader = thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buffer);
            buffer
        });
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let stdout = reader.join().unwrap_or_default();
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        let Some(status) = status else {
            return Err(worker_err("ceremony worker failed to start or timed out"));
        };
        let exited_nonzero = !status.success();
        let text = String::from_utf8_lossy(&stdout);
        let lines: Vec<&str> = text
            .split('\n')
            .map(|line| line.trim_end_matches('\r'))
            .filter(|line| !line.trim().is_empty())
            .collect();
        let Some(last) = lines.last() else {
            return Err(worker_err("ceremony worker returned no result"));
        };
        let parsed = match loads(last) {
            Ok(value) => value,
            Err(error) => {
                if error
                    .message
                    .contains("top level JSON value must be an object")
                {
                    return Err(worker_err("ceremony worker result has an unexpected shape"));
                }
                return Err(worker_err("ceremony worker result is not JSON"));
            }
        };
        if parsed.len() != 3
            || !parsed.contains_key("ok")
            || !parsed.contains_key("result")
            || !parsed.contains_key("error")
        {
            return Err(worker_err("ceremony worker result has an unexpected shape"));
        }
        let ok_value = parsed.get("ok").and_then(Value::as_bool);
        if ok_value != Some(true) {
            let error_value = parsed
                .get("error")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .unwrap_or("invalid error");
            return Err(CeremonyError::worker(format!(
                "ceremony worker refused: {error_value}"
            )));
        }
        if exited_nonzero {
            return Err(worker_err("ceremony worker exited non-zero"));
        }
        let Some(result) = parsed.get("result").and_then(Value::as_object) else {
            return Err(worker_err("ceremony worker result payload is invalid"));
        };
        Ok(result.clone())
    }

    fn invoke_worker(&self, request: &Object, operation: &Object) -> Result<Object, CeremonyError> {
        let started = Instant::now();
        let result = self.invoke_worker_inner(request, operation);
        self.update_metrics(started);
        result
    }

    /// Validates a request and approvals, consumes the one-time values and
    /// runs the operation in the worker subprocess.
    ///
    /// `options` must be an object with an `operation` object.
    pub fn execute(
        &self,
        request: &Value,
        approvals: &Value,
        options: &Value,
    ) -> Result<Object, CeremonyError> {
        let Some(opts) = options.as_object() else {
            return Err(CeremonyError::policy("operation must be a dict"));
        };
        let Some(operation_raw) = opts.get("operation") else {
            return Err(CeremonyError::policy("operation must be a dict"));
        };
        let Some(operation) = operation_raw.as_object() else {
            return Err(CeremonyError::policy("operation must be a dict"));
        };
        let valid_request = self.validate_request(request, approvals)?;
        self.consume(&valid_request)?;
        let mut worker_operation = operation.clone();
        let action = valid_request
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        if action == "seal" || action == "open" {
            worker_operation.insert(
                "vault_store".to_owned(),
                Value::Str(self.vault_store_path().to_string_lossy().into_owned()),
            );
        }
        self.invoke_worker(&valid_request, &worker_operation)
    }

    /// Returns the era-vault store path adjacent to the state file.
    #[must_use]
    pub fn vault_store_path(&self) -> PathBuf {
        let parent = self.state_path.parent().unwrap_or_else(|| Path::new(""));
        let name = self
            .state_path
            .file_name()
            .map(|name| {
                let mut os = name.to_os_string();
                os.push(".vault");
                os
            })
            .unwrap_or_else(|| ".vault".into());
        parent.join(name)
    }

    /// Returns the absolute ceremony state path.
    #[must_use]
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Returns the coordinator policy.
    #[must_use]
    pub fn policy(&self) -> &CeremonyPolicy {
        &self.policy
    }
}
