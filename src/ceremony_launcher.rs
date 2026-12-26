// SPDX-License-Identifier: Apache-2.0
//! Reference ceremony launcher ported from `ceremony_launcher.go` with the
//! Python/TypeScript references consulted where behaviour differs.
//!
//! Loads a ceremony policy JSON file, runs a single ceremony request with
//! signed domain approvals, optionally writes the result to an exclusive
//! result file and a Prometheus metrics snapshot, and returns reference exit
//! codes without echoing secret result values.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;

use thiserror::Error;

use crate::ceremony::{
    CeremonyCoordinator, CeremonyCoordinatorOptions, CeremonyError, CeremonyPolicy,
    CeremonyPolicyOptions,
};
use crate::core::bytes::{bytes_to_hex, random_bytes};
use crate::core::canon::{dumps, loads, Object, Value};
use crate::helpers::int_from_value;
use crate::production_common::HybridPublicKey;
use crate::production_metrics::ProductionMetrics;
use crate::write_all::write_all_sync;

/// Maximum accepted input JSON size.
pub const CEREMONY_LAUNCHER_MAX_INPUT_BYTES: usize = 1_048_576;

const CEREMONY_LAUNCHER_POLICY_KEYS: [&str; 6] = [
    "k",
    "n",
    "domain_keys",
    "allowed_actions",
    "max_clock_skew",
    "max_era",
];
const CEREMONY_LAUNCHER_REQUIRED_POLICY_KEYS: [&str; 4] =
    ["k", "n", "domain_keys", "allowed_actions"];
const CEREMONY_LAUNCHER_FLAGS: [(&str, &str); 7] = [
    ("--policy", "policy_path"),
    ("--state", "state_path"),
    ("--request", "request_path"),
    ("--approvals", "approvals_path"),
    ("--operation", "operation_path"),
    ("--metrics-snapshot", "metrics_snapshot"),
    ("--result-file", "result_file"),
];
const CEREMONY_LAUNCHER_REQUIRED_FLAGS: [&str; 5] = [
    "--policy",
    "--state",
    "--request",
    "--approvals",
    "--operation",
];

/// Ceremony launcher configuration or I/O refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CeremonyLauncherError {
    /// Human-readable refusal message.
    pub message: String,
}

impl CeremonyLauncherError {
    /// Constructs a launcher refusal.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Combined ceremony-run failure classification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CeremonyRunError {
    /// Coordinator refusal (exit code 1).
    #[error(transparent)]
    Ceremony(#[from] CeremonyError),
    /// Launcher refusal (exit code 2).
    #[error(transparent)]
    Launcher(#[from] CeremonyLauncherError),
    /// Unexpected execution failure (exit code 3).
    #[error("{0}")]
    Other(String),
}

impl CeremonyRunError {
    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Ceremony(error) => error.message(),
            Self::Launcher(error) => &error.message,
            Self::Other(message) => message,
        }
    }
}

fn launcher_err(message: impl Into<String>) -> CeremonyLauncherError {
    CeremonyLauncherError::new(message)
}

#[cfg(unix)]
fn open_read_no_follow(path: &Path) -> std::io::Result<File> {
    use rustix::fs::OFlags;
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32;
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

#[cfg(windows)]
fn open_read_no_follow(path: &Path) -> std::io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::other("refusing to follow symlink"));
        }
    }
    OpenOptions::new().read(true).open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_read_no_follow(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

fn load_json_object(file_path: &Path, what: &str) -> Result<Object, CeremonyLauncherError> {
    let mut handle = open_read_no_follow(file_path)
        .map_err(|_| launcher_err(format!("{what} is unreadable")))?;
    let metadata = handle
        .metadata()
        .map_err(|_| launcher_err(format!("{what} is unreadable")))?;
    if !metadata.file_type().is_file() {
        return Err(launcher_err(format!("{what} must be a regular file")));
    }
    if metadata.len() > CEREMONY_LAUNCHER_MAX_INPUT_BYTES as u64 {
        return Err(launcher_err(format!("{what} is too large")));
    }
    let mut data = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        match handle.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if data.len() + count > CEREMONY_LAUNCHER_MAX_INPUT_BYTES {
                    return Err(launcher_err(format!("{what} is too large")));
                }
                data.extend_from_slice(&buffer[..count]);
            }
            Err(_) => return Err(launcher_err(format!("{what} is unreadable"))),
        }
    }
    let Ok(text) = std::str::from_utf8(&data) else {
        return Err(launcher_err(format!("{what} is not JSON")));
    };
    match loads(text) {
        Ok(object) => Ok(object),
        Err(error) => {
            if error
                .message
                .contains("top level JSON value must be an object")
            {
                Err(launcher_err(format!("{what} must be a JSON object")))
            } else {
                Err(launcher_err(format!("{what} is not JSON")))
            }
        }
    }
}

/// Loads and validates a ceremony policy JSON file.
pub fn load_ceremony_policy(policy_path: &Path) -> Result<CeremonyPolicy, CeremonyLauncherError> {
    let raw = load_json_object(policy_path, "policy")?;
    for key in raw.keys() {
        if !CEREMONY_LAUNCHER_POLICY_KEYS.contains(&key.as_str()) {
            return Err(launcher_err("policy contains unknown fields"));
        }
    }
    for required in CEREMONY_LAUNCHER_REQUIRED_POLICY_KEYS {
        if !raw.contains_key(required) {
            return Err(launcher_err("policy is missing required fields"));
        }
    }
    let Some(raw_keys) = raw.get("domain_keys").and_then(Value::as_object) else {
        return Err(launcher_err("policy domain_keys must be an object"));
    };
    let mut domain_keys = BTreeMap::new();
    for (name, raw_key) in raw_keys {
        let public_key = HybridPublicKey::from_dict(raw_key)
            .map_err(|_| launcher_err("policy domain key is invalid"))?;
        domain_keys.insert(name.clone(), public_key);
    }
    let Some(Value::Array(raw_actions)) = raw.get("allowed_actions") else {
        return Err(launcher_err(
            "policy allowed_actions must be a list of strings",
        ));
    };
    let mut actions = Vec::with_capacity(raw_actions.len());
    for raw_action in raw_actions {
        let Some(action) = raw_action.as_str() else {
            return Err(launcher_err(
                "policy allowed_actions must be a list of strings",
            ));
        };
        actions.push(action.to_owned());
    }
    let k = raw.get("k").and_then(int_from_value).unwrap_or(0);
    let n = raw.get("n").and_then(int_from_value).unwrap_or(0);
    let max_clock_skew = raw
        .get("max_clock_skew")
        .map(|value| int_from_value(value).unwrap_or(0));
    let max_era = raw
        .get("max_era")
        .map(|value| int_from_value(value).unwrap_or(0));
    CeremonyPolicy::new(CeremonyPolicyOptions {
        k,
        n,
        domain_keys,
        allowed_actions: actions,
        max_clock_skew,
        max_era,
    })
    .map_err(|error| launcher_err(error.message()))
}

/// Alias for [`load_ceremony_policy`].
pub fn load_policy(policy_path: &Path) -> Result<CeremonyPolicy, CeremonyLauncherError> {
    load_ceremony_policy(policy_path)
}

/// Options for [`build_ceremony`].
#[derive(Clone, Default)]
pub struct CeremonyBuildOptions {
    /// Optional metrics registry; defaults to a fresh registry.
    pub metrics: Option<Arc<ProductionMetrics>>,
}

/// The coordinator and metrics built by [`build_ceremony`].
pub struct CeremonyBuildResult {
    /// Validated coordinator.
    pub coordinator: CeremonyCoordinator,
    /// Metrics registry shared with the coordinator.
    pub metrics: Arc<ProductionMetrics>,
}

/// Loads the policy and constructs a coordinator with metrics.
pub fn build_ceremony(
    policy_path: &Path,
    state_path: &Path,
    options: Option<&CeremonyBuildOptions>,
) -> Result<CeremonyBuildResult, CeremonyRunError> {
    let metrics = options
        .and_then(|options| options.metrics.clone())
        .unwrap_or_else(|| Arc::new(ProductionMetrics::new()));
    let policy = load_ceremony_policy(policy_path)?;
    let coordinator = CeremonyCoordinator::new(
        &policy,
        state_path,
        &CeremonyCoordinatorOptions {
            metrics: Some(metrics.clone()),
            ..CeremonyCoordinatorOptions::default()
        },
    )?;
    Ok(CeremonyBuildResult {
        coordinator,
        metrics,
    })
}

fn abs_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn resolved_destination(file_path: &Path) -> PathBuf {
    let absolute = abs_path(file_path);
    let parent = absolute.parent().map(Path::to_path_buf).unwrap_or_default();
    let directory = fs::canonicalize(&parent).unwrap_or(parent);
    match absolute.file_name() {
        Some(base) => directory.join(base),
        None => absolute,
    }
}

struct PreparedSnapshot {
    file: Option<File>,
    tmp: PathBuf,
    target: PathBuf,
    armed: bool,
}

impl PreparedSnapshot {
    fn discard(&mut self) {
        if !self.armed {
            return;
        }
        self.file.take();
        let _ = fs::remove_file(&self.tmp);
        self.armed = false;
    }
}

impl Drop for PreparedSnapshot {
    fn drop(&mut self) {
        self.discard();
    }
}

fn prepare_snapshot(target_path: &str) -> Result<Option<PreparedSnapshot>, CeremonyLauncherError> {
    if target_path.is_empty() {
        return Ok(None);
    }
    let target = abs_path(Path::new(target_path));
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(launcher_err("metrics snapshot is not writable"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(launcher_err("metrics snapshot is not writable"));
        }
    }
    let Some(directory) = target.parent().map(Path::to_path_buf) else {
        return Err(launcher_err("metrics snapshot is not writable"));
    };
    let Some(base) = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
    else {
        return Err(launcher_err("metrics snapshot is not writable"));
    };
    for _attempt in 0..8 {
        let random =
            random_bytes(8).map_err(|_| launcher_err("metrics snapshot is not writable"))?;
        let tmp = directory.join(format!(".{base}.{}.tmp", bytes_to_hex(&random)));
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        open.mode(0o600);
        match open.open(&tmp) {
            Ok(file) => {
                return Ok(Some(PreparedSnapshot {
                    file: Some(file),
                    tmp,
                    target,
                    armed: true,
                }));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                continue;
            }
            Err(_) => {
                return Err(launcher_err("metrics snapshot is not writable"));
            }
        }
    }
    Err(launcher_err("metrics snapshot is not writable"))
}

fn write_snapshot(
    mut prepared: PreparedSnapshot,
    metrics: &ProductionMetrics,
) -> Result<(), CeremonyLauncherError> {
    let unwritable = || launcher_err("metrics snapshot is not writable");
    let Some(mut file) = prepared.file.take() else {
        return Err(unwritable());
    };
    let data = metrics.render_prometheus();
    if write_all_sync(&mut file, data.as_bytes()).is_err() {
        drop(file);
        return Err(unwritable());
    }
    if file.sync_all().is_err() {
        drop(file);
        return Err(unwritable());
    }
    drop(file);
    if fs::rename(&prepared.tmp, &prepared.target).is_err() {
        return Err(unwritable());
    }
    let parent = prepared
        .target
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    if crate::production_common::fsync_directory(parent).is_err() {
        return Err(unwritable());
    }
    prepared.armed = false;
    Ok(())
}

#[cfg(unix)]
fn open_result_exclusive(path: &Path) -> std::io::Result<File> {
    use rustix::fs::OFlags;
    let flags = OFlags::NOFOLLOW.bits() as i32;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(flags)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn open_result_exclusive(path: &Path) -> std::io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::other("refusing to follow symlink"));
        }
    }
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_result_exclusive(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// Parameters for [`run_ceremony`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CeremonyRunParams {
    /// Ceremony policy JSON file.
    pub policy_path: String,
    /// Ceremony state file.
    pub state_path: String,
    /// Request JSON file.
    pub request_path: String,
    /// Approvals JSON file.
    pub approvals_path: String,
    /// Operation JSON file.
    pub operation_path: String,
    /// Optional metrics snapshot destination.
    pub metrics_snapshot: String,
    /// Optional exclusive result file destination.
    pub result_file: String,
}

fn cleanup_result(result_file: &mut Option<File>, result_target: &str, result_written: bool) {
    let had_file = result_file.is_some();
    result_file.take();
    if !result_target.is_empty() && (had_file || !result_written) {
        let _ = fs::remove_file(result_target);
    }
}

/// Loads inputs, executes one ceremony and optionally writes the exclusive
/// result file and metrics snapshot.
pub fn run_ceremony(params: &CeremonyRunParams) -> Result<Object, CeremonyRunError> {
    let built = build_ceremony(
        Path::new(&params.policy_path),
        Path::new(&params.state_path),
        None,
    )?;
    let coordinator = built.coordinator;
    let metrics = built.metrics;
    let request = load_json_object(Path::new(&params.request_path), "request")?;
    let approvals_raw = load_json_object(Path::new(&params.approvals_path), "approvals")?;
    let Some(Value::Array(approvals)) = approvals_raw.get("approvals").cloned() else {
        return Err(launcher_err("approvals file must contain an approvals list").into());
    };
    let operation = load_json_object(Path::new(&params.operation_path), "operation")?;
    let result_target = params.result_file.as_str();
    let metrics_snapshot = params.metrics_snapshot.as_str();
    if !result_target.is_empty()
        && !metrics_snapshot.is_empty()
        && resolved_destination(Path::new(result_target))
            == resolved_destination(Path::new(metrics_snapshot))
    {
        return Err(launcher_err("result and snapshot destinations must differ").into());
    }
    let mut result_file = if result_target.is_empty() {
        None
    } else {
        let opened = open_result_exclusive(Path::new(result_target))
            .map_err(|_| launcher_err("result file is not writable"))?;
        Some(opened)
    };
    let mut result_written = false;
    let outcome = (|| -> Result<Object, CeremonyRunError> {
        let prepared = prepare_snapshot(metrics_snapshot)?;
        let mut options = Object::new();
        options.insert("operation".to_owned(), Value::Object(operation.clone()));
        let result = coordinator.execute(
            &Value::Object(request.clone()),
            &Value::Array(approvals.clone()),
            &Value::Object(options),
        )?;
        if result_file.is_some() {
            let mut record = Object::new();
            record.insert("ok".to_owned(), Value::Bool(true));
            record.insert("result".to_owned(), Value::Object(result.clone()));
            let payload = format!(
                "{}\n",
                dumps(&Value::Object(record))
                    .map_err(|_| launcher_err("result file is not writable"))?
            );
            let write_result = (|| -> Result<(), CeremonyLauncherError> {
                let Some(mut handle) = result_file.take() else {
                    return Err(launcher_err("result file is not writable"));
                };
                if write_all_sync(&mut handle, payload.as_bytes()).is_err() {
                    return Err(launcher_err("result file is not writable"));
                }
                if handle.sync_all().is_err() {
                    return Err(launcher_err("result file is not writable"));
                }
                Ok(())
            })();
            write_result?;
            result_written = true;
        }
        if let Some(snapshot) = prepared {
            write_snapshot(snapshot, &metrics)?;
        }
        Ok(result)
    })();
    match outcome {
        Ok(result) => Ok(result),
        Err(error) => {
            cleanup_result(&mut result_file, result_target, result_written);
            Err(error)
        }
    }
}

fn parse_args_inner(argv: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut parsed = BTreeMap::new();
    let mut index = 0usize;
    while index < argv.len() {
        let token = &argv[index];
        let mut flag = token.as_str();
        let mut value = String::new();
        let mut has_value = false;
        if token.starts_with("--") {
            if let Some(equals) = token.find('=') {
                if equals > 0 {
                    flag = &token[..equals];
                    value = token[equals + 1..].to_owned();
                    has_value = true;
                }
            }
        }
        let Some(key) = CEREMONY_LAUNCHER_FLAGS
            .iter()
            .find(|(name, _)| *name == flag)
            .map(|(_, key)| *key)
        else {
            return Err(format!(
                "ceremony_launcher: error: unrecognized arguments: {token}"
            ));
        };
        if !has_value {
            if index + 1 >= argv.len() {
                return Err(format!(
                    "ceremony_launcher: error: argument {flag}: expected one argument"
                ));
            }
            index += 1;
            value = argv[index].clone();
        }
        parsed.insert(key.to_owned(), value);
        index += 1;
    }
    let mut missing = Vec::new();
    for flag in CEREMONY_LAUNCHER_REQUIRED_FLAGS {
        let Some(key) = CEREMONY_LAUNCHER_FLAGS
            .iter()
            .find(|(name, _)| *name == flag)
            .map(|(_, key)| *key)
        else {
            continue;
        };
        if !parsed.contains_key(key) {
            missing.push(flag);
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "ceremony_launcher: error: the following arguments are required: {}",
            missing.join(", ")
        ));
    }
    Ok(parsed)
}

/// Captured outcome of a launcher CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyMainReport {
    /// Process exit code.
    pub exit_code: i32,
    /// Standard output written by the CLI.
    pub stdout: String,
    /// Standard error written by the CLI.
    pub stderr: String,
}

/// Runs the launcher CLI contract without touching the process streams.
#[must_use]
pub fn ceremony_main_report(argv: &[String]) -> CeremonyMainReport {
    let args = match parse_args_inner(argv) {
        Ok(args) => args,
        Err(message) => {
            return CeremonyMainReport {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("{message}\n"),
            };
        }
    };
    let params = CeremonyRunParams {
        policy_path: args.get("policy_path").cloned().unwrap_or_default(),
        state_path: args.get("state_path").cloned().unwrap_or_default(),
        request_path: args.get("request_path").cloned().unwrap_or_default(),
        approvals_path: args.get("approvals_path").cloned().unwrap_or_default(),
        operation_path: args.get("operation_path").cloned().unwrap_or_default(),
        metrics_snapshot: args.get("metrics_snapshot").cloned().unwrap_or_default(),
        result_file: args.get("result_file").cloned().unwrap_or_default(),
    };
    match run_ceremony(&params) {
        Ok(result) => {
            let mut record = Object::new();
            record.insert("ok".to_owned(), Value::Bool(true));
            if !params.result_file.is_empty() {
                record.insert("result_written".to_owned(), Value::Bool(true));
            } else {
                let keys = result.keys().map(|key| Value::Str(key.clone())).collect();
                record.insert("result_keys".to_owned(), Value::Array(keys));
            }
            let stdout = format!("{}\n", dumps(&Value::Object(record)).unwrap_or_default());
            CeremonyMainReport {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            }
        }
        Err(error) => {
            let (exit_code, message) = match &error {
                CeremonyRunError::Ceremony(error) => (1, error.message().to_owned()),
                CeremonyRunError::Launcher(error) => (2, error.message.clone()),
                CeremonyRunError::Other(_) => (3, "ceremony execution failed".to_owned()),
            };
            let mut record = Object::new();
            record.insert("ok".to_owned(), Value::Bool(false));
            record.insert("error".to_owned(), Value::Str(message));
            let stdout = format!("{}\n", dumps(&Value::Object(record)).unwrap_or_default());
            CeremonyMainReport {
                exit_code,
                stdout,
                stderr: String::new(),
            }
        }
    }
}

/// Runs the launcher CLI contract and returns the exit code.
pub fn ceremony_main(argv: &[String]) -> i32 {
    let report = ceremony_main_report(argv);
    if !report.stdout.is_empty() {
        print!("{}", report.stdout);
    }
    if !report.stderr.is_empty() {
        eprint!("{}", report.stderr);
    }
    report.exit_code
}

/// Runs the launcher CLI using `std::env::args().skip(1)`.
pub fn run_ceremony_cli() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ceremony_main(&args)
}
