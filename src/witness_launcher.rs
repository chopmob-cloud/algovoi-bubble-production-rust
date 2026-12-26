// SPDX-License-Identifier: Apache-2.0
//! Witness launcher configuration, server wiring, shutdown seam and
//! exit-code reporting, ported from `witness_launcher.go` with the Python and
//! TypeScript references consulted where behaviour differs.
//!
//! Rust has no safe process-signal API in the standard library, so graceful
//! shutdown mirrors the existing broker launcher design: the embedder supplies
//! a [`WitnessShutdown`] implementation that blocks until SIGTERM/SIGINT (or
//! the host's shutdown trigger) and returns, after which the listener and
//! optional metrics exporter are stopped cleanly.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use thiserror::Error;

use crate::broker_launcher::LauncherError;
use crate::core::canon::{dumps, Object, Value};
use crate::helpers::contains_string;
use crate::key_store::load_hybrid_keypair;
use crate::metrics_http::{MetricsHTTPServer, MetricsHTTPServerOptions};
use crate::production_metrics::ProductionMetrics;
use crate::witness::{Witness, WitnessOptions};
use crate::witness_service::{WitnessTlsServer, WitnessTlsServerOptions};

/// Mandatory witness launcher environment names.
pub const WITNESS_LAUNCHER_REQUIRED_ENV: [&str; 11] = [
    "BUBBLE_WITNESS_KEY_FILE",
    "BUBBLE_WITNESS_STATE_PATH",
    "BUBBLE_WITNESS_HOST",
    "BUBBLE_WITNESS_BROKER_HOST",
    "BUBBLE_WITNESS_BIND_HOST",
    "BUBBLE_WITNESS_PORT",
    "BUBBLE_WITNESS_CERTFILE",
    "BUBBLE_WITNESS_KEYFILE",
    "BUBBLE_WITNESS_CLIENT_CA_FILE",
    "BUBBLE_WITNESS_ALLOWED_CALLERS",
    "BUBBLE_WITNESS_STREAM_GRANTS",
];

/// Startup failure classification: configuration refusals exit with code 2,
/// all other startup failures exit with code 3.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WitnessStartupError {
    /// Launcher configuration or startup refusal (exit code 2).
    #[error("{0}")]
    Launcher(#[from] LauncherError),
    /// Non-launcher startup failure (exit code 3).
    #[error("{0}")]
    Other(String),
}

impl WitnessStartupError {
    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Launcher(error) => &error.message,
            Self::Other(message) => message,
        }
    }

    /// Reports whether this failure is a launcher configuration refusal.
    #[must_use]
    pub fn is_launcher(&self) -> bool {
        matches!(self, Self::Launcher(_))
    }
}

/// The parsed witness launcher configuration.
#[derive(Clone, PartialEq)]
pub struct WitnessConfig {
    /// Owner-only hybrid witness key seed file.
    pub key_file: String,
    /// Durable witness state path.
    pub state_path: String,
    /// Declared witness host (distinct from `broker_host`).
    pub host: String,
    /// Declared broker host.
    pub broker_host: String,
    /// TLS listener bind host.
    pub bind_host: String,
    /// TLS listener port (0 selects an ephemeral port).
    pub port: i64,
    /// Server certificate chain PEM file.
    pub cert_file: String,
    /// Server private key PEM file.
    pub tls_key_file: String,
    /// Trusted client CA certificate PEM file.
    pub client_ca_file: String,
    /// Caller tokens allowed to connect.
    pub allowed_callers: Vec<String>,
    /// Per-caller stream grants, sorted by caller token.
    pub stream_grants: Vec<(String, Vec<String>)>,
    /// Witness anchor id; defaults to `witness-1`.
    pub key_id: String,
    /// Request deadline seconds; defaults to `5.0`.
    pub request_timeout: f64,
    /// Maximum concurrent connections; default 16.
    pub max_connections: i64,
    /// Whether the launcher requires memory locking.
    pub memlock: bool,
    /// Optional metrics HTTP host.
    pub metrics_host: String,
    /// Optional metrics HTTP port.
    pub metrics_port: i64,
}

impl WitnessConfig {
    /// Returns the TLS server key file path.
    #[must_use]
    pub fn tls_key_file(&self) -> &str {
        &self.tls_key_file
    }
}

impl fmt::Display for WitnessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WitnessConfig(<paths, key material and environment hidden>)")
    }
}

impl fmt::Debug for WitnessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

fn parse_int_strict_text(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let start = usize::from(matches!(bytes[0], b'+' | b'-'));
    if start >= bytes.len() {
        return None;
    }
    if !bytes[start..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let parsed = trimmed.parse::<i64>().ok()?;
    if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&parsed) {
        return None;
    }
    Some(parsed)
}

fn parse_int_strict(value: Option<&Value>) -> Option<i64> {
    let Value::Str(text) = value? else {
        return None;
    };
    parse_int_strict_text(text)
}

fn parse_float_loose_text(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (sign, body) = if let Some(rest) = lower.strip_prefix('+') {
        (1.0, rest)
    } else if let Some(rest) = lower.strip_prefix('-') {
        (-1.0, rest)
    } else {
        (1.0, lower.as_str())
    };
    match body {
        "inf" | "infinity" => return Some(sign * f64::INFINITY),
        "nan" => return Some(f64::NAN),
        _ => {}
    }
    let bytes = body.as_bytes();
    let mut index = 0usize;
    let mut digit_before = false;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        digit_before = true;
        index += 1;
    }
    let mut dot_seen = false;
    if index < bytes.len() && bytes[index] == b'.' {
        dot_seen = true;
        index += 1;
    }
    let mut digit_after = false;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        digit_after = true;
        index += 1;
    }
    let mut valid = false;
    if digit_before || digit_after || dot_seen {
        if index == bytes.len() {
            valid = true;
        } else if bytes[index] == b'e' && (digit_before || digit_after) {
            index += 1;
            if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
                index += 1;
            }
            let mut exp_digits = false;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                exp_digits = true;
                index += 1;
            }
            if exp_digits && index == bytes.len() {
                valid = true;
            }
        }
    }
    if !valid {
        return None;
    }
    trimmed.parse::<f64>().ok()
}

fn parse_float_loose(value: Option<&Value>) -> Option<f64> {
    let Value::Str(text) = value? else {
        return None;
    };
    parse_float_loose_text(text)
}

fn ascii_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn env_text<'a>(env: &'a Object, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

/// Validates launcher environment configuration from a JSON value.
pub fn parse_witness_config_value(environ: &Value) -> Result<WitnessConfig, LauncherError> {
    let Some(env) = environ.as_object() else {
        return Err(LauncherError::new("environment must be a mapping"));
    };
    parse_witness_config(env)
}

/// Validates launcher environment configuration.
pub fn parse_witness_config(environ: &Object) -> Result<WitnessConfig, LauncherError> {
    for name in WITNESS_LAUNCHER_REQUIRED_ENV {
        let value = env_text(environ, name);
        if value.is_none_or(|text| text.trim().is_empty()) {
            return Err(LauncherError::new(format!("missing configuration: {name}")));
        }
    }
    let port = parse_int_strict(environ.get("BUBBLE_WITNESS_PORT"));
    let timeout = match environ.get("BUBBLE_WITNESS_REQUEST_TIMEOUT") {
        Some(value) => parse_float_loose(Some(value)),
        None => parse_float_loose_text("5.0"),
    };
    let max_connections = match environ.get("BUBBLE_WITNESS_MAX_CONNECTIONS") {
        Some(value) => parse_int_strict(Some(value)),
        None => parse_int_strict_text("16"),
    };
    let (Some(port), Some(timeout), Some(max_connections)) = (port, timeout, max_connections)
    else {
        return Err(LauncherError::new("invalid numeric configuration"));
    };
    if !(0..=65535).contains(&port) {
        return Err(LauncherError::new("witness port out of range"));
    }
    if timeout.is_nan() || timeout.is_infinite() || timeout <= 0.0 {
        return Err(LauncherError::new(
            "request timeout must be a positive finite number",
        ));
    }
    if timeout > crate::helpers::MAX_TIMEOUT_SECONDS {
        return Err(LauncherError::new("request timeout out of range"));
    }
    if !(1..=128).contains(&max_connections) {
        return Err(LauncherError::new("max connections out of range"));
    }
    let memlock = match environ.get("BUBBLE_WITNESS_MEMLOCK") {
        Some(Value::Str(text)) => !matches!(text.as_str(), "0" | "false" | "False"),
        _ => true,
    };
    let metrics_host_raw = match environ.get("BUBBLE_WITNESS_METRICS_HOST") {
        None => Some(""),
        Some(Value::Str(text)) => Some(text.as_str()),
        Some(_) => None,
    };
    let metrics_port_raw = match environ.get("BUBBLE_WITNESS_METRICS_PORT") {
        None => Some(""),
        Some(Value::Str(text)) => Some(text.as_str()),
        Some(_) => None,
    };
    let (Some(metrics_host_text), Some(metrics_port_text_raw)) =
        (metrics_host_raw, metrics_port_raw)
    else {
        return Err(LauncherError::new(
            "metrics host and port must be set together",
        ));
    };
    let metrics_host = metrics_host_text.trim().to_owned();
    let metrics_port_text = metrics_port_text_raw.trim();
    let mut metrics_port = 0i64;
    if !metrics_host.is_empty() || !metrics_port_text.is_empty() {
        if metrics_host.is_empty() || metrics_port_text.is_empty() {
            return Err(LauncherError::new(
                "metrics host and port must be set together",
            ));
        }
        if !ascii_digits(metrics_port_text) {
            return Err(LauncherError::new("metrics port must be numeric"));
        }
        let parsed = metrics_port_text.parse::<i64>().ok();
        let Some(parsed) = parsed.filter(|port| (1..=65535).contains(port)) else {
            return Err(LauncherError::new("metrics port out of range"));
        };
        metrics_port = parsed;
    }
    let callers_raw = env_text(environ, "BUBBLE_WITNESS_ALLOWED_CALLERS").unwrap_or("");
    let callers: Vec<String> = callers_raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    if callers.is_empty() {
        return Err(LauncherError::new("allowed callers must not be empty"));
    }
    let grants_raw = env_text(environ, "BUBBLE_WITNESS_STREAM_GRANTS").unwrap_or("");
    let mut grants: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for part in grants_raw.split(',') {
        let pair = part.trim();
        if pair.is_empty() {
            continue;
        }
        let Some(colon) = pair.find(':') else {
            return Err(LauncherError::new(
                "stream grants must be caller:stream pairs",
            ));
        };
        let caller = pair[..colon].trim();
        let stream = pair[colon + 1..].trim();
        if caller.is_empty() || stream.is_empty() || !contains_string(&callers, caller) {
            return Err(LauncherError::new(
                "stream grant names an unknown caller or stream",
            ));
        }
        let bucket = grants.entry(caller.to_owned()).or_default();
        if !bucket.iter().any(|item| item == stream) {
            bucket.push(stream.to_owned());
        }
    }
    if grants.is_empty() {
        return Err(LauncherError::new("stream grants must not be empty"));
    }
    let key_id = match environ.get("BUBBLE_WITNESS_KEY_ID") {
        None => "witness-1".to_owned(),
        Some(Value::Str(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                "witness-1".to_owned()
            } else {
                trimmed.to_owned()
            }
        }
        Some(_) => return Err(LauncherError::new("invalid numeric configuration")),
    };
    let field_trimmed =
        |name: &str| -> String { env_text(environ, name).unwrap_or("").trim().to_owned() };
    Ok(WitnessConfig {
        key_file: field_trimmed("BUBBLE_WITNESS_KEY_FILE"),
        state_path: field_trimmed("BUBBLE_WITNESS_STATE_PATH"),
        host: field_trimmed("BUBBLE_WITNESS_HOST"),
        broker_host: field_trimmed("BUBBLE_WITNESS_BROKER_HOST"),
        bind_host: field_trimmed("BUBBLE_WITNESS_BIND_HOST"),
        port,
        cert_file: field_trimmed("BUBBLE_WITNESS_CERTFILE"),
        tls_key_file: field_trimmed("BUBBLE_WITNESS_KEYFILE"),
        client_ca_file: field_trimmed("BUBBLE_WITNESS_CLIENT_CA_FILE"),
        allowed_callers: callers,
        stream_grants: grants.into_iter().collect(),
        key_id,
        request_timeout: timeout,
        max_connections,
        memlock,
        metrics_host,
        metrics_port,
    })
}

/// Locks process memory when required; fails closed on POSIX and is a no-op
/// on Windows, matching the reference launcher contract.
pub fn lock_memory() -> Result<(), LauncherError> {
    #[cfg(windows)]
    {
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(LauncherError::new(
            "memory locking failed; refusing to start",
        ))
    }
}

/// Constructs a witness TLS server from a parsed config.
pub fn build_witness_server(
    config: &WitnessConfig,
    metrics: Option<Arc<ProductionMetrics>>,
) -> Result<WitnessTlsServer, WitnessStartupError> {
    let resolved = metrics.unwrap_or_else(|| Arc::new(ProductionMetrics::new()));
    let keypair = load_hybrid_keypair(&config.key_file)
        .map_err(|error| WitnessStartupError::Other(error.message))?;
    let witness = Witness::new(
        &keypair,
        &config.state_path,
        WitnessOptions {
            host: config.host.clone(),
            broker_host: config.broker_host.clone(),
            key_id: Some(config.key_id.clone()),
            metrics: Some(Arc::clone(&resolved)),
            ..WitnessOptions::default()
        },
    )
    .map_err(|error| WitnessStartupError::Other(error.message().to_owned()))?;
    let mut grants = BTreeMap::new();
    for (caller, streams) in &config.stream_grants {
        grants.insert(caller.clone(), streams.clone());
    }
    let mut server = WitnessTlsServer::new(
        Arc::new(witness),
        &config.bind_host,
        config.port,
        WitnessTlsServerOptions {
            cert_file: Path::new(&config.cert_file).to_path_buf(),
            key_file: Path::new(&config.tls_key_file).to_path_buf(),
            client_ca_file: Path::new(&config.client_ca_file).to_path_buf(),
            allowed_callers: config.allowed_callers.clone(),
            stream_grants: Some(grants),
            max_request_bytes: None,
            request_timeout: Some(config.request_timeout),
            max_connections: Some(config.max_connections),
            revocation: None,
        },
    )
    .map_err(|error| WitnessStartupError::Other(error.message))?;
    server.metrics = Some(resolved);
    Ok(server)
}

/// Blocks until the host requests shutdown (SIGTERM/SIGINT in the entrypoint).
pub trait WitnessShutdown: Send + Sync {
    /// Waits until shutdown is requested.
    fn wait_for_shutdown(&self);
}

fn os_environment_value() -> Value {
    let mut object = Object::new();
    for (key, value) in std::env::vars_os() {
        object.insert(
            key.to_string_lossy().into_owned(),
            Value::Str(value.to_string_lossy().into_owned()),
        );
    }
    Value::Object(object)
}

fn run_witness_main(
    environ: Option<&Value>,
    shutdown: Option<&dyn WitnessShutdown>,
) -> Result<(), WitnessStartupError> {
    let owned;
    let environment = match environ {
        Some(value) => value,
        None => {
            owned = os_environment_value();
            &owned
        }
    };
    let config = parse_witness_config_value(environment).map_err(WitnessStartupError::Launcher)?;
    if config.memlock {
        lock_memory().map_err(WitnessStartupError::Launcher)?;
    }
    let server = build_witness_server(&config, None)?;
    let mut metrics_server = None;
    if !config.metrics_host.is_empty() {
        let metrics = server.metrics.clone();
        let started = MetricsHTTPServer::new(
            metrics,
            &config.metrics_host,
            config.metrics_port,
            MetricsHTTPServerOptions::default(),
        )
        .map_err(|error| WitnessStartupError::Other(error.message))?;
        started
            .start()
            .map_err(|error| WitnessStartupError::Other(error.message))?;
        metrics_server = Some(started);
    }
    if let Err(error) = server.start() {
        let _ = server.stop();
        if let Some(metrics_server) = &metrics_server {
            let _ = metrics_server.stop();
        }
        return Err(WitnessStartupError::Other(error.message().to_owned()));
    }
    let Some(shutdown) = shutdown else {
        let _ = server.stop();
        if let Some(metrics_server) = &metrics_server {
            let _ = metrics_server.stop();
        }
        return Err(WitnessStartupError::Other(
            "witness launcher shutdown handler is unavailable".to_owned(),
        ));
    };
    shutdown.wait_for_shutdown();
    if let Err(error) = server.stop() {
        if let Some(metrics_server) = &metrics_server {
            let _ = metrics_server.stop();
        }
        return Err(WitnessStartupError::Other(error.message().to_owned()));
    }
    if let Some(metrics_server) = metrics_server {
        metrics_server
            .stop()
            .map_err(|error| WitnessStartupError::Other(error.message))?;
    }
    Ok(())
}

/// Renders the witness launcher exit code and JSON message line without
/// printing, used by tests and the CLI wrapper.
pub fn witness_main_report(
    environ: Option<&Value>,
    shutdown: Option<&dyn WitnessShutdown>,
) -> (i32, String) {
    match run_witness_main(environ, shutdown) {
        Ok(()) => (0, String::new()),
        Err(WitnessStartupError::Launcher(error)) => {
            let mut map = Object::new();
            map.insert("error".to_owned(), Value::Str(error.message));
            map.insert("ok".to_owned(), Value::Bool(false));
            let text = dumps(&Value::Object(map)).unwrap_or_default();
            (2, text)
        }
        Err(WitnessStartupError::Other(_)) => {
            let mut map = Object::new();
            map.insert(
                "error".to_owned(),
                Value::Str("witness startup failed".to_owned()),
            );
            map.insert("ok".to_owned(), Value::Bool(false));
            let text = dumps(&Value::Object(map)).unwrap_or_default();
            (3, text)
        }
    }
}

/// Runs the witness launcher and returns the process exit code.
pub fn witness_main(environ: Option<&Value>, shutdown: Option<&dyn WitnessShutdown>) -> i32 {
    let (code, output) = witness_main_report(environ, shutdown);
    if !output.is_empty() {
        println!("{output}");
    }
    code
}

/// Runs the witness launcher using the process environment.
pub fn run_witness_cli(shutdown: Option<&dyn WitnessShutdown>) -> i32 {
    witness_main(None, shutdown)
}
