// SPDX-License-Identifier: Apache-2.0
//! Bounded, secret-free operational metrics ported from `production_metrics.go`
//! and the Python reference `production_metrics.py`.
//!
//! Only allowlisted metric names and a bounded `reason` label exist, so callers
//! cannot attach secrets, key material, plaintext or free-form labels.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;

use thiserror::Error;

use crate::core::canon::{dumps, PyFloat, Value};

/// Allowlist of secret-free metric names.
pub const ALLOWED_METRIC_NAMES: [&str; 8] = [
    "broker_refusals_total",
    "broker_rate_limit_hits_total",
    "anchor_failures_total",
    "witness_conflicts_total",
    "audit_chain_failures_total",
    "ceremony_latency_seconds",
    "audit_backlog_records",
    "clock_skew_seconds",
];

const COUNTER_NAMES: [&str; 5] = [
    "broker_refusals_total",
    "broker_rate_limit_hits_total",
    "anchor_failures_total",
    "witness_conflicts_total",
    "audit_chain_failures_total",
];

/// Allowlist of reason label values.
pub const ALLOWED_METRIC_REASONS: [&str; 9] = [
    "bad_auth",
    "bad_policy",
    "rate_limit",
    "anchor_failure",
    "witness_conflict",
    "head_conflict",
    "audit_chain_failure",
    "clock_skew",
    "ceremony_timeout",
];

/// Maximum absolute metric value.
pub const MAX_METRIC_ABS_VALUE: i64 = 1_000_000_000_000;

/// Metrics refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct MetricsError {
    /// Human-readable refusal message.
    pub message: String,
}

impl MetricsError {
    #[must_use]
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// A bounded numeric value accepted by the metric registry.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MetricNumber {
    /// An integer literal.
    Int(i64),
    /// A floating-point literal.
    Float(f64),
}

impl From<i64> for MetricNumber {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<i32> for MetricNumber {
    fn from(value: i32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<f64> for MetricNumber {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

/// Optional allowlisted reason label.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetricOptions {
    /// Reason label value; must be in [`ALLOWED_METRIC_REASONS`] when present.
    pub reason: Option<String>,
}

impl MetricOptions {
    /// Returns options with no reason label.
    #[must_use]
    pub fn none() -> Self {
        Self { reason: None }
    }

    /// Returns options carrying one reason label.
    #[must_use]
    pub fn with_reason(reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
        }
    }
}

/// Reports whether `name` is an allowlisted metric name.
#[must_use]
pub fn is_allowed_metric_name(name: &str) -> bool {
    ALLOWED_METRIC_NAMES.contains(&name)
}

/// Reports whether `reason` is an allowlisted reason token.
#[must_use]
pub fn is_allowed_metric_reason(reason: &str) -> bool {
    ALLOWED_METRIC_REASONS.contains(&reason)
}

fn is_counter_name(name: &str) -> bool {
    COUNTER_NAMES.contains(&name)
}

fn json_string(text: &str) -> String {
    dumps(&Value::Str(text.to_owned())).unwrap_or_default()
}

fn labels_json(labels: &[(String, String)]) -> String {
    let mut out = String::from("[");
    for (index, (key, value)) in labels.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{},{}]", json_string(key), json_string(value));
    }
    out.push(']');
    out
}

/// Validates a metric name and optional reason label.
///
/// Returns the internal metric id and its labels.
pub fn metric_key(
    name: &str,
    reason: Option<&str>,
) -> Result<(String, Vec<(String, String)>), MetricsError> {
    if !is_allowed_metric_name(name) {
        return Err(MetricsError::new("unknown metric name"));
    }
    let labels = match reason {
        Some(value) => {
            if !is_allowed_metric_reason(value) {
                return Err(MetricsError::new(
                    "reason label must be an allowlisted reason token",
                ));
            }
            vec![("reason".to_owned(), value.to_owned())]
        }
        None => Vec::new(),
    };
    let id = format!("{name}|{}", labels_json(&labels));
    Ok((id, labels))
}

#[derive(Default)]
struct MetricsState {
    values: HashMap<String, f64>,
    labels: HashMap<String, Vec<(String, String)>>,
}

type RenderedMetric = (String, Vec<(String, String)>, f64);

/// A bounded, secret-free, thread-safe metric registry.
#[derive(Default)]
pub struct ProductionMetrics {
    state: Mutex<MetricsState>,
}

impl ProductionMetrics {
    /// Creates an empty metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MetricsState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Increments an allowlisted counter.
    ///
    /// Like the Python reference, only true integer increments are accepted;
    /// a float (even an integral one) is refused as a counter increment.
    pub fn inc(
        &self,
        name: &str,
        amount: Option<MetricNumber>,
        options: MetricOptions,
    ) -> Result<(), MetricsError> {
        if !is_counter_name(name) {
            return Err(MetricsError::new("metric is not a counter"));
        }
        let increment = match amount {
            None => 1,
            Some(MetricNumber::Int(value)) => value,
            Some(MetricNumber::Float(_)) => {
                return Err(MetricsError::new(
                    "counter increment must be a bounded non-negative int",
                ));
            }
        };
        if !(0..=MAX_METRIC_ABS_VALUE).contains(&increment) {
            return Err(MetricsError::new(
                "counter increment must be a bounded non-negative int",
            ));
        }
        let (id, labels) = metric_key(name, options.reason.as_deref())?;
        let mut state = self.lock();
        *state.values.entry(id.clone()).or_insert(0.0) += increment as f64;
        state.labels.insert(id, labels);
        Ok(())
    }

    /// Sets an allowlisted gauge value.
    pub fn set_value(
        &self,
        name: &str,
        value: MetricNumber,
        options: MetricOptions,
    ) -> Result<(), MetricsError> {
        if is_counter_name(name) {
            return Err(MetricsError::new("counter cannot be set directly"));
        }
        let number = match value {
            MetricNumber::Int(number) => number as f64,
            MetricNumber::Float(number) => number,
        };
        if !number.is_finite() || number.abs() > MAX_METRIC_ABS_VALUE as f64 {
            return Err(MetricsError::new(
                "gauge value must be a bounded finite number",
            ));
        }
        let (id, labels) = metric_key(name, options.reason.as_deref())?;
        let mut state = self.lock();
        state.values.insert(id.clone(), number);
        state.labels.insert(id, labels);
        Ok(())
    }

    /// Renders the bounded Prometheus text format.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let entries: Vec<RenderedMetric> = {
            let state = self.lock();
            state
                .values
                .iter()
                .map(|(id, value)| {
                    let name = id.split('|').next().unwrap_or(id).to_owned();
                    let labels = state.labels.get(id).cloned().unwrap_or_default();
                    (name, labels, *value)
                })
                .collect()
        };
        let mut entries = entries;
        entries.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.len().cmp(&b.1.len()))
                .then_with(|| a.1.cmp(&b.1))
        });
        let mut lines = Vec::with_capacity(entries.len());
        for (name, labels, value) in entries {
            let rendered = format_metric_value(value);
            if labels.is_empty() {
                lines.push(format!("{name} {rendered}"));
            } else {
                let parts: Vec<String> = labels
                    .iter()
                    .map(|(key, label)| format!("{key}=\"{label}\""))
                    .collect();
                lines.push(format!("{name}{{{}}} {rendered}", parts.join(",")));
            }
        }
        if lines.is_empty() {
            String::new()
        } else {
            let mut out = lines.join("\n");
            out.push('\n');
            out
        }
    }
}

fn format_metric_value(value: f64) -> String {
    // Python's renderer prints `str(int(value))` for every integral finite
    // value, regardless of magnitude; `{:.0}` produces the same full decimal
    // expansion without narrowing through i64.
    if value.is_finite() && value.fract() == 0.0 {
        if value == 0.0 {
            return "0".to_owned();
        }
        return format!("{value:.0}");
    }
    // Python's `repr(float)` equals canonical JSON's float representation.
    dumps(&Value::Float(PyFloat(value))).unwrap_or_else(|_| value.to_string())
}
