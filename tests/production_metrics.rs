// SPDX-License-Identifier: Apache-2.0
mod common;

use std::sync::Arc;
use std::thread;

use algovoi_bubble_production::production_metrics::{
    is_allowed_metric_name, is_allowed_metric_reason, metric_key, MetricNumber, MetricOptions,
    MetricsError, ProductionMetrics,
};

fn expect_metrics_error(result: Result<(), MetricsError>, message: &str) {
    let err = result.expect_err(&format!("expected MetricsError {message:?}"));
    assert_eq!(err.message, message);
    assert_eq!(err.to_string(), message);
}

#[test]
fn production_metrics_matches_python() {
    let fx = common::fixture();
    let m = common::as_map(fx.get("production_metrics").expect("production_metrics"));
    let errors_fixture = common::as_map(m.get("errors").expect("errors"));
    let pm = ProductionMetrics::new();
    pm.inc(
        "broker_refusals_total",
        Some(MetricNumber::Int(2)),
        MetricOptions::with_reason("bad_auth"),
    )
    .expect("inc bad_auth");
    pm.inc("broker_refusals_total", None, MetricOptions::none())
        .expect("inc no reason");
    pm.inc(
        "anchor_failures_total",
        Some(MetricNumber::Int(1)),
        MetricOptions::with_reason("anchor_failure"),
    )
    .expect("inc anchor");
    pm.set_value(
        "clock_skew_seconds",
        MetricNumber::Float(1.5),
        MetricOptions::none(),
    )
    .expect("set clock skew");
    pm.set_value(
        "ceremony_latency_seconds",
        MetricNumber::Float(2.0),
        MetricOptions::none(),
    )
    .expect("set ceremony latency");
    pm.set_value(
        "audit_backlog_records",
        MetricNumber::Int(3),
        MetricOptions::with_reason("rate_limit"),
    )
    .expect("set backlog");
    assert_eq!(
        pm.render_prometheus(),
        common::as_str(m.get("render").expect("render"))
    );

    expect_metrics_error(
        pm.inc("nope", None, MetricOptions::none()),
        common::as_str(errors_fixture.get("unknown").expect("unknown")),
    );
    expect_metrics_error(
        pm.set_value(
            "broker_refusals_total",
            MetricNumber::Int(1),
            MetricOptions::none(),
        ),
        common::as_str(errors_fixture.get("counter_set").expect("counter_set")),
    );
    expect_metrics_error(
        pm.inc("clock_skew_seconds", None, MetricOptions::none()),
        common::as_str(errors_fixture.get("gauge_inc").expect("gauge_inc")),
    );
    expect_metrics_error(
        pm.inc(
            "broker_refusals_total",
            Some(MetricNumber::Int(1)),
            MetricOptions::with_reason("secret"),
        ),
        common::as_str(errors_fixture.get("bad_reason").expect("bad_reason")),
    );
    expect_metrics_error(
        pm.inc(
            "broker_refusals_total",
            Some(MetricNumber::Int(-1)),
            MetricOptions::none(),
        ),
        common::as_str(errors_fixture.get("negative").expect("negative")),
    );
    expect_metrics_error(
        pm.set_value(
            "clock_skew_seconds",
            MetricNumber::Float(f64::NAN),
            MetricOptions::none(),
        ),
        common::as_str(errors_fixture.get("bad_value").expect("bad_value")),
    );

    let err = pm
        .inc(
            "broker_refusals_total",
            Some(MetricNumber::Float(1.5)),
            MetricOptions::none(),
        )
        .expect_err("fractional counter increment must be refused");
    assert_eq!(
        err.to_string(),
        "counter increment must be a bounded non-negative int"
    );
    let err = pm
        .inc(
            "broker_refusals_total",
            Some(MetricNumber::Int(1_000_000_000_001)),
            MetricOptions::none(),
        )
        .expect_err("huge counter increment must be refused");
    assert_eq!(
        err.to_string(),
        "counter increment must be a bounded non-negative int"
    );
}

#[test]
fn production_metrics_rejects_float_increments_like_python() {
    let pm = ProductionMetrics::new();
    // Python requires `type(amount) is int`; an integral float is refused.
    expect_metrics_error(
        pm.inc(
            "broker_refusals_total",
            Some(MetricNumber::Float(1.0)),
            MetricOptions::none(),
        ),
        "counter increment must be a bounded non-negative int",
    );
    expect_metrics_error(
        pm.inc(
            "broker_refusals_total",
            Some(MetricNumber::Float(-1.0)),
            MetricOptions::none(),
        ),
        "counter increment must be a bounded non-negative int",
    );
    assert_eq!(pm.render_prometheus(), "");
}

#[test]
fn production_metrics_gauges_and_rendering() {
    let pm = ProductionMetrics::new();
    pm.set_value(
        "clock_skew_seconds",
        MetricNumber::Int(0),
        MetricOptions::none(),
    )
    .expect("zero gauge");
    pm.set_value(
        "audit_backlog_records",
        MetricNumber::Float(-47.0),
        MetricOptions::with_reason("rate_limit"),
    )
    .expect("negative gauge");
    pm.set_value(
        "ceremony_latency_seconds",
        MetricNumber::Float(0.0000001),
        MetricOptions::none(),
    )
    .expect("small gauge");
    let rendered = pm.render_prometheus();
    assert!(rendered.contains("clock_skew_seconds 0\n"));
    assert!(rendered.contains("audit_backlog_records{reason=\"rate_limit\"} -47\n"));
    assert!(rendered.contains("ceremony_latency_seconds 1e-07\n"));
    expect_metrics_error(
        pm.set_value(
            "clock_skew_seconds",
            MetricNumber::Float(f64::INFINITY),
            MetricOptions::none(),
        ),
        "gauge value must be a bounded finite number",
    );
    expect_metrics_error(
        pm.set_value(
            "clock_skew_seconds",
            MetricNumber::Int(1_000_000_000_001),
            MetricOptions::none(),
        ),
        "gauge value must be a bounded finite number",
    );
    expect_metrics_error(
        pm.set_value("nope", MetricNumber::Int(1), MetricOptions::none()),
        "unknown metric name",
    );
}

#[test]
fn production_metrics_keys_and_allowlists() {
    assert!(is_allowed_metric_name("broker_refusals_total"));
    assert!(!is_allowed_metric_name("secret"));
    assert!(is_allowed_metric_reason("bad_auth"));
    assert!(!is_allowed_metric_reason("secret"));

    let (id, labels) = metric_key("clock_skew_seconds", None).expect("key");
    assert_eq!(id, "clock_skew_seconds|[]");
    assert!(labels.is_empty());

    let (id, labels) =
        metric_key("broker_refusals_total", Some("bad_auth")).expect("key with reason");
    assert_eq!(id, "broker_refusals_total|[[\"reason\",\"bad_auth\"]]");
    assert_eq!(labels, vec![("reason".to_owned(), "bad_auth".to_owned())]);

    assert_eq!(
        metric_key("nope", None).unwrap_err().to_string(),
        "unknown metric name"
    );
    assert_eq!(
        metric_key("broker_refusals_total", Some("secret"))
            .unwrap_err()
            .to_string(),
        "reason label must be an allowlisted reason token"
    );
}

#[test]
fn production_metrics_render_is_deterministic_and_sorted() {
    let pm = ProductionMetrics::new();
    for _ in 0..100 {
        pm.inc(
            "broker_refusals_total",
            Some(MetricNumber::Int(2)),
            MetricOptions::with_reason("bad_auth"),
        )
        .expect("inc");
    }
    pm.inc("broker_refusals_total", None, MetricOptions::none())
        .expect("inc");
    pm.set_value(
        "clock_skew_seconds",
        MetricNumber::Float(1.5),
        MetricOptions::none(),
    )
    .expect("set");
    let first = pm.render_prometheus();
    let second = pm.render_prometheus();
    assert_eq!(first, second);
    assert_eq!(
        first,
        "broker_refusals_total 1\nbroker_refusals_total{reason=\"bad_auth\"} 200\nclock_skew_seconds 1.5\n"
    );
}

#[test]
fn production_metrics_concurrent_increments() {
    let pm = Arc::new(ProductionMetrics::new());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let pm = Arc::clone(&pm);
        handles.push(thread::spawn(move || {
            for _ in 0..50 {
                pm.inc(
                    "broker_refusals_total",
                    Some(MetricNumber::Int(1)),
                    MetricOptions::with_reason("bad_auth"),
                )
                .expect("inc");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("thread");
    }
    assert_eq!(
        pm.render_prometheus(),
        "broker_refusals_total{reason=\"bad_auth\"} 200\n"
    );
}
