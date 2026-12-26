// SPDX-License-Identifier: Apache-2.0
mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use algovoi_bubble_production::metrics_http::{MetricsHTTPServer, MetricsHTTPServerOptions};
use algovoi_bubble_production::production_metrics::{
    MetricNumber, MetricOptions, ProductionMetrics,
};

fn metrics_with_one_refusal() -> Arc<ProductionMetrics> {
    let metrics = Arc::new(ProductionMetrics::new());
    metrics
        .inc(
            "broker_refusals_total",
            Some(MetricNumber::Int(1)),
            MetricOptions::with_reason("bad_auth"),
        )
        .expect("inc");
    metrics
}

fn started_server(
    metrics: Arc<ProductionMetrics>,
    max_connections: Option<i64>,
) -> (MetricsHTTPServer, String, u16) {
    let options = match max_connections {
        Some(value) => MetricsHTTPServerOptions::with_max_connections(value),
        None => MetricsHTTPServerOptions::default(),
    };
    let server = MetricsHTTPServer::new(metrics, "127.0.0.1", 0, options).expect("server");
    server.start().expect("start");
    let (host, port) = server.address().expect("address");
    (server, host, port)
}

fn send_request(host: &str, port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect((host, port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

#[test]
fn metrics_http_serves_and_bounds_requests() {
    let (server, host, port) = started_server(metrics_with_one_refusal(), None);
    let long_path = format!("/metrics?{}", "x".repeat(130));
    let cases: Vec<(String, &str, Option<&str>)> = vec![
        (
            "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "200 OK",
            Some("200"),
        ),
        (
            "HEAD /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "200 OK",
            Some("head"),
        ),
        (
            "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "404 Not Found",
            Some("404"),
        ),
        (
            "GET /metrics/extra HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "404 Not Found",
            Some("404"),
        ),
        (
            format!("GET {long_path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
            "404 Not Found",
            Some("404"),
        ),
        (
            "POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned(),
            "405 Method Not Allowed",
            Some("405"),
        ),
        (
            "PUT /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned(),
            "405 Method Not Allowed",
            Some("405"),
        ),
        (
            "DELETE /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "405 Method Not Allowed",
            Some("405"),
        ),
        (
            "PATCH /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "405 Method Not Allowed",
            Some("405"),
        ),
        (
            "BREW /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "501 Not Implemented",
            Some("501"),
        ),
        (
            "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_owned(),
            "200 OK",
            Some("200"),
        ),
    ];
    for (request, status, kind) in &cases {
        let response = send_request(&host, port, request);
        let (head, body) = response
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("malformed response: {response:?}"));
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "status mismatch for {request:?}: {response:?}"
        );
        assert!(head.contains("Cache-Control: no-store"), "{head}");
        assert!(head.contains("Server: bubble-metrics"), "{head}");
        match kind {
            Some("200") => {
                assert!(head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
                assert!(head.contains(&format!("Content-Length: {}", body.len())));
                assert_eq!(body, "broker_refusals_total{reason=\"bad_auth\"} 1\n");
            }
            Some("head") => {
                assert!(head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
                assert!(body.is_empty(), "HEAD must send no body");
                assert!(head.contains("Content-Length: "));
                assert!(!head.contains("Content-Length: 0\r\n"));
            }
            Some("404") => {
                assert!(
                    head.contains("Content-Type: text/plain; charset=utf-8"),
                    "{head}"
                );
                assert_eq!(body, "not found\n");
            }
            Some("405") => {
                assert!(head.contains("Allow: GET, HEAD"), "{head}");
                assert!(head.contains("Content-Type: text/plain; charset=utf-8"));
                assert_eq!(body, "method not allowed\n");
            }
            Some("501") => {
                assert!(head.contains("Content-Type: text/plain; charset=utf-8"));
                assert_eq!(body, "unsupported method\n");
                assert!(!head.contains("Allow:"));
            }
            _ => panic!("unknown case kind"),
        }
        if status.starts_with("404") || status.starts_with("501") {
            assert!(!head.contains("Allow:"));
        }
    }
    server.stop().expect("stop");
}

#[test]
fn metrics_http_validation_and_lifecycle() {
    let metrics = metrics_with_one_refusal();
    let err = MetricsHTTPServer::new(
        None::<Arc<ProductionMetrics>>,
        "127.0.0.1",
        0,
        MetricsHTTPServerOptions::default(),
    )
    .err()
    .expect("nil metrics must be refused");
    assert_eq!(err.to_string(), "metrics must be ProductionMetrics");

    let err = MetricsHTTPServer::new(metrics.clone(), "", 0, MetricsHTTPServerOptions::default())
        .err()
        .expect("empty host");
    assert_eq!(err.to_string(), "host must be a non-empty string");

    for port in [-1i64, 65_536] {
        let err = MetricsHTTPServer::new(
            metrics.clone(),
            "127.0.0.1",
            port,
            MetricsHTTPServerOptions::default(),
        )
        .err()
        .expect("bad port");
        assert_eq!(err.to_string(), "port must be 0..65535");
    }
    for max_connections in [0i64, -1] {
        let err = MetricsHTTPServer::new(
            metrics.clone(),
            "127.0.0.1",
            0,
            MetricsHTTPServerOptions::with_max_connections(max_connections),
        )
        .err()
        .expect("bad max connections");
        assert_eq!(err.to_string(), "max_connections must be a positive int");
    }

    let server = MetricsHTTPServer::new(
        metrics.clone(),
        "127.0.0.1",
        0,
        MetricsHTTPServerOptions::default(),
    )
    .expect("server");
    assert_eq!(
        server.address().unwrap_err().to_string(),
        "metrics server is not listening"
    );
    server.stop().expect("stop before start is a no-op");
    server.start().expect("start");
    let err = server.start().expect_err("double start must be refused");
    assert_eq!(err.to_string(), "metrics server already started");
    let (host, port) = server.address().expect("address");
    assert_eq!(host, "127.0.0.1");
    server.stop().expect("stop");
    assert_eq!(
        server.address().unwrap_err().to_string(),
        "metrics server is not listening"
    );
    server.stop().expect("double stop is a no-op");

    // Restart on the same port after stop.
    let restarted = MetricsHTTPServer::new(
        metrics,
        &host,
        i64::from(port),
        MetricsHTTPServerOptions::default(),
    )
    .expect("restart server");
    restarted.start().expect("restart start");
    let (_, restarted_port) = restarted.address().expect("restart address");
    assert_eq!(restarted_port, port);
    let response = send_request(
        &host,
        restarted_port,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");
    restarted.stop().expect("restart stop");
}

#[test]
fn metrics_http_stop_closes_active_connection() {
    let (server, host, port) = started_server(metrics_with_one_refusal(), None);
    let mut stream = TcpStream::connect((host, port)).expect("connect");
    stream.write_all(b"GET /me").expect("partial request");
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    server.stop().expect("stop");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "stop took {:?}",
        started.elapsed()
    );
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut buffer = [0u8; 16];
    match stream.read(&mut buffer) {
        Ok(0) => {}
        Ok(count) => panic!("unexpected {count} bytes after stop"),
        Err(error) => {
            let closed = matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            );
            assert!(
                closed,
                "active connection was not closed by stop: {error:?}"
            );
        }
    }
}

#[test]
fn metrics_http_bounds_connections() {
    let (server, host, port) = started_server(metrics_with_one_refusal(), Some(1));
    let mut first = TcpStream::connect((host.clone(), port)).expect("connect first");
    first
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    thread::sleep(Duration::from_millis(100));
    let mut second = TcpStream::connect((host, port)).expect("connect second");
    second
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    thread::sleep(Duration::from_millis(100));
    first
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
        .expect("first connection must stay usable");
    let mut buffer = [0u8; 8];
    match second.read(&mut buffer) {
        Ok(0) => {}
        Ok(count) => panic!("capped connection returned {count} bytes"),
        Err(error) => {
            let reset = matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            );
            assert!(reset, "unexpected capped connection error: {error:?}");
        }
    }
    server.stop().expect("stop");
}

#[test]
fn metrics_http_slow_header_client_times_out_without_blocking_normal_request() {
    let (server, host, port) = started_server(metrics_with_one_refusal(), None);
    let slow_host = host.clone();
    let slow = thread::spawn(move || {
        let mut stream = TcpStream::connect((slow_host, port)).expect("slow connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let started = Instant::now();
        let mut write_failed = false;
        let mut write_error = None;
        for _ in 0..300 {
            if let Err(error) = stream.write_all(b"A") {
                write_failed = true;
                write_error = Some(error);
                break;
            }
            if started.elapsed() > Duration::from_secs(12) {
                panic!("slow header connection was not closed");
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            write_failed,
            "slow header connection remained writable (elapsed {:?})",
            started.elapsed()
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(2),
            "slow header connection closed too early: {elapsed:?} ({write_error:?})"
        );
        assert!(
            elapsed <= Duration::from_secs(8),
            "slow header connection took {elapsed:?}"
        );
        let mut buffer = [0u8; 8];
        match stream.read(&mut buffer) {
            Ok(0) => {}
            Ok(count) => panic!("slow client received {count} bytes"),
            Err(_) => {}
        }
        elapsed
    });

    // A normal request succeeds while the slow client is still stalling.
    thread::sleep(Duration::from_millis(200));
    let during = send_request(
        &host,
        port,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    let (_, during_body) = during.split_once("\r\n\r\n").expect("during response");
    assert_eq!(
        during_body,
        "broker_refusals_total{reason=\"bad_auth\"} 1\n"
    );

    let elapsed = slow.join().expect("slow client thread");
    assert!(elapsed >= Duration::from_secs(2));

    // And another normal request succeeds after the stall ends.
    let after = send_request(
        &host,
        port,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(after.starts_with("HTTP/1.1 200 OK\r\n"), "{after:?}");
    let (_, after_body) = after.split_once("\r\n\r\n").expect("after response");
    assert_eq!(after_body, "broker_refusals_total{reason=\"bad_auth\"} 1\n");
    server.stop().expect("stop");
}
