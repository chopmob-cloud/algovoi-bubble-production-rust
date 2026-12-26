// SPDX-License-Identifier: Apache-2.0
//! Read-only bounded Prometheus metrics HTTP endpoint ported from
//! `metrics_http.go` and the Python/TypeScript references.
//!
//! Serves only `GET`/`HEAD /metrics` on an operator-supplied address and bounds
//! concurrent connections. It is a real [`std::net`] server driven by blocking
//! threads: no async runtime and no `unsafe`. Each admitted socket is tracked;
//! sockets beyond the cap are closed immediately without ever being counted.
//! The header read deadline is absolute (a trickling client cannot reset it),
//! responses are written under a write timeout, and a stalled client never
//! blocks a normal request because each connection has its own thread.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::production_metrics::ProductionMetrics;
use crate::write_all::write_all_sync;

/// Maximum request-target length accepted for `/metrics`.
pub const METRICS_MAX_PATH: usize = 128;
/// Default maximum concurrently admitted connections.
pub const METRICS_MAX_CONNECTIONS: usize = 64;
/// Socket timeout in seconds (header read and write).
pub const METRICS_SOCKET_TIMEOUT_SECS: f64 = 5.0;

const MAX_REQUEST_HEAD_BYTES: usize = 65536;
const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Metrics HTTP server validation, start or address refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct MetricsHttpError {
    /// Human-readable refusal message.
    pub message: String,
}

impl MetricsHttpError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Configures the metrics HTTP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricsHTTPServerOptions {
    /// Maximum concurrently admitted connections; defaults to
    /// [`METRICS_MAX_CONNECTIONS`].
    pub max_connections: Option<i64>,
}

impl MetricsHTTPServerOptions {
    /// Returns options with an explicit connection cap.
    #[must_use]
    pub fn with_max_connections(max_connections: i64) -> Self {
        Self {
            max_connections: Some(max_connections),
        }
    }
}

struct ListenerState {
    closed: AtomicBool,
    conns: Mutex<HashMap<u64, TcpStream>>,
    next_id: AtomicU64,
}

struct ListenerInfo {
    state: Arc<ListenerState>,
    local: SocketAddr,
}

struct ServerState {
    metrics: Arc<ProductionMetrics>,
    host: String,
    port: i64,
    max_connections: usize,
    started: bool,
    listener: Option<ListenerInfo>,
    accept_handle: Option<JoinHandle<()>>,
}

/// Serves only GET/HEAD `/metrics` on an operator address.
pub struct MetricsHTTPServer {
    state: Mutex<ServerState>,
}

impl MetricsHTTPServer {
    /// Validates and constructs a metrics HTTP server.
    ///
    /// `metrics` accepts either an `Arc<ProductionMetrics>` or an
    /// `Option<Arc<ProductionMetrics>>`; a `None` (nil in the references) is
    /// refused with `metrics must be ProductionMetrics`.
    pub fn new<M>(
        metrics: M,
        host: &str,
        port: i64,
        options: MetricsHTTPServerOptions,
    ) -> Result<Self, MetricsHttpError>
    where
        M: Into<Option<Arc<ProductionMetrics>>>,
    {
        let Some(metrics) = metrics.into() else {
            return Err(MetricsHttpError::new("metrics must be ProductionMetrics"));
        };
        if host.is_empty() {
            return Err(MetricsHttpError::new("host must be a non-empty string"));
        }
        if !(0..=65535).contains(&port) {
            return Err(MetricsHttpError::new("port must be 0..65535"));
        }
        let max_connections = match options.max_connections {
            None => METRICS_MAX_CONNECTIONS,
            Some(value) => {
                let Ok(max_connections) = usize::try_from(value) else {
                    return Err(MetricsHttpError::new(
                        "max_connections must be a positive int",
                    ));
                };
                if max_connections < 1 {
                    return Err(MetricsHttpError::new(
                        "max_connections must be a positive int",
                    ));
                }
                max_connections
            }
        };
        Ok(Self {
            state: Mutex::new(ServerState {
                metrics,
                host: host.to_owned(),
                port,
                max_connections,
                started: false,
                listener: None,
                accept_handle: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ServerState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Begins listening; returns a refusal if already started or bind fails.
    pub fn start(&self) -> Result<(), MetricsHttpError> {
        let mut state = self.lock();
        if state.started {
            return Err(MetricsHttpError::new("metrics server already started"));
        }
        let port = u16::try_from(state.port)
            .map_err(|_| MetricsHttpError::new("port must be 0..65535"))?;
        let listener = TcpListener::bind((state.host.as_str(), port))
            .map_err(|error| MetricsHttpError::new(error.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| MetricsHttpError::new(error.to_string()))?;
        let local = listener
            .local_addr()
            .map_err(|error| MetricsHttpError::new(error.to_string()))?;
        let listener_state = Arc::new(ListenerState {
            closed: AtomicBool::new(false),
            conns: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        });
        let metrics = state.metrics.clone();
        let max_connections = state.max_connections;
        let thread_state = listener_state.clone();
        let handle = thread::spawn(move || {
            accept_loop(listener, thread_state, max_connections, metrics);
        });
        state.listener = Some(ListenerInfo {
            state: listener_state,
            local,
        });
        state.accept_handle = Some(handle);
        state.started = true;
        Ok(())
    }

    /// Reports the bound host and port.
    pub fn address(&self) -> Result<(String, u16), MetricsHttpError> {
        let state = self.lock();
        match (&state.listener, state.started) {
            (Some(info), true) => Ok((info.local.ip().to_string(), info.local.port())),
            _ => Err(MetricsHttpError::new("metrics server is not listening")),
        }
    }

    /// Closes the listener and all active connections.
    pub fn stop(&self) -> Result<(), MetricsHttpError> {
        let (listener, handle) = {
            let mut state = self.lock();
            if !state.started {
                return Ok(());
            }
            state.started = false;
            (state.listener.take(), state.accept_handle.take())
        };
        if let Some(info) = listener {
            info.state.closed.store(true, Ordering::SeqCst);
            let mut conns = info
                .state
                .conns
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            for (_, stream) in conns.drain() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        Ok(())
    }
}

impl Drop for MetricsHTTPServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct ConnGuard {
    state: Arc<ListenerState>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut conns = self
            .state
            .conns
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        conns.remove(&self.id);
    }
}

fn accept_loop(
    listener: TcpListener,
    state: Arc<ListenerState>,
    max_connections: usize,
    metrics: Arc<ProductionMetrics>,
) {
    loop {
        if state.closed.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if state.closed.load(Ordering::SeqCst) {
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
                // On Windows an accepted socket inherits the listener's
                // non-blocking mode; handlers use blocking reads with an
                // explicit absolute header deadline.
                if stream.set_nonblocking(false).is_err() {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let mut conns = state
                    .conns
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if state.closed.load(Ordering::SeqCst) {
                    drop(conns);
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
                if conns.len() >= max_connections {
                    drop(conns);
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let id = state.next_id.fetch_add(1, Ordering::SeqCst);
                match stream.try_clone() {
                    Ok(tracked) => {
                        conns.insert(id, tracked);
                    }
                    Err(_) => {
                        drop(conns);
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                }
                drop(conns);
                let guard = ConnGuard {
                    state: state.clone(),
                    id,
                };
                let metrics = metrics.clone();
                thread::spawn(move || {
                    let _guard = guard;
                    handle_connection(stream, metrics);
                });
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                if accept_error_breaks(state.closed.load(Ordering::SeqCst)) {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Reports whether a failed `accept` ends the loop: only listener shutdown or
/// server stop does, so transient errors do not silently kill the endpoint.
fn accept_error_breaks(closed: bool) -> bool {
    closed
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(position + 4);
    }
    buffer.windows(2).position(|w| w == b"\n\n").map(|p| p + 2)
}

fn read_request_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs_f64(METRICS_SOCKET_TIMEOUT_SECS);
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_header_end(&buffer) {
            buffer.truncate(end);
            return Some(buffer);
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining = deadline - now;
        if stream.set_read_timeout(Some(remaining)).is_err() {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if buffer.len() > MAX_REQUEST_HEAD_BYTES {
                    return None;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
}

fn parse_request(head: &[u8]) -> Option<HttpRequest> {
    let text = String::from_utf8_lossy(head);
    let normalized = text.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/") {
        return None;
    }
    let method = if method.is_empty() {
        "GET".to_owned()
    } else {
        method.to_owned()
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        // Every header must contain a colon.
        line.split_once(':')?;
    }
    Some(HttpRequest {
        method,
        target: target.to_owned(),
    })
}

struct Response {
    code: u16,
    body: Vec<u8>,
    content_type: &'static str,
    allow: bool,
}

impl Response {
    fn text(code: u16, body: &str) -> Self {
        Self {
            code,
            body: body.as_bytes().to_vec(),
            content_type: TEXT_PLAIN,
            allow: false,
        }
    }
}

fn route(request: &HttpRequest, metrics_body: &[u8]) -> Response {
    let method = request.method.as_str();
    if method == "GET" || method == "HEAD" {
        if request.target.len() > METRICS_MAX_PATH || request.target != "/metrics" {
            return Response::text(404, "not found\n");
        }
        return Response {
            code: 200,
            body: metrics_body.to_vec(),
            content_type: METRICS_CONTENT_TYPE,
            allow: false,
        };
    }
    if matches!(method, "POST" | "PUT" | "DELETE" | "PATCH") {
        return Response {
            code: 405,
            body: b"method not allowed\n".to_vec(),
            content_type: TEXT_PLAIN,
            allow: true,
        };
    }
    Response::text(501, "unsupported method\n")
}

fn write_response(
    stream: &mut TcpStream,
    response: &Response,
    head_only: bool,
) -> Result<(), io::Error> {
    stream.set_write_timeout(Some(Duration::from_secs_f64(METRICS_SOCKET_TIMEOUT_SECS)))?;
    let reason = match response.code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        501 => "Not Implemented",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nServer: bubble-metrics\r\n",
        response.code,
        reason,
        response.content_type,
        response.body.len()
    );
    if response.allow {
        head.push_str("Allow: GET, HEAD\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    write_all_sync(stream, head.as_bytes()).map_err(|error| io::Error::other(error.to_string()))?;
    if !head_only {
        write_all_sync(stream, &response.body)
            .map_err(|error| io::Error::other(error.to_string()))?;
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, metrics: Arc<ProductionMetrics>) {
    let Some(head) = read_request_head(&mut stream) else {
        return;
    };
    let Some(request) = parse_request(&head) else {
        let response = Response::text(400, "bad request\n");
        let _ = write_response(&mut stream, &response, false);
        return;
    };
    let body = metrics.render_prometheus().into_bytes();
    let response = route(&request, &body);
    let _ = write_response(&mut stream, &response, request.method == "HEAD");
}

#[cfg(test)]
mod tests {
    use super::accept_error_breaks;

    #[test]
    fn accept_errors_only_break_once_the_server_is_closed() {
        assert!(!accept_error_breaks(false));
        assert!(accept_error_breaks(true));
    }
}
