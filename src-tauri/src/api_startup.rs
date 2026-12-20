//! Desktop API startup with an authenticated readiness gate.
//!
//! The reserved standard-library listener is transferred directly to
//! `ephemora_core::api::serve_bound_listener`.  Ownership never passes through
//! a drop/rebind window: the socket remains bound while the core server takes
//! over, and the webview receives its port only after an authenticated probe.

use ephemora_core::api::{self, AppState};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};
use tauri::AppHandle;

const START_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_INTERVAL: Duration = Duration::from_millis(50);
const IO_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_STATUS_LINE_BYTES: usize = 1024;

/// Reserve an ephemeral loopback port and return the still-open listener.
/// The caller transfers this listener to the core server without dropping or
/// rebinding the socket.
pub fn reserve_loopback_port() -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|error| format!("could not reserve a loopback API port: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("could not inspect reserved API port: {error}"))?
        .port();
    Ok((listener, port))
}

fn parse_status_line(line: &str) -> Result<u16, String> {
    let mut parts = line.trim().split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err("invalid HTTP status line from desktop API".into());
    }
    let status = parts
        .next()
        .ok_or_else(|| "missing HTTP status from desktop API".to_string())?
        .parse::<u16>()
        .map_err(|_| "invalid HTTP status from desktop API".to_string())?;
    if !(100..=599).contains(&status) {
        return Err("invalid HTTP status from desktop API".into());
    }
    Ok(status)
}

fn remaining_until(deadline: Instant) -> Result<Duration, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err("desktop API probe deadline exceeded".into())
    } else {
        Ok(remaining)
    }
}

fn io_timeout(deadline: Instant) -> Result<Duration, String> {
    Ok(IO_TIMEOUT.min(remaining_until(deadline)?))
}

fn write_request(
    stream: &mut TcpStream,
    mut request: &[u8],
    deadline: Instant,
) -> Result<(), String> {
    while !request.is_empty() {
        let timeout = io_timeout(deadline)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| format!("could not configure desktop API probe: {error}"))?;
        match stream.write(request) {
            Ok(0) => {
                return Err(
                    "desktop API closed the probe connection while sending a request".into(),
                )
            }
            Ok(written) => request = &request[written..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("could not send desktop API probe: {error}")),
        }
    }
    Ok(())
}

fn read_status_line(stream: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    let mut line = Vec::with_capacity(128);
    let mut buffer = [0u8; 256];
    loop {
        // Refresh the timeout from the same deadline on every read.  A peer
        // trickling bytes therefore cannot extend the probe indefinitely.
        let timeout = io_timeout(deadline)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| format!("could not configure desktop API probe: {error}"))?;
        let read = match stream.read(&mut buffer) {
            Ok(0) => {
                if line.is_empty() {
                    return Err(
                        "desktop API closed the probe connection without a response".into(),
                    );
                }
                break;
            }
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(format!("could not read desktop API probe response: {error}"))
            }
        };
        let chunk = &buffer[..read];
        if let Some(newline) = chunk.iter().position(|byte| *byte == b'\n') {
            if line.len() + newline > MAX_STATUS_LINE_BYTES {
                return Err(format!(
                    "desktop API status line exceeds {MAX_STATUS_LINE_BYTES} bytes"
                ));
            }
            line.extend_from_slice(&chunk[..newline]);
            break;
        }
        if line.len() + chunk.len() > MAX_STATUS_LINE_BYTES {
            return Err(format!(
                "desktop API status line exceeds {MAX_STATUS_LINE_BYTES} bytes"
            ));
        }
        line.extend_from_slice(chunk);
    }
    remaining_until(deadline)?;
    String::from_utf8(line).map_err(|_| "desktop API status line is not valid UTF-8".into())
}

fn request_status(addr: SocketAddr, token: &str, deadline: Instant) -> Result<u16, String> {
    if token.is_empty() || token.contains('\r') || token.contains('\n') {
        return Err("invalid API startup token".into());
    }
    let connect_timeout = io_timeout(deadline)?;
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|error| format!("desktop API is not reachable at {addr}: {error}"))?;
    let timeout = io_timeout(deadline)?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|error| format!("could not configure desktop API probe: {error}"))?;
    let request = format!(
        "GET /api/status HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nUser-Agent: trace/startup-probe\r\nX-Ephemora-Token: {token}\r\nConnection: close\r\n\r\n"
    );
    write_request(&mut stream, request.as_bytes(), deadline)?;
    let status_line = read_status_line(&mut stream, deadline)?;
    parse_status_line(&status_line)
}

fn negative_token(session_token: &str) -> String {
    // Use the core's UUID-v4 generator rather than adding another dependency.
    // The explicit comparison makes the negative probe safe even in the
    // vanishingly unlikely event of a UUID collision with the session token.
    let candidate = ephemora_core::db::new_id().replace('-', "");
    if candidate == session_token {
        format!("{candidate}-invalid")
    } else {
        candidate
    }
}

fn probe_api_with_deadline(
    addr: SocketAddr,
    token: &str,
    deadline: Instant,
) -> Result<(), String> {
    let status = request_status(addr, token, deadline)?;
    if status != 200 {
        return Err(format!("desktop API authenticated probe returned HTTP {status}"));
    }
    let invalid_token = negative_token(token);
    let invalid_status = request_status(addr, &invalid_token, deadline)?;
    if invalid_status != 401 {
        return Err(format!(
            "desktop API token gate returned HTTP {invalid_status} for an invalid token"
        ));
    }
    Ok(())
}

/// Check both sides of the token gate.  The positive check prevents a listening
/// socket from being mistaken for our API; the negative check prevents a
/// token-less or differently configured server from passing the positive check.
pub fn probe_api(addr: SocketAddr, token: &str) -> Result<(), String> {
    probe_api_with_deadline(addr, token, Instant::now() + START_TIMEOUT)
}

fn server_error_from_channel(server_errors: &Receiver<String>) -> Result<(), String> {
    match server_errors.try_recv() {
        Ok(error) => Err(error),
        Err(TryRecvError::Disconnected) => {
            Err("desktop API server task stopped during startup".into())
        }
        Err(TryRecvError::Empty) => Ok(()),
    }
}

fn wait_for_api_ready(
    addr: SocketAddr,
    token: &str,
    server_errors: &Receiver<String>,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut last_probe_error = "API has not answered yet".to_string();
    loop {
        server_error_from_channel(server_errors)?;

        if Instant::now() >= deadline {
            return Err(format!("desktop API startup timed out: {last_probe_error}"));
        }
        match probe_api_with_deadline(addr, token, deadline) {
            Ok(()) => return Ok(()),
            Err(error) => last_probe_error = error,
        }
        let sleep = PROBE_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        if sleep.is_zero() {
            return Err(format!("desktop API startup timed out: {last_probe_error}"));
        }
        std::thread::sleep(sleep);
    }
}

/// A running API server and the terminal event channel used by its supervisor.
/// The server handle stays owned by the caller (currently `Shell`) so shutdown
/// can abort it explicitly. `error_rx` is taken by the supervisor exactly once.
pub struct StartedApi {
    pub port: u16,
    pub server: tauri::async_runtime::JoinHandle<()>,
    pub error_rx: Option<std::sync::mpsc::Receiver<String>>,
}

/// Start the core API on the reserved listener and return its handle only after
/// the authenticated readiness probe succeeds. The listener is moved directly
/// into `serve_bound_listener`; there is no drop/rebind/port-race window and no
/// retry with a different port. The caller must not create the main window on
/// an `Err` result. Terminal server events remain queued for the supervisor;
/// readiness does not rely on a one-time `JoinHandle::is_finished` check.
pub fn start(_app: AppHandle, state: AppState, token: String) -> Result<StartedApi, String> {
    if token.is_empty() || token.contains('\r') || token.contains('\n') {
        return Err("invalid desktop API session token".into());
    }

    let (listener, port) = reserve_loopback_port()?;
    let addr = listener
        .local_addr()
        .map_err(|error| format!("could not inspect reserved API address: {error}"))?;
    let (error_tx, error_rx) = std::sync::mpsc::channel();
    let server = tauri::async_runtime::spawn(async move {
        let result = api::serve_bound_listener(listener, state).await;
        let error = match result {
            Ok(()) => "desktop API server stopped unexpectedly".to_string(),
            Err(error) => format!("desktop API server error: {error:#}"),
        };
        eprintln!("{error}");
        if let Err(send_error) = error_tx.send(error.clone()) {
            // The waiter may already have timed out.  Keep the original error
            // visible instead of silently dropping it.
            eprintln!("Could not forward desktop API error to startup waiter: {send_error}; {error}");
        }
    });

    match wait_for_api_ready(addr, &token, &error_rx, START_TIMEOUT) {
        Ok(()) => {
            // A terminal event is queued before the server task completes. If
            // it arrives just after this check, the retained channel and the
            // Shell supervisor still observe it; no readiness decision depends
            // on a racy is_finished snapshot.
            if let Err(error) = server_error_from_channel(&error_rx) {
                server.abort();
                return Err(error);
            }
            Ok(StartedApi {
                port,
                server,
                error_rx: Some(error_rx),
            })
        }
        Err(error) => {
            server.abort();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    fn read_request(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let read = stream.read(&mut buffer).unwrap();
            assert!(read > 0, "client closed the request early");
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= 8192, "test request exceeded its bound");
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                return String::from_utf8(request).unwrap();
            }
        }
    }

    fn request_token(request: &str) -> String {
        request
            .lines()
            .find_map(|line| line.strip_prefix("X-Ephemora-Token: "))
            .map(|value| value.trim_end().to_string())
            .expect("missing API token header")
    }

    fn write_response(stream: &mut TcpStream, status: &str) {
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    }

    #[test]
    fn reservation_remains_bound_while_owned() {
        let (listener, port) = reserve_loopback_port().unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(addr.port(), port);
        assert!(TcpListener::bind(addr).is_err());
        drop(listener);
    }

    #[tokio::test]
    async fn bound_listener_serves_reserved_socket_without_rebind() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(TcpListener::bind(addr).is_err());
        let state = AppState {
            db: std::sync::Arc::new(ephemora_core::db::Db::open_in_memory().unwrap()),
            engine: None,
            token: Some("secret".into()),
        };
        let server = tokio::spawn(api::serve_bound_listener(listener, state));
        let probe = tokio::task::spawn_blocking(move || probe_api(addr, "secret")).await;
        server.abort();
        let _ = server.await;
        probe.unwrap().unwrap();
    }

    #[test]
    fn status_parser_rejects_non_http_responses() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n").unwrap(), 200);
        assert!(parse_status_line("not-http").is_err());
        assert!(parse_status_line("HTTP/1.1 nope").is_err());
    }

    #[test]
    fn negative_token_is_fresh_and_differs_from_session_token() {
        let session_token = "secret";
        let first = negative_token(session_token);
        let second = negative_token(session_token);
        assert_ne!(first, session_token);
        assert_ne!(second, session_token);
        assert_ne!(first, second);
        assert!(!first.is_empty());
        assert!(!first.contains('\r'));
        assert!(!first.contains('\n'));
    }

    #[test]
    fn probe_requires_both_authenticated_and_negative_checks() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request(&mut stream);
            assert_eq!(request_token(&request), "secret");
            write_response(&mut stream, "200 OK");

            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request(&mut stream);
            let invalid_token = request_token(&request);
            assert_ne!(invalid_token, "secret");
            write_response(&mut stream, "401 Unauthorized");
        });
        probe_api(addr, "secret").unwrap();
        server.join().unwrap();
    }

    #[test]
    fn status_line_has_a_hard_byte_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            let response = format!(
                "HTTP/1.1 200 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "x".repeat(MAX_STATUS_LINE_BYTES + 1)
            );
            let _ = stream.write_all(response.as_bytes());
        });
        let result = request_status(addr, "secret", Instant::now() + Duration::from_secs(1));
        server.join().unwrap();
        let error = result.unwrap_err();
        assert!(error.contains("status line exceeds"), "{error}");
    }

    #[test]
    fn status_line_read_uses_one_total_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            // A peer that keeps trickling bytes must not extend the read forever.
            for _ in 0..50 {
                if stream.write_all(b"x").is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let result = request_status(addr, "secret", started + Duration::from_millis(100));
        let elapsed = started.elapsed();
        server.join().unwrap();
        assert!(result.is_err());
        assert!(
            elapsed < Duration::from_millis(750),
            "status line read outlived its deadline: {elapsed:?}"
        );
    }

    #[test]
    fn disconnected_server_channel_is_propagated() {
        let (tx, rx) = mpsc::channel::<String>();
        drop(tx);
        assert!(server_error_from_channel(&rx).is_err());
    }

    #[test]
    fn server_failure_is_propagated_instead_of_reporting_ready() {
        let (reservation, _port) = reserve_loopback_port().unwrap();
        let addr = reservation.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send("address already in use".into()).unwrap();
        let error = wait_for_api_ready(addr, "secret", &rx, Duration::from_secs(1))
            .unwrap_err();
        assert!(error.contains("address already in use"));
    }
}
