//! Debug-only native smoke tests driven inside the real Tauri process.
//!
//! The normal application never enables this module's entry points. The
//! `EPHEMORA_NATIVE_E2E` environment variable is intentionally checked at each
//! hook so a release build cannot accidentally expose the test token or drive
//! the window from an external test runner.

use super::{
    shell_background_get, shell_keep_running_set, shell_meta, shell_window, show_main, Shell,
};
use ephemora_core::db::Db;
use serde_json::{json, Value};
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};

const ENABLED_ENV: &str = "EPHEMORA_NATIVE_E2E";
const SCENARIO_ENV: &str = "EPHEMORA_NATIVE_E2E_SCENARIO";
const APP_DATA_ENV: &str = "EPHEMORA_NATIVE_E2E_APP_DATA";
const EXPECT_DATA_DIR_ENV: &str = "EPHEMORA_NATIVE_E2E_EXPECT_DATA_DIR";
const EXPECT_DB_PATH_ENV: &str = "EPHEMORA_NATIVE_E2E_EXPECT_DB_PATH";

pub fn enabled() -> bool {
    env::var_os(ENABLED_ENV).is_some()
}

fn scenario() -> String {
    env::var(SCENARIO_ENV).unwrap_or_else(|_| "startup".into())
}

/// Keep the real engine alive for lifecycle tests without contacting feeds.
pub fn prepare(db: &Db) -> Result<(), String> {
    if !enabled() {
        return Ok(());
    }
    for (key, value) in [
        ("service_paused", true),
        ("keep_running_on_close", true),
        ("auto_scans", false),
        ("outdated_check_enabled", false),
    ] {
        db.set_setting(key, &json!(value))
            .map_err(|error| format!("could not set {key}: {error}"))?;
    }
    Ok(())
}

/// The startup-failure scenario uses an invalid token to exercise the real
/// readiness gate before a listener or window is created.
pub fn startup_token(token: String) -> String {
    if enabled() && scenario() == "startup_failure" {
        "invalid\ntoken".into()
    } else {
        token
    }
}

/// Keep WebKit's profile out of the developer's real home directory.
pub fn configure_context(mut context: tauri::Context) -> tauri::Context {
    if enabled() {
        let root = env::var_os(APP_DATA_ENV)
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                env::temp_dir().join(format!("ephemora-native-e2e-webkit-{}", std::process::id()))
            });
        let _ = std::fs::create_dir_all(&root);
        context.config_mut().app.app_directories_override =
            Some(tauri::utils::config::AppDirectoriesOverride::Root(root));
    }
    context
}

/// Tauri runs setup from its event loop. For the expected startup-failure
/// scenario, return control to the event loop without creating a window and
/// let the native check verify that no window appeared.
pub fn handle_startup_error(app: AppHandle, error: String) -> bool {
    if !enabled() || scenario() != "startup_failure" {
        return false;
    }
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        let no_window = app.get_webview_window("main").is_none();
        if no_window && error.contains("invalid desktop API session token") {
            println!("NATIVE_E2E startup_failure no-window ok: {error}");
            app.exit(0);
        } else {
            eprintln!("NATIVE_E2E startup_failure FAIL: no window={no_window}, error={error}");
            app.exit(1);
        }
    });
    true
}

/// Start one scenario in a separate thread while Tauri's event loop remains
/// alive on the main thread. Each invocation of the binary is isolated by the
/// Python runner, including the process-global quitting flag.
pub fn schedule(app: AppHandle, shell: Arc<Shell>) {
    if !enabled() {
        return;
    }
    let scenario = scenario();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(700));
        if scenario == "startup_failure" {
            eprintln!("NATIVE_E2E startup_failure FAIL: API startup unexpectedly succeeded");
            app.exit(1);
            return;
        }
        if scenario == "quit" {
            run_quit(&app, &shell);
            return;
        }
        if scenario == "api_crash" {
            run_api_crash(&app, &shell);
            return;
        }

        let finished = Arc::new(AtomicBool::new(false));
        let watchdog_finished = finished.clone();
        let watchdog_app = app.clone();
        let watchdog_scenario = scenario.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(20));
            if !watchdog_finished.load(Ordering::SeqCst) {
                eprintln!("NATIVE_E2E {watchdog_scenario} FAIL: scenario timed out");
                watchdog_app.exit(2);
            }
        });

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_scenario(&app, &shell, &scenario)
        }))
        .unwrap_or_else(|_| Err("native scenario panicked".into()));
        let code = match result {
            Ok(()) => {
                println!("NATIVE_E2E {scenario} ok");
                0
            }
            Err(error) => {
                eprintln!("NATIVE_E2E {scenario} FAIL: {error}");
                1
            }
        };
        finished.store(true, Ordering::SeqCst);
        app.exit(code);
    });
}

fn run_scenario(app: &AppHandle, shell: &Arc<Shell>, scenario: &str) -> Result<(), String> {
    match scenario {
        "startup" => test_startup(app, shell),
        "api" => test_api(app, shell),
        "paths" => test_paths(app, shell),
        "lifecycle" => test_lifecycle(app, shell),
        other => Err(format!("unknown native scenario {other}")),
    }
}

fn test_startup(app: &AppHandle, shell: &Arc<Shell>) -> Result<(), String> {
    let window = main_window(app)?;
    let title = window.title().map_err(|error| error.to_string())?;
    ensure(
        title == "Trace by Ephemora",
        format!("unexpected window title {title:?}"),
    )?;
    let size = window.inner_size().map_err(|error| error.to_string())?;
    ensure(
        size.width > 0 && size.height > 0,
        "main window has an empty size",
    )?;
    wait_for_window_visibility(app, true)?;
    if let Some(expected_profile) = env::var_os(APP_DATA_ENV) {
        let app_data = app
            .path()
            .app_data_dir()
            .map_err(|error| error.to_string())?;
        ensure(
            app_data.starts_with(PathBuf::from(expected_profile)),
            format!("Tauri app data escaped the temporary profile: {app_data:?}"),
        )?;
    }

    let (port, token) = credentials(shell)?;
    let (status, body) = http_get(port, "/api/status", Some(&token), &[])?;
    ensure(
        status == 200,
        format!("authenticated status returned {status}"),
    )?;
    let _: Value = serde_json::from_str(&body)
        .map_err(|error| format!("status response is not JSON: {error}"))?;
    println!(
        "NATIVE_E2E startup window ok: {title}, {}x{}, API port {port}",
        size.width, size.height
    );
    Ok(())
}

fn test_api(_app: &AppHandle, shell: &Arc<Shell>) -> Result<(), String> {
    let (port, token) = credentials(shell)?;
    let (status, body) = http_get(port, "/api/status", Some(&token), &[])?;
    ensure(status == 200, format!("valid token returned {status}"))?;
    let _: Value = serde_json::from_str(&body)
        .map_err(|error| format!("valid-token response is not JSON: {error}"))?;

    let (status, _) = http_get(port, "/api/status", None, &[])?;
    ensure(
        status == 401,
        format!("missing token returned {status}, expected 401"),
    )?;
    let (status, _) = http_get(port, "/api/status", Some("wrong-token"), &[])?;
    ensure(
        status == 401,
        format!("wrong token returned {status}, expected 401"),
    )?;
    let (status, _) = http_get(
        port,
        "/api/status",
        Some(&token),
        &[
            ("Origin", "https://evil.example"),
            ("Sec-Fetch-Site", "cross-site"),
        ],
    )?;
    ensure(
        status == 403,
        format!("cross-site request returned {status}, expected 403"),
    )?;
    println!("NATIVE_E2E api auth/error checks ok on loopback port {port}");
    Ok(())
}

fn test_paths(app: &AppHandle, shell: &Arc<Shell>) -> Result<(), String> {
    let expected_data = required_env(EXPECT_DATA_DIR_ENV)?;
    let expected_db = required_env(EXPECT_DB_PATH_ENV)?;
    let meta = shell_meta(app.state::<Arc<Shell>>());
    ensure_json_string(&meta, "data_dir", &expected_data)?;
    ensure_json_string(&meta, "db_path", &expected_db)?;
    ensure(
        shell.db.path().to_string_lossy() == expected_db,
        format!(
            "DB handle path {:?} does not match {expected_db:?}",
            shell.db.path()
        ),
    )?;
    ensure(
        Path::new(&expected_db).is_file(),
        format!("database file was not created at {expected_db}"),
    )?;

    let (port, token) = credentials(shell)?;
    let (status, body) = http_get(port, "/api/bootstrap", Some(&token), &[])?;
    ensure(status == 200, format!("bootstrap returned {status}"))?;
    let bootstrap: Value = serde_json::from_str(&body)
        .map_err(|error| format!("bootstrap response is not JSON: {error}"))?;
    ensure_json_string(&bootstrap, "data_dir", &expected_data)?;
    ensure_json_string(&bootstrap, "db_path", &expected_db)?;

    if let Some(parent) = Path::new(&expected_db).parent() {
        if parent != Path::new(&expected_data) {
            let stored = shell
                .db
                .get_setting("data_dir")
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_default();
            ensure(
                stored != parent.to_string_lossy(),
                "custom DB parent was incorrectly stored as data_dir",
            )?;
        }
    }
    println!("NATIVE_E2E paths ok: data_dir={expected_data}, db_path={expected_db}");
    Ok(())
}

fn test_lifecycle(app: &AppHandle, shell: &Arc<Shell>) -> Result<(), String> {
    main_window(app)?;
    wait_for_window_visibility(app, true)?;
    let initial = shell_background_get(app.state::<Arc<Shell>>());
    ensure(
        initial
            .get("keep_running_on_close")
            .and_then(Value::as_bool)
            == Some(true),
        "test setup did not enable keep_running_on_close",
    )?;

    shell_window(app.clone(), "hide".into()).map_err(|error| error.to_string())?;
    wait_for_window_visibility(app, false)?;
    let (port, token) = credentials(shell)?;
    let (status, _) = http_get(port, "/api/status", Some(&token), &[])?;
    ensure(status == 200, "API stopped while window was hidden")?;

    show_main(app, None);
    wait_for_window_visibility(app, true)?;

    // A real CloseRequested with background monitoring enabled must hide,
    // not destroy, the main window.
    window_close(app)?;
    wait_for_window_visibility(app, false)?;
    ensure(
        app.get_webview_window("main").is_some(),
        "close destroyed the main window instead of hiding it",
    )?;
    show_main(app, None);
    wait_for_window_visibility(app, true)?;

    let updated = shell_keep_running_set(app.state::<Arc<Shell>>(), false)
        .map_err(|error| error.to_string())?;
    ensure(
        updated
            .get("keep_running_on_close")
            .and_then(Value::as_bool)
            == Some(false),
        "keep_running_on_close=false was not returned",
    )?;
    let current = shell_background_get(app.state::<Arc<Shell>>());
    ensure(
        current
            .get("keep_running_on_close")
            .and_then(Value::as_bool)
            == Some(false),
        "keep_running_on_close=false was not persisted",
    )?;
    shell_keep_running_set(app.state::<Arc<Shell>>(), true).map_err(|error| error.to_string())?;
    println!("NATIVE_E2E lifecycle hide/show/close-to-tray/settings ok");
    Ok(())
}

fn run_api_crash(app: &AppHandle, shell: &Arc<Shell>) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
        let (port, token) = credentials(shell)?;
        let (status, _) = http_get(port, "/api/status", Some(&token), &[])?;
        ensure(status == 200, "API was not ready before crash scenario")?;

        let guard = shell
            .api_server
            .lock()
            .map_err(|_| "API server handle lock is poisoned".to_string())?;
        let started = guard
            .as_ref()
            .ok_or_else(|| "API server handle is missing".to_string())?;
        println!("NATIVE_E2E api_crash ready on loopback port {port}; requesting controlled API task termination");
        let _ = std::io::stdout().flush();
        // Fault injection for the supervisor's disconnected-sender path. This
        // is a controlled task termination, not an OS crash or panic-hook test.
        started.server.abort();
        Ok(())
    }))
    .unwrap_or_else(|_| Err("native api_crash scenario panicked".into()));
    if let Err(error) = result {
        eprintln!("NATIVE_E2E api_crash FAIL: {error}");
        app.exit(1);
        return;
    }

    // The supervisor owns the next exit. Do not report a successful scenario
    // or exit zero here; a missing supervisor termination is a test failure.
    let watchdog = app.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(10));
        eprintln!("NATIVE_E2E api_crash FAIL: API supervisor did not terminate the app");
        watchdog.exit(2);
    });
}

fn run_quit(app: &AppHandle, shell: &Arc<Shell>) {
    let result = (|| -> Result<(), String> {
        let window = main_window(app)?;
        let (port, token) = credentials(shell)?;
        let (status, _) = http_get(port, "/api/status", Some(&token), &[])?;
        ensure(status == 200, "API was not ready before quit scenario")?;
        shell_keep_running_set(app.state::<Arc<Shell>>(), false)
            .map_err(|error| error.to_string())?;
        let current = shell_background_get(app.state::<Arc<Shell>>());
        ensure(
            current
                .get("keep_running_on_close")
                .and_then(Value::as_bool)
                == Some(false),
            "quit setup could not persist keep_running_on_close=false",
        )?;
        window.close().map_err(|error| error.to_string())?;
        println!("NATIVE_E2E quit close-requested; waiting for process exit");
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("NATIVE_E2E quit FAIL: {error}");
        app.exit(1);
        return;
    }

    // If CloseRequested does not exit, fail instead of leaving a test app
    // running indefinitely. A successful close terminates the process first.
    let watchdog = app.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(5));
        eprintln!("NATIVE_E2E quit FAIL: close did not terminate the app");
        watchdog.exit(2);
    });
}

fn main_window(app: &AppHandle) -> Result<tauri::WebviewWindow, String> {
    app.get_webview_window("main")
        .ok_or_else(|| "main window is missing".into())
}

fn credentials(shell: &Shell) -> Result<(u16, String), String> {
    let port = shell.port.load(Ordering::SeqCst);
    let token = shell
        .token
        .lock()
        .map_err(|_| "API token lock is poisoned".to_string())?
        .clone();
    ensure(port != 0, "API port was not published")?;
    ensure(!token.is_empty(), "API token was not published")?;
    Ok((port, token))
}

fn window_close(app: &AppHandle) -> Result<(), String> {
    main_window(app)?.close().map_err(|error| error.to_string())
}

fn wait_for_window_visibility(app: &AppHandle, expected: bool) -> Result<(), String> {
    wait_for(
        || {
            let window = main_window(app)?;
            let visible = window.is_visible().map_err(|error| error.to_string())?;
            Ok(visible == expected)
        },
        Duration::from_secs(5),
    )
    .map_err(|error| format!("window visibility={expected} failed: {error}"))
}

fn wait_for(
    mut predicate: impl FnMut() -> Result<bool, String>,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if predicate()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("timed out".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn http_get(
    port: u16,
    path: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
) -> Result<(u16, String), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|error| format!("could not connect to {addr}: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(5))))
        .map_err(|error| error.to_string())?;
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nUser-Agent: trace/startup-probe\r\nConnection: close\r\n"
    );
    if let Some(token) = token {
        request.push_str(&format!("X-Ephemora-Token: {token}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("could not write API request: {error}"))?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|error| format!("could not read API response: {error}"))?;
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP response: {response:?}"))?;
    let body = response
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_string();
    Ok((status, body))
}

fn required_env(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("required test environment variable {name} is missing"))
}

fn ensure_json_string(value: &Value, key: &str, expected: &str) -> Result<(), String> {
    let actual = value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("<missing>");
    ensure(
        actual == expected,
        format!("{key}: expected {expected:?}, got {actual:?}"),
    )
}

fn ensure(condition: bool, message: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}
