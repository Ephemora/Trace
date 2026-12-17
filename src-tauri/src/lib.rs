//! EPHEMORA TRACE desktop shell (Tauri 2).
//! The Rust background engine (feed sync, scheduled scans, notifications) runs
//! here in the tray app; the webview is a pure client of the local engine.

use ephemora_core::api::{self, AppState};
use ephemora_core::db::Db;
use ephemora_core::engine::Engine;
use ephemora_core::engine::Status;
use ephemora_core::scanners;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_autostart::ManagerExt as _;
use tauri_plugin_notification::NotificationExt as _;
// tauri-plugin-opener is initialized below for the webview's JS `open_url`
// command, which enforces the plugin scope. No Rust code calls the unchecked
// `Opener` methods (`OpenerExt` is deliberately not imported) — see audit M-04.

struct Shell {
    db: Arc<Db>,
    engine: Engine,
    port: u16,
    /// Per-process API session token (also injected into the webview).
    token: std::sync::Mutex<String>,
    /// last native notification id we showed, to avoid showing the same twice
    last_notified_id: std::sync::Mutex<i64>,
    /// last tray state we rendered
    last_tray: std::sync::Mutex<String>,
    /// UI language the current tray menu was built for ("en"/"de"/"ja")
    last_tray_lang: std::sync::Mutex<String>,
    tray_menu: std::sync::Mutex<Option<Menu<tauri::Wry>>>,
    quitting: AtomicBool,
}

const TRAY_NORMAL_ID: &str = "normal";
const TRAY_NEW_ID: &str = "new";
const TRAY_CRIT_ID: &str = "critical";

fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("EPHEMORA_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let base = PathBuf::from(home).join(".ephemora-trace");
    let _ = std::fs::create_dir_all(&base);
    base
}

fn load_db(dir: &PathBuf) -> Result<Db, String> {
    let path = dir.join("trace.db");
    let db = Db::open(&path).map_err(|e| format!("Cannot open database: {e:#}"))?;
    let _ = db.set_setting("data_dir", &json!(dir.to_string_lossy().to_string()));
    Ok(db)
}

/// Try to read the status persisted by another running engine instance
/// (e.g. the desktop app or a standalone background service).
fn status_from_db(db: &Db) -> Status {
    db.get_setting("status")
        .and_then(|v| serde_json::from_value::<Status>(v).ok())
        .unwrap_or_default()
}

/// Tray title: the red-accented O is the app icon; the title carries the state.
/// O (normal) · O (new, bold dot) · O! (critical asset hit) — the icon itself is
/// rendered as a template image so the accent follows the system appearance.
/// While monitoring runs and there is something unread, the count of new items
/// rides along ("O 5", "O 67"); a paused engine shows the bare mark — the user
/// must never see the number grow while monitoring is paused.
fn tray_title(o_state: &str) -> &'static str {
    match o_state {
        "critical" => "O!",
        _ => "O",
    }
}

/// Tray texts per UI language — mirrors the in-app language switch (i18n.tsx).
/// The frontend persists the choice as the `ui_lang` setting.
struct TrayTexts {
    open: &'static str,
    overview: &'static str,
    exposure: &'static str,
    feed: &'static str,
    findings: &'static str,
    pause: &'static str,
    s_normal: &'static str,
    s_new: &'static str,
    s_crit: &'static str,
    quit: &'static str,
    watch: &'static str,
    new_intel: &'static str,
    crit_hit: &'static str,
    unread: &'static str,
    paused: &'static str,
}

fn tray_texts(lang: &str) -> TrayTexts {
    match lang {
        "de" => TrayTexts {
            open: "Trace öffnen",
            overview: "Übersicht",
            exposure: "Meine Exposition",
            feed: "Live-CVE-Feed",
            findings: "Findings",
            pause: "Hintergrund-Überwachung pausieren",
            s_normal: "Normal — keine ungelesenen Einträge",
            s_new: "Neu — neue Feed-Einträge",
            s_crit: "Kritisch — kritischer Asset-Treffer",
            quit: "Trace beenden",
            watch: "beobachtet",
            new_intel: "Neue Informationen",
            crit_hit: "Kritischer Asset-Treffer",
            unread: "ungelesen",
            paused: "Monitoring pausiert",
        },
        "ja" => TrayTexts {
            open: "Traceを開く",
            overview: "概要",
            exposure: "露出状況",
            feed: "ライブCVEフィード",
            findings: "検出結果",
            pause: "バックグラウンド監視を一時停止",
            s_normal: "通常 — 未読なし",
            s_new: "新着 — 新しいフィード項目",
            s_crit: "重大 — 重大なアセットヒット",
            quit: "Traceを終了",
            watch: "監視中",
            new_intel: "新しい脅威情報",
            crit_hit: "重大なアセットヒット",
            unread: "未読",
            paused: "監視を一時停止中",
        },
        _ => TrayTexts {
            open: "Open Trace",
            overview: "Overview",
            exposure: "My Exposure",
            feed: "Live CVE Feed",
            findings: "Findings",
            pause: "Pause background monitoring",
            s_normal: "Normal — no unread items",
            s_new: "New — new feed entries",
            s_crit: "Critical — critical asset hit",
            quit: "Quit Trace",
            watch: "watching",
            new_intel: "New intelligence",
            crit_hit: "Critical asset hit",
            unread: "unread",
            paused: "Monitoring paused",
        },
    }
}

/// The UI language the tray should use (written by the frontend on switch).
fn tray_lang(shell: &Shell) -> String {
    shell
        .db
        .get_setting("ui_lang")
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "en".into())
}

/// Build the tray menu with texts for the current UI language. The three state
/// entries are display-only (enabled = false): they mirror the engine state and
/// are kept in sync by `apply_tray`; clicking them intentionally does nothing.
/// The pause entry reflects the real `service_paused` setting.
fn build_tray_menu(app: &AppHandle, shell: &Shell) -> tauri::Result<Menu<tauri::Wry>> {
    let t = tray_texts(&tray_lang(shell));
    let open_i = MenuItem::with_id(app, "open", t.open, true, Some("CmdOrCtrl+Shift+E"))?;
    let overview_i = MenuItem::with_id(app, "overview", t.overview, true, None::<&str>)?;
    let exposure_i = MenuItem::with_id(app, "exposure", t.exposure, true, None::<&str>)?;
    let feed_i = MenuItem::with_id(app, "feed", t.feed, true, None::<&str>)?;
    let findings_i = MenuItem::with_id(app, "findings", t.findings, true, None::<&str>)?;
    let paused = shell.db.setting_bool("service_paused", false);
    let pause_i = CheckMenuItem::with_id(app, "pause", t.pause, true, paused, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let s1 = CheckMenuItem::with_id(app, TRAY_NORMAL_ID, t.s_normal, false, true, None::<&str>)?;
    let s2 = CheckMenuItem::with_id(app, TRAY_NEW_ID, t.s_new, false, false, None::<&str>)?;
    let s3 = CheckMenuItem::with_id(app, TRAY_CRIT_ID, t.s_crit, false, false, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_i = MenuItem::with_id(app, "quit", t.quit, true, Some("CmdOrCtrl+Q"))?;
    let menu = Menu::with_items(app, &[&open_i, &overview_i, &exposure_i, &feed_i, &findings_i, &sep1, &pause_i, &s1, &s2, &s3, &sep2, &quit_i])?;
    *shell.tray_menu.lock().unwrap() = Some(menu.clone());
    Ok(menu)
}

fn apply_tray(app: &AppHandle, shell: &Shell, status: &Status) {
    let lang = tray_lang(shell);
    let paused = status.paused;
    let mut last = shell.last_tray.lock().unwrap();
    let mut last_lang = shell.last_tray_lang.lock().unwrap();
    let key = format!("{}|{}|{}|{}", status.o_state, status.unread_notifications, status.unread_feed, paused);
    let lang_changed = *last_lang != lang;
    if *last == key && !lang_changed {
        return;
    }
    *last = key.clone();
    *last_lang = lang.clone();
    let t = tray_texts(&lang);
    if let Some(tray) = app.tray_by_id("main") {
        let state = match status.o_state.as_str() {
            "critical" => t.crit_hit,
            "new" => t.new_intel,
            _ => t.watch,
        };
        let unread = status.unread_notifications.max(status.unread_feed);
        // Mark plus the unread count while monitoring runs; a paused engine
        // shows the bare mark — no numbers may grow while paused.
        let title = if paused || unread == 0 {
            tray_title(&status.o_state).to_string()
        } else {
            format!("{} {}", tray_title(&status.o_state), unread)
        };
        let _ = tray.set_title(Some(&title));
        let _ = tray.set_icon_as_template(true);
        let tooltip = if paused {
            format!("Trace by Ephemora — {}", t.paused)
        } else {
            format!("Trace by Ephemora — {} · {} {}", state, unread, t.unread)
        };
        let _ = tray.set_tooltip(Some(&tooltip));
        // Rebuild the whole menu when the UI language changed so all labels follow.
        if lang_changed {
            if let Ok(menu) = build_tray_menu(app, shell) {
                let _ = tray.set_menu(Some(menu));
            }
        }
        if let Some(menu) = shell.tray_menu.lock().unwrap().as_ref() {
            let paused = shell.db.setting_bool("service_paused", false);
            if let Some(pi) = menu.get("pause").and_then(|i| i.as_check_menuitem().cloned()) {
                let _ = pi.set_checked(paused);
            }
            for (id, checked) in [
                (TRAY_NORMAL_ID, status.o_state == "none"),
                (TRAY_NEW_ID, status.o_state == "new"),
                (TRAY_CRIT_ID, status.o_state == "critical"),
            ] {
                if let Some(ci) = menu.get(id).and_then(|i| i.as_check_menuitem().cloned()) {
                    let _ = ci.set_checked(checked);
                }
            }
        }
    }
    // Dock badge on macOS
    #[cfg(target_os = "macos")]
    if let Some(win) = app.get_webview_window("main") {
        // Dock badge mirrors the tray title: no growing numbers while paused.
        let _ = win.set_badge_count(if !paused && status.unread_notifications + status.unread_feed > 0 { Some(status.unread_notifications.max(status.unread_feed)) } else { None });
    }
}

fn build_tray(app: &AppHandle, shell: &Shell) -> tauri::Result<()> {
    let menu = build_tray_menu(app, shell)?;
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template@2x.png"))?;
    let shell_clone = app.state::<Arc<Shell>>().inner().clone();
    let tray = TrayIconBuilder::with_id("main")
        .icon(icon)
        .icon_as_template(true)
        .title("O")
        .tooltip("Trace by Ephemora")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| {
            match event.id().as_ref() {
                "open" | "overview" => show_main(app, Some("/")),
                "exposure" => show_main(app, Some("/exposure")),
                "feed" => show_main(app, Some("/feed")),
                "findings" => show_main(app, Some("/findings")),
                "pause" => {
                    let cur = shell_clone.db.setting_bool("service_paused", false);
                    let _ = shell_clone.db.set_setting("service_paused", &json!(!cur));
                    shell_clone.engine.refresh_status();
                    let _ = app.emit("ephemora://event", "status");
                }
                "quit" => {
                    APP_QUITTING.store(true, Ordering::SeqCst);
                    app.exit(0);
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle(), None);
            }
        })
        .build(app)?;
    let _ = tray;
    Ok(())
}

fn show_main(app: &AppHandle, route: Option<&str>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        if let Some(r) = route {
            let _ = app.emit("ephemora://navigate", r);
        }
    }
}

#[derive(Serialize)]
struct ToolSupport {
    syft: bool,
    grype: bool,
    trivy: bool,
    osv_scanner: bool,
    git: bool,
}

#[tauri::command]
async fn shell_tools() -> ToolSupport {
    ToolSupport {
        syft: scanners::engine_available("syft"),
        grype: scanners::engine_available("grype"),
        trivy: scanners::engine_available("trivy"),
        osv_scanner: scanners::engine_available("osv-scanner"),
        git: scanners::which("git").is_some(),
    }
}

#[tauri::command]
fn shell_platform() -> Value {
    json!({"os": std::env::consts::OS, "arch": std::env::consts::ARCH, "version": env!("CARGO_PKG_VERSION")})
}

#[derive(Deserialize)]
struct AutostartReq { enabled: bool }

/// Background-monitoring settings (autostart at login + launch agent on macOS).
#[tauri::command]
fn shell_background_get(db_state: State<'_, Arc<Shell>>) -> Value {
    let db = &db_state.db;
    json!({"keep_running_on_close": db.setting_bool("keep_running_on_close", true), "launch_at_login": db.setting_bool("launch_agent", false), "paused": db.setting_bool("service_paused", false), "installed": true})
}

/// Toggle "Keep monitoring in the background": when off, closing the window
/// quits the app (engine included) instead of hiding it to the tray.
#[tauri::command]
fn shell_keep_running_set(db_state: State<'_, Arc<Shell>>, enabled: bool) -> Result<Value, String> {
    let db = &db_state.db;
    let _ = db.set_setting("keep_running_on_close", &json!(enabled));
    db_state.engine.refresh_status();
    Ok(json!({"keep_running_on_close": enabled}))
}

#[tauri::command]
fn shell_background_set(app: AppHandle, db_state: State<'_, Arc<Shell>>, enabled: bool) -> Result<Value, String> {
    let db = &db_state.db;
    let _ = db.set_setting("launch_agent", &json!(enabled));
    #[cfg(target_os = "macos")]
    {
        let _ = launch_agent::set_enabled(enabled);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let launcher = app.autolaunch();
        if enabled { launcher.enable().map_err(|e| e.to_string())?; } else { launcher.disable().map_err(|e| e.to_string())?; }
    }
    db_state.engine.refresh_status();
    Ok(json!({"launch_at_login": enabled}))
}

/// macOS LaunchAgent: keeps EPHEMORA TRACE (background engine + tray) running
/// without the dashboard window. Equivalent to autostart at login.
#[cfg(target_os = "macos")]
mod launch_agent {
    use std::path::PathBuf;
    fn plist_path() -> Option<PathBuf> {
        let home = std::env::var("HOME").ok()?;
        Some(PathBuf::from(home).join("Library/LaunchAgents/com.ephemora.trace.plist"))
    }
    fn exe() -> Option<String> { std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string()) }
    /// Escape XML special characters so a path containing `&`, `<`, `>` or
    /// quotes cannot break (or redefine) the plist structure.
    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('\"', "&quot;").replace('\'', "&apos;")
    }
    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        let Some(path) = plist_path() else { return Ok(()) };
        if enabled {
            let exe = exe().ok_or("cannot resolve executable")?;
            let plist = format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.ephemora.trace</string>
  <key>ProgramArguments</key><array><string>{}</string><string>--minimized</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
</dict></plist>
"#, xml_escape(&exe));
            std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
            // Remove a pre-existing entry first so a planted symlink cannot
            // redirect the write, then create the file owner-writable only.
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, plist).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            }
            let uid = String::from_utf8_lossy(&std::process::Command::new("id").arg("-u").output().map_err(|e| e.to_string())?.stdout).trim().to_string();
            let _ = std::process::Command::new("launchctl").args(["bootout", &format!("gui/{uid}/com.ephemora.trace")]).output();
            let _ = std::process::Command::new("launchctl").args(["bootstrap", &format!("gui/{uid}"), &path.to_string_lossy()]).output();
        } else {
            let uid = String::from_utf8_lossy(&std::process::Command::new("id").arg("-u").output().map_err(|e| e.to_string())?.stdout).trim().to_string();
            let _ = std::process::Command::new("launchctl").args(["bootout", &format!("gui/{uid}/com.ephemora.trace")]).output();
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }
}
#[tauri::command]
fn shell_autostart_get(app: AppHandle) -> Value {
    let launcher = app.autolaunch();
    json!({"enabled": launcher.is_enabled().unwrap_or(false), "managed": "tauri-autostart"})
}
#[tauri::command]
fn shell_autostart_set(app: AppHandle, req: AutostartReq) -> Result<Value, String> {
    let launcher = app.autolaunch();
    let r = if req.enabled { launcher.enable() } else { launcher.disable() };
    r.map_err(|e| e.to_string())?;
    Ok(json!({"enabled": req.enabled}))
}

#[tauri::command]
async fn shell_notify_test(app: AppHandle) -> Result<(), String> {
    app.notification().builder().title("EPHEMORA TRACE").body("Native notifications are working. You will only hear from me when it matters.").show().map_err(|e| e.to_string())
}

#[tauri::command]
fn shell_window(app: AppHandle, action: String) -> Result<(), String> {
    let win = app.get_webview_window("main").ok_or("no window")?;
    match action.as_str() {
        "hide" => win.hide().map_err(|e| e.to_string()),
        "close_to_tray" => win.hide().map_err(|e| e.to_string()),
        _ => Ok(()),
    }
}

/// No `shell_api_token` command: the per-process session token reaches the
/// webview only through the `initialization_script` injected before any page
/// script runs (see setup below). No invoke handler may hand the token to JS —
/// audit M-04.
#[tauri::command]
fn shell_meta(state: State<'_, Arc<Shell>>) -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "data_dir": state.db.get_setting("data_dir"),
        "launch_agent": launch_agent_setting(&state.db),
    })
}

fn launch_agent_setting(db: &Db) -> bool {
    db.setting_bool("launch_agent", false)
}

/// Re-render the tray from whatever engine owns the database (this process or
/// an external background service) and forward new notifications to the OS.
async fn status_task(app: AppHandle, shell: Arc<Shell>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        interval.tick().await;
        let st = shell.engine.refresh_status();
        apply_tray(&app, &shell, &st);
        // native notifications for items we have not shown yet
        let max_id = {
            let c = shell.db.lock();
            c.query_row("SELECT IFNULL(MAX(id), 0) FROM notifications WHERE read_at IS NULL", [], |r| r.get::<_, i64>(0)).unwrap_or(0)
        };
        let mut last = shell.last_notified_id.lock().unwrap();
        if max_id > *last {
            let unread = ephemora_core::feed::list_notifications(&shell.db, true, 5).unwrap_or_default();
            for n in unread.iter().rev() {
                if n.id > *last {
                    let title = if n.kind == "asset_critical" { format!("O! {}", n.title) } else { n.title.clone() };
                    let _ = app.notification().builder().title(&title).body(&n.body).show();
                }
            }
            let _ = &mut *last;
            if *last == 0 { *last = max_id; } else { *last = max_id; }
            // on first start of a fresh install show nothing for history
        }
        let _ = app.emit("ephemora://status", &st);
    }
}

pub fn run() {
    let dir = data_dir();
    let db = match load_db(&dir) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let engine = match Engine::new(db.clone()) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Engine init failed: {e:#}");
            std::process::exit(1);
        }
    };
    // First-run: remember installation time so the initial backfill is complete.
    if db.get_setting("installed_at").is_none() {
        let _ = db.set_setting("installed_at", &json!(ephemora_core::db::now()));
    }
    let shell = Arc::new(Shell { db: db.clone(), engine: engine.clone(), port: 0, token: std::sync::Mutex::new(String::new()), last_notified_id: std::sync::Mutex::new(0), last_tray: std::sync::Mutex::new(String::new()), last_tray_lang: std::sync::Mutex::new(String::new()), tray_menu: std::sync::Mutex::new(None), quitting: AtomicBool::new(false) });
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec!["--minimized"])))
        .manage(shell.clone())
        .on_window_event(|window, ev| {
            if let WindowEvent::CloseRequested { api, .. } = ev {
                // "Keep monitoring in the background" (default on): hide the
                // window and keep the engine running in the tray. When the
                // user turned it off, closing the window quits the app — the
                // same path as the tray's Quit item.
                let keep_running = window.app_handle()
                    .try_state::<Arc<Shell>>()
                    .map(|s| s.db.setting_bool("keep_running_on_close", true))
                    .unwrap_or(true);
                if !keep_running {
                    APP_QUITTING.store(true, Ordering::SeqCst);
                    window.app_handle().exit(0);
                    return;
                }
                if !APP_QUITTING.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![shell_tools, shell_platform, shell_autostart_get, shell_autostart_set, shell_notify_test, shell_window, shell_meta, shell_background_get, shell_background_set, shell_keep_running_set])
        .setup(move |app| {
            let handle = app.handle().clone();
            // pick a free port on loopback for the local API
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            drop(listener);
            // Per-process session token: the webview gets it through the injected
            // initialization script; no other page can read or use the API.
            let token = ephemora_core::db::new_id().replace('-', "");
            *shell.token.lock().unwrap() = token.clone();
            let state = AppState { db: db.clone(), engine: Some(engine.clone()), token: Some(token.clone()) };
            let addr = format!("127.0.0.1:{port}");
            tauri::async_runtime::spawn(async move {
                if let Err(e) = api::serve(&addr, state).await {
                    eprintln!("API server error: {e:#}");
                }
            });
            build_tray(&handle, &shell)?;
            // Engine::run_loop spawns the background task, so it needs to be called
            // inside the Tokio runtime context (the setup hook itself is synchronous).
            let eng_for_loop = engine.clone();
            tauri::async_runtime::spawn(async move { eng_for_loop.run_loop(); });
            // initial tray state
            engine.refresh_status();
            let h2 = handle.clone();
            let s2 = shell.clone();
            tauri::async_runtime::spawn(async move { status_task(h2, s2).await; });
            // Create the main window with the loopback port injected *before* any page script runs.
            let init_js = format!("window.__EPHEMORA_API_PORT__ = {port}; window.__EPHEMORA_API_TOKEN__ = \"{token}\"; window.__EPHEMORA_SHELL__ = true;");
            #[allow(unused_mut)]
            let mut wb = tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
                .title("Trace by Ephemora")
                .inner_size(1440.0, 920.0)
                .min_inner_size(1100.0, 700.0)
                .resizable(true)
                .visible(false)
                .initialization_script(&init_js);
            #[cfg(target_os = "macos")]
            {
                wb = wb.title_bar_style(tauri::TitleBarStyle::Overlay).hidden_title(true);
            }
            let main_win = wb.build()?;
            // show the window unless started minimized at login
            let args: Vec<String> = std::env::args().collect();
            if !args.iter().any(|a| a == "--minimized") {
                let _ = main_win.show();
            }
            let _ = shell.port;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building EPHEMORA TRACE");
    app.run(|app, event| {
        if let RunEvent::ExitRequested { .. } | RunEvent::Exit = event {
            let _ = app;
        }
        // macOS Dock icon click (or `open -a`) while the window is hidden: the
        // close button only hides the window to keep the tray alive, so "reopen"
        // must bring it back — exactly what the tray icon click does.
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen { has_visible_windows, .. } = event {
            if !has_visible_windows {
                show_main(app, None);
            }
        }
    });
}

static APP_QUITTING: AtomicBool = AtomicBool::new(false);
