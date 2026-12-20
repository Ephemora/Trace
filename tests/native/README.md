# Native Tauri E2E (local macOS)

This directory contains a separate native test runner for the debug Tauri
application. It does not reuse `tests/e2e/run.sh`, which starts the CLI server
and a browser-only Vite page.

## Run

```bash
cargo test -p ephemora-trace --locked
python3 tests/native/run.py
```

The Python runner builds `target/debug/ephemora-trace` with `--locked` unless
`--no-build` is supplied. Use `--only startup --only api` for a smaller run or
`--list` to list the scenarios. Each scenario starts a separate real app
process with its own temporary home, database and Tauri/WebKit profile. The
runner terminates only the process groups that it created.

## Debug-only harness

`src-tauri/src/native_e2e.rs` is compiled only with `debug_assertions`. The
`EPHEMORA_NATIVE_E2E` environment variable enables its hooks. The hooks:

- pause background feed work in the isolated test database;
- override Tauri's app directories to a temporary WebKit profile;
- publish no additional production command or token endpoint;
- drive the existing window, API and shell commands through the real app
  handle;
- use an invalid token only in the `startup_failure` scenario;
- inject a controlled API task termination only in the `api_crash` scenario
  after authenticated readiness.

Normal debug and release application behavior is unchanged when the environment
variable is absent. The test token remains inside the existing initialization
script; the harness does not add a token-reading command.

## Locally verified scenarios

| Scenario | What is exercised |
| --- | --- |
| `startup` | Real app process, main window title/size/Tauri visibility, authenticated `/api/status` |
| `api` | Valid, missing and wrong tokens, and cross-site rejection on the app's loopback API |
| `api-crash` | Controlled `JoinHandle::abort()` after authenticated readiness; verifies supervisor termination with exit code 1 (not an OS crash or panic-hook test) |
| `paths-custom` | `EPHEMORA_DATA_DIR` plus a separate `EPHEMORA_DB`, including spaces in paths |
| `paths-data` | `EPHEMORA_DATA_DIR` with the default `trace.db` below it |
| `paths-default` | Default `HOME/.ephemora-trace/trace.db` resolution |
| `lifecycle` | Hide/show, real `CloseRequested` hiding to tray, API survival while hidden, and `keep_running_on_close` persistence |
| `quit` | Real `CloseRequested` with `keep_running_on_close=false`, followed by process exit |
| `startup-failure` | Invalid-token startup error and absence of a main window |

## Explicitly open gates

These are not claimed as tested by this runner:

- pixel-accurate rendering, window focus/space behavior and a real Dock `Reopen`
  event (Tauri visibility is checked, not pixels);
- physical tray clicks/menu items and OS notification/dialog presentation;
- Windows `tasklist`/PowerShell, Windows `USERPROFILE`/ACL behavior and Windows
  installer runs;
- Linux app runtime and installer runs;
- DMG/MSI/NSIS/AppImage/deb installation, codesigning, notarization, stapling
  and Gatekeeper on a clean user account;
- a real API port conflict or an actual panic/error injection in the core server;
  `api-crash` uses a controlled abort and does not cover panic hooks or OS crashes;

No release approval is implied by these local tests.
