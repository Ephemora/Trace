# Installing and running EPHEMORA TRACE

EPHEMORA TRACE consists of three parts that share one codebase:

| Part | What it is | Built from |
| --- | --- | --- |
| **Desktop app** (`EPHEMORA TRACE.app`) | Tauri 2 shell: window, tray icon (`O` / `O!`), native notifications, autostart, local API on a random loopback port | `src-tauri/` + `src/` |
| **Engine** | Rust library that runs inside the desktop app, or standalone via `trace serve` | `core/` |
| **CLI** (`trace`) | Scriptable front end to the same engine and database | `core/src/bin/trace.rs` |

All three read the same SQLite database, so you can scan from the CLI, fix from the desktop app, and verify from either.

## 0. Download a prebuilt bundle (optional)

No toolchain needed: grab a ready-made bundle from the releases page and skip to running it.

- **Releases:** `https://github.com/Ephemora/trace/releases/latest`
- **Hosted download page:** `website/download.html` — self-contained page that auto-detects your OS and links the right asset
- **Assets:** `EPHEMORA-TRACE_<version>_aarch64.dmg` (macOS Apple Silicon), `…_x64.dmg` (macOS Intel), `…_x64-setup.exe` / `…_x64.msi` (Windows 10+), `…_amd64.AppImage` / `…_amd64.deb` (Linux x86_64), plus `SHA256SUMS.txt`
- **Verify before opening:** `cd` to the download folder and run `shasum -a 256 -c SHA256SUMS.txt` — every line should report `OK`. Do this before bypassing Gatekeeper.
- **macOS first launch (unsigned build):** open the app once; when macOS blocks it, allow it under *System Settings → Privacy & Security* → **"Open Anyway"** (admin authentication required; the button appears for about an hour after the blocked attempt). On macOS 14 or older, right-click `EPHEMORA TRACE.app` → **Open** → **Open** again also works.

Everything below describes building from source.

## 1. Requirements

- **Rust** 1.77 or newer (`rustup` recommended) with a C compiler (`cc`, `clang` or `gcc`; MSVC build tools on Windows). SQLite is bundled — no system dependency.
- **Node.js** 20 or newer with npm.
- **Tauri 2 platform prerequisites**:
  - **macOS**: Xcode Command Line Tools (`xcode-select --install`). No extra packages.
  - **Windows**: Microsoft C++ Build Tools + WebView2 (installed by Windows 11 and recent Windows 10).
  - **Linux**: `libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`.
- **Optional scanners** (detected automatically, enable richer coverage):
  - [syft](https://github.com/anchore/syft) — SBOM generation for directories, git repos and container images
  - [grype](https://github.com/anchore/grype) — vulnerability matching against the Anchore database (includes fixes and distro data)
  - [osv-scanner](https://github.com/google/osv-scanner) — OSV matching with fix versions and aliases
  - [trivy](https://trivy.dev) — filesystem, container and OS-package scanning
  - `git` — cloning git projects into the local cache
  - `docker` / `podman` / `skopeo` — only for project type **container image**

The built-in lockfile engine needs none of these; with them installed the engine runs each one on the project and merges results.

## 2. Get the source and install dependencies

```bash
git clone <your-fork-or-checkout> "EPHEMORA TRACE"
cd "EPHEMORA TRACE"
npm install
```

## 3. Run

### Desktop app (development)

```bash
npm run tauri dev
```

This starts Vite on `http://127.0.0.1:5178`, compiles the workspace and opens the app. The Rust engine starts in-process with the tray icon, picks a free loopback port for the local API, injects it into the webview (`window.__EPHEMORA_API_PORT__`) and begins the first source backfill. Closing the window keeps the engine running in the tray; **Quit** from the tray menu exits fully.

### Engine + browser UI (no desktop shell)

```bash
npm run api      # terminal 1  → http://127.0.0.1:47820  (HTTP API + SSE + background loop)
npm run dev      # terminal 2  → http://127.0.0.1:5178  (Vite dev UI talking to the API)
```

Useful when developing the UI or running on a headless box. `trace serve` accepts `--addr 127.0.0.1:PORT` and `--db PATH`.

### CLI only

```bash
cargo build -p ephemora-core --bin trace --release
export PATH="$PWD/target/release:$PATH"
trace init
trace feed sync            # pull all enabled sources once
trace project add "Storefront" --path ~/code/storefront --scan
trace exposure
trace doctor
```

## 4. Build a distributable bundle

```bash
npm run tauri build
```

Outputs:

- macOS: `target/release/bundle/macos/EPHEMORA TRACE.app` and `target/release/bundle/dmg/*.dmg`
- Windows: `target/release/bundle/msi/*.msi`, `target/release/bundle/nsis/*-setup.exe`
- Linux: `target/release/bundle/deb/*.deb`, `target/release/bundle/appimage/*.AppImage`, `target/release/bundle/rpm/*.rpm`

The CLI binary is at `target/release/trace`.

## 5. Where data lives

| Item | Default location | Override |
| --- | --- | --- |
| Database | `~/.ephemora-trace/trace.db` | `EPHEMORA_DATA_DIR`, `--db PATH`, `EPHEMORA_DB` (CLI/API) |
| Cache (SBOM raw output, cloned repos, scanner logs) | `~/.ephemora-trace/cache/` | `EPHEMORA_DATA_DIR` |
| Scanned projects | Read in place; git projects cloned into the cache | — |

Nothing is uploaded. See [SECURITY.md](SECURITY.md).

## 6. Configuration

Settings live in the `settings` table and are editable from **Settings** in the UI or `trace settings set <key> <value>`:

| Key | Default | Meaning |
| --- | --- | --- |
| `service_paused` | `false` | Pause source syncs and scheduled scans |
| `api_enabled` | `false` | Informational — the desktop shell always runs its private loopback API |
| `api_token` | generated per process | Session token the HTTP API requires (`X-Ephemora-Token`); `trace serve` generates, prints and stores it at startup |
| `initial_backfill_days` | `7` | How far back the first NVD sync starts |
| `retention_days` | `365` | Feed / advisory retention |
| `notify_new_feed_items` | `true` | Notify when new intelligence affects an asset |
| `notify_critical_asset_hits` | `true` | Critical asset hits (also flips the tray to `O!`) |
| `notify_scan_complete` | `false` | Notify when a scan or verification finishes |
| `notify_min_epss` | `0.1` | Minimum EPSS for feed notifications |
| `notification_cooldown_minutes` | `5` | Dedup window per finding/CVE |
| `outdated_check_enabled` | `true` | Check newer versions of tracked components |
| `auto_scans` | `false` | Scheduled rescans only run when this is on — by default every scan starts because you asked for it |
| `grype_auto_update` | `true` | Update the grype vulnerability DB before scans |
| `osv_offline` | `false` | Use the OSV offline database when present |
| `scanner_timeout_seconds` | `900` | Per-scanner timeout |
| `engines` | `{"syft":true,"grype":true,"osv":true,"trivy":true}` | Enable/disable scanners |
| `ai_enabled` | `false` | AI assistant on/off. Off by default — with it off, no request ever leaves the machine |
| `ai_base_url` | `http://127.0.0.1:11434/v1` | OpenAI-compatible chat endpoint (`/chat/completions`): local Ollama default; LM Studio, vLLM or a cloud provider work too (enter with or without the `/v1` suffix — both are detected) |
| `ai_model` | — | Model name sent to the endpoint (e.g. `llama3.2`); required when AI is enabled |
| `ai_api_key` | — | Optional API key for the endpoint, sent only as a Bearer header; masked in the UI, `GET /api/settings` and the CLI |
| `nvd_api_key` | — | NVD API key (raises the rate limit from 5 to 50 requests / 30 s) |

Environment variables read by the engine:

- `EPHEMORA_DATA_DIR` — base data directory (database + cache)
- `EPHEMORA_DB` — explicit database path for the CLI (equivalent to `--db`)
- `GITHUB_TOKEN` — optional token for the GitHub advisories source (anonymous limit is 60 requests/hour, which is usually exhausted quickly)
- `EPHEMORA_API_TOKEN` — fixed session token for `trace serve` (without it a fresh token is generated and printed at startup)
- `EPHEMORA_SYFT_PATH`, `EPHEMORA_GRYPE_PATH`, `EPHEMORA_TRIVY_PATH`, `EPHEMORA_OSV_SCANNER_PATH` — explicit scanner binaries

## 7. Background monitoring and autostart

- macOS: **Settings → Background → Start at login** writes `~/Library/LaunchAgents/com.ephemora.trace.plist` (LaunchAgent `com.ephemora.trace`, runs with `--minimized`, `KeepAlive` on non-zero exit).
- Windows / Linux: the same switch uses the `tauri-plugin-autostart` mechanism.
- The tray menu offers Pause/Resume, navigation shortcuts (Overview, My Exposure, Feed, Findings) and Quit.

## 8. Updating

Pull the source and re-run `npm install && npm run tauri build`. The database schema migrates forward automatically on startup (`Db::open`); existing projects and findings are kept. Source sync state is stored per adapter so restarts resume where they stopped.

## 9. Troubleshooting

- `trace doctor` checks database, tools, exposure totals and source state. Transient upstream rate limits are reported as warnings (exit 0); anything else fails with exit code 2.
- **Feed empty right after install**: the first NVD backfill takes a few minutes (7 days of CVEs by default). Watch **System → Activity log** or `trace status`.
- **GitHub advisories `403`**: anonymous API quota exhausted — set `GITHUB_TOKEN` in the environment that starts the app.
- **Scanner not found**: install it on `PATH` or set `EPHEMORA_<NAME>_PATH`; verify with `trace tools`.
- **Port 5178 already in use**: Vite is configured with `strictPort`; stop the other dev server.
- **Port 47820 in use** (`trace serve`): pass `--addr 127.0.0.1:<port>`; the desktop app picks a free port automatically.

## Helper scripts

| Script | Purpose |
| --- | --- |
| `./scripts/dev.sh` | Starts `trace serve` on `127.0.0.1:47820` (or `API_PORT`) and the Vite UI on `127.0.0.1:5178`. Use `SKIP_API=1` if you already run the API, `EPHEMORA_DB=/path/db` to pick a database. |
| `./scripts/build.sh` | `npm run build` + release build of the CLI. `--desktop` additionally runs `tauri build`. |
| `./scripts/smoke.sh` | End-to-end check of API + CLI on a throwaway database (no network needed). `REBUILD=1` builds the CLI first. |
