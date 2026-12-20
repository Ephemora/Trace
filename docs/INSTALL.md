# Installing and running TRACE by Ephemora

TRACE by Ephemora consists of three parts that share one codebase:

| Part | What it is | Built from |
| --- | --- | --- |
| **Desktop app** (`TRACE by Ephemora.app`) | Tauri 2 shell: window, tray icon (`O` / `O!`), native notifications, local API on a random loopback port | `src-tauri/` + `src/` |
| **Engine** | Rust library that runs inside the desktop app, or standalone via `trace serve` | `core/` |
| **CLI** (`trace`) | Scriptable front end to the same engine and database | `core/src/bin/trace.rs` |

All three read the same SQLite database, so you can scan from the CLI, fix from the desktop app, and verify from either.

## 0. Beta distribution

The source repository and the `v0.1.1-beta.1` prerelease are public. The working-tree metadata is `0.1.1-beta.1` (beta/prerelease); this is not a stable release. Prebuilt bundles are distributed through that prerelease, separately from source builds.

Download the assets from [the beta prerelease](https://github.com/Ephemora/Trace/releases/tag/v0.1.1-beta.1). No toolchain is needed for a maintainer-provided bundle. Use the asset names and verification steps below; otherwise continue with the source installation.

- **Assets:** `EPHEMORA-TRACE_<version>_aarch64.dmg` (macOS Apple Silicon), `…_x64.dmg` (macOS Intel), `…_x64-setup.exe` / `…_x64.msi` (Windows 10+), `…_amd64.AppImage` / `…_amd64.deb` (Linux x86_64), plus `SHA256SUMS.txt`
- **Verify before opening (macOS/Linux):** `cd` to the download folder and run `shasum -a 256 -c SHA256SUMS.txt` — every line should report `OK`. Do this before bypassing Gatekeeper.
- **Verify before opening (Windows PowerShell):** compare each asset with the checksum file, for example `Get-FileHash .\EPHEMORA-TRACE_<version>_x64-setup.exe -Algorithm SHA256`; the `Hash` value must equal the corresponding entry in `SHA256SUMS.txt`. Repeat for every downloaded asset.
- **macOS beta:** prerelease bundles are unsigned/ad-hoc and are not notarized. Gatekeeper may block them or ask for explicit approval. Verify `SHA256SUMS.txt` first, and only use *System Settings → Privacy & Security* → **"Open Anyway"** for a download you trust. Stable releases require codesign, notarization, stapling and Gatekeeper verification.
- **Windows beta MSI:** WiX requires a numeric installer version. This beta uses the internal MSI version `0.1.1.1` through `bundle.windows.wix.version`; the app version and download asset name remain `0.1.1-beta.1`. This setting affects MSI installer metadata only.

Prebuilt users can diagnose the installation without a separate CLI: open **System → Diagnostics** for the actual database path, engine status, source errors, scanner availability and recent errors. The update card offers **Later** and **Disable automatic checks**. To update, install the newer maintainer-provided bundle, verify `SHA256SUMS.txt`, and replace the app bundle; the prebuilt update channel is maintained separately by the maintainer. Your database is migrated forward automatically. Everything below describes building from source.

## 1. Requirements

- **Rust** 1.94 or newer (candidate MSRV for desktop/workspace; `rustup` recommended) with a C compiler (`cc`, `clang` or `gcc`; MSVC build tools on Windows). SQLite is bundled — no system dependency.
- **Node.js** 22.12 or newer with npm (Vitest 5 requires Node 22.12+).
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
git clone <your-fork-or-checkout> "TRACE by Ephemora"
cd "TRACE by Ephemora"
npm install
```

## 3. Run

### Desktop app (development)

```bash
npm run tauri dev
```

This starts Vite on `http://127.0.0.1:5178`, compiles the workspace and opens the app. The Rust engine starts in-process with the tray icon. Native startup reserves a loopback listener and transfers that socket directly to the core API without a drop/rebind window; it waits for authenticated positive and negative readiness probes before creating the main window. The initialization script then injects the API port and per-launch token before any page script runs, and the engine begins the first source backfill. Closing the window keeps the engine running in the tray; **Quit** from the tray menu exits fully.

### Engine + browser UI (no desktop shell)

```bash
npm run api      # terminal 1  → http://127.0.0.1:47820  (HTTP API + SSE + background loop)
npm run dev      # terminal 2  → http://127.0.0.1:5178  (Vite dev UI talking to the API)
```

Useful when developing the UI or running on a headless box. `trace serve` accepts `--addr 127.0.0.1:PORT` and `--db PATH`; `--addr` must resolve to loopback and non-loopback addresses are rejected. At startup it uses `EPHEMORA_API_TOKEN` when set or generates a per-process session token. The token is not printed to the terminal; browser-based development and test harnesses must provide the same token through `EPHEMORA_API_TOKEN`.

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

- macOS: `target/release/bundle/macos/TRACE by Ephemora.app` and `target/release/bundle/dmg/*.dmg`
- Windows: `target/release/bundle/msi/*.msi`, `target/release/bundle/nsis/*-setup.exe`
- Linux: `target/release/bundle/deb/*.deb`, `target/release/bundle/appimage/*.AppImage`, `target/release/bundle/rpm/*.rpm`

The CLI binary is at `target/release/trace`.

For an unsigned macOS beta bundle, use `npm run tauri build -- --no-sign`. The release workflow uses this mode only for prereleases; stable macOS releases must use the normal codesign, notarization and stapling path.

## 5. Where data lives

| Item | Default location | Override |
| --- | --- | --- |
| Database | `~/.ephemora-trace/trace.db` | `EPHEMORA_DATA_DIR`; `--db PATH` for CLI/API; `EPHEMORA_DB` for CLI/API/desktop |
| Central application data directory (`data_dir`) | `~/.ephemora-trace` | `EPHEMORA_DATA_DIR`; derived, not independently editable through settings |
| Cache (SBOM raw output, cloned repos, scanner logs) | `~/.ephemora-trace/cache/` | `EPHEMORA_DATA_DIR` |
| Scanned projects | Read in place; git projects cloned into the cache | — |

A custom `--db`/`EPHEMORA_DB` path changes only the opened database file. It does **not** move `data_dir` or the cache to that file's parent; both remain derived from `EPHEMORA_DATA_DIR` (or the default home directory).

Inventory is not uploaded by default; enabled sources, registries, AI and update hosts are documented in [SECURITY.md](SECURITY.md).

## 6. Configuration

Settings live in the `settings` table and are editable from **Settings** in the UI or `trace settings set <key> <value>`:

| Key | Default | Meaning |
| --- | --- | --- |
| `data_dir` | derived from `EPHEMORA_DATA_DIR` | Central application data/cache directory; a different value cannot be set independently through settings |
| `service_paused` | `false` | Pause source syncs and scheduled scans |
| `api_enabled` | `false` | Informational — the desktop shell always runs its private loopback API |
| `api_token` | generated per process or supplied through `EPHEMORA_API_TOKEN` | Session token the HTTP API requires (`X-Ephemora-Token`); `trace serve` stores it at startup without printing it. Read-back is masked; rotation requires a server restart |
| `initial_backfill_days` | `7` | How far back the first NVD sync starts |
| `retention_days` | `365` | Feed / advisory retention |
| `notify_new_feed_items` | `true` | Notify when new intelligence affects an asset |
| `notify_critical_asset_hits` | `true` | Critical asset hits (also flips the tray to `O!`) |
| `notify_scan_complete` | `false` | Notify when a scan or verification finishes |
| `notify_min_epss` | `0.1` | Minimum EPSS for feed notifications |
| `notification_cooldown_minutes` | `5` | Dedup window per finding/CVE |
| `outdated_check_enabled` | `false` | Check newer versions of tracked components only when enabled |
| `update_manifest_url` | — | HTTPS manifest URL fetched by the authenticated local `/api/update-check` proxy; stored in SQLite, not localStorage |
| `auto_scans` | `false` | Scheduled rescans only run when this is on — by default every scan starts because you asked for it |
| `grype_auto_update` | `true` | Update the grype vulnerability DB before scans |
| `osv_offline` | `false` | Use the OSV offline database when present |
| `scanner_timeout_seconds` | `900` | Per-scanner timeout |
| `engines` | `{"syft":true,"grype":true,"osv":true,"trivy":true}` | Enable/disable scanners; canonical keys are `syft`, `osv`, `grype`, `trivy`. Legacy aliases are mapped as described in [SCANNERS.md](SCANNERS.md#scanner-settings) |
| `ai_enabled` | `false` | AI assistant on/off. Off by default — with it off, the assistant sends no AI request (other enabled sources may still sync) |
| `ai_base_url` | `http://127.0.0.1:11434/v1` | OpenAI-compatible chat endpoint (`/chat/completions`): local Ollama default; LM Studio, vLLM or a cloud provider work too (enter with or without the `/v1` suffix — both are detected) |
| `ai_model` | — | Model name sent to the endpoint (e.g. `llama3.2`); required when AI is enabled |
| `ai_api_key` | — | Optional API key for the endpoint, sent only as a Bearer header; masked in the UI, `GET /api/settings` and the CLI |
| `nvd_api_key` | — | NVD API key (raises the rate limit from 5 to 50 requests / 30 s) |

Environment variables read by the engine:

- `EPHEMORA_DATA_DIR` — base data directory (database + cache)
- `EPHEMORA_DB` — explicit database path for CLI/API/desktop (the CLI `--db` option takes precedence)
- `GITHUB_TOKEN` — optional token for the GitHub advisories source (anonymous limit is 60 requests/hour, which is usually exhausted quickly)
- `EPHEMORA_API_TOKEN` — fixed session token for `trace serve` (without it a fresh token is generated and printed at startup)
- `EPHEMORA_SYFT_PATH`, `EPHEMORA_GRYPE_PATH`, `EPHEMORA_TRIVY_PATH`, `EPHEMORA_OSV_SCANNER_PATH` — explicit scanner binaries

## 7. Background monitoring

- Closing the window keeps the engine running in the tray by default; **Settings → Background → Keep monitoring in the background** off makes closing quit the app instead.
- The tray menu offers Pause/Resume, navigation shortcuts (Overview, My Exposure, Feed, Findings) and Quit.

## 8. Updating

For a prebuilt installation, the update card uses the authenticated local `GET /api/update-check` proxy and the SQLite setting `update_manifest_url`; it does not fetch an absolute manifest URL directly from the browser or localStorage. Install the newer maintainer-provided bundle, verify its checksums and replace the app bundle; the prebuilt update/download channel is maintained separately by the maintainer. Use **Later** or **Disable automatic checks** in the update card if you do not want to update now. For a source installation, pull the source and re-run `npm install && npm run tauri build`. The database schema migrates forward automatically on writable startup (`Db::open`); existing projects and findings are kept. The read-only MCP opener does not perform that migration. Source sync state is stored per adapter so restarts resume where they stopped.

## 9. Troubleshooting

- **Prebuilt desktop:** use **System → Diagnostics** for database path, engine status, source errors, scanner availability and recent errors; no separate `trace` binary is required. **Source/CLI:** `trace doctor` additionally checks database, tools, exposure totals and source state. Transient upstream rate limits are warnings (exit 0); real errors exit with code 2.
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
