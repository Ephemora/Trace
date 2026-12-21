# Architecture

TRACE by Ephemora is a single Rust workspace and a React front end. The interface is a thin client: every page and every CLI command goes through the same engine library in `core/`, so behaviour and data are identical whether you use the desktop shell, the browser UI or the terminal.

```text
┌───────────────────────────── desktop shell (Tauri 2, src-tauri/) ─────────────────────────────┐
│  window + tray (O / O!) + native notifications + shell commands                                │
│  reserves/hands off a loopback listener; authenticated probe, then injects port + token  │
└───────────────────────────────────────────────┬───────────────────────────────────────────────┘
                                                │ invoke commands (tools, dialogs, paths, window)
┌──────────────────────── UI (React 18 + TS, src/) ────────────────┐   ┌──── CLI (trace) ─────┐
│ hash router, store (useAsync + SSE /api/events), pages, charts   │   │ clap commands          │
└───────────────────────────────┬──────────────────────────────────┘   └───────────┬───────────┘
                                │ fetch http://127.0.0.1:<port>/api                │ in-process
┌───────────────────────────────▼────────────────────────────────────────────────▼───────────────────┐
│                              engine library (core/src, crate ephemora-core)                        │
│  api.rs (axum)   engine.rs (background loop)   scan.rs (scan pipeline)   findings.rs (lifecycle)  │
│  sources/* (feed adapters)   scanners/* (external tools + built-in engine)   fixers.rs   reports.rs │
│  exposure.rs   evidence.rs   projects.rs (manifests, inventory, outdated)   cve.rs   feed.rs    ...  │
│                                            │                                                       │
│                                   SQLite (rusqlite, bundled) — ~/.ephemora-trace/trace.db           │
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Crates and modules

### `core/` — `ephemora-core`

| Module | Responsibility |
| --- | --- |
| `db.rs` | Writable `Db::open` opens/migrates SQLite, seeds sources/settings and persists the derived `data_dir`; `Db::open_read_only` is used by MCP without creation, migration, seeding, WAL or permission changes. `Db::lock()` returns a guard that tracks held locks per thread and panics with a backtrace instead of deadlocking on re-entrant `lock()`; `Db::tx()` wraps a transaction the same way. Connection-level helpers (`cve::get_cve_conn`, `projects::list_projects_conn`, …) exist for code that already holds the lock. |
| `models.rs` | Serializable records shared by the API, the CLI and the UI types (`Cve`, `Finding`, `FeedItem`, `Project`, `Component`, `ScanRun`, `SourceStatus`, `Status`, …). All `#[serde(default)]` so new fields are backward compatible. |
| `engine.rs` | `Engine::new` + `run_loop`: a tokio loop that picks due source syncs and scheduled scans, refreshes the tray/status snapshot, emits SSE kinds (`feed`, `projects`, `findings`, `settings`, `status`), keeps a ring buffer of resource samples (RSS, CPU) and marks orphaned `running` scans as `failed` after a crash/restart. `tick()` runs due work immediately. |
| `sources/*` | One adapter per feed: `nvd` (CVE 2.0 API, incremental by `lastModStartDate`, optional API key), `cisa_kev`, `epss` (FIRST API, batched lookups), `osv` (new advisories + fixes for tracked components), `github_advisories` (optional `GITHUB_TOKEN`), `nvd_keyword` (vendor advisories by reference tag), `exploit_intel` (CISA VEX + NVD exploit references), `patch_updates` (registry metadata for components in your projects). Each returns `(fetched, stored, cursor)` and persists its cursor in `sources.state`. |
| `feed.rs` | Chronological feed: `ingest_batch` de-duplicates by `(source, source_id)`, applies watchlists (keyword/product/vendor/CVE/ecosystem), flags asset hits and raises notifications with a cooldown. |
| `watchlists.rs` | Watchlist CRUD and matching helpers. |
| `projects.rs` | Project CRUD, manifest discovery (`find_manifests` skips `node_modules`, `.git`, `target`, `dist`, `build`, virtualenvs, … to depth 5 / 400 files, prefers lockfiles over manifests), inventory upsert (`store_inventory` keeps component ids stable across version changes by matching purl → purl base + name → name + ecosystem → name + version, so findings do not cascade), outdated check, advisory resolution, ignore rules, dependency graph builder. |
| `manifests.rs` | Parsers for `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pyproject.toml`, `go.mod`/`go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `pom.xml`, `*.csproj`, `packages.lock.json`, `Dockerfile`. |
| `scanners/*` | Tool detection (`which`, version probes, `EPHEMORA_<TOOL>_PATH`), `syft` SBOM generation (CycloneDX), `grype`, `trivy`, `osv-scanner` wrappers with timeouts and JSON parsing, the built-in advisory engine (`engine.rs` + `osv` matching), and SBOM import/export (CycloneDX JSON/XML, SPDX JSON, VEX, raw). |
| `scan.rs` | The scan pipeline: resolve source (local folder, git clone/pull into cache, container image pull, SBOM file) → collect manifests → run enabled scanners + built-in engine → parse SBOM → normalise components → correlate advisories/CVE records → upsert findings and `dedupe_correlated` (one finding per component × canonical vulnerability, merging fix versions/aliases across engines) → resolve missing findings → verify fixes → record evidence before/after → emit events. |
| `cve.rs` | CVE/advisory store with merge semantics (`merge_cve`: NVD + KEV + EPSS + OSV/GHSA fields into one record), search, detail, timeline. |
| `findings.rs` | Finding lifecycle: status (`open`, `in_progress`, `resolved`, `verified`, `ignored`), priority, notes, events (`finding_events`), evidence capture hooks, `suggested_fix`, plain-language explanation inputs. |
| `evidence.rs` | Before/after evidence per finding: component version and the identifiers each scan matched. `capture_before` for new findings, `capture_after` on the verification rescan; a fix is only `verified` when the after-scan no longer matches. |
| `fixers.rs` | Lockfile editors: npm (`package-lock.json`, `npm-shrinkwrap.json`), PyPI (`requirements.txt`), `Cargo.lock`, `go.mod`, `composer.lock`, NuGet (`packages.lock.json`), `Gemfile.lock`, Maven (`pom.xml`); other lockfiles are reported as manual steps with a command. Preview mode reports what would change; `--apply` writes. Files are only edited inside the project's local folder. |
| `exposure.rs` | Exposure summary (`Exposure`): totals, per-project rows, `top_risks` ranking (severity, KEV, EPSS, verified status), and `explain()` — the "what this means for you" text used by the feed drawer, finding page and CLI. |
| `reports.rs` | Report builder: `build` → `ReportData`, then `to_html` (self-contained), `to_pdf` (simple PDF writer with pagination), `findings_csv`, `feed_csv`, `to_json_text`. Scopes: `exposure`, `projects`, `findings`, `remediation`, `intelligence`, `feed`, `full`. |
| `api.rs` | axum router + SSE + `serve()`/`serve_bound_listener()`; `--addr` and bound sockets are validated to be loopback-only. The bound-listener handoff preserves the reserved socket without a drop/rebind window; token and origin gates wrap the API. |
| `tray.rs` | Reads/writes the persisted `status` snapshot and computes `o_state` (`none` / `new` / `critical`) for non-shell consumers. |
| `bin/trace.rs` | clap CLI (`trace`); normal commands use writable initialization, while MCP selects the read-only opener before dispatch. |
| `mcp.rs` | Read-only Model Context Protocol server over stdio (`initialize`, `tools/list`, `tools/call`, `ping`); uses `Db::open_read_only`, with no network listener, background engine loop or writable initialization. |

### `src-tauri/` — `ephemora-trace`

- `lib.rs::run()`: opens `configured_db_path()` (`EPHEMORA_DB`, then `EPHEMORA_DATA_DIR`, then the default), while `data_dir` remains the central `paths::data_dir()` rather than a custom DB parent. It creates the engine and a per-process API token. `api_startup` reserves a loopback `TcpListener`, transfers it directly to `serve_bound_listener`, and requires authenticated positive and negative readiness probes before the main window is created. The initialization script then injects `window.__EPHEMORA_API_PORT__`, `window.__EPHEMORA_API_TOKEN__` and `window.__EPHEMORA_SHELL__` before page scripts run. The setup then builds the tray menu (`O` normal / `O` new / `O!` critical states, Pause, navigation, Quit), starts `engine.run_loop()` and a `status_task` that re-renders the tray from `Status`, updates the macOS dock badge and shows native notifications for new unread notification rows.
- Closing the window hides it (the engine keeps running in the tray); Quit exits.
- Tray title is `O` or `O!`; the icon is a template PNG (`icons/tray-template@2x.png`) so macOS tints it for light/dark menu bars.
- Tauri commands used by the UI through `src/lib/api.ts`: `shell_tools`, `shell_platform`, `shell_background_get`, `shell_keep_running_set`, `shell_notify_test`, `shell_window`, `shell_meta`, `shell_save_file`, `shell_preview_file` and `shell_open_external`.
- Capabilities in `capabilities/default.json` allow only the window and dialog permissions the UI uses. External URLs and preview files use validated shell commands; no opener or notification plugin permissions are granted.

### `src/` — the interface

- **Router**: `lib/router.tsx` — hash routes (`#/…`), `useRoute`, `matchRoute`, `navigate`, `useQueryState`.
- **Store**: `lib/store.tsx` — one context holding `status`, `boot`, `exposure`, `tools`, toasts and theme; `useAsync` for page data; an SSE subscription to `/api/events` that revalidates the pages affected by each event kind, with a polling fallback that only revalidates when `status` changes.
- **API client**: `lib/api.ts` — typed wrappers for every endpoint, `apiBase()` (`window.__EPHEMORA_API_PORT__` in the shell, `47820` in dev), injected/query/session token handling, OS helpers, the Tauri bridge, `downloadUrl`, `openExternal`. Update checks use the authenticated local `/api/update-check` backend proxy and the `update_manifest_url` DB setting, not a direct absolute browser/localStorage manifest fetch.
- **Pages**: Overview, My Exposure, Live CVE Feed, Watchlists, Vulnerabilities (search + detail), Assets (list, project detail with Findings/Components/Dependency graph/Scan history/SBOM tabs, component detail), Findings, Finding detail, Remediation (tasks, activity), Task detail, Reports, System (engine, sources, scanners, activity log), Settings (general, notifications, background, data & sources, about).
- **Components**: `Shell.tsx` (sidebar, top bar, global search with `⌘K`, theme button, notification popover, engine light, toasts), `GraphView.tsx`, `ui.tsx` primitives (Button, Badge, SeverityBadge, Score, KevTag, ChartSpark, Modal, Switch, Tabs, Empty, Banner, Skeleton…).

## Data flow

1. **Ingest** — the engine loop calls each due source adapter. Adapters upsert `cves`, `advisories` and `feed_items` in a batch, then `feed::ingest_batch` evaluates watchlists and asset relevance and may insert `notifications`.
2. **Scan** — a scan (manual, scheduled, verify, or CLI) resolves the project source, produces components (`components`) and an SBOM (`sboms`), correlates them with local `advisories`/`cves`, and upserts `findings`.

   **Cross-engine dedup policy** (`scan::dedupe_correlated`): raw matches from different engines merge into one finding iff they are about the same component *and* share the same **asserted advisory identity** — the canonical CVE the engine asserts for its match (grype: its CVE from the match id or `relatedVulnerabilities`; OSV-Scanner: the first CVE in the record's `aliases`), or the native advisory id (GHSA/RUSTSEC/…) when no CVE is asserted. Identifiers that appear only inside an alias list are *not* identities: different advisories can cross-list each other's ids (e.g. the two path-to-regexp advisories GHSA-37ch-88jc-xwx2 and GHSA-9wv6-86v2-598j both list CVE-2024-45296 and CVE-2026-4867), so shared aliases never merge findings by themselves. The surviving finding keeps the first reporter's `vuln_id`/`engine`; merged engines are noted in `matched_rule` ("also reported by …") and all asserted identifiers (minus the canonical id, which is the CVE when present, otherwise the native id) are stored in the finding's `aliases` column for display.
3. **Lifecycle** — a rescan marks findings no longer reported by any engine as `resolved`; if evidence exists from before the change, the after-state is recorded and the finding becomes `verified`. If a previously resolved finding is reported again, it is reopened. Closure needs evidence: a finding is only closed when the engine that reported it **ran to completion in that scan**. An engine that errored, was skipped, is switched off or is not installed cannot close its findings — they stay `open`, are counted as carried over on the run row (one non-degrading `reconcile` note naming the engines), and receive a single explaining `carried_over` event.
4. **Read** — the UI asks the API for `bootstrap` + page data; the CLI calls the same library functions. The API emits an SSE event after mutations (`feed`, `projects`, `findings`, `settings`, `status`) so open windows refresh together.

## Concurrency and locking

`Db` wraps a `parking_lot::Mutex<Connection>`. Because SQLite access is synchronous and fast, code holds the lock only for the duration of a query batch. The guard type detects re-entrant locking on the same thread (which would deadlock a non-reentrant mutex) and panics with a backtrace. As a rule: **never call a `Db`-taking helper while holding a `DbGuard`** — use the `*_conn` variant or drop the guard first. Long-running work (scanners, network) never holds the lock; results are written in short transactions.

## Events

| SSE event | Emitted when |
| --- | --- |
| `feed` | source sync stored new items / feed state changed |
| `projects` | project created, updated, removed or scanned |
| `findings` | a finding changed status, evidence, priority, note or task link |
| `settings` | settings or sources changed |
| `status` | engine status/tray state changed (also forwarded by the shell as `ephemora://status`) |

## Testing and validation

- `cargo test -p ephemora-core --lib` — unit tests for version comparison, manifest parsing, fixers, correlation and reports.
- `./scripts/smoke.sh` — starts `trace serve` on a throwaway database, checks token authentication, system/status/sources/tools/settings, imports and scans the bundled SBOM, checks project detail/components/findings list, graph, SBOM and report APIs, watchlists, tasks, notifications list, engine tick, SSE ping and 404 handling. It also runs CLI status, project list, doctor, JSON report, settings and exposure checks, then stops the server; fix and verification flows are not exercised.
- The UI is validated by type-checking (`tsc --noEmit`), a production build (`vite build`) and headless browser smoke runs across every route.
- `bash tests/e2e/run.sh` (`npm run test:e2e`) — full end-to-end suite on a fresh throwaway database: starts `trace serve` (127.0.0.1:47820) and Vite (127.0.0.1:5178), reads the session token from the server stderr, seeds an SBOM project, and runs `tests/e2e/api-e2e.py` (HTTP API checks incl. token auth, SSE), `tests/e2e/ui-smoke.mjs` (all routes) and `tests/e2e/ui-interact.mjs` (UI interactions). Playwright Chromium is required (`PLAYWRIGHT_MODULE` selects the module); screenshots go to `${TMPDIR:-/tmp}/ephemora-e2e-shots`. See `tests/e2e/README.md`.
