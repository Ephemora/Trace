# Security model and privacy

TRACE by Ephemora is built around one rule: **your software inventory is not uploaded by default.** Feeds, scanning, correlation, evidence and reports run locally. Outbound requests are limited to the public vulnerability sources, registries, AI endpoint and update host that you explicitly enable or configure; those sources can receive package names/versions as documented below. Automatic update checks are enabled by default, but an external manifest request occurs only when an update manifest URL is configured.

## What leaves the machine

Outbound requests are limited to the engine-side clients and triggers listed below:

| Destination | When | What is sent |
| --- | --- | --- |
| `services.nvd.nist.gov` (CVE API 2.0) | NVD source sync (default every 15 min, incremental by `lastModStartDate`); vendor advisories sync | Time window, cursor timestamps, optional `apiKey` header |
| `www.cisa.gov` | CISA KEV (30 min) and Exploit Intelligence (30 min) | Plain GETs |
| `api.first.org` | EPSS (hourly) | The CVE IDs already in your local database, in batches |
| `api.osv.dev` | OSV source sync and OSV matching for tracked components (hourly / per scan) | Package purls/names+versions of components in **your projects** when the `osv-scanner` tool or OSV lookups are used |
| `api.github.com/advisories` | GitHub advisories (hourly) | Time window; optional `Authorization: Bearer $GITHUB_TOKEN` |
| `registry.npmjs.org`, `pypi.org`, `crates.io`, `proxy.golang.org`, `repo.maven.apache.org`, `api.nuget.org`, `packagist.org`, `rubygems.org` | Patch & version updates (every 12 h) and the outdated check | Package names/versions of components in **your projects** |
| `github.com` / your git host | When you add a **git** project | Normal `git clone --depth 1` / fetch |
| Container registry | When you add an **image** project and run docker/podman/skopeo or syft/trivy | Normal image pull |
| Anchore / Trivy DB mirrors | When `grype` / `trivy` update their vulnerability databases (`grype_auto_update`) | Standard tool behaviour |
| Your configured AI endpoint (`ai_base_url`) | A finding-pack request only when you explicitly send a finding (**Ask AI** / `trace finding advise`); **Copy for AI** touches only the clipboard; the separate AI connection test probes the configured/request endpoint | For a finding request: the finding's AI pack (finding, component, vulnerability, evidence, task) as the system prompt plus your question and an optional `Authorization: Bearer` header with `ai_api_key`. For the connection test: a model-list request and only the key supplied in the test body; no finding pack |
| Your configured update manifest host, reached through the local engine's authenticated `/api/update-check` proxy | Automatic update checks (default on) or **Check now**, when a manifest URL is configured | The frontend calls only the local settings and update routes; it never fetches an absolute manifest URL directly from the browser or localStorage. The engine sends a manifest request only—no project inventory, findings or SBOM. HTTPS is required; detected userinfo and credential-bearing query/fragment values are rejected, redirects are not followed, and a 10 s timeout and 64 KiB cap apply. An optional download URL must stay on the manifest host and effective port and pass the same checks. The update URL filter does not cover every credential-bearing path form, and downloaded/preview artefacts do not have a guaranteed `Cache-Control: no-store` (PRIV-08). |

There is **no** telemetry, crash reporting, account system or analytics. The UI itself requests only the local engine; the engine can contact the enabled sources, registries, AI endpoint and update host listed above.

Scans are explicit by default. Scheduled rescans run only when **Settings → Data & sources → Automatic rescans** is enabled; they are not a hidden background activity.

If you operate in an air-gapped or restricted network, disable individual sources in **System → Sources** (or `PATCH /api/sources/{id}` `{"enabled": false}`), set `osv_offline`, `grype_auto_update=false`, `patch_updates`/outdated check off, and use the built-in engine with imported SBOMs or local advisory data.

## What is stored and where

Engine data is stored in SQLite at `db_path` (default `~/.ephemora-trace/trace.db`; override with `EPHEMORA_DATA_DIR`, `EPHEMORA_DB` or the CLI `--db` option):

- feed items, CVEs, advisories, watchlists, notifications
- projects (name, local path or git/image reference), components (inventory), SBOMs (raw scanner output per scan)
- findings, finding events, notes, evidence (component versions and matched identifiers before/after)
- remediation tasks, activity log, settings

The central `data_dir` is derived from `EPHEMORA_DATA_DIR` (default `~/.ephemora-trace`), not from the parent of a custom DB file. The cache folder `data_dir/cache/` holds raw scanner outputs (SBOMs) and cloned git repositories; a custom `--db`/`EPHEMORA_DB` path does not relocate it. The `data_dir` setting cannot be changed independently of `EPHEMORA_DATA_DIR`.

The browser/desktop shell also keeps local preferences in `localStorage`/`sessionStorage`: theme, language, onboarding state, feed patch preference, API port/session token (browser `sessionStorage` for the existing SSE workflow; desktop initialization-script injection), and update auto-check/dismiss/snooze choices. The browser `?token=`/sessionStorage path is a legacy compatibility path, not a `trace serve` output, and remains an audit-open PRIV-03 gate; do not use it as a new handoff or put credentials in logs/URLs. The update manifest URL is instead stored in the database setting `update_manifest_url`; the legacy localStorage URL key is ignored. These preferences are local, not account state; clearing site data removes them. The database contains paths and package names of your projects — protect it like any other local work file (it inherits your user account's file permissions; consider full-disk encryption).

## Local network surface

- The desktop HTTP API reserves a random free listener on **`127.0.0.1`**, transfers that socket directly to the core server, and injects the port only after an authenticated readiness probe. `trace serve` defaults to `127.0.0.1:47820`; `--addr` must resolve to loopback, and non-loopback bindings such as `0.0.0.0` are rejected before binding. Bound listeners are checked again by the core server.
- Productive API instances require a non-empty **session token**, normally in `X-Ephemora-Token: <token>`. The desktop app generates a random per-launch token and injects it directly into the webview initialization script; no URL token is needed for the desktop app.
- `trace serve` generates a fresh token per process (or uses a non-empty `EPHEMORA_API_TOKEN`), stores it as the `api_token` setting, and prints only a credential-free loopback URL. **It does not print the token or a token-bearing URL, and there is no automatic `trace serve` → browser token handoff.** For CLI/curl access, explicitly set `EPHEMORA_API_TOKEN` in the process environment and send the same value in the header; see [API.md](API.md). The generated string value is masked in settings output, but its SQLite persistence remains an audit gate.
- For compatibility, the server accepts a query token only for GET `/api/events`, report downloads and project SBOM downloads; mutations require the header. This query path is an audit-open PRIV-03 compatibility gate, not a recommended handoff. Do not put tokens in logs or URLs.
- Requests without a valid token get `401`; cross-origin requests from an origin outside the allowlist (the Tauri webview and loopback dev servers on ports 5178/47820) get `403`. A token-less `AppState` is a development/test mode only and must not be used for a productive server. For that reason:
  - prefer the desktop app (reserved loopback port, token injected automatically, authenticated startup probe) for day-to-day use;
  - run `trace serve` only while you need it and only with a loopback `--addr`; non-loopback addresses are rejected.
- Tauri capabilities are minimal (`core:default`, window show/hide/focus/drag and dialog). External URLs are restricted to a validated HTTP/HTTPS shell command, and preview files use the authenticated byte-based command; no opener or notification plugin permissions are granted. The webview CSP restricts connections to `self` and loopback.

## Scanning safety

- Manifests, lockfiles and SBOMs are **parsed, never executed**. No build scripts, hooks or package managers run during a scan.
- The project folder is read in place. Directory walking skips `node_modules`, `.git`, `vendor`, `target`, `dist`, `build`, virtualenvs and similar, stops at depth 5 and 400 manifest files, and **never follows symbolic links** — a link pointing at a directory or manifest outside the project folder is skipped, so content of other projects is neither inventoried nor offered to the fixers.
- External scanners are invoked as child processes with absolute arguments and a timeout (`scanner_timeout_seconds`). Container images are inspected through docker/podman/skopeo/syft/trivy — the tool's normal behaviour applies.
- Git projects are cloned with `--depth 1` into the cache; updates are fast-forward pulls. Adding a git URL means you trust that host's content as input data for parsing.

## Remediation safety

- Lockfile edits happen **only** on explicit action (`Apply` in the UI / `apply: true` on `POST /api/components/{id}/fix`, `trace component fix --apply`) and **only inside the project's local folder**. Git projects cloned into the cache and container images are never modified; the user gets the manual command instead.
- Fixers edit the specific package entry in `package-lock.json`/`npm-shrinkwrap.json`, `requirements.txt`, `Cargo.lock`, `go.mod`, `composer.lock`, `packages.lock.json`, `Gemfile.lock` and `pom.xml`, skip files they cannot edit safely (yarn/pnpm/poetry/Pipfile locks, `package.json` ranges, `*.csproj`, Gradle) and the CLI prints the manual command for those.
- Every fix is bounded to the canonical project folder: the walk never follows symlinks, and before each write the target is re-resolved against the canonical project root — a lockfile that is itself a symlink or resolves outside the project folder is reported as skipped and left untouched.
- The preview (`apply` omitted / `Apply` unchecked / "Prepare the update") writes nothing — it shows exactly which files *would* change, the command and the manual hints. A client-supplied `version` must be a semantic version and a real upgrade over the installed one; downgrades and free text are rejected.
- Applying a fix does **not** queue an automatic verification rescan. Run an explicit verification/rescan afterwards (UI, API or CLI); a finding is marked **verified** only when the evidence shows the component version at or above the fixed version and the identifier no longer matched in the after-scan. A rescan that finds the vulnerability still present records a verification failure event and reopens the finding.
- Structured finding detail, component metadata, AI packs and the read-only MCP tools are **views, not remediation authorization**. Reading them does not apply a fix, start a scan or change a finding. The existing explicit preview/`apply: true`/`--apply` gate remains the only path for lockfile writes; `fix_state: fixed` alone is not permission to modify the system.
- Scanner and inventory/SBOM metadata producers accept only explicit, unambiguous labels and scalar values. Identity data (`purl`, CPE, `foundBy`, `direct`, type), a manifest/source path or dependency directness does not prove an installation path, owner, manager, constraint, usage or reachability. Unknown sentinels, malformed values and conflicts remain unknown; the public detail API uses `null` for missing scalars and `[]` for missing lists. Reachability is exposed as explicit `component_context.reachability`; a top-level value is only a deprecated legacy fallback and never overrides nested evidence. No Apple-specific path, owner or system-Ruby fact is inferred.

## AI assistants

The AI brief (**Copy for AI** on the finding page, `trace finding aipack`) is assembled from local data only and copied to the clipboard — it never sends anything. A **finding-pack request** happens only when you explicitly send one (**Ask AI** on the finding page, `trace finding advise`, `POST /api/findings/{id}/ai-advise`), and only when the AI is enabled (`ai_enabled`, off by default — otherwise the API answers `400` and nothing leaves the machine). The separate Settings → AI connection test can probe an endpoint without `ai_enabled`, subject to its target policy. The finding pack then goes out as the system prompt to the OpenAI-compatible endpoint configured under Settings → AI (`ai_base_url`, default the local Ollama at `http://127.0.0.1:11434/v1`). A cloud provider works too — in that case the pack and your question reach that provider, so choose the endpoint accordingly. **Transport limit:** the current API and CLI advise paths allow remote plain HTTP when `ai_enabled=true`; a non-loopback `http://` endpoint can therefore receive the pack and optional Bearer key. Use HTTPS or loopback until PRIV-01 is fixed. The optional `ai_api_key` is sent only as a Bearer header to that endpoint. String values are masked in settings API/CLI output, but non-string secret values and raw provider error excerpts are not completely redacted (PRIV-03/PRIV-04); never place credentials in URLs or logs. The pack itself is local and read-only: scanner/SBOM presence is not reachability or exploitability, missing facts stay unknown, and its embedded guardrails prohibit commands or system changes without explicit approval and require verified paths plus an approved migration or documented risk acceptance for system-managed remediation. Untrusted scanner, metadata, CVE and task text is escaped or carried as structured JSON data before it reaches the advisor prompt; pipes, newlines, Unicode line separators and instruction-like payloads are not treated as prompt instructions.

## Secrets

- Optional tokens are read from the environment (`GITHUB_TOKEN`) or the `nvd_api_key` setting (stored unencrypted in SQLite — keep it out of shared backups if that matters).
- The `trace serve` startup output contains only the credential-free loopback URL; it does not log the session token. The active token is stored in `api_token` and is not printed. Log redaction covers configured secrets but is not complete for every URL/credential form or raw provider error excerpt (PRIV-03). For scripted access, set `EPHEMORA_API_TOKEN` explicitly and use `X-Ephemora-Token`; see [API.md](API.md).
- Tokens are sent only to their corresponding API host. The AI connection test under Settings → AI (`POST /api/ai/test`) is separate: it only ever sends an API key that was typed into the test request itself — the stored `ai_api_key` is never used by that endpoint — and while the AI is disabled it probes only `https` targets or plain-`http` loopback hosts (127.0.0.1, localhost, ::1), without following redirects. With `ai_enabled=true`, the current policy also permits remote plain HTTP; use HTTPS for remote providers.

## Reporting a vulnerability

Please report security issues privately to the maintainers through the private channel confirmed for the private start; that channel is **to be confirmed**. Do not open a public issue. Include the affected version, a description and, if possible, reproduction steps.
