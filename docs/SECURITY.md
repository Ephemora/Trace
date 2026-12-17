# Security model and privacy

EPHEMORA TRACE is built around one rule: **your software inventory never leaves the machine.** Everything else — feeds, scanning, correlation, evidence, reports — is designed so that the only outbound network requests are the public vulnerability sources you enable and the registries used for version checks.

## What leaves the machine

Outbound requests are made only by feed adapters and optional scanners:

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
| Your configured AI endpoint (`ai_base_url`) | Only when you explicitly send a finding (**Ask AI** / `trace finding advise`); **Copy for AI** touches only the clipboard | The finding's AI pack (finding, component, vulnerability, evidence, task) as the system prompt plus your question; optional `Authorization: Bearer` header with `ai_api_key` |

There is **no** telemetry, crash reporting, account system or analytics, and the UI makes no requests except to the local engine.

If you operate in an air-gapped or restricted network, disable individual sources in **System → Sources** (or `PATCH /api/sources/{id}` `{"enabled": false}`), set `osv_offline`, `grype_auto_update=false`, `patch_updates`/outdated check off, and use the built-in engine with imported SBOMs or local advisory data.

## What is stored and where

Everything is in one SQLite database `~/.ephemora-trace/trace.db` (override `EPHEMORA_DATA_DIR`):

- feed items, CVEs, advisories, watchlists, notifications
- projects (name, local path or git/image reference), components (inventory), SBOMs (raw scanner output per scan)
- findings, finding events, notes, evidence (component versions and matched identifiers before/after)
- remediation tasks, activity log, settings

The cache folder `~/.ephemora-trace/cache/` holds raw scanner outputs (SBOMs) and cloned git repositories. Deleting the data directory removes everything; there is no other state. The database contains paths and package names of your projects — protect it like any other local work file (it inherits your user account's file permissions; consider full-disk encryption).

## Local network surface

- The HTTP API listens on **`127.0.0.1` only**. The desktop app picks a random free port per launch and passes it to its own webview; `trace serve` defaults to `127.0.0.1:47820`.
- The API requires a **session token**: `X-Ephemora-Token: <token>` on every request (SSE and downloads accept `?token=…` instead). The desktop app generates a random per-launch token and injects it into its webview; `trace serve` generates one per process (override with `EPHEMORA_API_TOKEN`), prints it at startup and stores it as the `api_token` setting. Requests without a valid token get `401`; cross-origin requests from an origin outside the allowlist (the Tauri webview and the loopback dev servers on ports 5178/47820) get `403`. The browser UI reads the token once from the `?token=…` URL the server prints and keeps it in `sessionStorage`. A local process that knows the token — it appears in the server output and in the `api_token` setting — can still call the API while `trace serve` is running. For that reason:
  - prefer the desktop app (random port, token injected automatically, loopback CSP in the webview) for day-to-day use;
  - run `trace serve` only while you need it, and never bind it to a non-loopback address (`--addr 0.0.0.0:…` exposes the API beyond your machine).
- Tauri capabilities are minimal (`core:default`, window show/hide/focus/drag, dialog, opener, notification, autostart). The webview CSP restricts connections to `self` and loopback.

## Scanning safety

- Manifests, lockfiles and SBOMs are **parsed, never executed**. No build scripts, hooks or package managers run during a scan.
- The project folder is read in place. Directory walking skips `node_modules`, `.git`, `vendor`, `target`, `dist`, `build`, virtualenvs and similar, stops at depth 5 and 400 manifest files, and **never follows symbolic links** — a link pointing at a directory or manifest outside the project folder is skipped, so content of other projects is neither inventoried nor offered to the fixers.
- External scanners are invoked as child processes with absolute arguments and a timeout (`scanner_timeout_seconds`). Container images are inspected through docker/podman/skopeo/syft/trivy — the tool's normal behaviour applies.
- Git projects are cloned with `--depth 1` into the cache; updates are fast-forward pulls. Adding a git URL means you trust that host's content as input data for parsing.

## Remediation safety

- Lockfile edits happen **only** on explicit action (`Apply` in the UI / `apply: true` on `POST /components/{id}/fix`, `trace component fix --apply`) and **only inside the project's local folder**. Git projects cloned into the cache and container images are never modified; the user gets the manual command instead.
- Fixers edit the specific package entry in `package-lock.json`/`npm-shrinkwrap.json`, `requirements.txt`, `Cargo.lock`, `go.mod`, `composer.lock`, `packages.lock.json`, `Gemfile.lock` and `pom.xml`, skip files they cannot edit safely (yarn/pnpm/poetry/Pipfile locks, `package.json` ranges, `*.csproj`, Gradle) and the CLI prints the manual command for those.
- Every fix is bounded to the canonical project folder: the walk never follows symlinks, and before each write the target is re-resolved against the canonical project root — a lockfile that is itself a symlink or resolves outside the project folder is reported as skipped and left untouched.
- The preview (`apply` omitted / `Apply` unchecked / "Prepare the update") writes nothing — it shows exactly which files *would* change, the command and the manual hints. A client-supplied `version` must be a semantic version and a real upgrade over the installed one; downgrades and free text are rejected.
- Every fix is followed by a rescan; a finding is marked **verified** only when the evidence shows the component version at or above the fixed version and the identifier no longer matched in the after-scan. A rescan that finds the vulnerability still present records a verification failure event and reopens the finding.

## AI assistants

The AI brief (**Copy for AI** on the finding page, `trace finding aipack`) is assembled from local data only and copied to the clipboard — it never sends anything. A request to a model happens only when you explicitly send one (**Ask AI** on the finding page, `trace finding advise`, `POST /findings/{id}/ai-advise`), and only when the AI is enabled (`ai_enabled`, off by default — otherwise the API answers `400` and nothing leaves the machine). The finding pack then goes out as the system prompt to the OpenAI-compatible endpoint configured under Settings → AI (`ai_base_url`, default the local Ollama at `http://127.0.0.1:11434`). A cloud provider works too — in that case the pack and your question reach that provider, so choose the endpoint accordingly. The optional `ai_api_key` is sent only as a Bearer header to that endpoint, is masked in the UI, `GET /api/settings` and `trace settings get`/`list`/`set`, and never appears in logs or error messages.

## Secrets

- Optional tokens are read from the environment (`GITHUB_TOKEN`) or the `nvd_api_key` setting (stored unencrypted in SQLite — keep it out of shared backups if that matters).
- Tokens are never sent anywhere except their corresponding API host, and never logged (the activity log records error messages, not headers). The one exception is the AI assistant: when you explicitly send a finding, the configured `ai_api_key` is sent as a Bearer header to the configured AI endpoint (`ai_base_url`), so point it only at servers you trust. The connection test under Settings → AI (`POST /ai/test`) is separate: it only ever sends an API key that was typed into the test request itself — the stored `ai_api_key` is never used by that endpoint — and while the AI is disabled it probes only `https` targets or plain-`http` loopback hosts (127.0.0.1, localhost, ::1), without following redirects.

## Reporting a vulnerability

Please report security issues privately to the maintainers (e.g. a GitHub security advisory on the repository) rather than opening a public issue. Include the affected version, a description and, if possible, reproduction steps.
