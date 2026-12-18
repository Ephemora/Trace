<div align="center">

<img src="public/logo.svg" width="88" alt="EPHEMORA TRACE logo"/>

# EPHEMORA TRACE

### Stop guessing which CVEs affect your software.

**Local-first vulnerability intelligence for developers.**  
**Discover. Correlate. Remediate. Verify.**

Local-first · Multi-engine · Live CVE Feed · Verified Remediation · CRA-ready

[![CI](https://github.com/Ephemora/Trace/actions/workflows/ci.yml/badge.svg)](https://github.com/Ephemora/Trace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ephemora/Trace)](https://github.com/Ephemora/Trace/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey)](docs/INSTALL.md)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue)](LICENSE.md)

No mandatory account. No source-code upload by default. Source-available under FSL-1.1-ALv2.

</div>

## What is EPHEMORA TRACE?

EPHEMORA TRACE is a Tauri 2 desktop application (Rust engine + React/TypeScript interface) with a built-in CLI and a loopback HTTP API. Everything is stored in one SQLite database on your machine. No account, no cloud, no telemetry — the only network traffic is the vulnerability intelligence you enable: the public feeds, the registries checked for newer versions and the vulnerability databases the optional scanners download.

- **What it is** — a local-first desktop app, CLI and loopback HTTP API that follows public vulnerability sources, correlates them with the components you ship, and verifies fixes with a rescan.
- **Who it's for** — developers and small security/engineering teams that want an auditable, account-free view of their exposure on their own machine — including the SBOM, VEX and vulnerability-documentation artefacts the EU Cyber Resilience Act expects.
- **What it is not** — not a hosted service, dashboard or autonomous fixer: it has no cloud backend, no telemetry, and never scans or edits your files unless you start it.

## Why EPHEMORA TRACE?

- **Correlation instead of noise.** The live feed is matched against what you actually ship: every finding names the affected component, carries its evidence and explains what it means for you.
- **Proof, not promises.** A fix only counts as *verified* when a fresh rescan confirms it — before/after evidence is recorded automatically.
- **Your machine, your data.** No account, no cloud, no telemetry: one SQLite file you own, an API that binds to `127.0.0.1` only.
- **Multi-engine, one picture.** Optional `syft`, `grype`, `trivy` and `osv-scanner` plus a built-in engine — results are deduplicated into one finding per component × vulnerability.
- **Scriptable end to end.** The same engine behind the UI is exposed via CLI, a loopback HTTP API with SSE and a read-only MCP server.

## Built for the EU Cyber Resilience Act (CRA)

The CRA (Regulation (EU) 2024/2847) makes SBOMs and documented vulnerability handling a legal obligation for manufacturers of products with digital elements: full application starts **11 December 2027**, and the reporting duties for actively exploited vulnerabilities apply since **September 2026** — so the SBOM and remediation documentation work starts now. EPHEMORA TRACE is **CRA-ready tooling**: it produces and maintains exactly those artefacts, locally, in machine-readable form.

| CRA expectation (Annex I) | What EPHEMORA TRACE does |
| --- | --- |
| SBOM in a commonly used, machine-readable format | CycloneDX 1.5 and SPDX exports per project and per scan, including component licenses where known |
| Document relevant vulnerabilities | Correlated findings per component × vulnerability with evidence, severity, EPSS/KEV context and plain-language explanations |
| Disposition with justification (VEX) | CycloneDX 1.5 VEX export with honest analysis states (`exploitable` / `in_triage` / `resolved`), ignore reasons as `analysis.detail` |
| Remediate and document the fix | Previewed lockfile fixes, rescan-**verified** fixes with before/after evidence, scan-to-scan diff (`scan-diff`) |
| Auditability of the vulnerability process | Finding event log with actor origin (`cli`/`api`) and a SHA-256 tamper-evident hash chain (`GET /audit-verify`); reports as HTML, PDF, JSON, CSV |

**Honest limits.** The CRA obliges the *manufacturer* — no tool "complies" on your behalf, and nothing here is a certification. EPHEMORA TRACE produces and organizes the evidence; the compliance assessment, the coordinated-vulnerability-disclosure policy and the CE / technical-documentation process remain yours. And because everything stays in one SQLite file on your machine, exporting an artefact is a deliberate act, not a side effect.

## Demo

A 30-second visual tour — from live feed to verified fix:

| | |
| --- | --- |
| ![Overview — tray state, feed activity and exposure](docs/images/overview.jpg) **Overview** — what needs attention right now | ![Live CVE Feed](docs/images/feed.jpg) **Live CVE Feed** — everything the sources deliver |
| ![My Exposure](docs/images/exposure.jpg) **My Exposure** — what of yours is affected | ![Verified finding](docs/images/finding-verified.jpg) **Verified fix** — before/after scan evidence |
| ![Dependency graph](docs/images/graph.jpg) **Dependency graph** — components, vulnerabilities and edges | ![Reports](docs/images/reports.jpg) **Reports** — HTML, PDF, JSON, CSV |

## Key features

| Area | Detail |
| --- | --- |
| **Live vulnerability feed** | NVD CVE 2.0 (new + updated CVEs), CISA KEV, FIRST EPSS, OSV package advisories, GitHub Security Advisories, NVD vendor advisories, exploit intelligence (CISA VEX / NVD exploit references), patch & version updates. One chronological feed with filters, full-text search, a detail drawer and "what this means for you". |
| **Projects & assets** | Add a local folder, a git repository (cloned/pulled into the local cache), a container image, an SBOM file (CycloneDX JSON, SPDX JSON) — or **this computer** (EN) / *Dieser Rechner* (DE): the software installed on the machine — apps, Homebrew/deb/rpm packages, global npm/Python/Ruby/Cargo tools — collected on demand, with your explicit start. Nothing is built or executed; manifests and lockfiles are read in place. |
| **Inventory & SBOM** | Components with purl, ecosystem, license (where recorded), direct/transitive flag, outdated check against registry metadata, and a recorded SBOM per scan. Export CycloneDX, SPDX, VEX or raw, including component licenses where known. |
| **Dependency graph** | Interactive map of components, vulnerabilities and the edges between them from the SBOM and findings. Affected components and their CVEs are arranged on inner rings; "Affected only" isolates the risky part. |
| **Scanners** | Optional external engines — `syft` (SBOM), `grype`, `osv-scanner`, `trivy` — plus a built-in lockfile advisory engine that works with no external tools. See [docs/SCANNERS.md](docs/SCANNERS.md) for versions, env overrides and progress steps. |
| **Live scan progress** | A scan is never silent: every step — `inventory`, `syft`, `osv`, `grype`, `correlate` — appears live on the project page while the engine broadcasts `scan` events over SSE. The first `grype` run downloads its vulnerability database (several GB); the page shows that hint before the wait, not after. |
| **Correlation** | Findings are created per component × vulnerability, deduplicated across engines, and annotated with the project, fix versions, EPSS, KEV status and a plain-language explanation. Severity is derived from the best available CVSS score (v3.1 → v4.0 → v2). |
| **Remediation** | One-click lockfile fixes for npm, PyPI, Cargo, Go, Composer, .NET, Ruby and Maven (with a preview; other formats get the exact manual command), tasks, priorities, notes, dispositions, and **rescan-verified fixes**: the engine records evidence before and after the change and only marks a finding *verified* when a fresh scan confirms the fix. |
| **AI briefing** | Every finding folds into a compact Markdown brief — **Copy for AI** pastes it into any chat assistant, **Ask AI** sends it to your own model for real-world impact, a remediation plan or a ticket text. Local-first: the brief is built from local data, and nothing is sent unless the AI is enabled and you press Send. |
| **Watchlists** | Keywords, products/vendors, CVE IDs, ecosystems; matches create notifications. Your projects' own components are watched automatically. |
| **Reports** | Self-contained HTML, print-ready PDF, JSON and CSV (findings or feed rows) for exposure, findings, intelligence, remediation or everything — generated locally. |
| **CLI + HTTP API** | The same engine is scriptable: `trace` commands for status, search, scans, fixes, verification, reports, doctor; HTTP API + SSE on `127.0.0.1` for the UI. |

## Screenshots

| | |
| --- | --- |
| ![My Exposure](docs/images/exposure.jpg) **My Exposure** — what of yours is affected, ranked | ![Live CVE Feed](docs/images/feed.jpg) **Live CVE Feed** — everything the sources deliver |
| ![Findings](docs/images/findings.jpg) **Findings** — every correlated hit with fix state | ![Dependency graph](docs/images/graph.jpg) **Dependency graph** — affected components and CVEs |
| ![Finding detail](docs/images/finding.jpg) **Finding** — explanation, evidence, fix, disposition | ![Verified finding](docs/images/finding-verified.jpg) **Verified fix** — before/after scan evidence |
| ![Remediation](docs/images/remediation.jpg) **Remediation** — tasks and verification progress | ![Reports](docs/images/reports.jpg) **Reports** — HTML, PDF, JSON, CSV |
| ![System](docs/images/system.jpg) **System** — engine, sources, scanners, log | ![Settings](docs/images/settings.jpg) **Settings** — notifications, background service, data |
| ![Graph affected only](docs/images/graph-risky.jpg) **Affected only** — isolate the risky part of the graph | ![Dark theme](docs/images/overview-dark.jpg) **Dark theme** — same paper, at night |
| ![SBOM](docs/images/sbom.jpg) **SBOM** — recorded bill of materials per scan | ![Watchlists](docs/images/watchlists.jpg) **Watchlists** — keywords, products, CVEs |

## How it works

1. **Add an asset** — a local folder, a git repository, a container image, an SBOM file, or this computer with its installed software.
2. **Scan** — manifests and lockfiles are read in place; optional external engines run alongside the built-in one; every step appears live on the project page. Exclude patterns per project (e.g. `examples`, `*.spec.js`) take directories or files out of every scan.
3. **Correlate** — findings are created per component × vulnerability, deduplicated across engines and annotated with fix versions, EPSS, KEV status and a plain-language explanation.
4. **Decide & fix** — priorities, tasks, notes, dispositions; one-click lockfile fixes with a preview before anything is written.
5. **Verify** — a rescan confirms the fix; only then does the finding flip to *verified*, with the before/after evidence attached.

Between scans, the engine keeps watching in the background:

```
O  normal — nothing unread        O  new intelligence in the feed        O!  critical hit on one of your assets
```

The tray icon carries the state (macOS template image + title `O` / `O!`), the dock badge shows the unread count, and native notifications fire only when something matters: a new feed item that affects an asset, a critical asset hit, a watchlist match, or a finished scan.

## Installation

Prebuilt desktop bundles are attached to every GitHub release — **Download page:** `website/download.html` (self-contained, auto-detects your OS) or directly on the release page:

- **Releases:** `https://github.com/Ephemora/trace/releases/latest`
- **macOS Apple Silicon:** `EPHEMORA-TRACE_<version>_aarch64.dmg` · **Intel:** `EPHEMORA-TRACE_<version>_x64.dmg` (macOS 10.15+)
- **Windows:** `EPHEMORA-TRACE_<version>_x64-setup.exe` (installer) / `…_x64.msi` (Windows 10+)
- **Linux:** `EPHEMORA-TRACE_<version>_amd64.AppImage` / `…_amd64.deb` (x86_64)

**macOS first launch (unsigned build):** right-click `EPHEMORA TRACE.app` → **Open** → **Open** again, or allow it under *System Settings → Privacy & Security* ("Open Anyway") — needed once, see [docs/INSTALL.md](docs/INSTALL.md).

**Verify:** every release ships `SHA256SUMS.txt` with a SHA-256 checksum per asset.

Releases are produced by [.github/workflows/release.yml](.github/workflows/release.yml) when a `v*` tag is pushed; assets are published only when tests pass on all four platforms.

### Quick start (from source)

Requirements: **Rust 1.77+**, **Node 20+**, and a Tauri 2 toolchain for your OS (see [docs/INSTALL.md](docs/INSTALL.md)). Optional scanners (`syft`, `grype`, `osv-scanner`, `trivy`, `git`) are detected automatically; the built-in engine works without them.

```bash
# 1. install frontend dependencies
npm install

# 2. run the desktop app (starts vite + builds and opens the Tauri shell)
npm run tauri dev

# — or — run the engine + UI without the desktop shell:
npm run api        # terminal 1: engine, HTTP API and feed loop on http://127.0.0.1:47820
npm run dev        # terminal 2: UI on http://127.0.0.1:5178
```

The browser UI needs the engine's session token: `npm run api` prints it at startup, and the UI reads it once from the URL (`http://127.0.0.1:5178/?token=<token>`; it is remembered for the tab). If the API runs on a different port, open the UI with `?api=<port>` — `./scripts/dev.sh` honours `API_PORT` and prints the ready-made link.

Build a distributable bundle with `npm run tauri build` (outputs under `target/release/bundle/`).

On first launch the engine initialises `~/.ephemora-trace/trace.db`, seeds the sources and starts the first backfill. The Overview page tells you what is happening; add your first project under **Assets → Add project**.

The CLI is built alongside:

```bash
cargo build -p ephemora-core --bin trace --release
./target/release/trace status
./target/release/trace doctor
```

## Supported integrations

| Group | Details |
| --- | --- |
| **Scan engines** | Optional external: `syft` (SBOM), `grype`, `trivy`, `osv-scanner` — detected automatically; plus a built-in lockfile advisory engine that needs no external tools. See [docs/SCANNERS.md](docs/SCANNERS.md). |
| **SBOM formats** | Import CycloneDX JSON and SPDX JSON; standalone SBOM files in a project tree (`*.cdx.json`, `*.spdx.json`) are ingested as inventory during scans; export CycloneDX, SPDX, VEX or raw; a recorded SBOM per scan. |
| **Intelligence feeds** | NVD CVE 2.0, CISA KEV, FIRST EPSS, OSV package advisories, GitHub Security Advisories, NVD vendor advisories, exploit intelligence (CISA VEX / NVD exploit references), patch & version updates. |
| **Lockfile fixers** | npm, PyPI, Cargo, Go, Composer, .NET, Ruby, Maven — one-click with preview; other formats get the exact manual command. |
| **AI assistants** | Any OpenAI-compatible endpoint — local (Ollama, LM Studio, llama.cpp, vLLM) or cloud (OpenAI, Groq, …); plus a built-in read-only MCP server. |
| **Automation** | `trace` CLI, HTTP API + SSE on `127.0.0.1`, tray/dock integration, SHA-256-verified release bundles. |

## Using AI assistants

Every finding folds into a compact Markdown brief — the finding, its component, the vulnerability, the recorded evidence and the remediation task, framed as an LLM task. Two ways to use it: **Copy for AI** on the finding page puts the brief on your clipboard for any chat assistant you already use, and **Ask AI** sends it to a model directly (presets for real-world impact, a remediation plan or a ticket text, plus your own prompt).

Setup, once, under **Settings → AI assistant** (pick a provider preset, press **Test connection** to list the models the server offers, pick one, enable):

```bash
# 1. run a local model server, e.g. Ollama
brew install ollama
ollama serve &            # OpenAI-compatible endpoint: http://127.0.0.1:11434/v1
ollama pull llama3.2

# 2. in EPHEMORA TRACE: Settings → AI assistant → preset "Ollama",
#    Test connection → choose the model from the list → enable
```

Any OpenAI-compatible endpoint works — local (Ollama, LM Studio, llama.cpp server, vLLM, also on another machine in your network, e.g. a GPU box over Tailscale: `http://<host>:8000/v1`) or cloud (OpenAI, Groq, … with an API key). The base URL can be entered with or without the `/v1` suffix; TRACE detects the correct path automatically. **Nothing leaves the machine unless `ai_enabled` is on and you press Send on a finding** — every request is manual. With a cloud provider the brief reaches that provider, with a local one it never leaves `127.0.0.1`. The CLI mirrors both paths: `trace finding aipack <id>` prints the brief, `trace finding advise <id> --prompt impact` asks the configured model.

### Connect an external AI via MCP

TRACE ships a built-in **Model Context Protocol** server, so MCP-capable assistants (Claude Desktop, IDEs, agents) can query your local database read-only — no copy-pasting, no cloud:

```bash
trace mcp              # JSON-RPC over stdio, read-only, uses the default database
```

Tools exposed: `list_projects`, `list_findings` (filter by project/severity/status/KEV), `get_finding`, `search_advisories`. Example client configuration (Claude Desktop `claude_desktop_config.json`):

```json
{ "mcpServers": { "ephemora-trace": { "command": "/usr/local/bin/trace", "args": ["mcp"] } } }
```

The server only ever reads the database file it was opened with — no network listener, no scans, no writes.

## Privacy & local-first

- **Local only.** The API binds to `127.0.0.1` only, the UI never talks to anything else, and all data lives in one SQLite file (`~/.ephemora-trace/trace.db`, override with `EPHEMORA_DATA_DIR` or `--db`). See [docs/SECURITY.md](docs/SECURITY.md) and [SECURITY.md](SECURITY.md).
- **Read-only scanning of your code.** Manifests and lockfiles are parsed; nothing is built or executed except optional scanners and `git`/docker on the projects you explicitly add.
- **Scans are explicit.** Nothing scans on its own: every scan starts because you started it (project page, Add-project dialog, CLI). Automatic rescans are off by default and only run if you opt in under Settings → Automatic rescans.
- **Fixes are explicit.** Lockfile edits happen only when you press *Apply* / `--apply`; the engine shows a preview and records before/after evidence.
- **No secrets in the repo.** Optional environment variables: `GITHUB_TOKEN` (lifts the GitHub advisories rate limit), the `nvd_api_key` setting under Settings → Data (lifts the NVD rate limit), `EPHEMORA_DATA_DIR`, `EPHEMORA_<ENGINE>_PATH`.

## Remediation & verification

- **Fix with one click.** For npm, PyPI, Cargo, Go, Composer, .NET, Ruby and Maven: open the finding, preview the proposed lockfile change, apply. Other formats get the exact command to run manually.
- **Work it like tasks.** Every finding can carry a task, a priority, notes and a disposition.
- **Verify, don't hope.** The engine records evidence before and after the change and reruns the scan — only a clean rescan marks the finding *verified*.

```bash
trace component fix <id> --apply    # smallest lockfile fix that upgrades past the vulnerable range
trace finding verify <id>           # rescan and report whether the fix is verified
```

## Platform support

| Platform | Bundles | Notes |
| --- | --- | --- |
| **macOS** | `aarch64.dmg` · `x64.dmg` | macOS 10.15+; tray state + dock badge; unsigned build → right-click → Open (once), see [docs/INSTALL.md](docs/INSTALL.md) |
| **Windows** | `x64-setup.exe` · `x64.msi` | Windows 10+ |
| **Linux** | `amd64.AppImage` · `amd64.deb` | x86_64 |
| **From source** | `npm run tauri build` | builds for your current OS; release bundles for all four platforms come from the release workflow |

## License

Source-available under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE.md) (FSL-1.1-ALv2) — © 2026 Michael Soppa.

FSL-1.1-ALv2 is **not an OSI-approved open-source license**. Each version becomes available under the Apache License 2.0 two years after its release date. Bundled third-party components and font licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); the project name and logo are governed by [TRADEMARK.md](TRADEMARK.md).

## Security, support & contact

- **Security** — see [SECURITY.md](SECURITY.md) for the data/network model and supported versions. Please report vulnerabilities privately via GitHub's **Report a vulnerability** (Security tab of this repository) instead of a public issue.
- **Bugs & feature requests** — open a [GitHub issue](https://github.com/Ephemora/Trace/issues).
- **Trademark** — the project name and logo are governed by [TRADEMARK.md](TRADEMARK.md).

## CLI at a glance

```text
trace status                          tray state, next source sync / scan, resource use
trace doctor                          check the installation for problems (exit 2 on errors)
trace init                            database and installation information
trace serve --addr 127.0.0.1:47820    run the engine + HTTP API in the foreground
trace feed sync cisa_kev              pull the CISA KEV catalogue (works on a fresh database)
trace feed list --since 24h           live feed (also: sync, read, show, sources)
trace vuln search "vite"              search CVEs / advisories; vuln show CVE-2021-44228 (after a KEV sync)
trace project add "Storefront" --path ~/code/storefront --scan
trace project scan <id>               rescan a project (inventory + findings + verification)
trace project graph <id>              dependency graph as JSON
trace project sbom <id> --format cyclonedx --output sbom.json
trace finding list --status open      findings (filters: project, severity, kev, q)
trace finding verify <id>             rescan and report whether the fix is verified
trace component fix <id> --apply      update the lockfile to the smallest fix that upgrades the installed version
trace task list | create | status | remove    remediation tasks
trace watch list | add                watchlists
trace report --scope full --format pdf -o report.pdf
trace exposure                        your exposure summary
trace tools                           which scanners are available
trace settings list | get | set       engine preferences
```

Full command reference: [docs/CLI.md](docs/CLI.md). The HTTP API every UI action uses is documented in [docs/API.md](docs/API.md).

## Development

```bash
npm run build                      # tsc --noEmit + vite build
cargo test -p ephemora-core --lib  # unit tests
cargo check -p ephemora-trace      # desktop shell
./scripts/smoke.sh                 # API + CLI smoke test against a fresh throwaway database
./scripts/dev.sh                   # engine API + Vite UI together
./scripts/build.sh [--desktop]     # release CLI, web UI, optional app bundle
```

The `examples/` folder contains a deliberately outdated npm project (`examples/sample-app`) and a CycloneDX SBOM (`examples/sample-sbom.cdx.json`) for trying imports, scans and fixes without touching a real project — see [examples/README.md](examples/README.md). CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the unit tests, the smoke test, the frontend build and a desktop-shell check.

Contributions follow the architecture notes in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Design tokens and UI conventions are described in [docs/DESIGN.md](docs/DESIGN.md).
