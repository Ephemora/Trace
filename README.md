<div align="center">

<img src="public/logo.svg" width="88" alt="TRACE by Ephemora logo"/>

# TRACE by Ephemora

### Stop guessing which CVEs affect your software.

**Local-first vulnerability intelligence for developers.**  
**Discover. Correlate. Remediate. Verify.**

**Public beta · `0.1.1-beta.1`**

[License: FSL-1.1-ALv2](LICENSE.md) · [Installation](docs/INSTALL.md) · [Security](docs/SECURITY.md) · [Product Hunt](https://www.producthunt.com/posts/trace-by-ephemora)

> **Beta status:** TRACE by Ephemora is currently a **public beta**. The source repository is public and the current source version is `0.1.1-beta.1`. This is not a stable release. The `v0.1.1-beta.1` prerelease is the beta download channel; prebuilt bundles are distributed separately from source builds. See [docs/INSTALL.md](docs/INSTALL.md) for download, source and bundle instructions.

> **Know which vulnerabilities affect your projects — and verify fixes locally.**
>
> Add a project, scan your software, prioritize findings, and confirm fixes with a rescan. Your project data stays on your device.

## Purpose

TRACE by Ephemora is a local-first desktop application, CLI and loopback HTTP API for understanding and remediating vulnerabilities in software you control. It combines project inventories and SBOMs with vulnerability intelligence and optional scanners, then records evidence for fixes and verification.

- **For developers and security/engineering teams** that want an auditable view of their exposure on their own machines.
- **Local by default:** project data is stored in SQLite on your machine, with local browser/desktop preferences alongside it.
- **Not a hosted service:** there is no mandatory account or telemetry, and no autonomous fixer. Scans and fixes start explicitly by default; scheduled rescans run only when you enable them.

## Features

| Area | What the beta provides |
| --- | --- |
| **Projects and inventory** | Add a local folder, a git repository, a container image, a CycloneDX/SPDX SBOM, or **This computer** for an on-demand installed-software inventory. Manifests and lockfiles are read in place. |
| **Vulnerability feed and correlation** | NVD CVE 2.0, CISA KEV, FIRST EPSS, OSV, GitHub Security Advisories, vendor advisories, exploit intelligence and patch/version updates are correlated into deduplicated findings per component and vulnerability. |
| **Scanners and SBOMs** | A built-in inventory/advisory engine works without external tools. Optional `syft`, `grype`, `osv-scanner` and `trivy` engines add coverage. SBOMs can be imported, recorded and exported as CycloneDX, SPDX, VEX or raw data. |
| **Remediation and verification** | Preview supported lockfile fixes, apply them explicitly, and run a rescan to record before/after evidence. A finding is marked verified only when the rescan confirms the fix. |
| **Reports and audit** | Generate HTML, PDF, JSON and CSV reports locally. Finding events can form a SHA-256 hash chain; `GET /api/projects/{id}/audit-verify` verifies the chain. |
| **Graph, watchlists and notifications** | Explore the dependency graph, watch keywords/products/CVEs/ecosystems, and receive tray, dock and native notifications for relevant events. |
| **AI and MCP** | Create a local AI brief with **Copy for AI**, or explicitly send it to a configured OpenAI-compatible endpoint. A read-only MCP server can query an existing local database over stdio. |
| **CLI and local API** | Use the `trace` CLI or the authenticated loopback HTTP API with SSE for the desktop/browser UI. |

Detailed behavior is documented in [docs/SCANNERS.md](docs/SCANNERS.md), [docs/CLI.md](docs/CLI.md) and [docs/API.md](docs/API.md).

## Screenshots

*Current beta UI (`0.1.1-beta.1`) with local demo data, in both color themes.*

### Light

| | |
| --- | --- |
| ![Overview — light theme](docs/images/overview.jpg) **Overview** — current exposure and feed activity | ![Live CVE Feed — light theme](docs/images/feed.jpg) **Live CVE Feed** — incoming vulnerability intelligence |
| ![My Exposure — light theme](docs/images/exposure.jpg) **My Exposure** — affected components | ![Verified finding — light theme](docs/images/finding-verified.jpg) **Verified fix** — before/after evidence |
| ![Dependency graph — light theme](docs/images/graph.jpg) **Dependency graph** — components and vulnerabilities | ![Reports — light theme](docs/images/reports.jpg) **Reports** — HTML, PDF, JSON and CSV |

### Dark

| | |
| --- | --- |
| ![Overview — dark theme](docs/images/overview-dark.jpg) **Overview** — current exposure and feed activity | ![Live CVE Feed — dark theme](docs/images/feed-dark.jpg) **Live CVE Feed** — incoming vulnerability intelligence |
| ![My Exposure — dark theme](docs/images/exposure-dark.jpg) **My Exposure** — affected components | ![Verified finding — dark theme](docs/images/finding-verified-dark.jpg) **Verified fix** — before/after evidence |
| ![Dependency graph — dark theme](docs/images/graph-dark.jpg) **Dependency graph** — components and vulnerabilities | ![Reports — dark theme](docs/images/reports-dark.jpg) **Reports** — HTML, PDF, JSON and CSV |

## How it works

1. **Add an asset** — a local folder, git repository, container image, SBOM file or this computer.
2. **Scan** — the built-in engine reads supported manifests/lockfiles; optional external engines can add coverage. Project exclude patterns can keep examples and test fixtures out of scans.
3. **Correlate** — inventory and advisory matches become deduplicated findings with severity, EPSS/KEV context and explanations.
4. **Decide and fix** — prioritize findings, create tasks, preview a lockfile change and apply it explicitly when appropriate.
5. **Verify and report** — run a rescan to confirm the fix, then export SBOM, VEX, audit or report artefacts as needed.

## Prerequisites

| Requirement | Beta expectation |
| --- | --- |
| **Rust** | **1.94+** — candidate MSRV for desktop/workspace |
| **Node.js** | **22.12+** with npm |
| **Tauri 2** | Platform prerequisites for your OS; see [docs/INSTALL.md](docs/INSTALL.md) |
| **Optional scanners** | `syft`, `grype`, `osv-scanner`, `trivy`; `git` and container tools for git/image projects |

Source builds target macOS, Windows and Linux. The built-in engine works without external scanners; optional tools are detected automatically and can be configured through their environment overrides.

## Installation and quickstart

### Beta distribution

Download the [`v0.1.1-beta.1` prerelease](https://github.com/Ephemora/Trace/releases/tag/v0.1.1-beta.1) and choose the bundle for your platform. Verify the downloaded asset against `SHA256SUMS.txt` before opening it. For bundle names, checksum verification and platform notes, see [docs/INSTALL.md](docs/INSTALL.md).

**macOS beta:** the prerelease bundles are unsigned/ad-hoc and are not notarized. Gatekeeper may ask for explicit approval when you open one. Only open downloads you trust; if macOS offers **Open Anyway** under *System Settings → Privacy & Security*, use it only for this trusted beta download. Stable releases require codesign, notarization, stapling and Gatekeeper checks.

### From source

Clone the public repository or copy the source, then run from its root:

```bash
npm install

# Desktop app (starts Vite and the Tauri shell)
npm run tauri dev
```

Alternatively, run the engine and browser UI without the desktop shell. For API authentication, set `EPHEMORA_API_TOKEN` to a known local-only development value in the API process environment:

```bash
# Terminal 1 — choose a local-only development token and start the API
export EPHEMORA_API_TOKEN='<local-only-development-secret>'
npm run api     # engine and HTTP API on http://127.0.0.1:47820

# Terminal 2 — start the Vite UI
npm run dev     # Vite UI on http://127.0.0.1:5178
```

`npm run api`/`trace serve` uses this value but does not print it or a token-bearing URL. There is no automatic browser token handoff. The desktop app is separate: it injects its per-launch token into the webview initialization script. Use the desktop app for automatic injection or header-based API clients for scripted access.

Legacy `?token=`/`sessionStorage`/SSE query-token handling is an open beta compatibility/security gate, not a recommended flow. Do not put tokens in logs or URLs; API clients should use `X-Ephemora-Token` (see [docs/API.md](docs/API.md)). For `./scripts/dev.sh`, export the same variable first; it starts both processes, uses the configured token for its API readiness check, and does not print a token or create a token URL.

Build the CLI and check the installation:

```bash
cargo build -p ephemora-core --bin trace --release
./target/release/trace init
./target/release/trace status
./target/release/trace doctor
```

On first launch, the engine initializes `~/.ephemora-trace/trace.db`, seeds the sources and starts the first backfill. Add a project under **Assets → Add project**, or use the CLI:

```bash
trace project add "Storefront" --path ~/code/storefront --scan
trace finding list --status open
```

## Connect your AI (MCP)

`trace mcp` exposes the local database as a read-only MCP server over stdio, so any MCP-capable AI client can query projects, findings and advisories without a network listener. The desktop bundles do not ship the CLI: prebuilt users take the `trace` CLI from the `EPHEMORA-TRACE_CLI_*` release asset for their platform, or build it from source. Point your client at the binary, for example:

```json
{
  "mcpServers": {
    "trace": {
      "command": "trace",
      "args": ["mcp"]
    }
  }
}
```

No further configuration is needed: the server opens the same database as the app (`~/.ephemora-trace/trace.db`, overridable with `EPHEMORA_DATA_DIR` or `EPHEMORA_DB`) in read-only mode. Full tool list and startup guarantees: [docs/CLI.md](docs/CLI.md#mcp-server-ai-assistants).

## Configuration

Settings are stored in the SQLite `settings` table and can be edited in **Settings** or with `trace settings set <key> <value>`. The complete list is in [docs/INSTALL.md](docs/INSTALL.md).

| Setting | Default | Purpose |
| --- | --- | --- |
| `auto_scans` | `false` | Scheduled rescans are off; explicitly started scans still run on request. |
| `service_paused` | `false` | Pause source syncs and scheduled scans. |
| `outdated_check_enabled` | `false` | Check registry metadata for newer component versions only when enabled. |
| `update_manifest_url` | unset | Update manifest URL, fetched through the authenticated local `/api/update-check` proxy. |
| `engines` | all optional engines enabled | Scanner toggles using the canonical keys `syft`, `osv`, `grype` and `trivy`. |
| `ai_enabled` | `false` | AI assistant off by default; no AI request is sent while disabled. |
| `ai_base_url` | `http://127.0.0.1:11434/v1` | OpenAI-compatible chat endpoint, such as a local Ollama server. |
| `ai_model` | unset | Model name required when AI is enabled. |

Relevant environment variables include `EPHEMORA_DATA_DIR`, `EPHEMORA_DB`, `EPHEMORA_API_TOKEN`, `GITHUB_TOKEN` and `EPHEMORA_<ENGINE>_PATH` for explicit scanner binaries. `EPHEMORA_API_TOKEN` can pin a known local development token for `trace serve`; it is not printed. A custom database path does not move the central data directory or cache; see [docs/INSTALL.md](docs/INSTALL.md).

## Privacy and security

- **Local data:** the default database is `~/.ephemora-trace/trace.db`; the cache is `~/.ephemora-trace/cache/`. Override the base directory with `EPHEMORA_DATA_DIR`, or select a database with `EPHEMORA_DB`/`--db`.
- **Local preferences:** theme, language, onboarding and update preferences remain in local browser/desktop storage; they are not account state.
- **Loopback API:** the desktop API uses a `127.0.0.1` listener, injects its per-launch token into the webview and rejects non-loopback addresses through `trace serve --addr`. For `trace serve`, `EPHEMORA_API_TOKEN` can provide a known local development token; no token is printed and there is no automatic browser handoff. Legacy `?token=`/`sessionStorage`/SSE handling is an open beta compatibility/security gate, not a recommended flow; use header authentication for API clients.
- **Explicit actions:** manifests and lockfiles are parsed, not executed. Scans start explicitly by default, and lockfile edits require preview plus **Apply**/`--apply`.
- **Network egress:** enabled sources, registries, scanner databases, AI endpoint and update host can receive package names/versions. Review [docs/SECURITY.md](docs/SECURITY.md) before enabling sources.
- **AI is opt-in:** **Copy for AI** only copies the brief to the clipboard. **Ask AI** or `trace finding advise` sends it only after explicit action with AI enabled; a cloud provider receives the finding pack and your question.
- **MCP is read-only:** `trace mcp` opens an existing database read-only and has no network listener. Run `trace init` first when setup is needed.
- **Protect the database:** it contains project paths and package names. The `nvd_api_key` setting is stored unencrypted in SQLite; keep backups and shared copies secure.

## CLI at a glance

```text
trace status                              tray state, sync/scan state and resource use
trace doctor                              check the installation (exit 2 on errors)
trace init                                initialize database and installation information
trace serve --addr 127.0.0.1:47820        run the engine and HTTP API
trace feed sync cisa_kev                  pull the CISA KEV catalogue
trace feed list --since 24h               list recent feed entries
trace vuln search "vite"                  search CVEs/advisories
trace project add "Storefront" --path ~/code/storefront --scan
trace project scan <id>                   rescan a project
trace finding list --status open          list open findings
trace component fix <id> --apply          apply the smallest applicable lockfile fix
trace finding verify <id>                 rescan and report verification evidence
trace report --scope full --format pdf -o report.pdf
trace settings list                       list engine preferences
```

The full command reference is in [docs/CLI.md](docs/CLI.md); the local HTTP API is documented in [docs/API.md](docs/API.md).

## Development and tests

Run the relevant checks for your changes:

```bash
npm install
npm run build                         # TypeScript check + Vite build
npm test                              # frontend unit tests
cargo test -p ephemora-core --lib     # engine library tests
cargo check -p ephemora-trace         # desktop shell check
./scripts/smoke.sh                    # API + CLI smoke test on a throwaway database
python3 -B scripts/check_docs_links.py
python3 -B scripts/check_version_sync.py
python3 -B scripts/check_product_sync.py --strict-ui
```

Optional end-to-end tests require Playwright/Chromium and free ports `47820` and `5178`:

```bash
npm run test:e2e
```

For a combined development environment, export `EPHEMORA_API_TOKEN` to a local-only value and use `./scripts/dev.sh`; it does not print a token or create a token URL. `./scripts/build.sh [--desktop]` builds the CLI/web UI and optionally the app bundle. These are local development commands; they do not constitute a release validation.

The `examples/` folder contains a deliberately outdated npm project and a CycloneDX SBOM for trying imports, scans and fixes without touching a real project — see [examples/README.md](examples/README.md). Architecture and UI conventions are described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DESIGN.md](docs/DESIGN.md). Contribution guidelines are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Known beta limitations

- **Beta distribution:** prebuilt downloads are provided through the `v0.1.1-beta.1` prerelease; automatic update channels are maintained separately. No stable release is claimed.
- **macOS beta signing:** prerelease macOS bundles are unsigned/ad-hoc and not notarized, so Gatekeeper may require explicit approval. Stable releases retain the signed and notarized release path.
- **Coverage depends on setup:** external scanners are optional, and feed results depend on enabled sources and network access. The first `grype` run can download a large vulnerability database and take considerable time; partial scans are reported explicitly.
- **Evidence is not exploitability proof:** inventory, reachability and other metadata can be incomplete. Unknown values remain unknown, and a finding does not by itself prove that a vulnerability is exploitable.
- **Remediation is bounded:** only supported lockfiles inside the local project folder are edited, after preview and explicit apply. Other formats need the documented manual command. Applying a fix does not automatically verify it; run a rescan afterwards.
- **AI has a trust boundary:** AI is disabled by default. A cloud endpoint receives the finding pack and question when you explicitly use **Ask AI** or `trace finding advise`; use a local endpoint if the brief must remain local.
- **No stable support commitment:** stable signing/notarization evidence and stable support are not claimed. The unsigned macOS limitation above applies to prerelease downloads.

## License, trademark and support

TRACE by Ephemora is source-available under the [Functional Source License 1.1, ALv2 Future License](LICENSE.md) (FSL-1.1-ALv2). It is **not an OSI-approved open-source license**; each version becomes available under Apache License 2.0 two years after its release date.

Bundled third-party components and font licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The project name and logo are governed by [TRADEMARK.md](TRADEMARK.md).

For security information and supported versions, see [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md). The private vulnerability-reporting channel is **to be confirmed**; do not use public issues for security reports. Support and project questions are collected through [SUPPORT.md](SUPPORT.md), whose private channel is also to be confirmed.
