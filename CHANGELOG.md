# Changelog

All notable changes to EPHEMORA TRACE are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Scanner: per-project **exclude patterns** scope every scan of a project — directories/files (e.g. `examples`, `examples/**`, `*.spec.js`) are taken out of manifest discovery, standalone-SBOM ingestion, the Cargo direct-flag walk and the Syft catalog, so example apps and test fixtures no longer distort a project's findings. Set in the UI (Edit project), `PATCH /projects/{id}` or the CLI (`trace project add --exclude …`, `trace project exclude <id> --set/--clear`); max 64 patterns of 200 chars, normalized and validated. Components under a newly excluded path vanish on the next rescan; removing the patterns restores them.
- Scanner: standalone SBOM files in a project tree are ingested as inventory during local/git scans — CycloneDX (`*.cdx.json`) and SPDX (`*.spdx.json`) JSON up to 10 MB per file, content-validated (never trusted by extension), symlink-safe. Components merge into the inventory by ecosystem+name+version: existing lockfile components are kept (missing purl/license/cpe enriched), new ones are recorded with `direct=0` and `found_by` "CycloneDX SBOM"/"SPDX SBOM" and are vulnerability-matched like lockfile components via the generated SBOM (OSV-Scanner/Grype).
- Findings record advisory aliases (JSON `aliases` column, filled from grype `relatedVulnerabilities` and OSV record aliases); CLI and UI show the canonical id (CVE preferred, otherwise GHSA/RUSTSEC) with the other ids secondary, and an `unknown` severity is presented as "Informational" (stored value unchanged).

### Fixed

- Asset page: the project detail API pages through the whole inventory, so projects with more than 500 components show the real count and the full list instead of a silently truncated page (found by the product self-scan test).

- Cross-engine dedup policy is now explicit and tested: matches merge only on identical asserted advisory identity per component; shared CVE aliases alone never merge different advisories (regression-tested on the path-to-regexp GHSA-37ch / CVE-2026-4867 case).
- Scanner: npm package scopes are preserved in lockfile parsing.
- Scanner: the manifest allowlist is case-normalized so Cargo, Pipfile and Gemfile lockfiles are recognized.
- Scanner: direct/transitive flags are only refined for ecosystems with dependency-graph coverage.
- Scanner: Cargo.lock dependency edges resolve to the locked crate versions, and Cargo.toml semver ranges are no longer recorded as pinned versions.
- Scanner: Cargo components are now correctly reported as direct when any manifest in the project declares them (dependencies, dev-, build- and target-specific tables); when a crate is locked in several versions, only the version the project depends on is marked. Previously only direct dependencies that no other crate also depended on were flagged.

### Changed

- Dependencies (own release): vite 5.4.21 → 6.4.6 (fixes GHSA-p4f5-76q4-ffq7 / CVE-2026-140097 critical dev-server RCE plus 8 further vite/launch-editor advisories, and bundles esbuild ≥ 0.25 fixing GHSA-67mh-4wv8-2f99), rusqlite 0.32 → 0.41 (bundles libsqlite3-sys 0.39.1 with SQLite 3.54.1, fixing RUSTSEC-2026-0459 / CVE-2026-119375 uninitialized page-cache memory disclosure).

### Security

- Manifest walk and lockfile fixes are now bounded to the project folder (audit M-01): the manifest walk never follows symbolic links, the project root is canonicalized before fixing, and every fix write re-verifies that the target resolves inside the canonical project folder — a symlinked or outside-project lockfile is reported as skipped and never read or written.
- `POST /components/{id}/fix` gained a real preview/apply gate (audit M-02): without `apply: true` nothing is written and the response lists the files that would change, the command and manual hints (`dry_run: true`, `applied: false`); a client-supplied `version` must parse as a semantic version and be a real upgrade over the installed version (downgrades and free text are rejected with 400); without `version` the smallest recorded fix version that upgrades the installed one is used (CLI parity). The UI's "Prepare the update" is now a preview with an explicit Apply step.
- `POST /ai/test` no longer forwards the stored `ai_api_key` (audit M-03): only an API key supplied in the request body is sent as Bearer, the target URL is restricted to https or plain-http loopback (127.0.0.1/localhost/::1) unless `ai_enabled` is set, and the probe client no longer follows redirects. The Settings → AI connection test now sends the currently entered key.

## [0.1.0] - 2026-12-17

Initial public release.

### Fixed

- Feed scheduling: the per-source intervals (Feed → Sources) are honoured again. Timer gating used to read the `engine_timers` table's stored `interval_minutes` — which defaults to 60 for every row — so every configured interval was silently overridden and all sources polled on the same 60-minute cadence.
- Source backoff: sources answering with HTTP 429/403 now back off exponentially (2× per consecutive hit, capped at 16×) instead of retrying on the same cadence, and no source is ever auto-polled more often than every 5 minutes.
- Monitoring visibility: the first failure of a source now raises a "Source failing · …" notification (with the error and a backoff hint) and its recovery raises "Source back · …" — a rate-limited or dead source no longer looks identical to a quiet feed.

### Added

- Background-service choice in the first-run tour (Settings → Background stays the place to change it later): start at login, only while the app is open, or decide later.
- GitHub token setting (Settings → Data) for the GitHub Security Advisories source, lifting the anonymous 60-requests/hour limit; the CLI masks it like other secret settings.

### Added

- Local-first desktop app (Tauri 2, React/TypeScript UI) with a bundled Rust engine, a SQLite database and no account or telemetry.
- Live vulnerability feed: NVD CVE 2.0, CISA KEV, FIRST EPSS, OSV, GitHub Security Advisories, NVD vendor advisories, exploit intelligence and patch/version updates in one chronological feed.
- Projects and assets: local folders, git repositories, container images, SBOM files (CycloneDX JSON, SPDX JSON) and the software installed on this computer.
- Inventory with purl, ecosystem and direct/transitive flags, outdated-component checks and SBOM export (CycloneDX, SPDX, VEX, raw).
- Interactive dependency graph of projects, components, vulnerabilities and findings, with an "affected only" filter.
- Scanners: optional external `syft`, `grype`, `osv-scanner` and `trivy`, plus a built-in lockfile advisory engine.
- Correlation and findings: deduplication across engines, severity from CVSS (v3.1 → v4.0 → v2), EPSS, KEV status, plain-language explanations and "what this means for you".
- Remediation: tasks, dispositions, notes, one-click lockfile fixes for npm, PyPI, Cargo, Go, Composer, .NET, Ruby and Maven, and rescan-verified fix evidence.
- AI briefing: local Markdown brief for Copy for AI and optional Ask AI against an OpenAI-compatible endpoint (disabled by default; nothing is sent unless enabled and confirmed).
- Watchlists and native notifications with a tray state (`O` / `O!`) and dock badge.
- Reports as self-contained HTML, PDF, JSON and CSV.
- CLI (`trace`) and loopback HTTP API with SSE events for the UI.
- Read-only MCP server (`trace mcp`) over stdio.
- Repository and release hygiene: FSL-1.1-ALv2 license, third-party notices, security policy, trademark policy, contribution guide, code of conduct, issue/PR templates, Dependabot, CI/release/security workflows and a version-sync check.

[Unreleased]: https://github.com/Ephemora/trace/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Ephemora/trace/releases/tag/v0.1.0
