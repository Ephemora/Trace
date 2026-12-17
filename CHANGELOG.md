# Changelog

All notable changes to EPHEMORA TRACE are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Scanner: npm scoped packages kept their scope. The package-lock/yarn/pnpm parsers stripped `@scope/name` down to the bare name (`@babel/compat-data` → `compat-data`), so Grype matched GitHub **malware** advisories published under those unscoped names against the legitimate dependencies — this produced false "critical malware" findings (e.g. scanning EPHEMORA TRACE itself reported 8 criticals, 7 of them fabricated this way). Full names are kept now; regression tests included.
- Scanner: the manifest allowlist (`is_manifest`) lowercased the incoming filename but listed `Cargo.toml`, `Cargo.lock`, `Pipfile.lock` and `Gemfile.lock` in mixed case, so those entries could never match and Rust/Pip/Gem projects were silently scanned as empty. The allowlist is lowercase now; scanning a Rust workspace picks up its Cargo.lock (533 crates for EPHEMORA TRACE itself, previously invisible).
- Scanner: `mark_direct` flipped every component without an incoming dependency edge to "direct". With manifest parsers that record no edges this marked the whole inventory (697 of 743 components) as a direct dependency. It now only refines ecosystems that actually have graph coverage and trusts the parser's flags otherwise; the CycloneDX importer honours the `ephemora:direct` property our own SBOM export writes.
- Scanner: Cargo.lock dependency edges are resolved to the crate versions recorded in the same lockfile (name-only entries resolve when unambiguous), so the Rust dependency graph is populated instead of empty. `Cargo.toml` "pins" like `serde = "1"` are no longer recorded as version `1` (they are semver ranges, not versions) — that invented components such as `regex@1` and produced false RUSTSEC findings.

### Changed

- Dependencies (own release): vite 5.4.21 → 6.4.6 (fixes GHSA-p4f5-76q4-ffq7 / CVE-2026-140097 critical dev-server RCE plus 8 further vite/launch-editor advisories, and bundles esbuild ≥ 0.25 fixing GHSA-67mh-4wv8-2f99), rusqlite 0.32 → 0.41 (bundles libsqlite3-sys 0.39.1 with SQLite 3.54.1, fixing RUSTSEC-2026-0459 / CVE-2026-119375 uninitialized page-cache memory disclosure).

## [0.1.0] - 2026-12-17

Initial public release.

### Fixed

- Feed scheduling: the per-source intervals (Feed → Sources) are honoured again. Timer gating used to read the `engine_timers` table's stored `interval_minutes` — which defaults to 60 for every row — so every configured interval was silently overridden and all sources polled on the same 60-minute cadence.
- Source backoff: sources answering with HTTP 429/403 now back off exponentially (2× per consecutive hit, capped at 16×) instead of retrying on the same cadence, and no source is ever auto-polled more often than every 5 minutes. A run-away tick loop could previously burn a source's entire rate budget (GitHub advisories sat on `403 remaining=0` for hours), which made the feed look broken.
- Monitoring visibility: the first failure of a source now raises a "Source failing · …" notification (with the error and a backoff hint) and its recovery raises "Source back · …" — a rate-limited or dead source no longer looks identical to a quiet feed.

### Added

- Background-service choice in the first-run tour (Settings → Background stays the place to change it later): start at login, only while the app is open, or decide later.
- GitHub token setting (Settings → Data) for the GitHub Security Advisories source, lifting the anonymous 60-requests/hour limit; the CLI masks it like other secret settings.

### Added

- Local-first desktop app (Tauri 2, React/TypeScript UI) with a bundled Rust engine, a SQLite database and no account or telemetry.
- Live vulnerability feed: NVD CVE 2.0, CISA KEV, FIRST EPSS, OSV, GitHub Security Advisories, NVD vendor advisories, exploit intelligence and patch/version updates in one chronological feed.
- Projects and assets: local folders, git repositories, container images, SBOM files (CycloneDX JSON/XML, SPDX JSON) and the software installed on this computer.
- Inventory with purl, ecosystem and direct/transitive flags, outdated-component checks and SBOM export (CycloneDX, SPDX, VEX, raw).
- Interactive dependency graph of projects, components, vulnerabilities and findings, with an "affected only" filter.
- Scanners: optional external `syft`, `grype`, `osv-scanner` and `trivy`, plus a built-in lockfile advisory engine.
- Correlation and findings: deduplication across engines, severity from CVSS (v3.1 → v4.0 → v2), EPSS, KEV status, plain-language explanations and "what this means for you".
- Remediation: tasks, dispositions, notes, one-click lockfile fixes for npm, PyPI, Cargo, Go, Composer, .NET, Ruby and Maven, and rescan-verified fix evidence.
- AI briefing: local Markdown brief for Copy for AI and optional Ask AI against an OpenAI-compatible endpoint (disabled by default; nothing is sent unless enabled and confirmed).
- Watchlists and native notifications with a tray state (`O` / `O!`) and dock badge.
- Reports as self-contained HTML, PDF, JSON and CSV.
- CLI (`ephemora`) and loopback HTTP API with SSE events for the UI.
- Read-only MCP server (`ephemora mcp`) over stdio.
- Repository and release hygiene: FSL-1.1-ALv2 license, third-party notices, security policy, trademark policy, contribution guide, code of conduct, issue/PR templates, Dependabot, CI/release/security workflows and a version-sync check.

[Unreleased]: https://github.com/Ephemora/trace/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Ephemora/trace/releases/tag/v0.1.0
