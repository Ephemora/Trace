# Changelog

All notable changes to TRACE by Ephemora are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2-beta] - 2026-12-21

### Added

- Release: the `trace` CLI ships per platform as `EPHEMORA-TRACE_CLI_<version>_<os>_<arch>` assets next to the desktop bundles, and the docs describe wiring AI assistants to it (`trace mcp`) — prebuilt users no longer need a source build for the CLI path.
- Scanner: per-project **exclude patterns** scope every scan of a project — directories/files (e.g. `examples`, `examples/**`, `*.spec.js`) are taken out of manifest discovery, standalone-SBOM ingestion, the Cargo direct-flag walk and the Syft catalog, so example apps and test fixtures no longer distort a project's findings. Set in the UI (Edit project), `PATCH /api/projects/{id}` or the CLI (`trace project add --exclude …`, `trace project exclude <id> --set/--clear`); max 64 patterns of 200 chars, normalized and validated. Components under a newly excluded path vanish on the next rescan; removing the patterns restores them.
- Scanner: standalone SBOM files in a project tree are ingested as inventory during local/git scans — CycloneDX (`*.cdx.json`) and SPDX (`*.spdx.json`) JSON up to 10 MB per file, content-validated (never trusted by extension), symlink-safe. Components merge into the inventory by ecosystem+name+version: existing lockfile components are kept (missing purl/license/cpe enriched), new ones are recorded with `direct=0` and `found_by` "CycloneDX SBOM"/"SPDX SBOM" and are vulnerability-matched like lockfile components via the generated SBOM (OSV-Scanner/Grype).
- Findings record advisory aliases (JSON `aliases` column, filled from grype `relatedVulnerabilities` and OSV record aliases); CLI and UI show the canonical id (CVE preferred, otherwise GHSA/RUSTSEC) with the other ids secondary, and an `unknown` severity is presented as "Informational" (stored value unchanged).
- Component licenses are recorded with the inventory and exported: npm lockfiles (`package-lock.json` v1/v2/v3 `license` fields) and Cargo.toml `license` declarations are stored alongside licenses reported by `syft`; CycloneDX exports carry the `licenses` entries and SPDX exports `licenseConcluded` (`NOASSERTION` when unknown) — a missing license is never invented.
- Ignoring a project's advisory accepts optional `review_by` and `expires_at` dates (ISO `YYYY-MM-DD`; a malformed date or an expiry in the past is rejected with 400) and stores them with the ignore, so an accepted risk records when to review it and when it lapses.
- **Scan diff** (`GET /api/projects/{id}/scan-diff?from=&to=`): what changed between two scans of one project — `new`, `resolved`, `changed` buckets with per-severity counts. `from`/`to` accept a scan-run id or a timestamp; presence per run is reconstructed from the `finding_events` audit trail, so resolve → reopen cycles stay visible even though the finding row only keeps the last state.
- **VEX export rewritten as CycloneDX 1.5** (`project sbom --format vex`, `GET /api/projects/{id}/sbom?format=vex`): the old output was an OpenVEX-flavoured JSON-LD with an empty `justification` (a spec violation) that external tools could not consume. Vulnerability entries now map the remediation state honestly onto `analysis.state` (open → `exploitable`, resolved-but-unverified → `in_triage`, verified → `resolved`), carry ignore reasons as `analysis.detail`, recommendation from the known fix versions, and `affects` refs resolve against the document's components.
- Every project-taking CLI command accepts the id prefix: `trace project scan|schedule|sbom|graph|remove|history` resolve exact id first, then the unique prefix; an ambiguous prefix fails naming the matches instead of silently picking one (that matters for `project remove`).
- **Tamper-evident audit trail** (`GET /api/projects/{id}/audit-verify`): finding events are chained per finding with SHA-256 hashes (`prev_hash`/`hash`, nullable — legacy events stay untouched and verification accepts the legacy segment start), and events record their actor origin (`cli` vs `api`) instead of a blanket "user". `GET /api/findings/{id}` carries structured `ignore` info (`reason`, `review_by`, `expires_at`, `ignored_at`) or `null`.
- Notifications: a `partial` scan (degraded engines) now sends a "Scan incomplete" warning notification naming the degraded engines — previously only healthy `ok` scans notified.

### Fixed

- Scan lifecycle: a rescan closes findings only through engines that ran to completion in that scan. An engine that errored, timed out, was skipped, is switched off or is not installed keeps its findings open (`carried_over`), counted on the run row behind one non-degrading `reconcile` note naming those engines plus a single explaining event per finding; an engine that ran and stayed silent still closes its findings. Previously silence from a broken engine resolved — with before-evidence even verified — its own findings.
- UI: project cards no longer overlap their text in the grid at narrow widths, and the scan status chip stays visible on project cards.
- Verification: RubyGems fix versions with four numeric segments (e.g. `3.0.1.1` for `stringio`, CVE-2024-27280) are now accepted by the strict fix-version validation, so a resolved finding whose installed version satisfies the recorded fix (e.g. `3.1.1` ≥ `3.0.1.1`) reaches `verified` instead of looping `resolved` → `verification_failed` (issue #16). Fix candidates are validated per ecosystem: `gem`/`ruby`/`rubygems` accept three or four pure-numeric segments, every other ecosystem keeps strict three-part SemVer, and malformed, ranged or free-text candidates still fail closed as unknown.
- Feed quality: when an OSV advisory record republishes, its fix-branch list now **replaces** the stored list instead of unioning — stale branches that a newer release superseded (e.g. a leftover 6.4.2 next to 6.4.6) no longer survive syncs; older snapshots of the same record never roll the list back, and genuinely different records still union.
- CLI: `feed list --severity` validates every comma-separated value against the allowed list (exit 2 with the value list) instead of silently returning nothing on a typo; `project exclude` accepts id prefixes like every other project command.
- UI: the project status chip for `partial`/`error`/`failed` runs shows a tooltip naming the degraded engines (loaded only when a project actually has a degraded run); the finding detail shows the ignore reason with review/expiry dates when an advisory is ignored; segment counts use the labeled count bases; the dependency graph is keyboard-accessible — roving-tabindex button layer over the WebGL canvas, arrow keys walk nodes in BFS order, Enter/Space opens, Esc closes.

- API: a request with a method a path does not know answers `405` with the documented `{"error": "method not allowed"}` body instead of an empty body, keeping axum's `Allow` header — the same contract the JSON-404 fallback established.
- CLI: list outputs (`project list`, `finding list`, `project history`) print column headers and a legend line (severity/status abbreviations explained); `settings list/get` mask `api_token`; `feed sources` labels its count as *entries stored* (all syncs after retention) instead of implying the last sync's fetch count; the scan summary explains degraded engines, the dedup rule (one finding per component × advisory) and skipped manifests.
- UI: run/engine status chips and count bases are translated (en/de/ja) and labeled — "35 open · 7 awaiting verification (42 total)" instead of bare numbers; a `partial` scan no longer shows "running"; new **Fix available** filter chip and clickable Score/EPSS column sorting on the findings list.
- Settings: enabling the AI assistant with a base URL that is neither HTTPS nor this machine (loopback) asks for confirmation first — prompts, finding details and the API key would otherwise travel unencrypted across the network. Scheme-less URLs are read like Ollama & co do (`localhost:11434` stays local, `192.168.1.10:11434` warns).
- Docs: `component fix` documentation updated to the B9 rule (smallest upgrade satisfying **every** open finding, ecosystem-scoped hints, ownership check for "would edit") in `docs/CLI.md` and `docs/API.md`.
- Asset page: the project detail API pages through the whole inventory, so projects with more than 500 components show the real count and the full list instead of a silently truncated page (found by the product self-scan test).

- Cross-engine dedup policy is now explicit and tested: matches merge only on identical asserted advisory identity per component; shared CVE aliases alone never merge different advisories (regression-tested on the path-to-regexp GHSA-37ch / CVE-2026-4867 case).
- Scanner: npm package scopes are preserved in lockfile parsing.
- Scanner: the manifest allowlist is case-normalized so Cargo, Pipfile and Gemfile lockfiles are recognized.
- Scanner: direct/transitive flags are only refined for ecosystems with dependency-graph coverage.
- Scanner: Cargo.lock dependency edges resolve to the locked crate versions, and Cargo.toml semver ranges are no longer recorded as pinned versions.
- Scanner: Cargo components are now correctly reported as direct when any manifest in the project declares them (dependencies, dev-, build- and target-specific tables); when a crate is locked in several versions, only the version the project depends on is marked. Previously only direct dependencies that no other crate also depended on were flagged.
- Scanner: a failing or unavailable external engine no longer counts as a clean scan — the run is recorded as **partial** with a condensed one-line error detail per engine and the CLI prints `warning: scan incomplete …`; a scanner that is merely not installed still doesn't count as an error.
- HTTP API: requests to unknown paths answer with the documented JSON error body (`{"error": "unknown API path"}`) instead of an empty 404 response.
- HTTP API: SBOM export for a project with no recorded scan returns a documented 404 (`{"error": "no scan recorded yet"}`) instead of a 200 with an empty CycloneDX/SPDX document.
- HTTP API: `POST /api/projects/{id}/scan` accepts a `trigger` query parameter (1–64 characters of letters, digits, `.`, `_`, `-`; absent or empty → `manual`; anything else → 400) instead of always recording `manual`.
- Explanations: an ignored advisory is treated as the accepted risk it is — `trace vuln explain` names the ignore date and reason and recommends no action, instead of claiming that none of your components match.
- Explanations: the recommended fix is the smallest applicable upgrade from the installed version, with any further fixed branches listed separately, instead of a sentence that contradicted its own recommendation.
- Findings: a finding that was only marked resolved is no longer presented as verified — the explanation says it "has not been verified by a rescan yet" and the verification evidence section reads "not verified yet" until a rescan actually confirmed the fix.
- Assets & findings UI: `unknown`-severity findings are counted and shown again — project cards include them in the open-findings total (a project with only unknown findings no longer reads as clean), the project view has an "Unknown open" tile, and the findings severity filter offers `unknown`.
- Findings UI: the "Awaiting verification" button on the default view always shows the count of resolved-but-unverified findings (taken from the exposure summary) instead of only counting the rows already loaded under the default filters.
- Audit trail: status changes are labelled truthfully — an in-progress or ignored finding moved back to open reads "Status set to open" or "Un-ignored by user (tracking resumed)"; only a real reopen of a resolved/verified finding still says "Reopened by user".
- Audit trail: ignoring a project's advisory is recorded — one `ignored` event per matching finding with the reason and advisory id — so the event log shows why tracking stopped.
- Fix previews (CLI `component fix`, API `POST /api/components/{id}/fix`): the suggested version is the smallest upgrade that covers all of the component's findings (previously the oldest single-advisory fix could leave other findings open), manual hints only name manifests of the component's own ecosystem (npm findings no longer suggest editing Cargo.toml), and "would edit" only lists project-owned lockfiles that still pin an older version.
- CLI: `finding list` validates `--status`/`--severity` (unknown values are a usage error listing the allowed values, exit 2) and `--severity critical,high` matches either severity as documented.
- CLI: `feed list --since` validates its value (`24h`, `7d`, `30d`, `90d` or an ISO date — invalid values are a usage error, exit 2, normalized to UTC) and `feed sync` rejects unknown sources with exit 1 and the list of available sources, matching the documented exit codes.
- CLI: `project history` takes the project id or a unique prefix as a positional argument like the finding commands (still accepts `--project`; both together are a usage error) and reports unknown ids with exit 1; `project exclude --set` accepts space-separated pattern lists again.
- Docs: examples and the CLI reference match the real `trace` binary again (command names, flags, exit codes), and `project exclude` is documented.

### Changed

- Release: prepare `0.1.1-beta.1` as a **beta prerelease** for the private start, including tag/channel guards; the release workflow is configured for macOS-only signing credentials and blocking codesign/notarization/stapling checks. No tag, release or public download is created by this working tree; the private distribution channel remains to be confirmed.
- Dependencies (own release): vite 5.4.21 → 6.4.6 (fixes GHSA-p4f5-76q4-ffq7 / CVE-2026-140097 critical dev-server RCE plus 8 further vite/launch-editor advisories, and bundles esbuild ≥ 0.25 fixing GHSA-67mh-4wv8-2f99), rusqlite 0.32 → 0.41 (bundles libsqlite3-sys 0.39.1 with SQLite 3.54.1, fixing RUSTSEC-2026-0459 / CVE-2026-119375 uninitialized page-cache memory disclosure).

### Security

- Manifest walk and lockfile fixes are now bounded to the project folder (audit M-01): the manifest walk never follows symbolic links, the project root is canonicalized before fixing, and every fix write re-verifies that the target resolves inside the canonical project folder — a symlinked or outside-project lockfile is reported as skipped and never read or written.
- `POST /api/components/{id}/fix` gained a real preview/apply gate (audit M-02): without `apply: true` nothing is written and the response lists the files that would change, the command and manual hints (`dry_run: true`, `applied: false`); a client-supplied `version` must parse as a semantic version and be a real upgrade over the installed version (downgrades and free text are rejected with 400); without `version` the smallest recorded fix version that upgrades the installed one is used (CLI parity). The UI's "Prepare the update" is now a preview with an explicit Apply step.
- `POST /api/ai/test` no longer forwards the stored `ai_api_key` (audit M-03): only an API key supplied in the request body is sent as Bearer, the target URL is restricted to https or plain-http loopback (127.0.0.1/localhost/::1) unless `ai_enabled` is set, and the probe client no longer follows redirects. The Settings → AI connection test now sends the currently entered key.

## [0.1.0] - 2026-12-17

Initial private release.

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

[Unreleased]: https://github.com/Ephemora/Trace/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Ephemora/Trace/releases/tag/v0.1.0
