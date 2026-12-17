# Scanners and the built-in engine

A project scan combines a **built-in inventory/advisory engine** (always available) with optional external scanners that are detected on `PATH`. Results from every engine are merged into one inventory and one finding per component × vulnerability.

## How a scan runs

1. **Resolve the source**
   - `local` folder: read in place.
   - `git` URL: `git clone --depth 1` into `~/.ephemora-trace/cache/git/…` on first scan; later scans fast-forward.
   - `image` reference: pulled by Syft or Trivy (docker/podman/skopeo underneath) — Syft is required for image inventory.
   - `sbom` file: parsed directly (CycloneDX JSON/XML or SPDX JSON); no folder scan.
2. **Manifest discovery** (built-in): walks the folder (depth ≤ 5, ≤ 400 manifests) skipping `node_modules`, `.git`, `vendor`, `target`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `site-packages`, `.next`, `.gradle`, `test-fixtures`; prefers lockfiles when both lock and manifest exist in a directory. Supported: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pyproject.toml`, `go.mod`/`go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `pom.xml`, `*.csproj`, `packages.lock.json`, `Dockerfile`.
3. **SBOM**: if `syft` is enabled and available, Syft generates a CycloneDX JSON SBOM of the folder/repo/image into the cache and it becomes the source of components (the built-in manifest parser is the fallback, `generated_by = ephemora-manifests`). Imported SBOM files are stored as-is.
4. **Inventory**: components are normalised (name, version, ecosystem, purl, direct flag, license, `found_by`), upserted in place so component ids stay stable across rescans, and stale components are removed.
5. **Matching engines** (each can be disabled in **System → Scanners** or with the `engines` setting):
   - **Built-in advisory engine**: matches inventory against local `advisories` (synced from OSV for tracked packages and GitHub advisories) and `cves` (NVD, KEV). Works without any external tool; covers lockfile components with purl/name+ecosystem matching and fix versions.
   - **grype**: `grype sbom:<file> -o json` against the SBOM (auto-update of its database when `grype_auto_update` is on). Reports CVEs/GHSAs with fix versions; the engine enriches each match with the local CVE record and OSV advisory.
   - **osv-scanner**: `osv-scanner --format json` on the folder/SBOM (or its offline database when `osv_offline` is set). Reports OSV advisories, aliases (CVE/GHSA) and fixed versions.
   - **trivy**: `trivy fs` / `trivy image -f json` for OS packages and additional language findings.
6. **Correlation**: each raw match is mapped to a **canonical vulnerability** (CVE id when an alias exists, otherwise GHSA/OSV/MAL/PYSEC/RUSTSEC id). Matches for the same component and canonical vulnerability from different engines are **merged into one finding** (`dedupe_correlated`): union of fix versions, aliases and URLs, highest severity, and `also reported by <engine>` in the matched rule.
7. **Lifecycle**: new findings are created (evidence captured), existing ones updated, findings no longer reported by any engine are set to `resolved`, and those with before-evidence become `verified` when the fix is satisfied.
8. **After**: outdated check (registry metadata for components with `outdated_check_enabled`), scan row with per-engine outcomes and durations, activity log, SSE events.

## Engine outcomes

Every scan stores one `EngineOutcome` per engine: `engine`, `status` (`ok`, `error`, `not-installed`, `disabled`), `version`, `detail`, `findings`, `duration_ms`. They are shown on the project's **Scan history** tab and returned by `GET /api/scans/{id}`.

## Scan progress (live)

Long scans must never be silent. While a scan runs, the engine records the current step in the `scan_progress` table (one row per project: `project_id`, `run_id`, `step`, `detail`, `updated_at`) and broadcasts every step change as an SSE event:

```
event: message
data: {"kind":"scan","project_id":"…","step":"grype","detail":"grype: vulnerability DB update required — first run downloads ~3 GB, can take 10+ min"}
```

Steps in pipeline order: `inventory` (resolve source, read manifests/lockfiles) → `syft` (SBOM generation, only when Syft runs) → `osv` (OSV-Scanner) → `grype` (Anchore DB matching) → `correlate` (matches → findings). The row is deleted when the scan finishes (ok or failed), so `GET /api/projects/{id}` returns `"scan_progress": {"step","detail","updated_at"} | null` — non-null means a scan is active. CLI scans (`trace project scan`) run through the same engine, so they fill the same table; start `trace serve` to also receive the SSE events.

## Grype: first-run database download

Grype matches against the Anchore vulnerability database, which is **not** shipped with the binary:

- On the very first scan grype downloads the full database (**~3 GB**; depending on the connection this takes **10+ minutes** and dominates the first scan). Later scans only apply small incremental updates.
- Before every grype run the pipeline executes a fast `grype db check` (seconds). When an update/download is required (grype exits `100` on a missing or stale DB), the `grype` step's detail says so — e.g. `grype: vulnerability DB update required — first run downloads ~3 GB, can take 10+ min` — visible in the scan progress above.
- A failing or slow pre-check never aborts the scan; it only means the hint is missing.
- `grype_auto_update` (default on) controls whether grype refreshes the DB during scans; the grype step additionally gets `scanner_timeout_seconds + 600` to accommodate the download.

## Tool detection

| Tool | Binary | Env override | Role |
| --- | --- | --- | --- |
| Syft | `syft` | `EPHEMORA_SYFT_PATH` | SBOM generation (CycloneDX) from folders, repos, images |
| OSV-Scanner | `osv-scanner` | `EPHEMORA_OSV_SCANNER_PATH` | OSV package advisories with fixes and aliases |
| Grype | `grype` | `EPHEMORA_GRYPE_PATH` | Vulnerability matching against the Anchore DB |
| Trivy | `trivy` | `EPHEMORA_TRIVY_PATH` | Filesystem / image / OS-package analysis |
| git | `git` | — | Cloning git projects |
| docker / podman / skopeo | — | — | Image access for image projects |

`ephemora tools` and `GET /api/tools` show availability, version, path and whether each engine is enabled.

The overrides are honoured by **every** command the pipeline spawns for that tool — scans, `grype db check` and version detection — so a fake/stub binary (or an explicitly pinned version) fully replaces the one on `PATH` for testing.

### Installing the optional tools

```bash
# macOS (Homebrew)
brew install syft grype osv-scanner trivy

# Linux (examples)
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
# trivy: see https://trivy.dev/latest/getting-started/installation/
```

## Scanners are optional

- Without any external scanner the built-in engine still inventories every supported lockfile and matches against OSV advisories (for packages it has synced) and local CVE data.
- With grype/osv-scanner/trivy installed, coverage increases to their vulnerability databases, container OS packages and ecosystems the manifest parser does not cover.
- Disable an engine that is slow or unwanted: **System → Scanners**, `trace settings set engines '{"syft":true,"grype":false,"osv":true,"trivy":true}'` or the `{"engines": {...}}` settings patch. Per-tool enable flags are also accepted as `<tool>_enabled` settings.
- `scanner_timeout_seconds` (default 900) bounds each external tool; grype gets an additional allowance for its database update.

## SBOM

- **Recorded**: the last scan's SBOM is stored (`sboms` table) and downloadable from the project's **SBOM** tab or `GET /api/projects/{id}/sbom`.
- **Export formats**: `cyclonedx` (JSON), `spdx` (JSON), `vex` (OpenVEX-style statements for findings), `raw` (original scanner output).
- **Import**: add a project of type `sbom` with a CycloneDX JSON/XML or SPDX JSON file (`trace project add <name> --type sbom --sbom file.json --scan`). The project is inventoried from the file and matched with the local advisory data; grype/osv-scanner can scan the SBOM directly, trivy is skipped for imported SBOMs.

## Advisory data used for correlation

| Source | Used for |
| --- | --- |
| NVD CVE 2.0 | CVE records: title, summary, CVSS v2/v3.1/v4, CWE, affected products, references |
| CISA KEV | `kev` flag, due date, ransomware flag, required action |
| FIRST EPSS | `epss_score`, `epss_percentile` |
| OSV | Package advisories for tracked components: affected ranges, fixed versions, aliases, severity |
| GitHub Advisories | Global advisories with GHSA ids, CVEs, ecosystem/package, vulnerable and patched ranges (optional `GITHUB_TOKEN` for the API rate limit) |
| NVD vendor advisories | Vendor-published advisories from NVD references |
| Exploit intelligence | CISA VEX and NVD exploit references → `has_exploit`, `exploit_maturity` |
| Patch & version updates | Latest registry versions → `latest_version`, `outdated` |

## Matching rules (built-in engine)

- Inventory components carry a purl and ecosystem (npm, pypi, cargo, go, maven, nuget, gem, composer, apk/deb/rpm for OS packages).
- An advisory applies when its affected package matches the component's purl base (`pkg:<type>/<name>`) or (name + ecosystem) and the component version falls in the vulnerable range (OSV `SEMVER`/`ECOSYSTEM` ranges with `introduced`/`fixed`, or grype/trivy version constraints).
- A fix version is recorded from `fixed` events, grype/trivy fix versions and advisory metadata. `*` means "no fixed version known".
- Severity uses CVSS v3.1 → v4.0 → v2 as available, overridden by the KEV/EPSS context in ranking, not in the raw score.
