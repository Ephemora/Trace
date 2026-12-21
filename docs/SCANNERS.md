# Scanners and the built-in engine — TRACE by Ephemora

A project scan combines a **built-in inventory/advisory engine** (always available) with optional external scanners that are detected on `PATH`. Results from every engine are merged into one inventory and one finding per component × vulnerability.

## How a scan runs

1. **Resolve the source**
   - `local` folder: read in place.
   - `git` URL: `git clone --depth 1` into `<data dir>/cache/git/…` on first scan; later scans fast-forward. The data directory is derived from `EPHEMORA_DATA_DIR` (default `~/.ephemora-trace`), not from a custom database parent.
   - `image` reference: pulled by Syft or Trivy (docker/podman/skopeo underneath) — Syft is required for image inventory.
   - `sbom` file: parsed directly (CycloneDX JSON or SPDX JSON); no folder scan.
2. **Manifest discovery** (built-in): walks the folder with a bounded depth and a built-in skip list for dependency and vendor directories; prefers lockfiles when both lock and manifest exist in a directory. Supported: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pyproject.toml`, `go.mod`/`go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `pom.xml`, `*.csproj`, `packages.lock.json`, `Dockerfile`.
3. **SBOM**: if `syft` is enabled and available, Syft generates a CycloneDX JSON SBOM of the folder/repo/image into the cache and it becomes the source of components (the built-in manifest parser is the fallback, `generated_by = ephemora-manifests`). Imported SBOM files are stored as-is.
4. **Inventory**: components are normalised (name, version, ecosystem, purl, direct flag, license, `found_by`), upserted in place so component ids stay stable across rescans, and stale components are removed.
5. **Matching engines** (each can be disabled in **System → Scanners** or with the `engines` setting):
   - **Built-in advisory engine**: matches inventory against local `advisories` (synced from OSV for tracked packages and GitHub advisories) and `cves` (NVD, KEV). Works without any external tool; covers lockfile components with purl/name+ecosystem matching and fix versions.
   - **grype**: `grype sbom:<file> --by-cve -o json` against the SBOM (auto-update of its database when `grype_auto_update` is on). Reports CVEs/GHSAs with fix versions; the engine enriches each match with the local CVE record and OSV advisory.
   - **osv-scanner**: `osv-scanner scan source -r --format json` (recursive) on the folder, or `scan source --sbom <file>` for an SBOM (or its offline database when `osv_offline` is set). Reports OSV advisories, aliases (CVE/GHSA) and fixed versions.
   - **trivy**: `trivy fs` / `trivy image -f json` for OS packages and additional language findings.
6. **Correlation**: matches from different engines are deduplicated per component and vulnerability, so each component × vulnerability yields one finding.
7. **Lifecycle**: new findings are created (evidence captured), existing ones updated, findings no longer reported by an engine that ran to completion are set to `resolved`, and those with before-evidence become `verified` when the fix is satisfied. A finding whose reporting engine errored, was skipped, is switched off or is not installed stays `open` and is carried over: silence from an engine that produced no complete report is not evidence of a fix.
8. **After**: outdated check (registry metadata for components with `outdated_check_enabled`), scan row with per-engine outcomes and durations, activity log, SSE events.

## Engine outcomes

Every scan stores one `EngineOutcome` per engine: `engine`, `status` (`ok`, `partial`, `error`, `unavailable`, `not-installed`, `skipped`), `version`, `detail`, `findings`, `duration_ms`. They are shown on the project's **Scan history** tab and returned by `GET /api/scans/{id}`.

Engine status meanings: `ok` — the engine ran and reported; `partial` — the engine produced a degraded result and names the gap in `detail` (e.g. files it could not parse); `error` — the engine failed (`detail` is one condensed line from the engine output, never raw multi-line text); `unavailable` — a needed engine combination is missing (e.g. container image scan without Grype/Trivy); `not-installed` — the binary is not on the PATH, **not an error**: an optional tool that is simply absent never degrades the scan; `skipped` — justified, the engine does not apply to this source (e.g. Trivy on SBOM imports).

**Overall scan status** (`scan_runs.status`): `ok` only when every engine ended `ok`, `not-installed` or a justified `skipped`. One engine on `error`, `unavailable` or `partial` degrades the run to `partial` — the scan completed and recorded everything it found, but its result is incomplete. `failed` stays reserved for a pipeline abort. A `partial` scan prints `Scan partial …` plus a warning naming the degraded engines (CLI: on stderr, exit code stays 0) instead of `Scan ok`.

**Completion notifications** (engine-side, gated by the `notify_scan_complete` setting, default off — the same gate for every status):

- `ok` → one `scan` notification `Scan finished · {project}` with the component/finding summary (severity unset).
- `partial` → one `scan` notification `Scan incomplete · {project}` with severity `warning`; the body names the degraded engines in the exact form of the CLI's stderr warning: `{n} engine(s) degraded: {engine} [{status}] {detail}` (detail truncated at 80 chars), joined with ` · `. A degraded scan must be heard, not silent — the notification and the stderr warning tell one story. If no degraded engine can be named (only possible via direct DB writes), no warning is sent: a warning must name its cause.
- `failed` → no completion notification, by construction: `failed` is set on the error path of `run_scan`, which never calls `finish_run`; every caller surfaces the failure itself (CLI: `Scan failed: …` on stderr with non-zero exit, API: error response). An engine-level `error` is not a run status — it degrades the run to `partial` and is covered by the notification above.

## Scan progress (live)

Long scans must never be silent. While a scan runs, the engine records the current step in the `scan_progress` table (one row per project: `project_id`, `run_id`, `step`, `detail`, `updated_at`) and broadcasts every step change as an SSE event:

```
event: message
data: {"kind":"scan","project_id":"…","step":"grype","detail":"grype: vulnerability DB update required — first run downloads ~3 GB, can take 10+ min"}
```

Steps in pipeline order: `inventory` (resolve source, read manifests/lockfiles) → `collect` (installed-software collection, only for "This computer" projects) → `syft` (SBOM generation, only when Syft runs) → `osv` (OSV-Scanner) → `grype` (Anchore DB matching) → `correlate` (matches → findings). Trivy runs without a dedicated step. The row is deleted when the scan finishes (ok or failed), so `GET /api/projects/{id}` returns `"scan_progress": {"step","detail","updated_at"} | null` — non-null means a scan is active. CLI scans (`trace project scan`) run through the same engine, so they fill the same table; start `trace serve` to also receive the SSE events.

## Grype: first-run database download

Grype matches against the Anchore vulnerability database, which is **not** shipped with the binary:

- On the very first scan grype downloads the full database (**~3 GB**; depending on the connection this takes **10+ minutes** and dominates the first scan). Later scans only apply small incremental updates. When an update or download is required, the `grype` step's detail says so — e.g. `grype: vulnerability DB update required — first run downloads ~3 GB, can take 10+ min` — visible in the scan progress above.
- `grype_auto_update` (default on) controls whether grype refreshes the DB during scans; the grype step gets extra time beyond `scanner_timeout_seconds` to accommodate the download.

## Tool detection

| Tool | Binary | Env override | Role |
| --- | --- | --- | --- |
| Syft | `syft` | `EPHEMORA_SYFT_PATH` | SBOM generation (CycloneDX) from folders, repos, images |
| OSV-Scanner | `osv-scanner` | `EPHEMORA_OSV_SCANNER_PATH` | OSV package advisories with fixes and aliases |
| Grype | `grype` | `EPHEMORA_GRYPE_PATH` | Vulnerability matching against the Anchore DB |
| Trivy | `trivy` | `EPHEMORA_TRIVY_PATH` | Filesystem / image / OS-package analysis |
| git | `git` | — | Cloning git projects |
| docker / podman / skopeo | — | — | Image access for image projects |

`trace tools` and `GET /api/tools` show availability, version, path and whether each engine is enabled.

The overrides are honoured by **every** command the pipeline spawns for that tool — scans and version detection — so a fake/stub binary (or an explicitly pinned version) fully replaces the one on `PATH` for testing.

### Installing the optional tools

```bash
# macOS (Homebrew)
brew install syft grype osv-scanner trivy

# Linux (examples)
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
# trivy: see https://trivy.dev/docs/latest/getting-started/installation/
```

## Scanners are optional

- Without any external scanner the built-in engine still inventories every supported lockfile and matches against OSV advisories (for packages it has synced) and local CVE data.
- With grype/osv-scanner/trivy installed, coverage increases to their vulnerability databases, container OS packages and ecosystems the manifest parser does not cover.
- Disable an engine that is slow or unwanted: **System → Scanners**, `trace settings set engines '{"syft":true,"grype":false,"osv":true,"trivy":true}'` or the `{"engines": {...}}` settings patch — the per-engine toggles live in the `engines` object.
- `scanner_timeout_seconds` (default 900) bounds each external tool; grype gets an additional allowance for its database update.

## Scanner settings

The canonical `engines` object uses the keys `syft`, `osv`, `grype` and `trivy`. The tool/capability report uses the binary name `osv-scanner`; that is the OSV engine, while the canonical settings key is `osv`. The legacy/read alias `osv-scanner` in an `engines` object is mapped to `osv` when settings are evaluated; use `osv` for new canonical writes.

Legacy UI keys `syft_enabled`, `grype_enabled`, `trivy_enabled`, `osv-scanner_enabled` and `osv_enabled` map to the same canonical engines. Writing one updates the canonical `engines` object and retains the alias row for backwards-compatible read-back; writing `engines` removes the legacy alias rows. An API settings patch must use one representation per request (not `engines` together with an alias key), and known scanner values must be JSON booleans.

## Excluding paths

Every project can carry **exclude patterns** — directories or files taken out of *every* scan of that project, so intentional example/vulnerable apps or test fixtures do not distort the picture of the real codebase.

- **Set them** in the UI (**Assets → project → Edit → Exclude patterns**, comma- or newline-separated), via the API (`PATCH /api/projects/{id}` with `"exclude_patterns": [...]`), or from the CLI (`trace project add <name> --path <dir> --exclude examples --exclude '*.spec.js'` to set them at creation, `trace project exclude <id> --set examples --set '*.spec.js'` to replace the list, `--clear` to remove all, no flags to show them).
- **Semantics** — patterns match paths relative to the project root, case-insensitively:
  | Pattern | Effect |
  |---|---|
  | `examples` | a directory (or file) of that name is excluded at **every** depth |
  | `test-fixtures` | same segment rule for a bare name |
  | `examples/**` | `examples/` itself and everything below it |
  | `*.spec.js` | any file (or directory) whose name matches the glob, at every depth (`*` never crosses `/`) |
  | `src/generated` | exactly this path relative to the root, including the directory itself |
- **Limits**: at most 64 patterns, each at most 200 characters; duplicates, empties and `./`/`/` decorations are normalized away; invalid globs are rejected (API: 400, CLI: error).
- **Enforced everywhere the inventory is discovered**: the shared walker (manifests and standalone SBOM files), the Cargo direct-flag walker and the Syft catalog scan (patterns are translated to Syft `--exclude` globs). Image, machine and SBOM-import scans have no project tree and are never filtered. OSV-Scanner/Trivy still walk the tree, but their findings can only attach to recorded components — packages from excluded paths are never recorded, so their findings cannot surface.
- **Effect on rescans**: the inventory is replaced per scan. Components that live under a now-excluded path disappear from the project on the next rescan and their findings leave the open set with their component (a package that also exists outside the excluded paths keeps its component and finding). Removing the patterns and rescanning re-detects everything — both directions are deterministic.

## SBOM

- **Recorded**: the last scan's SBOM is stored (`sboms` table) and downloadable from the project's **SBOM** tab or `GET /api/projects/{id}/sbom`.
- **Export formats**: `cyclonedx` (JSON), `spdx` (JSON), `vex` (CycloneDX 1.5 VEX document with vulnerability analysis and affected-component references), `raw` (original scanner output).
- **Import**: add a project of type `sbom` with a CycloneDX JSON or SPDX JSON file (`trace project add <name> --type sbom --sbom file.json --scan`). The project is inventoried from the file and matched with the local advisory data; grype/osv-scanner can scan the SBOM directly, trivy is skipped for imported SBOMs.
- **SBOM files inside a project as inventory source (CycloneDX/SPDX)**: a local/git project scan also picks up standalone SBOM files in the tree (`*.cdx.json`, `*.spdx.json`, up to 10 MB each). Content is validated before use (`bomFormat: "CycloneDX"` resp. `spdxVersion` — the extension alone is never trusted; symlinks are never followed); components are merged into the inventory by ecosystem+name+version (existing lockfile components are kept, missing purl/license/cpe are enriched, new components are recorded with `direct=0` and found by `CycloneDX SBOM` / `SPDX SBOM`) and reach OSV-Scanner/Grype through the same generated SBOM. An unparseable candidate file is reported as a warning on the `sbom-files` engine outcome and never aborts the scan.

## Licenses

Component licenses (S16) are stored on `components.license` (SPDX expression or license id as the source reported it; NULL = unknown) and flow into the exports: CycloneDX gets a `licenses` entry per component that has one, SPDX fills `licenseConcluded`/`licenseDeclared` and keeps `NOASSERTION` where nothing is known — a missing license is never invented.

**Where licenses come from**

| Source | Covers | Notes |
| --- | --- | --- |
| Syft (CycloneDX output) | every package Syft catalogs | Syft reads license data from package metadata it finds (e.g. npm `package-lock.json` v2/v3 `license` fields). Used when Syft wins the inventory coverage check. |
| npm `package-lock.json` (manifest path) | npm packages | lockfileVersion 1/2/3 entries carry a `license` string as npm recorded it at install time — taken over as-is. A missing, null or object-shaped field stays empty. |
| `Cargo.toml` `[package] license` (manifest path) | crates whose manifest is in the tree | applied by crate name to matching cargo components (workspace members, in-tree crates). |

**Limits (expected, not bugs)**

- **Cargo.lock records no licenses at all**, and dependency licenses live in the crates.io registry, not in the project tree — so most cargo components stay without a license value unless Syft's inventory carries one. A `license-file` entry or `license.workspace` inheritance is not treated as a license expression.
- **A rescan never wipes a recorded license**: a later source that reports no license for a component leaves the previously stored value in place; it is replaced only when a source reports a (different) one.
- Which path wins is visible in the scan's engine outcomes: `syft` (SBOM generated by Syft) vs `ephemora-manifests` ("N packages parsed from M manifests", possibly with `skipped:` entries for member manifests without pinned versions).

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

## Matching rules

Findings from different engines are deduplicated per component and vulnerability; severity is derived from the best available CVSS score.
