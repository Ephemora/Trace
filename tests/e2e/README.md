# EPHEMORA TRACE — End-to-End Tests

Three suites run against a **fresh throwaway database** (no network required):
an HTTP API check script and two headless Playwright UI scripts.

| Suite | File | What it covers |
| --- | --- | --- |
| API | `tests/e2e/api-e2e.py` | Auth (missing/wrong/valid token, cross-site rejection), status, bootstrap, exposure, tools, sources, feed, CVEs, project/findings, structured remediation detail/component-context/AI-pack contracts, tasks, watchlists, notifications, settings, reports (json/csv/html/pdf), SSE, 404s |
| UI smoke | `tests/e2e/ui-smoke.mjs` | Every route of the hash router (overview, exposure, feed, watchlists, CVEs, assets/project tabs, findings, remediation, reports, system, settings), plus theme toggle, global search, notifications popover, feed drawer, add-project modal, graph fullscreen and a local synthetic structured-handoff/metadata check |
| UI interactions | `tests/e2e/ui-interact.mjs` | Create watchlist, toggle `notify_scan_complete`, system sources tab, add finding note, report action, create project from `examples/sample-app` |

## Quick start

```bash
bash tests/e2e/run.sh        # or: npm run test:e2e
```

`run.sh`:
1. aborts with a clear message if ports `47820` (API) or `5178` (UI) are already in use;
2. builds `target/debug/trace` if missing (or with `REBUILD=1`);
3. starts `trace serve --addr 127.0.0.1:47820 --db "$TMP/trace.db"`, reads the token from stderr (`API token: <hex>`), waits until `/api/status` answers with the token;
4. seeds `E2E SBOM` from `examples/sample-sbom.cdx.json` (`scan: true`) and waits up to ~120 s for `runs[0].status == "ok"`; if the scan yields no findings it prints a note and continues;
5. starts `npx vite --host 127.0.0.1 --port 5178`, waits for HTTP 200;
6. runs all three suites and stops every process it started (EXIT trap); exit code is non-zero if any check fails.

### Using already-running services

If `47820`/`5178` are occupied by services you want to test against, set both:

```bash
EPHEMORA_API_TOKEN=<token from `trace serve` stderr> \
EPHEMORA_UI_URL=http://127.0.0.1:5178/# \
EPHEMORA_API_URL=http://127.0.0.1:47820 \   # optional, defaults to this
bash tests/e2e/run.sh
```

Without those variables the script refuses to run against unknown services.

## Environment variables

| Variable | Default | Used by |
| --- | --- | --- |
| `EPHEMORA_API_URL` | `http://127.0.0.1:47820` | all suites (`/api` is appended if missing) |
| `EPHEMORA_API_TOKEN` | — (required for a protected server) | all suites; sent as `X-Ephemora-Token` header and `?token=` for SSE; injected into the browser via `sessionStorage["ephemora.apiToken"]` (`addInitScript`) |
| `EPHEMORA_UI_URL` | `http://127.0.0.1:5178/#` | `ui-smoke.mjs`, `ui-interact.mjs` |
| `PLAYWRIGHT_MODULE` | — | Playwright module specifier; resolution order: `PLAYWRIGHT_MODULE`, `/Users/mimiai/.local/lib/node_modules/playwright/index.mjs`, then the `playwright` package |
| `TMPDIR` | `/tmp` | screenshots are written to `${TMPDIR:-/tmp}/ephemora-e2e-shots` (never into the repo) |
| `REBUILD` | `0` | `run.sh`: `REBUILD=1` forces a rebuild of the CLI binary |

## Prerequisites

- Rust toolchain (to build `ephemora-core`) and `python3` (stdlib only).
- Node 20+ and `npm ci` in the repo root (Vite dev server).
- Playwright with Chromium:
  - local: global Playwright at the path above (or set `PLAYWRIGHT_MODULE`);
  - CI: `npm install -D playwright@1.49.0 --no-save && npx playwright install --with-deps chromium`, then `PLAYWRIGHT_MODULE=playwright`.
- No network access: the bundled SBOM is scanned with the built-in matcher (`grype`/`osv-scanner` are used when present).

## Check structure

- `api-e2e.py` prints one `ok`/`FAIL` line per check and ends with `RESULT: <n> checks ok, <m> failed`; exits 1 on any failure. The project id is discovered via `GET /api/projects` (first with ≥ 10 open findings), finding/feed ids are fetched dynamically; feed/notification checks adapt to an empty fresh database. The structured-remediation section checks detail-only field presence/types, list-versus-detail separation, nullable version flags, open/`fix_state=fixed` behavior when the selected row exercises it, component-context sibling/signal semantics, the current-finding + CVE-branch + sibling consolidation shape, nested reachability and optional legacy-field types, conservative unknown sentinels and the local AI-pack handoff/guardrails. It performs only GETs for this section and never calls verify, fix, AI-advise or an external scanner.
- `ui-smoke.mjs` visits each route and fails a route on any new page error, console error, API response ≥ 400 or an empty body; the shell interactions are additional checks. CVE detail uses a real search result when available instead of a hardcoded fallback id, and global search uses an existing project/component/CVE term instead of assuming `log4j`. Its structured-handoff check intercepts only the local finding-detail request with generic synthetic values (`/opt/example/lib`, `example-owner`, `example-manager`, `example-usage-signal`, `example-reachability-signal`, `example-legacy-reachability`), then checks readable metadata, sibling/consolidated-fix context, nested reachability precedence, the top-level legacy fallback and the Copy for AI action. It does not create Apple facts or contact a scanner/AI provider. The total line includes these checks when a finding is available.
- `ui-interact.mjs` runs 8 named checks and exits 1 if any fails.
- All API requests from the browser carry the session token; SSE uses `?token=` because `EventSource` cannot set headers. Cross-site requests (`Sec-Fetch-Site: cross-site`) are rejected with 403.

## Adding a check

- API: add a `check(name, cond, extra)` call in `api-e2e.py` using `req(...)`; keep it idempotent on a fresh database.
- UI: add a route/fixture in `ui-smoke.mjs` (prefer dynamic ids with a safe fallback route) or a named interaction in `ui-interact.mjs`.

## Structured remediation coverage and open gates

- A fresh fixture can contain no open findings or no optional metadata. In that case the API detail section and the UI synthetic handoff check are skipped or conditional; this is not evidence that positive scanner/metadata integration was exercised. Exact positive provenance, conflicting/unknown scanner values and real inventory metadata still need a local seeded-database or real-scanner integration run. Do not simulate an external scanner or network response as a substitute.
- The backend contract places `reachability` in `component_context`. The synthetic UI check requires nested values to win over the top-level legacy fallback and separately verifies that the fallback works when nested data is null. A failure is a backend/frontend integration gate; do not weaken the assertion or invent a top-level value.
- `consolidated_min_fix` covers the current finding, its CVE branch fix candidates and every open/in_progress sibling, including sibling CVE branches. Missing, malformed or ambiguous candidates produce `null`; the value is not a substitute for an explicit apply/preview operation.
- Full UI/API suites need seeded, searchable data and a graph with direct/dependency edges for a meaningful dependency view. The graph fallback uses complete vec3 edge buffers with a zero draw range for empty graphs; edgeless and single-node layouts must stay finite and must not invent edges. The minimal edgeless fixture was verified with no Three.js `NaN` or console errors. A regression must be investigated as a frontend issue, not hidden by inventing edges or skipping the graph route. CVE detail and global search use dynamic fixture data rather than hardcoded ids/terms.
- For a complete no-network run, start API and Vite against a seeded local fixture, set `EPHEMORA_API_TOKEN` and `EPHEMORA_UI_URL`, and run `tests/e2e/run.sh` in its external-services mode; all three suites then execute. Fresh mode may invoke installed scanners and remains a separate external integration gate.
- A green local Docs/E2E run is not a release approval. External scanner behavior, real AI delivery and any system-managed remediation remain manual/integration gates.

Local documentation guards:

```bash
python3 -B scripts/check_docs_links.py
python3 -B scripts/check_product_sync.py --strict-ui
```
