# Local HTTP API

The engine exposes a small JSON API. The desktop shell reserves a **random free loopback port**, transfers that still-bound listener directly to the core server, and passes the port to the webview only after an authenticated readiness probe. `trace serve --addr 127.0.0.1:47820` runs it on a fixed loopback port for browser development and scripting. `--addr` must resolve to a loopback interface; non-loopback bindings such as `0.0.0.0` are rejected before the listener is bound.

- Base path: `/api`. Paths in route tables and examples are relative to this base unless they explicitly start with `/api/`.
- Content type: `application/json` (Report downloads: `text/html`, `text/csv`, `application/pdf`)
- Errors: non-2xx with `{"error": "message"}` (`404` for unknown ids **and unknown paths**, `405` for a known path with an unsupported method, `400` for invalid input, `503` when an endpoint needs the engine and it is not running)
- Authentication: productive desktop and `trace serve` instances require a non-empty session token, normally in `X-Ephemora-Token: <token>`. The desktop app injects its per-launch token directly into the webview initialization script. `trace serve` generates a fresh token per process (or uses a non-empty `EPHEMORA_API_TOKEN`), stores it as the `api_token` setting, and prints only a credential-free loopback URL; it does **not** print the token or a token-bearing URL, and there is no automatic `trace serve` → browser token handoff. For CLI/curl access, explicitly set `EPHEMORA_API_TOKEN` and send the same value in the header. The generated string value is masked in settings output, but its SQLite persistence remains an audit gate.
- Query compatibility: the server accepts `?token=…` only for GET `/api/events`, report downloads and project SBOM downloads; mutations always require the header. This is an audit-open PRIV-03 compatibility path, not a recommended handoff; do not put tokens in logs or URLs. Without a valid token the API answers `401`; from a non-allowlisted origin it answers `403` with an explanatory body naming the allowed loopback dev servers and Tauri webview. A token-less `AppState` is for development/tests only and must not be used for a productive server.
- Response shapes are **per endpoint**, exactly as documented in each row below — the API does not share one list envelope (some endpoints return a bare array such as `GET /api/projects` → `Project[]` or `GET /api/cves/search` → `Cve[]`, others `{items, total}`). The CLI's `--json` output follows its own unified convention (see [CLI.md](CLI.md#json-list-envelope-one-convention-for-all-list-commands)); the API shapes stay as documented here, unchanged
- The listener is loopback-only and intended for the local UI and scripts on the same machine. A non-loopback `--addr` is rejected during address validation, and an already-bound non-loopback listener is rejected again by `serve_bound_listener`; there is no supported exposure mode through `--addr`.

```bash
# Terminal 1 — local development only; use a local-only secret:
export EPHEMORA_API_TOKEN='<local-only-secret>'
trace serve --addr 127.0.0.1:47820

# Terminal 2 — export the same value, then use the header, not a token URL:
export EPHEMORA_API_TOKEN='<local-only-secret>'
curl -s -H "X-Ephemora-Token: $EPHEMORA_API_TOKEN" \
  http://127.0.0.1:47820/api/status | jq
```

## System

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/status` | Engine status: `o_state` (`none`/`new`/`critical`), unread counts, `paused`, `pid`, `version`, `rss_mb`, `cpu_percent`, `uptime_seconds`, `next_source`, `next_scan`, `active`, `sources`, `timers`. Source timers carry both legacy `last_result` text and structured `source`, `status` (`ok`/`partial`/`error`), `ok`, `counts` (JSON object), `duration_ms` and `finished_at` |
| GET | `/bootstrap` | `{status, version, sources, tools, history, db_path, data_dir}` — everything the UI needs at load; `db_path` is the opened SQLite path, while `data_dir` is the central application data directory derived from `EPHEMORA_DATA_DIR` (default `~/.ephemora-trace`), independent of a custom DB path; the cache remains under `data_dir/cache` |
| GET | `/events` | Server-sent events stream. Each message is an unnamed event whose `data:` is the kind — `feed`, `projects`, `findings`, `components`, `settings` or `status` — except scan progress, which arrives as a JSON object (`{"kind":"scan","project_id":…,"step":…,"detail":…}`); a `ping` keep-alive in between |
| GET | `/tools` | Scanner capability report (`engine`, `role`, `available`, `version`, `path`, `enabled`) |
| GET | `/sources` | Feed sources with state (`enabled`, `interval_minutes`, `last_run_at`, `last_success_at`, `last_error`, `items_total`, `state`) plus legacy `last_result` and its structured counterpart `last_result_status`, `last_result_ok`, `last_result_counts` (JSON object), `last_result_duration_ms`, `last_result_finished_at` |
| PATCH | `/sources/{id}` | `{enabled?, interval_minutes?}` |
| POST | `/sources/{id}/sync` | Sync one source now |
| POST | `/sources/sync-all` | Sync all enabled sources now |
| GET | `/log?limit=N` | Activity log entries (default 200) |
| GET | `/settings` | All settings as a JSON object; string credential values (`api_token`, `ai_api_key`, `nvd_api_key`, `github_token`) are masked with only the last four characters visible. Non-string secret values can bypass masking (PRIV-04). |
| PATCH | `/settings` | Set supported keys (`{"service_paused": true}`); `status` is ignored. `data_dir` is derived from `EPHEMORA_DATA_DIR` and cannot be changed independently of the cache location. Scanner controls use the canonical `engines` object or the documented legacy aliases (see [SCANNERS.md](SCANNERS.md#scanner-settings)); mixing both representations is rejected. A real `api_token` rotation is rejected with `409` because the running process keeps its token until restart |
| POST | `/engine/tick` | Run any due source syncs and scheduled scans immediately |
| GET | `/update-check` | Authenticated backend proxy for the manifest configured in `update_manifest_url`; the frontend calls this local route rather than fetching an absolute manifest URL directly. The engine requires HTTPS and rejects detected userinfo/credential-bearing query or fragment values, does not follow redirects, applies a 10 s timeout and 64 KiB cap, and requires an optional download URL to use the manifest host and effective port and pass the same checks. Credential-bearing URL paths and `Cache-Control: no-store` for downloaded/preview artefacts remain audit-open limits (PRIV-08). Success returns the manifest JSON; failure returns `{"available": false}` (unset/invalid URL, network error, bad JSON or policy violation) |
| POST | `/engine/check` | "Check now": runs due feed sources synchronously (bounded wait) → per-source result (new items, affected assets, sources not due yet, already-running, timed-out); `{"paused": true}` without a running engine |

## Exposure

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/exposure` | `Exposure`: totals (`projects_total`, `components_total`, `open_findings`, `critical_findings`, `high_findings`, `kev_findings`, `verified_findings`, `resolved_unverified`, `outdated_components`), `projects[]`, `top_risks[]`, `scope_note` |

## Feed & vulnerabilities

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/feed` | Query: `kind`, `severity`, `source`, `product`, `since` (`24h`/`7d`/`30d`/`90d`/ISO), `unread=true`, `affected=true`, `q` → `{items[], total}`. `q` matches title/summary/technical details/CVE ids **and package or component names**: via the local findings→components link (the CVE was found on a local component) and via the CVE catalogue's `affected_products` (CVE→affected packages) |
| GET | `/feed/stats` | Counts by kind/severity/source and unread total |
| GET | `/feed/{id}` | `{item, cve}` — one feed entry with its CVE/advisory record |
| POST | `/feed/{id}/read` | Mark read/unread (`{read?: bool}`, default true) |
| POST | `/feed/read-all?cve_id=…` | Mark all entries read (or only those of one CVE) → `{ok, updated}` |
| DELETE | `/feed/{id}` | Delete a feed entry |
| GET | `/cves/search?q=&limit=` | Search CVEs and advisories by id or text → `Cve[]` |
| GET | `/cves/{id}` | Full `Cve` detail: scores, EPSS, KEV fields, references, affected products, fix versions, timeline, asset hits, advisories |
| GET | `/cves/{id}/explain` | Plain-language `Explanation`: `headline`, `risk_level`, `recommendation`, `sentences[]` |
| GET | `/notifications?unread=true\|false&limit=N` | `Notification[]`; legacy `title`/`body` text remains, and emitters additionally provide `project_id`, `project_name`, `engine`, `cve_id`, `vuln_id`, `counts` (JSON object) and `ok`. Fields are `null` on legacy rows that predate structured emission |
| POST | `/notifications/{id}/read` · `/notifications/{id}/unread` | Toggle read state |
| POST | `/notifications/read-all` | Mark all read |
| DELETE | `/notifications/{id}` | Delete |

## Watchlists

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/watchlists` | Watchlists with item/unread counts |
| POST | `/watchlists` | `{name, description?}` |
| GET | `/watchlists/{id}` | Watchlist feed: items, matches, unread |
| DELETE | `/watchlists/{id}` | Delete (not the `default` list) |
| POST | `/watchlists/{id}/items` | `{kind, value, label?}` — `kind`: `keyword`, `product`, `vendor`, `cve`, `ecosystem`, `package` |
| DELETE | `/watch-items/{id}` | Remove one watched item |

## Projects, components, scans

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/projects` | `Project[]` with aggregate counts, last scan, schedule, tags. The finding buckets are disjoint: `resolved_findings` counts ONLY `resolved`, `ignored_findings` counts ONLY `ignored` — an ignored finding no longer inflates the resolved (awaiting-verification) number |
| POST | `/projects` | `{name, source_type: "local"\|"git"\|"image"\|"sbom", local_path?, source_uri?, description?, tags?, scan?: bool}` → `Project` (scan runs in the background when `scan` is true). A supplied `local_path` is validated (H2): `local` must be an existing **directory**, `sbom` an existing **file** — otherwise `400` `{"error": "… <path>"}` naming the path |
| GET | `/projects/{id}` | `{project, findings, runs, components, scan_progress}` — `scan_progress` is non-null while a scan runs (`step`, `detail`, `updated_at`) |
| PATCH | `/projects/{id}` | `{name?, description?, tags?, local_path?, source_uri?, schedule?}` — a supplied `local_path` is validated like at CREATE (`local`: existing directory, `sbom`: existing file; otherwise `400` naming the path) |
| DELETE | `/projects/{id}` | Remove project, inventory, findings, scans |
| POST | `/projects/{id}/scan` | Start a scan. Optional `?trigger=<wert>`: string, trimmed, 1–64 characters of `A–Z a–z 0–9 . _ -`; absent/empty → `manual`; anything else → `400` `{"error": …}`. The trigger is recorded in `scan_runs.trigger` (first-party values: `manual`, `initial`, `schedule`, `cli`, `verify`) → `{"started": true}`; the run appears under `/api/scans` |
| POST | `/projects/{id}/ignore` | `{vuln_id, reason?, review_by?, expires_at?, justification?}` — ignore one advisory across the project: every finding matched by `vuln_id` **or** `cve_id` is set to status `ignored` → `{"ignored": n}`; `404` for unknown projects. **Audit trail**: each matched finding gets an `ignored` event in its event log with the reason (missing/empty → `no reason recorded`), the `vuln_id` and — when set — `review by …` / `expires …`; re-ignoring appends a fresh event. **Governance**: `review_by` and `expires_at` are optional ISO dates (`YYYY-MM-DD`); `expires_at` must be in the future, anything malformed or past → `400` `{"error": …}` (nothing is written). `justification` is the optional structured CycloneDX `analysis.justification` value, validated against the CycloneDX 1.5 enumeration (`code_not_present`, `code_not_reachable`, `requires_configuration`, `requires_dependency`, `requires_environment`, `protected_by_compiler`, `protected_at_runtime`, `protected_at_perimeter`, `protected_by_mitigating_control`) — anything else → `400` (nothing is written); blank means not set. The decision is stored on the `ignored_vulns` row; re-ignoring replaces it (omitted governance fields are cleared). Expiry is recorded for review only — findings are **not** auto-un-ignored when it passes |
| PUT | `/projects/{id}/schedule` | `{enabled, interval_minutes}` |
| GET | `/projects/{id}/graph` | `{nodes[], edges[], note}` — nodes: `project:*`, `comp:*`, `cve:*`; edge kinds: `direct`, `dependency`, `vulnerability`. A shared CVE node contains identity only; finding-specific `severity`, `score`, `epss`, `kev`, `fix` and `fix_available` scalar values are `null` there. Each vulnerability edge carries its own finding's `score`, `epss`, `kev`, complete `fix_versions`, applicable `fix` and `fix_available`, so one finding never becomes the authority for another component |
| GET | `/projects/{id}/sbom?format=cyclonedx\|spdx\|vex\|raw` | Recorded SBOM of the last scan; `404` `{"error": "no scan recorded yet"}` until a scan has recorded an SBOM for the project. `vex` returns a conformant **CycloneDX 1.5 VEX document** (see [VEX export](#vex-export)) |
| GET | `/projects/{id}/scan-diff?from=<scan_id\|timestamp>&to=<scan_id\|timestamp>` | What changed between two scans of the project (see [Scan diff](#scan-diff)) |
| GET | `/projects/{id}/audit-verify` | Verify the tamper-evident hash chain over the project's finding events (see [Audit chain](#audit-chain)) → `{ok, checked, broken_at, total_events, unchained}`; `404` for unknown projects. `total_events`/`unchained` make the scope visible: a green `checked: 0` now says how many events exist and how many sit outside the chain (legacy/engine rows), so `ok` is not read into empty space |
| GET | `/projects/{id}/components?q=&outdated_only=true&vulnerable_only=true` | Components of the project |
| GET | `/components?project_id=&q=&outdated_only=true&vulnerable_only=true&page=&per_page=` | Inventory across projects → `{items[], total}` |
| GET | `/components/{id}` | `{component, findings, depends_on, required_by}` |
| POST | `/components/{id}/fix` | **Apply gate**: `{version?, apply?: bool}` — without `apply` (or `apply: false`) this is a pure preview: nothing is written and the response lists the files that *would* change → `{version, updated_files, skipped, command, manual, dry_run: true, applied: false, manifest_pins_old_version, manifest_pins}`. With `apply: true` the fix is written in place (supported lockfiles only, restricted to the project's local folder; symlinks are never followed — outside-project paths come back in `skipped`) → `{…, dry_run: false, applied: true}`; no automatic verification rescan is queued. `version` must be a semantic version and a real upgrade over the installed one (downgrades and free text → `400`); without `version` the smallest single upgrade that satisfies every `open`/`in_progress` finding on the component is used (same rule as the CLI — not the plain minimum over all recorded fix branches). `resolved`, `verified` and `ignored` findings are excluded by the active-detail fix path and never influence the target; an active finding without a usable fix makes the automatic target unavailable instead of being silently skipped. `command` is `null` when no safe package-manager command can be constructed. The preview only lists lockfiles that actually pin the component. The old `command` body field is ignored. **Tom#5 manifest pin read**: the response also carries `manifest_pins` — every exact version pin of the component found in a range-based manifest of its ecosystem (`{path, spec}`; npm `package.json` plain semver, cargo `Cargo.toml` `=x`, pypi `pyproject.toml` `name==x`) — and `manifest_pins_old_version: true` when one of them pins the *installed* (old) version, i.e. the next package-manager run would reinstall it and silently revert the fix. A range spec (`^4.17.20`) or a pin already at the target version is not flagged |
| GET | `/scans?project_id=` | Scan history (most recent 200 runs). A run whose inventory shrank while project exclude patterns were active carries an engine-agnostic scope note in its `engines` list: one extra entry `{engine: "scope", status: "ok", detail: "N component(s) excluded by project patterns (…) — their findings left the inventory with the components"}` — the drop reads as scoping, not as a plain success. The note never degrades the run status (`ok`); runs without a drop or without patterns carry no such entry |
| GET | `/scans/{id}` | Scan detail with per-engine outcomes (including the `scope` note when present) |
| POST | `/scans/{id}/cancel` | Mark a queued/running scan cancelled |
| POST | `/scans/cancel` | Cancel whatever scan is currently running (no id; the route the web UI calls) |

## Findings, remediation, tasks

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/audit?project=&limit=&offset=` | Durable finding audit snapshots, including findings deleted by a later cascade. `project` accepts an id, unique id prefix or exact case-insensitive name. Returns `{"items":[{"ts","action","actor","cve_id","component","version","severity","detail","project_id","project_name"}],"total":N}`; `total` is the full filtered count before paging. `cve_id`, `component`, `version` and `severity` are nullable depending on the event |
| GET | `/findings` | Query: `project_id`, `status` (comma separated: `open,in_progress,resolved,verified,ignored`; `active` = open/in_progress/resolved, `all` = no filter; default all), `severity` (comma separated: `critical,high,medium,low,unknown`; `all` = no filter), `kev=true`, `q` → `Finding[]`. **Every filter value is validated** (same vocabulary as the CLI): a bogus value — including one bad part of a comma list — is `400` `{"error": "invalid status value '…' (allowed: …)"}`, never a silent `200 []` |
| GET | `/findings/{id}` | `{finding, events, evidence, cve, explanation, explain_parts, suggested_fix, ignore}` — `explanation` is the composed plain-language text (EN, used by the CLI); `explain_parts` carries the same facts as structured fields so UI clients can compose them in their own language: `{affected_component, installed_version, fix_version, kev_added_at, epss_score, epss_percentile_present, recommendation_kind}` with `recommendation_kind ∈ {update, no_fix_urgent, check_advisory, no_action_verified, no_action_ignored, no_action}` — `ignore` is the finding's ignore decision from `ignored_vulns` (`{reason, review_by, expires_at, justification, ignored_at}`, all nullable except `ignored_at`) or `null` when the advisory is not ignored in the project; the row keyed by the finding's `vuln_id` wins over the one keyed by its `cve_id`. The `finding` object also carries `ignore_justification: string|null` directly (the structured CycloneDX value from `ignored_vulns.justification`); it is `null` for non-ignored findings and after un-ignore, even if an old governance row remains |
| PATCH | `/findings/{id}` | `{status?, priority?, notes?, workaround?, task_id?, clear_task?}` — `status` only accepts `open`, `in_progress`, `ignored`; resolution is driven by scans. `clear_task: true` unlinks the finding from its remediation task (same as `task_id: null`) |
| POST | `/findings/{id}/comment` | `{text}` → adds an activity event |
| POST | `/findings/{id}/verify` | Runs a synchronous verification rescan of the project (network on) → `{verified, finding, evidence, run}`; if the finding is already verified → `{verified: true, evidence, note}`. **Audit trail**: every attempt writes a `verification_started` event (actor `api`) at the click; the outcome lands as the engine's `verified` event — which now carries the scan reference (`· scan <run id>`) — or as a `verification_failed` event naming the run id / the failure. A finding removed by the rescan itself (exclude pattern) has its events cascaded and gets none |
| GET | `/findings/{id}/aipack` | `{pack}` — canonical Markdown AI brief (finding, component, vulnerability, evidence, task; `technical_details` capped at 1500 chars, at most 5 references). Assembled from local data only, no network. `404` for unknown ids |
| POST | `/findings/{id}/ai-advise` | `{prompt?: "impact"\|"plan"\|"ticket"\|custom instruction, text?: extra context}` → `{answer, sent_to}` — sends the pack as the system prompt to the configured OpenAI-compatible endpoint (`ai_base_url`, default local Ollama; 120 s timeout). `400` `{"error": "AI is not configured — enable it under Settings → AI and choose a model."}` while `ai_enabled` is off. Every request is manual; see the AI transport and redaction limits below. |
| POST | `/ai/test` | Probe an AI endpoint for the Settings → AI "Test connection" button: optional `{base_url?, model?, api_key?}` (empty `base_url`/`model` fall back to the stored settings, then to the built-in Ollama default) → `{ok, models, base_url, latency_ms, model_known, error}`. Does not require `ai_enabled`; the key is not used as a response field, but raw provider error excerpts remain a redaction gate (PRIV-03). **Security**: only an `api_key` supplied in the request body is ever sent (as Bearer) — the stored `ai_api_key` is never used by this endpoint; without `ai_enabled` the target is restricted to `https` (any host) or plain `http` on loopback (`127.0.0.1`, `localhost`, `::1`) — anything else is refused with `400`; redirects are not followed |
| GET | `/remediation-events?limit=` | Recent finding events across projects |
| GET | `/tasks` | Remediation tasks with finding progress |
| POST | `/tasks` | `{title, description?, priority?, owner?, due_date?, finding_ids[]?}` |
| GET | `/tasks/{id}` | The task object |
| PATCH | `/tasks/{id}` | `{title?, description?, status?, priority?, owner?, due_date?}` |
| DELETE | `/tasks/{id}` | Delete the task (findings are unlinked) |

### AI transport and redaction limits

- The current `POST /findings/{id}/ai-advise` and CLI advise paths pass the explicit remote-HTTP opt-in when `ai_enabled=true`; a non-loopback `http://` `ai_base_url` can receive the finding pack and optional Bearer key. Use HTTPS or loopback until PRIV-01 is fixed.
- The connection test has a separate policy: without `ai_enabled` it allows HTTPS or loopback HTTP; with `ai_enabled=true` it also permits remote plain HTTP. It never uses the stored `ai_api_key`; only a key supplied in the test body is sent.
- `sent_to`/`base_url` are sanitized where the URL policy can identify credentials, but raw provider error excerpts and non-string secret values are not complete redaction boundaries (PRIV-03/PRIV-04). Do not put credentials in URLs or logs.

### Structured remediation and verification fields

`GET /api/findings` returns the stored finding rows. The structured remediation/verification enrichment described here is added by **`GET /api/findings/{id}`**; list responses leave those detail-only fields `null` or empty. `GET /api/findings/{id}/aipack` uses the same local derivations, but assembling the pack does not contact a scanner, an advisory feed or an AI provider.

| Field | Actual contract |
| --- | --- |
| `status` / `fix_state` | They are independent. `fix_state: "fixed"` is scanner/advisory state, not proof that the installed component was upgraded or that a rescan verified the fix. A finding can therefore remain `open` or `in_progress` with `fix_state: "fixed"`; a confirming rescan and the normal status workflow are still required. |
| `affected_range` | The explicit component/SBOM metadata range first, then a unique scanner `matched_rule` segment of the form `affected by <constraint>`. It is `null` when no unambiguous range is recorded. Fix versions alone are never converted into an affected range. |
| `affects_installed_version`, `installed_satisfies_fix` | Detail-only nullable booleans derived by comparing `component_version` with the usable `fix_versions`. `installed_satisfies_fix: true` means the installed version is at or above **at least one** listed fix; `affects_installed_version` is its negation. Both are `null` without an installed version or a usable fix. These are fix-version checks, not an evaluation of `affected_range`, reachability or exploitability. |
| `aliases` | Other advisory identifiers reported for the same finding, excluding the canonical id. Aliases are informational: they do not merge findings by themselves and are not engine corroboration. |
| `corroborated_by` | Additional engine/source names explicitly recorded as complete tokens in `matched_rule` (for example `also reported by …`), excluding the primary `engine`. Matching uses token boundaries, not substrings: `osv-scanner` does not also produce `osv`. It is `[]` when no corroboration is recorded; aliases do not fill this array. |
| `score_source`, `cvss_vector`, `published`, `cwes` | `score_source` is derived only when the finding's actual finite `score` equals a recorded CVSS/EPSS value; matching preference is `cvss31` → `cvss40` → `cvss2` → `epss`, otherwise the finding's own score is `scanner`. Field presence alone is not provenance, and a missing score yields `null`. `cvss_vector` prefers the CVE row's v3.1 vector and then v4.0. `published` and `cwes` come from the joined CVE row; they are `null`/`[]` when that information is absent. No score, date, vector or CWE is invented. |
| `component_context` | `null` when there are no sibling findings and no explicit usage/reachability signal; otherwise an object with `component_id`, `component_name`, `installed_version`, `sibling_open_findings`, `consolidated_min_fix`, `usage_signal` and `reachability`. Siblings are other findings on the same component with status `open` or `in_progress`; the current finding is not repeated in that list. When a context exists, `consolidated_min_fix` is the conservative covering target over the **current finding, its CVE branch fix candidates and every open/in_progress sibling (including their CVE branch lists)**, or `null` when candidates are missing, malformed or ambiguous. This also applies when the context exists only because of usage/reachability metadata and there are no siblings. `reachability` is nested in `component_context` and is the current source of truth; top-level `finding.reachability` is only a deprecated legacy fallback for older backends, with nested values taking precedence. Usage and reachability are explicit signals only; dependency directness or `usage_signal` never proves reachability. |
| `suggested_fix` | Uses the same DB-aware conservative selection as the CLI and AI pack: an existing `component_context.consolidated_min_fix` is authoritative; otherwise the current finding and its CVE branch candidates are considered, including open siblings when a context can be built. It never returns the first raw scanner string, and malformed/ambiguous candidates yield `null`. |
| `location`, `owner`, `managed_by` | Optional explicit metadata only. `owner` accepts an explicit owner or an unambiguous `owner_user` + `owner_group` pair. `managed_by` does not infer management from `found_by`, ecosystem or a path. Unknown, partial or conflicting values remain `null`. |
| `upgrade_blocked`, `remediation_constraint` | `upgrade_blocked` is surfaced only from an explicit boolean. `remediation_constraint` is explicit text, or the canonical `system-managed` value when explicit metadata proves system management. A path, owner or ecosystem alone is not such proof; unknown or conflicting evidence stays `null`. |
| `usage_signal` | Optional explicit usage/exposure signal, mirrored in `component_context.usage_signal` when a context exists. It is distinct from reachability and remains `null` when no unambiguous signal is recorded. |

#### Metadata producers and conservative unknowns

Scanner and inventory/SBOM importers emit metadata only for explicitly labelled, unambiguous scalar fields. CycloneDX properties and SPDX external references use the same whitelist as scanner artifacts. Identity fields such as PURL, CPE, `foundBy`, `direct` and component type are not remediation facts. In particular, a Syft package source-file location is not promoted to an installation path, and a scanner's advisory-specific affected range is kept on the finding's `matched_rule` fallback rather than copied to every finding on a component.

Unknown sentinels, empty values, `null`, arrays/objects, malformed booleans and conflicting values are not promoted to facts. Generated metadata is merged by producer without overwriting explicit values; stale generated values can be removed on a later scan. The public detail API exposes an unavailable scalar as `null`, an unavailable list as `[]`, and an unavailable component context as `null`. This is deliberately conservative: clients must not turn an unknown path, owner, manager, constraint, usage signal or reachability value into a claim. No Apple-specific path, owner or system-Ruby fact is inferred by this contract; any such fact must come from explicit recorded metadata.

The AI pack is a **read-only handoff**, not an execution plan. It carries the recorded structured fields and component context, including explicit nested `usage_signal`/`reachability`; only an absent reachability value is reported as `unknown`, never inferred from presence. Its guardrails prohibit commands or system changes without explicit user approval, require path/usage verification, and require an approved migration or documented risk acceptance for system-managed remediation. The pack does not authorize deleting system files or applying an upgrade.

## Reports

| Method | Path (relative to /api) | Description |
| --- | --- | --- |
| GET | `/reports/{scope}/{format}?project_id=` | `scope`: `exposure`, `projects` (alias `assets`), `findings`, `remediation` (alias `tasks`), `intelligence`, `feed`, `full`. `format`: `html`, `pdf`, `json`, `csv`, `feed_csv`. `csv` on the `feed` scope returns feed rows. Returns the document with `Content-Disposition: attachment` |

## VEX export

`GET /api/projects/{id}/sbom?format=vex` returns a **CycloneDX 1.5 VEX document** (P2.16). The previous export was an OpenVEX-flavoured JSON-LD (`@context`, `@ephemora`, `statements`) that external tools could not consume: products carried internal database ids and the `justification` field violated the OpenVEX enum. The CycloneDX format was chosen over a repaired OpenVEX because the finding data model maps onto its vulnerability vocabulary one to one (ratings ← severity/score, `analysis.state` ← status + verification, `analysis.detail` ← ignore reason/notes, `recommendation` ← fix versions, `workaround` ← workaround, `source.name` ← engine), the same status mapping already used by the `cyclonedx` SBOM export applies, and the document carries the affected components (with purls) so every `affects[].ref` resolves.

Schema per vulnerability entry:

- `id` — canonical advisory id (CVE when present, otherwise GHSA/RUSTSEC/…), `source.name` — the engine that found it
- `ratings[]` — `{severity, score?}` from the stored severity/CVSS score (no score → severity only; `unknown` severity passes through, a valid CycloneDX enum value)
- `analysis.state` — CycloneDX enum: `open` → `exploitable`, `in_progress` → `in_triage`, `ignored` with a reason/notes **or a structured justification** → `not_affected`, `ignored` **without any detail and without a justification** → `in_triage` (an ignore without a reason claims nothing externally — nothing is asserted without a justification), `resolved` + verified → `resolved`, `resolved` unverified → `in_triage` (an unverified fix must not claim `resolved` externally)
- `analysis.detail` — the **ignore reason** from `ignored_vulns` (matched by `vuln_id` or `cve_id`) for ignored findings; otherwise the user's notes. `analysis.justification` (Diana#7) — the structured CycloneDX value from the ignore decision, emitted only on a `not_affected` claim when the ignore explicitly carries one (validated against the CycloneDX 1.5 enumeration at the ignore endpoint); a free-text reason is never mapped into the enum, and an empty string would violate the spec
- `recommendation` — `Upgrade to <fix versions>` when fixes are recorded; `workaround` when present; `description` — the advisory title when present
- `affects[].ref` — the affected component's `bom-ref`; the referenced components are included in the document's `components` array (unaffected components stay out)
- `properties` — `ephemora:status` (raw status), `ephemora:engine`, `ephemora:verified` — the EPHEMORA-internal state beyond the spec; plus the ignore governance dates when set: `ephemora:review-by` and `ephemora:expires` (from the `ignored_vulns` row, so external consumers see when the acceptance is due for review or expires)

Compatibility: this is a **clean format switch**. No consumer of the old fields exists in the repo (the UI downloads the file, it does not parse it); the remediation state the old `ephemora` object carried is preserved as `ephemora:*` properties. The CLI `trace project sbom --format vex` emits the same document.

```jsonc
// GET /api/projects/{id}/sbom?format=vex
{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "serialNumber": "urn:uuid:…",
  "metadata": { "timestamp": "…", "tools": { "components": [ { "type": "application", "name": "TRACE by Ephemora", "version": "…" } ] },
                "component": { "type": "application", "bom-ref": "<project id>", "name": "Storefront" } },
  "components": [ { "type": "library", "bom-ref": "<component id>", "name": "vite", "version": "5.4.21", "purl": "pkg:npm/vite@5.4.21" } ],
  "vulnerabilities": [ {
    "id": "CVE-2026-112942", "source": { "name": "osv-scanner" },
    "ratings": [ { "severity": "high", "score": 7.5 } ],
    "recommendation": "Upgrade to 6.4.4",
    "analysis": { "state": "not_affected", "detail": "not reachable in this deployment" },
    "affects": [ { "ref": "<component id>" } ],
    "properties": [ { "name": "ephemora:status", "value": "ignored" }, { "name": "ephemora:engine", "value": "osv-scanner" }, { "name": "ephemora:verified", "value": "false" } ]
  } ]
}
```

## Scan diff

`GET /api/projects/{id}/scan-diff?from=<scan_id|timestamp>&to=<scan_id|timestamp>` (P2.14) reports what changed between two scans of **one** project. Both endpoints accept a scan run id of the project or an ISO timestamp — a timestamp resolves to the latest finished run that started at or before it. Invalid values (unknown id, unparseable timestamp, timestamp before any run, unfinished run, `from` after `to`, same run twice) → `400` `{"error": …}`; unknown project → `404`. Machine-readable JSON only — it is a diff query, not a report scope.

A finding is *present in a run's results* when it was first seen at or before the run finished and was not resolved by then. Buckets:

- `new[]` — not present in `from`, present in `to` (first detected by a scan between the two, too)
- `resolved[]` — present in `from`, gone in `to` (resolved by `to` itself or by a scan in between)
- `changed[]` — present in both with a status transition strictly after `from` finished and up to `to` finished; each entry is `{finding, status_changed_at, events[]}` where `events[]` are the finding's `finding_events` inside that window (verify/ignore/reopen/comment …) as the what-changed evidence. Severity/score refreshes are no status transitions and do not move a finding into `changed`
- `counts` — `{new, resolved, changed, unchanged, by_severity}` with `by_severity[severity][bucket]` for every stored severity (`critical`, `high`, `medium`, `low`, `unknown`)

```jsonc
// GET /api/projects/{id}/scan-diff?from=<scan_id>&to=<scan_id>
{
  "project_id": "…",
  "runs": { "from": { "id": "…", "started_at": "…", "finished_at": "…", "…": "…" },
            "to":   { "id": "…", "started_at": "…", "finished_at": "…", "…": "…" } },
  "new": [ { "id": "…", "vuln_id": "GHSA-…", "severity": "critical", "status": "open", "first_seen": "…", "…": "…" } ],
  "resolved": [ { "id": "…", "…": "…" } ],
  "changed": [ { "finding": { "id": "…", "status": "verified", "…": "…" },
                 "status_changed_at": "…",
                 "events": [ { "action": "verified", "detail": "…", "actor": "scan", "created_at": "…" } ] } ],
  "counts": { "new": 1, "resolved": 1, "changed": 1, "unchanged": 12,
              "by_severity": { "critical": { "new": 1, "resolved": 0, "changed": 0 },
                               "high": { "new": 0, "resolved": 1, "changed": 0 },
                               "medium": { "new": 0, "resolved": 0, "changed": 1 },
                               "low": { "new": 0, "resolved": 0, "changed": 0 },
                               "unknown": { "new": 0, "resolved": 0, "changed": 0 } } }
}
```

## Audit chain

Every event a finding's audit trail receives through the application is chained with SHA-256 (P1.7): `finding_events` carries the nullable columns `prev_hash` (the hash of the previous chained event of the same finding, `""` for the first one — the chain genesis) and `hash`. The hash input is a fixed canonical contract — fields in exactly this order, joined with the ASCII unit separator U+001F:

```
prev_hash ∥ id ∥ created_at ∥ finding_id ∥ action ∥ actor ∥ detail
```

`id` is the row id (decimal), a NULL `detail` and the chain genesis hash as the empty string, and the digest is lowercase hex. The `actor` records the call context: `cli` for CLI actions, `api` for actions through this HTTP API — every serve-side path, including reopen/un-ignore, records `api` consistently — `engine` for events the scan engine writes directly. Events written before the chain existed (actor `user`) keep their stored values — existing rows are never rewritten.

`GET /api/projects/{id}/audit-verify` recomputes the chain over the project's findings and returns:

```jsonc
// GET /api/projects/{id}/audit-verify
{ "ok": true, "checked": 2, "broken_at": null, "total_events": 3, "unchained": 1 }   // honest trail: 2 chained events verified, 1 legacy/engine row outside the chain
{ "ok": false, "checked": 1, "broken_at": 42, "total_events": 5, "unchained": 2 }    // event row 42's content or link no longer matches
```

- `checked` counts the chained (hashed) events that verified; `broken_at` is the row id of the first mismatch and `null` when the chain holds. `total_events` counts every event row in scope and `unchained` how many of them sit outside the chain — `checked + unchained == total_events`, so a green `checked: 0` is readable as "no chained events exist", not as "everything verified"
- Events without a hash are outside the chain and pass unchecked: the legacy prefix written before P1.7 and engine events written directly by the scanner. The chain starts at a finding's first hashed event and continues across unchained rows with the last known hash — the legacy segment start is valid by definition.
- Deleting a chained middle row breaks the next row's link and is detected (`broken_at` = the following row). Deleting trailing rows, whole unchained rows or a whole finding (its events cascade with it) is not detectable — a hash chain cannot prove the absence of an append-only log's tail.
- `404` for unknown projects; unknown paths answer `404`, a wrong method on this GET-only route `405` — both with the documented `{"error": …}` body.

## Example responses

```jsonc
// GET /api/status
{
  "running": true, "paused": false, "online": true, "o_state": "new",
  "unread_notifications": 0, "unread_feed": 5523, "critical_assets_unread": 0,
  "next_source": ["NVD", "2026-12-16T05:38:00Z"], "next_scan": null,
  "rss_mb": 122.4, "cpu_percent": 1.2, "active": []
}

// GET /api/findings/{id}
{
  "finding": { "id": "…", "cve_id": "CVE-2026-112942", "severity": "high", "status": "verified",
               "project_name": "Storefront web app", "component_name": "vite", "fix_versions": ["6.4.4"], "ignore_justification": "code_not_reachable", "…": "…" },
  "events": [ { "action": "detected", "actor": "scan", "created_at": "…" }, { "action": "verified", "…": "…" } ],
  "evidence": { "finding_id": "…", "component_id": "…", "project_id": "…", "cve_id": "CVE-2026-112942",
                "raw_vid": "GHSA-587h-7wmj-h5pm", "before_version": "5.4.21", "after_version": "6.4.4",
                "before_fix_ok": false, "after_fix_ok": true,
                "before_ids": ["CVE-2026-112942"], "after_ids": [], "gone_ids": ["CVE-2026-112942"], "new_ids": [],
                "scans": ["<before scan id>", "<after scan id>"] },
  "explanation": { "headline": "CVE-2026-112942 · …", "risk_level": "none",
                   "recommendation": "No action required. The fix was verified.", "sentences": ["…"] },
  "suggested_fix": "6.4.4",
  "ignore": { "reason": "not reachable in this deployment", "review_by": "2026-01-31",
              "expires_at": "2026-12-31", "ignored_at": "2026-02-01T10:00:00.000Z" }
}
```
