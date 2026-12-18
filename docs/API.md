# Local HTTP API

The engine exposes a small JSON API on loopback. The desktop shell starts it on a **random free port on `127.0.0.1`** and passes the port to the webview; `trace serve --addr 127.0.0.1:47820` runs it on a fixed port for browser development and scripting.

- Base path: `/api`
- Content type: `application/json` (Report downloads: `text/html`, `text/csv`, `application/pdf`)
- Errors: non-2xx with `{"error": "message"}` (`404` for unknown ids **and unknown paths**, `400` for invalid input, `503` when an endpoint needs the engine and it is not running)
- Authentication: every request needs the session token — header `X-Ephemora-Token: <token>`, or `?token=…` for SSE and downloads. The desktop app injects its per-launch token automatically; `trace serve` prints its token at startup (override with `EPHEMORA_API_TOKEN`). Without a valid token the API answers `401`, from a non-allowlisted origin `403`.
- The listener is bound to loopback only and is intended for the local UI and scripts on the same machine.

```bash
TOKEN=…   # printed by `trace serve` at startup
curl -s -H "X-Ephemora-Token: $TOKEN" http://127.0.0.1:47820/api/status | jq
```

## System

| Method | Path | Description |
| --- | --- | --- |
| GET | `/status` | Engine status: `o_state` (`none`/`new`/`critical`), unread counts, `paused`, `pid`, `version`, `rss_mb`, `cpu_percent`, `uptime_seconds`, `next_source`, `next_scan`, `active`, `sources`, `timers` |
| GET | `/bootstrap` | `{status, version, sources, tools, history}` — everything the UI needs at load |
| GET | `/events` | Server-sent events stream. Each message is an unnamed event whose `data:` is the kind — `feed`, `projects`, `findings`, `components`, `settings` or `status` — except scan progress, which arrives as a JSON object (`{"kind":"scan","project_id":…,"step":…,"detail":…}`); a `ping` keep-alive in between |
| GET | `/tools` | Scanner capability report (`engine`, `role`, `available`, `version`, `path`, `enabled`) |
| GET | `/sources` | Feed sources with state (`enabled`, `interval_minutes`, `last_run_at`, `last_success_at`, `last_error`, `items_total`, `state`) |
| PATCH | `/sources/{id}` | `{enabled?, interval_minutes?}` |
| POST | `/sources/{id}/sync` | Sync one source now |
| POST | `/sources/sync-all` | Sync all enabled sources now |
| GET | `/log?limit=N` | Activity log entries (default 200) |
| GET | `/settings` | All settings as a JSON object |
| PATCH | `/settings` | Set any keys (`{"service_paused": true}`); `status` is ignored |
| POST | `/engine/tick` | Run any due source syncs and scheduled scans immediately |
| GET | `/update-check` | Proxy-fetch the update manifest configured in the `update_manifest_url` setting (https only, 10 s timeout, 64 KiB cap) → the manifest JSON, or `{"available": false}` on any failure (unset URL, non-https, network error, bad JSON) |
| POST | `/engine/check` | "Check now": runs due feed sources synchronously (bounded wait) → per-source result (new items, affected assets, sources not due yet, already-running, timed-out); `{"paused": true}` without a running engine |

## Exposure

| Method | Path | Description |
| --- | --- | --- |
| GET | `/exposure` | `Exposure`: totals (`projects_total`, `components_total`, `open_findings`, `critical_findings`, `high_findings`, `kev_findings`, `verified_findings`, `resolved_unverified`, `outdated_components`), `projects[]`, `top_risks[]`, `scope_note` |

## Feed & vulnerabilities

| Method | Path | Description |
| --- | --- | --- |
| GET | `/feed` | Query: `kind`, `severity`, `source`, `product`, `since` (`24h`/`7d`/`30d`/`90d`/ISO), `unread=true`, `affected=true`, `q` → `{items[], total}` |
| GET | `/feed/stats` | Counts by kind/severity/source and unread total |
| GET | `/feed/{id}` | `{item, cve}` — one feed entry with its CVE/advisory record |
| POST | `/feed/{id}/read` | Mark read/unread (`{read?: bool}`, default true) |
| POST | `/feed/read-all?cve_id=…` | Mark all entries read (or only those of one CVE) → `{ok, updated}` |
| DELETE | `/feed/{id}` | Delete a feed entry |
| GET | `/cves/search?q=&limit=` | Search CVEs and advisories by id or text → `Cve[]` |
| GET | `/cves/{id}` | Full `Cve` detail: scores, EPSS, KEV fields, references, affected products, fix versions, timeline, asset hits, advisories |
| GET | `/cves/{id}/explain` | Plain-language `Explanation`: `headline`, `risk_level`, `recommendation`, `sentences[]` |
| GET | `/notifications?unread=true\|false&limit=N` | `Notification[]` |
| POST | `/notifications/{id}/read` · `/unread` | Toggle read state |
| POST | `/notifications/read-all` | Mark all read |
| DELETE | `/notifications/{id}` | Delete |

## Watchlists

| Method | Path | Description |
| --- | --- | --- |
| GET | `/watchlists` | Watchlists with item/unread counts |
| POST | `/watchlists` | `{name, description?}` |
| GET | `/watchlists/{id}` | Watchlist feed: items, matches, unread |
| DELETE | `/watchlists/{id}` | Delete (not the `default` list) |
| POST | `/watchlists/{id}/items` | `{kind, value, label?}` — `kind`: `keyword`, `product`, `vendor`, `cve`, `ecosystem`, `package` |
| DELETE | `/watch-items/{id}` | Remove one watched item |

## Projects, components, scans

| Method | Path | Description |
| --- | --- | --- |
| GET | `/projects` | `Project[]` with aggregate counts, last scan, schedule, tags |
| POST | `/projects` | `{name, source_type: "local"\|"git"\|"image"\|"sbom", local_path?, source_uri?, description?, tags?, scan?: bool}` → `Project` (scan runs in the background when `scan` is true) |
| GET | `/projects/{id}` | `{project, findings, runs, components, scan_progress}` — `scan_progress` is non-null while a scan runs (`step`, `detail`, `updated_at`) |
| PATCH | `/projects/{id}` | `{name?, description?, tags?, local_path?, source_uri?, schedule?}` |
| DELETE | `/projects/{id}` | Remove project, inventory, findings, scans |
| POST | `/projects/{id}/scan` | Start a scan. Optional `?trigger=<wert>`: string, trimmed, 1–64 characters of `A–Z a–z 0–9 . _ -`; absent/empty → `manual`; anything else → `400` `{"error": …}`. The trigger is recorded in `scan_runs.trigger` (first-party values: `manual`, `initial`, `schedule`, `cli`, `verify`) → `{"started": true}`; the run appears under `/scans` |
| POST | `/projects/{id}/ignore` | `{vuln_id, reason?, review_by?, expires_at?}` — ignore one advisory across the project: every finding matched by `vuln_id` **or** `cve_id` is set to status `ignored` → `{"ignored": n}`; `404` for unknown projects. **Audit trail**: each matched finding gets an `ignored` event in its event log with the reason (missing/empty → `no reason recorded`), the `vuln_id` and — when set — `review by …` / `expires …`; re-ignoring appends a fresh event. **Governance**: `review_by` and `expires_at` are optional ISO dates (`YYYY-MM-DD`); `expires_at` must be in the future, anything malformed or past → `400` `{"error": …}` (nothing is written). The decision is stored on the `ignored_vulns` row; re-ignoring replaces it (omitted governance fields are cleared). Expiry is recorded for review only — findings are **not** auto-un-ignored when it passes |
| PUT | `/projects/{id}/schedule` | `{enabled, interval_minutes}` |
| GET | `/projects/{id}/graph` | `{nodes[], edges[], note}` — nodes: `project:*`, `comp:*`, `cve:*`; edge kinds: `direct`, `dependency`, `vulnerability` |
| GET | `/projects/{id}/sbom?format=cyclonedx\|spdx\|vex\|raw` | Recorded SBOM of the last scan; `404` `{"error": "no scan recorded yet"}` until a scan has recorded an SBOM for the project |
| GET | `/projects/{id}/components?q=&outdated_only=true&vulnerable_only=true` | Components of the project |
| GET | `/components?project_id=&q=&outdated_only=true&vulnerable_only=true&page=&per_page=` | Inventory across projects → `{items[], total}` |
| GET | `/components/{id}` | `{component, findings, depends_on, required_by}` |
| POST | `/components/{id}/fix` | **Apply gate**: `{version?, apply?: bool}` — without `apply` (or `apply: false`) this is a pure preview: nothing is written and the response lists the files that *would* change → `{version, updated_files, skipped, command, manual, dry_run: true, applied: false}`. With `apply: true` the fix is written in place (supported lockfiles only, restricted to the project's local folder; symlinks are never followed — outside-project paths come back in `skipped`) → `{…, dry_run: false, applied: true}`; no automatic verification rescan is queued. `version` must be a semantic version and a real upgrade over the installed one (downgrades and free text → `400`); without `version` the smallest recorded fix version that upgrades the installed one is used (same rule as the CLI). The old `command` body field is ignored. |
| GET | `/scans?project_id=` | Scan history (most recent 200 runs) |
| GET | `/scans/{id}` | Scan detail with per-engine outcomes |
| POST | `/scans/{id}/cancel` | Mark a queued/running scan cancelled |
| POST | `/scans/cancel` | Cancel whatever scan is currently running (no id; the route the web UI calls) |

## Findings, remediation, tasks

| Method | Path | Description |
| --- | --- | --- |
| GET | `/findings` | Query: `project_id`, `status` (comma separated: `open,in_progress,resolved,verified,ignored`; default all), `severity`, `kev=true`, `q` → `Finding[]` |
| GET | `/findings/{id}` | `{finding, events, evidence, cve, explanation, suggested_fix}` |
| PATCH | `/findings/{id}` | `{status?, priority?, notes?, task_id?}` — `status` only accepts `open`, `in_progress`, `ignored`; resolution is driven by scans |
| POST | `/findings/{id}/comment` | `{text}` → adds an activity event |
| POST | `/findings/{id}/verify` | Runs a synchronous verification rescan of the project (network on) → `{verified, finding, evidence, run}`; if the finding is already verified → `{verified: true, evidence, note}` |
| GET | `/findings/{id}/aipack` | `{pack}` — canonical Markdown AI brief (finding, component, vulnerability, evidence, task; `technical_details` capped at 1500 chars, at most 5 references). Assembled from local data only, no network. `404` for unknown ids |
| POST | `/findings/{id}/ai-advise` | `{prompt?: "impact"\|"plan"\|"ticket"\|custom instruction, text?: extra context}` → `{answer, sent_to}` — sends the pack as the system prompt to the configured OpenAI-compatible endpoint (`ai_base_url`, default local Ollama; 120 s timeout). `400` `{"error": "AI is not configured — enable it under Settings → AI and choose a model."}` while `ai_enabled` is off. Every request is manual |
| POST | `/ai/test` | Probe an AI endpoint for the Settings → AI "Test connection" button: optional `{base_url?, model?, api_key?}` (empty `base_url`/`model` fall back to the stored settings, then to the built-in Ollama default) → `{ok, models, base_url, latency_ms, model_known, error}`. Does not require `ai_enabled`; never echoes the API key. **Security**: only an `api_key` supplied in the request body is ever sent (as Bearer) — the stored `ai_api_key` is never used by this endpoint; without `ai_enabled` the target is restricted to `https` (any host) or plain `http` on loopback (`127.0.0.1`, `localhost`, `::1`) — anything else is refused with `400`; redirects are not followed |
| GET | `/remediation-events?limit=` | Recent finding events across projects |
| GET | `/tasks` | Remediation tasks with finding progress |
| POST | `/tasks` | `{title, description?, priority?, owner?, due_date?, finding_ids[]?}` |
| GET | `/tasks/{id}` | The task object |
| PATCH | `/tasks/{id}` | `{title?, description?, status?, priority?, owner?, due_date?}` |
| DELETE | `/tasks/{id}` | Delete the task (findings are unlinked) |

## Reports

| Method | Path | Description |
| --- | --- | --- |
| GET | `/reports/{scope}/{format}?project_id=` | `scope`: `exposure`, `projects` (alias `assets`), `findings`, `remediation` (alias `tasks`), `intelligence`, `feed`, `full`. `format`: `html`, `pdf`, `json`, `csv`, `feed_csv`. `csv` on the `feed` scope returns feed rows. Returns the document with `Content-Disposition: attachment` |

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
               "project_name": "Storefront web app", "component_name": "vite", "fix_versions": ["6.4.4"], "…": "…" },
  "events": [ { "action": "detected", "actor": "scan", "created_at": "…" }, { "action": "verified", "…": "…" } ],
  "evidence": { "finding_id": "…", "component_id": "…", "project_id": "…", "cve_id": "CVE-2026-112942",
                "raw_vid": "GHSA-587h-7wmj-h5pm", "before_version": "5.4.21", "after_version": "6.4.4",
                "before_fix_ok": false, "after_fix_ok": true,
                "before_ids": ["CVE-2026-112942"], "after_ids": [], "gone_ids": ["CVE-2026-112942"], "new_ids": [],
                "scans": ["<before scan id>", "<after scan id>"] },
  "explanation": { "headline": "CVE-2026-112942 · …", "risk_level": "none",
                   "recommendation": "No action required. The fix was verified.", "sentences": ["…"] },
  "suggested_fix": "6.4.4"
}
```
