# Command-line interface (`trace`) — TRACE by Ephemora

The CLI links the same engine library as the desktop app and works on the same SQLite database (`~/.ephemora-trace/trace.db`, or `--db PATH` / `EPHEMORA_DB`, or `$EPHEMORA_DATA_DIR/trace.db`). The central `data_dir` and cache remain derived from `EPHEMORA_DATA_DIR` (default `~/.ephemora-trace`); a custom `--db`/`EPHEMORA_DB` path does not make the database parent the cache directory. It does not need the desktop app or the HTTP server to be running: scans, fixes, reports and verification run in-process.

```bash
cargo build -p ephemora-core --bin trace --release
alias trace="$PWD/target/release/trace"
```

Every command accepts `--db <PATH>` (shown as a global option on each subcommand). Commands that print lists usually accept `--json` for machine-readable output. Running `trace` without any arguments prints the help and exits `0` — a help request is not a usage error (usage errors still exit `2`).

## Global

| Command | Description |
| --- | --- |
| `trace init` | Create the database if missing, seed sources/settings and print paths |
| `trace status [--json]` | Tray state (`O` / `O!`), unread counts, next source sync and scheduled scan |
| `trace doctor` | Check database, scanners, exposure totals and source state. Transient upstream problems (rate limits, HTTP 5xx responses, timeouts, DNS failures, connection refused/reset) are warnings; real errors exit with code 2 |
| `trace tools` | List external scanners with STATE (`available` / `missing` / `disabled` = switched off in settings), version and role — missing tools get an install hint, and an engine degraded in the most recent scan shows its `last run` status and reason |
| `trace serve [--addr 127.0.0.1:47820]` | Run the HTTP API, SSE and the background loop (source syncs, scheduled scans) in the foreground. `--addr` must resolve to loopback; non-loopback addresses are rejected before the database/server starts. The server generates a per-process session token (or uses `EPHEMORA_API_TOKEN`) and does not print it; clients authenticate with the `X-Ephemora-Token` header |
| `trace settings list \| get <key> \| set <key> <value>` | Read or write settings (values parsed as JSON, falling back to string). Secret keys (`ai_api_key`, `nvd_api_key`, `github_token`, `api_token`) print masked (`••••` + last 4); the real `api_token` is never printed. Token rotation requires a server restart; API `PATCH` rejects a real rotation with `409`. Scanner settings use the canonical `engines` keys and legacy aliases described in [SCANNERS.md](SCANNERS.md#scanner-settings) |
| `trace exposure [--json]` | My Exposure summary |
| `trace audit list [--project ID\|PREFIX\|Name] [--limit N] [--offset N] [--json]` | Durable finding audit snapshots, including events for findings deleted later |
| `trace mcp` | Run the read-only MCP server for AI assistants (JSON-RPC over stdio) — see [MCP server](#mcp-server-ai-assistants) |

## List output: columns and legends

The list commands print a header line and a one-line legend under the table, so the abbreviated columns are readable without this document (`--json` output is unchanged):

| Command | Columns | Legend |
| --- | --- | --- |
| `project list` | ID, TYPE, COMPS, CRIT, HIGH, OPEN, NAME | `comps` = components · `crit`/`high` = open findings with that severity · `open` = all open findings |
| `finding list` | SEV, STATUS, CVE/ADVISORY, PROJECT · COMPONENT, ID | STATUS tags: `OPEN` = open, `WIP` = in progress, `RES` = resolved, `VERIFIED` = confirmed by a rescan, `IGN` = ignored · `ID` = short finding id (a unique prefix works for every finding subcommand) |
| `project history` | STARTED, STATUS, TRIGGER, PROJECT, COMPS, NEW, RESOLVED, VERIFIED, MS | `NEW`/`RESOLVED`/`VERIFIED` = finding changes made by that scan · `MS` = scan duration |
| `feed sources` | SOURCE, EVERY, LAST RUN, STATE | `items stored` = feed entries currently kept locally from this source (all syncs, after retention) — not the per-run fetch count `feed sync` reports |

### `--json` list envelope: one convention for all list commands

Every list command's `--json` output is **one object — `{"items": [...], "total": N}` — never a bare array**. `total` is the full match count BEFORE `--limit`/`--offset` cut the page, so `items.length < total` means more rows exist. The paginated lists (`feed list`, `component list`, `audit list`) additionally carry `limit` and `offset` fields.

Compatibility: `project list`, `finding list`, `project history` and `vuln search` printed a bare array before this convention — scripts must switch from `jq '.[0].id'` to `jq '.items[0].id'`. The HTTP API shapes are **unchanged** and are documented per endpoint in [API.md](API.md) (the API does not share one list envelope).

### `--json` support by command

Commands that print lists or structured data accept `--json` for
machine-readable output (stdout stays clean; progress/diagnostics go to
stderr):

| Command | `--json` |
| --- | --- |
| `trace status` | ✓ |
| `trace exposure` | ✓ |
| `trace feed list` | ✓ |
| `trace feed show` | ✓ |
| `trace feed sync` | ✓ (per-source outcomes; progress stays on stderr) |
| `trace feed sources` | ✓ |
| `trace vuln search` | ✓ |
| `trace vuln show` | ✓ |
| `trace vuln explain` | ✓ |
| `trace project list` | ✓ |
| `trace project scan` | ✓ |
| `trace project history` | ✓ |
| `trace component list` | ✓ |
| `trace finding list` | ✓ |
| `trace audit list` | ✓ |
| `trace finding show` | ✓ |
| `trace finding verify` | ✓ |
| `trace finding evidence` | ✓ |
| `trace task list` | ✓ |
| `trace watch list` | ✓ |
| `trace watch show` | ✓ |
| `trace tools` | ✓ |

Commands **without** `--json`: `feed read`,
`project add`, `project remove`, `project schedule`, `project exclude`,
`project graph`, `project sbom`, `component fix`, `finding status`,
`finding priority`, `finding note`, `finding activity`, `task create/status/remove`,
`watch add/remove`, `settings *`, `doctor`, `serve`, `mcp`,
`report` (uses `--format json` instead).

## Live feed

```bash
trace feed sources [--json]              # sources, interval, last run, state — "items stored" = locally kept feed entries, not the per-run fetch count
trace feed sync [SOURCE] [--json]        # sync one source now (or all): nvd, cisa_kev, epss, osv, github_advisories, nvd_keyword, exploit_intel, patch_updates — an unknown source is a usage error with exit 2 (it names the available sources); with --json the per-source outcomes print to stdout as {"ok", "results": [{source, status, detail|error}]} while the progress lines stay on stderr
trace feed list [--kind K] [--severity S[,S…]] [--source S] [--product P] [--since 24h|7d|30d|90d|ISO] [--unread] [--affected] [--q TEXT] [--limit N] [--offset N] [--json]
trace feed show <ID> [--post] [--json]   # one entry with X-post text
trace feed read [CVE] | --all            # mark entries read
```

`feed list` and `component list` page: `--limit N` sets the page size (the library caps one page at 200 feed / 500 component rows — a larger `--limit` is fetched page by page, never silently truncated) and `--offset M` skips exactly M rows. When more rows exist beyond the current page, the human output says `showing X of Y (use --offset Z for the next page)`; with `--json` the same information is in the `total`/`limit`/`offset` fields, never as stdout noise.

`--since` accepts `24h`, `7d`, `30d`, `90d` or an ISO date (RFC 3339 like
`2026-01-31T12:00:00Z`, or `2026-01-31` for UTC midnight). Invalid values
fail with a usage error (exit 2) listing the allowed forms instead of
silently ignoring the filter.

`--severity` accepts the stored severity values `critical`, `high`, `medium`,
`low`, `unknown` (plus `all` = no severity filter) as a single value or a
comma-separated OR list (`--severity critical,high`). Unknown values fail
with a usage error (exit 2) that lists the allowed values instead of
silently returning no entries.

`--kind` accepts the stored event types `new_cve`, `cve_update`,
`vendor_advisory`, `exploit`, `epss`, `advisory`, `patch`, `kev` (plus `all`
= no filter), single or comma-separated. Unknown values fail with a usage
error (exit 2) that lists the allowed values instead of silently returning
no entries.

## Vulnerabilities

```bash
trace vuln search <QUERY> [--limit N] [--json]   # by CVE/advisory id or free text (limit defaults to 20)
trace vuln show <ID> [--json]                    # full analysis: scores, EPSS, KEV, products, fixes, references
trace vuln explain <ID> [--json]                 # plain-language risk explanation
```

A past CISA KEV remediation deadline is marked explicitly: `vuln show` and
`finding show` print `KEV deadline overdue (N d)` next to the due date (and
`KEV deadline: due today` on the deadline itself), and `trace exposure`
escalates with a `KEV deadline overdue — N vulnerabilities past the CISA
remediation deadline` line when stored KEV deadlines are overdue. `vuln show`
also never repeats the title (title and summary are deduplicated at the
display layer) and prints `vendor == product` advisories once (e.g. `Vite`
instead of `Vite Vite`) — display only, stored records are untouched.

## Projects, scans, SBOM, graph

```bash
trace project list [--json]
trace project add <NAME> [--type local|git|image|sbom] [--path DIR] [--git URL] [--image REF] [--sbom FILE] [--machine] [--description TEXT] [--scan]
trace project scan <ID> [--trigger cli] [--json]
trace project schedule <ID> [--enable | --disable] [--every 6h|30m|1d|MINUTES]
trace project exclude <ID> [--set PAT…] [--clear]
trace project graph <ID>                 # JSON nodes/edges (project, comp:*, cve:*)
trace project sbom <PROJECT> [--format cyclonedx|spdx|vex|raw] [--import FILE] [-o, --output FILE]
trace project history [<ID>] [--project ID] [--json]
trace project remove <ID>
```

`project scan` resolves the project source (local folder, git clone/update, image pull, SBOM file), runs enabled scanners and the built-in engine, updates the component inventory, correlates findings, resolves findings that are no longer reported, verifies fixes against recorded evidence and prints a summary. Before the scan starts, a `Scanning <name> with N engines…` line goes to **stderr** — scans can take minutes, and stdout (including `--json`) stays machine-readable. The summary explains itself: `Scan partial · N engine(s) degraded (see warning)` ties the status to the stderr warning with the same engine count; `M engine matches → K open findings (dedup: one per component × advisory — multi-engine reports merged)` shows how the per-engine match counts relate to the findings total (several scanners reporting the same vulnerability for the same component are ONE finding); and when the manifest parser had to skip manifests, a note spells out what `skipped` means (typically no pinned versions: a manifest whose lockfile is missing, e.g. package.json without package-lock.json, or a file that failed to parse).

`project schedule` shows or changes the project's scheduled rescans. **Without flags it prints the status and changes nothing** (enabled?, interval, next run when the global gate allows it, and whether automatic rescans are on). `--enable` / `--disable` turn the schedule on or off; `--every` sets the interval — a plain number is minutes (the historical unit), suffixed forms are `30m`, `6h`, `1d`. `--enable` and `--disable` together are a usage error. The answer is honest about the global gate: scheduled rescans only run while the `auto_scans` setting is on (default off) — `--enable` then says `Saved — … Runs only once automatic rescans are enabled in the settings`, and the bare status says `Nothing will run` instead of pretending a next run is scheduled.

`project exclude` shows, replaces or clears the project's scan exclude patterns. `--set` takes the new patterns — space-separated in one flag (`--set examples 'examples/**'`) or by repeating the flag — and **replaces** the whole list; `--clear` removes all patterns; without either flag the current patterns are printed. A pattern is a directory/file name or glob taken out of every scan of this project — e.g. `examples`, `examples/**`, `*.spec.js` (also accepted by `project add --exclude`). Changes take effect on the next scan of the project. The project ID may be abbreviated to a unique prefix, same rule as the other project commands; an ambiguous or unknown ID fails without changing anything.

`project history` lists the last 100 scan runs — all projects when no ID is given, otherwise one project by positional `<ID>` or `--project ID` (passing both is a usage error). Project IDs may be abbreviated to a unique prefix, same rule as the finding commands; an unknown ID fails with exit 1.

`trace project add --machine` (no name, path or URL needed) creates the special **This computer** project — an installed-software inventory of this machine — and is idempotent: a repeated call finds and returns the existing project instead of creating a second one. Add `--scan` to scan it right away.

## Components

```bash
trace component list [--project ID] [--q TEXT] [--outdated] [--vulnerable] [--limit N] [--offset N] [--json]
trace component fix <ID> [--version V] [--apply]
```

`component fix` picks the smallest single upgrade that satisfies **every** open finding on the component — the highest of each finding's smallest applicable fix version (a plain minimum over all recorded fix branches would pick a stale branch and leave newer advisories open). It never proposes a downgrade; `--version` overrides explicitly. Without `--apply` it previews which lockfiles would change — only lockfiles that actually pin the component — and prints manual hints only for the component's own ecosystem; with `--apply` it edits supported lockfiles in the project's local folder (npm, PyPI, Cargo.lock, go.mod, composer.lock, NuGet, Gemfile.lock, Maven) and prints the manual command when no lockfile can be edited. Run `trace finding verify <id>` (or `trace project scan <project>` / a UI **Rescan now**) afterwards.

## Findings & remediation

```bash
trace finding list [--project ID] [--status open|in_progress|resolved|verified|ignored|active] [--severity S[,S…]] [--kev] [--q TEXT] [--limit N] [--json]
trace finding show <ID> [--json]                 # detail, title/summary, KEV, EPSS, explanation, events, evidence
trace finding status <ID> <open|in_progress|ignored>
trace finding priority <ID> <none|low|medium|high|urgent>
trace finding note <ID> <TEXT>
trace finding verify <ID> [--json]               # rescan the project; reports resolved/verified and evidence
trace finding evidence <ID> [--json]             # before/after versions and matched identifiers
trace finding aipack <ID>                        # canonical Markdown AI brief — paste it into any LLM chat
trace finding advise <ID> [--prompt impact|plan|ticket|TEXT] [--text CONTEXT]   # ask the configured AI (manual)
trace finding activity [--limit N]               # recent remediation actions
```

`--status` and `--severity` accept a single value or a comma-separated list
(`--severity critical,high` = OR filter). Allowed values are the stored DB
values — status: `open`, `in_progress`, `resolved`, `verified`, `ignored`
(plus `active` = open/in_progress/resolved and `all`); severity: `critical`,
`high`, `medium`, `low`, `unknown` (plus `all`). Unknown values fail with a
usage error (exit 2) that lists the allowed values instead of silently
returning no findings.

Every finding subcommand (`show`, `status`, `priority`, `note`, `verify`,
`evidence`, `aipack`, `advise`) takes the full finding ID **or a unique ID
prefix** — an unresolvable prefix fails with exit 1 (`finding not found`).
`finding list --project` accepts a project ID, a unique ID prefix or the
exact project name (case-insensitive); an argument that resolves to no
project fails with exit 1 instead of silently listing an empty table.

A finding becomes `resolved` when a rescan no longer reports it. It becomes `verified` when the recorded before-evidence shows the component was affected before the change and the after-scan shows the fix is satisfied (version at or above the fixed version and the identifier no longer matched). A previously resolved finding reported again is reopened.

`finding show --json` returns the stored finding row together with evidence, events and the plain-language explanation. Its `suggested_fix` uses the same DB-aware conservative selection as the API and AI pack: an available component context (including open siblings) is authoritative, otherwise the current finding and its CVE branch candidates are considered; malformed or ambiguous candidates yield `null`. The API/AI-pack detail enrichment additionally exposes fields such as `affected_range`, nullable version flags, score source/CVSS vector/published/CWE data, optional installation metadata and `component_context`; those detail-only fields are not promised on the CLI's stored row or the list command. Nested `component_context.reachability` is the current reachability field, while a top-level value is only a deprecated legacy fallback for older backends. `fix_state: fixed` does not itself resolve an open finding or prove that the installed version satisfies a fix; use the version flags and a confirming rescan/status update instead. Unknown metadata remains `null` (or an empty list), and aliases are not treated as engine corroboration.

`finding aipack` prints the canonical Markdown brief for a finding — finding, component, vulnerability, evidence and remediation task, framed as an LLM task (`technical_details` capped at 1500 characters, at most 5 references). It is assembled locally without scanner, feed or AI network access and includes the recorded structured remediation/component-context facts when available. Its reachability handoff remains conservative (`unknown` rather than an inferred verdict), and its guardrails are read-only: no commands or system changes without explicit approval, verify path and usage first, and require an approved migration or documented risk acceptance for system-managed remediation. No Apple-specific path, owner or system-Ruby fact is invented. Paste the pack into any AI chat, or let `finding advise` send it as the system prompt to the configured OpenAI-compatible endpoint: this requires `ai_enabled` and `ai_model` (Settings → AI in the desktop app, or `trace settings set …`), with `http://127.0.0.1:11434` (local Ollama) as the default base URL. `--prompt` is `impact`, `plan`, `ticket` or any custom instruction sent verbatim; `--text` appends extra context. The answer prints to stdout, the destination (`model @ base_url`) to stderr. Nothing is sent unless the AI is enabled and you run the command; `ai_api_key` is masked in `settings get` / `list` / `set` output.

## Durable finding audit

```bash
trace audit list [--project ID|PREFIX|Name] [--limit N] [--offset N] [--json]
```

`audit list` reads the denormalised `finding_audit` snapshots. Unlike `finding show` /
`finding activity`, it does not join against `findings`: reopen, un-ignore, status,
verification and exclude-drop events remain available after a finding or its component
has been deleted. `--project` uses the same id, unique-prefix and exact-name resolution
as `finding list --project`. JSON uses the standard `{items, total, limit, offset}`
envelope; human output includes `showing X of Y (use --offset Z for the next page)`
when another page exists. Each item carries `ts`, `action`, `actor`, `cve_id`,
`component`, `version`, `severity`, `detail`, `project_id` and `project_name`.

## Tasks & watchlists

```bash
trace task list [--json]
trace task create <TITLE> [--findings ID,ID] [--owner NAME] [--due DATE] [--priority P] [--description TEXT]
trace task status <ID> <open|in_progress|done>
trace task remove <ID>

trace watch list [--json]
trace watch add <VALUE> [--kind cve|keyword|product|vendor|ecosystem|package] [--list ID] [--label TEXT]
trace watch show <ID> [--json]
trace watch remove <ID>
```

`watch add --kind` accepts exactly `cve`, `keyword`, `product`, `vendor`, `ecosystem`, `package`; an unknown kind is a usage error (exit 2) listing the allowed values.

## Reports

```bash
trace report [--scope exposure|projects|findings|remediation|intelligence|feed|full] \
                [--format html|pdf|json|csv|feed_csv] [--project ID|PREFIX] [-o FILE]
```

`--project` takes the project ID or a unique ID prefix and scopes the report
to that one project; an unresolvable project fails with exit 1. Without
`-o`, the text formats (`json`, `csv`, `feed_csv`) print to stdout; `pdf` and
`html` are written to a file named `ephemora-trace-<scope>-<timestamp>.pdf|.html`
in the current directory (the command names the path it wrote on stderr).
HTML is a self-contained document; PDF is paginated A4 with the scope's content; `csv` is findings rows for the `findings` scope and a `metric,value` summary table for the `exposure` scope (feed rows for the `feed` scope); `feed_csv` is always the feed table. An unknown `--format` is a usage error (exit 2) listing the allowed values — same for `project sbom --format` (`cyclonedx`, `cdx`, `spdx`, `vex`, `raw`).

## MCP server (AI assistants)

```bash
trace mcp
```

`trace mcp` starts a **read-only** Model Context Protocol server on stdio (JSON-RPC 2.0: `initialize`, `tools/list`, `tools/call`, `ping`) so an AI assistant can query the local database. There is no network listener and no background engine loop; log noise goes to stderr, stdout carries only the protocol. Four tools:

- `list_projects` — projects with their aggregate counts
- `list_findings` — findings (critical-first), optionally filtered by project, status or severity
- `get_finding` — full detail for one finding by id
- `search_advisories` — search the stored CVEs/advisories

All tool data stays on this machine and the four tools perform reads only. **Startup is read-only too:** `trace mcp` opens an existing database with `Db::open_read_only` (`SQLITE_OPEN_READ_ONLY`); it does not create a missing database, run schema migrations, seed settings, write `data_dir`/`installed_at`, or change WAL/permission state. A missing database fails instead of being created, and an existing uninitialized database is not migrated or seeded—run `trace init` or another writable command first when setup is needed. The JSON-RPC `initialize` method is only a protocol handshake and does not write; no MCP tool scans, fetches or mutates findings, and there is no network listener or background engine loop.

### Connect an AI client

Any MCP client that speaks stdio servers can be pointed at the binary, for example with the common `mcpServers` JSON:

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

- `command` may be an absolute path when `trace` is not on the `PATH`. The prebuilt desktop bundles do not ship the CLI: use the `EPHEMORA-TRACE_CLI_*` release asset for your platform, or build it from source with `cargo build -p ephemora-core --bin trace --release`.
- The server opens the default database (`~/.ephemora-trace/trace.db`; override with `EPHEMORA_DATA_DIR` or `EPHEMORA_DB`) read-only and never creates, migrates or seeds it — run `trace init` first when setup is needed.

## Examples

```bash
# add a project and scan it right away
trace project add "Storefront" --path ~/code/storefront --description "Customer-facing storefront" --scan
ID=$(trace project list --json | jq -r '.items[0].id')

# what am I exposed to?
trace exposure
trace finding list --severity critical --kev
# several severities in one call (OR filter); unknown values exit 2
trace finding list --severity critical,high

# fix one component and prove it
CID=$(trace component list --project "$ID" --vulnerable --json | jq -r '.items[0].id')
trace component fix "$CID" --apply
FID=$(trace finding list --project "$ID" --status active --q vite --json | jq -r '.items[0].id')
trace finding verify "$FID"
trace finding evidence "$FID"

# nightly report
trace report --scope full --format pdf -o ephemora-nightly.pdf
```

Exit codes: `0` success, `1` error (message on stderr), `2` `doctor` found errors or bad usage (invalid filter values, unknown arguments, unknown feed sources, invalid `--format`/`--kind` values — each lists the allowed values).

Every invalid value — `--severity`, `--status`, `--kind`, `--since`, `--every`, `--format`, and an unknown `feed sync` source — is a usage error with exit `2`.
