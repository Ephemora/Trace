# Command-line interface (`ephemora`)

The CLI links the same engine library as the desktop app and works on the same SQLite database (`~/.ephemora-trace/trace.db`, or `--db PATH` / `EPHEMORA_DB`, or `$EPHEMORA_DATA_DIR/trace.db`). It does not need the desktop app or the HTTP server to be running: scans, fixes, reports and verification run in-process.

```bash
cargo build -p ephemora-core --bin trace --release
alias eph="$PWD/target/release/trace"
```

Every command accepts `--db <PATH>` (shown as a global option on each subcommand). Commands that print lists usually accept `--json` for machine-readable output.

## Global

| Command | Description |
| --- | --- |
| `ephemora init` | Create the database if missing, seed sources/settings and print paths |
| `ephemora status` | Tray state (`O` / `O!`), unread counts, next source sync and scheduled scan |
| `ephemora doctor` | Check database, scanners, exposure totals and source state. Transient upstream rate limits (HTTP 429/403, timeouts) are warnings; real errors exit with code 2 |
| `ephemora tools` | List external scanners with availability, version and role |
| `trace serve [--addr 127.0.0.1:47820]` | Run the HTTP API, SSE and the background loop (source syncs, scheduled scans) in the foreground |
| `trace settings list \| get <key> \| set <key> <value>` | Read or write settings (values parsed as JSON, falling back to string) |
| `ephemora exposure [--json]` | My Exposure summary |

## Live feed

```bash
trace feed sources                       # sources, last run, next run, errors, stored items
trace feed sync [SOURCE]                 # sync one source now (or all): nvd, cisa_kev, epss, osv, github_advisories, nvd_keyword, exploit_intel, patch_updates
trace feed list [--kind K] [--severity S] [--source S] [--product P] [--since 24h|7d|30d|ISO] [--unread] [--affected] [--q TEXT] [--limit N] [--json]
trace feed show <ID> [--post] [--json]   # one entry with X-post text
trace feed read [CVE] | --all            # mark entries read
```

## Vulnerabilities

```bash
ephemora vuln search <QUERY> [--limit N] [--json]   # by CVE/advisory id or free text (limit defaults to 20)
ephemora vuln show <ID> [--json]                    # full analysis: scores, EPSS, KEV, products, fixes, references
ephemora vuln explain <ID> [--json]                 # plain-language risk explanation
```

## Projects, scans, SBOM, graph

```bash
ephemora project list [--json]
ephemora project add <NAME> [--type local|git|image|sbom] [--path DIR] [--git URL] [--image REF] [--sbom FILE] [--description TEXT] [--scan]
ephemora project scan <ID> [--trigger cli] [--json]
ephemora project schedule <ID> --enable|--disable [--every MINUTES]
ephemora project graph <ID>                 # JSON nodes/edges (project, comp:*, cve:*)
ephemora project sbom <PROJECT> [--format cyclonedx|spdx|vex|raw] [--import FILE] [-o, --output FILE]
ephemora project history [--project ID] [--json]
ephemora project remove <ID>
```

`project scan` resolves the project source (local folder, git clone/update, image pull, SBOM file), runs enabled scanners and the built-in engine, updates the component inventory, correlates findings, resolves findings that are no longer reported, verifies fixes against recorded evidence and prints a summary.

## Components

```bash
ephemora component list [--project ID] [--q TEXT] [--outdated] [--vulnerable] [--limit N] [--json]
ephemora component fix <ID> [--version V] [--apply]
```

`component fix` picks the smallest recorded fix version that is a real upgrade over the installed version — it never proposes a downgrade; `--version` overrides explicitly. Without `--apply` it previews which lockfiles would change; with `--apply` it edits supported lockfiles in the project's local folder (npm, PyPI, Cargo.lock, go.mod, composer.lock, NuGet, Gemfile.lock, Maven) and prints the manual command when no lockfile can be edited. Run `trace finding verify <id>` (or `trace project scan <project>` / a UI **Rescan now**) afterwards.

## Findings & remediation

```bash
ephemora finding list [--project ID] [--status open|in_progress|resolved|verified|ignored|active] [--severity S] [--kev] [--q TEXT] [--limit N] [--json]
ephemora finding show <ID> [--json]                 # detail, events, evidence, explanation
ephemora finding status <ID> <open|in_progress|ignored>
ephemora finding priority <ID> <none|low|medium|high|urgent>
ephemora finding note <ID> <TEXT>
ephemora finding verify <ID> [--json]               # rescan the project; reports resolved/verified and evidence
ephemora finding evidence <ID> [--json]             # before/after versions and matched identifiers
ephemora finding aipack <ID>                        # canonical Markdown AI brief — paste it into any LLM chat
ephemora finding advise <ID> [--prompt impact|plan|ticket|TEXT] [--text CONTEXT]   # ask the configured AI (manual)
ephemora finding activity [--limit N]               # recent remediation actions
```

A finding becomes `resolved` when a rescan no longer reports it. It becomes `verified` when the recorded before-evidence shows the component was affected before the change and the after-scan shows the fix is satisfied (version at or above the fixed version and the identifier no longer matched). A previously resolved finding reported again is reopened.

`finding aipack` prints the canonical Markdown brief for a finding — finding, component, vulnerability, evidence and remediation task, framed as an LLM task (`technical_details` capped at 1500 characters, at most 5 references). Paste it into any AI chat, or let `finding advise` send it as the system prompt to the configured OpenAI-compatible endpoint: this requires `ai_enabled` and `ai_model` (Settings → AI in the desktop app, or `trace settings set …`), with `http://127.0.0.1:11434` (local Ollama) as the default base URL. `--prompt` is `impact`, `plan`, `ticket` or any custom instruction sent verbatim; `--text` appends extra context. The answer prints to stdout, the destination (`model @ base_url`) to stderr. Nothing is sent unless the AI is enabled and you run the command; `ai_api_key` is masked in `settings get` / `list` / `set` output.

## Tasks & watchlists

```bash
ephemora task list
ephemora task create <TITLE> [--findings ID,ID] [--owner NAME] [--due DATE] [--priority P] [--description TEXT]
ephemora task status <ID> <open|in_progress|done>
ephemora task remove <ID>

ephemora watch list
ephemora watch add <VALUE> [--kind cve|keyword|product|vendor|ecosystem|package] [--list ID] [--label TEXT]
ephemora watch show <ID> [--json]
ephemora watch remove <ID>
```

## Reports

```bash
trace report [--scope exposure|projects|findings|remediation|intelligence|feed|full] \
                [--format html|pdf|json|csv|feed_csv] [--project ID] [-o FILE]
```

Without `-o` text formats print to stdout and binary formats (PDF) go to a file in the current directory. HTML is a self-contained document; PDF is paginated A4 with the scope's content; `csv` is findings rows for the `findings` scope and a `metric,value` summary table for the `exposure` scope (feed rows for the `feed` scope); `feed_csv` is always the feed table.

## Examples

```bash
# add a project and scan it right away
ephemora project add "Storefront" --path ~/code/storefront --description "Customer-facing storefront" --scan
ID=$(ephemora project list --json | jq -r '.[0].id')

# what am I exposed to?
ephemora exposure
ephemora finding list --severity critical,high --kev

# fix one component and prove it
CID=$(ephemora component list --project "$ID" --vulnerable --json | jq -r '.items[0].id')
ephemora component fix "$CID" --apply
FID=$(ephemora finding list --project "$ID" --status active --q vite --json | jq -r '.[0].id')
ephemora finding verify "$FID"
ephemora finding evidence "$FID"

# nightly report
trace report --scope full --format pdf -o ephemora-nightly.pdf
```

Exit codes: `0` success, `1` error (message on stderr), `2` `doctor` found errors or bad usage.
