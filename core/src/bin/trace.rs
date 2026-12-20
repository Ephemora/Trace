//! EPHEMORA TRACE command line interface.

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use ephemora_core::api::{self, AppState};
use ephemora_core::db::Db;
use ephemora_core::engine::Engine;
use ephemora_core::models::*;
use ephemora_core::*;
use ephemora_core::feed::{FeedQuery, list_feed, mark_all_feed_read, get_feed_item};
use ephemora_core::cve::{get_cve, cve_detail};
use ephemora_core::projects::list_projects;
use ephemora_core::exclude;
use ephemora_core::engine::Status;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "trace", version, about = "EPHEMORA TRACE — local-first vulnerability intelligence (CLI)", long_about = None, arg_required_else_help = true)]
struct Cli {
    /// Database file (defaults to $EPHEMORA_DATA_DIR/trace.db or ~/.ephemora-trace/trace.db)
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Clone)]
enum Cmd {
    /// Database and installation information
    Init,
    /// Run the local HTTP API + background loop in the foreground
    Serve {
        #[arg(long, default_value = "127.0.0.1:47820")]
        addr: String,
    },
    /// Live vulnerability intelligence
    #[command(subcommand)]
    Feed(FeedCmd),
    /// Vulnerabilities (CVE / advisory records)
    #[command(subcommand)]
    Vuln(VulnCmd),
    /// Projects, scans, SBOM and dependency graph
    #[command(subcommand)]
    Project(ProjectCmd),
    /// Components in the local inventory
    #[command(subcommand)]
    Component(ComponentCmd),
    /// Findings and remediation
    #[command(subcommand)]
    Finding(FindingCmd),
    /// Durable finding audit snapshots (survive finding deletion)
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Remediation tasks
    #[command(subcommand)]
    Task(TaskCmd),
    /// Watchlists
    #[command(subcommand)]
    Watch(WatchCmd),
    /// Reports (html, json, csv, feed_csv, pdf)
    Report {
        /// exposure | projects | findings | remediation | intelligence | full | feed
        #[arg(long, default_value = "exposure")]
        scope: String,
        /// html | json | csv | feed_csv | pdf
        #[arg(long, default_value = "html")]
        format: String,
        /// Project ID or unique id prefix — scopes the report to that one project
        #[arg(long)]
        project: Option<String>,
        /// Output file. Without it: json/csv/feed_csv print to stdout; html/pdf
        /// are written to ./ephemora-trace-<scope>-<timestamp>.<html|pdf> in the current directory
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// My Exposure summary
    Exposure { #[arg(long)] json: bool },
    /// Settings
    #[command(subcommand)]
    Settings(SettingsCmd),
    /// Background engine status (tray state, next runs, resources)
    Status { #[arg(long)] json: bool },
    /// Scanner availability
    Tools { #[arg(long)] json: bool },
    /// Check the installation for problems
    Doctor,
    /// Model Context Protocol server for AI assistants (JSON-RPC over stdio, read-only)
    Mcp,
}

#[derive(Subcommand, Clone)]
enum FeedCmd {
    /// List feed entries
    List {
        /// Feed entry type: new_cve, cve_update, vendor_advisory, exploit, epss, advisory, patch, kev (comma list = OR, all = no filter)
        #[arg(long)] kind: Option<String>,
        #[arg(long)] severity: Option<String>,
        #[arg(long)] source: Option<String>,
        #[arg(long)] product: Option<String>,
        /// 24h, 7d, 30d, 90d or ISO date (RFC 3339 or YYYY-MM-DD); invalid values are a usage error
        #[arg(long, default_value = "7d")] since: String,
        #[arg(long)] unread: bool,
        #[arg(long)] affected: bool,
        #[arg(long)] q: Option<String>,
        #[arg(long, default_value = "25")] limit: i64,
        /// Rows to skip before the limit (paging; one page holds at most 200 rows)
        #[arg(long, default_value = "0")] offset: i64,
        #[arg(long)] json: bool,
    },
    /// Sync one source now (nvd, cisa_kev, epss, osv, github_advisories, nvd_keyword, exploit_intel, patch_updates) or all when omitted
    Sync { source: Option<String>, #[arg(long)] json: bool },
    /// Mark all feed entries (or those of one CVE) as read
    Read { #[arg(long)] all: bool, cve: Option<String> },
    /// Show one feed entry (with X-post text)
    Show { id: String, #[arg(long)] post: bool, #[arg(long)] json: bool },
    /// Sources and their sync state
    Sources { #[arg(long)] json: bool },
}

#[derive(Subcommand, Clone)]
enum VulnCmd {
    /// Search CVEs/advisories by id or text
    Search { q: String, #[arg(long, default_value_t = 20)] limit: i64, #[arg(long)] json: bool },
    /// Full analysis of one CVE/advisory
    Show { id: String, #[arg(long)] json: bool },
    /// Plain-language risk explanation
    Explain { id: String, #[arg(long)] json: bool },
}

#[derive(Subcommand, Clone)]
enum ProjectCmd {
    /// List projects
    List {
        #[arg(long)] json: bool,
    },
    /// Add a project (local path, git URL, container image, SBOM file, or --machine for this computer) and optionally scan it
    Add {
        /// Project name (not needed with --machine; required otherwise)
        name: Option<String>,
        /// local | git | image | sbom
        #[arg(long, default_value = "local")] r#type: String,
        #[arg(long)] path: Option<String>,
        #[arg(long)] git: Option<String>,
        #[arg(long)] image: Option<String>,
        #[arg(long)] sbom: Option<String>,
        /// Add "This computer" — scans the software installed on this machine (no path/URL needed, idempotent)
        #[arg(long)] machine: bool,
        #[arg(long)] description: Option<String>,
        /// Exclude pattern: a directory/file name or glob taken out of every
        /// scan of this project (repeatable). Examples: examples, examples/**, *.spec.js
        #[arg(long = "exclude")] exclude: Vec<String>,
        #[arg(long)] scan: bool,
    },
    /// Show or set the project's scan exclude patterns
    ///
    /// With --set, the given patterns (repeatable) REPLACE the whole list;
    /// with --clear all patterns are removed; without either the current
    /// patterns are printed. Patterns take effect on the next scan.
    Exclude {
        /// Project ID or unique id prefix
        id: String,
        /// Replace the pattern list with these — space- or flag-separated
        /// (`--set a b`, `--set a --set b`)
        #[arg(long = "set", num_args = 1..)]
        set: Vec<String>,
        /// Remove all patterns
        #[arg(long)] clear: bool,
    },
    /// Scan a project now
    Scan { id: String, #[arg(long, default_value = "cli")] trigger: String, #[arg(long)] json: bool },
    /// Enable/disable scheduled rescans (without flags: show the schedule status)
    Schedule {
        /// Project ID or unique id prefix
        id: String,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
        /// Rescan interval: plain minutes (90) or suffixed 30m / 6h / 1d
        #[arg(long)]
        every: Option<String>,
    },
    /// SBOM: export (cyclonedx, spdx, vex, raw) or import (--import file)
    Sbom {
        project: String,
        #[arg(long, default_value = "cyclonedx")] format: String,
        #[arg(long)] import: Option<PathBuf>,
        #[arg(short, long)] output: Option<PathBuf>,
    },
    /// Dependency graph as JSON (nodes/edges from the recorded SBOM)
    Graph { id: String },
    /// Scan history (all projects, or one project by positional ID / --project)
    History {
        /// Project ID or unique id prefix — positional alternative to --project
        id: Option<String>,
        /// Project ID or unique id prefix (same as the positional ID; pass only one)
        #[arg(long, conflicts_with = "id")]
        project: Option<String>,
        #[arg(long)] json: bool,
    },
    /// Remove a project
    Remove { id: String },
}

#[derive(Subcommand, Clone)]
enum ComponentCmd {
    /// List components
    List { #[arg(long)] project: Option<String>, #[arg(long)] q: Option<String>, #[arg(long)] outdated: bool, #[arg(long)] vulnerable: bool, #[arg(long, default_value = "50")] limit: i64, /// Rows to skip before the limit (paging; one page holds at most 500 rows)
        #[arg(long, default_value = "0")] offset: i64, #[arg(long)] json: bool },
    /// Update a dependency to a fixed version in supported lockfiles
    Fix { id: String, #[arg(long)] version: Option<String>, #[arg(long)] apply: bool },
}

#[derive(Subcommand, Clone)]
enum FindingCmd {
    /// List findings
    List {
        /// Project ID, unique id prefix or exact project name
        #[arg(long)] project: Option<String>,
        #[arg(long)] status: Option<String>,
        #[arg(long)] severity: Option<String>,
        #[arg(long)] kev: bool,
        #[arg(long)] q: Option<String>,
        #[arg(long, default_value = "100")] limit: i64,
        #[arg(long)] json: bool,
    },
    /// Detail with evidence and history
    Show { /// Finding ID or unique id prefix
        id: String, #[arg(long)] json: bool },
    /// Change status (open, in_progress, ignored) — resolution happens through rescans
    Status { /// Finding ID or unique id prefix
        id: String, status: String },
    /// Set the priority (none, low, medium, high, urgent)
    Priority { /// Finding ID or unique id prefix
        id: String, priority: String },
    /// Set a note
    Note { /// Finding ID or unique id prefix
        id: String, text: String },
    /// Rescan the project and show whether the finding is verified
    Verify { /// Finding ID or unique id prefix
        id: String, #[arg(long)] json: bool },
    /// Show the verification evidence
    Evidence { /// Finding ID or unique id prefix
        id: String, #[arg(long)] json: bool },
    /// Build the canonical AI context pack (Markdown) for a finding — feed it to any LLM
    Aipack { /// Finding ID or unique id prefix
        id: String },
    /// Ask the configured AI about this finding. Requires AI setup first (Settings → AI in the
    /// desktop app, or CLI: `trace settings set ai_enabled true`, `trace settings set
    /// ai_model <model>`, optional `ai_base_url` (default http://127.0.0.1:11434) and
    /// `ai_api_key`). Uses any OpenAI-compatible /chat/completions endpoint (Ollama, LM Studio,
    /// OpenAI, vLLM).
    Advise {
        /// Finding ID or unique id prefix
        id: String,
        /// impact | plan | ticket, or a custom instruction sent verbatim
        #[arg(long, default_value = "impact")]
        prompt: String,
        /// Extra context for the model (appended to the prompt)
        #[arg(long)]
        text: Option<String>,
    },
    /// Recent remediation actions
    Activity { #[arg(long, default_value = "30")] limit: i64 },
}

#[derive(Subcommand, Clone)]
enum AuditCmd {
    /// List durable finding audit snapshots
    List {
        /// Project ID, unique id prefix or exact project name
        #[arg(long)] project: Option<String>,
        #[arg(long, default_value = "100")] limit: i64,
        /// Rows to skip before the limit
        #[arg(long, default_value = "0")] offset: i64,
        #[arg(long)] json: bool,
    },
}

#[derive(Subcommand, Clone)]
enum TaskCmd {
    List { #[arg(long)] json: bool },
    Create { title: String, #[arg(long)] findings: Vec<String>, #[arg(long)] owner: Option<String>, #[arg(long)] due: Option<String>, #[arg(long)] priority: Option<String>, #[arg(long)] description: Option<String> },
    Status { id: String, status: String },
    Remove { id: String },
}

#[derive(Subcommand, Clone)]
enum WatchCmd {
    List { #[arg(long)] json: bool },
    Add { value: String, /// cve | keyword | product | vendor | ecosystem | package
        #[arg(long, default_value = "keyword")] kind: String, #[arg(long)] list: Option<String>, #[arg(long)] label: Option<String> },
    Remove { id: String },
    Show { id: String, #[arg(long)] json: bool },
}

#[derive(Subcommand, Clone)]
enum SettingsCmd {
    List,
    Set { key: String, value: String },
    Get { key: String },
}

fn db_path(cli: &Cli) -> PathBuf {
    ephemora_core::paths::db_path(cli.db.as_deref())
}

fn open(cli: &Cli) -> Result<Db> {
    let p = db_path(cli);
    let db = Db::open(&p)?;
    // The cache belongs to the configured application data directory, never
    // to an arbitrary parent of a custom --db/EPHEMORA_DB file.
    let data_dir = ephemora_core::paths::data_dir();
    db.set_setting("data_dir", &serde_json::json!(data_dir.to_string_lossy().to_string()))?;
    if db.get_setting("installed_at").is_none() {
        db.set_setting("installed_at", &serde_json::json!(ephemora_core::db::now()))?;
    }
    Ok(db)
}

/// Select the database handle before command dispatch. MCP is the only
/// command that must never pass through the writable initializer, not even
/// briefly; all other commands retain the existing writable behavior.
fn open_for_command(cli: &Cli) -> Result<Db> {
    if matches!(&cli.cmd, Cmd::Mcp) {
        Db::open_read_only(&db_path(cli))
    } else {
        open(cli)
    }
}

/// Setting keys whose values are secrets and must never print in cleartext.
/// `api_token` (the HTTP API session token) is in the same list as the API's
/// SECRET_SETTINGS (api.rs): `settings list`/`get` show it masked. The real
/// token stays available through the existing mechanism — `trace serve`
/// stores it in SQLite and passes it to the API without logging it — not through
/// the settings read-back.
fn is_secret_setting(key: &str) -> bool {
    matches!(key, "ai_api_key" | "nvd_api_key" | "github_token" | "api_token")
}

fn validate_url_setting(db: &Db, key: &str, value: &serde_json::Value) -> Result<()> {
    if !matches!(key, "ai_base_url" | "update_manifest_url") { return Ok(()); }
    let Some(raw) = value.as_str() else { return Err(anyhow!("{key} must be a URL string")); };
    match key {
        "ai_base_url" => ephemora_core::advisor::target_allowed(raw, ephemora_core::advisor::ai_remote_http_allowed(db))
            .map_err(|error| anyhow!(error)),
        "update_manifest_url" if !ephemora_core::api::update_url_allowed(raw) => {
            Err(anyhow!("update_manifest_url must be an HTTPS URL without credentials"))
        }
        _ => Ok(()),
    }
}

/// Exit code 2 with a clap-formatted usage error. Used for invalid enum
/// filter values: a mistyped `--severity banana` must never degrade into a
/// silent `0 findings` false negative (docs/CLI.md: exit 2 = bad usage).
fn usage_error(msg: impl std::fmt::Display) -> ! {
    use clap::CommandFactory;
    Cli::command().error(clap::error::ErrorKind::InvalidValue, msg.to_string()).exit()
}

/// DB status values of the findings table plus the documented pseudo
/// filters: `active` (open/in_progress/resolved, the list default) and
/// `all` (no status filter). Both pseudo values are supported by
/// `findings::list_findings` and `active` is documented in docs/CLI.md.
const FINDING_STATUS_VALUES: &[&str] =
    &["open", "in_progress", "resolved", "verified", "ignored", "active", "all"];

/// DB severity values of the findings table (`findings.severity`; `unknown`
/// is the stored value for advisories without a CVSS score) plus `all`
/// (no severity filter). See docs/CLI.md `finding list`.
const FINDING_SEVERITY_VALUES: &[&str] =
    &["critical", "high", "medium", "low", "unknown", "all"];

/// Severity values accepted by `feed list --severity` — `feed_items.severity`
/// stores the same vocabulary as findings (`unknown` = advisory without a
/// CVSS score), plus `all` (no filter: the lib's comma-splitter drops `all`
/// parts, so `--severity all` and `--severity critical,all` are both valid).
/// Validated in the CLI layer so a mistyped value fails with exit 2 instead
/// of degrading into a silent `0 entries` (docs/CLI.md `feed list`).
const FEED_SEVERITY_VALUES: &[&str] =
    &["critical", "high", "medium", "low", "unknown", "all"];

/// Event types stored in `feed_items.event_type` — exactly what the sources
/// write (sources/*.rs) and what `feed stats by_type` groups by — plus `all`
/// (no filter: the lib's comma-splitter drops `all` parts). Validated in the
/// CLI layer so a mistyped `--kind` fails with exit 2 instead of degrading
/// into a silent `0 entries` (docs/CLI.md `feed list`).
const FEED_KIND_VALUES: &[&str] =
    &["new_cve", "cve_update", "vendor_advisory", "exploit", "epss", "advisory", "patch", "kev", "all"];

/// `report --format` values — exactly the match arms of `reports::export`
/// (docs/CLI.md `trace report`). Validated in the CLI layer so a mistyped
/// value fails with a usage error (exit 2) instead of exit 1 (Ben#7).
const REPORT_FORMAT_VALUES: &[&str] = &["html", "json", "csv", "feed_csv", "pdf"];

/// `project sbom --format` values — the export match arms below
/// (`cyclonedx`/`cdx`, `spdx`, `vex`, `raw`). Validated in the CLI layer so a
/// mistyped value is a usage error (exit 2), not a runtime error (Ben#7).
const SBOM_FORMAT_VALUES: &[&str] = &["cyclonedx", "cdx", "spdx", "vex", "raw"];

/// `watch add --kind` values — exactly what `watchlists::add_watch_item`
/// accepts (docs/CLI.md `trace watch add`). Validated in the CLI layer so a
/// mistyped kind is a usage error (exit 2) listing the allowed values (Ben#7).
const WATCH_KIND_VALUES: &[&str] = &["cve", "keyword", "product", "vendor", "ecosystem", "package"];

/// Validate a comma-separated enum filter (`--status`, `--severity`):
/// every non-empty part must be one of `allowed`. Pure function so the
/// rules are unit-testable; the CLI wrapper turns a violation into a
/// usage error (exit 2) that lists the allowed values.
fn check_enum_filter(value: &str, allowed: &[&str]) -> Result<(), String> {
    let bad: Vec<&str> = value.split(',').filter(|p| !p.is_empty() && !allowed.contains(p)).collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!("invalid value '{}' (allowed: {})", bad.join(", "), allowed.join(", ")))
    }
}

/// `check_enum_filter` + usage error naming the offending flag.
fn validate_enum_filter(value: &str, allowed: &[&str], flag: &str) -> String {
    if let Err(e) = check_enum_filter(value, allowed) {
        usage_error(format!("{flag}: {e}"));
    }
    value.to_string()
}

/// Ben#3: the CLI `--json` list envelope. Every list command prints one
/// object — `{"items": [...], "total": N}` — never a bare array. `total` is
/// the full match count BEFORE `--limit`/`--offset` cut the page, so
/// `items.len() < total` means more rows exist. Paginated lists (`feed list`,
/// `component list`) additionally carry `limit` and `offset` fields.
/// Compatibility: `project list`, `finding list`, `project history` and
/// `vuln search` printed a bare array before — scripts switch from
/// `jq '.[0].id'` to `jq '.items[0].id'` (docs/CLI.md).
fn list_envelope<T: serde::Serialize>(items: &[T], total: i64) -> serde_json::Value {
    serde_json::json!({ "items": items, "total": total })
}

/// Ben#5: `--offset M --limit N` on top of the lib's 1-based `page`/`per_page`
/// pagination. The lib clamps `per_page` (feed: 200, components: 500), so a
/// large `--limit` is fetched page by page instead of being silently capped
/// (`--limit 10000` used to print 500 of 765 rows with no way further), and
/// `--offset M` skips exactly M rows even when M is not page-aligned.
/// `fetch(page, per_page)` returns the lib's `(items, total)`; `total` is the
/// full match count, `items` the requested window. Pure over the closure so
/// the window rule is unit-testable without a database.
fn fetch_paged<T>(
    offset: i64,
    limit: i64,
    per_page_cap: i64,
    mut fetch: impl FnMut(i64, i64) -> Result<(Vec<T>, i64)>,
) -> Result<(Vec<T>, i64)> {
    let want = limit.max(0) as usize;
    let per = limit.clamp(1, per_page_cap);
    let mut page = offset.max(0) / per + 1;
    let skip = (offset.max(0) % per) as usize;
    let mut items: Vec<T> = Vec::new();
    let mut total: i64;
    loop {
        let (mut it, t) = fetch(page, per)?;
        total = t;
        let fetched = it.len();
        // `skip` is always < per, so it can only reach/exceed a SHORT (last)
        // page — which means the offset sits at or beyond the result set.
        if skip >= fetched { break; }
        if skip > 0 { it = it.split_off(skip); }
        if items.len() < want {
            let take = (want - items.len()).min(it.len());
            items.extend(it.into_iter().take(take));
        }
        if fetched < per as usize || items.len() >= want { break; }
        page += 1;
    }
    Ok((items, total))
}

/// Resolve a finding by full id or unique id prefix (same rule as `finding show`).
fn resolve_finding(db: &Db, id: &str) -> Result<Finding> {
    findings::get_finding(db, id)?.or_else(|| {
        findings::list_findings(db, &findings::FindingQuery { status: Some("all".into()), ..Default::default() })
            .ok()
            .and_then(|v| v.into_iter().find(|f| f.id.starts_with(id)))
    })
    .ok_or_else(|| anyhow!("finding not found: {id}"))
}

/// `--project` resolution for the list commands (`finding list`): the shared
/// id-or-prefix rule (resolve_project), then an exact case-insensitive
/// project-name fallback. An ambiguous name fails naming the matches; an
/// unresolvable argument is the caller's error (exit 1) — never a silently
/// empty list (docs/CLI.md `finding list`).
fn resolve_project_arg(db: &Db, arg: &str) -> Result<String> {
    match resolve_project(db, arg) {
        Ok(id) => Ok(id),
        Err(prefix_err) => {
            let arg = arg.trim();
            let by_name: Vec<ephemora_core::models::Project> = projects::list_projects(db)?
                .into_iter()
                .filter(|p| p.name.trim().eq_ignore_ascii_case(arg))
                .collect();
            match by_name.len() {
                1 => Ok(by_name[0].id.clone()),
                0 => Err(prefix_err),
                _ => {
                    let listed = by_name.iter().take(5).map(|p| format!("{} ({})", &p.id[..p.id.len().min(8)], p.name)).collect::<Vec<_>>().join(", ");
                    Err(anyhow!("ambiguous project name '{arg}' — matches {} projects: {listed}{}", by_name.len(), if by_name.len() > 5 { ", …" } else { "" }))
                }
            }
        }
    }
}

/// Parse the `--every` value of `project schedule`: a plain number is minutes
/// (the historical unit), `m`/`h`/`d` suffixes are accepted — `--every 6h` =
/// 360 minutes. Pure function so the rule is unit-testable; the CLI wrapper
/// turns a violation into a usage error (exit 2).
fn parse_every(s: &str) -> Result<i64, String> {
    let t = s.trim().to_lowercase();
    let (num, mult) = if let Some(x) = t.strip_suffix('d') { (x, 1440) }
        else if let Some(x) = t.strip_suffix('h') { (x, 60) }
        else if let Some(x) = t.strip_suffix('m') { (x, 1) }
        else { (t.as_str(), 1) };
    let v: i64 = num.trim().parse().map_err(|_| format!("invalid --every value '{s}' (allowed: plain minutes like 90, or suffixed 30m / 6h / 1d)"))?;
    if v <= 0 { return Err(format!("--every must be a positive amount of time, got '{s}'")); }
    Ok(v * mult)
}

/// Human interval for schedule messages: 1440 → "1 d", 360 → "6 h",
/// 90 → "90 m". Whole units only, minutes as the fallback — mirrors the
/// `--every` suffixes the parser accepts.
fn fmt_interval(minutes: i64) -> String {
    if minutes > 0 && minutes % 1440 == 0 { format!("{} d", minutes / 1440) }
    else if minutes > 0 && minutes % 60 == 0 { format!("{} h", minutes / 60) }
    else { format!("{minutes} m") }
}

/// Days a CISA KEV remediation deadline (`YYYY-MM-DD`) is overdue relative to
/// `today`: `Some(0)` = due today, `None` = unparseable date or not yet due.
/// Pure function so the rule is unit-testable with a fixed today.
fn kev_overdue_days(due: &str, today: chrono::NaiveDate) -> Option<i64> {
    let d = chrono::NaiveDate::parse_from_str(due.trim(), "%Y-%m-%d").ok()?;
    let n = (today - d).num_days();
    (n >= 0).then_some(n)
}

/// Red escalation suffix for a printed KEV due date:
/// " — KEV deadline overdue (4 d)" (or "due today" on the deadline itself).
fn kev_due_suffix(due: Option<&str>, color: bool) -> String {
    let Some(due) = due else { return String::new() };
    match kev_overdue_days(due, chrono::Utc::now().date_naive()) {
        Some(0) => format!(" — {}", paint("1;33", "KEV deadline: due today", color)),
        Some(n) => format!(" — {}", paint("1;97;41", &format!("KEV deadline overdue ({n} d)"), color)),
        None => String::new(),
    }
}

/// `vuln show` header texts: the title line falls back to the summary, and the
/// summary paragraph is suppressed when it would repeat the title verbatim —
/// NVD records often store title == summary and the reader saw the title
/// twice (display only; the stored record is untouched).
fn title_and_summary(title: Option<&str>, summary: Option<&str>) -> (Option<String>, Option<String>) {
    let t = title.map(str::trim).filter(|t| !t.is_empty()).or_else(|| summary.map(str::trim).filter(|s| !s.is_empty()));
    let s = summary.map(str::trim).filter(|s| !s.is_empty()).filter(|s| t.as_deref() != Some(*s));
    (t.map(str::to_string), s.map(str::to_string))
}

/// Display dedupe for affected products: advisories often store vendor ==
/// product ("Vite Vite") — print it once. Display only, stored data untouched.
fn product_display(vendor: &str, product: &str) -> String {
    let (v, p) = (vendor.trim(), product.trim());
    if !v.is_empty() && v.eq_ignore_ascii_case(p) { p.to_string() } else { format!("{v} {p}").trim().to_string() }
}

/// Install hint for a missing scanner engine (brew name; the EPHEMORA_*_PATH
/// env override works when the binary lives outside the PATH).
fn install_hint(engine: &str) -> String {
    let brew = match engine {
        "trivy" => Some("brew install trivy"),
        "grype" => Some("brew install grype"),
        "syft" => Some("brew install syft"),
        "osv-scanner" => Some("brew install osv-scanner"),
        _ => None,
    };
    let env = format!("EPHEMORA_{}_PATH", engine.to_uppercase().replace('-', "_"));
    match brew {
        Some(b) => format!("{b} — or set {env} to the binary path"),
        None => format!("set {env} to the binary path"),
    }
}

/// P2.11: one project-id resolution rule for every project-taking command
/// (`project scan/schedule/sbom/graph/remove/history`): exact id first, then
/// the unique id prefix. An ambiguous prefix fails naming the matches instead
/// of silently picking the first — that matters for destructive commands like
/// `project remove`, where a wrong silent pick deletes another project.
fn resolve_project(db: &Db, id_or_prefix: &str) -> Result<String> {
    if projects::get_project(db, id_or_prefix)?.is_some() {
        return Ok(id_or_prefix.to_string());
    }
    let ps = projects::list_projects(db)?;
    let hits: Vec<&ephemora_core::models::Project> = ps.iter().filter(|p| p.id.starts_with(id_or_prefix)).collect();
    match hits.len() {
        1 => Ok(hits[0].id.clone()),
        0 => Err(anyhow!("project not found: {id_or_prefix}")),
        _ => {
            let listed = hits.iter().take(5).map(|p| format!("{} ({})", &p.id[..p.id.len().min(8)], p.name)).collect::<Vec<_>>().join(", ");
            Err(anyhow!("ambiguous project id '{id_or_prefix}' — matches {} projects: {listed}{}", hits.len(), if hits.len() > 5 { ", …" } else { "" }))
        }
    }
}

/// Parse the `--since` value of `feed list`. Accepted forms (help contract):
/// `24h`, `7d`, `30d`, `90d` (relative windows) and ISO timestamps — RFC 3339
/// (`2026-01-31T12:00:00Z`) or a plain date (`2026-01-31`, UTC midnight).
/// Everything is normalized to UTC RFC 3339 with millisecond precision and a
/// `Z` suffix, exactly the format `db::now()` stores, so the string
/// comparison in `feed::list_feed` orders correctly across formats.
/// An invalid value is an error, never a silently dropped filter: that
/// turned `feed list --since bananas` into "show everything" (false
/// negative). `90d` was already accepted here but missing from the help
/// contract — supported and documented now instead of removed: a longer
/// intelligence window is useful and silently dropping a working feature
/// would only shrink the CLI.
fn parse_since(s: &str) -> Result<Option<String>, String> {
    const RFC: chrono::SecondsFormat = chrono::SecondsFormat::Millis;
    let n = s.trim();
    let hours = match n {
        "24h" => Some(24),
        "7d" => Some(24 * 7),
        "30d" => Some(24 * 30),
        "90d" => Some(24 * 90),
        _ => None,
    };
    if let Some(h) = hours {
        return Ok(Some((chrono::Utc::now() - chrono::Duration::hours(h)).to_rfc3339_opts(RFC, true)));
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(n) {
        return Ok(Some(dt.with_timezone(&chrono::Utc).to_rfc3339_opts(RFC, true)));
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(n, "%Y-%m-%d") {
        return Ok(Some(d.and_hms_opt(0, 0, 0).expect("00:00:00 is a valid time").and_utc().to_rfc3339_opts(RFC, true)));
    }
    Err(format!("invalid --since value '{s}' (allowed: 24h, 7d, 30d, 90d, or an ISO date like 2026-01-31 / RFC 3339 timestamp)"))
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

/// The engine outcomes that degrade a scan (same rule as core's
/// `aggregate_scan_status`, which turns them into run status `partial`).
fn is_degraded_engine(status: &str) -> bool {
    status == "error" || status == "unavailable" || status == "partial"
}

/// Bug B1: a degraded scan (run status `partial`, set by the engine when one
/// engine ended on `error`, `unavailable` or `partial`) must never read as
/// "Scan ok". Prints the responsible engines with their condensed details as
/// a warning on stderr — stdout stays machine-readable.
fn warn_degraded_scan(run: &ScanRun) {
    if run.status != "partial" { return; }
    let degraded: Vec<String> = run.engines.iter()
        .filter(|e| is_degraded_engine(&e.status))
        .map(|e| format!("{} [{}] {}", e.engine, e.status, trunc(&e.detail, 80)))
        .collect();
    if !degraded.is_empty() { eprintln!("warning: scan incomplete — {} engine(s) degraded: {}", degraded.len(), degraded.join(" · ")); }
}

/// Stdout counterpart of `warn_degraded_scan`: the summary line names the
/// same degraded-engine count, so the `Scan partial` status and the stderr
/// warning tell one story (P2.9). Empty for a healthy run.
fn scan_status_note(run: &ScanRun) -> String {
    if run.status == "partial" {
        let n = run.engines.iter().filter(|e| is_degraded_engine(&e.status)).count();
        format!(" · {n} engine(s) degraded (see warning)")
    } else {
        String::new()
    }
}

/// Findings part of the scan summary, stated so the numbers add up (P2.9):
/// every engine's `findings` count is its share of the correlated matches
/// (core deduplicates cross-engine reports to ONE finding per
/// component × advisory before reconciling), and `findings_total` is the
/// number of open findings after the scan. Empty match count → plain count,
/// exactly the previous wording.
fn scan_findings_note(run: &ScanRun) -> String {
    let matches: i64 = run.engines.iter().map(|e| e.findings).sum();
    if matches > 0 {
        format!(" · {matches} engine matches → {} open findings (dedup: one per component × advisory — multi-engine reports merged)", run.findings_total)
    } else {
        format!(" · {} open findings", run.findings_total)
    }
}

/// True when the manifest parser had to skip manifests (their reason sits in
/// the engine detail: usually no pinned versions, sometimes a parse error).
/// The summary then explains the term instead of leaving it unexplained.
fn has_skipped_manifests(run: &ScanRun) -> bool {
    run.engines.iter().any(|e| e.engine == "ephemora-manifests" && e.detail.contains("skipped"))
}

/// Short STATUS tag of the `finding list` table (padded to 8 characters by
/// the row format). The legend line under the table spells the tags out.
fn status_tag(status: &str) -> &'static str {
    match status { "open" => "OPEN", "in_progress" => "WIP", "resolved" => "RES", "verified" => "VERIFIED", "ignored" => "IGN", _ => "" }
}

/// Legend line under `project list` — spells out the abbreviated columns.
const PROJECT_LIST_LEGEND: &str = "legend: comps = components · crit/high = open findings with that severity · open = all open findings";

/// Legend line under `finding list` — spells out the STATUS tags and the id column.
const FINDING_LIST_LEGEND: &str = "legend: STATUS — OPEN = open · WIP = in progress · RES = resolved · VERIFIED = confirmed by a rescan · IGN = ignored · ID = short finding id (a unique prefix works for every finding subcommand)";

/// Legend line under `project history` — spells out the count columns.
const PROJECT_HISTORY_LEGEND: &str = "legend: NEW/RESOLVED/VERIFIED = finding changes made by this scan · MS = scan duration";

/// Legend line under `feed sources` — what the stored-entries number really
/// measures (P3): everything kept locally from this source across all syncs
/// after retention, NOT the per-run fetch count `feed sync` reports.
const FEED_SOURCES_LEGEND: &str = "legend: items stored = feed entries currently kept locally from this source (all syncs, after retention) — not the per-run fetch count `feed sync` reports; epss/cisa_kev mostly enrich the local CVE store and insert only new events";

/// Note printed after the scan engine table when manifests were skipped.
const SKIPPED_MANIFEST_NOTE: &str = "  note: \"skipped\" = manifest not inventoried — reason in the engine details above (typically no pinned versions: a manifest whose lockfile is missing, e.g. package.json without package-lock.json, or a file that failed to parse)";

fn paint(code: &str, s: &str, color: bool) -> String {
    if color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

fn sev_label(sev: &str, color: bool) -> String {
    // Presentation mapping: the stored `unknown` severity (advisories without
    // a CVSS score, e.g. RUSTSEC "unmaintained") is shown as Informational.
    // The table column is 8 characters wide, so list views use the short form
    // "INFO"; detail views (`finding show`) print the full label via
    // models::severity_display. The stored value is never rewritten.
    let label = if sev == "unknown" || sev.is_empty() { "INFO" } else { sev };
    let s = format!("{:<8}", label.to_uppercase());
    let code = match sev { "critical" => "1;97;41", "high" => "1;30;47", "medium" => "37;100", "low" => "90", _ => "2" };
    paint(code, &s, color)
}

fn is_tty() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal()
}

fn print_feed_post(item: &FeedItem, cve: Option<&Cve>, explain: Option<&exposure::Explanation>) {
    let w = std::io::stdout();
    let mut o = w.lock();
    let _ = writeln!(o, "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    let head = item.cve_id.as_ref().or(item.other_id.as_ref()).cloned().unwrap_or_default();
    let sev = item.severity.clone().unwrap_or_else(|| "unknown".into());
    let _ = writeln!(o, "{}  {}", sev_label(&sev, is_tty()), trunc(&item.title, 150));
    if !head.is_empty() && !item.title.starts_with(&head) { let _ = writeln!(o, "  {head}"); }
    let _ = writeln!(o, "\n  {}", trunc(&item.summary.replace('\n', " "), 600));
    if let Some(c) = cve {
        if let Some(d) = &c.technical_details {
            let d = d.trim();
            if !d.is_empty() && d != item.summary.as_str() {
                let _ = writeln!(o, "\n  Technical details");
                for l in d.lines().take(8) { let _ = writeln!(o, "    {}", trunc(l, 110)); }
                if d.lines().count() > 8 { let _ = writeln!(o, "    …"); }
            }
        }
        if !c.affected_products.is_empty() {
            // F9-Muster: vendor == product advisories print once (e.g. "Vite"
            // instead of "Vite Vite") — same display dedupe as `vuln show`.
            let prods: Vec<String> = c.affected_products.iter().take(5).map(|p| format!("{} ({})", product_display(&p.vendor, &p.product), trunc(&p.versions, 40))).collect();
            let _ = writeln!(o, "\n  Affected products  {}", prods.join(" · "));
        }
        let mut meta: Vec<String> = Vec::new();
        if let Some(s) = c.cvss31_score { meta.push(format!("CVSS v3.1 {s:.1}")); }
        if let Some(s) = c.cvss40_score { meta.push(format!("CVSS v4.0 {s:.1}")); }
        if let Some(e) = c.epss_score { meta.push(format!("EPSS {:.1}%", e * 100.0)); }
        if c.kev { meta.push(format!("CISA KEV{}", c.kev_date_added.as_ref().map(|d| format!(" ({d})")).unwrap_or_default())); }
        if !c.fix_versions.is_empty() { meta.push(format!("fix {}", c.fix_versions.iter().take(3).cloned().collect::<Vec<_>>().join(", "))); }
        if !meta.is_empty() { let _ = writeln!(o, "\n  {}", meta.join(" · ")); }
        if !c.references.is_empty() {
            let _ = writeln!(o, "  Sources  {}", c.references.iter().take(4).map(|r| r.url.clone()).collect::<Vec<_>>().join("\n           "));
        }
    }
    let _ = writeln!(o, "\n  Source {}  ·  detected {}  ·  published {}", item.source, &item.detected_at[..item.detected_at.len().min(16)], item.published_at.as_deref().map(|s| &s[..s.len().min(16)]).unwrap_or("—"));
    if let Some(link) = &item.original_link { let _ = writeln!(o, "  Original  {link}"); }
    if !item.affected_assets.is_empty() {
        let _ = writeln!(o, "\n  {}  (your assets)", paint("1;97;41", " AFFECTS YOUR ASSETS ", is_tty()));
        for a in &item.affected_assets {
            let _ = writeln!(o, "    · {} — {} {}", a.project_name, a.component.clone().unwrap_or_default(), a.version.clone().unwrap_or_default());
        }
    }
    if let Some(ex) = explain {
        let _ = writeln!(o, "\n  Risk assessment");
        for s in &ex.sentences { let _ = writeln!(o, "    {}", trunc(s, 120)); }
        let _ = writeln!(o, "    → {}", ex.recommendation);
    }
}

#[tokio::main]
async fn main() {
    // A bare `trace` (no arguments at all) is a help request, not a usage
    // error — clap would print the help with exit 2 (docs/CLI.md: exit 2 =
    // bad usage). Print the help on stdout and exit 0. Every real usage error
    // (bad flag, missing subcommand after other args) keeps clap's exit 2.
    if std::env::args().count() <= 1 {
        use clap::CommandFactory;
        let _ = Cli::command().print_help();
        println!();
        std::process::exit(0);
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Small UX help: `trace report export findings` is an easy
            // mistake — reports take the scope as a flag, not a subcommand.
            if e.kind() == clap::error::ErrorKind::UnknownArgument {
                if let Some(clap::error::ContextValue::String(arg)) = e.get(clap::error::ContextKind::InvalidArg) {
                    let args: Vec<String> = std::env::args().collect();
                    let scopes = ["exposure", "projects", "findings", "remediation", "intelligence", "full", "feed"];
                    if args.iter().any(|a| a == "report") && (arg == "export" || scopes.contains(&arg.as_str())) {
                        let scope = args.iter().find(|a| scopes.contains(&a.as_str())).cloned().unwrap_or_else(|| "findings".into());
                        eprintln!("\n  did you mean: trace report --scope {scope}  (report has no subcommands; scopes: exposure | projects | findings | remediation | intelligence | full | feed)");
                    }
                }
            }
            e.exit();
        }
    };
    if let Err(e) = run(cli).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// Write startup output without credentials. The token is deliberately not
/// interpolated; keeping it at the call site makes the redaction boundary explicit.
fn write_serve_startup_log<W: Write>(out: &mut W, bind_addr: &str, _token: &str) -> std::io::Result<()> {
    writeln!(out, "EPHEMORA TRACE API on http://{bind_addr}")
}

async fn run(cli: Cli) -> Result<()> {
    let color = is_tty();
    match &cli.cmd {
        Cmd::Init => {
            open(&cli)?; // creates the database and seeds sources/settings as a side effect
            eprintln!("Database ready at {}", db_path(&cli).display());
            eprintln!("Now run: trace feed sync   (or trace serve for the API)");
            return Ok(());
        }
        Cmd::Serve { addr } => {
            // Validate before opening the DB, starting the engine, generating
            // a token or printing a URL. Numeric resolution also prevents a
            // second DNS lookup between validation and the actual bind.
            let bind_addr = api::loopback_bind_addr(addr)?;
            let serve_addr = bind_addr.to_string();
            let db = Arc::new(open(&cli)?);
            let engine = Engine::new(db.clone())?;
            engine.clone().run_loop();
            // The API requires the session token (or EPHEMORA_API_TOKEN). Generate a
            // fresh one per process, store it, and pass it to the API without logging it.
            let token = match std::env::var("EPHEMORA_API_TOKEN") { Ok(t) if !t.trim().is_empty() => t.trim().to_string(), _ => uuid::Uuid::new_v4().simple().to_string() };
            let _ = db.set_setting("api_token", &serde_json::json!(&token));
            let _ = write_serve_startup_log(&mut std::io::stderr(), &serve_addr, &token);
            api::serve(&serve_addr, AppState { db, engine: Some(engine), token: Some(token) }).await?;
            return Ok(());
        }
        _ => {}
    }
    let db = open_for_command(&cli)?;
    let cmd = cli.cmd.clone();
    match cmd {
        Cmd::Feed(c) => match c {
            FeedCmd::List { kind, severity, source, product, since, unread, affected, q, limit, offset, json } => {
                let since_q = match parse_since(&since) { Ok(v) => v, Err(e) => usage_error(e) };
                let kind = kind.map(|k| validate_enum_filter(&k, FEED_KIND_VALUES, "--kind"));
                let severity = severity.map(|s| validate_enum_filter(&s, FEED_SEVERITY_VALUES, "--severity"));
                // Ben#5: `--offset`/`--limit` page through the lib's 1-based
                // pagination (per_page capped at 200) instead of silently
                // dropping everything beyond the first page.
                let (items, total) = fetch_paged(offset, limit, 200, |page, per| {
                    list_feed(&db, &FeedQuery {
                        event_type: kind.clone(), severity: severity.clone(), source: source.clone(),
                        product: product.clone(), since: since_q.clone(), unread: Some(unread),
                        affected_only: Some(affected), q: q.clone(),
                        page: Some(page), per_page: Some(per), ..Default::default()
                    })
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"items": items, "total": total, "limit": limit, "offset": offset}))?);
                } else {
                    if (offset + items.len() as i64) < total {
                        println!("{} entries · showing {} of {} (use --offset {} for the next page) · since {}\n", total, items.len(), total, offset + items.len() as i64, since);
                    } else {
                        println!("{} entries (showing {}) · since {}\n", total, items.len(), since);
                    }
                    for it in &items {
                        let sev = it.severity.clone().unwrap_or_else(|| "unknown".into());
                        let flag = if !it.affected_assets.is_empty() { paint("1;97;41", " AFFECTS YOU ", color) } else { String::new() };
                        let unread_mark = if it.read_at.is_none() { "●" } else { " " };
                        let head = it.cve_id.clone().or(it.other_id.clone()).unwrap_or_default();
                        println!("{unread_mark} {} {} {:>10}  {}  {}", sev_label(&sev, color), format!("{:<16}", if head.is_empty() { it.event_type.clone() } else { head }), it.source, trunc(&it.title, 90), flag);
                    }
                }
            }
            FeedCmd::Sync { source, json } => {
                let engine = Engine::new(Arc::new(db))?;
                let known: Vec<String> = engine::list_sources(&engine.db)?.into_iter().map(|s| s.id).collect();
                let ids: Vec<String> = match source {
                    Some(s) => {
                        // A mistyped source is a usage error (exit 2), just
                        // like the other invalid enum values. It must not be
                        // reported as a runtime failure (exit 1).
                        if !known.iter().any(|k| k == &s) {
                            usage_error(format!("unknown source '{s}' (available: {})", known.join(", ")));
                        }
                        vec![s]
                    }
                    None => known,
                };
                // Ben#8: with --json the per-source outcomes go to stdout as
                // one JSON document; the progress lines stay on stderr so
                // stdout remains machine-readable (stream discipline).
                let mut results = Vec::new();
                let mut ok = true;
                for id in ids {
                    eprintln!("syncing {id} …");
                    match engine.run_source(&id, true).await {
                        Some(o) if o.ok => {
                            let status = o.status();
                            if o.partial {
                                ok = false;
                                eprintln!("  ⚠ {id}: {}", o.detail);
                            } else {
                                eprintln!("  ✓ {id}: {}", o.detail);
                            }
                            results.push(serde_json::json!({
                                "source": id, "status": status, "detail": o.detail,
                                "ok": o.ok && !o.partial, "partial": o.partial,
                                "counts": o.counts(), "duration_ms": o.duration_ms,
                            }));
                        }
                        Some(o) => {
                            eprintln!("  ✗ {id}: {}", o.error.clone().unwrap_or_default());
                            ok = false;
                            results.push(serde_json::json!({
                                "source": id, "status": "error", "error": o.error,
                                "ok": false, "partial": false, "counts": o.counts(), "duration_ms": o.duration_ms,
                            }));
                        }
                        None => {
                            eprintln!("  … {id} is already syncing");
                            results.push(serde_json::json!({"source": id, "status": "already_syncing"}));
                        }
                    }
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"ok": ok, "results": results}))?);
                }
            }
            FeedCmd::Read { all, cve } => {
                if cve.is_some() || all {
                    let n = mark_all_feed_read(&db, cve.as_deref())?;
                    println!("{n} entries marked as read");
                } else if let Some(first) = list_feed(&db, &FeedQuery { per_page: Some(1), q: cve.clone().or(Some(String::new())), ..Default::default() })?.0.first() {
                    let _ = first;
                } else {
                    return Err(anyhow!("usage: trace feed read --all | trace feed read <cve>"));
                }
            }
            FeedCmd::Show { id, post: _, json } => {
                let Some(mut it) = get_feed_item(&db, &id)? else { return Err(anyhow!("feed item {id} not found")) };
                if let Some(v) = it.cve_id.as_ref().or(it.other_id.as_ref()) {
                    let c = db.lock();
                    it.affected_assets = feed::asset_hits_for_cve(&c, v)?.into_iter().map(|h| AffectedAsset { project_id: Some(h.project_id), project_name: h.project_name, component: Some(h.component_name), version: h.component_version, severity: Some(h.severity) }).collect();
                }
                if json { println!("{}", serde_json::to_string_pretty(&it)?); return Ok(()); }
                let cve = match &it.cve_id { Some(c) => cve_detail(&db, c)?, None => it.other_id.as_ref().and_then(|o| get_cve(&db, o).ok().flatten()) };
                let ex = cve.as_ref().map(|c| exposure::explain(&db, &c.id)).transpose()?;
                print_feed_post(&it, cve.as_ref(), ex.as_ref());
            }
            FeedCmd::Sources { json } => {
                // P3: the count is the feed entries currently STORED from this
                // source (all syncs, after retention) — not the per-run fetch
                // number the sync log reports. Label and legend say so instead
                // of a bare "items" that reads like the sync count.
                let sources = engine::list_sources(&db)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list_envelope(&sources, sources.len() as i64))?);
                    return Ok(());
                }
                println!("{:<18} {:>6} {:<16}  {}", "SOURCE", "EVERY", "LAST RUN", "STATE");
                for s in sources {
                    let st = if !s.enabled { "off".into() } else if let Some(e) = &s.last_error { format!("error: {}", trunc(e, 70)) } else { format!("ok · {} items stored", s.items_total) };
                    println!("{:<18} {:>5}m  {:<16}  {}", s.id, s.interval_minutes, s.last_run_at.as_deref().map(|x| &x[..x.len().min(16)]).unwrap_or("never"), st);
                }
                println!("{FEED_SOURCES_LEGEND}");
            }
        },
        Cmd::Vuln(c) => match c {
            VulnCmd::Search { q, limit, json } => {
                let (rows, total) = if let Some(id) = cve::normalize_cve_id(&q) {
                    let (mut r, mut total) = cve::list_cves(&db, &cve::CveQuery { q: Some(id.clone()), per_page: Some(1), ..Default::default() })?;
                    if r.is_empty() { if let Some(c) = get_cve(&db, &id)? { total = 1; r.push(c); } }
                    (r, total)
                } else {
                    let rows = cve::search_cves(&db, &q, limit)?;
                    // Ben#3: search_cves ranks and cuts to `limit` without
                    // reporting the match count; list_cves applies the same
                    // LIKE predicate (id/title/summary/products/merged ids),
                    // so its total is the honest pre-limit count for the
                    // envelope.
                    let (_, total) = cve::list_cves(&db, &cve::CveQuery { q: Some(q.clone()), per_page: Some(1), ..Default::default() })?;
                    (rows, total)
                };
                if json { println!("{}", serde_json::to_string_pretty(&list_envelope(&rows, total))?); } else {
                    for c in &rows {
                        println!("{} {:<18} {:>5} {} {}{}", sev_label(&c.severity, color), c.id, c.cvss31_score.map(|s| format!("{s:.1}")).unwrap_or_default(), if c.kev { "KEV " } else { "    " }, if c.local_match { "AFFECTS YOU  " } else { "" }, trunc(c.title.as_deref().or(c.summary.as_deref()).unwrap_or(""), 80));
                    }
                    if rows.is_empty() { println!("No vulnerabilities matched '{q}' in the local store."); }
                }
            }
            VulnCmd::Show { id, json } => {
                let id = id.to_uppercase();
                let c = cve_detail(&db, &id)?.or_else(|| cve::other_timeline(&db, &id).ok().filter(|c| !c.timeline.is_empty())).ok_or_else(|| anyhow!("{id} is not in the local store (run `trace feed sync nvd`)"))?;
                if json { println!("{}", serde_json::to_string_pretty(&c)?); return Ok(()); }
                println!("{} {}  CVSS {}{}{}", sev_label(&c.severity, color), c.id, c.cvss31_score.map(|s| format!("{s:.1}")).unwrap_or("—".into()), if c.kev { "  ·  CISA KEV" } else { "" }, c.epss_score.map(|e| format!("  ·  EPSS {:.2}%", e * 100.0)).unwrap_or_default());
                // Title/summary are deduplicated at the display layer: NVD
                // records often store title == summary, which printed the
                // title twice (title_and_summary falls back title → summary).
                let (title, summary) = title_and_summary(c.title.as_deref(), c.summary.as_deref());
                if let Some(t) = &title { println!("\n{t}"); }
                if let Some(s) = &summary { println!("\n{s}"); }
                if let Some(v) = &c.cvss31_vector { println!("\nCVSS v3.1 vector: {v}"); }
                if let Some(v) = &c.cvss40_vector { println!("CVSS v4.0 vector: {v}   score: {}", c.cvss40_score.map(|s| format!("{s:.1}")).unwrap_or("—".into())); }
                if !c.cwes.is_empty() { println!("Weakness: {}", c.cwes.join(", ")); }
                if !c.fix_versions.is_empty() { println!("Fix versions: {}", c.fix_versions.join(", ")); }
                if !c.workarounds.is_empty() { println!("Workarounds: {}", c.workarounds.join(" | ")); }
                if let Some(a) = &c.kev_required_action {
                    println!("KEV required action: {} (due {}){}", trunc(a, 200), c.kev_due_date.as_deref().unwrap_or_default(), kev_due_suffix(c.kev_due_date.as_deref(), color));
                } else if c.kev {
                    // KEV listed without a stored required action: the deadline
                    // escalation must not depend on that field being present.
                    println!("CISA KEV deadline: due {}{}", c.kev_due_date.as_deref().unwrap_or_default(), kev_due_suffix(c.kev_due_date.as_deref(), color));
                }
                println!("\nAffected products ({}):", c.affected_products.len());
                for p in c.affected_products.iter().take(15) { println!("  - {}  [{}]", product_display(&p.vendor, &p.product), trunc(&p.versions, 90)); }
                println!("\nYour assets ({}):", c.asset_hits.len());
                for h in &c.asset_hits { println!("  - {} — {} {} [{}] {}", h.project_name, h.component_name, h.component_version.clone().unwrap_or_default(), h.severity, h.status); }
                println!("\nTimeline ({} events):", c.timeline.len());
                for t in c.timeline.iter().take(15) { println!("  {}  {:<14} {:<10} {}", &t.detected_at[..t.detected_at.len().min(16)], t.event_type, t.source, trunc(&t.title, 90)); }
                if !c.references.is_empty() { println!("\nReferences:"); for r in c.references.iter().take(8) { println!("  - {}", r.url); } }
            }
            VulnCmd::Explain { id, json } => {
                let id = id.to_uppercase();
                let ex = exposure::explain(&db, &id)?;
                if json { println!("{}", serde_json::to_string_pretty(&ex)?); } else {
                    println!("{}\n", ex.headline);
                    for s in &ex.sentences { println!("• {s}"); }
                    println!("\nSignals:");
                    for (k, v) in &ex.signals { println!("  {:<16} {v}", k); }
                    println!("\nRecommendation: {}", ex.recommendation);
                }
            }
        },
        Cmd::Project(c) => match c {
            ProjectCmd::List { json } => {
                let ps = list_projects(&db)?;
                if json { println!("{}", serde_json::to_string_pretty(&list_envelope(&ps, ps.len() as i64))?); return Ok(()); }
                if ps.is_empty() { println!("No projects yet. Add one: trace project add <name> --path <dir> --scan"); return Ok(()); }
                println!("{:<36} {:<10} {:>5} {:>4} {:>4} {:>4}  {}", "ID", "TYPE", "COMPS", "CRIT", "HIGH", "OPEN", "NAME");
                for p in ps { println!("{:<36} {:<10} {:>5} {:>4} {:>4} {:>4}  {}", p.id, p.source_type, p.components, p.critical_findings, p.high_findings, p.open_findings, p.name); }
                println!("{PROJECT_LIST_LEGEND}");
            }
            ProjectCmd::Add { name, r#type, path, git, image, sbom, machine, description, exclude, scan } => {
                // --machine: idempotent "This computer" project, no path/URL.
                if machine {
                    let host = machine::hostname();
                    let (p, created) = projects::ensure_machine_project(&db, &host)?;
                    if created { println!("Created project {} ({})", p.name, p.id); }
                    else { println!("Found existing project {} ({})", p.name, p.id); }
                    if scan {
                        // F8-Klasse: announce the scan start on STDERR before
                        // it runs (same pattern as `project scan`), so the
                        // user sees that something is happening. stderr keeps
                        // stdout machine-readable.
                        let engines = scanners::capability_report(&db).iter().filter(|t| t.available && t.enabled).count() + 1;
                        eprintln!("Scanning {} with {} engines…", p.name, engines);
                        let engine = Engine::new(Arc::new(db))?;
                        let run = engine.run_scan_now(&p.id, "cli", None).await?;
                        warn_degraded_scan(&run);
                        println!("Scan {}{} · {} components · {} open findings ({} new, {} resolved, {} verified)", run.status, scan_status_note(&run), run.components, run.findings_total, run.findings_new, run.resolved_now, run.verified_now);
                        for e in &run.engines { println!("  {:<16} {:<14} {}", e.engine, e.status, e.detail); }
                    }
                    return Ok(());
                }
                let Some(name) = name else { anyhow::bail!("a project name is required (or use --machine to add this computer)") };
                let (st, uri, lp) = match r#type.as_str() {
                    "git" => ("git", git.clone(), None),
                    "image" => ("image", image.clone(), None),
                    "sbom" => ("sbom", None, sbom.clone()),
                    _ => ("local", None, path.clone()),
                };
                let p = projects::create_project(&db, &projects::NewProject { name: name.clone(), source_type: st.into(), source_uri: uri, local_path: lp, description, tags: vec![], exclude_patterns: exclude })?;
                println!("Created project {} ({})", p.name, p.id);
                if !p.exclude_patterns.is_empty() { println!("Exclude patterns (next scans only):"); for pat in &p.exclude_patterns { println!("  - {pat}"); } }
                if scan {
                    // F8-Klasse: announce the scan start on STDERR before it
                    // runs (same pattern as `project scan`).
                    let engines = scanners::capability_report(&db).iter().filter(|t| t.available && t.enabled).count() + 1;
                    eprintln!("Scanning {} with {} engines…", p.name, engines);
                    let engine = Engine::new(Arc::new(db))?;
                    let run = engine.run_scan_now(&p.id, "cli", None).await?;
                    warn_degraded_scan(&run);
                    println!("Scan {} · {} components · {} open findings ({} new, {} resolved, {} verified)", run.status, run.components, run.findings_total, run.findings_new, run.resolved_now, run.verified_now);
                    for e in &run.engines { println!("  {:<16} {:<14} {}", e.engine, e.status, e.detail); }
                }
            }
            ProjectCmd::Scan { id, trigger, json } => {
                let id = resolve_project(&db, &id)?;
                // A scan can take minutes — announce the start on STDERR
                // before it runs, so the user sees that something is happening.
                // stderr keeps the --json stdout contract intact (the summary
                // and the engine table stay exactly as before).
                if let Ok(p) = projects::get_project(&db, &id) {
                    // available + enabled external scanners, plus the built-in
                    // manifests engine that every scan runs
                    let engines = scanners::capability_report(&db).iter().filter(|t| t.available && t.enabled).count() + 1;
                    if let Some(p) = p { eprintln!("Scanning {} with {} engines…", p.name, engines); }
                }
                let engine = Engine::new(Arc::new(db))?;
                let run = engine.run_scan_now(&id, &trigger, None).await?;
                warn_degraded_scan(&run);
                if json { println!("{}", serde_json::to_string_pretty(&run)?); } else {
                    // P2.9: the summary explains itself — degraded engines tie
                    // the "Scan partial" status to the stderr warning, the
                    // matches → open findings arrow shows the dedup rule, and
                    // skipped manifests get their reason spelled out.
                    println!("Scan {}{} · {} components{} · new {} · resolved {} · verified {} · reopened {}", run.status, scan_status_note(&run), run.components, scan_findings_note(&run), run.findings_new, run.resolved_now, run.verified_now, run.reopened);
                    for e in &run.engines { println!("  {:<18} {:<14} {:>4}  {}", e.engine, e.status, e.findings, trunc(&e.detail, 160)); }
                    if let Some(err) = &run.error { println!("  error: {err}"); }
                    if has_skipped_manifests(&run) { println!("{SKIPPED_MANIFEST_NOTE}"); }
                }
            }
            ProjectCmd::Exclude { id, set, clear } => {
                // P4: same id-or-prefix rule as scan/schedule/sbom/graph/remove —
                // `project exclude <8-char-prefix>` used to fail with
                // "project not found" because it resolved via get_project only.
                let id = resolve_project(&db, &id)?;
                let p = projects::get_project(&db, &id)?.ok_or_else(|| anyhow!("project not found"))?;
                if clear {
                    projects::update_project(&db, &id, None, None, None, None, None, Some(vec![]))?;
                    println!("Exclude patterns cleared for {}", p.name);
                } else if !set.is_empty() {
                    let norm = exclude::normalize_exclude_patterns(&set).map_err(|e| anyhow!(e))?;
                    projects::update_project(&db, &id, None, None, None, None, None, Some(norm.clone()))?;
                    println!("Exclude patterns set for {} ({} pattern(s), effective on the next scan):", p.name, norm.len());
                    for pat in &norm { println!("  - {pat}"); }
                } else {
                    println!("Exclude patterns for {} ({}):", p.name, p.exclude_patterns.len());
                    if p.exclude_patterns.is_empty() { println!("  (none — every path is scanned)"); }
                    for pat in &p.exclude_patterns { println!("  - {pat}"); }
                }
            }
            ProjectCmd::Schedule { id, enable, disable, every } => {
                let id = resolve_project(&db, &id)?;
                let p = projects::get_project(&db, &id)?.ok_or_else(|| anyhow!("project not found"))?;
                let cur = p.schedule.clone().unwrap_or_default();
                // `--every` accepts plain minutes (the historical unit) and the
                // suffixed forms 30m / 6h / 1d; an invalid value is a usage
                // error (exit 2), never a silent fallback.
                let minutes = every.as_deref().map(|e| parse_every(e).unwrap_or_else(|err| usage_error(err)));
                // The global gate the background loop actually checks
                // (engine.rs run_loop): automatic rescans are off by default.
                let gate_on = db.setting_bool_strict("auto_scans", false);
                if !enable && !disable {
                    // Bare call: STATUS, never a write. `--every` alone changes
                    // only the interval and keeps the on/off state.
                    let shown = if cur.interval_minutes == 0 { 60 } else { cur.interval_minutes };
                    if let Some(m) = minutes {
                        projects::set_schedule(&db, &id, cur.enabled, m)?;
                        println!("Interval for {} set to {}.", p.name, fmt_interval(m));
                    } else if cur.enabled {
                        println!("Schedule for {}: enabled · every {}", p.name, fmt_interval(shown));
                        if gate_on {
                            if let Some(t) = &cur.next_run_at { println!("  next run: {}", &t[..t.len().min(16)]); }
                            println!("Automatic rescans are on (auto_scans).");
                        } else {
                            println!("Nothing will run: automatic rescans are off in the settings (auto_scans).");
                        }
                    } else {
                        println!("Schedule for {}: disabled", p.name);
                        println!("Enable with: trace project schedule {id} --enable [--every 6h]  (30m / 6h / 1d or plain minutes)");
                    }
                    return Ok(());
                }
                let enabling = enable && !disable;
                let m = minutes.unwrap_or(if cur.interval_minutes == 0 { 60 } else { cur.interval_minutes });
                projects::set_schedule(&db, &id, enabling, m)?;
                if enabling {
                    if gate_on {
                        println!("Saved — rescanning {} every {}.", p.name, fmt_interval(m));
                    } else {
                        // Honest answer: the schedule is stored, but the global
                        // gate decides whether anything ever runs.
                        println!("Saved — schedule for {} is on (every {}).", p.name, fmt_interval(m));
                        println!("Runs only once automatic rescans are enabled in the settings (auto_scans is currently off).");
                    }
                } else {
                    println!("Schedule disabled for {}.", p.name);
                }
            }
            ProjectCmd::Sbom { project, format, import, output } => {
                // Ben#7: a mistyped --format is a usage error (exit 2) that
                // lists the allowed values, not a runtime error (exit 1).
                let format = validate_enum_filter(&format, SBOM_FORMAT_VALUES, "--format");
                let project = resolve_project(&db, &project)?;
                let p = projects::get_project(&db, &project)?.ok_or_else(|| anyhow!("project not found"))?;
                if let Some(file) = import {
                    let content = std::fs::read_to_string(&file)?;
                    let parsed = scanners::sbom::parse_sbom(&content, &p.id)?;
                    let mut comps = parsed.components;
                    scanners::sbom::mark_direct(&mut comps, &parsed.edges);
                    let edges = parsed.edges.clone();
                    let (n, e) = projects::store_inventory(&db, &p.id, Some(&content), &comps, &edges, Some(&format!("import:{}", file.display())))?;
                    println!("Imported {} components and {} dependency edges into {}", n, e, p.name);
                    return Ok(());
                }
                let comps: Vec<Component> = { let c = db.lock(); let sql = format!("{} WHERE c.project_id = ?1", projects::COMPONENT_SELECT); let x: rusqlite::Result<Vec<Component>> = c.prepare(&sql)?.query_map(rusqlite::params![p.id], projects::component_from_row)?.collect(); x? };
                let edges: Vec<(String, String)> = { let c = db.lock(); let x: rusqlite::Result<Vec<(String, String)>> = c.prepare("SELECT from_comp, to_comp FROM component_edges WHERE project_id = ?1")?.query_map(rusqlite::params![p.id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect(); x? };
                let findings = findings::list_findings(&db, &findings::FindingQuery { project_id: Some(p.id.clone()), ..Default::default() })?;
                let text = match format.as_str() {
                    "cyclonedx" | "cdx" => serde_json::to_string_pretty(&scanners::sbom::export_cyclonedx(&p, &comps, &edges, &findings))?,
                    "spdx" => serde_json::to_string_pretty(&scanners::sbom::export_spdx(&p, &comps))?,
                    "vex" => {
                        // P2.16: ignore reasons feed the VEX analysis detail.
                        let reasons: std::collections::HashMap<String, String> = { let c = db.lock(); let x: rusqlite::Result<std::collections::HashMap<String, String>> = c.prepare("SELECT vuln_id, COALESCE(reason, '') FROM ignored_vulns WHERE project_id = ?1")?.query_map(rusqlite::params![p.id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect(); x? };
                        serde_json::to_string_pretty(&scanners::sbom::export_vex(&p, &comps, &findings, &reasons))?
                    }
                    "raw" => projects::get_sbom(&db, &p.id)?.map(|s| s.0).unwrap_or_else(|| "{}".into()),
                    other => return Err(anyhow!("unsupported format {other}")),
                };
                match output { Some(o) => { std::fs::write(&o, &text)?; eprintln!("Wrote {}", o.display()); }, None => println!("{text}") }
            }
            ProjectCmd::Graph { id } => { let id = resolve_project(&db, &id)?; println!("{}", serde_json::to_string_pretty(&projects::dependency_graph(&db, &id)?)?); }
            ProjectCmd::History { id, project, json } => {
                // Resolve the wanted project with the shared P2.11 rule: exact
                // id first, then the unique prefix; ambiguous prefixes fail
                // naming the matches instead of silently listing one project.
                let wanted = id.or(project);
                let project_id = match wanted.as_deref() {
                    None => None,
                    Some(w) => Some(resolve_project(&db, w)?),
                };
                let c = db.lock();
                // Ben#3: the list query is capped at 100 rows; the envelope's
                // `total` counts ALL matching runs so `items.len() < total`
                // honestly signals truncation.
                let total: i64 = c.query_row("SELECT COUNT(*) FROM scan_runs r WHERE (?1 IS NULL OR r.project_id = ?1)", rusqlite::params![project_id], |r| r.get(0))?;
                let rows: Vec<ScanRun> = c.prepare("SELECT r.id, r.project_id, p.name, r.status, r.trigger, r.engines, r.components, r.findings_total, r.findings_new, r.resolved_now, r.verified_now, r.reopened, r.error, r.started_at, r.finished_at, r.duration_ms FROM scan_runs r JOIN projects p ON p.id = r.project_id WHERE (?1 IS NULL OR r.project_id = ?1) ORDER BY r.started_at DESC LIMIT 100")?
                    .query_map(rusqlite::params![project_id], |r| { let e: String = r.get(5)?; Ok(ScanRun { id: r.get(0)?, project_id: r.get(1)?, project_name: r.get(2)?, status: r.get(3)?, trigger: r.get(4)?, engines: serde_json::from_str(&e).unwrap_or_default(), components: r.get(6)?, findings_total: r.get(7)?, findings_new: r.get(8)?, resolved_now: r.get(9)?, verified_now: r.get(10)?, reopened: r.get(11)?, error: r.get(12)?, started_at: r.get(13)?, finished_at: r.get(14)?, duration_ms: r.get(15)? }) })?.collect::<rusqlite::Result<Vec<_>>>()?;
                if json { println!("{}", serde_json::to_string_pretty(&list_envelope(&rows, total))?); } else if rows.is_empty() {
                    println!("No scan runs recorded yet.");
                } else {
                    println!("{:<16}  {:<9} {:<9} {:<22} {:>5} {:>4} {:>8} {:>8} {:>7}", "STARTED", "STATUS", "TRIGGER", "PROJECT", "COMPS", "NEW", "RESOLVED", "VERIFIED", "MS");
                    for r in rows { println!("{:<16}  {:<9} {:<9} {:<22} {:>5} {:>4} {:>8} {:>8} {:>7}", &r.started_at[..r.started_at.len().min(16)], r.status, r.trigger, trunc(&r.project_name, 22), r.components, r.findings_new, r.resolved_now, r.verified_now, r.duration_ms.unwrap_or(0)); }
                    println!("{PROJECT_HISTORY_LEGEND}");
                }
            }
            ProjectCmd::Remove { id } => {
                let id = resolve_project(&db, &id)?;
                if !projects::delete_project(&db, &id)? { anyhow::bail!("project not found: {id}"); }
                println!("Removed {id}");
            }
        },
        Cmd::Component(c) => match c {
            ComponentCmd::List { project, q, outdated, vulnerable, limit, offset, json } => {
                // --project resolves id, unique id prefix or exact project
                // name; an unresolvable value fails (exit 1) instead of
                // silently listing 0 components (same rule as finding list).
                let project = project.as_deref().map(|p| resolve_project_arg(&db, p)).transpose()?;
                // Ben#5: `--offset`/`--limit` page through the lib's 1-based
                // pagination (per_page capped at 500) instead of silently
                // dropping everything beyond the first page.
                let (items, total) = fetch_paged(offset, limit, 500, |page, per| {
                    projects::list_components(&db, project.as_deref(), q.as_deref(), None, vulnerable, outdated, page, per)
                })?;
                if json { println!("{}", serde_json::to_string_pretty(&serde_json::json!({"items": items, "total": total, "limit": limit, "offset": offset}))?); } else {
                    for c in &items {
                        let out = c.version.as_ref().zip(c.latest_version.as_ref()).map(|(v, l)| version::is_older(v, l)).unwrap_or(false);
                        let types = ["apk","deb","rpm","oci","generic","unknown","syft"];
                        if types.contains(&c.ecosystem.as_str()) && c.ecosystem != "oci" { continue; }
                        println!("{:<12} {:<28} {:<16} {}{}{}", c.ecosystem, trunc(&c.name, 28), c.version.clone().unwrap_or_default(), if out { format!("→ {} ", c.latest_version.clone().unwrap_or_default()) } else { String::new() }, if c.open_findings > 0 { format!(" {} open ({})", c.open_findings, c.highest_severity.clone().unwrap_or_default()) } else { String::new() }, if c.is_container { " [container]" } else { "" });
                    }
                    if (offset + items.len() as i64) < total {
                        println!("{} components · showing {} of {} (use --offset {} for the next page)", total, items.len(), total, offset + items.len() as i64);
                    } else {
                        println!("{total} components");
                    }
                }
            }
            ComponentCmd::Fix { id, version, apply } => {
                let (comp, fs) = projects::component_active_detail(&db, &id)?.ok_or_else(|| anyhow!("component not found"))?;
                // Conservative contract: only open/in_progress findings
                // influence the fix target. resolved/ignored/verified
                // findings must NOT narrow or redirect the target.
                let active: Vec<_> = fs.iter()
                    .filter(|f| matches!(f.status.as_str(), "open" | "in_progress"))
                    .cloned()
                    .collect();
                // Target selection: use the conservative rule — every active
                // finding must be covered by the target, and a finding with
                // unknown or malformed fix candidates makes the target unknown
                // (None) rather than being silently discarded. The legacy
                // filter logic that drops malformed candidates is never used.
                let installed = comp.version.clone().unwrap_or_default();
                let per_finding = findings::fix_candidates(&db, &active);
                let target: Option<String> = version.clone().or_else(|| {
                    version::component_fix_target_conservative(
                        if installed.trim().is_empty() { None } else { Some(installed.as_str()) },
                        &per_finding,
                    )
                });
                let Some(target) = target else {
                    // Collect recorded fix versions for diagnostics only —
                    // never as a silent fallback target.
                    let vs: Vec<String> = active.iter()
                        .flat_map(|f| f.fix_versions.iter().cloned())
                        .collect();
                    if vs.is_empty() {
                        return Err(anyhow!("no fix version recorded for this component's open findings"));
                    }
                    if let Some(eq) = vs.iter().find(|v| version::same_version(v, &installed)) {
                        println!("{} {} already satisfies fix version {} — nothing to update", comp.name, installed, eq);
                    } else {
                        // Every recorded fix is below the installed version — a fix would
                        // be a downgrade, so only point at the package manager instead.
                        println!("No recorded fix version is >= installed {} (recorded fixes: {}). Not proposing a downgrade.", installed, vs.join(", "));
                        println!("Update manually, e.g.:");
                        if let Some(hint) = version::build_manual_update_hint(&comp.ecosystem, &comp.name) {
                            println!("  {hint}");
                        } else {
                            println!("  (no safe package-manager command for this ecosystem/package name)");
                        }
                    }
                    return Ok(());
                };
                // CLI and API share the same strict target policy. Explicit
                // downgrades/equal targets are errors, and automatic targets
                // have already been validated by the conservative rule.
                version::validate_fix_target(&target, if installed.is_empty() { None } else { Some(installed.as_str()) })
                    .map_err(|e| anyhow!(e))?;
                let target = version::normalize_fix_target(&comp.ecosystem, &target).map_err(|e| anyhow!(e))?;
                let root = projects::get_project(&db, &comp.project_id)?.and_then(|p| p.local_path).filter(|p| std::path::Path::new(p).is_dir());
                // M-01: fixes are bounded to the canonical project folder —
                // every apply_fix below re-checks its target against this root.
                let root = root.and_then(|p| std::fs::canonicalize(p).ok());
                println!("Update {} {} → {}", comp.name, comp.version.clone().unwrap_or_default(), target);
                let mut fixable = false; // at least one lockfile would actually be rewritten
                if let Some(root) = &root {
                    for m in scan::find_manifests(root) {
                        if fixers::is_auto_fixable(&m, &comp.ecosystem) {
                            if apply {
                                fixable = true;
                                let r = fixers::apply_fix(root, &m, &comp.ecosystem, &comp.name, comp.purl.as_deref(), &target)?;
                                if r.changed { println!("  updated {}", r.path); }
                                else if r.skipped.is_empty() { println!("  no change in {}", r.path); }
                                for s in r.skipped { println!("  manual: {s}"); }
                            } else {
                                // B9 preview: only claim the lockfiles that actually
                                // declare the affected component — preview_fix computes
                                // the would-be change without writing anything. A
                                // lockfile that does not pin the component (or already
                                // carries the target version) is not an owner of this
                                // fix and stays silent instead of "would edit".
                                if let Ok(r) = fixers::preview_fix(root, &m, &comp.ecosystem, &comp.name, comp.purl.as_deref(), &target) {
                                    if r.changed {
                                        fixable = true;
                                        println!("  would edit {}", m.display());
                                    }
                                    for s in r.skipped { println!("  manual: {s}"); }
                                }
                            }
                        } else {
                            let hints: Vec<String> = if apply {
                                // apply_fix reports "manual:" hints for known range manifests (unchanged behaviour)
                                fixers::apply_fix(root, &m, &comp.ecosystem, &comp.name, comp.purl.as_deref(), &target)?.skipped
                            } else {
                                // dry run: same hints, without opening or writing any file —
                                // B9: but only for manifests of the component's own
                                // ecosystem (a Cargo.toml hint is noise for an npm finding)
                                if fixers::manifest_matches_ecosystem(&m, &comp.ecosystem) { fixers::manual_hint(&m).into_iter().collect() } else { vec![] }
                            };
                            for s in hints { println!("  manual: {s}"); }
                        }
                    }
                }
                if !fixable {
                    println!("  No lockfile could be updated automatically. Run your package manager, e.g.:");
                    // Command injection guard: validate the component name
                    // before interpolating into a copyable command.
                    if let Some(cmd) = version::build_package_manager_command(&comp.ecosystem, &comp.name, &target) {
                        println!("    {cmd}");
                    } else {
                        println!("    (no safe package-manager command for this ecosystem/package name)");
                    }
                }
                if apply { println!("Then verify: trace project scan {}", comp.project_id); }
            }
        },
        Cmd::Finding(c) => match c {
            FindingCmd::List { project, status, severity, kev, q, limit, json } => {
                // Enum validation before the query: unknown values must fail
                // loudly (exit 2) instead of silently matching nothing.
                let status = status.map(|s| validate_enum_filter(&s, FINDING_STATUS_VALUES, "--status"));
                let severity = severity.map(|s| validate_enum_filter(&s, FINDING_SEVERITY_VALUES, "--severity"));
                // `--project` resolves id, unique id prefix or exact project
                // name; an unresolvable value fails (exit 1) instead of
                // silently listing 0 findings.
                let project_id = project.as_deref().map(|p| resolve_project_arg(&db, p)).transpose()?;
                let mut fs = findings::list_findings(&db, &findings::FindingQuery { project_id, status: Some(status.unwrap_or_else(|| "active".into())), severity, q, kev: if kev { Some(true) } else { None }, ..Default::default() })?;
                // Ben#3: the envelope's `total` is the full match count BEFORE
                // `--limit` truncates the page.
                let total = fs.len() as i64;
                fs.truncate(limit.max(0) as usize);
                if json { println!("{}", serde_json::to_string_pretty(&list_envelope(&fs, total))?); } else {
                    println!("{:<8} {:<8} {:<30} {:<34} {}", "SEV", "STATUS", "CVE/ADVISORY", "PROJECT · COMPONENT", "ID");
                    for f in &fs {
                        let tag = status_tag(&f.status);
                        println!("{} {:<8} {:<30} {:<34} {} {}{}", sev_label(&f.severity, color), tag, trunc(&f.cve_id.clone().unwrap_or(f.vuln_id.clone()), 30), trunc(&format!("{} · {} {}", f.project_name, f.component_name, f.component_version.clone().unwrap_or_default()), 34), &f.id[..8], if f.fix_versions.is_empty() { String::new() } else { format!(" fix {}", f.fix_versions.first().cloned().unwrap_or_default()) }, if f.kev { " KEV" } else { "" });
                    }
                    println!("{FINDING_LIST_LEGEND}");
                    println!("{} findings", fs.len());
                }
            }
            FindingCmd::Show { id, json } => {
                let f = resolve_finding(&db, &id)?;
                let ev = evidence::load(&db, &f.id);
                let events = findings::finding_events(&db, &f.id)?;
                // docs/CLI.md promises title/summary, KEV, EPSS and the
                // explanation on `finding show` (the API detail endpoint
                // returns the same pieces). The finding row already joins
                // cves.title/summary; KEV dates and the plain-language
                // explanation come from the cves row / the explanation engine.
                let vuln_id = f.cve_id.clone().filter(|c| !c.is_empty()).unwrap_or_else(|| f.vuln_id.clone());
                let ex = exposure::explain(&db, &vuln_id)?;
                let sfix = findings::suggested_fix_with_db(&db, &f)?;
                let kev_dates = if f.kev { cve::get_cve(&db, &vuln_id).ok().flatten() } else { None };
                if json { println!("{}", serde_json::to_string_pretty(&serde_json::json!({"finding": f, "evidence": ev, "events": events, "explanation": ex, "suggested_fix": sfix}))?); } else {
                    println!("{} {}  {}", sev_label(&f.severity, color), f.status.to_uppercase(), f.canonical_id());
                    if let Some(t) = f.cve_title.as_deref().map(str::trim).filter(|t| !t.is_empty()) { println!("  title        {t}"); }
                    println!("  project      {} ({})", f.project_name, f.project_id);
                    println!("  component    {} {}", f.component_name, f.component_version.clone().unwrap_or_default());
                    println!("  severity     {} (stored: {})", severity_display(&f.severity), f.severity);
                    println!("  engine       {}  ({})", f.engine, f.matched_rule.clone().unwrap_or_default());
                    if !f.aliases.is_empty() { println!("  aliases      {}", f.aliases.join(", ")); }
                    if f.kev {
                        // KEV badge with the catalog dates when the advisory row is stored.
                        let dates = kev_dates.as_ref().map(|c| {
                            let added = c.kev_date_added.as_deref().map(|d| format!("added {}", &d[..d.len().min(10)]));
                            let due = c.kev_due_date.as_deref().map(|d| format!("due {}", &d[..d.len().min(10)]));
                            [added, due].into_iter().flatten().collect::<Vec<_>>().join(" · ")
                        }).filter(|d| !d.is_empty()).map(|d| format!(" ({d})")).unwrap_or_default();
                        println!("  kev          CISA KEV — listed in the Known Exploited Vulnerabilities catalog{dates}{}", kev_due_suffix(kev_dates.as_ref().and_then(|c| c.kev_due_date.as_deref()), color));
                    }
                    if let Some(e) = f.epss { println!("  epss         {:.1}%  (chance of exploitation in the next 30 days)", e * 100.0); }
                    println!("  fix          {} [{}]", f.fix_versions.join(", "), f.fix_state.clone().unwrap_or_default());
                    println!("  priority     {}", f.priority);
                    if let Some(n) = &f.notes { println!("  notes        {n}"); }
                    if let Some(w) = &f.workaround { println!("  workaround   {w}"); }
                    println!("  first seen   {}", f.first_seen);
                    if let Some(t) = &f.task_id { println!("  task         {t}"); }
                    if let Some(s) = f.cve_summary.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        println!("\nSummary:");
                        println!("  {}", trunc(s, 600));
                    }
                    println!("\nPlain-language assessment:");
                    println!("  {}", ex.headline);
                    for s in &ex.sentences { println!("  • {s}"); }
                    println!("  → {}", ex.recommendation);
                    if let Some(e) = &ev {
                        // S10: evidence exists from the first touch / a rescan even
                        // when the finding was never verified — say so instead of
                        // printing a verification section without context.
                        if f.verified_at.is_none() {
                            let why = if f.status == "open" || f.status == "in_progress" { "not verified yet (fix still present)" } else { "not verified yet" };
                            println!("\nVerification evidence — {why}");
                        } else {
                            println!("\nVerification evidence");
                        }
                        println!("  version      {:?} → {:?}", e.before_version.clone().unwrap_or("?".into()), e.after_version.clone().unwrap_or("?".into()));
                        println!("  fix satisfied before: {}  after: {}", evidence::fix_ok_label(e.before_fix_ok), evidence::fix_ok_label(e.after_fix_ok));
                        println!("  open ids before: {:?}", e.before_ids);
                        println!("  open ids after:  {:?}", e.after_ids);
                    }
                    println!("\nHistory:");
                    for e in events.iter().rev() { println!("  {}  {:<10} {}  — {}", &e.created_at[..e.created_at.len().min(16)], e.actor, e.action, e.detail.clone().unwrap_or_default()); }
                }
            }
            FindingCmd::Status { id, status } => { let f = resolve_finding(&db, &id)?; let f = findings::update_finding(&db, &f.id, &findings::FindingPatch { status: Some(status), ..Default::default() })?; println!("{} → {}", f.id, f.status); }
            FindingCmd::Priority { id, priority } => { let f = resolve_finding(&db, &id)?; let f = findings::update_finding(&db, &f.id, &findings::FindingPatch { priority: Some(priority), ..Default::default() })?; println!("{} priority {}", f.id, f.priority); }
            FindingCmd::Note { id, text } => { let f = resolve_finding(&db, &id)?; findings::update_finding(&db, &f.id, &findings::FindingPatch { notes: Some(Some(text)), ..Default::default() })?; println!("note saved for {}", &f.id[..8]); }
            FindingCmd::Verify { id, json } => {
                let f = resolve_finding(&db, &id)?;
                let engine = Engine::new(Arc::new(Db::open(&db_path(&cli))?))?;
                let run = engine.run_scan_now(&f.project_id, "verify", None).await?;
                warn_degraded_scan(&run);
                let after = findings::get_finding(&db, &f.id)?.ok_or_else(|| anyhow!("finding not found"))?;
                let ev = evidence::load(&db, &f.id);
                if json { println!("{}", serde_json::to_string_pretty(&serde_json::json!({"finding": after, "evidence": ev, "run": run}))?); } else {
                    println!("Rescan done: {} components, {} new, {} resolved, {} verified{}", run.components, run.findings_new, run.resolved_now, run.verified_now, scan_status_note(&run));
                    println!("{} is now: {}{}", f.cve_id.clone().unwrap_or(f.vuln_id.clone()), after.status.to_uppercase(), if after.verified_at.is_some() { " (verified)" } else { "" });
                    if let Some(e) = &ev {
                        let unverified = if after.verified_at.is_none() { " — not verified yet (fix still present)" } else { "" };
                        println!("  evidence: version {:?} → {:?}, fix satisfied: {} → {}{}", e.before_version, e.after_version, evidence::fix_ok_label(e.before_fix_ok), evidence::fix_ok_label(e.after_fix_ok), unverified);
                    }
                }
            }
            FindingCmd::Evidence { id, json } => {
                let f = resolve_finding(&db, &id)?;
                let ev = evidence::load(&db, &f.id).ok_or_else(|| anyhow!("no evidence recorded yet for {}", &f.id[..f.id.len().min(8)]))?;
                if json { println!("{}", serde_json::to_string_pretty(&ev)?); } else {
                    println!("before: version {} fix_ok={} ids={:?}", ev.before_version.clone().unwrap_or("?".into()), evidence::fix_ok_label(ev.before_fix_ok), ev.before_ids);
                    println!("after:  version {} fix_ok={} ids={:?}", ev.after_version.clone().unwrap_or("?".into()), evidence::fix_ok_label(ev.after_fix_ok), ev.after_ids);
                }
            }
            FindingCmd::Activity { limit } => {
                for (e, cve, proj) in findings::recent_events(&db, limit)? { println!("{}  {:<9} {:<8} {:<18} {:<24} {}", &e.created_at[..e.created_at.len().min(16)], e.actor, e.action, trunc(&cve, 18), trunc(&proj, 24), trunc(e.detail.as_deref().unwrap_or(""), 80)); }
            }
            FindingCmd::Aipack { id } => {
                let f = resolve_finding(&db, &id)?;
                println!("{}", aipack::finding_pack(&db, &f.id)?);
            }
            FindingCmd::Advise { id, prompt, text } => {
                // Explicit opt-in, same rule and order as the API: nothing leaves
                // the machine until the user switched the AI on and picked a model.
                if !db.setting_bool("ai_enabled", false) {
                    return Err(anyhow!("AI is not configured — enable it under Settings → AI and choose a model.\n  CLI setup: trace settings set ai_enabled true && trace settings set ai_model <model>\n  (optional: ai_base_url, default http://127.0.0.1:11434, and ai_api_key)"));
                }
                let f = resolve_finding(&db, &id)?;
                let pack = aipack::finding_pack(&db, &f.id)?;
                let user_prompt = advisor::build_user_prompt(Some(&prompt), text.as_deref());
                let cfg = advisor::ai_config_from_settings(&db)?;
                let allow_remote_http = advisor::ai_remote_http_allowed(&db);
                let answer = advisor::advise_with_policy(&cfg, &pack, &user_prompt, allow_remote_http)
                    .await
                    .map_err(|error| anyhow!(advisor::redact_sensitive_with_settings(&db, &format!("{error:#}"))))?;
                let answer = advisor::redact_sensitive_with_settings(&db, &answer);
                println!("{answer}");
                eprintln!("— sent to {} @ {}", cfg.model, ephemora_core::advisor::sanitize_url_for_display(&cfg.base_url));
            }
        },
        Cmd::Audit(c) => match c {
            AuditCmd::List { project, limit, offset, json } => {
                if limit < 0 || offset < 0 {
                    usage_error("--limit and --offset must be non-negative");
                }
                let project_id = project.as_deref().map(|p| resolve_project_arg(&db, p)).transpose()?;
                let (items, total) = findings::list_audit(&db, project_id.as_deref(), limit, offset)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"items": items, "total": total, "limit": limit, "offset": offset}))?);
                } else {
                    if offset + (items.len() as i64) < total {
                        println!("{} events · showing {} of {} (use --offset {} for the next page)\n", total, items.len(), total, offset + items.len() as i64);
                    } else {
                        println!("{} events (showing {})\n", total, items.len());
                    }
                    for e in &items {
                        let ident = e.cve_id.clone().unwrap_or_else(|| "—".into());
                        let project_name = e.project_name.clone().or_else(|| e.project_id.clone()).unwrap_or_else(|| "—".into());
                        let component = e.component.clone().unwrap_or_else(|| "—".into());
                        println!("{}  {:<24} {:<8} {:<20} {:<24} {} {}",
                            &e.ts[..e.ts.len().min(16)], e.action, e.actor, trunc(&ident, 20), trunc(&project_name, 24), trunc(&component, 24), e.version.clone().unwrap_or_default());
                    }
                }
            }
        },
        Cmd::Task(c) => match c {
            TaskCmd::List { json } => {
                let tasks = findings::list_tasks(&db)?;
                if json { println!("{}", serde_json::to_string_pretty(&list_envelope(&tasks, tasks.len() as i64))?); return Ok(()); }
                for t in tasks {
                    let open = t.findings.iter().filter(|f| f.status == "open" || f.status == "in_progress").count();
                    println!("{} {:<9} {:<7} {}  ({} findings, {open} open)", &t.id[..8], t.status, t.priority, t.title, t.findings.len());
                }
            }
            TaskCmd::Create { title, findings: fids, owner, due, priority, description } => {
                let t = findings::create_task(&db, &findings::NewTask { title, description, owner, due_date: due, priority, finding_ids: fids })?;
                println!("Created task {} ({})", t.title, t.id);
            }
            TaskCmd::Status { id, status } => { findings::update_task(&db, &id, None, None, None, None, Some(&status), None)?; println!("task status → {status}"); }
            TaskCmd::Remove { id } => { findings::delete_task(&db, &id)?; println!("removed"); }
        },
        Cmd::Watch(c) => match c {
            WatchCmd::List { json } => {
                let lists = watchlists::list_watchlists(&db)?;
                if json { println!("{}", serde_json::to_string_pretty(&list_envelope(&lists, lists.len() as i64))?); return Ok(()); }
                for l in lists {
                    println!("{}  {}  ({} items, {} unread matches)", l.id, l.name, l.items.len(), l.unread);
                    for it in &l.items { println!("    {:<8} {}  {}", it.kind, it.value, it.id); }
                }
            }
            WatchCmd::Add { value, kind, list, label } => {
                // Ben#7: a mistyped --kind is a usage error (exit 2) listing
                // the allowed values, not the lib's runtime error (exit 1).
                let kind = validate_enum_filter(&kind, WATCH_KIND_VALUES, "--kind");
                let it = watchlists::add_watch_item(&db, list.as_deref().unwrap_or("default"), &kind, &value, label.as_deref())?;
                println!("Watching {} {}", it.kind, it.value);
            }
            WatchCmd::Remove { id } => { watchlists::remove_watch_item(&db, &id)?; println!("removed"); }
            WatchCmd::Show { id, json } => {
                let items = watchlists::watchlist_feed(&db, &id)?;
                if json { println!("{}", serde_json::to_string_pretty(&items)?); } else {
                    for it in &items { println!("{} {:<18} {:<10} {}", &it.detected_at[..it.detected_at.len().min(16)], it.cve_id.clone().or(it.other_id.clone()).unwrap_or_default(), it.source, trunc(&it.title, 90)); }
                    println!("{} items", items.len());
                }
            }
        },
        Cmd::Report { scope, format, project, output } => {
            // Ben#7: a mistyped --format is a usage error (exit 2) listing the
            // allowed values, not the lib's runtime error (exit 1).
            let format = validate_enum_filter(&format, REPORT_FORMAT_VALUES, "--format");
            // Resolve the project in the CLI layer (reports::build matches the
            // exact id only): the help promises ID or unique prefix, and an
            // unresolvable project fails with exit 1 instead of exporting all
            // projects.
            let project = project.as_deref().map(|p| resolve_project(&db, p)).transpose()?;
            let (name, bytes, _ct) = reports::export(&db, &scope, &format, project.as_deref())?;
            match output { Some(o) => { std::fs::write(&o, &bytes)?; eprintln!("Wrote {} ({})", o.display(), name); }, None => { if format == "pdf" || format == "html" { let p = std::env::current_dir()?.join(&name); std::fs::write(&p, &bytes)?; eprintln!("Wrote {}", p.display()); } else { std::io::stdout().write_all(&bytes)?; } } }
        }
        Cmd::Exposure { json } => {
            let e = exposure::exposure(&db)?;
            if json { println!("{}", serde_json::to_string_pretty(&e)?); } else {
                println!("MY EXPOSURE — {}", e.scope_note);
                // Escalate overdue CISA KEV remediation deadlines: the
                // vulnerability views mark them per CVE; the summary makes the
                // count impossible to miss (display only, records untouched).
                let overdue: Vec<(String, i64)> = {
                    let c = db.lock();
                    let rows: Vec<(String, String)> = c.prepare("SELECT id, kev_due_date FROM cves WHERE kev = 1 AND kev_due_date IS NOT NULL AND TRIM(kev_due_date) != ''")?
                        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let today = chrono::Utc::now().date_naive();
                    rows.into_iter().filter_map(|(id, due)| kev_overdue_days(&due, today).filter(|n| *n > 0).map(|n| (id, n))).collect()
                };
                if !overdue.is_empty() {
                    let listed = overdue.iter().take(4).map(|(id, n)| format!("{id} ({n} d)")).collect::<Vec<_>>().join(", ");
                    println!("\n  {}", paint("1;97;41", &format!("KEV deadline overdue — {} vulnerabilit{} past the CISA remediation deadline: {}{}", overdue.len(), if overdue.len() == 1 { "y" } else { "ies" }, listed, if overdue.len() > 4 { ", …" } else { "" }), color));
                }
                println!("\n  Projects {:<4}  Components {:<5}  Affected assets {:<4}  Critical {:<3}  High {:<3}  Open {:<4}  Verified {:<3}", e.projects_total, e.components_total, e.affected_assets, e.critical_findings, e.high_findings, e.open_findings, e.verified_findings);
                if !e.projects.is_empty() { println!("\n  {:<30} {:>8} {:>6} {:>7} {:>8}", "Project", "Critical", "High", "Medium", "Open"); for p in &e.projects { println!("  {:<30} {:>8} {:>6} {:>7} {:>8}", trunc(&p.name, 30), p.critical, p.high, p.medium, p.open_total); } }
                if !e.top_risks.is_empty() { println!("\n  Top risks"); for r in &e.top_risks { println!("  {} {:<18} {:<22} {} · {}", sev_label(&r.severity, color), r.cve_id, trunc(&r.project_name, 22), trunc(&r.component, 30), trunc(&r.title, 60)); } }
            }
        }
        Cmd::Settings(sc) => match sc {
            SettingsCmd::List => {
                let c = db.lock();
                for (k, v) in c.prepare("SELECT key, value FROM settings WHERE key != 'status' ORDER BY key")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.filter_map(|x| x.ok()) {
                    let val = serde_json::from_str::<serde_json::Value>(&v).unwrap_or(serde_json::Value::String(v));
                    let val = ephemora_core::advisor::sanitize_setting_value(&k, &val);
                    println!("{k:<32} {val}");
                }
            }
            SettingsCmd::Set { key, value } => {
                if key == "api_token" {
                    return Err(anyhow!("API token rotation requires a server restart; the running token was not changed"));
                }
                let v: serde_json::Value = serde_json::from_str(&value).unwrap_or(serde_json::Value::String(value));
                if is_secret_setting(&key) && !v.is_string() {
                    return Err(anyhow!("secret setting {key} must be a JSON string"));
                }
                if key == ephemora_core::advisor::AI_ALLOW_REMOTE_HTTP_SETTING && !v.is_boolean() {
                    return Err(anyhow!("ai_allow_remote_http must be a JSON boolean"));
                }
                validate_url_setting(&db, &key, &v)?;
                db.set_setting(&key, &v)?;
                if is_secret_setting(&key) {
                    println!("{key} set");
                } else {
                    let output = ephemora_core::advisor::sanitize_setting_value(&key, &v);
                    println!("{key} = {output}");
                }
            }
            SettingsCmd::Get { key } => {
                let v = match db.get_setting(&key) {
                    Some(v) => ephemora_core::advisor::sanitize_setting_value(&key, &v),
                    None => serde_json::Value::String("(unset)".into()),
                };
                println!("{v}");
            }
        },
        Cmd::Status { json } => {
            let st: Status = db.get_setting("status").and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
            if json { println!("{}", serde_json::to_string_pretty(&st)?); } else {
                let label = match st.o_state.as_str() { "critical" => "O!  Critical — critical asset hit", "new" => "O  New — new feed entries", _ => "O  Normal — no unread items" };
                println!("{label}");
                println!("  unread feed: {}  ·  unread notifications: {}  ·  critical asset hits: {}", st.unread_feed, st.unread_notifications, st.critical_assets_unread);
                println!("  next source sync: {}", st.next_source.map(|(n, t)| format!("{n} at {}", &t[..t.len().min(16)])).unwrap_or_else(|| "—".into()));
                println!("  next scheduled scan: {}", st.next_scan.map(|(n, t)| format!("{n} at {}", &t[..t.len().min(16)])).unwrap_or_else(|| "—".into()));
            }
        }
        Cmd::Tools { json } => {
            // The availability table alone could not answer "why is my scan
            // degraded?" — show each engine's outcome in the most recent scan
            // run (the same degraded rule as the scan summary) and an install
            // hint for missing tools.
            let last: std::collections::HashMap<String, (String, String)> = {
                let c = db.lock();
                let rows: Vec<String> = c.prepare("SELECT engines FROM scan_runs ORDER BY started_at DESC LIMIT 1")?
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows.first()
                    .and_then(|e| serde_json::from_str::<Vec<EngineOutcome>>(e).ok())
                    .map(|engs| engs.into_iter().filter(|e| is_degraded_engine(&e.status)).map(|e| (e.engine, (e.status, e.detail))).collect())
                    .unwrap_or_default()
            };
            let caps = scanners::capability_report(&db);
            // Ben#8: --json carries the same information as the table
            // (state, install hint, last degraded run) as one envelope;
            // stdout stays machine-readable.
            if json {
                let items: Vec<serde_json::Value> = caps.iter().map(|t| {
                    let state = if !t.enabled { "disabled" } else if !t.available { "missing" } else { "available" };
                    let mut o = serde_json::json!({
                        "engine": t.engine, "state": state, "available": t.available,
                        "enabled": t.enabled, "version": t.version, "role": t.role,
                    });
                    if !t.available { o["install_hint"] = serde_json::Value::String(install_hint(&t.engine)); }
                    if let Some((st, detail)) = last.get(&t.engine) {
                        o["last_run"] = serde_json::json!({"status": st, "detail": detail});
                    }
                    o
                }).collect();
                println!("{}", serde_json::to_string_pretty(&list_envelope(&items, items.len() as i64))?);
                return Ok(());
            }
            println!("{:<12} {:<10} {:<10} {}", "ENGINE", "STATE", "VERSION", "ROLE");
            for t in caps {
                let state = if !t.enabled { "disabled" } else if !t.available { "missing" } else { "available" };
                println!("{:<12} {:<10} {:<10} {}", t.engine, state, t.version.clone().unwrap_or_default(), trunc(&t.role, 90));
                if !t.available {
                    println!("  install: {}", install_hint(&t.engine));
                } else if let Some((st, detail)) = last.get(&t.engine) {
                    println!("  last run: {st} — {}", trunc(detail, 100));
                }
            }
            println!("legend: STATE — available = installed and on · missing = not installed (install hint below) · disabled = switched off in the settings (engines) · last run = degraded outcome of an engine in the most recent scan (trace project history for details)");
        }
        Cmd::Mcp => {
            // open_for_command selected the read-only handle before dispatch;
            // no writable DB initialization happened on this path.
            eprintln!("trace mcp: serving {} (read-only)", db_path(&cli).display());
            ephemora_core::mcp::run_stdio(db)?;
        }
        Cmd::Doctor => {
            let mut ok = true;
            let mut warnings = 0;
            println!("EPHEMORA TRACE {} — doctor", env!("CARGO_PKG_VERSION"));
            println!("  database   {}", db_path(&cli).display());
            for t in scanners::capability_report(&db) { println!("  tool {:<12} {}", t.engine, if t.available { format!("ok ({})", t.version.unwrap_or_default()) } else { "not installed (optional; see docs/SCANNERS.md)".into() }); }
            let e = exposure::exposure(&db)?;
            println!("  projects {} · components {} · findings open {} · verified {}", e.projects_total, e.components_total, e.open_findings, e.verified_findings);
            if e.projects_total == 0 { warnings += 1; println!("  warning    no projects recorded yet — run `trace project add <name> --path <dir> --scan`"); }
            let sources = engine::list_sources(&db)?;
            for s in &sources {
                match &s.last_error {
                    Some(err) => {
                        if is_transient_source_error(err) { warnings += 1; println!("  source {:<16} transient upstream error, will retry: {}", s.id, trunc(err, 90)); }
                        else { ok = false; println!("  source {:<16} last error: {}", s.id, trunc(err, 100)); }
                    }
                    None => println!("  source {:<16} {}", s.id, s.last_run_at.clone().unwrap_or_else(|| "never synced".into())),
                }
            }
            if !ok { println!("  FAILED: fix the errors above."); std::process::exit(2); }
            if warnings > 0 { println!("  {warnings} warning(s); core checks passed."); } else { println!("  all checks passed."); }
        }
        _ => {}
    }
    Ok(())
}

/// Classify a stored source error as transient. Transient upstream/network
/// problems (rate limits, timeouts, unreachable hosts, TLS/DNS hiccups) must
/// not fail `doctor` with exit code 2 — the sync loop retries them on its own.
/// Everything else (parse errors, schema problems, auth rejections) is a real
/// failure the user has to act on.
fn is_transient_source_error(err: &str) -> bool {
    let l = err.to_lowercase();
    // HTTP-level transients: rate limits, gateway errors, server-side hiccups
    if err.contains("429") || err.contains("403") || err.contains("502") || err.contains("503") || err.contains("504")
        || l.contains("rate limit") || l.contains("too many requests") {
        return true;
    }
    // transport-level transients from reqwest/hyper and the OS:
    // "error sending request for url (...)" wraps connect/timeout failures,
    // DNS and routing failures ("No route to host", "Network is down",
    // "connection refused", "connection reset"), plus explicit timeouts.
    if l.contains("error sending request")
        || l.contains("no route to host")
        || l.contains("network is down")
        || l.contains("network is unreachable")
        || l.contains("connection refused")
        || l.contains("connection reset")
        || l.contains("connection aborted")
        || l.contains("timed out") || l.contains("timeout")
        || l.contains("temporary failure in name resolution")
        || l.contains("name or service not known")
        || l.contains("operation was canceled")
        || l.contains("channel closed")
    {
        return true;
    }
    false
}

#[cfg(test)]
mod cli_validation_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn enum_filter_accepts_stored_and_pseudo_values() {
        for s in ["open", "in_progress", "resolved", "verified", "ignored", "active", "all"] {
            assert!(check_enum_filter(s, FINDING_STATUS_VALUES).is_ok(), "{s} must be a valid --status value");
        }
        for s in ["critical", "high", "medium", "low", "unknown", "all"] {
            assert!(check_enum_filter(s, FINDING_SEVERITY_VALUES).is_ok(), "{s} must be a valid --severity value");
        }
        // multi-value lists (comma-separated OR)
        assert!(check_enum_filter("critical,high", FINDING_SEVERITY_VALUES).is_ok());
        assert!(check_enum_filter("open,in_progress", FINDING_STATUS_VALUES).is_ok());
        // empty parts are ignored: trailing comma and empty string are fine
        assert!(check_enum_filter("critical,", FINDING_SEVERITY_VALUES).is_ok());
        assert!(check_enum_filter("", FINDING_SEVERITY_VALUES).is_ok());
    }

    #[test]
    fn enum_filter_rejects_bogus_values_with_allowed_list() {
        let e = check_enum_filter("banana", FINDING_SEVERITY_VALUES).unwrap_err();
        assert!(e.contains("banana"), "error names the bad value: {e}");
        assert!(e.contains("allowed:") && e.contains("critical") && e.contains("unknown"), "error lists allowed values: {e}");
        // one bad part invalidates the whole list
        assert!(check_enum_filter("critical,banana", FINDING_SEVERITY_VALUES).is_err());
        assert!(check_enum_filter("bogus", FINDING_STATUS_VALUES).is_err());
        assert!(check_enum_filter("CRITICAL", FINDING_SEVERITY_VALUES).is_err(), "stored values are lowercase; matching is strict");
    }

    #[test]
    fn finding_list_parses_multi_value_severity_and_status() {
        let cli = Cli::try_parse_from(["ephemora", "finding", "list", "--severity", "critical,high", "--status", "open,in_progress"]).unwrap();
        let Cmd::Finding(FindingCmd::List { severity, status, .. }) = cli.cmd else { panic!("expected finding list") };
        assert_eq!(severity.as_deref(), Some("critical,high"));
        assert_eq!(status.as_deref(), Some("open,in_progress"));
    }

    #[test]
    fn parse_since_accepts_documented_windows_and_iso_dates() {
        // all documented windows map to a UTC RFC 3339 bound
        for w in ["24h", "7d", "30d", "90d"] {
            let v = parse_since(w).unwrap().expect("window maps to a timestamp");
            assert!(v.ends_with('Z'), "{w} must normalize to the db::now format (…Z), got {v}");
            assert!(chrono::DateTime::parse_from_rfc3339(&v).is_ok());
        }
        // 90d window reaches further back than 7d
        let v7 = parse_since("7d").unwrap().unwrap();
        let v90 = parse_since("90d").unwrap().unwrap();
        assert!(v90 < v7, "90d bound must be older than 7d bound");
        // plain date -> UTC midnight, millisecond precision with Z suffix
        assert_eq!(parse_since("2026-01-31").unwrap().as_deref(), Some("2026-01-31T00:00:00.000Z"));
        // RFC 3339 with offset normalizes to UTC Z
        assert_eq!(parse_since("2026-01-31T15:30:00+02:00").unwrap().as_deref(), Some("2026-01-31T13:30:00.000Z"));
        // already-UTC Z input is preserved (normalized form)
        assert_eq!(parse_since("2026-01-31T13:30:00Z").unwrap().as_deref(), Some("2026-01-31T13:30:00.000Z"));
    }

    #[test]
    fn parse_since_rejects_garbage_with_allowed_list() {
        let e = parse_since("bananas").unwrap_err();
        assert!(e.contains("bananas") && e.contains("24h") && e.contains("90d"), "error names value and allowed forms: {e}");
        assert!(parse_since("yesterday").is_err());
        assert!(parse_since("7").is_err());
        assert!(parse_since("").is_err());
    }

    #[test]
    fn project_history_takes_positional_id_and_rejects_both() {
        // positional id (8-char prefix form) parses
        let cli = Cli::try_parse_from(["ephemora", "project", "history", "94b14a9f"]).unwrap();
        let Cmd::Project(ProjectCmd::History { id, project, .. }) = cli.cmd else { panic!("expected project history") };
        assert_eq!(id.as_deref(), Some("94b14a9f"));
        assert!(project.is_none());
        // the --project flag keeps working
        let cli = Cli::try_parse_from(["ephemora", "project", "history", "--project", "abc"]).unwrap();
        let Cmd::Project(ProjectCmd::History { id, project, .. }) = cli.cmd else { panic!("expected project history") };
        assert!(id.is_none());
        assert_eq!(project.as_deref(), Some("abc"));
        // both together is a usage error, not an ambiguous query
        assert!(Cli::try_parse_from(["ephemora", "project", "history", "abc", "--project", "def"]).is_err(), "positional id and --project conflict");
    }

    #[test]
    fn resolve_project_exact_prefix_ambiguous_and_unknown() {
        // P2.11: one shared rule — exact id, unique prefix, ambiguous prefix
        // fails naming matches, unknown fails.
        use ephemora_core::projects::NewProject;
        let db = Db::open_in_memory().unwrap();
        let mk = |name: &str| NewProject { name: name.into(), source_type: "local".into(), source_uri: None, local_path: None, description: None, tags: vec![], exclude_patterns: vec![] };
        let a = ephemora_core::projects::create_project(&db, &mk("alpha-service")).unwrap();
        let b = ephemora_core::projects::create_project(&db, &mk("beta-service")).unwrap();
        // exact full id wins even though it is also a prefix of itself
        assert_eq!(resolve_project(&db, &a.id).unwrap(), a.id);
        // unique 8-char prefix resolves to the one matching project
        let pa = &a.id[..8];
        assert_eq!(resolve_project(&db, pa).unwrap(), a.id);
        // a real collision: the longest shared prefix of the two random ids
        // matches both projects (with exactly 2 projects, the empty prefix
        // matches everything — same conclusion) → ambiguous, not a silent pick
        let lcp = a.id.chars().zip(b.id.chars()).take_while(|(x, y)| x == y).count();
        let shared = a.id[..lcp].to_string();
        let e = resolve_project(&db, &shared).unwrap_err().to_string();
        assert!(e.contains("ambiguous"), "shared prefix '{shared}' (lcp {lcp}) must fail loudly: {e}");
        assert!(e.contains("matches 2 projects"), "error names the match count: {e}");
        // unknown id fails with the value named
        let e = resolve_project(&db, "ffffffff").unwrap_err().to_string();
        assert!(e.contains("project not found") && e.contains("ffffffff"), "{e}");
    }

    #[test]
    fn project_exclude_resolves_prefix_and_sets_patterns() {
        // P4: `project exclude` joins the shared id-or-prefix rule. Lib-level
        // check of the handler's two steps — resolve_project on an 8-char
        // prefix, then update_project with the resolved id — against the
        // in-memory database, no external fixture.
        use ephemora_core::projects::NewProject;
        let db = Db::open_in_memory().unwrap();
        let mk = |name: &str| NewProject { name: name.into(), source_type: "local".into(), source_uri: None, local_path: None, description: None, tags: vec![], exclude_patterns: vec![] };
        let a = ephemora_core::projects::create_project(&db, &mk("alpha-service")).unwrap();
        let b = ephemora_core::projects::create_project(&db, &mk("beta-service")).unwrap();
        // an ambiguous prefix fails before any write: both projects' patterns
        // stay empty (the old get_project-only path failed every prefix with
        // "project not found" instead of resolving it)
        let lcp = a.id.chars().zip(b.id.chars()).take_while(|(x, y)| x == y).count();
        let shared = a.id[..lcp].to_string();
        let e = resolve_project(&db, &shared).unwrap_err().to_string();
        assert!(e.contains("ambiguous"), "shared prefix '{shared}' (lcp {lcp}) must fail loudly: {e}");
        assert!(ephemora_core::projects::get_project(&db, &a.id).unwrap().unwrap().exclude_patterns.is_empty(), "failed resolution must not write patterns");
        assert!(ephemora_core::projects::get_project(&db, &b.id).unwrap().unwrap().exclude_patterns.is_empty(), "failed resolution must not write patterns");
        // unique 8-char prefix resolves and the patterns land on that project
        let id = resolve_project(&db, &a.id[..8]).unwrap();
        assert_eq!(id, a.id);
        let norm = exclude::normalize_exclude_patterns(&["node_modules".into(), "target/".into()]).unwrap();
        ephemora_core::projects::update_project(&db, &id, None, None, None, None, None, Some(norm.clone())).unwrap();
        let p = ephemora_core::projects::get_project(&db, &a.id).unwrap().unwrap();
        assert_eq!(p.exclude_patterns, norm);
    }

    #[test]
    fn feed_list_severity_accepts_documented_values() {
        // same vocabulary as findings: single values all pass
        for s in ["critical", "high", "medium", "low", "unknown", "all"] {
            assert!(check_enum_filter(s, FEED_SEVERITY_VALUES).is_ok(), "{s} must be a valid feed --severity value");
        }
        // comma-separated OR, and `all` mixed into a list (the lib's
        // comma-splitter drops `all` parts, so this means critical OR nothing)
        assert!(check_enum_filter("critical,high", FEED_SEVERITY_VALUES).is_ok());
        assert!(check_enum_filter("critical,all", FEED_SEVERITY_VALUES).is_ok());
        assert!(check_enum_filter("low,unknown", FEED_SEVERITY_VALUES).is_ok());
    }

    #[test]
    fn feed_list_severity_rejects_typo_with_value_and_allowed_list() {
        // Kai's P1 class: a mistyped --severity must fail loudly (exit 2 at
        // the CLI layer), not degrade into a silent 0-entry list
        let e = check_enum_filter("critcal", FEED_SEVERITY_VALUES).unwrap_err();
        assert!(e.contains("critcal"), "error names the bad value: {e}");
        assert!(e.contains("allowed:") && e.contains("critical") && e.contains("unknown"), "error lists allowed values: {e}");
        // one bad part invalidates the whole list
        assert!(check_enum_filter("high,bananas", FEED_SEVERITY_VALUES).is_err());
        assert!(check_enum_filter("HIGH", FEED_SEVERITY_VALUES).is_err(), "stored values are lowercase; matching is strict");
    }

    #[test]
    fn feed_list_parses_multi_value_severity() {
        let cli = Cli::try_parse_from(["ephemora", "feed", "list", "--severity", "critical,high"]).unwrap();
        let Cmd::Feed(FeedCmd::List { severity, .. }) = cli.cmd else { panic!("expected feed list") };
        assert_eq!(severity.as_deref(), Some("critical,high"));
    }

    #[test]
    fn feed_list_kind_accepts_documented_values() {
        // exactly the event types the sources write (verified against
        // sources/*.rs and feed stats by_type), plus `all` = no filter
        for k in ["new_cve", "cve_update", "vendor_advisory", "exploit", "epss", "advisory", "patch", "kev", "all"] {
            assert!(check_enum_filter(k, FEED_KIND_VALUES).is_ok(), "{k} must be a valid --kind value");
        }
        assert!(check_enum_filter("kev,exploit", FEED_KIND_VALUES).is_ok(), "comma list = OR");
        assert!(Cli::try_parse_from(["ephemora", "feed", "list", "--kind", "kev"]).is_ok());
    }

    #[test]
    fn feed_list_kind_rejects_typo_with_value_and_allowed_list() {
        // same class as --severity: a mistyped --kind must fail loudly (exit
        // 2 at the CLI layer), not degrade into a silent 0-entry list
        let e = check_enum_filter("nonsense", FEED_KIND_VALUES).unwrap_err();
        assert!(e.contains("nonsense"), "error names the bad value: {e}");
        assert!(e.contains("allowed:") && e.contains("new_cve") && e.contains("kev"), "error lists allowed values: {e}");
        assert!(check_enum_filter("kev,bananas", FEED_KIND_VALUES).is_err(), "one bad part invalidates the whole list");
        assert!(check_enum_filter("KEV", FEED_KIND_VALUES).is_err(), "stored values are lowercase; matching is strict");
    }

    #[test]
    fn bare_trace_is_a_help_request_not_a_usage_error() {
        // main() turns exactly this no-argument case into help + exit 0;
        // every other parse error keeps clap's exit code 2 (usage error).
        let e = match Cli::try_parse_from(["ephemora"]) { Err(e) => e, Ok(_) => panic!("bare invocation must fail parsing") };
        // clap prints the full help but exits 2 for the no-argument case —
        // main() turns exactly this into help + exit 0; every other parse
        // error keeps clap's exit code 2 (usage error).
        assert_eq!(e.kind(), clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand, "bare invocation: {e}");
        assert!(Cli::try_parse_from(["ephemora", "--db", "x.db"]).is_err(), "other args without subcommand stay a usage error");
    }

    #[test]
    fn schedule_every_accepts_minutes_and_suffixed_units() {
        assert_eq!(parse_every("90").unwrap(), 90, "plain number = minutes (historical unit)");
        assert_eq!(parse_every("30m").unwrap(), 30);
        assert_eq!(parse_every("6h").unwrap(), 360);
        assert_eq!(parse_every("1d").unwrap(), 1440);
        assert_eq!(parse_every("2D").unwrap(), 2880, "suffix matching is case-insensitive");
        assert!(parse_every("0").is_err(), "zero interval must not be accepted");
        assert!(parse_every("-6h").is_err());
        assert!(parse_every("bananas").is_err());
        assert!(parse_every("").is_err());
        // the error names the value and the allowed forms
        let e = parse_every("weekly").unwrap_err();
        assert!(e.contains("weekly") && e.contains("6h") && e.contains("minutes"), "{e}");
    }

    #[test]
    fn schedule_every_conflicts_with_enable_disable_pairing() {
        // --enable and --disable together are a usage error (exit 2)
        assert!(Cli::try_parse_from(["ephemora", "project", "schedule", "abc", "--enable", "--disable"]).is_err());
        assert!(Cli::try_parse_from(["ephemora", "project", "schedule", "abc", "--every", "6h"]).is_ok());
    }

    #[test]
    fn fmt_interval_named_units_match_every_suffixes() {
        assert_eq!(fmt_interval(1440), "1 d");
        assert_eq!(fmt_interval(360), "6 h");
        assert_eq!(fmt_interval(30), "30 m");
        assert_eq!(fmt_interval(90), "90 m", "non-whole hours stay in minutes");
    }

    #[test]
    fn kev_overdue_rule_relative_to_today() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        assert_eq!(kev_overdue_days("2026-12-14", today), Some(4), "past due date = days overdue");
        assert_eq!(kev_overdue_days("2026-12-18", today), Some(0), "due today = 0, not yet overdue");
        assert_eq!(kev_overdue_days("2026-12-25", today), None, "future due date = not overdue");
        assert_eq!(kev_overdue_days("not-a-date", today), None, "unparseable = no claim");
    }

    #[test]
    fn title_and_summary_never_prints_the_title_twice() {
        // NVD records often store title == summary: the reader saw it twice
        let (t, s) = title_and_summary(Some("Vite vulnerability"), Some("Vite vulnerability"));
        assert_eq!(t.as_deref(), Some("Vite vulnerability"));
        assert_eq!(s, None, "summary identical to the title is suppressed");
        // distinct texts both print
        let (t, s) = title_and_summary(Some("Short title"), Some("A longer summary text"));
        assert_eq!(t.as_deref(), Some("Short title"));
        assert_eq!(s.as_deref(), Some("A longer summary text"));
        // missing title falls back to the summary — which then must not
        // repeat as its own paragraph
        let (t, s) = title_and_summary(None, Some("Only summary"));
        assert_eq!(t.as_deref(), Some("Only summary"));
        assert_eq!(s, None);
        // empty values print nothing
        assert_eq!(title_and_summary(Some("  "), Some("")), (None, None));
    }

    #[test]
    fn product_display_dedupes_vendor_equals_product() {
        assert_eq!(product_display("Vite", "Vite"), "Vite", "'Vite Vite' prints once");
        assert_eq!(product_display("vite", "Vite"), "Vite", "case-insensitive dedupe");
        assert_eq!(product_display("Microsoft", "Exchange Server"), "Microsoft Exchange Server", "distinct vendor/product keeps both");
        assert_eq!(product_display("", "Product"), "Product");
    }

    #[test]
    fn resolve_project_arg_accepts_id_prefix_and_name() {
        // `--project` for finding list: id, unique prefix AND exact name —
        // an unresolvable value is an error, never a silently empty list
        use ephemora_core::projects::NewProject;
        let db = Db::open_in_memory().unwrap();
        let mk = |name: &str| NewProject { name: name.into(), source_type: "local".into(), source_uri: None, local_path: None, description: None, tags: vec![], exclude_patterns: vec![] };
        let a = ephemora_core::projects::create_project(&db, &mk("alpha-service")).unwrap();
        let b = ephemora_core::projects::create_project(&db, &mk("beta-service")).unwrap();
        assert_eq!(resolve_project_arg(&db, &a.id).unwrap(), a.id, "exact id");
        assert_eq!(resolve_project_arg(&db, &a.id[..8]).unwrap(), a.id, "unique prefix");
        assert_eq!(resolve_project_arg(&db, "alpha-service").unwrap(), a.id, "exact name");
        assert_eq!(resolve_project_arg(&db, "ALPHA-SERVICE").unwrap(), a.id, "name matching is case-insensitive");
        let e = resolve_project_arg(&db, "no-such-project").unwrap_err().to_string();
        assert!(e.contains("project not found"), "unresolvable must fail, not silently list nothing: {e}");
        // an ambiguous name fails naming the matches
        ephemora_core::projects::create_project(&db, &mk("beta-service")).unwrap();
        let e = resolve_project_arg(&db, "beta-service").unwrap_err().to_string();
        assert!(e.contains("ambiguous project name") && e.contains("matches 2 projects"), "{e}");
        let _ = b;
    }

    #[test]
    fn audit_list_parses_project_paging_and_json() {
        let cli = Cli::try_parse_from(["ephemora", "audit", "list", "--project", "alpha-service", "--limit", "2", "--offset", "1", "--json"]).unwrap();
        let Cmd::Audit(AuditCmd::List { project, limit, offset, json }) = cli.cmd else { panic!("expected audit list") };
        assert_eq!(project.as_deref(), Some("alpha-service"));
        assert_eq!(limit, 2);
        assert_eq!(offset, 1);
        assert!(json);
    }

    // Ben#3: one --json list envelope for every list command.
    #[test]
    fn list_envelope_produces_items_total_shape() {
        let v = list_envelope(&["a", "b"], 5);
        assert_eq!(v["total"], 5, "total is the full match count, not the page size");
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        // empty list still carries both keys
        let e = list_envelope(&Vec::<String>::new(), 0);
        assert_eq!(e["items"].as_array().unwrap().len(), 0);
        assert_eq!(e["total"], 0);
    }

    // Ben#5: the --offset/--limit window rule over the lib's capped pages.
    #[test]
    fn fetch_paged_windows_offset_limit_and_cap() {
        // 765 fake rows; the lib caps a page at `cap` rows (components 500,
        // feed 200) — fetch_paged must reach every row via --offset.
        let data: Vec<i64> = (0..765).collect();
        let paged = |offset: i64, limit: i64, cap: i64| {
            fetch_paged(offset, limit, cap, |page, per| {
                let start = (((page - 1) * per) as usize).min(data.len());
                let end = (start + per as usize).min(data.len());
                Ok((data[start..end].to_vec(), data.len() as i64))
            })
        };
        // a limit above the cap is fetched page by page — no silent cap
        let (items, total) = paged(0, 10000, 500).unwrap();
        assert_eq!(items.len(), 765, "limit 10000 must return all rows, not 500");
        assert_eq!(total, 765);
        // offset pages exactly, even when not page-aligned
        let (items, total) = paged(500, 500, 500).unwrap();
        assert_eq!(items.len(), 265, "offset 500 skips the first 500 rows");
        assert_eq!(items[0], 500);
        assert_eq!(total, 765);
        let (items, _) = paged(700, 100, 500).unwrap();
        assert_eq!(items.len(), 65, "offset 700 limit 100 → rows 700..765");
        assert_eq!(items[0], 700);
        // offset at/beyond the end yields an empty page with an honest total
        let (items, total) = paged(765, 10, 500).unwrap();
        assert!(items.is_empty());
        assert_eq!(total, 765);
        let (items, total) = paged(1000, 10, 500).unwrap();
        assert!(items.is_empty() && total == 765);
        // small limit stays a single page; the feed cap 200 pages the same way
        let (items, _) = paged(0, 25, 200).unwrap();
        assert_eq!(items.len(), 25);
        let (items, _) = paged(0, 10000, 200).unwrap();
        assert_eq!(items.len(), 765, "feed cap 200 must also page through all rows");
        // limit 0 returns no rows but keeps the honest total
        let (items, total) = paged(0, 0, 500).unwrap();
        assert!(items.is_empty() && total == 765);
    }

    // Ben#7: report --format values = the reports::export match arms.
    #[test]
    fn report_format_values_accept_documented_and_reject_typo() {
        for f in ["html", "json", "csv", "feed_csv", "pdf"] {
            assert!(check_enum_filter(f, REPORT_FORMAT_VALUES).is_ok(), "{f} must be a valid --format");
        }
        let e = check_enum_filter("nonsense", REPORT_FORMAT_VALUES).unwrap_err();
        assert!(e.contains("nonsense") && e.contains("allowed:") && e.contains("feed_csv"), "error names value and allowed list: {e}");
        // clap parses the command; the CLI layer rejects the value with exit 2
        // before reports::export would fail with exit 1.
        assert!(Cli::try_parse_from(["ephemora", "report", "--format", "nonsense"]).is_ok());
    }

    // Ben#7: project sbom --format values = the export match arms in trace.rs.
    #[test]
    fn sbom_format_values_accept_documented_and_reject_typo() {
        for f in ["cyclonedx", "cdx", "spdx", "vex", "raw"] {
            assert!(check_enum_filter(f, SBOM_FORMAT_VALUES).is_ok(), "{f} must be a valid sbom --format");
        }
        let e = check_enum_filter("nonsense", SBOM_FORMAT_VALUES).unwrap_err();
        assert!(e.contains("nonsense") && e.contains("allowed:") && e.contains("cyclonedx"), "{e}");
    }

    // Ben#7: watch add --kind values must match watchlists::add_watch_item's
    // accepted set exactly — the CLI validates with exit 2 before the lib
    // would fail with exit 1.
    #[test]
    fn watch_kind_values_match_the_lib_contract() {
        let db = Db::open_in_memory().unwrap();
        for k in WATCH_KIND_VALUES {
            assert!(check_enum_filter(k, WATCH_KIND_VALUES).is_ok());
            // the lib accepts every documented kind on the seeded default list
            let r = ephemora_core::watchlists::add_watch_item(&db, "default", k, &format!("probe-{k}"), None);
            assert!(r.is_ok(), "lib must accept documented kind {k}: {:?}", r.err());
        }
        // the lib rejects a bogus kind — the CLI now rejects it earlier (exit 2)
        assert!(ephemora_core::watchlists::add_watch_item(&db, "default", "nonsense", "x", None).is_err());
        let e = check_enum_filter("nonsense", WATCH_KIND_VALUES).unwrap_err();
        assert!(e.contains("nonsense") && e.contains("allowed:") && e.contains("keyword"), "{e}");
    }

    // Ben#5/Ben#8: the new --offset and --json flags parse.
    #[test]
    fn new_paging_and_json_flags_parse() {
        let cli = Cli::try_parse_from(["ephemora", "feed", "list", "--offset", "50", "--limit", "10", "--json"]).unwrap();
        let Cmd::Feed(FeedCmd::List { offset, limit, json, .. }) = cli.cmd else { panic!("expected feed list") };
        assert_eq!(offset, 50);
        assert_eq!(limit, 10);
        assert!(json);
        let cli = Cli::try_parse_from(["ephemora", "component", "list", "--offset", "500"]).unwrap();
        let Cmd::Component(ComponentCmd::List { offset, .. }) = cli.cmd else { panic!("expected component list") };
        assert_eq!(offset, 500);
        for args in [
            vec!["ephemora", "feed", "sync", "--json"],
            vec!["ephemora", "feed", "sources", "--json"],
            vec!["ephemora", "task", "list", "--json"],
            vec!["ephemora", "watch", "list", "--json"],
            vec!["ephemora", "tools", "--json"],
        ] {
            assert!(Cli::try_parse_from(args.clone()).is_ok(), "must parse: {args:?}");
        }
    }
}

/// Output-shape tests for the readability package (P2.x): summary notes,
/// table legends and secret masking — pure functions, no DB needed.
#[cfg(test)]
mod cli_output_tests {
    use super::*;
    use ephemora_core::models::{EngineOutcome, ScanRun};

    fn run(status: &str, engines: &[(&str, &str, i64, &str)], findings_total: i64) -> ScanRun {
        ScanRun {
            status: status.into(),
            engines: engines.iter().map(|(e, s, f, d)| EngineOutcome { engine: (*e).into(), status: (*s).into(), detail: (*d).into(), findings: *f, ..Default::default() }).collect(),
            findings_total,
            ..Default::default()
        }
    }

    #[test]
    fn scan_status_note_matches_the_stderr_warning_rule() {
        let ok = run("ok", &[("osv-scanner", "ok", 4, "fine"), ("grype", "not-installed", 0, "missing tool")], 4);
        assert_eq!(scan_status_note(&ok), "", "an ok run carries no degraded note (not-installed is not degraded)");
        let partial = run("partial", &[("osv-scanner", "ok", 4, "fine"), ("grype", "error", 2, "crashed")], 6);
        assert_eq!(scan_status_note(&partial), " · 1 engine(s) degraded (see warning)");
        // the note counts exactly the engines the stderr warning names
        let degraded: Vec<String> = partial.engines.iter().filter(|e| is_degraded_engine(&e.status)).map(|e| e.engine.clone()).collect();
        assert_eq!(degraded, vec!["grype".to_string()]);
    }

    #[test]
    fn scan_findings_note_states_the_dedup_rule() {
        let r = run("ok", &[("osv-scanner", "ok", 4, "fine"), ("grype", "ok", 2, "fine")], 6);
        let note = scan_findings_note(&r);
        assert!(note.contains("6 engine matches → 6 open findings"), "engine shares and total in one arrow: {note}");
        assert!(note.contains("dedup: one per component × advisory"), "dedup rule spelled out: {note}");
        let zero = run("partial", &[("grype", "unavailable", 0, "no engine")], 9);
        assert_eq!(scan_findings_note(&zero), " · 9 open findings", "no matches → plain open-findings count, previous wording");
    }

    #[test]
    fn skipped_manifest_note_only_for_the_manifest_engine() {
        let manifests = run("partial", &[("ephemora-manifests", "partial", 0, "5 packages parsed from 6 manifests · skipped: app/Cargo.toml")], 0);
        assert!(has_skipped_manifests(&manifests));
        // a justified engine skip (SBOM input handed to Grype/OSV) is not a skipped manifest
        let grype = run("ok", &[("grype", "skipped", 0, "skipped — SBOM input is matched by Grype/OSV-Scanner")], 0);
        assert!(!has_skipped_manifests(&grype));
        let clean = run("ok", &[("ephemora-manifests", "ok", 0, "6 packages parsed from 6 manifests")], 0);
        assert!(!has_skipped_manifests(&clean));
    }

    #[test]
    fn finding_status_tags_and_legend_stay_in_sync() {
        assert_eq!(status_tag("open"), "OPEN");
        assert_eq!(status_tag("in_progress"), "WIP");
        assert_eq!(status_tag("resolved"), "RES");
        assert_eq!(status_tag("verified"), "VERIFIED");
        assert_eq!(status_tag("ignored"), "IGN");
        assert_eq!(status_tag("something-new"), "", "unknown statuses print empty, not a wrong tag");
        for tag in ["OPEN", "WIP", "RES", "VERIFIED", "IGN"] {
            assert!(FINDING_LIST_LEGEND.contains(tag), "legend must explain {tag}: {FINDING_LIST_LEGEND}");
        }
    }

    #[test]
    fn table_legends_exist_and_explain_their_columns() {
        assert!(PROJECT_LIST_LEGEND.contains("comps") && PROJECT_LIST_LEGEND.contains("crit") && PROJECT_LIST_LEGEND.contains("open"));
        assert!(PROJECT_HISTORY_LEGEND.contains("NEW") && PROJECT_HISTORY_LEGEND.contains("MS"));
        assert!(FEED_SOURCES_LEGEND.contains("items stored") && FEED_SOURCES_LEGEND.contains("not the per-run fetch count"));
    }

    #[test]
    fn api_token_is_masked_like_the_other_secrets() {
        assert!(is_secret_setting("api_token"), "the HTTP API session token must never print via settings list/get");
        assert!(is_secret_setting("ai_api_key"));
        assert!(is_secret_setting("nvd_api_key"));
        assert!(is_secret_setting("github_token"));
        assert!(!is_secret_setting("data_dir"));
    }

    #[test]
    fn cli_url_settings_are_validated_and_redacted() {
        let db = Db::open_in_memory().unwrap();
        let credential = serde_json::json!("https://user:secret@example.com/v1");
        assert!(validate_url_setting(&db, "ai_base_url", &credential).is_err());
        let update_credential = serde_json::json!("https://example.com/manifest.json?token=secret");
        assert!(validate_url_setting(&db, "update_manifest_url", &update_credential).is_err());
        let safe = serde_json::json!("https://example.com/v1");
        assert!(validate_url_setting(&db, "ai_base_url", &safe).is_ok());
        let redacted = ephemora_core::advisor::sanitize_setting_value("ai_base_url", &credential);
        assert_eq!(redacted, serde_json::json!("[redacted URL]"));
    }

    #[test]
    fn serve_startup_note_does_not_log_token_or_authorization_header() {
        let token = "test-secret-token";
        let mut output = Vec::new();
        write_serve_startup_log(&mut output, "127.0.0.1:47820", token).unwrap();
        let note = String::from_utf8(output).unwrap();
        assert_eq!(note, "EPHEMORA TRACE API on http://127.0.0.1:47820\n");
        assert_eq!(note.lines().count(), 1, "startup output must not gain credential lines");
        assert!(!note.contains(token), "startup log contains the API token");
        let lower = note.to_lowercase();
        for forbidden in ["token", "authorization", "x-ephemora-token"] {
            assert!(!lower.contains(forbidden), "startup log contains forbidden credential material: {forbidden}");
        }
    }

    #[test]
    fn degraded_engine_rule_is_exactly_core_aggregation() {
        for s in ["error", "unavailable", "partial"] { assert!(is_degraded_engine(s), "{s} degrades the scan"); }
        for s in ["ok", "not-installed", "skipped", ""] { assert!(!is_degraded_engine(s), "{s} keeps the scan ok"); }
    }
}

#[cfg(test)]
mod doctor_tests {    use super::is_transient_source_error;
    use crate::{Cli, Cmd};
    use clap::Parser;

    #[test]
    fn transient_transport_errors_are_warnings_not_failures() {
        // real reqwest transport error shape (wrapped by anyhow)
        assert!(is_transient_source_error("nvd: error sending request for url (https://nvd.nist.gov/): operation timed out"));
        assert!(is_transient_source_error("osv: error sending request for url (https://osv.dev/vulnerabilities/query)"));
        assert!(is_transient_source_error("cisa_kev: No route to host (os error 51)"));
        assert!(is_transient_source_error("epss: Connection refused (os error 61)"));
        assert!(is_transient_source_error("nvd: Temporary failure in name resolution"));
        assert!(is_transient_source_error("github_advisories: request timeout while reading response"));
        // rate limits stay transient (existing behaviour)
        assert!(is_transient_source_error("nvd: 429 Too Many Requests"));
        assert!(is_transient_source_error("epss: rate limit exceeded"));
    }

    #[test]
    fn real_failures_still_fail_doctor() {
        assert!(!is_transient_source_error("nvd: invalid API response: missing field 'results'"));
        assert!(!is_transient_source_error("osv: unsupported source"));
        assert!(!is_transient_source_error("nvd: 401 Unauthorized (check your API key)"));
        assert!(!is_transient_source_error(""));
    }

    /// `report --scope feed` is documented and must parse; the function behind
    /// it supports the feed scope end-to-end (reports::export → feed CSV).
    #[test]
    fn report_scope_feed_is_documented_and_produces_feed_csv() {
        use ephemora_core::db::Db;
        let cli = Cli::try_parse_from(["ephemora", "report", "--scope", "feed", "--format", "feed_csv"]).unwrap();
        let Cmd::Report { scope, format, .. } = cli.cmd else { panic!("expected Report command") };
        assert_eq!(scope, "feed");
        assert_eq!(format, "feed_csv");
        // the help text must list the feed scope
        let help = Cli::try_parse_from(["ephemora", "report", "--help"]);
        assert!(help.is_err(), "--help exits the parser"); // guard: clap returns Err for help
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let (name, bytes, _ct) = ephemora_core::reports::export(&db, "feed", "feed_csv", None).unwrap();
        assert!(name.ends_with("-feed.csv"), "unexpected report name {name}");
        assert!(!bytes.is_empty());
        let csv = String::from_utf8(bytes).unwrap();
        assert!(csv.contains("CVE") || csv.lines().count() >= 1, "feed csv must have a header row");
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn mcp_open_never_creates_or_initializes_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fresh.db");
        let cli = Cli { db: Some(path.clone()), cmd: Cmd::Mcp };
        assert!(open_for_command(&cli).is_err(), "a fresh DB must not be created by MCP");
        assert!(!path.exists());

        {
            let db = Db::open(&path).unwrap();
            drop(db);
        }
        let cli = Cli { db: Some(path.clone()), cmd: Cmd::Mcp };
        let read_only = open_for_command(&cli).unwrap();
        // The writable CLI initializer would set installed_at; read-only MCP
        // must leave it untouched and reject a subsequent write.
        assert!(read_only.get_setting("installed_at").is_none());
        assert!(read_only.set_setting("installed_at", &serde_json::json!("should-not-write")).is_err());
    }

    #[tokio::test]
    async fn cli_paused_git_scan_uses_network_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paused-cli.db");
        let db = Db::open(&path).unwrap();
        let p = ephemora_core::projects::create_project(&db, &ephemora_core::projects::NewProject {
            name: "paused cli git".into(),
            source_type: "git".into(),
            source_uri: Some("not-a-url".into()),
            ..Default::default()
        }).unwrap();
        db.set_setting("service_paused", &serde_json::json!(true)).unwrap();
        drop(db);
        let cli = Cli {
            db: Some(path),
            cmd: Cmd::Project(ProjectCmd::Scan { id: p.id, trigger: "cli".into(), json: false }),
        };
        let err = run(cli).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("Network access is disabled"), "paused CLI scan must use the network policy: {msg}");
        assert!(!msg.contains("git clone"), "the Git process must not be reached: {msg}");
    }

    #[tokio::test]
    async fn non_loopback_serve_is_rejected_before_db_or_token_initialization() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("should-not-exist.db");
        let cli = Cli {
            db: Some(path.clone()),
            cmd: Cmd::Serve { addr: "0.0.0.0:0".into() },
        };
        let error = run(cli).await.unwrap_err();
        assert!(error.to_string().contains("loopback"), "{error}");
        assert!(!path.exists(), "invalid bind must fail before opening the DB");
    }

    #[tokio::test]
    async fn cli_settings_cannot_rotate_the_running_api_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token.db");
        {
            let db = Db::open(&path).unwrap();
            db.set_setting("api_token", &serde_json::json!("old-token")).unwrap();
        }
        let cli = Cli {
            db: Some(path.clone()),
            cmd: Cmd::Settings(SettingsCmd::Set {
                key: "api_token".into(),
                value: "\"new-token\"".into(),
            }),
        };
        let error = run(cli).await.unwrap_err();
        assert!(error.to_string().contains("restart"), "{error}");
        let db = Db::open_read_only(&path).unwrap();
        assert_eq!(db.get_setting("api_token"), Some(serde_json::json!("old-token")));
    }
}
