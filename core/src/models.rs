//! Core domain types shared by the engine, the API, the CLI and the desktop app.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "unknown"];

pub fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn severity_from_score(score: f64) -> &'static str {
    if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else if score > 0.0 {
        "low"
    } else {
        "unknown"
    }
}

pub fn severity_from_label(label: &str) -> &'static str {
    match label.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" | "important" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        "none" | "negligible" => "low",
        _ => "unknown",
    }
}

/// Presentation label for a stored severity. The database keeps the raw value
/// (`unknown` for advisories without a CVSS score, e.g. RUSTSEC
/// "unmaintained" notices); every user-facing surface maps it to
/// "Informational" so an unclassified advisory is never shown as an error
/// state. Presentation-only: filtering and ranking still use the stored value.
pub fn severity_display(sev: &str) -> &'static str {
    match sev {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Informational",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Cve {
    pub id: String,
    pub status: String,
    pub source_identifier: Option<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub technical_details: Option<String>,
    pub severity: String,
    pub cvss31_score: Option<f64>,
    pub cvss31_vector: Option<String>,
    pub cvss40_score: Option<f64>,
    pub cvss40_vector: Option<String>,
    pub cvss2_score: Option<f64>,
    pub cwes: Vec<String>,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub epss_updated: Option<String>,
    pub kev: bool,
    pub kev_date_added: Option<String>,
    pub kev_due_date: Option<String>,
    pub kev_ransomware: Option<String>,
    pub kev_required_action: Option<String>,
    pub has_exploit: bool,
    pub exploit_maturity: Option<String>,
    pub affected_products: Vec<AffectedProduct>,
    pub references: Vec<Reference>,
    pub fix_versions: Vec<String>,
    pub workarounds: Vec<String>,
    pub merged_ids: Vec<String>,
    pub nvd_synced: bool,
    pub osv_synced: bool,
    pub local_match: bool,
    pub created_at: String,
    pub updated_at: String,
    /// Populated on detail requests only.
    pub timeline: Vec<FeedItem>,
    pub asset_hits: Vec<AssetHit>,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct AffectedProduct {
    pub vendor: String,
    pub product: String,
    pub versions: String,
    pub cpe: Option<String>,
    pub ecosystem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Reference {
    pub url: String,
    pub tags: Vec<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FeedItem {
    pub id: String,
    pub event_type: String,
    pub source: String,
    pub source_id: String,
    pub source_url: Option<String>,
    /// Either a CVE id ("CVE-2024-1234") or another vulnerability id ("GHSA-...").
    pub cve_id: Option<String>,
    pub other_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub technical_details: Option<String>,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub affected_products: Vec<String>,
    pub original_link: Option<String>,
    pub published_at: Option<String>,
    pub detected_at: String,
    pub read_at: Option<String>,
    pub payload: Option<Value>,
    /// Filled when the item concerns an asset recorded in this installation.
    pub affected_assets: Vec<AffectedAsset>,
    pub kev: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AffectedAsset {
    pub project_id: Option<String>,
    pub project_name: String,
    pub component: Option<String>,
    pub version: Option<String>,
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Advisory {
    pub id: String,
    pub source: String,
    pub cve_id: Option<String>,
    pub title: String,
    pub severity: Option<String>,
    pub url: Option<String>,
    pub published_at: Option<String>,
    pub updated_at: Option<String>,
    pub body: Option<String>,
    pub package_ranges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AssetHit {
    pub finding_id: String,
    pub project_id: String,
    pub project_name: String,
    pub component_id: String,
    pub component_name: String,
    pub component_version: Option<String>,
    pub status: String,
    pub severity: String,
    pub engine: String,
    pub fix_versions: Vec<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source_type: String,
    pub source_uri: Option<String>,
    pub local_path: Option<String>,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    // aggregates
    pub components: i64,
    pub open_findings: i64,
    pub critical_findings: i64,
    pub high_findings: i64,
    pub medium_findings: i64,
    pub low_findings: i64,
    pub resolved_findings: i64,
    /// Findings set aside by the user (accepted risk). F2: the buckets are
    /// disjoint — this counts ONLY `ignored`, `resolved_findings` counts ONLY
    /// `resolved` — so "awaiting verification" and "ignored" no longer
    /// overlap and the project counters add up (UI reads both).
    pub ignored_findings: i64,
    pub outdated_components: i64,
    pub last_scan_at: Option<String>,
    pub last_scan_status: Option<String>,
    pub schedule: Option<ScanSchedule>,
    pub tags: Vec<String>,
    /// Scan exclude patterns (WP4): directories/files taken out of every scan
    /// of this project. Semantics documented in `crate::exclude`.
    pub exclude_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ScanSchedule {
    pub enabled: bool,
    pub interval_minutes: i64,
    pub next_run_at: Option<String>,
}

/// Serialization-only project view used by report exports.
///
/// `Project` is also the internal/API model and intentionally contains
/// `source_uri`, `local_path`, free-form descriptions and scan exclude
/// patterns. Those values can contain credentials or local filesystem details
/// and must not be copied into a shareable report. Keep this DTO as an
/// explicit allowlist instead of serializing `Project` directly and trying to
/// remove fields afterwards.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProjectExportDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source_type: String,
    pub created_at: String,
    pub updated_at: String,
    pub components: i64,
    pub open_findings: i64,
    pub critical_findings: i64,
    pub high_findings: i64,
    pub medium_findings: i64,
    pub low_findings: i64,
    pub resolved_findings: i64,
    pub ignored_findings: i64,
    pub outdated_components: i64,
    pub last_scan_at: Option<String>,
    pub last_scan_status: Option<String>,
    pub schedule: Option<ScanSchedule>,
    pub tags: Vec<String>,
}

impl From<&Project> for ProjectExportDto {
    fn from(project: &Project) -> Self {
        Self {
            id: project.id.clone(),
            name: project.name.clone(),
            kind: project.kind.clone(),
            source_type: project.source_type.clone(),
            created_at: project.created_at.clone(),
            updated_at: project.updated_at.clone(),
            components: project.components,
            open_findings: project.open_findings,
            critical_findings: project.critical_findings,
            high_findings: project.high_findings,
            medium_findings: project.medium_findings,
            low_findings: project.low_findings,
            resolved_findings: project.resolved_findings,
            ignored_findings: project.ignored_findings,
            outdated_components: project.outdated_components,
            last_scan_at: project.last_scan_at.clone(),
            last_scan_status: project.last_scan_status.clone(),
            schedule: project.schedule.clone(),
            tags: project.tags.clone(),
        }
    }
}

const EXPORT_SENSITIVE_KEYS: &[&str] = &[
    "sourceuri", "localpath", "description", "notes", "note", "location",
    "owner", "owneruser", "ownergroup", "ownername", "uri", "path", "filepath", "installpath", "sourcepath", "excludepatterns",
    "token", "apikey", "accesstoken", "refreshtoken", "idtoken",
    "authorization", "auth", "password", "passwd", "pwd", "secret",
    "clientsecret", "credential", "credentials", "key", "session",
    "sessionid", "jwt", "signature", "sig", "accesskey", "secretkey",
    "privatekey",
];

const EXPORT_SENSITIVE_SUFFIXES: &[&str] = &[
    "sourceuri", "localpath", "filepath", "installpath", "sourcepath",
    "projectpath", "accesstoken", "refreshtoken", "idtoken", "apikey",
    "secretkey", "privatekey", "password", "passwd", "credential",
    "credentials", "notes", "note", "location", "owner", "owneruser", "ownergroup", "ownername", "excludepatterns",
];

fn compact_export_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_sensitive_export_key(key: &str) -> bool {
    let compact = compact_export_key(key);
    EXPORT_SENSITIVE_KEYS.contains(&compact.as_str())
        || EXPORT_SENSITIVE_SUFFIXES.iter().any(|suffix| compact.ends_with(suffix))
}

pub(crate) fn is_credential_key(key: &str) -> bool {
    let compact = compact_export_key(key);
    const CREDENTIAL_KEYS: &[&str] = &[
        "token", "apikey", "accesstoken", "refreshtoken", "idtoken",
        "authorization", "auth", "authtoken", "password", "passwd", "pwd",
        "secret", "clientsecret", "credential", "credentials", "key",
        "session", "sessionid", "jwt", "signature", "sig", "accesskey",
        "secretkey", "privatekey",
    ];
    CREDENTIAL_KEYS.contains(&compact.as_str())
        || compact.ends_with("token")
        || compact.ends_with("apikey")
        || compact.ends_with("password")
        || compact.ends_with("secret")
        || compact.ends_with("credential")
        || compact.ends_with("credentials")
}

/// Detect credential-bearing path segments as well as query/userinfo
/// credentials. URL parsers expose the path separately from the query, so the
/// query check alone (including the shared advisor policy) is not sufficient.
pub(crate) fn path_has_sensitive_credentials(path: &str) -> bool {
    let mut decoded = path.to_string();
    for _ in 0..4 {
        let next = urlencoding::decode(&decoded)
            .map(|v| v.into_owned())
            .unwrap_or(decoded.clone());
        if next == decoded { break; }
        decoded = next;
    }
    for segment in decoded.split(|c| matches!(c, '/' | '\\' | ';' | '?' | '#' | '&')) {
        let segment = segment.trim();
        if segment.is_empty() { continue; }
        let (key, has_value) = if let Some((key, value)) = segment.split_once('=') {
            (key, !value.is_empty())
        } else if let Some((key, value)) = segment.split_once(':') {
            (key, !value.is_empty())
        } else {
            (segment, false)
        };
        if is_credential_key(key)
            || key.split(|c| matches!(c, '-' | '_' | '.' | ':')).any(is_credential_key)
            || (has_value && is_credential_key(segment))
        {
            return true;
        }
    }
    false
}

pub(crate) fn url_has_sensitive_path(url: &reqwest::Url) -> bool {
    path_has_sensitive_credentials(url.path())
}

/// Fail-closed URL check for export/validation boundaries. HTTP(S) userinfo is
/// always rejected; for other remote schemes passwords and credential-like
/// usernames are rejected. Query/fragment credentials are checked by the shared
/// advisor policy after removing userinfo, and sensitive path segments are
/// checked explicitly.
pub(crate) fn url_has_forbidden_export_credentials(url: &reqwest::Url) -> bool {
    let scheme = url.scheme();
    let http_userinfo = matches!(scheme, "http" | "https")
        && (!url.username().is_empty() || url.password().is_some());
    let other_userinfo = !matches!(scheme, "http" | "https")
        && (url.password().is_some()
            || (!url.username().is_empty() && is_credential_key(url.username())));
    if http_userinfo || other_userinfo || url_has_sensitive_path(url) {
        return true;
    }
    let mut without_userinfo = url.clone();
    let _ = without_userinfo.set_username("");
    let _ = without_userinfo.set_password(None);
    crate::advisor::url_has_forbidden_credentials(
        without_userinfo.as_str(),
        &without_userinfo,
    )
}

/// Redact credentials from free-form export text, including URL schemes other
/// than HTTP(S) and credential-bearing path segments.
pub(crate) fn redact_export_text(text: &str) -> String {
    let mut out = crate::advisor::redact_sensitive_text(text, &[]);
    static URL_RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    if let Some(url_re) = URL_RE.get_or_init(|| regex::Regex::new(r"(?i)[a-z][a-z0-9+.-]*://[^\s<>\x22']+").ok()) {
        out = url_re
            .replace_all(&out, |caps: &regex::Captures| {
                let raw = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
                let Ok(url) = reqwest::Url::parse(raw) else {
                    return "[redacted URL]".to_string();
                };
                if url_has_forbidden_export_credentials(&url) {
                    "[redacted URL]".to_string()
                } else {
                    raw.to_string()
                }
            })
            .into_owned();
    }
    out
}

/// Recursively apply the export privacy policy to nested JSON. Sensitive keys
/// are omitted at every depth (including arbitrary feed payloads), while
/// remaining strings pass through credential redaction.
pub(crate) fn sanitize_export_value(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter_map(|(key, value)| {
                    if is_sensitive_export_key(&key) {
                        None
                    } else {
                        Some((key, sanitize_export_value(value)))
                    }
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values.into_iter().map(sanitize_export_value).collect(),
        ),
        Value::String(text) => Value::String(redact_export_text(&text)),
        other => other,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Component {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub version: Option<String>,
    pub ecosystem: String,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub license: Option<String>,
    pub found_by: Option<String>,
    pub direct: bool,
    pub is_container: bool,
    pub latest_version: Option<String>,
    pub latest_check_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    // aggregates
    pub open_findings: i64,
    pub highest_severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Finding {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub component_id: String,
    pub component_name: String,
    pub component_version: Option<String>,
    pub ecosystem: String,
    pub cve_id: Option<String>,
    pub vuln_id: String,
    /// grype | osv-scanner | trace-engine
    pub engine: String,
    pub severity: String,
    pub score: Option<f64>,
    pub epss: Option<f64>,
    pub kev: bool,
    pub status: String,
    pub fix_versions: Vec<String>,
    pub fix_state: Option<String>,
    pub workaround: Option<String>,
    pub priority: String,
    pub task_id: Option<String>,
    pub notes: Option<String>,
    pub matched_rule: Option<String>,
    pub vendor_resolved: Option<String>,
    /// Other identifiers the engines report for the same advisory (GHSA /
    /// CVE / RUSTSEC ids), excluding the canonical id. Advisory aliases are
    /// informational: they never merge findings on their own (see
    /// `scan::dedupe_correlated`).
    pub aliases: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub status_changed_at: String,
    pub resolved_at: Option<String>,
    pub verified_at: Option<String>,
    pub resolved_in_scan: Option<String>,
    pub verified_in_scan: Option<String>,
    pub cve_title: Option<String>,
    pub cve_summary: Option<String>,
    pub component_latest: Option<String>,
    /// Structured CycloneDX justification of the current ignore decision.
    /// Populated by the finding-detail endpoint; `null` when not ignored or
    /// when the ignore decision has no justification.
    pub ignore_justification: Option<String>,
    // ---- Structured remediation/verification contract (detail endpoint only) ----
    // All fields default to None/empty in the list endpoint and are populated
    // by GET /api/findings/{id}. They are derived exclusively from data already
    // stored in the database (findings, components, cves); fields that have no
    // stored source remain null with the semantics documented below.
    /// Version range the advisory affects. Read from explicit component/SBOM
    /// metadata first, then from a scanner's recorded `affected by …` match
    /// constraint. `null` when neither source contains a range; fix versions
    /// alone are not converted into a range.
    pub affected_range: Option<String>,
    /// Whether the installed component version is inside the affected range.
    /// Derived by comparing `component_version` against `fix_versions`:
    /// `Some(false)` when the installed version is at/above every fix,
    /// `Some(true)` when it is below all of them, `null` when no installed
    /// version is recorded or no fix version is known.
    pub affects_installed_version: Option<bool>,
    /// Whether the installed version already satisfies a fix (>= one of
    /// `fix_versions`). `null` when no installed version or no fix is known.
    /// This is the field that disambiguates a misleading `fix_state: "fixed"`:
    /// a scanner can report a fix as available while the installed version
    /// still violates it.
    pub installed_satisfies_fix: Option<bool>,
    /// Installation/source location supplied by explicit component or SBOM
    /// metadata (for example an `install_path`/`location` property). `null`
    /// when no such fact is recorded; a manifest path or ecosystem is not
    /// silently promoted to an installation path.
    pub location: Option<String>,
    /// Owner supplied by explicit metadata (`owner`, or an explicit
    /// `owner_user` + `owner_group` pair). `null` when unknown or ambiguous.
    pub owner: Option<String>,
    /// Management source supplied by explicit metadata (`managed_by`,
    /// `manager`, or `package_manager`). `null` when unknown; `found_by` and
    /// the ecosystem alone do not prove who manages the installation.
    pub managed_by: Option<String>,
    /// Whether an upgrade is blocked. Only an explicit boolean metadata value
    /// is surfaced; unknown or malformed values stay `null`.
    pub upgrade_blocked: Option<bool>,
    /// Remediation constraint supplied explicitly, or the canonical
    /// `system-managed` value when explicit metadata proves system management
    /// (`system_managed=true` or a system management source). A path alone is
    /// never enough; unknown or conflicting evidence stays `null`.
    pub remediation_constraint: Option<String>,
    /// Usage/reachability signal supplied by explicit metadata
    /// (`usage_signal`, `reachability`, …). `null` when no such signal is
    /// recorded; dependency directness is not a reachability claim.
    pub usage_signal: Option<String>,
    /// Engines/sources that corroborate this finding (beyond the primary
    /// `engine`). Derived from `matched_rule` and `aliases`; empty when no
    /// corroboration is recorded.
    pub corroborated_by: Vec<String>,
    /// Publication date of the advisory, from the joined CVE row.
    /// Populated on the detail endpoint; `null` when no CVE row exists.
    pub published: Option<String>,
    /// Which score source backs `score`: "cvss31" | "cvss40" | "cvss2" |
    /// "epss" | "scanner". Derived from the CVE row and finding fields.
    pub score_source: Option<String>,
    /// CVSS vector string (v3.1 preferred, then v4.0). `null` when the CVE
    /// row has no vector.
    pub cvss_vector: Option<String>,
    /// CWE identifiers from the joined CVE row. Empty when no CVE row or no
    /// CWEs are recorded.
    pub cwes: Vec<String>,
    /// Component-level context: sibling open findings, consolidated minimum
    /// fix, and optional usage/reachability metadata. `null` on the list
    /// endpoint; populated by the detail endpoint whenever siblings or a
    /// known usage/reachability signal exist.
    pub component_context: Option<ComponentContext>,
}

/// A sibling finding on the same component, as part of the component context.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SiblingFinding {
    pub id: String,
    pub vuln_id: String,
    pub cve_id: Option<String>,
    pub severity: String,
    pub status: String,
    pub fix_versions: Vec<String>,
}

/// Component-level context for a finding: sibling open findings, the
/// consolidated minimum fix, and optional usage/reachability metadata.
/// It is present when siblings exist or when either signal is known.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ComponentContext {
    pub component_id: String,
    pub component_name: String,
    pub installed_version: Option<String>,
    /// Other findings on the same component with status open/in_progress.
    /// Excludes the finding itself; empty when there are no siblings.
    pub sibling_open_findings: Vec<SiblingFinding>,
    /// Smallest single upgrade covering the current finding and every open
    /// sibling, using finding-level fixes plus their CVE branch lists. `null`
    /// when the installed version is unknown, candidates are malformed or
    /// ambiguous, or no covering target can be derived.
    pub consolidated_min_fix: Option<String>,
    /// Usage signal mirrored from the finding's conservative metadata
    /// derivation. An explicit reachability value may be the legacy usage
    /// signal when no separate usage signal exists.
    pub usage_signal: Option<String>,
    /// Explicit reachability metadata only. It is never inferred from
    /// `usage_signal`, dependency directness, or any other heuristic.
    pub reachability: Option<String>,
}

impl Finding {
    /// Canonical vulnerability id for display: the CVE when the advisory has
    /// one (CVE ids are the cross-engine reference), otherwise the native
    /// advisory id (GHSA/RUSTSEC/…). The remaining ids are `aliases`.
    pub fn canonical_id(&self) -> &str {
        match &self.cve_id {
            Some(cve) if !cve.is_empty() => cve,
            _ => &self.vuln_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RemediationTask {
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    pub owner: Option<String>,
    pub due_date: Option<String>,
    pub status: String,
    pub priority: String,
    pub created_at: String,
    pub updated_at: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ScanRun {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub status: String,
    pub trigger: String,
    pub engines: Vec<EngineOutcome>,
    pub components: i64,
    pub findings_total: i64,
    pub findings_new: i64,
    pub resolved_now: i64,
    pub verified_now: i64,
    pub reopened: i64,
    pub error: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EngineOutcome {
    pub engine: String,
    pub status: String,
    pub version: Option<String>,
    pub detail: String,
    pub findings: i64,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FindingEvent {
    pub id: i64,
    pub finding_id: String,
    pub action: String,
    pub detail: Option<String>,
    pub actor: String,
    pub created_at: String,
}

/// Durable, denormalised audit snapshot. Unlike `finding_events`, this type is
/// deliberately independent of the findings row: it remains readable after a
/// finding (or its component) has been deleted.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AuditEvent {
    pub ts: String,
    pub action: String,
    pub actor: String,
    pub cve_id: Option<String>,
    pub component: Option<String>,
    pub version: Option<String>,
    pub severity: Option<String>,
    pub detail: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Watchlist {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
    pub items: Vec<WatchItem>,
    pub unread: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WatchItem {
    pub id: String,
    pub watchlist_id: String,
    pub kind: String,
    pub value: String,
    pub label: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SourceStatus {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub enabled: bool,
    pub interval_minutes: i64,
    pub last_run_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_error: Option<String>,
    pub state: Value,
    pub items_total: i64,
    /// Legacy composed result text and its structured counterpart. The
    /// structured fields are null for sources synced before this schema.
    pub last_result: Option<String>,
    pub last_result_status: Option<String>,
    pub last_result_ok: Option<bool>,
    pub last_result_counts: Option<Value>,
    pub last_result_duration_ms: Option<i64>,
    pub last_result_finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Setting {
    pub key: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Notification {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub link: Option<String>,
    pub severity: Option<String>,
    pub cve_id: Option<String>,
    pub created_at: String,
    pub read_at: Option<String>,
    /// Structured context written by the emitters. Legacy rows keep nulls.
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub engine: Option<String>,
    pub vuln_id: Option<String>,
    /// JSON object (or null on legacy rows), never a pre-composed string.
    pub counts: Option<Value>,
    pub ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EngineTimer {
    pub name: String,
    pub interval_minutes: i64,
    pub last_run_at: Option<String>,
    pub last_result: Option<String>,
    pub last_error: Option<String>,
    pub last_duration_ms: Option<i64>,
    pub runs: i64,
    /// Structured source-sync result next to `last_result`.
    pub source: Option<String>,
    pub status: Option<String>,
    pub ok: Option<bool>,
    pub counts: Option<Value>,
    pub duration_ms: Option<i64>,
    pub finished_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_from_score_bands() {
        // Band boundaries per spec; 0/negative has no positive score → not "critical".
        assert_eq!(severity_from_score(10.0), "critical");
        assert_eq!(severity_from_score(9.0), "critical");
        assert_eq!(severity_from_score(8.9), "high");
        assert_eq!(severity_from_score(7.0), "high");
        assert_eq!(severity_from_score(6.9), "medium");
        assert_eq!(severity_from_score(4.0), "medium");
        assert_eq!(severity_from_score(3.9), "low");
        // score <= 0 carries no severity signal (kept as the existing "unknown"
        // sentinel; the upsert path treats unset as "" via effective_severity).
        assert_eq!(severity_from_score(0.0), "unknown");
        assert_eq!(severity_from_score(-1.0), "unknown");
    }
}
