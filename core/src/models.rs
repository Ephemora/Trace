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
