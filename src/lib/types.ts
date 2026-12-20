// Shapes returned by the local HTTP API (core/src/models.rs & friends).

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export type FindingStatus = "open" | "in_progress" | "resolved" | "verified" | "ignored";

export interface Reference { url: string; tags: string[]; source?: string | null }
export interface AffectedProduct { vendor: string; product: string; versions: string; cpe?: string | null; ecosystem?: string | null }
export interface AffectedAsset { project_id?: string | null; project_name: string; component?: string | null; version?: string | null; severity?: string | null }

export interface Cve {
  id: string; status: string; source_identifier?: string | null; published?: string | null; modified?: string | null;
  title?: string | null; summary?: string | null; technical_details?: string | null; severity: Severity;
  cvss31_score?: number | null; cvss31_vector?: string | null; cvss40_score?: number | null; cvss40_vector?: string | null; cvss2_score?: number | null;
  cwes: string[]; epss_score?: number | null; epss_percentile?: number | null; epss_updated?: string | null;
  kev: boolean; kev_date_added?: string | null; kev_due_date?: string | null; kev_ransomware?: string | null; kev_required_action?: string | null;
  has_exploit: boolean; exploit_maturity?: string | null;
  affected_products: AffectedProduct[]; references: Reference[]; fix_versions: string[]; workarounds: string[]; merged_ids: string[];
  nvd_synced: boolean; osv_synced: boolean; local_match: boolean; created_at: string; updated_at: string;
  timeline: FeedItem[]; asset_hits: AssetHit[]; advisories: Advisory[];
}

export interface FeedItem {
  id: string; event_type: string; source: string; source_id: string; source_url?: string | null;
  cve_id?: string | null; other_id?: string | null; title: string; summary: string; technical_details?: string | null;
  severity?: Severity | null; cvss_score?: number | null; epss_score?: number | null;
  affected_products: string[]; original_link?: string | null; published_at?: string | null; detected_at: string; read_at?: string | null;
  payload?: unknown; affected_assets: AffectedAsset[]; kev: boolean;
}

export interface AssetHit { finding_id: string; project_id: string; project_name: string; component_id: string; component_name: string; component_version?: string | null; status: string; severity: Severity; engine: string; fix_versions: string[]; verified: boolean }
export interface Advisory { id: string; source: string; cve_id?: string | null; title: string; severity?: string | null; url?: string | null; published_at?: string | null; updated_at?: string | null; body?: string | null; package_ranges: string[] }

export interface ScanSchedule { enabled: boolean; interval_minutes: number; next_run_at?: string | null }
export interface Project {
  id: string; name: string; kind: string; source_type: string; source_uri?: string | null; local_path?: string | null; description?: string | null;
  created_at: string; updated_at: string;
  components: number; open_findings: number; critical_findings: number; high_findings: number; medium_findings: number; low_findings: number;
  resolved_findings: number; outdated_components: number; last_scan_at?: string | null; last_scan_status?: string | null; schedule?: ScanSchedule | null; tags: string[];
  /** Scan exclude patterns (directories/files taken out of every scan of this project). */
  exclude_patterns?: string[];
}

export interface Component {
  id: string; project_id: string; name: string; version?: string | null; ecosystem: string; purl?: string | null; cpe?: string | null; license?: string | null;
  found_by?: string | null; direct: boolean; is_container: boolean; latest_version?: string | null; latest_check_at?: string | null;
  created_at: string; updated_at: string; open_findings: number; highest_severity?: Severity | null;
}

/**
 * A sibling finding on the same component, as delivered by the backend inside
 * `component_context.sibling_open_findings` (core/src/models.rs `SiblingFinding`).
 *
 * REDUCED projection — NOT a full `Finding` object. The backend ships exactly
 * these fields: id, vuln_id, cve_id, severity, status, fix_versions. Fields
 * like project_id, engine, component_version or notes are NEVER present on a
 * sibling and must not be read from one.
 */
export interface SiblingFinding {
  id: string;
  vuln_id: string;
  cve_id?: string | null;
  severity: string;
  status: string;
  fix_versions: string[];
}

/**
 * Component context delivered inside `Finding.component_context` by the backend
 * (core/src/models.rs `ComponentContext`, detail endpoint only).
 * Single source of truth for sibling findings, consolidated minimum fix,
 * usage signal and reachability — the UI must NOT read these from any other
 * location (except the documented top-level fallbacks on `Finding`).
 */
export interface FindingComponentContext {
  /** Component the context belongs to (always shipped with the context). */
  component_id?: string;
  /** Component name (always shipped with the context). */
  component_name?: string;
  /** Installed version the context was computed against, when recorded. */
  installed_version?: string | null;
  /** Other OPEN findings on the same component — reduced SiblingFinding
   *  projections, NOT full Finding objects. */
  sibling_open_findings?: SiblingFinding[] | null;
  /** Smallest version that covers all findings on this component. */
  consolidated_min_fix?: string | null;
  /** Usage context signal, e.g. "internet-facing", "build-only", "cli-only".
   *  Source of truth; the top-level `Finding.usage_signal` is only a
   *  documented fallback (the backend mirrors both and they always agree). */
  usage_signal?: string | null;
  /** Reachability verdict: "reachable" | "not-reachable" | "unknown".
   *  Source of truth — shown only when the backend explicitly provides it.
   *  The top-level `Finding.reachability` is only the @deprecated legacy
   *  fallback for older backends. */
  reachability?: string | null;
}

export interface Finding {
  id: string; project_id: string; project_name: string; component_id: string; component_name: string; component_version?: string | null; ecosystem: string;
  cve_id?: string | null; vuln_id: string; engine: string; severity: Severity; score?: number | null; epss?: number | null; kev: boolean;
  status: FindingStatus; fix_versions: string[]; fix_state?: string | null; workaround?: string | null; priority: string; task_id?: string | null;
  notes?: string | null; matched_rule?: string | null; vendor_resolved?: string | null; aliases?: string[];
  first_seen: string; last_seen: string; status_changed_at: string; resolved_at?: string | null; verified_at?: string | null;
  resolved_in_scan?: string | null; verified_in_scan?: string | null; cve_title?: string | null; cve_summary?: string | null; component_latest?: string | null;
  // ── Optional enrichment fields ─────────────────────────────────────────────
  // The backend may not ship these yet. All optional: the UI renders nothing
  // when they are absent (graceful by design — never invent values).
  /** Advisory's affected version range, e.g. "< 2.0.1" (from OSV/NVD). */
  affected_range?: string | null;
  /** Whether the advisory affects the installed component version. */
  affects_installed_version?: boolean | null;
  /** Whether the installed version already satisfies a recorded fix version. */
  installed_satisfies_fix?: boolean | null;
  /** File/path where the vulnerable code was detected (scanner-reported). */
  location?: string | null;
  /** Owner supplied by explicit metadata, e.g. `root:wheel`. */
  owner?: string | null;
  /** What manages the component: "bundler", "system", "manual", … */
  managed_by?: string | null;
  /** True when an upgrade is blocked by constraints (e.g. system package). */
  upgrade_blocked?: boolean | null;
  /** Human-readable reason an upgrade is constrained (backend-provided text). */
  remediation_constraint?: string | null;
  /** Usage context signal, e.g. "internet-facing", "build-only".
   *  Shipped top-level by the current backend's detail endpoint AND mirrored
   *  into `component_context.usage_signal` — the two always agree. Read the
   *  nested value first; this top-level field is only the documented fallback
   *  for payloads where the nested context is absent. */
  usage_signal?: string | null;
  /** @deprecated Legacy fallback — the backend now delivers reachability inside
   *  `component_context.reachability`. The current backend never ships it
   *  top-level; read nested first, top-level only as fallback for older
   *  backends. Never treat both as equal sources. */
  reachability?: string | null;
  /** Other engines/sources that independently confirm this finding. */
  corroborated_by?: string[] | null;
  /** Advisory publication date from the joined CVE row. */
  published?: string | null;
  /** Provenance of the actual score value, when it can be established. */
  score_source?: "cvss31" | "cvss40" | "cvss2" | "epss" | "scanner" | null;
  /** CVSS vector, preferring v3.1 over v4.0. */
  cvss_vector?: string | null;
  /** CWE identifiers from the joined CVE row. */
  cwes?: string[];
  /** Structured justification of the current ignore decision, detail-only. */
  ignore_justification?: string | null;
  /** Component context: sibling open findings, consolidated min fix, usage signal. */
  component_context?: FindingComponentContext | null;
}

export interface RemediationTask {
  id: string; title: string; description?: string | null; owner?: string | null; due_date?: string | null; status: string; priority: string;
  created_at: string; updated_at: string; findings: Finding[];
}

export interface EngineOutcome { engine: string; status: string; version?: string | null; detail: string; findings: number; duration_ms: number }
export interface ScanRun {
  id: string; project_id: string; project_name: string; status: string; trigger: string; engines: EngineOutcome[];
  components: number; findings_total: number; findings_new: number; resolved_now: number; verified_now: number; reopened: number;
  error?: string | null; started_at: string; finished_at?: string | null; duration_ms?: number | null;
}

export interface FindingEvent { id: number; finding_id: string; action: string; detail?: string | null; actor: string; created_at: string }

export interface VerificationEvidence {
  finding_id: string; project_id?: string | null; component_id?: string | null; cve_id?: string | null; raw_vid: string;
  before_version?: string | null; after_version?: string | null; before_fix_ok: boolean | null; after_fix_ok: boolean | null;
  before_ids: string[]; after_ids: string[]; new_ids: string[]; gone_ids: string[]; scans: string[];
}

export interface WatchItem { id: string; watchlist_id: string; kind: string; value: string; label?: string | null; created_at: string }
export interface Watchlist { id: string; name: string; description?: string | null; created_at: string; items: WatchItem[]; unread: number }

export interface SourceStatus {
  id: string; name: string; description: string; url: string; enabled: boolean; interval_minutes: number;
  last_run_at?: string | null; last_success_at?: string | null; last_error?: string | null; state: any; items_total: number;
}

export interface Notification { id: number; kind: string; title: string; body: string; link?: string | null; severity?: string | null; cve_id?: string | null; created_at: string; read_at?: string | null }
export interface EngineTimer { name: string; interval_minutes: number; last_run_at?: string | null; last_result?: string | null; last_error?: string | null; last_duration_ms?: number | null; runs: number }
export interface Status {
  running: boolean; paused: boolean; online: boolean; started_at: string; pid: number; version: string; o_state: string;
  unread_notifications: number; unread_feed: number; critical_assets_unread: number; pending_work: number;
  next_source?: [string, string] | null; next_scan?: [string, string] | null;
  rss_mb: number; cpu_percent: number; uptime_seconds: number; timers: EngineTimer[]; sources: SourceStatus[]; active: string[];
}

export interface ToolCapability { engine: string; role: string; available: boolean; version?: string | null; path?: string | null; enabled: boolean }
export interface FeedStats { total: number; unread: number; affected_unread: number; critical_affected_unread: number; by_type: [string, number][]; by_source: [string, number][] }
export interface Bootstrap { status: Status; version: string; sources: SourceStatus[]; tools: ToolCapability[]; history: [string, number, number][]; db_path?: string; data_dir?: string }

export interface ExposureProjectRow { project_id: string; name: string; source_type: string; critical: number; high: number; medium: number; low: number; open_total: number; components: number; last_scan_at?: string | null }
export interface TopRisk { finding_id: string; project_id: string; project_name: string; cve_id: string; title: string; component: string; severity: Severity; score?: number | null; epss?: number | null; kev: boolean; status: string; priority: number }
export interface Exposure {
  projects_total: number; components_total: number; affected_assets: number; critical_findings: number; high_findings: number; medium_findings: number; low_findings: number;
  open_findings: number; in_progress_findings: number; resolved_unverified: number; verified_findings: number; kev_findings: number; outdated_components: number;
  projects: ExposureProjectRow[]; top_risks: TopRisk[]; updated_at: string; scope_note: string;
}

export interface Explanation { headline: string; sentences: string[]; signals: [string, string][]; recommendation: string; risk_level: string }

export interface FindingDetail {
  finding: Finding; events: FindingEvent[]; evidence?: VerificationEvidence | null; cve?: Cve | null; explanation: Explanation; suggested_fix?: string | null;
  // Component context (sibling findings, consolidated min fix, usage signal)
  // lives inside `finding.component_context` — see FindingComponentContext.
}

export interface ScanProgress { step: string; detail: string; updated_at: string }
export interface ProjectDetail { project: Project; findings: Finding[]; runs: ScanRun[]; components: Component[]; scan_progress?: ScanProgress | null }
export interface ComponentDetail { component: Component; findings: Finding[]; depends_on: { id: string; name: string; version?: string | null }[]; required_by: { id: string; name: string; version?: string | null }[] }
export interface GraphNode { id: string; type: "project" | "component" | "cve"; data: Record<string, any> }
export interface GraphEdge { id: string; source: string; target: string; kind: string; data?: Record<string, any> }
export interface Graph { project_id: string; nodes: GraphNode[]; edges: GraphEdge[]; note: string }
export interface LogEntry { id: number; ts: string; level: string; message: string }
// POST /components/{id}/fix — apply gate: `applied`/`dry_run` tell whether
// lockfiles were actually edited (apply: true) or only proposed (preview).
export interface FixResult {
  version: string;
  updated_files: string[];
  skipped: string[];
  /** Null when no safe package-manager command can be constructed. */
  command: string | null;
  manual: boolean;
  dry_run: boolean;
  applied: boolean;
  manifest_pins_old_version?: boolean;
  manifest_pins?: { path: string; spec: string }[] | null;
}
export type RemediationEventRow = [FindingEvent, string, string]
export interface TaskDetail extends RemediationTask { events?: FindingEvent[] }

// POST /findings/{id}/ai-advise — answer from the configured assistant; sent_to names where it went.
export interface AiAdvise { answer: string; sent_to: string }
