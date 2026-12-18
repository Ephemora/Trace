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

export interface Finding {
  id: string; project_id: string; project_name: string; component_id: string; component_name: string; component_version?: string | null; ecosystem: string;
  cve_id?: string | null; vuln_id: string; engine: string; severity: Severity; score?: number | null; epss?: number | null; kev: boolean;
  status: FindingStatus; fix_versions: string[]; fix_state?: string | null; workaround?: string | null; priority: string; task_id?: string | null;
  notes?: string | null; matched_rule?: string | null; vendor_resolved?: string | null; aliases?: string[];
  first_seen: string; last_seen: string; status_changed_at: string; resolved_at?: string | null; verified_at?: string | null;
  resolved_in_scan?: string | null; verified_in_scan?: string | null; cve_title?: string | null; cve_summary?: string | null; component_latest?: string | null;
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
  before_version?: string | null; after_version?: string | null; before_fix_ok: boolean; after_fix_ok: boolean;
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
export interface Bootstrap { status: Status; version: string; sources: SourceStatus[]; tools: ToolCapability[]; history: [string, number, number][] }

export interface ExposureProjectRow { project_id: string; name: string; source_type: string; critical: number; high: number; medium: number; low: number; open_total: number; components: number; last_scan_at?: string | null }
export interface TopRisk { finding_id: string; project_id: string; project_name: string; cve_id: string; title: string; component: string; severity: Severity; score?: number | null; epss?: number | null; kev: boolean; status: string; priority: number }
export interface Exposure {
  projects_total: number; components_total: number; affected_assets: number; critical_findings: number; high_findings: number; medium_findings: number; low_findings: number;
  open_findings: number; in_progress_findings: number; resolved_unverified: number; verified_findings: number; kev_findings: number; outdated_components: number;
  projects: ExposureProjectRow[]; top_risks: TopRisk[]; updated_at: string; scope_note: string;
}

export interface Explanation { headline: string; sentences: string[]; signals: [string, string][]; recommendation: string; risk_level: string }

export interface FindingDetail { finding: Finding; events: FindingEvent[]; evidence?: VerificationEvidence | null; cve?: Cve | null; explanation: Explanation; suggested_fix?: string | null }

export interface ScanProgress { step: string; detail: string; updated_at: string }
export interface ProjectDetail { project: Project; findings: Finding[]; runs: ScanRun[]; components: Component[]; scan_progress?: ScanProgress | null }
export interface ComponentDetail { component: Component; findings: Finding[]; depends_on: { id: string; name: string; version?: string | null }[]; required_by: { id: string; name: string; version?: string | null }[] }
export interface GraphNode { id: string; type: "project" | "component" | "cve"; data: Record<string, any> }
export interface GraphEdge { id: string; source: string; target: string; kind: string; data?: Record<string, any> }
export interface Graph { project_id: string; nodes: GraphNode[]; edges: GraphEdge[]; note: string }
export interface LogEntry { id: number; ts: string; level: string; message: string }
// POST /components/{id}/fix — apply gate: `applied`/`dry_run` tell whether
// lockfiles were actually edited (apply: true) or only proposed (preview).
export interface FixResult { version: string; updated_files: string[]; skipped: string[]; command: string; manual: boolean; dry_run: boolean; applied: boolean }
export type RemediationEventRow = [FindingEvent, string, string]
export interface TaskDetail extends RemediationTask { events?: FindingEvent[] }

// POST /findings/{id}/ai-advise — answer from the configured assistant; sent_to names where it went.
export interface AiAdvise { answer: string; sent_to: string }
