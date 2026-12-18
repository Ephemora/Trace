// Thin client for the local engine HTTP API (never leaves 127.0.0.1).
import type {
  AiAdvise, Bootstrap, ComponentDetail, Component, Cve, Exposure, Explanation, FeedItem, FeedStats, Finding, FindingDetail,
  FixResult, Graph, LogEntry, Notification, Project, ProjectDetail, RemediationTask, ScanRun, SourceStatus, Status,
  ToolCapability, Watchlist, ProjectDetail as PD,
} from "./types";

declare global {
  interface Window {
    __EPHEMORA_API_PORT__?: number;
    __EPHEMORA_SHELL__?: boolean;
    __TAURI_INTERNALS__?: unknown;
  }
}

const DEV_PORT = 47820;
const TOKEN_HEADER = "X-Ephemora-Token";
const TOKEN_KEY = "ephemora.apiToken";
const PORT_KEY = "ephemora.apiPort";
let memoryToken: string | null = null;
let memoryPort: number | null = null;
let tokenListener: (() => void) | null = null;
/** Set when the server answered 401 without a token: the UI then shows a hint instead of empty pages. */
let authRequired = false;
export function authRequiredHint(): boolean { return authRequired; }
/** Lena#3/Diana#11: set when the engine's origin gate answered 403 (body kept for the
 *  UI's own "origin not allowed" message — the server names the allowed origins there).
 *  Cleared by any successful response. */
let originRejectedMsg: string | null = null;
export function originRejectedMessage(): string | null { return originRejectedMsg; }
/** A fresh token arrived (?token=… URL or desktop shell): clear the 401 latch so polling and the SSE stream resume. */
export function resetAuthRequired() { authRequired = false; }

declare global {
  interface Window {
    __EPHEMORA_API_TOKEN__?: string;
  }
}

/** Registered by the store so a token change (desktop shell startup) re-runs queries. */
export function onTokenChange(cb: () => void) { tokenListener = cb; }

export function apiToken(): string | null {
  if (memoryToken) return memoryToken;
  if (typeof window === "undefined") return null;
  // 1) desktop shell: token injected by the Tauri window initialization script
  const injected = window.__EPHEMORA_API_TOKEN__;
  if (typeof injected === "string" && injected) { memoryToken = injected; return injected; }
  // 2) CLI server: `trace serve` prints a URL with ?token=… — read once, remember for the tab
  try {
    const url = new URL(window.location.href);
    const q = url.searchParams.get("token");
    if (q && q !== memoryToken) {
      memoryToken = q;
      resetAuthRequired();
      try { sessionStorage.setItem(TOKEN_KEY, q); } catch { /* private mode */ }
      url.searchParams.delete("token");
      const clean = url.pathname + (url.search ? url.search : "") + url.hash;
      window.history.replaceState(null, "", clean);
      tokenListener?.();
      return q;
    }
    if (q) return q;
    const stored = sessionStorage.getItem(TOKEN_KEY);
    if (stored) { memoryToken = stored; return stored; }
  } catch { /* no storage */ }
  return null;
}

export function isShell(): boolean {
  return typeof window !== "undefined" && (!!window.__EPHEMORA_SHELL__ || !!window.__TAURI_INTERNALS__);
}

/**
 * Browser mode: read the engine port from the URL once (?api=<port> or ?port=<port>,
 * e.g. when dev.sh runs the API with API_PORT != 47820). A valid value is persisted
 * in sessionStorage under "ephemora.apiPort" (survives reloads within the tab) and
 * the parameter is then stripped from the address bar via history.replaceState —
 * the same pattern as ?token= in apiToken(). Returns the port, or null when none
 * (valid) was given. `?api=` wins when both parameters are present.
 */
function apiPortFromUrl(): number | null {
  if (typeof window === "undefined") return null;
  try {
    const url = new URL(window.location.href);
    const raw = url.searchParams.get("api") ?? url.searchParams.get("port");
    if (raw === null) return null;
    const n = Number(raw);
    const port = Number.isInteger(n) && n > 0 && n <= 65535 ? n : null;
    if (port !== null) {
      memoryPort = port;
      try { sessionStorage.setItem(PORT_KEY, String(port)); } catch { /* private mode */ }
    }
    url.searchParams.delete("api");
    url.searchParams.delete("port");
    const clean = url.pathname + (url.search ? url.search : "") + url.hash;
    window.history.replaceState(null, "", clean);
    return port;
  } catch { /* no storage */ }
  return null;
}

export function apiBase(): string {
  // 1) desktop shell: port injected by the Tauri window initialization script
  const p = window.__EPHEMORA_API_PORT__;
  if (typeof p === "number" && p > 0) return `http://127.0.0.1:${p}`;
  // 2) browser: ?api=<port> / ?port=<port> from the URL, remembered per tab afterwards
  const fromUrl = apiPortFromUrl();
  if (fromUrl !== null) return `http://127.0.0.1:${fromUrl}`;
  if (memoryPort !== null) return `http://127.0.0.1:${memoryPort}`;
  try {
    const stored = sessionStorage.getItem(PORT_KEY);
    const n = stored === null ? NaN : Number(stored);
    if (Number.isInteger(n) && n > 0 && n <= 65535) { memoryPort = n; return `http://127.0.0.1:${n}`; }
  } catch { /* no storage */ }
  // 3) fallback: default dev port
  return `http://127.0.0.1:${DEV_PORT}`;
}

function authHeaders(extra?: Record<string, string>): Record<string, string> | undefined {
  const t = apiToken();
  const h: Record<string, string> = { ...(extra ?? {}) };
  if (t) h[TOKEN_HEADER] = t;
  return Object.keys(h).length ? h : undefined;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`${apiBase()}/api${path}`, {
    method,
    signal,
    headers: authHeaders(body !== undefined ? { "Content-Type": "application/json" } : undefined),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    if (res.status === 401) authRequired = true;
    if (res.status === 403) originRejectedMsg = data && typeof data === "object" && "error" in data ? String(data.error) : (typeof data === "string" && data ? data : null);
    const msg = data && typeof data === "object" && "error" in data ? String(data.error) : (typeof data === "string" && data ? data : res.statusText);
    throw new ApiError(res.status, msg || `Request failed (${res.status})`);
  }
  originRejectedMsg = null;
  return data as T;
}

/** GET helper for component-level fetches that need the auth token and engine base
 *  URL (e.g. the update-manifest proxy at /update-check). `path` is API-relative. */
export async function requestJson<T = unknown>(path: string, signal?: AbortSignal): Promise<T> {
  return request<T>("GET", path, undefined, signal);
}

function qs(params: Record<string, unknown>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

/** Prompt presets accepted by POST /findings/{id}/ai-advise. */
export type AiPrompt = "impact" | "plan" | "ticket";

/** Response of POST /ai/test — a short probe of the configured (or given) AI model server. */
export interface AiTestResult {
  ok: boolean;
  /** Model ids the server advertises (empty when it could not be reached). */
  models: string[];
  /** The base URL the engine actually tested. */
  base_url: string;
  latency_ms: number;
  /** Whether the configured model is among the server's advertised models (null = unknown). */
  model_known: boolean | null;
  /** Human-readable error when ok is false (safe to show 1:1). */
  error: string | null;
}

/** Response of POST /engine/check — the honest result of a manual "check now". */
export interface CheckNowResult {
  /** Engine paused — nothing was checked. */
  paused: boolean;
  checked: { id: string; name: string; ok: boolean; new_items: number; affected_assets: number; error: string | null; duration_ms: number; detail: string }[];
  /** Enabled sources that were not due yet: next automatic check in `minutes`. */
  not_due: { id: string; name: string; minutes: number }[];
  /** Sources already syncing when the check started. */
  skipped_running: string[];
  /** Sources exceeding the wait budget — still running in the background. */
  timed_out: string[];
  total_new: number;
  total_affected: number;
  waited_ms: number;
}

/** One row of GET /audit. Finding fields are null for event types that do not
 *  reference a finding; the UI must not render those values as "null" or "undefined". */
export interface AuditItem {
  ts: string;
  action: string;
  actor: string;
  cve_id: string | null;
  component: string | null;
  version: string | null;
  severity: string | null;
  detail: string | null;
  project_id: string;
  project_name: string;
}

export interface AuditResponse {
  items: AuditItem[];
  total: number;
}

export interface AuditQuery {
  project?: string;
  limit?: number;
  offset?: number;
}

export const api = {
  base: apiBase,
  status: () => request<Status>("GET", "/status"),
  bootstrap: () => request<Bootstrap>("GET", "/bootstrap"),
  exposure: () => request<Exposure>("GET", "/exposure"),
  tools: () => request<ToolCapability[]>("GET", "/tools"),
  log: (limit = 200) => request<LogEntry[]>("GET", `/log${qs({ limit })}`),
  settingsGet: () => request<Record<string, unknown>>("GET", "/settings"),
  /** S4/Sandra#1: the global `auto_scans` gate for scheduled scans (Settings →
   *  "Automatic rescans"). Strict read (=== true), like the engine's
   *  setting_bool_strict: a stray string value never opens the gate, default off
   *  (core/src/engine.rs). Assets.tsx fetches it once per project-page mount. */
  autoScansGate: () => request<Record<string, unknown>>("GET", "/settings").then((s) => s.auto_scans === true),
  settingsPatch: (patch: Record<string, unknown>) => request<Record<string, unknown>>("PATCH", "/settings", patch),
  tick: () => request<{ ok: boolean }>("POST", "/engine/tick"),
  /** Manual "check now": synchronous bounded check of due feed sources with the real result. */
  checkNow: () => request<CheckNowResult>("POST", "/engine/check"),

  /** Chronological audit trail; `project` is the project id, `offset` is zero-based. */
  audit: (p: AuditQuery = {}, signal?: AbortSignal) => request<AuditResponse>("GET", `/audit${qs({ project: p.project, limit: p.limit, offset: p.offset })}`, undefined, signal),

  feed: (p: Record<string, unknown>) => request<{ items: FeedItem[]; total: number }>("GET", `/feed${qs(p)}`),
  feedStats: () => request<FeedStats>("GET", "/feed/stats"),
  feedItem: (id: string) => request<{ item: FeedItem; cve: Cve | null }>("GET", `/feed/${encodeURIComponent(id)}`),
  feedRead: (id: string) => request<{ ok: boolean }>("POST", `/feed/${encodeURIComponent(id)}/read`),
  feedReadAll: (cve_id?: string) => request<{ ok: boolean; updated: number }>("POST", `/feed/read-all${qs({ cve_id })}`),
  feedDelete: (id: string) => request<{ ok: boolean }>("DELETE", `/feed/${encodeURIComponent(id)}`),

  cveSearch: (q: string, limit = 20) => request<Cve[]>("GET", `/cves/search${qs({ q, limit })}`),
  cve: (id: string) => request<Cve>("GET", `/cves/${encodeURIComponent(id)}`),
  cveExplain: (id: string) => request<Explanation>("GET", `/cves/${encodeURIComponent(id)}/explain`),

  notifications: (unread = false, limit = 200) => request<Notification[]>("GET", `/notifications${qs({ unread, limit })}`),
  notificationRead: (id: number) => request<{ ok: boolean }>("POST", `/notifications/${id}/read`),
  notificationUnread: (id: number) => request<{ ok: boolean }>("POST", `/notifications/${id}/unread`),
  notificationDelete: (id: number) => request<{ ok: boolean }>("DELETE", `/notifications/${id}`),
  notificationsReadAll: () => request<{ ok: boolean }>("POST", "/notifications/read-all"),

  watchlists: () => request<Watchlist[]>("GET", "/watchlists"),
  watchlistCreate: (name: string, description?: string) => request<Watchlist>("POST", "/watchlists", { name, description }),
  watchlistDelete: (id: string) => request<{ ok: boolean }>("DELETE", `/watchlists/${id}`),
  watchlistAdd: (id: string, kind: string, value: string, label?: string) => request<Watchlist>("POST", `/watchlists/${id}/items`, { kind, value, label }),
  watchItemDelete: (id: string) => request<{ ok: boolean }>("DELETE", `/watch-items/${id}`),
  watchlistFeed: (id: string) => request<{ watchlist: Watchlist; items: FeedItem[] }>("GET", `/watchlists/${id}`),

  projects: () => request<Project[]>("GET", "/projects"),
  project: (id: string) => request<PD>("GET", `/projects/${id}`),
  projectCreate: (body: { name: string; source_type: string; source_uri?: string; local_path?: string; description?: string; tags?: string[]; scan?: boolean }) => request<Project>("POST", "/projects", body),
  projectUpdate: (id: string, body: Record<string, unknown>) => request<{ ok: boolean }>("PATCH", `/projects/${id}`, body),
  projectDelete: (id: string) => request<{ ok: boolean }>("DELETE", `/projects/${id}`),
  projectScan: (id: string) => request<{ started: boolean }>("POST", `/projects/${id}/scan`),
  projectSchedule: (id: string, enabled: boolean, interval_minutes: number) => request<{ ok: boolean }>("PUT", `/projects/${id}/schedule`, { enabled, interval_minutes }),
  projectGraph: (id: string) => request<Graph>("GET", `/projects/${id}/graph`),
  projectSbomUrl: (id: string, format: string) => `${apiBase()}/api/projects/${id}/sbom?format=${format}`,
  // S5 (K4/Diana#7): optional CycloneDX VEX justification — sent ONLY when set;
  // the engine's IgnoreBody (core/src/api.rs) ignores unknown fields today
  // (no deny_unknown_fields), so older engines safely drop it until S1 lands.
  projectIgnore: (id: string, vuln_id: string, reason?: string, review_by?: string | null, expires_at?: string | null, justification?: string | null) => request<{ ignored: number }>("POST", `/projects/${id}/ignore`, { vuln_id, reason, review_by, expires_at, ...(justification ? { justification } : {}) }),
  projectVerification: (id: string) => request<{ items: { finding: Finding; evidence: VerificationEvidence | null }[] }>("GET", `/projects/${id}/verification`),

  components: (p: Record<string, unknown>) => request<{ items: Component[]; total: number }>("GET", `/components${qs(p)}`),
  component: (id: string) => request<ComponentDetail>("GET", `/components/${id}`),
  /** POST /components/{id}/fix. Apply gate (security): `apply: true` is the only
   *  way lockfiles get edited — without it the endpoint answers with a preview
   *  (files that would change, command, manual hints) and writes nothing. */
  componentFix: (id: string, body: { version?: string; apply?: boolean }) => request<FixResult>("POST", `/components/${id}/fix`, body),

  findings: (p: Record<string, unknown>) => request<Finding[]>("GET", `/findings${qs(p)}`),
  finding: (id: string) => request<FindingDetail>("GET", `/findings/${id}`),
  findingUpdate: (id: string, patch: Record<string, unknown>) => request<Finding>("PATCH", `/findings/${id}`, patch),
  findingComment: (id: string, text: string) => request<{ ok: boolean }>("POST", `/findings/${id}/comment`, { text }),
  findingVerify: (id: string) => request<{ verified: boolean; finding?: Finding; evidence?: unknown; run?: ScanRun; note?: string }>("POST", `/findings/${id}/verify`),
  /** Markdown briefing of this finding for pasting into an external AI assistant (plain text, no type needed). */
  aiPack: async (id: string) => (await request<{ pack: string }>("GET", `/findings/${id}/aipack`)).pack,
  /** Manual one-shot AI request: prompt is one of impact | plan | ticket, optional free-form extra context. */
  aiAdvise: (id: string, prompt: AiPrompt, text?: string) => request<AiAdvise>("POST", `/findings/${id}/ai-advise`, { prompt, text }),
  /** Probe an AI model server: POST /ai/test. Empty fields are omitted, so the engine
   *  tests the stored base URL/model; the API key sent as Bearer is ONLY the one
   *  passed here in the body — the stored ai_api_key is never used by this endpoint.
   *  Needs no ai_enabled; without it only https targets and plain-http loopback are allowed. */
  aiTest: (input?: { base_url?: string; model?: string; api_key?: string }) => {
    const body: Record<string, string> = {};
    if (input?.base_url?.trim()) body.base_url = input.base_url.trim();
    if (input?.model?.trim()) body.model = input.model.trim();
    if (input?.api_key?.trim()) body.api_key = input.api_key.trim();
    return request<AiTestResult>("POST", "/ai/test", body);
  },
  remediationEvents: (limit = 80) => request<import("./types").RemediationEventRow[]>("GET", `/remediation-events${qs({ limit })}`),

  tasks: () => request<RemediationTask[]>("GET", "/tasks"),
  taskCreate: (body: { title: string; description?: string; owner?: string; due_date?: string; priority?: string; finding_ids: string[] }) => request<RemediationTask>("POST", "/tasks", body),
  taskDetail: (id: string) => request<import("./types").RemediationTask>("GET", `/tasks/${id}`),
  taskUpdate: (id: string, patch: Record<string, unknown>) => request<{ ok: boolean }>("PATCH", `/tasks/${id}`, patch),
  taskDelete: (id: string) => request<{ ok: boolean }>("DELETE", `/tasks/${id}`),

  scans: (project_id?: string) => request<ScanRun[]>("GET", `/scans${qs({ project_id })}`),
  scan: (id: string) => request<ScanRun>("GET", `/scans/${id}`),
  scanCancel: () => request<{ ok: boolean }>("POST", "/scans/cancel"),

  sources: () => request<SourceStatus[]>("GET", "/sources"),
  sourceUpdate: (id: string, patch: { enabled?: boolean; interval_minutes?: number }) => request<{ ok: boolean }>("PATCH", `/sources/${id}`, patch),
  sourceSync: (id: string) => request<{ started: boolean }>("POST", `/sources/${id}/sync`),
  sourcesSyncAll: () => request<{ started: boolean }>("POST", "/sources/sync-all"),

  reportUrl: (scope: string, format: string, project_id?: string) => `${apiBase()}/api/reports/${scope}/${format}${qs({ project_id })}`,
  sbomUrl: (id: string, format: string) => `${apiBase()}/api/projects/${id}/sbom${qs({ format })}`,
};

type VerificationEvidence = import("./types").VerificationEvidence;
interface FindingEventLike { id: number; finding_id: string; action: string; detail?: string | null; actor: string; created_at: string }

// ---------- desktop shell bridge (Tauri) ----------
type InvokeFn = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
let invokeFn: InvokeFn | null = null;
export async function initShellBridge() {
  if (!window.__TAURI_INTERNALS__) return;
  try {
    const mod = await import("@tauri-apps/api/core");
    invokeFn = mod.invoke as unknown as InvokeFn;
  } catch { /* plain browser */ }
}
export async function shell<T = any>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!invokeFn) throw new Error("Desktop shell is not available");
  return invokeFn<T>(cmd, args);
}
export async function shellOrNull<T = any>(cmd: string, args?: Record<string, unknown>): Promise<T | null> {
  try { return await shell<T>(cmd, args); } catch { return null; }
}
export async function pickPath(opts: { directory?: boolean; title?: string; filters?: { name: string; extensions: string[] }[] }): Promise<string | null> {
  try {
    const dialog = await import("@tauri-apps/plugin-dialog");
    const r = await dialog.open({ directory: opts.directory ?? false, multiple: false, title: opts.title, filters: opts.filters });
    return typeof r === "string" ? r : null;
  } catch { return null; }
}
export async function openExternal(url: string) {
  if (!/^https?:\/\//i.test(url)) return;
  if (window.__TAURI_INTERNALS__) {
    try { const { openUrl } = await import("@tauri-apps/plugin-opener"); await openUrl(url); return; } catch { /* fall through */ }
  }
  window.open(url, "_blank", "noopener,noreferrer");
}
export async function onShellEvent<T>(name: string, cb: (payload: T) => void): Promise<() => void> {
  if (!window.__TAURI_INTERNALS__) return () => {};
  try {
    const { listen } = await import("@tauri-apps/api/event");
    const un = await listen<T>(name, (e) => cb(e.payload));
    return un;
  } catch { return () => {}; }
}
/** Fetch a binary/text resource with the session token and save it via a blob link (browser) or the OS opener (desktop shell). */
export async function downloadUrl(url: string, filename?: string) {
  const res = await fetch(url, { headers: authHeaders() });
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.error ?? msg; } catch { /* not json */ }
    throw new ApiError(res.status, msg || `Request failed (${res.status})`);
  }
  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  if (window.__TAURI_INTERNALS__) { openExternal(objectUrl); }
  else {
    const a = document.createElement("a");
    a.href = objectUrl; a.download = filename ?? ""; a.rel = "noopener";
    document.body.appendChild(a); a.click(); a.remove();
  }
  setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
}

/** Open an authenticated API URL in a new tab (used for HTML/PDF report previews in the browser). */
export function openApiUrl(url: string) {
  if (window.__TAURI_INTERNALS__) { openExternal(url); return; }
  fetch(url, { headers: authHeaders() }).then(async (res) => {
    if (!res.ok) return;
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    window.open(objectUrl, "_blank", "noopener,noreferrer");
    setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
  }).catch(() => {});
}

/** EventSource cannot send custom headers: the token travels as a query parameter. */
export function sseUrl(): string {
  const t = apiToken();
  return `${apiBase()}/api/events${t ? `?token=${encodeURIComponent(t)}` : ""}`;
}
