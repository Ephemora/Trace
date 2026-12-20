// Thin client for the loopback engine HTTP API. Optional update checks may use
// the separately configured manifest host documented in docs/SECURITY.md.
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
// Legacy browser key: consumed once and deleted, never written again.
const TOKEN_KEY = "ephemora.apiToken";
const PORT_KEY = "ephemora.apiPort";
export const MAX_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_API_RESPONSE_BYTES = 16 * 1024 * 1024;
export interface FileRequestOptions {
  signal?: AbortSignal;
  /** Primarily useful for bounded callers and tests; never raises the hard default. */
  maxBytes?: number;
}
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
  if (typeof window === "undefined") return memoryToken;
  // 1) desktop shell: token injected by the Tauri window initialization script
  const injected = window.__EPHEMORA_API_TOKEN__;
  if (typeof injected === "string" && injected) { memoryToken = injected; return injected; }
  // 2) CLI server: `trace serve` prints a URL with ?token=… — read once, remember for the tab.
  // Always remove the query credential, even when it equals the in-memory token.
  try {
    const url = new URL(window.location.href);
    const q = url.searchParams.get("token");
    if (q) {
      const changed = q !== memoryToken;
      if (changed) {
        memoryToken = q;
        resetAuthRequired();
        try { sessionStorage.setItem(TOKEN_KEY, q); } catch { /* private mode */ }
      }
      url.searchParams.delete("token");
      const clean = url.pathname + (url.search ? url.search : "") + url.hash;
      try { window.history?.replaceState(null, "", clean); } catch { /* restricted history */ }
      if (changed) tokenListener?.();
      return q;
    }
  } catch { /* invalid URL or restricted history */ }
  if (memoryToken) return memoryToken;
  try {
    const stored = sessionStorage.getItem(TOKEN_KEY);
    if (stored) { memoryToken = stored; return stored; }
  } catch { /* no storage */ }
  return null;
}

export function isShell(): boolean {
  return typeof window !== "undefined" && (!!window.__EPHEMORA_SHELL__ || !!window.__TAURI_INTERNALS__);
}

const API_HOST_ALLOWLIST: ReadonlySet<string> = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

function validApiPort(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 65535;
}

function validApiBase(base: URL): boolean {
  return base.protocol === "http:" && API_HOST_ALLOWLIST.has(base.hostname) && validApiPort(Number(base.port));
}

function apiBaseForPort(port: number): string {
  return `http://127.0.0.1:${port}`;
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
    url.searchParams.delete("api");
    url.searchParams.delete("port");
    const clean = url.pathname + (url.search ? url.search : "") + url.hash;
    try { window.history?.replaceState(null, "", clean); } catch { /* restricted history */ }
    if (raw === null || !/^\d+$/.test(raw)) return null;
    const port = Number(raw);
    if (!validApiPort(port)) return null;
    memoryPort = port;
    try { sessionStorage.setItem(PORT_KEY, String(port)); } catch { /* private mode */ }
    return port;
  } catch { /* invalid URL or storage */ }
  return null;
}

export function apiBase(): string {
  // The API is always constructed on the numeric loopback host. Only the port
  // is configurable, and every source must pass the same strict port check.
  if (typeof window !== "undefined") {
    const p = window.__EPHEMORA_API_PORT__;
    if (validApiPort(p)) return apiBaseForPort(p);
  }
  const fromUrl = apiPortFromUrl();
  if (fromUrl !== null) return apiBaseForPort(fromUrl);
  if (validApiPort(memoryPort)) return apiBaseForPort(memoryPort);
  try {
    const stored = sessionStorage.getItem(PORT_KEY);
    if (stored !== null && /^\d+$/.test(stored)) {
      const n = Number(stored);
      if (validApiPort(n)) { memoryPort = n; return apiBaseForPort(n); }
    }
  } catch { /* no storage */ }
  return apiBaseForPort(DEV_PORT);
}

function authHeaders(extra?: Record<string, string>): Record<string, string> | undefined {
  const t = apiToken();
  const h: Record<string, string> = { ...(extra ?? {}) };
  if (t) h[TOKEN_HEADER] = t;
  return Object.keys(h).length ? h : undefined;
}

function hasDotSegment(raw: string): boolean {
  const path = raw.split(/[?#]/, 1)[0];
  return path.split("/").some((segment) => {
    try {
      const decoded = decodeURIComponent(segment);
      return decoded === "." || decoded === "..";
    } catch {
      return true; // malformed percent-encoding is not safe to normalize
    }
  });
}

function assertApiTarget(target: URL, base: URL): URL {
  if (!validApiBase(base) || target.origin !== base.origin || (target.protocol !== "http:" && target.protocol !== "https:")) {
    throw new Error("Refusing an API URL outside the configured loopback origin");
  }
  if (target.username || target.password) throw new Error("Refusing an API URL with embedded credentials");
  if (target.pathname !== "/api" && !target.pathname.startsWith("/api/")) {
    throw new Error("Refusing a file URL outside /api");
  }
  // Downloads and API requests use the header exclusively. Do not forward a
  // legacy query credential even when a caller supplied one in the URL.
  for (const key of Array.from(target.searchParams.keys())) {
    if (key.toLowerCase() === "token") target.searchParams.delete(key);
  }
  return target;
}

function apiRequestUrl(path: string): string {
  if (hasDotSegment(path)) throw new Error("Refusing an API path with dot segments");
  const base = new URL(apiBase());
  return assertApiTarget(new URL(`/api${path}`, base), base).toString();
}

function apiFileUrl(raw: string): URL {
  if (hasDotSegment(raw)) throw new Error("Refusing a file URL with dot segments");
  const base = new URL(apiBase());
  try {
    return assertApiTarget(new URL(raw, base), base);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Refusing")) throw error;
    throw new Error("Invalid API file URL");
  }
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const url = apiRequestUrl(path);
  throwIfAborted(signal);
  const res = await fetch(url, {
    method,
    signal,
    redirect: "error",
    headers: authHeaders(body !== undefined ? { "Content-Type": "application/json" } : undefined),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const bytes = await readResponseBytes(res, MAX_API_RESPONSE_BYTES, signal);
  const text = new TextDecoder().decode(bytes);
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

  feed: (p: Record<string, unknown>, signal?: AbortSignal) => request<{ items: FeedItem[]; total: number }>("GET", `/feed${qs(p)}`, undefined, signal),
  feedStats: () => request<FeedStats>("GET", "/feed/stats"),
  feedItem: (id: string, signal?: AbortSignal) => request<{ item: FeedItem; cve: Cve | null }>("GET", `/feed/${encodeURIComponent(id)}`, undefined, signal),
  feedRead: (id: string, signal?: AbortSignal) => request<{ ok: boolean }>("POST", `/feed/${encodeURIComponent(id)}/read`, undefined, signal),
  feedReadAll: (cve_id?: string) => request<{ ok: boolean; updated: number }>("POST", `/feed/read-all${qs({ cve_id })}`),
  feedDelete: (id: string) => request<{ ok: boolean }>("DELETE", `/feed/${encodeURIComponent(id)}`),

  cveSearch: (q: string, limit = 20) => request<Cve[]>("GET", `/cves/search${qs({ q, limit })}`),
  cve: (id: string, signal?: AbortSignal) => request<Cve>("GET", `/cves/${encodeURIComponent(id)}`, undefined, signal),
  cveExplain: (id: string, signal?: AbortSignal) => request<Explanation>("GET", `/cves/${encodeURIComponent(id)}/explain`, undefined, signal),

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
  projectSbomUrl: (id: string, format: string) => apiRequestUrl(`/projects/${encodeURIComponent(id)}/sbom${qs({ format })}`),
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

  reportUrl: (scope: string, format: string, project_id?: string) => apiRequestUrl(`/reports/${encodeURIComponent(scope)}/${encodeURIComponent(format)}${qs({ project_id })}`),
  sbomUrl: (id: string, format: string) => apiRequestUrl(`/projects/${encodeURIComponent(id)}/sbom${qs({ format })}`),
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
  if (!invokeFn) await initShellBridge();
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
export const EXTERNAL_URL_ERROR_EVENT = "ephemora:external-url-error";

function externalUrlError(url: string): false {
  window.dispatchEvent(new CustomEvent(EXTERNAL_URL_ERROR_EVENT, { detail: url }));
  return false;
}

export async function openExternal(url: string): Promise<boolean> {
  if (!/^https?:\/\//i.test(url)) return externalUrlError(url);
  if (window.__TAURI_INTERNALS__) {
    try {
      const { openUrl } = await import("@tauri-apps/plugin-opener");
      await openUrl(url);
      return true;
    } catch { /* try the browser fallback below */ }
  }
  try {
    // With noopener some browsers intentionally return null even when the tab
    // opened, so a null return value must not be reported as a blocked popup.
    const opened = window.open(url, "_blank", "noopener,noreferrer");
    if (opened) opened.opener = null;
    return true;
  } catch { /* report one visible error below */ }
  return externalUrlError(url);
}
export async function onShellEvent<T>(name: string, cb: (payload: T) => void): Promise<() => void> {
  if (!window.__TAURI_INTERNALS__) return () => {};
  try {
    const { listen } = await import("@tauri-apps/api/event");
    const un = await listen<T>(name, (e) => cb(e.payload));
    return un;
  } catch { return () => {}; }
}

export type DownloadResult =
  | { status: "saved"; path: string; bytes: number }
  | { status: "cancelled" }
  | { status: "browser"; bytes: number };
export type PreviewResult =
  | { status: "opened"; path: string; bytes: number }
  | { status: "browser"; bytes: number };

interface NativeFileResult {
  cancelled?: boolean;
  path?: string;
  bytes?: number;
  opened?: boolean;
}

function normalizeFileOptions(options?: FileRequestOptions | AbortSignal): FileRequestOptions {
  if (!options) return {};
  // Accept a bare AbortSignal as a convenience for callers that already use
  // the request APIs' signal parameter.
  if (typeof (options as AbortSignal).aborted === "boolean" &&
      typeof (options as AbortSignal).addEventListener === "function") {
    return { signal: options as AbortSignal };
  }
  return options as FileRequestOptions;
}

function checkedMaxBytes(value: number | undefined, fallback: number): number {
  const requested = value ?? fallback;
  if (!Number.isSafeInteger(requested) || requested < 0) throw new Error("Invalid response byte limit");
  // A caller can lower the limit for a bounded operation, never raise it.
  return Math.min(requested, fallback);
}

function abortError(): Error {
  const error = new Error("The request was aborted");
  error.name = "AbortError";
  return error;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortError();
}

async function cancelReader(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
  try { await reader.cancel(); } catch { /* already closed */ }
}

/** Read a response without allowing an unbounded body to exhaust the UI. */
async function readResponseBytes(res: Response, maxBytes: number, signal?: AbortSignal): Promise<Uint8Array> {
  throwIfAborted(signal);
  const contentLength = res.headers?.get?.("content-length");
  if (contentLength && /^\d+$/.test(contentLength)) {
    const length = Number(contentLength);
    if (Number.isSafeInteger(length) && length > maxBytes) {
      try { await res.body?.cancel(); } catch { /* already closed */ }
      throw new Error(`Response exceeds the ${maxBytes} byte limit`);
    }
  }

  const body = res.body;
  if (body && typeof body.getReader === "function") {
    const reader = body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
    const chunks: Uint8Array[] = [];
    let total = 0;
    const onAbort = () => { void cancelReader(reader); };
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      while (true) {
        throwIfAborted(signal);
        const { done, value } = await reader.read();
        throwIfAborted(signal);
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await cancelReader(reader);
          throw new Error(`Response exceeds the ${maxBytes} byte limit`);
        }
        chunks.push(value);
      }
    } finally {
      signal?.removeEventListener("abort", onAbort);
      try { reader.releaseLock(); } catch { /* already released */ }
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return bytes;
  }

  // Small test mocks and older browsers may not expose a readable stream. Keep
  // compatibility, while still enforcing the cap on the buffered result.
  if (typeof res.arrayBuffer === "function") {
    const buffer = await res.arrayBuffer() as ArrayBuffer | Uint8Array;
    const bytes = buffer instanceof Uint8Array
      ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
      : new Uint8Array(buffer);
    if (bytes.byteLength > maxBytes) throw new Error(`Response exceeds the ${maxBytes} byte limit`);
    return bytes;
  }
  if (typeof res.text === "function") {
    const bytes = new TextEncoder().encode(await res.text());
    if (bytes.byteLength > maxBytes) throw new Error(`Response exceeds the ${maxBytes} byte limit`);
    return bytes;
  }
  if (typeof res.json === "function") {
    const bytes = new TextEncoder().encode(JSON.stringify(await res.json()));
    if (bytes.byteLength > maxBytes) throw new Error(`Response exceeds the ${maxBytes} byte limit`);
    return bytes;
  }
  throw new Error("Response body is not readable");
}

function blobFromBytes(bytes: Uint8Array, type: string): Blob {
  // Copy into a plain ArrayBuffer so this is a BlobPart under every supported
  // TypeScript DOM lib version (including SharedArrayBuffer-typed inputs).
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return new Blob([buffer], { type });
}

/** Fetch once with the engine credentials; native commands receive bytes, never a blob URL. */
async function fetchFile(rawUrl: string, options?: FileRequestOptions | AbortSignal): Promise<{ bytes: Uint8Array; blob: Blob }> {
  const opts = normalizeFileOptions(options);
  const maxBytes = checkedMaxBytes(opts.maxBytes, MAX_FILE_BYTES);
  // Validate before authHeaders(): no credential may be attached to an
  // unverified or off-origin target, even as a side effect of URL parsing.
  const target = apiFileUrl(rawUrl);
  throwIfAborted(opts.signal);
  const res = await fetch(target.toString(), {
    headers: authHeaders(),
    redirect: "error",
    signal: opts.signal,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const errorBytes = await readResponseBytes(res, MAX_API_RESPONSE_BYTES, opts.signal);
      const parsed = JSON.parse(new TextDecoder().decode(errorBytes)) as { error?: unknown };
      if (parsed && typeof parsed.error === "string") msg = parsed.error;
    } catch (error) {
      if (opts.signal?.aborted) throw error;
      // An invalid error payload still becomes the original HTTP error.
    }
    throw new ApiError(res.status, msg || `Request failed (${res.status})`);
  }
  const bytes = await readResponseBytes(res, maxBytes, opts.signal);
  const type = res.headers?.get?.("content-type") || "application/octet-stream";
  return { bytes, blob: blobFromBytes(bytes, type) };
}

function nativeData(bytes: Uint8Array): number[] {
  // JSON arrays are the stable Tauri representation for Rust Vec<u8>.
  return Array.from(bytes);
}

function checkNativeByteCount(result: NativeFileResult, expected: number): void {
  if (typeof result.bytes !== "number" || result.bytes !== expected) {
    throw new Error("Desktop shell returned an invalid file byte count");
  }
}

function startBrowserDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
  }
}

/** Download with a real native save confirmation, or start a browser download. */
export async function downloadUrl(
  url: string,
  filename = "export.bin",
  options?: FileRequestOptions | AbortSignal,
): Promise<DownloadResult> {
  const { bytes, blob } = await fetchFile(url, options);
  if (window.__TAURI_INTERNALS__) {
    const result = await shell<NativeFileResult>("shell_save_file", { filename, data: nativeData(bytes) });
    if (result?.cancelled === true) return { status: "cancelled" };
    if (result?.cancelled !== false || typeof result.path !== "string" || !result.path) {
      throw new Error("Desktop shell did not confirm the saved file");
    }
    checkNativeByteCount(result, bytes.byteLength);
    return { status: "saved", path: result.path, bytes: result.bytes! };
  }

  startBrowserDownload(blob, filename);
  return { status: "browser", bytes: bytes.byteLength };
}

function previewFilename(url: string, filename?: string): string {
  if (filename) return filename;
  try {
    const path = new URL(url, "http://localhost").pathname;
    if (/\/pdf\/?$/i.test(path)) return "report.pdf";
  } catch { /* use the safe default below */ }
  return "report.html";
}

function previewPath(url: string): string {
  try { return new URL(url, "http://localhost").pathname; } catch { return ""; }
}

function isHtmlPreview(blob: Blob, url: string, filename: string): boolean {
  return blob.type.toLowerCase().includes("html") ||
    /\.x?html?$/i.test(filename) || /\/html\/?$/i.test(previewPath(url));
}

function isPdfPreview(blob: Blob, url: string, filename: string): boolean {
  return blob.type.toLowerCase().includes("pdf") ||
    /\.pdf$/i.test(filename) || /\/pdf\/?$/i.test(previewPath(url));
}

function openBrowserBlob(blob: Blob): void {
  const objectUrl = URL.createObjectURL(blob);
  try {
    // PDF is handled by the browser's viewer, never by an HTML document. As
    // with openExternal, null can mean successful noopener rather than a block.
    const opened = window.open(objectUrl, "_blank", "noopener,noreferrer");
    if (opened) opened.opener = null;
  } finally {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
  }
}

/**
 * Open response-controlled HTML only inside an opaque-origin, script-disabled
 * iframe. The outer about:blank document contains static markup only; the
 * response is assigned to srcdoc as a property, never interpolated into it.
 */
function openSandboxedHtmlPreview(html: string, filename: string, bytes: Uint8Array): void {
  const opened = window.open("about:blank", "_blank");
  if (!opened) throw new Error("The browser blocked the report preview");
  try {
    opened.opener = null;
    const doc = opened.document;
    if (!doc || typeof doc.write !== "function" || typeof doc.querySelector !== "function") {
      opened.close();
      // If a browser denies access to the initial about:blank document, fail
      // closed to a download instead of opening an active HTML blob.
      startBrowserDownload(blobFromBytes(bytes, "application/octet-stream"), filename);
      return;
    }
    doc.open();
    doc.write("<!doctype html><html><head><meta charset=\"utf-8\"><title>Report preview</title></head><body style=\"margin:0\"><iframe sandbox style=\"border:0;width:100%;height:100vh\"></iframe></body></html>");
    doc.close();
    const frame = doc.querySelector("iframe") as HTMLIFrameElement | null;
    if (!frame) throw new Error("The browser could not create the sandboxed report preview");
    frame.setAttribute("sandbox", "");
    frame.title = filename;
    // The first policy is additive with any policy in the report. Scripts,
    // frames, remote resources and top-level navigation remain disabled by the
    // sandbox even if a report tries to bypass the resource policy.
    frame.srcdoc = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:\">" + html;
  } catch (error) {
    try { opened.close(); } catch { /* already closed */ }
    throw error;
  }
}

/** Open authenticated HTML/PDF bytes in a safe viewer or start a download. */
export async function openApiUrl(
  url: string,
  filename?: string,
  options?: FileRequestOptions | AbortSignal,
): Promise<PreviewResult> {
  const { bytes, blob } = await fetchFile(url, options);
  const name = previewFilename(url, filename);
  if (window.__TAURI_INTERNALS__) {
    const result = await shell<NativeFileResult>("shell_preview_file", { filename: name, data: nativeData(bytes) });
    if (result?.opened !== true || typeof result.path !== "string" || !result.path) {
      throw new Error("Desktop shell did not confirm the preview");
    }
    checkNativeByteCount(result, bytes.byteLength);
    return { status: "opened", path: result.path, bytes: result.bytes! };
  }

  if (isHtmlPreview(blob, url, name)) {
    openSandboxedHtmlPreview(new TextDecoder().decode(bytes), name, bytes);
  } else if (isPdfPreview(blob, url, name)) {
    const pdfBlob = blob.type === "application/pdf" ? blob : blobFromBytes(bytes, "application/pdf");
    openBrowserBlob(pdfBlob);
  } else {
    // Unknown/active formats are never rendered from a response-controlled
    // blob in the UI origin.
    startBrowserDownload(blobFromBytes(bytes, "application/octet-stream"), name);
  }
  return { status: "browser", bytes: bytes.byteLength };
}

/** EventSource cannot send custom headers: the token travels as a query parameter. */
export function sseUrl(): string {
  const t = apiToken();
  return `${apiRequestUrl("/events")}${t ? `?token=${encodeURIComponent(t)}` : ""}`;
}
