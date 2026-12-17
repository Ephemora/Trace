import { useEffect, useRef, useState } from "react";
import { ArrowUpCircle } from "lucide-react";
import { openExternal, requestJson, shellOrNull } from "../lib/api";
import { translate } from "../lib/i18n";
import { Button } from "./ui";

/**
 * Update manifest served by the update channel. Exact contract (for the web team):
 *   { "version": "0.2.0", "url": "https://…/download", "notes": "What's new (1-2 sentences)", "pub_date": "2026-12-20T10:00:00Z" }
 * A copy lives in docs/examples/updates-sample.json. Unknown extra fields are ignored; only
 * "version" is required (a missing "url" simply hides the download button).
 */
export interface UpdateManifest {
  version: string;
  url?: string;
  notes?: string;
  pub_date?: string;
}

/**
 * Default update source: the local engine proxies the manifest (GET /api/update-check
 * → setting `update_manifest_url`). The proxy exists because the desktop webview's
 * CSP only allows localhost connections — a direct https:// manifest URL would be
 * blocked inside the packaged shell. Any absolute https:// URL set in Settings is
 * fetched directly and only works where the CSP allows it (browser build).
 */
export const DEFAULT_UPDATE_URL = "/update-check";
/** localStorage key overriding the manifest URL (Settings → Updates). */
export const UPDATE_URL_KEY = "ephemora_update_url";
/** localStorage key for automatic checks: absent or "1" = on, "0" = off. */
export const UPDATE_AUTO_KEY = "ephemora_update_auto";
/** Window event fired after a manual "Check now" (Settings) so the notice updates without waiting for the next poll. */
export const UPDATE_CHECK_EVENT = "ephemora:update-check";

const POLL_MS = 6 * 60 * 60 * 1000; // 6h
const FETCH_TIMEOUT_MS = 10_000;

declare const __APP_VERSION__: string;

/** App version: Tauri shell (`shell_meta` → CARGO_PKG_VERSION) when available, else the Vite define from package.json, else a dev fallback. */
export async function getAppVersion(): Promise<string> {
  const meta = await shellOrNull<{ version?: unknown }>("shell_meta");
  if (meta && typeof meta.version === "string" && /^\d/.test(meta.version)) return meta.version;
  try {
    if (typeof __APP_VERSION__ !== "undefined" && __APP_VERSION__) return __APP_VERSION__;
  } catch { /* define not injected */ }
  return "0.0.0-dev";
}

/** Manifest URL: localStorage override (Settings → Updates), else the documented default. */
export function updateUrl(): string {
  try {
    const v = localStorage.getItem(UPDATE_URL_KEY);
    if (v && v.trim()) return v.trim();
  } catch { /* private mode */ }
  return DEFAULT_UPDATE_URL;
}

/** Whether the app checks for updates on its own (Settings switch; default on). */
export function autoChecksEnabled(): boolean {
  try { return localStorage.getItem(UPDATE_AUTO_KEY) !== "0"; } catch { return true; }
}

/** Small semver comparison, no dependency: true when candidate is a strictly newer x.y.z than current. */
export function isNewerVersion(candidate: string, current: string): boolean {
  const parse = (v: string): [number, number, number] | null => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)/i.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
  };
  const a = parse(candidate);
  const b = parse(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

function toManifest(raw: unknown): UpdateManifest | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (typeof o.version !== "string" || !/^\d/.test(o.version.trim())) return null;
  const m: UpdateManifest = { version: o.version.trim().replace(/^v/i, "") };
  if (typeof o.url === "string" && o.url.trim()) m.url = o.url.trim();
  if (typeof o.notes === "string") m.notes = o.notes;
  if (typeof o.pub_date === "string") m.pub_date = o.pub_date;
  return m;
}

/**
 * Silent update check: fetch the manifest and compare semver. Any failure — network
 * error, 404, invalid JSON, unparsable version — resolves to { state: "unavailable" };
 * it never throws and never logs, so a dead update channel stays invisible.
 */
export async function checkForUpdates(current: string): Promise<{ state: "update" | "current" | "unavailable"; manifest?: UpdateManifest }> {
  try {
    const ac = new AbortController();
    const timer = window.setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
    const url = updateUrl();
    // Engine-relative paths go through the authed api helper (token + base URL);
    // absolute URLs (Settings override) are fetched directly.
    const payload = url.startsWith("/")
      ? await requestJson<unknown>(url, ac.signal).catch(() => null)
      : await fetch(url, { cache: "no-store", signal: ac.signal }).then((res) => (res.ok ? res.json() : null)).catch(() => null);
    window.clearTimeout(timer);
    if (!payload) return { state: "unavailable" };
    const manifest = toManifest(payload);
    if (!manifest) return { state: "unavailable" };
    if (!isNewerVersion(manifest.version, current)) return { state: "current" };
    return { state: "update", manifest };
  } catch {
    return { state: "unavailable" };
  }
}

/**
 * Persistent "Update available" card, bottom-left — the mirrored corner of .toasts
 * (bottom/right in app.css). Shown when the update manifest advertises a version
 * newer than the running app. No dismiss by product decision: it stays visible until
 * the app is actually updated. Polls once on mount and then every 6h; within a session
 * it is shown once and kept (a mid-session newer version only refreshes the card).
 */
export function UpdateNotice() {
  // translate() (plain helper, module-level language mirror) instead of useI18n():
  // this component is mounted in main.tsx next to <App/>, OUTSIDE the I18nProvider —
  // the hook would throw and take the whole root down. The mirror still tracks the
  // active UI language, so the card reads the current language whenever it renders.
  const t = translate;
  const [manifest, setManifest] = useState<UpdateManifest | null>(null);
  const currentRef = useRef("0.0.0-dev");

  useEffect(() => {
    let alive = true;

    const apply = (m: UpdateManifest | null) => {
      if (!alive || !m) return;
      setManifest((prev) => (prev && prev.version === m.version ? prev : m));
    };

    const poll = async () => {
      if (!autoChecksEnabled()) return;
      const r = await checkForUpdates(currentRef.current);
      if (r.state === "update" && r.manifest) apply(r.manifest);
    };

    const onManualCheck = (e: Event) => {
      const detail = (e as CustomEvent<UpdateManifest | null>).detail;
      if (detail) apply(detail);
    };

    getAppVersion().then((v) => { if (alive) { currentRef.current = v; poll(); } });
    const id = window.setInterval(poll, POLL_MS);
    window.addEventListener(UPDATE_CHECK_EVENT, onManualCheck);
    return () => {
      alive = false;
      window.clearInterval(id);
      window.removeEventListener(UPDATE_CHECK_EVENT, onManualCheck);
    };
  }, []);

  if (!manifest) return null;
  const url = typeof manifest.url === "string" && manifest.url ? manifest.url : null;
  return (
    <div className="update-notice" role="dialog" aria-label={t("upd.available", { v: manifest.version })} aria-live="polite">
      <div className="update-notice-head">
        <ArrowUpCircle size={15} aria-hidden />
        <span>{t("upd.available", { v: manifest.version })}</span>
      </div>
      {manifest.notes ? <div className="update-notice-notes">{manifest.notes}</div> : null}
      {url ? (
        <div className="update-notice-foot">
          <Button variant="primary" size="sm" onClick={() => openExternal(url)}>{t("upd.download")}</Button>
        </div>
      ) : null}
    </div>
  );
}
