import { useEffect, useRef, useState } from "react";
import { ArrowUpCircle, X } from "lucide-react";
import { openExternal, requestJson, shellOrNull } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { useStore } from "../lib/store";
import { Button } from "./ui";
import { RELEASE_CHANNEL } from "../lib/product";
import { isSameUpdateHost, isValidUpdateManifestUrl } from "../lib/updateUrl";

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

export interface UpdateCheckResult {
  state: "update" | "current" | "unavailable";
  manifest?: UpdateManifest;
}

/**
 * Default update source: the local engine proxies the manifest (GET /api/update-check
 * → setting `update_manifest_url`). The proxy exists because the desktop webview's
 * CSP only allows localhost connections. The frontend never fetches an absolute
 * manifest URL directly: Settings writes the DB setting and the authenticated
 * backend proxy enforces HTTPS, redirect and download-host policy.
 */
export const DEFAULT_UPDATE_URL = "/update-check";
/** @deprecated Legacy localStorage key; ignored in favor of the backend DB setting. */
export const UPDATE_URL_KEY = "ephemora_update_url";
/** localStorage key for automatic checks: absent or "1" = on, "0" = off. */
export const UPDATE_AUTO_KEY = "ephemora_update_auto";
/** Window event fired after a manual "Check now" (Settings) so the notice updates without waiting for the next poll. */
export const UPDATE_CHECK_EVENT = "ephemora:update-check";
/** Local-only suppression state for the update card. */
export const UPDATE_DISMISS_VERSION_KEY = "ephemora_update_dismissed_version";
export const UPDATE_SNOOZE_UNTIL_KEY = "ephemora_update_snooze_until";
export const UPDATE_AUTO_EVENT = "ephemora:update-auto-changed";
const SNOOZE_MS = 24 * 60 * 60 * 1000;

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

/** @deprecated The manifest location belongs to the backend DB setting, not localStorage. */
export function updateUrl(): string {
  return DEFAULT_UPDATE_URL;
}

/** Whether the app checks for updates on its own (Settings switch; default on). */
export function autoChecksEnabled(): boolean {
  try { return localStorage.getItem(UPDATE_AUTO_KEY) !== "0"; } catch { return true; }
}

function storageGet(key: string): string | null {
  try { return localStorage.getItem(key); } catch { return null; }
}

function storageSet(key: string, value: string | null): boolean {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
    return true;
  } catch { return false; }
}

function noticeSuppressed(version: string): boolean {
  if (storageGet(UPDATE_DISMISS_VERSION_KEY) === version) return true;
  const until = Number(storageGet(UPDATE_SNOOZE_UNTIL_KEY) ?? 0);
  return Number.isFinite(until) && until > Date.now();
}

type ParsedVersion = {
  core: [number, number, number];
  prerelease: string[] | null;
};

function parseVersion(value: string): ParsedVersion | null {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/i.exec(value.trim());
  if (!match) return null;
  return {
    core: [Number(match[1]), Number(match[2]), Number(match[3])],
    prerelease: match[4] ? match[4].split(".") : null,
  };
}

function comparePrerelease(a: string[] | null, b: string[] | null): number {
  if (a === null || b === null) {
    if (a === b) return 0;
    return a === null ? 1 : -1;
  }
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    if (i >= a.length) return -1;
    if (i >= b.length) return 1;
    if (a[i] === b[i]) continue;
    const aNumeric = /^\d+$/.test(a[i]);
    const bNumeric = /^\d+$/.test(b[i]);
    if (aNumeric && bNumeric) return Number(a[i]) < Number(b[i]) ? -1 : 1;
    if (aNumeric !== bNumeric) return aNumeric ? -1 : 1;
    return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

/** Semantic-version comparison, including prerelease identifiers and ignored build metadata. */
export function isNewerVersion(candidate: string, current: string): boolean {
  const a = parseVersion(candidate);
  const b = parseVersion(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) {
    if (a.core[i] !== b.core[i]) return a.core[i] > b.core[i];
  }
  return comparePrerelease(a.prerelease, b.prerelease) > 0;
}

function toManifest(raw: unknown, sourceUrl: string): UpdateManifest | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (typeof o.version !== "string" || !/^\d/.test(o.version.trim())) return null;
  const m: UpdateManifest = { version: o.version.trim().replace(/^v/i, "") };
  if ("url" in o) {
    if (typeof o.url !== "string" || !o.url.trim() || !isSameUpdateHost(o.url, sourceUrl)) return null;
    m.url = o.url.trim();
  }
  if (typeof o.notes === "string") m.notes = o.notes;
  if (typeof o.pub_date === "string") m.pub_date = o.pub_date;
  return m;
}

/**
 * Silent update check: fetch the manifest and compare semver. Any failure — network
 * error, 404, invalid JSON, unparsable version — resolves to { state: "unavailable" };
 * it never throws and never logs, so a dead update channel stays invisible.
 */
export async function checkForUpdates(current: string): Promise<UpdateCheckResult> {
  const ac = new AbortController();
  const timer = window.setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  try {
    // Read the same DB setting used by the backend proxy. This also lets the
    // frontend verify the manifest download host before showing an update card.
    const settings = await requestJson<Record<string, unknown>>("/settings", ac.signal);
    const sourceUrl = typeof settings.update_manifest_url === "string" ? settings.update_manifest_url.trim() : "";
    if (!isValidUpdateManifestUrl(sourceUrl)) return { state: "unavailable" };
    const payload = await requestJson<unknown>(DEFAULT_UPDATE_URL, ac.signal).catch(() => null);
    if (!payload) return { state: "unavailable" };
    const manifest = toManifest(payload, sourceUrl);
    if (!manifest) return { state: "unavailable" };
    if (!isNewerVersion(manifest.version, current)) return { state: "current" };
    return { state: "update", manifest };
  } catch {
    return { state: "unavailable" };
  } finally {
    window.clearTimeout(timer);
  }
}

/** Only an actual newer manifest produces a card; every other result clears it. */
export function manifestForUpdateResult(result: UpdateCheckResult): UpdateManifest | null {
  return result.state === "update" && result.manifest ? result.manifest : null;
}

/** Persistent, language-aware update card with explicit suppression controls. */
export function UpdateNotice() {
  const { t } = useI18n();
  const { toast } = useStore();
  const [manifest, setManifest] = useState<UpdateManifest | null>(null);
  const currentRef = useRef("0.0.0-dev");

  useEffect(() => {
    let alive = true;
    let generation = 0;
    const apply = (m: UpdateManifest | null, force = false) => {
      if (!alive) return;
      if (!m) { setManifest(null); return; }
      if (!force && noticeSuppressed(m.version)) { setManifest(null); return; }
      setManifest((prev) => (prev && prev.version === m.version ? prev : m));
    };
    const poll = async () => {
      const currentGeneration = ++generation;
      if (!autoChecksEnabled()) { if (alive) setManifest(null); return; }
      const r = await checkForUpdates(currentRef.current);
      if (!alive || currentGeneration !== generation) return;
      const next = manifestForUpdateResult(r);
      if (next) apply(next);
      else setManifest(null);
    };
    const onManualCheck = (e: Event) => {
      const detail = (e as CustomEvent<UpdateCheckResult | null>).detail;
      generation += 1;
      if (!alive) return;
      const next = detail ? manifestForUpdateResult(detail) : null;
      if (!next) {
        setManifest(null);
        return;
      }
      apply(next, true);
    };
    getAppVersion().then((v) => { if (alive) { currentRef.current = v; void poll(); } });
    const id = window.setInterval(() => { void poll(); }, POLL_MS);
    window.addEventListener(UPDATE_CHECK_EVENT, onManualCheck);
    return () => {
      alive = false;
      generation += 1;
      window.clearInterval(id);
      window.removeEventListener(UPDATE_CHECK_EVENT, onManualCheck);
    };
  }, [toast]);

  if (!manifest) return null;
  const url = typeof manifest.url === "string" && manifest.url ? manifest.url : null;
  const suppress = (kind: "dismiss" | "snooze" | "disable") => {
    let ok = true;
    if (kind === "dismiss" || kind === "disable") ok = storageSet(UPDATE_DISMISS_VERSION_KEY, manifest.version) && ok;
    if (kind === "snooze") ok = storageSet(UPDATE_SNOOZE_UNTIL_KEY, String(Date.now() + SNOOZE_MS)) && ok;
    if (kind === "disable") {
      ok = storageSet(UPDATE_AUTO_KEY, "0") && ok;
      window.dispatchEvent(new Event(UPDATE_AUTO_EVENT));
    }
    if (!ok) { toast(t("set.up.storageError"), "error"); return; }
    setManifest(null);
  };
  return (
    <div className="update-notice" role="dialog" aria-label={t("upd.available", { v: manifest.version })} aria-live="polite">
      <div className="update-notice-head">
        <ArrowUpCircle size={15} aria-hidden />
        <span>{t("upd.available", { v: manifest.version })}</span>
        <span className="grow" />
        <button type="button" className="icon-btn" aria-label={t("upd.dismiss")} title={t("upd.dismiss")} onClick={() => suppress("dismiss")}><X size={14} /></button>
      </div>
      {manifest.notes ? <div className="update-notice-notes">{manifest.notes}</div> : null}
      <div className="update-notice-foot row gap-6 wrap">
        <Button variant="ghost" size="sm" onClick={() => suppress("snooze")}>{t("upd.later")}</Button>
        <Button variant="ghost" size="sm" onClick={() => suppress("disable")}>{t("upd.disable")}</Button>
        {url ? <Button variant="primary" size="sm" onClick={() => openExternal(url)}>{t("upd.download")} · {RELEASE_CHANNEL}</Button> : null}
      </div>
    </div>
  );
}
