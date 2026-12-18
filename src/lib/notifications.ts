/**
 * Notification rendering (K2, S5) — pure logic.
 *
 * Analysis (verified against core/src/scan.rs, core/src/feed.rs and
 * src/lib/types.ts): notification rows carry ONLY pre-composed database
 * strings — `title` and `body` are formatted in Rust, there are NO structured
 * fields (no separate project name, counts, component, version or scanner).
 * The honest frontend step is therefore pattern recognition: the known
 * engine formats below are parsed and re-rendered through i18n templates
 * (notif.*). Anything that does not match a known pattern is passed through
 * untouched. Sending structured fields instead is a backend follow-up
 * (core notifications table / API), not something the UI can invent.
 */
import type { MessageKey } from "./i18n";
import type { Notification } from "./types";

export type NotifTranslate = (k: MessageKey, vars?: Record<string, string | number>) => string;

const SEV_KEYS: Record<string, MessageKey> = {
  critical: "sev.critical",
  high: "sev.high",
  medium: "sev.medium",
  low: "sev.low",
  unknown: "sev.unknown",
};

// ---------- pattern recognizers for the engine's pre-composed strings ----------
// Formats verified in core/src/scan.rs (finish_run + asset-hit insert).

/** "Scan finished · {project}" / "Scan incomplete · {project}" (kind "scan"). */
export function parseScanTitle(title: string): { status: "finished" | "incomplete"; name: string } | null {
  const m = /^(Scan finished|Scan incomplete) · (.+)$/.exec(title);
  if (!m) return null;
  return { status: m[1] === "Scan finished" ? "finished" : "incomplete", name: m[2] };
}

export interface ScanStats { c: number; f: number; n: number; r: number; v: number }

/** "{c} components · {f} findings ({n} new, {r} resolved, {v} verified)" (kind "scan" body). */
export function parseScanStats(body: string): ScanStats | null {
  const m = /^(\d+) components · (\d+) findings \((\d+) new, (\d+) resolved, (\d+) verified\)$/.exec(body);
  if (!m) return null;
  return { c: Number(m[1]), f: Number(m[2]), n: Number(m[3]), r: Number(m[4]), v: Number(m[5]) };
}

/** "{n} engine(s) degraded: {list}" (degraded-scan body, kind "scan"). */
export function parseDegraded(body: string): { n: string; list: string } | null {
  const m = /^(\d+) engine\(s\) degraded: (.+)$/.exec(body);
  return m ? { n: m[1], list: m[2] } : null;
}

export interface AssetHit { id: string; sev: string; project: string }

/** "{id} — {sev} in {project}" (asset-hit title, kind asset_hit / asset_critical). */
export function parseAssetHitTitle(title: string): AssetHit | null {
  const m = /^(.+) — (critical|high|medium|low|unknown) in (.+)$/.exec(title);
  return m ? { id: m[1], sev: m[2], project: m[3] } : null;
}

/** "Affects {component} · found by {engine}" (asset-hit body). */
export function parseAffectsBody(body: string): { comp: string; engine: string } | null {
  const m = /^Affects (.+) · found by (.+)$/.exec(body);
  return m ? { comp: m[1], engine: m[2] } : null;
}

// ---------- rendering ----------

export interface RenderedNotification { title: string; body: string }

/**
 * Render a notification's title/body through i18n templates when its stored
 * strings match a known engine pattern; otherwise pass the raw strings
 * through unchanged (external feed titles, unknown future formats).
 */
export function renderNotification(
  n: Pick<Notification, "kind" | "title" | "body">,
  t: NotifTranslate,
): RenderedNotification {
  let title = n.title;
  let body = n.body;
  if (n.kind === "scan") {
    const st = parseScanTitle(title);
    if (st) {
      title = st.status === "finished"
        ? t("notif.scanFinished", { name: st.name })
        : t("notif.scanIncomplete", { name: st.name });
    }
    const stats = parseScanStats(body);
    if (stats) {
      body = t("notif.scanStats", { c: stats.c, f: stats.f, n: stats.n, r: stats.r, v: stats.v });
    } else {
      const deg = parseDegraded(body);
      if (deg) body = t("notif.scanDegraded", deg);
    }
  } else if (n.kind === "asset_hit" || n.kind === "asset_critical") {
    const hit = parseAssetHitTitle(title);
    if (hit) {
      title = t("notif.assetHitTitle", { id: hit.id, sev: sevLabel(hit.sev, t), project: hit.project });
    }
    const aff = parseAffectsBody(body);
    if (aff) body = t("notif.affectsFoundBy", aff);
  }
  return { title, body };
}

function sevLabel(sev: string, t: NotifTranslate): string {
  const key = SEV_KEYS[sev];
  return key ? t(key) : sev;
}

/**
 * Notification-kind label for the tray meta line (replaces Shell.tsx
 * kindLabel; adds the previously raw "scan" kind).
 */
export function notifKindLabel(kind: string, t: NotifTranslate): string {
  if (kind === "asset_critical") return t("top.kindAssetCritical");
  if (kind === "asset_hit") return t("top.trayKindAssetHit");
  if (kind === "watchlist") return t("top.kindWatchlist");
  if (kind === "scan") return t("notif.kindScan");
  return kind;
}
