/**
 * Sync-result rendering (K8, S5) — pure logic.
 *
 * Analysis (verified in core): `EngineTimer.last_result` is a PRE-COMPOSED
 * database string, not structured data — each source formats its own detail
 * in Rust (core/src/sources/*.rs, core/src/engine.rs). The honest frontend
 * step is pattern recognition: the known engine formats below are parsed and
 * re-rendered through i18n templates (notif.*). Anything unmatched passes
 * through untouched. Sending structured fields instead is a backend
 * follow-up, not something the UI can invent.
 */
import type { MessageKey } from "./i18n";

export type SyncTranslate = (k: MessageKey, vars?: Record<string, string | number>) => string;

export interface ParsedSyncResult {
  key: MessageKey;
  vars: Record<string, string | number>;
  /** Raw engine detail appended after the translated counts (e.g. NVD "partial: …"). */
  suffix?: string;
}

interface Pattern {
  re: RegExp;
  key: MessageKey;
  vars: (m: RegExpExecArray) => Record<string, string | number>;
  suffixGroup?: number;
}

/** Engine formats, verified in core/src/sources/{nvd,nvd_keyword,osv,github_advisories,cisa_kev,epss,exploit_intel,patch_updates}.rs and core/src/engine.rs. */
const PATTERNS: Pattern[] = [
  {
    re: /^(\d+) CVEs seen, (\d+) new feed items \((\d+) after dedup\)(?: · partial: (.+))?$/,
    key: "notif.syncNvd",
    vars: (m) => ({ n: Number(m[1]), m: Number(m[2]), k: Number(m[3]) }),
    suffixGroup: 4,
  },
  {
    re: /^(\d+) vendor-tagged advisories seen, (\d+) feed items$/,
    key: "notif.syncNvdKeyword",
    vars: (m) => ({ n: Number(m[1]), m: Number(m[2]) }),
  },
  {
    re: /^(\d+) advisories checked against (\d+) packages, (\d+) new items$/,
    key: "notif.syncOsv",
    vars: (m) => ({ n: Number(m[1]), p: Number(m[2]), m: Number(m[3]) }),
  },
  {
    re: /^(\d+) advisories scanned, (\d+) new items$/,
    key: "notif.syncGhsa",
    vars: (m) => ({ n: Number(m[1]), m: Number(m[2]) }),
  },
  {
    re: /^KEV catalogue (.+) \((\d+) entries\), (\d+) new KEV announcements$/,
    key: "notif.syncKev",
    vars: (m) => ({ v: m[1], n: Number(m[2]), m: Number(m[3]) }),
  },
  { re: /^No known CVEs yet$/, key: "notif.syncEpssEmpty", vars: () => ({}) },
  {
    re: /^(\d+) local CVEs scored from the daily dump, (\d+) EPSS change events$/,
    key: "notif.syncEpss",
    vars: (m) => ({ n: Number(m[1]), m: Number(m[2]) }),
  },
  {
    re: /^(\d+) records checked, (\d+) exploit signals$/,
    key: "notif.syncExploit",
    vars: (m) => ({ n: Number(m[1]), m: Number(m[2]) }),
  },
  {
    re: /^(\d+) components checked, (\d+) new releases for vulnerable components$/,
    key: "notif.syncPatch",
    vars: (m) => ({ n: Number(m[1]), m: Number(m[2]) }),
  },
  {
    re: /^(\d+) components checked$/,
    key: "notif.syncOutdated",
    vars: (m) => ({ n: Number(m[1]) }),
  },
  {
    re: /^(\d+) old feed items removed$/,
    key: "notif.syncRetention",
    vars: (m) => ({ n: Number(m[1]) }),
  },
];

/** Recognize a known engine last_result string; null when it matches no known format. */
export function parseSyncResult(raw: string): ParsedSyncResult | null {
  for (const p of PATTERNS) {
    const m = p.re.exec(raw);
    if (!m) continue;
    const suffix = p.suffixGroup && m[p.suffixGroup] ? m[p.suffixGroup] : undefined;
    return { key: p.key, vars: p.vars(m), suffix };
  }
  return null;
}

/**
 * Render a timer's last_result through i18n when it matches a known engine
 * format; otherwise return the raw string untouched (unknown future formats,
 * "ok"/"failed" scan markers, error text).
 */
export function renderSyncResult(raw: string, t: SyncTranslate): string {
  const p = parseSyncResult(raw);
  if (!p) return raw;
  const out = t(p.key, p.vars);
  return p.suffix ? `${out} · ${p.suffix}` : out;
}
