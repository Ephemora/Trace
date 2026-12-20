import type { MessageKey } from "./i18n";
import { getCurrentLang, translate } from "./i18n";
import type { Severity } from "./types";

/** Locale for absolute dates follows the app language (UX-18), not the OS locale. */
function localeTag(): string {
  const lang = getCurrentLang();
  return lang === "de" ? "de-DE" : lang === "ja" ? "ja-JP" : "en-US";
}

/**
 * Bilingual relative time.
 *
 * How it reads the language: this is a plain (non-hook) helper, so it cannot use
 * React context. It calls `translate()` from ./i18n, which resolves against a
 * module-level language mirror that the I18nProvider keeps in sync on every
 * render (see i18n.tsx: `currentLang`). So the output follows the UI language
 * wherever this helper runs — EN is the fallback for every missing key, and the
 * EN output is byte-identical to the pre-i18n implementation.
 */
export function relativeTime(iso?: string | null, now = Date.now()): string {
  if (!iso) return translate("rt.never");
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const diff = Math.round((now - t) / 1000);
  const future = diff < 0;
  const s = Math.abs(diff);
  const fmt = (key: MessageKey, n: number) => translate(key, { n, s: n === 1 ? "" : "s" });
  let out: string;
  if (s < 45) return future ? translate("rt.inAMoment") : translate("rt.justNow");
  else if (s < 3600) out = fmt("rt.min", Math.max(1, Math.round(s / 60)));
  else if (s < 86400) out = fmt("rt.hour", Math.round(s / 3600));
  else if (s < 86400 * 30) out = fmt("rt.day", Math.round(s / 86400));
  else out = fmt("rt.month", Math.round(s / (86400 * 30)));
  return future ? translate("rt.future", { t: out }) : translate("rt.ago", { t: out });
}

export function absTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(localeTag(), { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function shortDate(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(localeTag(), { month: "short", day: "numeric", year: "numeric" });
}

export function dayStamp(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  if (sameDay) return `${translate("dt.today")} ${d.toLocaleTimeString(localeTag(), { hour: "2-digit", minute: "2-digit" })}`;
  return d.toLocaleDateString(localeTag(), { month: "short", day: "numeric" }) + " " + d.toLocaleTimeString(localeTag(), { hour: "2-digit", minute: "2-digit" });
}

export const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "unknown"];
export const SEV_LABEL: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unknown" };

export function sev(s?: string | null): Severity {
  const x = (s ?? "").toLowerCase();
  if (x === "critical" || x === "high" || x === "medium" || x === "low") return x;
  return "unknown";
}

export function sevFromScore(score?: number | null): Severity {
  if (score == null) return "unknown";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "unknown";
}

export function pct(n?: number | null, digits = 1): string {
  if (n == null) return "—";
  return `${(n * 100).toFixed(digits)}%`;
}

export function num(n?: number | null): string {
  if (n == null) return "—";
  if (Math.abs(n) >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (Math.abs(n) >= 1e4) return `${(n / 1e3).toFixed(1)}k`;
  return String(n);
}

export function bytes(mb?: number | null): string {
  if (mb == null) return "—";
  if (mb < 1) return `${Math.round(mb * 1024)} KB`;
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(mb < 10 ? 1 : 0)} MB`;
}

export function duration(ms?: number | null): string {
  if (ms == null) return "—";
  if (ms < 1000) return translate("dur.ms", { n: ms });
  const raw = ms / 1000;
  // Round FIRST, then split: rounding the remainder alone produced "1m 60s"
  // (119.7 s → m=1, round(59.7)=60). Rounding the total keeps seconds < 60 and
  // also turns "60 s" into "1m 0s" at the minute boundary (Yuki#5).
  const s = Math.round(raw);
  if (s < 60) return translate("dur.sec", { n: raw.toFixed(raw < 10 ? 1 : 0) });
  const m = Math.floor(s / 60);
  // Wave 6 (Yuki#3): language-bound units — JA "1分19秒" instead of "1m 19s".
  // EN output stays byte-identical to the pre-i18n implementation.
  return translate("dur.minSec", { m, s: s - m * 60 });
}

export function uptime(sec?: number | null): string {
  if (sec == null) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return translate("dur.daysHours", { d, h });
  if (h > 0) return translate("dur.hoursMinutes", { h, m });
  return translate("dur.minutes", { m });
}

export function trunc(s: string | null | undefined, n: number): string {
  if (!s) return "";
  return s.length <= n ? s : s.slice(0, n - 1).trimEnd() + "…";
}

export function pluralize(n: number, one: string, many = one + "s"): string {
  return `${n} ${n === 1 ? one : many}`;
}

export const EVENT_LABEL: Record<string, string> = {
  cve: "New vulnerability", kev: "CISA KEV", epss: "EPSS update", exploit: "Exploit intelligence",
  osv: "Open source advisory", ghsa_sync: "Advisory update", ghsa_alert: "Security alert",
  nvd_keyword: "NVD keyword", patch_update: "Patch update", advisory: "Advisory", vendor: "Vendor",
  scan: "Scan", status: "Status", kev_due: "KEV due date",
};

export const EVENT_ORDER = ["cve", "advisory", "ghsa_alert", "ghsa_sync", "osv", "kev", "epss", "exploit", "nvd_keyword", "patch_update", "kev_due", "scan", "status", "vendor", "advisory_other"];

export const STATUS_LABEL: Record<string, string> = {
  open: "Open", in_progress: "In progress", resolved: "Resolved", verified: "Verified", ignored: "Ignored",
};

export const PRIORITY_LABEL: Record<string, string> = { none: "None", low: "Low", medium: "Medium", high: "High", urgent: "Urgent" };

/**
 * Translated shared labels. Plain (non-hook) helpers like relativeTime: they
 * read the language via `translate()` from ./i18n (module-level mirror kept in
 * sync by the I18nProvider), with the legacy EN maps as fallback.
 */
function trLabel(prefix: string, s: string | null | undefined, fallback: Record<string, string>): string {
  if (!s) return "—";
  const key = `${prefix}${s}` as MessageKey;
  const out = translate(key);
  return out === key ? (fallback[s] ?? s) : out;
}

export function statusLabel(s?: string | null): string {
  return trLabel("st.", s, STATUS_LABEL);
}

/** Tooltip line for a finding status ("Open — a scanner still reports this vulnerability"). */
export function statusTitle(s?: string | null): string {
  if (!s) return "";
  const key = `st.${s}Title` as MessageKey;
  const out = translate(key);
  return out === key ? "" : out;
}

export function taskStatusLabel(s?: string | null): string {
  if (!s) return "—";
  const key = `stt.${s}` as MessageKey;
  const out = translate(key);
  return out === key ? s : out;
}

export function priorityLabel(s?: string | null): string {
  return trLabel("pr.", s, PRIORITY_LABEL);
}

const EVENT_TRANSLATION_KEYS = {
  new_cve: "feed.kindNewCve",
  cve_update: "feed.kindCveUpdate",
  vendor_advisory: "feed.kindVendorAdvisory",
  patch: "feed.kindPatch",
  patch_update: "feed.kindPatch",
} as const;

export function eventLabel(k?: string | null): string {
  if (!k) return "—";
  const feedKey = EVENT_TRANSLATION_KEYS[k as keyof typeof EVENT_TRANSLATION_KEYS];
  if (feedKey) {
    const translated = translate(feedKey);
    if (translated !== feedKey) return translated;
  }
  const key = `ev.${k}` as MessageKey;
  const out = translate(key);
  return out === key ? (EVENT_LABEL[k] ?? k) : out;
}

export function ecosystemLabel(eco: string): string {
  const m: Record<string, string> = { npm: "npm", pypi: "PyPI", cargo: "Cargo", go: "Go", maven: "Maven", nuget: "NuGet", gem: "RubyGems", rubygems: "RubyGems", composer: "Composer", apk: "OS (apk)", deb: "OS (deb)", rpm: "OS (rpm)", alpm: "OS (arch)", oci: "Container", "github-actions": "GitHub Actions", swift: "Swift", cocoapods: "CocoaPods", conda: "Conda", golang: "Go", generic: "Generic" };
  return m[eco.toLowerCase()] ?? eco;
}

export function cls(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

/**
 * ExplainBox signals (core/src/exposure.rs `explain`): the backend composes
 * [label, value] pairs as English strings. The UI cannot recompose the sentences
 * (they aggregate ALL projects of a CVE — that data is not in the UI payload),
 * but the fixed vocabulary of the signal block can be translated here:
 * known labels and values map to cd.* keys; numbers, dates, version lists and
 * project names pass through raw; anything unrecognized stays raw (honest
 * fallback — never guess at composed text).
 */
const SIGNAL_KEYS: Record<string, MessageKey> = {
  "Known exploit": "cd.sigExploit",
  "Affected assets": "cd.sigAssets",
  "Fix": "cd.sigFix",
};

const SIGNAL_VALUES: Record<string, MessageKey> = {
  "listed": "cd.listed",
  "none identified": "cd.valNoExploit",
  "public reporting": "cd.valPublicReporting",
  "none": "cd.valNone",
  "verified remediated": "cd.valVerifiedRemediated",
  "ignored (accepted risk)": "cd.valIgnoredAccepted",
  "not available": "cd.valNotAvailable",
};

/** Translate a backend signal label ("Known exploit" → localized); unknown labels pass through. */
export function signalKey(k: string): string {
  const key = SIGNAL_KEYS[k];
  return key ? translate(key) : k;
}

/** Translate a backend signal value; unrecognized/composed strings pass through raw. */
export function signalValue(v: string): string {
  const key = SIGNAL_VALUES[v];
  if (key) return translate(key);
  // CVSS signal: "9.8 (Critical)" — translate only the severity word in parentheses.
  const cvss = v.match(/^([\d.]+) \((Critical|High|Medium|Low|Unknown)\)$/);
  if (cvss) return `${cvss[1]} (${translate(`sev.${cvss[2].toLowerCase()}` as MessageKey)})`;
  // Affected-assets signal: "3 finding(s) in proj-a, proj-b".
  const findings = v.match(/^(\d+) finding\(s\) in (.+)$/);
  if (findings) return translate("cd.valFindingsIn", { n: findings[1], projects: findings[2] });
  return v;
}

export function scoreClass(score?: number | null): string {
  if (score == null) return "sc-unknown";
  if (score >= 9) return "sc-critical";
  if (score >= 7) return "sc-high";
  if (score >= 4) return "sc-medium";
  if (score > 0) return "sc-low";
  return "sc-unknown";
}
