/**
 * Ignore governance for the finding detail (P3.25 / Welle-4 follow-up).
 *
 * The API field ships in parallel (Nadia-2): `GET /api/findings/{id}` will carry
 * `ignore: {reason, review_by, expires_at, ignored_at}` — or `null`, or (until that
 * change merges / from older engine builds) nothing at all. Everything here stays
 * graceful for `ignore === null` and `ignore === undefined`: the UI simply shows no
 * ignore row, whatever arrives first.
 *
 * Dates (review_by / expires_at are ISO YYYY-MM-DD, ignored_at a full timestamp) are
 * formatted by the existing helpers in ./format — the app language drives the locale,
 * exactly like every other date in the detail panel. No value is ever invented:
 * missing fields are skipped, an empty reason renders as the translated
 * "no reason recorded" note, and an object without any content yields null.
 */
import { shortDate } from "./format";
import type { MessageKey } from "./i18n";

/** The governance block stored with an ignored advisory (core `ignored_vulns`). */
export interface FindingIgnore {
  reason?: string | null;
  review_by?: string | null;
  expires_at?: string | null;
  ignored_at?: string | null;
}

/**
 * Read the `ignore` block off a finding-detail response without trusting its shape.
 *
 * Returns null when the field is absent (Nadia-2 not merged yet), null, not an
 * object, or an object without any usable content. String fields are trimmed;
 * empty/whitespace/non-string values become null. The field name is the one Nadia-2
 * committed to (`ignore` on the detail response root).
 */
export function findingIgnoreFrom(detail: unknown): FindingIgnore | null {
  const raw = (detail as { ignore?: unknown } | null | undefined)?.ignore;
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);
  const out: FindingIgnore = {
    reason: str(r.reason),
    review_by: str(r.review_by),
    expires_at: str(r.expires_at),
    ignored_at: str(r.ignored_at),
  };
  return out.reason || out.review_by || out.expires_at || out.ignored_at ? out : null;
}

/**
 * The "Review by … · Expires …" line under the ignore reason — only the parts the
 * record actually carries, empty string when it carries neither (no em-dash filler).
 * `t` is the live translator so the labels follow the app language like every other
 * detail-panel text.
 */
export function ignoreGovernanceText(t: (k: MessageKey, vars?: Record<string, string | number>) => string, ignore: FindingIgnore): string {
  const parts: string[] = [];
  if (ignore.review_by) parts.push(t("find.ignore.reviewBy", { t: shortDate(ignore.review_by) }));
  if (ignore.expires_at) parts.push(t("find.ignore.expires", { t: shortDate(ignore.expires_at) }));
  return parts.join(" · ");
}
