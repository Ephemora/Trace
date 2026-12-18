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
import { ApiError, apiBase, apiToken } from "./api";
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

// ---------- Ignore dialog (UX finding F2) ----------
//
// The old one-click "Ignore" only flipped the status. The governance endpoint
// POST /api/projects/{id}/ignore (core api.rs `IgnoreBody`) additionally stores a
// reason and the optional review/expiry dates in `ignored_vulns` and writes an
// audit event. The dialog below collects exactly that; validation mirrors the
// backend rules so a bad submission never reaches the wire.

export interface IgnoreFormInput {
  reason: string;
  review_by: string;
  expires_at: string;
}

export type IgnoreFormErrors = Partial<Record<"reason" | "review_by" | "expires_at", "required" | "date" | "future">>;

/**
 * Validates the ignore form (pure, unit-tested). Rules mirror the backend
 * (`validate_ignore_date` in core api.rs): dates must be real ISO calendar dates
 * (YYYY-MM-DD), and `expires_at` must lie in the future — an expiry today or in
 * the past is rejected there with a 400. Unlike the backend, the reason is
 * REQUIRED here: a governance record without a reason is exactly the UX finding
 * this dialog fixes.
 *
 * `today` is compared in UTC (the backend uses `Utc::now().date_naive()`), so the
 * result does not depend on the viewer's timezone.
 */
export function validateIgnoreInput(input: IgnoreFormInput, today: Date = new Date()): IgnoreFormErrors {
  const errors: IgnoreFormErrors = {};
  if (!input.reason.trim()) errors.reason = "required";
  const checkDate = (v: string): "date" | null => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return "date";
    const d = new Date(`${v}T00:00:00Z`);
    if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== v) return "date"; // impossible calendar date
    return null;
  };
  const reviewBy = input.review_by.trim();
  if (reviewBy) {
    const e = checkDate(reviewBy);
    if (e) errors.review_by = e;
  }
  const expiresAt = input.expires_at.trim();
  if (expiresAt) {
    const e = checkDate(expiresAt);
    if (e) errors.expires_at = e;
    else {
      const expiry = Date.parse(`${expiresAt}T00:00:00Z`);
      const todayUtc = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate());
      if (expiry <= todayUtc) errors.expires_at = "future";
    }
  }
  return errors;
}

/** Normalizes the form into the endpoint body: trimmed reason, empty optional
 *  dates become null (the backend stores NULL then). Pure, unit-tested. */
export function toIgnoreBody(input: IgnoreFormInput): { reason: string; review_by: string | null; expires_at: string | null } {
  const opt = (v: string) => (v.trim() ? v.trim() : null);
  return { reason: input.reason.trim(), review_by: opt(input.review_by), expires_at: opt(input.expires_at) };
}

/**
 * Submits the ignore WITH its governance dates to POST /projects/{id}/ignore.
 *
 * Why not `api.projectIgnore`: that client function (api.ts, owned by another
 * fixer) only carries `{vuln_id, reason}` — it cannot send `review_by` /
 * `expires_at`, and api.ts is not part of this change's file claims. This wrapper
 * mirrors the thin client's conventions exactly (same base URL, same token
 * header, same `error` shape, same ApiError) and is the dialog's ONLY submit
 * path — there is no parallel status-only ignore anymore.
 *
 * Follow-up for the api.ts owner: fold the governance body into
 * `api.projectIgnore` and replace this wrapper with a delegating call.
 */
export async function submitProjectIgnore(
  projectId: string,
  body: { vuln_id: string; reason: string; review_by?: string | null; expires_at?: string | null },
): Promise<{ ignored: number }> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const token = apiToken();
  if (token) headers["X-Ephemora-Token"] = token;
  const res = await fetch(`${apiBase()}/api/projects/${projectId}/ignore`, { method: "POST", headers, body: JSON.stringify(body) });
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const msg = data && typeof data === "object" && "error" in data ? String(data.error) : typeof data === "string" && data ? data : res.statusText;
    throw new ApiError(res.status, msg || `Request failed (${res.status})`);
  }
  return data as { ignored: number };
}
