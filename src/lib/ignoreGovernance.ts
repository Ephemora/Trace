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
import { api } from "./api";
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

// ---------- VEX justification (K4 / Diana#7 UI part) ----------
//
// Optional CycloneDX 1.5 `analysis.justification` enum for an ignore decision.
// Values are the spec's justification enum (NOT free text — a free-text reason
// cannot be derived into an enum, see the S1 VEX export notes in sbom.rs).
// The field is sent ONLY when the user picks a value; the engine's IgnoreBody
// ignores unknown fields today (no deny_unknown_fields, core/src/api.rs:2303),
// so older engines safely drop it until the S1 backend accepts it.

/** CycloneDX 1.5 justification enum values, in dialog order. */
export const VEX_JUSTIFICATIONS = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_compiler",
  "protected_at_runtime",
  "protected_at_perimeter",
  "protected_by_mitigating_control",
] as const;
export type VexJustification = (typeof VEX_JUSTIFICATIONS)[number];

/** i18n label key for a justification value (justif.* group), null when unknown. */
export function justificationKey(v: string): MessageKey | null {
  return (VEX_JUSTIFICATIONS as readonly string[]).includes(v) ? (`justif.${v}` as MessageKey) : null;
}

/**
 * The only value that may go on the wire: a known enum value, trimmed.
 * Empty or unknown input becomes null — the field is then never sent.
 * Pure, unit-tested.
 */
export function normalizeJustification(v: string): VexJustification | null {
  const t = v.trim();
  return (VEX_JUSTIFICATIONS as readonly string[]).includes(t) ? (t as VexJustification) : null;
}

export interface IgnoreFormInput {
  reason: string;
  review_by: string;
  expires_at: string;
  /** CycloneDX VEX justification enum value, ""/absent = not chosen (never sent then). */
  justification?: string;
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
 *  dates become null (the backend stores NULL then). The VEX justification is
 *  sent ONLY when it is a known CycloneDX enum value — empty or unknown input
 *  becomes null and is never put on the wire. Pure, unit-tested. */
export function toIgnoreBody(input: IgnoreFormInput): { reason: string; review_by: string | null; expires_at: string | null; justification: string | null } {
  const opt = (v: string) => (v.trim() ? v.trim() : null);
  return { reason: input.reason.trim(), review_by: opt(input.review_by), expires_at: opt(input.expires_at), justification: normalizeJustification(input.justification ?? "") };
}

/**
 * Submits the ignore WITH its governance dates to POST /projects/{id}/ignore.
 *
 * Delegates to `api.projectIgnore` (api.ts), which carries the full governance
 * body (`vuln_id`, `reason`, `review_by`, `expires_at`) plus the optional CycloneDX
 * VEX `justification` (K4/Diana#7) — sent only when set. The engine's IgnoreBody
 * (core/src/api.rs) ignores unknown fields today (no deny_unknown_fields), so
 * older engines safely drop it until the S1 backend accepts it.
 */
export async function submitProjectIgnore(
  projectId: string,
  body: { vuln_id: string; reason: string; review_by?: string | null; expires_at?: string | null; justification?: string | null },
): Promise<{ ignored: number }> {
  return api.projectIgnore(projectId, body.vuln_id, body.reason, body.review_by, body.expires_at, body.justification);
}
