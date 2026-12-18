/**
 * Finding-count helpers shared by the Assets cards, the project stat strip and
 * anywhere a severity breakdown must add up to the open-findings total.
 *
 * Why this exists (B3-UI): the backend reports `open_findings` (all open/in-progress
 * findings, whatever their severity) next to per-severity counts that only cover
 * critical/high/medium/low (core/src/projects.rs:140-144). RUSTSEC findings carry
 * severity "unknown" with no score, so they land in `open_findings` but in none of
 * the four named buckets — summing the four named buckets silently hides them.
 */
import type { Finding } from "./types";

/**
 * Number of open/in-progress findings whose severity is "unknown".
 *
 * Derived from existing project fields only — no backend change. The five
 * inputs come from disjoint SQL predicates (all findings counted by
 * `open_findings` are classified into exactly one severity), so the subtraction
 * is exact; the clamp at 0 is purely defensive against a counter drift.
 */
export function unknownOpenCount(
  openFindings: number,
  criticalFindings: number,
  highFindings: number,
  mediumFindings: number,
  lowFindings: number,
): number {
  const named = criticalFindings + highFindings + mediumFindings + lowFindings;
  return Math.max(0, openFindings - named);
}

/** Total open findings across all five severities (the named four + unknown). */
export function totalOpenFindings(
  openFindings: number,
  criticalFindings: number,
  highFindings: number,
  mediumFindings: number,
  lowFindings: number,
): number {
  return criticalFindings + highFindings + mediumFindings + lowFindings + unknownOpenCount(openFindings, criticalFindings, highFindings, mediumFindings, lowFindings);
}

/**
 * The three counting bases of the findings UI (P3.21/S12), derived from
 * existing API fields only — never invented:
 *
 * - `open`     = `project.open_findings` / `exposure.open_findings` — findings with
 *                status open OR in_progress, whatever their severity (including
 *                "unknown"-severity findings; core/src/exposure.rs:83). This is the
 *                number behind the project cards ("35 open") and the default
 *                open list on the Findings page.
 * - `awaiting` = `project.resolved_findings` / `exposure.resolved_unverified` —
 *                findings with status resolved: a scan saw the vulnerability gone,
 *                a rescan has not verified it yet (core/src/exposure.rs, same value
 *                the "Awaiting verification" button already shows). Same number as
 *                the project cards' old "{n} resolved" line.
 * - `total`    = open + awaiting — what the project page's Findings tab counter
 *                shows (Assets.tsx: `count: open.length + resolvedPending.length`).
 *
 * One vocabulary for all three numbers: "open", "awaiting verification",
 * "total" — see the `find.bases*` i18n keys.
 *
 * (Type alias, not interface: a type-alias object type carries an implicit index
 * signature, so it can be passed to `t(key, vars)` directly.)
 */
export type FindingsCountBases = {
  open: number;
  awaiting: number;
  total: number;
};

export function findingsCountBases(openFindings: number, resolvedFindings: number): FindingsCountBases {
  const open = Math.max(0, openFindings);
  const awaiting = Math.max(0, resolvedFindings);
  return { open, awaiting, total: open + awaiting };
}

/**
 * Display-only priority suggestion (Petra#1/Marcus#2): when a finding carries NO
 * stored priority, the priority column may still show a clearly labelled
 * "suggested" chip derived from existing signals. It never writes a priority,
 * never pretends one is stored, and is NOT fed into filter or sort — the
 * priority filter keys on `f.priority` only (Findings.tsx).
 *
 * - KEV + (EPSS ≥ 50 % or CVSS score ≥ 9) → "urgent"
 * - KEV or CVSS score ≥ 7 → "high"
 * - otherwise no suggestion
 * Missing/non-finite scores and EPSS count as absent (no invented precision).
 */
export type SuggestedPriority = "urgent" | "high";

/** The fields `suggestedPriority` needs — findings carry all of them. */
export interface SuggestableFinding {
  kev: boolean;
  score?: number | null;
  epss?: number | null;
}

export function suggestedPriority(f: SuggestableFinding): SuggestedPriority | null {
  const score = typeof f.score === "number" && Number.isFinite(f.score) ? f.score : null;
  const epss = typeof f.epss === "number" && Number.isFinite(f.epss) ? f.epss : null;
  if (f.kev && ((epss != null && epss >= 0.5) || (score != null && score >= 9))) return "urgent";
  if (f.kev || (score != null && score >= 7)) return "high";
  return null;
}

/**
 * True when a fix version is available for this finding — the same condition the
 * findings table renders as a green "→ version" (Fix column): at least one entry
 * in `fix_versions` that is non-empty and not the "*" wildcard (a bare "*" means
 * "some fix exists upstream, no pinned version known"). `fix_state` ("fixed" /
 * "not-fixed" / "no-fix") is only the display fallback for the no-version case,
 * so the filter keys on the versions themselves — exactly what the user sees.
 */
export function hasFixAvailable(f: Pick<Finding, "fix_versions">): boolean {
  return f.fix_versions.some((v) => v !== "" && v !== "*");
}

/** Sort modes of the Findings list (P2.12). Absent = the historical default order. */
export type FindingsSort = "epss" | "score";

/** The fields `sortFindings` needs — findings carry all of them. */
export interface SortableFinding {
  id: string;
  severity: string;
  score?: number | null;
  epss?: number | null;
  kev: boolean;
}

function severityRank(s: string): number {
  return s === "critical" ? 4 : s === "high" ? 3 : s === "medium" ? 2 : s === "low" ? 1 : 0;
}

/** Unknown (null/non-finite) scores and EPSS rank as 0 — bottom of a desc sort, same as the old `?? 0`. */
function numOr0(n: number | null | undefined): number {
  return typeof n === "number" && Number.isFinite(n) ? n : 0;
}

/**
 * Deterministic client-side sort of finding rows (P2.12). Returns a new array;
 * the input is not mutated. Ties always break on `id`, so the order is stable
 * across re-renders and identical payloads regardless of the engine's row order.
 *
 * - default: severity desc → score desc → KEV first → id (the previous in-page
 *   order, kept byte-compatible for the existing views)
 * - "epss":  EPSS desc → severity desc → score desc → KEV first → id
 * - "score": score desc → severity desc → EPSS desc → KEV first → id
 */
export function sortFindings<T extends SortableFinding>(rows: readonly T[], sort?: FindingsSort): T[] {
  const out = rows.slice();
  out.sort((a, b) => {
    if (sort === "epss") {
      const d = numOr0(b.epss) - numOr0(a.epss);
      if (d) return d;
    }
    if (sort === "score") {
      const d = numOr0(b.score) - numOr0(a.score);
      if (d) return d;
    }
    const dSev = severityRank(b.severity) - severityRank(a.severity);
    if (dSev) return dSev;
    const dScore = numOr0(b.score) - numOr0(a.score);
    if (dScore) return dScore;
    if (sort === "score") {
      const d = numOr0(b.epss) - numOr0(a.epss);
      if (d) return d;
    }
    const dKev = (b.kev ? 1 : 0) - (a.kev ? 1 : 0);
    if (dKev) return dKev;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  return out;
}

/**
 * Diana#8: the EPSS table cell must never be an unexplained empty cell.
 * A stored value — including 0.0, which is real measured data — renders as a
 * percent; only a missing/non-finite EPSS renders as "—" (no invented precision).
 * The previous `f.epss ? pct(...) : ""` hid 0.0 as well and left missing values
 * blank, which read as "no data loaded" instead of "no EPSS exists".
 */
export function epssMissing(epss: number | null | undefined): boolean {
  return typeof epss !== "number" || !Number.isFinite(epss);
}
