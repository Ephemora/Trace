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
