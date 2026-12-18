/**
 * Importance scoring — a single 0..1 number per component that drives node
 * size, label priority and the semantic-zoom (LOD) policy. Ranking logic:
 * worst open advisory severity dominates, then KEV presence, then direct
 * dependency status, then structural degree.
 */
import type { Severity } from "../types";

export interface ImportanceInput {
  /** Worst open advisory severity (null = no open advisories). */
  severity: Severity | null;
  kev: boolean;
  direct: boolean;
  outdated: boolean;
  /** Undirected dependency degree. */
  degree: number;
  /** Number of distinct open advisories. */
  vulnCount: number;
  fixAvailable: boolean;
}

const SEV_WEIGHT: Record<Severity, number> = { critical: 0.58, high: 0.45, medium: 0.28, low: 0.14, unknown: 0 };

/** Pure, deterministic score in [0, 1]. Higher = more important. */
export function importanceScore(input: ImportanceInput): number {
  let s = SEV_WEIGHT[input.severity ?? "unknown"] ?? 0;
  if (input.kev) s += 0.18;
  if (input.vulnCount > 0) s += 0.08;
  if (input.fixAvailable) s += 0.03;
  if (input.direct) s += 0.07;
  if (input.outdated) s += 0.04;
  s += Math.min(0.14, Math.log2(1 + Math.max(0, input.degree)) * 0.05);
  return Math.max(0, Math.min(1, s));
}

/** Node radius in graph units for a given importance (bigger = more important). */
export function sizeForImportance(score: number, isProject = false): number {
  if (isProject) return 16;
  return 4 + score * 10;
}
