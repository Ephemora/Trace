/**
 * Label decluttering + semantic zoom (LOD) — pure, unit-testable logic used by
 * the custom label layer of the graph view.
 *
 * Sigma's built-in label grid caps labels *per cell* but does not guarantee
 * rectangle-level non-overlap. This module guarantees it: candidates are walked
 * in priority order (importance desc) and a label is only kept if its screen
 * rectangle neither leaves the viewport nor intersects an already-placed
 * rectangle (fewest labels that still explain the picture,
 * biggest nodes first).
 */

export type LodBand = "far" | "mid" | "near";

/**
 * Zoom (= 1 / camera ratio) bands from the UX review:
 *   far  < 30 %  → only root + critical components
 *   mid 30–70 %  → plus direct dependencies
 *   near > 70 %  → everything, plus CVE ids
 */
export function lodBand(zoom: number): LodBand {
  if (!(zoom > 0)) return "near";
  if (zoom < 0.3) return "far";
  if (zoom < 0.7) return "mid";
  return "near";
}

/**
 * Horizontal gap between a node's projected sphere edge and its label's first
 * character. A fixed x+8 offset from the node *centre* used to push the first
 * character(s) behind the sphere whenever the camera zoomed in, because the
 * sphere's screen radius grows with zoom while the offset did not.
 */
export function labelAnchorOffset(
  radiusWorld: number,
  distanceToCamera: number,
  viewportHeight: number,
  fovDeg: number,
  gap = 5,
): number {
  if (!(distanceToCamera > 0) || !(viewportHeight > 0) || !(fovDeg > 0)) return gap + 2;
  const screenRadius =
    (radiusWorld * (viewportHeight / 2)) / (distanceToCamera * Math.tan((fovDeg * Math.PI) / 360));
  return Math.max(2, screenRadius + gap);
}

export interface LabelRect {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

export interface LabelCandidate {
  id: string;
  rect: LabelRect;
}

function intersects(a: LabelRect, b: LabelRect, gap: number): boolean {
  return a.x0 < b.x1 + gap && b.x0 < a.x1 + gap && a.y0 < b.y1 + gap && b.y0 < a.y1 + gap;
}

/**
 * Greedy rectangle placement. `candidates` must already be sorted by priority
 * (most important first; ties broken deterministically by the caller). Returns
 * the ids that fit without overlap.
 */
export function placeLabels(candidates: LabelCandidate[], viewport: { w: number; h: number }, gap = 2): Set<string> {
  const placed: LabelRect[] = [];
  const kept = new Set<string>();
  for (const c of candidates) {
    // Skip labels that are entirely outside the (slightly padded) viewport.
    if (c.rect.x1 < 0 || c.rect.x0 > viewport.w || c.rect.y1 < 0 || c.rect.y0 > viewport.h) continue;
    if (placed.some((r) => intersects(r, c.rect, gap))) continue;
    placed.push(c.rect);
    kept.add(c.id);
  }
  return kept;
}

export interface LabelPolicyInput {
  importance: number;
  severity: string | null;
  kev: boolean;
  vulnCount: number;
  direct: boolean;
  isProject: boolean;
}

/**
 * LOD label policy. Project and high-impact components label first; direct
 * dependencies join at mid zoom; everything labels near. KEV counts as
 * high-impact at every band.
 */
export function shouldLabel(n: LabelPolicyInput, band: LodBand): boolean {
  if (n.isProject) return true;
  if (band === "near") return true;
  const hot = n.kev || n.severity === "critical" || n.severity === "high";
  if (band === "far") return hot && n.vulnCount > 0;
  // mid: hot components + direct dependencies
  return (hot && n.vulnCount > 0) || n.direct;
}

/**
 * CVE ids (sub label) stay hidden until the user zooms in beyond 70 % or
 * focuses the node (hover/selection) — the review's "CVE labels only on
 * hover/selection or high zoom".
 */
export function shouldShowCveIds(band: LodBand, focused: boolean): boolean {
  return focused || band === "near";
}

/** Compact sub line for the advisory overlay: "CVE-…, CVE-… +3". */
export function cveSubLine(ids: string[], max = 2): string | null {
  if (!ids.length) return null;
  if (ids.length <= max) return ids.join(", ");
  return `${ids.slice(0, max).join(", ")} +${ids.length - max}`;
}

/** "n·s" badge: advisory count · worst CVSS (score omitted when unknown). */
export function badgeText(vulnCount: number, maxScore: number | null): string | null {
  if (vulnCount <= 0) return null;
  if (maxScore == null) return `${vulnCount}`;
  return `${vulnCount}·${maxScore.toFixed(1)}`;
}
