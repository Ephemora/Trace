/**
 * Theme-resolved graph colors. Sigma renders via WebGL and cannot read CSS
 * variables, so every color is resolved from the document's computed style
 * once per mount / theme change and passed around as concrete strings.
 */

export interface GraphColors {
  ink: string;
  ink2: string;
  ink3: string;
  ink4: string;
  paper: string;
  surface: string;
  red: string;
  amber: string;
  green: string;
  rule: string;
}

function v(name: string, fallback: string): string {
  try {
    const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return value || fallback;
  } catch {
    return fallback;
  }
}

/** Fallbacks match the dark theme (the app's default). */
export function resolveGraphColors(): GraphColors {
  return {
    ink: v("--ink", "#ece6d8"),
    ink2: v("--ink-2", "#c8c2b4"),
    ink3: v("--ink-3", "#948d7e"),
    ink4: v("--ink-4", "#7a7468"),
    paper: v("--paper", "#15130f"),
    surface: v("--surface", "#1e1c17"),
    red: v("--red", "#ff5a41"),
    amber: v("--amber", "#d99a3a"),
    green: v("--green", "#3fbf87"),
    rule: v("--rule", "#37342c"),
  };
}

/** "#rrggbb" → "rgba(r, g, b, a)" (sigma edges need concrete alpha colors). */
export function withAlpha(hex: string, alpha: number): string {
  const m = /^#([0-9a-f]{6})$/i.exec(hex.trim());
  if (!m) return hex;
  const n = parseInt(m[1], 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

/** Node fill color: worst open finding dominates, then outdated, then role. */
export function fillFor(
  c: { severity: string | null; vulnCount: number; outdated: boolean; direct: boolean },
  colors: GraphColors,
): string {
  if (c.vulnCount > 0) {
    const s = (c.severity ?? "unknown").toLowerCase();
    if (s === "critical" || s === "high") return colors.red;
    if (s === "medium") return colors.ink2;
    return colors.ink3;
  }
  if (c.outdated) return colors.amber;
  return c.direct ? colors.ink : colors.ink3;
}

/** Severity color for badges, sub labels and the count badge. */
export function severityColor(severity: string | null | undefined, colors: GraphColors): string {
  const s = (severity ?? "").toLowerCase();
  if (s === "critical" || s === "high") return colors.red;
  if (s === "medium") return colors.ink2;
  return colors.ink3;
}
