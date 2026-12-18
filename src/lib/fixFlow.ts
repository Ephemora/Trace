/**
 * Pure fix-flow logic for the finding detail page (UX fix team, findings F1/F4/F6).
 *
 * Everything here derives from the finding record and the verification evidence
 * only — never from local component state — so a page reload cannot "forget" the
 * fix (F4) and the evidence card cannot echo before-values as an after-scan (F6).
 * All functions are pure and unit-tested (fixFlow.test.ts).
 *
 * The version comparison is a TypeScript port of core/src/version.rs (`compare` /
 * `at_least`): lenient, numeric dot-segments, a leading "v" and build metadata are
 * tolerated, a release sorts after its pre-releases. Keeping the same semantics as
 * the engine matters: `deriveFixState` reuses the engine's own correlation
 * predicate (core scan.rs marks a finding resolved when the recorded component
 * version satisfies at least one recorded fix version).
 */

function versionTokens(v: string): { nums: number[]; pre: string } {
  const trimmed = v.trim().replace(/^v+/, "");
  const core = trimmed.split("+")[0];
  const dash = core.indexOf("-");
  const numsPart = dash === -1 ? core : core.slice(0, dash);
  const pre = dash === -1 ? "" : core.slice(dash + 1);
  const nums = numsPart.split(".").map((p) => {
    const digits = p.match(/^\d+/)?.[0] ?? "";
    return digits ? parseInt(digits, 10) : 0;
  });
  return { nums, pre };
}

/** -1 | 0 | 1 — port of core `compare` (release sorts after its pre-releases). */
export function compareVersions(a: string, b: string): -1 | 0 | 1 {
  const { nums: na, pre: pa } = versionTokens(a);
  const { nums: nb, pre: pb } = versionTokens(b);
  const n = Math.max(na.length, nb.length);
  for (let i = 0; i < n; i++) {
    const x = na[i] ?? 0;
    const y = nb[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (pa === pb) return 0;
  if (pa === "") return 1; // release > pre-release of the same version
  if (pb === "") return -1;
  return pa < pb ? -1 : 1;
}

/** Engine predicate `at_least`: `installed` satisfies ">= fixed" ("*" never satisfies). */
export function versionAtLeast(installed: string, fixed: string): boolean {
  if (fixed === "*" || !fixed.trim()) return false;
  return compareVersions(installed, fixed) !== -1;
}

/**
 * The smallest recorded fix version, independent of the API list's order.
 * `fix_versions` is a branch ladder (e.g. ["8.0.5", "7.3.2", "6.4.2"]), not a
 * sorted array — never trust the last element's position.
 */
export function minFixVersion(fixVersions: string[]): string | null {
  // "*" placeholders and blank/whitespace entries are never applicable
  // (same filter as the engine's pick_applicable_fix).
  const real = fixVersions.filter((v) => v.trim() !== "" && v !== "*").sort(compareVersions);
  return real.length ? real[0] : null;
}

export type FixCardState =
  | { kind: "verified"; verifiedAt: string | null }
  | { kind: "resolved" }
  | { kind: "updated"; version: string; minFix: string }
  | { kind: "in-progress" }
  | { kind: "ready"; minFix: string }
  | { kind: "no-fix" };

export interface FixStateInput {
  status: string;
  component_version?: string | null;
  fix_versions: string[];
  verified_at?: string | null;
}

/**
 * Derives the fix card's state from the finding record only (F4).
 * Precedence: verified > resolved > updated > in-progress > ready > no-fix.
 *
 * "updated" means: the last scan already recorded a component version that
 * satisfies at least one recorded fix version (the engine's own correlation
 * predicate) — i.e. "updated to {version}, awaiting a rescan" is derivable and
 * survives a reload. It does NOT claim the finding is closed; the confirmation
 * rescan is still the offered next step.
 */
export function deriveFixState(f: FixStateInput): FixCardState {
  const minFix = minFixVersion(f.fix_versions);
  if (f.status === "verified") return { kind: "verified", verifiedAt: f.verified_at ?? null };
  if (f.status === "resolved") return { kind: "resolved" };
  const installed = f.component_version?.trim();
  if (installed && minFix && versionAtLeast(installed, minFix)) return { kind: "updated", version: installed, minFix };
  if (f.status === "in_progress") return { kind: "in-progress" };
  if (minFix) return { kind: "ready", minFix };
  return { kind: "no-fix" };
}

/**
 * Whether the evidence's after-state comes from a genuinely later scan (F6).
 *
 * Data criterion: `capture_before` and `capture_after` run inside the SAME scan
 * that first records a finding (core scan.rs) — its single scan reference then
 * describes one moment, so before and after are the same values. A genuinely
 * later measurement leaves a second scan reference, or the scan pipeline already
 * closed the finding (resolved/verified, which needs its own confirming scan).
 *
 * Conservative by design: a lone reference is treated as "not yet measured"
 * even if it might be a real rescan — under-claiming is the safe direction here.
 */
export function afterScanMeasured(ev: { scans: string[] }, findingStatus: string): boolean {
  return ev.scans.length >= 2 || findingStatus === "resolved" || findingStatus === "verified";
}
