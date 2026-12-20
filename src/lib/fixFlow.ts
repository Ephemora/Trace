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

/** Compare decimal identifiers without converting them to a fixed-width number. */
function compareNumericIdentifier(a: string, b: string): -1 | 0 | 1 {
  const left = a.replace(/^0+/, "") || "0";
  const right = b.replace(/^0+/, "") || "0";
  if (left.length !== right.length) return left.length < right.length ? -1 : 1;
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

/** SemVer prerelease precedence, including numeric identifiers of any size. */
function comparePrerelease(a: string, b: string): -1 | 0 | 1 {
  const aIds = a.split(".");
  const bIds = b.split(".");
  const shared = Math.min(aIds.length, bIds.length);
  for (let i = 0; i < shared; i++) {
    const left = aIds[i];
    const right = bIds[i];
    const leftNumeric = left.length > 0 && /^[0-9]+$/.test(left);
    const rightNumeric = right.length > 0 && /^[0-9]+$/.test(right);
    let order: -1 | 0 | 1;
    if (leftNumeric && rightNumeric) {
      order = compareNumericIdentifier(left, right);
    } else if (leftNumeric !== rightNumeric) {
      order = leftNumeric ? -1 : 1;
    } else if (left === right) {
      order = 0;
    } else {
      order = left < right ? -1 : 1;
    }
    if (order !== 0) return order;
  }
  if (aIds.length === bIds.length) return 0;
  return aIds.length < bIds.length ? -1 : 1;
}

function versionTokens(v: string): { nums: string[]; pre: string } {
  const trimmed = v.trim().replace(/^v+/, "");
  const core = trimmed.split("+")[0];
  const dash = core.indexOf("-");
  const numsPart = dash === -1 ? core : core.slice(0, dash);
  const pre = dash === -1 ? "" : core.slice(dash + 1);
  // Keep decimal strings: JavaScript numbers would lose precision for large
  // numeric identifiers, while the Rust reference compares them as strings.
  const nums = numsPart.split(".").map((p) => p.match(/^[0-9]+/)?.[0] ?? "0");
  return { nums, pre };
}

/** -1 | 0 | 1 — port of core `compare` (release sorts after its pre-releases). */
export function compareVersions(a: string, b: string): -1 | 0 | 1 {
  const { nums: na, pre: pa } = versionTokens(a);
  const { nums: nb, pre: pb } = versionTokens(b);
  const n = Math.max(na.length, nb.length);
  for (let i = 0; i < n; i++) {
    const order = compareNumericIdentifier(na[i] ?? "0", nb[i] ?? "0");
    if (order !== 0) return order;
  }
  if (pa === pb) return 0;
  if (pa === "") return 1; // release > pre-release of the same version
  if (pb === "") return -1;
  return comparePrerelease(pa, pb);
}

/** Engine predicate `at_least`: `installed` satisfies ">= fixed" ("*" never satisfies). */
export function versionAtLeast(installed: string, fixed: string): boolean {
  if (fixed === "*" || !fixed.trim()) return false;
  return compareVersions(installed, fixed) !== -1;
}

/**
 * Strict SemVer check — a TypeScript port of the engine's `is_semver`
 * (core/src/version.rs): a numeric `MAJOR.MINOR.PATCH` core without leading
 * zeros, optional `-prerelease` and `+build` (dot-separated `[0-9A-Za-z-]`
 * identifiers, numeric identifiers without leading zeros), plus the go-style
 * single leading "v" when a digit follows. Surrounding whitespace and line
 * breaks are rejected, never silently normalized.
 *
 * Security rationale: fix versions end up in copy-paste shell commands
 * (npm/pip/cargo/go). A value that passes this check can contain nothing but
 * version characters — free text, ranges, shell metacharacters and
 * option-like values are rejected, so they can never reach a command.
 */
export function isStrictSemVer(v: string): boolean {
  if (v !== v.trim() || v.includes("\n") || v.includes("\r")) return false;
  const identOk = (id: string): boolean =>
    id.length > 0 && /^[0-9A-Za-z-]+$/.test(id) && !(id.length > 1 && id.startsWith("0") && /^[0-9]+$/.test(id));
  let rest = v;
  if (rest.startsWith("v") && rest.length > 1 && /[0-9]/.test(rest[1])) rest = rest.slice(1);
  const plus = rest.indexOf("+");
  const corePre = plus === -1 ? rest : rest.slice(0, plus);
  if (plus !== -1 && !rest.slice(plus + 1).split(".").every(identOk)) return false;
  const dash = corePre.indexOf("-");
  const core = dash === -1 ? corePre : corePre.slice(0, dash);
  const pre = dash === -1 ? null : corePre.slice(dash + 1);
  const parts = core.split(".");
  if (parts.length !== 3 || !parts.every((p) => p.length > 0 && /^[0-9]+$/.test(p) && (p === "0" || !p.startsWith("0")))) return false;
  if (pre === null) return true;
  return pre.length > 0 && pre.split(".").every(identOk);
}

/**
 * The smallest recorded fix version, independent of the API list's order.
 * `fix_versions` is a branch ladder (e.g. ["8.0.5", "7.3.2", "6.4.2"]), not a
 * sorted array — never trust the last element's position.
 *
 * "*" and blank entries are placeholders and are ignored. Every remaining
 * candidate must be strict SemVer (isStrictSemVer — the engine's `is_semver`
 * contract). A malformed candidate makes the whole candidate set unknown;
 * it must not be silently discarded in favor of another valid value. Equivalent
 * spellings of one version (for example `1.0.0` and `v1.0.0`) are ambiguous too
 * and therefore return null, matching the conservative engine contract.
 */
export function minFixVersion(fixVersions: string[]): string | null {
  const candidates = fixVersions.filter((v) => {
    const placeholder = v.trim();
    return placeholder !== "" && placeholder !== "*";
  });
  if (candidates.length === 0 || candidates.some((v) => !isStrictSemVer(v))) return null;

  const sorted = candidates.sort(compareVersions);
  const selected = sorted[0];
  if (!selected) return null;
  // Build metadata and a leading v do not change precedence, but different
  // spellings must not make the selected target depend on input order.
  if (sorted.some((v) => v !== selected && compareVersions(v, selected) === 0)) return null;
  return selected;
}

/**
 * POSIX shell single-quote escaping: wraps `s` in single quotes and escapes
 * embedded single quotes ('\''), so the result is exactly one safe argument
 * when copy-pasted into sh/bash/zsh — regardless of what backend-supplied
 * text `s` contains.
 */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

/**
 * Builds a copy-paste-safe DIY update command for the finding's ecosystem.
 * Returns null when no safe command can be offered — the UI then shows the
 * generic translated fallback text instead of a command.
 *
 * Safety contract (F-sec):
 * - The fix version must be strict SemVer (isStrictSemVer); anything else
 *   (ranges, free text, shell metacharacters) yields null.
 * - Package name and version are ALWAYS interpolated inside POSIX single
 *   quotes (shellQuote), so a backend-supplied component name can never
 *   inject shell syntax into the copied command. Valid package names —
 *   scoped npm packages (@scope/name), go module paths, names with -/_/. —
 *   keep working unchanged: quoting does not alter the argument the package
 *   manager receives.
 * - Ecosystems without a known command shape (rubygems, maven, system
 *   packages, …) yield null: no command is invented, and no file-deletion
 *   recommendation is shown either.
 */
export function diyInstallCommand(ecosystem: string, componentName: string, minFix: string): string | null {
  const name = componentName.trim();
  const version = minFix.trim();
  if (!name || !isStrictSemVer(version)) return null;
  switch (ecosystem) {
    case "npm": return `npm install ${shellQuote(`${name}@${version}`)}`;
    case "pypi": return `pip install ${shellQuote(`${name}>=${version}`)}`;
    case "cargo": return `cargo update -p ${shellQuote(name)} --precise ${shellQuote(version)}`;
    case "go": return `go get ${shellQuote(`${name}@${version}`)}`;
    default: return null;
  }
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
 * An empty scan list is never evidence, including for closed findings.
 */
export function afterScanMeasured(ev: { scans: string[] }, findingStatus: string): boolean {
  if (ev.scans.length === 0) return false;
  return ev.scans.length >= 2 || findingStatus === "resolved" || findingStatus === "verified";
}
