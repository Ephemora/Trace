/**
 * Regression tests for the optional-enrichment helper functions in Finding.tsx
 * and the fix-flow command builders in fixFlow.ts.
 * These helpers read backend fields that may not ship yet — they must be
 * graceful by construction: absent, null, or malformed input yields null/empty,
 * never a crash and never an invented value.
 *
 * Contract (single source of truth precedence):
 *   1. `finding.component_context.reachability` / `.usage_signal` — current
 *      backend contract (core ComponentContext)
 *   2. top-level fallback only when nested is absent:
 *      - `finding.usage_signal` — also shipped top-level by the current
 *        backend (mirrored into component_context; both always agree)
 *      - `finding.reachability` — @deprecated legacy field of older backends
 * `sibling_open_findings` are REDUCED SiblingFinding projections (id, vuln_id,
 * cve_id, severity, status, fix_versions) — NOT full Finding objects.
 * `consolidated_min_fix` lives exclusively inside `component_context`.
 *
 * Security contract (F-sec): fix versions accepted by minFixVersion are strict
 * SemVer only, and every value interpolated into a copy-paste shell command is
 * POSIX single-quote escaped — backend text can never inject shell syntax.
 */
import { describe, expect, it, vi } from "vitest";

vi.mock("../pages/GraphView", () => ({ GraphView: () => null }));

import { deriveFixState, diyInstallCommand, isStrictSemVer, minFixVersion, shellQuote } from "./fixFlow";
import {
  consolidatedMinFixFrom,
  findingCorroborationFrom,
  findingReachabilityFrom,
  findingUpgradeConstraintFrom,
  isFindingOpen,
  siblingFindingsFrom,
} from "../pages/Finding";

describe("findingReachabilityFrom (nested = source of truth, top-level = documented fallback)", () => {
  it("returns nulls when fields are absent", () => {
    expect(findingReachabilityFrom({})).toEqual({ reachability: null, usageSignal: null });
  });

  it("returns nulls for null component_context", () => {
    expect(findingReachabilityFrom({ component_context: null })).toEqual({ reachability: null, usageSignal: null });
  });

  it("reads reachability from component_context (source of truth)", () => {
    expect(findingReachabilityFrom({ component_context: { reachability: "reachable" } })).toEqual({
      reachability: "reachable",
      usageSignal: null,
    });
  });

  it("trims nested reachability string", () => {
    expect(findingReachabilityFrom({ component_context: { reachability: "  not-reachable  " } })).toEqual({
      reachability: "not-reachable",
      usageSignal: null,
    });
  });

  it("nested reachability wins over top-level legacy fallback", () => {
    const f = {
      reachability: "reachable", // legacy top-level
      component_context: { reachability: "not-reachable" }, // nested = source of truth
    };
    expect(findingReachabilityFrom(f)).toEqual({ reachability: "not-reachable", usageSignal: null });
  });

  it("falls back to top-level reachability when nested is absent (legacy)", () => {
    expect(findingReachabilityFrom({ reachability: "reachable" })).toEqual({ reachability: "reachable", usageSignal: null });
  });

  it("falls back to top-level reachability when nested is null (legacy)", () => {
    const f = { reachability: "not-reachable", component_context: { reachability: null } };
    expect(findingReachabilityFrom(f)).toEqual({ reachability: "not-reachable", usageSignal: null });
  });

  it("falls back to top-level reachability when nested is blank (legacy)", () => {
    const f = { reachability: "reachable", component_context: { reachability: "   " } };
    expect(findingReachabilityFrom(f)).toEqual({ reachability: "reachable", usageSignal: null });
  });

  it("falls back to top-level reachability when nested is non-string (legacy)", () => {
    const f = { reachability: "reachable", component_context: { reachability: 42 as any } };
    expect(findingReachabilityFrom(f)).toEqual({ reachability: "reachable", usageSignal: null });
  });

  it("returns null when both nested and legacy are absent", () => {
    expect(findingReachabilityFrom({ component_context: {} })).toEqual({ reachability: null, usageSignal: null });
  });

  it("reads usage_signal from component_context", () => {
    expect(findingReachabilityFrom({ component_context: { usage_signal: "  internet-facing  " } })).toEqual({
      reachability: null,
      usageSignal: "internet-facing",
    });
  });

  it("returns null for blank usage_signal in component_context", () => {
    expect(findingReachabilityFrom({ component_context: { usage_signal: "   " } })).toEqual({ reachability: null, usageSignal: null });
  });

  it("reads both reachability and usage_signal from component_context", () => {
    const f = { component_context: { reachability: "reachable", usage_signal: "build-only" } };
    expect(findingReachabilityFrom(f)).toEqual({ reachability: "reachable", usageSignal: "build-only" });
  });

  it("nested usage_signal wins over the top-level fallback", () => {
    const f = {
      usage_signal: "internal-only", // top-level mirror — only a fallback
      component_context: { usage_signal: "internet-facing" }, // nested = source of truth
    };
    expect(findingReachabilityFrom(f)).toEqual({ reachability: null, usageSignal: "internet-facing" });
  });

  it("falls back to top-level usage_signal when nested is absent (current backend also ships it top-level)", () => {
    expect(findingReachabilityFrom({ usage_signal: "internet-facing" })).toEqual({ reachability: null, usageSignal: "internet-facing" });
  });

  it("falls back to top-level usage_signal when nested is null/blank/non-string", () => {
    expect(findingReachabilityFrom({ usage_signal: "cli-only", component_context: { usage_signal: null } })).toEqual({
      reachability: null,
      usageSignal: "cli-only",
    });
    expect(findingReachabilityFrom({ usage_signal: "cli-only", component_context: { usage_signal: "  " } })).toEqual({
      reachability: null,
      usageSignal: "cli-only",
    });
    expect(findingReachabilityFrom({ usage_signal: "cli-only", component_context: { usage_signal: 42 as any } })).toEqual({
      reachability: null,
      usageSignal: "cli-only",
    });
  });

  it("handles 'unknown' reachability value from nested context", () => {
    expect(findingReachabilityFrom({ component_context: { reachability: "unknown" } })).toEqual({
      reachability: "unknown",
      usageSignal: null,
    });
  });
});

describe("findingUpgradeConstraintFrom (optional upgrade_blocked/constraint/managed_by/location)", () => {
  it("returns defaults when fields are absent", () => {
    expect(findingUpgradeConstraintFrom({})).toEqual({ blocked: false, constraint: null, managedBy: null, location: null });
  });

  it("blocked is true only for literal true", () => {
    expect(findingUpgradeConstraintFrom({ upgrade_blocked: true }).blocked).toBe(true);
    expect(findingUpgradeConstraintFrom({ upgrade_blocked: false }).blocked).toBe(false);
    expect(findingUpgradeConstraintFrom({ upgrade_blocked: null }).blocked).toBe(false);
    expect(findingUpgradeConstraintFrom({ upgrade_blocked: "yes" as any }).blocked).toBe(false);
  });

  it("trims constraint/managedBy/location strings", () => {
    const r = findingUpgradeConstraintFrom({
      remediation_constraint: "  pinned by OS package manager  ",
      managed_by: "  system  ",
      location: "  /usr/lib/ruby  ",
    });
    expect(r.constraint).toBe("pinned by OS package manager");
    expect(r.managedBy).toBe("system");
    expect(r.location).toBe("/usr/lib/ruby");
  });

  it("returns null for blank/non-string values", () => {
    const r = findingUpgradeConstraintFrom({ remediation_constraint: "  ", managed_by: 42 as any, location: null });
    expect(r.constraint).toBeNull();
    expect(r.managedBy).toBeNull();
    expect(r.location).toBeNull();
  });

  it("system-managed components (e.g. Apple system Ruby) surface the constraint — the fix card warns and never recommends deleting files", () => {
    const r = findingUpgradeConstraintFrom({
      upgrade_blocked: true,
      managed_by: "system",
      remediation_constraint: "system-managed",
      location: "/usr/lib/ruby/gems/2.6.0",
    });
    expect(r).toEqual({ blocked: true, constraint: "system-managed", managedBy: "system", location: "/usr/lib/ruby/gems/2.6.0" });
    // No copy-paste command is offered for system-managed ecosystems — the UI
    // shows the backend constraint text instead of any install/delete command.
    expect(diyInstallCommand("system", "ruby", "3.1.2")).toBeNull();
    expect(diyInstallCommand("rubygems", "rails", "7.0.0")).toBeNull();
  });
});

describe("findingCorroborationFrom (optional corroborated_by)", () => {
  it("returns empty array when field is absent", () => {
    expect(findingCorroborationFrom({})).toEqual([]);
  });

  it("returns empty array for null", () => {
    expect(findingCorroborationFrom({ corroborated_by: null })).toEqual([]);
  });

  it("returns empty array for non-array", () => {
    expect(findingCorroborationFrom({ corroborated_by: "grype" as any })).toEqual([]);
  });

  it("filters out non-string and blank entries", () => {
    expect(findingCorroborationFrom({ corroborated_by: ["grype", "", "  ", 42 as any, "trivy"] })).toEqual(["grype", "trivy"]);
  });

  it("returns the strings as-is (no trimming — backend owns the values)", () => {
    expect(findingCorroborationFrom({ corroborated_by: [" grype "] })).toEqual([" grype "]);
  });
});

describe("isFindingOpen", () => {
  it("is true for open and in_progress", () => {
    expect(isFindingOpen({ status: "open" })).toBe(true);
    expect(isFindingOpen({ status: "in_progress" })).toBe(true);
  });

  it("is false for resolved, verified, ignored", () => {
    expect(isFindingOpen({ status: "resolved" })).toBe(false);
    expect(isFindingOpen({ status: "verified" })).toBe(false);
    expect(isFindingOpen({ status: "ignored" })).toBe(false);
  });
});

describe("siblingFindingsFrom (component_context.sibling_open_findings — reduced SiblingFinding projection)", () => {
  const sibling = { id: "f1", vuln_id: "GHSA-1", cve_id: "CVE-2026-1", severity: "high", status: "open", fix_versions: ["1.2.3"] };

  it("returns empty array when detail is null/undefined", () => {
    expect(siblingFindingsFrom(null)).toEqual([]);
    expect(siblingFindingsFrom(undefined)).toEqual([]);
  });

  it("returns empty array when finding/component_context is absent", () => {
    expect(siblingFindingsFrom({})).toEqual([]);
    expect(siblingFindingsFrom({ finding: {} })).toEqual([]);
    expect(siblingFindingsFrom({ finding: { component_context: null } })).toEqual([]);
  });

  it("returns empty array for No-Siblings-Context (empty array)", () => {
    expect(siblingFindingsFrom({ finding: { component_context: { sibling_open_findings: [] } } })).toEqual([]);
  });

  it("returns empty array for non-array sibling_open_findings", () => {
    expect(siblingFindingsFrom({ finding: { component_context: { sibling_open_findings: "nope" } } })).toEqual([]);
    expect(siblingFindingsFrom({ finding: { component_context: { sibling_open_findings: null } } })).toEqual([]);
  });

  it("accepts backend-shaped reduced SiblingFinding entries", () => {
    const detail = { finding: { component_context: { sibling_open_findings: [sibling] } } };
    expect(siblingFindingsFrom(detail)).toEqual([sibling]);
  });

  it("drops entries that violate the reduced contract (missing required fields)", () => {
    const detail = {
      finding: {
        component_context: {
          sibling_open_findings: [
            sibling,
            { status: "open" }, // no id
            { id: "f2" }, // no vuln_id/severity/status
            { id: "f3", vuln_id: "GHSA-3", severity: "low" }, // no status
            { id: "f4", vuln_id: "GHSA-4", severity: 42, status: "open" }, // non-string severity
            null,
            "nope",
          ],
        },
      },
    };
    expect(siblingFindingsFrom(detail)).toEqual([sibling]);
  });

  it("normalizes cve_id (absent/null/blank -> null) and fix_versions (non-array -> [])", () => {
    const detail = {
      finding: {
        component_context: {
          sibling_open_findings: [
            { id: "f1", vuln_id: "GHSA-1", severity: "high", status: "open" },
            { id: "f2", vuln_id: "GHSA-2", cve_id: null, severity: "low", status: "in_progress", fix_versions: "none" },
            { id: "f3", vuln_id: "GHSA-3", cve_id: "", severity: "medium", status: "open", fix_versions: ["2.0.0", 42] },
          ],
        },
      },
    };
    expect(siblingFindingsFrom(detail)).toEqual([
      { id: "f1", vuln_id: "GHSA-1", cve_id: null, severity: "high", status: "open", fix_versions: [] },
      { id: "f2", vuln_id: "GHSA-2", cve_id: null, severity: "low", status: "in_progress", fix_versions: [] },
      { id: "f3", vuln_id: "GHSA-3", cve_id: null, severity: "medium", status: "open", fix_versions: ["2.0.0"] },
    ]);
  });

  it("does NOT read top-level sibling_findings (single source of truth)", () => {
    const detail = { sibling_findings: [sibling] };
    expect(siblingFindingsFrom(detail)).toEqual([]);
  });
});

describe("consolidatedMinFixFrom (component_context.consolidated_min_fix)", () => {
  it("returns null when detail is null/undefined", () => {
    expect(consolidatedMinFixFrom(null)).toBeNull();
    expect(consolidatedMinFixFrom(undefined)).toBeNull();
  });

  it("returns null when field is absent", () => {
    expect(consolidatedMinFixFrom({})).toBeNull();
    expect(consolidatedMinFixFrom({ finding: {} })).toBeNull();
    expect(consolidatedMinFixFrom({ finding: { component_context: null } })).toBeNull();
  });

  it("returns null for non-string values", () => {
    expect(consolidatedMinFixFrom({ finding: { component_context: { consolidated_min_fix: 42 } } })).toBeNull();
    expect(consolidatedMinFixFrom({ finding: { component_context: { consolidated_min_fix: null } } })).toBeNull();
  });

  it("trims string values from component_context", () => {
    const detail = { finding: { component_context: { consolidated_min_fix: "  2.0.1  " } } };
    expect(consolidatedMinFixFrom(detail)).toBe("2.0.1");
  });

  it("returns null for blank strings", () => {
    expect(consolidatedMinFixFrom({ finding: { component_context: { consolidated_min_fix: "   " } } })).toBeNull();
  });

  it("does NOT read top-level consolidated_min_fix (single source of truth)", () => {
    const detail = { consolidated_min_fix: "2.0.1" };
    expect(consolidatedMinFixFrom(detail)).toBeNull();
  });
});

describe("isStrictSemVer (port of the engine's is_semver, core/src/version.rs)", () => {
  it("accepts strict SemVer core versions", () => {
    expect(isStrictSemVer("1.2.3")).toBe(true);
    expect(isStrictSemVer("0.0.0")).toBe(true);
    expect(isStrictSemVer("6.4.2")).toBe(true);
    expect(isStrictSemVer("10.20.30")).toBe(true);
  });

  it("accepts prerelease and build metadata", () => {
    expect(isStrictSemVer("1.0.0-rc.1")).toBe(true);
    expect(isStrictSemVer("1.0.0-alpha+build.7")).toBe(true);
    expect(isStrictSemVer("1.2.3+build.5")).toBe(true);
    // The engine's semver_ident_ok also rejects leading-zero numeric idents
    // in build metadata — the port is intentionally just as strict.
    expect(isStrictSemVer("1.0.0-alpha+001")).toBe(false);
  });

  it("accepts the go-style single leading v (backend normalize_fix_target)", () => {
    expect(isStrictSemVer("v1.2.3")).toBe(true);
    expect(isStrictSemVer("v0.9.1")).toBe(true);
  });

  it("rejects non-SemVer free text, ranges and placeholders", () => {
    expect(isStrictSemVer("*")).toBe(false);
    expect(isStrictSemVer("")).toBe(false);
    expect(isStrictSemVer(" ")).toBe(false);
    expect(isStrictSemVer("latest")).toBe(false);
    expect(isStrictSemVer(">=1.2.3")).toBe(false);
    expect(isStrictSemVer("1.2")).toBe(false);
    expect(isStrictSemVer("1.2.3.4")).toBe(false);
    expect(isStrictSemVer("v")).toBe(false);
    expect(isStrictSemVer("version1.2.3")).toBe(false);
  });

  it("rejects shell metacharacters and line breaks", () => {
    expect(isStrictSemVer("1.2.3; rm -rf /")).toBe(false);
    expect(isStrictSemVer("1.2.3$(id)")).toBe(false);
    expect(isStrictSemVer("1.2.3`id`")).toBe(false);
    expect(isStrictSemVer("1.2.3|whoami")).toBe(false);
    expect(isStrictSemVer("1.2.3\nrm -rf ~")).toBe(false);
    expect(isStrictSemVer("1.2.3'")).toBe(false);
    expect(isStrictSemVer("1.2.3\"")).toBe(false);
  });

  it("rejects whitespace padding and leading zeros (never silently normalized)", () => {
    expect(isStrictSemVer(" 1.2.3")).toBe(false);
    expect(isStrictSemVer("1.2.3 ")).toBe(false);
    expect(isStrictSemVer("01.2.3")).toBe(false);
    expect(isStrictSemVer("1.02.3")).toBe(false);
    expect(isStrictSemVer("1.2.3-01")).toBe(false);
  });
});

describe("minFixVersion (strict SemVer only — F-sec)", () => {
  it("finds the smallest real fix regardless of list order", () => {
    expect(minFixVersion(["8.0.5", "7.3.2", "6.4.2"])).toBe("6.4.2");
    expect(minFixVersion(["6.4.2", "8.0.5", "7.3.2"])).toBe("6.4.2");
  });

  it("accepts prerelease/build and go-style v-prefixed versions", () => {
    expect(minFixVersion(["1.0.0-rc.1", "1.0.0"])).toBe("1.0.0-rc.1");
    expect(minFixVersion(["v0.9.1"])).toBe("v0.9.1");
  });

  it("rejects '*', blanks and non-SemVer entries entirely", () => {
    expect(minFixVersion(["*", " ", ""])).toBeNull();
    expect(minFixVersion([])).toBeNull();
    expect(minFixVersion(["latest", ">=1.2.3", "1.2"])).toBeNull();
  });

  it("rejects malformed entries even when valid ones exist — unknown candidate set", () => {
    expect(minFixVersion(["1.2.3; rm -rf /", "2.0.0", "*"])).toBeNull();
    expect(minFixVersion(["not-a-version", "1.4.2"])).toBeNull();
  });
});

describe("shellQuote (POSIX single-quote escaping)", () => {
  it("wraps plain values in single quotes", () => {
    expect(shellQuote("left-pad")).toBe("'left-pad'");
    expect(shellQuote("@scope/pkg")).toBe("'@scope/pkg'");
  });

  it("escapes embedded single quotes so the value stays one safe argument", () => {
    expect(shellQuote("a'b")).toBe("'a'\\''b'");
    // A lone quote becomes ''\''' — verified round-trip in sh/bash: eval "set -- ''\'''" yields a single '
    expect(shellQuote("'")).toBe("''\\'''");
  });

  it("neutralizes shell metacharacters by quoting the whole value", () => {
    expect(shellQuote("foo; rm -rf ~")).toBe("'foo; rm -rf ~'");
    expect(shellQuote("$(id)`id`\n")).toBe("'$(id)`id`\n'");
  });
});

describe("diyInstallCommand (copy-paste-safe commands — F-sec)", () => {
  it("builds the expected command per ecosystem with every value quoted", () => {
    expect(diyInstallCommand("npm", "left-pad", "1.3.17")).toBe("npm install 'left-pad@1.3.17'");
    expect(diyInstallCommand("pypi", "requests", "2.31.0")).toBe("pip install 'requests>=2.31.0'");
    expect(diyInstallCommand("cargo", "serde", "1.0.0")).toBe("cargo update -p 'serde' --precise '1.0.0'");
    expect(diyInstallCommand("go", "github.com/pkg/errors", "v0.9.1")).toBe("go get 'github.com/pkg/errors@v0.9.1'");
  });

  it("keeps valid package names working — scoped npm packages and go module paths", () => {
    expect(diyInstallCommand("npm", "@scope/pkg", "1.2.3")).toBe("npm install '@scope/pkg@1.2.3'");
    expect(diyInstallCommand("go", "github.com/user/repo", "v1.0.0")).toBe("go get 'github.com/user/repo@v1.0.0'");
  });

  it("quotes unsafe component names instead of interpolating them unquoted", () => {
    expect(diyInstallCommand("npm", "foo; rm -rf ~", "1.2.3")).toBe("npm install 'foo; rm -rf ~@1.2.3'");
    expect(diyInstallCommand("pypi", "a'b", "1.2.3")).toBe("pip install 'a'\\''b>=1.2.3'");
    expect(diyInstallCommand("go", "$(id)", "v1.0.0")).toBe("go get '$(id)@v1.0.0'");
  });

  it("rejects non-SemVer fix versions — no command is offered", () => {
    expect(diyInstallCommand("npm", "left-pad", "1.2.3; rm -rf /")).toBeNull();
    expect(diyInstallCommand("npm", "left-pad", "latest")).toBeNull();
    expect(diyInstallCommand("npm", "left-pad", "*")).toBeNull();
  });

  it("returns null for unknown/system ecosystems and empty names — no invented or destructive command", () => {
    expect(diyInstallCommand("rubygems", "rails", "7.0.0")).toBeNull();
    expect(diyInstallCommand("maven", "com.example:lib", "1.0.0")).toBeNull();
    expect(diyInstallCommand("system", "ruby", "3.1.2")).toBeNull();
    expect(diyInstallCommand("npm", "  ", "1.2.3")).toBeNull();
  });
});

describe("deriveFixState (Befund 3 — an OPEN finding never looks patched, no invented data)", () => {
  const base = { status: "open", component_version: "5.4.21", fix_versions: ["6.4.6"], verified_at: null };

  it("open + recorded version already satisfying a fix -> 'updated' (UI shows the still-OPEN warning, never resolved)", () => {
    expect(deriveFixState({ ...base, component_version: "6.4.6" })).toEqual({ kind: "updated", version: "6.4.6", minFix: "6.4.6" });
  });

  it("open + fix_state-like non-SemVer fix entries -> 'no-fix', never a patched/ready claim", () => {
    // A backend fix_state "fixed" without a strict-SemVer fix version must not
    // produce an 'updated'/'ready' card: the UI falls back to the honest
    // "fix exists but no version recorded" text instead of inventing one.
    expect(deriveFixState({ ...base, component_version: "9.9.9", fix_versions: ["fixed", "1.2.3; rm -rf /"] })).toEqual({ kind: "no-fix" });
    expect(deriveFixState({ ...base, fix_versions: ["*"] })).toEqual({ kind: "no-fix" });
  });

  it("verified/resolved outrank everything else", () => {
    expect(deriveFixState({ ...base, status: "verified", verified_at: "2026-07-01T10:00:00Z" })).toEqual({ kind: "verified", verifiedAt: "2026-07-01T10:00:00Z" });
    expect(deriveFixState({ ...base, status: "resolved", component_version: "6.4.6" })).toEqual({ kind: "resolved" });
  });
});
