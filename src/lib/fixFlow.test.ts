import { describe, expect, it } from "vitest";
import { afterScanMeasured, compareVersions, deriveFixState, minFixVersion, versionAtLeast } from "./fixFlow";

describe("compareVersions (port of core version.rs)", () => {
  it("compares numeric segments leniently, not lexicographically", () => {
    expect(compareVersions("6.4.6", "6.4.2")).toBe(1);
    expect(compareVersions("5.4.21", "6.4.2")).toBe(-1);
    expect(compareVersions("6.4.2", "6.4.2")).toBe(0);
    expect(compareVersions("1.10.0", "1.9.9")).toBe(1);
  });

  it("tolerates a leading v and build metadata", () => {
    expect(compareVersions("v6.4.2", "6.4.2")).toBe(0);
    expect(compareVersions("6.4.2+build.5", "6.4.2")).toBe(0);
  });

  it("sorts a release after its pre-releases", () => {
    expect(compareVersions("1.0.0", "1.0.0-rc1")).toBe(1);
    expect(compareVersions("1.0.0-rc1", "1.0.0")).toBe(-1);
    expect(compareVersions("1.0.0-rc2", "1.0.0-rc1")).toBe(1);
  });

  it("compares large numeric identifiers without losing precision", () => {
    expect(compareVersions("1.0.0-alpha.10", "1.0.0-alpha.2")).toBe(1);
    expect(compareVersions("1.0.0-alpha.2", "1.0.0-alpha.10")).toBe(-1);
    expect(compareVersions("1.0.0-alpha.9007199254740993", "1.0.0-alpha.9007199254740992")).toBe(1);
    expect(compareVersions("1.0.0-alpha.9007199254740992", "1.0.0-alpha.9007199254740993")).toBe(-1);
    expect(compareVersions("9007199254740993.0.0", "9007199254740992.0.0")).toBe(1);
  });

  it("follows SemVer prerelease identifier precedence", () => {
    expect(compareVersions("1.0.0-alpha.1", "1.0.0-alpha.beta")).toBe(-1);
    expect(compareVersions("1.0.0-alpha.beta", "1.0.0-beta")).toBe(-1);
    expect(compareVersions("1.0.0-beta.2", "1.0.0-beta.11")).toBe(-1);
    expect(compareVersions("1.0.0-alpha", "1.0.0-alpha.1")).toBe(-1);
    expect(compareVersions("1.0.0-alpha.0002", "1.0.0-alpha.2")).toBe(0);
  });
});

describe("versionAtLeast / minFixVersion (engine predicate at_least)", () => {
  it("treats '*' and blanks as never satisfying", () => {
    expect(versionAtLeast("9.9.9", "*")).toBe(false);
    expect(versionAtLeast("9.9.9", "")).toBe(false);
    expect(versionAtLeast("9.9.9", "  ")).toBe(false);
  });

  it("satisfies when installed >= fix", () => {
    expect(versionAtLeast("6.4.6", "6.4.2")).toBe(true);
    expect(versionAtLeast("6.4.2", "6.4.2")).toBe(true);
    expect(versionAtLeast("6.4.2", "6.4.6")).toBe(false);
    expect(versionAtLeast("1.0.0-alpha.10", "1.0.0-alpha.2")).toBe(true);
    expect(versionAtLeast("1.0.0-alpha.2", "1.0.0-alpha.10")).toBe(false);
  });

  it("finds the smallest real fix regardless of list order", () => {
    expect(minFixVersion(["8.0.5", "7.3.2", "6.4.2"])).toBe("6.4.2");
    expect(minFixVersion(["6.4.2", "8.0.5", "7.3.2"])).toBe("6.4.2");
    expect(minFixVersion(["1.0.0-alpha.10", "1.0.0-alpha.2"])).toBe("1.0.0-alpha.2");
    expect(minFixVersion(["*", " ", ""])).toBeNull();
    expect(minFixVersion([])).toBeNull();
  });

  it("ignores placeholders but rejects a malformed candidate set as unknown", () => {
    expect(minFixVersion(["*", " ", "", "2.0.0"])).toBe("2.0.0");
    expect(minFixVersion([" * ", "1.2.3"])).toBe("1.2.3");
    expect(minFixVersion(["1.2.3", "latest"])).toBeNull();
    expect(minFixVersion(["not-a-version", "1.4.2"])).toBeNull();
    expect(minFixVersion(["1.2.3; rm -rf /", "2.0.0", "*"])).toBeNull();
  });

  it("treats equivalent spellings as ambiguous instead of order-dependent", () => {
    expect(minFixVersion(["1.0.0", "v1.0.0"])).toBeNull();
    expect(minFixVersion(["v1.0.0", "1.0.0"])).toBeNull();
    expect(minFixVersion(["1.0.0+build.1", "1.0.0+build.2"])).toBeNull();
    expect(minFixVersion(["1.0.0", "1.0.0", "2.0.0"])).toBe("1.0.0");
  });
});

describe("deriveFixState (F4 — reload-stable, record-only)", () => {
  const base = { status: "open", component_version: "5.4.21", fix_versions: ["6.4.6"], verified_at: null };

  it("ready when open with a fix above the installed version", () => {
    expect(deriveFixState(base)).toEqual({ kind: "ready", minFix: "6.4.6" });
  });

  it("updated when the recorded version already satisfies a fix — survives reload", () => {
    expect(deriveFixState({ ...base, component_version: "6.4.6" })).toEqual({ kind: "updated", version: "6.4.6", minFix: "6.4.6" });
    expect(deriveFixState({ ...base, status: "in_progress", component_version: "7.0.0" })).toEqual({ kind: "updated", version: "7.0.0", minFix: "6.4.6" });
  });

  it("in-progress when marked but the version does not satisfy the fix", () => {
    expect(deriveFixState({ ...base, status: "in_progress" })).toEqual({ kind: "in-progress" });
  });

  it("no-fix without recorded fix versions", () => {
    expect(deriveFixState({ ...base, fix_versions: ["*"] })).toEqual({ kind: "no-fix" });
  });

  it("verified/resolved outrank everything else", () => {
    expect(deriveFixState({ ...base, status: "verified", verified_at: "2026-07-01T10:00:00Z" })).toEqual({ kind: "verified", verifiedAt: "2026-07-01T10:00:00Z" });
    expect(deriveFixState({ ...base, status: "resolved", component_version: "6.4.6" })).toEqual({ kind: "resolved" });
  });
});

describe("afterScanMeasured (F6 — no echo of before values as after-scan)", () => {
  it("is false for the detection scan's single reference (before = after, same moment)", () => {
    expect(afterScanMeasured({ scans: ["scan-detect"] }, "open")).toBe(false);
    expect(afterScanMeasured({ scans: ["scan-detect"] }, "in_progress")).toBe(false);
  });

  it("is false with no scan reference at all", () => {
    expect(afterScanMeasured({ scans: [] }, "open")).toBe(false);
  });

  it("is false for resolved and verified without any scan reference", () => {
    expect(afterScanMeasured({ scans: [] }, "resolved")).toBe(false);
    expect(afterScanMeasured({ scans: [] }, "verified")).toBe(false);
  });

  it("is true once a second scan reference exists", () => {
    expect(afterScanMeasured({ scans: ["scan-detect", "scan-after"] }, "open")).toBe(true);
  });

  it("is true when the pipeline already closed the finding with one reference", () => {
    expect(afterScanMeasured({ scans: ["scan-verify"] }, "verified")).toBe(true);
    expect(afterScanMeasured({ scans: ["scan-verify"] }, "resolved")).toBe(true);
  });
});
