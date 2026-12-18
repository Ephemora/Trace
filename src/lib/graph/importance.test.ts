import { describe, expect, it } from "vitest";
import { importanceScore, sizeForImportance } from "./importance";
import type { ImportanceInput } from "./importance";

const base: ImportanceInput = { severity: null, kev: false, direct: false, outdated: false, degree: 0, vulnCount: 0, fixAvailable: false };

describe("importanceScore", () => {
  it("orders critical > high > medium > low > clean", () => {
    const s = (severity: ImportanceInput["severity"]) => importanceScore({ ...base, severity, vulnCount: 1 });
    expect(s("critical")).toBeGreaterThan(s("high"));
    expect(s("high")).toBeGreaterThan(s("medium"));
    expect(s("medium")).toBeGreaterThan(s("low"));
    expect(s("low")).toBeGreaterThan(importanceScore(base));
  });

  it("boosts KEV above an equal-severity component without KEV", () => {
    const withKev = importanceScore({ ...base, severity: "high", vulnCount: 2, kev: true });
    const withoutKev = importanceScore({ ...base, severity: "high", vulnCount: 2, kev: false });
    expect(withKev).toBeGreaterThan(withoutKev);
  });

  it("boosts direct dependencies and degree, bounded to [0, 1]", () => {
    const direct = importanceScore({ ...base, severity: "medium", vulnCount: 1, direct: true, degree: 12 });
    const transitive = importanceScore({ ...base, severity: "medium", vulnCount: 1, direct: false, degree: 0 });
    expect(direct).toBeGreaterThan(transitive);
    for (const v of [direct, transitive]) {
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThanOrEqual(1);
    }
  });

  it("is deterministic for identical inputs", () => {
    const a = importanceScore({ ...base, severity: "high", kev: true, degree: 4, vulnCount: 3 });
    const b = importanceScore({ ...base, severity: "high", kev: true, degree: 4, vulnCount: 3 });
    expect(a).toBe(b);
  });

  it("saturates at 1 for the worst case and stays 0 for the cleanest case", () => {
    const worst = importanceScore({ severity: "critical", kev: true, direct: true, outdated: true, degree: 50, vulnCount: 9, fixAvailable: true });
    expect(worst).toBe(1);
    expect(importanceScore(base)).toBe(0);
  });

  it("maps importance monotonically to node size", () => {
    expect(sizeForImportance(0)).toBeLessThan(sizeForImportance(0.5));
    expect(sizeForImportance(0.5)).toBeLessThan(sizeForImportance(1));
    expect(sizeForImportance(1, true)).toBeGreaterThan(sizeForImportance(1, false));
  });
});
