import { describe, expect, it } from "vitest";
import { epssMissing, findingsCountBases, hasFixAvailable, sortFindings, suggestedPriority, totalOpenFindings, unknownOpenCount } from "./findings";

describe("unknownOpenCount", () => {
  it("returns the RUSTSEC-style unknown findings hidden between open total and named buckets", () => {
    // Dana's test case: 4 open RUSTSEC findings (severity "unknown", no scores)
    // on top of 31 critical/high/medium/low findings → 35 open_findings.
    expect(unknownOpenCount(35, 10, 15, 4, 2)).toBe(4);
  });

  it("returns 0 when every open finding has a named severity", () => {
    expect(unknownOpenCount(31, 10, 15, 4, 2)).toBe(0);
  });

  it("returns all open findings when NONE of them has a named severity", () => {
    // A project with only unknown-severity findings must not look clean.
    expect(unknownOpenCount(4, 0, 0, 0, 0)).toBe(4);
    expect(unknownOpenCount(4, 0, 0, 0, 0)).toBeGreaterThan(0);
  });

  it("is 0 for an empty project", () => {
    expect(unknownOpenCount(0, 0, 0, 0, 0)).toBe(0);
  });

  it("never goes negative when the named buckets drift above the total", () => {
    expect(unknownOpenCount(10, 10, 2, 0, 0)).toBe(0);
  });

  it("ignores resolved findings (they are outside the open buckets)", () => {
    // open_findings only counts status IN (open, in_progress) — a resolved
    // finding never belongs to any of the five buckets.
    expect(unknownOpenCount(3, 1, 1, 1, 0)).toBe(0);
  });
});

describe("totalOpenFindings", () => {
  it("adds up to open_findings for the tester's dataset (31 named + 4 unknown = 35)", () => {
    expect(totalOpenFindings(35, 10, 15, 4, 2)).toBe(35);
  });

  it("keeps a clean project at 0", () => {
    expect(totalOpenFindings(0, 0, 0, 0, 0)).toBe(0);
  });

  it("is positive for a project with only unknown findings", () => {
    expect(totalOpenFindings(4, 0, 0, 0, 0)).toBe(4);
  });
});

describe("findingsCountBases", () => {
  it("names the tester's dataset: 35 open, 7 awaiting, 42 total", () => {
    // Dana's example: card chip "35 open · 7 awaiting", tab counter 42.
    const b = findingsCountBases(35, 7);
    expect(b).toEqual({ open: 35, awaiting: 7, total: 42 });
  });

  it("open is open_findings (open AND in_progress, including unknown severity)", () => {
    // exposure.rs:83 counts status IN ('open','in_progress') — the helper must
    // not split these apart and must not drop unknown-severity findings.
    expect(findingsCountBases(35, 0).open).toBe(35);
  });

  it("awaiting is resolved_findings / exposure.resolved_unverified", () => {
    expect(findingsCountBases(0, 7).awaiting).toBe(7);
  });

  it("total is what the project Findings tab counts (open + awaiting)", () => {
    expect(findingsCountBases(35, 7).total).toBe(42);
    // verified/ignored findings are in NEITHER base — they never enter total.
    expect(findingsCountBases(3, 2).total).toBe(5);
  });

  it("clamps negative inputs defensively (counter drift must not show negative bases)", () => {
    expect(findingsCountBases(-1, -5)).toEqual({ open: 0, awaiting: 0, total: 0 });
  });
});

describe("hasFixAvailable", () => {
  it("is true when a concrete fix version exists", () => {
    expect(hasFixAvailable({ fix_versions: ["1.2.3"] })).toBe(true);
    expect(hasFixAvailable({ fix_versions: ["*", "1.2.3"] })).toBe(true);
  });

  it("mirrors the table: the '*' wildcard and empty strings are NOT a fix", () => {
    // The Fix column renders "*" and "" as "no fix" — the filter must agree.
    expect(hasFixAvailable({ fix_versions: ["*"] })).toBe(false);
    expect(hasFixAvailable({ fix_versions: [""] })).toBe(false);
    expect(hasFixAvailable({ fix_versions: [] })).toBe(false);
  });
});

describe("sortFindings", () => {
  const f = (id: string, over: Partial<{ severity: string; score: number | null; epss: number | null; kev: boolean }> = {}) => ({
    id, severity: "medium", score: null, epss: null, kev: false, ...over,
  });

  it("keeps the historical default order: severity → score → KEV", () => {
    const rows = [f("a", { severity: "low" }), f("b", { severity: "critical" }), f("c", { severity: "high", score: 9 }), f("d", { severity: "high", score: 7, kev: true })];
    expect(sortFindings(rows).map((r) => r.id)).toEqual(["b", "c", "d", "a"]);
  });

  it("sorts by EPSS descending with unknown (null) last", () => {
    const rows = [f("a", { epss: 0.1 }), f("b", { epss: null }), f("c", { epss: 0.9 }), f("d", { epss: 0.1, severity: "critical" })];
    expect(sortFindings(rows, "epss").map((r) => r.id)).toEqual(["c", "d", "a", "b"]);
  });

  it("sorts by score descending with unknown (null) last", () => {
    const rows = [f("a", { score: 5 }), f("b", { score: null }), f("c", { score: 9.8 })];
    expect(sortFindings(rows, "score").map((r) => r.id)).toEqual(["c", "a", "b"]);
  });

  it("breaks ties deterministically on id — same input, same output", () => {
    const rows = [f("z", { severity: "high" }), f("a", { severity: "high" }), f("m", { severity: "high" })];
    expect(sortFindings(rows).map((r) => r.id)).toEqual(["a", "m", "z"]);
    expect(sortFindings(rows).map((r) => r.id)).toEqual(sortFindings(rows).map((r) => r.id));
  });

  it("does not mutate the input array", () => {
    const rows = [f("b"), f("a")];
    sortFindings(rows, "epss");
    expect(rows.map((r) => r.id)).toEqual(["b", "a"]);
  });

  it("is stable for equal keys and never flips rows", () => {
    const rows = [f("a", { epss: 0.5, severity: "low" }), f("b", { epss: 0.5, severity: "low" })];
    expect(sortFindings(rows, "epss").map((r) => r.id)).toEqual(["a", "b"]);
  });
});

describe("suggestedPriority (display-only, Petra#1/Marcus#2)", () => {
  it("KEV + EPSS >= 50 % suggests urgent", () => {
    expect(suggestedPriority({ kev: true, epss: 0.5 })).toBe("urgent");
    expect(suggestedPriority({ kev: true, epss: 0.93, score: 7.5 })).toBe("urgent");
  });

  it("KEV + score >= 9 suggests urgent even without EPSS", () => {
    expect(suggestedPriority({ kev: true, score: 9 })).toBe("urgent");
    expect(suggestedPriority({ kev: true, score: 9.8, epss: 0.1 })).toBe("urgent");
  });

  it("KEV alone (no strong signal) suggests high, not urgent", () => {
    expect(suggestedPriority({ kev: true })).toBe("high");
    expect(suggestedPriority({ kev: true, score: 8.9, epss: 0.49 })).toBe("high");
  });

  it("score >= 7 without KEV suggests high", () => {
    expect(suggestedPriority({ kev: false, score: 7 })).toBe("high");
    expect(suggestedPriority({ kev: false, score: 8.2, epss: 0.9 })).toBe("high");
  });

  it("no suggestion below both thresholds and without KEV", () => {
    expect(suggestedPriority({ kev: false, score: 6.9, epss: 0.99 })).toBeNull();
    expect(suggestedPriority({ kev: false })).toBeNull();
    expect(suggestedPriority({ kev: false, score: null, epss: null })).toBeNull();
  });

  it("treats missing and non-finite scores/EPSS as absent", () => {
    expect(suggestedPriority({ kev: true, score: NaN, epss: Infinity })).toBe("high");
    expect(suggestedPriority({ kev: false, score: NaN })).toBeNull();
  });

  it("is a pure function — the input is not mutated", () => {
    const f = { kev: true, score: 9.1, epss: 0.7 };
    suggestedPriority(f);
    expect(f).toEqual({ kev: true, score: 9.1, epss: 0.7 });
  });
});

describe("epssMissing (Diana#8)", () => {
  it("a stored value — including 0.0, which is real data — is NOT missing", () => {
    expect(epssMissing(0.42)).toBe(false);
    expect(epssMissing(0)).toBe(false);
    expect(epssMissing(1)).toBe(false);
  });

  it("missing and non-finite values are missing — the cell shows \"—\" instead of staying empty", () => {
    expect(epssMissing(null)).toBe(true);
    expect(epssMissing(undefined)).toBe(true);
    expect(epssMissing(NaN)).toBe(true);
    expect(epssMissing(Infinity)).toBe(true);
  });
});
