import { describe, expect, it } from "vitest";
import { totalOpenFindings, unknownOpenCount } from "./findings";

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
