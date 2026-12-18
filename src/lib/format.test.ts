import { describe, expect, it } from "vitest";
import { duration } from "./format";

// Yuki#5: the duration formatter must never print a seconds overflow ("1m 60s").
describe("duration", () => {
  it("handles empty and sub-second input", () => {
    expect(duration(null)).toBe("—");
    expect(duration(undefined)).toBe("—");
    expect(duration(500)).toBe("500 ms");
  });

  it("keeps fractional seconds below ten seconds", () => {
    expect(duration(9500)).toBe("9.5 s");
    expect(duration(59000)).toBe("59 s");
  });

  it("rolls 59.5+ seconds into minutes instead of printing \"60 s\"", () => {
    expect(duration(59500)).toBe("1m 0s");
    expect(duration(59700)).toBe("1m 0s");
  });

  it("never overflows seconds — the reported \"1m 60s\" case", () => {
    expect(duration(119700)).toBe("2m 0s"); // was: "1m 60s"
    expect(duration(119400)).toBe("1m 59s");
    expect(duration(3600000)).toBe("60m 0s");
    expect(duration(7200000)).toBe("120m 0s");
  });

  it("never prints 60 seconds in any branch", () => {
    for (let ms = 1000; ms <= 10 * 3600 * 1000; ms += 137) {
      expect(duration(ms)).not.toMatch(/\b60s\b/);
    }
  });
});
