import { afterEach, describe, expect, it } from "vitest";
import { duration, signalKey, signalValue, uptime } from "./format";
import { setCurrentLang } from "./i18n";

afterEach(() => setCurrentLang("en"));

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
  }, 30_000);
});

// Yuki#3: durations and uptime are language-bound (dur.* keys in i18n.tsx).
describe("duration/uptime per language", () => {
  it("keeps EN byte-identical to the pre-i18n implementation", () => {
    setCurrentLang("en");
    expect(duration(500)).toBe("500 ms");
    expect(duration(9500)).toBe("9.5 s");
    expect(duration(59000)).toBe("59 s");
    expect(duration(119700)).toBe("2m 0s");
    expect(duration(3600000)).toBe("60m 0s");
    expect(uptime(36 * 60)).toBe("36m");
    expect(uptime(5 * 3600 + 36 * 60)).toBe("5h 36m");
    expect(uptime(2 * 86400 + 5 * 3600)).toBe("2d 5h");
  });

  it("renders JA units", () => {
    setCurrentLang("ja");
    expect(duration(79000)).toBe("1分19秒");
    expect(duration(59000)).toBe("59秒");
    expect(duration(500)).toBe("500ミリ秒");
    expect(uptime(36 * 60)).toBe("36分");
    expect(uptime(5 * 3600 + 36 * 60)).toBe("5時間36分");
    expect(uptime(2 * 86400 + 5 * 3600)).toBe("2日5時間");
  });

  it("renders DE units", () => {
    setCurrentLang("de");
    expect(duration(79000)).toBe("1 Min. 19 s");
    expect(uptime(36 * 60)).toBe("36 Min.");
    expect(uptime(5 * 3600 + 36 * 60)).toBe("5 Std. 36 Min.");
  });
});

// Yuki#1: ExplainBox signal labels/values — fixed vocabulary translated,
// composed strings pass through raw.
describe("explain signals", () => {
  it("translates known labels and values in JA", () => {
    setCurrentLang("ja");
    expect(signalKey("Known exploit")).toBe("確認済みの悪用");
    expect(signalKey("Affected assets")).toBe("影響アセット");
    expect(signalKey("Fix")).toBe("修正");
    expect(signalValue("none identified")).toBe("確認されず");
    expect(signalValue("public reporting")).toBe("公開報告");
    expect(signalValue("listed")).toBe("掲載済み");
    expect(signalValue("not available")).toBe("利用不可");
    expect(signalValue("verified remediated")).toBe("再スキャンで解消確認済み");
    expect(signalValue("ignored (accepted risk)")).toBe("無視済み (リスク受容)");
  });

  it("translates the CVSS severity word and the findings-in pattern", () => {
    setCurrentLang("ja");
    expect(signalValue("9.8 (Critical)")).toBe("9.8 (重大)");
    expect(signalValue("3 finding(s) in proj-a, proj-b")).toBe("3件の検出結果 (対象: proj-a, proj-b)");
  });

  it("passes composed or unknown strings through raw", () => {
    setCurrentLang("ja");
    expect(signalKey("CVSS v3.1")).toBe("CVSS v3.1"); // proper noun, unchanged
    expect(signalValue("6.4.6, 6.5.0")).toBe("6.4.6, 6.5.0"); // version list
    expect(signalValue("2024-05-01")).toBe("2024-05-01"); // date
    expect(signalValue("some future backend wording")).toBe("some future backend wording");
  });

  it("keeps EN output identical to the backend strings", () => {
    setCurrentLang("en");
    expect(signalKey("Known exploit")).toBe("Known exploit");
    expect(signalValue("none identified")).toBe("none identified");
    expect(signalValue("9.8 (Critical)")).toBe("9.8 (Critical)");
    expect(signalValue("3 finding(s) in proj-a")).toBe("3 finding(s) in proj-a");
  });
});
