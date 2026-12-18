import { describe, expect, it } from "vitest";
import { translate, type MessageKey } from "./i18n";
import { degradedEngines, engineStatusLabel, isDegradedRunStatus, okRunGaps, runChipTooltip, runStatusLabel, runStatusTone, triggerLabel } from "./scanStatus";
import type { ScanRun } from "./types";

// Live translator (en is the default language in the test env). A missing key would come
// back as the key string itself, so the assertions below also prove the new
// assets.partial.* keys exist in the English dictionary.
const t = (k: MessageKey, vars?: Record<string, string | number>) => translate(k, vars);

/** Realistic partial run: one engine errored, one skipped, one finished ok. */
function run(partial: Partial<ScanRun> = {}): ScanRun {
  return {
    id: "run-1", project_id: "p1", project_name: "storefront", status: "partial", trigger: "manual",
    engines: [
      { engine: "osv-scanner", status: "error", version: "1.8.2", detail: "network unreachable", findings: 0, duration_ms: 12 },
      { engine: "grype", status: "ok", version: "0.74.0", detail: "", findings: 4, duration_ms: 900 },
      { engine: "cargo-audit", status: "skipped", version: null as unknown as string, detail: "no Cargo.lock", findings: 0, duration_ms: 0 },
    ],
    components: 120, findings_total: 4, findings_new: 1, resolved_now: 0, verified_now: 0, reopened: 0,
    error: null as unknown as string, started_at: "2026-07-01T10:00:00Z", finished_at: "2026-07-01T10:01:00Z", duration_ms: 60000,
    ...partial,
  };
}

describe("runStatusTone (the chip colours the mission fixed)", () => {
  it("partial reads as a warning (amber), error/failed as danger (red)", () => {
    expect(runStatusTone("partial")).toBe("amber");
    expect(runStatusTone("error")).toBe("red");
    expect(runStatusTone("failed")).toBe("red");
  });
  it("ok stays quiet (green) and running is amber, an unknown value is red not green", () => {
    expect(runStatusTone("ok")).toBe("green");
    expect(runStatusTone("running")).toBe("amber");
    expect(runStatusTone("something-new")).toBe("red");
  });
});

describe("runStatusLabel / engineStatusLabel", () => {
  it("translates engine-written statuses and passes unknown values through raw", () => {
    expect(runStatusLabel(t, "partial")).toBe(translate("scanSt.partial"));
    expect(runStatusLabel(t, "failed")).toBe(translate("scanSt.failed"));
    expect(runStatusLabel(t, "invented-status")).toBe("invented-status"); // never a wrong claim
    expect(engineStatusLabel(t, "not-installed")).toBe(translate("engSt.not-installed"));
    expect(engineStatusLabel(t, "weird")).toBe("weird");
  });
});

describe("degradedEngines", () => {
  it("lists exactly the engines that did not finish ok", () => {
    const d = degradedEngines(run());
    expect(d.map((e) => e.engine)).toEqual(["osv-scanner", "cargo-audit"]);
  });
  it("is empty for a healthy run and for runs without engine rows (no invention)", () => {
    expect(degradedEngines(run({ engines: [{ engine: "grype", status: "ok", version: "0.74.0", detail: "", findings: 4, duration_ms: 900 }] }))).toEqual([]);
    expect(degradedEngines(run({ engines: [] }))).toEqual([]);
    expect(degradedEngines(null)).toEqual([]);
    expect(degradedEngines(undefined)).toEqual([]);
  });
});

describe("okRunGaps (Sandra#3)", () => {
  it("names exactly the not-installed engines of an ok run — the silent coverage gap", () => {
    // Sandra's real case: trivy never installed, run still "ok" (the backend does
    // not degrade for missing optional tools, core aggregate_scan_status).
    const r = run({ status: "ok", engines: [
      { engine: "trivy", status: "not-installed", version: null as unknown as string, detail: "", findings: 0, duration_ms: 0 },
      { engine: "grype", status: "ok", version: "0.74.0", detail: "", findings: 4, duration_ms: 900 },
      { engine: "osv-scanner", status: "skipped", version: null as unknown as string, detail: "", findings: 0, duration_ms: 0 },
    ] });
    expect(okRunGaps(r).map((e) => e.engine)).toEqual(["trivy"]);
  });
  it("is empty for healthy runs, runs without engine rows, and null", () => {
    expect(okRunGaps(run({ status: "ok" }))).toEqual([]); // fixture has no not-installed engine
    expect(okRunGaps(run({ engines: [] }))).toEqual([]);
    expect(okRunGaps(null)).toEqual([]);
    expect(okRunGaps(undefined)).toEqual([]);
  });
});

describe("runChipTooltip", () => {
  it("names the degraded engines of a partial run, with translated statuses, and omits healthy ones", () => {
    const tip = runChipTooltip(t, "partial", run());
    expect(tip).toBeTruthy();
    expect(tip).toContain(translate("assets.partial.degradedEngines").split("{list}")[0].trim());
    expect(tip).toContain("osv-scanner · " + translate("engSt.error"));
    expect(tip).toContain("cargo-audit · " + translate("engSt.skipped"));
    expect(tip).not.toContain("grype"); // the ok engine is not claimed as degraded
  });

  it("carries the run's error line for error/failed runs", () => {
    const tip = runChipTooltip(t, "failed", run({ status: "failed", error: "pipeline aborted: manifest walk failed" }));
    expect(tip).toContain("pipeline aborted: manifest walk failed");
    expect(tip).toContain("osv-scanner"); // degraded engines still named alongside
  });

  it("stays quiet for ok/running and when no run data exists", () => {
    expect(runChipTooltip(t, "ok", run({ status: "ok" }))).toBeUndefined();
    expect(runChipTooltip(t, "running", run({ status: "running" }))).toBeUndefined();
    expect(runChipTooltip(t, "partial", undefined)).toBeUndefined(); // /scans not delivered yet
    expect(runChipTooltip(t, "partial", null)).toBeUndefined();
  });

  it("shows no tooltip when the run has neither an error nor degraded engines (no empty claims)", () => {
    const healthy: ScanRun = run({ status: "partial", engines: [{ engine: "grype", status: "ok", version: "0.74.0", detail: "", findings: 4, duration_ms: 900 }] });
    expect(runChipTooltip(t, "partial", healthy)).toBeUndefined();
  });

  it("Sandra#3: an ok run with a not-installed engine names the gap instead of staying silent", () => {
    const r = run({ status: "ok", engines: [
      { engine: "trivy", status: "not-installed", version: null as unknown as string, detail: "", findings: 0, duration_ms: 0 },
      { engine: "grype", status: "ok", version: "0.74.0", detail: "", findings: 4, duration_ms: 900 },
    ] });
    const tip = runChipTooltip(t, "ok", r);
    expect(tip).toBeTruthy();
    expect(tip).toContain("trivy · " + translate("engSt.not-installed"));
    expect(tip).not.toContain("grype"); // the ok engine is not claimed as a gap
    // The hint points at the actionable place (System → Scanners / trace doctor).
    expect(tip).toContain("trace doctor");
  });

  it("an ok run whose only non-ok engines are skipped/disabled stays quiet (justified states)", () => {
    const r = run({ status: "ok", engines: [
      { engine: "cargo-audit", status: "skipped", version: null as unknown as string, detail: "", findings: 0, duration_ms: 0 },
      { engine: "grype", status: "ok", version: "0.74.0", detail: "", findings: 4, duration_ms: 900 },
    ] });
    expect(runChipTooltip(t, "ok", r)).toBeUndefined();
  });
});

describe("isDegradedRunStatus", () => {
  it("matches exactly the three degraded states the engine writes", () => {
    expect(isDegradedRunStatus("partial")).toBe(true);
    expect(isDegradedRunStatus("error")).toBe(true);
    expect(isDegradedRunStatus("failed")).toBe(true);
    expect(isDegradedRunStatus("ok")).toBe(false);
    expect(isDegradedRunStatus("running")).toBe(false);
    expect(isDegradedRunStatus(null)).toBe(false);
    expect(isDegradedRunStatus(undefined)).toBe(false);
  });
});

describe("triggerLabel (Sandra#5)", () => {
  it("labels every known trigger, including the previously raw \"api\"", () => {
    // The live translator returns the key itself for missing keys — these assertions
    // also prove assets.trigApi exists in the English dictionary.
    expect(triggerLabel(t, "manual")).toBe("Manual scan");
    expect(triggerLabel(t, "verify")).toBe("Verification rescan");
    expect(triggerLabel(t, "schedule")).toBe("Scheduled scan");
    expect(triggerLabel(t, "initial")).toBe("Initial scan");
    expect(triggerLabel(t, "cli")).toBe("CLI scan");
    expect(triggerLabel(t, "api")).toBe("API scan");
  });

  it("passes unknown future triggers through untranslated", () => {
    expect(triggerLabel(t, "webhook")).toBe("webhook");
    expect(triggerLabel(t, "")).toBe("");
  });
});
