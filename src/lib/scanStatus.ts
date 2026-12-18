/**
 * Scan-run status vocabulary + the project-card status chip (P3.24 / Welle-3 follow-up).
 *
 * Why a lib module: the status maps used to live in src/pages/Assets.tsx (S13); they
 * move here so the tone/label/tooltip logic is unit-testable without importing the
 * page (and its graph/React component tree) into vitest's node environment.
 *
 * Every label comes from real data — a run's `engines` outcomes and `error` line
 * (core/src/scan.rs). Nothing is derived or invented: an unknown status value passes
 * through untranslated rather than being relabeled.
 */
import type { MessageKey } from "./i18n";
import type { EngineOutcome, ScanRun } from "./types";

// Scan-run and engine-outcome statuses were rendered as raw values ("ok", "partial",
// "not-installed", …). These maps translate every status the engine writes
// (core/src/scan.rs: run = running|ok|partial|error|failed, EngineOutcome = ok|partial|
// error|unavailable|not-installed|skipped|disabled). An unknown future value falls back
// to the raw string instead of a wrong label.
export const RUN_STATUS_KEYS: Record<string, MessageKey> = {
  ok: "assets.scanned",
  running: "assets.scanRunning",
  partial: "scanSt.partial",
  error: "assets.scanFailed",
  failed: "scanSt.failed",
};
export const ENGINE_STATUS_KEYS: Record<string, MessageKey> = {
  ok: "engSt.ok",
  partial: "engSt.partial",
  error: "engSt.error",
  unavailable: "engSt.unavailable",
  "not-installed": "engSt.not-installed",
  skipped: "engSt.skipped",
  disabled: "engSt.disabled",
};

/** Label for a scan-run status; unknown values pass through untranslated (never a wrong claim). */
export function runStatusLabel(t: (k: MessageKey, vars?: Record<string, string | number>) => string, st: string): string {
  return RUN_STATUS_KEYS[st] ? t(RUN_STATUS_KEYS[st]) : st;
}

/** Chip tone for a scan-run status: running/partial amber, ok green, everything else red. */
export function runStatusTone(st: string): "green" | "amber" | "red" {
  return st === "ok" ? "green" : st === "running" || st === "partial" ? "amber" : "red";
}

/** Label for an engine-outcome status; unknown values pass through untranslated. */
export function engineStatusLabel(t: (k: MessageKey, vars?: Record<string, string | number>) => string, st: string): string {
  return ENGINE_STATUS_KEYS[st] ? t(ENGINE_STATUS_KEYS[st]) : st;
}

/** A run is degraded when its recorded status says so (partial = finished with losses, error/failed = aborted). */
export function isDegradedRunStatus(st?: string | null): boolean {
  return st === "partial" || st === "error" || st === "failed";
}

/**
 * The engines of a run that did NOT finish ok — the degraded engines named in the
 * status-chip tooltip. A run without engine rows (older data, pending fetch) has none.
 */
export function degradedEngines(run?: ScanRun | null): EngineOutcome[] {
  return (run?.engines ?? []).filter((e) => e.status !== "ok");
}

/**
 * Sandra#3: coverage gaps of an `ok` run. The backend deliberately does NOT
 * degrade the run for a missing optional tool (core/src/scan.rs
 * `aggregate_scan_status`: `not-installed` keeps the run "ok"), so the project
 * card chip stays green and silent although e.g. trivy never ran. These engines
 * are named in the chip tooltip instead. `skipped`/`disabled` are justified
 * states (not applicable / switched off on purpose) and are NOT named here.
 */
export function okRunGaps(run?: ScanRun | null): EngineOutcome[] {
  return (run?.engines ?? []).filter((e) => e.status === "not-installed");
}

/**
 * Scan-trigger labels (Sandra#5): the scan history translated every known trigger
 * except "api" (started through the engine HTTP API), which showed the raw value.
 * Same passthrough philosophy as the status maps above: an unknown future trigger
 * stays untranslated rather than being relabeled.
 */
export const TRIGGER_KEYS: Record<string, MessageKey> = {
  manual: "assets.trigManual",
  verify: "assets.trigVerify",
  schedule: "assets.trigSchedule",
  initial: "assets.trigInitial",
  cli: "assets.trigCli",
  api: "assets.trigApi",
};

/** Label for a scan trigger; unknown values pass through untranslated. */
export function triggerLabel(t: (k: MessageKey, vars?: Record<string, string | number>) => string, trigger: string): string {
  return TRIGGER_KEYS[trigger] ? t(TRIGGER_KEYS[trigger]) : trigger;
}

/**
 * Tooltip text for the project-card status chip (P3.24, Sandra#3):
 *
 * - `partial`  → names the degraded engines of the last run ("Degraded engines: osv-scanner · Error, grype · Skipped")
 * - `error`/`failed` → the run's recorded error line, plus the degraded engines when present
 * - `ok` with `not-installed` engines → names the coverage gap ("ok — gaps: trivy · Not installed …")
 *   so a green chip is never silently incomplete (Sandra#3)
 * - `ok`/`running` without gaps and "not scanned" → no tooltip (a healthy scan needs no explanation)
 * - no run data (the /scans lookup has not delivered yet) → no tooltip — never claim engines we cannot name
 */
export function runChipTooltip(t: (k: MessageKey, vars?: Record<string, string | number>) => string, st: string, run?: ScanRun | null): string | undefined {
  if (!run) return undefined;
  if (isDegradedRunStatus(st)) {
    const parts: string[] = [];
    const err = run.error?.trim();
    if (err) parts.push(err);
    const degraded = degradedEngines(run);
    if (degraded.length) {
      parts.push(t("assets.partial.degradedEngines", { list: degraded.map((e) => `${e.engine} · ${engineStatusLabel(t, e.status)}`).join(", ") }));
    }
    return parts.length ? parts.join(" — ") : undefined;
  }
  if (st === "ok") {
    const gaps = okRunGaps(run);
    if (gaps.length) {
      return t("ui2.chipOkGaps", { list: gaps.map((e) => `${e.engine} · ${engineStatusLabel(t, e.status)}`).join(", ") });
    }
  }
  return undefined;
}
