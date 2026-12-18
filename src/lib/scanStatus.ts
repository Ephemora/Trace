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

// ── S4 (UI-Vertrauen): schedule gate + scan-banner step labels ─────────────

/**
 * Sandra#1: what the project meta row may claim about a project schedule.
 *
 * The engine only executes scheduled scans while the global `auto_scans` gate is
 * strictly on (core/src/engine.rs — default off, string values never open it).
 * `project.schedule.enabled` alone must therefore never promise a next run:
 * with the gate off, the honest label is "paused by global setting".
 *
 * Fail-closed on knowledge, not on claims: only a confirmed-on gate shows the
 * next-run time; a confirmed-off gate shows "paused"; while the gate state is
 * not loaded yet (or the engine is unreachable) nothing is claimed at all.
 */
export type ScheduleDisplay = "off" | "next" | "paused" | "unknown";

export function scheduleDisplay(scheduleEnabled: boolean, autoScansOn: boolean | null | undefined): ScheduleDisplay {
  if (!scheduleEnabled) return "off";
  if (autoScansOn === true) return "next";
  if (autoScansOn === false) return "paused";
  return "unknown";
}

/**
 * K13: the scan banner renders the engine's raw step strings
 * ("スキャン実行中 · syft: generating SBOM with Syft"). These are the exact
 * `detail` strings core/src/scan.rs writes via set_step — map the known ones to
 * localized labels; an unknown future string passes through raw rather than
 * being relabeled (same philosophy as the status maps above).
 */
export const SCAN_STEP_DETAIL_KEYS: Record<string, MessageKey> = {
  "generating SBOM with Syft": "gate.step.syftSbom",
  "generating SBOM from container image with Syft": "gate.step.syftSbomContainer",
  "scanning installed software on this computer": "gate.step.collect",
  "resolving source and collecting inventory": "gate.step.inventory",
  "matching packages against OSV advisories": "gate.step.osv",
  "vulnerability DB update required — first run downloads ~3 GB, can take 10+ min": "gate.step.grypeDbUpdate",
  "matching SBOM against the Anchore vulnerability DB": "gate.step.grypeMatch",
  "correlating findings with components": "gate.step.correlate",
};

/** K13: localized label for a known backend scan-step detail; unknown passes through raw. */
export function scanStepDetailLabel(t: (k: MessageKey, vars?: Record<string, string | number>) => string, detail: string): string {
  const key = SCAN_STEP_DETAIL_KEYS[detail.trim()];
  return key ? t(key) : detail;
}

/** K13: the scan banner's "step: detail" line, with the detail translated when known. */
export function scanProgressLabel(t: (k: MessageKey, vars?: Record<string, string | number>) => string, step?: string | null, detail?: string | null): string {
  const s = step?.trim() ?? "";
  const d = detail?.trim() ?? "";
  return [s, d ? scanStepDetailLabel(t, d) : ""].filter(Boolean).join(": ");
}

// ── UI flows: gate-aware interval label on the project LIST cards ──────────

/**
 * Sandra#1 follow-up for the project-list cards: the "every {x}" interval label of
 * an enabled schedule promises runs the engine only starts while the global
 * `auto_scans` gate is on. With a confirmed-OFF gate the label appends the paused
 * note (gate.intervalEveryPaused, same vocabulary as scheduleDisplay); with the
 * gate on OR not loaded yet the plain label stays — no claim either way while the
 * gate state is unknown. Pure: the card only formats the interval and picks the
 * label variant (caller hides the line entirely when no schedule is enabled).
 */
export function intervalEveryLabel(
  t: (k: MessageKey, vars?: Record<string, string | number>) => string,
  intervalMinutes: number,
  autoScansOn: boolean | null | undefined,
): string {
  const x = intervalMinutes >= 60 ? `${Math.round(intervalMinutes / 60)}h` : `${intervalMinutes}m`;
  return autoScansOn === false ? t("gate.intervalEveryPaused", { x }) : t("assets.every", { x });
}
