import { useState } from "react";
import { Activity, AlertTriangle, Check, CircleSlash, Clock, Cpu, Database, HardDrive, Play, Power, RefreshCw, ScrollText, Terminal, TimerReset, Wrench, X, Zap } from "lucide-react";
import { api } from "../lib/api";
import { bytes, cls, duration, relativeTime, shortDate, uptime } from "../lib/format";
import { useI18n, translate, type MessageKey } from "../lib/i18n";
import { useAsync, useStore } from "../lib/store";
import { renderSyncResult } from "../lib/syncResults";
import { useQueryState } from "../lib/router";
import { sourceDescription, toolRole } from "../lib/systemText";
import type { EngineTimer, SourceStatus, ToolCapability } from "../lib/types";
import { Banner, Button, ChartSpark, Chip, CopyButton, Empty, PageHead, SectionHead, Skeleton, Switch, Tabs } from "../components/ui";

export const SYSTEM_TAB_VALUES = ["engine", "diagnostics", "sources", "tools", "log"] as const;
export type SystemTab = typeof SYSTEM_TAB_VALUES[number];

export function normalizeSystemTab(value?: string): SystemTab {
  return SYSTEM_TAB_VALUES.find((tab) => tab === value) ?? "engine";
}

export function SystemPage({ tab: initial }: { tab?: string }) {
  const { t } = useI18n();
  // The URL is the source of truth. In particular, removing ?tab= must restore
  // the default instead of leaving the previous tab mounted.
  const tab = normalizeSystemTab(initial);
  const [, setQ] = useQueryState();
  const onTab = (v: SystemTab) => { setQ({ tab: v === "engine" ? undefined : v }); };
  const { boot, status } = useStore();
  return (
    <div className="page">
      <PageHead title={t("nav.system")} sub={t("sys.sub")} />
      <Tabs value={tab} onChange={onTab} tabs={[{ value: "engine", label: t("sys.tabEngine") }, { value: "diagnostics", label: t("sys.tabDiagnostics") }, { value: "sources", label: t("sys.tabSources"), count: status?.sources.length }, { value: "tools", label: t("sys.tabTools"), count: boot?.tools.length }, { value: "log", label: t("sys.tabLog") }]} />
      {tab === "engine" ? <EngineTab /> : tab === "diagnostics" ? <DiagnosticsTab /> : tab === "sources" ? <SourcesTab /> : tab === "tools" ? <ToolsTab /> : <LogTab />}
    </div>
  );
}

function DiagnosticsTab() {
  const { t } = useI18n();
  const { boot, connected, refreshBoot, refreshStatus } = useStore();
  const { data: bootstrap, loading, error, reload } = useAsync(() => api.bootstrap(), [], { tick: false });
  const { data: sources, error: sourcesError, reload: reloadSources } = useAsync(() => api.sources(), [], { tick: false });
  const { data: tools, error: toolsError, reload: reloadTools } = useAsync(() => api.tools(), [], { tick: false });
  const { data: log, error: logError, reload: reloadLog } = useAsync(() => api.log(50), [], { tick: false });
  const sourceErrors = (sources ?? []).filter((s) => s.last_error);
  const recentErrors = (log ?? []).filter((l) => l.level === "error");
  const missingTools = (tools ?? []).filter((tool) => !tool.available);
  const requestFailed = !!error || !!sourcesError || !!toolsError || !!logError;
  const warnings = sourceErrors.length > 0 || recentErrors.length > 0 || missingTools.length > 0;
  const reloadAll = () => { reload(); reloadSources(); reloadTools(); reloadLog(); void refreshBoot(); void refreshStatus(); };

  if (loading && !bootstrap) return <Skeleton h={280} />;
  return (
    <div className="col gap-16">
      <div className="row gap-12 wrap" style={{ alignItems: "center" }}>
        <div className="grow">
          <h2 style={{ margin: 0, fontSize: 18 }}>{t("sys.diagTitle")}</h2>
          <div className="muted" style={{ fontSize: 12.5, marginTop: 4, maxWidth: 72 }}>{t("sys.diagBody")}</div>
        </div>
        <Chip tone={requestFailed ? "red" : warnings ? "amber" : "green"}>{requestFailed ? t("sys.diagStatusError") : warnings ? t("sys.diagStatusWarn") : t("sys.diagStatusOk")}</Chip>
        <Button size="sm" icon={<RefreshCw />} onClick={reloadAll}>{t("sys.diagRefresh")}</Button>
      </div>
      {requestFailed ? <Banner tone="err" action={<Button size="sm" variant="ghost" onClick={reloadAll}>{t("ui.tryAgain")}</Button>}>{error ?? sourcesError ?? toolsError ?? logError ?? t("sys.diagRequestFailed")}</Banner> : null}
      <div className="paper panel-pad">
        <dl className="kv">
          <dt>{t("sys.diagDatabase")}</dt><dd className="mono" style={{ wordBreak: "break-all" }}>{bootstrap?.db_path ?? boot?.db_path ?? "—"}</dd>
          <dt>{t("sys.diagEngine")}</dt><dd>{connected ? t("sys.stateRunning") : t("side.engineOffline")}</dd>
          <dt>{t("sys.diagVersion")}</dt><dd className="mono">{bootstrap?.version ?? boot?.version ?? "—"}</dd>
        </dl>
      </div>
      <SectionHead title={t("sys.diagSources")} />
      <div className="paper panel-pad">
        {sourceErrors.length ? sourceErrors.map((s) => <div key={s.id} className="row gap-8 wrap" style={{ padding: "5px 0" }}><b>{s.name}</b><span className="red" style={{ fontSize: 12.5 }}>{s.last_error}</span></div>) : <div className="muted">{t("sys.diagNoSourceErrors")}</div>}
      </div>
      <SectionHead title={t("sys.diagTools")} />
      <div className="paper panel-pad">
        {missingTools.length ? <div className="muted">{t("sys.diagMissingTools", { names: missingTools.map((tool) => tool.engine).join(", ") })}</div> : <div className="muted">{t("sys.diagAllTools")}</div>}
      </div>
      <SectionHead title={t("sys.diagRecentErrors")} />
      <div className="paper panel-pad">
        {recentErrors.length ? recentErrors.slice(0, 8).map((entry) => <div key={entry.id} className="row gap-8 wrap" style={{ padding: "5px 0", fontSize: 12.5 }}><span className="mono faint">{entry.ts}</span><span>{entry.message}</span></div>) : <div className="muted">{t("sys.diagNoErrors")}</div>}
      </div>
    </div>
  );
}

function EngineTab() {
  const { t } = useI18n();
  const { boot, status, connected, refreshStatus, toast } = useStore();
  const { data: tickData, reload } = useAsync(async () => ({ schedule: boot?.status?.timers ?? [] }), [boot?.status?.timers?.length]);
  const hist = (boot?.history ?? []);
  const [ticking, setTicking] = useState(false);
  const [pausing, setPausing] = useState(false);
  const s = status;
  const stateLabel = !connected ? t("side.engineOffline") : s?.paused ? t("top.statusPaused") : t("sys.stateRunning");
  const stateTone = !connected ? "error" : s?.paused ? "amber" : "green";

  const tick = async () => { setTicking(true); try { await api.tick(); await refreshStatus(); } catch (e: any) { toast(e?.message ?? t("sys.actionFailed"), "error"); } finally { setTicking(false); } };
  const togglePause = async () => { setPausing(true); try { await api.settingsPatch({ service_paused: !s?.paused }); await refreshStatus(); } catch (e: any) { toast(e?.message ?? t("sys.actionFailed"), "error"); } finally { setPausing(false); } };

  return (
    <div>
      <div className="row gap-16 wrap" style={{ marginBottom: 16, alignItems: "center" }}>
        <div className="row gap-12">
          <span className={cls("engine-dot", !connected ? "offline" : s?.paused ? "paused" : "")} style={{ width: 12, height: 12 }} />
          <div>
            <div style={{ fontSize: 18, fontWeight: 640, letterSpacing: "-0.02em" }}>{stateLabel}</div>
            <div className="muted" style={{ fontSize: 12.5 }}>
              {s ? <>{t("sys.engineMeta", { pid: s.pid, up: uptime(s.uptime_seconds), v: boot?.version ?? "0.0.0" })}{s.online ? "" : t("sys.offlineSuffix")}</> : t("sys.notReachable")}
            </div>
          </div>
        </div>
        <div className="grow" />
        <Button icon={<TimerReset />} busy={ticking} onClick={tick} title={t("sys.runDueTitle")}>{t("sys.runDue")}</Button>
        <Button icon={s?.paused ? <Play /> : <Power />} variant={s?.paused ? "primary" : undefined} busy={pausing} disabled={!connected} onClick={togglePause}>{s?.paused ? t("sys.resume") : t("sys.pause")}</Button>
      </div>

      {connected && s?.paused ? <Banner tone="warn" icon={<AlertTriangle size={15} />}>{t("sys.pausedBanner", { n: s.pending_work })}</Banner> : null}

      <div className="stat-strip" style={{ marginBottom: 16 }}>
        <div className="s"><div className="v">{s ? bytes(s.rss_mb) : "—"}</div><div className="k">{t("sys.statMemory")}</div></div>
        <div className="s"><div className="v">{s ? `${s.cpu_percent.toFixed(1)}%` : "—"}</div><div className="k">{t("sys.statCpu")}</div></div>
        <div className="s"><div className="v">{s ? uptime(s.uptime_seconds) : "—"}</div><div className="k">{t("sys.statUptime")}</div></div>
        <div className="s"><div className="v">{s?.pending_work ?? 0}</div><div className="k">{t("sys.statInFlight")}</div></div>
        <div className="s"><div className="v">{s?.next_source ? relativeTime(s.next_source[1]) : "—"}</div><div className="k">{t("sys.statNextSource")}</div></div>
        <div className="s"><div className="v">{s?.next_scan ? relativeTime(s.next_scan[1]) : "—"}</div><div className="k">{t("sys.statNextScan")}</div></div>
      </div>

      <div className="split">
        <div>
          <SectionHead title={t("sys.timersTitle")} meta={t("sys.timersMeta")} />
          <div className="paper" style={{ overflow: "hidden" }}>
            {!s?.timers?.length ? <Empty icon={<Clock />} title={t("sys.noTimersTitle")}>{t("sys.noTimersBody")}</Empty> : (
              <table className="tbl">
                <thead><tr><th>{t("sys.thTimer")}</th><th style={{ width: 100 }}>{t("sys.thInterval")}</th><th style={{ width: 120 }}>{t("sys.thLastRun")}</th><th style={{ width: 90 }}>{t("sys.thTook")}</th><th>{t("sys.thResult")}</th></tr></thead>
                <tbody>
                  {s.timers.map((timer: EngineTimer) => (
                    <tr key={timer.name}>
                      <td><div className="t-title">{timerLabel(timer.name)}</div><div className="t-sub mono" style={{ fontSize: 11 }}>{timer.name}</div></td>
                      <td className="mono" style={{ fontSize: 12 }}>{timer.interval_minutes >= 60 && timer.interval_minutes % 60 === 0 ? t("sys.intervalHours", { n: Math.round(timer.interval_minutes / 60) }) : t("sys.intervalMinutes", { n: timer.interval_minutes })}</td>
                      <td className="muted" title={timer.last_run_at ?? ""}>{timer.last_run_at ? relativeTime(timer.last_run_at) : t("rt.never")}</td>
                      <td className="mono muted" style={{ fontSize: 12 }}>{timer.last_duration_ms != null ? duration(timer.last_duration_ms) : "—"}</td>
                      <td>{timer.last_error ? <span className="red" style={{ fontSize: 12.5 }}>{timer.last_error}</span> : <span className="muted" style={{ fontSize: 12.5 }}>{timer.last_result ? renderSyncResult(timer.last_result, t) : "—"}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          <SectionHead title={t("sys.activeTitle")} />
          <div className="paper panel-pad">
            {s?.active?.length ? <div className="chips">{s.active.map((a) => <Chip key={a} mono>{a}</Chip>)}</div> : <div className="muted" style={{ fontSize: 13 }}>{t("sys.nothingRunning")} {s?.next_source ? t("sys.nextColon", { n: s.next_source[0], t: relativeTime(s.next_source[1]) }) : ""}</div>}
          </div>
        </div>
        <div className="col gap-16">
          <div className="paper panel-pad">
            <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 8 }}>{t("sys.resTitle")}</div>
            <div className="muted" style={{ fontSize: 12, fontWeight: 550 }}>{t("sys.memMb")}</div>
            <ChartSpark points={hist.map((h) => h[1])} height={56} />
            {/* "CPU (%)" is language-neutral (identical in EN and DE) — intentionally left as a literal. */}
            <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginTop: 10 }}>CPU (%)</div>
            <ChartSpark points={hist.map((h) => h[2])} height={56} alert={Math.max(0, ...hist.map((h) => h[2])) > 40} />
            <div className="faint" style={{ fontSize: 11.5, marginTop: 6 }}>{hist.length ? t("sys.samplesLast", { n: hist.length, t: hist[hist.length - 1]?.[0] ? relativeTime(hist[hist.length - 1][0]) : "" }) : t("ui.chartNoSamples")}</div>
          </div>
          <div className="box quiet">
            <div className="box-k"><Database size={13} />{t("sys.whereTitle")}</div>
            <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{boot?.db_path ?? (boot?.data_dir ? `${boot.data_dir}/trace.db` : "—")}</div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{t("sys.whereDesc")}</div>
          </div>
        </div>
      </div>
    </div>
  );
}

/** Plain (non-hook) helper: reads the language via translate()'s module-level mirror, like relativeTime(). */
// Core timer names whose sys.t.* key differs from the raw name (Jäger-1 gaps):
// the engine writes "retention" / "resources", the dictionary keys are
// "housekeeping" / "resource_sample". Mapping only — no new keys needed.
const TIMER_KEY_ALIASES: Record<string, MessageKey> = {
  retention: "sys.t.housekeeping",
  resources: "sys.t.resource_sample",
};

function timerLabel(n: string) {
  if (n.startsWith("source:")) {
    const key = `sys.t.${n.slice(7)}` as MessageKey;
    const out = translate(key);
    return out === key ? n.slice(7) : out;
  }
  const key = TIMER_KEY_ALIASES[n] ?? (`sys.t.${n}` as MessageKey);
  const out = translate(key);
  return out === key ? n.replace(/_/g, " ") : out;
}

function SourcesTab() {
  const { t } = useI18n();
  const { toast, refreshStatus, bump } = useStore();
  const { data, loading, error, reload } = useAsync(() => api.sources(), []);
  const [syncing, setSyncing] = useState<string | null>(null);
  const [allBusy, setAllBusy] = useState(false);

  const sync = async (id: string) => { setSyncing(id); try { await api.sourceSync(id); toast(t("sys.syncToast", { id }), "info"); window.setTimeout(() => { reload(); refreshStatus(); bump(); }, 2000); } catch (e: any) { toast(e.message, "error"); } finally { window.setTimeout(() => setSyncing(null), 1500); } };
  const syncAll = async () => { setAllBusy(true); try { await api.sourcesSyncAll(); toast(t("ov.toastSyncing"), "info"); window.setTimeout(() => { reload(); refreshStatus(); bump(); }, 2500); } catch (e: any) { toast(e.message, "error"); } finally { window.setTimeout(() => setAllBusy(false), 2000); } };
  const update = async (s: SourceStatus, patch: { enabled?: boolean; interval_minutes?: number }) => { try { await api.sourceUpdate(s.id, patch); reload(); refreshStatus(); } catch (e: any) { toast(e.message, "error"); } };

  if (loading && !data) return <div className="col gap-10">{[0, 1, 2, 3].map((i) => <Skeleton key={i} h={64} />)}</div>;
  if (error) return <div className="banner err" role="alert">{error}<Button size="sm" variant="ghost" onClick={reload}>{t("ui.tryAgain")}</Button></div>;
  return (
    <div>
      <div className="row gap-8" style={{ marginBottom: 12 }}>
        <div className="grow">
          <div style={{ fontSize: 13.5, fontWeight: 600 }}>{t("sys.dataSources")}</div>
          <div className="muted" style={{ fontSize: 12.5 }}>{t("sys.sourcesDesc")}</div>
        </div>
        <Button icon={<RefreshCw className={allBusy ? "spin" : ""} />} busy={allBusy} onClick={syncAll}>{t("sys.syncAll")}</Button>
      </div>
      <div className="paper" style={{ overflow: "hidden" }}>
        {(data ?? []).map((s, i) => (
          <div key={s.id} style={{ padding: "12px 16px", borderBottom: i === (data ?? []).length - 1 ? 0 : "1px solid var(--rule)" }}>
            <div className="row gap-12 wrap">
              <Switch checked={s.enabled} onChange={(v) => update(s, { enabled: v })} label={t("sys.enableAria", { name: s.name })} />
              <div className="grow" style={{ minWidth: 220 }}>
                <div className="row gap-8"><span style={{ fontWeight: 600, fontSize: 14 }}>{s.name}</span><span className="mono faint" style={{ fontSize: 11 }}>{s.id}</span>{s.last_error ? <Chip tone="red">{t("feed.error")}</Chip> : s.last_run_at ? <Chip tone="green">{t("sys.chipOk")}</Chip> : <Chip outline>{t("feed.notSynced")}</Chip>}</div>
                <div className="muted" style={{ fontSize: 12.5, marginTop: 2, lineHeight: 1.4 }}>{sourceDescription(t, s.id, s.description)}</div>
                {s.last_error ? <div className="red" style={{ fontSize: 12, marginTop: 4 }}>{s.last_error}</div> : null}
              </div>
              <div className="right" style={{ fontSize: 12.5 }}>
                <div className="muted">{t("sys.lastRun")} <span title={s.last_run_at ?? ""}>{s.last_run_at ? relativeTime(s.last_run_at) : t("rt.never")}</span></div>
                <div className="faint">{t("sys.itemsStored", { n: s.items_total, s: s.items_total === 1 ? "" : "s" })}{s.last_success_at ? t("sys.lastSuccess", { d: shortDate(s.last_success_at) }) : ""}</div>
              </div>
              <div className="row gap-8">
                <select className="select sm" value={s.interval_minutes} onChange={(e) => update(s, { interval_minutes: Number(e.target.value) })} aria-label={t("sys.syncAria", { name: s.name })}>
                  <option value={15}>{t("sys.every15")}</option><option value={30}>{t("sys.every30")}</option><option value={60}>{t("sys.everyHour")}</option><option value={360}>{t("sys.every6h")}</option><option value={720}>{t("sys.every12h")}</option><option value={1440}>{t("sys.everyDay")}</option>
                </select>
                <Button size="sm" icon={<RefreshCw className={syncing === s.id ? "spin" : ""} />} disabled={!s.enabled} busy={syncing === s.id} onClick={() => sync(s.id)}>{t("sys.sync")}</Button>
              </div>
            </div>
          </div>
        ))}
      </div>
      <div className="muted" style={{ fontSize: 12.5, marginTop: 12, lineHeight: 1.5 }}>{t("sys.syncNote")}</div>
    </div>
  );
}

function ToolsTab() {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync(() => api.tools(), []);
  const { toast } = useStore();
  const save = async (tool: ToolCapability, enabled: boolean) => { try { await api.settingsPatch({ [`${tool.engine}_enabled`]: enabled }); reload(); } catch (e: any) { toast(e.message, "error"); } };
  if (loading && !data) return <div className="col gap-10">{[0, 1, 2].map((i) => <Skeleton key={i} h={56} />)}</div>;
  if (error) return <div className="banner err" role="alert">{error}<Button size="sm" variant="ghost" onClick={reload}>{t("ui.tryAgain")}</Button></div>;
  return (
    <div>
      <div className="banner info"><Wrench size={15} /><span>{t("sys.toolsBanner")}</span></div>
      <div className="paper panel-pad">
        {(data ?? []).map((tool) => (
          <div key={tool.engine} className="tool-row">
            <span className="mono" style={{ fontSize: 12.5, fontWeight: 500 }}>{tool.engine}</span>
            <div><div style={{ fontSize: 13 }}>{toolRole(t, tool.engine, tool.role)}</div><div className="muted mono" style={{ fontSize: 11 }}>{tool.available ? `${tool.version ?? t("sys.installed")}${tool.path ? ` · ${tool.path}` : ""}` : t("sys.notInstalled")}</div></div>
            <div className="row gap-8">
              {tool.available ? <Chip tone="green"><Check size={11} />{t("sys.available")}</Chip> : <Chip outline>{t("sys.missing")}</Chip>}
              <Switch checked={tool.available && tool.enabled} disabled={!tool.available} onChange={(v) => save(tool, v)} label={t("sys.useAria", { engine: tool.engine })} />
            </div>
          </div>
        ))}
      </div>
      <SectionHead title={t("sys.installTitle")} />
      <div className="paper panel-pad col gap-8">
        <div className="muted" style={{ fontSize: 12.5 }}>{t("sys.brewHint")}</div>
        <CodeLineLocal command="brew install syft grype trivy osv-scanner" />
        <div className="muted" style={{ fontSize: 12.5, marginTop: 6 }}>{t("sys.withoutHint")}</div>
      </div>
    </div>
  );
}

function CodeLineLocal({ command }: { command: string }) {
  const { t } = useI18n();
  return <div className="code-pair"><code className="cmd">{command}</code><CopyButton text={command} label={t("ui.copyCommand")} /></div>;
}

function LogTab() {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync(() => api.log(300), [], { pollMs: 5000 });
  const [level, setLevel] = useState("");
  const rows = (data ?? []).filter((l) => !level || l.level === level);
  if (loading && !data) return <Skeleton h={300} />;
  if (error) return <div className="banner err" role="alert">{error}<Button size="sm" variant="ghost" onClick={reload}>{t("ui.tryAgain")}</Button></div>;
  return (
    <div>
      <div className="row gap-8" style={{ marginBottom: 10 }}>
        <div className="seg">{["", "info", "warn", "error"].map((l) => <button key={l} className={cls(level === l && "on")} onClick={() => setLevel(l)}>{l === "" ? t("feed.everything") : l === "warn" ? t("sys.logWarnings") : l === "error" ? t("sys.logErrors") : t("sys.logInfo")}</button>)}</div>
        <span className="muted" style={{ fontSize: 12.5 }}>{t("sys.entries", { n: rows.length })}</span>
      </div>
      <div className="paper" style={{ overflow: "hidden", maxHeight: 560, overflowY: "auto" }}>
        {rows.length === 0 ? <Empty icon={<ScrollText />} title={t("sys.logEmptyTitle")}>{t("sys.logEmptyBody")}</Empty> : rows.map((l) => (
          <div key={l.id} className="row top gap-10" style={{ padding: "6px 12px", borderBottom: "1px solid var(--rule)", fontSize: 12.5, alignItems: "baseline" }}>
            <span className="faint mono nowrap" style={{ width: 116, flex: "none" }} title={new Date(l.ts).toLocaleString()}>{new Date(l.ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span>
            <span className={cls("mono", l.level === "error" ? "red" : l.level === "warn" ? "amber" : "faint")} style={{ width: 44, flex: "none", fontSize: 10.5, textTransform: "uppercase" }}>{l.level}</span>
            <span style={{ wordBreak: "break-word" }}>{l.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export { Activity, CircleSlash, HardDrive, X, Zap };
