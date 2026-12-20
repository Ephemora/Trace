import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, ArrowUpRight, Box, CalendarClock, Check, Container, Download, FileCode2, FolderKanban, FolderOpen, GitBranch, Layers, Loader2, Monitor, Pencil as Edit, Play, Plus, RefreshCw, ShieldAlert, Trash2, Upload } from "lucide-react";
import { api, downloadUrl, pickPath } from "../lib/api";
import { findingsCountBases, totalOpenFindings, unknownOpenCount } from "../lib/findings";
import { cls, dayStamp, duration, ecosystemLabel, relativeTime, sev, trunc } from "../lib/format";
import { useI18n, type MessageKey } from "../lib/i18n";
import { Link, navigate, returnTo, useQueryState, withReturn } from "../lib/router";
// P3.24: scan-run status vocabulary + the status-chip tooltip live in ./scanStatus
// (moved out of this file so vitest can test them without the page's component tree).
import { engineStatusLabel, intervalEveryLabel, runChipTooltip, runStatusLabel, runStatusTone, scheduleDisplay, scanProgressLabel, triggerLabel } from "../lib/scanStatus";
import { useAsync, useStore } from "../lib/store";
import type { Component, Finding, Project, ScanRun } from "../lib/types";
import { Button, Chip, CodeLine, ConfirmDialog, EcoChip, Empty, ErrorState, Modal, PageHead, PageLoading, Score, SectionHead, Segmented, SeverityBadge, Skeleton, StatusPill, Switch, Tabs } from "../components/ui";
const GraphView = lazy(() => import("./GraphView").then((module) => ({ default: module.GraphView })));

const SOURCE_ICON: Record<string, React.ReactNode> = { local: <FolderOpen size={15} />, machine: <Monitor size={15} />, git: <GitBranch size={15} />, image: <Container size={15} />, sbom: <FileCode2 size={15} /> };
const SRC_KEYS: Record<string, MessageKey> = { local: "assets.srcLocal", machine: "assets.srcMachine", git: "assets.srcGit", image: "assets.srcImage", sbom: "assets.srcSbom" };
const srcKey = (st: string): MessageKey => SRC_KEYS[st] ?? "assets.srcLocal";

export function AssetsPage() {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const { data: projects, loading, error, reload } = useAsync(() => api.projects(), []);
  const [addOpen, setAddOpen] = useState(q.add === "1");
  useEffect(() => { if (q.add === "1") { setAddOpen(true); setQ({ add: undefined }); } }, [q.add]); // eslint-disable-line

  // P3.24 + Sandra#3: the project list carries only `last_scan_status` — the engine outcomes a
  // chip tooltip must name live on the scan runs (GET /scans, newest first). One call covers
  // every card. It is fetched when at least one project has been scanned at all: not only
  // degraded runs need run data — an "ok" chip can also carry a coverage-gap tooltip
  // (ui2.chipOkGaps names not-installed engines, Sandra#3). The status signature in the deps
  // re-fetches after a scan finishes (status flips → new runs exist).
  const scanned = (projects ?? []).some((p) => p.last_scan_status);
  const statusSignature = (projects ?? []).map((p) => p.last_scan_status ?? "").join("|");
  const { data: runs } = useAsync(async () => (scanned ? api.scans() : null), [scanned, statusSignature], { tick: false });
  // UI flows: the list cards' interval label is gate-aware (intervalEveryLabel in
  // scanStatus.ts) — fetch the global auto_scans gate once per list mount, so a
  // confirmed-off gate appends the "paused (global setting)" note to "every {x}".
  const { data: autoScansOn } = useAsync(() => api.autoScansGate(), [], { tick: false });
  // Rows arrive newest-first (core/src/api.rs scans): the first row seen per project is its latest run.
  const lastRunOf = useMemo(() => {
    const m = new Map<string, ScanRun>();
    for (const r of runs ?? []) if (!m.has(r.project_id)) m.set(r.project_id, r);
    return m;
  }, [runs]);

  return (
    <div className="page">
      <PageHead title={t("nav.assets")} sub={t("assets.sub")} actions={<Button variant="primary" icon={<Plus />} onClick={() => setAddOpen(true)}>{t("assets.addProject")}</Button>} />

      {error ? <ErrorState message={error} onRetry={reload} /> : loading && !projects ? (
        <div className="proj-grid">{[0, 1, 2].map((i) => <Skeleton key={i} h={130} />)}</div>
      ) : (projects ?? []).length === 0 ? (
        <div className="paper">
          <Empty icon={<FolderKanban />} title={t("exp.noProjectsYet")} actions={<Button size="sm" variant="primary" icon={<Plus />} onClick={() => setAddOpen(true)}>{t("assets.addFirst")}</Button>}>
            {t("assets.noneBody")}
          </Empty>
        </div>
      ) : (
        <div className="proj-grid">
          {projects!.map((p) => <ProjectCard key={p.id} p={p} run={lastRunOf.get(p.id)} autoScansOn={autoScansOn} />)}
          <button className="add-card" onClick={() => setAddOpen(true)}><span className="ac-ic"><Plus size={16} /></span>{t("assets.addAnother")}</button>
        </div>
      )}

      {addOpen ? <AddProjectModal projects={projects ?? []} onClose={() => setAddOpen(false)} onCreated={(id) => { reload(); navigate(`/assets/${id}`); }} /> : null}
    </div>
  );
}

function ProjectCard({ p, run, autoScansOn }: { p: Project; run?: ScanRun | null; autoScansOn?: boolean | null }) {
  const { t } = useI18n();
  const [q] = useQueryState();
  // B3-UI: open_findings includes "unknown"-severity findings (e.g. RUSTSEC without
  // scores) that the four named buckets miss — derive them so the card total matches
  // the open-findings count and a project with ONLY unknown findings does not show
  // "no open findings".
  const unknownFindings = unknownOpenCount(p.open_findings, p.critical_findings, p.high_findings, p.medium_findings, p.low_findings);
  const total = totalOpenFindings(p.open_findings, p.critical_findings, p.high_findings, p.medium_findings, p.low_findings);
  // S12: labeled counting bases — "open" is open_findings, "awaiting" is resolved_findings
  // (resolved, not yet verified). Same vocabulary as the Findings page and the tab line.
  const bases = findingsCountBases(p.open_findings, p.resolved_findings);
  return (
    <button className="proj-card" onClick={() => navigate(withReturn(`/assets/${p.id}`, q))}>
      <div className="row top">
        <span className="row gap-8 grow" style={{ minWidth: 0 }}>
          <span className="faint" style={{ display: "inline-flex", marginTop: 2 }}>{SOURCE_ICON[p.source_type] ?? <Box size={15} />}</span>
          <span className="col" style={{ minWidth: 0 }}>
            <span className="pc-name">{p.name}</span>
            <span className="pc-path ellipsis" title={p.local_path ?? p.source_uri ?? ""}>{p.local_path ?? p.source_uri ?? t(srcKey(p.source_type))}</span>
          </span>
        </span>
        {/* P3.24 + Sandra#3: the degraded states explain themselves — partial names the engines that
            did not finish ok (from the last run), error/failed carry the run's error line.
            An "ok" run names not-installed engines as coverage gaps (ui2.chipOkGaps) instead of
            staying silently green. running stays quiet. Without run data no tooltip is shown at
            all: never claim engines we cannot name. */}
        {p.last_scan_status ? <Chip tone={runStatusTone(p.last_scan_status)} title={runChipTooltip(t, p.last_scan_status, run)}>{runStatusLabel(t, p.last_scan_status)}</Chip> : <Chip outline>{t("assets.notScanned")}</Chip>}
      </div>
      <div className="pc-stats">
        <span><b>{p.components}</b> {t("w.components")}</span>
        {total > 0 ? (
          <>
            {/* S12: the card total is labeled "open" so it reads as a counting base,
                not as a bare sum ("35 open · 7 awaiting"). */}
            <span style={{ fontWeight: 600 }}>{t("find.basesOpen", { n: bases.open })}</span>
            {p.critical_findings > 0 ? <span className="red">{t("exp.barCritical", { n: p.critical_findings })}</span> : null}
            {p.high_findings > 0 ? <span>{t("exp.barHigh", { n: p.high_findings })}</span> : null}
            {p.medium_findings > 0 ? <span>{t("exp.barMedium", { n: p.medium_findings })}</span> : null}
            {p.low_findings > 0 ? <span>{t("exp.barLow", { n: p.low_findings })}</span> : null}
            {unknownFindings > 0 ? <span className="faint">{t("exp.barUnknown", { n: unknownFindings })}</span> : null}
          </>
        ) : <span>{p.last_scan_at ? t("assets.noOpenFindings") : t("assets.notScannedYet")}</span>}
        {bases.awaiting > 0 ? <span className="muted">{t("find.basesAwaiting", { n: bases.awaiting })}</span> : null}
        {p.outdated_components > 0 ? <span className="amber">{t("assets.nOutdated", { n: p.outdated_components, s: "" })}</span> : null}
      </div>
      <div className="row gap-8 faint" style={{ fontSize: 12 }}>
        <span>{t("assets.lastScan", { t: relativeTime(p.last_scan_at) })}</span>
        {/* UI flows: gate-aware interval label — with the global auto_scans gate
            confirmed off, the label appends "paused (global setting)" instead of
            promising runs the engine would never start (intervalEveryLabel). */}
        {p.schedule?.enabled ? <span className="row gap-4"><CalendarClock size={12} />{intervalEveryLabel(t, p.schedule.interval_minutes, autoScansOn)}</span> : null}
        {p.tags.map((tag) => <Chip key={tag} outline>{tag}</Chip>)}
      </div>
    </button>
  );
}

/** Lena#1: the backend rejects a missing local path with "Path does not exist: {p}"
 *  (core/src/projects.rs create_project). Surface it as a clear localized message
 *  ("Ordner existiert nicht") instead of a raw English technical line. Any other
 *  error passes through unchanged. The path INPUT itself is never rewritten — the
 *  value stays exactly as typed so the user can correct it (no silent normalization). */
export function pathSubmitError(t: (k: MessageKey, vars?: Record<string, string | number>) => string, err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  const m = msg.match(/path does not exist:\s*(.+)$/i);
  return m ? t("ui2.pathNotExists", { p: m[1].trim() }) : msg;
}

export function AddProjectModal({ onClose, onCreated, projects }: { onClose: () => void; onCreated: (id: string) => void; projects: Project[] }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const [type, setType] = useState<"local" | "machine" | "git" | "image" | "sbom">("local");
  const [name, setName] = useState("");
  // Once the user edits the name by hand it is theirs — auto-derivation from the path stops.
  const [nameTouched, setNameTouched] = useState(false);
  const [path, setPath] = useState("");
  const [uri, setUri] = useState("");
  const [desc, setDesc] = useState("");
  const [tags, setTags] = useState("");
  const [scan, setScan] = useState(false);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [nameError, setNameError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  // Basename of a folder/file path, used to suggest the project name until the user types one.
  const basename = (p: string) => p.split("/").filter(Boolean).pop() ?? "";
  const suggestName = (p: string) => { if (!nameTouched) { const b = basename(p); if (b) setName(b); } };

  const pickFolder = async () => {
    const p = await pickPath({ directory: true, title: t("assets.pickFolder") });
    if (p) { setPath(p); suggestName(p); }
  };
  const pickFile = async () => {
    const p = await pickPath({ directory: false, title: t("assets.pickFile"), filters: [{ name: "SBOM / manifest", extensions: ["json", "xml", "spdx", "cdx", "lock", "toml", "yaml", "yml"] }] });
    if (p) { setPath(p); if (!nameTouched) setName(basename(p).replace(/\.(json|xml|spdx|cdx|lock|toml)$/i, "")); }
  };

  // "This computer" needs no name and no path — the engine derives everything from the machine itself.
  const canSubmit = type === "machine" ? true : name.trim().length > 0 && ((type === "local" && path.trim()) || ((type === "git" || type === "image") && uri.trim()) || (type === "sbom" && path.trim()));

  const submit = async () => {
    setErr(null);
    if (type !== "machine" && !name.trim()) { setNameError(t("assets.nameError")); return; }
    if (!canSubmit) { setNameError(null); setErr(type === "local" || type === "sbom" ? t("assets.errPath") : t("assets.errUri")); return; }
    setNameError(null);
    setBusy(true);
    try {
      // machine: no name — the engine names the project after the computer ("This computer — {hostname}")
      // and create is idempotent: an already tracked computer returns its existing project.
      const body: any = type === "machine"
        ? { source_type: "machine", scan }
        : { name: name.trim(), description: desc.trim() || undefined, tags: tags.split(",").map((x) => x.trim()).filter(Boolean), scan };
      if (type === "local") { body.source_type = "local"; body.local_path = path.trim(); }
      else if (type === "git") { body.source_type = "git"; body.source_uri = uri.trim(); }
      else if (type === "image") { body.source_type = "image"; body.source_uri = uri.trim(); }
      else if (type === "sbom") { body.source_type = "sbom"; body.local_path = path.trim(); }
      const p = await api.projectCreate(body);
      // When the machine project was already tracked, the engine hands back the existing project —
      // say so instead of "Added", and navigate there (no duplicate).
      const known = type === "machine" ? projects.find((x) => x.source_type === "machine") : undefined;
      if (known && p.id === known.id) toast(t("assets.toastAlreadyTracked"), "ok");
      else toast(`${t("assets.toastAdded", { n: p.name })}${scan ? t("assets.toastScanning") : ""}`, "ok");
      onCreated(p.id);
      onClose();
    } catch (e: any) { setErr(pathSubmitError(t, e)); }
    finally { setBusy(false); }
  };

  return (
    <Modal title={t("assets.modalTitle")} icon={<Plus size={16} />} onClose={onClose} width={640} footer={<><Button onClick={onClose}>{t("w.cancel")}</Button><Button variant="primary" busy={busy} disabled={!canSubmit} icon={<Check />} onClick={submit}>{type === "machine" ? t("assets.addMachine") : t("assets.addProject")}</Button></>}>
      <div className="seg lg" style={{ width: "100%", marginBottom: 16, flexWrap: "wrap" }}>
        {([["local", FolderOpen], ["machine", Monitor], ["git", GitBranch], ["image", Container], ["sbom", FileCode2]] as const).map(([v, I]) => (
          <button key={v} type="button" className={cls(type === v && "on")} style={{ flex: "1 1 31%", padding: "0 7px", fontSize: 12.5, minWidth: 0 }} onClick={() => setType(v)}><I size={14} />{t(srcKey(v))}</button>
        ))}
      </div>
      <form noValidate onSubmit={(e) => { e.preventDefault(); submit(); }}>
      {/* the visible submit button lives in the Modal footer (outside the form) — this
          hidden one enables implicit submission so Enter in a text input submits */}
      <button type="submit" hidden aria-hidden="true" tabIndex={-1} />
      <div className="form-grid">
        {type !== "machine" ? (
          <div className="field"><label htmlFor="ap-name">{t("wl.name")}</label><input id="ap-name" className="input" value={name} onChange={(e) => { setName(e.target.value); setNameTouched(true); if (nameError) setNameError(null); }} placeholder={type === "image" ? t("assets.namePhImage") : t("assets.namePh")} autoFocus aria-invalid={nameError ? true : undefined} />
            {nameError ? <div className="field-error" role="alert">{nameError}</div> : null}</div>
        ) : null}
        {type !== "machine" ? (
          <div className="field"><label htmlFor="ap-tags">{t("assets.fTags")} <span className="faint">{t("w.optional")}</span></label><input id="ap-tags" className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="production, storefront" /></div>
        ) : null}

        {type === "local" ? (
          <div className="field full"><label htmlFor="ap-path">{t("assets.fPath")}</label>
            <div className="row gap-6"><input id="ap-path" className="input mono grow" style={{ fontSize: 12.5 }} value={path} onChange={(e) => { setPath(e.target.value); suggestName(e.target.value); }} placeholder="/Users/you/code/my-app" title={path || undefined} /><Button type="button" icon={<FolderOpen />} onClick={pickFolder}>{t("assets.browse")}</Button></div>
            {!path.trim() ? <span className="hint" style={{ fontWeight: 550 }}>{t("assets.hintChooseFolder")}</span> : null}
            <span className="hint">{t("assets.hintLocal")}</span>
          </div>
        ) : null}
        {type === "git" ? (
          <div className="field full"><label htmlFor="ap-uri">{t("assets.fUri")}</label><input id="ap-uri" className="input mono" style={{ fontSize: 12.5 }} value={uri} onChange={(e) => setUri(e.target.value)} placeholder="https://github.com/org/repo.git" /><span className="hint">{t("assets.hintGit")}</span></div>
        ) : null}
        {type === "image" ? (
          <div className="field full"><label htmlFor="ap-uri">{t("assets.fImage")}</label><input id="ap-uri" className="input mono" style={{ fontSize: 12.5 }} value={uri} onChange={(e) => setUri(e.target.value)} placeholder="nginx:1.25.3 or ghcr.io/org/app:1.4.2" /><span className="hint">{t("assets.hintImage")}</span></div>
        ) : null}
        {type === "sbom" ? (
          <div className="field full"><label htmlFor="ap-sbom">{t("assets.fSbom")}</label>
            <div className={`dropzone ${over ? "over" : ""}`} style={{ padding: 12 }} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files?.[0]; if (!f) return; const p = (f as any).path as string | undefined;
              // Own hunt (same bug class as Lena#1): a dropped file may only carry a
              // file NAME (browser webviews expose no full path) — silently storing
              // "file.json" would point the scan at the wrong (relative) directory.
              // Never guess: ask for the full path via the picker instead.
              if (!p) { setErr(t("ui2.dropNoPath")); return; }
              setErr(null); setPath(p); if (!nameTouched) setName((basename(p) || f.name).replace(/\.[a-z0-9]+$/i, "")); }}>
              <div className="row gap-8" style={{ justifyContent: "center" }}>
                <input id="ap-sbom" className="input mono grow" style={{ fontSize: 12.5 }} value={path} onChange={(e) => setPath(e.target.value)} placeholder="CycloneDX JSON/XML or SPDX JSON" title={path || undefined} />
                <Button type="button" icon={<Upload />} onClick={pickFile}>{t("assets.choose")}</Button>
              </div>
              <div style={{ marginTop: 6, fontSize: 12 }}>{t("assets.dropHere")}</div>
            </div>
            <span className="hint">{t("assets.hintSbom")}</span>
          </div>
        ) : null}

        {type === "machine" ? (
          <div className="field full">
            <div className="row gap-8" style={{ alignItems: "flex-start" }}>
              <Monitor size={15} className="faint" style={{ marginTop: 2, flex: "none" }} aria-hidden />
              <span className="hint" style={{ fontWeight: 550 }}>{t("assets.hintMachine")}</span>
            </div>
          </div>
        ) : null}

        {type !== "machine" ? (
          <div className="field full"><label htmlFor="ap-desc">{t("assets.fDesc")} <span className="faint">{t("w.optional")}</span></label><input id="ap-desc" className="input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder={t("assets.fDescPh")} /></div>
        ) : null}
        <div className="full row gap-8"><Switch checked={scan} onChange={setScan} label={t("assets.scanAfterAdd")} /><span style={{ fontSize: 13 }}>{t("assets.scanNowHint")}</span></div>
        <div className="full"><span className="hint">{t("assets.nothingAuto")}</span></div>
      </div>
      {err ? <div className="banner err" role="alert" style={{ marginTop: 14, marginBottom: 0 }}>{err}</div> : null}
      </form>
    </Modal>
  );
}

export function ProjectPage({ id }: { id: string }) {
  const { t } = useI18n();
  const { toast, bump, status } = useStore();
  const { data, loading, error, reload } = useAsync(() => api.project(id), [id], { pollMs: 4000 });
  // S4/Sandra#1: the global `auto_scans` gate (Settings → Automatic rescans). The
  // engine runs scheduled scans only while it is strictly on (default off) — fetch
  // once per project-page mount; leaving and returning re-reads it after a change.
  const { data: autoScansOn } = useAsync(() => api.autoScansGate(), [id], { tick: false });
  const [routeQuery, setRouteQuery] = useQueryState();
  const tabParam = routeQuery.tab;
  const tab: "findings" | "components" | "graph" | "scans" | "sbom" = tabParam === "components" || tabParam === "graph" || tabParam === "scans" || tabParam === "sbom" ? tabParam : "findings";
  const setTab = (v: "findings" | "components" | "graph" | "scans" | "sbom") => setRouteQuery({ tab: v === "findings" ? undefined : v });
  const [scanning, setScanning] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [importing, setImporting] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const { data: graph, loading: graphLoading, error: graphError, reload: reloadGraph } = useAsync(async () => { if (tab !== "graph") return null; return api.projectGraph(id); }, [id, tab]);
  const { data: verif } = useAsync(async () => { if (tab !== "findings") return null; return api.projectVerification(id); }, [id, tab], { tick: false });

  // Engine active task "scan:{projectId}" (same key Shell.tsx reads from status.active) — covers scans
  // started anywhere (Add-project with "scan after adding", scheduled/CLI scans, another page), while
  // the local `scanning` flag only covers the "Scan now" button on this page. The findings tab must not
  // claim "No vulnerabilities found" while the scanners are still running (first scan and rescan).
  const scanActive = (status?.active ?? []).includes(`scan:${id}`);

  useEffect(() => { document.querySelector(".content")?.scrollTo(0, 0); }, [id]);

  // clear "scanning" once a fresh scan shows up
  const lastRun = data?.runs?.[0];
  useEffect(() => { if (scanning && lastRun && lastRun.status !== "running" && lastRun.status !== "queued") { const tm = window.setTimeout(() => setScanning(false), 300); return () => clearTimeout(tm); } }, [scanning, lastRun?.id, lastRun?.status]);

  if (loading && !data) return <PageLoading />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!data) return null;
  const { project: p, findings, runs, components, scan_progress: sp } = data;
  // S4/Sandra#1: gate-aware schedule claim ("next run" only while auto_scans is on).
  const sched = scheduleDisplay(!!p.schedule?.enabled, autoScansOn);
  // K13: scan-banner step line with known backend details translated.
  const progressText = sp ? scanProgressLabel(t, sp.step, sp.detail) : "";
  const open = findings.filter((f) => f.status === "open" || f.status === "in_progress");
  const resolvedPending = findings.filter((f) => f.status === "resolved");
  const verified = findings.filter((f) => f.status === "verified");
  // Yuki follow-up (P3.26): one vocabulary of counting bases everywhere — the tab counter
  // reads the DB-backed bases (open_findings / resolved_findings), not its own row sums.
  const bases = findingsCountBases(p.open_findings, p.resolved_findings);
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 } as Record<string, number>;
  for (const f of open) severityCounts[sev(f.severity)]++;

  const startScan = async () => {
    setScanning(true);
    try { await api.projectScan(id); toast(t("assets.toastScanStarted"), "info"); window.setTimeout(() => { reload(); bump(); }, 1200); }
    catch (e: any) { setScanning(false); toast(e.message ?? t("assets.toastScanFail"), "error"); }
  };
  const remove = async () => {
    try { await api.projectDelete(id); toast(t("assets.toastRemoved", { n: p.name }), "ok"); navigate("/assets"); } catch (e: any) { toast(e.message, "error"); }
  };

  const regenSbom = () => (
    <div className="row gap-8 wrap">
      <Button size="sm" icon={<Download />} onClick={() => { downloadUrl(api.sbomUrl(id, "cyclonedx"), `${p.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-cyclonedx.json`).catch((e: any) => toast(e.message ?? t("assets.toastSbomFailed"), "error")); }}>CycloneDX</Button>
      <Button size="sm" icon={<Download />} onClick={() => { downloadUrl(api.sbomUrl(id, "spdx"), `${p.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-spdx.json`).catch((e: any) => toast(e.message ?? t("assets.toastSbomFailed"), "error")); }}>SPDX</Button>
      <Button size="sm" icon={<Download />} onClick={() => { downloadUrl(api.sbomUrl(id, "vex"), `${p.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-vex.json`).catch((e: any) => toast(e.message ?? t("assets.toastSbomFailed"), "error")); }}>VEX</Button>
      <Button size="sm" icon={<Download />} onClick={() => { downloadUrl(api.sbomUrl(id, "raw"), `${p.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-raw.json`).catch((e: any) => toast(e.message ?? t("assets.toastSbomFailed"), "error")); }}>{t("assets.sbomRaw")}</Button>
    </div>
  );

  return (
    <div className="page">
      <div className="crumbs"><button onClick={() => navigate(returnTo("/assets", routeQuery))}>{t("nav.assets")}</button><span>/</span><span>{p.name}</span></div>
      <PageHead
        title={<span className="row gap-10 wrap">{p.name} <Chip outline>{t(srcKey(p.source_type))}</Chip></span>}
        sub={<span>{(p.local_path ?? p.source_uri) ? <span className="mono" style={{ fontSize: 12 }}>{p.local_path ?? p.source_uri}</span> : null}{p.description ? <> — {p.description}</> : null}</span>}
        actions={<>
          <Button icon={<Edit size={14} />} variant="ghost" onClick={() => setEditOpen(true)}>{t("assets.edit")}</Button>
          <Button icon={<RefreshCw className={scanning ? "spin" : ""} />} busy={scanning} onClick={startScan} title={t("assets.scanTitle")}>{scanning ? t("assets.scanning") : t("assets.scanNow")}</Button>
        </>}
      />

      {sp ? (
        <div className="banner warn" role="status">
          <RefreshCw size={15} aria-hidden style={{ animation: "spin 0.9s linear infinite" }} />
          <span>
            {t("assets.scanRunning")}
            {/* K13: known backend step details are translated (scanProgressLabel);
                unknown strings pass through raw. */}
            {progressText ? <> · {progressText}</> : null}
          </span>
        </div>
      ) : null}

      {/* KPI cards use the shared responsive auto-fit grid: dense on wide screens,
          wrapping instead of clipping or shrinking nine cards on narrow screens. */}
      <div className="stat-strip" style={{ marginBottom: 18 }}>
        <div className="s"><div className="v">{components.length}</div><div className="k">{t("assets.kComponents")}</div></div>
        <div className="s"><div className="v" style={{ color: severityCounts.critical ? "var(--red-ink)" : undefined }}>{severityCounts.critical}</div><div className="k">{t("assets.kCriticalOpen")}</div></div>
        <div className="s"><div className="v">{severityCounts.high}</div><div className="k">{t("assets.kHighOpen")}</div></div>
        <div className="s"><div className="v">{severityCounts.medium}</div><div className="k">{t("assets.kMediumOpen")}</div></div>
        <div className="s"><div className="v">{severityCounts.low}</div><div className="k">{t("assets.kLowOpen")}</div></div>
        <div className="s"><div className="v" style={{ color: severityCounts.unknown ? "var(--ink-2)" : undefined }}>{severityCounts.unknown}</div><div className="k">{t("assets.kUnknownOpen")}</div></div>
        <div className="s"><div className="v" style={{ color: resolvedPending.length ? "var(--amber)" : undefined }}>{resolvedPending.length}</div><div className="k">{t("assets.kAwaiting")}</div></div>
        <div className="s"><div className="v">{verified.length}</div><div className="k">{t("assets.kVerifiedFixed")}</div></div>
        <div className="s"><div className="v">{p.outdated_components}</div><div className="k">{t("assets.kOutdated")}</div></div>
      </div>

      <div className="row wrap gap-12" style={{ marginBottom: 4, alignItems: "center", fontSize: 12.5 }}>
        <span className="muted">{lastRun?.duration_ms ? t("assets.lastScanTook", { t: relativeTime(p.last_scan_at), d: duration(lastRun.duration_ms) }) : t("assets.lastScan", { t: relativeTime(p.last_scan_at) })}</span>
        {sched === "next" && p.schedule ? <span className="row gap-4 muted"><CalendarClock size={13} />{t("assets.scheduleNext", { x: p.schedule.interval_minutes >= 60 ? `${Math.round(p.schedule.interval_minutes / 60)} h` : `${p.schedule.interval_minutes} min`, t: relativeTime(p.schedule.next_run_at) })}</span> : null}
        {/* S4/Sandra#1: schedule enabled but the global auto_scans gate is off — the
            engine would never start these runs. Show the honest paused label (with the
            where-to-enable hint as tooltip) instead of a next-run time that never comes. */}
        {sched === "paused" ? <span className="row gap-4 muted" title={t("gate.schedulePausedHint")}><CalendarClock size={13} />{t("gate.schedulePaused")}</span> : null}
        <ScheduleControl p={p} onDone={reload} />
        {p.tags.map((tag) => <Chip key={tag} outline>{tag}</Chip>)}
        <div className="grow" />
        <Button size="xs" variant="ghost" icon={<Trash2 />} onClick={() => setConfirmRemove(true)}>{t("assets.removeProject")}</Button>
      </div>

      <div style={{ height: 14 }} />
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "findings", label: t("nav.findings"), count: bases.total },
        { value: "components", label: t("assets.tabComponents"), count: components.length },
        { value: "graph", label: t("assets.tabGraph") },
        { value: "scans", label: t("assets.tabScans"), count: runs.length },
        { value: "sbom", label: "SBOM" },
      ]} />
      {/* S12: the findings tab counter (open + awaiting) is a sum of two bases — say so
          right under the label instead of leaving "42" unexplained. Same vocabulary as
          the project cards and the Findings page. */}
      {tab === "findings" ? (
        <div className="muted" style={{ fontSize: 12, margin: "-8px 0 12px" }}>
          {/* P3.26: same bases object as the tab counter above — one source, one vocabulary. */}
          {t("find.basesTotalLine", bases)}
        </div>
      ) : null}

      {tab === "findings" ? <ProjectFindings project={p} findings={findings} verif={verif} loading={loading} onScan={startScan} scanning={scanning || scanActive} /> : null}
      {tab === "components" ? <ProjectComponents projectId={id} components={components} /> : null}
      {tab === "graph" ? (
        <Suspense fallback={<PageLoading />}>
        <GraphView
          graph={graph ?? null}
          loading={graphLoading}
          error={graphError}
          onRetry={reloadGraph}
          projectId={id}
          // Same source of truth as the tab label + stat cards above (ProjectDetail).
          stats={{
            components: components.length,
            direct: components.filter((c) => c.direct).length,
            affected: components.filter((c) => c.open_findings > 0).length,
            outdated: components.filter((c) => isOutdated(c)).length,
            openFindings: open.length,
          }}
        />
        </Suspense>
      ) : null}
      {tab === "scans" ? <ScanHistory runs={runs} /> : null}
      {tab === "sbom" ? (
        <div className="col gap-16">
          <div className="paper panel-pad">
            <div className="row gap-12 wrap">
              <div className="grow">
                <div style={{ fontWeight: 600, fontSize: 14 }}>{t("assets.sbomHead")}</div>
                <div className="muted" style={{ fontSize: 12.5, marginTop: 2 }}>{t("assets.sbomDesc")}</div>
              </div>
              {regenSbom()}
            </div>
          </div>
          {p.source_type === "sbom" ? (
            <div className="paper panel-pad">
              <div className="row"><div className="grow"><div style={{ fontWeight: 600, fontSize: 14 }}>{t("assets.replaceSbom")}</div><div className="muted" style={{ fontSize: 12.5 }}>{t("assets.replaceSbomDesc")}</div></div><Button icon={<Upload />} onClick={() => setImporting(true)}>{t("assets.importSbom")}</Button></div>
            </div>
          ) : null}
          <div className="muted" style={{ fontSize: 12.5 }}>{t("assets.sbomWhat", { c: `${components.length} ${t(components.length === 1 ? "w.component" : "w.components")}`, d: `${components.filter((c) => c.direct).length}`, o: `${components.filter((c) => c.is_container).length}`, f: findings.length === 1 ? t("assets.sbomFindOne") : t("assets.sbomFindMany", { n: findings.length }) })}</div>
        </div>
      ) : null}

      {confirmRemove ? (
        <ConfirmDialog
          title={t("assets.removeTitle")}
          body={t("assets.confirmRemove", { n: p.name })}
          confirmLabel={t("ui.remove")}
          onConfirm={() => { setConfirmRemove(false); remove(); }}
          onClose={() => setConfirmRemove(false)}
        />
      ) : null}
      {editOpen ? <EditProjectModal p={p} onClose={() => setEditOpen(false)} onSaved={() => { reload(); bump(); }} /> : null}
      {importing ? <ImportSbomModal projectId={id} onClose={() => setImporting(false)} onDone={() => { reload(); bump(); }} /> : null}
    </div>
  );
}

function ScheduleControl({ p, onDone }: { p: Project; onDone: () => void }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const [open, setOpen] = useState(false);
  const [interval, setIntervalVal] = useState(p.schedule?.interval_minutes || 60);
  const enabled = !!p.schedule?.enabled;
  const fmt = (mins: number) => (mins >= 60 ? `${Math.round(mins / 60)} h` : `${mins} min`);
  const set = async (en: boolean, mins = interval) => {
    try { await api.projectSchedule(p.id, en, mins); toast(en ? t("assets.toastSchedOn", { x: fmt(mins) }) : t("assets.toastSchedOff"), "ok"); onDone(); }
    catch (e: any) { toast(e.message, "error"); }
  };
  return (
    <span className="row gap-8">
      <Switch checked={enabled} onChange={(v) => set(v)} label={t("assets.schedLabel")} />
      <span>{t("assets.schedAuto")}</span>
      <button className="btn xs ghost" onClick={() => setOpen(!open)} title={t("assets.schedChange")}><CalendarClock size={12} />{enabled ? fmt(interval) : t("assets.schedInterval")}</button>
      {open ? (
        <span className="row gap-6">
          <select className="select sm" value={interval} onChange={(e) => { const v = Number(e.target.value); setIntervalVal(v); if (enabled) set(true, v); }} aria-label={t("assets.schedAria")}>
            <option value={30}>{t("assets.every30m")}</option><option value={60}>{t("sys.everyHour")}</option><option value={360}>{t("sys.every6h")}</option><option value={1440}>{t("sys.everyDay")}</option><option value={10080}>{t("assets.everyWeek")}</option>
          </select>
        </span>
      ) : null}
    </span>
  );
}

function ProjectFindings({ project, findings, verif, loading, onScan, scanning }: { project: Project; findings: Finding[]; verif: { items: { finding: Finding; evidence: any }[] } | null; loading: boolean; onScan: () => void; scanning: boolean }) {
  const [q] = useQueryState();
  const { t } = useI18n();
  // Ana#8: the internal filter value is "open" (open/in_progress) — NOT the CLI's
  // "active", which means open/in_progress/resolved (core FINDING_STATUS_FILTER).
  // Same label ("Open"), no API involvement: this is component state only.
  const [filter, setFilter] = useState<"open" | "resolved" | "verified" | "ignored" | "all">("open");
  // P3.26: the open/awaiting segment counts come from the DB-backed counting bases
  // (findingsCountBases — same vocabulary as the project cards and the Findings page),
  // not from summing the loaded rows. verified/ignored/all have no API base field, so
  // they keep counting the loaded rows — no invented numbers there.
  const bases = findingsCountBases(project.open_findings, project.resolved_findings);
  const rowCount = (s: string[]) => findings.filter((f) => s.includes(f.status)).length;
  const shown = findings.filter((f) => filter === "all" ? true : filter === "open" ? f.status === "open" || f.status === "in_progress" : f.status === filter);
  const evMap = new Map((verif?.items ?? []).map((i) => [i.finding.id, i.evidence]));

  return (
    <div>
      <div className="row gap-8" style={{ marginBottom: 10, flexWrap: "wrap" }}>
        <Segmented value={filter} onChange={setFilter} options={[
          { value: "open", label: t("st.open"), count: bases.open }, { value: "resolved", label: t("find.awaiting"), count: bases.awaiting }, { value: "verified", label: t("st.verified"), count: rowCount(["verified"]) }, { value: "ignored", label: t("st.ignored"), count: rowCount(["ignored"]) }, { value: "all", label: t("feed.everything"), count: findings.length },
        ]} />
        <div className="grow" />
        <Button size="sm" icon={<ShieldAlert />} onClick={() => navigate(`/findings?project=${project.id}`)}>{t("assets.openInFindings")}</Button>
      </div>
      {/* While a scan of this project is running and nothing has been recorded yet, a "not scanned /
          no vulnerabilities found" empty state would be wrong — the scanners haven't finished. Covers
          both the first scan (nothing recorded at all) and a rescan that hasn't produced new data. */}
      {shown.length === 0 ? (
        scanning && findings.length === 0 ? (
          <div className="paper">
            <Empty icon={<Loader2 className="spin" />} title={t("find.scanRunningTitle")}>{t("find.scanRunningBody")}</Empty>
          </div>
        ) : (
        <div className="paper">
          <Empty title={findings.length === 0 ? (project.last_scan_at ? t("assets.pfNoneFound") : t("assets.pfNotScanned")) : t("assets.pfNothingHere")} actions={findings.length === 0 ? <Button size="sm" icon={<RefreshCw className={scanning ? "spin" : ""} />} busy={scanning} onClick={onScan}>{t("assets.scanNow")}</Button> : null}>
            {findings.length === 0 && project.last_scan_at ? t("assets.pfNoneFoundBody") : findings.length === 0 ? (project.source_type === "machine" ? t("assets.pfRunScanMachine") : t("assets.pfRunScan")) : t("assets.pfPickOther")}
          </Empty>
        </div>
        )
      ) : (
        <div className="paper" style={{ overflow: "hidden" }}>
          <table className="tbl">
            <thead><tr><th style={{ width: 86 }}>{t("find.thSeverity")}</th><th>{t("find.thVuln")}</th><th>{t("find.thComponent")}</th><th style={{ width: 90 }}>{t("find.thStatus")}</th><th style={{ width: 90 }}>{t("find.thFix")}</th><th style={{ width: 80 }}>{t("find.thScore")}</th></tr></thead>
            <tbody>
              {shown.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || (b.score ?? 0) - (a.score ?? 0)).map((f) => {
                const ev = evMap.get(f.id);
                return (
                  <tr key={f.id}>
                    <td><SeverityBadge severity={f.severity} short /></td>
                    <td>
                      <div className="t-title"><Link to={withReturn(`/findings/${f.id}`, q)} className="row-link" onClick={(e) => e.stopPropagation()}>{f.cve_id ?? f.vuln_id}</Link>{f.kev ? <span className="red" style={{ fontSize: 11, fontWeight: 700, marginLeft: 6 }}>KEV</span> : null}</div>
                      <div className="t-sub clamp-2" style={{ maxWidth: 420 }}>{trunc(f.cve_title ?? "", 120)}</div>
                    </td>
                    <td><span className="mono" style={{ fontSize: 12.5 }}>{f.component_name} {f.component_version ?? ""}</span><div className="t-sub">{ecosystemLabel(f.ecosystem)}</div></td>
                    <td><StatusPill status={f.status} /></td>
                    <td>{f.fix_versions[0] && f.fix_versions[0] !== "*" ? <span className="mono green" style={{ fontSize: 12 }}>→ {f.fix_versions[0]}</span> : <span className="faint">—</span>}{ev && f.status === "verified" ? <div className="t-sub green">{t("ov.confirmedByRescan")}</div> : ev && f.status === "resolved" ? <div className="t-sub amber">{t("find.awaiting")}</div> : null}</td>
                    <td><Score score={f.score} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function sevRank(s: string) { return s === "critical" ? 4 : s === "high" ? 3 : s === "medium" ? 2 : s === "low" ? 1 : 0; }

function ProjectComponents({ projectId, components }: { projectId: string; components: Component[] }) {
  const [routeQuery] = useQueryState();
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [eco, setEco] = useState("");
  const [only, setOnly] = useState<"all" | "vuln" | "outdated" | "direct">("all");
  const ecos = useMemo(() => Array.from(new Set(components.map((c) => c.ecosystem))).sort(), [components]);
  const filtered = components.filter((c) => (eco ? c.ecosystem === eco : true) && (only === "vuln" ? c.open_findings > 0 : only === "outdated" ? isOutdated(c) : only === "direct" ? c.direct : true) && (!q || c.name.toLowerCase().includes(q.toLowerCase()) || (c.version ?? "").includes(q) || (c.purl ?? "").toLowerCase().includes(q.toLowerCase())));
  return (
    <div>
      <div className="row gap-6 wrap" style={{ marginBottom: 10 }}>
        <div className="searchbox" style={{ width: 240 }}><input style={{ height: 28 }} value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("assets.filterComponentsPh")} aria-label={t("assets.ariaFilterComponents")} /><Box className="sb-ic" style={{ top: 7 }} aria-hidden /></div>
        <select className="select sm" value={eco} onChange={(e) => setEco(e.target.value)} aria-label={t("assets.ariaEco")}><option value="">{t("assets.allEcos")}</option>{ecos.map((e) => <option key={e} value={e}>{ecosystemLabel(e)} ({components.filter((c) => c.ecosystem === e).length})</option>)}</select>
        <Segmented value={only} onChange={setOnly} options={[{ value: "all", label: t("find.segAll"), count: components.length }, { value: "vuln", label: t("assets.segVulnerable"), count: components.filter((c) => c.open_findings > 0).length }, { value: "outdated", label: t("assets.segOutdated"), count: components.filter(isOutdated).length }, { value: "direct", label: t("assets.segDirect"), count: components.filter((c) => c.direct).length }]} />
        <div className="grow" />
        <span className="muted" style={{ fontSize: 12.5 }}>{t("assets.nOf", { a: filtered.length, b: components.length })}</span>
      </div>
      <div className="paper" style={{ overflow: "hidden" }}>
        {filtered.length === 0 ? <Empty icon={<Layers />} title={t("assets.noComponentsMatch")}>{t("assets.noComponentsBody")}</Empty> : (
          <table className="tbl">
            <thead><tr><th>{t("find.thComponent")}</th><th style={{ width: 110 }}>{t("assets.thEco")}</th><th style={{ width: 110 }}>{t("assets.thVersion")}</th><th style={{ width: 150 }}>{t("assets.thLatest")}</th><th style={{ width: 90 }}>{t("assets.thFindings")}</th><th style={{ width: 60 }} /></tr></thead>
            <tbody>
              {filtered.slice(0, 400).map((c) => (
                <tr key={c.id}>
                  <td><div className="t-title mono" style={{ fontWeight: 500 }}><Link to={withReturn(`/assets/${projectId}/components/${c.id}`, routeQuery)} className="row-link" onClick={(e) => e.stopPropagation()}>{c.name}</Link></div><div className="t-sub">{c.direct ? t("assets.depDirect") : c.is_container ? t("assets.depOs") : t("assets.depTransitive")}{c.license ? ` · ${c.license}` : ""}</div></td>
                  <td><EcoChip eco={c.ecosystem} /></td>
                  <td className="mono" style={{ fontSize: 12 }}>{c.version ?? "—"}</td>
                  <td>{isOutdated(c) ? <span className="amber mono" style={{ fontSize: 12 }}><ArrowUpRight size={12} style={{ verticalAlign: -2 }} /> {c.latest_version}</span> : c.latest_version ? <span className="muted mono" style={{ fontSize: 12 }}>{c.version === c.latest_version ? t("assets.upToDate") : c.latest_version}</span> : <span className="faint">—</span>}</td>
                  <td>{c.open_findings > 0 ? <span className="row gap-6"><span className={cls("sev-dot", sev(c.highest_severity))} /><span style={{ fontWeight: 600, fontSize: 12.5 }}>{c.open_findings}</span></span> : <span className="faint">—</span>}</td>
                  <td><ArrowRight size={14} className="faint" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {filtered.length > 400 ? <div className="muted" style={{ fontSize: 12, padding: "8px 12px", borderTop: "1px solid var(--rule)" }}>{t("assets.showing400", { n: filtered.length })}</div> : null}
      </div>
    </div>
  );
}

function isOutdated(c: Component): boolean {
  if (!c.version || !c.latest_version) return false;
  if (c.version === c.latest_version) return false;
  return cmpVersion(c.version, c.latest_version) < 0;
}
function cmpVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[-+]/)[0].split(".").map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[-+]/)[0].split(".").map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d) return d; }
  return 0;
}

function ScanHistory({ runs }: { runs: ScanRun[] }) {
  const { t } = useI18n();
  if (!runs.length) return <div className="paper"><Empty title={t("assets.noScansYet")}>{t("assets.noScansBody")}</Empty></div>;
  return (
    <div className="paper" style={{ overflow: "hidden" }}>
      {runs.map((r, i) => (
        <div key={r.id} style={{ borderBottom: i === runs.length - 1 ? 0 : "1px solid var(--rule)", padding: "12px 16px" }}>
          <div className="row gap-8 wrap">
            {/* S13 + Sandra#5: translated run status and trigger (the "api" trigger
                previously showed its raw value; the helper passes unknown triggers
                through untranslated). */}
            <Chip tone={runStatusTone(r.status)}>{runStatusLabel(t, r.status)}</Chip>
            <span style={{ fontWeight: 600, fontSize: 13.5 }} title={r.trigger === "api" ? t("assets.trigApiTip") : undefined}>{triggerLabel(t, r.trigger)}</span>
            <span className="muted" style={{ fontSize: 12.5 }} title={new Date(r.started_at).toLocaleString()}>{dayStamp(r.started_at)} · {duration(r.duration_ms)}</span>
            <div className="grow" />
            <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-3)" }}>{t("assets.nComponents", { n: r.components ?? 0, s: (r.components ?? 0) === 1 ? "" : "s" })}</span>
          </div>
          <div className="row gap-12 wrap" style={{ marginTop: 6, fontSize: 12.5 }}>
            {r.findings_new > 0 ? <span className="red">{t("assets.runNew", { n: r.findings_new })}</span> : null}
            {r.resolved_now > 0 ? <span className="amber">{t("assets.runResolved", { n: r.resolved_now, s: "" })}</span> : null}
            {r.verified_now > 0 ? <span className="green">{t("assets.runVerified", { n: r.verified_now, s: "" })}</span> : null}
            {r.reopened > 0 ? <span className="red">{t("assets.runReopened", { n: r.reopened, s: "" })}</span> : null}
            {r.findings_new + r.resolved_now + r.verified_now + r.reopened === 0 ? <span className="muted">{t("assets.runUnchanged", { n: r.findings_total, s: "" })}</span> : null}
          </div>
          {r.error ? <div className="banner err" style={{ margin: "8px 0 0", padding: "6px 10px" }}>{r.error}</div> : null}
          {r.engines?.length ? (
            <div className="row gap-8 wrap" style={{ marginTop: 8 }}>
              {r.engines.map((e, j) => (
                <span key={j} className="row gap-6 chip outline" title={e.detail} style={{ height: 22 }}>
                  <span className={cls("health-dot", e.status === "ok" ? "ok" : e.status === "skipped" || e.status === "disabled" ? "idle" : "warn")} />
                  {/* S13: translated engine status (was the raw "skipped"/"not-installed"/… value);
                      "ok" keeps showing the findings count, like before. */}
                  {e.engine}{e.version ? ` ${e.version}` : ""} · {e.status === "ok" ? `${e.findings} ${t("w.findings")}` : engineStatusLabel(t, e.status)}{e.duration_ms ? ` · ${duration(e.duration_ms)}` : ""}
                </span>
              ))}
            </div>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export function ComponentPage({ projectId, id }: { projectId: string; id: string }) {
  const { t } = useI18n();
  const [routeQuery] = useQueryState();
  const { data, loading, error, reload } = useAsync(() => api.component(id), [id]);
  const { data: projects } = useAsync(() => api.projects(), []);
  const { toast } = useStore();
  const [fixing, setFixing] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  if (loading && !data) return <PageLoading />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!data) return null;
  const { component: c, findings, depends_on, required_by } = data;
  const outdated = isOutdated(c);

  const runFix = async (apply: boolean) => {
    setBusy(true);
    try {
      // Apply gate (M-02): "Prepare the update" is a preview and writes nothing;
      // only the explicit Apply in the preview result edits lockfiles.
      const r = await api.componentFix(id, { apply });
      setResult(r);
      if (apply && r.updated_files.length) toast(r.updated_files.length > 1 ? t("assets.toastUpdatedFilesMany", { n: r.updated_files.length, name: c.name, version: r.version ?? "" }) : t("assets.toastUpdatedFilesOne", { name: c.name, version: r.version ?? "" }), "ok");
    }
    catch (e: any) { toast(e.message ?? t("assets.toastFixFailed"), "error"); }
    finally { setBusy(false); }
  };

  return (
    <div className="page narrow">
      <div className="crumbs">
        <button onClick={() => navigate(returnTo("/assets", routeQuery))}>{t("nav.assets")}</button><span>/</span>
        <button onClick={() => navigate(returnTo(`/assets/${projectId}`, routeQuery))}>{projects?.find((x) => x.id === projectId)?.name ?? `${projectId.slice(0, 8)}…`}</button><span>/</span><span className="mono">{c.name}</span>
      </div>
      <PageHead
        title={<span className="row gap-10 wrap">{c.name} <span className="mono" style={{ fontSize: 17, fontWeight: 500, color: "var(--ink-3)" }}>{c.version ?? ""}</span></span>}
        sub={<span>{ecosystemLabel(c.ecosystem)} · {c.direct ? t("assets.cpSubDirect") : c.is_container ? t("assets.cpSubContainer") : t("assets.cpSubTransitive")}{c.license ? ` · ${c.license}` : ""}</span>}
        actions={outdated ? <Chip tone="amber"><ArrowUpRight size={12} /> {t("assets.availableChip", { v: c.latest_version ?? "" })}</Chip> : null}
      />

      <div className="split">
        <div>
          {findings.length ? (
            <>
              <SectionHead title={t("assets.cpFindingsTitle")} meta={`${findings.length}`} />
              <div className="paper" style={{ overflow: "hidden" }}>
                {findings.map((f) => (
                  <Link key={f.id} to={withReturn(`/findings/${f.id}`, routeQuery)} className="row top" style={{ width: "100%", padding: "12px 14px", border: 0, borderBottom: "1px solid var(--rule)", background: "none", textAlign: "left", cursor: "pointer", gap: 12 }}>
                    <SeverityBadge severity={f.severity} short />
                    <div className="grow">
                      <div className="t-title"><span className="row-link">{f.cve_id ?? f.vuln_id}</span>{f.kev ? <span className="red" style={{ fontSize: 11, fontWeight: 700, marginLeft: 6 }}>KEV</span> : null}</div>
                      <div className="t-sub">{trunc(f.cve_title ?? f.cve_summary ?? "", 130)}</div>
                      <div className="row gap-6" style={{ marginTop: 4 }}><StatusPill status={f.status} />{f.fix_versions.filter((v) => v !== "*").length ? <Chip mono tone="green">{t("cd.fixChip", { v: f.fix_versions.filter((v) => v !== "*").slice(0, 3).join(", ") })}</Chip> : null}</div>
                    </div>
                    <Score score={f.score} />
                  </Link>
                ))}
              </div>
            </>
          ) : (
            <div className="paper"><Empty icon={<Check />} title={t("assets.cpNoneTitle")}>{t("assets.cpNoneBody")}</Empty></div>
          )}

          {c.purl ? <div style={{ marginTop: 18 }}><div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>{t("assets.pkgUrl")}</div><CodeLine command={c.purl} /></div> : null}
          {c.cpe ? <div style={{ marginTop: 10 }}><div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>CPE</div><CodeLine command={c.cpe} /></div> : null}
        </div>

        <div className="col gap-16 sticky-side">
          <div className="paper panel-pad">
            <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 8 }}>{t("assets.updateTitle")}</div>
            {findings.some((f) => f.fix_versions.some((v) => v !== "*")) ? (
              <>
                <p style={{ fontSize: 13, color: "var(--ink-2)", margin: "0 0 10px" }}>{t("assets.updatePara")}</p>
                <Button variant="primary" icon={<Play />} busy={busy} onClick={() => runFix(false)}>{t("assets.prepareUpdate")}</Button>
                {result ? (
                  !result.applied ? (
                    // Preview (M-02 apply gate): what WOULD change, nothing written yet.
                    <div className="box quiet" style={{ marginTop: 12 }}>
                      <div className="box-k">{t("assets.previewTitle")}</div>
                      {result.updated_files.length ? (
                        <div style={{ marginTop: 6 }}>
                          <div style={{ fontSize: 12.5, marginBottom: 4 }}>{t("assets.previewWouldEdit")}</div>
                          {result.updated_files.map((f: string) => <div key={f} className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{f}</div>)}
                        </div>
                      ) : (
                        <div className="muted" style={{ fontSize: 12.5, marginTop: 6 }}>{t("assets.previewNoEdit")}</div>
                      )}
                      <div style={{ marginTop: 8 }}>{result.command ? <CodeLine command={result.command} /> : <div className="muted" style={{ fontSize: 12 }}>{t("fd.diyFallback", { name: c.name, v: result.version })}</div>}</div>
                      {result.skipped?.length ? <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{t("assets.manualSteps")}<ul className="prose" style={{ margin: "4px 0 0", paddingLeft: 16 }}>{result.skipped.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></div> : null}
                      <div style={{ marginTop: 10 }}>
                        <Button variant="primary" icon={<Play />} busy={busy} onClick={() => runFix(true)}>{t("assets.applyNow")}</Button>
                      </div>
                    </div>
                  ) : (
                  <div style={{ marginTop: 12 }}>
                    {result.updated_files.length ? (
                      <div className="box ok">
                        <div className="box-k" style={{ color: "var(--green)" }}><Check size={13} />{t("assets.updatedTo", { name: c.name, version: result.version })}</div>
                        {result.updated_files.map((f: string) => <div key={f} className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{f}</div>)}
                        <div style={{ marginTop: 8 }}><Button size="sm" icon={<RefreshCw />} onClick={async () => { try { await api.projectScan(projectId); toast(t("assets.toastRescan"), "info"); navigate(`/assets/${projectId}`); } catch (e: any) { toast(e.message, "error"); } }}>{t("assets.rescanVerify")}</Button></div>
                      </div>
                    ) : (
                      <div className="box quiet">
                        <div className="box-k">{t("assets.runThis")}</div>
                        {result.command ? <CodeLine command={result.command} /> : <div className="muted" style={{ fontSize: 12 }}>{t("fd.diyFallback", { name: c.name, v: result.version })}</div>}
                        {result.skipped?.length ? <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{t("assets.manualSteps")}<ul className="prose" style={{ margin: "4px 0 0", paddingLeft: 16 }}>{result.skipped.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></div> : null}
                        <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{t("assets.afterUpdate")}</div>
                      </div>
                    )}
                  </div>
                  )
                ) : null}
              </>
            ) : (
              <p style={{ fontSize: 13, color: "var(--ink-2)", margin: 0 }}>{t("assets.noFixVersion")}{outdated ? <> {t("assets.newerExists")}<b className="mono">{c.latest_version}</b>.</> : null}</p>
            )}
            {outdated ? (
              <div style={{ marginTop: 12, borderTop: "1px dashed var(--rule-2)", paddingTop: 10 }}>
                <div className="muted" style={{ fontSize: 12 }}>{t("assets.installedLatest", { v: c.version ?? "", l: c.latest_version ?? "", checked: c.latest_check_at ? t("assets.checked", { t: relativeTime(c.latest_check_at) }) : "" })}</div>
              </div>
            ) : null}
          </div>

          <div className="paper panel-pad">
            <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 6 }}>{t("assets.relationships")}</div>
            <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}>{t("assets.dependsOn", { n: depends_on.length })}</div>
            {depends_on.length === 0 ? <div className="faint" style={{ fontSize: 12.5 }}>{t("assets.noneInSbom")}</div> : <div className="chips">{depends_on.slice(0, 30).map((d) => <button key={d.id} className="chip mono" style={{ cursor: "pointer", border: 0 }} onClick={() => navigate(withReturn(`/assets/${projectId}/components/${d.id}`, routeQuery))}>{d.name} {d.version ?? ""}</button>)}</div>}
            <div className="muted" style={{ fontSize: 12, fontWeight: 550, margin: "12px 0 4px" }}>{t("assets.requiredBy", { n: required_by.length })}</div>
            {required_by.length === 0 ? <div className="faint" style={{ fontSize: 12.5 }}>{t("assets.topLevel")}</div> : <div className="chips">{required_by.slice(0, 30).map((d) => <button key={d.id} className="chip mono" style={{ cursor: "pointer", border: 0 }} onClick={() => navigate(withReturn(`/assets/${projectId}/components/${d.id}`, routeQuery))}>{d.name} {d.version ?? ""}</button>)}</div>}
          </div>
        </div>
      </div>
    </div>
  );
}

function EditProjectModal({ p, onClose, onSaved }: { p: Project; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const [name, setName] = useState(p.name);
  const [desc, setDesc] = useState(p.description ?? "");
  const [path, setPath] = useState(p.local_path ?? "");
  const [uri, setUri] = useState(p.source_uri ?? "");
  const [tags, setTags] = useState(p.tags.join(", "));
  // Exclude patterns are entered comma- or newline-separated (WP4)
  const [excludes, setExcludes] = useState((p.exclude_patterns ?? []).join("\n"));
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try {
      const patch: any = { name: name.trim(), description: desc.trim() || null, tags: tags.split(",").map((x) => x.trim()).filter(Boolean) };
      patch.exclude_patterns = excludes.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
      if (p.source_type === "local" || p.source_type === "sbom") patch.local_path = path.trim() || null;
      else if (p.source_type !== "machine") patch.source_uri = uri.trim() || null; // machine has no path/URI
      await api.projectUpdate(p.id, patch); toast(t("assets.projectUpdated"), "ok"); onSaved(); onClose();
    } catch (e: any) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  return (
    <Modal title={t("assets.editTitle", { name: p.name })} onClose={onClose} width={560} footer={<><Button onClick={onClose}>{t("w.cancel")}</Button><Button variant="primary" busy={busy} onClick={save}>{t("rem.save")}</Button></>}>
      <div className="form-grid">
        <div className="field"><label htmlFor="ep-name">{t("wl.name")}</label><input id="ep-name" className="input" value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="field"><label htmlFor="ep-tags">{t("assets.fTags")}</label><input id="ep-tags" className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="production, api" /></div>
        {p.source_type === "local" || p.source_type === "sbom" ? (
          <div className="field full"><label htmlFor="ep-path">{t("assets.fPathFile")}</label><div className="row gap-6"><input id="ep-path" className="input mono grow" style={{ fontSize: 12.5 }} value={path} onChange={(e) => setPath(e.target.value)} title={path || undefined} /><Button icon={<FolderOpen />} onClick={async () => { const r = await pickPath({ directory: p.source_type === "local", title: t("assets.chooseShort") }); if (r) setPath(r); }}>{t("assets.browse")}</Button></div></div>
        ) : p.source_type === "machine" ? null : (
          <div className="field full"><label htmlFor="ep-uri">{p.source_type === "image" ? t("assets.fImage") : t("assets.fUri")}</label><input id="ep-uri" className="input mono" style={{ fontSize: 12.5 }} value={uri} onChange={(e) => setUri(e.target.value)} /></div>
        )}
        {(p.source_type === "local" || p.source_type === "git") ? (
          <div className="field full"><label htmlFor="ep-exclude">{t("assets.fExclude")}</label><textarea id="ep-exclude" className="textarea mono" rows={3} value={excludes} onChange={(e) => setExcludes(e.target.value)} placeholder={t("assets.fExcludePh")} /><div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>{t("assets.fExcludeHint")}</div></div>
        ) : null}
        <div className="field full"><label htmlFor="ep-desc">{t("assets.fDesc")}</label><input id="ep-desc" className="input" value={desc} onChange={(e) => setDesc(e.target.value)} /></div>
      </div>
    </Modal>
  );
}

function ImportSbomModal({ projectId, onClose, onDone }: { projectId: string; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      // The API accepts SBOM replacement through project update for sbom projects: rescan with new path
      await api.projectUpdate(projectId, { local_path: path.trim() });
      await api.projectScan(projectId);
      toast(t("assets.toastSbomReplaced"), "ok");
      onDone(); onClose();
    } catch (e: any) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  return (
    <Modal title={t("assets.replaceModal")} onClose={onClose} footer={<><Button onClick={onClose}>{t("w.cancel")}</Button><Button variant="primary" busy={busy} disabled={!path.trim()} onClick={go}>{t("assets.importAndScan")}</Button></>}>
      <div className="field"><label htmlFor="isb">{t("assets.fSbomPath")}</label><div className="row gap-6"><input id="isb" className="input mono grow" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/path/to/sbom.cdx.json" title={path || undefined} /><Button icon={<FolderOpen />} onClick={async () => { const r = await pickPath({ directory: false, title: t("assets.pickSbom") }); if (r) setPath(r); }}>{t("assets.browse")}</Button></div></div>
    </Modal>
  );
}
