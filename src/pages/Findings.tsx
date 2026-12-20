import { useEffect, useMemo, useState } from "react";
import { ArrowRight, CheckCircle2, Filter, Flame, ListFilter, Loader2, Plus, RefreshCw, Search, ShieldCheck, Wrench, X } from "lucide-react";
import { api } from "../lib/api";
import { epssMissing, findingsCountBases, hasFixAvailable, sortFindings, suggestedPriority, type FindingsSort } from "../lib/findings";
import type { Finding } from "../lib/types";
import { cls, ecosystemLabel, pct, PRIORITY_LABEL, priorityLabel, relativeTime, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Link, navigate, useQueryState, withReturn } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import { Banner, Button, Chip, EcoChip, Empty, ErrorState, KevTag, Modal, PageHead, Score, Segmented, SeverityBadge, Skeleton, StatusPill } from "../components/ui";

/** Header button of a sortable column (P2.12) — visually a table header, focusable button. */
const TH_SORT_BTN: React.CSSProperties = { background: "none", border: 0, padding: 0, font: "inherit", color: "inherit", cursor: "pointer", textAlign: "inherit" };

/**
 * Priority column cell (Petra#1/Marcus#2): a stored priority renders as before;
 * when none is stored, a clearly labelled "suggested" chip may appear (display-only
 * — filter and sort still key on the stored `f.priority`, never on the suggestion).
 */
function PriorityCell({ f }: { f: Finding }) {
  const { t } = useI18n();
  if (f.priority && f.priority !== "none") {
    return <Chip tone={f.priority === "urgent" ? "red" : f.priority === "high" ? "amber" : undefined}>{priorityLabel(f.priority)}</Chip>;
  }
  const sp = suggestedPriority(f);
  if (!sp) return <span className="faint">—</span>;
  return <Chip tone={sp === "urgent" ? "red" : "amber"} title={t("prio.suggestedTitle")}>{t(sp === "urgent" ? "prio.suggestedUrgent" : "prio.suggestedHigh")}</Chip>;
}

export function FindingsPage() {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const { status: engineStatus, exposure } = useStore();
  const { data: projects, error: projectsError } = useAsync(() => api.projects(), []);
  const status = q.status ?? "open,in_progress";
  const severity = q.severity ?? "";
  const project = q.project ?? "";
  const kev = q.kev === "1";
  // P2.12: client-side "Fix available" filter + sort — same URL convention as the graph
  // filters (gkev/gfix in src/lib/graph/filters.ts): boolean = "1", absent = default.
  const fix = q.fix === "1";
  const sort: FindingsSort | undefined = q.sort === "epss" || q.sort === "score" ? q.sort : undefined;
  const unassigned = q.unassigned === "1";
  const prio = q.priority ?? "";
  const text = q.q ?? "";
  const [search, setSearch] = useState(text);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [taskOpen, setTaskOpen] = useState(false);

  useEffect(() => { setSearch(text); }, [text]);
  useEffect(() => { const tm = window.setTimeout(() => { if (search !== text) setQ({ q: search || undefined }); }, 250); return () => clearTimeout(tm); }, [search]); // eslint-disable-line
  useEffect(() => { setSel(new Set()); }, [status, severity, project, kev, fix, unassigned, prio, text]);

  const { data, loading, error, reload } = useAsync(() => api.findings({ status, severity: severity || undefined, project_id: project || undefined, kev: kev ? "true" : undefined, unassigned: unassigned ? "true" : undefined, q: text || undefined }), [status, severity, project, kev, unassigned, text]);
  const filtered = useMemo(() => {
    let rows = data ?? [];
    if (prio) rows = rows.filter((f) => f.priority === prio);
    if (fix) rows = rows.filter(hasFixAvailable);
    // Deterministic client sort (severity → score → KEV by default; epss/score selectable).
    return sortFindings(rows, sort);
  }, [data, prio, fix, sort]);

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const f of data ?? []) c[f.status] = (c[f.status] ?? 0) + 1;
    return c;
  }, [data]);

  // B13: "Awaiting verification" must show its count on the default view too. The default
  // loads ?status=open,in_progress, so `counts` above never sees resolved rows. Instead of a
  // second fetch we reuse the /exposure payload the store already loads and refreshes globally
  // (store.tsx) — its `resolved_unverified` is exactly COUNT(status='resolved') (exposure.rs).
  // The button clears project/severity filters on click, so the global number matches what the
  // click delivers. `counts.resolved` stays as the fallback until exposure has loaded (and when
  // the resolved tab is already open, where the rows carry the same number).
  const awaitingCount = exposure ? exposure.resolved_unverified : (counts.resolved ?? 0);

  // S12: labeled counting bases for the global list — open = exposure.open_findings
  // (status open/in_progress, the default tab), awaiting = resolved_unverified,
  // total = their sum. Same helper and vocabulary as the project cards and tab line.
  const bases = exposure ? findingsCountBases(exposure.open_findings, exposure.resolved_unverified) : null;

  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const allSelected = filtered.length > 0 && filtered.every((f) => sel.has(f.id));

  const filtersOn = [severity, project, kev ? "1" : "", fix ? "1" : "", unassigned ? "1" : "", prio, text].filter(Boolean).length;
  const clearFilters = () => { setSearch(""); setQ({ severity: undefined, project: undefined, kev: undefined, fix: undefined, sort: undefined, unassigned: undefined, priority: undefined, q: undefined }); };

  // A scan of the filtered project is running right now (engine active task "scan:{projectId}",
  // same key Shell.tsx reads from status.active). While it runs, an empty result would claim
  // "no findings" — but the scanners haven't finished, so first scan and rescan both show the
  // scanning state instead of any empty state.
  const scanActiveForProject = !!project && (engineStatus?.active ?? []).includes(`scan:${project}`);

  return (
    <div className="page">
      <PageHead title={t("nav.findings")} sub={t("find.sub")} actions={<>
        <Button icon={<ShieldCheck />} variant={awaitingCount > 0 ? "primary" : undefined} onClick={() => setQ({ status: "resolved", severity: undefined, project: undefined, kev: undefined, fix: undefined })} title={bases ? t("find.basesTotalLine", bases) : undefined}>{t("find.awaiting")}{awaitingCount > 0 ? ` (${awaitingCount})` : ""}</Button>
      </>} />

      {projectsError ? <Banner tone="err">{projectsError}</Banner> : null}
      <div className="row gap-8 wrap" style={{ marginBottom: 10 }}>
        <Segmented value={status} onChange={(v) => setQ({ status: v, severity: undefined, project: undefined, kev: undefined, fix: undefined, unassigned: undefined, priority: undefined })} options={[
          { value: "open,in_progress", label: t("st.open") }, { value: "resolved", label: t("find.awaiting") }, { value: "verified", label: t("st.verified") }, { value: "ignored", label: t("st.ignored") }, { value: "all", label: t("find.segAll") },
        ]} />
        <div className="grow" />
        {/* Yuki#5: 290px — the JA placeholder "CVE、コンポーネント、プロジェクト" needs
            ~220px of usable width; 230px cut it off (JA chars are full-width). */}
        <div className="searchbox" style={{ width: 290 }}><input style={{ height: 28, paddingLeft: 28 }} value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t("find.searchPh")} aria-label={t("find.searchAria")} /><Search className="sb-ic" style={{ top: 7 }} aria-hidden /></div>
        <select className="select sm" value={severity} onChange={(e) => setQ({ severity: e.target.value || undefined })} aria-label={t("feed.ariaSeverity")}><option value="">{t("feed.anySeverity")}</option><option value="critical">{t("sev.critical")}</option><option value="high">{t("sev.high")}</option><option value="medium">{t("sev.medium")}</option><option value="low">{t("sev.low")}</option><option value="unknown">{t("sev.unknown")}</option></select>
        <select className="select sm" value={project} onChange={(e) => setQ({ project: e.target.value || undefined })} aria-label={t("find.ariaProject")}><option value="">{t("find.allProjects")}</option>{(projects ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="select sm" value={prio} onChange={(e) => setQ({ priority: e.target.value || undefined })} aria-label={t("find.ariaPriority")}><option value="">{t("find.anyPriority")}</option>{Object.keys(PRIORITY_LABEL).map((k) => <option key={k} value={k}>{priorityLabel(k)}</option>)}</select>
        <button className={cls("btn sm", kev && "primary")} onClick={() => setQ({ kev: kev ? undefined : "1" })} title={t("find.kevTitle")}><Flame size={13} />{t("find.kevOnly")}</button>
        {/* P2.12: "Fix available" — client-side filter over the loaded rows, combinable with KEV. */}
        <button className={cls("btn sm", fix && "primary")} onClick={() => setQ({ fix: fix ? undefined : "1" })} title={t("find.fixAvailTitle")}><Wrench size={13} />{t("find.fixAvail")}</button>
        <button className={cls("btn sm", unassigned && "primary")} onClick={() => setQ({ unassigned: unassigned ? undefined : "1" })} title={t("find.noTaskTitle")}>{t("find.noTask")}</button>
        {filtersOn > 0 ? <button className="btn sm ghost" onClick={clearFilters}><X />{t("find.clear")}</button> : null}
      </div>

      {sel.size > 0 ? (
        <div className="banner info" style={{ marginBottom: 12 }}>
          <ListFilter size={15} />
          <span><b>{t("find.selected", { n: sel.size })}</b></span>
          <div className="b-act row gap-8">
            <Button size="sm" variant="primary" icon={<Plus />} onClick={() => setTaskOpen(true)}>{t("find.createTask")}</Button>
            <Button size="sm" variant="ghost" onClick={() => setSel(new Set())}>{t("find.clearSelection")}</Button>
          </div>
        </div>
      ) : null}

      {error ? <ErrorState message={error} onRetry={reload} /> : loading && !data ? (
        <div className="paper">{[0, 1, 2, 3].map((i) => <div key={i} style={{ padding: 14 }}><Skeleton h={15} w="55%" /><div style={{ height: 6 }} /><Skeleton h={12} w="35%" /></div>)}</div>
      ) : filtered.length === 0 && scanActiveForProject ? (
        <div className="paper">
          <Empty icon={<Loader2 className="spin" />} title={t("find.scanRunningTitle")}>{t("find.scanRunningBody")}</Empty>
        </div>
      ) : filtered.length === 0 ? (
        <div className="paper">
          {status === "resolved" ? <Empty icon={<CheckCircle2 />} title={t("find.emptyResolvedTitle")} actions={<Link to="/findings?status=open,in_progress" className="btn sm">{t("find.backToOpen")}</Link>}>{t("find.emptyResolvedBody")}</Empty>
            : status === "verified" ? <Empty icon={<ShieldCheck />} title={t("exp.noVerifiedFixes")}>{t("find.emptyVerifiedBody")}</Empty>
            : filtersOn > 0 ? <Empty title={t("find.emptyFiltersTitle")} actions={<Button size="sm" onClick={clearFilters}>{t("feed.clearFiltersBtn")}</Button>}>{t("find.emptyFiltersBody")}</Empty>
            : <Empty icon={<Search />} title={t("find.emptyOpenTitle")} actions={<Link to="/assets?add=1" className="btn sm">{t("ov.goToAssets")}</Link>}>{t("find.emptyOpenBody")}</Empty>}
        </div>
      ) : (
        <div className="paper" style={{ overflow: "hidden" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th style={{ width: 34 }}><label style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", width: 24, height: 24, cursor: "pointer" }}><input type="checkbox" aria-label={t("find.selectAll")} checked={allSelected} onChange={() => setSel(allSelected ? new Set() : new Set(filtered.map((f) => f.id)))} style={{ width: 16, height: 16, accentColor: "var(--ink)", margin: 0 }} /></label></th>
                <th style={{ width: 82 }}>{t("find.thSeverity")}</th>
                <th>{t("find.thVuln")}</th>
                <th style={{ width: 210 }}>{t("find.thComponent")}</th>
                <th style={{ width: 96 }}>{t("find.thStatus")}</th>
                <th style={{ width: 90 }}>{t("find.thFix")}</th>
                <th style={{ width: 92 }}>
                  {/* P2.12: clickable sort toggles — click sorts, click again resets to the
                      default order (severity → score → KEV). "EPSS" is a controlled glossary
                      term and stays untranslated, like "SBOM". */}
                  <button type="button" onClick={() => setQ({ sort: sort === "score" ? undefined : "score" })} title={t("ui2.sortScoreTitle")} style={TH_SORT_BTN}>{t("find.thScore")}{sort === "score" ? " ↓" : ""}</button>
                </th>
                <th style={{ width: 66 }}>
                  {/* Diana#8: the tooltip now says WHAT the column means (exploitation
                      likelihood vs. severity), not only how to click it. */}
                  <button type="button" onClick={() => setQ({ sort: sort === "epss" ? undefined : "epss" })} title={t("ui2.sortEpssTitle")} style={TH_SORT_BTN}>EPSS{sort === "epss" ? " ↓" : ""}</button>
                </th>
                <th style={{ width: 80 }}>{t("find.thPriority")}</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((f) => (
                <tr key={f.id}>
                  <td onClick={(e) => e.stopPropagation()} style={{ padding: 0 }}><label style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", width: 24, height: 24, cursor: "pointer" }}><input type="checkbox" aria-label={t("find.selectOne", { id: f.cve_id ?? f.vuln_id })} checked={sel.has(f.id)} onChange={() => toggle(f.id)} style={{ width: 16, height: 16, accentColor: "var(--ink)", margin: 0 }} /></label></td>
                  <td><SeverityBadge severity={f.severity} short /></td>
                  <td>
                    <div className="t-title"><Link to={withReturn(`/findings/${f.id}`, q)} className="row-link" onClick={(e) => e.stopPropagation()}>{f.cve_id ?? f.vuln_id}</Link>{f.kev ? <span style={{ marginLeft: 6 }}><KevTag /></span> : null}</div>
                    <div className="t-sub clamp-2" style={{ maxWidth: 420 }}>{trunc(f.cve_title ?? "", 110)}</div>
                  </td>
                  <td><div className="mono" style={{ fontSize: 12.5 }}>{trunc(f.component_name, 22)} <span className="muted">{f.component_version ?? ""}</span></div><div className="t-sub">{trunc(f.project_name, 22)} · {ecosystemLabel(f.ecosystem)}</div></td>
                  <td><StatusPill status={f.status} /></td>
                  {/* Yuki#12: fix versions can be 40-char git hashes — nowrap + ellipsis
                      inside the 90px column, full value in the tooltip. */}
                  <td>{f.fix_versions[0] && f.fix_versions[0] !== "*" ? <span className="mono green" style={{ fontSize: 12, fontWeight: 500, display: "inline-block", maxWidth: 66, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "bottom" }} title={f.fix_versions[0]}>→ {f.fix_versions[0]}</span> : <span className="faint" style={{ fontSize: 12 }}>{f.fix_state === "fixed" ? t("find.fixUpgrade") : f.fix_state === "not-fixed" ? t("find.noFix") : "—"}</span>}</td>
                  <td><Score score={f.score} /></td>
                  {/* Diana#8: EPSS as a percent; a stored 0.0 is real data and shows
                      "0.0%", a missing/non-finite EPSS shows "—" instead of an
                      unexplained empty cell. Same tooltip as the feed's EPSS chip. */}
                  <td className="mono" style={{ fontSize: 12 }} title={t("feed.epssTitle")}>{epssMissing(f.epss) ? <span className="faint">—</span> : pct(f.epss as number, 1)}</td>
                  <td><PriorityCell f={f} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="faint" style={{ fontSize: 12, padding: "8px 12px", borderTop: "1px solid var(--rule)" }}>
            {filtered.length} {t(filtered.length === 1 ? "w.finding" : "w.findings")}
            {/* S12: on the unfiltered default view the shown number IS the "open" base —
                label it and point at the other bases (awaiting, total) from the same
                exposure payload. With filters on, the row count is a filtered subset,
                so no global bases are claimed there. */}
            {bases && status === "open,in_progress" && filtersOn === 0 ? ` · ${t("find.basesTotalLine", bases)}` : ""}
          </div>
        </div>
      )}

      {/* Consistent with the finding page: the modal toasts “Task … created”, the app opens the
          new task so the user sees which findings were linked (the selection was consumed anyway). */}
      {taskOpen ? <CreateTaskModal findingIds={Array.from(sel)} onClose={() => setTaskOpen(false)} onCreated={(tid) => { setTaskOpen(false); setSel(new Set()); navigate(withReturn(`/remediation/tasks/${tid}`, q)); }} /> : null}
    </div>
  );
}

export function CreateTaskModal({ findingIds, onClose, onCreated, findingId }: { findingIds: string[]; onClose: () => void; onCreated: (taskId: string) => void; findingId?: string }) {
  const { t } = useI18n();
  const { toast, bump } = useStore();
  const [title, setTitle] = useState(findingIds.length > 1 ? t("find.defaultTitleMany", { n: findingIds.length }) : "");
  const [owner, setOwner] = useState("");
  const [due, setDue] = useState("");
  const [priority, setPriority] = useState("medium");
  const [desc, setDesc] = useState("");
  const [busy, setBusy] = useState(false);
  const [titleError, setTitleError] = useState<string | null>(null);
  useEffect(() => {
    if (findingIds.length === 1 && !title) {
      api.finding(findingIds[0]).then((d) => setTitle(t("find.autoTitle", { cve: d.finding.cve_id ?? d.finding.vuln_id, comp: d.finding.component_name }))).catch(() => {});
    }
  }, []); // eslint-disable-line
  const submit = async () => {
    if (!title.trim()) { setTitleError(t("find.titleError")); return; }
    setTitleError(null);
    setBusy(true);
    try {
      const task = await api.taskCreate({ title: title.trim(), description: desc.trim() || undefined, owner: owner.trim() || undefined, due_date: due || undefined, priority, finding_ids: findingIds });
      toast(t("find.toastCreated", { t: task.title }), "ok"); bump(); onCreated(task.id); onClose();
    } catch (e: any) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  return (
    <Modal title={t("find.modalTitle")} icon={<ListFilter size={16} />} onClose={onClose} width={540} footer={<><Button onClick={onClose}>{t("w.cancel")}</Button><Button variant="primary" busy={busy} disabled={!title.trim()} onClick={submit}>{t("find.createBtn")}</Button></>}>
      <form noValidate onSubmit={(e) => { e.preventDefault(); submit(); }}>
      {/* hidden submit: enables implicit submission (the visible button is in the Modal footer) */}
      <button type="submit" hidden aria-hidden="true" tabIndex={-1} />
      <div className="form-grid">
        <div className="field full"><label htmlFor="ct-title">{t("find.fWhat")}</label><input id="ct-title" className="input" value={title} onChange={(e) => { setTitle(e.target.value); if (titleError) setTitleError(null); }} placeholder={t("find.fWhatPh")} autoFocus aria-invalid={titleError ? true : undefined} />
          {titleError ? <div className="field-error" role="alert">{titleError}</div> : null}</div>
        <div className="field"><label htmlFor="ct-owner">{t("find.fOwner")} <span className="faint">{t("w.optional")}</span></label><input id="ct-owner" className="input" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder={t("find.fOwnerPh")} /></div>
        <div className="field"><label htmlFor="ct-due">{t("find.fDue")} <span className="faint">{t("w.optional")}</span></label><input id="ct-due" type="date" className="input" value={due} onChange={(e) => setDue(e.target.value)} /></div>
        <div className="field"><label htmlFor="ct-prio">{t("find.fPriority")}</label><select id="ct-prio" className="select" value={priority} onChange={(e) => setPriority(e.target.value)}>{Object.keys(PRIORITY_LABEL).filter((k) => k !== "none").map((k) => <option key={k} value={k}>{priorityLabel(k)}</option>)}</select></div>
        <div className="field full"><label htmlFor="ct-desc">{t("find.fNotes")} <span className="faint">{t("w.optional")}</span></label><textarea id="ct-desc" className="textarea" rows={3} value={desc} onChange={(e) => setDesc(e.target.value)} placeholder={t("find.fNotesPh")} /></div>
        <div className="full muted" style={{ fontSize: 12.5 }}>{t("find.fLinkInfo", { n: findingIds.length, s: findingIds.length === 1 ? "" : "s" })}</div>
      </div>
      </form>
    </Modal>
  );
}

export { RefreshCw, Filter };
