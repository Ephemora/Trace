import { useEffect, useState } from "react";
import { ArrowLeft, Check, CheckCircle2, ChevronRight, CircleDot, Clock, ListChecks, Plus, Trash2, User, Wrench } from "lucide-react";
import { api } from "../lib/api";
import { cls, dayStamp, eventLabel, priorityLabel, relativeTime, shortDate, taskStatusLabel, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { navigate, returnTo, useQueryState, useRoute, withReturn } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import type { Finding, RemediationTask } from "../lib/types";
import { Button, Chip, ConfirmDialog, Empty, ErrorState, PageHead, PageLoading, Score, SectionHead, Segmented, SeverityBadge, Skeleton, StatusPill, Tabs } from "../components/ui";
import { CreateTaskModal } from "./Findings";

// Ana#1: "blocked" is a dead end — the API/CLI reject it with 400, so the status
// switch must not offer it. Tasks that already carry a legacy "blocked" status
// still render (TaskPage adds the current status as an extra option) and can be
// moved to a valid one. `stt.blocked` stays in the dictionary for that display.
const TASK_STATUSES = ["open", "in_progress", "done"];

function taskTone(s: string) {
  return s === "done" ? "green" : s === "in_progress" ? "amber" : "outline" as any;
}

export function RemediationPage() {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const tab = (q.tab as "tasks" | "progress" | "activity") ?? "tasks";
  const { data: tasks, loading, error, reload } = useAsync(() => api.tasks(), []);
  const [newOpen, setNewOpen] = useState(false);

  return (
    <div className="page">
      <PageHead title={t("nav.remediation")} sub={t("rem.sub")} actions={<Button variant="primary" icon={<Plus />} onClick={() => setNewOpen(true)}>{t("rem.newTask")}</Button>} />
      <Tabs value={tab} onChange={(v) => setQ({ tab: v === "tasks" ? undefined : v })} tabs={[{ value: "tasks", label: t("rem.tabTasks"), count: tasks?.filter((x) => x.status !== "done").length }, { value: "progress", label: t("rem.tabProgress") }, { value: "activity", label: t("rem.tabActivity") }]} />

      {tab === "tasks" ? (
        error ? <ErrorState message={error} onRetry={reload} /> : loading && !tasks ? <div className="col gap-10">{[0, 1, 2].map((i) => <Skeleton key={i} h={88} />)}</div>
          : !tasks?.length ? (
            <div className="paper"><Empty icon={<ListChecks />} title={t("rem.noneTitle")} actions={<Button size="sm" icon={<Plus />} onClick={() => setNewOpen(true)}>{t("rem.createTaskBtn")}</Button>}>{t("rem.noneBody")}</Empty></div>
          ) : (
            <div className="col gap-10">
              {tasks.slice().sort((a, b) => (a.status === "done" ? 1 : 0) - (b.status === "done" ? 1 : 0)).map((task) => <TaskCard key={task.id} task={task} onChanged={reload} />)}
            </div>
          )
      ) : tab === "progress" ? <FixProgress /> : <Activity />}

      {newOpen ? <CreateTaskModal findingIds={[]} onClose={() => setNewOpen(false)} onCreated={(id) => { reload(); navigate(withReturn(`/remediation/tasks/${id}`, q)); }} /> : null}
    </div>
  );
}

function TaskCard({ task: t, onChanged }: { task: RemediationTask; onChanged: () => void }) {
  const { t: tr } = useI18n();
  const [q] = useQueryState();
  const open = t.findings.filter((f) => f.status === "open" || f.status === "in_progress").length;
  const awaiting = t.findings.filter((f) => f.status === "resolved").length;
  const verified = t.findings.filter((f) => f.status === "verified").length;
  const overdue = t.due_date && t.status !== "done" && new Date(t.due_date) < new Date();
  return (
    <button className="paper" style={{ textAlign: "left", padding: "14px 16px", cursor: "pointer", display: "block", width: "100%" }} onClick={() => navigate(withReturn(`/remediation/tasks/${t.id}`, q))}>
      <div className="row gap-8 wrap" style={{ marginBottom: 5 }}>
        <Chip tone={taskTone(t.status)}>{taskStatusLabel(t.status)}</Chip>
        {t.priority && t.priority !== "none" ? <Chip tone={t.priority === "urgent" ? "red" : t.priority === "high" ? "amber" : undefined}>{priorityLabel(t.priority)}</Chip> : null}
        {overdue ? <Chip tone="red"><Clock size={11} />{tr("rem.overdue")}</Chip> : null}
        <span className="faint" style={{ fontSize: 12 }}>{tr("exp.updated", { t: relativeTime(t.updated_at) })}</span>
        <div className="grow" />
        <ChevronRight size={15} className="faint" />
      </div>
      <div style={{ fontSize: 15, fontWeight: 620, letterSpacing: "-0.01em" }}>{t.title}</div>
      {t.description ? <div className="muted" style={{ fontSize: 13, marginTop: 2 }}>{trunc(t.description, 150)}</div> : null}
      <div className="row gap-12 wrap" style={{ marginTop: 8, fontSize: 12.5, color: "var(--ink-3)" }}>
        <span><b style={{ color: "var(--ink)" }}>{t.findings.length}</b> {tr(t.findings.length === 1 ? "w.finding" : "w.findings")}</span>
        {open > 0 ? <span><b className="red">{open}</b> {tr("st.open").toLowerCase()}</span> : null}
        {awaiting > 0 ? <span className="amber">{tr("rem.nAwaiting", { n: awaiting })}</span> : null}
        {verified > 0 ? <span className="green">{tr("rem.nVerifiedFixed", { n: verified })}</span> : null}
        {t.owner ? <span className="row gap-4"><User size={12} />{t.owner}</span> : null}
        {t.due_date ? <span className={overdue ? "red" : undefined}>{tr("rem.due", { date: shortDate(t.due_date) })}</span> : null}
      </div>
    </button>
  );
}

export function TaskPage({ id }: { id: string }) {
  const { t } = useI18n();
  const route = useRoute();
  const { toast, bump } = useStore();
  const { data: task, loading, error, reload } = useAsync(() => api.taskDetail(id), [id]);
  const { refreshExposure } = useStore();
  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmUnassign, setConfirmUnassign] = useState<Finding | null>(null);
  const [title, setTitle] = useState(""); const [desc, setDesc] = useState(""); const [owner, setOwner] = useState(""); const [due, setDue] = useState(""); const [prio, setPrio] = useState("medium");

  useEffect(() => {
    if (task && !editing) {
      setTitle(task.title);
      setDesc(task.description ?? "");
      setOwner(task.owner ?? "");
      setDue(task.due_date ? task.due_date.slice(0, 10) : "");
      setPrio(task.priority || "medium");
    }
  }, [task, editing]);

  if (loading && !task) return <PageLoading />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!task) return null;
  const findings = task.findings;
  const open = findings.filter((f) => f.status === "open" || f.status === "in_progress").length;
  const awaiting = findings.filter((f) => f.status === "resolved").length;
  const verified = findings.filter((f) => f.status === "verified").length;

  const save = async () => {
    try { await api.taskUpdate(id, { title: title.trim(), description: desc.trim() || null, owner: owner.trim() || null, due_date: due || null, priority: prio }); toast(t("rem.toastUpdated"), "ok"); setEditing(false); reload(); bump(); refreshExposure(); }
    catch (e: any) { toast(e.message, "error"); }
  };
  const setStatus = async (s: string) => { try { await api.taskUpdate(id, { status: s }); toast(t("rem.toastMarked", { s: taskStatusLabel(s) }), "ok"); reload(); bump(); refreshExposure(); } catch (e: any) { toast(e.message, "error"); } };
  const remove = async () => {
    try { await api.taskDelete(id); toast(t("rem.toastDeleted"), "ok"); bump(); refreshExposure(); navigate(returnTo("/remediation", route.query)); } catch (e: any) { toast(e.message, "error"); }
  };
  const unassign = async (f: Finding) => { try { await api.findingUpdate(f.id, { clear_task: true }); reload(); bump(); toast(t("rem.toastUpdated"), "ok"); } catch (e: any) { toast(e.message, "error"); } };

  return (
    <div className="page narrow">
      <div className="crumbs"><button onClick={() => navigate(returnTo("/remediation", route.query))}>{t("nav.remediation")}</button><span>/</span><span>{t("rem.crumbsTask")}</span></div>
      <div className="row gap-8 wrap" style={{ marginBottom: 8 }}>
        {/* Ana#1: a legacy task whose status is no longer offered (e.g. "blocked")
          keeps its chip and gets the current status as an extra, selected segment
          so the control stays operable and the task can be moved to a valid status. */}
      <Segmented value={task.status} onChange={setStatus} options={(TASK_STATUSES.includes(task.status) ? TASK_STATUSES : [...TASK_STATUSES, task.status]).map((s) => ({ value: s, label: taskStatusLabel(s) }))} />
        <div className="grow" />
        <Button size="sm" variant="ghost" icon={<Trash2 />} onClick={() => setConfirmDelete(true)}>{t("rem.delete")}</Button>
      </div>
      {editing ? (
        <div className="paper panel-pad">
          <div className="form-grid">
            <div className="field full"><label htmlFor="t-title">{t("rem.fTitle")}</label><input id="t-title" className="input" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
            <div className="field"><label htmlFor="t-owner">{t("rem.fOwner")}</label><input id="t-owner" className="input" value={owner} onChange={(e) => setOwner(e.target.value)} /></div>
            <div className="field"><label htmlFor="t-due">{t("rem.fDue")}</label><input id="t-due" type="date" className="input" value={due} onChange={(e) => setDue(e.target.value)} /></div>
            <div className="field"><label htmlFor="t-prio">{t("rem.fPriority")}</label><select id="t-prio" className="select" value={prio} onChange={(e) => setPrio(e.target.value)}>{["low", "medium", "high", "urgent"].map((k) => <option key={k} value={k}>{priorityLabel(k)}</option>)}</select></div>
            <div className="field full"><label htmlFor="t-desc">{t("rem.fNotes")}</label><textarea id="t-desc" className="textarea" rows={3} value={desc} onChange={(e) => setDesc(e.target.value)} /></div>
          </div>
          <div className="row gap-8" style={{ marginTop: 12 }}><Button variant="primary" onClick={save}>{t("rem.save")}</Button><Button variant="ghost" onClick={() => setEditing(false)}>{t("w.cancel")}</Button></div>
        </div>
      ) : (
        <>
          <h1 className="page-title" style={{ fontSize: 25 }}>{task.title}</h1>
          {task.description ? <div className="page-sub">{task.description}</div> : null}
          <div className="row gap-12 wrap" style={{ marginTop: 10, fontSize: 12.5, color: "var(--ink-3)" }}>
            <span>{t("rem.nOpen", { n: open })}</span><span>·</span><span>{t("rem.nAwaiting", { n: awaiting })}</span><span>·</span><span className="green">{t("rem.nVerifiedFixed", { n: verified })}</span>
            {task.owner ? <><span>·</span><span>{t("rem.owner", { o: task.owner })}</span></> : null}
            {task.due_date ? <><span>·</span><span>{t("rem.due", { date: shortDate(task.due_date) })}</span></> : null}
            <span>·</span><span>{t("rem.prio", { p: priorityLabel(task.priority) })}</span>
            <Button size="xs" variant="ghost" onClick={() => setEditing(true)}>{t("rem.edit")}</Button>
          </div>
        </>
      )}

      <SectionHead title={t("rem.findingsInTask")} meta={`${findings.length}`} />
      {findings.length === 0 ? <div className="paper"><Empty icon={<ListChecks />} title={t("rem.noFindingsTitle")}>{t("rem.noFindingsBody")}</Empty></div> : (
        <div className="paper" style={{ overflow: "hidden" }}>
          {findings.map((f) => (
            <div key={f.id} className="row top gap-12" style={{ padding: "12px 14px", borderBottom: "1px solid var(--rule)" }}>
              <SeverityBadge severity={f.severity} short />
              <button className="grow" style={{ background: "none", border: 0, padding: 0, textAlign: "left", cursor: "pointer" }} onClick={() => navigate(`/findings/${f.id}`)}>
                <div className="t-title">{f.cve_id ?? f.vuln_id} <span className="muted" style={{ fontWeight: 400 }}>— {trunc(f.cve_title ?? "", 90)}</span></div>
                <div className="t-sub">{f.project_name} · <span className="mono">{f.component_name} {f.component_version ?? ""}</span></div>
                {f.fix_versions[0] && f.fix_versions[0] !== "*" ? <div className="t-sub green mono">→ {f.fix_versions[0]}</div> : null}
              </button>
              <StatusPill status={f.status} />
              {f.status === "resolved" ? <Button size="xs" variant="primary" icon={<CheckCircle2 />} onClick={async () => { try { await api.findingVerify(f.id); navigate(`/findings/${f.id}`); } catch (e: any) { toast(e?.message ?? t("sys.actionFailed"), "error"); } }}>{t("rem.verify")}</Button> : null}
              <button className="icon-btn" title={t("rem.removeTitle")} aria-label={t("rem.removeAria")} onClick={() => setConfirmUnassign(f)}><Trash2 size={14} /></button>
            </div>
          ))}
        </div>
      )}
      {confirmDelete ? (
        <ConfirmDialog
          title={t("rem.deleteTitle")}
          body={t("rem.confirmDelete", { t: task.title })}
          confirmLabel={t("ui.delete")}
          onConfirm={() => { setConfirmDelete(false); remove(); }}
          onClose={() => setConfirmDelete(false)}
        />
      ) : null}
      {confirmUnassign ? (
        <ConfirmDialog
          title={t("rem.removeTitle")}
          body={t("rem.confirmUnassign", { id: confirmUnassign.cve_id ?? confirmUnassign.vuln_id })}
          confirmLabel={t("rem.removeTitle")}
          onConfirm={() => { const f = confirmUnassign; setConfirmUnassign(null); void unassign(f); }}
          onClose={() => setConfirmUnassign(null)}
        />
      ) : null}
    </div>
  );
}

function FixProgress() {
  const { t } = useI18n();
  const { toast } = useStore();
  const [verifyingAll, setVerifyingAll] = useState(false);
  const { data: findings, error: findingsError, reload: reloadFindings } = useAsync(() => api.findings({ status: "resolved,verified" }), []);
  const { data: exposure, error: exposureRequestError, reload: reloadExposure } = useAsync(() => api.exposure(), []);
  if (findingsError || exposureRequestError) {
    return <ErrorState message={findingsError ?? exposureRequestError ?? t("ui.errorTitle")} onRetry={() => { reloadFindings(); reloadExposure(); }} />;
  }
  const resolved = (findings ?? []).filter((f) => f.status === "resolved");
  const verified = (findings ?? []).filter((f) => f.status === "verified");
  const totalFixed = resolved.length + verified.length;
  const pctDone = totalFixed ? Math.round((verified.length / totalFixed) * 100) : 0;
  const verifyAll = async () => {
    if (verifyingAll) return;
    setVerifyingAll(true);
    let failed = 0;
    for (const f of resolved.slice(0, 20)) {
      try { await api.findingVerify(f.id); } catch { failed += 1; }
    }
    reloadFindings();
    reloadExposure();
    setVerifyingAll(false);
    if (failed) toast(t("sys.actionFailed"), "error");
    else toast(t("rem.toastUpdated"), "ok");
  };
  return (
    <div>
      <div className="split">
        <div>
          <SectionHead title={t("rem.waitingTitle")} meta={resolved.length ? t("rem.waitingMeta", { n: resolved.length }) : undefined} action={resolved.length ? <Button size="sm" icon={<CheckCircle2 />} title={t("rem.verifyAllTitle")} onClick={verifyAll} busy={verifyingAll}>{t("rem.verifyAll")}</Button> : null} />
          <div className="paper" style={{ overflow: "hidden" }}>
            {resolved.length === 0 ? <Empty icon={<CheckCircle2 />} title={t("rem.waitingEmptyTitle")}>{t("rem.waitingEmptyBody")}</Empty> : resolved.map((f) => (
              <div key={f.id} className="row gap-12" style={{ padding: "11px 14px", borderBottom: "1px solid var(--rule)" }}>
                <SeverityBadge severity={f.severity} short />
                <button className="grow" style={{ background: "none", border: 0, padding: 0, textAlign: "left", cursor: "pointer" }} onClick={() => navigate(`/findings/${f.id}`)}>
                  <div className="t-title">{f.cve_id ?? f.vuln_id} <span className="muted" style={{ fontWeight: 400 }}>— {trunc(f.cve_title ?? "", 80)}</span></div>
                  <div className="t-sub">{f.project_name} · <span className="mono">{f.component_name} {f.component_version ?? ""}</span> · {t("rem.resolvedAt", { t: relativeTime(f.resolved_at) })}</div>
                </button>
                <Button size="sm" variant="primary" icon={<Check />} onClick={() => navigate(`/findings/${f.id}`)}>{t("rem.verify")}</Button>
              </div>
            ))}
          </div>

          <SectionHead title={t("ov.verifiedResolved")} meta={verified.length ? `${verified.length}` : undefined} />
          <div className="paper" style={{ overflow: "hidden" }}>
            {verified.length === 0 ? <Empty icon={<CheckCircle2 />} title={t("exp.noVerifiedFixes")}>{t("rem.verifiedEmptyBody")}</Empty> : verified.map((f) => (
              <button key={f.id} className="row gap-12" style={{ width: "100%", background: "none", border: 0, borderBottom: "1px solid var(--rule)", padding: "11px 14px", textAlign: "left", cursor: "pointer" }} onClick={() => navigate(`/findings/${f.id}`)}>
                <CheckCircle2 size={16} style={{ color: "var(--green)", flex: "none" }} />
                <div className="grow">
                  <div className="t-title">{f.cve_id ?? f.vuln_id} <span className="muted" style={{ fontWeight: 400 }}>— {trunc(f.cve_title ?? "", 80)}</span></div>
                  <div className="t-sub">{f.project_name} · <span className="mono">{f.component_name} {f.component_version ?? ""}</span> · {t("rem.verifiedAt", { t: relativeTime(f.verified_at) })}</div>
                </div>
                <Chip tone="green">{t("st.verified")}</Chip>
              </button>
            ))}
          </div>
        </div>
        <div className="col gap-16">
          <div className="paper panel-pad">
            <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 10 }}>{t("rem.tabProgress")}</div>
            <div className="row gap-8" style={{ alignItems: "baseline", marginBottom: 6 }}><span style={{ fontSize: 32, fontWeight: 620, letterSpacing: "-0.03em" }}>{pctDone}%</span><span className="muted" style={{ fontSize: 12.5 }}>{t("rem.pctVerified")}</span></div>
            <div style={{ height: 8, background: "var(--paper-3)", borderRadius: 4, overflow: "hidden", display: "flex" }}>
              <div style={{ width: `${pctDone}%`, background: "var(--green)" }} />
              <div style={{ flex: 1, background: "var(--amber)", opacity: 0.6 }} />
            </div>
            <div className="row gap-16" style={{ marginTop: 10, fontSize: 12.5 }}>
              <span><b>{verified.length}</b> {t("st.verified").toLowerCase()}</span><span className="amber">{t("rem.nAwaiting", { n: resolved.length })}</span>
            </div>
          </div>
          <div className="paper panel-pad">
            <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 8 }}>{t("rem.standTitle")}</div>
            <dl className="kv" style={{ gridTemplateColumns: "1fr auto", fontSize: 13 }}>
              <dt>{t("ov.openFindings")}</dt><dd className="mono right" style={{ color: exposure?.open_findings ? "var(--red-ink)" : undefined }}>{exposure?.open_findings ?? "—"}</dd>
              <dt>{t("exp.statCritical")}</dt><dd className="mono right">{exposure?.critical_findings ?? "—"}</dd>
              <dt>{t("rem.dlHigh")}</dt><dd className="mono right">{exposure?.high_findings ?? "—"}</dd>
              <dt>{t("rem.dlKev")}</dt><dd className="mono right">{exposure?.kev_findings ?? "—"}</dd>
              <dt>{t("ov.verifiedResolved")}</dt><dd className="mono right green">{exposure?.verified_findings ?? "—"}</dd>
              <dt>{t("rem.dlOutdated")}</dt><dd className="mono right">{exposure?.outdated_components ?? "—"}</dd>
            </dl>
          </div>
        </div>
      </div>
    </div>
  );
}

function Activity() {
  const { t } = useI18n();
  const { data, error, reload } = useAsync(() => api.remediationEvents(120), []);
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!data) return <div className="col gap-8">{[0, 1, 2, 3].map((i) => <Skeleton key={i} h={44} />)}</div>;
  if (!data.length) return <div className="paper"><Empty title={t("rem.noActivityTitle")}>{t("rem.noActivityBody")}</Empty></div>;
  return (
    <div className="paper" style={{ overflow: "hidden" }}>
      {data.map(([e, cve, proj]) => (
        <button key={e.id} className="row top gap-12 wrap" style={{ width: "100%", background: "none", border: 0, borderBottom: "1px solid var(--rule)", padding: "10px 14px", textAlign: "left", cursor: "pointer" }} onClick={() => navigate(`/findings/${e.finding_id}`)}>
          <div style={{ width: 150, flex: "none" }} className="faint mono" title={new Date(e.created_at).toLocaleString()}>{dayStamp(e.created_at)}</div>
          <div style={{ width: 96, flex: "none" }}><Chip tone={e.action === "verified" ? "green" : e.action === "resolved" ? "amber" : e.action === "reopened" ? "red" : undefined}>{eventLabel(e.action)}</Chip></div>
          <div className="grow" style={{ minWidth: 0, overflowWrap: "anywhere" }}>
            <div style={{ fontSize: 13.5 }}><span className="mono" style={{ fontWeight: 500 }}>{cve}</span> <span className="muted">{t("rem.inWord")}</span> {proj}</div>
            {e.detail ? <div className="muted" style={{ fontSize: 12.5, marginTop: 1 }}>{trunc(e.detail, 140)}</div> : null}
          </div>
          <div style={{ width: 110, flex: "none", textAlign: "right", overflowWrap: "anywhere" }} className="faint" >{e.actor}</div>
        </button>
      ))}
    </div>
  );
}

export { Score, StatusPill };
