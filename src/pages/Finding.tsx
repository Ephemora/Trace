import { useEffect, useState } from "react";
import { AlertTriangle, ArrowLeft, ArrowRight, BadgeCheck, Check, CheckCircle2, CircleDot, ClipboardCopy, Clock, Copy, ExternalLink, FileCode2, History, ListPlus, Loader2, Pause, Play, RefreshCw, Send, ShieldCheck, SkipForward, Sparkles, Terminal, Wrench, X, XCircle } from "lucide-react";
import { api, openExternal, type AiPrompt } from "../lib/api";
import { findingIgnoreFrom, ignoreGovernanceText } from "../lib/ignoreGovernance";
import { absTime, cls, dayStamp, duration, ecosystemLabel, eventLabel, priorityLabel, pct, relativeTime, shortDate, statusLabel, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Link, navigate } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import type { AiAdvise, Explanation, Finding, VerificationEvidence } from "../lib/types";
import { AssetTag, Banner, Button, Chip, CodeLine, Collapsible, CopyButton, EcoChip, ErrorState, KevTag, Modal, PageLoading, Score, SectionHead, Segmented, SeverityBadge, Skeleton, StatusPill } from "../components/ui";
import { ExplainBox, FixBox, KeyDates, RiskStrip } from "../components/CveDossier";
import { CreateTaskModal } from "./Findings";

const PRIORITIES = ["none", "low", "medium", "high", "urgent"];

export function FindingPage({ id }: { id: string }) {
  const { t } = useI18n();  const { toast, bump } = useStore();
  const { data, loading, error, reload, setData } = useAsync(() => api.finding(id), [id]);
  const [verifyState, setVerifyState] = useState<"idle" | "running" | "done" | "stuck">("idle");
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [fixResult, setFixResult] = useState<any>(null);
  const [fixBusy, setFixBusy] = useState(false);
  const [taskOpen, setTaskOpen] = useState(false);
  const [note, setNote] = useState("");
  const [editingNote, setEditingNote] = useState(false);
  const [statusBusy, setStatusBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [packBusy, setPackBusy] = useState(false);
  const [packFallback, setPackFallback] = useState<string | null>(null);

  useEffect(() => { document.querySelector(".content")?.scrollTo(0, 0); setVerifyState("idle"); setVerifyResult(null); setFixResult(null); setEditingNote(false); }, [id]);
  useEffect(() => { if (data) setNote(data.finding.notes ?? ""); }, [data?.finding.id, data?.finding.notes]);

  if (loading && !data) return <PageLoading />;
  if (error && !data) return <ErrorState message={error} onRetry={reload} />;
  if (!data) return null;
  const f = data.finding;
  // P3.25: ignore governance from GET /api/findings/{id} (Nadia-2 ships the field in
  // parallel). Graceful by construction: with `ignore` absent or null the helper answers
  // null and the row below simply does not render — this side stays green whenever that lands.
  const ignore = findingIgnoreFrom(data);
  // "Review by … · Expires …" under the reason — empty when the record carries neither date.
  const ignoreGov = ignore ? ignoreGovernanceText(t, ignore) : "";
  const ev = data.evidence;
  const cve = data.cve;
  const ex = data.explanation;
  const fixVer = f.fix_versions.filter((v) => v && v !== "*");
  // Prefer the newest published release when the vendor's fix is older than it
  // (e.g. vite 5 → 6.4.4 is the minimum, 8.4.4 is the current release).
  const targetVer = (() => {
    if (!fixVer.length) return "";
    const min = fixVer[fixVer.length - 1];
    const latest = f.component_latest && f.component_latest !== "*" ? f.component_latest : "";
    if (latest && latest !== f.component_version && oneVersionIsNewer(latest, min)) return latest;
    return min;
  })();
  function oneVersionIsNewer(a: string, b: string): boolean {
    const pa = a.replace(/^v/, "").split(/[.\-+]/).map((x) => parseInt(x, 10));
    const pb = b.replace(/^v/, "").split(/[.\-+]/).map((x) => parseInt(x, 10));
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const x = pa[i] || 0, y = pb[i] || 0;
      if (Number.isNaN(x) || Number.isNaN(y)) return false;
      if (x !== y) return x > y;
    }
    return false;
  }

  const patch = async (p: Record<string, unknown>, okMsg: string) => {
    try { await api.findingUpdate(id, p); toast(okMsg, "ok"); reload(); bump(); } catch (e: any) { toast(e.message ?? t("fd.toastUpdateFailed"), "error"); }
  };
  const setStatus = async (s: string) => { setStatusBusy(true); await patch({ status: s }, t("fd.toastMarked", { s: statusLabel(s) })); setStatusBusy(false); };

  const runVerify = async () => {
    setVerifyState("running"); setVerifyResult(null);
    // one rescan decides between "resolved" and "verified"; give it a moment to register, then re-verify to confirm
    try {
      const r1 = await api.findingVerify(id);
      const v1 = !!r1.verified;
      let final = r1;
      if (!v1) {
        // the rescan already ran; the finding moved to resolved. Verify again to record the confirmation rescan.
        const r2 = await api.findingVerify(id);
        final = r2;
        setVerifyResult(r2);
        setVerifyState("done");
        if (!r2.verified) setVerifyState("stuck");
      } else {
        setVerifyResult(r1); setVerifyState("done");
      }
      reload(); bump();
      const ok = !!final.verified;
      if (ok) toast(t("fd.toastVerified"), "ok");
      else toast(t("fd.toastStillPresent"), "info");
    } catch (e: any) { setVerifyState("idle"); toast(e.message ?? t("fd.toastVerifyFailed"), "error"); }
  };

  const startFixFlow = async (apply: boolean) => {
    // mark in progress, then attempt the automatic update if a fix version is known
    if (!fixVer.length) {
      await patch({ status: "in_progress" }, t("fd.toastInProgress"));
      if (cve?.kev_required_action) toast(t("fd.toastNoFixYet"), "info");
      return;
    }
    setFixBusy(true);
    try {
      // Apply gate (M-02): only the explicit "Fix it for me" action edits
      // lockfiles; the preview path ("Prepare the update command") writes
      // nothing anywhere — not even the status bump.
      if (apply) await api.findingUpdate(id, { status: "in_progress" });
      const r = await api.componentFix(f.component_id, { version: targetVer || fixVer[fixVer.length - 1], apply });
      setFixResult(r);
      if (apply) {
        reload(); bump();
        if (r.updated_files.length) toast(t("fd.toastUpdatedFiles", { name: f.component_name, v: r.version, n: r.updated_files.length }), "ok");
      }
    } catch (e: any) { toast(e.message ?? t("fd.toastFixFailed"), "error"); }
    finally { setFixBusy(false); }
  };

  const rescan = async () => {
    setScanning(true);
    try { await api.projectScan(f.project_id); toast(t("fd.toastRescanStarted"), "info"); window.setTimeout(() => { reload(); bump(); }, 1500); } catch (e: any) { toast(e.message, "error"); } finally { window.setTimeout(() => setScanning(false), 3000); }
  };

  // "Copy for AI": fetch the markdown briefing and put it on the clipboard, ready to paste
  // into any external assistant. Falls back to a manual-copy dialog when the clipboard is refused.
  const copyPack = async () => {
    setPackBusy(true);
    try {
      const pack = await api.aiPack(id);
      try {
        await navigator.clipboard.writeText(pack);
        toast(t("fd.toastPackCopied"), "ok");
      } catch {
        setPackFallback(pack); // clipboard unavailable → let the user copy by hand
      }
    } catch (e: any) { toast(e.message ?? t("fd.toastPackFailed"), "error"); }
    finally { setPackBusy(false); }
  };

  const title = cve?.title || f.cve_title || f.cve_summary || f.cve_id || f.vuln_id;
  const isVerified = f.status === "verified";
  const isResolved = f.status === "resolved";
  const isOpen = f.status === "open" || f.status === "in_progress";
  const isIgnored = f.status === "ignored";

  return (
    <div className="page narrow">
      <div className="crumbs"><button onClick={() => navigate("/findings")}>{t("nav.findings")}</button><span>/</span><span className="mono">{f.cve_id ?? f.vuln_id}</span><span>/</span><span>{f.project_name}</span></div>

      {/* Finding header */}
      <div className="row top gap-16" style={{ marginBottom: 8 }}>
        <div className="grow">
          <div className="row wrap gap-8" style={{ marginBottom: 8 }}>
            <StatusPill status={f.status} />
            <SeverityBadge severity={f.severity} />
            {f.kev ? <KevTag /> : null}
            {f.score != null ? <Score score={f.score} /> : null}
            {f.epss != null ? <Chip mono outline title={t("fd.epssTitle")}>EPSS {pct(f.epss, 1)}</Chip> : null}
            <span className="mono" style={{ fontSize: 13, fontWeight: 500 }} title={f.aliases?.length ? `${t("fd.kAliases")}: ${f.aliases.join(", ")}` : undefined}>{f.cve_id ?? f.vuln_id}</span>
            {f.aliases?.length ? <span style={{ fontSize: 11.5, color: "var(--ink-3)" }}>· {f.aliases.join(", ")}</span> : null}
          </div>
          <h1 className="dossier-title" style={{ margin: 0 }}>{title}</h1>
          <div className="row wrap gap-8" style={{ marginTop: 10, fontSize: 13, color: "var(--ink-3)" }}>
            <span>{t("fd.inWord")} <button className="btn xs ghost" style={{ padding: 0, height: "auto", fontWeight: 600, color: "var(--ink)" }} onClick={() => navigate(`/assets/${f.project_id}`)}>{f.project_name}</button></span>
            <span>·</span>
            <span>{t("fd.componentWord")} <button className="btn xs ghost mono" style={{ padding: 0, height: "auto", fontWeight: 500, color: "var(--ink)" }} onClick={() => navigate(`/assets/${f.project_id}/components/${f.component_id}`)}>{f.component_name} {f.component_version ?? ""}</button> <EcoChip eco={f.ecosystem} /></span>
            <span>· {t("fd.detectedBy", { engine: f.engine })}</span>
            <span>· {t("fd.firstSeen", { t: relativeTime(f.first_seen) })}</span>
          </div>
        </div>
        <div style={{ flex: "none" }}>
          <Button size="sm" icon={<ClipboardCopy />} busy={packBusy} onClick={copyPack}>{t("fd.copyForAi")}</Button>
        </div>
      </div>

      {/* Status banner: the one thing each state needs */}
      {isResolved ? (
        <div className="box ok" style={{ marginTop: 14, borderColor: "var(--amber)", background: "var(--amber-wash)" }}>
          <div className="box-k" style={{ color: "var(--amber)" }}><Clock size={13} />{t("fd.resolvedTitle")}</div>
          <p>{t("fd.resolvedBody")}</p>
          <div className="row gap-8" style={{ marginTop: 10 }}>
            <Button variant="primary" icon={<ShieldCheck />} busy={verifyState === "running"} onClick={runVerify}>{verifyState === "running" ? t("fd.verifying") : t("fd.verifyNow")}</Button>
            <Button variant="ghost" onClick={reload}>{t("fd.refresh")}</Button>
          </div>
        </div>
      ) : null}
      {isVerified ? (
        <div className="box ok" style={{ marginTop: 14 }}>
          <div className="row">
            <BadgeCheck size={18} style={{ color: "var(--green)" }} />
            <div className="grow">
              <div style={{ fontWeight: 650, fontSize: 14 }}>{t("fd.verifiedTitle", { t: f.verified_at ? relativeTime(f.verified_at) : "" })}</div>
              <div style={{ fontSize: 12.5, color: "var(--ink-3)" }}>{t("fd.verifiedBody", { cve: f.cve_id ?? f.vuln_id, comp: f.component_name, scan: f.verified_in_scan ? t("fd.verifiedInScan", { d: dayStamp(f.verified_in_scan) }) : "" })}</div>
            </div>
            {ev ? <Button size="sm" variant="ghost" icon={<History />} onClick={() => document.getElementById("evidence")?.scrollIntoView({ behavior: "smooth", block: "center" })}>{t("fd.seeEvidence")}</Button> : null}
          </div>
        </div>
      ) : null}
      {isIgnored ? (
        <div className="box quiet" style={{ marginTop: 14 }}>
          <div className="row"><XCircle size={16} className="muted" /><div className="grow"><div style={{ fontWeight: 600, fontSize: 13.5 }}>{t("fd.ignoredTitle")}</div><div style={{ fontSize: 12.5, color: "var(--ink-3)" }}>{t("fd.ignoredBody")}</div></div><Button size="sm" onClick={() => setStatus("open")} busy={statusBusy}>{t("fd.reopen")}</Button></div>
        </div>
      ) : null}

      {/* Verification progress / evidence */}
      {verifyState !== "idle" && !isVerified && verifyState !== "done" ? (
        <div className="box" style={{ marginTop: 14 }}>
          <div className="box-k"><RefreshCw size={13} className={verifyState === "running" ? "spin" : ""} />{verifyState === "running" ? t("fd.verifyingTitle") : t("fd.stuckTitle")}</div>
          {verifyState === "running" ? <p>{t("fd.verifyingBody")}</p> : null}
        </div>
      ) : null}

      <div className="split" style={{ marginTop: 20 }}>
        {/* MAIN COLUMN */}
        <div>
          {isOpen ? (
            <>
              <SectionHead title={t("fd.fixTitle")} meta={fixVer.length ? `${targetVer === fixVer[fixVer.length - 1] ? t("fd.fixMetaMin") : t("fd.fixMetaSuggested")} ${targetVer}` : t("fd.fixMetaNone")} />
              <div className="paper panel-pad">
                {fixVer.length ? (
                  <>
                    <div className="row gap-8 wrap" style={{ marginBottom: 8 }}>
                      <span style={{ fontSize: 13.5 }}>{t("fd.wUpdate")} <b className="mono">{f.component_name}</b> {t("fd.wFrom")} <span className="mono">{f.component_version ?? "?"}</span> {t("fd.wTo")} <span className="mono green" style={{ fontWeight: 600 }}>{targetVer}</span> {t("fd.orLater")}</span>
                    </div>
                    {f.component_latest && f.component_latest !== f.component_version ? <div className="muted" style={{ fontSize: 12.5, marginBottom: 8 }}>{t("fd.latestRelease", { name: f.component_name, v: f.component_latest })}</div> : null}
                    {!fixResult ? (
                      <div className="row gap-8 wrap">
                        <Button variant="primary" icon={<Wrench />} busy={fixBusy} onClick={() => startFixFlow(true)}>{t("fd.fixForMe")}</Button>
                        <Button icon={<Terminal />} onClick={() => startFixFlow(false)} busy={fixBusy}>{t("fd.prepareCmd")}</Button>
                        <span className="muted" style={{ fontSize: 12.5 }}>{t("fd.fixEditsHint")}</span>
                      </div>
                    ) : !fixResult.applied ? (
                      // Preview (M-02 apply gate): exactly what WOULD change, nothing written yet.
                      <div className="box quiet" style={{ marginBottom: 10 }}>
                        <div className="box-k">{t("fd.previewTitle")}</div>
                        {fixResult.updated_files.length ? (
                          <div style={{ marginTop: 6 }}>
                            <div style={{ fontSize: 12.5, marginBottom: 4 }}>{t("fd.previewWouldEdit")}</div>
                            {fixResult.updated_files.map((p: string) => <div key={p} className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{p}</div>)}
                          </div>
                        ) : (
                          <div className="muted" style={{ fontSize: 12.5, marginTop: 6 }}>{t("fd.previewNoEdit")}</div>
                        )}
                        <div style={{ marginTop: 8 }}><CodeLine command={fixResult.command} /></div>
                        {fixResult.skipped?.length ? <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}><b>{t("assets.manualSteps")}</b><ul className="prose" style={{ margin: "4px 0 0", paddingLeft: 16 }}>{fixResult.skipped.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></div> : null}
                        {fixResult.manual ? <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>{t("fd.noLockfile", { name: f.component_name })}</div> : null}
                        <div className="row gap-8 wrap" style={{ marginTop: 10 }}>
                          <Button variant="primary" icon={<Wrench />} busy={fixBusy} onClick={() => startFixFlow(true)}>{t("fd.applyNow")}</Button>
                          <Button icon={<Terminal />} variant="ghost" onClick={() => setFixResult(null)}>{t("fd.showOptionsAgain")}</Button>
                        </div>
                      </div>
                    ) : (
                      <div>
                        {fixResult.updated_files.length ? (
                          <div className="box ok" style={{ marginBottom: 10 }}>
                            <div className="box-k" style={{ color: "var(--green)" }}><Check size={13} />{t("assets.updatedTo", { name: f.component_name, version: fixResult.version })}</div>
                            {fixResult.updated_files.map((p: string) => <div key={p} className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{p}</div>)}
                          </div>
                        ) : (
                          <div className="box quiet" style={{ marginBottom: 10 }}>
                            <div className="box-k">{t("assets.runThis")}</div>
                            <CodeLine command={fixResult.command} />
                            {fixResult.skipped?.length ? <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}><b>{t("assets.manualSteps")}</b><ul className="prose" style={{ margin: "4px 0 0", paddingLeft: 16 }}>{fixResult.skipped.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></div> : null}
                            {fixResult.manual ? <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>{t("fd.noLockfile", { name: f.component_name })}</div> : null}
                          </div>
                        )}
                        <div className="row gap-8 wrap">
                          <Button variant="primary" icon={<ShieldCheck />} onClick={runVerify} busy={verifyState === "running"}>{t("fd.verifyByRescan")}</Button>
                          <Button icon={<Terminal />} variant="ghost" onClick={() => setFixResult(null)}>{t("fd.showOptionsAgain")}</Button>
                        </div>
                        <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>{t("fd.verifyExplains")}</div>
                      </div>
                    )}
                    <div style={{ borderTop: "1px dashed var(--rule-2)", marginTop: 12, paddingTop: 10 }}>
                      <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}>{t("fd.diy")}</div>
                      <CodeLine command={f.ecosystem === "npm" ? `npm install ${f.component_name}@${fixVer[fixVer.length - 1]}` : f.ecosystem === "pypi" ? `pip install '${f.component_name}>=${fixVer[fixVer.length - 1]}'` : f.ecosystem === "cargo" ? `cargo update -p ${f.component_name} --precise ${fixVer[fixVer.length - 1]}` : f.ecosystem === "go" ? `go get ${f.component_name}@${fixVer[fixVer.length - 1]}` : t("fd.diyFallback", { name: f.component_name, v: fixVer[fixVer.length - 1] })} />
                    </div>
                  </>
                ) : (
                  <>
                    <p style={{ fontSize: 13.5, marginTop: 0 }}>{f.workaround ? <>{t("fd.workaround", { w: f.workaround })}</> : cve?.workarounds?.length ? <>{t("fd.workarounds", { list: cve.workarounds.slice(0, 3).join(" · ") })}</> : <>{t("fd.noFixBody", { line: f.fix_state === "fixed" ? t("fd.productLine") : "" })}</>}</p>
                    <div className="row gap-8 wrap">
                      <Button icon={<RefreshCw className={scanning ? "spin" : ""} />} busy={scanning} onClick={rescan}>{t("fd.rescanNow")}</Button>
                      {f.kev && cve?.kev_required_action ? <a className="btn" href="#x" onClick={(e) => { e.preventDefault(); openExternal("https://www.cisa.gov/known-exploited-vulnerabilities-catalog"); }}><ExternalLink />{t("cd.cisaAction")}</a> : null}
                    </div>
                  </>
                )}
              </div>
            </>
          ) : null}

          {ev ? (
            <div id="evidence">
              <SectionHead title={t("fd.evidenceTitle")} meta={t("fd.evidenceMeta")} />
              <EvidenceCard ev={ev} f={f} />
            </div>
          ) : null}

          {ex ? (
            <>
              <SectionHead title={t("fd.whyMatters")} />
              <ExplainBox ex={ex} />
            </>
          ) : null}

          {cve ? (
            <>
              <SectionHead title={t("fd.detailsTitle")} action={<Link to={`/cves/${encodeURIComponent(cve.id)}`} className="btn xs ghost">{t("fd.openFull")} <ArrowRight size={12} /></Link>} />
              <div className="paper panel-pad">
                {cve.summary ? <p style={{ margin: "0 0 12px", fontSize: 13.5, lineHeight: 1.55, color: "var(--ink-2)" }}>{cve.summary}</p> : null}
                <div style={{ margin: "-4px 0 14px" }}><RiskStrip cve={cve} /></div>
                <KeyDates cve={cve} />
                {f.fix_state ? <div className="row gap-8" style={{ marginTop: 12 }}><span className="muted" style={{ fontSize: 12.5 }}>{t("fd.fixStateLabel")}</span> <Chip tone={f.fix_state === "fixed" ? "green" : f.fix_state === "not-fixed" ? "red" : undefined}>{f.fix_state === "fixed" ? t("fd.fixStateFixed") : f.fix_state === "not-fixed" ? t("fd.fixStateNotFixed") : f.fix_state === "wont-fix" ? t("fd.fixStateWontFix") : f.fix_state}</Chip>{f.matched_rule ? <Chip mono outline title={t("fd.matchRuleTitle")}>{f.matched_rule}</Chip> : null}{f.vendor_resolved ? <Chip tone="green">{t("fd.vendorResolved")}</Chip> : null}</div> : null}
                {cve.references.length ? (
                  <div style={{ marginTop: 14 }}>
                    <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}>{t("cd.references")}</div>
                    <div className="col gap-4">{cve.references.slice(0, 6).map((r, i) => <a key={i} href={r.url} onClick={(e) => { e.preventDefault(); openExternal(r.url); }} style={{ fontSize: 12.5, wordBreak: "break-all" }}>{r.url}</a>)}</div>
                  </div>
                ) : null}
              </div>
            </>
          ) : f.cve_summary ? (
            <><SectionHead title={t("fd.detailsTitle")} /><div className="paper panel-pad"><p className="prose" style={{ margin: 0 }}>{f.cve_summary}</p></div></>
          ) : null}

          {/* History */}
          <SectionHead title={t("fd.history")} meta={t("fd.nEvents", { n: data.events.length })} />
          <div className="paper panel-pad">
            {data.events.length === 0 ? <div className="muted" style={{ fontSize: 13 }}>{t("fd.noEvents")}</div> : (
              <div className="timeline">
                {data.events.slice().reverse().map((e) => (
                  <div key={e.id} className={cls("tl-item", e.action === "verified" ? "kev" : "")}>
                    <div className="tl-when" title={absTime(e.created_at)}>{dayStamp(e.created_at)} · {e.actor}</div>
                    <div className="tl-what"><b style={{ fontWeight: 600 }}>{eventLabel(e.action)}</b>{e.detail ? <span className="muted"> — {e.detail}</span> : null}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Ask AI — manual, one-shot requests to the configured assistant (never automatic) */}
          <AskAi id={f.id} />
        </div>

        {/* SIDE COLUMN */}
        <div className="col gap-16 sticky-side">
          {isOpen ? (
            <div className="paper panel-pad">
              <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 10 }}>{t("fd.disposition")}</div>
              <div className="col gap-6">
                {isOpen ? <Button variant={f.status === "in_progress" ? undefined : "primary"} icon={f.status === "in_progress" ? <Pause /> : <Play />} busy={statusBusy} onClick={() => setStatus(f.status === "in_progress" ? "open" : "in_progress")}>{f.status === "in_progress" ? t("fd.backToOpen") : t("fd.markInProgress")}</Button> : null}
                <div className="row gap-6">
                  <Button icon={<ListPlus />} onClick={() => setTaskOpen(true)} style={{ flex: 1 }}>{f.task_id ? t("fd.addToAnotherTask") : t("fd.addToTask")}</Button>
                  <Button icon={<XCircle />} variant="ghost" onClick={() => setStatus("ignored")} title={t("fd.ignoreTitle")}>{t("fd.ignore")}</Button>
                </div>
                {isOpen ? <Button variant="ghost" size="sm" icon={<CheckCircle2 />} onClick={() => setStatus("resolved")} title={t("fd.fixedElsewhereTitle")}>{t("fd.fixedElsewhere")}</Button> : null}
              </div>
              <div className="dashed" style={{ margin: "12px 0 10px" }} />
              <div className="field">
                <label htmlFor="fp">{t("fd.priority")}</label>
                <select id="fp" className="select" value={f.priority || "none"} onChange={(e) => patch({ priority: e.target.value }, t("fd.prioritySet", { s: priorityLabel(e.target.value) }))}>
                  {PRIORITIES.map((p) => <option key={p} value={p}>{priorityLabel(p)}</option>)}
                </select>
              </div>
            </div>
          ) : null}

          <div className="paper panel-pad">
            <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 8 }}>{t("fd.recordTitle")}</div>
            <dl className="kv" style={{ gridTemplateColumns: "96px 1fr", fontSize: 12.5 }}>
              <dt>{t("fd.kFinding")}</dt><dd className="mono" style={{ fontSize: 11.5 }}>{f.id}</dd>
              <dt>{t("fd.kScanner")}</dt><dd>{f.engine}{f.matched_rule ? <div className="faint mono" style={{ fontSize: 11 }}>{f.matched_rule}</div> : null}</dd>
              {f.aliases?.length ? <><dt>{t("fd.kAliases")}</dt><dd className="mono" style={{ fontSize: 11.5 }}>{f.aliases.join(", ")}</dd></> : null}
              <dt>{t("fd.kProject")}</dt><dd><button className="btn xs ghost" style={{ padding: 0, height: "auto" }} onClick={() => navigate(`/assets/${f.project_id}`)}>{f.project_name}</button></dd>
              <dt>{t("fd.kComponent")}</dt><dd className="mono" style={{ fontSize: 12 }}>{f.component_name} {f.component_version ?? ""}</dd>
              <dt>{t("fd.kEcosystem")}</dt><dd>{ecosystemLabel(f.ecosystem)}</dd>
              <dt>{t("fd.kFirstSeen")}</dt><dd title={absTime(f.first_seen)}>{shortDate(f.first_seen)}</dd>
              <dt>{t("fd.kLastSeen")}</dt><dd title={absTime(f.last_seen)}>{relativeTime(f.last_seen)}</dd>
              <dt>{t("fd.kStatusSince")}</dt><dd title={absTime(f.status_changed_at)}>{relativeTime(f.status_changed_at)}</dd>
              {/* P3.25: the ignore decision as its own record row — reason first (or the
                  translated "no reason recorded" when it was ignored without one), then the
                  governance dates the record carries (review by / expires, formatted by the
                  shared date helpers). Renders only when the API delivered the block. */}
              {ignore ? (
                <>
                  <dt title={ignore.ignored_at ? absTime(ignore.ignored_at) : undefined}>{t("st.ignored")}</dt>
                  <dd>
                    {ignore.reason ? <div style={{ wordBreak: "break-word" }}>{ignore.reason}</div> : <div className="faint">{t("find.ignore.noReason")}</div>}
                    {ignoreGov ? <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>{ignoreGov}</div> : null}
                  </dd>
                </>
              ) : null}
              {f.resolved_at ? <><dt>{t("fd.kResolved")}</dt><dd title={absTime(f.resolved_at)}>{relativeTime(f.resolved_at)}</dd></> : null}
              {f.verified_at ? <><dt>{t("fd.kVerified")}</dt><dd title={absTime(f.verified_at)}>{relativeTime(f.verified_at)}</dd></> : null}
              {f.task_id ? <><dt>{t("fd.kTask")}</dt><dd><button className="btn xs ghost" style={{ padding: 0, height: "auto" }} onClick={() => navigate(`/remediation/tasks/${f.task_id}`)}>{t("fd.openTask")}</button></dd></> : null}
            </dl>
          </div>

          {cve ? (
            <div className="paper panel-pad">
              <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 6 }}>{t("find.affectedProducts")}</div>
              {/* `cve.affected_products` is the external catalogue (NVD CPE / OSV affected ranges) synced with
                  the CVE record (GET /api/cves/{id}). The user's own component is NOT part of that list — it
                  was matched separately from the project inventory by the scanners. Never claim "yours is one
                  of them": with 0 entries that read contradicted the finding shown next to it. */}
              <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>{cve.affected_products.length === 0 ? t("find.affectedNone") : t("find.affectedSome", { n: cve.affected_products.length })}</div>
              {cve.affected_products.slice(0, 5).map((p, i) => <div key={i} style={{ fontSize: 12.5, padding: "4px 0", borderBottom: "1px solid var(--rule)" }}><b style={{ fontWeight: 550 }}>{p.vendor}</b> {p.product}<div className="mono faint" style={{ fontSize: 11 }}>{trunc(p.versions, 70)}</div></div>)}
            </div>
          ) : null}

          {f.notes || editingNote ? (
            <div className="paper panel-pad">
              <div className="row" style={{ marginBottom: 6 }}><div style={{ fontWeight: 650, fontSize: 13 }}>{t("fd.notesTitle")}</div><div className="grow" /></div>
              {editingNote ? (
                <>
                  <textarea className="textarea" rows={4} value={note} onChange={(e) => setNote(e.target.value)} placeholder={t("fd.notesPh")} aria-label={t("fd.notesAria")} />
                  <div className="row gap-6" style={{ marginTop: 6 }}><Button size="sm" variant="primary" onClick={async () => { await patch({ notes: note.trim() || null }, t("fd.toastNoteSaved")); setEditingNote(false); }}>{t("fd.saveNote")}</Button><Button size="sm" variant="ghost" onClick={() => { setNote(f.notes ?? ""); setEditingNote(false); }}>{t("w.cancel")}</Button></div>
                </>
              ) : (
                <>
                  <div className="prose" style={{ whiteSpace: "pre-wrap", marginBottom: 6 }}>{f.notes}</div>
                  <Button size="sm" variant="ghost" onClick={() => { setNote(f.notes ?? ""); setEditingNote(true); }}>{t("fd.editNote")}</Button>
                </>
              )}
            </div>
          ) : null}
          {isOpen && !f.notes && !editingNote ? <Button size="sm" variant="ghost" icon={<FileCode2 />} onClick={() => setEditingNote(true)}>{t("fd.addNote")}</Button> : null}
        </div>
      </div>

      {/* The modal itself toasts “Task … created”; navigating closes the loop on the task page
          (the old “Task created — opening it” toast promised an open that never happened). */}
      {taskOpen ? <CreateTaskModal findingIds={[f.id]} findingId={f.id} onClose={() => setTaskOpen(false)} onCreated={(tid) => navigate(`/remediation/tasks/${tid}`)} /> : null}
      {packFallback !== null ? (
        <Modal title={t("fd.packModalTitle")} icon={<ClipboardCopy />} onClose={() => setPackFallback(null)} width={640}>
          <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>
            {t("fd.packModalBody")}
          </p>
          <textarea className="textarea mono" readOnly rows={14} value={packFallback} aria-label={t("fd.packAria")} style={{ fontSize: 12, fontFamily: "var(--font-mono)" }} onFocus={(e) => e.currentTarget.select()} />
          <div className="row gap-8" style={{ marginTop: 10 }}>
            <CopyButton text={packFallback} label={t("fd.copyBriefing")} />
            <span className="muted" style={{ fontSize: 12 }}>{t("fd.packModalHint")}</span>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}

/** "Ask AI" — a manual, collapsible prompt panel. Nothing is called until the user presses Send. */
function AskAi({ id }: { id: string }) {
  const { t } = useI18n();
  const [prompt, setPrompt] = useState<AiPrompt>("impact");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [answer, setAnswer] = useState<AiAdvise | null>(null);

  const prompts: { value: AiPrompt; label: string }[] = [
    { value: "impact", label: t("fd.promptImpact") },
    { value: "plan", label: t("fd.promptPlan") },
    { value: "ticket", label: t("fd.promptTicket") },
  ];

  const send = async () => {
    if (busy) return;
    setBusy(true); setErr(null);
    try { setAnswer(await api.aiAdvise(id, prompt, text.trim() || undefined)); }
    catch (e: any) { setErr(e.message ?? t("fd.aiFailed")); }
    finally { setBusy(false); }
  };

  return (
    <Collapsible title={t("fd.askAiTitle")} meta={t("fd.askAiMeta")}>
      <p className="muted" style={{ margin: "0 0 10px", fontSize: 12.5, maxWidth: "62ch" }}>
        {t("fd.askAiBody")}
      </p>
      <div className="row gap-6 wrap" style={{ marginBottom: 10 }}>
        {prompts.map((p) => (
          <Button key={p.value} size="xs" variant={prompt === p.value ? "primary" : undefined} disabled={busy} onClick={() => setPrompt(p.value)}>{p.label}</Button>
        ))}
      </div>
      <textarea
        className="textarea"
        rows={2}
        value={text}
        placeholder={t("fd.askAiPh")}
        aria-label={t("fd.askAiAria")}
        onChange={(e) => setText(e.target.value)}
        style={{ marginBottom: 10 }}
      />
      <div className="row gap-8" style={{ marginBottom: err || answer ? 10 : 0 }}>
        <Button variant="primary" icon={<Send />} busy={busy} onClick={send}>{t("fd.send")}</Button>
        {busy ? <span className="muted" style={{ fontSize: 12.5 }}><Loader2 size={12} className="spin" style={{ verticalAlign: "-2px", marginRight: 4 }} />{t("fd.thinking")}</span> : null}
      </div>
      {err ? <Banner tone="err">{err}</Banner> : null}
      {answer ? (
        <div className="box" style={{ background: "var(--paper-2)" }}>
          <div className="row" style={{ marginBottom: 6 }}>
            <span style={{ fontWeight: 600, fontSize: 12.5, display: "inline-flex", alignItems: "center", gap: 6 }}><Sparkles size={13} aria-hidden />{t("fd.aiLabel", { to: answer.sent_to })}</span>
            <div className="grow" />
            <CopyButton text={answer.answer} label={t("fd.copyAnswer")} />
          </div>
          <div style={{ whiteSpace: "pre-wrap", fontSize: 13, lineHeight: 1.55, wordBreak: "break-word" }}>{answer.answer}</div>
        </div>
      ) : null}
    </Collapsible>
  );
}

function EvidenceCard({ ev, f }: { ev: VerificationEvidence; f: Finding }) {
  const { t } = useI18n();
  return (
    <div className="paper panel-pad">
      <div className="row gap-8 wrap" style={{ marginBottom: 10 }}>
        <Chip tone="green"><Check size={12} />{ev.scans.length ? t("fd.recordedIn", { n: ev.scans.length }) : t("fd.recordedByRescan")}</Chip>
        {f.verified_at ? <span className="muted" style={{ fontSize: 12.5 }}>{t("fd.verifiedAgo", { t: relativeTime(f.verified_at) })}</span> : null}
      </div>
      <div className="row gap-12 wrap" style={{ alignItems: "center", marginBottom: 12 }}>
        <div className="box quiet" style={{ padding: "8px 12px", background: "var(--surface)" }}><div className="muted" style={{ fontSize: 11 }}>{t("fd.beforeFix")}</div><div className="mono" style={{ fontSize: 13 }}>{ev.before_version ?? "?"} <span className="faint" style={{ fontFamily: "var(--font-sans)" }}>· {t("fd.matchingRecords", { n: ev.before_ids.length })}</span></div></div>
        <ArrowRight size={18} className="faint" />
        <div className="box ok" style={{ padding: "8px 12px" }}><div className="muted" style={{ fontSize: 11 }}>{t("fd.afterFix")}</div><div className="mono" style={{ fontSize: 13 }}>{ev.after_version ?? "?"} <span className="faint" style={{ fontFamily: "var(--font-sans)" }}>· {t("fd.matchingRecords", { n: ev.after_ids.length })}</span></div></div>
      </div>
      {(ev.gone_ids.length > 0 || ev.new_ids.length > 0) ? (
        <div className="row gap-16 wrap" style={{ marginBottom: 10 }}>
          {ev.gone_ids.length ? <div><div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 3 }}>{t("fd.goneTitle")}</div><div className="chips">{ev.gone_ids.slice(0, 6).map((x) => <Chip key={x} mono tone="green">{x}</Chip>)}</div></div> : null}
          {ev.new_ids.length ? <div><div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 3 }}>{t("fd.newTitle")}</div><div className="chips">{ev.new_ids.slice(0, 6).map((x) => <Chip key={x} mono tone="amber">{x}</Chip>)}</div></div> : null}
        </div>
      ) : null}
      {ev.scans.length ? (
        <div className="muted" style={{ fontSize: 12 }}>{t("fd.scansLabel")} {ev.scans.map((s, i) => <span key={s} className="mono" style={{ marginRight: 6 }}>{s.slice(0, 8)}{i < ev.scans.length - 1 ? "," : ""}</span>)}</div>
      ) : null}
      <div className="muted" style={{ fontSize: 12, marginTop: 8, lineHeight: 1.45 }}>{t("fd.evidenceExplains")} {isVerdict(ev, f, t)}{ev.after_fix_ok && ev.before_fix_ok ? ` ${t("fd.verdictStillMatches")}` : ""}</div>
    </div>
  );
}
function isVerdict(ev: VerificationEvidence, f: Finding, t: (k: any, v?: any) => string) {
  if (f.status === "verified") return t("fd.verdictVerified");
  if (f.status === "resolved") return t("fd.verdictPending");
  return "";
}

export { AlertTriangle, Copy, SkipForward, Skeleton, Sparkles, Segmented };
