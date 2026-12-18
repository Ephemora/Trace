import { ArrowRight, ArrowUpRight, CircleCheck, CircleDashed, Gauge, ShieldAlert, Wrench } from "lucide-react";
import { cls, relativeTime, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Link, navigate } from "../lib/router";
import { useStore } from "../lib/store";
import { unknownOpenCount } from "../lib/findings";
import { Button, Empty, PageHead, Score, SectionHead, SeverityBadge, Skeleton } from "../components/ui";

export function ExposurePage() {
  const { t } = useI18n();
  const { exposure, exposureError, refreshExposure, status } = useStore();
  const e = exposure;

  const steps = [
    { n: "01", t: t("exp.step1t"), d: t("exp.step1d"), done: (e?.projects_total ?? 0) > 0, action: <Link to="/assets?add=1" className="btn sm">{t("assets.addProject")}</Link>, status: e ? (e.projects_total > 0 ? t("exp.projectsComponents", { p: `${e.projects_total} ${t(e.projects_total === 1 ? "w.project" : "w.projects")}`, c: `${e.components_total} ${t(e.components_total === 1 ? "w.component" : "w.components")}` }) : t("exp.noProjectsYet")) : "" },
    { n: "02", t: t("exp.step2t"), d: t("exp.step2d"), done: (e?.affected_assets ?? 0) > 0 || (e?.open_findings ?? 0) > 0, action: <Link to="/findings" className="btn sm">{t("ov.openFindings")}</Link>, status: e ? ((e.open_findings + e.in_progress_findings + e.resolved_unverified + e.verified_findings) > 0 ? (e.open_findings + e.in_progress_findings === 1 ? t("exp.openCountOne") : t("exp.openCountMany", { n: e.open_findings + e.in_progress_findings })) : t("exp.scansFoundNothing")) : "" },
    { n: "03", t: t("exp.step3t"), d: t("exp.step3d"), done: (e?.verified_findings ?? 0) > 0, action: <Link to="/remediation" className="btn sm">{t("exp.openRemediation")}</Link>, status: e ? (e.verified_findings > 0 ? (e.verified_findings === 1 ? t("exp.fixVerifiedOne") : t("exp.fixVerifiedMany", { n: e.verified_findings })) : e.resolved_unverified > 0 ? (e.resolved_unverified === 1 ? t("exp.fixWaitingOne") : t("exp.fixWaitingMany", { n: e.resolved_unverified })) : t("exp.noVerifiedFixes")) : "" },
  ];

  const maxTotal = Math.max(1, ...(e?.projects ?? []).map((p) => p.open_total));

  if (!e && exposureError) {
    return (
      <div className="page">
        <div className="banner err" role="alert" style={{ marginBottom: 14 }}>
          <ShieldAlert size={15} />
          <span>{t("exp.errorBanner")}</span>
        </div>
        <Empty icon={<ShieldAlert />} title={t("exp.errorTitle")} actions={<Button onClick={() => refreshExposure()}>{t("ui.tryAgain")}</Button>}>
          {t("exp.errorBody")}
        </Empty>
      </div>
    );
  }

  if (!e) return <div className="page"><Skeleton h={40} w={300} /><div style={{ height: 20 }} /><Skeleton h={120} /></div>;

  const worst = e.critical_findings > 0 ? "critical" : e.high_findings > 0 ? "high" : e.open_findings > 0 ? "moderate" : "clear";
  // Ana#3: findings with severity "unknown" (RUSTSEC-style) count in open_findings
  // but in none of the four named severity buckets — derive them (B3 helper).
  const unknownOpen = unknownOpenCount(e.open_findings, e.critical_findings, e.high_findings, e.medium_findings, e.low_findings);

  return (
    <div className="page">
      <PageHead title={t("nav.exposure")} sub={t("exp.sub")} actions={<><Button icon={<Wrench />} onClick={() => navigate("/findings?status=open")}>{t("exp.startRemediating")}</Button></>} />

      <div className="exposure-hero">
        <div>
          <div className="row gap-8" style={{ marginBottom: 10 }}>
            <span className={cls("chip", worst === "critical" ? "red" : worst === "high" ? "red" : worst === "moderate" ? "amber" : "green")}>{worst === "critical" ? t("ov.criticalExposure") : worst === "high" ? t("exp.heroHigh") : worst === "moderate" ? t("exp.heroModerate") : t("exp.heroClear")}</span>
            <span className="faint" style={{ fontSize: 12 }}>{t("exp.updated", { t: relativeTime(e.updated_at) })}</span>
          </div>
          <h2 className="exposure-big">{e.open_findings}<small>{t("exp.openFindingsWord")}</small></h2>
          <p className="exposure-say">
            {e.open_findings === 0
              ? <>{t("exp.sayNonePreSg")} <b>{e.projects_total}</b>{t(e.projects_total === 1 ? "exp.sayNoneSg" : "exp.sayNonePl")} {(e.verified_findings > 0 || e.resolved_unverified > 0) ? <>{t("exp.sayPrev")}: <b>{e.resolved_unverified}</b> {t(e.resolved_unverified === 1 ? "exp.sayAwaitingSg" : "exp.sayAwaitingPl")}, <b>{e.verified_findings}</b> {t("exp.sayVerified")}</> : null}</>
              : <><b>{e.critical_findings}</b> {t("exp.sayAnd")} <b>{e.high_findings}</b> {t("exp.sayOpenMid")} <b>{e.affected_assets} {t(e.affected_assets === 1 ? "w.project" : "w.projects")}</b>{t("exp.sayOpenTail", { n: e.components_total })} {e.kev_findings > 0 ? <><b className="red">{e.kev_findings}</b> {t("exp.sayKevPost")}</> : null}</>}
          </p>
        </div>
        <div>
          <div style={{ fontSize: 12, fontWeight: 550, color: "var(--ink-3)", marginBottom: 4 }}>{t("exp.byProject")}</div>
          {e.projects.length === 0 ? (
            <div className="box quiet muted" style={{ fontSize: 13 }}>{t("exp.noProjectsBars")}</div>
          ) : (
            <div className="proj-bars">
              {e.projects.map((p) => {
                const pUnknown = Math.max(0, p.open_total - (p.critical + p.high + p.medium + p.low));
                return (
                <button key={p.project_id} className="pb-row" onClick={() => navigate(`/assets/${p.project_id}`)}>
                  <span className="pb-name">{p.name}<small>{t("exp.cardMeta", { n: p.components, t: relativeTime(p.last_scan_at) })}</small></span>
                  <span className="pb-bar" style={{ width: `${Math.max(6, (p.open_total / maxTotal) * 100)}%` }}>
                    {p.critical > 0 ? <span className="b-critical" style={{ flex: p.critical }} title={t("exp.barCritical", { n: p.critical })} /> : null}
                    {p.high > 0 ? <span className="b-high" style={{ flex: p.high }} title={t("exp.barHigh", { n: p.high })} /> : null}
                    {p.medium > 0 ? <span className="b-medium" style={{ flex: p.medium }} title={t("exp.barMedium", { n: p.medium })} /> : null}
                    {p.low > 0 ? <span className="b-low" style={{ flex: p.low }} title={t("exp.barLow", { n: p.low })} /> : null}
                    {/* Ana#3: the unknown bucket of this project (open_total minus the
                        four named buckets) — same basis as the stat strip below. */}
                    {pUnknown > 0 ? <span style={{ flex: pUnknown, background: "var(--ink-4)" }} title={t("exp.barUnknown", { n: pUnknown })} /> : null}
                    {p.open_total === 0 ? <span style={{ flex: 1, background: "var(--rule-2)" }} title={t("exp.barNone")} /> : null}
                  </span>
                  <span className="pb-n">{p.open_total}</span>
                </button>
                );
              })}
            </div>
          )}
          <div className="legend">
            <span><i style={{ background: "var(--red)" }} />{t("sev.critical")}</span>
            <span><i style={{ background: "color-mix(in srgb, var(--red) 60%, var(--paper))" }} />{t("sev.high")}</span>
            <span><i style={{ background: "color-mix(in srgb, var(--ink) 42%, var(--paper))" }} />{t("sev.medium")}</span>
            <span><i style={{ background: "color-mix(in srgb, var(--ink) 22%, var(--paper))" }} />{t("sev.low")}</span>
            <span><i style={{ background: "var(--ink-4)" }} />{t("sev.unknown")}</span>
          </div>
        </div>
      </div>

      <div className="stat-strip" style={{ marginTop: 22 }}>
        <div className="s"><div className="v">{e.projects_total}</div><div className="k">{t("exp.statProjects")}</div></div>
        <div className="s"><div className="v">{e.components_total}</div><div className="k">{t("exp.statComponents")}</div></div>
        <div className="s"><div className="v" style={{ color: e.critical_findings ? "var(--red-ink)" : undefined }}>{e.critical_findings}</div><div className="k">{t("exp.statCritical")}</div></div>
        <div className="s"><div className="v">{e.high_findings}</div><div className="k">{t("exp.statHigh")}</div></div>
        <div className="s"><div className="v">{e.medium_findings}</div><div className="k">{t("exp.statMedium")}</div></div>
        <div className="s"><div className="v">{e.low_findings}</div><div className="k">{t("exp.statLow")}</div></div>
        <div className="s"><div className="v">{unknownOpen}</div><div className="k">{t("expU.statUnknown")}</div></div>
        <div className="s"><div className="v">{e.kev_findings}</div><div className="k">{t("exp.statKev")}</div></div>
        <div className="s"><div className="v">{e.outdated_components}</div><div className="k">{t("exp.statOutdated")}</div></div>
      </div>

      <SectionHead title={t("exp.howTitle")} meta={t("exp.howMeta")} />
      <div className="steps">
        {steps.map((s) => (
          <div className="step" key={s.n}>
            <span className="s-n">{s.n}</span>
            <span className="row gap-6"><span className="s-t">{s.t}</span>{s.done ? <CircleCheck size={15} style={{ color: "var(--green)" }} aria-label={t("exp.doneAria")} /> : <CircleDashed size={15} className="faint" aria-label={t("exp.notDoneAria")} />}</span>
            <span className="s-d">{s.d}</span>
            <span className="row gap-8"><span className="s-status">{s.status}</span><div className="grow" />{s.action}</span>
          </div>
        ))}
      </div>

      <div className="split" style={{ marginTop: 30 }}>
        <div>
          <SectionHead title={t("exp.risksTitle")} meta={e.top_risks.length ? t("exp.risksMeta") : undefined} action={<Link to="/findings" className="btn xs ghost">{t("ov.allFindings")} <ArrowRight size={12} /></Link>} />
          <div className="paper">
            {e.top_risks.length === 0 ? <Empty icon={<ShieldAlert />} title={t("exp.noCorrelated")} actions={<Link to="/assets?add=1" className="btn sm">{t("assets.addProject")}</Link>}>{t("exp.noCorrelatedBody")}</Empty>
              : e.top_risks.map((r) => (
                <button key={r.finding_id} className="risk-item" onClick={() => navigate(`/findings/${r.finding_id}`)}>
                  <Score score={r.score} />
                  <div>
                    <div className="ri-title">{r.cve_id} <span className="muted" style={{ fontWeight: 400 }}>{trunc(r.title, 80)}</span></div>
                    <div className="ri-sub">{r.project_name} · <span className="mono">{r.component}</span> · {r.kev ? <span className="red">KEV · </span> : null}{r.status}</div>
                  </div>
                  <SeverityBadge severity={r.severity} short />
                </button>
              ))}
          </div>
        </div>
        <div className="col gap-16">
          <div>
            <SectionHead title={t("exp.fixStatusTitle")} />
            <div className="paper panel-pad col gap-8">
              <Row label={t("exp.rowOpen")} value={e.open_findings - e.in_progress_findings} tone={e.open_findings - e.in_progress_findings ? "red" : undefined} />
              <Row label={t("exp.rowInProgress")} value={e.in_progress_findings} tone="amber" />
              <Row label={t("exp.rowResolved")} value={e.resolved_unverified} />
              <Row label={t("ov.verifiedResolved")} value={e.verified_findings} tone="green" />
              {e.resolved_unverified > 0 ? <Link to="/findings?status=resolved" className="btn sm" style={{ marginTop: 6 }}>{e.resolved_unverified === 1 ? t("exp.verifyOne") : t("exp.verifyMany", { n: e.resolved_unverified })}</Link> : null}
            </div>
          </div>
          <div className="box quiet">
            <div className="box-k"><Gauge size={13} />{t("exp.scope")}</div>
            <p style={{ fontSize: 12.5, color: "var(--ink-3)" }}>{e.scope_note || t("exp.scopeDefault")}{status?.paused ? t("exp.scopePaused") : ""}</p>
          </div>
        </div>
      </div>
    </div>
  );
}

function Row({ label, value, tone }: { label: string; value: number; tone?: "red" | "amber" | "green" }) {
  return (
    <div className="row">
      <span style={{ fontSize: 13 }}>{label}</span>
      <div className="grow" />
      <span className={cls("mono", tone === "red" && "red", tone === "amber" && "amber", tone === "green" && "green")} style={{ fontSize: 15, fontWeight: 500 }}>{value}</span>
    </div>
  );
}

export { ArrowUpRight };
