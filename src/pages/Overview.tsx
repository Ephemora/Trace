import { useState } from "react";
import { ArrowRight, BellRing, CircleSlash, Clock, Flame, Loader2, Pause, Play, Radio, RefreshCw } from "lucide-react";
import { api, originRejectedMessage } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { cls, eventLabel, pct, relativeTime, sev, trunc } from "../lib/format";
import { Link, navigate } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import { renderNotification } from "../lib/notifications";
import { useOriginBlocked } from "../components/Shell";
import { feedKindLabel } from "./Feed";
import type { FeedItem, Finding, Notification, TopRisk } from "../lib/types";
import { AssetTag, Banner, Button, ChartSpark, Empty, KevTag, PageHead, Score, SectionHead, SeverityBadge, Skeleton } from "../components/ui";

function SinceInstall() {
  const { boot } = useStore();
  const { t } = useI18n();
  const hist = boot?.history ?? [];
  const rss = hist.map((h) => h[1]);
  const cpu = hist.map((h) => h[2]);
  return (
    <div className="row gap-24 wrap" style={{ alignItems: "flex-start" }}>
      <div style={{ width: 220 }}>
        <div className="row gap-6 muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}><Clock size={12} />{t("ov.engineMemory")}</div>
        <ChartSpark points={rss} height={54} />
        <div className="faint mono" style={{ fontSize: 10.5 }}>{boot?.status?.rss_mb ? t("ov.mbNow", { n: boot.status.rss_mb.toFixed(0) }) : "—"} · {t("ov.samples", { n: hist.length })}</div>
      </div>
      <div style={{ width: 220 }}>
        <div className="row gap-6 muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}><Radio size={12} />{t("ov.engineCpu")}</div>
        <ChartSpark points={cpu} height={54} alert={Math.max(0, ...cpu) > 40} />
        <div className="faint mono" style={{ fontSize: 10.5 }}>{boot?.status ? t("ov.percentNow", { n: boot.status.cpu_percent.toFixed(1) }) : "—"}</div>
      </div>
    </div>
  );
}

export function OverviewPage() {
  const { exposure, status, boot, tools, toast, bump, connected, exposureError, bootError, statusError, refreshExposure, refreshBoot, refreshStatus } = useStore();
  const { t } = useI18n();
  const { data: feed, loading: feedLoading, error: feedError, reload: reloadFeed } = useAsync(() => api.feed({ per_page: 8, sort: "recent" }), []);
  const { data: findings, error: findingsError, reload: reloadFindings } = useAsync(() => api.findings({ status: "open,in_progress", severity: "critical,high" }), []);
  const { data: notifications, error: notificationsError, reload: reloadNotifications } = useAsync(() => api.notifications(true, 4), []);
  const { data: drafts, error: draftsError, reload: reloadDrafts } = useAsync(() => api.findings({ status: "resolved" }), []);

  const installedAt = boot ? (boot.status.started_at || null) : null;
  const active = status?.active ?? [];
  // Engine task keys (core/src/engine.rs, same keys Shell.tsx reads): "outdated" = the scheduled
  // version check, "source:patch_updates" = the patch/registry metadata sync. While either runs,
  // the "Outdated" number below is still catching up — say so instead of letting it look like a bug.
  const registryCheckRunning = active.includes("outdated") || active.includes("source:patch_updates");
  const o = status?.o_state ?? "none";
  const statusWord = !connected ? t("ov.statusOffline") : status?.paused ? t("ov.statusPaused") : o === "critical" ? t("ov.statusCritical") : o === "new" ? t("ov.statusNew") : t("ov.statusOk");
  const criticalUnread = status?.critical_assets_unread ?? 0;
  const feedUnread = status?.unread_feed ?? 0;
  const statusDesc = !connected
    ? t("ov.descOffline")
    : o === "critical"
      ? t(criticalUnread === 1 ? "ov.descCriticalOne" : "ov.descCriticalMany", { n: criticalUnread })
      : o === "new"
        ? t(feedUnread === 1 ? "ov.descNewOne" : "ov.descNewMany", { n: feedUnread })
        : status?.paused ? t("ov.descPaused") : t("ov.descOk");

  const topRisks: TopRisk[] = exposure?.top_risks ?? [];
  const criticalFindings = (findings ?? []);

  const scanOne = async (_src: string) => {
    try { await api.sourcesSyncAll(); toast(t("ov.toastSyncing"), "info"); } catch (e: any) { toast(e.message, "error"); }
  };

  // Engine task keys → readable names ("source:nvd_keyword" → "NVD keyword").
  const taskName = (k: string) => {
    const core = k.replace(/^(source|rescan|sync):/, "");
    const lbl = eventLabel(core);
    return (lbl === core ? core.replace(/_/g, " ") : lbl).replace(/^./, (c) => c.toUpperCase());
  };

  // "Check now" runs the real engine check (POST /api/engine/check): synchronous, up to ~45 s,
  // with a true per-source result. The button shows progress; the toast reports the outcome.
  const [checking, setChecking] = useState(false);
  const runCheck = async () => {
    if (checking) return;
    setChecking(true);
    try {
      const r = await api.checkNow();
      if (r.paused) {
        toast(t("ov.paused"), "info");
      } else {
        const errNames = r.checked.filter((c) => c.error).map((c) => c.name);
        if (r.total_new === 0 && !errNames.length) {
          const next = r.not_due.length ? Math.min(...r.not_due.map((x) => x.minutes)) : null;
          toast(next != null ? `${t("ov.checkClean")} ${t("ov.checkNext", { n: next })}` : t("ov.checkClean"), "ok");
        } else if (r.total_new > 0) {
          toast(t("ov.checkNew", { n: r.total_new, m: r.total_affected }), "ok");
        }
        if (errNames.length) toast(t("ov.checkErrors", { names: errNames.join(", ") }), "error");
        if (r.timed_out.length) toast(t("ov.checkBg", { n: r.timed_out.length }), "info");
        if (r.skipped_running.length) toast(t("ov.checkSkipped", { n: r.skipped_running.length }), "info");
      }
      bump();
    } catch (e: any) { toast(e.message, "error"); }
    finally { setChecking(false); }
  };

  // Lena#3/Diana#11: "engine not reachable" is only true when nothing answers — a
  // reachable engine that rejects this UI's origin gets its own message.
  const originBlocked = useOriginBlocked(!connected && !boot);
  const originMsg = originRejectedMessage();
  const originProblem = originBlocked || !!originMsg;
  if (!connected && !boot) {
    return <div className="page"><Empty icon={<CircleSlash />} title={originProblem ? t("side.originRejected") : t("ov.engineNotReachable")} actions={<Button onClick={() => location.reload()}>{t("ov.retry")}</Button>}>{originProblem ? (originMsg ?? t("side.originRejectedBody")) : t("ov.engineNotReachableBody")}</Empty></div>;
  }

  return (
    <div className="page">
      {bootError || statusError || exposureError ? (
        <div className="col gap-8" style={{ marginBottom: 14 }}>
          {bootError ? <Banner tone="warn" action={<Button size="sm" variant="ghost" onClick={refreshBoot}>{t("ui.tryAgain")}</Button>}>{bootError} {t("ui.staleData")}</Banner> : null}
          {statusError ? <Banner tone="warn" action={<Button size="sm" variant="ghost" onClick={refreshStatus}>{t("ui.tryAgain")}</Button>}>{statusError} {t("ui.staleData")}</Banner> : null}
          {exposureError ? <Banner tone="err" action={<Button size="sm" variant="ghost" onClick={refreshExposure}>{t("ui.tryAgain")}</Button>}>{t("ui.errorTitle")}</Banner> : null}
        </div>
      ) : null}
      {/* The one bold moment: the engine's own status statement */}
      <div style={{ display: "flex", alignItems: "flex-end", gap: 18, flexWrap: "wrap", marginBottom: 20 }}>
        <div style={{ flex: 1, minWidth: 320 }}>
          <div className="row gap-8" style={{ marginBottom: 6 }}>
            <span className={cls("engine-dot", !connected ? "offline" : status?.paused ? "paused" : "")} style={{ width: 9, height: 9 }} />
            <span className="muted" style={{ fontSize: 12.5, fontWeight: 550 }}>{!connected ? t("ov.offline") : status?.paused ? t("ov.paused") : active.length ? t("ov.working", { tasks: active.map(taskName).join(", ") }) : t("ov.watching")}</span>
            {status?.next_source ? <span className="faint" style={{ fontSize: 12 }}>{t("ov.nextSource", { source: status.next_source[0], when: relativeTime(status.next_source[1]) })}</span> : null}
            {status?.next_scan ? <span className="faint" style={{ fontSize: 12 }}>{t("ov.nextScan", { source: status.next_scan[0], when: relativeTime(status.next_scan[1]) })}</span> : null}
          </div>
          <h1 className="page-title" style={{ fontSize: 34, letterSpacing: "-0.03em", color: o === "critical" ? "var(--red-ink)" : "var(--ink)" }}>{statusWord}</h1>
          <div className="page-sub" style={{ marginTop: 8 }}>{statusDesc}</div>
        </div>
        <div className="row gap-8">
          {/* Master switch, where the user looks first: same setting the sidebar line
              and the System page toggle (`service_paused`) — one concept, three doors. */}
          <Button
            icon={status?.paused ? <Play /> : <Pause />}
            variant={status?.paused ? "primary" : undefined}
            disabled={!connected}
            aria-label={status?.paused ? t("sys.resume") : t("sys.pause")}
            onClick={async () => {
              try {
                await api.settingsPatch({ service_paused: !status?.paused });
                toast(status?.paused ? t("ov.toastMonitoringOn") : t("ov.toastMonitoringOff"), status?.paused ? "ok" : "info");
                bump();
              } catch (e: any) { toast(e.message, "error"); }
            }}
          >{status?.paused ? t("sys.resume") : t("sys.pause")}</Button>
          <Button icon={checking ? <Loader2 size={14} className="spin" aria-hidden /> : <RefreshCw />} disabled={checking} onClick={runCheck}>{checking ? t("ov.checking") : t("ov.checkNow")}</Button>
          <Button variant="primary" icon={<ArrowRight />} onClick={() => navigate("/feed")}>{t("ov.openFeed")}</Button>
        </div>
      </div>

      {/* Ledger */}
      <div className="ledger" role="navigation" aria-label={t("ov.ledgerAria")}>
        {/* Ana#6: the card counts the open basis (open + in_progress) — the link must
            request the same basis the Findings page shows as "Open". */}
        <button className={cls("cell", (exposure?.open_findings ?? 0) > 0 && "alert")} onClick={() => navigate("/findings?status=open,in_progress")}>
          <span className="n">{exposure?.open_findings ?? "—"}</span>
          <span className="lbl">{t("ov.openFindings")}</span>
          <span className="sub">{t("ov.inYourProjects")}</span>
        </button>
        <button className={cls("cell", (exposure?.critical_findings ?? 0) > 0 && "alert")} onClick={() => navigate("/findings?status=open,in_progress&severity=critical")}>
          <span className="n">{exposure?.critical_findings ?? "—"}</span>
          <span className="lbl">{t("ov.criticalExposure")}</span>
          <span className="sub">{t("ov.highSeverityCount", { n: exposure?.high_findings ?? 0 })}</span>
        </button>
        <button className={cls("cell", (exposure?.kev_findings ?? 0) > 0 && "alert")} onClick={() => navigate("/findings?kev=1")}>
          <span className="n">{exposure?.kev_findings ?? "—"}</span>
          <span className="lbl">{t("ov.kevExposure")}</span>
          <span className="sub">{t("ov.inYourComponents")}</span>
        </button>
        <button className="cell" onClick={() => navigate("/findings?status=verified")}>
          <span className="n">{exposure?.verified_findings ?? "—"}</span>
          <span className="lbl">{t("ov.verifiedResolved")}</span>
          <span className="sub">{t("ov.confirmedByRescan")}</span>
        </button>
      </div>

      <div className="split">
        <div>
          {/* Feed preview */}
          <SectionHead title={t("ov.latestIntel")} meta={feed ? t("ov.storeCount", { n: feed.total }) : undefined} action={<Link to="/feed" className="btn xs ghost">{t("ov.allOfIt")} <ArrowRight size={12} /></Link>} />
          <div className="paper">
            {feedError ? <Banner tone="err" action={<Button size="sm" variant="ghost" onClick={reloadFeed}>{t("ui.tryAgain")}</Button>}>{feedError}</Banner> : feedLoading && !feed ? <div className="col">{[0, 1, 2, 3].map((i) => <div key={i} style={{ padding: 14 }}><Skeleton h={14} w="70%" /><div style={{ height: 6 }} /><Skeleton h={12} w="45%" /></div>)}</div>
              : feed?.items.length ? feed.items.map((it) => <PreviewRow key={it.id} item={it} />)
                : <Empty title={t("ov.noFeedYet")} actions={<Button size="sm" icon={<RefreshCw />} onClick={() => scanOne("nvd")}>{t("ov.syncSources")}</Button>}>{t("ov.noFeedYetBody")}</Empty>}
          </div>

          {/* Highest-signal findings */}
          <SectionHead title={t("ov.mostImportant")} meta={criticalFindings.length ? t("ov.criticalMeta", { n: criticalFindings.length }) : undefined} action={<Link to="/findings" className="btn xs ghost">{t("ov.allFindings")} <ArrowRight size={12} /></Link>} />
          <div className="paper">
            {findingsError ? <Banner tone="err" action={<Button size="sm" variant="ghost" onClick={reloadFindings}>{t("ui.tryAgain")}</Button>}>{findingsError}</Banner> : criticalFindings.length === 0 ? (
              <Empty title={t("ov.noCriticalYet")} actions={<Link to="/assets" className="btn sm">{t("ov.goToAssets")}</Link>}>{t("ov.noCriticalYetBody")}</Empty>
            ) : (
              <table className="tbl">
                <thead>
                  <tr>
                    <th style={{ width: 70 }}>{t("ov.colSeverity")}</th>
                    <th>{t("ov.colFinding")}</th>
                    <th style={{ width: 100 }}>{t("ov.colKev")}</th>
                    <th style={{ width: 70 }}>{t("ov.colFix")}</th>
                  </tr>
                </thead>
                <tbody>
                  {criticalFindings.slice(0, 7).map((f) => (
                    <tr key={f.id}>
                      <td style={{ width: 70 }}><SeverityBadge severity={f.severity} short /></td>
                      <td>
                        <div className="t-title"><Link to={`/findings/${f.id}`} className="row-link" onClick={(e) => e.stopPropagation()}>{f.cve_id ?? f.vuln_id}</Link> <span className="muted" style={{ fontWeight: 400 }}>— {trunc(f.cve_title ?? "", 90)}</span></div>
                        <div className="t-sub">{f.project_name} · <span className="mono">{f.component_name} {f.component_version ?? ""}</span></div>
                      </td>
                      <td style={{ width: 100 }}>{f.kev ? <KevTag /> : null}</td>
                      <td style={{ width: 70 }}>{f.fix_versions[0] && f.fix_versions[0] !== "*" ? <span className="mono green">→ {f.fix_versions[0]}</span> : <span className="faint">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {draftsError ? <Banner tone="err" action={<Button size="sm" variant="ghost" onClick={reloadDrafts}>{t("ui.tryAgain")}</Button>}>{draftsError}</Banner> : drafts && drafts.length > 0 ? (
            <div className="row gap-8" style={{ marginTop: 10 }}>
              <span className="muted" style={{ fontSize: 12.5 }}>{t(drafts.length === 1 ? "ov.draftOne" : "ov.draftMany", { n: drafts.length })}</span>
              <Link to="/findings?status=resolved" className="btn xs">{t("ov.verifyFixes")}</Link>
            </div>
          ) : null}
        </div>

        <div className="col gap-20">
          <div>
            <SectionHead title={t("ov.yourExposure")} action={<Link to="/exposure" className="btn xs ghost">{t("ov.details")} <ArrowRight size={12} /></Link>} />
            <div className="paper panel-pad">
              <div className="row gap-24">
                <div><div style={{ fontSize: 26, fontWeight: 650, letterSpacing: "-0.03em", lineHeight: 1.1 }}>{exposure?.projects_total ?? "—"}</div><div className="muted" style={{ fontSize: 12 }}>{t((exposure?.projects_total ?? 0) === 1 ? "ov.projectOne" : "ov.projectMany")}</div></div>
                <div><div style={{ fontSize: 26, fontWeight: 650, letterSpacing: "-0.03em", lineHeight: 1.1 }}>{exposure?.components_total ?? "—"}</div><div className="muted" style={{ fontSize: 12 }}>{t("ov.components")}</div></div>
                <div>
                  <div style={{ fontSize: 26, fontWeight: 650, letterSpacing: "-0.03em", lineHeight: 1.1, color: (exposure?.outdated_components ?? 0) > 0 ? "var(--amber)" : undefined }}>{exposure?.outdated_components ?? "—"}</div>
                  <div className="muted" style={{ fontSize: 12 }}>{t("ov.outdated")}</div>
                  {registryCheckRunning ? <div className="faint" style={{ fontSize: 11, maxWidth: 180, marginTop: 2 }}>{t("ov.outdatedHint")}</div> : null}
                </div>
              </div>
              {topRisks.length ? (
                <div style={{ marginTop: 12, borderTop: "1px solid var(--rule)", paddingTop: 4 }}>
                  {topRisks.slice(0, 5).map((r) => (
                    <button key={r.finding_id} className="risk-item" style={{ gridTemplateColumns: "1fr auto" }} onClick={() => navigate(`/findings/${r.finding_id}`)}>
                      <div>
                        <div className="ri-title">{r.cve_id} <span className="muted" style={{ fontWeight: 400 }}>{trunc(r.title, 60)}</span></div>
                        <div className="ri-sub">{r.project_name} · {r.component}{r.kev ? " · KEV" : ""}</div>
                      </div>
                      {r.score != null ? <Score score={r.score} /> : <SeverityBadge severity={sev(r.severity)} short />}
                    </button>
                  ))}
                </div>
              ) : (
                <div className="muted" style={{ fontSize: 12.5, marginTop: 10 }}>{t("ov.noCorrelated")}</div>
              )}
            </div>
          </div>

          {notificationsError ? <Banner tone="err" action={<Button size="sm" variant="ghost" onClick={reloadNotifications}>{t("ui.tryAgain")}</Button>}>{notificationsError}</Banner> : notifications && notifications.length ? (
            <div>
              <SectionHead title={t("ov.unreadNotifications")} />
              <div className="paper">
                {notifications.map((n) => <NotifRow key={n.id} n={n} />)}
              </div>
            </div>
          ) : null}

          <div>
            <SectionHead title={t("ov.engine")} action={<Link to="/system" className="btn xs ghost">{t("nav.system")} <ArrowRight size={12} /></Link>} />
            <div className="paper panel-pad">
              <div className="row gap-16" style={{ marginBottom: 12 }}>
                <div><div className="mono" style={{ fontSize: 15, fontWeight: 500 }}>{boot?.status?.rss_mb ? `${boot.status.rss_mb.toFixed(0)} MB` : "—"}</div><div className="muted" style={{ fontSize: 11.5 }}>{t("ov.memory")}</div></div>
                <div><div className="mono" style={{ fontSize: 15, fontWeight: 500 }}>{boot?.status ? `${boot.status.cpu_percent.toFixed(1)}%` : "—"}</div><div className="muted" style={{ fontSize: 11.5 }}>{t("ov.cpu")}</div></div>
                <div><div className="mono" style={{ fontSize: 15, fontWeight: 500 }}>{tools.filter((t) => t.available).length}/{tools.length}</div><div className="muted" style={{ fontSize: 11.5 }}>{t("ov.scannersReady")}</div></div>
              </div>
              <SinceInstall />
              {tools.some((t) => !t.available) ? (
                <Banner tone="info" icon={<CircleSlash size={14} />}>{t("ov.optionalScanners")} <Link to="/system" className="btn xs ghost">{t("ov.seeTools")}</Link></Banner>
              ) : null}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function PreviewRow({ item }: { item: FeedItem }) {
  const { t } = useI18n();
  const sevKey = sev(item.severity);
  const target = `/feed?item=${encodeURIComponent(item.id)}`;
  return (
    <a href={`#${target}`} className={cls("feed-row", !item.read_at && "unread", item.read_at && "read")} style={{ width: "100%", textAlign: "left" }} onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; e.preventDefault(); navigate(target); }} onKeyDown={(e) => { if (e.key === " ") { e.preventDefault(); navigate(target); } }}>
      <div className="fr-gutter">
        <div className="fr-time" title={item.detected_at}>{relativeTime(item.detected_at)}</div>
        <div className="fr-enga">{feedKindLabel(t, item.event_type)}</div>
      </div>
      <div className="fr-main">
        <div className="fr-kicker">
          {item.kev ? <KevTag /> : null}
          {item.affected_assets.length ? <AssetTag /> : null}
          {item.severity ? <SeverityBadge severity={sevKey} short /> : null}
          {item.cvss_score != null ? <Score score={item.cvss_score} /> : null}
        </div>
        <div className="fr-title">{trunc(item.title, 110)}</div>
        <div className="fr-sum clamp-2">{trunc(item.summary.replace(/\s+/g, " "), 160)}</div>
      </div>
    </a>
  );
}

function NotifRow({ n }: { n: Notification }) {
  const { refreshStatus, toast } = useStore();
  const { t } = useI18n();
  // K2: same i18n fallback as the bell popover (Shell.tsx) — known engine
  // patterns render through notif.* templates, anything else passes through.
  const rendered = renderNotification(n, t);
  return (
    <button className="row top" style={{ width: "100%", background: "none", border: 0, borderBottom: "1px solid var(--rule)", padding: "10px 12px", textAlign: "left", cursor: "pointer" }} onClick={async () => { try { await api.notificationRead(n.id); await refreshStatus(); if (n.link) navigate(n.link); } catch (e: any) { toast(e?.message ?? t("sys.actionFailed"), "error"); } }}>
      <span className="unread-dot" style={{ marginTop: 6 }} />
      <span className="grow">
        <span style={{ display: "block", fontSize: 13, fontWeight: 550 }}>{rendered.title}</span>
        <span style={{ display: "block", fontSize: 12.5, color: "var(--ink-3)", lineHeight: 1.4, marginTop: 2 }}>{trunc(rendered.body, 140)}</span>
        <span className="faint" style={{ fontSize: 11.5 }}>{relativeTime(n.created_at)}</span>
      </span>
      {n.cve_id ? <Chip>{n.cve_id}</Chip> : null}
    </button>
  );
}

import { Chip } from "../components/ui";
