import { useEffect, useMemo, useRef, useState } from "react";
import { Check, Copy, ExternalLink, EyeOff, X } from "lucide-react";
import { api, openExternal } from "../lib/api";
import { cls, dayStamp, EVENT_LABEL, pct, relativeTime, shortDate } from "../lib/format";
import { Link, navigate } from "../lib/router";
import { useI18n } from "../lib/i18n";
import { useAsync, useStore } from "../lib/store";
import type { Cve, FeedItem } from "../lib/types";
import { AssetHitsBox, CveSections, ExplainBox, FeedPostBox, FeedTags, FixBox, QuickFix, RiskStrip, Timeline } from "./CveDossier";
import { Button, Chip, CopyButton, ErrorState, Skeleton } from "./ui";

function buildXPost(item: FeedItem, cve: Cve | null): string {
  const sev = (cve?.severity ?? item.severity ?? "unknown").toUpperCase();
  const id = item.cve_id ?? item.other_id ?? "";
  const title = (cve?.title || item.title || "").replace(/\s+/g, " ").trim();
  const lines: string[] = [];
  lines.push(`${sev} ${id ? id + " — " : ""}${title.length > 180 ? title.slice(0, 179) + "…" : title}`);
  const bits: string[] = [];
  if (cve?.cvss31_score != null) bits.push(`CVSS ${cve.cvss31_score.toFixed(1)}`);
  if (cve?.epss_score != null) bits.push(`EPSS ${pct(cve.epss_score)}`);
  if (cve?.kev) bits.push("CISA KEV");
  if (bits.length) lines.push(bits.join(" · "));
  const fixes = (cve?.fix_versions ?? []).filter((v) => v && v !== "*");
  if (fixes.length) lines.push(`Fix: ${fixes.slice(0, 3).join(", ")}`);
  const link = item.original_link ?? item.source_url;
  if (link) lines.push(link);
  let out = lines.join("\n\n");
  if (out.length > 279) out = out.slice(0, 276) + "…";
  return out;
}

export function FeedDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { toast, bump } = useStore();
  const { t } = useI18n();
  const { data, loading, error, reload, setData } = useAsync(() => api.feedItem(id), [id]);
  const [explain, setExplain] = useState<any>(null);
  const [post, setPost] = useState(false);
  const [markingRead, setMarkingRead] = useState(false);
  const item = data?.item;
  const drawerRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // Ravi#1: modal focus management (same pattern as the Modal primitive in ui.tsx):
  // - on open, remember the trigger (document.activeElement) and move focus INTO the
  //   dialog (tabIndex={-1} container) instead of dropping it on <body>;
  // - on unmount, hand focus back to the trigger when it is still on the page.
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    drawerRef.current?.focus();
    return () => { if (prev?.isConnected) prev.focus(); };
  }, []);

  useEffect(() => {
    setExplain(null); setPost(false);
    if (item && !item.read_at) {
      setMarkingRead(true);
      api.feedRead(id).then(() => { setData(data ? { ...data, item: { ...data.item, read_at: new Date().toISOString() } } : data); }).catch(() => {}).finally(() => setMarkingRead(false));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, data?.item?.read_at]);

  // Ravi#1: Esc keeps closing the drawer; Tab/Shift+Tab cycle inside the dialog so
  // the 50 tab stops of the covered background are unreachable (Onboarding ~:540 pattern).
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); onCloseRef.current(); return; }
      if (e.key !== "Tab") return;
      const dlg = drawerRef.current;
      if (!dlg) return;
      const els = Array.from(dlg.querySelectorAll<HTMLElement>("a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])"));
      if (!els.length) return;
      const first = els[0];
      const last = els[els.length - 1];
      const active = document.activeElement as HTMLElement | null;
      const inside = !!active && dlg.contains(active);
      if (e.shiftKey && (active === first || !inside)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (active === last || !inside)) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener("keydown", on, true);
    return () => window.removeEventListener("keydown", on, true);
  }, []);

  const cveId = item?.cve_id ?? (item?.other_id && (item.other_id.startsWith("CVE-") || item.other_id.startsWith("GHSA-") || item.other_id.startsWith("PYSEC-") || item.other_id.startsWith("RUSTSEC-") || item.other_id.startsWith("GO-")) ? item.other_id : null);
  const { data: cve } = useAsync(async () => {
    if (!cveId) return null;
    try { return await api.cve(cveId); } catch { return null; }
  }, [cveId], { tick: true });
  const { data: ex } = useAsync(async () => {
    const v = item?.cve_id ?? cveId;
    if (!v) return null;
    try { return await api.cveExplain(v); } catch { return null; }
  }, [item?.cve_id, cveId], { tick: true });

  const postText = useMemo(() => (item ? buildXPost(item, cve ?? null) : ""), [item, cve]);

  const toggleRead = async () => {
    if (!item) return;
    try {
      if (item.read_at) { /* no unread endpoint for feed items */ } else { await api.feedRead(item.id); }
      setData(data ? { ...data, item: { ...data.item, read_at: item.read_at ? item.read_at : new Date().toISOString() } } : data);
      bump();
    } catch (e: any) { toast(e.message ?? t("fdr.toastFailed"), "error"); }
  };
  const remove = async () => {
    if (!item) return;
    try { await api.feedDelete(item.id); bump(); onClose(); toast(t("fdr.toastRemoved"), "ok"); } catch (e: any) { toast(e.message, "error"); }
  };

  const headId = item?.cve_id ?? item?.other_id ?? "";
  return (
    <div ref={drawerRef} tabIndex={-1} className="drawer" role="dialog" aria-modal="true" aria-label={t("fdr.ariaDialog")} style={{ outline: "none" }}>
      <div className="drawer-head">
        <Chip mono outline>{EVENT_LABEL[item?.event_type ?? ""] ?? item?.event_type ?? t("fdr.event")}</Chip>
        {headId ? <span className="mono" style={{ fontSize: 12.5, fontWeight: 500 }}>{headId}</span> : null}
        {item ? <span className="muted" style={{ fontSize: 12.5 }}>{item.source} · {dayStamp(item.detected_at)}</span> : null}
        <div className="grow" />
        {item ? (
          <button className="icon-btn" title={item.read_at ? t("fdr.read") : t("fdr.markRead")} onClick={toggleRead} aria-label={t("fdr.markRead")} disabled={!!item.read_at} style={item.read_at ? { opacity: 0.4, cursor: "default" } : undefined}><Check /></button>
        ) : null}
        <button className="icon-btn" title={t("ui.close")} onClick={onClose} aria-label={t("ui.close")}><X /></button>
      </div>
      <div className="drawer-body">
        {loading && !item ? (
          <div className="col gap-12"><Skeleton h={16} w="40%" /><Skeleton h={30} w="90%" /><Skeleton h={14} /><Skeleton h={14} w="80%" /><Skeleton h={110} /></div>
        ) : error ? <ErrorState message={error} onRetry={reload} /> : item ? (
          <>
            <div className="dossier-head">
              <div className="row wrap gap-6" style={{ marginBottom: 8 }}><FeedTags item={item} /></div>
              <h2 className="dossier-title" style={{ fontSize: 22 }}>{cve?.title || item.title}</h2>
              {item.summary && item.summary !== (cve?.title ?? "") ? <div className="dossier-sum" style={{ whiteSpace: "pre-wrap" }}>{item.summary}</div> : null}
            </div>

            {cve ? <RiskStrip cve={cve} /> : <div style={{ height: 14 }} />}

            {ex ? <ExplainBox ex={ex} compact /> : null}

            {item.affected_assets.length ? (
              <div className="box alert" style={{ marginTop: 14 }}>
                <div className="box-k" style={{ color: "var(--red-ink)" }}>{t("fdr.affects", { n: item.affected_assets.length })}</div>
                <div>
                  {item.affected_assets.map((a, i) => (
                    <div key={i} className="row" style={{ padding: "5px 0", borderBottom: "1px solid var(--rule)" }}>
                      <span className={cls("sev-dot", a.severity ?? "unknown")} />
                      <button className="btn xs ghost" style={{ padding: 0, height: "auto", fontWeight: 550 }} onClick={() => a.project_id && navigate(`/assets/${a.project_id}`)}>{a.project_name}</button>
                      <span className="mono muted" style={{ fontSize: 12 }}>{a.component} {a.version ?? ""}</span>
                    </div>
                  ))}
                </div>
                <div className="row" style={{ marginTop: 8 }}>
                  <Button size="xs" onClick={() => { onClose(); navigate(`/findings?q=${encodeURIComponent(headId)}`); }}>{t("fdr.openFindings")}</Button>
                </div>
              </div>
            ) : null}

            {item.event_type === "epss" ? (
              <div className="box quiet" style={{ marginTop: 14 }}>
                <div className="box-k">{t("fdr.epssTitle")}</div>
                <p>{t("fdr.epssBody", { score: pct(item.epss_score), cve: headId })}</p>
              </div>
            ) : null}

            {cve && cve.timeline.length > 1 ? (
              <div style={{ marginTop: 22 }}>
                <h3 style={{ margin: "0 0 10px", fontSize: 13, fontWeight: 650 }}>{t("fdr.timeline")} <span className="muted" style={{ fontWeight: 400 }}>({t("fdr.events", { n: cve.timeline.length })})</span></h3>
                <Timeline items={cve.timeline} />
              </div>
            ) : null}

            {cve ? (
              <div style={{ marginTop: 20 }}>
                <CveSections cve={cve} bare={false} />
              </div>
            ) : null}

            <div style={{ marginTop: 20 }}>
              <FeedPostBox item={item} />
            </div>

            {post ? (
              <div className="box" style={{ marginTop: 12 }}>
                <div className="box-k">{t("fdr.postText")}</div>
                <div className="prose" style={{ whiteSpace: "pre-wrap", color: "var(--ink)" }}>{postText}</div>
                <div className="row" style={{ marginTop: 8 }}>
                  <Button size="xs" icon={<Copy />} onClick={async () => { try { await navigator.clipboard.writeText(postText); toast(t("fdr.copied"), "ok"); } catch { toast(t("fdr.clipUnavailable"), "error"); } }}>{t("fdr.copyPost")}</Button>
                  <span className="faint" style={{ fontSize: 11.5 }}>{t("fdr.characters", { n: postText.length })}</span>
                </div>
              </div>
            ) : null}
          </>
        ) : null}
      </div>
      {item ? (
        <div className="drawer-foot">
          {cveId ? <Button size="sm" variant="primary" icon={<ExternalLink />} onClick={() => { onClose(); navigate(`/cves/${encodeURIComponent(cveId)}`); }}>{t("fdr.openAnalysis")}</Button> : null}
          <Button size="sm" icon={<Copy />} onClick={() => setPost(!post)}>{post ? t("fdr.hidePost") : t("fdr.postReady")}</Button>
          {item.original_link || item.source_url ? <Button size="sm" variant="ghost" icon={<ExternalLink />} onClick={() => openExternal(item.original_link ?? item.source_url!)}>{t("fdr.original")}</Button> : null}
          <div className="grow" />
          <Button size="sm" variant="ghost" icon={<EyeOff />} onClick={remove} title={t("fdr.dismissTitle")}>{t("fdr.dismiss")}</Button>
        </div>
      ) : null}
    </div>
  );
}

export function DrawerScrim({ onClose }: { onClose: () => void }) {
  return <div className="drawer-scrim" onClick={onClose} />;
}

export { QuickFix, FixBox, AssetHitsBox, CopyButton, relativeTime, shortDate, Link };
