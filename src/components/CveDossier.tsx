// Reusable CVE / advisory display blocks used by the feed drawer, the CVE page and finding details.
import { useState } from "react";
import { AlertTriangle, Bug, Check, ChevronRight, CircleAlert, ClipboardList, Clock, ExternalLink, Eye, Flame, Globe, Package, ShieldCheck, ShieldOff, Sparkles, Terminal, X } from "lucide-react";
import { openExternal } from "../lib/api";
import { absTime, cls, dayStamp, eventLabel, pct, relativeTime, sev, shortDate, signalKey, signalValue, statusLabel, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { navigate } from "../lib/router";
import type { AssetHit, Cve, Explanation, FeedItem } from "../lib/types";
import { AssetTag, Button, Chip, CodeLine, CopyButton, EcoChip, KevTag, Score, SeverityBadge, Skeleton } from "./ui";

/** Return a trimmed HTTP(S) URL suitable for a native anchor, or null. */
export function safeExternalHref(url: string): string | null {
  const value = url.trim();
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? value : null;
  } catch {
    return null;
  }
}

/**
 * Normal clicks go through openExternal's validation. Native middle-click and
 * context-menu activation only receive an already validated HTTP(S) href;
 * unsafe targets stay inert instead of becoming executable link destinations.
 */
export function SafeExternalLink({ url, children, className, style }: {
  url: string;
  children: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
}) {
  const href = safeExternalHref(url);
  const target = href ?? url.trim();
  return (
    <a
      href={href ?? "#"}
      target={href ? "_blank" : undefined}
      rel={href ? "noopener noreferrer" : undefined}
      className={className}
      style={style}
      onClick={(event) => { event.preventDefault(); openExternal(target); }}
      onAuxClick={(event) => { if (!href) event.preventDefault(); }}
      onContextMenu={(event) => { if (!href) event.preventDefault(); }}
    >
      {children}
    </a>
  );
}

export function CveTitle({ cve, id }: { cve?: Cve | null; id?: string }) {
  if (!cve) return <span className="mono">{id}</span>;
  return <span>{cve.title || cve.summary || cve.id}</span>;
}

export function AssetHitRow({ hit }: { hit: AssetHit }) {
  const { t } = useI18n();
  return (
    <button className="row" style={{ width: "100%", textAlign: "left", background: "none", border: 0, padding: "7px 0", cursor: "pointer", borderBottom: "1px solid var(--rule)" }} onClick={() => navigate(`/findings/${hit.finding_id}`)}>
      <span className={cls("sev-dot", sev(hit.severity))} />
      <span className="grow">
        <span style={{ fontSize: 13.5, fontWeight: 550 }}>{hit.project_name}</span>
        <span className="muted"> · </span>
        <span className="mono" style={{ fontSize: 12 }}>{hit.component_name} {hit.component_version ?? ""}</span>
      </span>
      <Chip tone={hit.status === "verified" ? "green" : hit.status === "resolved" ? "amber" : "red"}>{statusLabel(hit.status)}</Chip>
      {hit.fix_versions[0] && hit.fix_versions[0] !== "*" ? <span className="mono faint" title={t("cd.fixVersion")}>→ {hit.fix_versions[0]}</span> : null}
      <ChevronRight size={14} className="faint" aria-hidden />
    </button>
  );
}

export function AssetHitsBox({ hits, title }: { hits: AssetHit[]; title?: string }) {
  const { t } = useI18n();
  if (!hits.length) return null;
  return (
    <div className="box alert" style={{ marginBottom: 16 }}>
      <div className="box-k" style={{ color: "var(--red-ink)" }}><AlertTriangle />{t("cd.assetsAffected", { title: title ?? t("cd.yourAssets"), n: hits.length })}</div>
      <div>
        {hits.map((h) => <AssetHitRow key={h.finding_id} hit={h} />)}
      </div>
    </div>
  );
}

export function RiskStrip({ cve }: { cve: Cve }) {
  const { t } = useI18n();
  const items: { k: string; v: React.ReactNode }[] = [];
  if (cve.cvss31_score != null) items.push({ k: "CVSS v3.1", v: <span className="row gap-4"><Score score={cve.cvss31_score} />{cve.cvss31_vector ? <span className="mono faint" title={cve.cvss31_vector}>{cve.cvss31_vector}</span> : null}</span> });
  if (cve.cvss40_score != null) items.push({ k: "CVSS v4.0", v: <Score score={cve.cvss40_score} /> });
  if (cve.epss_score != null) items.push({ k: "EPSS", v: <span title={t("cd.epssTitle")}>{pct(cve.epss_score)}{cve.epss_percentile != null ? <span className="faint"> · {t("cd.nthPct", { n: Math.round(cve.epss_percentile * 100) })}</span> : null}</span> });
  items.push({ k: "CISA KEV", v: cve.kev ? <span className="red">{cve.kev_date_added ? t("cd.listedDate", { d: shortDate(cve.kev_date_added) }) : t("cd.listed")}</span> : <span className="muted">{t("cd.notListed")}</span> });
  if (cve.has_exploit) items.push({ k: t("cd.exploitation"), v: <span className="red">{cve.exploit_maturity || t("cd.publiclyReported")}</span> });
  if (cve.cwes.length) items.push({ k: t("cd.weakness"), v: <span title={`${t("cd.weakness")}: ${cve.cwes.join(", ")}`}>{cve.cwes.slice(0, 2).join(", ")}{cve.cwes.length > 2 ? <span className="faint"> +{cve.cwes.length - 2}</span> : null}</span> });
  return (
    <div className="risk-strip">
      {items.map((i) => (
        <div className="rs" key={i.k}>
          <span className="k">{i.k}</span>
          <span className="v">{i.v}</span>
        </div>
      ))}
    </div>
  );
}

export function KeyDates({ cve }: { cve: Cve }) {
  const { t } = useI18n();
  const cells: [string, React.ReactNode][] = [
    [t("cd.kPublished"), cve.published ? <span title={absTime(cve.published)}>{shortDate(cve.published)}</span> : "—"],
    [t("cd.kModified"), cve.modified ? <span title={absTime(cve.modified)}>{shortDate(cve.modified)}</span> : "—"],
    [t("cd.kEpssUpdated"), cve.epss_updated ? shortDate(cve.epss_updated) : "—"],
    [t("cd.kKevAdded"), cve.kev_date_added ? shortDate(cve.kev_date_added) : "—"],
    [t("cd.kKevDue"), cve.kev_due_date ? <span className={cve.kev_due_date < new Date().toISOString() ? "red" : undefined}>{shortDate(cve.kev_due_date)}</span> : "—"],
  ];
  return <div className="tl-dates">{cells.map(([k, v]) => <div className="d" key={k}><div className="k">{k}</div><div className="v">{v}</div></div>)}</div>;
}

export function ExplainBox({ ex, compact }: { ex: Explanation; compact?: boolean }) {
  const { t } = useI18n();
  return (
    <div className="box" style={{ background: "var(--surface)" }}>
      <div className="box-k"><Sparkles />{t("cd.explainTitle")}</div>
      <p className="explain-lead">{ex.sentences[0] ?? ex.headline}</p>
      <ul className="prose" style={{ margin: "0 0 4px", paddingLeft: 18 }}>
        {ex.sentences.slice(1).map((s, i) => <li key={i} style={{ marginBottom: 3 }}>{s}</li>)}
      </ul>
      {!compact && ex.signals.length ? (
        <div className="kv" style={{ marginTop: 10, gridTemplateColumns: "110px 1fr", fontSize: 12.5 }}>
          {/* Yuki#1: the backend composes the signal labels/values in English;
              fixed vocabulary is translated UI-side (format.ts signalKey/
              signalValue), composed strings (project lists, versions) pass raw. */}
          {ex.signals.map(([k, v]) => (<div key={k} style={{ display: "contents" }}><dt>{signalKey(k)}</dt><dd>{signalValue(v)}</dd></div>))}
        </div>
      ) : null}
      <div className="explain-reco"><b>{t("cd.whatToDo")}</b>{ex.recommendation}</div>
    </div>
  );
}

export function FixBox({ versions, workarounds, fixState }: { versions: string[]; workarounds?: string[]; fixState?: string | null }) {
  const { t } = useI18n();
  const real = versions.filter((v) => v && v !== "*");
  if (!real.length && !workarounds?.length && !fixState) return null;
  return (
    <div className="box ok" style={{ marginTop: 14 }}>
      <div className="box-k" style={{ color: "var(--green)" }}><ShieldCheck />{t("cd.fixTitle")}</div>
      {real.length ? (
        <p>
          {real.length > 4 ? t("cd.updateToMore", { v: real.slice(0, 4).join(", "), n: real.length - 4 }) : t("cd.updateTo", { v: real.slice(0, 4).join(", ") })}
        </p>
      ) : fixState === "fixed" ? <p>{t("cd.vendorStatesResolved")}</p> : fixState === "not-fixed" ? <p>{t("cd.noFixPublished")}</p> : <p>{t("cd.noFixRecorded")}</p>}
      {workarounds?.length ? (
        <div style={{ marginTop: 8 }}>
          <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 3 }}>{t("cd.workarounds")}</div>
          <ul className="prose" style={{ margin: 0, paddingLeft: 18 }}>{workarounds.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </div>
      ) : null}
    </div>
  );
}

export function CveSections({ cve, bare }: { cve: Cve; bare?: boolean }) {
  const { t } = useI18n();
  const [showAllRefs, setShowAllRefs] = useState(false);
  const refs = showAllRefs ? cve.references : cve.references.slice(0, 6);
  const [showTech, setShowTech] = useState(false);
  const tech = cve.technical_details?.trim();
  return (
    <>
      {!bare ? <KeyDates cve={cve} /> : null}

      {tech ? (
        <div style={{ marginTop: 18 }}>
          <div className="row" style={{ marginBottom: 6 }}>
            <h3 style={{ margin: 0, fontSize: 13, fontWeight: 650 }}>{t("cd.technical")}</h3>
          </div>
          <div className={cls("prose", !showTech && "clamp-3")} style={{ whiteSpace: "pre-wrap" }}>{tech}</div>
          {tech.length > 260 ? <button className="btn xs ghost" style={{ marginTop: 4 }} onClick={() => setShowTech(!showTech)}>{showTech ? t("cd.showLess") : t("cd.showFull")}</button> : null}
        </div>
      ) : null}

      {cve.kev_required_action ? (
        <div className="box alert" style={{ marginTop: 16 }}>
          <div className="box-k" style={{ color: "var(--red-ink)" }}><Flame />{t("cd.cisaAction")} {cve.kev_due_date ? t("cd.due", { d: shortDate(cve.kev_due_date) }) : ""}</div>
          <p>{cve.kev_required_action}</p>
        </div>
      ) : null}

      <FixBox versions={cve.fix_versions} workarounds={cve.workarounds} />

      {cve.affected_products.length ? (
        <div style={{ marginTop: 20 }}>
          <h3 style={{ margin: "0 0 6px", fontSize: 13, fontWeight: 650 }}>{t("cd.affectedProducts")} <span className="muted" style={{ fontWeight: 400 }}>({cve.affected_products.length})</span></h3>
          <div className="panel" style={{ overflow: "hidden" }}>
            <table className="tbl compact">
              <thead><tr><th style={{ width: "26%" }}>{t("cd.thVendor")}</th><th style={{ width: "28%" }}>{t("cd.thProduct")}</th><th>{t("cd.thAffected")}</th><th style={{ width: 70 }} /></tr></thead>
              <tbody>
                {cve.affected_products.slice(0, 14).map((p, i) => (
                  <tr key={i}>
                    <td className="ellipsis" style={{ maxWidth: 160 }} title={p.vendor}>{p.vendor || "—"}</td>
                    <td className="ellipsis" style={{ maxWidth: 180 }} title={p.product}>{p.product || "—"}</td>
                    <td className="mono" style={{ fontSize: 11.5, lineHeight: 1.45, color: "var(--ink-2)" }}>{p.versions || "—"}</td>
                    <td>{p.ecosystem ? <EcoChip eco={p.ecosystem} /> : null}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {cve.affected_products.length > 14 ? <div className="muted" style={{ fontSize: 12, padding: "6px 10px", borderTop: "1px solid var(--rule)" }}>{t("cd.moreProducts", { n: cve.affected_products.length - 14 })}</div> : null}
          </div>
        </div>
      ) : null}

      {cve.advisories.length ? (
        <div style={{ marginTop: 20 }}>
          <h3 style={{ margin: "0 0 6px", fontSize: 13, fontWeight: 650 }}>{t("cd.advisories")}</h3>
          {cve.advisories.map((a) => (
            <div key={a.id} className="box" style={{ marginBottom: 8 }}>
              <div className="row" style={{ alignItems: "baseline" }}>
                <span className="mono" style={{ fontSize: 12, fontWeight: 550 }}>{a.id}</span>
                <Chip mono outline>{a.source}</Chip>
                {a.severity ? <SeverityBadge severity={a.severity} short /> : null}
                <span className="faint" style={{ fontSize: 11.5, marginLeft: "auto" }}>{shortDate(a.published_at)}</span>
              </div>
              <div style={{ fontSize: 13.5, fontWeight: 550, marginTop: 4 }}>{a.title}</div>
              {a.package_ranges.length ? <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-3)", marginTop: 4 }}>{a.package_ranges.slice(0, 4).join("  ·  ")}</div> : null}
              {a.body ? <p className="prose" style={{ margin: "6px 0 0" }}>{trunc(a.body, 500)}</p> : null}
              {a.url ? <SafeExternalLink url={a.url} style={{ fontSize: 12.5 }}>{t("cd.readAdvisory")} <ExternalLink size={11} style={{ verticalAlign: -1 }} /></SafeExternalLink> : null}
            </div>
          ))}
        </div>
      ) : null}

      {cve.references.length ? (
        <div style={{ marginTop: 20 }}>
          <h3 style={{ margin: "0 0 6px", fontSize: 13, fontWeight: 650 }}>{t("cd.references")} <span className="muted" style={{ fontWeight: 400 }}>({cve.references.length})</span></h3>
          <div className="col gap-4">
            {refs.map((r, i) => (
              <div key={i} className="row" style={{ alignItems: "baseline", gap: 8 }}>
                <SafeExternalLink url={r.url} style={{ fontSize: 12.5, wordBreak: "break-all" }} className="grow">{r.url}</SafeExternalLink>
                {r.tags.filter((t) => !/mailto/i.test(t)).slice(0, 2).map((t) => <Chip key={t} outline>{t}</Chip>)}
              </div>
            ))}
          </div>
          {cve.references.length > 6 ? <button className="btn xs ghost" style={{ marginTop: 6 }} onClick={() => setShowAllRefs(!showAllRefs)}>{showAllRefs ? t("cd.showLess") : t("cd.showAllRefs", { n: cve.references.length })}</button> : null}
        </div>
      ) : null}
    </>
  );
}

export function Timeline({ items }: { items: FeedItem[] }) {
  const { t } = useI18n();
  if (!items.length) return <div className="muted" style={{ fontSize: 13 }}>{t("cd.noEventsYet")}</div>;
  return (
    <div className="timeline">
      {items.map((it) => (
        <div key={it.id} className={cls("tl-item", (it.affected_assets.length > 0 || it.kev || it.event_type === "kev") && (it.kev || it.event_type === "kev" ? "kev" : "asset"))}>
          <div className="tl-when" title={absTime(it.detected_at)}>{dayStamp(it.detected_at)}</div>
          <div className="tl-what">
            <b style={{ fontWeight: 600 }}>{eventLabel(it.event_type)}</b>
            {it.source ? <span className="muted"> · {it.source}</span> : null}
            {it.affected_assets.length ? <span className="red" style={{ fontWeight: 550 }}> · {t("cd.affects", { names: it.affected_assets.map((a) => a.project_name).join(", ") })}</span> : null}
            <div className="tl-src">{trunc(it.title, 140)}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

export function FeedPostBox({ item, sourceUrl }: { item: FeedItem; sourceUrl?: string | null }) {
  const { t } = useI18n();
  const link = sourceUrl ?? item.original_link ?? item.source_url;
  return (
    <div className="box quiet">
      <div className="box-k"><Globe />{t("cd.postedBy", { src: item.source, t: relativeTime(item.detected_at) })}{item.published_at ? t("cd.publishedOn", { d: shortDate(item.published_at) }) : ""}</div>
      <div className="prose" style={{ whiteSpace: "pre-wrap", color: "var(--ink)", fontSize: 14, lineHeight: 1.55 }}>{item.summary || item.title}</div>
      {link ? (
        <div className="row" style={{ marginTop: 10, gap: 6 }}>
          <SafeExternalLink url={link} style={{ fontSize: 12.5, wordBreak: "break-all" }} className="grow">{link}</SafeExternalLink>
          <Button size="xs" variant="ghost" icon={<ExternalLink />} onClick={() => openExternal(link)}>{t("cd.openOriginal")}</Button>
          <CopyButton text={link} label={t("cd.copyLink")} />
        </div>
      ) : null}
    </div>
  );
}

export function FeedTags({ item }: { item: FeedItem }) {
  const { t } = useI18n();
  const sev = item.severity;
  return (
    <>
      {item.kev ? <KevTag /> : null}
      {item.affected_assets.length ? <AssetTag>{item.affected_assets.length === 1 ? item.affected_assets[0].project_name : t("cd.nAssets", { n: item.affected_assets.length })}</AssetTag> : null}
      {item.severity ? <SeverityBadge severity={sev} short /> : null}
      {item.cvss_score != null ? <Score score={item.cvss_score} /> : null}
      {item.epss_score != null ? <Chip mono outline title={t("cd.epssChipTitle")}>EPSS {pct(item.epss_score, 0)}</Chip> : null}
    </>
  );
}

export function QuickFix({ versions, onCopy }: { versions: string[]; onCopy?: (v: string) => void }) {
  const { t } = useI18n();
  const real = versions.filter((v) => v && v !== "*");
  if (!real.length) return null;
  return (
    <div className="row gap-6 wrap">
      {real.slice(0, 3).map((v) => <Chip key={v} mono tone="green" title={t("cd.fixVersion")}>{t("cd.fixChip", { v })}</Chip>)}
    </div>
  );
}

export function GroupHeader({ label, count }: { label: string; count?: number }) {
  return <div className="feed-day">{label}{count != null ? <span className="mono faint" style={{ fontSize: 11 }}>{count}</span> : null}</div>;
}

export const _icons = { Bug, CircleAlert, ClipboardList, Clock, Eye, Package, ShieldOff, Terminal, X, Check, Skeleton };
