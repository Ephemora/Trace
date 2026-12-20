import { useEffect, useState } from "react";
import { ArrowLeft, ArrowRight, BookOpen, Check, Copy, ExternalLink, Search } from "lucide-react";
import { api, openExternal } from "../lib/api";
import { absTime, cls, pct, relativeTime, shortDate, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Link, navigate, returnTo, useQueryState, useRoute, withReturn } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import type { Cve } from "../lib/types";
import { AssetHitsBox, CveSections, ExplainBox, RiskStrip, Timeline } from "../components/CveDossier";
import { Button, Chip, Empty, ErrorState, KevTag, PageHead, PageLoading, Score, SeverityBadge, Skeleton } from "../components/ui";

export function CvesPage() {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const term = q.q ?? "";
  const [input, setInput] = useState(term);
  const [searched, setSearched] = useState(term);
  useEffect(() => { setInput(term); }, [term]);
  useEffect(() => { const t = window.setTimeout(() => { if (input !== searched) { setSearched(input); setQ({ q: input || undefined }, { replace: true }); } }, 280); return () => clearTimeout(t); }, [input]); // eslint-disable-line

  const { data, loading, error, reload } = useAsync(async () => {
    if (!searched.trim()) return [] as Cve[];
    return api.cveSearch(searched.trim(), 50);
  }, [searched], { tick: false });

  const submit = (e: React.FormEvent) => { e.preventDefault(); setSearched(input); setQ({ q: input || undefined }); };

  return (
    <div className="page narrow">
      <PageHead title={t("nav.vulnerabilities")} sub={t("cves.sub")} />
      <form onSubmit={submit} className="row gap-8" style={{ marginBottom: 18 }}>
        <div className="searchbox" style={{ width: "auto", flex: 1 }}>
          <input value={input} onChange={(e) => setInput(e.target.value)} placeholder={t("cves.searchPh")} aria-label={t("cves.searchAria")} autoFocus />
          <Search className="sb-ic" aria-hidden />
        </div>
        <Button type="submit" variant="primary" icon={<Search />}>{t("cves.search")}</Button>
      </form>

      {!searched.trim() ? (
        <div className="paper"><Empty icon={<BookOpen />} title={t("cves.lookupTitle")}>{t("cves.lookupBody")}</Empty></div>
      ) : error ? <ErrorState message={error} onRetry={reload} /> : loading && !data ? (
        <div className="paper">{[0, 1, 2].map((i) => <div key={i} style={{ padding: 16 }}><Skeleton h={15} w="40%" /><div style={{ height: 8 }} /><Skeleton h={13} w="85%" /><div style={{ height: 5 }} /><Skeleton h={12} w="30%" /></div>)}</div>
      ) : (data ?? []).length === 0 ? (
        <div className="paper"><Empty title={t("cves.noMatch", { q: searched.trim() })}>{t("cves.noMatchBody")}<Link to="/feed" className="btn sm" style={{ display: "inline-block", marginTop: 10 }}>{t("ov.openFeed")}</Link></Empty></div>
      ) : (
        <>
          <div className="muted" style={{ fontSize: 12.5, marginBottom: 8 }}>{t("cves.results", { n: data!.length, s: data!.length === 1 ? "" : "s" })}</div>
          <div className="paper">
            {data!.map((c) => (
              <button key={c.id} className="row top" style={{ width: "100%", gap: 14, padding: "12px 14px", border: 0, borderBottom: "1px solid var(--rule)", background: "none", textAlign: "left", cursor: "pointer" }} onClick={() => navigate(withReturn(`/cves/${encodeURIComponent(c.id)}`, q))}>
                <div style={{ width: 86, flex: "none" }} className="row gap-6"><SeverityBadge severity={c.severity} short /></div>
                <div className="grow">
                  <div className="row gap-8 wrap" style={{ marginBottom: 3 }}>
                    <span className="mono" style={{ fontSize: 12.5, fontWeight: 550 }}>{c.id}</span>
                    {c.kev ? <KevTag /> : null}
                    {c.local_match ? <Chip tone="ink">{t("top.kindAssetHit")}</Chip> : null}
                    {c.has_exploit ? <Chip tone="red">{t("cves.exploitKnown")}</Chip> : null}
                  </div>
                  <div style={{ fontSize: 14, fontWeight: 560, lineHeight: 1.4 }}>{c.title || trunc(c.summary ?? "", 160)}</div>
                  {c.summary && c.title ? <div className="t-sub clamp-2" style={{ marginTop: 2 }}>{trunc(c.summary, 220)}</div> : null}
                  <div className="row gap-8 wrap" style={{ marginTop: 6 }}>
                    <Score score={c.cvss31_score} />
                    {c.epss_score != null ? <span className="chip mono outline">EPSS {pct(c.epss_score, 1)}</span> : null}
                    {c.fix_versions[0] ? <Chip mono tone="green" title={t("cves.fixVersion")}>{t("cd.fixChip", { v: c.fix_versions.slice(0, 2).join(", ") })}</Chip> : null}
                    <span className="faint" style={{ fontSize: 11.5 }}>{t("cves.published", { date: shortDate(c.published) })}</span>
                  </div>
                </div>
                <ArrowRight size={15} className="faint" style={{ marginTop: 3 }} aria-hidden />
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

export function CvePage({ id }: { id: string }) {
  const { t } = useI18n();
  const route = useRoute();
  const { toast } = useStore();
  const [copied, setCopied] = useState(false);
  const { data: cve, loading, error, reload } = useAsync(() => api.cve(id), [id]);
  const { data: ex } = useAsync(async () => { try { return await api.cveExplain(id); } catch { return null; } }, [id]);
  useEffect(() => { document.querySelector(".content")?.scrollTo(0, 0); }, [id]);

  if (loading && !cve) return <PageLoading />;
  if (error) return (
    <div className="page">
      <button className="back-link" onClick={() => navigate(returnTo("/cves", route.query))}><ArrowLeft size={13} />{t("nav.vulnerabilities")}</button>
      <div className="paper"><Empty icon={<BookOpen />} title={t("cves.notInStore", { id })} actions={<><Link to="/feed" className="btn sm">{t("cves.syncFeed")}</Link><Button size="sm" variant="ghost" onClick={reload}>{t("ui.tryAgain")}</Button></>}>{t("cves.notInStoreBody")}</Empty></div>
    </div>
  );
  if (!cve) return null;

  const title = cve.title || cve.summary || cve.id;
  return (
    <div className="page">
      <div className="crumbs">
        <button onClick={() => navigate(returnTo("/cves", route.query))}>{t("nav.vulnerabilities")}</button><span>/</span><span className="mono">{cve.id}</span>
      </div>
      <div className="dossier-head">
        <div className="dossier-id">
          <SeverityBadge severity={cve.severity} />
          <span>{cve.id}</span>
          {cve.kev ? <KevTag /> : null}
          {cve.has_exploit ? <Chip tone="red">{t("cves.exploitKnown")}</Chip> : null}
          {cve.local_match ? <Chip tone="ink">{t("top.kindAssetHit")}</Chip> : null}
          <button className="icon-btn" title={t("cves.copyLinkTitle")} aria-label={t("cves.copyLink")} onClick={async () => { try { await navigator.clipboard.writeText(`${location.origin}${location.pathname}#/cves/${cve.id}`); setCopied(true); toast(t("cves.toastLinkCopied"), "ok"); window.setTimeout(() => setCopied(false), 1600); } catch { toast(t("cves.toastClipboard"), "error"); } }}>{copied ? <Check size={13} /> : <Copy size={13} />}</button>
        </div>
        <h1 className="dossier-title">{title}</h1>
        {cve.summary && cve.summary !== title ? <p className="dossier-sum">{cve.summary}</p> : null}
      </div>

      <RiskStrip cve={cve} />

      <div className="split">
        <div>
          {cve.asset_hits.length ? <AssetHitsBox hits={cve.asset_hits} /> : null}
          {ex ? <ExplainBox ex={ex} /> : null}

          {cve.technical_details ? (
            <div style={{ marginTop: 20 }}>
              <h2 style={{ fontSize: 14, fontWeight: 650, margin: "0 0 8px" }}>{t("cves.technical")}</h2>
              <div className="prose" style={{ whiteSpace: "pre-wrap" }}>{cve.technical_details}</div>
            </div>
          ) : null}

          <div style={{ marginTop: 22 }}>
            <CveSections cve={cve} />
          </div>

          {cve.merged_ids.length ? (
            <div className="box quiet" style={{ marginTop: 16 }}>
              <div className="box-k">{t("cves.merged")}</div>
              <div className="chips">{cve.merged_ids.map((m) => <Chip key={m} mono>{m}</Chip>)}</div>
            </div>
          ) : null}
        </div>

        <div className="col gap-20 sticky-side">
          <div>
            <h2 style={{ fontSize: 13, fontWeight: 650, margin: "0 0 8px" }}>{t("cves.timeline")}</h2>
            <div className="paper panel-pad">
              <Timeline items={cve.timeline} />
            </div>
          </div>
          <div>
            <h2 style={{ fontSize: 13, fontWeight: 650, margin: "0 0 8px" }}>{t("cves.record")}</h2>
            <dl className="kv paper panel-pad" style={{ gridTemplateColumns: "100px 1fr" }}>
              <dt>{t("cves.kStatus")}</dt><dd>{cve.status || "—"}</dd>
              <dt>{t("cves.kSource")}</dt><dd className="mono" style={{ fontSize: 12 }}>{cve.source_identifier || "—"}</dd>
              <dt>{t("cves.kPublished")}</dt><dd title={absTime(cve.published)}>{shortDate(cve.published)}</dd>
              <dt>{t("cves.kModified")}</dt><dd title={absTime(cve.modified)}>{shortDate(cve.modified)}</dd>
              <dt>{t("cves.kNvd")}</dt><dd>{cve.nvd_synced ? t("cves.nvdYes") : t("cves.nvdNo")}</dd>
              <dt>{t("cves.kOsv")}</dt><dd>{cve.osv_synced ? t("cves.osvYes") : "—"}</dd>
              <dt>{t("cves.kStored")}</dt><dd>{relativeTime(cve.created_at)}</dd>
            </dl>
          </div>
          <div className="box quiet">
            <div className="box-k"><ExternalLink size={13} />{t("cves.refs")}</div>
            <div className="col gap-4">
              <a href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} onClick={(e) => { e.preventDefault(); openExternal(`https://nvd.nist.gov/vuln/detail/${cve.id}`); }} style={{ fontSize: 12.5 }}>{t("cves.nvdPage")}</a>
              {cve.kev ? <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" onClick={(e) => { e.preventDefault(); openExternal("https://www.cisa.gov/known-exploited-vulnerabilities-catalog"); }} style={{ fontSize: 12.5 }}>{t("cves.kevCatalog")}</a> : null}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export { cls, useRoute };
