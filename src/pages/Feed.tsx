import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Activity, AlarmClock, BellRing, Building2, CheckCheck, ChevronDown, Crosshair, EyeOff, FileWarning, Filter, Flame, History, Info, Loader2, Package, Radio, RefreshCw, ScrollText, Search, ShieldPlus, TrendingUp, X } from "lucide-react";
import { api } from "../lib/api";
import { cls, dayStamp, eventLabel, pct, relativeTime, sev, trunc } from "../lib/format";
import { useI18n, type MessageKey } from "../lib/i18n";
import { navigate, useQueryState, type QueryPatch } from "../lib/router";
import { FEED_PAGE_SIZE, feedItemHref, feedPageParam, hidePatchesParam, hidePatchesQuery } from "../lib/feedState";
import { useAsync, useStore } from "../lib/store";
import { sourceDescription } from "../lib/systemText";
import type { FeedItem, FeedStats, SourceStatus } from "../lib/types";
import { AssetTag, Button, Empty, ErrorState, KevTag, PageHead, Score, Segmented, SeverityBadge, Skeleton } from "../components/ui";
import { FeedDrawer, DrawerScrim } from "../components/FeedDrawer";

const RANGES = [{ value: "24h", labelKey: "feed.range24h" }, { value: "7d", labelKey: "feed.range7d" }, { value: "30d", labelKey: "feed.range30d" }, { value: "all", labelKey: "feed.rangeAll" }] as const;
/**
 * Event-type catalogue for the kind select and the row badges.
 *
 * The engine stores its own type names in feed_items.event_type — live values are
 * new_cve, cve_update, vendor_advisory, exploit, advisory, patch, kev — which predate
 * EVENT_ORDER in lib/format.ts. Filtering that list against /feed/stats.by_type therefore
 * hid the dominant kinds (new_cve alone was 5 000+ items). KIND_ORDER lists both worlds,
 * engine names first; labels resolve via the feed.kind* i18n keys (KIND_KEY) and fall
 * back to eventLabel() for the types format.ts already knows.
 */
const KIND_ORDER = ["new_cve", "cve_update", "advisory", "vendor_advisory", "kev", "epss", "exploit", "patch", "ghsa_alert", "ghsa_sync", "osv", "nvd_keyword", "kev_due", "scan", "status", "vendor", "advisory_other"];
const KIND_KEY: Record<string, MessageKey> = {
  new_cve: "feed.kindNewCve", cve_update: "feed.kindCveUpdate", vendor_advisory: "feed.kindVendorAdvisory", patch: "feed.kindPatch", patch_update: "feed.kindPatch",
};
type KindTone = "" | "red" | "amber" | "green";
/** Chip look per event type — tones reuse the app's chip palette (red/amber washes), never new colors. */
const KIND_BADGE: Record<string, { icon: ReactNode; tone: KindTone }> = {
  new_cve: { icon: <ShieldPlus />, tone: "" },
  cve_update: { icon: <History />, tone: "" },
  advisory: { icon: <FileWarning />, tone: "" },
  osv: { icon: <FileWarning />, tone: "" },
  vendor_advisory: { icon: <ScrollText />, tone: "" },
  ghsa_sync: { icon: <FileWarning />, tone: "" },
  ghsa_alert: { icon: <BellRing />, tone: "amber" },
  nvd_keyword: { icon: <Search />, tone: "" },
  kev: { icon: <Flame />, tone: "red" },
  kev_due: { icon: <AlarmClock />, tone: "red" },
  epss: { icon: <TrendingUp />, tone: "amber" },
  exploit: { icon: <Crosshair />, tone: "red" },
  patch: { icon: <Package />, tone: "" },
  patch_update: { icon: <Package />, tone: "" },
  scan: { icon: <Activity />, tone: "" },
  status: { icon: <Info />, tone: "" },
  vendor: { icon: <Building2 />, tone: "" },
};
const KIND_FALLBACK: { icon: ReactNode; tone: KindTone } = { icon: <Radio />, tone: "" };

/** Shared label for a feed event type: the feed's own kind keys first (the engine's
 *  type names predate format.ts's ev.* map — "new_cve" would render raw otherwise),
 *  then the shared ev.* block. Exported for the Overview feed preview (Yuki#2). */
export function feedKindLabel(t: (k: MessageKey, vars?: Record<string, string | number>) => string, k: string): string {
  const key = KIND_KEY[k];
  return key ? t(key) : eventLabel(k);
}

export function FeedPage() {
  const { t, lang } = useI18n();
  const [q, setQ] = useQueryState();
  const { toast, bump, refreshStatus, status } = useStore();
  const itemParam = q.item;
  // "All time" must survive in the URL: an empty ?range would fall back to the 7d default,
  // so it is stored as range=all and only mapped to no-filter for the API call.
  const rangeParam = q.range ?? "7d";
  const range = rangeParam === "all" ? "" : rangeParam;
  const kind = q.kind ?? "";
  const severity = q.severity ?? "";
  const source = q.source ?? "";
  const unread = q.unread === "1";
  const affected = q.affected === "1";
  const text = q.q ?? "";
  const [search, setSearch] = useState(text);
  const page = feedPageParam(q.page);
  const [syncing, setSyncing] = useState<string | null>(null);
  // Patch/registry noise ("patch_update" events) drowns out security signals in the default view.
  // The URL is the source of truth for copied links; localStorage is only the fallback
  // when no explicit hide_patches parameter is present.
  const [storedHidePatches, setStoredHidePatches] = useState(() => {
    try {
      const stored = localStorage.getItem("eph_feed_hide_patches");
      return stored !== "0" && stored !== "false";
    } catch { return true; }
  });
  const hidePatches = hidePatchesParam(q.hide_patches, storedHidePatches);
  const setHidePatches = (v: boolean) => {
    setStoredHidePatches(v);
    try { localStorage.setItem("eph_feed_hide_patches", v ? "1" : "0"); } catch { /* private mode */ }
    setQ({ hide_patches: hidePatchesQuery(v), page: undefined, item: undefined });
  };
  const searchRef = useRef<HTMLInputElement>(null);
  const setPage = (next: number) => setQ({ page: next > 1 ? next : undefined, item: undefined });
  const setFilter = (patch: QueryPatch) => setQ({ ...patch, page: undefined, item: undefined });
  const hidePatchesQueryValue = hidePatchesQuery(hidePatches);

  // Make the effective state explicit in the address bar as well as in row links.
  // This keeps copied/open-in-new-tab URLs independent of the recipient's storage.
  useEffect(() => {
    if (q.hide_patches !== hidePatchesQueryValue) {
      setQ({ hide_patches: hidePatchesQueryValue }, { replace: true });
    }
  }, [q.hide_patches, hidePatchesQueryValue, setQ]);

  useEffect(() => { setSearch(text); }, [text]);
  useEffect(() => { const t = window.setTimeout(() => { if (search !== text) setFilter({ q: search || undefined }); }, 250); return () => clearTimeout(t); }, [search]); // eslint-disable-line

  const { data, loading, error, reload } = useAsync(async (signal) => {
    const r = await api.feed({ since: range || undefined, event_type: kind || undefined, severity: severity || undefined, source: source || undefined, unread: unread ? "true" : undefined, affected_only: affected ? "true" : undefined, q: text || undefined, hide_patch_updates: hidePatches && kind !== "patch" && kind !== "patch_update" ? "true" : undefined, page, per_page: FEED_PAGE_SIZE, sort: "recent" }, signal);
    return r;
  }, [rangeParam, kind, severity, source, unread, affected, text, hidePatches, page]);

  const { data: stats } = useAsync(() => api.feedStats(), [data?.total]);
  const { data: sources } = useAsync(() => api.sources(), []);
  const totalPages = Math.max(1, Math.ceil((data?.total ?? 0) / FEED_PAGE_SIZE));
  useEffect(() => {
    if (data && page > totalPages) setPage(totalPages);
  }, [data, page, totalPages]);

  const items = data?.items ?? [];
  // The engine writes version-update noise as event_type "patch" (core/src/sources/patch_updates.rs);
  // "patch_update" is kept for safety in case older/other records use the longer key.
  // Patch filtering happens in SQL before pagination; never hide rows only in
  // the current client page and present that as the complete result set.
  const visibleItems = items;
  const todayWord = t("dt.today");
  // Yuki#1: day-group headers follow the APP language (ephemora.lang), not the OS
  // locale — a Japanese UI must not show "Do., 17. Dez. 2026". Japanese reads
  // naturally as "12月17日(木)" (month/day + weekday in parentheses).
  const dayLocale = lang === "de" ? "de-DE" : lang === "ja" ? "ja-JP" : "en-US";
  const grouped = useMemo(() => {
    const out: { day: string; items: FeedItem[] }[] = [];
    for (const it of visibleItems) {
      const d = new Date(it.detected_at);
      const day = dayStamp(it.detected_at).split(" ")[0] === todayWord ? todayWord
        : lang === "ja"
          ? d.toLocaleDateString("ja-JP", { month: "long", day: "numeric", weekday: "short" })
          : d.toLocaleDateString(dayLocale, { weekday: "short", month: "short", day: "numeric", year: "numeric" });
      const last = out[out.length - 1];
      if (last && last.day === day) last.items.push(it); else out.push({ day, items: [it] });
    }
    return out;
  }, [visibleItems, todayWord, lang, dayLocale]);

  const activeFilters = [kind, severity, source, unread ? "unread" : "", affected ? "affects me" : "", text].filter(Boolean).length;

  const sync = async (src: string) => {
    setSyncing(src);
    try {
      if (src === "all") { await api.sourcesSyncAll(); toast(t("feed.toastSyncAll"), "info"); }
      else { await api.sourceSync(src); toast(t("feed.toastSyncOne", { src }), "info"); }
      window.setTimeout(() => { bump(); refreshStatus(); }, 2500);
    } catch (e: any) { toast(e.message ?? t("feed.toastSyncFailed"), "error"); }
    finally { window.setTimeout(() => setSyncing(null), 1500); }
  };

  const markAll = async () => {
    try { const r = await api.feedReadAll(); toast(t("feed.toastMarked", { n: r.updated, s: r.updated === 1 ? "" : "s" }), "ok"); reload(); refreshStatus(); } catch (e: any) { toast(e.message, "error"); }
  };

  const typeCounts = new Map<string, number>((stats?.by_type ?? []).filter((x) => x[1] > 0));
  const kinds = KIND_ORDER.filter((k) => typeCounts.has(k));
  const kindLabel = (k: string) => { const key = KIND_KEY[k]; return key ? t(key) : eventLabel(k); };

  return (
    <div className="page wide" style={{ paddingBottom: 40 }}>
      <PageHead
        title={t("nav.feed")}
        sub={t("feed.sub")}
        actions={<>
          <div className="row gap-6">
            <select className="select" value={rangeParam} onChange={(e) => setFilter({ range: e.target.value === "7d" ? undefined : e.target.value })} aria-label={t("feed.ariaRange")}>
              {RANGES.map((r) => <option key={r.value} value={r.value}>{t(r.labelKey)}</option>)}
            </select>
          </div>
          <Button icon={<RefreshCw className={syncing ? "spin" : ""} />} busy={!!syncing} onClick={() => sync("all")} title={t("feed.syncAllTitle")}>{t("ov.syncSources")}</Button>
          <Button icon={<CheckCheck />} onClick={markAll} disabled={!stats || stats.unread === 0}>{t("top.markAllRead")}</Button>
        </>}
      />

      <div className="row wrap gap-8" style={{ marginBottom: 10, alignItems: "center" }}>
        <Segmented value={affected ? "affected" : unread ? "unread" : "all"} onChange={(v) => setFilter({ unread: v === "unread" ? "1" : undefined, affected: v === "affected" ? "1" : undefined })} options={[
          { value: "all", label: t("feed.everything"), count: stats?.total }, { value: "unread", label: t("feed.unread"), count: stats?.unread }, { value: "affected", label: t("top.kindAssetHit"), count: stats?.affected_unread },
        ]} />
        <div className="divider-v" style={{ height: 20 }} />
        <div className="row gap-6" style={{ flexWrap: "wrap" }}>
          <select className="select sm" value={kind} onChange={(e) => setFilter({ kind: e.target.value || undefined })} aria-label={t("feed.ariaKind")}>
            <option value="">{t("feed.allKinds")}</option>
            {kinds.map((k) => <option key={k} value={k}>{kindLabel(k)} ({typeCounts.get(k)})</option>)}
          </select>
          <button className={cls("btn sm", hidePatches && "primary")} onClick={() => setHidePatches(!hidePatches)} aria-pressed={hidePatches} title={t("feed.hideVersionUpdates")}>
            <EyeOff size={13} />{t("feed.hideVersionUpdates")}
          </button>
          <select className="select sm" value={severity} onChange={(e) => setFilter({ severity: e.target.value || undefined })} aria-label={t("feed.ariaSeverity")}>
            <option value="">{t("feed.anySeverity")}</option><option value="critical">{t("sev.critical")}</option><option value="high">{t("sev.high")}</option><option value="medium">{t("sev.medium")}</option><option value="low">{t("sev.low")}</option>
          </select>
          <select className="select sm" value={source} onChange={(e) => setFilter({ source: e.target.value || undefined })} aria-label={t("feed.ariaSource")}>
            <option value="">{t("feed.anySource")}</option>
            {(sources ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          <div className="searchbox" style={{ width: 190 }}>
            <input ref={searchRef} style={{ height: 26, fontSize: 12.5, paddingLeft: 28, paddingRight: search ? 26 : 9 }} value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t("ui2.feedSearchPh")} aria-label={t("feed.searchAria")} />
            <Filter className="sb-ic" style={{ top: 6, width: 13, height: 13 }} aria-hidden />
            {search ? <button type="button" className="icon-btn" style={{ position: "absolute", right: 1, top: 1, width: 24, height: 24 }} onClick={() => { setSearch(""); searchRef.current?.focus(); }} aria-label={t("feed.searchClear")} title={t("feed.searchClear")}><X /></button> : null}
          </div>
          {activeFilters > 0 ? <button className="btn xs ghost" onClick={() => { setSearch(""); setFilter({ kind: undefined, severity: undefined, source: undefined, unread: undefined, affected: undefined, q: undefined, range: undefined }); }}><X />{t("feed.clearFilters", { n: activeFilters, s: activeFilters === 1 ? "" : "s" })}</button> : null}
        </div>
        <div className="grow" />
        {data ? <span className="muted" style={{ fontSize: 12.5 }}>{t("feed.itemCount", { n: data.total, s: data.total === 1 ? "" : "s" })}{data.items.length < data.total || visibleItems.length !== data.items.length ? ` ${t("feed.showing", { n: visibleItems.length })}` : ""}</span> : null}
      </div>

      <SourceBar sources={sources ?? []} onSync={sync} syncing={syncing} />

      {error ? <ErrorState message={error} onRetry={reload} /> : loading && !data ? (
        <div className="paper">{[0, 1, 2, 3, 4].map((i) => <div key={i} style={{ padding: "16px 16px 16px 80px" }}><Skeleton h={13} w="30%" /><div style={{ height: 8 }} /><Skeleton h={16} w="80%" /><div style={{ height: 6 }} /><Skeleton h={12} w="55%" /></div>)}</div>
      ) : items.length === 0 ? (
        <div className="paper">
          <Empty icon={<Radio />} title={activeFilters ? t("feed.noMatchFilters") : t("feed.noIntel")} actions={activeFilters ? <Button size="sm" onClick={() => { setSearch(""); setFilter({ kind: undefined, severity: undefined, source: undefined, unread: undefined, affected: undefined, q: undefined, range: undefined }); }}>{t("feed.clearFiltersBtn")}</Button> : <Button size="sm" icon={<RefreshCw />} onClick={() => sync("all")}>{t("feed.fetchFirst")}</Button>}>
            {activeFilters ? t("feed.emptyFilters") : status?.paused ? t("feed.emptyPaused") : t("feed.emptyNone")}
          </Empty>
          {/* Ravi#10: honest scope of the text search — it matches CVE IDs and
              headlines (of the selected period), not package names. A package
              search like "lodash" needs a backend change (core feed query),
              tracked as follow-up. */}
          {text ? <div className="muted" style={{ fontSize: 12.5, padding: "0 14px 12px", textAlign: "center" }}>{t("ui2.feedSearchHint")}</div> : null}
        </div>
      ) : (
        <div className="paper" style={{ overflow: "hidden" }}>
          {grouped.map((g) => (
            <div key={g.day}>
              <div style={{ padding: "0 14px" }}><div className="feed-day" style={{ padding: "14px 0 6px", margin: 0 }}>{g.day} <span className="mono faint" style={{ fontSize: 11 }}>{g.items.length}</span></div></div>
              {g.items.map((it) => <FeedRow key={it.id} item={it} query={{ ...q, hide_patches: hidePatchesQueryValue }} onOpen={() => setQ({ item: it.id, hide_patches: hidePatchesQueryValue })} />)}
            </div>
          ))}
          {data && data.total > 0 ? (
            <div className="row gap-8" style={{ justifyContent: "center", padding: "14px 0 18px", flexWrap: "wrap" }}>
              <Button size="sm" variant="ghost" disabled={page <= 1 || loading} onClick={() => setPage(Math.max(1, page - 1))}>{t("feed.previousPage")}</Button>
              <span className="muted" style={{ fontSize: 12.5 }}>{t("feed.pageStatus", { page, pages: totalPages })}</span>
              <Button size="sm" variant="ghost" disabled={page >= totalPages || loading} onClick={() => setPage(Math.min(totalPages, page + 1))}>{t("feed.nextPage")}</Button>
            </div>
          ) : null}
        </div>
      )}

      {itemParam ? (<><DrawerScrim onClose={() => setQ({ item: undefined })} /><FeedDrawer key={itemParam} id={itemParam} onClose={() => setQ({ item: undefined })} /></>) : null}
    </div>
  );
}

function SourceBar({ sources, onSync, syncing }: { sources: SourceStatus[]; onSync: (id: string) => void; syncing: string | null }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  if (!sources.length) return null;
  const enabled = sources.filter((s) => s.enabled);
  return (
    <div style={{ marginBottom: 14 }}>
      <div className="row gap-8 wrap" style={{ fontSize: 12.5 }}>
        <button className="btn xs ghost" onClick={() => setOpen(!open)} aria-expanded={open}><ChevronDown size={13} style={{ transform: open ? undefined : "rotate(-90deg)" }} />{t("feed.sources", { n: enabled.length })}</button>
        {sources.map((s) => (
          <button key={s.id} className="row gap-6" style={{ background: "none", border: "1px solid var(--rule)", borderRadius: 3, padding: "2px 8px", cursor: "pointer", height: 24 }} onClick={() => onSync(s.id)} aria-label={s.last_run_at ? t("a11y.syncSourceNow", { name: s.name, when: relativeTime(s.last_run_at) }) : t("a11y.syncSourceNever", { name: s.name })} title={`${sourceDescription(t, s.id, s.description)}${s.last_error ? `\n${t("feed.lastError")}${s.last_error}` : ""}\n${t("feed.clickSync")}`}>
            <span className={cls("health-dot", !s.enabled ? "idle" : s.last_error ? "err" : s.last_run_at ? "ok" : "idle")} />
            <span style={{ fontWeight: 550, fontSize: 12 }}>{s.name}</span>
            <span className="faint" style={{ fontSize: 11.5 }}>{syncing === s.id ? t("feed.syncing") : s.last_run_at ? relativeTime(s.last_run_at) : t("feed.notSynced")}</span>
            {syncing === s.id ? <Loader2 size={11} className="spin" /> : null}
          </button>
        ))}
      </div>
      {open ? (
        <div className="paper" style={{ marginTop: 8, padding: "4px 14px" }}>
          {sources.map((s) => (
            <div key={s.id} className="row" style={{ padding: "7px 0", borderBottom: "1px solid var(--rule)", fontSize: 12.5 }}>
              <span className={cls("health-dot", !s.enabled ? "idle" : s.last_error ? "err" : s.last_run_at ? "ok" : "idle")} />
              <span style={{ width: 130, fontWeight: 550 }}>{s.name}</span>
              <span className="muted grow">{sourceDescription(t, s.id, s.description)}</span>
              <span className="faint mono" style={{ fontSize: 11 }}>{t("feed.itemsEvery", { n: s.items_total, m: s.interval_minutes })}</span>
              {s.last_error ? <span className="red" style={{ fontSize: 11.5 }} title={s.last_error}>{t("feed.error")}</span> : null}
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function FeedRow({ item, query, onOpen }: { item: FeedItem; query: Record<string, string>; onOpen: () => void }) {
  const { t } = useI18n();
  const unread = !item.read_at;
  const sevKey = sev(item.severity);
  const kind = feedKindLabel(t, item.event_type);
  const badge = KIND_BADGE[item.event_type] ?? KIND_FALLBACK;
  return (
    // data-event-type / data-severity: stable hooks for e2e checks (row selector is .feed-row).
    <a href={`#${feedItemHref(item.id, query)}`} data-item-id={item.id} data-event-type={item.event_type} data-severity={sevKey} className={cls("feed-row", unread ? "unread" : "read")} onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; e.preventDefault(); onOpen(); }} onKeyDown={(e) => { if (e.key === " ") { e.preventDefault(); onOpen(); } }}>
      <div className="fr-gutter">
        <div className="fr-time" title={dayStamp(item.detected_at)}>{relativeTime(item.detected_at)}</div>
        {/* severity at a glance down the left rail — text label lives in the kicker badge below */}
        <span className={cls("sev-dot", sevKey)} aria-hidden style={{ display: "inline-block", marginTop: 5 }} />
      </div>
      <div className="fr-main">
        <div className="fr-kicker">
          <span className={cls("chip", badge.tone)} title={t("feed.kindChipTitle", { kind })}>{badge.icon}{kind}</span>
          {item.kev ? <KevTag /> : null}
          {item.affected_assets.length ? <AssetTag>{item.affected_assets.length === 1 ? t("feed.affectsOne", { name: trunc(item.affected_assets[0].project_name, 22) }) : t("feed.affectsMany", { n: item.affected_assets.length })}</AssetTag> : null}
          {item.severity ? <SeverityBadge severity={sevKey} short /> : null}
          {item.cvss_score != null ? <Score score={item.cvss_score} /> : null}
          {item.epss_score != null ? <span className="chip mono outline" title={t("feed.epssTitle")}>EPSS {pct(item.epss_score, 1)}</span> : null}
          {item.cve_id ? <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-2)" }}>{item.cve_id}</span> : item.other_id ? <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-2)" }}>{item.other_id}</span> : null}
        </div>
        <div className="fr-title clamp-2">{item.title}</div>
        {item.summary && item.summary !== item.title ? <div className="fr-sum clamp-2">{item.summary.replace(/\s+/g, " ")}</div> : null}
        <div className="fr-foot">
          <span className="fr-src">{item.source}{item.affected_products.length ? ` · ${item.affected_products.slice(0, 3).join(", ")}${item.affected_products.length > 3 ? ` +${item.affected_products.length - 3}` : ""}` : ""}</span>
          {unread ? <span className="unread-dot" aria-label={t("feed.unreadAria")} /> : null}
        </div>
      </div>
    </a>
  );
}
