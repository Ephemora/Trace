import { useEffect, useState } from "react";
import { Bell, Eye, Plus, Radio, Star, Trash2, X } from "lucide-react";
import { api } from "../lib/api";
import { cls, relativeTime, trunc } from "../lib/format";
import { useI18n, type MessageKey } from "../lib/i18n";
import { navigate, useQueryState } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import type { WatchItem, Watchlist } from "../lib/types";
import { Button, Chip, ConfirmDialog, Empty, ErrorState, KevTag, Modal, PageHead, Score, SeverityBadge, Skeleton } from "../components/ui";
import { FeedDrawer, DrawerScrim } from "../components/FeedDrawer";

const KINDS = ["product", "keyword", "cve", "cwe", "ecosystem", "package"] as const;

export function WatchlistsPage() {
  const { t } = useI18n();
  const { toast } = useStore();
  const [q, setQ] = useQueryState();
  const { data: lists, loading, error, reload } = useAsync(() => api.watchlists(), []);
  const selected = q.list ?? lists?.[0]?.id ?? "";
  const [creating, setCreating] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<Watchlist | null>(null);
  const item = q.item;

  useEffect(() => { if (lists && lists.length && !lists.some((l) => l.id === selected)) setQ({ list: lists[0].id }, { replace: true }); }, [lists, selected]); // eslint-disable-line

  const deleteList = async (l: Watchlist) => {
    try { await api.watchlistDelete(l.id); if (l.id === selected) setQ({ list: undefined, item: undefined }, { replace: true }); reload(); } catch (e: any) { toast(e.message, "error"); }
  };

  return (
    <div className="page">
      <PageHead title={t("nav.watchlists")} sub={t("wl.sub")} actions={<Button variant="primary" icon={<Plus />} onClick={() => setCreating(true)}>{t("wl.new")}</Button>} />
      {error ? <ErrorState message={error} onRetry={reload} /> : loading && !lists ? <div className="col gap-10">{[0, 1].map((i) => <Skeleton key={i} h={70} />)}</div> : !lists?.length ? (
        <div className="paper"><Empty icon={<Star />} title={t("wl.noneTitle")} actions={<Button size="sm" variant="primary" icon={<Plus />} onClick={() => setCreating(true)}>{t("wl.createFirst")}</Button>}>{t("wl.noneBody")}</Empty></div>
      ) : (
        <div className="split wl-split">
          {/* Grid über .wl-split in app.css gesteuert — das alte Inline-Grid überschrieb
              die ≤1100px-Media-Query, sodass die Zwei-Spalten-Optik bei schmalen Fenstern
              die Listen-Spalte zusammendrückte, statt auf eine Spalte zu stapeln. */}
          <div className="wl-list">
            {lists.map((l) => <WatchlistRow key={l.id} l={l} active={l.id === selected} onClick={() => setQ({ list: l.id, item: undefined })} onDelete={() => setConfirmDelete(l)} />)}
          </div>
          <div className="sticky-side">
            {selected && lists.find((l) => l.id === selected) ? <WatchlistDetail list={lists.find((l) => l.id === selected)!} onChanged={reload} onOpenItem={(id) => setQ({ item: id })} /> : null}
          </div>
        </div>
      )}
      {confirmDelete ? (
        <ConfirmDialog
          title={t("wl.deleteTitle")}
          body={t("wl.confirmDelete", { n: confirmDelete.name })}
          confirmLabel={t("ui.delete")}
          onConfirm={() => { const l = confirmDelete; setConfirmDelete(null); if (l) deleteList(l); }}
          onClose={() => setConfirmDelete(null)}
        />
      ) : null}
      {creating ? <CreateWatchlistModal onClose={() => setCreating(false)} onCreated={(id) => { setCreating(false); reload(); setQ({ list: id }); }} /> : null}
      {item ? (<><DrawerScrim onClose={() => setQ({ item: undefined })} /><FeedDrawer id={item} onClose={() => setQ({ item: undefined })} /></>) : null}
    </div>
  );
}

export function WatchlistRow({ l, active, onClick, onDelete }: { l: Watchlist; active: boolean; onClick: () => void; onDelete: () => void }) {
  const { t } = useI18n();
  return (
    <div className={cls("wl-row", active && "on")}>
      <button type="button" className="wl-select" aria-pressed={active} onClick={onClick}>
        <Star size={15} className={active ? "red" : "faint"} />
        <div className="grow">
          {/* Yuki#9: the seeded default list is stored with an English name/description
              in the DB (core/src/db.rs) and can never be renamed — show the localized
              name for id "default" instead of the stored English string. */}
          <div style={{ fontWeight: 600, fontSize: 14 }}>{l.id === "default" ? t("wl.defaultName") : l.name}</div>
          <div className="muted" style={{ fontSize: 12.5 }}>{l.id === "default" ? t("wl.defaultDesc") : l.description || `${l.items.length} ${t(l.items.length === 1 ? "w.item" : "w.items")}`} · {l.items.length === 1 ? t("wl.watchItemsOne") : t("wl.watchItemsMany", { n: l.items.length })}</div>
        </div>
        {l.unread > 0 ? <Chip tone="red"><Bell size={11} />{t("wl.nNew", { n: l.unread })}</Chip> : null}
      </button>
      {l.id === "default" ? (
        <button className="icon-btn" disabled aria-label={t("wl.deleteAria")} title={t("wl.defaultLock")}><Trash2 /></button>
      ) : (
        <button className="icon-btn danger" onClick={onDelete} aria-label={t("wl.deleteAria")} title={t("wl.deleteAria")}><Trash2 /></button>
      )}
    </div>
  );
}

function WatchlistDetail({ list, onChanged, onOpenItem }: { list: Watchlist; onChanged: () => void; onOpenItem: (id: string) => void }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const { data: feed, loading, error: feedError, reload } = useAsync(() => api.watchlistFeed(list.id), [list.id, list.items.length], { tick: true });
  const [kind, setKind] = useState("product");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmItem, setConfirmItem] = useState<WatchItem | null>(null);
  const add = async () => {
    if (!value.trim()) return;
    setBusy(true);
    try { await api.watchlistAdd(list.id, kind, value.trim()); setValue(""); toast(t("wl.toastWatching", { v: value.trim() }), "ok"); onChanged(); reload(); }
    catch (e: any) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  const removeItem = async (it: WatchItem) => { try { await api.watchItemDelete(it.id); onChanged(); reload(); } catch (e: any) { toast(e.message, "error"); } };
  const items = feed?.items ?? [];
  const kindLabel = (k: string) => (k === "product" ? t("wl.kindShort.product") : t(`wl.kind.${k}` as MessageKey));
  return (
    <div>
      <div className="paper panel-pad">
        <div style={{ fontWeight: 650, fontSize: 13, marginBottom: 8 }}>{t("wl.watchTitle")}</div>
        <div className="col gap-6">
          <select className="select" value={kind} onChange={(e) => { setKind(e.target.value); setValue(""); }} aria-label={t("wl.ariaWhat")}>{KINDS.map((x) => <option key={x} value={x}>{t(`wl.kind.${x}`)}</option>)}</select>
          <div className="row gap-6"><input className="input grow" value={value} onChange={(e) => setValue(e.target.value)} placeholder={t(`wl.ph.${kind}` as MessageKey)} onKeyDown={(e) => { if (e.key === "Enter") add(); }} aria-label={t(`wl.kind.${kind}` as MessageKey)} /><Button variant="primary" busy={busy} onClick={add} disabled={!value.trim()}>{t("wl.add")}</Button></div>
          <div className="muted" style={{ fontSize: 12, lineHeight: 1.4 }}>{t(`wl.hint.${kind}` as MessageKey)}</div>
        </div>
      </div>
      <div className="section-head" style={{ margin: "20px 0 8px" }}><h2>{t("wl.watching")}</h2><span className="sh-meta">{list.items.length}</span></div>
      <div className="paper" style={{ overflow: "hidden" }}>
        {list.items.length === 0 ? <div className="muted" style={{ fontSize: 13, padding: 14 }}>{t("wl.nothingWatched")}</div> : list.items.map((it) => (
          <div key={it.id} className="row gap-8" style={{ padding: "8px 12px", borderBottom: "1px solid var(--rule)", fontSize: 13 }}>
            <Chip mono outline>{kindLabel(it.kind) ?? it.kind}</Chip>
            <span className="grow" style={{ fontWeight: 500, overflowWrap: "anywhere" }}>{it.value}</span>
            <button className="icon-btn" onClick={() => setConfirmItem(it)} aria-label={t("wl.stopAria", { v: it.value })} title={t("wl.stop")}><X /></button>
          </div>
        ))}
      </div>

      <div className="section-head" style={{ margin: "22px 0 8px" }}><h2>{t("wl.matches")}</h2><span className="sh-meta">{feed ? `${items.length} ${t(items.length === 1 ? "w.item" : "w.items")}` : ""}</span></div>
      {feedError ? <ErrorState message={feedError} onRetry={reload} /> : loading && !feed ? <Skeleton h={120} /> : items.length === 0 ? (
        <div className="paper"><Empty icon={<Radio />} title={t("wl.noMatchesYet")}>{t("wl.noMatchesBody")}</Empty></div>
      ) : (
        <div className="paper" style={{ overflow: "hidden" }}>
          {items.map((it) => (
            <button type="button" key={it.id} className={cls("feed-row", !it.read_at && "unread")} onClick={() => onOpenItem(it.id)} style={{ padding: "11px 14px", width: "100%", textAlign: "left", border: 0, borderBottom: "1px solid var(--rule)", font: "inherit" }}>
              <div className="fr-main">
                <div className="fr-kicker">
                  {it.kev ? <KevTag /> : null}
                  {it.severity ? <SeverityBadge severity={it.severity} short /> : null}
                  {it.cvss_score != null ? <Score score={it.cvss_score} /> : null}
                  <span className="mono" style={{ fontSize: 11.5 }}>{it.cve_id ?? it.other_id ?? ""}</span>
                </div>
                <div className="fr-title">{trunc(it.title, 120)}</div>
                <div className="fr-foot"><span className="fr-src">{it.source} · {relativeTime(it.detected_at)}</span></div>
              </div>
            </button>
          ))}
        </div>
      )}
      {confirmItem ? (
        <ConfirmDialog
          title={t("wl.stopTitle")}
          body={t("wl.stopAria", { v: confirmItem.value })}
          confirmLabel={t("wl.stop")}
          onConfirm={() => { const it2 = confirmItem; setConfirmItem(null); if (it2) removeItem(it2); }}
          onClose={() => setConfirmItem(null)}
        />
      ) : null}
    </div>
  );
}

function CreateWatchlistModal({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [busy, setBusy] = useState(false);
  const [nameError, setNameError] = useState<string | null>(null);
  const create = async () => {
    if (!name.trim()) { setNameError(t("wl.nameError")); return; }
    setNameError(null);
    setBusy(true);
    try { const l = await api.watchlistCreate(name.trim(), desc.trim() || undefined); toast(t("wl.toastCreated", { n: l.name }), "ok"); onCreated(l.id); } catch (e: any) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  return (
    <Modal title={t("wl.new")} icon={<Eye size={16} />} onClose={onClose} width={480} footer={<><Button onClick={onClose}>{t("w.cancel")}</Button><Button variant="primary" busy={busy} disabled={!name.trim()} onClick={create}>{t("wl.create")}</Button></>}>
      <form noValidate onSubmit={(e) => { e.preventDefault(); create(); }}>
      {/* hidden submit: enables implicit submission (the visible button is in the Modal footer) */}
      <button type="submit" hidden aria-hidden="true" tabIndex={-1} />
      <div className="col gap-12">
        <div className="field"><label htmlFor="wl-name">{t("wl.name")}</label><input id="wl-name" className="input" value={name} onChange={(e) => { setName(e.target.value); if (nameError) setNameError(null); }} placeholder={t("wl.namePh")} autoFocus aria-invalid={nameError ? true : undefined} />
          {nameError ? <div className="field-error" role="alert">{nameError}</div> : null}</div>
        <div className="field"><label htmlFor="wl-desc">{t("wl.desc")} <span className="faint">{t("w.optional")}</span></label><input id="wl-desc" className="input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder={t("wl.descPh")} /></div>
      </div>
      </form>
    </Modal>
  );
}
