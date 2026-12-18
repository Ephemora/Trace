import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, AlertTriangle, Bell, Check, CheckCheck, Cpu, FileText, FolderKanban, Gauge, Github, Info, LayoutDashboard, Loader2,
  Moon, Radar, RefreshCw, Search, Settings, ShieldAlert, Sun, SunMoon, Wrench, X, History,
} from "lucide-react";
import { api, authRequiredHint, isShell, originRejectedMessage } from "../lib/api";
import { useI18n, type MessageKey } from "../lib/i18n";
import { cls, dayStamp, relativeTime } from "../lib/format";
import { Link, matchRoute, navigate, useRoute } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import { getAppVersion } from "./UpdateNotice";
import { notifKindLabel, renderNotification } from "../lib/notifications";
import type { Cve, Finding, Notification, Project } from "../lib/types";

interface NavDef { group: MessageKey; items: { to: string; label: MessageKey; icon: React.ReactNode; match: string[]; countKey?: "feed" | "findings" | "critical" }[] }

const NAV: NavDef[] = [
  { group: "nav.group.monitor", items: [
    { to: "/", label: "nav.overview", icon: <LayoutDashboard />, match: ["/"] },
    { to: "/exposure", label: "nav.exposure", icon: <Gauge />, match: ["/exposure"] },
    { to: "/feed", label: "nav.feed", icon: <Radar />, match: ["/feed"], countKey: "feed" },
    { to: "/watchlists", label: "nav.watchlists", icon: <Github />, match: ["/watchlists"] },
    { to: "/cves", label: "nav.vulnerabilities", icon: <AlertTriangle />, match: ["/cves"] },
  ]},
  { group: "nav.group.remediate", items: [
    { to: "/assets", label: "nav.assets", icon: <FolderKanban />, match: ["/assets"] },
    { to: "/findings", label: "nav.findings", icon: <Activity />, match: ["/findings"], countKey: "findings" },
    { to: "/remediation", label: "nav.remediation", icon: <Wrench />, match: ["/remediation"] },
    { to: "/audit", label: "audit.nav", icon: <History />, match: ["/audit"] },
    { to: "/reports", label: "nav.reports", icon: <FileText />, match: ["/reports"] },
  ]},
  { group: "nav.group.system", items: [
    { to: "/system", label: "nav.system", icon: <Cpu />, match: ["/system"] },
    { to: "/settings", label: "nav.settings", icon: <Settings />, match: ["/settings"] },
  ]},
];

function isActive(path: string, item: NavDef["items"][number]): boolean {
  if (item.to === "/") return path === "/";
  if (item.to === "/assets") return path === "/assets" || path.startsWith("/assets/");
  if (item.to === "/cves") return path.startsWith("/cves");
  if (item.to === "/findings") return path === "/findings" || path.startsWith("/findings/");
  if (item.to === "/remediation") return path === "/remediation" || path.startsWith("/remediation/");
  return path === item.to || path.startsWith(item.to + "/") || (path === "/system" && item.to === "/system");
}

/**
 * Ravi#6: "Skip to content" as the first tab stop. Rendered as the first child of
 * the sidebar so it precedes every other focusable in DOM order. The app already
 * provides <main id="content"> (App.tsx) — the link moves focus there; tabindex
 * "-1" is set on demand so the non-interactive main can receive focus.
 */
function SkipLink() {
  const { t } = useI18n();
  const [visible, setVisible] = useState(false);
  const skip = () => {
    const el = document.getElementById("content");
    if (!el) return;
    el.setAttribute("tabindex", "-1");
    el.focus();
  };
  return (
    <button
      type="button"
      className="skip-link"
      style={{
        position: "absolute", zIndex: 60, top: 8, left: visible ? 8 : -9999,
        padding: "6px 12px", borderRadius: 4, border: "1px solid var(--rule-strong)",
        background: "var(--surface)", color: "var(--ink)", fontWeight: 600, fontSize: 13,
        boxShadow: "var(--shadow-float)", cursor: "pointer",
      }}
      onFocus={() => setVisible(true)}
      onBlur={() => setVisible(false)}
      onClick={skip}
    >
      {t("a11y.skipToContent")}
    </button>
  );
}

/**
 * Lena#3/Diana#11: when the engine "looks offline" but a no-cors probe still reaches
 * it, the real problem is this UI's origin — the engine's CORS gate rejects it and
 * the browser hides the 403 body from JavaScript. The probe resolves on ANY HTTP
 * answer (even an opaque one) and rejects only when nothing listens. Skipped while
 * the 401 latch is set, so a missing token is never mislabeled as an origin problem.
 */
export function useOriginBlocked(active: boolean): boolean {
  const [blocked, setBlocked] = useState(false);
  useEffect(() => {
    if (!active || authRequiredHint()) { setBlocked(false); return; }
    let alive = true;
    const probe = () => {
      fetch(`${api.base()}/api/status`, { mode: "no-cors", cache: "no-store" })
        .then(() => { if (alive) setBlocked(true); })
        .catch(() => { if (alive) setBlocked(false); });
    };
    probe();
    const iv = window.setInterval(probe, 8000);
    return () => { alive = false; window.clearInterval(iv); };
  }, [active]);
  return blocked;
}

export function Sidebar() {
  const route = useRoute();
  const { status, connected } = useStore();
  const { t } = useI18n();
  const [paused, setPaused] = useState(false);
  // Lena#3/Diana#11: a 403 from the engine's origin gate (readable via api.ts latch)
  // or a browser-blocked response the no-cors probe can still reach is NOT "offline".
  const originBlocked = useOriginBlocked(!connected);
  const originMsg = originRejectedMessage();
  const originProblem = !connected && (originBlocked || !!originMsg);
  // UX-11: real app version (Tauri shell_meta → CARGO_PKG_VERSION; Vite define in the
  // browser build). "0.1.0" only until the async lookup lands — the documented fallback.
  const [version, setVersion] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    getAppVersion().then((v) => { if (alive) setVersion(v); }).catch(() => { /* keep fallback */ });
    return () => { alive = false; };
  }, []);
  const o = status?.o_state ?? "none";
  const togglePause = async () => {
    const next = !(status?.paused ?? false);
    setPaused(true);
    try { await api.settingsPatch({ service_paused: next }); } catch { /* ignore */ }
    setPaused(false);
  };
  return (
    <aside className="sidebar">
      <SkipLink />
      <div className="side-top">
        <a className="brand" href="#/" title="Trace by Ephemora — beta">
          <span className={cls("brand-mark", o)}><span>O</span><i /></span>
          {/* Brand: "Trace" carries the weight, "by Ephemora" is the quiet maker tag.
              Styling lives in app.css (.brand-name / .brand-beta) — no inline styles. */}
          <span className="brand-name">
            <b>Trace</b>
            <span>by Ephemora</span>
          </span>
          <span className="chip amber brand-beta">BETA</span>
        </a>
      </div>
      <nav className="nav" aria-label="Main">
        {NAV.map((g) => (
          <div key={g.group}>
            <div className="nav-group">{t(g.group)}</div>
            {g.items.map((it) => {
              const active = isActive(route.path, it);
              let count: React.ReactNode = null;
              if (it.countKey === "feed" && status) {
                const n = status.unread_feed;
                count = n > 0 ? <span className="nav-count" title={t("top.unreadCount", { n })}>{n > 999 ? "999+" : n}</span> : null;
              } else if (it.countKey === "findings" && status) {
                if (status.critical_assets_unread > 0) count = <span className="nav-count dot" aria-label={t("nav.criticalHitsUnread")} />;
              }
              return (
                <a key={it.to} href={"#" + it.to} className={cls("nav-item", active && "active")} aria-current={active ? "page" : undefined}>
                  <span className="nav-ic">{it.icon}</span>
                  <span>{t(it.label)}</span>
                  {count}
                </a>
              );
            })}
          </div>
        ))}
      </nav>
      <div className="side-foot">
        <button className="engine-line" onClick={togglePause} title={originProblem ? (originMsg ?? t("side.originRejectedBody")) : status?.paused ? t("side.tipPaused") : t("side.tipRunning")} disabled={paused || !connected}>
          <span className={cls("engine-dot", !connected ? "offline" : status?.paused ? "paused" : "")} />
          <span>{originProblem ? t("side.originRejected") : !connected ? t("side.engineOffline") : status?.paused ? t("side.monitoringPaused") : t("side.monitoringLive")}</span>
          <span className="mono">{connected && !status?.paused ? `PID ${status?.pid ?? "—"}` : "—"}</span>
        </button>
        <div className="side-version">v{version ?? "0.1.0"} · {t("side.localOnly")}{status?.rss_mb ? ` · ${Math.round(status.rss_mb)} MB` : ""}</div>
      </div>
    </aside>
  );
}

function SearchBox() {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState(0);
  const { t } = useI18n();
  const boxRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  // Ravi#8: the window-level Esc handler needs the current popup state without
  // re-subscribing — same ref-mirror pattern as Modal's onCloseRef in ui.tsx.
  const openRef = useRef(false);
  openRef.current = open;

  const { data } = useAsync(async (signal) => {
    const s = q.trim();
    if (s.length < 2) return { cves: [] as Cve[], findings: [] as Finding[], projects: [] as Project[] };
    const [cves, findings, projects] = await Promise.all([
      api.cveSearch(s, 6).catch(() => [] as Cve[]),
      api.findings({ q: s, status: "all" }).catch(() => [] as Finding[]),
      api.projects().catch(() => [] as Project[]),
    ]);
    const ql = s.toLowerCase();
    return { cves, findings: findings.slice(0, 6), projects: projects.filter((p) => p.name.toLowerCase().includes(ql) || (p.local_path ?? "").toLowerCase().includes(ql)).slice(0, 4) };
  }, [q], { tick: false });

  type Row = { key: string; group: MessageKey; icon: React.ReactNode; primary: string; secondary: string; to: string };
  const rows: Row[] = useMemo(() => {
    const out: Row[] = [];
    for (const p of data?.projects ?? []) out.push({ key: "p" + p.id, group: "top.groupProjects", icon: <FolderKanban size={14} />, primary: p.name, secondary: p.local_path ?? p.source_uri ?? p.source_type, to: `/assets/${p.id}` });
    for (const c of data?.cves ?? []) out.push({ key: "c" + c.id, group: "top.groupVulnerabilities", icon: <AlertTriangle size={14} />, primary: c.id, secondary: c.title ?? c.summary ?? "", to: `/cves/${encodeURIComponent(c.id)}` });
    for (const f of data?.findings ?? []) out.push({ key: "f" + f.id, group: "top.groupFindings", icon: <Activity size={14} />, primary: `${f.cve_id ?? f.vuln_id} — ${f.component_name}`, secondary: `${f.project_name} · ${f.status}`, to: `/findings/${f.id}` });
    return out;
  }, [data]);

  useEffect(() => { setSel(0); }, [q]);
  useEffect(() => {
    const onDoc = (e: MouseEvent) => { if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => {
      const mod = (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k";
      const slash = e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes((e.target as HTMLElement)?.tagName) && !(e.target as HTMLElement)?.isContentEditable;
      if (mod || slash) { e.preventDefault(); inputRef.current?.focus(); inputRef.current?.select(); setOpen(true); }
      // Ravi#8: Esc closes the popup but keeps focus in the field (no blur).
      if (e.key === "Escape") { if (openRef.current) e.stopPropagation(); setOpen(false); }
    };
    window.addEventListener("mousedown", onDoc);
    window.addEventListener("keydown", onKey);
    return () => { window.removeEventListener("mousedown", onDoc); window.removeEventListener("keydown", onKey); };
  }, []);

  const go = (r: Row) => { setOpen(false); setQ(""); inputRef.current?.blur(); navigate(r.to); };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(rows.length - 1, s + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
    else if (e.key === "Enter") {
      if (rows[sel]) go(rows[sel]);
      else if (q.trim().length >= 2) { setOpen(false); navigate(`/findings?q=${encodeURIComponent(q.trim())}`); }
    }
  };
  let lastGroup: MessageKey | "" = "";
  const isMac = navigator.platform.toLowerCase().includes("mac");
  return (
    <div className="searchbox" ref={boxRef}>
      <Search className="sb-ic" aria-hidden />
      <input ref={inputRef} value={q} onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)} onKeyDown={onKeyDown}
        placeholder={t("top.searchPlaceholder")} aria-label={t("top.searchAria")} role="combobox" aria-expanded={open} aria-controls="sb-pop" />
      <kbd>{isMac ? "⌘K" : "Ctrl K"}</kbd>
      {open && q.trim().length >= 2 ? (
        <div className="sb-pop" id="sb-pop" role="listbox">
          {rows.length === 0 ? <div className="pop-empty">{t("top.searchEmpty", { q: q.trim() })}</div> : rows.map((r, i) => {
            const header = r.group !== lastGroup ? <div className="sb-section">{t(r.group)}</div> : null;
            lastGroup = r.group;
            return (
              <div key={r.key}>
                {header}
                <a href={"#" + r.to} role="option" aria-selected={i === sel} className={cls("sb-row", i === sel && "sel")} onMouseEnter={() => setSel(i)} onClick={(e) => { e.preventDefault(); go(r); }}>
                  <span className="faint" style={{ display: "inline-flex" }}>{r.icon}</span>
                  <span className="sb-id" style={{ flex: r.group === "top.groupVulnerabilities" ? "none" : undefined }}>{r.group === "top.groupVulnerabilities" ? r.primary : undefined}</span>
                  <span className={cls("ellipsis", r.group === "top.groupVulnerabilities" ? "grow" : "grow")} style={{ fontWeight: r.group === "top.groupVulnerabilities" ? 400 : 500 }}>{r.group === "top.groupVulnerabilities" ? r.secondary : r.primary}</span>
                  {r.group !== "top.groupVulnerabilities" ? <span className="faint ellipsis" style={{ maxWidth: 120, fontSize: 12 }}>{r.secondary}</span> : null}
                </a>
              </div>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

/**
 * Notification-kind label for the tray meta line — delegated to the pure
 * helper in lib/notifications.ts (K2: adds the previously raw "scan" kind;
 * asset/watchlist labels unchanged).
 */
function kindLabel(kind: string, t: (k: MessageKey, vars?: Record<string, string | number>) => string): string {
  return notifKindLabel(kind, t);
}

function NotificationsTray() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const bellRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const { t } = useI18n();
  const { status, refreshStatus } = useStore();
  const { data, reload } = useAsync(() => api.notifications(false, 60), [open], { tick: false, pollMs: open ? 8000 : undefined });

  useEffect(() => {
    const onDoc = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    window.addEventListener("mousedown", onDoc);
    return () => window.removeEventListener("mousedown", onDoc);
  }, []);
  // UX-04: the tray is a non-modal popover — Esc closes it and hands focus back to the
  // bell; opening moves focus onto the panel so Tab starts inside the tray, not the page.
  useEffect(() => {
    if (!open) return;
    panelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); setOpen(false); bellRef.current?.focus(); }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open]);
  useEffect(() => { if (open) reload(); }, [open, reload]);

  const items = data ?? [];
  const unread = items.filter((n) => !n.read_at).length;
  const act = async (fn: () => Promise<unknown>) => { await fn(); reload(); refreshStatus(); };
  return (
    <div ref={ref} style={{ position: "relative", flex: "none" }}>
      <button ref={bellRef} className={cls("tb-btn", open && "active")} onClick={() => setOpen(!open)} aria-label={`${t("top.notifications")}${unread ? t("top.notificationsUnreadSuffix", { n: unread }) : ""}`} aria-expanded={open} title={t("top.notificationsTip")}>
        <Bell size={16} />
        {unread > 0 ? <span className="badge">{unread > 99 ? "99+" : unread}</span> : null}
      </button>
      {open ? (
        <div ref={panelRef} className="popover" role="dialog" aria-label={t("top.notifications")} tabIndex={-1} style={{ position: "absolute", top: 38, right: -6 }}>
          <div className="pop-head">
            <h3>{t("top.notifications")}</h3>
            <div className="row gap-6">
              {unread > 0 ? <button className="btn xs ghost" onClick={() => act(() => api.notificationsReadAll())}><CheckCheck />{t("top.markAllRead")}</button> : null}
              <button className="icon-btn" onClick={() => setOpen(false)} aria-label={t("top.closeNotifications")}><X /></button>
            </div>
          </div>
          <div className="pop-list">
            {items.length === 0 ? (
              <div className="pop-empty">
                {t("top.notifEmpty")}
              </div>
            ) : items.map((n: Notification) => {
              // K2: the engine stores pre-composed English strings; known
              // patterns are re-rendered through i18n templates (notif.*),
              // everything else passes through untouched (lib/notifications.ts).
              const rendered = renderNotification(n, t);
              return (
              <button key={n.id} className={cls("pop-item", !n.read_at && "unread")} onClick={() => {
                if (!n.read_at) act(() => api.notificationRead(n.id));
                if (n.link) { setOpen(false); navigate(n.link); }
              }}>
                <span className="n-dot" style={n.kind === "asset_hit" ? { background: "var(--ink-3)" } : undefined} />
                <span className="grow">
                  <span className="n-title" style={{ display: "block" }}>{rendered.title}</span>
                  <span className="n-body" style={{ display: "block" }}>{rendered.body}</span>
                  <span className="n-meta">{kindLabel(n.kind, t)} · {relativeTime(n.created_at)}</span>
                </span>
              </button>
              );
            })}
          </div>
          <div className="pop-foot">
            <span className="faint" style={{ fontSize: 12 }}>{t("top.unreadCount", { n: status?.unread_notifications ?? 0 })}</span>
            <button className="btn xs ghost" onClick={() => { setOpen(false); navigate("/settings?tab=notifications"); }}>{t("top.notificationSettings")}</button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function ThemeButton() {
  const { theme, setTheme } = useStore();
  const { t } = useI18n();
  const next = theme === "system" ? "light" : theme === "light" ? "dark" : "system";
  const Icon = theme === "system" ? SunMoon : theme === "light" ? Sun : Moon;
  return (
    <button className="tb-btn" onClick={() => setTheme(next)} title={t("top.themeTip", { theme, next })} aria-label={t("top.themeAria", { theme, next })}>
      <Icon size={16} />
    </button>
  );
}

function StatusPillTop() {
  const { status, connected, boot } = useStore();
  const { t } = useI18n();
  const active = status?.active ?? [];
  // Engine task keys (core/src/engine.rs): "source:{id}" = feed sync, "scan:{project_id}" = project scan, "outdated" = version check.
  const allSync = active.length > 0 && active.every((k) => k.startsWith("source:"));
  const label = !connected ? t("top.statusOffline") : status?.paused ? t("top.statusPaused")
    : active.length === 1 && allSync ? t("top.statusTaskOne")
    : active.length ? (allSync ? t("top.statusTasks", { n: active.length }) : t("top.statusBusy", { n: active.length }))
    : t("top.statusMonitoring");
  // Tooltip lists the running tasks by name (max 3, then "+n more") above the link hint.
  // Yuki#4: a next_run in the past is due/overdue, not "next" — "next OSV · 6 hours
  // ago" described a past moment as the future.
  const nextSrc = status?.next_source;
  const nextDue = !!nextSrc && Date.parse(nextSrc[1]) < Date.now();
  const taskNames = active.map((k) => {
    if (k.startsWith("source:")) {
      const id = k.slice("source:".length);
      const name = status?.sources?.find((s) => s.id === id)?.name ?? id;
      return t("top.taskFeedSync", { name });
    }
    if (k.startsWith("scan:")) return t("top.taskScan");
    if (k === "outdated") return t("top.taskOutdated");
    return k;
  });
  const listed = taskNames.slice(0, 3);
  const rest = taskNames.length - listed.length;
  const title = taskNames.length
    ? [t("top.engineStatusTitle"), ...listed, rest > 0 ? t("top.statusMore", { n: rest }) : ""].filter(Boolean).join("\n")
    : t("top.engineStatusTitle");
  return (
    <Link to="/system" className="tb-state" title={title}>
      {active.length ? <Loader2 size={13} className="spin" style={{ color: "var(--red)" }} /> : <span className={cls("engine-dot", !connected ? "offline" : status?.paused ? "paused" : "")} />}
      <span>{label}</span>
      {nextSrc && connected ? <span className="faint nowrap">{nextDue ? t("top.statusDue", { source: nextSrc[0], when: relativeTime(nextSrc[1]) }) : t("top.statusNext", { source: nextSrc[0], when: relativeTime(nextSrc[1]) })}</span> : null}
    </Link>
  );
}

export function Topbar() {
  const route = useRoute();
  const { t } = useI18n();
  const titles: [string, MessageKey][] = [["/exposure", "nav.exposure"], ["/feed", "nav.feed"], ["/watchlists", "nav.watchlists"], ["/cves", "nav.vulnerabilities"], ["/assets", "nav.assets"], ["/findings", "nav.findings"], ["/remediation", "nav.remediation"], ["/audit", "audit.nav"], ["/reports", "nav.reports"], ["/system", "nav.system"], ["/settings", "nav.settings"]];
  const hit = titles.find(([p]) => route.path === p || route.path.startsWith(p + "/"));
  const title = hit ? t(hit[1]) : route.path === "/" ? t("nav.overview") : "";
  return (
    <header className="topbar">
      <span className="tb-title">{title}</span>
      <div className="tb-spacer" />
      <SearchBox />
      <StatusPillTop />
      <ThemeButton />
      <NotificationsTray />
    </header>
  );
}

export function Toasts() {
  const { toasts, dismissToast } = useStore();
  return (
    <div className="toasts" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={cls("toast", t.kind === "error" && "error")} role={t.kind === "error" ? "alert" : "status"}>
          {t.kind === "error" ? <AlertTriangle aria-hidden /> : t.kind === "ok" ? <Check aria-hidden /> : <Info aria-hidden />}
          <span>{t.text}</span>
          {t.action ? <button className="toast-act" onClick={() => { t.action!.onClick(); dismissToast(t.id); }}>{t.action.label}</button> : null}
        </div>
      ))}
    </div>
  );
}

export { dayStamp, isShell, matchRoute };
