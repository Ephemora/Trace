import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { AlertTriangle, Check, ChevronDown, Copy, Flame, Inbox, Loader2, RefreshCw, Skull, Sparkles, X, Zap } from "lucide-react";
import { cls, absTime, ecosystemLabel, scoreClass, sev, statusLabel, statusTitle } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { FindingStatus, Severity } from "../lib/types";

export function SeverityBadge({ severity }: { severity?: string | null; short?: boolean }) {
  const { t } = useI18n();
  const s = sev(severity);
  const label = t(`sev.${s}`);
  if (s === "critical") return <span className="sev-badge sev-critical"><Skull aria-hidden />{label}</span>;
  if (s === "high") return <span className="sev-badge sev-high"><AlertTriangle aria-hidden />{label}</span>;
  if (s === "medium") return <span className="sev-badge sev-medium"><span className="sev-dot medium" aria-hidden />{label}</span>;
  if (s === "low") return <span className="sev-badge sev-low"><span className="sev-dot low" aria-hidden />{label}</span>;
  return <span className="sev-badge sev-unknown"><span className="sev-dot unknown" aria-hidden />{label}</span>;
}

export function Score({ score, vector }: { score?: number | null; vector?: string | null }) {
  const { t } = useI18n();
  if (score == null) return <span className="score sc-unknown" title={t("ui.scoreNone")}>—</span>;
  return <span className={`score ${scoreClass(score)}`} title={vector ? t("ui.scoreVector", { v: vector }) : t("ui.scoreBase")}>{score.toFixed(1)}</span>;
}

export function KevTag({ due }: { due?: string | null }) {
  const { t } = useI18n();
  return <span className="kev-tag" title={due ? t("ui.kevDue", { date: absTime(due) }) : t("ui.kev")}><Flame aria-hidden />KEV</span>;
}

export function AssetTag({ children }: { children?: ReactNode }) {
  const { t } = useI18n();
  return <span className="asset-tag"><Zap aria-hidden />{children ?? t("ui.affectsYou")}</span>;
}

export function StatusPill({ status }: { status: string }) {
  const s = status as FindingStatus;
  const icon = s === "verified" ? <Check aria-hidden /> : s === "resolved" ? <Check aria-hidden /> : s === "in_progress" ? <Loader2 aria-hidden /> : s === "ignored" ? <X aria-hidden /> : <AlertTriangle aria-hidden />;
  return <span className={`status-pill ${s}`} title={statusTitle(s)}>{icon}{statusLabel(s)}</span>;
}

export function Chip({ children, tone, mono, outline, title }: { children: ReactNode; tone?: "red" | "green" | "amber" | "ink"; mono?: boolean; outline?: boolean; title?: string }) {
  return <span className={cls("chip", tone, mono && "mono", outline && "outline")} title={title}>{children}</span>;
}

export function EcoChip({ eco }: { eco?: string | null }) {
  return <span className="chip mono" title={`Package ecosystem: ${ecosystemLabel(eco ?? "")}`}>{ecosystemLabel(eco ?? "unknown")}</span>;
}

type BtnProps = React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "danger" | "ghost" | "ok"; size?: "sm" | "xs" | "lg"; busy?: boolean; icon?: ReactNode };
export function Button({ variant, size, busy, icon, children, className, disabled, ...rest }: BtnProps) {
  return (
    <button {...rest} disabled={disabled || busy} className={cls("btn", variant, size, className)}>
      {busy ? <Loader2 className="spin" aria-hidden /> : icon}
      {children}
    </button>
  );
}

export function Switch({ checked, onChange, disabled, label }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label?: string }) {
  return <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} className={cls("switch", checked && "on")} onClick={() => onChange(!checked)} />;
}

export function Empty({ icon, title, children, actions }: { icon?: ReactNode; title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="empty">
      <div className="e-mark">{icon ?? <Inbox aria-hidden />}</div>
      <h3>{title}</h3>
      {children ? <p>{children}</p> : null}
      {actions ? <div className="e-actions">{actions}</div> : null}
    </div>
  );
}

export function Banner({ tone = "info", icon, children, action }: { tone?: "info" | "warn" | "err" | "ok"; icon?: ReactNode; children: ReactNode; action?: ReactNode }) {
  return (
    <div className={cls("banner", tone)} role={tone === "err" ? "alert" : "status"}>
      {icon ?? (tone === "ok" ? <Check aria-hidden /> : <AlertTriangle aria-hidden />)}
      <div className="grow">{children}</div>
      {action ? <div className="b-act">{action}</div> : null}
    </div>
  );
}

export function Skeleton({ h = 14, w = "100%", style }: { h?: number; w?: string | number; style?: React.CSSProperties }) {
  return <div className="skeleton" style={{ height: h, width: w, ...style }} />;
}

export function PageLoading() {
  return (
    <div className="loading-page">
      <Skeleton h={30} w={260} />
      <Skeleton h={14} w="60%" />
      <Skeleton h={14} w="45%" />
      <Skeleton h={120} style={{ marginTop: 14 }} />
      <Skeleton h={200} />
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  const { t } = useI18n();
  // The browser's raw "Failed to fetch" means the engine (localhost) is unreachable — say that
  // instead of tech-babble, and keep the original text as a small technical detail underneath.
  // Any other error is passed through unchanged.
  const isFetchError = message.trim() === "Failed to fetch";
  return (
    <div className="page">
      <div className="empty">
        <div className="e-mark" style={{ color: "var(--red-ink)", borderColor: "var(--red)" }}><AlertTriangle aria-hidden /></div>
        <h3>{t("ui.errorTitle")}</h3>
        <p>{isFetchError ? t("ui.errorFetch") : message}</p>
        {isFetchError ? <p className="faint" style={{ fontSize: 12, margin: 0 }}>{message}</p> : null}
        {onRetry ? <div className="e-actions"><Button size="sm" icon={<RefreshCw aria-hidden />} onClick={onRetry}>{t("ui.tryAgain")}</Button></div> : null}
      </div>
    </div>
  );
}

export function Modal({ title, icon, onClose, children, footer, width }: { title: ReactNode; icon?: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; width?: number }) {
  const { t } = useI18n();
  // UX-04: the dialog is labelled (aria-labelledby → the h2), traps Tab focus, and
  // returns focus to the trigger on close. onClose lives in a ref so the (mount-only)
  // effect does not re-run — and re-focus — on every parent render.
  const titleId = useId();
  const dlgRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  useEffect(() => {
    const dlg = dlgRef.current;
    const prev = document.activeElement as HTMLElement | null;
    const focusables = () =>
      Array.from(dlg?.querySelectorAll<HTMLElement>("a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])") ?? []);
    // Keep an explicit autoFocus target (React already focused it on mount); otherwise
    // land on the first focusable control (the close button) instead of the page behind.
    const explicit = focusables().find((el) => el.hasAttribute("autofocus"));
    if (explicit) explicit.focus();
    else if (!dlg?.contains(document.activeElement)) (focusables()[0] ?? dlg)?.focus();
    const on = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); onCloseRef.current(); return; }
      if (e.key !== "Tab" || !dlg) return;
      const els = focusables();
      if (!els.length) return;
      const first = els[0];
      const last = els[els.length - 1];
      const active = document.activeElement as HTMLElement | null;
      const inside = !!active && dlg.contains(active);
      if (e.shiftKey && (active === first || !inside)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (active === last || !inside)) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener("keydown", on, true);
    return () => {
      window.removeEventListener("keydown", on, true);
      prev?.focus?.();
    };
  }, []);
  return (
    <div className="modal-scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={dlgRef} className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} style={width ? { width: `min(${width}px, 100%)` } : undefined}>
        <div className="modal-head">{icon}<h2 id={titleId}>{title}</h2><div className="grow" /><button className="icon-btn" onClick={onClose} aria-label={t("ui.close")}><X /></button></div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-foot">{footer}</div> : null}
      </div>
    </div>
  );
}

/**
 * UX-07: confirm-before-destructive dialog primitive. Danger-toned by default
 * (red solid confirm button, warning icon); pass tone="primary" for neutral confirms.
 * Pages own when to render it and what onConfirm does — this component only renders
 * the shell and inherits Esc/focus-trap/focus-return from Modal.
 */
export function ConfirmDialog({ title, body, confirmLabel, cancelLabel, tone = "danger", busy = false, onConfirm, onClose, icon }: {
  title: ReactNode; body?: ReactNode; confirmLabel: ReactNode; cancelLabel?: ReactNode;
  tone?: "danger" | "primary"; busy?: boolean; onConfirm: () => void; onClose: () => void; icon?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <Modal
      title={title}
      icon={icon ?? (tone === "danger" ? <AlertTriangle aria-hidden /> : undefined)}
      width={440}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{cancelLabel ?? t("w.cancel")}</Button>
          <Button variant={tone} className={tone === "danger" ? "solid" : undefined} autoFocus busy={busy} onClick={onConfirm}>{confirmLabel}</Button>
        </>
      }
    >
      {body != null ? <div className="prose">{typeof body === "string" ? <p>{body}</p> : body}</div> : null}
    </Modal>
  );
}

export function CopyButton({ text, label, onDone }: { text: string; label?: string; onDone?: () => void }) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); } catch {
      const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch { /* noop */ } ta.remove();
    }
    setDone(true); onDone?.(); window.setTimeout(() => setDone(false), 1600);
  };
  return (
    <button type="button" className="icon-btn" onClick={copy} title={done ? t("ui.copied") : label ?? t("ui.copy")} aria-label={done ? t("ui.copied") : label ?? t("ui.copy")}>
      {done ? <Check /> : <Copy />}
    </button>
  );
}

export function CodeLine({ command }: { command: string }) {
  const { t } = useI18n();
  return <div className="code-pair"><code className="cmd">{command}</code><CopyButton text={command} label={t("ui.copyCommand")} /></div>;
}

/** Shared WAI-ARIA tablist behaviour: ←/→ (and Home/End) move focus + selection,
 * roving tabindex keeps one tab stop on the active tab. */
function tablistKeyDown(e: React.KeyboardEvent, count: number, active: number, move: (next: number) => void) {
  const keys: Record<string, number> = { ArrowRight: 1, ArrowLeft: -1 };
  if (e.key in keys) {
    e.preventDefault();
    move((active + keys[e.key] + count) % count);
  } else if (e.key === "Home") {
    e.preventDefault();
    move(0);
  } else if (e.key === "End") {
    e.preventDefault();
    move(count - 1);
  }
}

export function Segmented<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode; count?: number }[] }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const active = Math.max(0, options.findIndex((o) => o.value === value));
  return (
    <div className="seg" role="tablist" onKeyDown={(e) => tablistKeyDown(e, options.length, active, (next) => { onChange(options[next].value); refs.current[next]?.focus(); })}>
      {options.map((o, i) => (
        <button key={o.value} type="button" ref={(el) => { refs.current[i] = el; }} role="tab" aria-selected={value === o.value} tabIndex={value === o.value ? 0 : -1} className={cls(value === o.value && "on")} onClick={() => onChange(o.value)}>
          {o.label}{o.count != null ? <span className="n">{o.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function SectionHead({ title, meta, action }: { title: string; meta?: ReactNode; action?: ReactNode }) {
  return <div className="section-head"><h2>{title}</h2>{meta ? <span className="sh-meta">{meta}</span> : null}{action ? <div className="sh-act">{action}</div> : null}</div>;
}

export function PageHead({ title, sub, actions }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div><h1 className="page-title">{title}</h1>{sub ? <div className="page-sub">{sub}</div> : null}</div>
      {actions ? <div className="page-actions">{actions}</div> : null}
    </div>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (v: T) => void; tabs: { value: T; label: string; count?: number }[] }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const active = Math.max(0, tabs.findIndex((t) => t.value === value));
  return (
    <div className="tabs" role="tablist" onKeyDown={(e) => tablistKeyDown(e, tabs.length, active, (next) => { onChange(tabs[next].value); refs.current[next]?.focus(); })}>
      {tabs.map((t, i) => (
        <button key={t.value} ref={(el) => { refs.current[i] = el; }} role="tab" aria-selected={value === t.value} tabIndex={value === t.value ? 0 : -1} className={cls("tab", value === t.value && "on")} onClick={() => onChange(t.value)}>
          {t.label}{t.count != null ? <span className="n">{t.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function Collapsible({ title, defaultOpen, children, meta }: { title: ReactNode; defaultOpen?: boolean; children: ReactNode; meta?: ReactNode }) {
  const [open, setOpen] = useState(!!defaultOpen);
  return (
    <div>
      <button type="button" className="row" style={{ background: "none", border: 0, padding: "8px 0", cursor: "pointer", width: "100%", textAlign: "left" }} onClick={() => setOpen(!open)} aria-expanded={open}>
        <ChevronDown size={14} style={{ transform: open ? undefined : "rotate(-90deg)", transition: "transform .15s", color: "var(--ink-3)" }} aria-hidden />
        <span style={{ fontWeight: 600, fontSize: 13 }}>{title}</span>
        {meta ? <span className="muted" style={{ fontSize: 12 }}>{meta}</span> : null}
      </button>
      {open ? <div style={{ padding: "2px 0 8px 22px" }}>{children}</div> : null}
    </div>
  );
}

export function useDelayedFlag(flag: boolean, ms: number): boolean {
  const [v, setV] = useState(false);
  const t = useRef<number>();
  useEffect(() => {
    if (flag) { t.current = window.setTimeout(() => setV(true), ms); return () => clearTimeout(t.current); }
    setV(false);
  }, [flag, ms]);
  return v;
}

export function Streak({ n = 3 }: { n?: number }) {
  return <span aria-hidden style={{ letterSpacing: 1, color: "var(--ink-4)" }}>{"·".repeat(n)}</span>;
}

export function NewTag() { return <span className="new-tag">NEW</span>; }
export function SparklesIcon() { return <Sparkles size={13} aria-hidden />; }

export function ChartSpark({ points, height = 64, alert }: { points: number[]; height?: number; alert?: boolean }) {
  const { t } = useI18n();
  if (!points.length) return <div className="muted" style={{ fontSize: 12 }}>{t("ui.chartNoSamples")}</div>;
  const w = 320, h = height, pad = 4;
  const max = Math.max(1, ...points);
  const step = points.length > 1 ? (w - pad * 2) / (points.length - 1) : 0;
  const xy = points.map((v, i) => [pad + i * step, h - pad - (v / max) * (h - pad * 2)] as const);
  const d = xy.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${d} L${(pad + (points.length - 1) * step).toFixed(1)},${h - pad} L${pad},${h - pad} Z`;
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={t("ui.chartAria", { n: max.toFixed(1) })}>
      <line className="grid" x1="0" x2={w} y1={h - pad} y2={h - pad} />
      <line className="grid" x1="0" x2={w} y1={h / 2} y2={h / 2} />
      <path className="area" d={area} style={alert ? { fill: "var(--red)" } : undefined} />
      <path className="line" d={d} style={alert ? { stroke: "var(--red)" } : undefined} />
    </svg>
  );
}

export function Bars({ values, max, alertIndices }: { values: number[]; max?: number; alertIndices?: Set<number> }) {
  const { t } = useI18n();
  const m = max ?? Math.max(1, ...values);
  return (
    <div className="bars" role="img" aria-label={t("ui.barsAria")}>
      {values.map((v, i) => (
        <div key={i} className={cls("b", alertIndices?.has(i) && "alert")} style={{ height: `${Math.max(4, (v / m) * 100)}%` }} title={`${v}`} />
      ))}
    </div>
  );
}

export function ScoreLegend() {
  const { t } = useI18n();
  return (
    <div className="legend">
      <span><i className="sev-dot critical" />{t("ui.legend.critical")}</span>
      <span><i className="sev-dot high" />{t("ui.legend.high")}</span>
      <span><i className="sev-dot medium" />{t("ui.legend.medium")}</span>
      <span><i className="sev-dot low" />{t("ui.legend.low")}</span>
    </div>
  );
}

export type { Severity };
