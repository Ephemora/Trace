import { useEffect, useState } from "react";
import { AlertTriangle, ArrowLeft, ArrowRight, BadgeCheck, Check, CircleDot, ClipboardCopy, Clock, Copy, ExternalLink, FileCode2, History, ListPlus, Loader2, Pause, Play, RefreshCw, Send, ShieldCheck, SkipForward, Sparkles, Terminal, Wrench, X, XCircle } from "lucide-react";
import { api, type AiPrompt } from "../lib/api";
import { findingIgnoreFrom, ignoreGovernanceText, justificationKey, submitProjectIgnore, toIgnoreBody, validateIgnoreInput, VEX_JUSTIFICATIONS, type IgnoreFormErrors } from "../lib/ignoreGovernance";
import { afterScanMeasured, deriveFixState, diyInstallCommand, minFixVersion } from "../lib/fixFlow";
import { absTime, cls, dayStamp, duration, ecosystemLabel, eventLabel, priorityLabel, pct, relativeTime, shortDate, statusLabel, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Link, navigate, returnTo, useRoute } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import type { AiAdvise, Explanation, Finding, FixResult, SiblingFinding, VerificationEvidence } from "../lib/types";
import { AssetTag, Banner, Button, Chip, CodeLine, Collapsible, CopyButton, EcoChip, ErrorState, KevTag, Modal, PageLoading, Score, SectionHead, Segmented, SeverityBadge, Skeleton, StatusPill } from "../components/ui";
import { ExplainBox, FixBox, KeyDates, RiskStrip, SafeExternalLink } from "../components/CveDossier";
import { CreateTaskModal } from "./Findings";

const PRIORITIES = ["none", "low", "medium", "high", "urgent"];

/**
 * Tom#5: lockfile-only fix — the manifest was NOT edited. The backend fixers never
 * rewrite manifests (core/src/fixers.rs reports package.json & co. as "range-based
 * manifest" skips), so when a preview lists lockfiles in `updated_files` while
 * `skipped` names a manifest, that manifest still pins the old version and the
 * next `npm install` reverts the fix silently — VERIFIED would be a lie.
 * Derived from FixResult fields only (the exact pin read is backend, follow-up).
 * Returns the manifest file name to warn about, or null when no lockfile change
 * is in play or every relevant manifest was edited. Containment skips (full paths,
 * "symbolic link"/"outside the project folder") never match: they are not bare
 * manifest file names.
 */
export function uneditedManifest(fix: Pick<FixResult, "updated_files" | "skipped">): string | null {
  if (!fix.updated_files.length) return null;
  const MANUAL_MANIFESTS = new Set(["package.json", "cargo.toml", "pyproject.toml", "go.sum", "poetry.lock", "yarn.lock", "pnpm-lock.yaml", "pipfile.lock", "gemfile", "build.gradle", "directory.packages.props"]);
  for (const s of fix.skipped ?? []) {
    const file = s.split(":")[0].trim();
    const low = file.toLowerCase();
    if (MANUAL_MANIFESTS.has(low) || low.endsWith(".csproj")) return file;
  }
  return null;
}

/** One manifest pin location as the fix preview reports it (path + spec as written). */
export interface ManifestPin { path: string; spec: string }

/**
 * Tom#5 backend follow-up: the fix preview now carries the explicit pin verdict
 * (`manifest_pins_old_version` + `manifest_pins: {path, spec}[]`, core/src/api.rs)
 * instead of the UI deriving it from `skipped`. Returns the pin locations to warn
 * about when a manifest still pins the INSTALLED (old) version; null when the
 * verdict is false, the fields are absent (older backend), or no usable pins were
 * found — graceful by construction, nothing renders in those cases.
 */
export function manifestPinWarning(fix: Partial<FixResult> & {
  manifest_pins_old_version?: boolean;
  manifest_pins?: ManifestPin[] | null;
}): ManifestPin[] | null {
  if (!fix.manifest_pins_old_version) return null;
  const pins = (fix.manifest_pins ?? []).filter(
    (p): p is ManifestPin => !!p && typeof p.path === "string" && !!p.path.trim() && typeof p.spec === "string",
  );
  return pins.length ? pins : null;
}

/**
 * Reads the stored VEX justification off the finding detail payload
 * (`finding.ignore_justification`, string|null — shipped by the backend in
 * parallel). Graceful: absent field (older backend), null, or non-string input
 * yields null, so the UI simply renders no justification row in those cases.
 */
export function findingJustificationFrom(detail: unknown): string | null {
  const j = (detail as { finding?: { ignore_justification?: unknown } } | null | undefined)?.finding?.ignore_justification;
  return typeof j === "string" && j.trim() ? j.trim() : null;
}

/**
 * Graceful reader for the optional reachability / usage-signal enrichment
 * fields. Source of truth precedence (nested first, top-level only as the
 * documented fallback — never as an equal second source):
 *
 * 1. `finding.component_context.reachability` / `.usage_signal` — the
 *    backend's current contract (core/src/models.rs `ComponentContext`).
 * 2. Top-level fallback, consulted only when the nested value is absent,
 *    null, blank or non-string:
 *    - `finding.usage_signal` — ALSO shipped top-level by the current
 *      backend's detail endpoint; it is mirrored into
 *      `component_context.usage_signal` and both always agree
 *      (core findings.rs: "nested and top-level usage signals must agree").
 *    - `finding.reachability` — @deprecated legacy field of OLDER backends;
 *      the current backend never ships it top-level.
 *
 * Absent, null, or non-string input yields null; the UI then marks reachability
 * as "unknown" and shows the usage signal (if any) without inventing a
 * reachability verdict.
 *
 * Presence (the scanner matched the component) and reachability (the vulnerable
 * code path is actually exercisable) are DIFFERENT dimensions and must never
 * be conflated: a finding is always "present" by definition; reachability is
 * only claimed when the backend explicitly provides a verdict.
 */
export function findingReachabilityFrom(f: Partial<Finding>): { reachability: string | null; usageSignal: string | null } {
  const ctx = f.component_context;
  // 1) Source of truth: nested component_context (current backend contract)
  const nestedR = ctx && typeof ctx.reachability === "string" && ctx.reachability.trim() ? ctx.reachability.trim() : null;
  const nestedU = ctx && typeof ctx.usage_signal === "string" && ctx.usage_signal.trim() ? ctx.usage_signal.trim() : null;
  // 2) Documented top-level fallback (older backends / context-less payloads)
  const legacyR = typeof f.reachability === "string" && f.reachability.trim() ? f.reachability.trim() : null;
  const legacyU = typeof f.usage_signal === "string" && f.usage_signal.trim() ? f.usage_signal.trim() : null;
  return { reachability: nestedR ?? legacyR, usageSignal: nestedU ?? legacyU };
}

/**
 * Graceful reader for the optional upgrade-constraint enrichment fields
 * (`finding.upgrade_blocked`, `finding.remediation_constraint`,
 * `finding.managed_by`, `finding.location`). All may be absent on older
 * backends — the UI renders nothing in those cases. When `upgrade_blocked`
 * is true or a constraint text is present, the fix card must show a warning
 * and MUST NOT recommend deleting system-managed files (e.g. Apple-shipped
 * system Ruby on macOS).
 */
export function findingUpgradeConstraintFrom(f: Partial<Finding>): {
  blocked: boolean; constraint: string | null; managedBy: string | null; location: string | null;
} {
  const blocked = f.upgrade_blocked === true;
  const c = typeof f.remediation_constraint === "string" && f.remediation_constraint.trim() ? f.remediation_constraint.trim() : null;
  const m = typeof f.managed_by === "string" && f.managed_by.trim() ? f.managed_by.trim() : null;
  const l = typeof f.location === "string" && f.location.trim() ? f.location.trim() : null;
  return { blocked, constraint: c, managedBy: m, location: l };
}

/**
 * Graceful reader for the optional corroboration field
 * (`finding.corroborated_by` — other engines/sources confirming this finding).
 * Absent or malformed input yields an empty array; the UI renders no
 * corroboration chips in that case.
 */
export function findingCorroborationFrom(f: Partial<Finding>): string[] {
  const c = f.corroborated_by;
  return Array.isArray(c) ? c.filter((x): x is string => typeof x === "string" && !!x.trim()) : [];
}

/** Whether the finding is still open (status "open" or "in_progress"). */
export function isFindingOpen(f: Pick<Finding, "status">): boolean {
  return f.status === "open" || f.status === "in_progress";
}

/**
 * Graceful reader for optional sibling OPEN findings on the same component.
 * Reads from the single source of truth: `finding.component_context.sibling_open_findings`.
 *
 * The backend delivers a REDUCED projection (`SiblingFinding`: id, vuln_id,
 * cve_id, severity, status, fix_versions — core/src/models.rs), NOT full
 * Finding objects. Entries that do not match that contract are dropped;
 * `cve_id` is normalized to null and `fix_versions` to a string array, so
 * every returned item is a well-formed SiblingFinding. Absent or malformed
 * input yields an empty array. Used for the component-context section that
 * shows a consolidated minimum fix across all sibling findings.
 */
export function siblingFindingsFrom(detail: unknown): SiblingFinding[] {
  const ctx = (detail as { finding?: { component_context?: { sibling_open_findings?: unknown } } } | null | undefined)
    ?.finding?.component_context;
  const s = ctx?.sibling_open_findings;
  if (!Array.isArray(s)) return [];
  return s.flatMap((x): SiblingFinding[] => {
    if (!x || typeof x !== "object") return [];
    const o = x as Record<string, unknown>;
    // Required by the backend contract and by the sibling row rendering.
    if (typeof o.id !== "string" || typeof o.vuln_id !== "string" || typeof o.severity !== "string" || typeof o.status !== "string") return [];
    return [{
      id: o.id,
      vuln_id: o.vuln_id,
      cve_id: typeof o.cve_id === "string" && o.cve_id ? o.cve_id : null,
      severity: o.severity,
      status: o.status,
      fix_versions: Array.isArray(o.fix_versions) ? o.fix_versions.filter((v): v is string => typeof v === "string") : [],
    }];
  });
}

/**
 * Graceful reader for the optional consolidated minimum fix version.
 * Reads from the single source of truth: `finding.component_context.consolidated_min_fix`.
 * Absent or non-string input yields null; the UI renders no consolidated-fix row.
 */
export function consolidatedMinFixFrom(detail: unknown): string | null {
  const ctx = (detail as { finding?: { component_context?: { consolidated_min_fix?: unknown } } } | null | undefined)
    ?.finding?.component_context;
  const v = ctx?.consolidated_min_fix;
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

export function FindingPage({ id }: { id: string }) {
  const { t } = useI18n();
  const route = useRoute();
  const { toast, bump } = useStore();
  const { data, loading, error, reload, setData } = useAsync(() => api.finding(id), [id]);
  const [verifyState, setVerifyState] = useState<"idle" | "running" | "done" | "stuck">("idle");
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [fixResult, setFixResult] = useState<FixResult | null>(null);
  // Tom#5: manifest not edited while lockfiles were — warn about the revert risk.
  const manifestWarn = fixResult ? uneditedManifest(fixResult) : null;
  // Backend-explicit pin verdict: when it fires it SUPERSEDES the derived banner
  // (more detail — path + spec per pin); older backends without the fields fall
  // back to the derived banner unchanged.
  const pinWarning = fixResult ? manifestPinWarning(fixResult) : null;
  const [fixBusy, setFixBusy] = useState(false);
  const [taskOpen, setTaskOpen] = useState(false);
  const [note, setNote] = useState("");
  const [editingNote, setEditingNote] = useState(false);
  const [statusBusy, setStatusBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [packBusy, setPackBusy] = useState(false);
  const [packFallback, setPackFallback] = useState<string | null>(null);
  // F2: ignore-with-governance dialog (reason required, review/expiry optional)
  const [ignoreOpen, setIgnoreOpen] = useState(false);
  const [ignoreReason, setIgnoreReason] = useState("");
  const [ignoreReviewBy, setIgnoreReviewBy] = useState("");
  const [ignoreExpiresAt, setIgnoreExpiresAt] = useState("");
  // K4/Diana#7: optional CycloneDX VEX justification ("" = not chosen, never sent)
  const [ignoreJustification, setIgnoreJustification] = useState("");
  const [ignoreBusy, setIgnoreBusy] = useState(false);
  const [ignoreErrors, setIgnoreErrors] = useState<IgnoreFormErrors>({});

  useEffect(() => { document.querySelector(".content")?.scrollTo(0, 0); setVerifyState("idle"); setVerifyResult(null); setFixResult(null); setEditingNote(false); }, [id]);
  useEffect(() => { if (data) setNote(data.finding.notes ?? ""); }, [data?.finding.id, data?.finding.notes]);

  if (loading && !data) return <PageLoading />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!data) return null;
  const f = data.finding;
  // P3.25: ignore governance from GET /api/findings/{id} (Nadia-2 ships the field in
  // parallel). Graceful by construction: with `ignore` absent or null the helper answers
  // null and the row below simply does not render — this side stays green whenever that lands.
  const ignore = findingIgnoreFrom(data);
  // "Review by … · Expires …" under the reason — empty when the record carries neither date.
  const ignoreGov = ignore ? ignoreGovernanceText(t, ignore) : "";
  // Stored VEX justification of the ignore decision (backend field shipped in
  // parallel). Absent on older backends → no row renders, no crash, no error text.
  const justification = findingJustificationFrom(data);
  const justKey = justification ? justificationKey(justification) : null;
  const ev = data.evidence;
  const cve = data.cve;
  const ex = data.explanation;
  // Optional enrichment fields — graceful when the backend does not ship them yet.
  const reach = findingReachabilityFrom(f);
  const upgrade = findingUpgradeConstraintFrom(f);
  const corroboration = findingCorroborationFrom(f);
  const siblings = siblingFindingsFrom(data);
  const consolidatedMinFix = consolidatedMinFixFrom(data);
  const fixVer = f.fix_versions.filter((v) => v && v !== "*");
  // Smallest recorded fix version, independent of the API list's order (it is a
  // branch ladder, not a sorted array). Display-only: the fix call below lets
  // the engine compute its B9 covering target, so "… or later" stays honest.
  // minFixVersion accepts strict SemVer only — the value is safe to interpolate
  // into the copy-paste DIY command below (F-sec).
  const minFix = minFixVersion(f.fix_versions);
  // F-sec: copy-paste-safe DIY command. Component name and version are always
  // shell-quoted inside diyInstallCommand; unsafe input (non-SemVer version,
  // unknown ecosystem, empty name) yields null → generic fallback text instead
  // of a command. Never interpolate backend text unquoted into a command.
  const diyCommand = minFix ? diyInstallCommand(f.ecosystem, f.component_name, minFix) : null;
  // F4: the fix card's state is derived from the record, never from local state —
  // a reload cannot forget an applied update or a confirming rescan.
  const fixState = deriveFixState(f);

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
      // Apply gate (M-02) + F1 preview-first: the preview path ("Prepare the update
      // command") is now the PRIMARY action and writes nothing anywhere — not even
      // the status bump. Only the explicit Apply inside the preview edits lockfiles.
      if (apply) await api.findingUpdate(id, { status: "in_progress" });
      // No version passed on purpose: the engine computes its B9 target — the
      // smallest single upgrade that covers EVERY open finding on the component
      // (core version.rs) — and the preview then names that data-derived version.
      const r = await api.componentFix(f.component_id, { apply });
      setFixResult(r);
      if (apply) {
        reload(); bump();
        if (r.updated_files.length) toast(t("fd.toastUpdatedFiles", { name: f.component_name, v: r.version, n: r.updated_files.length }), "ok");
      }
    } catch (e: any) { toast(e.message ?? t("fd.toastFixFailed"), "error"); }
    finally { setFixBusy(false); }
  };

  // F2: ignore with governance — the only ignore path (the old one-click
  // status-only ignore is gone). Validation mirrors the backend rules.
  const openIgnore = () => { setIgnoreErrors({}); setIgnoreOpen(true); };
  const closeIgnore = () => { setIgnoreOpen(false); setIgnoreReason(""); setIgnoreReviewBy(""); setIgnoreExpiresAt(""); setIgnoreJustification(""); setIgnoreErrors({}); };
  const submitIgnore = async () => {
    const input = { reason: ignoreReason, review_by: ignoreReviewBy, expires_at: ignoreExpiresAt, justification: ignoreJustification };
    const errors = validateIgnoreInput(input);
    setIgnoreErrors(errors);
    if (Object.keys(errors).length) return;
    setIgnoreBusy(true);
    try {
      await submitProjectIgnore(f.project_id, { vuln_id: f.vuln_id, ...toIgnoreBody(input) });
      closeIgnore();
      toast(t("ignDialog.toastIgnored"), "ok");
      reload(); bump();
    } catch (e: any) { toast(e.message ?? t("ignDialog.toastFailed"), "error"); }
    finally { setIgnoreBusy(false); }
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
      <div className="crumbs"><button onClick={() => navigate(returnTo("/findings", route.query))}>{t("nav.findings")}</button><span>/</span><span className="mono">{f.cve_id ?? f.vuln_id}</span><span>/</span><span>{f.project_name}</span></div>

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
            {/* Optional corroboration: other engines/sources confirming this finding.
                Renders only when the backend provides the field. */}
            {corroboration.length ? <Chip mono outline title={t("fd.corroboratedByTitle")}>{t("fd.corroboratedBy", { list: corroboration.join(", ") })}</Chip> : null}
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
              {/* Yuki-1: calendar facts use shortDate everywhere on this page
                  (KeyDates, ignore governance) — the scan date follows suit
                  instead of mixing dayStamp with relativeTime. */}
              <div style={{ fontSize: 12.5, color: "var(--ink-3)" }}>{t("fd.verifiedBody", { cve: f.cve_id ?? f.vuln_id, comp: f.component_name, scan: f.verified_in_scan ? t("fd.verifiedInScan", { d: shortDate(f.verified_in_scan) }) : "" })}</div>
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
          {/* F7: honest duration — a verification rescan can take minutes, not
              seconds. The busy button plus this box prevent repeated clicks. */}
          {verifyState === "running" ? <p>{t("verify.runningBody")}</p> : null}
        </div>
      ) : null}

      {/* Presence vs. Reachability — two DIFFERENT dimensions. Presence is
          always true for a finding (the scanner matched the component). Reachability
          is shown ONLY when the backend explicitly provides a verdict; when the
          field is absent, reachability is clearly marked "unknown" and the
          usage signal (if any) is shown — nothing is invented. */}
      {(reach.reachability || reach.usageSignal) ? (
        <div className="box quiet" style={{ marginTop: 14 }}>
          <div className="box-k"><CircleDot size={13} />{t("fd.presenceReachabilityTitle")}</div>
          <div className="row gap-16 wrap" style={{ marginTop: 6 }}>
            <div>
              <div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 2 }}>{t("fd.presenceLabel")}</div>
              <Chip tone="green"><Check size={11} />{t("fd.presenceConfirmed")}</Chip>
            </div>
            <div>
              <div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 2 }}>{t("fd.reachabilityLabel")}</div>
              {reach.reachability ? (
                <Chip tone={reach.reachability === "reachable" ? "red" : reach.reachability === "not-reachable" ? "green" : undefined}>
                  {reach.reachability === "reachable" ? t("fd.reachabilityReachable") : reach.reachability === "not-reachable" ? t("fd.reachabilityNotReachable") : t("fd.reachabilityUnknown", { v: reach.reachability })}
                </Chip>
              ) : (
                <Chip outline>{t("fd.reachabilityUnknownLabel")}</Chip>
              )}
            </div>
            {reach.usageSignal ? (
              <div>
                <div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 2 }}>{t("fd.usageSignalLabel")}</div>
                <span style={{ fontSize: 13 }}>{reach.usageSignal}</span>
              </div>
            ) : null}
          </div>
          {!reach.reachability ? <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>{t("fd.reachabilityNotAssessed")}</div> : null}
        </div>
      ) : null}

      <div className="split" style={{ marginTop: 20 }}>
        {/* MAIN COLUMN */}
        <div>
          {isOpen ? (
            <>
              <SectionHead title={t("fd.fixTitle")} meta={minFix ? `${t("fd.fixMetaMin")} ${minFix}` : t("fd.fixMetaNone")} />
              <div className="paper panel-pad">
                {/* Optional upgrade constraint — backend field, graceful when absent.
                    When an upgrade is blocked or constrained, the card warns and
                    MUST NOT recommend deleting system-managed files (e.g. Apple-
                    shipped system Ruby on macOS). The constraint text comes from
                    the backend; the UI never invents one. */}
                {upgrade.blocked || upgrade.constraint ? (
                  <div className="banner warn" role="status" style={{ marginBottom: 10 }}>
                    <div style={{ fontWeight: 600 }}>{t("fd.upgradeBlockedTitle")}</div>
                    <div style={{ fontSize: 12.5, marginTop: 2 }}>
                      {upgrade.constraint ?? t("fd.upgradeBlockedBody")}
                    </div>
                    {upgrade.managedBy ? <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{t("fd.managedByLabel", { v: upgrade.managedBy })}</div> : null}
                    {upgrade.location ? <div className="muted mono" style={{ fontSize: 11.5, marginTop: 2, wordBreak: "break-all" }}>{t("fd.locationLabel", { v: upgrade.location })}</div> : null}
                  </div>
                ) : null}
                {minFix ? (
                  fixState.kind === "updated" ? (
                    isOpen ? (
                      // An OPEN finding must never look patched — even when the
                      // recorded version already satisfies a fix. The status pill
                      // says "Open"; this card says the same: the version looks
                      // updated, but the finding is NOT resolved until a rescan
                      // confirms it. Under-claiming is the safe direction.
                      <>
                        <div className="box quiet" style={{ marginBottom: 10, borderColor: "var(--amber)", background: "var(--amber-wash)" }}>
                          <div className="box-k" style={{ color: "var(--amber)" }}><Clock size={13} />{t("fixFlow.stateUpdatedButOpenTitle")}</div>
                          <p style={{ margin: "6px 0 0", fontSize: 13 }}>{t("fixFlow.stateUpdatedButOpenBody", { name: f.component_name, v: fixState.version, min: fixState.minFix })}</p>
                        </div>
                        <div className="row gap-8 wrap">
                          <Button variant="primary" icon={<ShieldCheck />} busy={verifyState === "running"} onClick={runVerify}>{t("fd.verifyByRescan")}</Button>
                        </div>
                      </>
                    ) : (
                      // F4: derived from the record — the last scan already recorded a
                      // version at/above the smallest recorded fix. Survives reloads;
                      // the confirmation rescan is the offered next step.
                      <>
                        <div className="box quiet" style={{ marginBottom: 10 }}>
                          <div className="box-k">{t("fixFlow.stateUpdatedTitle")}</div>
                          <p style={{ margin: "6px 0 0", fontSize: 13 }}>{t("fixFlow.stateUpdatedBody", { name: f.component_name, v: fixState.version, min: fixState.minFix })}</p>
                        </div>
                        <div className="row gap-8 wrap">
                          <Button variant="primary" icon={<ShieldCheck />} busy={verifyState === "running"} onClick={runVerify}>{t("fd.verifyByRescan")}</Button>
                        </div>
                      </>
                    )
                  ) : (
                  <>
                    <div className="row gap-8 wrap" style={{ marginBottom: 8 }}>
                      <span style={{ fontSize: 13.5 }}>{t("fd.wUpdate")} <b className="mono">{f.component_name}</b> {t("fd.wFrom")} <span className="mono">{f.component_version ?? "?"}</span> {t("fd.wTo")} <span className="mono green" style={{ fontWeight: 600 }}>{minFix}</span> {t("fd.orLater")}</span>
                    </div>
                    {f.component_latest && f.component_latest !== f.component_version ? <div className="muted" style={{ fontSize: 12.5, marginBottom: 8 }}>{t("fd.latestRelease", { name: f.component_name, v: f.component_latest })}</div> : null}
                    {fixState.kind === "in-progress" ? <div className="muted" style={{ fontSize: 12.5, marginBottom: 8 }}>{t("fixFlow.stateInProgress")}</div> : null}
                    {!fixResult ? (
                      // F1: preview first — the primary action prepares the update and
                      // writes NOTHING (no lockfile, no status bump). Applying happens
                      // only via the explicit second click inside the preview (same
                      // flow as the Assets page). No instant-apply path remains.
                      <div className="row gap-8 wrap">
                        <Button variant="primary" icon={<Terminal />} busy={fixBusy} onClick={() => startFixFlow(false)}>{t("fd.prepareCmd")}</Button>
                        <span className="muted" style={{ fontSize: 12.5 }}>{t("fd.fixEditsHint")}</span>
                      </div>
                    ) : !fixResult.applied ? (
                      // Preview (M-02 apply gate): exactly what WOULD change, nothing written yet.
                      <div className="box quiet" style={{ marginBottom: 10 }}>
                        <div className="box-k">{t("fd.previewTitle")}</div>
                        {/* F1: name the data-derived target version and why it was
                            chosen (the engine's B9 covering target), plus the full
                            file paths below. */}
                        <div style={{ marginTop: 6, fontSize: 13 }}>{t("fixFlow.previewTarget", { v: fixResult.version })}</div>
                        <div className="muted" style={{ fontSize: 12.5, marginTop: 2 }}>{t("fixFlow.previewWhy", { v: fixResult.version, name: f.component_name })}</div>
                        {fixResult.updated_files.length ? (
                          <div style={{ marginTop: 6 }}>
                            <div style={{ fontSize: 12.5, marginBottom: 4 }}>{t("fd.previewWouldEdit")}</div>
                            {fixResult.updated_files.map((p: string) => <div key={p} className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{p}</div>)}
                          </div>
                        ) : (
                          <div className="muted" style={{ fontSize: 12.5, marginTop: 6 }}>{t("fd.previewNoEdit")}</div>
                        )}
                        <div style={{ marginTop: 8 }}>{fixResult.command ? <CodeLine command={fixResult.command} /> : <div className="muted" style={{ fontSize: 12.5 }}>{t("fd.diyFallback", { name: f.component_name, v: fixResult.version })}</div>}</div>
                        {/* Tom#5: lockfile-only fix — the manifest still pins the old
                            version and the next `npm install` would revert the fix.
                            The backend-explicit pin card (path + spec list) supersedes
                            the derived banner when it fires. */}
                        <ManifestPinBanner pins={pinWarning} fallbackFile={manifestWarn} />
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
                            {fixResult.command ? <CodeLine command={fixResult.command} /> : <div className="muted" style={{ fontSize: 12.5 }}>{t("fd.diyFallback", { name: f.component_name, v: fixResult.version })}</div>}
                            {fixResult.skipped?.length ? <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}><b>{t("assets.manualSteps")}</b><ul className="prose" style={{ margin: "4px 0 0", paddingLeft: 16 }}>{fixResult.skipped.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></div> : null}
                            {fixResult.manual ? <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>{t("fd.noLockfile", { name: f.component_name })}</div> : null}
                          </div>
                        )}
                        <div className="row gap-8 wrap">
                          <Button variant="primary" icon={<ShieldCheck />} onClick={runVerify} busy={verifyState === "running"}>{t("fd.verifyByRescan")}</Button>
                          <Button icon={<Terminal />} variant="ghost" onClick={() => setFixResult(null)}>{t("fd.showOptionsAgain")}</Button>
                        </div>
                        {/* Tom#5: the warning stays visible after applying — verifying
                            against a reverted manifest would be a false VERIFIED. */}
                        <ManifestPinBanner pins={pinWarning} fallbackFile={manifestWarn} />
                        <div className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>{t("fd.verifyExplains")}</div>
                      </div>
                    )}
                    <div style={{ borderTop: "1px dashed var(--rule-2)", marginTop: 12, paddingTop: 10 }}>
                      <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}>{t("fd.diy")}</div>
                      {diyCommand ? (
                        // Safe command: every interpolated value is shell-quoted.
                        <CodeLine command={diyCommand} />
                      ) : (
                        // No safe copy-paste command for this ecosystem/input —
                        // show the generic hint as plain text, never as a fake
                        // "command" with a copy button.
                        <div className="muted" style={{ fontSize: 12.5 }}>{t("fd.diyFallback", { name: f.component_name, v: minFix })}</div>
                      )}
                    </div>
                  </>
                  )
                ) : (
                  <>
                    <p style={{ fontSize: 13.5, marginTop: 0 }}>{f.workaround ? <>{t("fd.workaround", { w: f.workaround })}</> : cve?.workarounds?.length ? <>{t("fd.workarounds", { list: cve.workarounds.slice(0, 3).join(" · ") })}</> : f.fix_state === "fixed" ? <>{t("fd.fixStateFixedNoVersion")}</> : <>{t("fd.noFixBody", { line: "" })}</>}</p>
                    <div className="row gap-8 wrap">
                      <Button icon={<RefreshCw className={scanning ? "spin" : ""} />} busy={scanning} onClick={rescan}>{t("fd.rescanNow")}</Button>
                      {f.kev && cve?.kev_required_action ? <SafeExternalLink className="btn" url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"><ExternalLink />{t("cd.cisaAction")}</SafeExternalLink> : null}
                    </div>
                  </>
                )}
              </div>
            </>
          ) : null}

          {/* Optional component context — sibling OPEN findings on the same component
              and the consolidated minimum fix that covers them. Single source of truth:
              `finding.component_context`. Graceful when absent (nothing renders). */}
          {siblings.length > 0 || consolidatedMinFix ? (
            <>
              <SectionHead title={t("fd.componentContextTitle")} />
              <div className="paper panel-pad">
                {consolidatedMinFix ? (
                  <div style={{ marginBottom: siblings.length ? 10 : 0 }}>
                    <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 3 }}>{t("fd.consolidatedMinFixLabel")}</div>
                    <span className="mono green" style={{ fontSize: 13.5, fontWeight: 600 }}>→ {consolidatedMinFix}</span>
                    <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>{t("fd.consolidatedMinFixBody")}</div>
                  </div>
                ) : null}
                {siblings.length ? (
                  <div>
                    <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 4 }}>{t("fd.siblingFindingsLabel", { n: siblings.length })}</div>
                    <div className="col gap-4">
                      {siblings.slice(0, 5).map((s) => (
                        <button key={s.id} className="btn xs ghost" style={{ justifyContent: "flex-start", padding: "2px 0", height: "auto" }} onClick={() => navigate(`/findings/${s.id}`)}>
                          <span className="mono" style={{ fontSize: 12 }}>{s.cve_id ?? s.vuln_id}</span>
                          <StatusPill status={s.status} />
                          <SeverityBadge severity={s.severity} short />
                        </button>
                      ))}
                      {siblings.length > 5 ? <div className="muted" style={{ fontSize: 11.5 }}>+{siblings.length - 5} {t("w.more")}</div> : null}
                    </div>
                  </div>
                ) : null}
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
              {/* F5: once verified, the recommendation must not tell the user to
                  update + rescan anymore — replace it with the recorded
                  confirmation (real verified_at date). Standalone UI fix; the
                  backend text is adjusted in parallel by another fixer. */}
              <ExplainBox ex={isVerified ? { ...ex, recommendation: t("verify.confirmedByRescan", { d: f.verified_at ? shortDate(f.verified_at) : "" }) } : ex} />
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
                    <div className="col gap-4">{cve.references.slice(0, 6).map((r, i) => <SafeExternalLink key={i} url={r.url} style={{ fontSize: 12.5, wordBreak: "break-all" }}>{r.url}</SafeExternalLink>)}</div>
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
                  {/* F2: opens the governance dialog — the old one-click status-only
                      ignore is removed, so no duplicate ignore path exists. */}
                  <Button icon={<XCircle />} variant="ghost" onClick={openIgnore} title={t("fd.ignoreTitle")}>{t("fd.ignore")}</Button>
                </div>
                {/* F3: "I fixed it elsewhere" was a dead button — the backend only
                    accepts resolution through a confirming rescan. The honest path
                    for the same intent is the verification rescan itself. */}
                {isOpen ? <Button variant="ghost" size="sm" icon={<ShieldCheck />} busy={verifyState === "running"} onClick={runVerify}>{t("verify.startRescan")}</Button> : null}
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
              {/* Optional enrichment — renders only when the backend provides the field. */}
              {f.affected_range ? <><dt>{t("fd.kAffectedRange")}</dt><dd className="mono" style={{ fontSize: 11.5 }}>{f.affected_range}</dd></> : null}
              {f.affects_installed_version === true ? <><dt>{t("fd.kAffectsInstalled")}</dt><dd><Chip tone="red">{t("fd.yes")}</Chip></dd></> : f.affects_installed_version === false ? <><dt>{t("fd.kAffectsInstalled")}</dt><dd><Chip tone="green">{t("fd.no")}</Chip></dd></> : null}
              {f.installed_satisfies_fix === true ? <><dt>{t("fd.kInstalledSatisfiesFix")}</dt><dd><Chip tone="green">{t("fd.yes")}</Chip></dd></> : f.installed_satisfies_fix === false ? <><dt>{t("fd.kInstalledSatisfiesFix")}</dt><dd><Chip tone="amber">{t("fd.no")}</Chip></dd></> : null}
              {upgrade.managedBy ? <><dt>{t("fd.kManagedBy")}</dt><dd>{upgrade.managedBy}</dd></> : null}
              {upgrade.location ? <><dt>{t("fd.kLocation")}</dt><dd className="mono" style={{ fontSize: 11, wordBreak: "break-all" }}>{upgrade.location}</dd></> : null}
              {/* Yuki-1: recency facts use relativeTime in text everywhere on this
                  page (header, last seen, status since, resolved, verified) with the
                  absolute timestamp in the tooltip — first seen was the odd one out. */}
              <dt>{t("fd.kFirstSeen")}</dt><dd title={absTime(f.first_seen)}>{relativeTime(f.first_seen)}</dd>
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
              {/* Stored VEX justification of the ignore decision (justif.* group,
                  CycloneDX 1.5 enum). Renders only when the backend delivered the
                  field — absent on older backends, no row, no crash. */}
              {justification ? (
                <>
                  <dt>{t("justif.label")}</dt>
                  <dd>{justKey ? t(justKey) : justification}</dd>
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
      {/* F2: ignore with governance — reason required, review/expiry optional
          (ISO date inputs). Submits to POST /projects/{id}/ignore via
          submitProjectIgnore; afterwards the detail reloads and the ignore row
          appears through findingIgnoreFrom. */}
      {ignoreOpen ? (
        <Modal title={t("fd.ignoreTitle")} icon={<XCircle />} onClose={closeIgnore} width={520}>
          <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>{t("ignDialog.bodyNote")}</p>
          <div className="field">
            <label htmlFor="ign-reason">{t("ignDialog.reasonLabel")}</label>
            <textarea id="ign-reason" className="textarea" rows={3} value={ignoreReason} onChange={(e) => setIgnoreReason(e.target.value)} placeholder={t("ignDialog.reasonPh")} autoFocus aria-invalid={ignoreErrors.reason ? true : undefined} />
            {ignoreErrors.reason ? <div className="red" style={{ fontSize: 12.5, marginTop: 4 }}>{t("ignDialog.errReason")}</div> : null}
          </div>
          <div className="row gap-8" style={{ marginTop: 8 }}>
            <div className="field grow">
              <label htmlFor="ign-review">{t("ignDialog.reviewBy")} <span className="faint">{t("w.optional")}</span></label>
              <input id="ign-review" type="date" className="input" value={ignoreReviewBy} onChange={(e) => setIgnoreReviewBy(e.target.value)} aria-invalid={ignoreErrors.review_by ? true : undefined} />
              {ignoreErrors.review_by ? <div className="red" style={{ fontSize: 12.5, marginTop: 4 }}>{t("ignDialog.errDate")}</div> : null}
            </div>
            <div className="field grow">
              <label htmlFor="ign-expires">{t("ignDialog.expiresAt")} <span className="faint">{t("w.optional")}</span></label>
              <input id="ign-expires" type="date" className="input" value={ignoreExpiresAt} onChange={(e) => setIgnoreExpiresAt(e.target.value)} aria-invalid={ignoreErrors.expires_at ? true : undefined} />
              {ignoreErrors.expires_at === "future" ? <div className="red" style={{ fontSize: 12.5, marginTop: 4 }}>{t("ignDialog.errExpiresFuture")}</div> : ignoreErrors.expires_at ? <div className="red" style={{ fontSize: 12.5, marginTop: 4 }}>{t("ignDialog.errDate")}</div> : null}
            </div>
          </div>
          <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>{t("ignDialog.dateHint")}</div>
          {/* K4/Diana#7: optional CycloneDX VEX justification — sent ONLY when a
              value is picked (normalizeJustification in lib/ignoreGovernance.ts
              drops empty/unknown input, so nothing invalid reaches the wire).
              Older engines ignore the unknown field; S1 adds acceptance. */}
          <div className="field" style={{ marginTop: 8 }}>
            <label htmlFor="ign-justification">{t("justif.label")} <span className="faint">{t("w.optional")}</span></label>
            <select id="ign-justification" className="select" value={ignoreJustification} onChange={(e) => setIgnoreJustification(e.target.value)}>
              <option value="">{t("justif.none")}</option>
              {VEX_JUSTIFICATIONS.map((v) => {
                const key = justificationKey(v);
                return <option key={v} value={v}>{key ? t(key) : v}</option>;
              })}
            </select>
          </div>
          <div className="row gap-8" style={{ marginTop: 12 }}>
            <Button variant="primary" busy={ignoreBusy} onClick={submitIgnore}>{t("ignDialog.submit")}</Button>
            <Button variant="ghost" onClick={closeIgnore}>{t("w.cancel")}</Button>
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

/**
 * Fix-preview warning card for manifests that still pin the OLD version: the next
 * `npm install`/`cargo build` would silently revert the upgrade. Shows the explicit
 * backend pin verdict (path + spec per pin location) when present; otherwise falls
 * back to the UI-derived single-file banner (Tom#5). Renders nothing at all when
 * neither applies — graceful for older backends and pin-free fixes.
 */
function ManifestPinBanner({ pins, fallbackFile }: { pins: ManifestPin[] | null; fallbackFile: string | null }) {
  const { t } = useI18n();
  if (pins) {
    return (
      <div className="banner warn" role="status" style={{ marginTop: 8 }}>
        <div style={{ fontWeight: 600 }}>{t("pin.warningTitle")}</div>
        <div style={{ fontSize: 12.5, marginTop: 2 }}>{t("pin.warningBody")}</div>
        <ul className="prose" style={{ margin: "4px 0 0", paddingLeft: 16 }}>
          {pins.map((p) => <li key={p.path} className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{p.path} · {p.spec}</li>)}
        </ul>
      </div>
    );
  }
  if (fallbackFile) return <div className="banner warn" role="status" style={{ marginTop: 8 }}>{t("ui2.pinWarning", { file: fallbackFile })}</div>;
  return null;
}

export function EvidenceCard({ ev, f }: { ev: VerificationEvidence; f: Finding }) {
  const { t } = useI18n();
  // F6: the first scan reference belongs to the scan that created the evidence row
  // (before and after then describe the same moment). Without a later reference —
  // or a finding the pipeline already closed — the after card must not echo the
  // before values as if a post-fix scan had run.
  const afterMeasured = ev.scans.length > 0 && afterScanMeasured(ev, f.status);
  return (
    <div className="paper panel-pad">
      <div className="row gap-8 wrap" style={{ marginBottom: 10 }}>
        <Chip tone={afterMeasured ? "green" : "amber"}><Check size={12} />{afterMeasured ? (ev.scans.length ? t("fd.recordedIn", { n: ev.scans.length }) : t("fd.recordedByRescan")) : t("verify.evidencePendingChip")}</Chip>
        {f.verified_at ? <span className="muted" style={{ fontSize: 12.5 }}>{t("fd.verifiedAgo", { t: relativeTime(f.verified_at) })}</span> : null}
      </div>
      <div className="row gap-12 wrap" style={{ alignItems: "center", marginBottom: 12 }}>
        <div className="box quiet" style={{ padding: "8px 12px", background: "var(--surface)" }}><div className="muted" style={{ fontSize: 11 }}>{t("fd.beforeFix")}</div><div className="mono" style={{ fontSize: 13 }}>{ev.before_version ?? "?"} <span className="faint" style={{ fontFamily: "var(--font-sans)" }}>· {t("fd.matchingRecords", { n: ev.before_ids.length })}</span></div></div>
        <ArrowRight size={18} className="faint" />
        <div className={afterMeasured ? "box ok" : "box quiet"} style={{ padding: "8px 12px" }}><div className="muted" style={{ fontSize: 11 }}>{t("fd.afterFix")}</div>{afterMeasured ? <div className="mono" style={{ fontSize: 13 }}>{ev.after_version ?? "?"} <span className="faint" style={{ fontFamily: "var(--font-sans)" }}>· {t("fd.matchingRecords", { n: ev.after_ids.length })}</span></div> : <div className="muted" style={{ fontSize: 12.5, marginTop: 2 }}>{t("verify.afterPending")}</div>}</div>
      </div>
      {afterMeasured && (ev.gone_ids.length > 0 || ev.new_ids.length > 0) ? (
        <div className="row gap-16 wrap" style={{ marginBottom: 10 }}>
          {ev.gone_ids.length ? <div><div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 3 }}>{t("fd.goneTitle")}</div><div className="chips">{ev.gone_ids.slice(0, 6).map((x) => <Chip key={x} mono tone="green">{x}</Chip>)}</div></div> : null}
          {ev.new_ids.length ? <div><div className="muted" style={{ fontSize: 11.5, fontWeight: 550, marginBottom: 3 }}>{t("fd.newTitle")}</div><div className="chips">{ev.new_ids.slice(0, 6).map((x) => <Chip key={x} mono tone="amber">{x}</Chip>)}</div></div> : null}
        </div>
      ) : null}
      {ev.scans.length ? (
        // F6: readable scan references ("Scan 1, Scan 2") instead of raw hex id
        // prefixes — the full id stays available in the tooltip.
        <div className="muted" style={{ fontSize: 12 }}>{t("fd.scansLabel")} {ev.scans.map((s, i) => <span key={s} className="mono" style={{ marginRight: 6 }} title={s}>{t("verify.scanOrdinal", { n: i + 1 })}{i < ev.scans.length - 1 ? "," : ""}</span>)}</div>
      ) : null}
      <div className="muted" style={{ fontSize: 12, marginTop: 8, lineHeight: 1.45 }}>{t("fd.evidenceExplains")} {isVerdict(ev, f, t)}{ev.after_fix_ok === true && ev.before_fix_ok === true ? ` ${t("fd.verdictStillMatches")}` : ""}</div>
    </div>
  );
}
function isVerdict(ev: VerificationEvidence, f: Finding, t: (k: any, v?: any) => string) {
  // Null is unknown, never a proven negative fix comparison.
  if (ev.before_fix_ok === null || ev.after_fix_ok === null) return t("fd.verdictPending");
  if (f.status === "verified") return t("fd.verdictVerified");
  if (f.status === "resolved") return t("fd.verdictPending");
  return "";
}

export { AlertTriangle, Copy, SkipForward, Skeleton, Sparkles, Segmented };
