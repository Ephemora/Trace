import { useState } from "react";
import { Braces, Download, FileCode2, FileJson, FileSpreadsheet, FileText, Globe, Printer, ShieldCheck, Table2 } from "lucide-react";
import { api, downloadUrl } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useAsync, useStore } from "../lib/store";
import { Button, Chip, PageHead, SectionHead } from "../components/ui";

const SCOPES = [
  { id: "exposure", labelKey: "rep.scope.exposure", descKey: "rep.scope.exposureDesc" },
  { id: "findings", labelKey: "rep.scope.findings", descKey: "rep.scope.findingsDesc" },
  { id: "intelligence", labelKey: "rep.scope.intelligence", descKey: "rep.scope.intelligenceDesc" },
  { id: "remediation", labelKey: "rep.scope.remediation", descKey: "rep.scope.remediationDesc" },
  { id: "full", labelKey: "rep.scope.full", descKey: "rep.scope.fullDesc" },
  { id: "feed", labelKey: "rep.scope.feed", descKey: "rep.scope.feedDesc" },
] as const;

const FORMATS = [
  { id: "html", label: "HTML", icon: <Globe size={16} />, descKey: "rep.fmt.html", scopeAllowed: true },
  { id: "pdf", label: "PDF", icon: <Printer size={16} />, descKey: "rep.fmt.pdf", scopeAllowed: true },
  { id: "json", label: "JSON", icon: <Braces size={16} />, descKey: "rep.fmt.json", scopeAllowed: true },
  { id: "csv", label: "CSV", icon: <Table2 size={16} />, descKey: "rep.fmt.csv", scopeAllowed: true },
] as const;

/** Run exactly one authenticated download for a report action. */
export async function runReport(scope: string, format: string, project?: string): Promise<"cancelled" | "browser" | "native"> {
  const url = api.reportUrl(scope, format, project);
  const ext = format === "csv" || format === "feed_csv" ? "csv" : format;
  const filename = `ephemora-trace-${scope}.${ext}`;
  // HTML/PDF must not also call openApiUrl: that would fetch and write the
  // report a second time. The report buttons are download actions.
  const result = await downloadUrl(url, filename);
  if (result.status === "cancelled") return "cancelled";
  return result.status === "browser" ? "browser" : "native";
}

export function ReportsPage() {
  const { t } = useI18n();
  const { toast, exposure } = useStore();
  const [project, setProject] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const { data: projects } = useAsync(() => api.projects(), []);
  const { data: scans } = useAsync(() => api.scans(), []);
  const lastReport = (scans ?? [])[0];
  const scopeLabel = (id: string) => t(SCOPES.find((s) => s.id === id)?.labelKey ?? "rep.scope.full");

  const run = async (scope: string, format: string) => {
    const key = scope + ":" + format;
    setBusy(key);
    try {
      const result = await runReport(scope, format, project || undefined);
      if (result === "cancelled") return;
      const browserDownload = result === "browser";
      const fmtLabel = format === "feed_csv" ? "CSV" : (FORMATS.find((f) => f.id === format)?.label ?? format);
      const message = { fmt: fmtLabel, scope: scopeLabel(scope) };
      if (browserDownload) toast(t("rep.toastStarted", message), "info");
      else toast(t("rep.toastOk", message), "ok");
    } catch (e: any) { toast(e.message ?? t("rep.toastFail"), "error"); }
    finally { window.setTimeout(() => setBusy(null), 400); }
  };

  return (
    <div className="page narrow">
      <PageHead title={t("nav.reports")} sub={t("rep.sub")} actions={<>
        <select className="select" value={project} onChange={(e) => setProject(e.target.value)} aria-label={t("rep.ariaProject")}><option value="">{t("rep.allProjects")}</option>{(projects ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
      </>} />

      <div className="banner info">
        <ShieldCheck size={15} />
        <span>{t("rep.banner", { t: exposure ? relativeTime(exposure.updated_at) : t("rt.justNow") })}{lastReport ? t("rep.bannerLast", { t: relativeTime(lastReport.finished_at ?? lastReport.started_at) }) : ""}</span>
      </div>

      <SectionHead title={t("rep.quickTitle")} meta={t("rep.quickMeta")} />
      <div className="paper" style={{ overflow: "hidden" }}>
        <table className="tbl">
          <thead><tr><th>{t("rep.thReport")}</th>{FORMATS.map((f) => <th key={f.id} style={{ width: 78, textAlign: "center" }}>{f.label}</th>)}</tr></thead>
          <tbody>
            {SCOPES.map((s) => (
              <tr key={s.id}>
                <td><div className="t-title">{t(s.labelKey)}</div><div className="t-sub">{t(s.descKey)}</div></td>
                {FORMATS.map((f) => (
                  <td key={f.id} style={{ textAlign: "center" }}>
                    {s.id === "feed" ? (
                      f.id === "csv" ? <Button size="xs" variant="ghost" busy={busy === `${s.id}:feed_csv`} onClick={() => run(s.id, "feed_csv")} aria-label={t("rep.download", { label: t(s.labelKey), fmt: "CSV" })} title={t("rep.feedCsvTitle")}><Download size={13} />CSV</Button> : <span className="faint">—</span>
                    ) : (
                      <Button size="xs" variant="ghost" busy={busy === `${s.id}:${f.id}`} onClick={() => run(s.id, f.id)} aria-label={t("rep.download", { label: t(s.labelKey), fmt: f.label })} title={t(f.descKey)}><Download size={13} />{f.label}</Button>
                    )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <SectionHead title={t("rep.insideTitle")} />
      <div className="col gap-10">
        {FORMATS.map((f) => (
          <div key={f.id} className="report-card">
            <div className="rc-ic">{f.icon}</div>
            <div className="grow"><div className="rc-t">{f.label}</div><div className="rc-d">{t(f.descKey)}</div></div>
            <Button size="sm" icon={<Download />} onClick={() => run("exposure", f.id)}>{t("rep.exposureAs", { fmt: f.id.toUpperCase() })}</Button>
          </div>
        ))}
      </div>

      <SectionHead title={t("rep.otherTitle")} />
      <div className="report-card">
        <div className="rc-ic"><FileSpreadsheet size={16} /></div>
        <div className="grow"><div className="rc-t">{t("rep.feedCardTitle")}</div><div className="rc-d">{t("rep.feedCardDesc")}</div></div>
      </div>
      <div className="report-card" style={{ marginTop: 10 }}>
        <div className="rc-ic"><FileJson size={16} /></div>
        <div className="grow"><div className="rc-t">{t("rep.sbomCardTitle")}</div><div className="rc-d">{t("rep.sbomCardDesc")}</div></div>
        <Button size="sm" variant="ghost" onClick={() => { location.hash = "#/assets"; }}>{t("rep.goToAssets")}</Button>
      </div>

      <div className="muted" style={{ fontSize: 12.5, marginTop: 20, lineHeight: 1.5 }}>
        <b>{t("rep.aboutPdfBold")}</b>{t("rep.aboutPdf")}
      </div>
    </div>
  );
}

export { FileCode2, FileText, Chip };
