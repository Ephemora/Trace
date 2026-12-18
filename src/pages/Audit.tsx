import { AlertTriangle, ChevronLeft, ChevronRight, History, RefreshCw } from "lucide-react";
import { api, type AuditItem, type AuditResponse } from "../lib/api";
import { absTime, eventLabel, relativeTime, trunc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useQueryState } from "../lib/router";
import { useAsync } from "../lib/store";
import { Button, Chip, Empty, PageHead, SeverityBadge, Skeleton } from "../components/ui";

export const AUDIT_PAGE_SIZE = 50;

type AuditFindingFields = Pick<AuditItem, "cve_id" | "component" | "version">;

function clean(value: string | null | undefined): string {
  return typeof value === "string" ? value.trim() : "";
}

/** Compose only the finding parts that the event actually contains. A version
 *  without a component is not rendered as a dangling "@version". */
export function auditFindingLabel(item: AuditFindingFields): string {
  const cve = clean(item.cve_id);
  const component = clean(item.component);
  const version = clean(item.version);
  const target = component ? `${component}${version ? `@${version}` : ""}` : "";
  return [cve, target].filter(Boolean).join(" · ");
}

/** Read a zero-based offset from the URL without trusting malformed deep links. */
export function auditPageOffset(raw: string | undefined): number {
  if (!raw || !raw.trim()) return 0;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

/** The next offset advances by the rows actually returned, matching the CLI's
 *  paginated-list convention and avoiding a gap when a server shortens a page. */
export function auditNextOffset(offset: number, itemCount: number, total: number): number | null {
  if (!Number.isFinite(offset) || offset < 0 || itemCount <= 0 || total <= offset + itemCount) return null;
  return offset + itemCount;
}

interface AuditTimelineProps {
  data: AuditResponse;
  offset: number;
  loading: boolean;
  onOffset: (offset: number) => void;
}

/** Presentational table, kept separate from the loader so its mapping and pager
 *  can be tested with mocked API data in Vitest's node environment. */
export function AuditTimeline({ data, offset, loading, onOffset }: AuditTimelineProps) {
  const { t } = useI18n();
  const items = Array.isArray(data.items) ? data.items : [];
  const total = typeof data.total === "number" && Number.isFinite(data.total) ? Math.max(0, data.total) : 0;
  const nextOffset = auditNextOffset(offset, items.length, total);
  const previousOffset = Math.max(0, offset - AUDIT_PAGE_SIZE);

  return (
    <div className="paper" style={{ overflowX: "auto" }}>
      <table className="tbl" style={{ minWidth: 760 }}>
        <thead>
          <tr>
            <th style={{ width: 145 }}>{t("audit.colTime")}</th>
            <th style={{ width: 165 }}>{t("audit.colAction")}</th>
            <th>{t("audit.colFinding")}</th>
            <th style={{ width: 135 }}>{t("audit.colActor")}</th>
            <th>{t("audit.colDetail")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item, index) => {
            const finding = auditFindingLabel(item);
            const detail = clean(item.detail);
            return (
              <tr key={`${item.ts}-${item.action}-${item.project_id}-${index}`}>
                <td className="nowrap"><span title={absTime(item.ts)}>{relativeTime(item.ts)}</span></td>
                <td><Chip outline>{eventLabel(item.action)}</Chip></td>
                <td>
                  <div className="row gap-6 wrap">
                    <span className="mono t-title" title={finding || undefined}>{finding || t("audit.noFinding")}</span>
                    {item.severity ? <SeverityBadge severity={item.severity} short /> : null}
                  </div>
                  {item.project_name ? <div className="t-sub">{item.project_name}</div> : null}
                </td>
                <td>{item.actor || "—"}</td>
                <td>{detail ? <span title={detail}>{trunc(detail, 180)}</span> : <span className="faint">—</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <div className="row gap-8 wrap" style={{ padding: "8px 12px", borderTop: "1px solid var(--rule)" }}>
        <span className="faint" style={{ fontSize: 12 }}>{t("audit.showing", { n: items.length, total })}</span>
        <div className="grow" />
        <Button size="sm" variant="ghost" icon={<ChevronLeft />} disabled={loading || offset === 0} onClick={() => onOffset(previousOffset)}>{t("audit.previous")}</Button>
        <Button size="sm" variant="ghost" icon={<ChevronRight />} disabled={loading || nextOffset === null} onClick={() => { if (nextOffset !== null) onOffset(nextOffset); }}>{t("audit.next")}</Button>
      </div>
    </div>
  );
}

interface AuditEmptyStateProps {
  project: string;
  total: number;
  offset: number;
  onClearProject: () => void;
  onFirstPage: () => void;
  onPreviousPage: () => void;
  onRetry: () => void;
}

export function AuditEmptyState({ project, total, offset, onClearProject, onFirstPage, onPreviousPage, onRetry }: AuditEmptyStateProps) {
  const { t } = useI18n();
  if (total > 0) {
    return (
      <div className="paper">
        <Empty
          icon={<History />}
          title={t("audit.emptyPageTitle")}
          actions={offset > 0 ? <>
            <Button size="sm" icon={<ChevronLeft />} onClick={onPreviousPage}>{t("audit.previous")}</Button>
            <Button size="sm" variant="ghost" onClick={onFirstPage}>{t("audit.firstPage")}</Button>
          </> : <Button size="sm" icon={<RefreshCw />} onClick={onRetry}>{t("ui.tryAgain")}</Button>}
        >{t("audit.emptyPageBody", { total })}</Empty>
      </div>
    );
  }
  if (project) {
    return (
      <div className="paper">
        <Empty icon={<History />} title={t("audit.emptyFilteredTitle")} actions={<Button size="sm" onClick={onClearProject}>{t("audit.clearFilter")}</Button>}>
          {t("audit.emptyFilteredBody")}
        </Empty>
      </div>
    );
  }
  return (
    <div className="paper">
      <Empty icon={<History />} title={t("audit.emptyTitle")}>{t("audit.emptyBody")}</Empty>
    </div>
  );
}

/** Deliberately not ErrorState: a missing /audit route or a failed audit request
 *  says nothing about the engine's connectivity and must not trigger that wording. */
export function AuditErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  const { t } = useI18n();
  return (
    <div className="paper" role="alert">
      <Empty icon={<AlertTriangle />} title={t("audit.errorTitle")} actions={<Button size="sm" icon={<RefreshCw />} onClick={onRetry}>{t("ui.tryAgain")}</Button>}>
        <>{t("audit.errorBody")}{message ? <><br /><span className="faint" style={{ fontSize: 12 }}>{message}</span></> : null}</>
      </Empty>
    </div>
  );
}

export function AuditPage() {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const project = q.project ?? "";
  const offset = auditPageOffset(q.offset);
  const { data: projects } = useAsync(() => api.projects(), []);
  const { data, loading, error, reload } = useAsync(
    (signal) => api.audit({ project: project || undefined, limit: AUDIT_PAGE_SIZE, offset }, signal),
    [project, offset],
  );

  const items = data && Array.isArray(data.items) ? data.items : [];
  const total = data && typeof data.total === "number" && Number.isFinite(data.total) ? Math.max(0, data.total) : 0;
  const setOffset = (next: number) => setQ({ offset: next > 0 ? next : undefined });
  const clearProject = () => setQ({ project: undefined, offset: undefined });
  const knownProject = (projects ?? []).some((p) => p.id === project);

  return (
    <div className="page wide">
      <PageHead title={t("audit.nav")} sub={t("audit.sub")} />
      <div className="row gap-8 wrap" style={{ marginBottom: 10 }}>
        <select
          className="select sm"
          value={project}
          onChange={(e) => setQ({ project: e.target.value || undefined, offset: undefined })}
          aria-label={t("audit.filterProject")}
        >
          <option value="">{t("audit.allProjects")}</option>
          {project && !knownProject ? <option value={project}>{project}</option> : null}
          {(projects ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        {project ? <Button size="sm" variant="ghost" onClick={clearProject}>{t("audit.clearFilter")}</Button> : null}
      </div>

      {error ? <AuditErrorState message={error} onRetry={reload} /> : !data ? (
        <div className="paper">{[0, 1, 2, 3, 4].map((i) => <div key={i} style={{ padding: 14 }}><Skeleton h={16} w="65%" /><div style={{ height: 8 }} /><Skeleton h={12} w="40%" /></div>)}</div>
      ) : items.length === 0 ? (
        <AuditEmptyState
          project={project}
          total={total}
          offset={offset}
          onClearProject={clearProject}
          onFirstPage={() => setOffset(0)}
          onPreviousPage={() => setOffset(Math.max(0, offset - AUDIT_PAGE_SIZE))}
          onRetry={reload}
        />
      ) : (
        <AuditTimeline data={data} offset={offset} loading={loading} onOffset={setOffset} />
      )}
    </div>
  );
}
