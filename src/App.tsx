import React, { useEffect } from "react";
import { Sidebar, Toasts, Topbar } from "./components/Shell";
import { RouterProvider, matchRoute, navigate, useRoute } from "./lib/router";
import { I18nProvider, useI18n } from "./lib/i18n";
import { StoreProvider, useStore } from "./lib/store";
import { authRequiredHint, isShell } from "./lib/api";
import { ShieldAlert } from "lucide-react";
import { OverviewPage } from "./pages/Overview";
import { ExposurePage } from "./pages/Exposure";
import { FeedPage } from "./pages/Feed";
import { WatchlistsPage } from "./pages/Watchlists";
import { CvePage, CvesPage } from "./pages/Cves";
import { AssetsPage, ComponentPage, ProjectPage } from "./pages/Assets";
import { FindingsPage } from "./pages/Findings";
import { FindingPage } from "./pages/Finding";
import { RemediationPage, TaskPage } from "./pages/Remediation";
import { AuditPage } from "./pages/Audit";
import { ReportsPage } from "./pages/Reports";
import { SystemPage } from "./pages/System";
import { SettingsPage } from "./pages/Settings";
import { Empty, ErrorState } from "./components/ui";
import { Onboarding } from "./components/Onboarding";
import { UpdateNotice } from "./components/UpdateNotice";
import { Compass } from "lucide-react";

class RouteErrorBoundary extends React.Component<{ children: React.ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  render() {
    if (this.state.error) {
      return <ErrorState message={this.state.error.message || "Unexpected rendering error"} onRetry={() => window.location.reload()} />;
    }
    return this.props.children;
  }
}

function Routes() {
  const route = useRoute();
  const path = route.path.replace(/\/+$/, "") || "/";
  const p = (t: string) => matchRoute(path, t);
  const { t } = useI18n();

  useEffect(() => {
    // A route change is a new context for screen-reader and keyboard users.
    // Do not steal focus from an open modal (onboarding, drawer, confirm dialog).
    if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
    const heading = document.querySelector<HTMLElement>("#content h1");
    if (!heading) return;
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  }, [path]);

  let page: React.ReactNode = null;
  if (path === "/") page = <OverviewPage />;
  else if (path === "/exposure") page = <ExposurePage />;
  else if (path === "/feed") page = <FeedPage />;
  else if (path === "/watchlists") page = <WatchlistsPage />;
  else if (path === "/cves") page = <CvesPage />;
  else if (p("/cves/:id")) page = <CvePage id={p("/cves/:id")!.id} />;
  else if (path === "/assets") page = <AssetsPage />;
  else if (p("/assets/:id")) page = <ProjectPage id={p("/assets/:id")!.id} />;
  else if (p("/assets/:pid/components/:id")) { const m = p("/assets/:pid/components/:id")!; page = <ComponentPage projectId={m.pid} id={m.id} />; }
  else if (path === "/findings") page = <FindingsPage />;
  else if (p("/findings/:id")) page = <FindingPage id={p("/findings/:id")!.id} />;
  else if (path === "/remediation") page = <RemediationPage />;
  else if (p("/remediation/tasks/:id")) page = <TaskPage id={p("/remediation/tasks/:id")!.id} />;
  else if (path === "/audit") page = <AuditPage />;
  else if (path === "/reports") page = <ReportsPage />;
  else if (path === "/system") page = <SystemPage tab={route.query.tab} />;
  else if (path === "/settings") page = <SettingsPage />;
  else page = (
    <div className="page"><div className="paper" style={{ marginTop: 40 }}><Empty icon={<Compass />} title={t("ui.notFoundTitle")} actions={<button className="btn sm" onClick={() => navigate("/")}>{t("ui.goOverview")}</button>}>{t("ui.notFoundBody")}</Empty></div></div>
  );

  return (
    <div className="app">
      <Sidebar />
      <div className="main">
        <Topbar />
        <AuthHint />
        <main className="content" id="content" key={path}><RouteErrorBoundary key={path}>{page}</RouteErrorBoundary></main>
      </div>
      <Toasts />
      <Onboarding />
    </div>
  );
}

/** Shown when the UI reaches a token-protected API without an injected token. */
function AuthHint() {
  const { connected } = useStore();
  const { t } = useI18n();
  // Desktop shell: the app handles the token automatically (isShell(), src/lib/api.ts),
  // so this hint would contradict itself — and stack with the page's offline banner.
  if (isShell() || connected || !authRequiredHint()) return null;
  return (
    <div
      className="banner warn"
      role="status"
      title={t("ui.authTitle")}
      style={{ margin: "10px 28px 0" }}
    >
      <ShieldAlert size={15} />
      <span>{t("ui.authBody")}</span>
    </div>
  );
}

export default function App() {
  useEffect(() => {
    // desktop shell navigation events (tray menu)
    let offs: (() => void)[] = [];
    (async () => {
      const { onShellEvent } = await import("./lib/api");
      offs.push(await onShellEvent<string>("ephemora://navigate", (r) => navigate(r || "/")));
    })();
    return () => offs.forEach((f) => f());
  }, []);
  return (
    <I18nProvider>
      <StoreProvider>
        <RouterProvider>
          <Routes />
        </RouterProvider>
        <UpdateNotice />
      </StoreProvider>
    </I18nProvider>
  );
}
