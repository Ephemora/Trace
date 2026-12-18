import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type AuditItem } from "../lib/api";
import { I18nProvider, setCurrentLang } from "../lib/i18n";
import {
  AUDIT_PAGE_SIZE,
  AuditEmptyState,
  AuditErrorState,
  AuditTimeline,
  auditFindingLabel,
  auditNextOffset,
  auditPageOffset,
} from "./Audit";

const makeItem = (patch: Partial<AuditItem> = {}): AuditItem => ({
  ts: "2026-01-02T03:04:05Z",
  action: "status_change",
  actor: "alice",
  cve_id: "CVE-2024-1234",
  component: "openssl",
  version: "1.1.1",
  severity: "high",
  detail: "status changed",
  project_id: "project-1",
  project_name: "Storefront",
  ...patch,
});

function render(node: ReactNode): string {
  return renderToStaticMarkup(<I18nProvider>{node}</I18nProvider>);
}

const emptyCallbacks = {
  onClearProject: () => {},
  onFirstPage: () => {},
  onPreviousPage: () => {},
  onRetry: () => {},
};

afterEach(() => {
  vi.unstubAllGlobals();
  setCurrentLang("en");
});

describe("audit finding mapping", () => {
  it("keeps CVE and component@version while omitting missing parts", () => {
    expect(auditFindingLabel(makeItem())).toBe("CVE-2024-1234 · openssl@1.1.1");
    expect(auditFindingLabel(makeItem({ cve_id: null }))).toBe("openssl@1.1.1");
    expect(auditFindingLabel(makeItem({ component: null, version: null }))).toBe("CVE-2024-1234");
    expect(auditFindingLabel(makeItem({ version: null }))).toBe("CVE-2024-1234 · openssl");
    expect(auditFindingLabel(makeItem({ cve_id: null, component: null, version: "1.1.1" }))).toBe("");
  });

  it("trims values and never turns nullish fields into placeholders", () => {
    expect(auditFindingLabel(makeItem({ cve_id: "  ", component: " openssl ", version: " 1.1.1 " }))).toBe("openssl@1.1.1");
    const html = render(<AuditTimeline
      data={{ items: [makeItem({ cve_id: null, component: null, version: null, severity: null, detail: null })], total: 1 }}
      offset={0}
      loading={false}
      onOffset={() => {}}
    />);
    expect(html).toContain("No finding referenced");
    expect(html).not.toContain(">null<");
    expect(html).not.toContain(">undefined<");
    expect(html).not.toContain("sev-unknown");
  });
});

describe("audit pagination", () => {
  it("uses a fixed page size of 50 and validates URL offsets", () => {
    expect(AUDIT_PAGE_SIZE).toBe(50);
    expect(auditPageOffset(undefined)).toBe(0);
    expect(auditPageOffset("50")).toBe(50);
    expect(auditPageOffset("-1")).toBe(0);
    expect(auditPageOffset("1.5")).toBe(0);
    expect(auditPageOffset("not-a-number")).toBe(0);
  });

  it("advances by returned rows and stops at the total", () => {
    expect(auditNextOffset(0, 50, 120)).toBe(50);
    expect(auditNextOffset(50, 20, 120)).toBe(70);
    expect(auditNextOffset(100, 20, 120)).toBeNull();
    expect(auditNextOffset(0, 0, 120)).toBeNull();
  });

  it("renders the app's showing-X-of-Y convention", () => {
    const html = render(<AuditTimeline data={{ items: [makeItem()], total: 120 }} offset={0} loading={false} onOffset={() => {}} />);
    expect(html).toContain("Showing 1 of 120");
    expect(html).toContain("Previous");
    expect(html).toContain("Next");
  });
});

describe("audit states", () => {
  it("explains what an empty timeline records", () => {
    const html = render(<AuditEmptyState project="" total={0} offset={0} {...emptyCallbacks} />);
    expect(html).toContain("No audit events yet");
    expect(html).toContain("who changed which finding");
    expect(html).toContain("what changed");
  });

  it("distinguishes a project filter and an out-of-range page", () => {
    const filtered = render(<AuditEmptyState project="project-1" total={0} offset={0} {...emptyCallbacks} />);
    expect(filtered).toContain("No audit events for this project");
    expect(filtered).toContain("Clear project filter");
    const beyond = render(<AuditEmptyState project="" total={120} offset={50} {...emptyCallbacks} />);
    expect(beyond).toContain("No entries on this page");
    expect(beyond).toContain("120 entries");
    expect(beyond).toContain("First page");
  });

  it("reports audit request failure without claiming the engine is offline", () => {
    const html = render(<AuditErrorState message="Not Found" onRetry={() => {}} />);
    expect(html).toContain("Audit timeline could not be loaded");
    expect(html).toContain("not an engine connectivity status");
    expect(html).toContain("Not Found");
    expect(html).not.toContain("Engine offline");
  });
});

describe("audit API client", () => {
  it("calls /api/audit with project, limit and offset using a mocked fetch", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => ({
      ok: true,
      text: async () => JSON.stringify({ items: [], total: 0 }),
    }));
    vi.stubGlobal("window", {
      __EPHEMORA_API_PORT__: 49123,
      location: { href: "http://127.0.0.1:53123/#/audit" },
    });
    vi.stubGlobal("fetch", fetchMock);

    await api.audit({ project: "project-1", limit: 50, offset: 50 });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("http://127.0.0.1:49123/api/audit?project=project-1&limit=50&offset=50");
    expect(init).toMatchObject({ method: "GET" });
  });
});
