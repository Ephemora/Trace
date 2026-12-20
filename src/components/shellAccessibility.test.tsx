import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  useAsync: vi.fn(),
  useRoute: vi.fn(),
  useStore: vi.fn(),
  searchHooks: false,
  searchStateIndex: 0,
  searchQuery: "",
  searchOpen: false,
}));

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: (initial: unknown) => {
      const state = actual.useState(initial);
      if (!mocks.searchHooks) return state;
      const index = mocks.searchStateIndex++;
      if (index === 0) return [mocks.searchQuery, state[1]] as const;
      if (index === 1) return [mocks.searchOpen, state[1]] as const;
      return state;
    },
  };
});

vi.mock("../lib/i18n", async () => {
  const actual = await vi.importActual<typeof import("../lib/i18n")>("../lib/i18n");
  return { ...actual, useI18n: () => ({ t: (key: string) => key }) };
});

vi.mock("../lib/store", async () => {
  const actual = await vi.importActual<typeof import("../lib/store")>("../lib/store");
  return { ...actual, useAsync: mocks.useAsync, useStore: mocks.useStore };
});

vi.mock("../lib/router", async () => {
  const actual = await vi.importActual<typeof import("../lib/router")>("../lib/router");
  return { ...actual, useRoute: mocks.useRoute, navigate: vi.fn() };
});

vi.mock("./UpdateNotice", () => ({ getAppVersion: vi.fn(() => Promise.resolve("0.1.0")) }));

import { SearchBox, Sidebar } from "./Shell";

function renderSearch({ query, open, loading = false }: { query: string; open: boolean; loading?: boolean }) {
  mocks.searchHooks = true;
  mocks.searchStateIndex = 0;
  mocks.searchQuery = query;
  mocks.searchOpen = open;
  mocks.useAsync.mockReturnValue({
    data: {
      cves: [{ id: "CVE-2026-140097", title: "Example vulnerability" }],
      findings: [],
      projects: [],
    },
    loading,
    error: null,
    reload: vi.fn(),
  });
  vi.stubGlobal("navigator", { platform: "MacIntel" });
  return renderToStaticMarkup(createElement(SearchBox));
}

function renderSidebar(path: string) {
  mocks.searchHooks = false;
  mocks.useRoute.mockReturnValue({ path });
  mocks.useStore.mockReturnValue({
    status: { paused: false, unread_feed: 0, critical_assets_unread: 0, o_state: "none" },
    connected: true,
    toast: vi.fn(),
    refreshStatus: vi.fn(),
  });
  return renderToStaticMarkup(createElement(Sidebar));
}

afterEach(() => {
  mocks.searchHooks = false;
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Shell navigation current-route semantics", () => {
  it.each(["/remediation", "/settings", "/watchlists"])("marks exactly one current link for %s", (path) => {
    const html = renderSidebar(path);
    const current = html.match(/<a[^>]*aria-current="page"[^>]*>/g) ?? [];
    expect(current).toHaveLength(1);
    expect(current[0]).toContain(`href="#${path}"`);
  });
});

describe("Shell global search combobox semantics", () => {
  it("omits popup references while the popup is not rendered", () => {
    const html = renderSearch({ query: "C", open: true });
    expect(html).toContain('aria-expanded="false"');
    expect(html).not.toContain("aria-controls");
    expect(html).not.toContain("aria-activedescendant");
    expect(html).not.toContain('id="sb-pop"');
  });

  it("links the expanded combobox to a real listbox and non-link options", () => {
    const html = renderSearch({ query: "CVE", open: true });
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain('aria-controls="sb-pop"');
    expect(html).toContain('aria-activedescendant="sb-option-0"');
    expect(html).toContain('id="sb-pop" role="listbox"');
    expect(html).toContain('id="sb-option-0" role="option"');
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("href=");
  });

  it("does not expose a stale active option while results are loading", () => {
    const html = renderSearch({ query: "CVE", open: true, loading: true });
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain('aria-controls="sb-pop"');
    expect(html).not.toContain("aria-activedescendant");
    expect(html).not.toContain('role="option"');
  });
});
