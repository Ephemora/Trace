import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../lib/i18n";

const mocks = vi.hoisted(() => ({
  useAsync: vi.fn(),
  useQueryState: vi.fn(),
}));

vi.mock("../lib/store", async () => {
  const actual = await vi.importActual<typeof import("../lib/store")>("../lib/store");
  return { ...actual, useAsync: mocks.useAsync };
});

vi.mock("../lib/router", async () => {
  const actual = await vi.importActual<typeof import("../lib/router")>("../lib/router");
  return { ...actual, useQueryState: mocks.useQueryState, navigate: vi.fn() };
});

vi.mock("./Findings", () => ({ CreateTaskModal: () => null }));

import { RemediationPage } from "./Remediation";

beforeEach(() => {
  vi.clearAllMocks();
  mocks.useQueryState.mockReturnValue([{ tab: "activity" }, vi.fn()]);
  mocks.useAsync
    .mockReturnValueOnce({ data: [], loading: false, error: null, reload: vi.fn() })
    .mockReturnValueOnce({
      data: [[
        {
          id: "event-1",
          finding_id: "finding-1",
          created_at: "2026-01-02T03:04:05Z",
          action: "verified",
          detail: "Fixed component",
          actor: "api",
        },
        "CVE-2026-140097",
        "project-with-a-long-name",
      ]],
      loading: false,
      error: null,
      reload: vi.fn(),
    });
});

describe("Remediation activity narrow layout", () => {
  it("allows the metadata row and long text to wrap instead of overlapping", () => {
    const html = renderToStaticMarkup(
      createElement(I18nProvider, null, createElement(RemediationPage)),
    );
    expect(html).toContain('class="row top gap-12 wrap"');
    expect(html).toContain("overflow-wrap:anywhere");
    expect(html).toContain("CVE-2026-140097");
    expect(html).toContain("project-with-a-long-name");
  });
});
