import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../lib/i18n";

const mocks = vi.hoisted(() => ({
  useAsync: vi.fn(),
  useQueryState: vi.fn(),
  useStore: vi.fn(),
}));

vi.mock("../lib/store", async () => {
  const actual = await vi.importActual<typeof import("../lib/store")>("../lib/store");
  return { ...actual, useAsync: mocks.useAsync, useStore: mocks.useStore };
});

vi.mock("../lib/router", async () => {
  const actual = await vi.importActual<typeof import("../lib/router")>("../lib/router");
  return { ...actual, useQueryState: mocks.useQueryState };
});

vi.mock("../components/Onboarding", () => ({ replayOnboarding: vi.fn() }));

import { SettingsPage } from "./Settings";

beforeEach(() => {
  vi.clearAllMocks();
  mocks.useQueryState.mockReturnValue([{ tab: "general" }, vi.fn()]);
  mocks.useAsync.mockReturnValue({ data: {}, loading: false, error: null, reload: vi.fn() });
  mocks.useStore.mockReturnValue({ theme: "dark", setTheme: vi.fn(), toast: vi.fn(), boot: null });
});

describe("Settings theme switches", () => {
  it("exposes exactly the active theme as pressed", () => {
    const html = renderToStaticMarkup(
      createElement(I18nProvider, null, createElement(SettingsPage)),
    );
    const group = html.match(/<div class="seg" role="group" aria-label="Appearance">([\s\S]*?)<\/div>/)?.[1];
    expect(group).toBeDefined();
    const buttons = group!.match(/<button[\s\S]*?<\/button>/g) ?? [];
    const pressed = buttons.filter((button) => button.includes('aria-pressed="true"'));
    expect(buttons).toHaveLength(3);
    expect(pressed).toHaveLength(1);
    expect(pressed[0]).toContain("Dark");
    expect(buttons.filter((button) => button.includes('aria-pressed="false"'))).toHaveLength(2);
  });
});
