import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { openExternalMock } = vi.hoisted(() => ({ openExternalMock: vi.fn() }));
vi.mock("../lib/api", () => ({ openExternal: openExternalMock }));
vi.mock("../lib/i18n", () => ({ useI18n: vi.fn() }));
vi.mock("../lib/router", () => ({ navigate: vi.fn() }));
vi.mock("./ui", () => ({
  AssetTag: () => null,
  Button: () => null,
  Chip: () => null,
  CodeLine: () => null,
  CopyButton: () => null,
  EcoChip: () => null,
  KevTag: () => null,
  Score: () => null,
  SeverityBadge: () => null,
  Skeleton: () => null,
}));

import { SafeExternalLink, safeExternalHref } from "./CveDossier";

type LinkHandlers = {
  props: {
    onClick: (event: { preventDefault: () => void }) => void;
    onAuxClick: (event: { preventDefault: () => void }) => void;
    onContextMenu: (event: { preventDefault: () => void }) => void;
  };
};

function linkElement(url: string): LinkHandlers {
  return SafeExternalLink({ url, children: "link" as ReactNode }) as unknown as LinkHandlers;
}

describe("SafeExternalLink", () => {
  beforeEach(() => openExternalMock.mockReset());

  it("keeps validated HTTP(S) links native-safe and uses openExternal for normal clicks", () => {
    const html = renderToStaticMarkup(createElement(SafeExternalLink, { url: "https://example.com/advisory", children: "advisory" }));
    expect(html).toContain('href="https://example.com/advisory"');
    expect(html).toContain('target="_blank"');
    expect(html).toContain('rel="noopener noreferrer"');

    const preventDefault = vi.fn();
    linkElement("https://example.com/advisory").props.onClick({ preventDefault });
    expect(preventDefault).toHaveBeenCalled();
    expect(openExternalMock).toHaveBeenCalledWith("https://example.com/advisory");
  });

  it.each([
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "blob:https://example.com/id",
    "/relative",
    "not a URL",
  ])("does not expose an unsafe native href: %s", (url) => {
    expect(safeExternalHref(url)).toBeNull();
    const html = renderToStaticMarkup(createElement(SafeExternalLink, { url, children: "link" }));
    expect(html).toContain('href="#"');
    expect(html).not.toContain('target="_blank"');

    const auxPrevent = vi.fn();
    const contextPrevent = vi.fn();
    const element = linkElement(url);
    element.props.onAuxClick({ preventDefault: auxPrevent });
    element.props.onContextMenu({ preventDefault: contextPrevent });
    expect(auxPrevent).toHaveBeenCalled();
    expect(contextPrevent).toHaveBeenCalled();
  });

  it("trims valid URLs without changing their HTTP(S) contract", () => {
    expect(safeExternalHref("  https://example.com/a  ")).toBe("https://example.com/a");
    expect(safeExternalHref("http://example.com/a")).toBe("http://example.com/a");
  });
});
