import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../lib/i18n";
import type { Watchlist } from "../lib/types";
import { WatchlistRow } from "./Watchlists";

const list: Watchlist = {
  id: "list-1",
  name: "Important packages",
  description: "Tracked packages",
  created_at: "2026-01-01T00:00:00Z",
  items: [],
  unread: 0,
};

function renderRow(active: boolean) {
  return renderToStaticMarkup(
    createElement(
      I18nProvider,
      null,
      createElement(WatchlistRow, { l: list, active, onClick: () => {}, onDelete: () => {} }),
    ),
  );
}

describe("Watchlist selection semantics", () => {
  it("marks the active watchlist button as pressed", () => {
    expect(renderRow(true)).toContain('aria-pressed="true"');
  });

  it("exposes an inactive watchlist button as not pressed", () => {
    expect(renderRow(false)).toContain('aria-pressed="false"');
  });
});
