import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Segmented, Tabs } from "./ui";

describe("filter and view switch semantics", () => {
  it("renders Segmented as a pressed-button group without tab roles", () => {
    const html = renderToStaticMarkup(createElement(Segmented, {
      value: "open",
      onChange: () => {},
      options: [{ value: "all", label: "All" }, { value: "open", label: "Open" }],
    }));
    expect(html).toContain('role="group"');
    expect(html.match(/aria-pressed="true"/g) ?? []).toHaveLength(1);
    expect(html).toContain('aria-pressed="false"');
    expect(html).not.toContain('role="tablist"');
    expect(html).not.toContain('role="tab"');
    expect(html).not.toContain("aria-selected");
    expect(html).not.toContain("tabindex=");
  });

  it("renders Tabs as a pressed-button group without orphan tab states", () => {
    const html = renderToStaticMarkup(createElement(Tabs, {
      value: "general",
      onChange: () => {},
      tabs: [{ value: "general", label: "General" }, { value: "about", label: "About" }],
    }));
    expect(html).toContain('role="group"');
    expect(html.match(/aria-pressed="true"/g) ?? []).toHaveLength(1);
    expect(html).toContain('aria-pressed="false"');
    expect(html).not.toContain('role="tablist"');
    expect(html).not.toContain('role="tab"');
    expect(html).not.toContain("aria-selected");
    expect(html).not.toContain("aria-controls");
    expect(html).not.toContain("tabindex=");
  });
});
