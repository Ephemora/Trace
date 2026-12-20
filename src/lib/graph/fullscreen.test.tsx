import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { GraphView } from "../../pages/GraphView";
import { I18nProvider } from "../i18n";
import type { Graph as ApiGraph } from "../types";

const edgelessGraph: ApiGraph = {
  project_id: "project:root",
  nodes: [
    { id: "project:root", type: "project", data: { label: "Root", kind: "project" } },
    {
      id: "comp:only",
      type: "component",
      data: { name: "Only", version: "1.0.0", ecosystem: "npm", direct: true },
    },
  ],
  edges: [],
  note: "",
};

describe("GraphView fullscreen preservation", () => {
  it("keeps the graph stage and fullscreen control for an edgeless graph", () => {
    const html = renderToStaticMarkup(
      createElement(I18nProvider, null, createElement(GraphView, { graph: edgelessGraph, projectId: "project:root" })),
    );
    expect(html).toContain("graph3d-stage");
    expect(html).toContain("graph-fullscreen-button");
    expect(html).toContain('aria-pressed="false"');
    expect(html).not.toContain("graph-fullscreen-zoom");
  });
});
