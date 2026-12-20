import { describe, expect, it } from "vitest";
import { DEFAULT_FILTERS, componentMatches, egoSet, filtersToQuery, hasActiveFilters, parseFilters, visibleComponents, type GraphFilterState } from "./filters";
import { buildGraphModel, type ComponentNode } from "./model";
import type { Graph } from "../types";

/** Small API-shaped graph: A (direct, 2 advisories) ← root; A→B (transitive); B clean. */
function apiGraph(): Graph {
  return {
    project_id: "p1",
    note: "",
    nodes: [
      { id: "project:p1", type: "project", data: { label: "Root" } },
      { id: "comp:a", type: "component", data: { name: "alpha", version: "1.0", ecosystem: "npm", direct: true, open_findings: 2, is_container: false } },
      { id: "comp:b", type: "component", data: { name: "beta", version: "2.0", ecosystem: "pypi", direct: false, open_findings: 0, is_container: false } },
      { id: "comp:c", type: "component", data: { name: "gamma", version: "3.0", ecosystem: "npm", direct: false, open_findings: 0, is_container: false, outdated: true } },
      { id: "cve:CVE-1", type: "cve", data: { vuln_id: "CVE-1", severity: "critical", score: 9.8, kev: true, fix_available: true, fix: "1.1" } },
      { id: "cve:CVE-2", type: "cve", data: { vuln_id: "CVE-2", severity: "medium", score: 5.0, kev: false, fix_available: false } },
    ],
    edges: [
      { id: "e:r:a", source: "project:p1", target: "comp:a", kind: "direct" },
      { id: "e:a:b", source: "comp:a", target: "comp:b", kind: "dependency" },
      { id: "e:a:c", source: "comp:a", target: "comp:c", kind: "dependency" },
      { id: "e:f1", source: "comp:a", target: "cve:CVE-1", kind: "vulnerability", data: { finding_id: "f1", status: "open", severity: "critical" } },
      { id: "e:f2", source: "comp:a", target: "cve:CVE-2", kind: "vulnerability", data: { finding_id: "f2", status: "open", severity: "medium" } },
    ],
  };
}

const model = buildGraphModel(apiGraph());
const comp = (id: string): ComponentNode => model.byId.get(`comp:${id}`)!;

describe("buildGraphModel (CVE overlay)", () => {
  it("folds advisories into the affected component instead of layout nodes", () => {
    const a = comp("a");
    expect(a.vulnCount).toBe(2);
    expect(a.severity).toBe("critical");
    expect(a.maxScore).toBe(9.8);
    expect(a.kevCount).toBe(1);
    expect(a.advisories.map((x) => x.id).sort()).toEqual(["CVE-1", "CVE-2"]);
    expect(a.advisories[0].findingId).toBe("f1");
  });

  it("keeps clean components clean and records dependency adjacency", () => {
    expect(comp("b").vulnCount).toBe(0);
    expect(model.adjacency.get("comp:a")).toEqual(new Set(["comp:b", "comp:c"]));
    expect(model.adjacency.get("comp:b")).toEqual(new Set(["comp:a"]));
  });

  it("drops vulnerability edges from the edge list (overlay, not bipartite)", () => {
    const kinds = new Set(model.edges.map((e) => e.kind));
    expect(kinds).toEqual(new Set(["dependency", "direct"]));
    expect(model.edges).toHaveLength(3);
  });
});

describe("componentMatches", () => {
  const f = (patch: Partial<GraphFilterState>): GraphFilterState => ({ ...DEFAULT_FILTERS, view: "all", ...patch });

  it("filters by severity, kev, fix, outdated, depth and ecosystem", () => {
    expect(componentMatches(comp("a"), f({}))).toBe(true);
    expect(componentMatches(comp("a"), f({ severities: ["high"] }))).toBe(false);
    expect(componentMatches(comp("a"), f({ severities: ["critical", "medium"] }))).toBe(true);
    expect(componentMatches(comp("a"), f({ kev: true }))).toBe(true);
    expect(componentMatches(comp("b"), f({ kev: true }))).toBe(false);
    expect(componentMatches(comp("a"), f({ fix: true }))).toBe(true);
    expect(componentMatches(comp("c"), f({ outdated: true }))).toBe(true);
    expect(componentMatches(comp("b"), f({ outdated: true }))).toBe(false);
    expect(componentMatches(comp("b"), f({ dep: "transitive" }))).toBe(true);
    expect(componentMatches(comp("a"), f({ dep: "transitive" }))).toBe(false);
    expect(componentMatches(comp("a"), f({ dep: "direct" }))).toBe(true);
    expect(componentMatches(comp("a"), f({ ecos: ["pypi"] }))).toBe(false);
    expect(componentMatches(comp("b"), f({ ecos: ["pypi"] }))).toBe(true);
  });
});

describe("visibleComponents + ego", () => {
  it("defaults to the affected set only (overview first)", () => {
    const vis = visibleComponents(model, DEFAULT_FILTERS);
    expect(vis).toEqual(new Set(["comp:a"]));
  });

  it("everything shows all facets-matching components", () => {
    const vis = visibleComponents(model, { ...DEFAULT_FILTERS, view: "all" });
    expect(vis).toEqual(new Set(["comp:a", "comp:b", "comp:c"]));
  });

  it("expands the ego graph by 1 and 2 hops on demand", () => {
    const one = visibleComponents(model, DEFAULT_FILTERS, { ego: { id: "comp:a", hops: 1 } });
    expect(one).toEqual(new Set(["comp:a", "comp:b", "comp:c"]));
    const ego = egoSet(model.adjacency, "comp:b", 1);
    expect(ego).toEqual(["comp:a"]);
  });

  it("keeps the focused node visible even when filters exclude it", () => {
    const vis = visibleComponents(model, { ...DEFAULT_FILTERS, view: "affected", kev: true }, { ego: { id: "comp:b", hops: 1 } });
    expect(vis.has("comp:b")).toBe(true);
    expect(vis.has("comp:a")).toBe(true); // neighbor pulled in via ego
    expect(vis.has("comp:c")).toBe(false); // not adjacent to focus
  });
});

describe("URL roundtrip", () => {
  it("serializes every graph key and parses it back", () => {
    const f: GraphFilterState = { view: "all", severities: ["critical", "high"], kev: true, fix: false, outdated: false, dep: "direct", ecos: ["npm"] };
    const q = filtersToQuery(f);
    expect(q).toStrictEqual({ gv: "all", gsev: "critical,high", gkev: "1", gfix: undefined, gout: undefined, gdep: "direct", geco: "npm" });
    expect(parseFilters(q as Record<string, string>)).toEqual(f);
  });

  it("explicitly removes stale non-default values when filters return to defaults", () => {
    const q = filtersToQuery(DEFAULT_FILTERS);
    expect(q).toStrictEqual({ gv: undefined, gsev: undefined, gkev: undefined, gfix: undefined, gout: undefined, gdep: undefined, geco: undefined });
    expect(parseFilters(q as Record<string, string>)).toEqual(DEFAULT_FILTERS);
  });

  it("defaults when keys are absent or invalid", () => {
    expect(parseFilters({})).toEqual(DEFAULT_FILTERS);
    expect(parseFilters({ gsev: "bogus,high", gdep: "sideways", ghop: "3" })).toEqual({ ...DEFAULT_FILTERS, severities: ["high"] });
    expect(parseFilters({ gsel: "comp:a", ghop: "1" }).view).toBe("affected");
  });

  it("detects active filters for the reset button", () => {
    expect(hasActiveFilters(DEFAULT_FILTERS)).toBe(false);
    expect(hasActiveFilters({ ...DEFAULT_FILTERS, view: "all" })).toBe(true);
    expect(hasActiveFilters({ ...DEFAULT_FILTERS, fix: true })).toBe(true);
  });
});
