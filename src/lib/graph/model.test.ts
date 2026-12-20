import { describe, expect, it } from "vitest";
import { buildGraphModel } from "./model";
import type { Graph } from "../types";

function graphWithSharedCve(): Graph {
  return {
    project_id: "p1",
    note: "",
    nodes: [
      { id: "project:p1", type: "project", data: { label: "Root" } },
      { id: "comp:a", type: "component", data: { name: "alpha", version: "1.0.0", ecosystem: "npm" } },
      { id: "comp:b", type: "component", data: { name: "beta", version: "3.0.0", ecosystem: "npm" } },
      // Legacy first-finding values must not become authority for both edges.
      { id: "cve:CVE-SHARED", type: "cve", data: { vuln_id: "CVE-SHARED", severity: "critical", score: 9.8, kev: true, fix: "2.0.0", fix_available: true } },
    ],
    edges: [
      { id: "e:f1", source: "comp:a", target: "cve:CVE-SHARED", kind: "vulnerability", data: { finding_id: "f1", status: "open", severity: "high" } },
      { id: "e:f2", source: "comp:b", target: "cve:CVE-SHARED", kind: "vulnerability", data: { finding_id: "f2", status: "open", severity: "medium", score: 5.0, kev: false, fix: "4.0.0", fix_versions: ["4.0.0"], fix_available: true } },
    ],
  };
}

describe("shared CVE aggregation", () => {
  it("does not copy the first finding's node values to another component", () => {
    const model = buildGraphModel(graphWithSharedCve());
    const a = model.byId.get("comp:a")!.advisories[0];
    const b = model.byId.get("comp:b")!.advisories[0];
    expect(a.score).toBeNull();
    expect(a.kev).toBeNull();
    expect(a.fixAvailable).toBeNull();
    expect(a.fix).toBeNull();
    expect(b.score).toBe(5);
    expect(b.kev).toBe(false);
    expect(b.fixAvailable).toBe(true);
    expect(b.fix).toBe("4.0.0");
  });

  it("marks conflicting duplicate findings as ambiguous instead of taking max/OR/first", () => {
    const api = graphWithSharedCve();
    api.nodes = api.nodes.filter((node) => node.id !== "comp:b");
    api.edges = [
      { id: "e:f1", source: "comp:a", target: "cve:CVE-SHARED", kind: "vulnerability", data: { finding_id: "f1", status: "open", severity: "high", score: 5, kev: false, fix: "1.0.0", fix_versions: ["1.0.0"], fix_available: true } },
      { id: "e:f2", source: "comp:a", target: "cve:CVE-SHARED", kind: "vulnerability", data: { finding_id: "f2", status: "open", severity: "medium", score: 7, kev: true, fix: "2.0.0", fix_versions: ["2.0.0"], fix_available: true } },
    ];
    const advisory = buildGraphModel(api).byId.get("comp:a")!.advisories[0];
    expect(advisory.score).toBeNull();
    expect(advisory.kev).toBeNull();
    expect(advisory.fixAvailable).toBeNull();
    expect(advisory.fix).toBeNull();
    expect(advisory.ambiguous).toEqual(expect.arrayContaining(["score", "kev", "fix", "fixAvailable"]));
    expect(advisory.scoreValues).toEqual([5, 7]);
    expect(advisory.kevValues).toEqual([false, true]);
    expect(advisory.fixVersions).toEqual(["1.0.0", "2.0.0"]);
  });

  it("never turns a star placeholder into fix availability", () => {
    const api: Graph = {
      project_id: "p1",
      note: "",
      nodes: [
        { id: "comp:a", type: "component", data: { name: "alpha", version: "1.0.0", ecosystem: "npm" } },
        { id: "cve:CVE-STAR", type: "cve", data: { vuln_id: "CVE-STAR", fix: "*", fix_available: true } },
      ],
      edges: [{ id: "e:f1", source: "comp:a", target: "cve:CVE-STAR", kind: "vulnerability", data: { finding_id: "f1", severity: "high" } }],
    };
    const advisory = buildGraphModel(api).byId.get("comp:a")!.advisories[0];
    expect(advisory.fix).toBeNull();
    expect(advisory.fixAvailable).toBeNull();
    expect(advisory.ambiguous).toEqual(expect.arrayContaining(["fix", "fixAvailable"]));
  });
});
