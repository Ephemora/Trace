import Graph from "graphology";
import { describe, expect, it } from "vitest";
import { visibleSceneEdges, visibleSceneNodeIds } from "./scene3d";

function makeGraph(): Graph {
  const graph = new Graph({ multi: true, type: "directed" });
  graph.addNode("project:root", { kind: "project" });
  for (const id of ["a", "b", "c"]) graph.addNode(`comp:${id}`, { kind: "component" });
  graph.addEdge("project:root", "comp:a", { kind: "direct" });
  graph.addEdge("comp:a", "comp:b", { kind: "dependency" });
  graph.addEdge("comp:b", "comp:c", { kind: "dependency" });
  return graph;
}

describe("3D scene visibility", () => {
  it("updates nodes and edges when the visible set changes", () => {
    const graph = makeGraph();
    const first = visibleSceneNodeIds(graph.nodes(), new Set(["comp:a"]), "project:root");
    expect([...first].sort()).toEqual(["comp:a", "project:root"]);
    expect(visibleSceneEdges(graph, first).map((edge) => `${edge.source}->${edge.target}`)).toEqual(["project:root->comp:a"]);

    const second = visibleSceneNodeIds(graph.nodes(), new Set(["comp:a", "comp:b"]), "project:root");
    expect([...second].sort()).toEqual(["comp:a", "comp:b", "project:root"]);
    expect(visibleSceneEdges(graph, second).map((edge) => `${edge.source}->${edge.target}`)).toEqual([
      "project:root->comp:a",
      "comp:a->comp:b",
    ]);
  });

  it("hides the project and every edge when no component is visible", () => {
    const graph = makeGraph();
    const visible = visibleSceneNodeIds(graph.nodes(), new Set(), "project:root");
    expect(visible.size).toBe(0);
    expect(visibleSceneEdges(graph, visible)).toEqual([]);
  });
});
