import Graph from "graphology";
import { describe, expect, it } from "vitest";
import * as THREE from "three";
import { computeProjectedFit, visibleSceneEdges, visibleSceneNodeIds } from "./scene3d";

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

describe("computeProjectedFit", () => {
  const vp = { w: 1130, h: 558 };
  const makeCamera = () => {
    const camera = new THREE.PerspectiveCamera(45, vp.w / vp.h, 0.1, 5000);
    camera.position.set(0, 0, 500);
    camera.lookAt(0, 0, 0);
    return camera;
  };
  const projectedBounds = (nodes: { position: THREE.Vector3; radius: number }[], fit: NonNullable<ReturnType<typeof computeProjectedFit>>) => {
    const camera = makeCamera();
    camera.position.copy(fit.target).addScaledVector(fit.direction, fit.distance).add(fit.shift);
    camera.lookAt(fit.target);
    camera.updateProjectionMatrix();
    const tanHalf = Math.tan(THREE.MathUtils.degToRad(camera.fov / 2));
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const node of nodes) {
      const p = node.position.clone().project(camera);
      const px = (p.x * 0.5 + 0.5) * vp.w;
      const py = (-p.y * 0.5 + 0.5) * vp.h;
      const r = (node.radius * (vp.h / 2)) / (node.position.distanceTo(camera.position) * tanHalf);
      x0 = Math.min(x0, px - r); y0 = Math.min(y0, py - r);
      x1 = Math.max(x1, px + r); y1 = Math.max(y1, py + r);
    }
    return { w: x1 - x0, h: y1 - y0, cx: (x0 + x1) / 2, cy: (y0 + y1) / 2 };
  };
  const disc = (x: number, y: number, z: number, radius = 8) =>
    ({ position: new THREE.Vector3(x, y, z), radius });

  it("fits a wide flat disc by width, not by the square-viewport max dimension", () => {
    const nodes = [disc(-400, 0, 0), disc(400, 0, 0), disc(0, 20, 0), disc(0, -20, 0)];
    const fit = computeProjectedFit(nodes, makeCamera(), vp)!;
    const b = projectedBounds(nodes, fit);
    expect(b.w).toBeLessThanOrEqual(vp.w); // margin 1.12 keeps it inside
    expect(b.h).toBeLessThanOrEqual(vp.h);
    // The old maxDim fit used the 800-unit width to set the *height* distance
    // (square assumption) and came out ~2x too far on this aspect.
    expect(fit.distance).toBeLessThan(600);
  });

  it("does not let invisible z-depth push a compact xy cloud small", () => {
    const nodes = [disc(-30, -30, -200), disc(30, 30, 200), disc(30, -30, -200), disc(-30, 30, 200)];
    const fit = computeProjectedFit(nodes, makeCamera(), vp)!;
    const b = projectedBounds(nodes, fit);
    expect(b.w).toBeLessThanOrEqual(vp.w);
    expect(b.h).toBeLessThanOrEqual(vp.h);
    // A 3D-box fit would price in the 400-unit z extent (~1300+ units);
    // the projected footprint is only 60 units wide, so the fit is close.
    expect(fit.distance).toBeLessThan(200);
  });

  it("centres the projected bounds on the viewport centre", () => {
    const nodes = [disc(-100, -40, 10), disc(200, 60, -20), disc(-50, 120, 30)];
    const fit = computeProjectedFit(nodes, makeCamera(), vp)!;
    const b = projectedBounds(nodes, fit);
    expect(Math.abs(b.cx - vp.w / 2)).toBeLessThan(4);
    expect(Math.abs(b.cy - vp.h / 2)).toBeLessThan(4);
  });

  it("returns null for an empty node set", () => {
    expect(computeProjectedFit([], makeCamera(), vp)).toBeNull();
  });
});
