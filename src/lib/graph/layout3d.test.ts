import Graph from "graphology";
import { describe, expect, it } from "vitest";
import { deterministicLayout3d } from "./layout3d";
import { dragOffset3d, dragThresholdExceeded, positionOnPlane3d } from "./drag3d";

function makeGraph(): Graph {
  const graph = new Graph({ multi: true, type: "directed" });
  graph.addNode("project:root", { kind: "project" });
  for (const id of ["a", "b", "c", "d"]) graph.addNode(`comp:${id}`, { kind: "component" });
  graph.addEdge("project:root", "comp:a", { kind: "direct" });
  graph.addEdge("comp:a", "comp:b", { kind: "dependency" });
  graph.addEdge("comp:a", "comp:c", { kind: "dependency" });
  graph.addEdge("comp:b", "comp:d", { kind: "dependency" });
  return graph;
}

describe("deterministicLayout3d", () => {
  it("is deterministic and produces finite, distributed 3D positions", () => {
    const first = deterministicLayout3d(makeGraph());
    const second = deterministicLayout3d(makeGraph());
    expect([...first.keys()]).toEqual([...second.keys()]);
    for (const [key, point] of first) {
      const other = second.get(key)!;
      expect(point.x).toBeCloseTo(other.x, 8);
      expect(point.y).toBeCloseTo(other.y, 8);
      expect(point.z).toBeCloseTo(other.z, 8);
      expect(Number.isFinite(point.x)).toBe(true);
      expect(Number.isFinite(point.y)).toBe(true);
      expect(Number.isFinite(point.z)).toBe(true);
    }
    expect(new Set([...first.values()].map((point) => point.z)).size).toBeGreaterThan(1);
  });

  it("keeps x/y nodes separated relative to their rendered radii", () => {
    const positions = [...deterministicLayout3d(makeGraph()).values()];
    const xs = positions.map((point) => point.x);
    const ys = positions.map((point) => point.y);
    expect(Math.max(...xs) - Math.min(...xs)).toBeGreaterThan(40);
    expect(Math.max(...ys) - Math.min(...ys)).toBeGreaterThan(40);
  });

  it("centers the layout around the origin", () => {
    const positions = [...deterministicLayout3d(makeGraph()).values()];
    for (const axis of ["x", "y", "z"] as const) {
      const values = positions.map((point) => point[axis]);
      expect((Math.min(...values) + Math.max(...values)) / 2).toBeCloseTo(0, 8);
    }
  });

  it("spreads z comparably to x/y instead of collapsing into depth planes", () => {
    // Many nodes are unreachable from the project root, so a depth-only z
    // used to pile them into a single thin band (z range ~9% of x/y).
    const graph = new Graph({ multi: true, type: "directed" });
    graph.addNode("project:root", { kind: "project" });
    for (const id of ["a", "b", ...Array.from({ length: 40 }, (_, i) => `n${i}`)]) {
      graph.addNode(`comp:${id}`, { kind: "component" });
    }
    graph.addEdge("project:root", "comp:a", { kind: "direct" });
    graph.addEdge("comp:a", "comp:b", { kind: "dependency" });
    const positions = [...deterministicLayout3d(graph).values()];
    const range = (axis: "x" | "y" | "z") => {
      const values = positions.map((p) => p[axis]);
      return Math.max(...values) - Math.min(...values);
    };
    expect(range("z")).toBeGreaterThanOrEqual(0.6 * Math.max(range("x"), range("y")));
    // Hash spread: most nodes get distinct z, not a handful of planes.
    expect(new Set(positions.map((p) => Math.round(p.z))).size).toBeGreaterThan(positions.length / 2);
  });
});

describe("3D drag offset", () => {
  it("keeps the picked node offset on a camera-facing plane", () => {
    const offset = dragOffset3d({ x: 10, y: 20, z: 30 }, { x: 8, y: 18, z: 28 });
    expect(offset).toEqual({ x: 2, y: 2, z: 2 });
    expect(positionOnPlane3d({ x: 12, y: 22, z: 32 }, offset)).toEqual({ x: 14, y: 24, z: 34 });
  });

  it("distinguishes a click from a real drag", () => {
    const start = { x: 10, y: 10 };
    expect(dragThresholdExceeded(start, { x: 12, y: 11 })).toBe(false);
    expect(dragThresholdExceeded(start, { x: 13, y: 10 })).toBe(true);
  });
});
