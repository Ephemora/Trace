import { describe, expect, it } from "vitest";
import Graph from "graphology";
import { deterministicLayout, denseBounds } from "./layout";

function chainGraph(n: number): Graph {
  const g = new Graph({ multi: true, type: "directed" });
  g.addNode("root", { size: 10 });
  for (let i = 0; i < n; i++) g.addNode(`n${i}`, { size: 5 });
  for (let i = 0; i < n; i++) g.addEdge(`root`, `n${i}`);
  return g;
}

describe("deterministicLayout (FA2)", () => {
  it("produces identical positions for identical graphs", () => {
    const a = chainGraph(40);
    const b = chainGraph(40);
    deterministicLayout(a);
    deterministicLayout(b);
    for (const key of a.nodes()) {
      expect(a.getNodeAttribute(key, "x")).toBeCloseTo(b.getNodeAttribute(key, "x"), 6);
      expect(a.getNodeAttribute(key, "y")).toBeCloseTo(b.getNodeAttribute(key, "y"), 6);
    }
  });

  it("spreads nodes into finite, non-degenerate positions", () => {
    const g = chainGraph(60);
    deterministicLayout(g);
    let minX = Infinity, maxX = -Infinity;
    for (const key of g.nodes()) {
      const x = g.getNodeAttribute(key, "x");
      const y = g.getNodeAttribute(key, "y");
      expect(Number.isFinite(x)).toBe(true);
      expect(Number.isFinite(y)).toBe(true);
      minX = Math.min(minX, x);
      maxX = Math.max(maxX, x);
    }
    expect(maxX - minX).toBeGreaterThan(1);
  });

  it("keeps a single node graph stable (no NaN)", () => {
    const g = new Graph();
    g.addNode("only", {});
    deterministicLayout(g);
    expect(Number.isFinite(g.getNodeAttribute("only", "x"))).toBe(true);
  });
});

describe("denseBounds", () => {
  it("ignores far outliers that raw extents would include", () => {
    const positions: Record<string, { x: number; y: number }> = {};
    for (let i = 0; i < 100; i++) positions[`n${i}`] = { x: (i % 10) * 10, y: Math.floor(i / 10) * 10 };
    positions.outlier = { x: 100000, y: -100000 };
    const b = denseBounds(positions, { low: 0.02, high: 0.98, padding: 1 });
    expect(b.x[1]).toBeLessThan(200);
    expect(b.y[0]).toBeGreaterThan(-200);
    // The raw extent would have been ~200000 wide.
    expect(b.x[1] - b.x[0]).toBeLessThan(200);
  });

  it("pads the bounds around the cluster center", () => {
    const positions: Record<string, { x: number; y: number }> = {};
    for (let i = 0; i < 50; i++) positions[`n${i}`] = { x: i, y: 0 };
    const tight = denseBounds(positions, { padding: 1 });
    const padded = denseBounds(positions, { padding: 1.2 });
    expect(padded.x[1] - padded.x[0]).toBeGreaterThan(tight.x[1] - tight.x[0]);
    expect(tight.x[0]).toBeLessThanOrEqual(49);
    expect(tight.x[1]).toBeGreaterThanOrEqual(0);
  });

  it("handles empty input without NaN", () => {
    const b = denseBounds({}, {});
    expect(Number.isFinite(b.x[0])).toBe(true);
    expect(Number.isFinite(b.y[1])).toBe(true);
  });
});
