/**
 * Deterministic graph layout — ForceAtlas2 over graphology with fixed initial
 * positions (circular, nodes inserted sorted by key), so the same scan always
 * produces the same picture. No randomness anywhere in the pipeline.
 */
import Graph from "graphology";
import circular from "graphology-layout";
import forceAtlas2 from "graphology-layout-forceatlas2";

export interface Point {
  x: number;
  y: number;
}

/**
 * Run FA2 synchronously and store x/y back on the graph nodes. Iterations and
 * Barnes-Hut switch with graph size; gravity + strong gravity keep outliers
 * from flying away.
 */
export function deterministicLayout(graph: Graph): void {
  const n = graph.order;
  // Deterministic seeding: circular layout over the sorted node keys.
  const sorted = graph.nodes().slice().sort((a, b) => a.localeCompare(b));
  const step = sorted.length ? (Math.PI * 2) / sorted.length : 1;
  sorted.forEach((key, i) => {
    graph.setNodeAttribute(key, "x", Math.cos(i * step) * 100);
    graph.setNodeAttribute(key, "y", Math.sin(i * step) * 100);
  });
  if (n < 2) return;

  const settings = forceAtlas2.inferSettings(graph);
  forceAtlas2.assign(graph, {
    iterations: n <= 200 ? 160 : n <= 800 ? 120 : 80,
    settings: {
      ...settings,
      gravity: 1.5,
      scalingRatio: 6,
      slowDown: 30,
      strongGravityMode: true,
      outboundAttractionDistribution: true,
      barnesHutOptimize: n > 350,
    },
  });
}

/**
 * Bounds of the dense cluster: per-axis [low, high] percentiles of the node
 * positions, padded by `padding` around the percentile center. "Fit" uses this
 * instead of the raw extent, so one outlier can no longer zoom the view out to
 * a dot carpet.
 */
export function denseBounds(
  positions: Record<string, Point>,
  opts?: { low?: number; high?: number; padding?: number },
): { x: [number, number]; y: [number, number] } {
  const low = opts?.low ?? 0.03;
  const high = opts?.high ?? 0.97;
  const padding = opts?.padding ?? 1.08;
  const pts = Object.values(positions);
  if (!pts.length) return { x: [0, 1], y: [0, 1] };
  const pick = (values: number[], p: number): number => {
    const sorted = values.slice().sort((a, b) => a - b);
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.round(p * (sorted.length - 1))));
    return sorted[idx];
  };
  const xs = pts.map((p) => p.x);
  const ys = pts.map((p) => p.y);
  const x0 = pick(xs, low);
  const x1 = pick(xs, high);
  const y0 = pick(ys, low);
  const y1 = pick(ys, high);
  const cx = (x0 + x1) / 2;
  const cy = (y0 + y1) / 2;
  return {
    x: [cx - ((x1 - x0) / 2) * padding, cx + ((x1 - x0) / 2) * padding],
    y: [cy - ((y1 - y0) / 2) * padding, cy + ((y1 - y0) / 2) * padding],
  };
}
