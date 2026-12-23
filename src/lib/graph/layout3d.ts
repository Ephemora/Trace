import type Graph from "graphology";
import { deterministicLayout } from "./layout";

export interface Point3 {
  x: number;
  y: number;
  z: number;
}

function hashKey(key: string): number {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 16777619);
  return hash >>> 0;
}

function dependencyDepths(graph: Graph): Map<string, number> {
  const root = graph.nodes().find((key) => key.startsWith("project:"));
  const depths = new Map<string, number>();
  const outgoing = new Map<string, string[]>();
  graph.forEachEdge((_key, attributes, source, target) => {
    if (attributes.kind === "vulnerability") return;
    const targets = outgoing.get(source) ?? [];
    targets.push(target);
    outgoing.set(source, targets);
  });
  if (root) {
    depths.set(root, 0);
    let frontier = [root];
    while (frontier.length) {
      const next: string[] = [];
      for (const source of frontier) {
        for (const target of outgoing.get(source) ?? []) {
          if (depths.has(target)) continue;
          depths.set(target, (depths.get(source) ?? 0) + 1);
          next.push(target);
        }
      }
      frontier = next;
    }
  }
  let maxDepth = 0;
  for (const depth of depths.values()) maxDepth = Math.max(maxDepth, depth);
  for (const key of graph.nodes()) if (!depths.has(key)) depths.set(key, maxDepth + 1);
  return depths;
}

/**
 * Deterministic 3D layout from the existing graph model. FA2 supplies stable
 * x/y positions; z spreads every node through a volume whose depth is
 * comparable to the x/y extent, biased (not pinned) by dependency depth.
 *
 * Previously z was a function of dependency depth alone: graphs whose
 * components are mostly unreachable from the project root (the common case —
 * only direct edges are modeled) collapsed every node into one or two thin
 * depth bands, so the ball read as a flat disc no matter how the camera was
 * aimed. A stable per-key hash now distributes z across the full volume,
 * with depth only tilting the distribution.
 */
export function deterministicLayout3d(graph: Graph): Map<string, Point3> {
  deterministicLayout(graph);
  const depths = dependencyDepths(graph);
  let maxDepth = 0;
  for (const depth of depths.values()) maxDepth = Math.max(maxDepth, depth);
  const positions = new Map<string, Point3>();
  for (const key of graph.nodes()) {
    positions.set(key, {
      x: graph.getNodeAttribute(key, "x") as number,
      y: graph.getNodeAttribute(key, "y") as number,
      z: 0,
    });
  }
  const keys = [...positions.keys()];
  if (!keys.length) return positions;
  const center = { x: 0, y: 0 };
  for (const axis of ["x", "y"] as const) {
    const values = keys.map((key) => positions.get(key)![axis]);
    center[axis] = (Math.min(...values) + Math.max(...values)) / 2;
  }
  // FA2 intentionally produces compact coordinates for the 2D canvas. The
  // 3D renderer uses radii of 4–16 world units, so those coordinates would
  // otherwise collapse several spheres into one unreadable cluster. Keep the
  // deterministic shape, but give the x/y plane room for those radii.
  const xyScale = 20;
  for (const key of keys) {
    const point = positions.get(key)!;
    point.x = (point.x - center.x) * xyScale;
    point.y = (point.y - center.y) * xyScale;
  }
  const xyRange = Math.max(
    Math.max(...keys.map((key) => positions.get(key)!.x)) - Math.min(...keys.map((key) => positions.get(key)!.x)),
    Math.max(...keys.map((key) => positions.get(key)!.y)) - Math.min(...keys.map((key) => positions.get(key)!.y)),
  );
  // Depth of the ball: z spans up to 90% of the larger x/y range. The
  // depth term (weight 0.35) keeps shallow nodes biased toward one side and
  // the project at the back, while the hash term (weight 0.65) fills the
  // volume between them instead of stacking nodes into planes.
  const zHalf = Math.max(1, xyRange * 0.45);
  for (const key of keys) {
    const depth = depths.get(key) ?? 0;
    const depthNorm = maxDepth > 0 ? (depth / maxDepth) * 2 - 1 : 0;
    const hashUniform = ((hashKey(key) % 100000) / 50000 - 1) * 0.65;
    positions.get(key)!.z = (depthNorm * 0.35 + hashUniform) * zHalf;
  }
  const zValues = keys.map((key) => positions.get(key)!.z);
  const zCenter = (Math.min(...zValues) + Math.max(...zValues)) / 2;
  for (const key of keys) positions.get(key)!.z -= zCenter;
  return positions;
}
