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
 * x/y positions; dependency depth and a stable key hash supply z layers. The
 * result is centered so OrbitControls can rotate around the graph origin.
 */
export function deterministicLayout3d(graph: Graph): Map<string, Point3> {
  deterministicLayout(graph);
  const depths = dependencyDepths(graph);
  const positions = new Map<string, Point3>();
  for (const key of graph.nodes()) {
    const depth = depths.get(key) ?? 0;
    const jitter = ((hashKey(key) % 201) / 200 - 0.5) * 24;
    positions.set(key, {
      x: graph.getNodeAttribute(key, "x") as number,
      y: graph.getNodeAttribute(key, "y") as number,
      z: depth === 0 ? jitter * 0.25 : ((depth % 4) - 1.5) * 55 + jitter,
    });
  }
  const keys = [...positions.keys()];
  if (!keys.length) return positions;
  const center = { x: 0, y: 0, z: 0 };
  for (const axis of ["x", "y", "z"] as const) {
    const values = keys.map((key) => positions.get(key)![axis]);
    center[axis] = (Math.min(...values) + Math.max(...values)) / 2;
  }
  // FA2 intentionally produces compact coordinates for the 2D canvas. The
  // 3D renderer uses radii of 4–16 world units, so those coordinates would
  // otherwise collapse several spheres into one unreadable cluster. Keep the
  // deterministic shape, but give the x/y plane room for those radii. The z
  // dependency layers already have their own spacing.
  const xyScale = 20;
  for (const key of keys) {
    const point = positions.get(key)!;
    point.x = (point.x - center.x) * xyScale;
    point.y = (point.y - center.y) * xyScale;
    point.z -= center.z;
  }
  return positions;
}
