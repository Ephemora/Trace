import type Graph from "graphology";
import * as THREE from "three";

export interface SceneEdge {
  key: string;
  source: string;
  target: string;
}

/**
 * The project remains visible while at least one component is visible; all
 * other nodes are controlled exclusively by the current filter/ego set.
 */
export function visibleSceneNodeIds(
  nodeIds: Iterable<string>,
  visible: ReadonlySet<string>,
  projectId: string | null,
): Set<string> {
  const result = new Set<string>();
  if (visible.size === 0) return result;
  for (const id of nodeIds) {
    if (id === projectId || visible.has(id)) result.add(id);
  }
  return result;
}

/** Return only edges whose two endpoints are in the current visible scene. */
export function visibleSceneEdges(graph: Graph, visibleNodes: ReadonlySet<string>): SceneEdge[] {
  const result: SceneEdge[] = [];
  for (const key of graph.edges()) {
    const source = graph.source(key);
    const target = graph.target(key);
    if (visibleNodes.has(source) && visibleNodes.has(target)) result.push({ key, source, target });
  }
  return result;
}

export interface SceneEdgeGeometry {
  geometry: THREE.BufferGeometry;
  positions: Float32Array;
  colors: Float32Array;
  positionAttribute: THREE.BufferAttribute;
  colorAttribute: THREE.BufferAttribute;
}

/**
 * Create edge attributes with complete vec3 tuples, including for an empty
 * graph. Three.js computes bounding spheres while sorting render objects; a
 * one-element array with itemSize 3 has a fractional vertex count and produces
 * NaN bounds. The minimum segment stays invisible through the zero draw range.
 */
export function createSceneEdgeGeometry(edgeCount: number): SceneEdgeGeometry {
  const arrayLength = Math.max(6, edgeCount * 6);
  const positions = new Float32Array(arrayLength);
  const colors = new Float32Array(arrayLength);
  const geometry = new THREE.BufferGeometry();
  const positionAttribute = new THREE.BufferAttribute(positions, 3).setUsage(THREE.DynamicDrawUsage);
  const colorAttribute = new THREE.BufferAttribute(colors, 3).setUsage(THREE.DynamicDrawUsage);
  geometry.setAttribute("position", positionAttribute);
  geometry.setAttribute("color", colorAttribute);
  geometry.setDrawRange(0, 0);
  return { geometry, positions, colors, positionAttribute, colorAttribute };
}
