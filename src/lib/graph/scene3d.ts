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

export interface FitNode {
  position: THREE.Vector3;
  radius: number;
}

export interface ProjectedFit {
  /** Camera distance from `target` so the projected bounds fit the viewport. */
  distance: number;
  /** Unit vector from `target` toward the camera (the view direction, reversed). */
  direction: THREE.Vector3;
  /** World-space point the camera should orbit around (3D bounds centre). */
  target: THREE.Vector3;
  /**
   * World-space offset to add to the camera position (along its right/up
   * axes) after aiming at `target`, so the projected bounds centre lands on
   * the viewport centre instead of the bounds centre drifting off-axis.
   */
  shift: THREE.Vector3;
}

/**
 * Fit the camera to the *projected* 2D bounds of the visible nodes, not the
 * raw 3D bounding box. The old max-dimension fit treated the viewport as
 * square: on a wide stage it zoomed out for the longest axis (often the
 * z-depth, which the initial camera does not even see) and the graph sat
 * small in the middle. Here the nodes are projected to screen space at a
 * provisional distance, the pixel bounds (expanded by each sphere's
 * projected radius) are measured, and the distance is grown until both
 * width and height fit with a margin. Returns null for an empty set.
 */
export function computeProjectedFit(
  nodes: readonly FitNode[],
  camera: THREE.PerspectiveCamera,
  viewport: { w: number; h: number },
  opts?: { margin?: number },
  fromTarget: THREE.Vector3 = new THREE.Vector3(0, 0, 0),
): ProjectedFit | null {
  if (!nodes.length || !(viewport.w > 0) || !(viewport.h > 0)) return null;
  const margin = opts?.margin ?? 1.12;
  const tanHalf = Math.tan(THREE.MathUtils.degToRad(camera.fov / 2));
  if (!(tanHalf > 0)) return null;

  const box = new THREE.Box3();
  for (const node of nodes) box.expandByPoint(node.position);
  const target = box.getCenter(new THREE.Vector3());
  const size = box.getSize(new THREE.Vector3());
  const direction = camera.position.clone().sub(fromTarget);
  if (direction.lengthSq() < 1e-6) direction.set(0, 0, 1);
  direction.normalize();
  // Provisional distance from the 3D box; the projection loop below
  // converges from here to the true 2D fit (growing or shrinking).
  let distance = Math.max(
    45,
    (Math.max(1, size.x, size.y, size.z) / (2 * tanHalf)) * 1.3 / Math.min(1, camera.aspect || 1),
  );

  const projected = new THREE.Vector3();
  let bounds = { x0: 0, y0: 0, x1: 0, y1: 0 };
  for (let iteration = 0; iteration < 6; iteration++) {
    camera.position.copy(target).addScaledVector(direction, distance);
    camera.lookAt(target);
    camera.updateProjectionMatrix();
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const node of nodes) {
      projected.copy(node.position).project(camera);
      if (projected.z < -1 || projected.z > 1) continue; // behind the camera
      const px = (projected.x * 0.5 + 0.5) * viewport.w;
      const py = (-projected.y * 0.5 + 0.5) * viewport.h;
      const screenRadius = (node.radius * (viewport.h / 2)) / Math.max(1, node.position.distanceTo(camera.position) * tanHalf);
      x0 = Math.min(x0, px - screenRadius);
      y0 = Math.min(y0, py - screenRadius);
      x1 = Math.max(x1, px + screenRadius);
      y1 = Math.max(y1, py + screenRadius);
    }
    if (!Number.isFinite(x0)) break; // every node behind the camera; keep provisional fit
    bounds = { x0, y0, x1, y1 };
    const factor = Math.max(((x1 - x0) * margin) / viewport.w, ((y1 - y0) * margin) / viewport.h);
    if (Math.abs(factor - 1) <= 0.002) break;
    distance *= factor; // grow when overflowing, shrink when the 3D guess was far
  }

  // Recentre: aim once more at the final distance, then shift the camera
  // laterally so the bounds centre (not the orbit target) is centred.
  camera.position.copy(target).addScaledVector(direction, distance);
  camera.lookAt(target);
  camera.updateProjectionMatrix();
  const worldPerPixel = (2 * distance * tanHalf) / viewport.h;
  const right = new THREE.Vector3(1, 0, 0).applyQuaternion(camera.quaternion);
  const up = new THREE.Vector3(0, 1, 0).applyQuaternion(camera.quaternion);
  const shift = new THREE.Vector3()
    .addScaledVector(right, ((bounds.x0 + bounds.x1) / 2 - viewport.w / 2) * worldPerPixel)
    .addScaledVector(up, -((bounds.y0 + bounds.y1) / 2 - viewport.h / 2) * worldPerPixel);
  return { distance, direction, target, shift };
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
