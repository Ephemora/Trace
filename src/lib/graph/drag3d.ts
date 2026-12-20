import type { Point3 } from "./layout3d";

/** Offset between the picked node and the ray/plane intersection at drag start. */
export function dragOffset3d(node: Point3, pointer: Point3): Point3 {
  return { x: node.x - pointer.x, y: node.y - pointer.y, z: node.z - pointer.z };
}

/** Apply the original offset to a new camera-facing plane intersection. */
export function positionOnPlane3d(pointer: Point3, offset: Point3): Point3 {
  return { x: pointer.x + offset.x, y: pointer.y + offset.y, z: pointer.z + offset.z };
}

/** A small pointer movement is a click; only a larger movement starts a drag. */
export function dragThresholdExceeded(
  start: { x: number; y: number },
  current: { x: number; y: number },
  threshold = 3,
): boolean {
  const dx = current.x - start.x;
  const dy = current.y - start.y;
  return dx * dx + dy * dy >= threshold * threshold;
}
