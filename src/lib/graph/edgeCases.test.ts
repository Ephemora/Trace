import Graph from "graphology";
import * as THREE from "three";
import { describe, expect, it } from "vitest";
import { deterministicLayout } from "./layout";
import { deterministicLayout3d } from "./layout3d";
import { createSceneEdgeGeometry, visibleSceneEdges, visibleSceneNodeIds } from "./scene3d";

function makeGraph(nodeCount: number, withEdges = false): Graph {
  const graph = new Graph({ multi: true, type: "directed" });
  graph.addNode("project:root", { kind: "project", size: 16 });
  for (let i = 0; i < nodeCount; i++) graph.addNode(`comp:${i}`, { kind: "component", size: 5 });
  if (withEdges) {
    graph.addEdge("project:root", "comp:0", { kind: "direct" });
    for (let i = 1; i < nodeCount; i++) graph.addEdge(`comp:${i - 1}`, `comp:${i}`, { kind: "dependency" });
  }
  return graph;
}

function expectFiniteLayout(graph: Graph): void {
  for (const key of graph.nodes()) {
    expect(Number.isFinite(graph.getNodeAttribute(key, "x")), `${key} x`).toBe(true);
    expect(Number.isFinite(graph.getNodeAttribute(key, "y")), `${key} y`).toBe(true);
  }
}

function expectFiniteSphere(geometry: THREE.BufferGeometry): void {
  geometry.computeBoundingSphere();
  const sphere = geometry.boundingSphere;
  expect(sphere).not.toBeNull();
  expect(Number.isFinite(sphere!.center.x)).toBe(true);
  expect(Number.isFinite(sphere!.center.y)).toBe(true);
  expect(Number.isFinite(sphere!.center.z)).toBe(true);
  expect(Number.isFinite(sphere!.radius)).toBe(true);
}

describe("graph edge cases", () => {
  it("keeps zero-edge 2D/3D layouts and scene bounds finite", () => {
    const graph2d = makeGraph(3);
    deterministicLayout(graph2d);
    expectFiniteLayout(graph2d);

    const graph3d = makeGraph(3);
    const positions = deterministicLayout3d(graph3d);
    expect(positions.size).toBe(4);
    for (const point of positions.values()) {
      expect(Number.isFinite(point.x)).toBe(true);
      expect(Number.isFinite(point.y)).toBe(true);
      expect(Number.isFinite(point.z)).toBe(true);
    }

    const edges = createSceneEdgeGeometry(graph3d.edges().length);
    expect(graph3d.edges()).toHaveLength(0);
    expect(edges.positionAttribute.count).toBe(2);
    expect(edges.colorAttribute.count).toBe(2);
    expect(edges.geometry.drawRange.count).toBe(0);
    expectFiniteSphere(edges.geometry);
  });

  it("keeps a single node finite in 3D without inventing an edge", () => {
    const graph = new Graph({ multi: true, type: "directed" });
    graph.addNode("comp:only", { kind: "component", size: 5 });
    const positions = deterministicLayout3d(graph);
    const point = positions.get("comp:only");
    expect(point).toBeDefined();
    expect(Number.isFinite(point!.x)).toBe(true);
    expect(Number.isFinite(point!.y)).toBe(true);
    expect(Number.isFinite(point!.z)).toBe(true);
    expect(point!.x).toBeCloseTo(0, 8);
    expect(point!.y).toBeCloseTo(0, 8);
    expect(point!.z).toBeCloseTo(0, 8);

    const edges = createSceneEdgeGeometry(graph.edges().length);
    expect(edges.geometry.drawRange.count).toBe(0);
    expectFiniteSphere(edges.geometry);
  });

  it("keeps empty visible scenes and their render bounds finite", () => {
    const graph = makeGraph(3, true);
    const visible = visibleSceneNodeIds(graph.nodes(), new Set(), "project:root");
    expect(visible.size).toBe(0);
    expect(visibleSceneEdges(graph, visible)).toEqual([]);

    const edges = createSceneEdgeGeometry(graph.edges().length);
    edges.geometry.setDrawRange(0, 0);
    expectFiniteSphere(edges.geometry);

    const nodes = new THREE.InstancedMesh(
      new THREE.SphereGeometry(1, 4, 3),
      new THREE.MeshBasicMaterial(),
      Math.max(1, graph.order),
    );
    nodes.count = visible.size;
    nodes.computeBoundingSphere();
    expect(Number.isFinite(nodes.boundingSphere!.center.x)).toBe(true);
    expect(Number.isFinite(nodes.boundingSphere!.center.y)).toBe(true);
    expect(Number.isFinite(nodes.boundingSphere!.center.z)).toBe(true);
    expect(Number.isFinite(nodes.boundingSphere!.radius)).toBe(true);
    nodes.geometry.dispose();
    (nodes.material as THREE.Material).dispose();
  });

  it("keeps the normal edge buffer size unchanged", () => {
    const edges = createSceneEdgeGeometry(3);
    expect(edges.positions).toHaveLength(3 * 6);
    expect(edges.colors).toHaveLength(3 * 6);
    expect(edges.positionAttribute.count).toBe(3 * 2);
    expect(edges.colorAttribute.count).toBe(3 * 2);
    expectFiniteSphere(edges.geometry);
    edges.geometry.dispose();
  });
});
