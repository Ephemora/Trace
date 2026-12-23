import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import type Graph from "graphology";
import { fillFor, resolveGraphColors, type GraphColors } from "../lib/graph/colors";
import { sizeForImportance } from "../lib/graph/importance";
import { badgeText, cveSubLine, labelAnchorOffset, lodBand, placeLabels, shouldLabel, shouldShowCveIds, type LabelCandidate, type LodBand } from "../lib/graph/labels";
import type { GraphModel } from "../lib/graph/model";
import type { Point3 } from "../lib/graph/layout3d";
import { dragOffset3d, dragThresholdExceeded, positionOnPlane3d } from "../lib/graph/drag3d";
import { computeProjectedFit, createSceneEdgeGeometry, visibleSceneEdges, visibleSceneNodeIds } from "../lib/graph/scene3d";

export interface Graph3DHandle {
  fit(animate?: boolean): void;
  zoomBy(factor: number): void;
  centerOn(id: string | null): void;
}

interface HoverPosition {
  x: number;
  y: number;
}

export interface Graph3DProps {
  graph: Graph;
  model: GraphModel;
  layout: Map<string, Point3>;
  visible: Set<string>;
  selected: string | null;
  focused: string | null;
  hovered: string | null;
  highlighted: Set<string> | null;
  importance: Map<string, number>;
  themeTick: number;
  onSelect(id: string | null): void;
  onOpen(id: string): void;
  onHover(id: string | null, position: HoverPosition | null): void;
  onReady(ready: boolean): void;
  onError(message: string | null): void;
  onZoomChange(percent: number): void;
}

interface Graph3DApi {
  update(): void;
  fit(animate?: boolean): void;
  zoomBy(factor: number): void;
  centerOn(id: string | null): void;
}

interface NodeRecord {
  id: string;
  position: THREE.Vector3;
  radius: number;
  baseColor: THREE.Color;
  instanceIndex: number;
}

interface DragState {
  id: string;
  pointerId: number;
  plane: THREE.Plane;
  offset: Point3;
  start: { x: number; y: number };
  moved: boolean;
}

const DRAG_THRESHOLD = 3;

export const Graph3D = forwardRef<Graph3DHandle, Graph3DProps>(function Graph3D(props, ref) {
  const stageRef = useRef<HTMLDivElement>(null);
  const apiRef = useRef<Graph3DApi | null>(null);
  const { graph, model, layout, themeTick } = props;
  const latestRef = useRef(props);
  latestRef.current = props;
  const callbacksRef = useRef(props);
  callbacksRef.current = props;

  useImperativeHandle(ref, () => ({
    fit: (animate = true) => apiRef.current?.fit(animate),
    zoomBy: (factor) => apiRef.current?.zoomBy(factor),
    centerOn: (id) => apiRef.current?.centerOn(id),
  }), []);

  useEffect(() => {
    const stage = stageRef.current;
    if (!stage) return;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: "high-performance" });
    } catch (error) {
      callbacksRef.current.onError(error instanceof Error ? error.message : String(error));
      callbacksRef.current.onReady(false);
      return;
    }

    const colors: GraphColors = resolveGraphColors();
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(colors.surface);
    const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 5000);
    camera.position.set(0, 0, 500);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.domElement.setAttribute("aria-hidden", "true");
    renderer.domElement.style.display = "block";
    renderer.domElement.style.width = "100%";
    renderer.domElement.style.height = "100%";
    renderer.domElement.style.touchAction = "none";
    stage.appendChild(renderer.domElement);

    const labelCanvas = document.createElement("canvas");
    labelCanvas.className = "gv-labels";
    labelCanvas.setAttribute("aria-hidden", "true");
    stage.appendChild(labelCanvas);
    const labelContext = labelCanvas.getContext("2d");

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.enableRotate = true;
    controls.enableZoom = true;
    controls.enablePan = true;
    controls.minDistance = 35;
    controls.maxDistance = 2500;
    controls.target.set(0, 0, 0);

    scene.add(new THREE.AmbientLight(colors.paper, 1.35));
    const keyLight = new THREE.DirectionalLight(colors.paper, 2.1);
    keyLight.position.set(180, 260, 420);
    scene.add(keyLight);

    const nodeGeometry = new THREE.SphereGeometry(1, 16, 12);
    const nodeMaterial = new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.58, metalness: 0.04 });
    const nodeMesh = new THREE.InstancedMesh(nodeGeometry, nodeMaterial, Math.max(1, graph.order));
    nodeMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    nodeMesh.frustumCulled = false;
    scene.add(nodeMesh);

    const {
      geometry: edgeGeometry,
      positions: edgePositions,
      colors: edgeColors,
      positionAttribute: edgePositionAttribute,
      colorAttribute: edgeColorAttribute,
    } = createSceneEdgeGeometry(graph.edges().length);
    const edgeMaterial = new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.72 });
    const edgeLines = new THREE.LineSegments(edgeGeometry, edgeMaterial);
    edgeLines.frustumCulled = false;
    scene.add(edgeLines);

    const projectId = model.project?.id ?? null;
    const allRecords = new Map<string, NodeRecord>();
    for (const id of graph.nodes()) {
      const point = layout.get(id);
      if (!point) continue;
      const component = model.byId.get(id);
      const score = latestRef.current.importance.get(id) ?? 0;
      const radius = id === projectId ? sizeForImportance(1, true) : sizeForImportance(score);
      const baseColor = id === projectId ? new THREE.Color(colors.ink) : new THREE.Color(fillFor(component ?? {
        severity: null,
        vulnCount: 0,
        outdated: false,
        direct: false,
      }, colors));
      allRecords.set(id, {
        id,
        position: new THREE.Vector3(point.x, point.y, point.z),
        radius,
        baseColor,
        instanceIndex: -1,
      });
    }

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    const matrix = new THREE.Matrix4();
    const quaternion = new THREE.Quaternion();
    const scale = new THREE.Vector3();
    const identity = new THREE.Quaternion();
    let visibleRecords: NodeRecord[] = [];
    let drag: DragState | null = null;
    let suppressClick = false;
    let pointerStart: { x: number; y: number; id: number } | null = null;
    const activePointers = new Set<number>();
    let fitDistance = 500;
    let frame = 0;
    let disposed = false;
    let transition: { fromPosition: THREE.Vector3; toPosition: THREE.Vector3; fromTarget: THREE.Vector3; toTarget: THREE.Vector3; started: number; duration: number } | null = null;
    let labelsDirty = true;
    let lastLabelUpdate = 0;

    const setPointerFromEvent = (event: { clientX: number; clientY: number }) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.set(((event.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1, -((event.clientY - rect.top) / Math.max(1, rect.height)) * 2 + 1);
      raycaster.setFromCamera(pointer, camera);
      return rect;
    };

    const pickNode = (event: { clientX: number; clientY: number }): { record: NodeRecord; point: THREE.Vector3 } | null => {
      if (!visibleRecords.length) return null;
      setPointerFromEvent(event);
      const hits = raycaster.intersectObject(nodeMesh, false);
      for (const hit of hits) {
        if (hit.instanceId == null) continue;
        const record = visibleRecords[hit.instanceId];
        if (record) return { record, point: hit.point };
      }
      return null;
    };

    const colorFor = (record: NodeRecord): THREE.Color => {
      const { selected, focused, hovered, highlighted } = latestRef.current;
      if (record.id === selected) return new THREE.Color(colors.red);
      if (record.id === focused || record.id === hovered) return new THREE.Color(colors.amber);
      const color = record.baseColor.clone();
      if (highlighted && !highlighted.has(record.id)) color.multiplyScalar(0.35);
      return color;
    };

    const writeNodeMatrix = (record: NodeRecord) => {
      scale.set(record.radius, record.radius, record.radius);
      matrix.compose(record.position, identity, scale);
      nodeMesh.setMatrixAt(record.instanceIndex, matrix);
    };

    const updateEdges = () => {
      const visibleIds = new Set(visibleRecords.map((record) => record.id));
      let cursor = 0;
      let vertex = 0;
      for (const { key, source, target } of visibleSceneEdges(graph, visibleIds)) {
        const a = allRecords.get(source)?.position;
        const b = allRecords.get(target)?.position;
        if (!a || !b) continue;
        edgePositions[cursor++] = a.x;
        edgePositions[cursor++] = a.y;
        edgePositions[cursor++] = a.z;
        edgePositions[cursor++] = b.x;
        edgePositions[cursor++] = b.y;
        edgePositions[cursor++] = b.z;
        const direct = graph.getEdgeAttribute(key, "kind") === "direct";
        const dim = latestRef.current.highlighted && !(latestRef.current.highlighted.has(source) && latestRef.current.highlighted.has(target));
        const color = new THREE.Color(direct ? colors.ink : colors.ink4);
        if (dim) color.multiplyScalar(0.25);
        for (let i = 0; i < 2; i++) {
          edgeColors[vertex++] = color.r;
          edgeColors[vertex++] = color.g;
          edgeColors[vertex++] = color.b;
        }
      }
      edgeGeometry.setDrawRange(0, vertex / 3);
      edgePositionAttribute.needsUpdate = true;
      edgeColorAttribute.needsUpdate = true;
    };

    const updateLabels = () => {
      if (!labelContext) return;
      const width = stage.clientWidth || 1;
      const height = stage.clientHeight || 560;
      labelContext.setTransform(1, 0, 0, 1, 0, 0);
      labelContext.clearRect(0, 0, labelCanvas.width, labelCanvas.height);
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      labelContext.setTransform(dpr, 0, 0, dpr, 0, 0);
      const distance = camera.position.distanceTo(controls.target);
      const zoom = fitDistance / Math.max(1, distance);
      const rawBand = lodBand(zoom);
      const band: LodBand = visibleRecords.length > 200 && zoom < 1.5 ? "mid" : rawBand;
      const { selected, focused, hovered, importance } = latestRef.current;
      const candidates: Array<LabelCandidate & { record: NodeRecord; name: string; badge: string | null; sub: string | null }> = [];
      for (const record of visibleRecords) {
        const component = model.byId.get(record.id);
        const isProject = record.id === projectId;
        const score = importance.get(record.id) ?? 0;
        const focusedNode = record.id === selected || record.id === focused || record.id === hovered;
        if (!focusedNode && !shouldLabel({
          importance: isProject ? 1 : score,
          severity: component?.severity ?? null,
          kev: (component?.kevCount ?? 0) > 0,
          vulnCount: component?.vulnCount ?? 0,
          direct: component?.direct ?? false,
          isProject,
        }, band)) continue;
        const projected = record.position.clone().project(camera);
        if (projected.z < -1 || projected.z > 1) continue;
        const x = (projected.x * 0.5 + 0.5) * width;
        const y = (-projected.y * 0.5 + 0.5) * height;
        if (x < -40 || x > width + 40 || y < -30 || y > height + 30) continue;
        const name = isProject ? model.project?.name ?? record.id : component?.name ?? record.id;
        const badge = component ? badgeText(component.vulnCount, component.maxScore) : null;
        const sub = component && shouldShowCveIds(band, focusedNode) ? cveSubLine(component.advisories.map((advisory) => advisory.id)) : null;
        const font = focusedNode ? "600 11px sans-serif" : "500 10px sans-serif";
        labelContext.font = font;
        const widthNeeded = labelContext.measureText(name).width + (badge ? labelContext.measureText(` ${badge}`).width : 0) + 8;
        // Anchor past the projected sphere edge, not a fixed offset from the
        // centre: at high zoom a fixed offset leaves the first characters
        // hidden behind the sphere.
        const labelX = x + labelAnchorOffset(record.radius, record.position.distanceTo(camera.position), height, camera.fov);
        candidates.push({ id: record.id, record, name, badge, sub, rect: { x0: labelX, y0: y - 12, x1: labelX + widthNeeded, y1: y + (sub ? 17 : 4) } });
      }
      candidates.sort((a, b) => {
        const af = a.record.id === selected || a.record.id === focused || a.record.id === hovered ? 0 : 1;
        const bf = b.record.id === selected || b.record.id === focused || b.record.id === hovered ? 0 : 1;
        if (af !== bf) return af - bf;
        const ap = a.record.id === projectId ? 0 : 1;
        const bp = b.record.id === projectId ? 0 : 1;
        if (ap !== bp) return ap - bp;
        const ai = importance.get(a.record.id) ?? 0;
        const bi = importance.get(b.record.id) ?? 0;
        return bi - ai || a.record.id.localeCompare(b.record.id);
      });
      const placed = placeLabels(candidates, { w: width, h: height }, 3);
      for (const candidate of candidates) {
        if (!placed.has(candidate.id)) continue;
        const projected = candidate.record.position.clone().project(camera);
        const x = (projected.x * 0.5 + 0.5) * width;
        const y = (-projected.y * 0.5 + 0.5) * height;
        const focusedNode = candidate.record.id === selected || candidate.record.id === focused || candidate.record.id === hovered;
        labelContext.font = focusedNode ? "600 11px sans-serif" : "500 10px sans-serif";
        labelContext.fillStyle = focusedNode ? colors.amber : colors.ink2;
        const labelX = x + labelAnchorOffset(candidate.record.radius, candidate.record.position.distanceTo(camera.position), height, camera.fov);
        labelContext.fillText(candidate.name, labelX, y - 3);
        if (candidate.badge) {
          const nameWidth = labelContext.measureText(candidate.name).width;
          labelContext.fillStyle = colors.red;
          labelContext.fillText(candidate.badge, labelX + nameWidth + 4, y - 3);
        }
        if (candidate.sub) {
          labelContext.fillStyle = colors.ink3;
          labelContext.font = "400 9px monospace";
          labelContext.fillText(candidate.sub, labelX, y + 10);
        }
      }
      labelsDirty = false;
    };

    const update = () => {
      const { visible, importance } = latestRef.current;
      const visibleIds = visibleSceneNodeIds(allRecords.keys(), visible, projectId);
      visibleRecords = [...allRecords.values()].filter((record) => visibleIds.has(record.id));
      nodeMesh.count = visibleRecords.length;
      visibleRecords.forEach((record, index) => {
        record.instanceIndex = index;
        const component = model.byId.get(record.id);
        record.radius = record.id === projectId ? sizeForImportance(1, true) : sizeForImportance(importance.get(record.id) ?? 0);
        if (component) record.baseColor.set(fillFor(component, colors));
        writeNodeMatrix(record);
        nodeMesh.setColorAt(index, colorFor(record));
      });
      nodeMesh.instanceMatrix.needsUpdate = true;
      if (nodeMesh.instanceColor) nodeMesh.instanceColor.needsUpdate = true;
      nodeMesh.computeBoundingSphere();
      updateEdges();
      updateLabels();
    };

    const updateZoom = () => {
      const distance = camera.position.distanceTo(controls.target);
      callbacksRef.current.onZoomChange(Math.round((fitDistance / Math.max(1, distance)) * 100));
    };

    const fit = (animate = true) => {
      if (!visibleRecords.length) return;
      // Fit the projected 2D footprint (width AND height, spheres included),
      // not the raw 3D box: z-depth the camera cannot see must not push the
      // graph small into the centre of a wide stage.
      const fitted = computeProjectedFit(
        visibleRecords.map((record) => ({ position: record.position, radius: record.radius })),
        camera,
        { w: stage.clientWidth || 1, h: stage.clientHeight || 560 },
        undefined,
        controls.target,
      );
      if (!fitted) return;
      const { distance, direction, target, shift } = fitted;
      fitDistance = distance;
      // Large graphs must be able to fit and then zoom out below 100%. A fixed
      // maxDistance would clamp all three operations at the initial fit distance.
      controls.maxDistance = Math.max(2500, distance * 4);
      camera.far = Math.max(5000, controls.maxDistance * 1.5);
      camera.updateProjectionMatrix();
      const destination = target.clone().addScaledVector(direction, distance).add(shift);
      if (animate) {
        transition = { fromPosition: camera.position.clone(), toPosition: destination, fromTarget: controls.target.clone(), toTarget: target, started: performance.now(), duration: 220 };
      } else {
        transition = null;
        camera.position.copy(destination);
        controls.target.copy(target);
        controls.update();
      }
      updateZoom();
    };

    const zoomBy = (factor: number) => {
      // A manual zoom wins over an in-flight fit animation. Otherwise the next
      // animation frame restores the old camera position and the button appears
      // to do nothing, especially in the native WebView.
      transition = null;
      const offset = camera.position.clone().sub(controls.target);
      const distance = THREE.MathUtils.clamp(offset.length() / Math.max(0.01, factor), controls.minDistance, controls.maxDistance);
      camera.position.copy(controls.target).add(offset.normalize().multiplyScalar(distance));
      controls.update();
      updateZoom();
    };

    const centerOn = (id: string | null) => {
      if (!id) return;
      transition = null;
      const record = allRecords.get(id);
      if (!record || !visibleRecords.includes(record)) return;
      controls.target.copy(record.position);
      controls.update();
    };

    apiRef.current = { update, fit, zoomBy, centerOn };

    const onControlsChange = () => {
      updateZoom();
      labelsDirty = true;
    };
    controls.addEventListener("change", onControlsChange);

    const onPointerDown = (event: PointerEvent) => {
      if (event.button !== 0) return;
      // Rotating, panning or dragging a node is also a manual camera/graph
      // interaction and must not be overwritten by a pending fit transition.
      transition = null;
      activePointers.add(event.pointerId);
      suppressClick = false;
      pointerStart = { x: event.clientX, y: event.clientY, id: event.pointerId };
      if (activePointers.size > 1) {
        drag = null;
        controls.enabled = true;
        return;
      }
      const picked = pickNode(event);
      if (!picked) return;
      const normal = camera.getWorldDirection(new THREE.Vector3()).normalize();
      const plane = new THREE.Plane().setFromNormalAndCoplanarPoint(normal, picked.record.position);
      setPointerFromEvent(event);
      const intersection = new THREE.Vector3();
      if (!raycaster.ray.intersectPlane(plane, intersection)) return;
      drag = {
        id: picked.record.id,
        pointerId: event.pointerId,
        plane,
        offset: dragOffset3d(picked.record.position, intersection),
        start: { x: event.clientX, y: event.clientY },
        moved: false,
      };
      controls.enabled = false;
      renderer.domElement.setPointerCapture(event.pointerId);
      event.preventDefault();
      event.stopImmediatePropagation();
    };

    const onPointerMove = (event: PointerEvent) => {
      if (drag && event.pointerId === drag.pointerId) {
        event.preventDefault();
        event.stopImmediatePropagation();
        if (!drag.moved && dragThresholdExceeded(drag.start, event, DRAG_THRESHOLD)) drag.moved = true;
        if (!drag.moved) return;
        setPointerFromEvent(event);
        const intersection = new THREE.Vector3();
        if (!raycaster.ray.intersectPlane(drag.plane, intersection)) return;
        const record = allRecords.get(drag.id);
        if (!record) return;
        const next = positionOnPlane3d(intersection, drag.offset);
        record.position.set(next.x, next.y, next.z);
        writeNodeMatrix(record);
        nodeMesh.instanceMatrix.needsUpdate = true;
        updateEdges();
        updateLabels();
        return;
      }
      if (pointerStart?.id === event.pointerId && dragThresholdExceeded(pointerStart, event, DRAG_THRESHOLD)) {
        suppressClick = true;
      }
      if (activePointers.size > 1 || pointerStart) return;
      const picked = pickNode(event);
      const rect = renderer.domElement.getBoundingClientRect();
      callbacksRef.current.onHover(picked?.record.id ?? null, { x: event.clientX - rect.left, y: event.clientY - rect.top });
    };

    const onPointerUp = (event: PointerEvent) => {
      activePointers.delete(event.pointerId);
      if (drag && event.pointerId === drag.pointerId) {
        if (drag.moved) suppressClick = true;
        drag = null;
        controls.enabled = true;
        if (renderer.domElement.hasPointerCapture(event.pointerId)) renderer.domElement.releasePointerCapture(event.pointerId);
        event.preventDefault();
        event.stopImmediatePropagation();
      }
      pointerStart = null;
    };

    const onClick = (event: MouseEvent) => {
      if (suppressClick) return;
      const picked = pickNode(event);
      callbacksRef.current.onSelect(picked?.record.id ?? null);
    };
    const onDoubleClick = (event: MouseEvent) => {
      if (suppressClick) return;
      const picked = pickNode(event);
      if (picked) callbacksRef.current.onOpen(picked.record.id);
    };
    const onPointerLeave = () => {
      if (!drag) callbacksRef.current.onHover(null, null);
    };
    const onWheel = () => {
      // OrbitControls handles the wheel zoom; cancel our fit transition first
      // so wheel-out remains effective during and after the initial fit.
      transition = null;
    };

    const onContextLost = (event: Event) => {
      event.preventDefault();
      callbacksRef.current.onError("WebGL context lost");
      callbacksRef.current.onReady(false);
    };

    renderer.domElement.addEventListener("webglcontextlost", onContextLost);
    renderer.domElement.addEventListener("pointerdown", onPointerDown, { capture: true });
    renderer.domElement.addEventListener("pointermove", onPointerMove, { capture: true });
    renderer.domElement.addEventListener("pointerup", onPointerUp, { capture: true });
    renderer.domElement.addEventListener("pointercancel", onPointerUp, { capture: true });
    renderer.domElement.addEventListener("pointerleave", onPointerLeave);
    renderer.domElement.addEventListener("wheel", onWheel, { capture: true, passive: true });
    renderer.domElement.addEventListener("click", onClick);
    renderer.domElement.addEventListener("dblclick", onDoubleClick);

    const resize = () => {
      const width = stage.clientWidth || 1;
      const height = stage.clientHeight || 560;
      renderer.setSize(width, height, false);
      camera.aspect = width / Math.max(1, height);
      camera.updateProjectionMatrix();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      labelCanvas.width = Math.round(width * dpr);
      labelCanvas.height = Math.round(height * dpr);
      labelCanvas.style.width = `${width}px`;
      labelCanvas.style.height = `${height}px`;
      updateLabels();
    };
    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(resize);
      resizeObserver.observe(stage);
    } else {
      window.addEventListener("resize", resize);
    }
    resize();
    update();
    fit(false);
    updateZoom();
    callbacksRef.current.onReady(true);

    const animate = (time: number) => {
      if (disposed) return;
      frame = requestAnimationFrame(animate);
      if (transition) {
        const progress = Math.min(1, (time - transition.started) / transition.duration);
        const eased = 1 - Math.pow(1 - progress, 3);
        camera.position.lerpVectors(transition.fromPosition, transition.toPosition, eased);
        controls.target.lerpVectors(transition.fromTarget, transition.toTarget, eased);
        if (progress >= 1) transition = null;
      }
      controls.update();
      renderer.render(scene, camera);
      if (labelsDirty && time - lastLabelUpdate >= 40) {
        updateLabels();
        lastLabelUpdate = time;
      }
    };
    frame = requestAnimationFrame(animate);

    return () => {
      disposed = true;
      cancelAnimationFrame(frame);
      resizeObserver?.disconnect();
      window.removeEventListener("resize", resize);
      renderer.domElement.removeEventListener("webglcontextlost", onContextLost);
      controls.removeEventListener("change", onControlsChange);
      renderer.domElement.removeEventListener("pointerdown", onPointerDown, { capture: true });
      renderer.domElement.removeEventListener("pointermove", onPointerMove, { capture: true });
      renderer.domElement.removeEventListener("pointerup", onPointerUp, { capture: true });
      renderer.domElement.removeEventListener("pointercancel", onPointerUp, { capture: true });
      renderer.domElement.removeEventListener("pointerleave", onPointerLeave);
      renderer.domElement.removeEventListener("wheel", onWheel, { capture: true });
      renderer.domElement.removeEventListener("click", onClick);
      renderer.domElement.removeEventListener("dblclick", onDoubleClick);
      controls.dispose();
      nodeGeometry.dispose();
      nodeMaterial.dispose();
      edgeGeometry.dispose();
      edgeMaterial.dispose();
      renderer.dispose();
      renderer.domElement.remove();
      labelCanvas.remove();
      apiRef.current = null;
      callbacksRef.current.onReady(false);
      void themeTick;
    };
    // The scene is rebuilt only for graph/model/layout/theme changes. Visibility
    // and selection updates are applied by the separate effect below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph, model, layout, themeTick]);

  useEffect(() => {
    apiRef.current?.update();
  }, [props.visible, props.selected, props.focused, props.hovered, props.highlighted, props.importance]);

  return <div ref={stageRef} className="graph3d-stage" aria-hidden="true" />;
});

Graph3D.displayName = "Graph3D";
