/**
 * Dependency graph — sigma.js (WebGL) + graphology.
 *
 * Sprint-1 architecture:
 *  - CVEs/GHSAs are NOT layout nodes: advisories are an overlay on the
 *    component they affect (badge "n·s" + sub line with canonical ids).
 *  - Deterministic ForceAtlas2 layout (fixed seeding, gravity against outliers).
 *  - "Fit" targets the dense cluster bounds (percentiles), not outliers.
 *  - Labels are drawn on a dedicated canvas layer by pure collision/LOD logic
 *    (src/lib/graph/labels.ts) — guaranteed non-overlapping, priority-ordered,
 *    with halo for contrast on dark surfaces.
 *  - Overview first: default "Affected only" view, faceted filter chips, ego
 *    expansion (+1/+2 hops) per selected node, full state in the URL.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Graph from "graphology";
import Sigma from "sigma";
import { NodeBorderProgram } from "@sigma/node-border";
import { Maximize2, Minus, Plus, RotateCcw } from "lucide-react";
import { navigate, useQueryState } from "../lib/router";
import type { Graph as ApiGraph } from "../lib/types";
import { useI18n } from "../lib/i18n";
import { Button, Chip, Empty, Segmented, Skeleton } from "../components/ui";
import { buildGraphModel, ecoColor, severityRank, type ComponentNode, type GraphModel } from "../lib/graph/model";
import { importanceScore, sizeForImportance } from "../lib/graph/importance";
import { badgeText, cveSubLine, lodBand, placeLabels, shouldLabel, shouldShowCveIds, type LabelCandidate, type LodBand } from "../lib/graph/labels";
import { denseBounds, deterministicLayout } from "../lib/graph/layout";
import { DEFAULT_FILTERS, egoSet, filtersToQuery, hasActiveFilters, parseFilters, visibleComponents, type GraphFilterState } from "../lib/graph/filters";
import { fillFor, resolveGraphColors, severityColor, withAlpha, type GraphColors } from "../lib/graph/colors";
import { buildKeyboardNavIndex, navStep, type KeyboardNavIndex, type NavDirection } from "../lib/graph/keyboardNav";

/** Numbers shared with the rest of the project page (same source of truth). */
export interface GraphStats {
  components: number;
  direct: number;
  affected: number;
  outdated: number;
  openFindings: number;
}

/** Arrow-key semantics for the graph's keyboard layer (roving tabindex). */
const NAV_KEYS: Record<string, NavDirection> = { ArrowRight: "next", ArrowLeft: "prev", ArrowDown: "down", ArrowUp: "up", Home: "first", End: "last" };

/** DOM id of the sr-only focus button for a graph node (see keyboardNav.ts). */
function nodeButtonId(id: string): string {
  return `gv-node-${id}`;
}

function useThemeTick(): number {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const el = document.documentElement;
    const obs = new MutationObserver(() => setTick((t) => t + 1));
    obs.observe(el, { attributes: true, attributeFilter: ["data-theme"] });
    return () => obs.disconnect();
  }, []);
  return tick;
}

export function GraphView({ graph, projectId, stats }: { graph: ApiGraph | null; projectId: string; stats?: GraphStats }) {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const themeTick = useThemeTick();

  // Stable query patcher: sigma's effect and event handlers must not re-bind
  // when the URL changes (setQ identity follows the route).
  const setQRef = useRef(setQ);
  setQRef.current = setQ;
  const patchQuery = useCallback((patch: Record<string, string | undefined>) => setQRef.current(patch), []);

  // ── URL state: filters + selection + ego radius ────────────────────────────
  const filters = useMemo(() => parseFilters(q), [q]);
  const selected = q.gsel ?? null;
  const hop = q.ghop === "1" ? 1 : q.ghop === "2" ? 2 : 0;
  const setFilters = useCallback(
    (patch: Partial<GraphFilterState>) => {
      const next = { ...filters, ...patch };
      if (next.severities.length === 4) next.severities = []; // all four = no restriction
      patchQuery(filtersToQuery(next));
    },
    [filters, patchQuery],
  );
  const resetFilters = useCallback(
    () => patchQuery({ gv: undefined, gsev: undefined, gkev: undefined, gfix: undefined, gout: undefined, gdep: undefined, geco: undefined }),
    [patchQuery],
  );

  // ── Model (CVE overlay, adjacency, importance) ─────────────────────────────
  const model = useMemo(() => (graph ? buildGraphModel(graph) : null), [graph]);
  const importance = useMemo(() => {
    const m = new Map<string, number>();
    if (model) {
      if (model.project) m.set(model.project.id, 1);
      for (const c of model.components) {
        m.set(
          c.id,
          importanceScore({
            severity: c.severity,
            kev: c.kevCount > 0,
            direct: c.direct,
            outdated: c.outdated,
            degree: c.degree,
            vulnCount: c.vulnCount,
            fixAvailable: c.advisories.some((a) => a.fixAvailable),
          }),
        );
      }
    }
    return m;
  }, [model]);

  const visible = useMemo(() => {
    if (!model) return new Set<string>();
    return visibleComponents(model, filters, {
      ego: selected && hop > 0 && model.byId.has(selected) ? { id: selected, hops: hop } : undefined,
    });
  }, [model, filters, selected, hop]);

  // Keyboard layer (P3.25): deterministic focus order + hierarchy over the
  // *visible* nodes only — hidden nodes are never focusable (parity with mouse).
  const nav = useMemo<KeyboardNavIndex | null>(() => {
    if (!model) return null;
    return buildKeyboardNavIndex({
      projectId: model.project?.id ?? null,
      nodes: model.components.map((c) => ({ id: c.id, name: c.name })),
      edges: model.edges,
      visible,
    });
  }, [model, visible]);

  const sevCounts = useMemo(() => {
    const m: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const c of model?.components ?? []) if (c.vulnCount > 0 && c.severity) m[c.severity] = (m[c.severity] ?? 0) + 1;
    return m;
  }, [model]);
  const kevCount = (model?.components ?? []).filter((c) => c.kevCount > 0).length;
  const fixCount = (model?.components ?? []).filter((c) => c.advisories.some((a) => a.fixAvailable)).length;
  const outdatedCount = (model?.components ?? []).filter((c) => c.outdated).length;
  const affectedCount = stats?.affected ?? (model?.components ?? []).filter((c) => c.vulnCount > 0).length;

  // ── Graphology graph (data + deterministic layout) ─────────────────────────
  const gGraph = useMemo(() => {
    if (!model) return null;
    const g = new Graph({ multi: true, type: "directed" });
    if (model.project) {
      g.addNode(model.project.id, { kind: "project", size: sizeForImportance(1, true), label: model.project.name });
    }
    for (const c of model.components) {
      g.addNode(c.id, { kind: "component", size: sizeForImportance(importance.get(c.id) ?? 0) });
    }
    for (const e of model.edges) {
      if (!g.hasNode(e.source) || !g.hasNode(e.target)) continue;
      const key = `${e.kind}:${e.source}:${e.target}`;
      if (g.hasEdge(key)) continue;
      g.addEdgeWithKey(key, e.source, e.target, { kind: e.kind });
    }
    deterministicLayout(g);
    return g;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [model]);

  // ── Refs the reducers/label layer read (kept out of React state) ───────────
  const wrapRef = useRef<HTMLDivElement>(null);
  const sigmaRef = useRef<Sigma | null>(null);
  const visibleRef = useRef<Set<string>>(visible);
  const selectedRef = useRef<string | null>(selected);
  const hoveredRef = useRef<string | null>(null);
  const bandRef = useRef<LodBand>("near");
  const zoomRef = useRef(1);
  const modelRef = useRef<GraphModel | null>(model);
  const importanceRef = useRef(importance);
  const hiliteRef = useRef<Set<string> | null>(null);
  const mouseRef = useRef<{ x: number; y: number } | null>(null);
  const focusRef = useRef<string | null>(null);
  const drawLabelsRef = useRef<(() => void) | null>(null);
  const refitCanvasRef = useRef<(() => void) | null>(null);
  const [zoomPct, setZoomPct] = useState(100);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  // Roving-tabindex anchor of the sr-only keyboard layer (sr-only buttons per node).
  const [focusId, setFocusId] = useState<string | null>(null);

  visibleRef.current = visible;
  selectedRef.current = selected;
  modelRef.current = model;
  importanceRef.current = importance;
  focusRef.current = focusId;

  const hiliteFor = useCallback((id: string | null): Set<string> | null => {
    const m = modelRef.current;
    if (!m || !id) return null;
    const set = new Set<string>([id]);
    if (m.project && id === m.project.id) {
      for (const e of m.edges) if (e.kind === "direct") set.add(e.target);
      return set;
    }
    for (const nb of m.adjacency.get(id) ?? []) set.add(nb);
    return set;
  }, []);

  // ── Container resize ───────────────────────────────────────────────────────
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => {
      refitCanvasRef.current?.();
      sigmaRef.current?.resize();
      drawLabelsRef.current?.();
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // ── Sigma lifecycle ────────────────────────────────────────────────────────
  useEffect(() => {
    const el = wrapRef.current;
    if (!el || !gGraph || !model) return;
    const colors = resolveGraphColors();
    const projectIdKey = model.project?.id ?? "__none__";

    const reduceNode = (key: string) => {
      const vis = visibleRef.current;
      if (key === projectIdKey) {
        return { hidden: vis.size === 0, type: "circle", color: colors.ink, size: sizeForImportance(1, true), zIndex: 4, forceLabel: false };
      }
      const c = model.byId.get(key);
      if (!c) return { hidden: true };
      const focused = selectedRef.current === key || hoveredRef.current === key;
      const score = importanceRef.current.get(key) ?? 0;
      const fill = fillFor(c, colors);
      const dim = hiliteRef.current ? !hiliteRef.current.has(key) : false;
      return {
        hidden: !vis.has(key),
        type: "border",
        color: dim ? withAlpha(fill, 0.25) : fill,
        borderColor: dim ? withAlpha(ecoColor(c.ecosystem), 0.25) : ecoColor(c.ecosystem),
        size: sizeForImportance(score),
        zIndex: focused ? 4 : c.vulnCount > 0 ? 2 : 1,
        forceLabel: focused,
        highlighted: focused,
      };
    };
    const reduceEdge = (key: string) => {
      const [s, tgt] = gGraph.extremities(key);
      const vis = visibleRef.current;
      const endpointsVisible = (s === projectIdKey || vis.has(s)) && (tgt === projectIdKey || vis.has(tgt));
      const kind = gGraph.getEdgeAttribute(key, "kind") as string;
      const dim = hiliteRef.current ? !(hiliteRef.current.has(s) && hiliteRef.current.has(tgt)) : false;
      const base = kind === "direct" ? withAlpha(colors.ink4, 0.55) : withAlpha(colors.ink4, 0.3);
      return {
        hidden: !endpointsVisible,
        color: dim ? withAlpha(colors.ink4, 0.07) : base,
        size: kind === "direct" ? 1.2 : 0.8,
        zIndex: dim ? 0 : 1,
      };
    };

    const sigma = new Sigma(gGraph, el, {
      allowInvalidContainer: true,
      nodeProgramClasses: { border: NodeBorderProgram },
      defaultNodeType: "circle",
      renderLabels: false, // labels come from our collision-checked layer
      renderEdgeLabels: false,
      hideEdgesOnMove: true,
      itemSizesReference: "positions",
      minCameraRatio: 0.06,
      maxCameraRatio: 25,
      doubleClickZoomingDuration: 0, // double-click opens the node instead
      zIndex: true,
      nodeReducer: reduceNode,
      edgeReducer: reduceEdge,
    });
    sigmaRef.current = sigma;

    // Dedicated label canvas (pointer-events: none — picking stays with sigma).
    const canvas = document.createElement("canvas");
    canvas.className = "gv-labels";
    el.appendChild(canvas);

    const fitCanvas = () => {
      const dpr = window.devicePixelRatio || 1;
      const w = el.clientWidth || 1;
      const h = el.clientHeight || 560;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
    };
    fitCanvas();
    refitCanvasRef.current = fitCanvas;
    // The canvases are visual-only for assistive tech; semantics live in the
    // sr-only button layer below (sigma's WebGL stage has no per-node DOM).
    for (const cv of Array.from(el.querySelectorAll("canvas"))) cv.setAttribute("aria-hidden", "true");

    // Camera: zoom % display + LOD band + label redraw (debounced while moving).
    let movingTimer: number | undefined;
    const camera = sigma.getCamera();
    const onCamera = (state: { ratio: number }) => {
      const zoom = 1 / Math.max(state.ratio, 1e-6);
      zoomRef.current = zoom;
      setZoomPct((prev) => {
        const next = Math.round(zoom * 100);
        return next === prev ? prev : next;
      });
      const band = lodBand(zoom);
      const bandChanged = band !== bandRef.current;
      bandRef.current = band;
      // While moving: clear labels, redraw shortly after the movement settles.
      const ctx = canvas.getContext("2d");
      if (ctx) ctx.clearRect(0, 0, canvas.width, canvas.height);
      if (movingTimer) window.clearTimeout(movingTimer);
      movingTimer = window.setTimeout(() => {
        movingTimer = undefined;
        drawLabelsRef.current?.();
        if (bandChanged) sigma.refresh();
      }, 110);
      setHoverId(null);
    };
    const offCamera = () => camera.off("updated", onCamera);

    // Pointer tracking for the tooltip.
    const onMove = (e: MouseEvent) => {
      const rect = el.getBoundingClientRect();
      mouseRef.current = { x: e.clientX - rect.left, y: e.clientY - rect.top };
    };
    const onLeave = () => {
      mouseRef.current = null;
    };
    el.addEventListener("mousemove", onMove);
    el.addEventListener("mouseleave", onLeave);

    // Label layer draws after every render, unless the camera is moving.
    const drawLabels = () => {
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      const w = el.clientWidth || 1;
      const h = el.clientHeight || 560;
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const m = modelRef.current;
      if (!m || movingTimer !== undefined) return;
      drawLabelLayer(
        ctx,
        sigma,
        {
          band: bandRef.current,
          selected: selectedRef.current,
          hovered: hoveredRef.current,
          focus: focusRef.current,
          importance: importanceRef.current,
          visible: visibleRef.current,
          model: m,
        },
        { w, h, colors },
      );
    };
    drawLabelsRef.current = drawLabels;
    const onAfterRender = () => {
      if (movingTimer === undefined) drawLabels();
    };
    sigma.on("afterRender", onAfterRender);

    // Interactions: click selects, double-click opens, hover highlights.
    sigma.on("enterNode", ({ node }) => {
      hoveredRef.current = node;
      hiliteRef.current = hiliteFor(node);
      setHoverId(node);
      sigma.refresh();
    });
    sigma.on("leaveNode", () => {
      // Keyboard focus (focusRef) keeps the highlight when the pointer leaves —
      // for mouse-only users focusRef is null, so behavior is unchanged.
      const keep = focusRef.current ?? selectedRef.current;
      hoveredRef.current = focusRef.current;
      hiliteRef.current = keep ? hiliteFor(keep) : null;
      setHoverId(null);
      sigma.refresh();
    });
    sigma.on("clickNode", ({ node }) => {
      if (selectedRef.current === node) patchQuery({ gsel: undefined, ghop: undefined });
      else patchQuery({ gsel: node, ghop: undefined });
    });
    sigma.on("clickStage", () => {
      if (selectedRef.current) patchQuery({ gsel: undefined, ghop: undefined });
    });
    sigma.on("doubleClickNode", ({ node }) => {
      if (node === projectIdKey) navigate(`/assets/${projectId}`);
      else if (node.startsWith("comp:")) navigate(`/assets/${projectId}/components/${node.slice(5)}`);
    });

    setReady(true);
    return () => {
      setReady(false);
      offCamera();
      if (movingTimer) window.clearTimeout(movingTimer);
      sigma.kill();
      canvas.remove();
      sigmaRef.current = null;
      drawLabelsRef.current = null;
      refitCanvasRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gGraph, themeTick, projectId, hiliteFor, patchQuery]);

  // Keep reducer inputs + highlight in sync with selection changes.
  useEffect(() => {
    hiliteRef.current = selected ? hiliteFor(selected) : null;
    sigmaRef.current?.refresh();
  }, [selected, hiliteFor]);

  // ── Fit: dense-cluster bounds of the *visible* graph ───────────────────────
  const fit = useCallback(
    (animate = true) => {
      const sigma = sigmaRef.current;
      const g = gGraph;
      const m = modelRef.current;
      if (!sigma || !g || !m) return;
      const pos: Record<string, { x: number; y: number }> = {};
      const projId = m.project?.id;
      if (projId && g.hasNode(projId)) {
        pos[projId] = { x: g.getNodeAttribute(projId, "x"), y: g.getNodeAttribute(projId, "y") };
      }
      for (const key of visibleRef.current) {
        if (!g.hasNode(key)) continue;
        pos[key] = { x: g.getNodeAttribute(key, "x"), y: g.getNodeAttribute(key, "y") };
      }
      if (Object.keys(pos).length < 2) return;
      const b = denseBounds(pos, { padding: 1.12 });
      // Replicate sigma's createNormalizationFunction (graph extent → [0,1]²,
      // aspect-preserving) so the dense bounds can be targeted in camera space.
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      g.forEachNode((key) => {
        const x = g.getNodeAttribute(key, "x") as number;
        const y = g.getNodeAttribute(key, "y") as number;
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      });
      const normRatio = Math.max(maxX - minX, maxY - minY) || 1;
      const dX = (maxX + minX) / 2;
      const dY = (maxY + minY) / 2;
      const norm = (p: { x: number; y: number }) => ({ x: 0.5 + (p.x - dX) / normRatio, y: 0.5 + (p.y - dY) / normRatio });
      const c0 = norm({ x: b.x[0], y: b.y[0] });
      const c1 = norm({ x: b.x[1], y: b.y[1] });
      const bx0 = Math.min(c0.x, c1.x);
      const bx1 = Math.max(c0.x, c1.x);
      const by0 = Math.min(c0.y, c1.y);
      const by1 = Math.max(c0.y, c1.y);
      const { width, height } = sigma.getDimensions();
      const pad = sigma.getStagePadding();
      const smallest = Math.max(1, Math.min(width, height) - 2 * pad);
      const availW = Math.max(1, width - 2 * pad);
      const availH = Math.max(1, height - 2 * pad);
      const gd = sigma.getGraphDimensions();
      const vr = height / Math.max(1, width);
      const gr = gd.height / Math.max(1e-9, gd.width);
      const corr = (vr < 1 && gr > 1) || (vr > 1 && gr < 1) ? 1 : Math.min(Math.max(gr, 1 / gr), Math.max(1 / vr, vr));
      const bw = Math.max(1e-6, bx1 - bx0);
      const bh = Math.max(1e-6, by1 - by0);
      const ratio = Math.min(25, Math.max(0.06, Math.max((smallest * corr * bw) / availW, (smallest * corr * bh) / availH)));
      void sigma.getCamera().animate({ x: (bx0 + bx1) / 2, y: (by0 + by1) / 2, ratio }, { duration: animate ? 240 : 0 });
    },
    [gGraph],
  );

  // ── Keyboard focus: visuals + camera framing (P3.25) ───────────────────────
  // Keyboard focus mirrors the hover visual language (forced label, neighbor
  // highlight) plus a solid focus ring drawn on the label layer — and pans the
  // camera so the focused node stays in view.
  const centerOn = useCallback(
    (id: string | null) => {
      const sigma = sigmaRef.current;
      const g = gGraph;
      if (!sigma || !g || !id || !g.hasNode(id)) return;
      const { width, height } = sigma.getDimensions();
      const x = g.getNodeAttribute(id, "x") as number;
      const y = g.getNodeAttribute(id, "y") as number;
      const vp = sigma.graphToViewport({ x, y });
      const m = 80;
      if (vp.x >= m && vp.x <= width - m && vp.y >= m && vp.y <= height - m) return;
      const p = graphNormalizer(g)({ x, y });
      void sigma.getCamera().animate({ x: p.x, y: p.y }, { duration: 160 });
    },
    [gGraph],
  );
  useEffect(() => {
    hoveredRef.current = focusId;
    hiliteRef.current = focusId ? hiliteFor(focusId) : selectedRef.current ? hiliteFor(selectedRef.current) : null;
    sigmaRef.current?.refresh();
    drawLabelsRef.current?.();
    centerOn(focusId);
  }, [focusId, hiliteFor, centerOn]);

  // Drop the roving anchor when its node leaves the visible set (filters/ego).
  useEffect(() => {
    if (focusId && (!nav || !nav.rank.has(focusId))) setFocusId(null);
  }, [nav, focusId]);

  // Refit whenever the visible set changes (progressive disclosure stays framed).
  const fitKey = `${filters.view}|${filters.severities.join(",")}|${filters.kev}|${filters.fix}|${filters.outdated}|${filters.dep}|${filters.ecos.join(",")}|${selected}|${hop}|${ready}`;
  useEffect(() => {
    if (ready) fit(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fitKey]);

  const zoomBy = (factor: number) => {
    const sigma = sigmaRef.current;
    if (!sigma) return;
    const cam = sigma.getCamera();
    if (factor > 1) void cam.animatedZoom({ factor, duration: 160 });
    else void cam.animatedUnzoom({ factor: 1 / factor, duration: 160 });
  };

  // ── Render ─────────────────────────────────────────────────────────────────
  if (!graph) {
    return (
      <div className="graph-wrap" style={{ height: 560 }}>
        <div className="loading-page">
          <Skeleton h={20} w="30%" />
          <Skeleton h={300} />
        </div>
      </div>
    );
  }
  if (!model || model.components.length === 0) {
    return (
      <div className="paper">
        <Empty title={t("gv.noDataTitle")}>{t("gv.noDataBody")}</Empty>
      </div>
    );
  }

  const comps = model.components;
  const nTotal = stats?.components ?? comps.length;
  const nDirect = stats?.direct ?? comps.filter((c) => c.direct).length;
  const nAdvisories = model.totalAdvisories;
  const selComponent = selected && selected.startsWith("comp:") ? model.byId.get(selected) : undefined;
  const selIsProject = !!model.project && selected === model.project.id;
  const mostExposed = comps
    .filter((c) => c.vulnCount > 0)
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.vulnCount - a.vulnCount || a.name.localeCompare(b.name))
    .slice(0, 4);

  return (
    <div>
      {/* Toolbar row 1: view + counts + zoom */}
      <div className="row gap-20 wrap" style={{ marginBottom: 8, fontSize: 12.5, color: "var(--ink-3)" }}>
        <Segmented
          value={filters.view}
          onChange={(v) => setFilters({ view: v })}
          options={[
            { value: "affected", label: t("gv.affectedOnly") },
            { value: "all", label: t("gv.everything") },
          ]}
        />
        <span>
          <b style={{ color: "var(--ink)" }}>{visible.size}</b> {t("gv.showingOf", { x: visible.size, y: nTotal })}
        </span>
        <span>
          <b style={{ color: "var(--ink)" }}>{nTotal}</b> {t("gv.componentsWord", { d: nDirect })}
        </span>
        <span>
          <b style={{ color: "var(--ink)" }}>{nAdvisories}</b> {t("gv.vulnsWord")}
        </span>
        <span>
          <b className="red">{affectedCount}</b> {t("gv.riskyWord")}
        </span>
        <span className="grow" />
        <span className="row gap-6">
          <Button size="xs" icon={<Minus />} onClick={() => zoomBy(0.8)} aria-label={t("gv.zoomOut")} />
          <span className="mono" style={{ width: 42, textAlign: "center" }}>{zoomPct}%</span>
          <Button size="xs" icon={<Plus />} onClick={() => zoomBy(1.25)} aria-label={t("gv.zoomIn")} />
          <Button size="xs" icon={<Maximize2 />} onClick={() => fit(true)}>{t("gv.fit")}</Button>
        </span>
      </div>

      {/* Toolbar row 2: faceted filter chips */}
      <div className="gv-filters" style={{ marginBottom: 10 }}>
        <span className="gv-flabel">{t("gv.sevFilter")}</span>
        {(["critical", "high", "medium", "low"] as const).map((s) => (
          <button
            key={s}
            className={`gv-chip sev-${s}${filters.severities.includes(s) ? " on" : ""}`}
            onClick={() => setFilters({ severities: filters.severities.includes(s) ? filters.severities.filter((x) => x !== s) : [...filters.severities, s] })}
            aria-pressed={filters.severities.includes(s)}
          >
            {t(`sev.${s}`)}
            <span className="n">{sevCounts[s]}</span>
          </button>
        ))}
        <button className={`gv-chip${filters.kev ? " on" : ""}`} onClick={() => setFilters({ kev: !filters.kev })} aria-pressed={filters.kev}>
          KEV<span className="n">{kevCount}</span>
        </button>
        <button className={`gv-chip${filters.fix ? " on" : ""}`} onClick={() => setFilters({ fix: !filters.fix })} aria-pressed={filters.fix}>
          {t("gv.fixFilter")}<span className="n">{fixCount}</span>
        </button>
        <button className={`gv-chip${filters.outdated ? " on" : ""}`} onClick={() => setFilters({ outdated: !filters.outdated })} aria-pressed={filters.outdated}>
          {t("gv.outdatedFilter")}<span className="n">{outdatedCount}</span>
        </button>
        <span className="divider-v" />
        <Segmented
          value={filters.dep}
          onChange={(v) => setFilters({ dep: v })}
          options={[
            { value: "all", label: t("gv.depthAll") },
            { value: "direct", label: t("gv.depthDirect") },
            { value: "transitive", label: t("gv.depthTransitive") },
          ]}
        />
        <select
          className="select sm"
          value={filters.ecos[0] ?? ""}
          onChange={(e) => setFilters({ ecos: e.target.value ? [e.target.value] : [] })}
          aria-label={t("gv.ecoFilter")}
        >
          <option value="">{t("gv.ecoAll")}</option>
          {(model?.ecoList ?? []).map(([eco, n]) => (
            <option key={eco} value={eco}>
              {eco} ({n})
            </option>
          ))}
        </select>
        {hasActiveFilters(filters) ? (
          <Button size="xs" variant="ghost" icon={<RotateCcw />} onClick={resetFilters}>
            {t("gv.resetFilters")}
          </Button>
        ) : null}
      </div>

      {/* Graph — for AT the semantics live in the sr-only keyboard layer below
          (P3.25); the WebGL stage itself is aria-hidden and stays mouse/touch-only. */}
      <div className="graph-wrap" ref={wrapRef} style={{ height: 560 }} role="group" aria-label={t("gv.svgAria")} aria-describedby="gv-kbd-hint">
        <p id="gv-kbd-hint" className="sr-only">{t("graph.kbdHint")}</p>
        {nav && nav.order.length
          ? nav.order.map((id) => {
              const proj = model.project;
              const isProject = !!proj && id === proj.id;
              const c = isProject ? null : model.byId.get(id);
              const base = isProject ? proj?.name ?? id : c ? `${c.name}${c.version ? ` ${c.version}` : ""}` : id;
              const n = c?.openFindings ?? 0;
              const label = isProject
                ? t("graph.projectNode", { name: base })
                : n > 0
                  ? t("graph.nodeWithFindings", { name: base, n })
                  : t("graph.nodeClean", { name: base });
              return (
                <button
                  key={id}
                  id={nodeButtonId(id)}
                  type="button"
                  className="sr-only"
                  tabIndex={(focusId ?? nav.order[0]) === id ? 0 : -1}
                  aria-label={label}
                  onFocus={() => setFocusId(id)}
                  onKeyDown={onNavKeyDown}
                  onClick={() => patchQuery({ gsel: selectedRef.current === id ? undefined : id, ghop: undefined })}
                />
              );
            })
          : null}
        {visible.size === 0 ? (
          <div className="gv-empty">
            <Empty title={t("gv.nothingVisible")} actions={<Button size="sm" icon={<RotateCcw />} onClick={resetFilters}>{t("gv.resetFilters")}</Button>}>
              {t("gv.resetToSeeMore")}
            </Empty>
          </div>
        ) : null}
        {hoverId ? <GraphTooltip model={model} id={hoverId} mouse={mouseRef} bounds={{ w: sizesW(), h: 560 }} /> : null}
        <div className="graph-legend">
          <span><i style={{ background: "var(--red)" }} />{t("gv.legendFill")}</span>
          <span><i style={{ background: "var(--amber)" }} />{t("gv.legendOutdated")}</span>
          <span><i className="gv-kev-dot" />{t("gv.legendKev")}</span>
          <span><svg width={12} height={12}><circle cx={6} cy={6} r={4} fill="none" stroke="var(--ink-3)" strokeWidth={2} /></svg>{t("gv.legendRing")}</span>
          <span><span className="mono">3·9.1</span> {t("gv.legendBadge")}</span>
        </div>
      </div>

      {/* Detail panel (selection) */}
      {selComponent ? (
        <SelectionPanel
          c={selComponent}
          projectId={projectId}
          hop={hop}
          neighbors={egoSet(model.adjacency, selComponent.id, hop).length}
          onHop={(h) => patchQuery({ ghop: h === 0 ? undefined : String(h) })}
          onClose={() => patchQuery({ gsel: undefined, ghop: undefined })}
        />
      ) : selIsProject && model.project ? (
        <div className="paper panel-pad" style={{ marginTop: 10 }}>
          <div className="row gap-10 wrap" style={{ alignItems: "center" }}>
            <b>{model.project.name}</b>
            <Chip outline>{t("gv.panelProject")}</Chip>
            <div className="grow" />
            {filters.view === "affected" ? <Button size="sm" onClick={() => setFilters({ view: "all" })}>{t("gv.everything")}</Button> : null}
          </div>
          <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
            {t("gv.componentsWord", { d: nDirect })} · {nAdvisories} {t("gv.vulnsWord")} · {affectedCount} {t("gv.riskyWord")}
          </div>
        </div>
      ) : null}

      <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
        {model.note || t("gv.edgesNote")} {t("gv.lodHint")} {t("gv.hint")}
      </div>
      <div className="row gap-8" style={{ marginTop: 10 }}>
        {mostExposed.length ? (
          <span className="muted" style={{ fontSize: 12.5 }}>
            {t("gv.mostExposed")}{" "}
            {mostExposed.map((n, i) => (
              <span key={n.id}>
                <button className="btn xs ghost" style={{ padding: "0 6px", height: 24, minHeight: 24 }} onClick={() => patchQuery({ gsel: n.id, ghop: undefined })}>
                  {n.name}
                </button>
                {i < mostExposed.length - 1 ? " · " : ""}
              </span>
            ))}
          </span>
        ) : null}
      </div>
    </div>
  );

  function sizesW(): number {
    return wrapRef.current?.clientWidth ?? 900;
  }

  /**
   * Keyboard layer (P3.25): ←/→ prev/next in the deterministic order (wraps),
   * ↑/↓ along the dependency hierarchy, Home/End, Esc closes the detail —
   * Enter/Space stay native button activation (= the mouse-click path).
   */
  function onNavKeyDown(e: React.KeyboardEvent) {
    if (!nav || nav.order.length === 0) return;
    if (e.key === "Escape") {
      if (selectedRef.current) {
        e.preventDefault();
        patchQuery({ gsel: undefined, ghop: undefined });
      }
      return;
    }
    const dir = NAV_KEYS[e.key];
    if (!dir) return;
    e.preventDefault();
    const target = navStep(nav, focusId, dir);
    if (target && target !== focusId) {
      setFocusId(target);
      document.getElementById(nodeButtonId(target))?.focus();
    }
  }
}

/* ── Label layer: collision-checked, LOD-aware, haloed ─────────────────────── */

interface DrawCtx {
  w: number;
  h: number;
  colors: GraphColors;
}

/** Everything the label layer needs from React state, passed explicitly. */
interface LayerState {
  band: LodBand;
  selected: string | null;
  hovered: string | null;
  /** Roving-tabindex anchor of the keyboard layer (solid focus ring). */
  focus: string | null;
  importance: Map<string, number>;
  visible: Set<string>;
  model: GraphModel;
}

function drawLabelLayer(ctx: CanvasRenderingContext2D, sigma: Sigma, layer: LayerState, env: DrawCtx) {
  const { colors, w: envW, h: envH } = env;
  const { band, selected, hovered, focus, importance, visible, model } = layer;
  const family = getComputedStyle(document.body).fontFamily || "Inter, sans-serif";
  const mono = getComputedStyle(document.documentElement).getPropertyValue("--font-mono").trim() || "ui-monospace, monospace";

  const mainFont = `600 10.5px ${family}`;
  const badgeFont = `600 9.5px ${mono}`;
  const subFont = `500 9.5px ${mono}`;
  const projectId = model.project?.id;

  interface Cand extends LabelCandidate {
    key: string;
    draw: () => void;
  }
  const cands: Cand[] = [];

  const consider = (key: string, c: ComponentNode | null, isProject: boolean) => {
    const g = sigma.getGraph();
    if (!g.hasNode(key)) return;
    const score = isProject ? 1.1 : importance.get(key) ?? 0;
    const focused = key === selected || key === hovered;
    if (!focused && !shouldLabel(
      isProject
        ? { importance: 1, severity: null, kev: false, vulnCount: 1, direct: true, isProject: true }
        : { importance: score, severity: c?.severity ?? null, kev: (c?.kevCount ?? 0) > 0, vulnCount: c?.vulnCount ?? 0, direct: c?.direct ?? false, isProject: false },
      band,
    )) return;

    const x = g.getNodeAttribute(key, "x");
    const y = g.getNodeAttribute(key, "y");
    const vp = sigma.graphToViewport({ x, y });
    const size = isProject ? sizeForImportance(1, true) : sizeForImportance(score);
    const r = sigma.scaleSize(size);
    if (vp.x < -40 || vp.x > envW + 40 || vp.y < -40 || vp.y > envH + 40) return;

    const name = isProject ? model.project?.name ?? "" : c!.name;
    const shown = name.length > 26 ? `${name.slice(0, 25)}…` : name;
    const showSub = !isProject && c!.vulnCount > 0 && shouldShowCveIds(band, focused);
    const sub = showSub ? cveSubLine(c!.advisories.map((a) => a.id)) : null;
    const badge = !isProject ? badgeText(c!.vulnCount, c!.maxScore) : null;

    ctx.font = mainFont;
    const nameW = ctx.measureText(shown).width;
    ctx.font = badgeFont;
    const badgeW = badge ? ctx.measureText(badge).width + 6 : 0;
    ctx.font = subFont;
    const subW = sub ? ctx.measureText(sub).width : 0;
    const wMax = Math.max(nameW + badgeW, subW);
    const lineH = 12;
    const rectH = (sub ? lineH * 2 : lineH) + 4;

    // Place right of the node; flip to the left when the label would overflow.
    const side = vp.x + r + 6 + wMax <= envW - 4 || vp.x - r - 6 - wMax < 4 ? 1 : -1;
    const x0 = side > 0 ? vp.x + r + 6 : vp.x - r - 6 - wMax;
    const y0 = vp.y - rectH / 2;
    const rect = { x0, y0, x1: x0 + wMax, y1: y0 + rectH };

    const sevColor = severityColor(c?.severity ?? null, colors);
    cands.push({
      id: key,
      rect,
      key,
      draw: () => {
        // Halo (paint-order equivalent) for contrast on every surface.
        ctx.textBaseline = "middle";
        ctx.lineJoin = "round";
        ctx.strokeStyle = colors.surface;
        ctx.lineWidth = 3.5;
        ctx.globalAlpha = focused ? 1 : 0.94;
        const baseY = vp.y - (sub ? 6 : 0);
        ctx.font = mainFont;
        ctx.strokeText(shown, x0, baseY);
        ctx.fillStyle = focused || (c && c.vulnCount > 0) ? colors.ink : colors.ink2;
        ctx.fillText(shown, x0, baseY);
        let cursor = x0 + nameW + (badge ? 6 : 0);
        if (badge) {
          ctx.font = badgeFont;
          ctx.strokeText(badge, cursor, baseY);
          ctx.fillStyle = sevColor;
          ctx.fillText(badge, cursor, baseY);
        }
        if (sub) {
          ctx.font = subFont;
          ctx.strokeText(sub, x0, baseY + lineH);
          ctx.fillStyle = sevColor;
          ctx.fillText(sub, x0, baseY + lineH);
        }
        ctx.globalAlpha = 1;
      },
    });
  };

  if (projectId) consider(projectId, null, true);
  for (const key of visible) {
    const c = model.byId.get(key);
    if (c) consider(key, c, false);
  }

  // Priority: focused first, then importance, then key (deterministic).
  cands.sort((a, b) => {
    const fa = a.key === selected ? 0 : a.key === hovered ? 1 : 2;
    const fb = b.key === selected ? 0 : b.key === hovered ? 1 : 2;
    if (fa !== fb) return fa - fb;
    const ia = a.key === projectId ? 1.1 : importance.get(a.key) ?? 0;
    const ib = b.key === projectId ? 1.1 : importance.get(b.key) ?? 0;
    if (ib !== ia) return ib - ia;
    return a.key.localeCompare(b.key);
  });

  // Node-level decorations first (under the labels).
  if (selected) drawRing(ctx, sigma, selected, colors);
  if (focus) drawFocusRing(ctx, sigma, focus, colors, focus === selected);
  for (const key of visible) {
    const c = model.byId.get(key);
    if (c?.kevCount) drawKevDot(ctx, sigma, key, importance.get(key) ?? 0, colors);
  }

  const placed = placeLabels(cands, { w: envW, h: envH }, 2);
  for (const c of cands) if (placed.has(c.id)) c.draw();
}

function drawRing(ctx: CanvasRenderingContext2D, sigma: Sigma, key: string, colors: GraphColors) {
  const g = sigma.getGraph();
  if (!g.hasNode(key)) return;
  const vp = sigma.graphToViewport({ x: g.getNodeAttribute(key, "x"), y: g.getNodeAttribute(key, "y") });
  const r = sigma.scaleSize(g.getNodeAttribute(key, "size") as number) + 4;
  ctx.beginPath();
  ctx.setLineDash([3, 3]);
  ctx.strokeStyle = colors.ink;
  ctx.lineWidth = 1.2;
  ctx.arc(vp.x, vp.y, r, 0, Math.PI * 2);
  ctx.stroke();
  ctx.setLineDash([]);
}

/**
 * Solid focus ring for the keyboard layer — deliberately NOT the browser
 * default and NOT `--focus` (red = severity coding in this graph). It uses the
 * edge/direct-dependency ink from the panel/edge scheme, with a surface-colored
 * halo for contrast on every theme surface.
 */
function drawFocusRing(ctx: CanvasRenderingContext2D, sigma: Sigma, key: string, colors: GraphColors, alsoSelected: boolean) {
  const g = sigma.getGraph();
  if (!g.hasNode(key)) return;
  const vp = sigma.graphToViewport({ x: g.getNodeAttribute(key, "x"), y: g.getNodeAttribute(key, "y") });
  const r = sigma.scaleSize(g.getNodeAttribute(key, "size") as number) + (alsoSelected ? 8 : 5.5);
  ctx.beginPath();
  ctx.strokeStyle = colors.surface;
  ctx.lineWidth = 5;
  ctx.arc(vp.x, vp.y, r, 0, Math.PI * 2);
  ctx.stroke();
  ctx.beginPath();
  ctx.strokeStyle = colors.ink;
  ctx.lineWidth = 1.8;
  ctx.arc(vp.x, vp.y, r, 0, Math.PI * 2);
  ctx.stroke();
}

/**
 * Replicates sigma's extent → [0,1]² normalization so a single node can be
 * targeted in camera space (same math as in `fit`, kept local to avoid
 * touching the verified mouse path).
 */
function graphNormalizer(g: Graph): (p: { x: number; y: number }) => { x: number; y: number } {
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  g.forEachNode((_key, attrs) => {
    const x = attrs.x as number;
    const y = attrs.y as number;
    if (x < minX) minX = x;
    if (x > maxX) maxX = x;
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
  });
  const ratio = Math.max(maxX - minX, maxY - minY) || 1;
  const dX = (maxX + minX) / 2;
  const dY = (maxY + minY) / 2;
  return (p) => ({ x: 0.5 + (p.x - dX) / ratio, y: 0.5 + (p.y - dY) / ratio });
}

function drawKevDot(ctx: CanvasRenderingContext2D, sigma: Sigma, key: string, score: number, colors: GraphColors) {
  const g = sigma.getGraph();
  if (!g.hasNode(key)) return;
  const vp = sigma.graphToViewport({ x: g.getNodeAttribute(key, "x"), y: g.getNodeAttribute(key, "y") });
  const r = sigma.scaleSize(sizeForImportance(score));
  ctx.beginPath();
  ctx.fillStyle = colors.red;
  ctx.strokeStyle = colors.surface;
  ctx.lineWidth = 1;
  ctx.arc(vp.x + r * 0.72, vp.y - r * 0.72, 2.6, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();
}

/* ── Tooltip ───────────────────────────────────────────────────────────────── */

function GraphTooltip({ model, id, mouse, bounds }: { model: GraphModel; id: string; mouse: React.RefObject<{ x: number; y: number } | null>; bounds: { w: number; h: number } }) {
  const { t } = useI18n();
  const c = model.byId.get(id);
  const pos = mouse.current;
  if (!pos) return null;
  const left = Math.min(pos.x + 14, Math.max(8, bounds.w - 300));
  const top = Math.max(8, pos.y - 12);
  return (
    <div className="graph-tip" style={{ left, top }}>
      {c ? (
        <>
          <b className="mono">{c.name}</b> <span style={{ opacity: 0.75 }}>{c.version ?? ""}</span>
          <div style={{ opacity: 0.8, marginTop: 2 }}>{c.ecosystem}{c.purl ? ` · ${c.purl}` : ""}</div>
          <div style={{ marginTop: 2 }}>
            {c.vulnCount > 0 ? t("gv.openFindings", { n: c.vulnCount, s: c.severity ?? "" }) : t("gv.noOpenFindings")}
            {c.outdated ? ` · ${t("gv.available", { v: c.latest ?? "" })}` : ""}
          </div>
          {c.advisories.length ? (
            <div className="mono" style={{ opacity: 0.85, marginTop: 2, fontSize: 11 }}>
              {c.advisories.slice(0, 3).map((a) => a.id).join(" · ")}{c.advisories.length > 3 ? ` +${c.advisories.length - 3}` : ""}
            </div>
          ) : null}
          <div style={{ opacity: 0.6, marginTop: 3 }}>
            {c.direct ? t("gv.directDep") : t("gv.transitiveDep")} · {t("gv.clickHint")}
          </div>
        </>
      ) : model.project && id === model.project.id ? (
        <b>{model.project.name}</b>
      ) : null}
    </div>
  );
}

/* ── Selection panel ───────────────────────────────────────────────────────── */

function SelectionPanel({
  c,
  projectId,
  hop,
  neighbors,
  onHop,
  onClose,
}: {
  c: ComponentNode;
  projectId: string;
  hop: number;
  neighbors: number;
  onHop: (h: number) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  return (
    <div className="paper panel-pad gv-panel" style={{ marginTop: 10 }}>
      <div className="row gap-10 wrap" style={{ alignItems: "center" }}>
        <b className="mono" style={{ fontSize: 14 }}>{c.name}</b>
        {c.version ? <Chip mono outline>{c.version}</Chip> : null}
        <EcoChipTitled eco={c.ecosystem} />
        <Chip outline>{c.direct ? t("gv.directDep") : t("gv.transitiveDep")}</Chip>
        {c.outdated ? <Chip tone="amber">{t("gv.outdatedFilter")}</Chip> : null}
        <div className="grow" />
        <Button size="xs" variant="ghost" onClick={onClose}>{t("w.cancel")}</Button>
      </div>
      <div className="row gap-8 wrap" style={{ marginTop: 8, alignItems: "center" }}>
        <Button size="xs" className={hop === 1 ? "gv-hop on" : "gv-hop"} onClick={() => onHop(hop === 1 ? 0 : 1)}>{t("gv.expand1")}</Button>
        <Button size="xs" className={hop === 2 ? "gv-hop on" : "gv-hop"} onClick={() => onHop(hop === 2 ? 0 : 2)}>{t("gv.expand2")}</Button>
        {hop > 0 ? <span className="muted" style={{ fontSize: 12 }}>{t("gv.panelNeighbors", { n: neighbors })}</span> : null}
        <div className="grow" />
        <Button size="xs" variant="ghost" onClick={() => navigate(`/assets/${projectId}/components/${c.id.slice(5)}`)}>{t("gv.panelOpenComponent")}</Button>
      </div>
      <div style={{ marginTop: 12 }}>
        <div className="muted" style={{ fontSize: 12, fontWeight: 550, marginBottom: 6 }}>
          {c.advisories.length ? t("gv.panelAdvisories", { n: c.advisories.length }) : t("gv.panelNoAdvisories")}
        </div>
        {c.advisories.length ? (
          <div className="col gap-6">
            {c.advisories
              .slice()
              .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (b.score ?? 0) - (a.score ?? 0) || a.id.localeCompare(b.id))
              .map((a) => (
                <div key={a.id} className="row gap-10 wrap" style={{ fontSize: 12.5, padding: "6px 8px", border: "1px solid var(--rule)", borderRadius: 3 }}>
                  <a className="mono" style={{ fontWeight: 600, color: "var(--ink)" }} href={`#/cves/${encodeURIComponent(a.id)}`}>{a.id}</a>
                  <span className={`sev-badge sev-${a.severity}`}>{a.severity}</span>
                  {a.score != null ? <span className="mono muted">CVSS {a.score.toFixed(1)}</span> : null}
                  {a.kev ? <Chip tone="red">KEV</Chip> : null}
                  {a.fix ? <Chip mono tone="green">fix {a.fix}</Chip> : <span className="faint" style={{ fontSize: 12 }}>{t("gv.noFixRecorded")}</span>}
                  <div className="grow" />
                  {a.findingId ? (
                    <Button size="xs" variant="ghost" onClick={() => navigate(`/findings/${a.findingId}`)}>{t("gv.panelOpenFinding")}</Button>
                  ) : (
                    <Button size="xs" variant="ghost" onClick={() => navigate(`/cves/${encodeURIComponent(a.id)}`)}>{t("gv.panelOpenAdvisory")}</Button>
                  )}
                </div>
              ))}
          </div>
        ) : null}
      </div>
    </div>
  );
}

function EcoChipTitled({ eco }: { eco: string }) {
  return (
    <span className="chip mono">
      <i style={{ width: 8, height: 8, borderRadius: "50%", background: ecoColor(eco), display: "inline-block" }} />
      {eco}
    </span>
  );
}
