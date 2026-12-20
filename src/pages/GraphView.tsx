/**
 * Dependency graph — Three.js (WebGL) + graphology.
 *
 * CVEs/GHSAs are advisories overlaid on components, not layout nodes. The
 * deterministic 3D layout extends the existing ForceAtlas2 x/y positions with
 * stable depth/hash z layers. OrbitControls provide rotate/zoom/pan, while a
 * canvas label layer keeps labels collision-free and priority ordered.
 * Overview first: default "Affected only" view, faceted filter chips, ego
 * expansion (+1/+2 hops) per selected node, full state in the URL.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Graph from "graphology";
import { AlertTriangle, Maximize2, Minimize2, Minus, Plus, RotateCcw } from "lucide-react";
import { navigate, useQueryState } from "../lib/router";
import type { Graph as ApiGraph } from "../lib/types";
import { useI18n, type MessageKey } from "../lib/i18n";
import { useDialogFocus } from "../lib/dialogStack";
import { sev } from "../lib/format";
import { Button, Chip, Empty, ErrorState, Segmented, SeverityBadge, Skeleton } from "../components/ui";
import { Graph3D, type Graph3DHandle } from "../components/Graph3D";
import { buildGraphModel, ecoColor, severityRank, type ComponentNode, type GraphModel } from "../lib/graph/model";
import { importanceScore, sizeForImportance } from "../lib/graph/importance";
import { deterministicLayout3d, type Point3 } from "../lib/graph/layout3d";
import { DEFAULT_FILTERS, egoSet, filtersToQuery, hasActiveFilters, parseFilters, visibleComponents, type GraphFilterState } from "../lib/graph/filters";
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

export function GraphView({ graph, projectId, stats, loading = false, error = null, onRetry }: { graph: ApiGraph | null; projectId: string; stats?: GraphStats; loading?: boolean; error?: string | null; onRetry?: () => void }) {
  const { t } = useI18n();
  const [q, setQ] = useQueryState();
  const themeTick = useThemeTick();

  // Stable query patcher: renderer callbacks must not re-bind when the URL
  // changes (setQ identity follows the route).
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
      // Filter changes deliberately reset selection and ego expansion. Keeping a
      // hidden selected node would make the detail panel describe an invisible
      // graph state; all graph keys are explicitly removed by the serializer.
      patchQuery({ ...filtersToQuery(next), gsel: undefined, ghop: undefined });
    },
    [filters, patchQuery],
  );
  const resetFilters = useCallback(
    () => patchQuery({ ...filtersToQuery(DEFAULT_FILTERS), gsel: undefined, ghop: undefined }),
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
    return g;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [model]);

  // ── 3D renderer refs and interaction state ───────────────────────────────
  const wrapRef = useRef<HTMLDivElement>(null);
  const graph3dRef = useRef<Graph3DHandle>(null);
  const selectedRef = useRef<string | null>(selected);
  const mouseRef = useRef<{ x: number; y: number } | null>(null);
  const [zoomPct, setZoomPct] = useState(100);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [renderError, setRenderError] = useState<string | null>(null);
  const [renderNonce, setRenderNonce] = useState(0);
  const [focusId, setFocusId] = useState<string | null>(null);

  selectedRef.current = selected;

  const hiliteFor = useCallback((id: string | null): Set<string> | null => {
    if (!model || !id) return null;
    const set = new Set<string>([id]);
    if (model.project && id === model.project.id) {
      for (const e of model.edges) if (e.kind === "direct") set.add(e.target);
      return set;
    }
    for (const nb of model.adjacency.get(id) ?? []) set.add(nb);
    return set;
  }, [model]);

  const highlighted = useMemo(() => {
    const id = focusId ?? hoverId ?? selected;
    return id ? hiliteFor(id) : null;
  }, [focusId, hoverId, selected, hiliteFor]);

  const layout3d = useMemo<Map<string, Point3>>(() => (gGraph ? deterministicLayout3d(gGraph) : new Map()), [gGraph]);

  const fit = useCallback((animate = true) => graph3dRef.current?.fit(animate), []);
  const zoomBy = useCallback((factor: number) => graph3dRef.current?.zoomBy(factor), []);
  const centerOn = useCallback((id: string | null) => graph3dRef.current?.centerOn(id), []);

  // Native fullscreen where available, with an in-app fixed-layer fallback for
  // Tauri/WebViews that do not implement the Fullscreen API.
  const [fullscreenMode, setFullscreenMode] = useState<"off" | "native" | "fallback">("off");
  const fullscreenModeRef = useRef(fullscreenMode);
  fullscreenModeRef.current = fullscreenMode;
  const isFullscreen = fullscreenMode !== "off";
  const isFallback = fullscreenMode === "fallback";
  const closeFullscreen = useCallback(() => {
    fullscreenModeRef.current = "off";
    setFullscreenMode("off");
  }, []);
  useDialogFocus(wrapRef, closeFullscreen, isFallback);

  useEffect(() => {
    const onFullscreenChange = () => {
      setFullscreenMode(document.fullscreenElement === wrapRef.current ? "native" : "off");
    };
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, []);

  useEffect(() => {
    if (fullscreenMode === "off") return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      if (document.fullscreenElement) {
        void document.exitFullscreen().catch(() => { /* fullscreenchange keeps the state authoritative */ });
      }
      closeFullscreen();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [fullscreenMode, closeFullscreen]);

  useEffect(() => {
    if (!isFullscreen) return;
    const frame = requestAnimationFrame(() => fit(false));
    return () => cancelAnimationFrame(frame);
  }, [isFullscreen, fit]);

  const toggleFullscreen = useCallback(async () => {
    const element = wrapRef.current;
    if (!element) return;
    if (fullscreenModeRef.current !== "off") {
      if (document.fullscreenElement) {
        try { await document.exitFullscreen(); } catch { /* leave the fallback state clean */ }
      }
      closeFullscreen();
      return;
    }
    if (typeof element.requestFullscreen === "function") {
      try {
        await element.requestFullscreen();
        fullscreenModeRef.current = "native";
        setFullscreenMode("native");
        return;
      } catch { /* use the in-app fallback below */ }
    }
    // Make the trigger the dialog's previousFocus so dialogStack returns focus to it.
    element.querySelector<HTMLButtonElement>(".graph-fullscreen-button")?.focus();
    fullscreenModeRef.current = "fallback";
    setFullscreenMode("fallback");
  }, [closeFullscreen]);

  const selectNode = useCallback((id: string | null) => {
    if (!id) {
      if (selectedRef.current) patchQuery({ gsel: undefined, ghop: undefined });
      return;
    }
    patchQuery({ gsel: selectedRef.current === id ? undefined : id, ghop: undefined });
  }, [patchQuery]);

  const openNode = useCallback((id: string) => {
    if (model?.project && id === model.project.id) navigate(`/assets/${projectId}`);
    else if (id.startsWith("comp:")) navigate(`/assets/${projectId}/components/${id.slice(5)}`);
  }, [model, projectId]);

  const hoverNode = useCallback((id: string | null, position: { x: number; y: number } | null) => {
    mouseRef.current = position;
    setHoverId(id);
  }, []);

  useEffect(() => {
    if (focusId) centerOn(focusId);
  }, [focusId, centerOn]);

  // Drop the roving anchor when its node leaves the visible set (filters/ego).
  useEffect(() => {
    if (focusId && (!nav || !nav.rank.has(focusId))) setFocusId(null);
  }, [nav, focusId]);

  // Refit whenever the visible set or filter/ego state changes. Graph3D owns
  // the actual camera transition; the 3D scene updates before fitting.
  const visibleKey = useMemo(() => [...visible].sort().join("|"), [visible]);
  const fitKey = `${filters.view}|${filters.severities.join(",")}|${filters.kev}|${filters.fix}|${filters.outdated}|${filters.dep}|${filters.ecos.join(",")}|${hop}|${visibleKey}|${ready}`;
  useEffect(() => {
    if (ready) fit(true);
  }, [fitKey, ready, fit]);

  // ── Render ─────────────────────────────────────────────────────────────────
  if (error) return <ErrorState message={error} onRetry={onRetry} />;
  if (loading && !graph) {
    return (
      <div className="graph-wrap" style={{ height: 560 }}>
        <div className="loading-page">
          <Skeleton h={20} w="30%" />
          <Skeleton h={300} />
        </div>
      </div>
    );
  }
  if (renderError) {
    return (
      <div className="paper panel-pad">
        <Empty icon={<AlertTriangle />} title={t("gv.fallbackTitle")} actions={<Button size="sm" icon={<RotateCcw />} onClick={() => { setRenderError(null); setRenderNonce((n) => n + 1); }}>{t("ui.tryAgain")}</Button>}>
          {t("gv.fallbackBody")}{renderError ? <><br /><span className="mono faint">{renderError}</span></> : null}
        </Empty>
      </div>
    );
  }
  if (!graph) {
    return <div className="paper"><Empty title={t("gv.noDataTitle")} actions={onRetry ? <Button size="sm" onClick={onRetry}>{t("ui.tryAgain")}</Button> : undefined}>{t("gv.noDataBody")}</Empty></div>;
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

  const zoomControls = (className: string) => (
    <span className={className}>
      <Button size="xs" icon={<Minus />} onClick={() => zoomBy(0.8)} aria-label={t("gv.zoomOut")} />
      <span className="mono" style={{ width: 42, textAlign: "center" }}>{zoomPct}%</span>
      <Button size="xs" icon={<Plus />} onClick={() => zoomBy(1.25)} aria-label={t("gv.zoomIn")} />
      <Button size="xs" icon={<Maximize2 />} onClick={() => fit(true)}>{t("gv.fit")}</Button>
    </span>
  );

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
        {!isFullscreen ? zoomControls("row gap-6") : null}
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
      <div
        className={isFullscreen ? "graph-wrap is-fullscreen" : "graph-wrap"}
        ref={wrapRef}
        style={{ height: isFullscreen ? "100dvh" : 560 }}
        role={isFallback ? "dialog" : "group"}
        aria-modal={isFallback ? "true" : undefined}
        tabIndex={isFallback ? -1 : undefined}
        aria-label={t("gv.svgAria")}
        aria-describedby="gv-kbd-hint"
      >
        <p id="gv-kbd-hint" className="sr-only">{t("graph.kbdHint")}</p>
        {gGraph ? (
          <Graph3D
            key={renderNonce}
            ref={graph3dRef}
            graph={gGraph}
            model={model}
            layout={layout3d}
            visible={visible}
            selected={selected}
            focused={focusId}
            hovered={hoverId}
            highlighted={highlighted}
            importance={importance}
            themeTick={themeTick}
            onSelect={selectNode}
            onOpen={openNode}
            onHover={hoverNode}
            onReady={setReady}
            onError={(message) => { setRenderError(message); setReady(false); }}
            onZoomChange={setZoomPct}
          />
        ) : null}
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
        {hoverId ? <GraphTooltip model={model} id={hoverId} mouse={mouseRef} bounds={{ w: sizesW(), h: sizesH() }} /> : null}
        <div className="graph-legend">
          <span><i style={{ background: "var(--red)" }} />{t("gv.legendFill")}</span>
          <span><i style={{ background: "var(--amber)" }} />{t("gv.legendOutdated")}</span>
          <span><i className="gv-kev-dot" />{t("gv.legendKev")}</span>
          <span><svg width={12} height={12}><circle cx={6} cy={6} r={4} fill="none" stroke="var(--ink-3)" strokeWidth={2} /></svg>{t("gv.legendRing")}</span>
          <span><span className="mono">3·9.1</span> {t("gv.legendBadge")}</span>
        </div>
        {isFullscreen ? zoomControls("graph-fullscreen-zoom") : null}
        <Button
          type="button"
          size="xs"
          variant="ghost"
          className="graph-fullscreen-button"
          icon={isFullscreen ? <Minimize2 /> : <Maximize2 />}
          onClick={toggleFullscreen}
          aria-label={isFullscreen ? t("gv.exitFullscreen") : t("gv.fullscreen")}
          aria-pressed={isFullscreen}
          title={isFullscreen ? t("gv.exitFullscreen") : t("gv.fullscreen")}
        >
          {isFullscreen ? t("gv.exitFullscreen") : t("gv.fullscreen")}
        </Button>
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

  function sizesH(): number {
    return wrapRef.current?.clientHeight ?? 560;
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
            {c.vulnCount > 0 ? t("gv.openFindings", { n: c.vulnCount, s: c.severity ? t(`sev.${sev(c.severity)}` as MessageKey) : "" }) : t("gv.noOpenFindings")}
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
                  <SeverityBadge severity={a.severity} short />
                  {a.score != null ? <span className="mono muted">CVSS {a.score.toFixed(1)}</span> : null}
                  {a.kev ? <Chip tone="red">KEV</Chip> : null}
                  {a.fix ? <Chip mono tone="green">{t("cd.fixChip", { v: a.fix })}</Chip> : <span className="faint" style={{ fontSize: 12 }}>{t("gv.noFixRecorded")}</span>}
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
