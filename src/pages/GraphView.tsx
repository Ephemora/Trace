import { useEffect, useMemo, useRef, useState } from "react";
import { Maximize2, Minus, Plus } from "lucide-react";
import { navigate } from "../lib/router";
import type { Graph, GraphNode } from "../lib/types";
import { useI18n } from "../lib/i18n";
import { Button, Empty, Skeleton } from "../components/ui";

interface Pos { x: number; y: number }

const RADIUS: Record<string, number> = { project: 26, component: 7, cve: 9 };

function colorFor(n: GraphNode): string {
  if (n.type === "project") return "var(--ink)";
  if (n.type === "cve") {
    const s = String(n.data.severity ?? "unknown");
    if (s === "critical" || s === "high") return "var(--red)";
    if (s === "medium") return "var(--ink-2)";
    return "var(--ink-4)";
  }
  const d = n.data;
  if (d.severity && d.open_findings > 0) return d.severity === "critical" || d.severity === "high" ? "var(--red)" : "var(--ink-2)";
  if (d.outdated) return "var(--amber)";
  return d.direct ? "var(--ink)" : "var(--ink-3)";
}

/** Deterministic layout: the project sits at the centre, the components that
 * carry open findings on the "affected" ring, vulnerable CVEs on the next ring
 * (ordered so each sits near the component it affects), and every other
 * component packed onto outer rings. */
function layout(graph: Graph): Record<string, Pos> {
  const pos: Record<string, Pos> = {};
  const project = graph.nodes.find((n) => n.type === "project");
  if (project) pos[project.id] = { x: 0, y: 0 };
  const comps = graph.nodes.filter((n) => n.type === "component");
  const cves = graph.nodes.filter((n) => n.type === "cve");
  const affected = comps.filter((c) => c.data.open_findings > 0);
  const rest = comps.filter((c) => !(c.data.open_findings > 0));
  const isHot = (id: string) => affected.some((c) => c.id === id);

  const ringFor = (count: number, r0: number, itemSpacing: number) => Math.max(r0, (count * itemSpacing) / (Math.PI * 2));
  // Spread items around [a0, a0 + 2π) but keep each inside its preferred angle ±|spread|.
  const place = (items: GraphNode[], r: number, preferred?: (n: GraphNode) => number, spread = 2.6) => {
    const n = items.length;
    if (!n) return;
    const cy = 0.86;
    if (!preferred) {
      const step = (Math.PI * 2) / n;
      items.forEach((node, i) => { const a = i * step - Math.PI / 2; pos[node.id] = { x: Math.cos(a) * r, y: Math.sin(a) * r * cy }; });
      return;
    }
    const pref = items.map((node) => preferred(node));
    // start from evenly spread angles, then pull each toward its preferred angle
    let angles = items.map((_, i) => -Math.PI / 2 + (i * Math.PI * 2) / n);
    const norm = (a: number) => { while (a > Math.PI) a -= Math.PI * 2; while (a < -Math.PI) a += Math.PI * 2; return a; };
    for (let pass = 0; pass < 60; pass++) {
      for (let i = 0; i < n; i++) {
        // circular mean of current angle and preferred angle
        const dx = Math.cos(angles[i]) + Math.cos(pref[i]), dy = Math.sin(angles[i]) + Math.sin(pref[i]);
        angles[i] = Math.atan2(dy, dx);
        // keep within spread of preferred
        const d = norm(angles[i] - pref[i]);
        if (Math.abs(d) > spread) angles[i] = norm(pref[i] + Math.sign(d) * spread);
      }
    }
    items.forEach((node, i) => { pos[node.id] = { x: Math.cos(angles[i]) * r, y: Math.sin(angles[i]) * r * cy }; });
  };

  let radius = 0;
  let affectedRing = 0;
  const arranged = affected.slice().sort((a, b) => String(a.data.ecosystem ?? "").localeCompare(String(b.data.ecosystem ?? "")) || String(a.data.name ?? "").localeCompare(String(b.data.name ?? "")));
  if (arranged.length) {
    affectedRing = ringFor(arranged.length, 190, 46);
    place(arranged, affectedRing);
    radius = affectedRing;
  }
  // Order CVEs around a ring: first by the average angle of their affected components.
  const hotCves = cves.filter((c) => graph.edges.some((e) => e.target === c.id && isHot(e.source)));
  const coldCves = cves.filter((c) => !hotCves.includes(c));
  if (hotCves.length) {
    const r = Math.max(radius + 120, ringFor(hotCves.length, 0, 56));
    const angleOf = (c: GraphNode) => {
      const src = graph.edges.filter((e) => e.target === c.id && pos[e.source]).map((e) => Math.atan2(pos[e.source].y, pos[e.source].x));
      if (!src.length) return 0;
      const sx = src.reduce((a, b) => a + Math.cos(b), 0), sy = src.reduce((a, b) => a + Math.sin(b), 0);
      return Math.atan2(sy, sx);
    };
    place(hotCves, r, angleOf);
    radius = r;
  }
  // Resolved/background CVEs share the first outer layer with the remaining
  // components, interleaved evenly, so the graph stays compact and legible.
  // Seat each affected component at the mean angle of the CVEs that affect it:
  // a small spring system (CVEs are pulled toward their components and back).
  if (hotCves.length && arranged.length && affectedRing > 0) {
    const norm = (a: number) => { while (a > Math.PI) a -= Math.PI * 2; while (a < -Math.PI) a += Math.PI * 2; return a; };
    const compAngle = new Map<string, number>();
    arranged.forEach((c) => compAngle.set(c.id, Math.atan2(pos[c.id].y, pos[c.id].x)));
    const cveAngle = new Map<string, number>();
    hotCves.forEach((c) => cveAngle.set(c.id, Math.atan2(pos[c.id].y, pos[c.id].x)));
    for (let pass = 0; pass < 80; pass++) {
      // components move toward the circular mean of their CVEs (small step)
      for (const c of arranged) {
        const adj = graph.edges.filter((e) => e.source === c.id && cveAngle.has(e.target)).map((e) => cveAngle.get(e.target)!);
        if (!adj.length) continue;
        const sx = adj.reduce((a, b) => a + Math.cos(b), 0), sy = adj.reduce((a, b) => a + Math.sin(b), 0);
        if (Math.hypot(sx, sy) < 0.05) continue;
        const mean = Math.atan2(sy, sx);
        compAngle.set(c.id, norm(compAngle.get(c.id)! + norm(mean - compAngle.get(c.id)!) * 0.25));
      }
      // CVEs move toward the mean of their affected components
      for (const cv of hotCves) {
        const adj = graph.edges.filter((e) => e.target === cv.id && compAngle.has(e.source)).map((e) => compAngle.get(e.source)!);
        if (!adj.length) continue;
        const sx = adj.reduce((a, b) => a + Math.cos(b), 0), sy = adj.reduce((a, b) => a + Math.sin(b), 0);
        if (Math.hypot(sx, sy) < 0.05) continue;
        const mean = Math.atan2(sy, sx);
        cveAngle.set(cv.id, norm(cveAngle.get(cv.id)! + norm(mean - cveAngle.get(cv.id)!) * 0.25));
      }
    }
    // keep ordering on each ring: sort by final angle to avoid crossings
    const sortRing = <T extends GraphNode>(items: T[], ang: Map<string, number>, r: number, rad: number, cy: number) => {
      const sorted = items.slice().sort((a, b) => ang.get(a.id)! - ang.get(b.id)!);
      const step = (Math.PI * 2) / sorted.length;
      sorted.forEach((node, i) => { const a = -Math.PI / 2 + i * step; pos[node.id] = { x: Math.cos(a) * rad, y: Math.sin(a) * rad * cy }; });
      void r;
    };
    sortRing(arranged, compAngle, affectedRing, affectedRing, 0.86);
    const cveR = Math.hypot(pos[hotCves[0].id].x, pos[hotCves[0].id].y / 0.86);
    sortRing(hotCves, cveAngle, cveR, cveR, 0.86);
  }
  if (rest.length || coldCves.length) {
    const total = rest.length + coldCves.length;
    const outer: (GraphNode | null)[] = new Array(total).fill(null);
    if (coldCves.length && total) {
      for (let k = 0; k < coldCves.length; k++) outer[Math.min(total - 1, Math.floor((k + 0.5) * total / coldCves.length))] = coldCves[k];
    }
    let ri = 0;
    for (let i = 0; i < total; i++) if (!outer[i]) outer[i] = rest[ri++] ?? null;
    const list = outer.filter(Boolean) as GraphNode[];
    radius = radius + (hotCves.length || arranged.length ? 88 : 60);
    // Spread the background nodes evenly over as many rings as needed so the
    // outermost ring is never left with a handful of orphans.
    const rings: { r: number; cap: number }[] = [];
    let r = radius;
    while (rings.length < 9) {
      const cap = Math.max(12, Math.floor((Math.PI * 2 * r) / 34));
      rings.push({ r, cap });
      if (rings.reduce((a, b) => a + b.cap, 0) >= list.length) break;
      r += 84;
    }
    const totalCap = rings.reduce((a, b) => a + b.cap, 0);
    let taken = 0;
    rings.forEach((ring, i) => {
      const remaining = list.length - taken;
      const remainingCap = rings.slice(i).reduce((a, b) => a + b.cap, 0);
      const n = i === rings.length - 1 ? remaining : Math.min(ring.cap, Math.ceil(remaining * (ring.cap / remainingCap)));
      if (n > 0) place(list.slice(taken, taken + n), ring.r);
      taken += n;
      void totalCap;
    });
    radius = rings[rings.length - 1].r;
  }
  return pos;
}

export function GraphView({ graph, projectId }: { graph: Graph | null; projectId: string }) {
  const { t } = useI18n();
  const [scale, setScale] = useState(1);
  const [tx, setTx] = useState(0);
  const [ty, setTy] = useState(0);
  const [hover, setHover] = useState<{ node: GraphNode; x: number; y: number } | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [onlyRisky, setOnlyRisky] = useState(false);
  const drag = useRef<{ x: number; y: number; tx: number; ty: number } | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 900, h: 560 });

  useEffect(() => {
    const el = wrapRef.current; if (!el) return;
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: 560 }));
    ro.observe(el); return () => ro.disconnect();
  }, []);

  const pos = useMemo(() => (graph ? layout(graph) : {}), [graph]);
  const byId = useMemo(() => new Map((graph?.nodes ?? []).map((n) => [n.id, n])), [graph]);

  // Fit the visible graph in view (when "Affected only" is on, ignore the hidden
  // background components so the risky part can actually be read).
  useEffect(() => {
    if (!graph || graph.nodes.length === 0) return;
    const visible = graph.nodes
      .filter((n) => !(onlyRisky && (n.type === "project" || (n.type === "component" && !(n.data.open_findings > 0)))))
      .map((n) => pos[n.id]).filter(Boolean) as Pos[];
    const use = visible.length ? visible : (Object.values(pos) as Pos[]);
    const xs = use.map((p) => p.x), ys = use.map((p) => p.y);
    const w = Math.max(1, Math.max(...xs) - Math.min(...xs)), h = Math.max(1, Math.max(...ys) - Math.min(...ys));
    const s = Math.min(1.25, Math.max(0.18, Math.min((size.w - 180) / w, (size.h - 110) / h)));
    setScale(s); setTx(-((Math.max(...xs) + Math.min(...xs)) / 2)); setTy(-((Math.max(...ys) + Math.min(...ys)) / 2));
  }, [graph, pos, size.w, size.h, onlyRisky]);

  if (!graph) return <div className="graph-wrap" style={{ height: 560 }}><div className="loading-page"><Skeleton h={20} w="30%" /><Skeleton h={300} /></div></div>;
  if (graph.nodes.length === 0) return <div className="paper"><Empty title={t("gv.noDataTitle")}>{t("gv.noDataBody")}</Empty></div>;

  const zoom = (f: number) => setScale((s) => Math.min(4, Math.max(0.08, s * f)));
  const fit = () => {
    const visible = graph.nodes
      .filter((n) => !(onlyRisky && (n.type === "project" || (n.type === "component" && !(n.data.open_findings > 0)))))
      .map((n) => pos[n.id]).filter(Boolean) as Pos[];
    const use = visible.length ? visible : (Object.values(pos) as Pos[]);
    const xs = use.map((p) => p.x), ys = use.map((p) => p.y);
    const w = Math.max(1, Math.max(...xs) - Math.min(...xs)), h = Math.max(1, Math.max(...ys) - Math.min(...ys));
    const s = Math.min(1.25, Math.max(0.18, Math.min((size.w - 180) / w, (size.h - 110) / h)));
    setScale(s); setTx(-((Math.max(...xs) + Math.min(...xs)) / 2)); setTy(-((Math.max(...ys) + Math.min(...ys)) / 2));
  };

  const comps = graph.nodes.filter((n) => n.type === "component");
  const cves = graph.nodes.filter((n) => n.type === "cve");
  const risky = comps.filter((n) => n.data.open_findings > 0);
  const direct = comps.filter((n) => n.data.direct);
  // Labels are counter-scaled so they stay legible at every zoom level. Affected
  // components are labelled on the inside of their ring, CVEs on the outside,
  // with the text anchored away from the node — the two label sets never collide.
  // Neighbouring labels alternate a few pixels vertically so long names don't touch.
  const labelScale = 1 / Math.max(scale, 0.05);
  const labelDy = (r: number, side: number) => ((r * scale + (side > 0 ? 11 : 5)) * side) / scale;
  const radiusOf = (n: GraphNode) => (n.type === "project" ? RADIUS.project : n.type === "cve" ? RADIUS.cve : Math.min(14, 5 + Math.sqrt(Number(n.data.open_findings ?? 0)) * 3 + (n.data.direct ? 1.5 : 0)));
  const labelRow = new Map<string, number>();
  {
    // Label lanes with decluttering. Labels are counter-scaled (constant on
    // screen), so in graph units they grow as you zoom out — fixed rows would
    // collide. Walk the nodes in ring order; each label gets the first lane
    // (default, below, above, further below, further above) whose parked label
    // overlaps neither horizontally nor vertically. A label that fits nowhere
    // is hidden (NaN) — its diamond stays, the name shows on hover/selection.
    const rowGap = 13; // screen px: 10px font + breathing room
    const laneOffsets = [0, rowGap, -rowGap, 2 * rowGap, -2 * rowGap];
    const textOf = (n: GraphNode) => {
      const raw = n.type === "project" ? String(n.data.label ?? "") : n.type === "cve" ? String(n.data.vuln_id ?? n.data.label ?? "") : String(n.data.name ?? n.data.label ?? "").split("\n")[0];
      return raw.length > 21 ? raw.slice(0, 20) + "…" : raw;
    };
    const markRows = (arr: GraphNode[]) => {
      const lanes = laneOffsets.map(() => ({ side: 0, x0: 0, x1: 0, y0: 0, y1: 0 }));
      const sorted = arr.slice().sort((a, b) => {
        const pa = pos[a.id], pb = pos[b.id];
        return Math.atan2(pa?.y ?? 0, pa?.x ?? 0) - Math.atan2(pb?.y ?? 0, pb?.x ?? 0);
      });
      for (const n of sorted) {
        const p = pos[n.id];
        if (!p) { labelRow.set(n.id, 3); continue; }
        const r = radiusOf(n);
        const shown = textOf(n);
        const dir = p.x >= 0 ? 1 : -1;
        const inner = n.type === "component" && n.data.open_findings > 0;
        const dxg = ((inner ? -dir : dir) * (r * scale + (n.type === "cve" ? 5 : 7))) / scale;
        const w = shown.length * (n.type === "cve" ? 6.2 : 6.6) * labelScale;
        const side = inner ? -dir : dir;
        const x0 = side > 0 ? p.x + dxg : p.x + dxg - w;
        const x1 = x0 + w;
        const glyphH = 13 * labelScale;
        let k = -1;
        let placed: { x0: number; x1: number; y0: number; y1: number } | null = null;
        for (let i = 0; i < lanes.length; i++) {
          const l = lanes[i];
          if (l.side !== 0 && l.side !== side) continue;
          const row = 3 + laneOffsets[i];
          const yMid = p.y + row / scale;
          const cand = { x0, x1, y0: yMid - glyphH, y1: yMid + 2 };
          const clash = l.side !== 0 && x0 < l.x1 - 2 && l.x0 < x1 - 2 && cand.y0 < l.y1 - 1 && l.y0 < cand.y1 - 1;
          if (!clash) { k = i; placed = cand; break; }
        }
        if (k < 0) { labelRow.set(n.id, NaN); continue; } // declutter: hide, hover shows it
        labelRow.set(n.id, 3 + laneOffsets[k]);
        lanes[k] = { side, x0: placed!.x0, x1: placed!.x1, y0: placed!.y0, y1: placed!.y1 };
      }
    };
    markRows(risky);
    markRows(cves);
  }
  // draw order: edges, then more important nodes last
  const nodes = [...comps, ...cves, ...graph.nodes.filter((n) => n.type === "project")];
  const connectedTo = (id: string) => new Set(graph.edges.filter((e) => e.source === id || e.target === id).flatMap((e) => [e.source, e.target]));
  const hilite = selected ? connectedTo(selected) : null;

  const onNodeClick = (n: GraphNode) => {
    if (n.type === "component") navigate(`/assets/${projectId}/components/${n.id.slice(5)}`);
    else if (n.type === "cve") navigate(`/cves/${encodeURIComponent(String(n.data.vuln_id ?? n.data.label))}`);
    else navigate(`/assets/${projectId}`);
  };

  return (
    <div>
      <div className="row gap-20 wrap" style={{ marginBottom: 12, fontSize: 12.5, color: "var(--ink-3)" }}>
        {cves.length > 0 ? (
          <span className="seg" role="group" aria-label={t("gv.filterAria")}>
            <button className={!onlyRisky ? "on" : ""} onClick={() => setOnlyRisky(false)}>{t("gv.everything")}</button>
            <button className={onlyRisky ? "on" : ""} onClick={() => { setOnlyRisky(true); setSelected(null); }}>{t("gv.affectedOnly")}</button>
          </span>
        ) : null}
        <span><b style={{ color: "var(--ink)" }}>{comps.length}</b> {t("gv.componentsWord", { d: direct.length })}</span>
        <span><b style={{ color: "var(--ink)" }}>{cves.length}</b> {t("gv.vulnsWord")}</span>
        <span><b className="red">{risky.length}</b> {t("gv.riskyWord")}</span>
        <span className="grow" />
        <span className="row gap-6">
          <Button size="xs" icon={<Minus />} onClick={() => zoom(0.8)} aria-label={t("gv.zoomOut")} />
          <span className="mono" style={{ width: 40, textAlign: "center" }}>{Math.round(scale * 100)}%</span>
          <Button size="xs" icon={<Plus />} onClick={() => zoom(1.25)} aria-label={t("gv.zoomIn")} />
          <Button size="xs" icon={<Maximize2 />} onClick={fit}>{t("gv.fit")}</Button>
        </span>
      </div>
      <div className="graph-wrap" ref={wrapRef}
        onWheel={(e) => { if (e.ctrlKey || e.metaKey) { e.preventDefault(); zoom(e.deltaY < 0 ? 1.12 : 0.89); } }}
        onMouseMove={(e) => {
          if (drag.current) { setTx(drag.current.tx + (e.clientX - drag.current.x) / scale); setTy(drag.current.ty + (e.clientY - drag.current.y) / scale); }
        }}
        onMouseDown={(e) => { drag.current = { x: e.clientX, y: e.clientY, tx, ty }; }}
        onMouseUp={() => { drag.current = null; }}
        onMouseLeave={() => { drag.current = null; setHover(null); }}
      >
        <svg viewBox={`${-size.w / 2} ${-size.h / 2} ${size.w} ${size.h}`} role="img" aria-label={t("gv.svgAria")}>
          <g transform={`scale(${scale}) translate(${tx}, ${ty})`}>
            {graph.edges.map((e) => {
              const a = pos[e.source], b = pos[e.target];
              if (!a || !b) return null;
              if (onlyRisky && byId.get(e.target)?.type === "component" && !(byId.get(e.target)?.data.open_findings)) return null;
              const dim = hilite && !(hilite.has(e.source) && hilite.has(e.target));
              const src = byId.get(e.source);
              const stroke = e.kind === "vulnerability" ? (src?.type === "component" ? "var(--red)" : "var(--ink-4)") : e.kind === "direct" ? "var(--ink-3)" : "var(--ink-4)";
              return <line key={e.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={stroke} strokeWidth={e.kind === "vulnerability" ? 1 : e.kind === "direct" ? 0.9 : 0.6} opacity={dim ? 0.06 : e.kind === "dependency" ? 0.28 : 0.7} />;
            })}
            {nodes.map((n) => {
              const p = pos[n.id]; if (!p) return null;
              if (onlyRisky && n.type === "component" && !n.data.open_findings) return null;
              const r = radiusOf(n);
              const dim = hilite && !hilite.has(n.id);
              const isSel = selected === n.id;
              const label = n.type === "project" ? String(n.data.label ?? "") : n.type === "cve" ? String(n.data.vuln_id ?? n.data.label ?? "") : String(n.data.name ?? n.data.label ?? "").split("\n")[0];
              return (
                <g key={n.id} transform={`translate(${p.x}, ${p.y})`} opacity={dim ? 0.15 : 1} style={{ cursor: "pointer" }}
                  onMouseEnter={(e) => { const rect = wrapRef.current!.getBoundingClientRect(); setHover({ node: n, x: e.clientX - rect.left, y: e.clientY - rect.top }); }}
                  onMouseLeave={() => setHover(null)}
                  onClick={(e) => { e.stopPropagation(); if (selected === n.id) { setSelected(null); } else { setSelected(n.id); } }}
                  onDoubleClick={(e) => { e.stopPropagation(); onNodeClick(n); }}>
                  {n.type === "project" ? (
                    <>
                      <circle r={r} fill="var(--surface)" stroke="var(--ink)" strokeWidth={2} />
                      <text textAnchor="middle" dy="4" style={{ fontSize: 13, fontWeight: 800, fill: "var(--ink)", fontFamily: "var(--font-sans)" }}>O</text>
                      <text textAnchor="middle" transform={`translate(0 ${labelDy(r, 1)}) scale(${labelScale})`} style={{ fontSize: 11, fontWeight: 650, fill: "var(--ink)", fontFamily: "var(--font-sans)", pointerEvents: "none" }}>{label.slice(0, 28)}</text>
                    </>
                  ) : (
                    <>
                      {isSel ? <circle r={r + 5} fill="none" stroke="var(--ink)" strokeWidth={1.2} strokeDasharray="2 2" /> : null}
                      {n.type === "cve" ? (
                        <rect x={-r} y={-r} width={r * 2} height={r * 2} transform="rotate(45)" fill="none" stroke={colorFor(n)} strokeWidth={1.8} />
                      ) : (
                        <circle r={r} fill={colorFor(n)} stroke={n.data.open_findings > 0 ? "var(--red)" : "var(--surface)"} strokeWidth={n.data.is_container ? 2 : 1} />
                      )}
                      {(() => {
                        const show = isSel || n.data.open_findings > 0 || n.type === "cve" || (n.type === "component" && scale > 0.9 && comps.length <= 90);
                        if (!show) return null;
                        const dir = p.x >= 0 ? 1 : -1;
                        const inner = n.type === "component" && n.data.open_findings > 0;
                        const dx = (inner ? -dir : dir) * (r * scale + (n.type === "cve" ? 5 : 7));
                        const anchor = inner ? (dir > 0 ? "end" : "start") : (dir > 0 ? "start" : "end");
                        const maxLen = 21;
                        const shown = label.length > maxLen ? label.slice(0, maxLen - 1) + "…" : label;
                        const laneRow = labelRow.get(n.id);
                        if (!isSel && (laneRow == null || Number.isNaN(laneRow))) return null; // decluttered — hover/selection shows the name
                        const row = isSel ? 3 : laneRow!;
                        return (
                          <text textAnchor={anchor} transform={`translate(${(dx / scale).toFixed(1)} ${(row / scale).toFixed(1)}) scale(${labelScale})`} style={{ fontSize: n.type === "cve" ? 10 : 10.5, fill: n.data.open_findings > 0 || n.type === "cve" || isSel ? "var(--ink)" : "var(--ink-2)", fontFamily: n.type === "cve" ? "var(--font-mono)" : "var(--font-sans)", fontWeight: n.type === "cve" ? 550 : n.data.open_findings > 0 ? 620 : 450, pointerEvents: "none", paintOrder: "stroke", stroke: "var(--surface)", strokeWidth: 3.6, strokeLinejoin: "round" }}>{shown}</text>
                        );
                      })()}
                      {n.type === "cve" && n.data.kev ? <circle cx={r * 0.75} cy={-r * 0.75} r={2.6} fill="var(--red)" stroke="var(--surface)" strokeWidth={1} /> : null}
                    </>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
        {hover ? (
          <div className="graph-tip" style={{ left: Math.min(hover.x + 14, size.w - 290), top: Math.max(8, hover.y - 10) }}>
            {hover.node.type === "project" ? <b>{String(hover.node.data.label)}</b> : hover.node.type === "cve" ? <><b className="mono">{String(hover.node.data.vuln_id ?? hover.node.data.label)}</b> · {String(hover.node.data.severity ?? "")} {hover.node.data.score != null ? `· CVSS ${Number(hover.node.data.score).toFixed(1)}` : ""}{hover.node.data.kev ? " · KEV" : ""}<div style={{ opacity: 0.75, marginTop: 2 }}>{hover.node.data.fix_available ? t("gv.fixAvailable") : t("gv.noFixRecorded")}</div></> : (
              <><b className="mono">{String(hover.node.data.name)}</b> <span style={{ opacity: 0.75 }}>{String(hover.node.data.version ?? "")}</span>
                <div style={{ opacity: 0.8, marginTop: 2 }}>{String(hover.node.data.ecosystem ?? "")}{hover.node.data.purl ? ` · ${hover.node.data.purl}` : ""}</div>
                <div style={{ marginTop: 2 }}>{Number(hover.node.data.open_findings ?? 0) > 0 ? t("gv.openFindings", { n: hover.node.data.open_findings, s: hover.node.data.severity }) : t("gv.noOpenFindings")}{hover.node.data.outdated ? ` · ${t("gv.available", { v: hover.node.data.latest })}` : ""}</div>
                <div style={{ opacity: 0.6, marginTop: 3 }}>{hover.node.data.direct ? t("gv.directDep") : t("gv.transitiveDep")} · {t("gv.clickHint")}</div>
              </>
            )}
          </div>
        ) : null}
        <div className="graph-legend">
          <span><i style={{ background: "var(--red)" }} />{t("gv.legendAffected")}</span>
          <span><i style={{ background: "var(--ink-2)" }} />{t("gv.legendMedium")}</span>
          <span><i style={{ background: "var(--ink-3)" }} />{t("gv.legendTransitive")}</span>
          <span><i style={{ background: "var(--amber)" }} />{t("gv.legendOutdated")}</span>
          <span><svg width={10} height={10}><rect x={1.5} y={1.5} width={7} height={7} transform="rotate(45 5 5)" fill="none" stroke="var(--red)" strokeWidth={1.4} /></svg>{t("gv.legendCve")}</span>
        </div>
      </div>
      <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{graph.note || t("gv.edgesNote")} {cves.length > 80 ? t("gv.largeGraph") : t("gv.hint")}</div>
      {selected && !byId.get(selected) ? null : null}
      <div className="row gap-8" style={{ marginTop: 10 }}>
        {risky.length ? <span className="muted" style={{ fontSize: 12.5 }}>{t("gv.mostExposed")} {risky.sort((a, b) => Number(b.data.open_findings) - Number(a.data.open_findings)).slice(0, 4).map((n, i) => (<span key={n.id}><button className="btn xs ghost" style={{ padding: "0 6px", height: 24, minHeight: 24 }} onClick={() => setSelected(n.id)}>{String(n.data.name)}</button>{i < Math.min(4, risky.length) - 1 ? " · " : ""}</span>))}</span> : null}
      </div>
    </div>
  );
}

