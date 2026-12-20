/**
 * Graph filter state — faceted filters + overview-first defaults, serialized to
 * the URL hash query (shareable links) via `useQueryState`.
 *
 * Keys: gv (view), gsev (severities csv), gkev, gfix, gout (booleans),
 * gdep (all|direct|transitive), geco (ecosystems csv), gsel (selected node),
 * ghop (ego radius 1|2).
 */
import type { Severity } from "../types";
import type { ComponentNode, GraphModel } from "./model";

export type GraphViewMode = "affected" | "all";
export type DepthFilter = "all" | "direct" | "transitive";

export interface GraphFilterState {
  /** Overview first: default shows only components with open advisories. */
  view: GraphViewMode;
  severities: Severity[];
  kev: boolean;
  fix: boolean;
  outdated: boolean;
  dep: DepthFilter;
  ecos: string[];
}

export const DEFAULT_FILTERS: GraphFilterState = { view: "affected", severities: [], kev: false, fix: false, outdated: false, dep: "all", ecos: [] };

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const DEPTHS: DepthFilter[] = ["all", "direct", "transitive"];

/** A component is "affected" when it carries at least one open advisory. */
export function isAffected(c: ComponentNode): boolean {
  return c.vulnCount > 0;
}

export function componentMatches(c: ComponentNode, f: GraphFilterState): boolean {
  if (f.severities.length && !(c.severity && f.severities.includes(c.severity))) return false;
  if (f.kev && c.kevCount === 0) return false;
  if (f.fix && !c.advisories.some((a) => a.fixAvailable)) return false;
  if (f.outdated && !c.outdated) return false;
  if (f.dep === "direct" && !c.direct) return false;
  if (f.dep === "transitive" && c.direct) return false;
  if (f.ecos.length && !f.ecos.includes(c.ecosystem)) return false;
  return true;
}

/** Neighbourhood of `id` up to `hops` dependency hops (BFS, deterministic order). */
export function egoSet(adjacency: Map<string, Set<string>>, id: string, hops: number): string[] {
  if (hops < 1) return [];
  const seen = new Set<string>([id]);
  let frontier = [id];
  const out: string[] = [];
  for (let h = 0; h < hops; h++) {
    const next: string[] = [];
    for (const node of frontier) {
      for (const nb of adjacency.get(node) ?? []) {
        if (seen.has(nb)) continue;
        seen.add(nb);
        out.push(nb);
        next.push(nb);
      }
    }
    frontier = next;
  }
  return out;
}

export interface VisibleOptions {
  /** Focused node that is always kept visible, with its ego radius. */
  ego?: { id: string; hops: number };
}

/**
 * The visible component set: base view (affected/all) ∩ facet filters, plus
 * the focused node and its expanded neighbourhood (ego graph).
 */
export function visibleComponents(model: GraphModel, f: GraphFilterState, opts?: VisibleOptions): Set<string> {
  const out = new Set<string>();
  for (const c of model.components) {
    if ((f.view === "affected" ? isAffected(c) : true) && componentMatches(c, f)) out.add(c.id);
  }
  if (opts?.ego && model.byId.has(opts.ego.id)) {
    out.add(opts.ego.id);
    for (const id of egoSet(model.adjacency, opts.ego.id, opts.ego.hops)) out.add(id);
  }
  return out;
}

const VALID_SEVERITIES = new Set<string>(SEVERITIES);

/** Parse the graph's URL query keys into a filter state (defaults when absent). */
export function parseFilters(q: Record<string, string>): GraphFilterState {
  const sev = (q.gsev ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => VALID_SEVERITIES.has(s)) as Severity[];
  const ecos = (q.geco ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const dep = DEPTHS.includes(q.gdep as DepthFilter) ? (q.gdep as DepthFilter) : "all";
  const hop = q.ghop === "1" || q.ghop === "2" ? (Number(q.ghop) as 1 | 2) : undefined;
  return {
    view: q.gv === "all" ? "all" : "affected",
    severities: sev,
    kev: q.gkev === "1",
    fix: q.gfix === "1",
    outdated: q.gout === "1",
    dep,
    ecos,
  };
}

/**
 * Serialize every graph key, using `undefined` for defaults.
 *
 * `useQueryState` merges patches with the current URL. Minimal serializers used
 * to leave stale values behind (for example `gv=all` after switching back to
 * "Affected only"). Explicit removals keep the URL and the parsed state equal
 * while unrelated keys such as the project `tab` remain untouched.
 */
export function filtersToQuery(f: GraphFilterState): Record<string, string | undefined> {
  return {
    gv: f.view === "all" ? "all" : undefined,
    gsev: f.severities.length ? f.severities.join(",") : undefined,
    gkev: f.kev ? "1" : undefined,
    gfix: f.fix ? "1" : undefined,
    gout: f.outdated ? "1" : undefined,
    gdep: f.dep !== "all" ? f.dep : undefined,
    geco: f.ecos.length ? f.ecos.join(",") : undefined,
  };
}

export function filtersEqual(a: GraphFilterState, b: GraphFilterState): boolean {
  return (
    a.view === b.view &&
    a.kev === b.kev &&
    a.fix === b.fix &&
    a.outdated === b.outdated &&
    a.dep === b.dep &&
    a.severities.length === b.severities.length &&
    a.severities.every((s) => b.severities.includes(s)) &&
    a.ecos.length === b.ecos.length &&
    a.ecos.every((s) => b.ecos.includes(s))
  );
}

/** True when any facet deviates from its default (shows the reset button). */
export function hasActiveFilters(f: GraphFilterState): boolean {
  return (
    f.severities.length > 0 || f.kev || f.fix || f.outdated || f.dep !== "all" || f.ecos.length > 0 || f.view !== DEFAULT_FILTERS.view
  );
}
