/**
 * Keyboard navigation index for the dependency graph (P3.25).
 *
 * The stage is a Three.js WebGL canvas — there is no per-node DOM. Keyboard
 * access is provided by an sr-only layer of native buttons (one per visible
 * node, roving tabindex); this module holds the *pure* logic behind it:
 *
 *  - `buildKeyboardNavIndex` computes the deterministic focus order and the
 *    hierarchy (parent/child) maps from the graph model + visible set.
 *  - `navStep` resolves a navigation direction to the next node id.
 *
 * Deterministic order: project root first (depth 0), then components by
 * dependency depth (BFS over the directed edges — `direct`: project → comp,
 * `dependency`: from_comp → to_comp, i.e. "source depends on target"), ties
 * broken by name, then id. Components unreachable from the root (data oddities,
 * e.g. direct container images without a project edge) get `maxDepth + 1`, so
 * they sort after everything reachable — the documented flatten fallback.
 * Parent/child candidates are restricted to *focusable* (visible) nodes, so
 * arrow navigation never lands on a hidden node; ties resolve by name then id.
 */

export interface NavEdge {
  source: string;
  target: string;
}

export interface KeyboardNavIndex {
  /** Focus order: project first, then depth asc → name asc → id asc. */
  order: string[];
  /** Position of an id in `order` (O(1) prev/next; absent = not focusable). */
  rank: Map<string, number>;
  /** Dependency depth from the project root (0 = project; unreachable → max+1). */
  depth: Map<string, number>;
  /** Closest visible depender (towards the project root); project maps to null. */
  parent: Map<string, string | null>;
  /** Closest visible dependency (away from the project root); null when leaf. */
  child: Map<string, string | null>;
}

export interface KeyboardNavInput {
  /** Project node id (`project:<id>`), or null when the model has no root. */
  projectId: string | null;
  /** Component display names — the deterministic tie-breaker after depth. */
  nodes: Array<{ id: string; name: string }>;
  /** Directed dependency edges (kind `direct` or `dependency`), project edge included. */
  edges: NavEdge[];
  /** Visible component ids — only these (plus the project) become focusable. */
  visible: Set<string>;
}

export type NavDirection = "next" | "prev" | "up" | "down" | "first" | "last";

/** Focusable set is empty → nothing to navigate (empty overlay is shown instead). */
export function buildKeyboardNavIndex(input: KeyboardNavInput): KeyboardNavIndex {
  const empty: KeyboardNavIndex = { order: [], rank: new Map(), depth: new Map(), parent: new Map(), child: new Map() };
  if (input.visible.size === 0) return empty;

  const names = new Map<string, string>();
  for (const n of input.nodes) names.set(n.id, n.name);
  if (input.projectId != null) names.set(input.projectId, names.get(input.projectId) ?? input.projectId);

  // Directed adjacency (dedup, insertion order — final ordering is by key below).
  const out = new Map<string, string[]>();
  const inc = new Map<string, string[]>();
  const link = (map: Map<string, string[]>, a: string, b: string) => {
    const list = map.get(a);
    if (!list) map.set(a, [b]);
    else if (!list.includes(b)) list.push(b);
  };
  for (const e of input.edges) {
    if (!names.has(e.source) || !names.has(e.target) || e.source === e.target) continue;
    link(out, e.source, e.target);
    link(inc, e.target, e.source);
  }

  // Dependency depth: BFS from the project root over the directed edges.
  const depth = new Map<string, number>();
  if (input.projectId != null && names.has(input.projectId)) {
    depth.set(input.projectId, 0);
    let frontier = [input.projectId];
    while (frontier.length) {
      const next: string[] = [];
      const d = depth;
      for (const node of frontier) {
        for (const nb of out.get(node) ?? []) {
          if (d.has(nb)) continue;
          d.set(nb, (d.get(node) ?? 0) + 1);
          next.push(nb);
        }
      }
      frontier = next;
    }
  }
  let maxDepth = 0;
  for (const d of depth.values()) if (d > maxDepth) maxDepth = d;

  // Focusable set: the project (when it exists) + visible components.
  const focusable = new Set<string>(input.visible);
  if (input.projectId != null && names.has(input.projectId)) focusable.add(input.projectId);

  // Unreachable nodes fall behind everything reachable (flatten fallback).
  for (const id of focusable) if (!depth.has(id)) depth.set(id, maxDepth + 1);

  const depthOf = (id: string): number => depth.get(id) ?? Number.MAX_SAFE_INTEGER;
  const nameOf = (id: string): string => names.get(id) ?? "";
  // Deterministic candidate pick: smallest depth, then name, then id.
  const pick = (candidates: string[]): string | null => {
    let best: string | null = null;
    for (const c of candidates) {
      if (best === null) {
        best = c;
        continue;
      }
      const dc = depthOf(c);
      const db = depthOf(best);
      if (dc !== db) {
        if (dc < db) best = c;
      } else {
        const nc = nameOf(c);
        const nb = nameOf(best);
        if (nc !== nb ? nc < nb : c < best) best = c;
      }
    }
    return best;
  };

  const parent = new Map<string, string | null>();
  const child = new Map<string, string | null>();
  for (const id of focusable) {
    if (id === input.projectId) {
      parent.set(id, null);
      child.set(id, pick((out.get(id) ?? []).filter((t) => focusable.has(t))));
      continue;
    }
    parent.set(id, pick((inc.get(id) ?? []).filter((s) => focusable.has(s) && s !== id)));
    child.set(id, pick((out.get(id) ?? []).filter((t) => focusable.has(t) && t !== input.projectId)));
  }

  const order = Array.from(focusable).sort(
    (a, b) => depthOf(a) - depthOf(b) || nameOf(a).localeCompare(nameOf(b)) || a.localeCompare(b),
  );
  const rank = new Map<string, number>();
  order.forEach((id, i) => rank.set(id, i));

  return { order, rank, depth, parent, child };
}

/**
 * Resolve a navigation direction. `next`/`prev` wrap around the order (a
 * one-node graph steps onto itself); an unknown/stale `current` starts at the
 * respective end. `up`/`down` follow the hierarchy and return null (stay) at
 * the boundary instead of leaving the graph.
 */
export function navStep(index: KeyboardNavIndex, current: string | null, dir: NavDirection): string | null {
  const { order, rank, parent, child } = index;
  if (order.length === 0) return null;
  switch (dir) {
    case "first":
      return order[0];
    case "last":
      return order[order.length - 1];
    case "next":
    case "prev": {
      const i = current != null ? rank.get(current) : undefined;
      if (i == null) return dir === "next" ? order[0] : order[order.length - 1];
      return order[(i + (dir === "next" ? 1 : -1) + order.length) % order.length];
    }
    case "up":
      return current != null ? parent.get(current) ?? null : null;
    case "down":
      return current != null ? child.get(current) ?? null : null;
  }
}
