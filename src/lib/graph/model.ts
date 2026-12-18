/**
 * Graph data model — turns the API graph (bipartite: components + CVE nodes)
 * into a component-centric model where advisories are an *overlay* on the
 * component they affect instead of layout nodes.
 *
 * The engine already resolves advisory aliases (GHSA/RUSTSEC → canonical CVE
 * id, see findings table `aliases` column), so every vulnerability edge points
 * at a cve node with a canonical identity. This model additionally dedupes
 * defensively per component (same id twice → single advisory, worst severity).
 */
import type { Graph, GraphNode, Severity } from "../types";

export interface AdvisoryRef {
  /** Canonical advisory id (CVE preferred — engine-side alias resolution). */
  id: string;
  severity: Severity;
  score: number | null;
  kev: boolean;
  fixAvailable: boolean;
  fix: string | null;
  /** First finding carrying this advisory on this component — for navigation. */
  findingId: string | null;
  status: string | null;
}

export interface ComponentNode {
  /** Graphology key, "comp:<component id>". */
  id: string;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  direct: boolean;
  isContainer: boolean;
  outdated: boolean;
  latest: string | null;
  /** Number of open findings recorded for this component. */
  openFindings: number;
  /** Worst open advisory severity across the overlay. */
  severity: Severity | null;
  advisories: AdvisoryRef[];
  vulnCount: number;
  kevCount: number;
  maxScore: number | null;
  /** Undirected dependency degree (SBOM edges only). */
  degree: number;
}

export interface ProjectNode {
  id: string;
  name: string;
  kind: string | null;
}

export interface ModelEdge {
  id: string;
  source: string;
  target: string;
  kind: "dependency" | "direct";
}

export interface GraphModel {
  project: ProjectNode | null;
  components: ComponentNode[];
  byId: Map<string, ComponentNode>;
  /** Undirected dependency adjacency (component → component). */
  adjacency: Map<string, Set<string>>;
  edges: ModelEdge[];
  /** Ecosystems present with component counts, sorted by count desc then name. */
  ecoList: [string, number][];
  totalAdvisories: number;
  note: string;
}

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
export function severityRank(s: string | null | undefined): number {
  return SEV_RANK[s ?? "unknown"] ?? 0;
}
export function worstSeverity(a: Severity | null, b: Severity | null): Severity | null {
  if (!a) return b;
  if (!b) return a;
  return severityRank(a) >= severityRank(b) ? a : b;
}

/** Merge the per-edge advisory info into a component's overlay list. */
function pushAdvisory(list: AdvisoryRef[], next: AdvisoryRef) {
  const existing = list.find((a) => a.id === next.id);
  if (!existing) {
    list.push(next);
    return;
  }
  // Same canonical id twice (e.g. two engines): keep the strongest record.
  if (severityRank(next.severity) > severityRank(existing.severity)) existing.severity = next.severity;
  if (next.score != null && (existing.score == null || next.score > existing.score)) existing.score = next.score;
  existing.kev = existing.kev || next.kev;
  existing.fixAvailable = existing.fixAvailable || next.fixAvailable;
  if (!existing.fix && next.fix) existing.fix = next.fix;
  if (!existing.findingId && next.findingId) existing.findingId = next.findingId;
}

export function buildGraphModel(api: Graph): GraphModel {
  const projectNode = api.nodes.find((n) => n.type === "project");
  const project: ProjectNode | null = projectNode
    ? { id: projectNode.id, name: String(projectNode.data.label ?? projectNode.id), kind: (projectNode.data.kind as string) ?? null }
    : null;

  // CVE nodes: id → advisory payload (canonical identity comes from the backend).
  const cveById = new Map<string, GraphNode>();
  for (const n of api.nodes) if (n.type === "cve") cveById.set(n.id, n);

  const byId = new Map<string, ComponentNode>();
  const components: ComponentNode[] = [];
  for (const n of api.nodes) {
    if (n.type !== "component") continue;
    const c: ComponentNode = {
      id: n.id,
      name: String(n.data.name ?? n.data.label ?? n.id),
      version: (n.data.version as string) ?? null,
      ecosystem: String(n.data.ecosystem ?? "generic"),
      purl: (n.data.purl as string) ?? null,
      direct: Boolean(n.data.direct),
      isContainer: Boolean(n.data.is_container),
      outdated: Boolean(n.data.outdated),
      latest: (n.data.latest as string) ?? null,
      openFindings: Number(n.data.open_findings ?? 0),
      severity: (n.data.severity as Severity) ?? null,
      advisories: [],
      vulnCount: 0,
      kevCount: 0,
      maxScore: null,
      degree: 0,
    };
    byId.set(c.id, c);
    components.push(c);
  }

  const adjacency = new Map<string, Set<string>>();
  const addAdj = (a: string, b: string) => {
    if (!adjacency.has(a)) adjacency.set(a, new Set());
    if (!adjacency.has(b)) adjacency.set(b, new Set());
    adjacency.get(a)!.add(b);
    adjacency.get(b)!.add(a);
  };

  const edges: ModelEdge[] = [];
  let totalAdvisories = 0;
  for (const e of api.edges) {
    if (e.kind === "vulnerability") {
      const comp = byId.get(e.source);
      const cve = cveById.get(e.target);
      if (!comp || !cve) continue;
      const d = (e.data ?? {}) as Record<string, unknown>;
      const raw = String(cve.data.vuln_id ?? cve.data.label ?? cve.id);
      const fix = (cve.data.fix as string) ?? ((d.fix as string) ?? null);
      pushAdvisory(comp.advisories, {
        id: raw,
        severity: ((d.severity as Severity) ?? (cve.data.severity as Severity) ?? "unknown"),
        score: (d.score as number) ?? (cve.data.score as number) ?? null,
        kev: Boolean(d.kev ?? cve.data.kev),
        fixAvailable: Boolean(cve.data.fix_available ?? fix),
        fix: fix && fix !== "*" ? fix : null,
        findingId: (d.finding_id as string) ?? null,
        status: (d.status as string) ?? null,
      });
      continue;
    }
    if (e.kind === "dependency") {
      if (byId.has(e.source) && byId.has(e.target)) {
        addAdj(e.source, e.target);
        edges.push({ id: e.id, source: e.source, target: e.target, kind: "dependency" });
      }
      continue;
    }
    if (e.kind === "direct" && project && byId.has(e.target)) {
      edges.push({ id: e.id, source: project.id, target: e.target, kind: "direct" });
    }
  }

  // Finalize aggregates + dependency degree.
  for (const c of components) {
    c.vulnCount = c.advisories.length;
    c.kevCount = c.advisories.filter((a) => a.kev).length;
    c.maxScore = c.advisories.reduce<number | null>((acc, a) => (a.score != null && (acc == null || a.score > acc) ? a.score : acc), null);
    const worst = c.advisories.reduce<Severity | null>((acc, a) => worstSeverity(acc, a.severity), null);
    if (worst) c.severity = worst;
    totalAdvisories += c.vulnCount;
    c.degree = adjacency.get(c.id)?.size ?? 0;
  }
  components.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));

  const ecoCount = new Map<string, number>();
  for (const c of components) ecoCount.set(c.ecosystem, (ecoCount.get(c.ecosystem) ?? 0) + 1);
  const ecoList = Array.from(ecoCount.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

  return { project, components, byId, adjacency, edges, ecoList, totalAdvisories, note: api.note ?? "" };
}

/**
 * Ecosystem ring colors — redundant coding of the ecosystem attribute on the
 * node border. Named colors for the common ecosystems, deterministic hash
 * fallback for the rest. Chosen to hold ≥3:1 against both theme surfaces.
 */
const ECO_COLORS: Record<string, string> = {
  npm: "#e8794f",
  pypi: "#5b9bd5",
  cargo: "#c99a5b",
  go: "#3fb0c9",
  golang: "#3fb0c9",
  maven: "#c96b6b",
  nuget: "#8a7fd1",
  gem: "#c25b7c",
  rubygems: "#c25b7c",
  composer: "#9aa657",
  apk: "#9a9484",
  deb: "#9a9484",
  rpm: "#9a9484",
  alpm: "#9a9484",
  oci: "#7fa8a0",
  "github-actions": "#7f8fc9",
  swift: "#e08f5b",
  cocoapods: "#c9a05b",
  conda: "#6bbf8a",
  generic: "#9a9484",
};

const FALLBACK_PALETTE = ["#e8794f", "#5b9bd5", "#6bbf8a", "#c99a5b", "#8a7fd1", "#c25b7c", "#3fb0c9", "#9aa657"];

export function ecoColor(eco: string): string {
  const key = eco.toLowerCase();
  if (ECO_COLORS[key]) return ECO_COLORS[key];
  let h = 0;
  for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) >>> 0;
  return FALLBACK_PALETTE[h % FALLBACK_PALETTE.length];
}
