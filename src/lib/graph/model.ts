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

export type AdvisoryAmbiguity = "score" | "kev" | "fix" | "fixAvailable";

export interface AdvisoryRef {
  /** Canonical advisory id (CVE preferred — engine-side alias resolution). */
  id: string;
  severity: Severity;
  /** Null when the score is unknown or findings disagree. */
  score: number | null;
  /** Null when KEV is unknown or findings disagree; false is a known negative. */
  kev: boolean | null;
  /** True only for an applicable, non-* fix; null means unknown/conflicting. */
  fixAvailable: boolean | null;
  /** An unambiguous applicable fix target, or null when unknown/multiple. */
  fix: string | null;
  /** First finding carrying this advisory on this component — for navigation. */
  findingId: string | null;
  status: string | null;
  /** Fields that could not be reduced to one authoritative value. */
  ambiguous?: AdvisoryAmbiguity[];
  /** Known values retained when a conflict prevents a scalar score/KEV value. */
  scoreValues?: number[];
  kevValues?: boolean[];
  /** Known non-* fix targets when the scalar fix is ambiguous. */
  fixVersions?: string[];
}

/** One finding's contribution to a component/CVE overlay entry. */
interface AdvisoryDraft {
  id: string;
  severity: Severity;
  score: number | null;
  kev: boolean | null;
  fix: string | null;
  fixAvailable: boolean | null;
  fixVersions: string[];
  fixData: boolean;
  fixAmbiguous: boolean;
  findingId: string | null;
  status: string | null;
}

interface FixDraft {
  present: boolean;
  fix: string | null;
  fixAvailable: boolean | null;
  fixVersions: string[];
  ambiguous: boolean;
}

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function booleanValue(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

/**
 * Version-like values are sufficient for graph display/filtering, but free
 * text, ranges, placeholders and shell syntax are never considered fixes.
 * Short numeric versions such as `1.1` remain valid for existing lockfiles.
 */
function usableVersion(value: unknown): string | null {
  if (typeof value !== "string" || value !== value.trim() || !value || value === "*") return null;
  return /^v?\d+(?:\.\d+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.test(value)
    ? value
    : null;
}

function uniqueValues<T>(values: T[]): T[] {
  return Array.from(new Set(values));
}

/** Read one legacy or current fix payload without trusting `fix.is_some()`. */
function readFixSource(source: Record<string, unknown>): FixDraft {
  const has = (key: string) => Object.prototype.hasOwnProperty.call(source, key);
  const hasFix = has("fix") && source.fix !== null && source.fix !== undefined;
  const hasVersions = has("fix_versions") && source.fix_versions !== null && source.fix_versions !== undefined;
  const hasAvailable = has("fix_available") && source.fix_available !== null && source.fix_available !== undefined;
  const present = hasFix || hasVersions || hasAvailable;
  if (!present) return { present: false, fix: null, fixAvailable: null, fixVersions: [], ambiguous: false };

  let rawVersions: unknown[] = [];
  let target: string | null = null;
  let available = booleanValue(source.fix_available);
  let ambiguous = false;

  if (hasVersions) {
    if (Array.isArray(source.fix_versions)) rawVersions = source.fix_versions;
    else ambiguous = true;
  }
  if (hasFix) {
    if (typeof source.fix === "string") {
      target = usableVersion(source.fix);
      if (source.fix.trim() && source.fix !== "*" && !target) ambiguous = true;
      if (!hasVersions) rawVersions = [source.fix];
    } else {
      ambiguous = true;
    }
  }
  if (hasAvailable && typeof source.fix_available !== "boolean") ambiguous = true;

  const validVersions = uniqueValues(rawVersions.map(usableVersion).filter((v): v is string => v !== null));
  const invalid = rawVersions.some((v) => v !== null && v !== "*" && (typeof v !== "string" || usableVersion(v) === null));
  if (invalid) {
    ambiguous = true;
    target = null;
    available = null;
  }
  if (target && available === false) {
    ambiguous = true;
    available = null;
  }
  if (!target && available === true) {
    if (validVersions.length === 1) target = validVersions[0];
    else {
      ambiguous = true;
      available = null;
    }
  }
  if (target && available === null && !hasAvailable) available = true;
  if (!target && validVersions.length > 0 && available === null) ambiguous = true;
  if (!target && validVersions.length === 0 && available === null && !ambiguous) available = false;

  return { present: true, fix: target, fixAvailable: available, fixVersions: validVersions, ambiguous };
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

/** Reduce all findings for one component/CVE pair without inventing authority. */
function finalizeAdvisory(observations: AdvisoryDraft[]): AdvisoryRef {
  const first = observations[0];
  const severity = observations.reduce<Severity>((worst, item) => worstSeverity(worst, item.severity) ?? "unknown", "unknown");
  const scores = uniqueValues(observations.map((item) => item.score).filter((value): value is number => value !== null));
  const score = observations.every((item) => item.score !== null) && scores.length === 1 ? scores[0] : null;
  const kevs = uniqueValues(observations.map((item) => item.kev).filter((value): value is boolean => value !== null));
  const kev = observations.every((item) => item.kev !== null) && kevs.length === 1 ? kevs[0] : null;
  const availableValues = uniqueValues(observations.map((item) => item.fixAvailable).filter((value): value is boolean => value !== null));
  const allFixData = observations.every((item) => item.fixData);
  const targets = uniqueValues(observations.map((item) => item.fix).filter((value): value is string => value !== null));
  const fixTargetConflict = targets.length > 1
    || observations.some((item) => item.fixAmbiguous || (item.fixAvailable === true && item.fix === null));
  const fixAvailable = allFixData && !fixTargetConflict && observations.every((item) => item.fixAvailable !== null) && availableValues.length === 1
    ? availableValues[0]
    : null;
  const allTargets = observations.every((item) => item.fixData && item.fix !== null && !item.fixAmbiguous);
  const fix = allTargets && targets.length === 1 ? targets[0] : null;
  const fixVersions = uniqueValues(observations.flatMap((item) => item.fixVersions));
  const ambiguous: AdvisoryAmbiguity[] = [];
  if (score === null && (scores.length > 1 || observations.some((item) => item.score === null))) ambiguous.push("score");
  if (kev === null && (kevs.length > 1 || observations.some((item) => item.kev === null))) ambiguous.push("kev");
  if (fixAvailable === null && observations.some((item) => !item.fixData || item.fixAvailable !== null || item.fixAmbiguous)) ambiguous.push("fixAvailable");
  if (fix === null && (targets.length > 1 || observations.some((item) => item.fixAmbiguous) || fixAvailable === true)) ambiguous.push("fix");

  return {
    id: first.id,
    severity,
    score,
    kev,
    fixAvailable,
    fix,
    findingId: observations.find((item) => item.findingId !== null)?.findingId ?? null,
    status: observations.find((item) => item.status !== null)?.status ?? null,
    ...(ambiguous.length ? { ambiguous } : {}),
    ...(scores.length ? { scoreValues: scores } : {}),
    ...(kevs.length ? { kevValues: kevs } : {}),
    ...(fixVersions.length ? { fixVersions } : {}),
  };
}

function finalizeAdvisories(drafts: AdvisoryDraft[]): AdvisoryRef[] {
  const grouped = new Map<string, AdvisoryDraft[]>();
  for (const draft of drafts) {
    const group = grouped.get(draft.id) ?? [];
    group.push(draft);
    grouped.set(draft.id, group);
  }
  return Array.from(grouped.values()).map(finalizeAdvisory);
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
  const cveEdgeCounts = new Map<string, number>();
  for (const e of api.edges) {
    if (e.kind === "vulnerability") cveEdgeCounts.set(e.target, (cveEdgeCounts.get(e.target) ?? 0) + 1);
  }
  const advisoryDrafts = new Map<string, AdvisoryDraft[]>();
  let totalAdvisories = 0;
  for (const e of api.edges) {
    if (e.kind === "vulnerability") {
      const comp = byId.get(e.source);
      const cve = cveById.get(e.target);
      if (!comp || !cve) continue;
      const d = (e.data ?? {}) as Record<string, unknown>;
      const raw = String(cve.data.vuln_id ?? cve.data.label ?? cve.id);
      // A shared node's scalar values are not finding-specific. Only a
      // single-edge legacy graph may use them as a fallback.
      const allowNodeFallback = (cveEdgeCounts.get(cve.id) ?? 0) === 1;
      let fixDraft = readFixSource(d);
      if (!fixDraft.present && allowNodeFallback) fixDraft = readFixSource(cve.data as Record<string, unknown>);
      const score = finiteNumber(d.score) ?? (allowNodeFallback ? finiteNumber(cve.data.score) : null);
      const kev = booleanValue(d.kev) ?? (allowNodeFallback ? booleanValue(cve.data.kev) : null);
      const draft: AdvisoryDraft = {
        id: raw,
        severity: ((d.severity as Severity) ?? (allowNodeFallback ? cve.data.severity as Severity : undefined) ?? "unknown"),
        score,
        kev,
        fix: fixDraft.fix,
        fixAvailable: fixDraft.fixAvailable,
        fixVersions: fixDraft.fixVersions,
        fixData: fixDraft.present,
        fixAmbiguous: fixDraft.ambiguous,
        findingId: (d.finding_id as string) ?? null,
        status: (d.status as string) ?? null,
      };
      const drafts = advisoryDrafts.get(comp.id) ?? [];
      drafts.push(draft);
      advisoryDrafts.set(comp.id, drafts);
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
    c.advisories = finalizeAdvisories(advisoryDrafts.get(c.id) ?? []);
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
