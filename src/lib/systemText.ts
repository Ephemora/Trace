import type { I18n, MessageKey } from "./i18n";

type Translate = I18n["t"];

// Engine-owned seed values are kept in core/src/db.rs. Known IDs get a local
// translation; unknown future sources remain readable instead of disappearing.
const SOURCE_DESCRIPTION_KEYS: Record<string, MessageKey> = {
  nvd: "sys.source.nvd.description",
  cisa_kev: "sys.source.cisa_kev.description",
  epss: "sys.source.epss.description",
  osv: "sys.source.osv.description",
  github_advisories: "sys.source.github_advisories.description",
  nvd_keyword: "sys.source.nvd_keyword.description",
  exploit_intel: "sys.source.exploit_intel.description",
  patch_updates: "sys.source.patch_updates.description",
};

// Keep these roles in sync with capability_report() in core/src/scanners/mod.rs.
const TOOL_ROLE_KEYS: Record<string, MessageKey> = {
  syft: "sys.tool.syft.role",
  "osv-scanner": "sys.tool.osv_scanner.role",
  grype: "sys.tool.grype.role",
  trivy: "sys.tool.trivy.role",
};

export function sourceDescription(t: Translate, id: string, fallback: string): string {
  const key = SOURCE_DESCRIPTION_KEYS[id];
  return key ? t(key) : fallback;
}

export function toolRole(t: Translate, engine: string, fallback: string): string {
  const key = TOOL_ROLE_KEYS[engine];
  return key ? t(key) : fallback;
}
