//! SBOM generation (Syft, CycloneDX JSON) and import/export for CycloneDX and SPDX.

use crate::models::*;
use crate::time_util::{format_datetime_seconds_utc, now_utc};
use anyhow::{anyhow, Result};
use serde_json::Value;

use super::{run_cmd, ENGINE_OSV, ENGINE_SYFT};

/// Hard upper bound for a single standalone SBOM file ingested during a
/// project scan (`*.cdx.json` / `*.spdx.json` in the tree). Real SBOMs are
/// far below this; the cap only stops a runaway or planted file from being
/// read into memory wholesale.
pub const SBOM_FILE_MAX_BYTES: u64 = 10 * 1024 * 1024;

pub async fn syft_version(client: &reqwest::Client) -> Option<String> {
    let _ = client;
    super::tool_version(ENGINE_SYFT)
}

/// Run syft against a local path or container image and return CycloneDX JSON text.
/// `excludes` (WP4) carries the project's exclude patterns translated into
/// Syft's `--exclude` glob dialect (see `crate::exclude::Excludes::syft_args`);
/// an empty slice passes no flags, so image scans and non-scoped projects are
/// unchanged. Excluded directories are pruned by Syft itself, so packages from
/// excluded trees never enter the generated SBOM.
pub async fn generate_with_syft(target: &str, is_image: bool, timeout_secs: u64, excludes: &[String]) -> Result<String> {
    dbg_which(ENGINE_SYFT)?;
    let dir = super::temp_workdir("sbom")?;
    let out = dir.join("sbom.cdx.json");
    let spec = if is_image { format!("registry:{target}") } else { format!("dir:{target}") };
    let mut args = vec![
        "scan".to_string(),
        "-o".to_string(), format!("cyclonedx-json={}", out.display()),
        "-q".to_string(),
    ];
    for e in excludes {
        args.push("--exclude".to_string());
        args.push(e.clone());
    }
    // The target is data, never an option, even when it starts with a dash.
    args.push("--".to_string());
    args.push(spec);
    let res = run_cmd(ENGINE_SYFT, &args, timeout_secs, &[]).await?;
    // D3: only exit 0 counts — a file left behind by a failed run is not a
    // complete report, and an unparsable one never was.
    if !res.success {
        return Err(anyhow!("syft exited with {:?}: {} {}", res.code, res.stderr.trim(), res.stdout.trim()));
    }
    let text = std::fs::read_to_string(&out).map_err(|_| anyhow!("syft did not produce an SBOM. {} {}", res.stderr.trim(), res.stdout.trim()))?;
    // sanity-check JSON
    let _: Value = serde_json::from_str(&text).map_err(|e| anyhow!("syft produced invalid JSON: {e}"))?;
    Ok(text)
}

fn dbg_which(bin: &str) -> Result<()> {
    if super::which(bin).is_some() { Ok(()) } else { Err(anyhow!("{bin} is not installed. Install it and make sure it is on your PATH. See docs/SCANNERS.md.")) }
}

pub fn purl_type_to_ecosystem(purl: &str) -> String {
    let t = purl.trim_start_matches("pkg:").split('/').next().unwrap_or("").to_lowercase();
    match t.as_str() {
        "npm" => "npm".into(), "pypi" => "pypi".into(), "cargo" => "cargo".into(), "golang" => "go".into(), "maven" => "maven".into(),
        "nuget" => "nuget".into(), "gem" => "gem".into(), "composer" => "composer".into(), "apk" => "apk".into(),
        "deb" => "deb".into(), "rpm" => "rpm".into(), "oci" => "oci".into(), other => other.to_string(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct SbomResult {
    pub format: String,
    pub components: Vec<Component>,
    pub edges: Vec<(String, String)>,
    pub notes: Vec<String>,
    /// Canonical optional metadata keyed by the generated component id. The
    /// sidecar lets standalone-SBOM merges survive a CycloneDX re-export
    /// without adding a field to the shared `Component` model.
    pub component_metadata: Vec<(String, serde_json::Map<String, Value>)>,
    /// Raw labelled entries for standalone-SBOM merges. Unlike
    /// `component_metadata`, this retains unknown and malformed values so they
    /// can invalidate an older merged value instead of disappearing silently.
    pub component_metadata_entries: Vec<(String, super::metadata::Entries)>,
}

fn cdx_props(v: &Value) -> Vec<(String, String)> {
    v.get("properties").and_then(|p| p.as_array()).map(|a| a.iter().filter_map(|x| Some((x.get("name")?.as_str()?.to_string(), x.get("value")?.as_str()?.to_string()))).collect()).unwrap_or_default()
}

/// A raw SBOM component plus the optional metadata labels attached to it.
/// Entries without recognised metadata are retained as well: the inventory
/// matcher uses them to detect ambiguous identity matches instead of choosing
/// the first component with a similar name.
#[derive(Debug, Clone)]
pub struct SbomMetadataEntry {
    pub source_id: Option<String>,
    pub purl: Option<String>,
    pub name: String,
    pub version: Option<String>,
    pub ecosystem: String,
    pub metadata: serde_json::Map<String, Value>,
    /// Unfiltered labelled entries, including unknown and malformed values.
    pub raw_metadata: super::metadata::Entries,
}

/// Identity matching used by both inventory persistence and scan-time
/// metadata reconciliation. Keep this conservative: a different explicit
/// identity is not a reason to fall back to a name/version match.
pub fn metadata_identity_matches(comp: &Component, entry: &SbomMetadataEntry) -> bool {
    if let (Some(comp_purl), Some(entry_purl)) = (&comp.purl, &entry.purl) {
        if !comp_purl.eq_ignore_ascii_case(entry_purl) { return false; }
    }
    if !comp.name.eq_ignore_ascii_case(&entry.name) { return false; }
    match (&comp.version, &entry.version) {
        (Some(comp_version), Some(entry_version)) if comp_version != entry_version => return false,
        (None, Some(_)) | (Some(_), None) if comp.purl.is_none() || entry.purl.is_none() => return false,
        _ => {}
    }
    if !comp.ecosystem.eq_ignore_ascii_case("generic")
        && !entry.ecosystem.eq_ignore_ascii_case("generic")
        && !comp.ecosystem.eq_ignore_ascii_case(&entry.ecosystem)
    {
        return false;
    }
    true
}

/// Assign metadata only for one unambiguous identity on both sides. Duplicate
/// name/version components and duplicate SBOM entries therefore stay unknown
/// instead of sharing the first component's location, owner, or reachability.
pub fn metadata_assignments(comps: &[Component], entries: &[SbomMetadataEntry]) -> Vec<Option<usize>> {
    let mut candidates_by_comp: Vec<Vec<usize>> = Vec::new();
    let mut claims = vec![0usize; entries.len()];
    for comp in comps {
        let mut candidates: Vec<usize> = entries.iter().enumerate()
            .filter(|(_, entry)| metadata_identity_matches(comp, entry))
            .map(|(index, _)| index)
            .collect();
        // A matching bom-ref/SPDXID is a strong discriminator when old or
        // hand-built inventories use it as the component id.
        let exact: Vec<usize> = candidates.iter().copied()
            .filter(|index| entries[*index].source_id.as_deref() == Some(comp.id.as_str()))
            .collect();
        if exact.len() == 1 { candidates = exact; }
        for index in &candidates { claims[*index] += 1; }
        candidates_by_comp.push(candidates);
    }
    candidates_by_comp.into_iter().map(|candidates| {
        if candidates.len() == 1 && claims[candidates[0]] == 1 { Some(candidates[0]) } else { None }
    }).collect()
}

fn metadata_purl(item: &Value) -> Option<String> {
    if let Some(purl) = item.get("purl").and_then(Value::as_str) {
        return Some(purl.to_string());
    }
    item.get("externalRefs").and_then(Value::as_array).and_then(|refs| {
        refs.iter().find(|reference| {
            reference.get("referenceType").and_then(Value::as_str)
                .map(|kind| kind.eq_ignore_ascii_case("purl")).unwrap_or(false)
        }).and_then(|reference| reference.get("referenceLocator").and_then(Value::as_str))
            .map(|purl| purl.to_string())
    })
}

fn metadata_entry(item: &Value, spdx: bool) -> Option<SbomMetadataEntry> {
    let name = item.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    if name.is_empty() { return None; }
    let source_id = if spdx {
        item.get("SPDXID").and_then(Value::as_str)
    } else {
        item.get("bom-ref").and_then(Value::as_str)
    }.map(|id| id.to_string()).or_else(|| {
        item.get("SPDXID").or_else(|| item.get("bom-ref")).and_then(Value::as_str).map(|id| id.to_string())
    });
    let purl = metadata_purl(item);
    let version = item.get("version").or_else(|| item.get("versionInfo")).and_then(Value::as_str)
        .map(|version| version.to_string())
        .or_else(|| purl.as_deref().and_then(purl_version));
    let ecosystem = purl.as_deref().map(purl_type_to_ecosystem).unwrap_or_else(|| "generic".into());
    let entries = if spdx {
        super::metadata::external_ref_entries(item)
    } else {
        super::metadata::property_entries(item)
    };
    let metadata = super::metadata::extract_metadata(entries.clone());
    Some(SbomMetadataEntry { source_id, purl, name, version, ecosystem, metadata, raw_metadata: entries })
}

/// Best-effort metadata view of an already parsed SBOM value. Invalid or
/// unsupported documents simply produce no producer updates; normal SBOM
/// parsing remains the authority for whether an import is accepted.
pub fn metadata_entries_from_value(v: &Value) -> Vec<SbomMetadataEntry> {
    let spdx = v.get("spdxVersion").is_some() || v.get("SPDXID").is_some() && v.get("bomFormat").is_none();
    let items = if spdx {
        v.get("packages").and_then(Value::as_array)
    } else {
        v.get("components").and_then(Value::as_array)
    };
    items.into_iter().flatten().filter_map(|item| metadata_entry(item, spdx)).collect()
}

/// Read metadata without making an optional producer failure fail an import.
pub fn metadata_entries(content: &str) -> Vec<SbomMetadataEntry> {
    serde_json::from_str::<Value>(content).map(|value| metadata_entries_from_value(&value)).unwrap_or_default()
}

pub fn parse_cyclonedx(v: &Value, project_id: &str) -> SbomResult {
    let mut res = SbomResult { format: "CycloneDX".into(), ..Default::default() };
    let ts = crate::db::now();
    let comps = v.get("components").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    let mut by_ref: Vec<(String, String)> = Vec::new();
    for c in &comps {
        let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
        if name.is_empty() { continue; }
        let purl = c.get("purl").and_then(|p| p.as_str()).map(|s| s.to_string());
        let version = c.get("version").and_then(|p| p.as_str()).map(|s| s.to_string()).or_else(|| purl.as_ref().and_then(|p| purl_version(p)));
        let ecosystem = purl.as_ref().map(|p| purl_type_to_ecosystem(p)).unwrap_or_else(|| "generic".into());
        let license = c.get("licenses").and_then(|l| l.as_array()).and_then(|a| a.first()).and_then(|l| {
            l.pointer("/license/id").and_then(|x| x.as_str())
                .or_else(|| l.pointer("/license/name").and_then(|x| x.as_str()))
                .or_else(|| l.pointer("/expression").and_then(|x| x.as_str()))
        }).map(|s| s.to_string());
        let props = cdx_props(c);
        let found_by = props.iter().find(|(k, _)| k == "syft:package:foundBy").map(|(_, v)| v.clone());
        let sym = props.iter().find(|(k, _)| k == "syft:package:language").map(|(_, v)| v.clone());
        let found_by = found_by.map(|f| format!("{f}{}", sym.map(|s| format!(" · lang:{s}")).unwrap_or_default()));
        let is_container = ecosystem == "oci" || c.get("type").and_then(|t| t.as_str()) == Some("container");
        let ptype = c.get("type").and_then(|t| t.as_str()).unwrap_or("library");
        // Our own SBOM exports carry the manifest parser's verdict in an
        // ephemora:direct property — trust it. Otherwise fall back to the
        // CycloneDX type/scope heuristic (mark_direct may refine later).
        let direct = props.iter().find(|(k, _)| k == "ephemora:direct")
            .map(|(_, v)| v == "true")
            .unwrap_or_else(|| ptype != "library" && ptype != "file" || matches!(c.get("scope").and_then(|s| s.as_str()), Some("required") | Some("optional")));
        let id = crate::db::new_id();
        let bref = c.get("bom-ref").and_then(|b| b.as_str()).unwrap_or(&id).to_string();
        by_ref.push((bref, id.clone()));
        let metadata_entry = metadata_entry(c, false);
        let component_metadata = metadata_entry.as_ref().map(|entry| entry.metadata.clone()).unwrap_or_default();
        let raw_metadata = metadata_entry.map(|entry| entry.raw_metadata).unwrap_or_default();
        res.component_metadata.push((id.clone(), component_metadata));
        res.component_metadata_entries.push((id.clone(), raw_metadata));
        res.components.push(Component {
            id,
            project_id: project_id.to_string(),
            name,
            version,
            ecosystem,
            purl,
            cpe: c.get("cpe").and_then(|p| p.as_str()).map(|s| s.to_string()),
            license,
            found_by,
            direct,
            is_container,
            created_at: ts.clone(),
            updated_at: ts.clone(),
            ..Default::default()
        });
    }
    // dependencies
    if let Some(deps) = v.get("dependencies").and_then(|d| d.as_array()) {
        for d in deps {
            let Some(from) = d.get("ref").and_then(|r| r.as_str()) else { continue };
            let Some((_, from_id)) = by_ref.iter().find(|(r, _)| r == from) else { continue };
            if let Some(ons) = d.get("dependsOn").and_then(|o| o.as_array()) {
                for o in ons {
                    if let Some(oref) = o.as_str() {
                        if let Some((_, to_id)) = by_ref.iter().find(|(r, _)| r == oref) {
                            res.edges.push((from_id.clone(), to_id.clone()));
                        }
                    }
                }
            }
        }
    }
    // metadata.component is the subject (root)
    if let Some(root) = v.pointer("/metadata/component") {
        if let Some(rref) = root.get("bom-ref").and_then(|r| r.as_str()) {
            if let Some(deps) = v.get("dependencies").and_then(|d| d.as_array()) {
                if let Some(rd) = deps.iter().find(|d| d.get("ref").and_then(|r| r.as_str()) == Some(rref)) {
                    if let Some(ons) = rd.get("dependsOn").and_then(|o| o.as_array()) {
                        // root deps are direct dependencies
                        for o in ons {
                            if let Some(oref) = o.as_str() {
                                if let Some((_, to_id)) = by_ref.iter().find(|(r, _)| r == oref) {
                                    if let Some(c) = res.components.iter_mut().find(|c| &c.id == to_id) { c.direct = true; }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    res.notes.push(format!("{} components imported from CycloneDX", res.components.len()));
    res
}

pub fn purl_version(purl: &str) -> Option<String> {
    let no_q = purl.split('?').next().unwrap_or(purl);
    let after_slash = no_q.rsplit('/').next()?;
    let (_, v) = after_slash.rsplit_once('@')?;
    if v.is_empty() { None } else { Some(v.to_string()) }
}

fn parse_spdx(v: &Value, project_id: &str) -> SbomResult {
    let mut res = SbomResult { format: "SPDX".into(), ..Default::default() };
    let ts = crate::db::now();
    let pkgs = v.get("packages").and_then(|p| p.as_array()).cloned().unwrap_or_default();
    for c in &pkgs {
        let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
        if name.is_empty() { continue; }
        let version = c.get("versionInfo").and_then(|p| p.as_str()).map(|s| s.to_string());
        let mut ecosystem = "generic".to_string();
        let mut purl = None;
        if let Some(refs) = c.get("externalRefs").and_then(|r| r.as_array()) {
            for r in refs {
                if r.get("referenceType").and_then(|t| t.as_str()) == Some("purl") {
                    let p = r.get("referenceLocator").and_then(|l| l.as_str()).map(|s| s.to_string());
                    if let Some(p) = &p { ecosystem = purl_type_to_ecosystem(p); }
                    purl = p;
                }
            }
        }
        let id = crate::db::new_id();
        let metadata_entry = metadata_entry(c, true);
        let component_metadata = metadata_entry.as_ref().map(|entry| entry.metadata.clone()).unwrap_or_default();
        let raw_metadata = metadata_entry.map(|entry| entry.raw_metadata).unwrap_or_default();
        res.component_metadata.push((id.clone(), component_metadata));
        res.component_metadata_entries.push((id.clone(), raw_metadata));
        res.components.push(Component {
            id, project_id: project_id.to_string(), name, version, ecosystem, purl,
            license: c.get("licenseDeclared").and_then(|l| l.as_str()).map(|s| s.to_string()).filter(|s| s != "NOASSERTION"),
            found_by: Some("SPDX import".into()), direct: true, created_at: ts.clone(), updated_at: ts.clone(), ..Default::default()
        });
    }
    res.notes.push(format!("{} components imported from SPDX", res.components.len()));
    res
}

/// Parse arbitrary SBOM content (CycloneDX 1.x or SPDX 2.x).
pub fn parse_sbom(content: &str, project_id: &str) -> Result<SbomResult> {
    // XML / tag-value are detected before the JSON parse so their dedicated,
    // actionable error is reached (JSON parsing would fail first and only say
    // "not valid JSON").
    if content.trim_start().starts_with('<') {
        return Err(anyhow!("XML SBOMs are not supported in this beta. Export CycloneDX JSON from syft (-o cyclonedx-json)."));
    }
    let v: Value = serde_json::from_str(content).map_err(|e| anyhow!("not valid JSON: {e}"))?;
    let bom = v.get("bomFormat").and_then(|b| b.as_str()).unwrap_or("");
    if bom.eq_ignore_ascii_case("cyclonedx") {
        return Ok(parse_cyclonedx(&v, project_id));
    }
    if v.get("spdxVersion").is_some() || v.get("SPDXID").is_some() {
        return Ok(parse_spdx(&v, project_id));
    }
    Err(anyhow!("Unrecognised SBOM format: expected CycloneDX JSON or SPDX JSON"))
}

/// Compute which top-level components are direct dependencies.
pub fn mark_direct(components: &mut [Component], edges: &[(String, String)]) {
    // Without edges there is no graph information: trust the direct flags the
    // parser already set (e.g. package-lock v2/v3 knows the root dependencies).
    // Marking every node without an incoming edge "direct" flipped the whole
    // inventory to direct=1.
    if edges.is_empty() { return; }
    // Mixed SBOMs (some ecosystems graphed, others not) must only refine
    // ecosystems that actually have edge coverage — otherwise every npm
    // package in a repo that also has a Cargo.lock gets flipped to direct.
    let mut covered: std::collections::HashSet<String> = Default::default();
    let ids: std::collections::HashSet<&str> = components.iter().map(|c| c.id.as_str()).collect();
    for (from, to) in edges {
        // edges reference component ids; the ecosystem lookup below uses the
        // same ids, so unknown refs simply contribute nothing
        if ids.contains(from.as_str()) || ids.contains(to.as_str()) {
            if let Some(c) = components.iter().find(|c| &c.id == from) { covered.insert(c.ecosystem.clone()); }
            if let Some(c) = components.iter().find(|c| &c.id == to) { covered.insert(c.ecosystem.clone()); }
        }
    }
    let roots: Vec<String> = components.iter().filter(|c| c.is_container || c.direct).map(|c| c.id.clone()).collect();
    let incoming: Vec<String> = edges.iter().map(|(_, to)| to.clone()).collect();
    for c in components.iter_mut() {
        if covered.contains(&c.ecosystem)
            && !roots.iter().any(|r| r == &c.id)
            && !incoming.iter().any(|t| t == &c.id)
        {
            c.direct = true;
        }
    }
}

/// Export components as CycloneDX JSON for a project.
pub fn export_cyclonedx(project: &Project, components: &[Component], edges: &[(String, String)], findings: &[Finding]) -> Value {
    export_cyclonedx_with_metadata(project, components, edges, findings, &[])
}

/// Export with the optional metadata sidecar used by standalone-SBOM merges.
/// Existing callers keep the original function and therefore keep their
/// previous output shape when no sidecar is supplied.
pub fn export_cyclonedx_with_metadata(
    project: &Project,
    components: &[Component],
    edges: &[(String, String)],
    findings: &[Finding],
    component_metadata: &[(String, serde_json::Map<String, Value>)],
) -> Value {
    let comps: Vec<Value> = components.iter().map(|c| {
        let mut o = serde_json::json!({
            "type": if c.is_container { "container" } else { "library" },
            "bom-ref": c.id,
            "name": c.name,
            "version": c.version,
        });
        if let Some(p) = &c.purl { o["purl"] = Value::String(p.clone()); }
        if let Some(cpe) = &c.cpe { o["cpe"] = Value::String(cpe.clone()); }
        if let Some(l) = &c.license { o["licenses"] = serde_json::json!([{"license": {"name": l}}]); }
        let mut properties = vec![
            serde_json::json!({"name": "ephemora:ecosystem", "value": c.ecosystem}),
            serde_json::json!({"name": "ephemora:direct", "value": c.direct.to_string()}),
            serde_json::json!({"name": "syft:package:foundBy", "value": c.found_by.clone().unwrap_or_default()}),
        ];
        if let Some((_, metadata)) = component_metadata.iter().find(|(id, _)| id == &c.id) {
            for (key, value) in metadata {
                let value = match value {
                    Value::String(value) => value.clone(),
                    Value::Bool(value) => value.to_string(),
                    Value::Number(value) => value.to_string(),
                    _ => continue,
                };
                properties.push(serde_json::json!({"name": format!("ephemora:{key}"), "value": value}));
            }
        }
        o["properties"] = Value::Array(properties);
        o
    }).collect();
    let deps: Vec<Value> = components.iter().map(|c| {
        let ons: Vec<Value> = edges.iter().filter(|(f, _)| f == &c.id).map(|(_, t)| Value::String(t.clone())).collect();
        serde_json::json!({"ref": c.id, "dependsOn": ons})
    }).collect();
    let vulns: Vec<Value> = findings.iter().map(|f| {
        serde_json::json!({
            "id": f.cve_id.clone().unwrap_or_else(|| f.vuln_id.clone()),
            "source": {"name": f.engine},
            "ratings": [{"severity": f.severity, "score": f.score}],
            "affects": [{"ref": f.component_id}],
            "analysis": {"state": match f.status.as_str() { "resolved" if f.verified_at.is_some() => "resolved", "resolved" => "in_triage", "ignored" => "not_affected", "in_progress" => "in_triage", _ => "exploitable" }, "detail": f.notes.clone().unwrap_or_default()},
            "properties": [{"name": "ephemora:status", "value": f.status}, {"name": "ephemora:engine", "value": f.engine}]
        })
    }).collect();
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": crate::db::now(),
            "tools": {"components": [{"type": "application", "name": "EPHEMORA TRACE", "version": env!("CARGO_PKG_VERSION")}]},
            "component": {"type": "application", "name": project.name, "bom-ref": project.id}
        },
        "components": comps,
        "dependencies": deps,
        "vulnerabilities": vulns
    })
}

pub fn export_spdx(project: &Project, components: &[Component]) -> Value {
    let ts = format_datetime_seconds_utc(now_utc());
    let pkgs: Vec<Value> = components.iter().enumerate().map(|(i, c)| {
        let mut o = serde_json::json!({
            "SPDXID": format!("SPDXRef-Package-{i}"),
            "name": c.name,
            "versionInfo": c.version.clone().unwrap_or_default(),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": c.license.clone().unwrap_or_else(|| "NOASSERTION".into()),
            "licenseDeclared": c.license.clone().unwrap_or_else(|| "NOASSERTION".into()),
            "supplier": "NOASSERTION",
        });
        if let Some(p) = &c.purl {
            o["externalRefs"] = serde_json::json!([{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": p}]);
        }
        o
    }).collect();
    serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": project.name,
        "documentNamespace": format!("https://ephemora.local/spdx/{}/{}", project.id, uuid::Uuid::new_v4()),
        "creationInfo": {"created": ts, "creators": [format!("Tool: EPHEMORA TRACE-{}", env!("CARGO_PKG_VERSION"))]},
        "packages": pkgs
    })
}

/// P2.16: export findings as a CONFORMANT CycloneDX 1.5 VEX document.
///
/// The previous format was an OpenVEX-flavoured JSON-LD that no external tool
/// could consume: `products[].@id` carried internal database ids, a bare
/// empty-string `justification` violated the OpenVEX enum, and nothing
/// validated against either spec. CycloneDX 1.5 was chosen over a repaired
/// OpenVEX because the existing data model maps onto its vulnerability
/// vocabulary one to one (ratings ← severity/score, analysis.state ← status +
/// verified_at, analysis.detail ← ignore reason/notes, recommendation ← fix
/// versions, workaround ← workaround, source ← engine), because the same
/// status→state mapping already exists in `export_cyclonedx`, and because a
/// CycloneDX document can carry the affected components (with purls) so that
/// `affects[].ref` resolves to real identities instead of internal ids.
///
/// Conformance notes: `analysis.state`/`ratings.severity` stay inside the
/// CycloneDX enums, an empty `justification` is never emitted (a CycloneDX
/// justification enum cannot be derived from free-text reasons — it is only
/// emitted when the ignore decision explicitly carries one, validated against
/// the CycloneDX 1.5 enumeration at the API boundary, see Diana#7), and absent
/// fields are omitted rather than emitted empty. The remediation state EPHEMORA
/// TRACE tracks beyond the spec (raw status, engine, verification) stays
/// available as `ephemora:*` properties.
/// The ignore governance of one advisory (its `ignored_vulns` row) as the
/// VEX export consumes it (F5): the reason backs a `not_affected` claim, the
/// review/expiry dates ride along as `ephemora:review-by` / `ephemora:expires`
/// properties, and the optional structured `justification` (Diana#7) is
/// exported as `analysis.justification` and justifies `not_affected` like a
/// reason does. All fields nullable — NULL means "not set".
#[derive(Debug, Clone, Default)]
pub struct VexIgnore {
    pub reason: Option<String>,
    pub review_by: Option<String>,
    pub expires_at: Option<String>,
    /// Diana#7: optional CycloneDX `analysis.justification` enum value
    /// (validated against the CycloneDX 1.5 enumeration at the API boundary).
    pub justification: Option<String>,
}

impl From<String> for VexIgnore {
    /// The plain reason-only form — the CLI's VEX export passes a
    /// `HashMap<String, String>`; the governance dates stay unset. An empty
    /// reason is filtered out downstream, exactly as before.
    fn from(reason: String) -> Self { VexIgnore { reason: Some(reason), ..Default::default() } }
}

pub fn export_vex<V>(project: &Project, components: &[Component], findings: &[Finding], ignore_reasons: &std::collections::HashMap<String, V>) -> Value
where
    V: Clone + Into<VexIgnore>,
{
    // Normalize to the governance form once: plain reason maps (the CLI)
    // and full governance maps (the API) both land here.
    let governance: std::collections::HashMap<String, VexIgnore> = ignore_reasons.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
    // Only components with findings go into the document — this is a VEX, not
    // an inventory — so every affects[].ref resolves within the same file.
    let affected: std::collections::HashSet<&str> = findings.iter().map(|f| f.component_id.as_str()).collect();
    let comps: Vec<Value> = components.iter().filter(|c| affected.contains(c.id.as_str())).map(|c| {
        let mut o = serde_json::json!({
            "type": if c.is_container { "container" } else { "library" },
            "bom-ref": c.id,
            "name": c.name,
        });
        if let Some(v) = &c.version { o["version"] = Value::String(v.clone()); }
        if let Some(p) = &c.purl { o["purl"] = Value::String(p.clone()); }
        o
    }).collect();
    let vulns: Vec<Value> = findings.iter().map(|f| {
        // The ignore governance (ignored_vulns, keyed by whatever id the user
        // ignored with) is the evidence for not_affected and wins over the
        // user's free-text notes.
        let ignore = f.cve_id.as_deref().and_then(|c| governance.get(c))
            .or_else(|| governance.get(&f.vuln_id));
        let reason = ignore.and_then(|g| g.reason.as_deref()).map(str::trim).filter(|s| !s.is_empty());
        let detail = reason.or_else(|| f.notes.as_deref().map(str::trim).filter(|s| !s.is_empty()));
        // Diana#7: the structured CycloneDX justification (when the ignore
        // decision explicitly carries one) justifies `not_affected` just like
        // a reason does. Without any detail AND without a justification an
        // ignore stays in_triage — unchanged behaviour (F5).
        let justification = ignore.and_then(|g| g.justification.as_deref()).map(str::trim).filter(|s| !s.is_empty());
        // Same status→state mapping as export_cyclonedx: an unverified
        // "resolved" must not claim `resolved` to external consumers.
        // F5: an ignored finding WITHOUT any detail (no reason, no notes) and
        // without a justification must not claim `not_affected` either —
        // nothing is being asserted without a reason.
        let state = match f.status.as_str() {
            "resolved" if f.verified_at.is_some() => "resolved",
            "resolved" => "in_triage",
            "ignored" if detail.is_none() && justification.is_none() => "in_triage",
            "ignored" => "not_affected",
            "in_progress" => "in_triage",
            _ => "exploitable",
        };
        let mut analysis = serde_json::json!({ "state": state });
        if let Some(d) = detail { analysis["detail"] = Value::String(d.to_string()); }
        // a justification is only meaningful on a not_affected claim
        if state == "not_affected" {
            if let Some(j) = justification { analysis["justification"] = Value::String(j.to_string()); }
        }
        let mut v = serde_json::json!({
            "id": f.canonical_id(),
            "source": {"name": f.engine},
            "ratings": f.score.map(|s| serde_json::json!([{"severity": f.severity, "score": s}])).unwrap_or_else(|| serde_json::json!([{"severity": f.severity}])),
            "analysis": analysis,
            "affects": [{"ref": f.component_id}],
            "properties": [
                {"name": "ephemora:status", "value": f.status},
                {"name": "ephemora:engine", "value": f.engine},
                {"name": "ephemora:verified", "value": f.verified_at.is_some().to_string()},
            ],
        });
        // F5: the governance dates of the ignore decision ride along as
        // properties, so external consumers see when the acceptance is due
        // for review or expires.
        if let Some(g) = ignore {
            let props = v["properties"].as_array_mut().expect("properties array");
            if let Some(rb) = g.review_by.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                props.push(serde_json::json!({"name": "ephemora:review-by", "value": rb}));
            }
            if let Some(ea) = g.expires_at.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                props.push(serde_json::json!({"name": "ephemora:expires", "value": ea}));
            }
        }
        if let Some(t) = f.cve_title.as_deref().map(str::trim).filter(|t| !t.is_empty()) { v["description"] = Value::String(t.to_string()); }
        if !f.fix_versions.is_empty() { v["recommendation"] = Value::String(format!("Upgrade to {}", f.fix_versions.join(", "))); }
        if let Some(w) = f.workaround.as_deref().map(str::trim).filter(|w| !w.is_empty()) { v["workaround"] = Value::String(w.to_string()); }
        v
    }).collect();
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": crate::db::now(),
            "tools": {"components": [{"type": "application", "name": "EPHEMORA TRACE", "version": env!("CARGO_PKG_VERSION")}]},
            "component": {"type": "application", "bom-ref": project.id, "name": project.name}
        },
        "components": comps,
        "vulnerabilities": vulns
    })
}

/// Try to create a CycloneDX SBOM from a plain directory using Syft. Returns
/// None when Syft is unavailable so callers can fall back to package parsers.
pub async fn generate_sbom_text(target: &str, is_image: bool, timeout_secs: u64) -> Result<String> {
    generate_with_syft(target, is_image, timeout_secs, &[]).await
}

pub fn engine_name_for_osv() -> &'static str { ENGINE_OSV }
pub fn engine_name_for_syft() -> &'static str { ENGINE_SYFT }

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn cyclonedx_parser_maps_ecosystem_purl_and_license() {
        let doc = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1,
            "components": [
                {"type": "library", "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0",
                 "licenses": [{"license": {"name": "Apache-2.0"}}]},
                {"type": "library", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"},
                {"type": "library", "name": "mystery", "version": "0.1.0"}
            ]
        });
        let res = parse_cyclonedx(&doc, "p1");
        assert_eq!(res.components.len(), 3);
        let req = res.components.iter().find(|c| c.name == "requests").unwrap();
        assert_eq!(req.ecosystem, "pypi");
        assert_eq!(req.purl.as_deref(), Some("pkg:pypi/requests@2.31.0"));
        assert_eq!(req.license.as_deref(), Some("Apache-2.0"));
        let lod = res.components.iter().find(|c| c.name == "lodash").unwrap();
        assert_eq!(lod.ecosystem, "npm");
        // a component without purl falls back to the generic ecosystem
        let mys = res.components.iter().find(|c| c.name == "mystery").unwrap();
        assert_eq!(mys.ecosystem, "generic");
        assert!(mys.purl.is_none());
    }

    #[test]
    fn cyclonedx_parser_falls_back_to_purl_version() {
        let doc = json!({
            "bomFormat": "CycloneDX",
            "components": [{"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.3.0"}]
        });
        let res = parse_cyclonedx(&doc, "p1");
        assert_eq!(res.components[0].version.as_deref(), Some("1.3.0"), "version comes from the purl when the field is missing");
    }

    #[test]
    fn spdx_parser_maps_purl_ecosystem_and_license() {
        let doc = json!({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [
                {"name": "jinja2", "versionInfo": "3.1.2", "SPDXID": "SPDXRef-a",
                 "licenseDeclared": "BSD-3-Clause",
                 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/jinja2@3.1.2"}]},
                {"name": "nopurl", "versionInfo": "1.0", "SPDXID": "SPDXRef-b", "licenseDeclared": "NOASSERTION"}
            ]
        });
        let res = parse_spdx(&doc, "p1");
        assert_eq!(res.components.len(), 2);
        let jin = res.components.iter().find(|c| c.name == "jinja2").unwrap();
        assert_eq!(jin.ecosystem, "pypi");
        assert_eq!(jin.purl.as_deref(), Some("pkg:pypi/jinja2@3.1.2"));
        assert_eq!(jin.license.as_deref(), Some("BSD-3-Clause"));
        let nop = res.components.iter().find(|c| c.name == "nopurl").unwrap();
        assert_eq!(nop.ecosystem, "generic", "SPDX package without purl is generic");
        assert_eq!(nop.license, None, "NOASSERTION is not a license");
    }

    #[test]
    fn metadata_entries_read_cyclonedx_properties() {
        let doc = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{
                "bom-ref": "pkg-1", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0",
                "properties": [
                    {"name": "ephemora:install_path", "value": "/opt/demo"},
                    {"name": "owner_user", "value": "root"},
                    {"name": "owner_group", "value": "wheel"},
                    {"name": "managed_by", "value": "system"},
                    {"name": "affected_range", "value": "< 2.0"},
                    {"name": "usage_signal", "value": "internal-only"},
                    {"name": "upgrade_blocked", "value": "true"},
                    {"name": "remediation_constraint", "value": "pinned"},
                    {"name": "system_managed", "value": "true"}
                ]
            }]
        });
        let entries = metadata_entries_from_value(&doc);
        assert_eq!(entries.len(), 1);
        let metadata = &entries[0].metadata;
        assert_eq!(metadata.get("location"), Some(&json!("/opt/demo")));
        assert_eq!(metadata.get("owner_user"), Some(&json!("root")));
        assert_eq!(metadata.get("owner_group"), Some(&json!("wheel")));
        assert_eq!(metadata.get("managed_by"), Some(&json!("system")));
        assert_eq!(metadata.get("affected_range"), Some(&json!("< 2.0")));
        assert_eq!(metadata.get("usage_signal"), Some(&json!("internal-only")));
        assert_eq!(metadata.get("upgrade_blocked"), Some(&json!(true)));
        assert_eq!(metadata.get("remediation_constraint"), Some(&json!("pinned")));
        assert_eq!(metadata.get("system_managed"), Some(&json!(true)));
    }

    #[test]
    fn metadata_entries_read_spdx_refs_and_reject_unknown_or_conflicts() {
        let doc = json!({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [{
                "SPDXID": "SPDXRef-pkg", "name": "demo", "versionInfo": "1.0.0",
                "externalRefs": [
                    {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/demo@1.0.0"},
                    {"referenceCategory": "EPHEMORA", "referenceType": "ephemora:install_path", "referenceLocator": "/opt/spdx"},
                    {"referenceCategory": "EPHEMORA", "referenceType": "owner", "referenceLocator": "one"},
                    {"referenceCategory": "EPHEMORA", "referenceType": "owner", "referenceLocator": "two"},
                    {"referenceCategory": "EPHEMORA", "referenceType": "upgrade_blocked", "referenceLocator": "NOASSERTION"}
                ]
            }]
        });
        let entries = metadata_entries_from_value(&doc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].purl.as_deref(), Some("pkg:npm/demo@1.0.0"));
        assert_eq!(entries[0].metadata.get("location"), Some(&json!("/opt/spdx")));
        assert!(!entries[0].metadata.contains_key("owner"), "conflicting owners stay unknown");
        assert!(!entries[0].metadata.contains_key("upgrade_blocked"), "NOASSERTION is not a boolean");
        assert!(!entries[0].metadata.contains_key("purl"), "identity references are not metadata");
    }

    /// A test double for `syft`: behaviour comes from a `.fake-syft` marker
    /// next to the script (first line = exit code, rest = body written to the
    /// `cyclonedx-json=<path>` target). Without a marker it answers a valid
    /// empty CycloneDX document.
    #[cfg(unix)]
    fn fake_syft(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("fake-syft");
        std::fs::write(&script, "#!/bin/sh\n\
if [ \"$1\" = \"version\" ]; then echo \"syft 0.0.0-testdouble\"; exit 0; fi\n\
out=\"\"\nfor a in \"$@\"; do case \"$a\" in cyclonedx-json=*) out=\"${a#cyclonedx-json=}\";; esac; done\n\
marker=\"$(dirname \"$0\")/.fake-syft\"\n\
if [ -f \"$marker\" ]; then code=$(head -n 1 \"$marker\"); if [ -n \"$out\" ]; then tail -n +2 \"$marker\" > \"$out\"; fi; exit \"$code\"; fi\n\
printf '{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\"components\":[]}' > \"$out\"; exit 0\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        script.to_string_lossy().to_string()
    }

    static SYFT_OVERRIDE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    struct SyftOverrideGuard;
    impl Drop for SyftOverrideGuard { fn drop(&mut self) { std::env::remove_var("EPHEMORA_SYFT_PATH"); } }

    /// D3: syft only counts when it exits 0 AND produced a parseable report.
    /// Before D3 the exit code was ignored entirely — a non-zero exit with a
    /// valid-looking file in place returned `Ok` (this test was red).
    #[cfg(unix)]
    #[tokio::test]
    async fn syft_only_exit_zero_with_parseable_report_is_complete() {
        let _lock = SYFT_OVERRIDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        const VALID: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[]}"#;
        {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("EPHEMORA_SYFT_PATH", fake_syft(dir.path()));
            let _guard = SyftOverrideGuard;
            assert!(generate_with_syft("dir:/tmp/x", false, 30, &[]).await.is_ok(), "exit 0 + parseable report is complete");
        }
        {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("EPHEMORA_SYFT_PATH", fake_syft(dir.path()));
            let _guard = SyftOverrideGuard;
            std::fs::write(dir.path().join(".fake-syft"), "0\nnot json").unwrap();
            assert!(generate_with_syft("dir:/tmp/x", false, 30, &[]).await.is_err(), "exit 0 + unparsable report is incomplete");
        }
        for code in [1, 2, 100] {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("EPHEMORA_SYFT_PATH", fake_syft(dir.path()));
            let _guard = SyftOverrideGuard;
            std::fs::write(dir.path().join(".fake-syft"), format!("{code}\n{VALID}")).unwrap();
            assert!(generate_with_syft("dir:/tmp/x", false, 30, &[]).await.is_err(), "exit {code} with a parseable report is incomplete");
        }
    }

    #[test]
    fn parse_sbom_validates_content_not_extension() {
        // content decides the format — an unknown JSON document is rejected
        let err = parse_sbom(r#"{"some": "random config"}"#, "p1").unwrap_err();
        assert!(format!("{err:#}").contains("Unrecognised SBOM format"));
        // SPDX content is recognised by spdxVersion even without bomFormat
        let res = parse_sbom(r#"{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": []}"#, "p1").unwrap();
        assert_eq!(res.format, "SPDX");
        // CycloneDX content is recognised by bomFormat
        let res = parse_sbom(r#"{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}"#, "p1").unwrap();
        assert_eq!(res.format, "CycloneDX");
    }

    /// Syft's actual CycloneDX license shapes flow into the component record
    /// (S16): `{"license": {"id": …}}` (what syft emits for npm packages), a
    /// bare license `name`, and an SPDX `expression`. A component without any
    /// licenses key stays None — unknown must not become a placeholder.
    #[test]
    fn cyclonedx_parser_accepts_syft_license_shapes() {
        let doc = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [
                {"type": "library", "name": "accepts", "version": "1.3.9", "purl": "pkg:npm/accepts@1.3.9",
                 "licenses": [{"license": {"id": "MIT"}}]},
                {"type": "library", "name": "styled", "version": "1.0.0", "purl": "pkg:npm/styled@1.0.0",
                 "licenses": [{"license": {"name": "MIT License"}}]},
                {"type": "library", "name": "dual", "version": "2.0.0", "purl": "pkg:cargo/dual@2.0.0",
                 "licenses": [{"expression": "MIT OR Apache-2.0"}]}
            ]
        });
        let res = parse_cyclonedx(&doc, "p1");
        let by_name = |n: &str| res.components.iter().find(|c| c.name == n).unwrap();
        assert_eq!(by_name("accepts").license.as_deref(), Some("MIT"), "syft emits license.id for npm packages");
        assert_eq!(by_name("styled").license.as_deref(), Some("MIT License"), "license.name is honored");
        assert_eq!(by_name("dual").license.as_deref(), Some("MIT OR Apache-2.0"), "SPDX expression is honored");
    }

    /// End-to-end document chain (the scan pipeline re-parses the stored
    /// SBOM text): a Syft-shaped CycloneDX document carries licenses through
    /// parse → export → parse unchanged, so what store_inventory persists is
    /// exactly what syft reported.
    #[test]
    fn license_survives_parse_export_parse_roundtrip() {
        let doc = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [
                {"type": "library", "name": "accepts", "version": "1.3.9", "purl": "pkg:npm/accepts@1.3.9",
                 "licenses": [{"license": {"id": "MIT"}}]},
                {"type": "library", "name": "adler2", "version": "2.0.1", "purl": "pkg:cargo/adler2@2.0.1"}
            ]
        });
        let parsed = parse_cyclonedx(&doc, "p1");
        let project = Project { id: "p1".into(), name: "Repo".into(), ..Default::default() };
        let exported = export_cyclonedx(&project, &parsed.components, &parsed.edges, &[]);
        // the exported document carries the license exactly once …
        let comps = exported["components"].as_array().unwrap();
        let acc = comps.iter().find(|c| c["name"] == "accepts").unwrap();
        assert_eq!(acc["licenses"], json!([{"license": {"name": "MIT"}}]), "license is exported for the component");
        let adl = comps.iter().find(|c| c["name"] == "adler2").unwrap();
        assert!(adl.get("licenses").is_none(), "component without license must not grow a placeholder licenses field");
        // … and survives a re-parse (what run_scan_inner does with sbom_text)
        let reparsed = parse_cyclonedx(&exported, "p1");
        assert_eq!(reparsed.components.iter().find(|c| c.name == "accepts").unwrap().license.as_deref(), Some("MIT"));
        assert_eq!(reparsed.components.iter().find(|c| c.name == "adler2").unwrap().license, None);
    }

    /// SPDX export: a known license fills licenseConcluded/licenseDeclared, an
    /// unknown one stays the SPDX-conformant NOASSERTION (never empty).
    #[test]
    fn spdx_export_uses_license_or_noassertion() {
        let mk = |lic: Option<&str>| Component { name: "x".into(), ecosystem: "npm".into(), license: lic.map(|s| s.to_string()), ..Default::default() };
        let project = Project { id: "p1".into(), name: "Repo".into(), ..Default::default() };
        let with = export_spdx(&project, &[mk(Some("MIT"))]);
        assert_eq!(with["packages"][0]["licenseConcluded"], "MIT");
        assert_eq!(with["packages"][0]["licenseDeclared"], "MIT");
        let without = export_spdx(&project, &[mk(None)]);
        assert_eq!(without["packages"][0]["licenseConcluded"], "NOASSERTION");
        assert_eq!(without["packages"][0]["licenseDeclared"], "NOASSERTION");
    }

    // ---------------- P2.16: CycloneDX VEX export ----------------

    fn vex_project() -> Project { Project { id: "proj-1".into(), name: "Storefront".into(), ..Default::default() } }

    fn vex_comp(id: &str, name: &str, version: &str, purl: Option<&str>) -> Component {
        Component { id: id.into(), project_id: "proj-1".into(), name: name.into(), version: Some(version.into()), ecosystem: "npm".into(), purl: purl.map(|p| p.into()), ..Default::default() }
    }

    fn vex_finding(id: &str, comp_id: &str, vuln: &str, cve: Option<&str>, status: &str) -> Finding {
        Finding { id: id.into(), project_id: "proj-1".into(), component_id: comp_id.into(), component_name: "vite".into(), vuln_id: vuln.into(), cve_id: cve.map(|c| c.into()), engine: "osv-scanner".into(), severity: "high".into(), status: status.into(), status_changed_at: "2026-12-17T10:00:00.000Z".into(), ..Default::default() }
    }

    fn reasons(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, VexIgnore> {
        pairs.iter().map(|(k, v)| (k.to_string(), VexIgnore { reason: Some(v.to_string()), ..Default::default() })).collect()
    }

    /// The exported document is a valid CycloneDX 1.5 envelope with the
    /// required keys, stays inside the CycloneDX enums, and resolves every
    /// affects[].ref inside the same document.
    #[test]
    fn vex_export_is_cyclonedx_1_5_document() {
        let comps = vec![vex_comp("c1", "vite", "5.4.21", Some("pkg:npm/vite@5.4.21")), vex_comp("c2", "clean", "1.0.0", None)];
        let findings = vec![
            vex_finding("f1", "c1", "GHSA-x", Some("CVE-2026-1"), "open"),
            vex_finding("f2", "c1", "GHSA-y", None, "in_progress"),
        ];
        let doc = export_vex(&vex_project(), &comps, &findings, &std::collections::HashMap::<String, VexIgnore>::default());
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.5");
        assert_eq!(doc["version"], 1);
        assert!(doc["serialNumber"].as_str().unwrap_or("").starts_with("urn:uuid:"), "serialNumber must be a urn:uuid");
        assert_eq!(doc["metadata"]["component"]["bom-ref"], "proj-1");
        // roundtrip through serde: the document must be re-parsable
        let doc: Value = serde_json::from_str(&serde_json::to_string(&doc).unwrap()).unwrap();
        // only the affected component is carried, with its purl as identity
        let comps = doc["components"].as_array().unwrap();
        assert_eq!(comps.len(), 1, "unaffected components stay out of the VEX");
        assert_eq!(comps[0]["bom-ref"], "c1");
        assert_eq!(comps[0]["purl"], "pkg:npm/vite@5.4.21");
        let vulns = doc["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulns.len(), 2);
        let v1 = vulns.iter().find(|v| v["id"] == "CVE-2026-1").unwrap();
        assert_eq!(v1["source"]["name"], "osv-scanner");
        assert_eq!(v1["ratings"][0]["severity"], "high");
        assert_eq!(v1["analysis"]["state"], "exploitable", "open finding is exploitable");
        assert_eq!(v1["affects"][0]["ref"], "c1", "affects refs point at the components array");
        let ids: Vec<&str> = vulns.iter().filter_map(|v| v["affects"][0]["ref"].as_str()).collect();
        assert!(ids.iter().all(|r| comps.iter().any(|c| c["bom-ref"] == *r)), "every affects ref must resolve");
        // the advisory without a CVE falls back to its native id
        assert!(vulns.iter().any(|v| v["id"] == "GHSA-y"));
        assert_eq!(vulns.iter().find(|v| v["id"] == "GHSA-y").unwrap()["analysis"]["state"], "in_triage");
    }

    /// Status → analysis.state mapping mirrors export_cyclonedx, and the
    /// CycloneDX enums are never left (an unverified "resolved" is in_triage,
    /// not a false "resolved" claim to external consumers). F5: an ignored
    /// finding WITH a reason is not_affected, one WITHOUT any detail
    /// (no reason, no notes) stays in_triage — nothing is asserted without
    /// a justification.
    #[test]
    fn vex_export_maps_status_to_cyclonedx_states() {
        let comps = vec![vex_comp("c1", "vite", "5.4.21", None)];
        let mkf = |status: &str, verified: bool| Finding { verified_at: if verified { Some("2026-12-17T11:00:00.000Z".into()) } else { None }, ..vex_finding("f", "c1", "GHSA-s", None, status) };
        let findings = vec![mkf("open", false), mkf("in_progress", false), mkf("resolved", true), mkf("resolved", false),
            // ignored WITH a reason → not_affected
            vex_finding("f", "c1", "GHSA-ig", None, "ignored"),
            // ignored WITHOUT any detail → in_triage (F5)
            vex_finding("f", "c1", "GHSA-ig-bare", None, "ignored")];
        let doc = export_vex(&vex_project(), &comps, &findings, &reasons(&[("GHSA-ig", "not reachable")]));
        let states: Vec<&str> = doc["vulnerabilities"].as_array().unwrap().iter().map(|v| v["analysis"]["state"].as_str().unwrap()).collect();
        assert_eq!(states, vec!["exploitable", "in_triage", "resolved", "in_triage", "not_affected", "in_triage"]);
    }

    /// The ignore reason lands in analysis.detail (never an empty-string
    /// justification), keyed by vuln_id or CVE; findings without a reason keep
    /// a bare analysis object, and user notes are the fallback detail.
    #[test]
    fn vex_export_carries_ignore_reason_as_detail() {
        let comps = vec![vex_comp("c1", "vite", "5.4.21", None)];
        let findings = vec![
            vex_finding("f1", "c1", "GHSA-ig", Some("CVE-2026-9"), "ignored"),
            vex_finding("f2", "c1", "GHSA-note", None, "open"),
            vex_finding("f3", "c1", "GHSA-bare", None, "open"),
        ];
        // f2 carries user notes (fallback detail), f3 has neither
        let findings = vec![
            findings[0].clone(),
            Finding { notes: Some("mitigated at the WAF".into()), ..findings[1].clone() },
            findings[2].clone(),
        ];
        let doc = export_vex(&vex_project(), &comps, &findings, &reasons(&[("CVE-2026-9", "not reachable in this deployment")]));
        let by_id = |id: &str| doc["vulnerabilities"].as_array().unwrap().iter().find(|v| v["id"] == id).unwrap().clone();
        let ig = by_id("CVE-2026-9");
        assert_eq!(ig["analysis"]["state"], "not_affected");
        assert_eq!(ig["analysis"]["detail"], "not reachable in this deployment");
        assert!(ig["analysis"].get("justification").is_none(), "no invented justification enum");
        assert_eq!(by_id("GHSA-note")["analysis"]["detail"], "mitigated at the WAF", "notes are the detail fallback");
        assert!(by_id("GHSA-bare")["analysis"].get("detail").is_none(), "nothing invented when no reason/notes exist");
        assert_eq!(by_id("GHSA-note")["properties"][0]["name"], "ephemora:status");
    }

    /// F5: the ignore governance dates ride along as CycloneDX properties
    /// (`ephemora:review-by`, `ephemora:expires`); an ignored finding without
    /// any detail exports as `in_triage`, never as an unjustified
    /// `not_affected`.
    #[test]
    fn vex_export_carries_governance_properties_and_triages_unjustified_ignores() {
        let comps = vec![vex_comp("c1", "vite", "5.4.21", None)];
        let findings = vec![
            vex_finding("f1", "c1", "GHSA-gov", Some("CVE-2026-42"), "ignored"),
            vex_finding("f2", "c1", "GHSA-bare", None, "ignored"),
        ];
        let mut gov = std::collections::HashMap::new();
        gov.insert("CVE-2026-42".to_string(), VexIgnore {
            reason: Some("not network-exposed".into()),
            review_by: Some("2027-01-31".into()),
            expires_at: Some("2027-06-30".into()),
            ..Default::default()
        });
        let doc = export_vex(&vex_project(), &comps, &findings, &gov);
        let by_id = |id: &str| doc["vulnerabilities"].as_array().unwrap().iter().find(|v| v["id"] == id).unwrap().clone();
        let ig = by_id("CVE-2026-42");
        assert_eq!(ig["analysis"]["state"], "not_affected");
        assert_eq!(ig["analysis"]["detail"], "not network-exposed");
        let props = ig["properties"].as_array().unwrap();
        assert!(props.iter().any(|p| p["name"] == "ephemora:review-by" && p["value"] == "2027-01-31"), "review-by property missing: {props:?}");
        assert!(props.iter().any(|p| p["name"] == "ephemora:expires" && p["value"] == "2027-06-30"), "expires property missing: {props:?}");
        // no governance dates → no properties, and no detail → in_triage
        let bare = by_id("GHSA-bare");
        assert_eq!(bare["analysis"]["state"], "in_triage", "an ignore without any reason must not claim not_affected");
        assert!(bare["analysis"].get("detail").is_none(), "nothing invented when no reason/notes exist");
        let bare_props = bare["properties"].as_array().unwrap();
        assert!(!bare_props.iter().any(|p| p["name"].as_str().unwrap_or("").starts_with("ephemora:review") || p["name"].as_str().unwrap_or("") == "ephemora:expires"), "no governance properties without dates: {bare_props:?}");
    }

    /// Diana#7: a structured CycloneDX justification on the ignore decision is
    /// exported as `analysis.justification` and justifies `not_affected` even
    /// without a free-text reason; without it the behaviour is exactly as
    /// merged (an ignore without reason AND without justification stays
    /// in_triage, no justification key is ever invented).
    #[test]
    fn vex_export_carries_justification_when_present() {
        let comps = vec![vex_comp("c1", "vite", "5.4.21", None)];
        let findings = vec![
            vex_finding("f1", "c1", "GHSA-j1", Some("CVE-2026-77"), "ignored"),
            vex_finding("f2", "c1", "GHSA-j2", None, "ignored"),
        ];
        let mut gov = std::collections::HashMap::new();
        gov.insert("CVE-2026-77".to_string(), VexIgnore { justification: Some("code_not_present".into()), ..Default::default() });
        gov.insert("GHSA-j2".to_string(), VexIgnore::default()); // no detail at all
        let doc = export_vex(&vex_project(), &comps, &findings, &gov);
        let by_id = |id: &str| doc["vulnerabilities"].as_array().unwrap().iter().find(|v| v["id"] == id).unwrap().clone();
        let j1 = by_id("CVE-2026-77");
        assert_eq!(j1["analysis"]["state"], "not_affected");
        assert_eq!(j1["analysis"]["justification"], "code_not_present");
        assert!(j1["analysis"].get("detail").is_none(), "no free-text reason was given");
        let j2 = by_id("GHSA-j2");
        assert_eq!(j2["analysis"]["state"], "in_triage", "an ignore without reason AND without justification stays in_triage (unchanged behaviour)");
        assert!(j2["analysis"].get("justification").is_none(), "no justification key without a justification");
    }

    /// Optional vulnerability enrichment: fix versions become the
    /// recommendation, a workaround and a title are carried, and a finding
    /// without a score keeps a rating with severity only.
    #[test]
    fn vex_export_recommendation_workaround_and_rating() {
        let comps = vec![vex_comp("c1", "vite", "5.4.21", None)];
        let mut f = vex_finding("f1", "c1", "GHSA-fix", Some("CVE-2026-3"), "open");
        f.fix_versions = vec!["6.4.6".into(), "7.0.0".into()];
        f.workaround = Some("disable dev server".into());
        f.cve_title = Some("Vite RCE".into());
        f.score = Some(7.5);
        let doc = export_vex(&vex_project(), &comps, &[f], &std::collections::HashMap::<String, VexIgnore>::default());
        let v = &doc["vulnerabilities"][0];
        assert_eq!(v["recommendation"], "Upgrade to 6.4.6, 7.0.0");
        assert_eq!(v["workaround"], "disable dev server");
        assert_eq!(v["description"], "Vite RCE");
        assert_eq!(v["ratings"][0]["score"], json!(7.5));
        // score-less finding: severity-only rating, no empty score field
        let mut f2 = vex_finding("f2", "c1", "GHSA-noscore", None, "open");
        f2.score = None;
        let doc2 = export_vex(&vex_project(), &comps, &[f2], &std::collections::HashMap::<String, VexIgnore>::default());
        let v2 = &doc2["vulnerabilities"][0];
        assert_eq!(v2["ratings"][0]["severity"], "high");
        assert!(v2["ratings"][0].get("score").is_none(), "no score must not become an empty/zero score");
    }
}
