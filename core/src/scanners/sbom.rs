//! SBOM generation (Syft, CycloneDX JSON) and import/export for CycloneDX and SPDX.

use crate::models::*;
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
        "scan".to_string(), spec,
        "-o".to_string(), format!("cyclonedx-json={}", out.display()),
        "-q".to_string(),
    ];
    for e in excludes {
        args.push("--exclude".to_string());
        args.push(e.clone());
    }
    let res = run_cmd(ENGINE_SYFT, &args, timeout_secs, &[]).await?;
    let text = std::fs::read_to_string(&out).map_err(|_| anyhow!("syft did not produce an SBOM. {} {}", res.stderr.trim(), res.stdout.trim()));
    let _ = std::fs::remove_dir_all(&dir);
    let text = text?;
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
}

fn cdx_props(v: &Value) -> Vec<(String, String)> {
    v.get("properties").and_then(|p| p.as_array()).map(|a| a.iter().filter_map(|x| Some((x.get("name")?.as_str()?.to_string(), x.get("value")?.as_str()?.to_string()))).collect()).unwrap_or_default()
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
        res.components.push(Component {
            id: crate::db::new_id(), project_id: project_id.to_string(), name, version, ecosystem, purl,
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
        o["properties"] = serde_json::json!([
            {"name": "ephemora:ecosystem", "value": c.ecosystem},
            {"name": "ephemora:direct", "value": c.direct.to_string()},
            {"name": "syft:package:foundBy", "value": c.found_by.clone().unwrap_or_default()},
        ]);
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
    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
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

pub fn export_vex(project: &Project, findings: &[Finding]) -> Value {
    let statements: Vec<Value> = findings.iter().map(|f| {
        serde_json::json!({
            "vulnerability": {"name": f.cve_id.clone().unwrap_or_else(|| f.vuln_id.clone())},
            "products": [{"@id": f.component_id, "subcomponents": [{"@id": f.component_name, "version": f.component_version}]}],
            "status": match f.status.as_str() { "resolved" if f.verified_at.is_some() => "not_affected", "ignored" => "not_affected", _ => "affected" },
            "justification": if f.status == "resolved" { "vulnerable_code_not_present" } else { "" },
            "impact_statement": f.notes.clone().unwrap_or_default(),
            "action_statement": f.workaround.clone().unwrap_or_default(),
            "timestamp": f.status_changed_at,
            "ephemora": {"status": f.status, "verified": f.verified_at.is_some(), "engine": f.engine, "fix": f.fix_versions}
        })
    }).collect();
    serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": format!("https://ephemora.local/vex/{}", uuid::Uuid::new_v4()),
        "author": "EPHEMORA TRACE",
        "timestamp": crate::db::now(),
        "version": 1,
        "statements": statements,
        "@ephemora": {"project": project.name, "note": "OpenVEX generated locally. Status reflects your remediation tracking."}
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
}
