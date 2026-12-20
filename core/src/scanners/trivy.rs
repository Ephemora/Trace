//! Trivy adapter (optional additional analysis). Trivy reports OS and language
//! package vulnerabilities; only findings for packages that are part of the
//! project's recorded inventory are linked to components, the rest are kept
//! as unsupported so no phantom assets are claimed.

use super::{run_cmd, RawFinding, ENGINE_TRIVY};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct TrivyMatch {
    pub raw: RawFinding,
    pub package: String,
    pub version: Option<String>,
    pub purl: Option<String>,
}

pub async fn run_fs(path: &str, timeout_secs: u64) -> Result<Vec<TrivyMatch>> {
    let dir = super::temp_workdir("trivy")?;
    let args = vec![
        "fs".to_string(), "--format".to_string(), "json".to_string(), "--quiet".to_string(),
        "--scanners".to_string(), "vuln".to_string(), "--output".to_string(), dir.join("trivy.json").display().to_string(), "--".to_string(), path.to_string(),
    ];
    let res = run_cmd(ENGINE_TRIVY, &args, timeout_secs, &[]).await?;
    let out = dir.join("trivy.json");
    if !res.success && !out.exists() {
        return Err(anyhow!("trivy exited with {:?}: {}", res.code, res.stderr.trim()));
    }
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let v: Value = serde_json::from_str(&text).map_err(|e| anyhow!("trivy output unparsable: {e}"))?;
    Ok(parse(&v))
}

pub async fn run_image(image: &str, timeout_secs: u64) -> Result<Vec<TrivyMatch>> {
    let dir = super::temp_workdir("trivy")?;
    let out = dir.join("trivy.json");
    let args = vec![
        "image".to_string(), "--format".to_string(), "json".to_string(), "--quiet".to_string(),
        "--scanners".to_string(), "vuln".to_string(), "--output".to_string(), out.display().to_string(), "--".to_string(), image.to_string(),
    ];
    let res = run_cmd(ENGINE_TRIVY, &args, timeout_secs, &[]).await?;
    if !res.success && !out.exists() {
        return Err(anyhow!("trivy exited with {:?}: {}", res.code, res.stderr.trim()));
    }
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let v: Value = serde_json::from_str(&text).map_err(|e| anyhow!("trivy output unparsable: {e}"))?;
    Ok(parse(&v))
}

fn purl_for(ty: &str, name: &str, version: &str) -> Option<String> {
    match ty {
        "npm" => Some(format!("pkg:npm/{name}@{version}")),
        "pip" | "python-pkg" => Some(format!("pkg:pypi/{name}@{version}")),
        "cargo" => Some(format!("pkg:cargo/{name}@{version}")),
        "gomod" => Some(format!("pkg:golang/{name}@{version}")),
        "jar" | "maven" => Some(format!("pkg:maven/{name}@{version}")),
        "nuget" => Some(format!("pkg:nuget/{name}@{version}")),
        "gem" => Some(format!("pkg:gem/{name}@{version}")),
        _ => None,
    }
}

pub fn parse(v: &Value) -> Vec<TrivyMatch> {
    let mut out = Vec::new();
    let results = v.get("Results").and_then(|r| r.as_array()).cloned().unwrap_or_default();
    for r in &results {
        let ty = r.get("Type").and_then(|t| t.as_str()).unwrap_or("").to_string();
        let vulns = r.get("Vulnerabilities").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for vuln in &vulns {
            let id = vuln.get("VulnerabilityID").and_then(|i| i.as_str()).unwrap_or("").to_string();
            if id.is_empty() { continue; }
            if vuln.get("Status").and_then(|s| s.as_str()) == Some("fixed") && vuln.get("FixedVersion").and_then(|f| f.as_str()).map(|s| s.is_empty()).unwrap_or(true) {
                continue;
            }
            let pkg = vuln.get("PkgName").and_then(|p| p.as_str()).unwrap_or("").to_string();
            let version = vuln.get("InstalledVersion").and_then(|p| p.as_str()).map(|s| s.to_string());
            let fixed: Vec<String> = vuln.get("FixedVersion").and_then(|f| f.as_str()).map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
            let score = vuln.pointer("/CVSS/nvd/V3Score").or_else(|| vuln.pointer("/CVSS/redhat/V3Score")).and_then(|s| s.as_f64());
            let severity = crate::models::severity_from_label(vuln.get("Severity").and_then(|s| s.as_str()).unwrap_or("")).to_string();
            let purl = purl_for(&ty, &pkg, version.as_deref().unwrap_or(""));
            out.push(TrivyMatch {
                raw: RawFinding {
                    engine: ENGINE_TRIVY.into(),
                    vuln_id: id.clone(),
                    cve_id: if id.starts_with("CVE-") { Some(id.clone()) } else { None },
                    aliases: vec![],
                    severity,
                    score,
                    epss: None,
                    fixed_versions: fixed.clone(),
                    fix_state: Some(if fixed.is_empty() { "no-fix".into() } else { "fixed".into() }),
                    description: vuln.get("Description").and_then(|d| d.as_str()).map(|s| s.to_string()),
                    title: vuln.get("Title").and_then(|d| d.as_str()).map(|s| s.to_string()),
                    urls: vuln.get("PrimaryURL").and_then(|u| u.as_str()).map(|s| vec![s.to_string()]).unwrap_or_default(),
                    matched_rule: Some(format!("trivy {ty} package match")),
                    component_metadata: super::metadata::scanner_entries(r),
                    kind: super::RawKind::Component,
                },
                package: pkg,
                version,
                purl,
            });
        }
    }
    out
}
