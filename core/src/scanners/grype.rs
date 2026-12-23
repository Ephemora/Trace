//! Grype adapter. Runs `grype sbom:<file> --by-cve -o json` and normalises
//! matches into `RawFinding`s keyed by package name + version + purl.

use super::{run_cmd, RawFinding, ENGINE_GRYPE};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub struct GrypeMatch {
    pub raw: RawFinding,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub package_type: String,
}

/// Decide from `grype db check` output whether grype will have to download or
/// update its vulnerability database before it can match anything. Tolerant by
/// design: it reads both the JSON output (`-o json`, `"updateAvailable"`,
/// `"needsUpdate"`) and the human-readable text of several grype versions.
/// Negated states ("No update available", `"updateAvailable": false`) win.
pub fn db_check_needs_download(output: &str) -> bool {
    let lower = output.to_lowercase();
    // explicit "all good" states first — "No update available" contains "update available"
    if lower.contains("no update available")
        || lower.contains("\"updateavailable\": false")
        || lower.contains("\"updateavailable\":false")
        || lower.contains("\"needsupdate\": false")
        || lower.contains("\"needsupdate\":false")
    {
        return false;
    }
    if lower.contains("\"updateavailable\": true")
        || lower.contains("\"updateavailable\":true")
        || lower.contains("\"needsupdate\": true")
        || lower.contains("\"needsupdate\":true")
    {
        return true;
    }
    for phrase in [
        "needs update",
        "update available", // "Update available!", "db upgrade available"
        "update required",
        "update is required",
        "requires an update",
        "no installed db version", // first run without a DB
        "update to the latest db", // "You can run 'grype db update' to update to the latest db"
        "vulnerability database is missing",
        "no vulnerability database",
        "database not found",
    ] {
        if lower.contains(phrase) {
            return true;
        }
    }
    false
}

/// Fast, non-fatal pre-check: does grype need to download/refresh its
/// vulnerability database before the scan can match anything?
/// Returns `Some(needs_download)` when the check ran, `None` when it could not
/// run (tool missing, error, timeout) — callers must treat that as "unknown"
/// and must never abort the scan because of it.
pub async fn db_check(timeout_secs: u64) -> Option<bool> {
    let res = run_cmd(ENGINE_GRYPE, &["db".to_string(), "check".to_string()], timeout_secs, &[]).await.ok()?;
    // grype exits 100 when a DB upgrade/update is required (first run or stale DB)
    if res.code == Some(100) {
        return Some(true);
    }
    let combined = format!("{}\n{}", res.stdout, res.stderr);
    Some(db_check_needs_download(&combined))
}

pub async fn run_on_sbom(sbom_path: &str, auto_update: bool, timeout_secs: u64) -> Result<Vec<GrypeMatch>> {
    let dir = super::temp_workdir("grype")?;
    let out = dir.join("grype.json");
    let args = vec![
        "sbom:".to_string() + sbom_path,
        "-o".to_string(), "json".to_string(),
        "--file".to_string(), out.display().to_string(),
        "--by-cve".to_string(),
        "--quiet".to_string(),
    ];
    let envs = if auto_update { vec![] } else { vec![("GRYPE_DB_AUTO_UPDATE".to_string(), "false".to_string())] };
    let res = run_cmd(ENGINE_GRYPE, &args, timeout_secs, &envs).await?;
    // D3: any non-zero exit is incomplete — a report left behind by a failed
    // run is not evidence the scan completed.
    if !res.success {
        return Err(anyhow!("grype exited with {:?}: {}", res.code, res.stderr.trim()));
    }
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let v: Value = serde_json::from_str(&text).map_err(|e| anyhow!("grype output unparsable: {e}"))?;
    Ok(parse(&v))
}

pub fn parse(v: &Value) -> Vec<GrypeMatch> {
    let matches = v.get("matches").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let mut out = Vec::new();
    for m in &matches {
        let a = m.get("artifact").cloned().unwrap_or(Value::Null);
        let vuln = m.get("vulnerability").cloned().unwrap_or(Value::Null);
        let vuln_id = vuln.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
        if vuln_id.is_empty() { continue; }
        let md = m.get("matchDetails").and_then(|d| d.as_array()).and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
        let fix_suggested = md.pointer("/found/fix/suggestedVersion").and_then(|s| s.as_str()).map(|s| s.to_string());
        let fix_state = md.pointer("/found/fix/state").and_then(|s| s.as_str()).map(|s| s.to_string());
        let constraint = md.pointer("/found/versionConstraint").and_then(|s| s.as_str());
        let cve_list: Vec<String> = vuln.get("relatedVulnerabilities").and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|r| r.get("id").and_then(|i| i.as_str()).filter(|i| i.starts_with("CVE-")).map(|s| s.to_string())).collect()).unwrap_or_default();
        let cve_id = if vuln_id.starts_with("CVE-") { Some(vuln_id.clone()) } else { cve_list.into_iter().find(|c| !c.is_empty()) };
        // Alias set asserted by grype for this match: every related vulnerability
        // id plus the native id when it is not itself the canonical CVE. These
        // identifiers never drive the cross-engine merge (see
        // `scan::dedupe_correlated`); they are stored on the finding for display.
        let related_ids: Vec<String> = vuln.get("relatedVulnerabilities").and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|r| r.get("id").and_then(|i| i.as_str()).map(|s| s.to_string())).collect()).unwrap_or_default();
        let mut fixes: Vec<String> = vuln.pointer("/fix/versions").and_then(|f| f.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        if let Some(s) = &fix_suggested { if !fixes.contains(s) { fixes.push(s.clone()); } }
        let severity = crate::models::severity_from_label(vuln.get("severity").and_then(|s| s.as_str()).unwrap_or("")).to_string();
        let score = vuln.get("cvss").and_then(|c| c.as_array()).and_then(|a| a.iter().filter_map(|x| x.pointer("/metrics/baseScore").and_then(|s| s.as_f64())).fold(None, |acc: Option<f64>, x| Some(acc.map(|a| a.max(x)).unwrap_or(x))));
        let epss = vuln.get("epss").and_then(|e| e.as_array()).and_then(|a| a.first()).and_then(|e| e.get("epss").and_then(|v| v.as_f64()));
        let name = a.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
        let version = a.get("version").and_then(|n| n.as_str()).map(|s| s.to_string());
        let purl = a.get("purl").and_then(|n| n.as_str()).map(|s| s.to_string());
        let package_type = a.get("type").and_then(|n| n.as_str()).unwrap_or("generic").to_string();
        let urls: Vec<String> = vuln.get("urls").and_then(|u| u.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        let title = if cve_id.is_some() && vuln_id != cve_id.clone().unwrap_or_default() {
            Some(format!("{} ({})", vuln.get("description").and_then(|d| d.as_str()).unwrap_or("Advisory"), vuln_id))
        } else {
            vuln.get("description").and_then(|d| d.as_str()).map(|s| s.to_string())
        };
        let raw = RawFinding {
            engine: ENGINE_GRYPE.into(),
            vuln_id: vuln_id.clone(),
            cve_id: cve_id.clone(),
            aliases: {
                let mut al: Vec<String> = Vec::new();
                for id in related_ids { if Some(&id) != cve_id.as_ref() && !al.contains(&id) { al.push(id); } }
                if !vuln_id.starts_with("CVE-") && Some(&vuln_id) != cve_id.as_ref() && !al.contains(&vuln_id) { al.push(vuln_id.clone()); }
                al
            },
            severity,
            score,
            epss,
            fixed_versions: fixes,
            fix_state: fix_state.or_else(|| Some(if fix_suggested.is_some() { "fixed".into() } else { "not-fixed".into() })),
            description: vuln.get("description").and_then(|d| d.as_str()).map(|s| s.to_string()),
            title,
            urls,
            matched_rule: {
                let mut parts = vec![];
                if let Some(c) = constraint { parts.push(format!("affected by {c}")); }
                if let Some(m) = md.get("matcher").and_then(|m| m.as_str()) { parts.push(format!("matcher {m}")); }
                if parts.is_empty() { None } else { Some(parts.join(" · ")) }
            },
            component_metadata: super::metadata::scanner_entries(&a),
            kind: super::RawKind::Component,
        };
        out.push(GrypeMatch { raw, name, version, purl, package_type });
    }
    out
}

/// Vulnerability match from OSV-Scanner (used by the same correlation pipeline).
pub fn osv_to_raw(v: &Value, pkg: &Value) -> Option<RawFinding> {
    let parsed = crate::sources::osv::parse_osv(v)?;
    let mut fixed = parsed.fixed.clone();
    // narrow fixed versions to the matching package's ranges
    let pkg_name = pkg.get("name").and_then(|n| n.as_str()).unwrap_or("");
    if let Some(affected) = v.get("affected").and_then(|a| a.as_array()) {
        for a in affected {
            if a.pointer("/package/name").and_then(|n| n.as_str()) == Some(pkg_name) {
                if let Some(ranges) = a.get("ranges").and_then(|r| r.as_array()) {
                    let mut f2 = vec![];
                    for r in ranges {
                        if let Some(events) = r.get("events").and_then(|e| e.as_array()) {
                            for ev in events {
                                if let Some(f) = ev.get("fixed").and_then(|f| f.as_str()) {
                                    if !f2.contains(&f.to_string()) { f2.push(f.to_string()); }
                                }
                            }
                        }
                    }
                    if !f2.is_empty() { fixed = f2; }
                }
            }
        }
    }
    let cve = parsed.cve.clone();
    // Alias set asserted by the OSV record: every id listed in `aliases` plus
    // the record's own id, minus the asserted canonical CVE. Different
    // advisories can cross-list each other's ids; the aliases never drive the
    // cross-engine merge (see `scan::dedupe_correlated`).
    let mut aliases: Vec<String> = Vec::new();
    for a in &parsed.aliases { if Some(a) != cve.as_ref() && !aliases.contains(a) { aliases.push(a.clone()); } }
    if parsed.id != cve.clone().unwrap_or_default() && !aliases.contains(&parsed.id) { aliases.push(parsed.id.clone()); }
    Some(RawFinding {
        engine: super::ENGINE_OSV.into(),
        vuln_id: parsed.id.clone(),
        cve_id: cve.clone(),
        aliases,
        severity: parsed.severity.clone(),
        score: parsed.score,
        epss: None,
        fixed_versions: fixed.clone(),
        fix_state: Some(if fixed.is_empty() { "no-fix".into() } else { "fixed".into() }),
        description: Some(if parsed.details.is_empty() { parsed.summary.clone() } else { parsed.details.clone() }),
        title: Some(if parsed.summary.is_empty() { parsed.id.clone() } else { parsed.summary.clone() }),
        urls: parsed.refs.iter().map(|r| r.url.clone()).collect(),
        matched_rule: Some(format!("vulnerable range for {}", pkg_name)),
        component_metadata: super::metadata::scanner_entries(pkg),
        kind: super::RawKind::Component,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn db_check_parser_detects_required_download() {
        // First run, no DB installed (grype 0.12x human-readable output)
        assert!(db_check_needs_download(
            "No installed DB version found\nUpdated DB version v6.1.10 was built on 2026-12-16T06:19:50Z\nYou can run 'grype db update' to update to the latest db\ndb upgrade available"
        ));
        // Stale DB, human-readable
        assert!(db_check_needs_download("Update available!"));
        // Real grype -o json (update available)
        assert!(db_check_needs_download(
            "{\n \"currentDB\": null,\n \"candidateDB\": {\"schemaVersion\": \"v6.1.10\"},\n \"updateAvailable\": true\n}"
        ));
        // Compact JSON
        assert!(db_check_needs_download("{\"updateAvailable\":true}"));
        // Fake-style QA JSON
        assert!(db_check_needs_download("{\"needsUpdate\": true, \"message\": \"vulnerability DB update required\"}"));
        assert!(db_check_needs_download("{\"needsUpdate\":true}"));
    }

    #[test]
    fn db_check_parser_accepts_fresh_db() {
        // Real grype 0.121.3 outputs (fresh DB)
        assert!(!db_check_needs_download("Installed DB version v6.1.10 was built on 2026-12-16T06:19:50Z\nNo update available"));
        assert!(!db_check_needs_download(
            "{\n \"currentDB\": {\"schemaVersion\": \"v6.1.10\"},\n \"candidateDB\": null,\n \"updateAvailable\": false\n}"
        ));
        // Negation must win over a matching substring
        assert!(!db_check_needs_download("{\"needsUpdate\":false}"));
        // Unrelated / empty output is treated as "no download indicated"
        assert!(!db_check_needs_download(""));
        assert!(!db_check_needs_download("something unrelated happened"));
    }

    #[test]
    fn scanner_metadata_is_explicit_and_advisory_ranges_stay_per_finding() {
        let doc = serde_json::json!({
            "matches": [{
                "artifact": {
                    "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0", "type": "npm",
                    "install_path": "/opt/demo", "versionConstraint": "< 9.0"
                },
                "vulnerability": {"id": "CVE-2024-0001", "severity": "high", "fix": {"versions": ["1.0.1"]}},
                "matchDetails": [{"found": {"versionConstraint": "< 2.0", "fix": {"state": "fixed", "suggestedVersion": "1.0.1"}}}]
            }]
        });
        let matches = parse(&doc);
        assert_eq!(matches.len(), 1);
        let entries = &matches[0].raw.component_metadata;
        assert!(entries.iter().any(|(key, value)| key == "install_path" && value == "/opt/demo"));
        assert!(entries.iter().all(|(key, _)| crate::scanners::metadata::logical_field_for_key(key) != Some("affected_range")), "advisory constraints must not be component metadata");
        assert!(matches[0].raw.matched_rule.as_deref().unwrap_or_default().contains("affected by < 2.0"));
    }

    // --- D3: any non-zero exit is incomplete, whatever the output file holds -

    /// A test double for `grype`: behaviour comes from a `.fake-grype` marker
    /// next to the script (first line = exit code, rest = body written to the
    /// `--file` target). Without a marker it answers a valid empty report.
    #[cfg(unix)]
    fn fake_grype(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("fake-grype");
        std::fs::write(&script, "#!/bin/sh\n\
if [ \"$1\" = \"version\" ]; then echo \"Grype 0.0.0-testdouble\"; exit 0; fi\n\
out=\"\"; prev=\"\"\nfor a in \"$@\"; do if [ \"$prev\" = \"--file\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n\
marker=\"$(dirname \"$0\")/.fake-grype\"\n\
if [ -f \"$marker\" ]; then code=$(head -n 1 \"$marker\"); if [ -n \"$out\" ]; then tail -n +2 \"$marker\" > \"$out\"; fi; exit \"$code\"; fi\n\
printf '{\"matches\":[]}' > \"$out\"; exit 0\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        script.to_string_lossy().to_string()
    }

    static GRYPE_OVERRIDE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    struct GrypeOverrideGuard;
    impl Drop for GrypeOverrideGuard { fn drop(&mut self) { std::env::remove_var("EPHEMORA_GRYPE_PATH"); } }

    #[cfg(unix)]
    #[tokio::test]
    async fn grype_nonzero_exit_is_incomplete_regardless_of_output_file() {
        let _lock = GRYPE_OVERRIDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // exit 0 + valid report: complete.
        {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("EPHEMORA_GRYPE_PATH", fake_grype(dir.path()));
            let _guard = GrypeOverrideGuard;
            assert_eq!(run_on_sbom("sbom.cdx.json", false, 30).await.unwrap().len(), 0, "exit 0 + valid report is complete");
        }
        // exit 0 + unparsable output: incomplete.
        {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("EPHEMORA_GRYPE_PATH", fake_grype(dir.path()));
            let _guard = GrypeOverrideGuard;
            std::fs::write(dir.path().join(".fake-grype"), "0\nnot json").unwrap();
            assert!(run_on_sbom("sbom.cdx.json", false, 30).await.is_err(), "exit 0 + unparsable output is incomplete");
        }
        // Non-zero exits with a perfectly valid output file: still incomplete.
        // Before D3 the `!res.success && !out.exists()` gate accepted them.
        for code in [1, 2, 100] {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("EPHEMORA_GRYPE_PATH", fake_grype(dir.path()));
            let _guard = GrypeOverrideGuard;
            std::fs::write(dir.path().join(".fake-grype"), format!("{code}\n{{\"matches\":[]}}")).unwrap();
            assert!(run_on_sbom("sbom.cdx.json", false, 30).await.is_err(), "exit {code} with a valid output file is incomplete");
        }
    }
}
