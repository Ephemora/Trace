//! Lockfile / manifest parsers. Used when Syft is not installed: the parsers
//! extract the exact lockfile pins so package vulnerabilities can still be
//! matched. Transitive edges come from lockfiles where they are recorded
//! (package-lock v2/v3, poetry.lock, Cargo.lock) and from Syft otherwise.

use crate::models::AffectedProduct;
use crate::version::at_least;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ParsedPackage {
    pub name: String,
    pub version: Option<String>,
    pub ecosystem: String,
    pub purl: Option<String>,
    pub direct: bool,
    pub found_by: Option<String>,
    /// License as recorded by the manifest itself (S16). Only parsers whose
    /// format actually carries license data set it (npm package-lock v1/v2/v3
    /// `license` fields); formats without license data (Cargo.lock, go.sum, …)
    /// leave it None — a missing license is never invented.
    pub license: Option<String>,
    pub edges: Vec<String>,
}

pub fn parse_manifest(path: &Path, content: &str) -> Result<Vec<ParsedPackage>> {
    let fname = path.file_name().and_then(|f| f.to_str()).unwrap_or("").to_lowercase();
    match fname.as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" => Ok(parse_package_lock(content)),
        "package.json" => Ok(parse_package_json(content)),
        "yarn.lock" => Ok(parse_yarn_lock(content)),
        "pnpm-lock.yaml" => Ok(parse_pnpm_lock(content)),
        "requirements.txt" => Ok(parse_requirements(content)),
        "poetry.lock" => Ok(parse_poetry_lock(content)),
        "pyproject.toml" => Ok(parse_pyproject(content)),
        "pipfile.lock" => Ok(parse_pipfile_lock(content)),
        "cargo.lock" => Ok(parse_cargo_lock(content)),
        "cargo.toml" => Ok(parse_cargo_toml(content)),
        "go.mod" => Ok(parse_go_mod(content)),
        "go.sum" => Ok(parse_go_sum(content)),
        "pom.xml" => Ok(parse_pom(content)),
        "packages.lock.json" => Ok(parse_nuget_lock(content)),
        "gemfile.lock" => Ok(parse_gemfile_lock(content)),
        "composer.lock" => Ok(parse_composer_lock(content)),
        f if f.ends_with(".csproj") || f == "directory.packages.props" => Ok(parse_csproj(content)),
        f if f.ends_with(".gradle") || f.ends_with(".gradle.kts") => Ok(parse_gradle(content)),
        _ => Err(anyhow!("unsupported manifest file {fname}")),
    }
}

// All entries lowercase: `is_manifest` lowercases the incoming filename, so
// mixed-case entries ("Cargo.lock", "Gemfile.lock", …) could never match and
// those ecosystems were silently skipped by find_manifests.
pub const SUPPORTED_FILES: [&str; 17] = [
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "poetry.lock", "pyproject.toml", "pipfile.lock",
    "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts",
    "packages.lock.json", "gemfile.lock",
];

pub fn is_manifest(fname: &str) -> bool {
    let f = fname.to_lowercase();
    SUPPORTED_FILES.contains(&f.as_str()) || f.ends_with(".csproj") || f == "composer.lock" || f == "directory.packages.props"
}

#[test]
fn is_manifest_accepts_mixed_case_lockfiles() {
    // Regression: cargo/pip/gem lockfiles were skipped because the allowlist
    // mixed case while the input is lowercased.
    assert!(is_manifest("Cargo.lock"));
    assert!(is_manifest("Cargo.toml"));
    assert!(is_manifest("Pipfile.lock"));
    assert!(is_manifest("Gemfile.lock"));
    assert!(is_manifest("cargo.lock"));
    assert!(is_manifest("package-lock.json"));
    assert!(!is_manifest("vite.config.ts"));
}

fn npm_purl(name: &str, version: &str) -> String {
    format!("pkg:npm/{}@{}", name.replace('@', "%40"), version)
}

fn parse_package_lock(content: &str) -> Vec<ParsedPackage> {
    let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let mut out = Vec::new();
    let root_name = v.pointer("/name").and_then(|n| n.as_str()).unwrap_or("").to_string();
    if let Some(pkgs) = v.get("packages").and_then(|p| p.as_object()) {
        // v2/v3 lockfile
        let root_deps: Vec<String> = v.pointer("/packages//dependencies").and_then(|d| d.as_object()).map(|o| o.keys().cloned().collect()).unwrap_or_default();
        let mut contrib: Vec<String> = v.pointer("/packages//devDependencies").and_then(|d| d.as_object()).map(|o| o.keys().cloned().collect()).unwrap_or_default();
        let all_direct: Vec<String> = root_deps.iter().chain(contrib.iter()).cloned().collect();
        let mut idx: Vec<(String, String)> = Vec::new(); // node_modules path -> purl
        for (p, info) in pkgs {
            if p.is_empty() { continue; }
            let Some(pos) = p.rfind("node_modules/") else { continue };
            let name = p[pos + "node_modules/".len()..].to_string();
            let version = info.get("version").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if version.is_empty() { continue; }
            let resolved = info.get("resolved").and_then(|x| x.as_str()).unwrap_or("");
            if resolved.starts_with("file:") || info.get("link").and_then(|l| l.as_bool()).unwrap_or(false) { continue; }
            let purl = npm_purl(&name, &version);
            idx.push((p.clone(), purl.clone()));
            if out.iter().any(|x: &ParsedPackage| x.purl.as_deref() == Some(purl.as_str())) { continue; }
            let direct = *p == format!("node_modules/{name}") && all_direct.iter().any(|d| d == &name);
            // Keep the full package name including the npm scope: `@babel/core`
            // must not become `core`. Stripping the scope made vulnerability
            // matchers collide with unrelated unscoped packages (e.g. malware
            // advisories published under the bare name).
            // S16: lockfileVersion 2/3 entries carry the package's `license`
            // (string) as npm recorded it at install time — taken over as-is.
            // A missing/null/object-valued field yields None: nothing invented.
            let license = info.get("license").and_then(|x| x.as_str()).map(|s| s.to_string()).filter(|s| !s.is_empty());
            out.push(ParsedPackage {
                name: name.clone(),
                version: Some(version), ecosystem: "npm".into(), purl: Some(purl), direct,
                found_by: Some("npm package-lock.json parser".into()), license, edges: Vec::new(),
            });
        }
        // direct edges from the root
        if !root_name.is_empty() {
            for d in &all_direct {
                let key = format!("node_modules/{d}");
                if let Some((_, purl)) = idx.iter().find(|(p, _)| p == &key) {
                    if let Some(c) = out.iter_mut().find(|c| c.purl.as_deref() == Some(purl.as_str())) { c.direct = true; }
                }
            }
        }
        contrib.clear();
    } else if let Some(deps) = v.get("dependencies").and_then(|d| d.as_object()) {
        // v1 lockfile: nested dependencies
        fn walk(deps: &serde_json::Map<String, Value>, out: &mut Vec<ParsedPackage>, direct: bool) {
            for (name, info) in deps {
                let Some(version) = info.get("version").and_then(|v| v.as_str()) else { continue };
                let purl = npm_purl(name, version);
                let exists = out.iter().any(|x| x.purl.as_deref() == Some(purl.as_str()));
                if !exists {
                    // S16: v1 entries may also record a license string.
                    let license = info.get("license").and_then(|x| x.as_str()).map(|s| s.to_string()).filter(|s| !s.is_empty());
                    out.push(ParsedPackage { name: name.clone(), version: Some(version.to_string()), ecosystem: "npm".into(), purl: Some(purl), direct, found_by: Some("npm package-lock.json parser".into()), license, edges: Vec::new() });
                }
                if let Some(req) = info.get("requires").and_then(|r| r.as_object()) {
                    let parent = npm_purl(name, version);
                    for (dn, dr) in req {
                        let dv = dr.as_str().unwrap_or("").trim_start_matches(|c: char| !c.is_ascii_digit());
                        if dv.is_empty() { continue; }
                        let target = npm_purl(dn, dv);
                        if let Some(p) = out.iter_mut().find(|x| x.purl.as_deref() == Some(parent.as_str())) {
                            p.edges.push(target.clone());
                        }
                    }
                }
                if let Some(sub) = info.get("dependencies").and_then(|d| d.as_object()) {
                    walk(sub, out, false);
                }
            }
        }
        walk(deps, &mut out, true);
    }
    out
}

fn parse_package_json(content: &str) -> Vec<ParsedPackage> {
    let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let mut out = Vec::new();
    for key in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(deps) = v.get(key).and_then(|d| d.as_object()) {
            for (name, range) in deps {
                let range = range.as_str().unwrap_or("").trim();
                // only exact pins are recorded; ranges are not installed versions
                if range.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) && range.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    out.push(ParsedPackage { name: name.clone(), version: Some(range.to_string()), ecosystem: "npm".into(), purl: Some(npm_purl(name, range)), direct: true, found_by: Some("package.json (exact pin only)".into()), license: None, edges: vec![] });
                }
            }
        }
    }
    out
}

fn parse_yarn_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let mut current: Option<String> = None;
    for line in content.lines() {
        let l = line.trim();
        if !line.starts_with(' ') && l.ends_with(':') && l.contains('@') {
            let first = l.trim_end_matches(':').split(',').next().unwrap_or("").trim().trim_matches('"');
            current = first.rsplitn(2, '@').nth(1).map(|s| s.to_string());
        } else if let Some(rest) = l.strip_prefix("version ") {
            if let Some(name) = &current {
                let ver = rest.trim().trim_matches('"');
                let purl = npm_purl(name, ver);
                if !out.iter().any(|x| x.purl.as_deref() == Some(purl.as_str())) {
                    out.push(ParsedPackage {
                        // keep the npm scope: yarn keys are "@scope/name@range" and
                        // rsplitn on '@' already left us with "@scope/name"
                        name: name.clone(), version: Some(ver.to_string()), ecosystem: "npm".into(),
                        purl: Some(purl), direct: true, found_by: Some("yarn.lock parser".into()), license: None, edges: vec![],
                    });
                }
            }
        }
    }
    out
}

fn parse_pnpm_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in content.lines() {
        if line.starts_with("packages:") || line.starts_with("snapshots:") { in_packages = true; continue; }
        if !line.starts_with(' ') && !line.starts_with('\t') && !line.trim().is_empty() { in_packages = false; }
        if !in_packages { continue; }
        if line.starts_with("  ") && !line.starts_with("    ") && line.trim_end().ends_with(':') {
            let key = line.trim().trim_matches('\'').trim_end_matches(':').trim_matches('\'');
            let key = key.trim_start_matches('/');
            // forms: /name@1.2.3 or /@scope/name@1.2.3(peer@1)
            let base = key.split('(').next().unwrap_or(key);
            let Some(pos) = base.rfind('@') else { continue };
            if pos == 0 { continue; }
            let name = &base[..pos];
            let ver = &base[pos + 1..];
            let name_clean = name.trim_start_matches('/');
            let purl = npm_purl(name_clean, ver);
            if !out.iter().any(|x: &ParsedPackage| x.purl.as_deref() == Some(purl.as_str())) {
                // keep the npm scope ("@scope/name") — see parse_package_lock
                out.push(ParsedPackage { name: name_clean.to_string(), version: Some(ver.to_string()), ecosystem: "npm".into(), purl: Some(purl), direct: true, found_by: Some("pnpm-lock.yaml parser".into()), license: None, edges: vec![] });
            }
        }
    }
    out
}

fn normalize_py_name(n: &str) -> String { n.trim().to_lowercase().replace('_', "-") }

fn parse_requirements(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') || line.starts_with("git+") || line.starts_with("http") { continue; }
        let line = line.split(';').next().unwrap_or("").trim();
        let (name, ver) = if let Some((n, v)) = line.split_once("==") {
            (n.trim(), v.trim().split_whitespace().next().unwrap_or(""))
        } else { continue };
        let v: String = ver.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '+').collect();
        let n = normalize_py_name(name);
        if n.is_empty() || v.is_empty() { continue; }
        let purl = format!("pkg:pypi/{n}@{v}");
        out.push(ParsedPackage { name: n, version: Some(v), ecosystem: "pypi".into(), purl: Some(purl), direct: true, found_by: Some("requirements.txt parser".into()), license: None, edges: vec![] });
    }
    out
}

fn parse_poetry_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut deps: Vec<(String, Option<String>)> = Vec::new();
    let flush = |out: &mut Vec<ParsedPackage>, name: &mut String, version: &mut String, deps: &mut Vec<(String, Option<String>)>| {
        if !name.is_empty() && !version.is_empty() {
            let n = normalize_py_name(name);
            let purl = format!("pkg:pypi/{n}@{version}");
            let edges = deps.iter().filter_map(|(d, v)| v.as_ref().map(|v| format!("pkg:pypi/{}@{}", normalize_py_name(d), v.trim_start_matches('^').trim_start_matches('~').trim_start_matches('=')))).collect();
            out.push(ParsedPackage { name: n, version: Some(version.clone()), ecosystem: "pypi".into(), purl: Some(purl), direct: false, found_by: Some("poetry.lock parser".into()), license: None, edges });
        }
        name.clear(); version.clear(); deps.clear();
    };
    let mut in_deps = false;
    for line in content.lines() {
        let t = line.trim();
        if t == "[[package]]" { flush(&mut out, &mut name, &mut version, &mut deps); in_deps = false; continue; }
        if t.starts_with('[') && t.ends_with(']') { in_deps = false; continue; }
        if let Some(v) = t.strip_prefix("dependencies.") {
            // inline table: dependencies.foo = {version = "1.2", ...}
            if let Some((k, rest)) = v.split_once('=') {
                let k = k.trim().trim_matches('"');
                let ver = rest.split("version").nth(1).and_then(|s| s.split('"').nth(1)).map(|s| s.to_string());
                deps.push((k.to_string(), ver));
                in_deps = true;
            }
            continue;
        }
        if !in_deps {
            if let Some(v) = t.strip_prefix("name = ") { name = v.trim().trim_matches('"').to_string(); }
            if let Some(v) = t.strip_prefix("version = ") { version = v.trim().trim_matches('"').to_string(); }
        }
    }
    flush(&mut out, &mut name, &mut version, &mut deps);
    out
}

fn parse_pyproject(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') { in_deps = t.starts_with("[project]") || t.starts_with("[tool.poetry.dependencies]"); }
        if in_deps {
            if let Some((k, v)) = t.split_once('=') {
                let k = k.trim().trim_matches('"');
                let v = v.trim().trim_matches('"');
                if k == "dependencies" || k == "name" || k == "version" || k == "requires-python" || k == "description" || k == "readme" { continue; }
                if v.starts_with('^') || v.starts_with('~') || v.starts_with('>') || v.starts_with('<') { continue; }
                if v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let n = normalize_py_name(k);
                    out.push(ParsedPackage { name: n.clone(), version: Some(v.to_string()), ecosystem: "pypi".into(), purl: Some(format!("pkg:pypi/{n}@{v}")), direct: true, found_by: Some("pyproject.toml (exact pins)".into()), license: None, edges: vec![] });
                }
            }
        }
        if t.starts_with('"') && t.contains("==") {
            let s = t.trim_matches(|c| c == '"' || c == ',' || c == ' ');
            if let Some((n, v)) = s.split_once("==") {
                let n = normalize_py_name(n);
                let v = v.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '.'));
                if !v.is_empty() { out.push(ParsedPackage { name: n.clone(), version: Some(v.to_string()), ecosystem: "pypi".into(), purl: Some(format!("pkg:pypi/{n}@{v}")), direct: true, found_by: Some("pyproject.toml (exact pins)".into()), license: None, edges: vec![] }); }
            }
        }
    }
    out
}

fn parse_pipfile_lock(content: &str) -> Vec<ParsedPackage> {
    let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(map) = v.get(section).and_then(|m| m.as_object()) {
            for (name, info) in map {
                let ver = info.get("version").and_then(|x| x.as_str()).map(|s| s.trim_start_matches('=').to_string());
                if let Some(ver) = ver {
                    let n = normalize_py_name(name);
                    out.push(ParsedPackage { name: n.clone(), version: Some(ver.clone()), ecosystem: "pypi".into(), purl: Some(format!("pkg:pypi/{n}@{ver}")), direct: section == "default", found_by: Some("Pipfile.lock parser".into()), license: None, edges: vec![] });
                }
            }
        }
    }
    out
}

pub fn parse_cargo_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut source = String::new();
    let mut deps: Vec<String> = Vec::new();
    let flush = |out: &mut Vec<ParsedPackage>, name: &mut String, version: &mut String, source: &mut String, deps: &mut Vec<String>| {
        // workspace members have neither a registry nor a git source: they are not dependencies
        if !name.is_empty() && !version.is_empty() && source.starts_with("registry") {
            let purl = format!("pkg:cargo/{}@{}", name, version);
            out.push(ParsedPackage { name: name.clone(), version: Some(version.clone()), ecosystem: "cargo".into(), purl: Some(purl), direct: false, found_by: Some("Cargo.lock parser".into()), license: None, edges: deps.clone() });
        }
        name.clear(); version.clear(); source.clear(); deps.clear();
    };
    let mut in_deps = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if t == "[[package]]" { flush(&mut out, &mut name, &mut version, &mut source, &mut deps); }
            name.clear(); version.clear(); source.clear(); deps.clear();
            in_deps = false;
            continue;
        }
        if let Some(rest) = t.strip_prefix("dependencies = [") {
            in_deps = true;
            let _ = rest;
            if t.ends_with("]") { in_deps = false; }
            continue;
        }
        if in_deps {
            if t == "]" { in_deps = false; continue; }
            let d = t.trim_matches(|c| c == '"' || c == ',');
            if !d.is_empty() { deps.push(d.to_string()); }
            continue;
        }
        if let Some(v) = t.strip_prefix("name = ") { name = v.trim().trim_matches('"').to_string(); }
        if let Some(v) = t.strip_prefix("version = ") { version = v.trim().trim_matches('"').to_string(); }
        if let Some(v) = t.strip_prefix("source = ") { source = v.trim().trim_matches('"').to_string(); }
    }
    flush(&mut out, &mut name, &mut version, &mut source, &mut deps);
    // Resolve dependency entries ("name", "name version", "name version source")
    // to the purl of the crate version recorded in this same lockfile. Most
    // entries carry only the name, so rely on the parsed packages; ambiguous
    // names (multiple versions) resolve only when the entry pins a version.
    let mut unique_by_name: HashMap<String, String> = HashMap::new();
    let mut multi: std::collections::HashSet<String> = std::collections::HashSet::new();
    for p in &out {
        match unique_by_name.get(p.name.as_str()) {
            None => { unique_by_name.insert(p.name.clone(), p.purl.clone().unwrap_or_default()); }
            Some(_) => { multi.insert(p.name.clone()); }
        }
    }
    for p in out.iter_mut() {
        let entries = std::mem::take(&mut p.edges);
        for d in entries {
            let parts = d.split_whitespace().collect::<Vec<_>>();
            let (dn, dv) = (parts.first().copied().unwrap_or(""), parts.get(1).copied());
            if dn.is_empty() { continue; }
            let target = match dv {
                Some(v) => Some(format!("pkg:cargo/{dn}@{v}")),
                None => {
                    if multi.contains(dn) { None }
                    else { unique_by_name.get(dn).filter(|p| !p.is_empty()).cloned() }
                }
            };
            if let Some(t) = target { p.edges.push(t); }
        }
    }
    out
}

fn parse_cargo_toml(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') { in_deps = t.contains("dependencies"); continue; }
        if in_deps {
            if let Some((k, v)) = t.split_once('=') {
                let k = k.trim().trim_matches('"');
                let v = v.trim().trim_matches('"');
                if v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    // Only full x.y.z versions are pins. Cargo.toml mostly
                    // carries semver ranges ("1", "0.4") — recording those as
                    // versions produced junk components and false findings.
                    if v.matches('.').count() >= 2 {
                        out.push(ParsedPackage { name: k.to_string(), version: Some(v.to_string()), ecosystem: "cargo".into(), purl: Some(format!("pkg:cargo/{k}@{v}")), direct: true, found_by: Some("Cargo.toml (exact pins)".into()), license: None, edges: vec![] });
                    }
                }
            }
        }
    }
    out
}

/// Directories the manifest walk skips, shared by every walker that collects
/// manifests (M-01 parity with `crate::scan::find_manifests`).
pub const WALK_SKIP_DIRS: [&str; 13] = [
    "node_modules", ".git", "vendor", "target", "dist", "build", ".venv", "venv", "__pycache__",
    "site-packages", ".next", ".gradle", "test-fixtures",
];

/// Crate names declared directly in any Cargo.toml under `root`: the union of
/// the [dependencies], [dev-dependencies] and [build-dependencies] tables and
/// their `target.*` variants across every manifest in the project tree,
/// deduplicated by name.
///
/// A Cargo.lock itself carries no direct/indirect distinction (every registry
/// package is just a locked pin), so the member manifests are the source of
/// truth for the flag. First-party crates — the [package] name of any manifest
/// in the tree, e.g. workspace members — are excluded, so a member that is also
/// a path dependency of another member can never be flagged as a third-party
/// direct dependency. A virtual workspace root without [package] or dependency
/// tables is tolerated and contributes nothing.
///
/// M-01: the walk never follows symbolic links and skips dependency/build
/// directories, so manifests outside the project folder are never read.
pub fn cargo_direct_names(root: &Path) -> std::collections::HashSet<String> {
    cargo_direct_names_excluding(root, &crate::exclude::Excludes::default())
}

/// Same as `cargo_direct_names`, but with the project's exclude patterns
/// applied (WP4): manifests under excluded paths contribute no names, so the
/// direct flags stay consistent with an inventory that was discovered under
/// the same rules.
pub fn cargo_direct_names_excluding(root: &Path, excl: &crate::exclude::Excludes) -> std::collections::HashSet<String> {
    let mut manifests = Vec::new();
    let mut _locks = Vec::new();
    walk_cargo_files_excluding(root, 0, "", &mut manifests, &mut _locks, excl);
    let mut first_party: std::collections::HashSet<String> = Default::default();
    let mut direct: std::collections::HashSet<String> = Default::default();
    for m in &manifests {
        let Ok(content) = std::fs::read_to_string(m) else { continue };
        let (declared, own) = cargo_toml_dependency_names(&content);
        if let Some(own) = own { first_party.insert(own); }
        direct.extend(declared);
    }
    for own in &first_party { direct.remove(own); }
    direct
}

/// License expressions declared by the `[package]` table of every Cargo.toml
/// under `root` (S16): crate name → `license` string, taken over as written
/// (an SPDX expression like `MIT OR Apache-2.0`). The map fills the license
/// gap of Cargo.lock — the lockfile records no licenses at all, and dependency
/// licenses live in the crates.io registry, not in the project tree, so only
/// crates whose manifest IS in the tree (workspace members, vendored crates)
/// get a license this way. A manifest that only declares `license-file` or
/// `license.workspace` contributes nothing: no license is ever invented.
///
/// M-01/WP4: reuses the shared bounded, symlink-safe walker with the project's
/// exclude patterns, so an excluded manifest contributes no license either.
pub fn cargo_license_map_excluding(root: &Path, excl: &crate::exclude::Excludes) -> HashMap<String, String> {
    let mut manifests = Vec::new();
    let mut _locks = Vec::new();
    walk_cargo_files_excluding(root, 0, "", &mut manifests, &mut _locks, excl);
    let mut out: HashMap<String, String> = HashMap::new();
    for m in &manifests {
        let Ok(content) = std::fs::read_to_string(m) else { continue };
        if let Some((name, license)) = cargo_toml_package_license(&content) {
            out.entry(name).or_insert(license);
        }
    }
    out
}

/// `[package] name` + `license` string of one Cargo.toml (S16). `None` when
/// the manifest has no `[package]` table (virtual workspace root), no `name`,
/// or no plain-string `license` — `license-file`, `license.workspace` and
/// object forms are deliberately not treated as a license expression.
fn cargo_toml_package_license(content: &str) -> Option<(String, String)> {
    let mut name: Option<String> = None;
    let mut license: Option<String> = None;
    let mut in_package = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if !in_package { continue; }
        if let Some((k, v)) = t.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            // take the first `name = "…"` and the first string `license = "…"`;
            // later occurrences (e.g. a re-declared key) do not overwrite
            if k == "name" && name.is_none() {
                let s = v.trim_matches('"');
                if !s.is_empty() { name = Some(s.to_string()); }
            } else if k == "license" && license.is_none() {
                // only a plain quoted string is a license expression; `{ … }`
                // object forms and workspace inheritance are ignored
                if v.starts_with('"') {
                    let s = v.trim_matches('"');
                    if !s.is_empty() { license = Some(s.to_string()); }
                }
            }
        }
        if name.is_some() && license.is_some() { break; }
    }
    Some((name?, license?))
}

/// Purls (`pkg:cargo/name@version`) of the locked crate versions that a
/// workspace member depends on with an explicit version entry. Cargo.lock
/// writes `"name version"` in a package's dependency list exactly when several
/// versions of that crate are locked, so this set tells the directly-locked
/// version apart from a transitive second version of the same crate (e.g. a
/// member pins `sha2 = "0.10"` while another crate still pulls `sha2 0.11`).
pub fn cargo_lock_member_purls(root: &Path) -> std::collections::HashSet<String> {
    cargo_lock_member_purls_excluding(root, &crate::exclude::Excludes::default())
}

/// Same as `cargo_lock_member_purls`, but with the project's exclude patterns
/// applied (WP4): lockfiles under excluded paths define no direct versions.
pub fn cargo_lock_member_purls_excluding(root: &Path, excl: &crate::exclude::Excludes) -> std::collections::HashSet<String> {
    let mut tomls = Vec::new();
    let mut locks = Vec::new();
    walk_cargo_files_excluding(root, 0, "", &mut tomls, &mut locks, excl);
    let mut out: std::collections::HashSet<String> = Default::default();
    for l in &locks {
        let Ok(content) = std::fs::read_to_string(l) else { continue };
        out.extend(cargo_lock_member_purls_content(&content));
    }
    out
}

/// See `cargo_lock_member_purls`: parses one Cargo.lock.
pub fn cargo_lock_member_purls_content(content: &str) -> std::collections::HashSet<String> {
    let mut out: std::collections::HashSet<String> = Default::default();
    let mut name = String::new();
    let mut source = String::new();
    let mut deps: Vec<String> = Vec::new();
    let flush = |out: &mut std::collections::HashSet<String>, name: &mut String, source: &mut String, deps: &mut Vec<String>| {
        // workspace members (and single-crate roots) have no registry source;
        // only their dependency lists define what is direct
        if !name.is_empty() && !source.starts_with("registry") {
            for d in deps.iter() {
                let mut parts = d.split_whitespace();
                let (Some(dn), Some(dv)) = (parts.next(), parts.next()) else { continue };
                out.insert(format!("pkg:cargo/{dn}@{dv}"));
            }
        }
        name.clear(); source.clear(); deps.clear();
    };
    let mut in_deps = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if t == "[[package]]" { flush(&mut out, &mut name, &mut source, &mut deps); }
            name.clear(); source.clear(); deps.clear();
            in_deps = false;
            continue;
        }
        if let Some(rest) = t.strip_prefix("dependencies = [") {
            in_deps = true;
            let _ = rest;
            if t.ends_with("]") { in_deps = false; }
            continue;
        }
        if in_deps {
            if t == "]" { in_deps = false; continue; }
            let d = t.trim_matches(|c| c == '"' || c == ',');
            if !d.is_empty() { deps.push(d.to_string()); }
            continue;
        }
        if let Some(v) = t.strip_prefix("name = ") { name = v.trim().trim_matches('"').to_string(); }
        if let Some(v) = t.strip_prefix("source = ") { source = v.trim().trim_matches('"').to_string(); }
    }
    flush(&mut out, &mut name, &mut source, &mut deps);
    out
}

/// Bounded, symlink-safe walk collecting every Cargo.toml and Cargo.lock under `dir`.
/// `rel` is the walk position relative to `dir` (`""` at the root); WP4: a
/// directory whose relative path matches one of the project's exclude patterns
/// is pruned before descent, so excluded manifests never contribute.
fn walk_cargo_files_excluding(dir: &Path, depth: usize, rel: &str, tomls: &mut Vec<PathBuf>, locks: &mut Vec<PathBuf>, excl: &crate::exclude::Excludes) {
    if depth > 5 || tomls.len() + locks.len() > 800 { return; }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let fname = e.file_name().to_string_lossy().to_string();
        // DirEntry::file_type() does not follow symlinks: a link to a
        // directory or to a manifest outside the project folder is skipped
        // entirely (M-01) — an outside manifest can never contribute names.
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() { continue; }
        let erel = if rel.is_empty() { fname.clone() } else { format!("{rel}/{fname}") };
        // WP4: exclude patterns prune directories and drop matching files
        // before they are collected (checked before every other rule).
        if excl.matches(&erel) { continue; }
        if ft.is_dir() {
            if WALK_SKIP_DIRS.contains(&fname.as_str()) || fname.starts_with('.') && fname != "." { continue; }
            walk_cargo_files_excluding(&p, depth + 1, &erel, tomls, locks, excl);
        } else if fname.eq_ignore_ascii_case("Cargo.toml") {
            tomls.push(p);
        } else if fname.eq_ignore_ascii_case("Cargo.lock") {
            locks.push(p);
        }
    }
}

/// Dependency names declared in one Cargo.toml (all dependency tables incl.
/// target variants), plus the crate's own [package] name — `None` for a virtual
/// workspace root that has no [package] table.
pub fn cargo_toml_dependency_names(content: &str) -> (Vec<String>, Option<String>) {
    let mut declared: Vec<String> = Vec::new();
    let mut own: Option<String> = None;
    let mut in_deps = false;
    let mut in_package = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            let header = t.trim_start_matches('[').trim_end_matches(']');
            let segs: Vec<&str> = header.split('.').map(|s| s.trim().trim_matches(|c| c == '\'' || c == '"')).collect();
            match dep_section(&segs) {
                Some(extra) => { in_deps = true; if let Some(n) = extra { declared.push(n); } }
                None => in_deps = false,
            }
            in_package = segs.len() == 1 && segs[0] == "package";
            continue;
        }
        if in_package {
            if let Some(v) = t.strip_prefix("name = ") {
                own = Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            }
            continue;
        }
        if !in_deps { continue; }
        let Some((k, v)) = t.split_once('=') else { continue };
        let k = k.trim();
        // A dependency key is a bare or quoted crate name, optionally a dotted
        // key (`foo.workspace = true`). Continuation lines of multi-line
        // values (feature lists, comments) never match this shape.
        let name = if let Some(q) = k.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            q.to_string()
        } else {
            let base = k.split('.').next().unwrap_or("");
            if base.is_empty() || !base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { continue; }
            base.to_string()
        };
        if name.is_empty() { continue; }
        // `foo = { package = "bar", … }` declares the crate `bar`.
        declared.push(crate_renamed(v).unwrap_or(name));
    }
    (declared, own)
}

/// Is this TOML header a dependency table? Returns an extra crate name for the
/// nested-table forms `[dependencies.serde]` /
/// `[target.'cfg(unix)'.dependencies.openssl]`. `[workspace.dependencies]` and
/// every non-dependency table are rejected.
fn dep_section(segs: &[&str]) -> Option<Option<String>> {
    const DEPS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let name_ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    match segs.len() {
        1 => DEPS.contains(&segs[0]).then_some(None),
        2 if DEPS.contains(&segs[0]) => name_ok(segs[1]).then_some(Some(segs[1].to_string())),
        3 => (segs[0] == "target" && DEPS.contains(&segs[2])).then_some(None),
        4 if segs[0] == "target" && DEPS.contains(&segs[2]) => name_ok(segs[3]).then_some(Some(segs[3].to_string())),
        _ => None,
    }
}

/// Resolve a dependency rename to the real crate name. Only the first value
/// line is inspected: a rename written across several lines falls back to the
/// declared key, which at worst under-marks an exotic manifest.
fn crate_renamed(v: &str) -> Option<String> {
    if !v.contains("package") { return None; }
    let re = regex::Regex::new(r#"package\s*=\s*["']([^"']+)["']"#).ok()?;
    re.captures(v).map(|c| c[1].to_string())
}

fn parse_go_mod(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.starts_with("require (") { in_block = true; continue; }
        if in_block && t == ")" { in_block = false; continue; }
        let rest = if let Some(r) = t.strip_prefix("require ") { if r.trim() == "(" { in_block = true; continue; } Some(r.trim()) } else if in_block { Some(t) } else { None };
        if let Some(r) = rest {
            let p: Vec<&str> = r.split_whitespace().collect();
            if p.len() >= 2 && p[1].starts_with('v') {
                out.push(ParsedPackage { name: p[0].to_string(), version: Some(p[1].to_string()), ecosystem: "go".into(), purl: Some(format!("pkg:golang/{}@{}", p[0], p[1])), direct: true, found_by: Some("go.mod parser".into()), license: None, edges: vec![] });
            }
        }
    }
    out
}

fn parse_go_sum(content: &str) -> Vec<ParsedPackage> {
    let mut out: Vec<ParsedPackage> = Vec::new();
    for line in content.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 3 { continue; }
        if !p[1].ends_with("/go.mod") { continue; }
        let ver = p[1].trim_end_matches("/go.mod");
        let purl = format!("pkg:golang/{}@{}", p[0], ver);
        if out.iter().any(|x| x.purl.as_deref() == Some(purl.as_str())) { continue; }
        out.push(ParsedPackage { name: p[0].to_string(), version: Some(ver.to_string()), ecosystem: "go".into(), purl: Some(purl), direct: false, found_by: Some("go.sum parser".into()), license: None, edges: vec![] });
    }
    out
}

fn parse_pom(content: &str) -> Vec<ParsedPackage> {
    let re = regex::Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap();
    let tag = |block: &str, t: &str| -> Option<String> {
        let r = regex::Regex::new(&format!(r"(?s)<{t}>(.*?)</{t}>")).ok()?;
        r.captures(block).map(|c| c[1].trim().to_string())
    };
    let mut out = Vec::new();
    for c in re.captures_iter(content) {
        let block = &c[1];
        let (Some(g), Some(a)) = (tag(block, "groupId"), tag(block, "artifactId")) else { continue };
        let scope = tag(block, "scope").unwrap_or_default();
        let v = tag(block, "version");
        if scope == "test" && v.is_none() { continue; }
        let version = v.clone().unwrap_or_default();
        let purl = if version.is_empty() || version.contains('$') { None } else { Some(format!("pkg:maven/{g}/{a}@{version}")) };
        let name = format!("{g}:{a}");
        if out.iter().any(|x: &ParsedPackage| x.name == name && x.version == Some(version.clone())) { continue; }
        out.push(ParsedPackage { name, version: if version.is_empty() || version.contains('$') { None } else { Some(version) }, ecosystem: "maven".into(), purl, direct: true, found_by: Some("pom.xml parser".into()), license: None, edges: vec![] });
    }
    out
}

fn parse_csproj(content: &str) -> Vec<ParsedPackage> {
    let re = regex::Regex::new(r#"<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)""#).unwrap();
    let re2 = regex::Regex::new(r#"<PackageVersion\s+Include="([^"]+)"\s+Version="([^"]+)""#).unwrap();
    let mut out = Vec::new();
    for caps in re.captures_iter(content).chain(re2.captures_iter(content)) {
        let (n, v) = (caps[1].to_string(), caps[2].trim_start_matches('[').trim_end_matches(']').to_string());
        let v = v.split(',').next().unwrap_or("").trim().to_string();
        if v.is_empty() || v.contains('*') { continue; }
        out.push(ParsedPackage { name: n.clone(), version: Some(v.clone()), ecosystem: "nuget".into(), purl: Some(format!("pkg:nuget/{n}@{v}")), direct: true, found_by: Some(".csproj parser".into()), license: None, edges: vec![] });
    }
    out
}

fn parse_nuget_lock(content: &str) -> Vec<ParsedPackage> {
    let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let mut out = Vec::new();
    if let Some(deps) = v.get("dependencies").and_then(|d| d.as_object()) {
        for (_fw, pkgs) in deps {
            if let Some(pkgs) = pkgs.as_object() {
                for (name, info) in pkgs {
                    let ty = info.get("type").and_then(|t| t.as_str()).unwrap_or("Direct");
                    let ver = info.get("resolved").and_then(|v| v.as_str()).or_else(|| info.get("requested").and_then(|v| v.as_str()));
                    if let Some(ver) = ver {
                        let purl = format!("pkg:nuget/{name}@{ver}");
                        if out.iter().any(|x: &ParsedPackage| x.purl.as_deref() == Some(purl.as_str())) { continue; }
                        out.push(ParsedPackage { name: name.clone(), version: Some(ver.to_string()), ecosystem: "nuget".into(), purl: Some(purl), direct: ty == "Direct", found_by: Some("packages.lock.json parser".into()), license: None, edges: vec![] });
                    }
                }
            }
        }
    }
    out
}

fn parse_gradle(content: &str) -> Vec<ParsedPackage> {
    let re = regex::Regex::new(r#"(?:implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"]+)['"]"#).unwrap();
    let mut out = Vec::new();
    for c in re.captures_iter(content) {
        let (g, a, v) = (c[1].to_string(), c[2].to_string(), c[3].to_string());
        if v.contains('$') || v.contains('+') { continue; }
        out.push(ParsedPackage { name: format!("{g}:{a}"), version: Some(v.clone()), ecosystem: "maven".into(), purl: Some(format!("pkg:maven/{g}/{a}@{v}")), direct: true, found_by: Some("Gradle build file parser".into()), license: None, edges: vec![] });
    }
    out
}

fn parse_gemfile_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in content.lines() {
        if line.trim() == "GEM" { continue; }
        if line.starts_with("  specs:") { in_specs = true; continue; }
        if !line.starts_with(' ') && !line.is_empty() { in_specs = false; }
        if !in_specs { continue; }
        if let Some(rest) = line.strip_prefix("    ") {
            let rest = rest.trim();
            if let Some((name, rest2)) = rest.split_once(" (") {
                let ver = rest2.trim_end_matches(')');
                let ver = ver.split_whitespace().next().unwrap_or(ver);
                let purl = format!("pkg:gem/{name}@{ver}");
                if !out.iter().any(|x: &ParsedPackage| x.purl.as_deref() == Some(purl.as_str())) {
                    out.push(ParsedPackage { name: name.to_string(), version: Some(ver.to_string()), ecosystem: "gem".into(), purl: Some(purl), direct: true, found_by: Some("Gemfile.lock parser".into()), license: None, edges: vec![] });
                }
            }
        }
    }
    out
}

fn parse_composer_lock(content: &str) -> Vec<ParsedPackage> {
    let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let mut out = Vec::new();
    for key in ["packages", "packages-dev"] {
        if let Some(pkgs) = v.get(key).and_then(|p| p.as_array()) {
            for p in pkgs {
                let (Some(n), Some(ver)) = (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str())) else { continue };
                let ver = ver.trim_start_matches('v');
                out.push(ParsedPackage { name: n.to_string(), version: Some(ver.to_string()), ecosystem: "composer".into(), purl: Some(format!("pkg:composer/{n}@{ver}")), direct: key == "packages", found_by: Some("composer.lock parser".into()), license: None, edges: vec![] });
            }
        }
    }
    out
}

/// Structured version range check (semver-ish) used by the own matching engine.
pub fn version_in_range(version: &str, range: &str) -> bool {
    let range = range.trim();
    if range.is_empty() || range == "*" || range == "unspecified" || range == "unknown" { return false; }
    for alt in range.split("||") {
        let ok = alt.split(',').all(|c| {
            let c = c.trim();
            if c.is_empty() { return true; }
            let (op, v) = if let Some(v) = c.strip_prefix(">=") { (">=", v) } else if let Some(v) = c.strip_prefix("<=") { ("<=", v) } else if let Some(v) = c.strip_prefix('>') { (">", v) } else if let Some(v) = c.strip_prefix('<') { ("<", v) } else if let Some(v) = c.strip_prefix('=') { ("=", v) } else if let Some(v) = c.strip_prefix('^') { ("^", v) } else if let Some(v) = c.strip_prefix('~') { ("~", v) } else { ("=", c) };
            let v = v.trim();
            if v.is_empty() { return true; }
            match op {
                ">=" => !crate::version::is_older(version, v),
                "<=" => !crate::version::is_older(v, version),
                ">" => crate::version::is_older(v, version),
                "<" => crate::version::is_older(version, v),
                "=" => at_least(version, v) && at_least(v, version),
                "^" => !crate::version::is_older(version, v) && major_same(version, v),
                "~" => !crate::version::is_older(version, v) && minor_same(version, v),
                _ => false,
            }
        });
        if ok { return true; }
    }
    false
}

fn major_same(a: &str, b: &str) -> bool { a.split('.').next() == b.split('.').next() }
fn minor_same(a: &str, b: &str) -> bool { a.split('.').take(2).collect::<Vec<_>>() == b.split('.').take(2).collect::<Vec<_>>() }

/// Own matching engine: does an OSV advisory (affected ranges) cover the
/// installed version of a package? Deterministic for supported ecosystems.
pub fn osv_affected(osv: &Value, package_name: &str, installed: &str) -> bool {
    let Some(affected) = osv.get("affected").and_then(|a| a.as_array()) else { return false };
    for a in affected {
        let Some(pkg) = a.get("package") else { continue };
        if pkg.get("name").and_then(|n| n.as_str()) != Some(package_name) { continue; }
        if let Some(vers) = a.get("versions").and_then(|v| v.as_array()) {
            if vers.iter().any(|v| v.as_str().map(|x| crate::version::same_version(x, installed)).unwrap_or(false)) { return true; }
        }
        if let Some(ranges) = a.get("ranges").and_then(|r| r.as_array()) {
            for r in ranges {
                let events = r.get("events").and_then(|e| e.as_array()).cloned().unwrap_or_default();
                let mut introduced: Option<&str> = None;
                let mut hit = false;
                for ev in &events {
                    if let Some(i) = ev.get("introduced").and_then(|x| x.as_str()) {
                        introduced = Some(i);
                        let start_ok = i == "0" || !crate::version::is_older(installed, i);
                        hit = start_ok;
                    } else if let Some(f) = ev.get("fixed").and_then(|x| x.as_str()) {
                        if crate::version::is_older(installed, f) && hit { return true; }
                        hit = false;
                    } else if let Some(l) = ev.get("last_affected").and_then(|x| x.as_str()) {
                        if !crate::version::is_older(l, installed) && hit { return true; }
                        hit = false;
                    } else if ev.get("limit").is_some() && hit {
                        return true;
                    }
                }
                let _ = introduced;
            }
        }
    }
    false
}

/// Like `osv_affected`, but the affected range is carried in the flattened
/// `AffectedProduct.versions` string used by the local CVE/advisory store:
/// `< F`, `>= I, < F` (alternatives separated by `; `), `<= L`, or a comma list
/// of exact versions.
pub fn flattened_range_affected(versions: &str, installed: &str) -> bool {
    let text = versions.trim();
    if text.is_empty() || text == "unspecified" || text == "unknown" || text == "all versions of the listed range" { return false; }
    for alt in text.split(';') {
        let alt = alt.trim();
        if alt.is_empty() { continue; }
        let negated = false;
        if alt.starts_with("< ") && alt.len() > 2 {
            if crate::version::is_older(installed, alt[2..].trim()) { return true; }
            continue;
        }
        if alt.starts_with("<= ") && alt.len() > 3 {
            let v = alt[3..].trim();
            if !crate::version::is_older(v, installed) { return true; }
            continue;
        }
        if alt.starts_with(">=") && alt.contains(", <") {
            let parts: Vec<&str> = alt.splitn(2, ',').collect();
            let low = parts[0].trim().trim_start_matches(">=").trim();
            let high = parts.get(1).map(|h| h.trim().trim_start_matches('<').trim()).unwrap_or("");
            let low_ok = low.is_empty() || crate::version::is_older(low, installed);
            let high_ok = high.is_empty() || crate::version::is_older(installed, high);
            if low_ok && high_ok { return true; }
            continue;
        }
        // comma-separated exact versions (OSV "versions" list for non-ranged ecosystems)
        if !alt.contains(' ') {
            if alt.split(',').any(|v| crate::version::same_version(v.trim(), installed)) { return true; }
            continue;
        }
        let _ = negated;
    }
    false
}

fn ecosystem_matches(a: &AffectedProduct, ecosystem: &str) -> bool {
    match &a.ecosystem {
        None => true,
        Some(e) if e.is_empty() => true,
        Some(e) => e.eq_ignore_ascii_case(ecosystem) || (ecosystem == "composer" && e == "packagist"),
    }
}

/// True when an advisory's affected-product entry covers this component.
pub fn component_affected(p: &AffectedProduct, name: &str, ecosystem: &str, version: &str) -> bool {
    if !ecosystem_matches(p, ecosystem) { return false; }
    let pkg_match = p.product.eq_ignore_ascii_case(name);
    if !pkg_match { return false; }
    flattened_range_affected(&p.versions, version)
}

/// Own matching engine against CPE configurations (best-effort by vendor/product name).
pub fn cpe_matches(products: &[AffectedProduct], name: &str, _version: Option<&str>) -> bool {
    let lname = name.to_lowercase();
    for p in products {
        if let Some(cpe) = &p.cpe {
            let parts: Vec<&str> = cpe.split(':').collect();
            if parts.len() < 6 { continue; }
            let prod = parts[4].replace('\\', "").to_lowercase();
            let vend = parts[3].replace('\\', "").to_lowercase();
            if prod == lname || vend == lname { return true; }
        }
        if p.product.to_lowercase() == lname { return true; }
    }
    false
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flattened_ranges_match_osv_semantics() {
        assert!(flattened_range_affected("< 5.5.2", "5.4.21"));
        assert!(!flattened_range_affected("< 5.5.2", "5.5.2"));
        assert!(!flattened_range_affected("< 5.5.2", "6.0.0"));
        assert!(flattened_range_affected(">= 4.0.0, < 4.1.3", "4.1.2"));
        assert!(!flattened_range_affected(">= 4.0.0, < 4.1.3", "4.0.0"));
        assert!(flattened_range_affected("< 1.0.0; >= 2.0.0, < 2.5.0", "2.1.0"));
        assert!(!flattened_range_affected("< 1.0.0; >= 2.0.0, < 2.5.0", "1.5.0"));
        assert!(flattened_range_affected("<= 1.2.3", "1.2.3"));
        assert!(!flattened_range_affected("unspecified", "1.0.0"));
    }
    #[test]
    fn component_affected_checks_ecosystem() {
        let osv = AffectedProduct { vendor: "vite".into(), product: "vite".into(), versions: "< 5.5.2".into(), cpe: None, ecosystem: Some("npm".into()) };
        assert!(component_affected(&osv, "vite", "npm", "5.4.21"));
        assert!(!component_affected(&osv, "vite", "pypi", "5.4.21"));
        assert!(!component_affected(&osv, "rollup", "npm", "5.4.21"));
        assert!(!component_affected(&osv, "vite", "npm", "6.4.4"));
    }
    #[test]
    fn package_lock_v3() {
        let lock = r#"{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","dependencies":{"express":"^4.17.0"}},"node_modules/express":{"version":"4.17.1"},"node_modules/express/node_modules/ms":{"version":"2.0.0"},"node_modules/ms":{"version":"2.1.3"}}}"#;
        let pkgs = parse_package_lock(lock);
        assert_eq!(pkgs.len(), 3);
        assert!(pkgs.iter().find(|p| p.name == "express").unwrap().direct);
        assert!(pkgs.iter().any(|p| p.purl.as_deref() == Some("pkg:npm/ms@2.1.3")));
    }
    /// S16: npm package-lock v2/v3 entries carry the license npm recorded at
    /// install time. String values are taken over as-is; null, object forms
    /// and missing fields stay None — no license is ever invented.
    #[test]
    fn package_lock_carries_license_fields() {
        let lock = r#"{"name":"demo","lockfileVersion":3,"packages":{
            "":{"name":"demo","dependencies":{"express":"^4.17.0"}},
            "node_modules/express":{"version":"4.17.1","license":"MIT"},
            "node_modules/ms":{"version":"2.1.3","license":null},
            "node_modules/lodash":{"version":"4.17.15"},
            "node_modules/weird":{"version":"1.0.0","license":{"type":"MIT"}}}}"#;
        let pkgs = parse_package_lock(lock);
        let by = |n: &str| pkgs.iter().find(|p| p.name == n).unwrap();
        assert_eq!(by("express").license.as_deref(), Some("MIT"));
        assert_eq!(by("ms").license, None, "null license is not a license");
        assert_eq!(by("lodash").license, None, "missing license stays None");
        assert_eq!(by("weird").license, None, "object-shaped license is not coerced");
        // v1 lockfiles carry licenses in the nested dependency entries
        let v1 = r#"{"name":"old","lockfileVersion":1,"dependencies":{"express":{"version":"4.17.1","license":"MIT"},"ms":{"version":"2.0.0"}}}"#;
        let pkgs = parse_package_lock(v1);
        assert_eq!(pkgs.iter().find(|p| p.name == "express").unwrap().license.as_deref(), Some("MIT"));
        assert_eq!(pkgs.iter().find(|p| p.name == "ms").unwrap().license, None);
    }
    /// S16: the Cargo.toml license map covers crates whose manifest is in the
    /// tree (workspace members) with their `license` expression; `license-file`
    /// alone, workspace inheritance and excluded or skipped directories
    /// contribute nothing.
    #[test]
    fn cargo_license_map_reads_package_license_only() {
        let dir = tempfile::tempdir().unwrap();
        let write = |rel: &str, content: &str| {
            let p = dir.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        };
        write("Cargo.toml", "[workspace]\nmembers = [\"m1\", \"m2\", \"skipped-m\", \"excluded-m\"]\n");
        write("m1/Cargo.toml", "[package]\nname = \"m1\"\nversion = \"0.1.0\"\nlicense = \"MIT OR Apache-2.0\"\n");
        write("m2/Cargo.toml", "[package]\nname = \"m2\"\nversion = \"0.1.0\"\nlicense-file = \"LICENSE.md\"\n");
        // inherited + object forms and a virtual root must not invent values
        write("skipped-m/Cargo.toml", "[package]\nname = \"skipped-m\"\nlicense.workspace = true\n");
        // under a skipped walk directory (node_modules) and under an excluded path
        write("node_modules/hidden/Cargo.toml", "[package]\nname = \"hidden\"\nlicense = \"Hidden\"\n");
        write("excluded-m/Cargo.toml", "[package]\nname = \"excluded-m\"\nlicense = \"Secret\"\n");
        let e = crate::exclude::Excludes::from_raw(&["excluded-m".to_string()]);
        let map = cargo_license_map_excluding(dir.path(), &e);
        assert_eq!(map.get("m1").map(|s| s.as_str()), Some("MIT OR Apache-2.0"), "SPDX expression taken over as written");
        assert!(!map.contains_key("m2"), "license-file alone is not a license expression");
        assert!(!map.contains_key("skipped-m"), "workspace inheritance is not a license");
        assert!(!map.contains_key("hidden"), "node_modules is never walked");
        assert!(!map.contains_key("excluded-m"), "excluded manifests contribute nothing (WP4)");
    }
    #[test]
    fn package_lock_keeps_npm_scopes() {
        // Regression: scoped packages kept their scope. Stripping it made
        // @babel/compat-data look like the unscoped malware package
        // "compat-data" and produced false "malware" criticals.
        let lock = r#"{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","devDependencies":{"@vitejs/plugin-react":"^4.3.4"}},"node_modules/@babel/compat-data":{"version":"7.29.17"},"node_modules/@jridgewell/gen-mapping":{"version":"0.3.13"},"node_modules/@vitejs/plugin-react":{"version":"4.7.0"}}}"#;
        let pkgs = parse_package_lock(lock);
        assert!(pkgs.iter().any(|p| p.name == "@babel/compat-data" && p.purl.as_deref() == Some("pkg:npm/%40babel/compat-data@7.29.17")));
        assert!(pkgs.iter().any(|p| p.name == "@jridgewell/gen-mapping" && !p.direct));
        assert!(pkgs.iter().find(|p| p.name == "@vitejs/plugin-react").unwrap().direct);
        assert!(!pkgs.iter().any(|p| p.name == "compat-data" || p.name == "gen-mapping" || p.name == "plugin-react"));
    }
    #[test]
    fn yarn_lock_keeps_npm_scopes() {
        let lock = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.12.0\":\n  version \"7.29.0\"\n  resolved \"https://registry.yarnpkg.com/@babel/core/-/core-7.29.0.tgz\"\n\nlodash@^4.17.15:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n";
        let pkgs = parse_yarn_lock(lock);
        assert!(pkgs.iter().any(|p| p.name == "@babel/core" && p.version.as_deref() == Some("7.29.0")));
        assert!(pkgs.iter().any(|p| p.name == "lodash" && p.version.as_deref() == Some("4.17.21")));
    }
    #[test]
    fn pnpm_lock_keeps_npm_scopes() {
        let lock = "packages:\n\n  /@babel/core@7.29.0:\n    resolution: {integrity: sha512-xxx}\n\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-yyy}\n";
        let pkgs = parse_pnpm_lock(lock);
        assert!(pkgs.iter().any(|p| p.name == "@babel/core"));
        assert!(pkgs.iter().any(|p| p.name == "lodash"));
    }
    #[test]
    fn cargo_lock_parses() {
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde\",\n]\n";
        let pkgs = parse_cargo_lock(lock);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].purl.as_deref(), Some("pkg:cargo/serde@1.0.100"));
    }
    #[test]
    fn cargo_lock_resolves_dependency_edges() {
        // Dependencies are recorded by name (optionally "name version"); the
        // parser resolves them to purls of the versions in the same lockfile.
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"serde_derive\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"tokio\"\nversion = \"1.40.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"serde\",\n \"pin-project-lite 0.2.14\",\n]\n\n[[package]]\nname = \"pin-project-lite\"\nversion = \"0.2.14\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"pin-project-lite\"\nversion = \"0.1.12\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.128\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"serde 1.0.100\",\n]\n";
        let pkgs = parse_cargo_lock(lock);
        let tokio = pkgs.iter().find(|p| p.name == "tokio").unwrap();
        assert!(tokio.edges.contains(&"pkg:cargo/serde@1.0.100".to_string()), "name-only dep resolved to the single recorded version");
        assert!(tokio.edges.contains(&"pkg:cargo/pin-project-lite@0.2.14".to_string()), "version-pinned dep keeps its version");
        assert_eq!(tokio.edges.len(), 2, "ambiguous multi-version names without a pin are dropped");
        let sj = pkgs.iter().find(|p| p.name == "serde_json").unwrap();
        assert!(sj.edges.contains(&"pkg:cargo/serde@1.0.100".to_string()));
    }
    #[test]
    fn cargo_toml_skips_bare_ranges() {
        let toml = "[dependencies]\nserde = \"1\"\nchrono = \"0.4\"\nanyhow = \"1.0.89\"\ntokio = { version = \"1\", features = [\"full\"] }\n";
        let pkgs = parse_cargo_toml(toml);
        assert_eq!(pkgs.len(), 1, "only full x.y.z pins are recorded");
        assert_eq!(pkgs[0].name, "anyhow");
        assert_eq!(pkgs[0].version.as_deref(), Some("1.0.89"));
    }

    #[test]
    fn cargo_toml_dependency_names_cover_all_dependency_tables() {
        let toml = r#"
[package]
name = "app"

[dependencies]
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = [
  "full",
] }
anyhow = "1"
"quoted-key" = { version = "0.1" }
winapi = { package = "windows-sys", version = "0.52" }
foo.workspace = true

[dev-dependencies]
tempfile = "3"

[build-dependencies]
cc = "1"

[target.'cfg(unix)'.dependencies]
nix = "0.29"

[target."cfg(windows)".dev-dependencies]
winreg = "0.52"

[target.'cfg(unix)'.dependencies.openssl]
version = "0.10"

[workspace.dependencies]
not-a-member-dep = "1"

[profile.release]
lto = "thin"
"#;
        let (declared, own) = cargo_toml_dependency_names(toml);
        assert_eq!(own.as_deref(), Some("app"));
        for n in ["serde", "tokio", "anyhow", "quoted-key", "windows-sys", "foo", "tempfile", "cc", "nix", "winreg", "openssl"] {
            assert!(declared.iter().any(|d| d == n), "missing {n} in {declared:?}");
        }
        assert!(!declared.iter().any(|d| d == "winapi"), "rename must resolve to the real crate: {declared:?}");
        assert!(!declared.iter().any(|d| d == "not-a-member-dep" || d == "lto"), "non-dependency tables must not leak: {declared:?}");
    }

    #[test]
    fn cargo_toml_dependency_names_tolerate_virtual_roots() {
        let root = "[workspace]\nmembers = [\"core\"]\nresolver = \"2\"\n\n[workspace.package]\nversion = \"0.1.0\"\n";
        let (declared, own) = cargo_toml_dependency_names(root);
        assert!(declared.is_empty(), "virtual root declares nothing: {declared:?}");
        assert_eq!(own, None, "virtual root has no [package]");
        let (declared, own) = cargo_toml_dependency_names("");
        assert!(declared.is_empty() && own.is_none());
    }

    /// Synthetic workspace: virtual root, member with every dependency table
    /// (incl. target variant), a nested member, a first-party path dependency
    /// and — M-01 — a symlinked directory and a symlinked manifest pointing at
    /// manifests outside the tree that must never contribute names.
    #[test]
    fn cargo_direct_names_from_synthetic_workspace() {
        let outside = tempfile::tempdir().unwrap();
        let outside_dir = outside.path().join("elsewhere");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("Cargo.toml"), "[dependencies]\nevil-dir = \"1\"\n").unwrap();
        std::fs::write(outside.path().join("evil-file.toml"), "[dependencies]\nevil-file = \"1\"\n").unwrap();

        let root = tempfile::tempdir().unwrap();
        let base = root.path();
        let write = |rel: &str, content: &str| {
            let p = base.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        };
        write("Cargo.toml", "[workspace]\nmembers = [\"app\", \"crates/lib\", \"crates/lib/sub\"]\nresolver = \"2\"\n");
        write("app/Cargo.toml", "[package]\nname = \"app\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\ntokio = \"1\"\nlib = { path = \"../crates/lib\" }\n\n[dev-dependencies]\ntempfile = \"3\"\n\n[build-dependencies]\ncc = \"1\"\n\n[target.'cfg(unix)'.dependencies]\nnix = \"0.29\"\n");
        write("crates/lib/Cargo.toml", "[package]\nname = \"lib\"\n\n[dependencies]\nserde = \"1\"\nrand = \"0.8\"\n");
        write("crates/lib/sub/Cargo.toml", "[package]\nname = \"sub\"\n\n[dependencies]\nheapless = \"0.8\"\n");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, base.join("escape")).unwrap();
            // a symlinked manifest FILE that is itself named Cargo.toml:
            // without the symlink guard this would be read and "evil-file"
            // would be marked as a direct dependency.
            std::fs::create_dir_all(base.join("nested")).unwrap();
            std::os::unix::fs::symlink(outside.path().join("evil-file.toml"), base.join("nested/Cargo.toml")).unwrap();
        }

        let direct = cargo_direct_names(base);
        for n in ["serde", "tokio", "tempfile", "cc", "nix", "rand", "heapless"] {
            assert!(direct.contains(n), "missing declared dependency {n}: {direct:?}");
        }
        for n in ["app", "lib", "sub", "evil-dir", "evil-file"] {
            assert!(!direct.contains(n), "first-party crates and outside manifests must never be marked: found {n} in {direct:?}");
        }
        assert_eq!(direct.len(), 7, "duplicates across manifests collapse: {direct:?}");
    }

    #[test]
    fn cargo_direct_names_empty_tree_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(cargo_direct_names(dir.path()).is_empty());
        // a missing path must not panic either
        assert!(cargo_direct_names(&dir.path().join("gone")).is_empty());
    }

    /// WP4: manifests under an excluded path contribute neither direct names
    /// nor member purls — the direct flags stay consistent with an inventory
    /// discovered under the same exclude rules.
    #[test]
    fn cargo_walker_respects_exclude_patterns() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path();
        let write = |rel: &str, content: &str| {
            let p = base.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        };
        write("Cargo.toml", "[dependencies]\nserde = \"1\"\n");
        write("examples/Cargo.toml", "[dependencies]\nevil = \"1\"\n");
        write("deep/nested/examples/Cargo.toml", "[dependencies]\nevil2 = \"1\"\n");
        write("docs/Cargo.toml", "[dependencies]\ndocsdep = \"1\"\n");

        let all = cargo_direct_names(base);
        assert_eq!(all, ["docsdep", "evil", "evil2", "serde"].into_iter().map(String::from).collect(), "without excludes every manifest counts");
        let e = crate::exclude::Excludes::from_raw(&["examples".to_string()]);
        let direct = cargo_direct_names_excluding(base, &e);
        assert_eq!(direct, ["docsdep", "serde"].into_iter().map(String::from).collect(), "excluded dir at any depth is ignored");
        let e = crate::exclude::Excludes::from_raw(&["docs/**".to_string()]);
        let direct = cargo_direct_names_excluding(base, &e);
        assert_eq!(direct, ["evil", "evil2", "serde"].into_iter().map(String::from).collect(), "dir/** prunes the subtree");
        let e = crate::exclude::Excludes::from_raw(&["*.toml".to_string()]);
        let direct = cargo_direct_names_excluding(base, &e);
        assert!(direct.is_empty(), "a file-name glob excludes the manifests themselves");
    }

    #[test]
    fn cargo_lock_member_purls_only_from_member_dependency_lists() {
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.99\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"pin-project-lite\"\nversion = \"0.2.14\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"tokio\"\nversion = \"1.40.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"pin-project-lite 0.2.14\",\n]\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde 1.0.100\",\n \"tokio\",\n \"pin-project-lite\",\n]\n";
        let purls = cargo_lock_member_purls_content(lock);
        assert!(purls.contains("pkg:cargo/serde@1.0.100"), "member's version-pinned entry: {purls:?}");
        assert!(!purls.contains("pkg:cargo/serde@1.0.99"));
        // tokio/pin-project-lite are referenced name-only here: single-version
        // names are resolved by name at the call site, not by purl
        assert!(!purls.contains("pkg:cargo/tokio@1.40.0"));
        // transitive crates' own dependency lists contribute nothing
        assert!(purls.len() == 1, "only member entries count: {purls:?}");
    }
    #[test]
    fn requirements_parses() {
        let p = parse_requirements("Flask==2.3.2\nrequests==2.25.0  # comment\nuvicorn>=0.1\n");
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].purl.as_deref(), Some("pkg:pypi/flask@2.3.2"));
    }
    #[test]
    fn ranges_and_osv() {
        assert!(version_in_range("1.2.3", ">= 1.0, < 1.3"));
        assert!(!version_in_range("1.3.0", ">= 1.0, < 1.3"));
        let osv: Value = serde_json::from_str(r#"{"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}"#).unwrap();
        assert!(osv_affected(&osv, "lodash", "4.17.20"));
        assert!(!osv_affected(&osv, "lodash", "4.17.21"));
    }
}
