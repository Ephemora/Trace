//! Lockfile / manifest parsers. Used when Syft is not installed: the parsers
//! extract the exact lockfile pins so package vulnerabilities can still be
//! matched. Transitive edges come from lockfiles where they are recorded
//! (package-lock v2/v3, poetry.lock, Cargo.lock) and from Syft otherwise.

use crate::models::AffectedProduct;
use crate::scanners::sbom::purl_version;
use crate::version::at_least;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ParsedPackage {
    pub name: String,
    pub version: Option<String>,
    pub ecosystem: String,
    pub purl: Option<String>,
    pub direct: bool,
    pub found_by: Option<String>,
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
            out.push(ParsedPackage {
                name: name.clone(),
                version: Some(version), ecosystem: "npm".into(), purl: Some(purl), direct,
                found_by: Some("npm package-lock.json parser".into()), edges: Vec::new(),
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
                    out.push(ParsedPackage { name: name.clone(), version: Some(version.to_string()), ecosystem: "npm".into(), purl: Some(purl), direct, found_by: Some("npm package-lock.json parser".into()), edges: Vec::new() });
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
                    out.push(ParsedPackage { name: name.clone(), version: Some(range.to_string()), ecosystem: "npm".into(), purl: Some(npm_purl(name, range)), direct: true, found_by: Some("package.json (exact pin only)".into()), edges: vec![] });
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
                        purl: Some(purl), direct: true, found_by: Some("yarn.lock parser".into()), edges: vec![],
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
                out.push(ParsedPackage { name: name_clean.to_string(), version: Some(ver.to_string()), ecosystem: "npm".into(), purl: Some(purl), direct: true, found_by: Some("pnpm-lock.yaml parser".into()), edges: vec![] });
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
        out.push(ParsedPackage { name: n, version: Some(v), ecosystem: "pypi".into(), purl: Some(purl), direct: true, found_by: Some("requirements.txt parser".into()), edges: vec![] });
    }
    out
}

fn parse_poetry_lock(content: &str) -> Vec<ParsedPackage> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut deps: Vec<(String, Option<String>)> = Vec::new();
    let mut flush = |out: &mut Vec<ParsedPackage>, name: &mut String, version: &mut String, deps: &mut Vec<(String, Option<String>)>| {
        if !name.is_empty() && !version.is_empty() {
            let n = normalize_py_name(name);
            let purl = format!("pkg:pypi/{n}@{version}");
            let edges = deps.iter().filter_map(|(d, v)| v.as_ref().map(|v| format!("pkg:pypi/{}@{}", normalize_py_name(d), v.trim_start_matches('^').trim_start_matches('~').trim_start_matches('=')))).collect();
            out.push(ParsedPackage { name: n, version: Some(version.clone()), ecosystem: "pypi".into(), purl: Some(purl), direct: false, found_by: Some("poetry.lock parser".into()), edges });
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
                    out.push(ParsedPackage { name: n.clone(), version: Some(v.to_string()), ecosystem: "pypi".into(), purl: Some(format!("pkg:pypi/{n}@{v}")), direct: true, found_by: Some("pyproject.toml (exact pins)".into()), edges: vec![] });
                }
            }
        }
        if t.starts_with('"') && t.contains("==") {
            let s = t.trim_matches(|c| c == '"' || c == ',' || c == ' ');
            if let Some((n, v)) = s.split_once("==") {
                let n = normalize_py_name(n);
                let v = v.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '.'));
                if !v.is_empty() { out.push(ParsedPackage { name: n.clone(), version: Some(v.to_string()), ecosystem: "pypi".into(), purl: Some(format!("pkg:pypi/{n}@{v}")), direct: true, found_by: Some("pyproject.toml (exact pins)".into()), edges: vec![] }); }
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
                    out.push(ParsedPackage { name: n.clone(), version: Some(ver.clone()), ecosystem: "pypi".into(), purl: Some(format!("pkg:pypi/{n}@{ver}")), direct: section == "default", found_by: Some("Pipfile.lock parser".into()), edges: vec![] });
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
            out.push(ParsedPackage { name: name.clone(), version: Some(version.clone()), ecosystem: "cargo".into(), purl: Some(purl), direct: false, found_by: Some("Cargo.lock parser".into()), edges: deps.clone() });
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
                        out.push(ParsedPackage { name: k.to_string(), version: Some(v.to_string()), ecosystem: "cargo".into(), purl: Some(format!("pkg:cargo/{k}@{v}")), direct: true, found_by: Some("Cargo.toml (exact pins)".into()), edges: vec![] });
                    }
                }
            }
        }
    }
    out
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
                out.push(ParsedPackage { name: p[0].to_string(), version: Some(p[1].to_string()), ecosystem: "go".into(), purl: Some(format!("pkg:golang/{}@{}", p[0], p[1])), direct: true, found_by: Some("go.mod parser".into()), edges: vec![] });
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
        out.push(ParsedPackage { name: p[0].to_string(), version: Some(ver.to_string()), ecosystem: "go".into(), purl: Some(purl), direct: false, found_by: Some("go.sum parser".into()), edges: vec![] });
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
        out.push(ParsedPackage { name, version: if version.is_empty() || version.contains('$') { None } else { Some(version) }, ecosystem: "maven".into(), purl, direct: true, found_by: Some("pom.xml parser".into()), edges: vec![] });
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
        out.push(ParsedPackage { name: n.clone(), version: Some(v.clone()), ecosystem: "nuget".into(), purl: Some(format!("pkg:nuget/{n}@{v}")), direct: true, found_by: Some(".csproj parser".into()), edges: vec![] });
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
                        out.push(ParsedPackage { name: name.clone(), version: Some(ver.to_string()), ecosystem: "nuget".into(), purl: Some(purl), direct: ty == "Direct", found_by: Some("packages.lock.json parser".into()), edges: vec![] });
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
        out.push(ParsedPackage { name: format!("{g}:{a}"), version: Some(v.clone()), ecosystem: "maven".into(), purl: Some(format!("pkg:maven/{g}/{a}@{v}")), direct: true, found_by: Some("Gradle build file parser".into()), edges: vec![] });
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
                    out.push(ParsedPackage { name: name.to_string(), version: Some(ver.to_string()), ecosystem: "gem".into(), purl: Some(purl), direct: true, found_by: Some("Gemfile.lock parser".into()), edges: vec![] });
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
                out.push(ParsedPackage { name: n.to_string(), version: Some(ver.to_string()), ecosystem: "composer".into(), purl: Some(format!("pkg:composer/{n}@{ver}")), direct: key == "packages", found_by: Some("composer.lock parser".into()), edges: vec![] });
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
pub fn cpe_matches(products: &[AffectedProduct], name: &str, version: Option<&str>) -> bool {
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
