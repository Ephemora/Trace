//! Dependency fixers: rewrite lockfiles/requirements to a fixed version.
//! Only exact version pins are edited. Range-only manifests are reported as
//! "manual" so the user runs their package manager — we never guess.

use anyhow::Result;
use std::path::Path;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct FixResult {
    pub path: String,
    pub changed: bool,
    pub skipped: Vec<String>,
}

fn fname(p: &Path) -> String { p.file_name().and_then(|f| f.to_str()).unwrap_or("").to_lowercase() }

pub fn apply_fix(path: &Path, ecosystem: &str, name: &str, purl: Option<&str>, version: &str) -> Result<FixResult> {
    let mut res = FixResult { path: path.to_string_lossy().to_string(), changed: false, skipped: vec![] };
    let f = fname(path);
    let content = std::fs::read_to_string(path)?;
    let updated: Option<String> = match f.as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" if ecosystem == "npm" => Some(fix_package_lock(&content, name, version)),
        "requirements.txt" if ecosystem == "pypi" => Some(fix_requirements(&content, name, version)),
        "cargo.lock" if ecosystem == "cargo" => fix_cargo_lock(&content, name, version),
        "go.mod" if ecosystem == "go" => fix_go_mod(&content, name, version),
        "composer.lock" if ecosystem == "composer" => fix_composer_lock(&content, name, version),
        "packages.lock.json" if ecosystem == "nuget" => fix_nuget_lock(&content, name, version),
        "gemfile.lock" if ecosystem == "gem" => fix_gemfile_lock(&content, name, version),
        "pom.xml" if ecosystem == "maven" => fix_pom(&content, name, version),
        ".csproj" | ".props" => None,
        "package.json" | "cargo.toml" | "pyproject.toml" | "go.sum" | "poetry.lock" | "yarn.lock" | "pnpm-lock.yaml" | "pipfile.lock" | "gemfile" => {
            let _ = purl;
            res.skipped.push(format!("{}: range-based manifest — run your package manager after editing", path.file_name().unwrap_or_default().to_string_lossy()));
            None
        }
        _ if f.ends_with(".csproj") || f.contains("build.gradle") || f == "directory.packages.props" => {
            res.skipped.push(format!("{f}: edit the dependency version manually"));
            None
        }
        _ => None,
    };
    if let Some(u) = updated {
        if u != content {
            std::fs::write(path, u)?;
            res.changed = true;
        }
    }
    Ok(res)
}

/// True for the exact-pinned lockfiles `apply_fix` can rewrite in place for the
/// given ecosystem (same mapping table as `apply_fix`). Range-based manifests
/// (package.json, Cargo.toml, pyproject.toml, ...) are never auto-fixable —
/// they are reported as manual instead.
/// NOTE: keep in sync with `apply_fix`, which decides the same way.
pub fn is_auto_fixable(path: &Path, ecosystem: &str) -> bool {
    match fname(path).as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" => ecosystem == "npm",
        "requirements.txt" => ecosystem == "pypi",
        "cargo.lock" => ecosystem == "cargo",
        "go.mod" => ecosystem == "go",
        "composer.lock" => ecosystem == "composer",
        "packages.lock.json" => ecosystem == "nuget",
        "gemfile.lock" => ecosystem == "gem",
        "pom.xml" => ecosystem == "maven",
        _ => false,
    }
}

/// The "manual:" hint `apply_fix` reports for a manifest it cannot rewrite —
/// exposed so dry runs (`component fix` without --apply) can show the same
/// hints without opening or writing any file. None = `apply_fix` stays silent
/// for that file, too (unknown filenames).
/// NOTE: keep in sync with `apply_fix`'s skipped arms.
pub fn manual_hint(path: &Path) -> Option<String> {
    let f = fname(path);
    match f.as_str() {
        "package.json" | "cargo.toml" | "pyproject.toml" | "go.sum" | "poetry.lock" | "yarn.lock" | "pnpm-lock.yaml" | "pipfile.lock" | "gemfile" => {
            Some(format!("{}: range-based manifest — run your package manager after editing", path.file_name().unwrap_or_default().to_string_lossy()))
        }
        _ if f.ends_with(".csproj") || f.contains("build.gradle") || f == "directory.packages.props" => {
            Some(format!("{f}: edit the dependency version manually"))
        }
        _ => None,
    }
}

fn fix_package_lock(content: &str, name: &str, version: &str) -> String {
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(content) else { return content.to_string() };
    let mut changed = false;
    if let Some(pkgs) = v.get_mut("packages").and_then(|p| p.as_object_mut()) {
        let suffix = format!("node_modules/{name}");
        let mut keys: Vec<String> = pkgs.keys().filter(|k| *k == &suffix || k.ends_with(&format!("/{suffix}"))).cloned().collect();
        keys.sort();
        if let Some(k) = keys.first() {
            if let Some(info) = pkgs.get_mut(k) {
                if info.get("version").and_then(|x| x.as_str()) != Some(version) {
                    info["version"] = serde_json::Value::String(version.to_string());
                    changed = true;
                    // integrity no longer matches the new version: drop it so npm re-resolves cleanly
                    if let Some(obj) = info.as_object_mut() { obj.remove("integrity"); obj.remove("resolved"); }
                }
            }
        }
    } else if let Some(deps) = v.get_mut("dependencies").and_then(|d| d.as_object_mut()) {
        fn walk(deps: &mut serde_json::Map<String, serde_json::Value>, name: &str, version: &str, changed: &mut bool) {
            if let Some(info) = deps.get_mut(name) {
                if info.get("version").and_then(|x| x.as_str()) != Some(version) {
                    info["version"] = serde_json::Value::String(version.to_string());
                    if let Some(o) = info.as_object_mut() { o.remove("integrity"); o.remove("resolved"); }
                    *changed = true;
                }
            }
            for (_, info) in deps.iter_mut() {
                if let Some(sub) = info.get_mut("dependencies").and_then(|d| d.as_object_mut()) {
                    walk(sub, name, version, changed);
                }
            }
        }
        walk(deps, name, version, &mut changed);
    }
    if changed { serde_json::to_string_pretty(&v).unwrap_or_else(|_| content.to_string()) } else { content.to_string() }
}

fn norm_py(n: &str) -> String { n.to_lowercase().replace('_', "-") }

fn fix_requirements(content: &str, name: &str, version: &str) -> String {
    let target = norm_py(name);
    let re = regex::Regex::new(&format!(r"(?i)^\s*{}\s*==\s*[^\s;#]+", regex::escape(&target))).unwrap();
    let out = content
        .lines()
        .map(|line| {
            if re.is_match(line) { format!("{target}=={version}") } else { line.to_string() }
        })
        .collect::<Vec<_>>()
        .join("\n");
    if content.ends_with('\n') { format!("{out}\n") } else { out }
}

fn fix_cargo_lock(content: &str, name: &str, version: &str) -> Option<String> {
    let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
    // Find package blocks: start indices of "[[package]]" lines + end of file
    let mut starts: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.trim() == "[[package]]").map(|(i, _)| i).collect();
    starts.push(lines.len());
    let mut changed = false;
    for w in starts.windows(2) {
        let (a, b) = (w[0], w[1]);
        let block_name = lines[a..b].iter().find_map(|l| l.trim().strip_prefix("name = ").map(|v| v.trim().trim_matches('"').to_string()));
        if block_name.as_deref() != Some(name) { continue; }
        for l in lines[a..b].iter_mut() {
            if l.trim().starts_with("version = ") {
                let newline = format!("version = \"{version}\"");
                if *l != newline { *l = newline; changed = true; }
                break;
            }
        }
    }
    if !changed { return None; }
    let mut out = lines.join("\n");
    out.push('\n');
    Some(out)
}

fn fix_go_mod(content: &str, name: &str, version: &str) -> Option<String> {
    let mut changed = false;
    let out = content.lines().map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // require name vX // indirect   |  require (\n name vX \n)  |  name vX inside block
        let idx = parts.iter().position(|p| p.trim_start_matches("require") == name || (*p == name));
        let Some(i) = idx else { return line.to_string() };
        if i + 1 >= parts.len() || !parts[i + 1].starts_with('v') { return line.to_string() }
        if parts[i + 1] == version { return line.to_string() }
        changed = true;
        line.replacen(parts[i + 1], version, 1)
    }).collect::<Vec<_>>().join("\n");
    if changed { Some(format!("{out}\n")) } else { None }
}

fn fix_composer_lock(content: &str, name: &str, version: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(content).ok()?;
    let mut changed = false;
    for key in ["packages", "packages-dev"] {
        if let Some(arr) = v.get_mut(key).and_then(|a| a.as_array_mut()) {
            for p in arr {
                if p.get("name").and_then(|n| n.as_str()) == Some(name) {
                    p["version"] = serde_json::Value::String(format!("v{version}"));
                    changed = true;
                }
            }
        }
    }
    if changed { serde_json::to_string_pretty(&v).ok() } else { None }
}

fn fix_nuget_lock(content: &str, name: &str, version: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(content).ok()?;
    let mut changed = false;
    if let Some(deps) = v.get_mut("dependencies").and_then(|d| d.as_object_mut()) {
        for (_, pkgs) in deps.iter_mut() {
            if let Some(p) = pkgs.as_object_mut().and_then(|o| o.get_mut(name)) {
                p["resolved"] = serde_json::Value::String(version.to_string());
                p["requested"] = serde_json::Value::String(format!("[{version}, )"));
                changed = true;
            }
        }
    }
    if changed { serde_json::to_string_pretty(&v).ok() } else { None }
}

fn fix_gemfile_lock(content: &str, name: &str, version: &str) -> Option<String> {
    let mut changed = false;
    let re = regex::Regex::new(&format!(r"^(\s{{4}}{}) \([^)]+\)", regex::escape(name))).unwrap();
    let out = content.lines().map(|l| {
        if let Some(c) = re.captures(l) {
            changed = true;
            format!("    {} ({})", name, version)
        } else { l.to_string() }
    }).collect::<Vec<_>>().join("\n");
    if changed { Some(format!("{out}\n")) } else { None }
}

fn fix_pom(content: &str, name: &str, version: &str) -> Option<String> {
    let (g, a) = name.split_once(':')?;
    let re = regex::Regex::new(&format!(r"(?s)(<dependency>\s*<groupId>{}</groupId>\s*<artifactId>{}</artifactId>\s*<version>)([^<]+)(</version>)", regex::escape(g), regex::escape(a))).ok()?;
    if re.is_match(content) { Some(re.replace(content, format!("${{1}}{version}${{3}}")).to_string()) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reqs() {
        let out = fix_requirements("flask==2.3.2\nrequests==2.25.0 # x\n", "Flask", "2.3.3");
        assert_eq!(out, "flask==2.3.3\nrequests==2.25.0 # x\n");
    }
    #[test]
    fn pkg_lock() {
        let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20","integrity":"sha512-x"}}}"#;
        let out = fix_package_lock(lock, "lodash", "4.17.21");
        assert!(out.contains("\"4.17.21\""));
        assert!(!out.contains("integrity"));
    }
    #[test]
    fn cargo() {
        let lock = "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"bar\"\nversion = \"0.2.0\"\n";
        let out = fix_cargo_lock(lock, "bar", "0.2.1").unwrap();
        assert!(out.contains("name = \"bar\"\nversion = \"0.2.1\""));
    }

    /// Guards the mirror between `is_auto_fixable` / `manual_hint` and the
    /// real `apply_fix` behaviour (writes via temp files, then cleans up).
    #[test]
    fn auto_fixable_matches_apply_fix() {
        // (filename, ecosystem, pinned sample content, package, fixed version)
        let fixable: &[(&str, &str, &str, &str, &str)] = &[
            ("package-lock.json", "npm", r#"{"name":"t","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#, "lodash", "4.17.21"),
            ("npm-shrinkwrap.json", "npm", r#"{"name":"t","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#, "lodash", "4.17.21"),
            ("requirements.txt", "pypi", "flask==2.3.2\n", "Flask", "2.3.3"),
            ("cargo.lock", "cargo", "[[package]]\nname = \"bar\"\nversion = \"0.2.0\"\n", "bar", "0.2.1"),
            ("go.mod", "go", "module x\n\nrequire github.com/foo/bar v1.0.0\n", "github.com/foo/bar", "v1.0.1"),
            ("composer.lock", "composer", r#"{"packages":[{"name":"foo/bar","version":"v1.0.0"}]}"#, "foo/bar", "1.0.1"),
            ("packages.lock.json", "nuget", r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[9.0.1, )","resolved":"9.0.1"}}}}"#, "Newtonsoft.Json", "13.0.3"),
            ("gemfile.lock", "gem", "GEM\n  specs:\n    rake (13.0.1)\n", "rake", "13.0.2"),
            ("pom.xml", "maven", "<project><dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>1.0.0</version></dependency></dependencies></project>", "com.example:lib", "1.0.1"),
        ];
        // range-based / manual filenames: apply_fix must not touch them and its
        // skipped hints must equal manual_hint
        let manual: &[(&str, &str)] = &[
            ("package.json", "npm"),
            ("yarn.lock", "npm"),
            ("Cargo.toml", "cargo"),
            ("pyproject.toml", "pypi"),
            ("go.sum", "go"),
            ("app.csproj", "nuget"),
            ("build.gradle", "maven"),
            ("README.md", "npm"), // unknown file: apply_fix and manual_hint both stay silent
        ];
        let dir = std::env::temp_dir().join(format!("ephemora_fixers_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (fname, eco, content, name, fixver) in fixable {
            let p = dir.join(fname);
            std::fs::write(&p, content).unwrap();
            assert!(is_auto_fixable(&p, eco), "is_auto_fixable should accept {fname} ({eco})");
            let r = apply_fix(&p, eco, name, None, fixver).unwrap();
            assert!(r.changed, "apply_fix should change {fname} ({eco})");
            let _ = std::fs::remove_file(&p);
        }
        for (fname, eco) in manual {
            let p = dir.join(fname);
            std::fs::write(&p, "placeholder\n").unwrap();
            assert!(!is_auto_fixable(&p, eco), "is_auto_fixable must reject {fname} ({eco})");
            let r = apply_fix(&p, eco, "whatever", None, "9.9.9").unwrap();
            assert!(!r.changed, "apply_fix must not change {fname} ({eco})");
            assert_eq!(r.skipped, manual_hint(&p).into_iter().collect::<Vec<_>>(), "manual_hint must mirror apply_fix's skipped hints for {fname} ({eco})");
            let _ = std::fs::remove_file(&p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Checklist: fix chain behaviour — missing files, double fixes, corrupt inputs.
#[cfg(test)]
mod fix_chain {
    use super::*;

    #[test]
    fn apply_fix_on_missing_file_is_a_clean_error() {
        let p = std::env::temp_dir().join(format!("ephemora-fix-missing-{}", uuid::Uuid::new_v4()));
        let err = apply_fix(&p, "npm", "lodash", None, "4.17.21").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("os error 2") || msg.contains("No such file"), "unexpected error: {msg}");
        assert!(!p.exists(), "no file must be created by a failed fix");
    }

    #[test]
    fn apply_fix_twice_is_idempotent() {
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            ("package-lock.json", "npm", r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20","integrity":"sha512-x"}}}"#, "lodash", "4.17.21"),
            ("requirements.txt", "pypi", "flask==2.3.2\nrequests==2.25.0\n", "Flask", "2.3.3"),
            ("go.mod", "go", "module x\n\nrequire github.com/foo/bar v1.0.0\n", "github.com/foo/bar", "v1.0.1"),
        ];
        let dir = std::env::temp_dir().join(format!("ephemora-fix-twice-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for (fname, eco, content, name, ver) in cases {
            let p = dir.join(fname);
            std::fs::write(&p, content).unwrap();
            let r1 = apply_fix(&p, eco, name, None, ver).unwrap();
            assert!(r1.changed, "first fix must change {fname}");
            let after1 = std::fs::read_to_string(&p).unwrap();
            let r2 = apply_fix(&p, eco, name, None, ver).unwrap();
            assert!(!r2.changed, "second identical fix must not rewrite {fname}");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), after1, "{fname} must be byte-identical after the second fix");
            let _ = std::fs::remove_file(&p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_lockfile_is_left_untouched() {
        let dir = std::env::temp_dir().join(format!("ephemora-fix-corrupt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("package-lock.json");
        std::fs::write(&p, "{ not json at all").unwrap();
        let r = apply_fix(&p, "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r.changed, "a corrupt lockfile must not be rewritten");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{ not json at all");
        // composer.lock with broken JSON: same — clean None path, no panic, no write
        let p2 = dir.join("composer.lock");
        std::fs::write(&p2, "}}garbage{{").unwrap();
        let r2 = apply_fix(&p2, "composer", "foo/bar", None, "1.0.1").unwrap();
        assert!(!r2.changed);
        assert_eq!(std::fs::read_to_string(&p2).unwrap(), "}}garbage{{");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
