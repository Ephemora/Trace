//! Dependency fixers: rewrite lockfiles/requirements to a fixed version.
//! Only exact version pins are edited. Range-only manifests are reported as
//! "manual" so the user runs their package manager — we never guess.
//!
//! M-01: every fix is bounded to the project folder. Manifests are resolved
//! against the canonical project root and never reached through a symlink —
//! a lockfile that resolves outside the project folder (e.g. via a symlinked
//! directory inside the project) is reported in `skipped` and left untouched.

use anyhow::Result;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct FixResult {
    pub path: String,
    pub changed: bool,
    pub skipped: Vec<String>,
}

fn fname(p: &Path) -> String { p.file_name().and_then(|f| f.to_str()).unwrap_or("").to_lowercase() }

/// Containment guard: resolve `path` for a fix run against the project root.
///
/// Returns the canonicalized file path when it stays inside the canonical
/// project folder; `Err(Ok(reason))`-style as `Ok(Err(reason))` when the file
/// must be skipped (it is itself a symbolic link, or it resolves outside the
/// project folder); or a plain io error when the file cannot be inspected
/// (missing, unreadable — the same error surface the fixers always had).
fn resolve_for_fix(project_root: &Path, path: &Path) -> std::io::Result<Result<PathBuf, String>> {
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Ok(Err(format!(
            "{}: symbolic link — skipped (lockfile edits never follow links out of the project folder)",
            path.display()
        )));
    }
    let root = std::fs::canonicalize(project_root)?;
    match std::fs::canonicalize(path) {
        // The canonical path must stay inside the canonical project folder;
        // a link chain escaping the folder resolves outside and is skipped.
        Ok(c) if c.starts_with(&root) => Ok(Ok(c)),
        Ok(c) => Ok(Err(format!(
            "{}: outside the project folder — skipped (lockfile edits are restricted to the project folder)",
            c.display()
        ))),
        Err(e) => Err(e),
    }
}

/// Read `path` and compute the updated content for `name` → `version`.
/// Returns the per-file result plus the new content when (and only when) the
/// fix would change the file. Writing is the caller's decision: `apply_fix`
/// writes, `preview_fix` never does.
fn compute_fix(path: &Path, ecosystem: &str, name: &str, purl: Option<&str>, version: &str) -> Result<(FixResult, Option<String>)> {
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
    let new_content = updated.filter(|u| u != &content);
    if new_content.is_some() { res.changed = true; }
    Ok((res, new_content))
}

/// Rewrite one lockfile/manifest in place for `name` → `version`. The write is
/// bounded by `project_root` (M-01): the manifest must resolve inside the
/// canonical project folder and is never followed through a symlink —
/// otherwise it is reported in `skipped` and nothing is read or written.
pub fn apply_fix(project_root: &Path, path: &Path, ecosystem: &str, name: &str, purl: Option<&str>, version: &str) -> Result<FixResult> {
    let canonical = match resolve_for_fix(project_root, path)? {
        Ok(c) => c,
        Err(reason) => return Ok(FixResult { path: path.to_string_lossy().to_string(), changed: false, skipped: vec![reason] }),
    };
    let (mut res, updated) = compute_fix(&canonical, ecosystem, name, purl, version)?;
    // keep the caller-facing (discovered) path, not the canonical one
    res.path = path.to_string_lossy().to_string();
    if let Some(u) = updated {
        // TOCTOU re-check right before the write: if the file was swapped for
        // a symlink after the containment check, refuse instead of following.
        if std::fs::symlink_metadata(&canonical).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
            res.skipped.push(format!("{}: replaced by a symbolic link — not written", path.display()));
            return Ok(res);
        }
        std::fs::write(&canonical, u)?;
        res.changed = true;
    }
    Ok(res)
}

/// Compute the fix for one manifest WITHOUT writing anything (the M-02
/// preview): `changed` marks the files that would be edited and `skipped`
/// carries the same manual hints and containment skips as `apply_fix`.
/// Reading the file is necessary to know whether it would change; the file is
/// never written and a symlinked/outside-project path is skipped like in
/// `apply_fix`.
pub fn preview_fix(project_root: &Path, path: &Path, ecosystem: &str, name: &str, purl: Option<&str>, version: &str) -> Result<FixResult> {
    let canonical = match resolve_for_fix(project_root, path)? {
        Ok(c) => c,
        Err(reason) => return Ok(FixResult { path: path.to_string_lossy().to_string(), changed: false, skipped: vec![reason] }),
    };
    let (mut res, _) = compute_fix(&canonical, ecosystem, name, purl, version)?;
    res.path = path.to_string_lossy().to_string();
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

/// True when a manifest's file name belongs to `ecosystem`'s toolchain (B9):
/// the fix PREVIEW shows manual hints only for manifests of the affected
/// component's own ecosystem — a Cargo.toml hint is noise for an npm finding.
/// Unknown ecosystems are never filtered (the hint may still be relevant).
/// NOTE: keep in sync with the file-name tables in `compute_fix` /
/// `is_auto_fixable` / `manual_hint`.
pub fn manifest_matches_ecosystem(path: &Path, ecosystem: &str) -> bool {
    let f = fname(path);
    match ecosystem {
        "npm" => matches!(f.as_str(), "package.json" | "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml"),
        "pypi" => matches!(f.as_str(), "requirements.txt" | "pyproject.toml" | "poetry.lock" | "pipfile" | "pipfile.lock"),
        "cargo" => f == "cargo.toml" || f == "cargo.lock",
        "go" => f == "go.mod" || f == "go.sum",
        "composer" => f == "composer.json" || f == "composer.lock",
        "nuget" => f == "packages.lock.json" || f == "directory.packages.props" || f.ends_with(".csproj") || f.ends_with(".props"),
        "gem" => f == "gemfile" || f == "gemfile.lock",
        "maven" => f == "pom.xml" || f.contains("build.gradle"),
        _ => true,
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
        if let Some(_c) = re.captures(l) {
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

    /// B9: manual hints are only shown for manifests of the affected
    /// component's own ecosystem — a Cargo.toml hint is noise for an npm
    /// finding; unknown ecosystems are never filtered.
    #[test]
    fn manifest_matches_ecosystem_keeps_hints_relevant() {
        fn m(rel: &str) -> &Path { Path::new(rel) }
        // npm sees its own files, never cargo/pypi ones
        for ok in ["package.json", "package-lock.json", "sub/yarn.lock", "sub/pnpm-lock.yaml"] {
            assert!(manifest_matches_ecosystem(m(ok), "npm"), "{ok} belongs to npm");
        }
        for foreign in ["Cargo.toml", "core/Cargo.toml", "requirements.txt", "pyproject.toml", "go.mod"] {
            assert!(!manifest_matches_ecosystem(m(foreign), "npm"), "{foreign} is not an npm manifest");
        }
        // cargo / pypi / go analog
        assert!(manifest_matches_ecosystem(m("Cargo.toml"), "cargo"));
        assert!(!manifest_matches_ecosystem(m("Cargo.toml"), "pypi"));
        assert!(manifest_matches_ecosystem(m("pyproject.toml"), "pypi"));
        assert!(manifest_matches_ecosystem(m("go.mod"), "go"));
        assert!(!manifest_matches_ecosystem(m("go.mod"), "cargo"));
        // unknown ecosystem: keep hints (never filter blindly)
        assert!(manifest_matches_ecosystem(m("Cargo.toml"), "generic"));
        assert!(manifest_matches_ecosystem(m("whatever.txt"), "unknown-ecosystem"));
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
            let r = apply_fix(&dir, &p, eco, name, None, fixver).unwrap();
            assert!(r.changed, "apply_fix should change {fname} ({eco})");
            let _ = std::fs::remove_file(&p);
        }
        for (fname, eco) in manual {
            let p = dir.join(fname);
            std::fs::write(&p, "placeholder\n").unwrap();
            assert!(!is_auto_fixable(&p, eco), "is_auto_fixable must reject {fname} ({eco})");
            let r = apply_fix(&dir, &p, eco, "whatever", None, "9.9.9").unwrap();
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
        let dir = std::env::temp_dir().join(format!("ephemora-fix-missing-root-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = std::env::temp_dir().join(format!("ephemora-fix-missing-{}", uuid::Uuid::new_v4()));
        let err = apply_fix(&dir, &p, "npm", "lodash", None, "4.17.21").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("os error 2") || msg.contains("No such file"), "unexpected error: {msg}");
        assert!(!p.exists(), "no file must be created by a failed fix");
        let _ = std::fs::remove_dir_all(&dir);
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
            let r1 = apply_fix(&dir, &p, eco, name, None, ver).unwrap();
            assert!(r1.changed, "first fix must change {fname}");
            let after1 = std::fs::read_to_string(&p).unwrap();
            let r2 = apply_fix(&dir, &p, eco, name, None, ver).unwrap();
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
        let r = apply_fix(&dir, &p, "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r.changed, "a corrupt lockfile must not be rewritten");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{ not json at all");
        // composer.lock with broken JSON: same — clean None path, no panic, no write
        let p2 = dir.join("composer.lock");
        std::fs::write(&p2, "}}garbage{{").unwrap();
        let r2 = apply_fix(&dir, &p2, "composer", "foo/bar", None, "1.0.1").unwrap();
        assert!(!r2.changed);
        assert_eq!(std::fs::read_to_string(&p2).unwrap(), "}}garbage{{");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// M-01 regression checklist: symlink traversal and project-folder containment.
/// A lockfile outside the project folder — reachable directly, via a symlinked
/// file or via a symlinked directory — must be reported as skipped and never
/// read or written; `preview_fix` additionally never writes anything.
#[cfg(test)]
mod containment {
    use super::*;

    const OLD_LOCK: &str = r#"{"name":"o","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20","integrity":"sha512-x"}}}"#;

    #[test]
    fn apply_fix_refuses_file_outside_project_root() {
        let outside = tempfile::tempdir().unwrap();
        let outside_lock = outside.path().join("package-lock.json");
        std::fs::write(&outside_lock, OLD_LOCK).unwrap();
        let project = tempfile::tempdir().unwrap();
        let r = apply_fix(project.path(), &outside_lock, "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r.changed, "a manifest outside the project root must not be written");
        assert!(r.skipped.iter().any(|s| s.contains("outside the project folder")), "skip reason must be recorded: {:?}", r.skipped);
        assert_eq!(std::fs::read_to_string(&outside_lock).unwrap(), OLD_LOCK, "outside lockfile must be byte-identical");
    }

    #[cfg(unix)]
    #[test]
    fn apply_fix_refuses_symlinked_lockfile() {
        let outside = tempfile::tempdir().unwrap();
        let outside_lock = outside.path().join("package-lock.json");
        std::fs::write(&outside_lock, OLD_LOCK).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&outside_lock, project.path().join("package-lock.json")).unwrap();
        let r = apply_fix(project.path(), &project.path().join("package-lock.json"), "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r.changed, "a symlinked lockfile must not be followed");
        assert!(r.skipped.iter().any(|s| s.contains("symbolic link")), "skip reason must be recorded: {:?}", r.skipped);
        assert_eq!(std::fs::read_to_string(&outside_lock).unwrap(), OLD_LOCK, "the link target must be untouched");
    }

    #[cfg(unix)]
    #[test]
    fn apply_fix_refuses_lockfile_behind_symlinked_directory() {
        // the audit repro: project/escape -> /elsewhere with a lockfile inside
        let outside = tempfile::tempdir().unwrap();
        let outside_lock = outside.path().join("package-lock.json");
        std::fs::write(&outside_lock, OLD_LOCK).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), project.path().join("escape")).unwrap();
        let via_escape = project.path().join("escape").join("package-lock.json");
        let r = apply_fix(project.path(), &via_escape, "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r.changed);
        assert!(r.skipped.iter().any(|s| s.contains("outside the project folder")), "{:?}", r.skipped);
        assert_eq!(std::fs::read_to_string(&outside_lock).unwrap(), OLD_LOCK);
    }

    #[test]
    fn preview_fix_reports_the_change_but_never_writes() {
        let project = tempfile::tempdir().unwrap();
        let lock = project.path().join("package-lock.json");
        std::fs::write(&lock, OLD_LOCK).unwrap();
        let r = preview_fix(project.path(), &lock, "npm", "lodash", None, "4.17.21").unwrap();
        assert!(r.changed, "preview must report the file that WOULD change");
        assert!(r.skipped.is_empty(), "no skips expected: {:?}", r.skipped);
        assert_eq!(std::fs::read_to_string(&lock).unwrap(), OLD_LOCK, "preview must not write the lockfile");
        // same for a file the fixer cannot change: preview reports manual hints, no write
        let pj = project.path().join("package.json");
        std::fs::write(&pj, r#"{"dependencies":{"lodash":"^4.17.20"}}"#).unwrap();
        let r2 = preview_fix(project.path(), &pj, "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r2.changed);
        assert_eq!(r2.skipped, manual_hint(&pj).into_iter().collect::<Vec<_>>());
        assert_eq!(std::fs::read_to_string(&pj).unwrap(), r#"{"dependencies":{"lodash":"^4.17.20"}}"#);
    }

    #[cfg(unix)]
    #[test]
    fn preview_fix_skips_outside_and_symlinked_files_without_reading_them_in() {
        let outside = tempfile::tempdir().unwrap();
        let outside_lock = outside.path().join("package-lock.json");
        std::fs::write(&outside_lock, OLD_LOCK).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&outside_lock, project.path().join("package-lock.json")).unwrap();
        let r = preview_fix(project.path(), &project.path().join("package-lock.json"), "npm", "lodash", None, "4.17.21").unwrap();
        assert!(!r.changed, "a symlinked lockfile must not be offered as a change");
        assert!(r.skipped.iter().any(|s| s.contains("symbolic link")));
        assert_eq!(std::fs::read_to_string(&outside_lock).unwrap(), OLD_LOCK);
    }
}
