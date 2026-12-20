//! Dependency fixers: rewrite lockfiles/requirements to a fixed version.
//! Only exact version pins are edited. Range-only manifests are reported as
//! "manual" so the user runs their package manager — we never guess.
//!
//! M-01: every fix is bounded to the project folder. Manifests are resolved
//! against the canonical project root and never reached through a symlink —
//! a lockfile that resolves outside the project folder (e.g. via a symlinked
//! directory inside the project) is reported in `skipped` and left untouched.

use anyhow::Result;
use std::io::Write;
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

fn unique_installed_version(values: Vec<String>) -> Option<String> {
    let first = values.first()?.clone();
    if values.iter().all(|value| crate::version::same_version(&first, value)) {
        Some(first)
    } else {
        None
    }
}

fn collect_npm_dep_versions(deps: &serde_json::Map<String, serde_json::Value>, name: &str, values: &mut Vec<String>) -> bool {
    let mut valid = true;
    if let Some(info) = deps.get(name) {
        if let Some(version) = info.get("version").and_then(|value| value.as_str()) {
            values.push(version.to_string());
        } else {
            valid = false;
        }
    }
    for info in deps.values() {
        if let Some(nested) = info.get("dependencies").and_then(|value| value.as_object()) {
            if !collect_npm_dep_versions(nested, name, values) {
                valid = false;
            }
        }
    }
    valid
}

fn npm_package_lock_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let suffix = format!("node_modules/{name}");
    if let Some(packages) = value.get("packages").and_then(|value| value.as_object()) {
        let mut values = Vec::new();
        let mut found = false;
        for (key, info) in packages {
            if key == &suffix || key.ends_with(&format!("/{suffix}")) {
                found = true;
                values.push(info.get("version")?.as_str()?.to_string());
            }
        }
        if found { Some(values) } else { None }
    } else if let Some(deps) = value.get("dependencies").and_then(|value| value.as_object()) {
        let mut values = Vec::new();
        if collect_npm_dep_versions(deps, name, &mut values) && !values.is_empty() {
            Some(values)
        } else {
            None
        }
    } else {
        None
    }
}

fn requirements_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let target = norm_py(name);
    let re = regex::Regex::new(&format!(r"(?i)^\s*{}\s*==\s*([^\s;#]+)", regex::escape(&target))).ok()?;
    let mut values = Vec::new();
    for line in content.lines() {
        if let Some(captures) = re.captures(line) {
            if let Some(version) = captures.get(1) {
                values.push(version.as_str().to_string());
            }
        }
    }
    if values.is_empty() { None } else { Some(values) }
}

fn cargo_lock_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = content.lines().collect();
    let mut starts: Vec<usize> = lines.iter().enumerate()
        .filter(|(_, line)| line.trim() == "[[package]]")
        .map(|(index, _)| index)
        .collect();
    starts.push(lines.len());
    let mut values = Vec::new();
    let mut found = false;
    for window in starts.windows(2) {
        let block = &lines[window[0]..window[1]];
        let block_name = block.iter().find_map(|line| {
            line.trim().strip_prefix("name = ").map(|value| value.trim().trim_matches('"').to_string())
        });
        if block_name.as_deref() == Some(name) {
            found = true;
            let version = block.iter().find_map(|line| line.trim().strip_prefix("version = "))?;
            values.push(version.trim().trim_matches('"').to_string());
        }
    }
    if found && !values.is_empty() { Some(values) } else { None }
}

fn go_mod_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let mut values = Vec::new();
    let mut found = false;
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let index = parts.iter().position(|part| part.trim_start_matches("require") == name || *part == name);
        if let Some(index) = index {
            found = true;
            let version = parts.get(index + 1).filter(|version| version.starts_with('v'))?;
            values.push((*version).to_string());
        }
    }
    if found && !values.is_empty() { Some(values) } else { None }
}

fn composer_lock_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let mut values = Vec::new();
    let mut found = false;
    for key in ["packages", "packages-dev"] {
        if let Some(packages) = value.get(key).and_then(|value| value.as_array()) {
            for package in packages {
                if package.get("name").and_then(|value| value.as_str()) == Some(name) {
                    found = true;
                    values.push(package.get("version")?.as_str()?.to_string());
                }
            }
        }
    }
    if found && !values.is_empty() { Some(values) } else { None }
}

fn nuget_lock_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let deps = value.get("dependencies")?.as_object()?;
    let mut values = Vec::new();
    let mut found = false;
    for packages in deps.values() {
        if let Some(package) = packages.as_object().and_then(|packages| packages.get(name)) {
            found = true;
            values.push(package.get("resolved")?.as_str()?.to_string());
        }
    }
    if found && !values.is_empty() { Some(values) } else { None }
}

fn gemfile_lock_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let re = regex::Regex::new(&format!(r"^\s{{4}}{} \(([^)]+)\)", regex::escape(name))).ok()?;
    let mut values = Vec::new();
    for line in content.lines() {
        if let Some(captures) = re.captures(line) {
            if let Some(version) = captures.get(1) {
                values.push(version.as_str().to_string());
            }
        }
    }
    if values.is_empty() { None } else { Some(values) }
}

fn pom_versions(content: &str, name: &str) -> Option<Vec<String>> {
    let (group, artifact) = name.split_once(':')?;
    let re = regex::Regex::new(&format!(
        r"(?s)<dependency>\s*<groupId>{}</groupId>\s*<artifactId>{}</artifactId>\s*<version>([^<]+)</version>",
        regex::escape(group), regex::escape(artifact),
    )).ok()?;
    let values: Vec<String> = re.captures_iter(content)
        .filter_map(|captures| captures.get(1).map(|value| value.as_str().to_string()))
        .collect();
    if values.is_empty() { None } else { Some(values) }
}

/// Read the currently pinned version from the same file shape that the fixer
/// edits. `None` means that no single reliable installed version is available.
fn current_version_for_fix(path: &Path, ecosystem: &str, name: &str, content: &str) -> Option<String> {
    let values = match fname(path).as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" if ecosystem == "npm" => npm_package_lock_versions(content, name),
        "requirements.txt" if ecosystem == "pypi" => requirements_versions(content, name),
        "cargo.lock" if ecosystem == "cargo" => cargo_lock_versions(content, name),
        "go.mod" if ecosystem == "go" => go_mod_versions(content, name),
        "composer.lock" if ecosystem == "composer" => composer_lock_versions(content, name),
        "packages.lock.json" if ecosystem == "nuget" => nuget_lock_versions(content, name),
        "gemfile.lock" if ecosystem == "gem" => gemfile_lock_versions(content, name),
        "pom.xml" if ecosystem == "maven" => pom_versions(content, name),
        _ => None,
    }?;
    unique_installed_version(values)
}

/// Read `path` and compute the updated content for `name` → `version`.
/// Returns the per-file result plus the new content when (and only when) the
/// fix would change the file. Writing is the caller's decision: `apply_fix`
/// writes, `preview_fix` never does.
fn compute_fix(path: &Path, ecosystem: &str, name: &str, purl: Option<&str>, version: &str) -> Result<(FixResult, Option<String>)> {
    // Defense in depth: API and CLI validate their targets too, but every
    // direct caller of a fixer gets the same injection boundary before any
    // file is read or written. Names are data in lockfiles too: never allow
    // control characters, whitespace or markup delimiters through.
    if !crate::version::is_safe_fix_component_name(name) {
        return Err(anyhow::anyhow!("invalid component name for fix"));
    }
    let version = crate::version::normalize_fix_target(ecosystem, version)
        .map_err(|e| anyhow::anyhow!(e))?;
    let version = version.as_str();
    let mut res = FixResult { path: path.to_string_lossy().to_string(), changed: false, skipped: vec![] };
    let f = fname(path);
    let content = std::fs::read_to_string(path)?;
    // The public fixer boundary must not rely on a caller-supplied version:
    // derive it from the exact lockfile entry before any rewrite. Equal and
    // older targets are refused, and an unknown/ambiguous current version
    // fails closed with an explicit skip reason.
    if is_auto_fixable(path, ecosystem) {
        let validation = current_version_for_fix(path, ecosystem, name, &content)
            .ok_or_else(|| "installed version could not be determined reliably from this lockfile".to_string())
            .and_then(|installed| crate::version::validate_fix_target(version, Some(&installed)));
        if let Err(message) = validation {
            res.skipped.push(format!("{}: {message}; fix skipped", path.display()));
            return Ok((res, None));
        }
    }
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

/// Create a unique temporary file next to `path`. `create_new` prevents a
/// collision or an accidental write through a pre-existing symlink.
fn create_temp_file_for_fix(path: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "fix target has no file name")
    })?;
    for _ in 0..16 {
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(file_name);
        temp_name.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
        let temp_path = parent.join(temp_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique temporary fix file",
    ))
}

/// Replace `path` without ever truncating the original. The temporary file is
/// created in the same directory so `rename` stays on one filesystem. Any error
/// before a successful rename removes the temporary file and leaves the
/// original untouched. Permissions are copied before the rename.
fn atomic_write_for_fix(path: &Path, content: &str) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to atomically write a symbolic link",
        ));
    }
    let permissions = metadata.permissions();
    let mut temp_path: Option<PathBuf> = None;
    let result = (|| -> std::io::Result<()> {
        let (temp, mut file) = create_temp_file_for_fix(path)?;
        temp_path = Some(temp.clone());
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::set_permissions(&temp, permissions)?;
        std::fs::rename(&temp, path)?;
        // The temporary name no longer exists after a successful rename.
        temp_path = None;
        Ok(())
    })();

    if let Some(temp) = temp_path {
        if let Err(cleanup_error) = std::fs::remove_file(&temp) {
            return match result {
                Ok(()) => Err(cleanup_error),
                Err(primary) => Err(std::io::Error::new(
                    primary.kind(),
                    format!(
                        "{primary}; temporary file cleanup failed for {}: {cleanup_error}",
                        temp.display()
                    ),
                )),
            };
        }
    }
    result
}

/// Rewrite one lockfile/manifest for `name` → `version` using an atomic
/// same-directory replacement. The write is bounded by `project_root` (M-01):
/// the manifest must resolve inside the canonical project folder and is never
/// followed through a symlink — otherwise it is reported in `skipped` and
/// nothing is read or written.
/// The current pin is read from the lockfile; equal/downgrade targets and an
/// unknown or ambiguous installed version are reported in `skipped` and never
/// written.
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
        atomic_write_for_fix(&canonical, &u)?;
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
        // The public fixer validates a unique installed version before calling
        // this function. Keep direct calls fail-closed as well: mixed or
        // malformed entries must not be rewritten into a plausible lockfile.
        let mut old_version: Option<String> = None;
        for key in &keys {
            let Some(current) = pkgs
                .get(key)
                .and_then(|info| info.get("version"))
                .and_then(|value| value.as_str())
            else {
                return content.to_string();
            };
            if let Some(old) = &old_version {
                if !crate::version::same_version(old, current) {
                    return content.to_string();
                }
            } else {
                old_version = Some(current.to_string());
            }
        }
        // Update every matching root/nested entry, not just the first key.
        // Each entry loses its old integrity/resolved metadata independently.
        for key in keys {
            if let Some(info) = pkgs.get_mut(&key) {
                if info.get("version").and_then(|x| x.as_str()) != Some(version) {
                    info["version"] = serde_json::Value::String(version.to_string());
                    changed = true;
                    if let Some(obj) = info.as_object_mut() {
                        obj.remove("integrity");
                        obj.remove("resolved");
                    }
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
    let version = crate::version::normalize_fix_target("go", version).ok()?;
    let version = version.as_str();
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
    let version = crate::version::normalize_fix_target("composer", version).ok()?;
    let mut v: serde_json::Value = serde_json::from_str(content).ok()?;
    let mut changed = false;
    for key in ["packages", "packages-dev"] {
        if let Some(arr) = v.get_mut(key).and_then(|a| a.as_array_mut()) {
            for p in arr {
                if p.get("name").and_then(|n| n.as_str()) == Some(name) {
                    let current = p.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    // Preserve the lockfile's existing tag style. In
                    // particular, never prepend a second `v` to an already
                    // prefixed advisory target.
                    let normalized = if current.starts_with('v') {
                        format!("v{version}")
                    } else {
                        version.clone()
                    };
                    if p.get("version").and_then(|v| v.as_str()) != Some(normalized.as_str()) {
                        p["version"] = serde_json::Value::String(normalized);
                        changed = true;
                    }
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
    fn pkg_lock_updates_all_matching_nested_entries() {
        let lock = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/demo": {"version": "1.0.0", "integrity": "root-old", "resolved": "root-old-url"},
                "node_modules/a/node_modules/demo": {"version": "1.0.0", "integrity": "nested-old", "resolved": "nested-old-url"},
                "node_modules/other": {"version": "9.9.9", "integrity": "keep-me"}
            }
        }"#;
        let project = tempfile::tempdir().unwrap();
        let path = project.path().join("package-lock.json");
        std::fs::write(&path, lock).unwrap();
        let result = apply_fix(project.path(), &path, "npm", "demo", None, "2.0.0").unwrap();
        assert!(result.changed);
        let out = std::fs::read_to_string(path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        for key in ["node_modules/demo", "node_modules/a/node_modules/demo"] {
            let entry = &value["packages"][key];
            assert_eq!(entry["version"], "2.0.0", "entry {key} must be updated");
            assert!(entry.get("integrity").is_none(), "old integrity must be removed from {key}");
            assert!(entry.get("resolved").is_none(), "old resolved URL must be removed from {key}");
        }
        assert_eq!(value["packages"]["node_modules/other"]["version"], "9.9.9");
        assert_eq!(value["packages"]["node_modules/other"]["integrity"], "keep-me");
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
    fn compute_fix_rejects_unsafe_component_before_io() {
        let dir = std::env::temp_dir().join(format!("ephemora-fix-unsafe-component-{}", uuid::Uuid::new_v4()));
        let missing = dir.join("package-lock.json");
        let err = compute_fix(&missing, "npm", "lodash; touch /tmp/ephemora-should-not-exist", None, "4.17.21").unwrap_err();
        assert!(format!("{err:#}").contains("component name"), "unexpected error: {err:#}");
        assert!(!dir.exists(), "rejected component names must fail before any directory or file access");
        assert!(!Path::new("/tmp/ephemora-should-not-exist").exists());
    }

    #[test]
    fn apply_fix_refuses_equal_downgrade_and_unknown_installed_versions() {
        let project = tempfile::tempdir().unwrap();
        let lock = project.path().join("package-lock.json");
        const BEFORE: &str = r#"{"packages":{"node_modules/demo":{"version":"2.0.0"}}}"#;
        std::fs::write(&lock, BEFORE).unwrap();
        for target in ["2.0.0", "1.0.0"] {
            let result = apply_fix(project.path(), &lock, "npm", "demo", None, target).unwrap();
            assert!(!result.changed, "equal/downgrade target {target} must not write");
            assert!(result.skipped.iter().any(|reason| reason.contains("fix skipped")), "{result:?}");
            assert_eq!(std::fs::read_to_string(&lock).unwrap(), BEFORE);
        }

        let malformed = r#"{"packages":{"node_modules/demo":{"version":"2.0.0junk"}}}"#;
        std::fs::write(&lock, malformed).unwrap();
        let result = apply_fix(project.path(), &lock, "npm", "demo", None, "3.0.0").unwrap();
        assert!(!result.changed);
        assert!(result.skipped.iter().any(|reason| reason.contains("installed version")), "{result:?}");
        assert_eq!(std::fs::read_to_string(&lock).unwrap(), malformed);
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

#[cfg(test)]
mod atomic_write_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn apply_fix_preserves_permissions_and_leaves_no_temp_file() {
        use std::os::unix::fs::PermissionsExt;

        let project = tempfile::tempdir().unwrap();
        let lock = project.path().join("package-lock.json");
        std::fs::write(
            &lock,
            r#"{"packages":{"node_modules/demo":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o640)).unwrap();

        let result = apply_fix(project.path(), &lock, "npm", "demo", None, "2.0.0").unwrap();
        assert!(result.changed);
        assert_eq!(
            std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
            0o640,
            "atomic replacement must retain the original mode"
        );
        assert_eq!(
            std::fs::read_dir(project.path()).unwrap().count(),
            1,
            "only the renamed lockfile may remain"
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_rename_error_preserves_destination_and_cleans_temp() {
        let project = tempfile::tempdir().unwrap();
        // A non-empty directory is a deterministic rename destination failure
        // on Unix, without modifying the original directory or its contents.
        let destination = project.path().join("destination");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("original.txt"), "keep").unwrap();

        let error = atomic_write_for_fix(&destination, "replacement").unwrap_err();
        assert!(!error.to_string().is_empty());
        assert!(destination.is_dir());
        assert_eq!(
            std::fs::read_to_string(destination.join("original.txt")).unwrap(),
            "keep"
        );
        assert_eq!(
            std::fs::read_dir(project.path()).unwrap().count(),
            1,
            "the failed temporary file must be removed"
        );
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

#[cfg(test)]
mod ecosystem_target_tests {
    use super::*;

    #[test]
    fn go_and_composer_targets_are_written_in_their_canonical_form() {
        let project = tempfile::tempdir().unwrap();
        let go = project.path().join("go.mod");
        for target in ["1.0.1", "v1.0.1"] {
            std::fs::write(&go, "module x\n\nrequire github.com/foo/bar v1.0.0\n").unwrap();
            let result = apply_fix(project.path(), &go, "go", "github.com/foo/bar", None, target).unwrap();
            assert!(result.changed);
            let content = std::fs::read_to_string(&go).unwrap();
            assert!(content.contains("require github.com/foo/bar v1.0.1"), "{content}");
            assert!(!content.contains("vv1.0.1"), "{content}");
        }

        let composer = project.path().join("composer.lock");
        std::fs::write(&composer, r#"{"packages":[{"name":"foo/bar","version":"v1.0.0"}]}"#).unwrap();
        let result = apply_fix(project.path(), &composer, "composer", "foo/bar", None, "v1.0.1").unwrap();
        assert!(result.changed);
        let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&composer).unwrap()).unwrap();
        assert_eq!(value["packages"][0]["version"], "v1.0.1");
        assert!(!value["packages"][0]["version"].as_str().unwrap().contains("vv"));
        // Repeating an equivalent target is idempotent, including prefix style.
        let before = std::fs::read_to_string(&composer).unwrap();
        let result = apply_fix(project.path(), &composer, "composer", "foo/bar", None, "1.0.1").unwrap();
        assert!(!result.changed);
        assert_eq!(std::fs::read_to_string(&composer).unwrap(), before);

        std::fs::write(&composer, r#"{"packages":[{"name":"foo/bar","version":"1.0.0"}]}"#).unwrap();
        apply_fix(project.path(), &composer, "composer", "foo/bar", None, "v1.0.1").unwrap();
        let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&composer).unwrap()).unwrap();
        assert_eq!(value["packages"][0]["version"], "1.0.1");
    }
}

#[cfg(test)]
mod target_injection_guard {
    use super::*;

    #[test]
    fn fixer_rejects_multiline_and_option_like_targets_before_writing() {
        let project = tempfile::tempdir().unwrap();
        let lock = project.path().join("package-lock.json");
        const BEFORE: &str = r#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#;
        std::fs::write(&lock, BEFORE).unwrap();
        for target in ["4.17.21\ninjected==1", "--index-url=https://evil.example", "4.17.21; rm -rf /"] {
            let err = apply_fix(project.path(), &lock, "npm", "lodash", None, target).unwrap_err();
            assert!(format!("{err:#}").contains("invalid fix target"), "{err:#}");
            assert_eq!(std::fs::read_to_string(&lock).unwrap(), BEFORE, "target {target:?} must not reach the lockfile");
        }
    }
}
