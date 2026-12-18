//! Per-project scan excludes ("exclude patterns", WP4).
//!
//! A project can carry a list of patterns that take directories and files
//! under the project root out of every scan. Patterns are matched against
//! paths **relative to the project root** (`/`-separated, no leading `./`).
//!
//! # Pattern semantics
//!
//! | pattern         | meaning                                                                    |
//! |-----------------|----------------------------------------------------------------------------|
//! | `examples`      | a directory **or file** with this name is taken out at *every* depth (segment rule) |
//! | `test-fixtures` | same segment rule — one bare name covers the directory wherever it appears  |
//! | `examples/**`   | `examples/` itself and everything below it (anchored at any depth)          |
//! | `*.spec.js`     | any file (or directory) whose name matches the glob, at every depth         |
//! | `src/generated` | exactly this path relative to the root (also prunes the directory itself)   |
//! | `**`            | everything (degenerate but honest)                                         |
//!
//! Because a bare name matches a *segment*, the pattern `examples` excludes
//! `examples/` at the root **and** `a/b/examples/` further down. This is the
//! documented behaviour: users scope by name, not by absolute position.
//! Wildcards use classic glob syntax (`*`, `?`, `[...]`, `**`); `*` never
//! crosses a `/`. Matching is case-insensitive (file systems on two of the
//! three supported platforms are), implemented through the `glob` crate that
//! is already part of the dependency tree — no new dependency is introduced.
//!
//! # Normalization and caps
//!
//! [`normalize_exclude_patterns`] trims each entry, drops empty ones, strips
//! leading `./` and `/` plus trailing `/`, deduplicates (case-insensitive,
//! first occurrence wins) and caps the list at [`MAX_PATTERNS`] entries.
//! A single pattern longer than [`MAX_PATTERN_LEN`] characters is rejected
//! with an error (callers turn that into a 400 / CLI error); so is a pattern
//! the glob crate cannot compile.
//!
//! # Enforcement points
//!
//! The patterns prune every discovery path of a project scan:
//! - `crate::scan::collect_project_files` (manifests **and** standalone SBOM
//!   files) — excluded directories are never descended into;
//! - the Cargo walker `crate::manifests::walk_cargo_files_excluding`
//!   (`cargo_direct_names` / `cargo_lock_member_purls`) — direct flags stay
//!   consistent with the inventory;
//! - the Syft catalog scan of the project directory (patterns are translated
//!   to Syft `--exclude` arguments, see [`Excludes::syft_args`]).
//!
//! Image, machine and pure SBOM-import scans have no project tree (or the
//! SBOM *is* the source) and are never filtered. OSV-Scanner/Trivy still walk
//! the tree, but their findings can only attach to recorded components
//! (`correlate_with_identities` drops the rest) — components from excluded
//! paths are never recorded, so their findings cannot surface.
//!
//! # Rescan behaviour
//!
//! `store_inventory` replaces the inventory on every scan: components that
//! live under a now-excluded path simply disappear from the project on the
//! next rescan. Findings follow their component — a finding whose component
//! leaves the inventory leaves the open set with it (component removal is
//! what the reconciler sees as "no longer reported"); a package that also
//! exists outside the excluded paths keeps its component and finding.
//! Removing the patterns and rescanning re-detects everything, so both
//! directions are deterministic: the same project + the same patterns always
//! produce the same inventory and the same open findings.

use glob::{MatchOptions, Pattern};

/// Hard cap: at most this many patterns are stored per project.
pub const MAX_PATTERNS: usize = 64;
/// Hard cap: a single pattern is at most this many characters.
pub const MAX_PATTERN_LEN: usize = 200;

/// Normalize a user-supplied pattern list: trim, drop empties, strip
/// redundant path decorations, dedupe (case-insensitive, first wins), cap.
/// Returns the normalized list or an error naming the offending pattern.
pub fn normalize_exclude_patterns(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        let mut p = item.trim().to_string();
        // A pattern is relative to the project root; leading "./" or "/" and a
        // trailing "/" carry no meaning under the documented semantics.
        loop {
            let before = p.clone();
            if p.starts_with("./") { p = p[2..].to_string(); }
            if p.starts_with('/') { p = p[1..].to_string(); }
            if p.len() > 1 && p.ends_with('/') { p.pop(); }
            if p == before { break; }
        }
        p = p.trim().to_string();
        if p.is_empty() { continue; }
        if p.chars().count() > MAX_PATTERN_LEN {
            return Err(format!("exclude pattern too long (max {MAX_PATTERN_LEN} characters): {}", &p[..p.char_indices().nth(MAX_PATTERN_LEN).map(|(i, _)| i).unwrap_or(p.len())]));
        }
        Pattern::new(&p).map_err(|e| format!("invalid exclude pattern {p:?}: {e}"))?;
        if out.iter().any(|x| x.eq_ignore_ascii_case(&p)) { continue; }
        out.push(p);
        if out.len() >= MAX_PATTERNS { break; } // documented cap: first 64 win
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct Compiled {
    /// Normalized pattern string (as stored on the project).
    raw: String,
    /// Compiled pattern.
    pat: Pattern,
    /// For `dir/**` patterns: the compiled base (`dir`), so the directory
    /// itself and everything below it match.
    base: Option<Pattern>,
}

/// A compiled, ready-to-match pattern set. Empty set = no exclusions.
#[derive(Debug, Clone, Default)]
pub struct Excludes {
    patterns: Vec<String>,
    compiled: Vec<Compiled>,
}

impl Excludes {
    /// Build from an already-normalized list. Entries the glob crate cannot
    /// compile (only possible for values written behind the API's back, e.g.
    /// hand-edited DB rows) are skipped, never panic and never fail a scan.
    pub fn from_normalized(patterns: &[String]) -> Self {
        let mut out = Excludes::default();
        for p in patterns {
            let Ok(pat) = Pattern::new(p) else { continue };
            let base = p.strip_suffix("/**").and_then(|b| Pattern::new(b).ok());
            out.compiled.push(Compiled { raw: p.clone(), pat, base });
            out.patterns.push(p.clone());
        }
        out
    }

    /// Build from a raw user-supplied list, normalizing first. Used where a
    /// validation error is not representable (internal call sites); prefer
    /// [`normalize_exclude_patterns`] + [`Excludes::from_normalized`] on API
    /// and CLI boundaries so the user sees validation errors.
    pub fn from_raw(patterns: &[String]) -> Self {
        match normalize_exclude_patterns(patterns) {
            Ok(list) => Self::from_normalized(&list),
            Err(_) => Self::default(),
        }
    }

    pub fn is_empty(&self) -> bool { self.compiled.is_empty() }

    /// The normalized pattern strings (for display / debug).
    pub fn as_list(&self) -> &[String] { &self.patterns }

    /// Is `rel` (a `/`-separated path relative to the project root) excluded?
    /// Called for every directory before descent (prunes the whole subtree)
    /// and for every candidate file. See the module docs for the rules.
    pub fn matches(&self, rel: &str) -> bool {
        if self.compiled.is_empty() || rel.is_empty() { return false; }
        let rel = rel.trim_start_matches("./");
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() { return false; }
        let o = match_options();
        for c in &self.compiled {
            if c.raw == "**" { return true; }
            if let Some(base) = &c.base {
                // `dir/**`: the directory itself (as a prefix) or anything below it.
                for k in 1..=segs.len() {
                    if base.matches_with(&segs[..k].join("/"), o) { return true; }
                }
            } else if c.raw.contains('/') {
                // Path-shaped pattern: anchored against the growing path prefixes,
                // so both the directory itself and files inside it are caught.
                for k in 1..=segs.len() {
                    if c.pat.matches_with(&segs[..k].join("/"), o) { return true; }
                }
            } else {
                // Bare name (literal or glob): matches any single path segment,
                // i.e. a directory or file of that name at any depth.
                for s in &segs {
                    if c.pat.matches_with(s, o) { return true; }
                }
            }
        }
        false
    }

    /// Translate the patterns into arguments for Syft's `--exclude` flag.
    ///
    /// Syft requires every exclusion to start with `./`, `*/` or `**/` and
    /// treats a matching directory as pruned. The `**/` form matches at any
    /// depth, which is exactly what the segment rule above means, so each
    /// pattern is passed as `**/<pattern>` (plus `**/<base>` for `dir/**`
    /// patterns so the directory itself is pruned too). An empty pattern set
    /// yields no arguments.
    pub fn syft_args(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let push = |v: &mut Vec<String>, s: String| { if !v.contains(&s) { v.push(s); } };
        for raw in &self.patterns {
            let p = raw.trim_start_matches("./").trim_start_matches('/');
            if p.is_empty() { continue; }
            if p == "**" { push(&mut out, "**/**".to_string()); continue; }
            if let Some(base) = p.strip_suffix("/**") {
                if base.is_empty() { continue; }
                // `dir/**`: prune the contents and the directory itself.
                push(&mut out, if base.starts_with("**/") { base.to_string() } else { format!("**/{base}") });
                push(&mut out, format!("**/{p}"));
            } else if p.starts_with("**/") {
                push(&mut out, p.to_string());
            } else {
                push(&mut out, format!("**/{p}"));
            }
        }
        out
    }
}

fn match_options() -> MatchOptions {
    MatchOptions {
        // File names on macOS and Windows are case-insensitive; patterns are
        // matched the same way everywhere so scoping behaves identically.
        case_sensitive: false,
        // `*` must never cross a `/`: `*.spec.js` is a file-name glob, not a
        // whole-path glob.
        require_literal_separator: true,
        require_literal_leading_dot: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(patterns: &[&str]) -> Excludes {
        let owned: Vec<String> = patterns.iter().map(|s| s.to_string()).collect();
        Excludes::from_normalized(&normalize_exclude_patterns(&owned).unwrap())
    }

    #[test]
    fn normalize_trims_dedupes_caps_and_drops_empty() {
        let raw: Vec<String> = ["  examples ", "", "./examples/", "/dist", "DIST", "   "].iter().map(|s| s.to_string()).collect();
        let out = normalize_exclude_patterns(&raw).unwrap();
        assert_eq!(out, vec!["examples", "dist"], "trim, ./ and / stripping, trailing /, case-insensitive dedupe, empty dropped");
        // cap: 70 distinct patterns -> 64
        let raw: Vec<String> = (0..70).map(|i| format!("dir{i}")).collect();
        let out = normalize_exclude_patterns(&raw).unwrap();
        assert_eq!(out.len(), MAX_PATTERNS);
        assert_eq!(out[0], "dir0");
        assert_eq!(out[63], "dir63");
    }

    #[test]
    fn normalize_rejects_overlong_and_uncompilable_patterns() {
        let long = "a".repeat(MAX_PATTERN_LEN + 1);
        let err = normalize_exclude_patterns(&[long]).unwrap_err();
        assert!(err.contains("too long"), "unexpected error: {err}");
        let err = normalize_exclude_patterns(&["[".to_string()]).unwrap_err();
        assert!(err.contains("invalid exclude pattern"), "unexpected error: {err}");
        // exactly at the cap is fine
        let at_cap = "a".repeat(MAX_PATTERN_LEN);
        assert!(normalize_exclude_patterns(&[at_cap]).is_ok());
    }

    #[test]
    fn bare_directory_name_excludes_at_every_depth() {
        let e = ex(&["examples"]);
        assert!(e.matches("examples"));
        assert!(e.matches("examples/package-lock.json"));
        assert!(e.matches("examples/nested/deep/file.json"));
        assert!(e.matches("src/examples/package-lock.json"), "segment rule: any depth");
        assert!(!e.matches("example")); // no prefix matching
        assert!(!e.matches("src/package-lock.json"));
    }

    #[test]
    fn doublestar_takes_the_directory_and_everything_below() {
        let e = ex(&["examples/**"]);
        assert!(e.matches("examples"));
        assert!(e.matches("examples/package-lock.json"));
        assert!(e.matches("examples/a/b/c.json"));
        assert!(!e.matches("src/examples/package-lock.json"), "dir/** is depth-anchored, not a segment rule");
        assert!(!e.matches("examples2/x"));
    }

    #[test]
    fn file_glob_matches_the_name_at_any_depth() {
        let e = ex(&["*.spec.js"]);
        assert!(e.matches("app.spec.js"));
        assert!(e.matches("src/app.spec.js"));
        assert!(e.matches("a/b/c/deep.spec.js"));
        assert!(!e.matches("src/app.spec.ts"));
        assert!(!e.matches("spec.js")); // `*.spec.js` needs at least the prefix char
        // a bare pattern matches any segment, so a DIRECTORY whose name matches
        // the glob is pruned too (same rule as for literal bare names).
        assert!(e.matches("a.spec.js/x"));
    }

    #[test]
    fn path_shaped_pattern_is_anchored_with_wildcards() {
        let e = ex(&["src/generated"]);
        assert!(e.matches("src/generated"));
        assert!(e.matches("src/generated/out.json"));
        assert!(!e.matches("lib/src/generated/out.json"), "path-shaped patterns are not segment rules");
        let e = ex(&["src/*.spec.js"]);
        assert!(e.matches("src/a.spec.js"));
        assert!(!e.matches("src/deep/a.spec.js"));
        assert!(!e.matches("lib/src/a.spec.js"));
    }

    #[test]
    fn matching_is_case_insensitive() {
        let e = ex(&["Examples"]);
        assert!(e.matches("examples"));
        assert!(e.matches("EXAMPLES/x.json"));
        assert!(e.matches("src/Examples/y.json"));
        let e = ex(&["*.SPEC.JS"]);
        assert!(e.matches("src/app.spec.js"));
        let e = ex(&["dist"]);
        assert!(e.matches("DIST"));
    }

    #[test]
    fn depth_is_bounded_by_the_pattern_not_the_walker() {
        // deep path under a `dir/**` pattern still matches
        let e = ex(&["a/**"]);
        assert!(e.matches("a/x/y/z/w/v/u.json"));
        // a bare pattern only matches its own segment, however deep
        let e = ex(&["generated"]);
        assert!(e.matches("x/y/z/generated/f.json"));
        assert!(!e.matches("x/y/generated2/f.json"));
    }

    #[test]
    fn doublestar_alone_excludes_everything() {
        let e = ex(&["**"]);
        assert!(e.matches("anything"));
        assert!(e.matches("a/b/c.json"));
    }

    #[test]
    fn empty_set_never_matches() {
        let e = Excludes::default();
        assert!(e.is_empty());
        assert!(!e.matches("examples"));
        assert!(!e.matches("anything/at/all.json"));
    }

    #[test]
    fn invalid_stored_patterns_are_skipped_never_fatal() {
        let e = Excludes::from_normalized(&["[".to_string(), "examples".to_string()]);
        assert!(!e.is_empty(), "valid patterns survive");
        assert!(e.matches("examples/x.json"));
        assert!(!e.matches("other.json"));
    }

    #[test]
    fn syft_args_are_glob_rooted_and_deduplicated() {
        let e = ex(&["examples", "examples/**", "*.spec.js", "./top", "**/deep"]);
        assert_eq!(e.syft_args(), vec!["**/examples", "**/examples/**", "**/*.spec.js", "**/top", "**/deep"]);
        // dir/** also prunes the directory itself
        let e = ex(&["docs/**"]);
        assert_eq!(e.syft_args(), vec!["**/docs", "**/docs/**"]);
        // bare ** maps to a valid syft glob
        let e = ex(&["**"]);
        assert_eq!(e.syft_args(), vec!["**/**"]);
        assert!(Excludes::default().syft_args().is_empty());
    }

    #[test]
    fn syft_translation_respects_syfts_prefix_rule() {
        // syft rejects patterns not starting with ./, */ or **/ — every
        // translated argument must obey that, or the syft run fails hard.
        let e = ex(&["examples", "a/b", "**/c", "d/**"]);
        for arg in e.syft_args() {
            assert!(arg.starts_with("**/"), "syft arg {arg:?} violates syft's prefix rule");
        }
    }
}
