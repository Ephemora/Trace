//! Lenient version comparison used for "outdated" and fix checks.
//! Not a full SemVer implementation: numeric segments are compared, leading
//! zeros and qualifiers (-rc1, +build) are tolerated.

use std::cmp::Ordering;

fn tokens(v: &str) -> (Vec<u64>, String) {
    let v = v.trim().trim_start_matches('v');
    let core = v.split('+').next().unwrap_or("");
    let mut parts = core.splitn(2, '-');
    let nums = parts.next().unwrap_or("");
    let pre = parts.next().unwrap_or("").to_string();
    let out: Vec<u64> = nums.split('.').map(|p| {
        let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u64>().unwrap_or(0)
    }).collect();
    (out, pre)
}

pub fn compare(a: &str, b: &str) -> Ordering {
    let (na, pa) = tokens(a);
    let (nb, pb) = tokens(b);
    let n = na.len().max(nb.len());
    for i in 0..n {
        let x = na.get(i).copied().unwrap_or(0);
        let y = nb.get(i).copied().unwrap_or(0);
        let c = x.cmp(&y);
        if c != Ordering::Equal { return c; }
    }
    // equal numeric parts: a release sorts after a pre-release of the same version
    match (pa.is_empty(), pb.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => pa.cmp(&pb),
    }
}

pub fn same_version(a: &str, b: &str) -> bool {
    let na: String = a.chars().filter(|c| c.is_ascii_digit() || *c == '.').collect();
    let nb: String = b.chars().filter(|c| c.is_ascii_digit() || *c == '.').collect();
    if na.is_empty() || nb.is_empty() { return a.trim() == b.trim(); }
    compare(&na, &nb) == Ordering::Equal
}

pub fn is_older(current: &str, latest: &str) -> bool {
    compare(current, latest) == Ordering::Less
}

/// True if `installed` satisfies ">= fixed" (i.e. the fix is present).
pub fn at_least(installed: &str, fixed: &str) -> bool {
    if fixed == "*" || fixed.is_empty() { return false; }
    compare(installed, fixed) != Ordering::Less
}

/// Whether `id` is a valid dot-separated identifier for pre-release/build
/// metadata: non-empty, only `[0-9A-Za-z-]`, and a purely numeric identifier
/// must not carry a leading zero (strict SemVer rule).
fn semver_ident_ok(id: &str) -> bool {
    !id.is_empty()
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !(id.len() > 1 && id.starts_with('0') && id.chars().all(|c| c.is_ascii_digit()))
}

/// Strict-enough SemVer check for client-supplied fix versions: a numeric
/// `MAJOR[.MINOR[.PATCH]]` core with optional `-prerelease` and `+build`, and
/// an optional leading `v` (go-style). Free strings ("latest", "not-a-version",
/// ranges, shell text) are rejected — a version that reaches the fixers must
/// never carry anything but a version.
pub fn is_semver(v: &str) -> bool {
    let v = v.trim();
    // tolerate one leading "v" when a digit follows (v1.2.3)
    let v = match v.strip_prefix('v') {
        Some(rest) if rest.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) => rest,
        _ => v,
    };
    let core_pre = v.split_once('+').map(|(c, _)| c).unwrap_or(v);
    if let Some((_, build)) = v.split_once('+') {
        if !build.split('.').all(semver_ident_ok) { return false; }
    }
    let (core, pre) = match core_pre.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (core_pre, None),
    };
    if core.is_empty() || core.split('.').count() > 3 || !core.split('.').all(|p| {
        !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && (p == "0" || !p.starts_with('0'))
    }) {
        return false;
    }
    match pre {
        None => true,
        Some(pre) => !pre.is_empty() && pre.split('.').all(semver_ident_ok),
    }
}

/// The smallest fix version above the installed one — the upgrade target.
/// Finding-level fix versions (scanner view) and the CVE's branch list are
/// one candidate set; versions at or below the installed one are not
/// applicable (S18).
///
/// Shared by the explanation engine (`exposure::explain`) and the
/// `component fix` preview (CLI + API, B9). Moved here from exposure.rs so
/// every fix-target selection reuses this one implementation instead of
/// duplicating it (B9).
pub fn pick_applicable_fix(installed: Option<&str>, finding_fixes: &[String], cve_fixes: &[String]) -> Option<String> {
    let installed = installed?;
    let mut candidates: Vec<&str> = finding_fixes.iter().chain(cve_fixes.iter()).map(|s| s.as_str())
        .filter(|f| *f != "*" && !f.trim().is_empty() && compare(installed, f) == std::cmp::Ordering::Less)
        .collect();
    candidates.sort_by(|a, b| compare(a, b));
    candidates.dedup();
    candidates.first().map(|f| (*f).to_string())
}

/// Component-level fix target for the `component fix` preview (B9): for each
/// finding, `pick_applicable_fix` yields the smallest fix version above the
/// installed one (explanation-engine logic); the component target is the
/// HIGHEST of those per-finding fixes — the smallest single upgrade that
/// covers EVERY finding on the component.
///
/// A union-min over all candidates (the old selection) picks one stale
/// branch fix instead: vite 5.4.21 with per-CVE fixes 6.4.2/6.4.3/6.4.4/6.4.6
/// targeted 6.4.2 and left the other findings open.
///
/// `per_finding` carries one (finding fix_versions, cve fix_versions) pair
/// per finding — see `findings::fix_candidates`. `None` = no finding has an
/// applicable fix above the installed version (all findings are already
/// satisfied or carry no usable fix).
pub fn component_fix_target(installed: &str, per_finding: &[(Vec<String>, Vec<String>)]) -> Option<String> {
    let mut covers: Vec<String> = per_finding.iter()
        .filter_map(|(finding_fixes, cve_fixes)| pick_applicable_fix(Some(installed), finding_fixes, cve_fixes))
        .collect();
    covers.sort_by(|a, b| compare(a, b));
    covers.dedup();
    covers.pop()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares() {
        assert!(is_older("1.2.3", "1.10.0"));
        assert!(!is_older("2.0.0", "1.9.9"));
        assert!(at_least("4.17.21", "4.17.21"));
        assert!(!at_least("4.17.20", "4.17.21"));
        assert!(same_version("1.0", "1.0.0"));
        assert!(is_older("1.0.0-rc1", "1.0.0"));
    }

    /// M-02: client-supplied fix versions must parse as semantic versions
    /// before they are honored — free strings must never reach a lockfile.
    /// (Audit sample "0.0.0-not-from-advisory" IS valid semver — hyphenated
    /// pre-release identifiers are legal — and is caught one layer later by
    /// the upgrade check, which refuses it against any real installed version.)
    #[test]
    fn is_semver_accepts_versions_and_rejects_free_strings() {
        for ok in ["1.2.3", "0.0.1", "4.17.21", "v4.17.21", "1.2.3-rc.1", "1.2.3+build.5", "1.0.0-alpha-beta", "0.0.0-not-from-advisory", "1.2", "4"] {
            assert!(is_semver(ok), "{ok} must parse as a semantic version");
        }
        for bad in ["", "  ", "latest", "next", "not-a-version", "1..2", "1.2.x", "1.2.3-", "01.2.3", "1.2.3-01", "1.2.3+", "1.2.3+a b", "abc123", "*", "1.2.3.4.5", "^1.2.3", ">=1.2.3", "1.2.3 evil"] {
            assert!(!is_semver(bad), "{bad:?} must NOT parse as a semantic version");
        }
    }

    /// B9: the applicable fix is the smallest candidate above the installed
    /// version; "*" placeholders and empty strings never apply.
    #[test]
    fn pick_applicable_fix_takes_smallest_above_installed() {
        let fixes = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let f = fixes(&["8.0.5", "7.3.2", "6.4.2"]);
        assert_eq!(pick_applicable_fix(Some("5.4.21"), &f, &[]).as_deref(), Some("6.4.2"));
        assert_eq!(pick_applicable_fix(Some("6.4.2"), &f, &[]).as_deref(), Some("7.3.2"));
        assert_eq!(pick_applicable_fix(Some("8.0.5"), &f, &[]), None, "installed above every fix: none applicable");
        // candidates may be split across finding and CVE branch lists
        assert_eq!(pick_applicable_fix(Some("5.4.21"), &fixes(&["6.4.6"]), &fixes(&["7.3.8", "6.4.6", "1.5.1"])).as_deref(), Some("6.4.6"));
        // no installed version recorded: nothing is applicable (caller decides)
        assert_eq!(pick_applicable_fix(None, &f, &[]), None);
        // "*" and blank entries are never proposed
        assert_eq!(pick_applicable_fix(Some("1.0.0"), &fixes(&["*", " "]), &[]), None);
    }

    /// B9 regression shape (vite 5.4.21): per-CVE fixes 6.4.2/6.4.3/6.4.4/6.4.6
    /// plus 7.x/8.x branch lists — the component target must be 6.4.6 (the
    /// smallest upgrade covering EVERY finding), never the stale 6.4.2.
    #[test]
    fn component_fix_target_covers_every_finding() {
        let fixes = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let per_finding = vec![
            (fixes(&["6.4.2"]), fixes(&["8.0.5", "7.3.2", "6.4.2"])),          // CVE-2026-39365 (stale 6.4.2)
            (fixes(&["6.4.4"]), fixes(&["2.14.2", "8.3.3", "7.3.7", "6.4.4", "1.1.0"])),
            (fixes(&["6.4.3"]), fixes(&["8.0.16", "7.3.5", "6.4.3", "0.1.24"])),
            (fixes(&["6.4.6"]), fixes(&["8.3.7", "8.2.5", "7.3.8", "6.4.6", "1.5.1"])),
        ];
        assert_eq!(component_fix_target("5.4.21", &per_finding).as_deref(), Some("6.4.6"));
        // single finding behaves exactly like pick_applicable_fix
        let one = vec![(fixes(&["6.4.2"]), fixes(&["8.0.5", "6.4.2"]))];
        assert_eq!(component_fix_target("5.4.21", &one).as_deref(), Some("6.4.2"));
        // every finding already satisfied by the installed version: no target
        let sat = vec![(fixes(&["6.4.2"]), fixes(&["6.4.2"]))];
        assert_eq!(component_fix_target("6.4.6", &sat), None);
        assert_eq!(component_fix_target("5.4.21", &[]), None);
    }
}
