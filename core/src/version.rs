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
}
