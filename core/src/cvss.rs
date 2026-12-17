//! Minimal CVSS v3.1 base score calculator from a vector string. Sources such
//! as OSV sometimes publish vectors without a numeric score.
//! For CVSS v4.0 we never claim a numeric score unless the source provides one.

pub fn score_v3(vector: &str) -> Option<f64> {
    let mut map = std::collections::HashMap::new();
    for part in vector.split('/').skip(1) {
        let mut it = part.splitn(2, ':');
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            map.insert(k.to_string(), v.to_string());
        }
    }
    let av = match map.get("AV")?.as_str() { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => return None };
    let ac = match map.get("AC")?.as_str() { "L" => 0.77, "H" => 0.44, _ => return None };
    let pr_s = map.get("PR")?.as_str();
    let ui = match map.get("UI")?.as_str() { "N" => 0.85, "R" => 0.62, _ => return None };
    let scope_changed = map.get("S")?.as_str() == "C";
    let pr = match (pr_s, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> { match map.get(k)?.as_str() { "H" => Some(0.56), "L" => Some(0.22), "N" => Some(0.0), _ => None } };
    let c = cia("C")?;
    let i = cia("I")?;
    let a = cia("A")?;
    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impact = if scope_changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let expl = 8.22 * av * ac * pr * ui;
    let base = if scope_changed {
        ((1.08 * (impact + expl)).min(10.0) * 10.0).ceil() / 10.0
    } else {
        ((impact + expl).min(10.0) * 10.0).ceil() / 10.0
    };
    Some((base * 10.0).round() / 10.0)
}

pub fn score_v4(_vector: &str) -> Option<f64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cvss31_known_values() {
        assert_eq!(score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(score_v3("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L"), Some(5.0));
        assert_eq!(score_v3("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"), Some(7.2));
    }
}
