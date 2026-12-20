//! Shared setting names and validation for scanner controls.
//!
//! The web UI historically writes `<engine>_enabled` keys, while the scanner
//! pipeline stores its preferences in the `engines` object.  Keep the public
//! mapping in one place so API, CLI and direct core callers cannot drift into
//! different interpretations of the same switch.

use serde_json::Value;

pub const SCANNER_ENGINES: &[&str] = &["syft", "osv", "grype", "trivy"];

/// Legacy/UI setting key -> canonical key in the `engines` object.
pub fn engine_for_setting(key: &str) -> Option<&'static str> {
    match key {
        "syft_enabled" => Some("syft"),
        "grype_enabled" => Some("grype"),
        "trivy_enabled" => Some("trivy"),
        // The UI uses the binary name for OSV; older installations used osv.
        "osv-scanner_enabled" | "osv_enabled" => Some("osv"),
        _ => None,
    }
}

/// All accepted UI/legacy aliases. Canonical `engines` writes remove these
/// rows so a stale alias can never override a newer canonical value.
pub fn setting_aliases() -> &'static [&'static str] {
    &["syft_enabled", "grype_enabled", "trivy_enabled", "osv-scanner_enabled", "osv_enabled"]
}

/// Accept both the canonical map key and the binary spelling when reading
/// older databases. Writes always use the canonical key returned here.
pub fn canonical_engine_key(key: &str) -> Option<&'static str> {
    match key {
        "syft" => Some("syft"),
        "osv" | "osv-scanner" => Some("osv"),
        "grype" => Some("grype"),
        "trivy" => Some("trivy"),
        _ => None,
    }
}

/// Validate the canonical `engines` value before it is persisted. Unknown
/// extension keys are retained for forward compatibility; known scanner keys
/// must be real JSON booleans, never truthy strings or numbers.
pub fn validate_engines_value(value: &Value) -> Result<(), String> {
    let object = value.as_object().ok_or_else(|| "engines setting must be a JSON object".to_string())?;
    for (key, value) in object {
        if canonical_engine_key(key).is_some() && !value.is_boolean() {
            return Err(format!("engines.{key} must be a JSON boolean"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ui_aliases_map_to_the_same_canonical_engines() {
        for (key, engine) in [
            ("syft_enabled", "syft"),
            ("grype_enabled", "grype"),
            ("trivy_enabled", "trivy"),
            ("osv-scanner_enabled", "osv"),
            ("osv_enabled", "osv"),
        ] {
            assert_eq!(engine_for_setting(key), Some(engine));
        }
        assert_eq!(canonical_engine_key("osv-scanner"), Some("osv"));
        assert_eq!(engine_for_setting("unrelated"), None);
    }

    #[test]
    fn scanner_values_must_be_real_booleans() {
        assert!(validate_engines_value(&json!({"syft": true, "osv": false})).is_ok());
        assert!(validate_engines_value(&json!({"syft": "true"})).is_err());
        assert!(validate_engines_value(&json!({"osv": 1})).is_err());
        assert!(validate_engines_value(&json!([])).is_err());
    }
}
