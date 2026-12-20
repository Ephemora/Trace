//! Conservative extraction and persistence of optional component metadata.
//!
//! This module deliberately knows about labels, not about operating systems,
//! package managers, or filesystem layouts. A value becomes metadata only when
//! its source explicitly uses one of the recognized labels. Conflicting,
//! malformed, and unknown values are omitted rather than resolved by order.

use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const SBOM_SOURCE: &str = "sbom";
pub const SCANNER_SOURCE: &str = "scanner";

/// Internal provenance is kept beside the public metadata fields. It lets a
/// later scan replace only values produced by that source while preserving
/// values explicitly written through `replace_component_metadata`.
pub const PRODUCER_KEY: &str = "_ephemora_metadata_producer";

/// Whether a stored metadata object still carries provenance for `source`.
/// Malformed provenance is deliberately not guessed at; callers can leave that
/// legacy value untouched instead of treating it as a valid empty source.
pub fn has_source(value: &Value, source: &str) -> bool {
    value.get(PRODUCER_KEY)
        .and_then(|producer| producer.get("sources"))
        .and_then(Value::as_object)
        .and_then(|sources| sources.get(source))
        .and_then(Value::as_object)
        .map(|values| !values.is_empty())
        .unwrap_or(false)
}

pub type Entries = Vec<(String, Value)>;
type Sources = BTreeMap<String, Map<String, Value>>;

#[derive(Default)]
struct Group {
    values: Vec<Value>,
    invalid: bool,
}

fn split_namespace(key: &str) -> (String, bool) {
    let key = key.trim();
    let lower = key.to_ascii_lowercase();
    for prefix in ["ephemora:", "ephemora.", "trace:", "trace."] {
        if lower.starts_with(prefix) {
            return (key[prefix.len()..].to_string(), false);
        }
    }
    for prefix in ["syft:package:", "syft:package."] {
        if lower.starts_with(prefix) {
            return (key[prefix.len()..].to_string(), true);
        }
    }
    (key.to_string(), false)
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Return the canonical storage key for an explicitly labelled field.
/// Unrecognised identity fields (purl, CPE, foundBy, direct, type, …) stay
/// unrecognised on purpose: they are not installation-management facts.
pub fn field_for_key(key: &str) -> Option<&'static str> {
    let (remainder, syft_package) = split_namespace(key);
    let key = normalize_key(&remainder);
    // Syft's source-file location is not an installed-package path. Other
    // explicitly named install paths/locations are accepted.
    if syft_package && key == "location" {
        return None;
    }
    match key.as_str() {
        "location" | "installpath" | "installationpath" | "installlocation"
        | "packageinstallpath" | "packageinstallationpath" => Some("location"),
        "owner" => Some("owner"),
        "owneruser" => Some("owner_user"),
        "ownergroup" => Some("owner_group"),
        "managedby" | "manager" | "packagemanager" => Some("managed_by"),
        "affectedrange" | "versionrange" | "versionconstraint" | "vulnerablerange" => Some("affected_range"),
        "usagesignal" | "usage" | "exposure" => Some("usage_signal"),
        "reachability" | "reachabilitysignal" => Some("reachability"),
        "remediationconstraint" | "upgradeconstraint" => Some("remediation_constraint"),
        "upgradeblocked" => Some("upgrade_blocked"),
        "systemmanaged" | "issystemmanaged" => Some("system_managed"),
        _ if key.contains("install") && (key.ends_with("path") || key.ends_with("location")) => Some("location"),
        _ => None,
    }
}

/// Owner user/group and owner share one logical API field for source
/// precedence and ambiguity checks.
pub fn logical_field_for_key(key: &str) -> Option<&'static str> {
    let field = field_for_key(key)?;
    Some(match field {
        "owner_user" | "owner_group" => "owner",
        other => other,
    })
}

fn is_unknown(value: &str) -> bool {
    let normalized: String = value
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
        .collect();
    // Keep this list in sync with findings::known_metadata_value — the API
    // reader must treat the same sentinels as unknown, otherwise a value the
    // writer dropped could reappear as a fact on the read side.
    matches!(normalized.as_str(), "unknown" | "noassertion" | "notspecified" | "unspecified" | "null" | "none" | "n/a" | "notreported" | "notavailable")
}

fn canonical_value(field: &str, value: &Value) -> Option<Value> {
    if value.is_null() || value.is_array() || value.is_object() {
        return None;
    }
    match field {
        "upgrade_blocked" | "system_managed" => match value {
            Value::Bool(value) => Some(Value::Bool(*value)),
            Value::Number(value) => match value.as_i64() {
                Some(0) => Some(Value::Bool(false)),
                Some(1) => Some(Value::Bool(true)),
                _ => None,
            },
            Value::String(value) if !is_unknown(value) => match value.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(Value::Bool(true)),
                "false" | "0" | "no" => Some(Value::Bool(false)),
                _ => None,
            },
            _ => None,
        },
        _ => match value {
            Value::String(value) => {
                let value = value.trim();
                if value.is_empty() || is_unknown(value) {
                    None
                } else {
                    Some(Value::String(value.to_string()))
                }
            }
            _ => None,
        },
    }
}

fn unique(values: &[Value]) -> Option<Value> {
    let first = values.first()?;
    if values.iter().all(|value| value == first) {
        Some(first.clone())
    } else {
        None
    }
}

fn conflicting(group: &Group) -> bool {
    group.invalid || (group.values.len() > 1 && unique(&group.values).is_none())
}

/// Extract only unambiguous, explicitly labelled scalar values. Aliases are
/// combined: repeated identical values are fine, different values are unknown.
pub fn extract_metadata(entries: Entries) -> Map<String, Value> {
    let mut groups: BTreeMap<&'static str, Group> = BTreeMap::new();
    for (key, value) in entries {
        let Some(field) = field_for_key(&key) else { continue };
        let group = groups.entry(field).or_default();
        match canonical_value(field, &value) {
            Some(value) => group.values.push(value),
            None => group.invalid = true,
        }
    }

    let mut out = Map::new();
    for (field, group) in &groups {
        if matches!(*field, "owner" | "owner_user" | "owner_group") {
            continue;
        }
        if !group.invalid {
            if let Some(value) = unique(&group.values) {
                out.insert((*field).to_string(), value);
            }
        }
    }

    // Owner has two explicit representations. Do not combine a partial pair,
    // and do not choose between conflicting owner evidence.
    let owner_fields = ["owner", "owner_user", "owner_group"];
    if owner_fields.iter().any(|field| groups.get(*field).map(conflicting).unwrap_or(false)) {
        return out;
    }
    let owner = groups.get("owner").and_then(|group| unique(&group.values));
    let user = groups.get("owner_user").and_then(|group| unique(&group.values));
    let group = groups.get("owner_group").and_then(|group| unique(&group.values));
    let pair = match (&user, &group) {
        (Some(Value::String(user)), Some(Value::String(group))) => Some(format!("{user}:{group}")),
        _ => None,
    };
    match (owner, pair) {
        (Some(owner), Some(pair)) if owner != pair => {}
        (Some(owner), _) => {
            out.insert("owner".into(), owner);
        }
        (None, Some(_)) => {
            if let (Some(Value::String(user)), Some(Value::String(group))) = (user, group) {
                out.insert("owner_user".into(), Value::String(user));
                out.insert("owner_group".into(), Value::String(group));
            }
        }
        (None, None) => {}
    }
    out
}

/// Direct object fields are useful for scanner-specific JSON. The extractor
/// still applies the same whitelist, so ordinary scanner identity fields do
/// not accidentally become remediation metadata.
pub fn object_entries(value: &Value) -> Entries {
    value
        .as_object()
        .map(|object| object.iter().map(|(key, value)| (key.clone(), value.clone())).collect())
        .unwrap_or_default()
}

/// CycloneDX `properties` entries. A missing value is retained as null so a
/// recognised label with malformed data cannot be silently filled by another
/// value.
pub fn property_entries(value: &Value) -> Entries {
    value
        .get("properties")
        .and_then(Value::as_array)
        .map(|properties| {
            properties
                .iter()
                .filter_map(|property| {
                    let name = property.get("name")?.as_str()?.to_string();
                    Some((name, property.get("value").cloned().unwrap_or(Value::Null)))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// SPDX `externalRefs` entries. PURL and CPE references remain identity data;
/// their labels are not in the metadata whitelist.
pub fn external_ref_entries(value: &Value) -> Entries {
    value
        .get("externalRefs")
        .and_then(Value::as_array)
        .map(|references| {
            references
                .iter()
                .filter_map(|reference| {
                    let kind = reference.get("referenceType")?.as_str()?.to_string();
                    Some((kind, reference.get("referenceLocator").cloned().unwrap_or(Value::Null)))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Scanner metadata is component-level only. In particular, a scanner's
/// advisory-specific version constraint is intentionally left to the existing
/// per-finding `matched_rule` fallback; storing it on the component could give
/// a different advisory the wrong affected range.
pub fn scanner_entries(value: &Value) -> Entries {
    let mut entries = object_entries(value);
    entries.extend(property_entries(value));
    entries.extend(external_ref_entries(value));
    entries.retain(|(key, _)| logical_field_for_key(key).map(|field| field != "affected_range").unwrap_or(true));
    entries
}

fn parse_sources(value: &Value) -> Option<Sources> {
    let sources = value.get("sources")?.as_object()?;
    let mut out = Sources::new();
    for (name, value) in sources {
        let map = value.as_object()?;
        let cleaned = extract_metadata(map.iter().map(|(key, value)| (key.clone(), value.clone())).collect());
        // Provenance is written by this module. If it is malformed, leave the
        // whole value untouched instead of discarding possible explicit data.
        if !map.is_empty() && cleaned.is_empty() {
            return None;
        }
        out.insert(name.clone(), cleaned);
    }
    Some(out)
}

fn split_existing(object: &Map<String, Value>) -> Option<(Map<String, Value>, Sources)> {
    let Some(producer) = object.get(PRODUCER_KEY) else {
        return Some((object.clone(), Sources::new()));
    };
    let sources = parse_sources(producer)?;
    let generated_keys: BTreeSet<String> = sources
        .values()
        .flat_map(|map| map.keys().cloned())
        .collect();
    let mut explicit = object.clone();
    explicit.remove(PRODUCER_KEY);
    for key in generated_keys {
        // A visible value equal to the unambiguous generated value is provenance,
        // not an explicit override. If the visible value differs (or sources
        // disagree), retain it as explicit instead of deleting a user value.
        let mut values = sources.values().filter_map(|map| map.get(&key));
        let first = values.next();
        let generated_visible = first.is_some()
            && values.all(|value| Some(value) == first)
            && explicit.get(&key) == first;
        if generated_visible {
            explicit.remove(&key);
        }
    }
    Some((explicit, sources))
}

fn build_visible(explicit: Map<String, Value>, sources: Sources) -> Value {
    let mut entries = Entries::new();
    for map in sources.values() {
        entries.extend(map.iter().map(|(key, value)| (key.clone(), value.clone())));
    }
    let mut generated = extract_metadata(entries);

    // Explicit values always win, including an explicitly unknown value. An
    // owner/user/group key blocks all generated owner representations.
    let explicit_fields: BTreeSet<&'static str> = explicit
        .keys()
        .filter_map(|key| logical_field_for_key(key))
        .collect();
    generated.retain(|key, _| match logical_field_for_key(key) {
        Some(field) => !explicit_fields.contains(field),
        None => true,
    });

    let mut visible = explicit;
    visible.extend(generated.clone());

    // Keep provenance only for values that are actually visible. Conflicting
    // or explicitly overridden generated values therefore cannot reappear
    // unexpectedly on a later scan.
    let mut rebuilt = Sources::new();
    for (name, map) in sources {
        let retained: Map<String, Value> = map
            .into_iter()
            .filter(|(key, value)| generated.get(key) == Some(value))
            .collect();
        if !retained.is_empty() {
            rebuilt.insert(name, retained);
        }
    }

    if visible.is_empty() && rebuilt.is_empty() {
        return Value::Null;
    }
    if !rebuilt.is_empty() {
        let sources_json: Map<String, Value> = rebuilt
            .into_iter()
            .map(|(name, map)| (name, Value::Object(map)))
            .collect();
        let mut producer = Map::new();
        producer.insert("sources".into(), Value::Object(sources_json));
        visible.insert(PRODUCER_KEY.into(), Value::Object(producer));
    }
    Value::Object(visible)
}

/// Merge one producer's current values into the stored metadata object.
/// `None` means "leave the row untouched"; `Some(Value::Null)` explicitly
/// clears the row when the last generated value disappeared.
pub fn merge_source_metadata(
    existing: Option<&Value>,
    source: &str,
    generated: &Map<String, Value>,
) -> Option<Value> {
    let generated = extract_metadata(generated.iter().map(|(key, value)| (key.clone(), value.clone())).collect());
    match existing {
        None | Some(Value::Null) => {
            if generated.is_empty() {
                return None;
            }
            let mut sources = Sources::new();
            sources.insert(source.to_string(), generated);
            Some(build_visible(Map::new(), sources))
        }
        Some(Value::Object(object)) => {
            let had_producer = object.contains_key(PRODUCER_KEY);
            if !had_producer && generated.is_empty() {
                return None;
            }
            let (explicit, mut sources) = split_existing(object)?;
            sources.insert(source.to_string(), generated);
            Some(build_visible(explicit, sources))
        }
        // Do not overwrite a malformed legacy value with a guessed object.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_explicit_fields_and_owner_pair() {
        let metadata = extract_metadata(vec![
            ("ephemora:install_path".into(), json!("/opt/example/lib")),
            ("owner_user".into(), json!("root")),
            ("owner_group".into(), json!("wheel")),
            ("managed_by".into(), json!("system")),
            ("affected_range".into(), json!("< 2.0")),
            ("usage_signal".into(), json!("internal-only")),
            ("reachability".into(), json!("internet")),
            ("upgrade_blocked".into(), json!("true")),
            ("remediation_constraint".into(), json!("pinned")),
            ("system_managed".into(), json!(true)),
            ("syft:package:location".into(), json!("/source/file")),
            ("purl".into(), json!("pkg:npm/example@1.0.0")),
        ]);
        assert_eq!(metadata.get("location"), Some(&json!("/opt/example/lib")));
        assert_eq!(metadata.get("owner_user"), Some(&json!("root")));
        assert_eq!(metadata.get("owner_group"), Some(&json!("wheel")));
        assert_eq!(metadata.get("managed_by"), Some(&json!("system")));
        assert_eq!(metadata.get("affected_range"), Some(&json!("< 2.0")));
        assert_eq!(metadata.get("usage_signal"), Some(&json!("internal-only")));
        assert_eq!(metadata.get("reachability"), Some(&json!("internet")));
        assert_eq!(metadata.get("upgrade_blocked"), Some(&json!(true)));
        assert_eq!(metadata.get("remediation_constraint"), Some(&json!("pinned")));
        assert_eq!(metadata.get("system_managed"), Some(&json!(true)));
        assert!(!metadata.contains_key("purl"));
    }

    #[test]
    fn unknown_malformed_and_conflicting_values_stay_unknown() {
        let metadata = extract_metadata(vec![
            ("location".into(), json!("unknown")),
            ("owner".into(), json!("one")),
            ("owner".into(), json!("two")),
            ("upgrade_blocked".into(), json!("perhaps")),
            ("system_managed".into(), json!({"nested": true})),
            ("usage_signal".into(), json!("NOASSERTION")),
            ("remediation_constraint".into(), json!("N/A")),
        ]);
        assert!(metadata.is_empty(), "ambiguous or unknown values must not become facts: {metadata:?}");
    }

    #[test]
    fn source_merge_preserves_explicit_values_and_removes_stale_generated_values() {
        let explicit = json!({"owner": "explicit:owner", "custom": "keep"});
        let generated = Map::from_iter([("location".into(), json!("/generated"))]);
        let merged = merge_source_metadata(Some(&explicit), SBOM_SOURCE, &generated).unwrap();
        assert_eq!(merged.get("owner"), Some(&json!("explicit:owner")));
        assert_eq!(merged.get("custom"), Some(&json!("keep")));
        assert_eq!(merged.get("location"), Some(&json!("/generated")));

        let cleared = merge_source_metadata(Some(&merged), SBOM_SOURCE, &Map::new()).unwrap();
        assert!(cleared.get("location").is_none());
        assert_eq!(cleared.get("owner"), Some(&json!("explicit:owner")));
        assert_eq!(cleared.get("custom"), Some(&json!("keep")));
    }

    #[test]
    fn empty_update_removes_only_the_requested_source() {
        let existing = json!({
            "location": "/old",
            "managed_by": "system",
            "owner": "explicit:owner",
            PRODUCER_KEY: {"sources": {
                "scanner": {"location": "/old"},
                "sbom": {"managed_by": "system"}
            }}
        });
        let cleared = merge_source_metadata(Some(&existing), SCANNER_SOURCE, &Map::new()).unwrap();
        assert!(cleared.get("location").is_none(), "the scanner location must be removed");
        assert_eq!(cleared.get("managed_by"), Some(&json!("system")), "the SBOM value must survive");
        assert_eq!(cleared.get("owner"), Some(&json!("explicit:owner")));
        assert!(!has_source(&cleared, SCANNER_SOURCE));
        assert!(has_source(&cleared, SBOM_SOURCE));

        let cleared = merge_source_metadata(Some(&cleared), SBOM_SOURCE, &Map::new()).unwrap();
        assert!(cleared.get("managed_by").is_none());
        assert_eq!(cleared.get("owner"), Some(&json!("explicit:owner")));
    }

    #[test]
    fn explicit_override_is_not_deleted_by_an_empty_source_update() {
        let existing = json!({
            "location": "/explicit",
            PRODUCER_KEY: {"sources": {"scanner": {"location": "/generated"}}}
        });
        let cleared = merge_source_metadata(Some(&existing), SCANNER_SOURCE, &Map::new()).unwrap();
        assert_eq!(cleared.get("location"), Some(&json!("/explicit")), "an explicit override must win over stale provenance");
    }

    #[test]
    fn unknown_sentinel_filter_covers_the_reader_contract() {
        for value in ["unknown", "NOASSERTION", "not specified", "unspecified", "null", "none", "n/a", "not reported", "not available", "notavailable"] {
            let metadata = extract_metadata(vec![("location".into(), json!(value))]);
            assert!(metadata.is_empty(), "{value} must remain unknown");
        }
    }
}
