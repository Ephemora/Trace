//! "This computer" — collect the software installed on the local machine and
//! synthesise a CycloneDX 1.5 SBOM from it.
//!
//! The collected inventory flows into the EXISTING pipeline as `sbom_text`
//! (same as an imported SBOM): osv-scanner / grype match it, the correlator
//! links matches to recorded components. No new matching code lives here —
//! only collection and SBOM synthesis.
//!
//! Honest-collection rules:
//! - every tool runs with its own 30 s timeout,
//! - a missing tool or a failed command is skipped silently *with an honest
//!   detail string* (it shows up in the scan's engine outcome),
//! - a collector never panics and never fails the whole scan.
//!
//! Platform coverage (purl types chosen so the existing matchers understand
//! them — `scanners::sbom::purl_type_to_ecosystem`, grype/OSV matcher types):
//! - macOS:  /Applications + ~/Applications app bundles (pkg:generic/app/…),
//!           Homebrew `brew list --json=v2` (pkg:generic/brew/…)
//! - Linux:  dpkg-query (pkg:deb/…), rpm -qa (pkg:rpm/…)
//! - Windows: winget export (pkg:generic/app/…), fallback registry
//!           uninstall keys via `reg query`. **NOT verified on a live
//!           Windows machine** — implemented from public tool docs only.
//! - all:    npm -g (pkg:npm/…), pip3/pip (pkg:pypi/…), gem (pkg:gem/…),
//!           cargo install --list (pkg:cargo/…)

use crate::db::Db;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SOURCE_TYPE: &str = "machine";
pub const GENERATED_BY: &str = "This computer (installed software)";
pub const ENGINE_LABEL: &str = "machine-collect";

/// Per-tool timeout. Each collector gets its own budget; a slow or hung tool
/// never blocks the other sources (and never the scan's global timeout logic).
const TOOL_TIMEOUT_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

/// One installed package with the purl the existing matchers understand.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MachineComponent {
    pub name: String,
    pub version: String,
    pub purl: String,
    /// CycloneDX component type: "application" for machine-level software,
    /// "library" for language-level packages.
    pub cdx_type: &'static str,
    /// Collector that produced it (also written as a CycloneDX property).
    pub source: &'static str,
}

impl MachineComponent {
    fn new(name: &str, version: &str, purl: impl Into<String>, cdx_type: &'static str, source: &'static str) -> Self {
        MachineComponent { name: name.to_string(), version: version.to_string(), purl: purl.into(), cdx_type, source }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceStatus {
    Collected,
    Skipped,
    Error,
}

/// Result of one collector (one package source).
#[derive(Debug, Clone)]
pub struct SourceResult {
    pub source: &'static str,
    pub status: SourceStatus,
    pub detail: String,
    pub components: Vec<MachineComponent>,
}

fn collected(source: &'static str, detail: String, components: Vec<MachineComponent>) -> SourceResult {
    SourceResult { source, status: SourceStatus::Collected, detail, components }
}

fn skipped(source: &'static str, detail: String) -> SourceResult {
    SourceResult { source, status: SourceStatus::Skipped, detail, components: vec![] }
}

fn failed(source: &'static str, detail: String) -> SourceResult {
    SourceResult { source, status: SourceStatus::Error, detail, components: vec![] }
}

/// The complete inventory of one machine scan.
#[derive(Debug, Clone, Default)]
pub struct CollectedInventory {
    pub hostname: String,
    /// Human-readable OS label, e.g. "macOS", "Debian GNU/Linux 12 (bookworm)".
    pub os: String,
    pub sources: Vec<SourceResult>,
}

impl CollectedInventory {
    /// All components from all sources, deduplicated by (name, version, purl)
    /// and sorted by purl for deterministic output.
    pub fn components(&self) -> Vec<MachineComponent> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for s in &self.sources {
            for c in &s.components {
                let key = (c.name.to_lowercase(), c.version.clone(), c.purl.clone());
                if seen.insert(key) {
                    out.push(c.clone());
                }
            }
        }
        out.sort_by(|a, b| a.purl.cmp(&b.purl).then_with(|| a.name.cmp(&b.name)));
        out
    }

    pub fn total_components(&self) -> usize {
        self.components().len()
    }

    pub fn any_collected(&self) -> bool {
        self.sources.iter().any(|s| s.status == SourceStatus::Collected)
    }

    /// One-line summary for the scan's engine outcome:
    /// "3 sources ok · skipped: pip (pip3 not found) · 142 components".
    pub fn summary(&self) -> String {
        let ok: Vec<&str> = self.sources.iter().filter(|s| s.status == SourceStatus::Collected).map(|s| s.source).collect();
        let skipped: Vec<String> = self
            .sources
            .iter()
            .filter(|s| s.status != SourceStatus::Collected)
            .map(|s| match s.status {
                SourceStatus::Skipped => format!("{} ({})", s.source, s.detail),
                SourceStatus::Error => format!("{}: ERROR ({})", s.source, s.detail),
                SourceStatus::Collected => unreachable!(),
            })
            .collect();
        let mut parts = Vec::new();
        parts.push(format!("{} source{} ok", ok.len(), if ok.len() == 1 { "" } else { "s" }));
        if !ok.is_empty() {
            parts.push(format!("from {}", ok.join(", ")));
        }
        if !skipped.is_empty() {
            parts.push(format!("skipped: {}", skipped.join("; ")));
        }
        parts.push(format!("{} components", self.total_components()));
        parts.join(" · ")
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Collect every installed-software source for this platform. Never fails the
/// scan: individual sources are skipped with an honest detail instead.
pub async fn collect(db: &Db) -> Result<CollectedInventory> {
    let hostname = hostname();
    let os = os_label();
    let mut sources = Vec::new();
    match std::env::consts::OS {
        "macos" => {
            sources.push(collect_macos_apps().await);
            sources.push(collect_homebrew().await);
        }
        "linux" => {
            sources.push(collect_dpkg().await);
            sources.push(collect_rpm().await);
        }
        "windows" => {
            let winget = collect_winget().await;
            let winget_empty = winget.components.is_empty();
            sources.push(winget);
            // Registry uninstall keys are the fallback when winget is missing
            // or returned nothing (the classic install-sources inventory).
            if winget_empty {
                sources.push(collect_windows_registry().await);
            }
        }
        other => {
            // Unknown platform: no OS-specific sources, language managers below
            // still work; the summary states this honestly.
            sources.push(skipped("os packages", format!("unsupported platform '{other}' — only language package managers are scanned")));
        }
    }
    sources.push(collect_npm_global().await);
    sources.push(collect_pip().await);
    sources.push(collect_gem().await);
    sources.push(collect_cargo().await);
    let inv = CollectedInventory { hostname, os, sources };
    db.log("info", &format!("machine scan: {}", inv.summary()));
    Ok(inv)
}

/// Synthesise a valid CycloneDX 1.5 JSON document. Must parse through
/// `scanners::sbom::parse_sbom` unchanged (that is the contract: the existing
/// pipeline imports it like any other SBOM).
pub fn to_cyclonedx(inv: &CollectedInventory, hostname: &str) -> String {
    let components: Vec<Value> = inv
        .components()
        .iter()
        .map(|c| {
            json!({
                "type": c.cdx_type,
                "bom-ref": c.purl,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "scope": "required",
                "properties": [{"name": "ephemora:source", "value": c.source}],
            })
        })
        .collect();
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": crate::db::now(),
            "tools": {"components": [{"type": "application", "name": "EPHEMORA TRACE", "version": env!("CARGO_PKG_VERSION")}]},
            "component": {
                "type": "device",
                "bom-ref": format!("machine:{hostname}"),
                "name": format!("This computer — {hostname}"),
                "properties": [
                    {"name": "ephemera:hostname", "value": hostname},
                    {"name": "ephemera:os", "value": inv.os},
                    {"name": "ephemera:source-type", "value": SOURCE_TYPE},
                ]
            }
        },
        "components": components,
    });
    // Serialisation of a serde_json::Value with string keys cannot fail.
    serde_json::to_string(&doc).expect("CycloneDX JSON serialisation cannot fail")
}

/// Best-effort hostname. Order: explicit test/ops override → environment →
/// platform files → `hostname` command → neutral fallback. Never empty.
pub fn hostname() -> String {
    let sanitize = |h: &str| -> Option<String> {
        let h = h.trim().trim_end_matches('.').trim();
        if h.is_empty() {
            return None;
        }
        Some(h.chars().take(64).collect())
    };
    if let Ok(h) = std::env::var("EPHEMORA_HOSTNAME") {
        if let Some(h) = sanitize(&h) {
            return h;
        }
    }
    let env_names: &[&str] = if std::env::consts::OS == "windows" {
        &["COMPUTERNAME", "HOSTNAME"]
    } else {
        &["HOSTNAME", "COMPUTERNAME"]
    };
    for name in env_names {
        if let Ok(h) = std::env::var(name) {
            if let Some(h) = sanitize(&h) {
                return h;
            }
        }
    }
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        if let Some(h) = sanitize(&h) {
            return h;
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        if let Some(h) = sanitize(&h) {
            return h;
        }
    }
    // `hostname` exists on macOS (/bin/hostname) and Linux; it returns instantly.
    if let Ok(out) = std::process::Command::new("hostname").output() {
        if out.status.success() {
            if let Some(h) = sanitize(&String::from_utf8_lossy(&out.stdout)) {
                return h;
            }
        }
    }
    "this-computer".to_string()
}

// ---------------------------------------------------------------------------
// purl + version helpers
// ---------------------------------------------------------------------------

/// Percent-encode a purl path segment (RFC 3986 unreserved set may stay raw;
/// `/` stays when the caller wants a namespace/name split kept).
fn encode_purl_segment(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = b as char;
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | '~' | '-' => out.push(c),
            '/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Build `pkg:<type>[/<namespace>]/<name>@<version>` with purl-legal encoding.
fn build_purl(ty: &str, namespace: Option<&str>, name: &str, version: &str) -> String {
    let mut s = format!("pkg:{ty}/");
    if let Some(ns) = namespace {
        if !ns.is_empty() {
            s.push_str(&encode_purl_segment(ns, true));
            s.push('/');
        }
    }
    s.push_str(&encode_purl_segment(name, true));
    if !version.is_empty() {
        s.push('@');
        s.push_str(&encode_purl_segment(version, false));
    }
    s
}

/// PyPI normalisation (PEP 503): lower-case, runs of `-_.` collapse to `-`.
/// OSV and grype both match python purls on the normalised name.
fn pypi_purl_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_sep = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            if !last_sep {
                out.push('-');
            }
            last_sep = true;
        } else {
            out.push(c.to_ascii_lowercase());
            last_sep = false;
        }
    }
    out
}

/// Clean a raw version string: trim, strip a leading `v` when a digit follows,
/// drop trailing commas, keep everything up to the first whitespace
/// ("1.2.3 beta" → "1.2.3", "13.0.6, 12.3.3" → "13.0.6").
pub fn clean_version(raw: &str) -> Option<String> {
    let mut v = raw.trim().trim_end_matches(',').trim();
    let b = v.as_bytes();
    if b.len() > 1 && (b[0] == b'v' || b[0] == b'V') && b[1].is_ascii_digit() {
        v = &v[1..];
    }
    let v = v.split_whitespace().next().unwrap_or("").trim_end_matches(',');
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

// ---------------------------------------------------------------------------
// Command plumbing
// ---------------------------------------------------------------------------

enum ToolOutput {
    /// Command ran and produced output (tolerates a non-zero exit when stdout
    /// has content — several listing tools are noisy about warnings).
    Ok(String),
    /// Binary not found / could not spawn / timed out.
    Missing(String),
    /// Ran but reported failure with nothing usable on stdout.
    Failed(String),
}

async fn try_tool(bin: &str, args: &[&str]) -> ToolOutput {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match crate::scanners::run_cmd(bin, &args, TOOL_TIMEOUT_SECS, &[]).await {
        Ok(out) => {
            let stdout = out.stdout.trim();
            if !stdout.is_empty() {
                ToolOutput::Ok(out.stdout)
            } else if out.success {
                // Ran fine, genuinely empty listing.
                ToolOutput::Ok(String::new())
            } else {
                ToolOutput::Failed(format!("exit code {:?}: {}", out.code, out.stderr.trim().chars().take(200).collect::<String>()))
            }
        }
        Err(e) => ToolOutput::Missing(format!("{e:#}")),
    }
}

// ---------------------------------------------------------------------------
// macOS: app bundles
// ---------------------------------------------------------------------------

struct AppsOutcome {
    components: Vec<MachineComponent>,
    scanned: usize,
    binary_plists: usize,
    unreadable: usize,
    without_version: usize,
}

async fn collect_macos_apps() -> SourceResult {
    const SRC: &str = "macOS apps";
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = home_dir() {
        dirs.push(home.join("Applications"));
    }
    let out = collect_apps_in(&dirs);
    if out.scanned == 0 {
        return skipped(SRC, "no .app bundles found in /Applications or ~/Applications".to_string());
    }
    let mut detail = format!("{} .app bundles scanned, {} with name+version", out.scanned, out.components.len());
    if out.binary_plists > 0 {
        detail.push_str(&format!("; {} skipped (binary plist, not parseable without a plist library)", out.binary_plists));
    }
    if out.unreadable > 0 {
        detail.push_str(&format!("; {} skipped (Info.plist unreadable)", out.unreadable));
    }
    if out.without_version > 0 {
        detail.push_str(&format!("; {} skipped (no version in Info.plist)", out.without_version));
    }
    collected(SRC, detail, out.components)
}

fn collect_apps_in(dirs: &[PathBuf]) -> AppsOutcome {
    let mut out = AppsOutcome { components: vec![], scanned: 0, binary_plists: 0, unreadable: 0, without_version: 0 };
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            out.scanned += 1;
            let plist = path.join("Contents").join("Info.plist");
            let Ok(bytes) = std::fs::read(&plist) else {
                out.unreadable += 1;
                continue;
            };
            if bytes.starts_with(b"bplist") {
                // Binary plists need a real plist parser; we do not add one
                // without agreement, so these are skipped with an honest count.
                out.binary_plists += 1;
                continue;
            }
            let Some((name, version)) = app_from_plist(&String::from_utf8_lossy(&bytes), &path) else {
                out.without_version += 1;
                continue;
            };
            out.components.push(MachineComponent::new(
                &name,
                &version,
                build_purl("generic", Some("app"), &name, &version),
                "application",
                "macOS apps",
            ));
        }
    }
    out
}

/// Extract (name, version) from an XML Info.plist: CFBundleName, falling back
/// to CFBundleIdentifier, falling back to the bundle file name; version from
/// CFBundleShortVersionString, falling back to CFBundleVersion. Returns None
/// when no version can be found.
fn app_from_plist(xml: &str, bundle_path: &Path) -> Option<(String, String)> {
    let name = plist_string_value(xml, "CFBundleName")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| plist_string_value(xml, "CFBundleIdentifier").filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| bundle_path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default());
    if name.trim().is_empty() {
        return None;
    }
    let raw_version = plist_string_value(xml, "CFBundleShortVersionString")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| plist_string_value(xml, "CFBundleVersion").filter(|s| !s.trim().is_empty()))?;
    let version = clean_version(&raw_version)?;
    Some((name, version))
}

/// Minimal XML-plist reader for exactly one shape: `<key>K</key>` followed by
/// the next `<string…>…</string>` before any next `<key>`. Enough for the
/// four Info.plist keys we need; deliberately not a general plist parser.
fn plist_string_value(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let idx = xml.find(&needle)?;
    let rest = &xml[idx + needle.len()..];
    let s = rest.find("<string")?;
    if let Some(next_key) = rest.find("<key>") {
        if next_key < s {
            return None;
        }
    }
    let after_tag = &rest[s..];
    let gt = after_tag.find('>')? + 1;
    // self-closing <string/> has no value
    if after_tag[..gt].ends_with("/>") {
        return Some(String::new());
    }
    let after = &after_tag[gt..];
    let end = after.find("</string>")?;
    let val = &after[..end];
    if val.contains('<') {
        // nested markup — not a simple string value
        return None;
    }
    Some(xml_unescape(val).trim().to_string())
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            e if e.starts_with("#x") || e.starts_with("#X") => {
                if let Ok(cp) = u32::from_str_radix(&e[2..], 16) {
                    if let Some(c) = char::from_u32(cp) {
                        out.push(c);
                    }
                }
            }
            e if e.starts_with('#') => {
                if let Ok(cp) = e[1..].parse::<u32>() {
                    if let Some(c) = char::from_u32(cp) {
                        out.push(c);
                    }
                }
            }
            other => out.push_str(&format!("&{other};")),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// macOS: Homebrew
// ---------------------------------------------------------------------------

async fn collect_homebrew() -> SourceResult {
    const SRC: &str = "homebrew";
    // Homebrew ≤4 documents `brew list --json=v2`; Homebrew ≥7 removed that
    // flag ("needless argument") and wants `brew list --json --versions`
    // (requires jq). Try the old syntax first, fall back to the new one.
    match try_tool("brew", &["list", "--json=v2"]).await {
        ToolOutput::Ok(out) => parse_brew_output(&out, SRC, "v2"),
        ToolOutput::Missing(e) => skipped(SRC, format!("brew not found ({e})")),
        ToolOutput::Failed(_) => match try_tool("brew", &["list", "--json", "--versions"]).await {
            ToolOutput::Ok(out) => parse_brew_output(&out, SRC, "v7 --json --versions"),
            ToolOutput::Missing(e) => skipped(SRC, format!("brew not found ({e})")),
            ToolOutput::Failed(e) => skipped(SRC, format!("brew list failed in both JSON modes: {e}")),
        },
    }
}

fn parse_brew_output(out: &str, src: &'static str, mode: &str) -> SourceResult {
    if out.trim().is_empty() {
        return collected(src, format!("brew ran but reported no packages ({mode})"), vec![]);
    }
    match serde_json::from_str::<Value>(out) {
        Ok(v) => {
            let comps = parse_brew_json(&v);
            collected(src, format!("{} formulae/casks installed ({mode})", comps.len()), comps)
        }
        Err(e) => failed(src, format!("brew JSON not parseable ({mode}): {e}")),
    }
}

/// `v[key]` as a slice, or empty — keeps the parse helpers free of
/// Option<&Vec> unwrap noise.
fn json_array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[])
}

fn parse_brew_json(v: &Value) -> Vec<MachineComponent> {
    let mut out = Vec::new();
    // Formulae: {"name": "wget", ...}. Version differs by brew generation:
    //   ≤4 ("--json=v2"):  "versions": {"stable": "1.21.2", ...}
    //   ≥7 ("--json"):     "versions": ["1.21.2"]
    for f in json_array(v, "formulae") {
        let Some(name) = f.get("name").and_then(|x| x.as_str()) else { continue };
        let Some(version) = brew_version(f) else { continue };
        out.push(MachineComponent::new(name, &version, build_purl("generic", Some("brew"), name, &version), "application", "homebrew"));
    }
    // Casks: {"token": "google-chrome", ...}
    //   ≤4: "version": "126.0.6478.127"   ≥7: "versions": ["5.3.0"]
    for c in json_array(v, "casks") {
        let Some(token) = c.get("token").and_then(|x| x.as_str()) else { continue };
        let Some(version) = c.get("version").and_then(|x| x.as_str()).and_then(clean_version).or_else(|| brew_version(c)) else { continue };
        out.push(MachineComponent::new(token, &version, build_purl("generic", Some("brew"), token, &version), "application", "homebrew"));
    }
    out
}

/// Formulae/cask version across brew generations: `versions` object (≤4) or
/// array (≥7); the first array entry wins (newest installed).
fn brew_version(entry: &Value) -> Option<String> {
    match entry.get("versions") {
        Some(Value::Object(o)) => o.get("stable").and_then(|x| x.as_str()).and_then(clean_version),
        Some(Value::Array(a)) => a.iter().find_map(|x| x.as_str()).and_then(clean_version),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Linux: dpkg / rpm
// ---------------------------------------------------------------------------

async fn collect_dpkg() -> SourceResult {
    const SRC: &str = "dpkg";
    match try_tool("dpkg-query", &["-W", "-f=${Package}\t${Version}\n"]).await {
        ToolOutput::Ok(out) => {
            if out.trim().is_empty() {
                return skipped(SRC, "dpkg-query returned no packages (dpkg not used on this system?)".to_string());
            }
            let distro = os_release_field("ID");
            let comps = parse_dpkg(&out, distro.as_deref());
            if comps.is_empty() {
                skipped(SRC, "dpkg-query output had no parsable package lines".to_string())
            } else {
                collected(SRC, format!("{} deb packages", comps.len()), comps)
            }
        }
        ToolOutput::Missing(e) => skipped(SRC, format!("dpkg-query not found ({e})")),
        ToolOutput::Failed(e) => skipped(SRC, format!("dpkg-query failed: {e}")),
    }
}

fn parse_dpkg(out: &str, distro: Option<&str>) -> Vec<MachineComponent> {
    let mut out_vec = Vec::new();
    for line in out.lines() {
        let line = line.trim_end();
        let Some((name, version)) = line.split_once('\t') else { continue };
        let (name, version) = (name.trim(), version.trim());
        if name.is_empty() || version.is_empty() {
            continue;
        }
        // dpkg "rc" state (removed but config remains) shows as no version.
        let Some(v) = clean_version(version) else { continue };
        out_vec.push(MachineComponent::new(name, &v, build_purl("deb", distro, name, &v), "application", "dpkg"));
    }
    out_vec
}

async fn collect_rpm() -> SourceResult {
    const SRC: &str = "rpm";
    match try_tool("rpm", &["-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"]).await {
        ToolOutput::Ok(out) => {
            if out.trim().is_empty() {
                return skipped(SRC, "rpm -qa returned no packages (rpm not used on this system?)".to_string());
            }
            let distro = os_release_field("ID");
            let comps = parse_rpm(&out, distro.as_deref());
            if comps.is_empty() {
                skipped(SRC, "rpm output had no parsable package lines".to_string())
            } else {
                collected(SRC, format!("{} rpm packages", comps.len()), comps)
            }
        }
        ToolOutput::Missing(e) => skipped(SRC, format!("rpm not found ({e})")),
        ToolOutput::Failed(e) => skipped(SRC, format!("rpm -qa failed: {e}")),
    }
}

fn parse_rpm(out: &str, distro: Option<&str>) -> Vec<MachineComponent> {
    let mut out_vec = Vec::new();
    for line in out.lines() {
        let line = line.trim_end();
        let Some((name, version)) = line.split_once('\t') else { continue };
        let (name, version) = (name.trim(), version.trim());
        if name.is_empty() || version.is_empty() {
            continue;
        }
        // "%{VERSION}-%{RELEASE}" can end with a bare "-" when RELEASE is empty.
        let version = version.trim_end_matches('-');
        let Some(v) = clean_version(version) else { continue };
        out_vec.push(MachineComponent::new(name, &v, build_purl("rpm", distro, name, &v), "application", "rpm"));
    }
    out_vec
}

/// Read a field (ID, PRETTY_NAME, …) from /etc/os-release (or /usr/lib/os-release).
fn os_release_field(field: &str) -> Option<String> {
    for path in ["/etc/os-release", "/usr/lib/os-release"] {
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        for line in content.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            if k.trim() == field {
                let v = v.trim().trim_matches('"').trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Windows (implemented from tool docs; NOT verified on a live Windows machine)
// ---------------------------------------------------------------------------

const WINGET_NOTE: &str = "Windows collector — implemented from public winget docs, not yet verified on a live Windows machine";

async fn collect_winget() -> SourceResult {
    const SRC: &str = "winget";
    let dir = match crate::scanners::temp_workdir("winget") {
        Ok(d) => d,
        Err(e) => return skipped(SRC, format!("no temp dir for winget export: {e:#}")),
    };
    let out_file = dir.join("winget-export.json");
    let res = try_tool("winget", &["export", "--include-versions", "--accept-source-agreements", "-o", &out_file.to_string_lossy()]).await;
    let result = match res {
        ToolOutput::Ok(_) => match std::fs::read_to_string(&out_file) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(v) => {
                    let comps = parse_winget_export(&v);
                    collected(SRC, format!("{} packages ({WINGET_NOTE})", comps.len()), comps)
                }
                Err(e) => failed(SRC, format!("winget export JSON not parseable: {e}")),
            },
            Err(e) => failed(SRC, format!("winget did not write an export file: {e}")),
        },
        ToolOutput::Missing(e) => skipped(SRC, format!("winget not found ({e})")),
        ToolOutput::Failed(e) => skipped(SRC, format!("winget export failed: {e}")),
    };
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn parse_winget_export(v: &Value) -> Vec<MachineComponent> {
    let mut out = Vec::new();
    for src in json_array(v, "Sources") {
        for pkg in json_array(src, "Packages") {
            let Some(id) = pkg.get("PackageIdentifier").and_then(|x| x.as_str()) else { continue };
            let Some(raw) = pkg.get("Version").and_then(|x| x.as_str()) else { continue };
            let Some(version) = clean_version(raw) else { continue };
            out.push(MachineComponent::new(id, &version, build_purl("generic", Some("app"), id, &version), "application", "winget"));
        }
    }
    out
}

/// Classic uninstall registry keys (64-bit, 32-bit view, per-user).
const WINDOWS_UNINSTALL_KEYS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
];

async fn collect_windows_registry() -> SourceResult {
    const SRC: &str = "windows registry";
    let mut names: Vec<(String, String)> = Vec::new();
    let mut versions: Vec<(String, String)> = Vec::new();
    let mut ran = 0usize;
    for key in WINDOWS_UNINSTALL_KEYS {
        if let ToolOutput::Ok(out) = try_tool("reg", &["query", key, "/s", "/v", "DisplayName"]).await {
            names.extend(parse_reg_query(&out));
            ran += 1;
        }
        if let ToolOutput::Ok(out) = try_tool("reg", &["query", key, "/s", "/v", "DisplayVersion"]).await {
            versions.extend(parse_reg_query(&out));
        }
    }
    if ran == 0 {
        return skipped(SRC, "reg query unavailable — cannot read uninstall keys".to_string());
    }
    // Pair DisplayName ↔ DisplayVersion by registry subkey.
    let mut map: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for (sub, name) in names {
        map.entry(sub).or_insert_with(|| (name, None));
    }
    for (sub, ver) in versions {
        if let Some(e) = map.get_mut(&sub) {
            e.1 = Some(ver);
        }
    }
    let mut comps = Vec::new();
    for (name, version) in map.into_values() {
        let Some(v) = version.as_deref().and_then(clean_version) else { continue };
        if name.trim().is_empty() {
            continue;
        }
        comps.push(MachineComponent::new(&name, &v, build_purl("generic", Some("app"), &name, &v), "application", "windows registry"));
    }
    collected(SRC, format!("{} uninstall entries with version ({WINGET_NOTE})", comps.len()), comps)
}

/// Parse `reg query <key> /s /v <ValueName>`: map every value line to its
/// registry subkey. Value lines look like
/// `    DisplayName    REG_SZ    Git 2.45` (tabs or runs of spaces).
fn parse_reg_query(out: &str) -> Vec<(String, String)> {
    let mut out_vec = Vec::new();
    let mut current: Option<String> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("HKEY_") {
            current = Some(t.to_string());
            continue;
        }
        let Some(cur) = &current else { continue };
        // <name> <TYPE ending in _SZ> <data...>
        let tokens: Vec<&str> = t.split_whitespace().collect();
        if tokens.len() >= 2 && tokens[1].ends_with("_SZ") {
            let data = if tokens.len() > 2 { tokens[2..].join(" ") } else { String::new() };
            if !data.is_empty() {
                out_vec.push((cur.clone(), data));
            }
        }
    }
    out_vec
}

// ---------------------------------------------------------------------------
// Language package managers (all platforms)
// ---------------------------------------------------------------------------

async fn collect_npm_global() -> SourceResult {
    const SRC: &str = "npm global";
    match try_tool("npm", &["ls", "-g", "--json", "--depth=0"]).await {
        ToolOutput::Ok(out) => {
            if out.trim().is_empty() {
                return collected(SRC, "no global npm packages".to_string(), vec![]);
            }
            match serde_json::from_str::<Value>(&out) {
                Ok(v) => {
                    let comps = parse_npm_ls(&v);
                    collected(SRC, format!("{} global npm packages", comps.len()), comps)
                }
                Err(e) => failed(SRC, format!("npm output not parseable: {e}")),
            }
        }
        ToolOutput::Missing(e) => skipped(SRC, format!("npm not found ({e})")),
        ToolOutput::Failed(e) => skipped(SRC, format!("npm ls failed: {e}")),
    }
}

fn parse_npm_ls(v: &Value) -> Vec<MachineComponent> {
    let mut out = Vec::new();
    if let Some(deps) = v.get("dependencies").and_then(|d| d.as_object()) {
        for (name, meta) in deps {
            let Some(raw) = meta.get("version").and_then(|x| x.as_str()) else { continue };
            let Some(version) = clean_version(raw) else { continue };
            out.push(MachineComponent::new(name, &version, build_purl("npm", None, name, &version), "library", "npm global"));
        }
    }
    out
}

async fn collect_pip() -> SourceResult {
    const SRC: &str = "pip (python)";
    // pip3 first, plain pip as fallback.
    for bin in ["pip3", "pip"] {
        match try_tool(bin, &["list", "--format=json"]).await {
            ToolOutput::Ok(out) => {
                if out.trim().is_empty() {
                    return collected(SRC, format!("{bin} ran but reported no packages").to_string(), vec![]);
                }
                match serde_json::from_str::<Value>(&out) {
                    Ok(v) => {
                        let comps = parse_pip_list(&v);
                        return collected(SRC, format!("{} python packages (via {bin})", comps.len()), comps);
                    }
                    Err(e) => return failed(SRC, format!("{bin} output not parseable: {e}")),
                }
            }
            ToolOutput::Missing(e) => {
                if bin == "pip" {
                    return skipped(SRC, format!("pip3/pip not found (last error: {e})"));
                }
            }
            ToolOutput::Failed(e) => {
                if bin == "pip" {
                    return skipped(SRC, format!("pip list failed (last error: {e})"));
                }
            }
        }
    }
    unreachable!("loop always returns")
}

fn parse_pip_list(v: &Value) -> Vec<MachineComponent> {
    let mut out = Vec::new();
    for pkg in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let Some(name) = pkg.get("name").and_then(|x| x.as_str()) else { continue };
        let Some(raw) = pkg.get("version").and_then(|x| x.as_str()) else { continue };
        let Some(version) = clean_version(raw) else { continue };
        out.push(MachineComponent::new(name, &version, build_purl("pypi", None, &pypi_purl_name(name), &version), "library", "pip (python)"));
    }
    out
}

async fn collect_gem() -> SourceResult {
    const SRC: &str = "ruby gems";
    match try_tool("gem", &["list", "--local"]).await {
        ToolOutput::Ok(out) => {
            if out.trim().is_empty() {
                return collected(SRC, "no local gems".to_string(), vec![]);
            }
            let comps = parse_gem_list(&out);
            if comps.is_empty() {
                skipped(SRC, "gem list output had no parsable entries".to_string())
            } else {
                collected(SRC, format!("{} gems installed", comps.len()), comps)
            }
        }
        ToolOutput::Missing(e) => skipped(SRC, format!("gem not found ({e})")),
        ToolOutput::Failed(e) => skipped(SRC, format!("gem list failed: {e}")),
    }
}

fn parse_gem_list(out: &str) -> Vec<MachineComponent> {
    let mut out_vec = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        // "rake (13.0.6)" / "rake (13.0.6, 12.3.3)" / "bigdecimal (default: 3.1.3)"
        // / "nokogiri (1.16.0 arm64-darwin)" — headers have no parentheses.
        let Some((name, vers)) = line.split_once(" (") else { continue };
        let Some(vers) = vers.strip_suffix(')') else { continue };
        let name = name.trim();
        if name.is_empty() || name.contains(' ') {
            continue;
        }
        for raw in vers.split(',') {
            let raw = raw.trim();
            let raw = raw.strip_prefix("default:").unwrap_or(raw).trim();
            let Some(version) = clean_version(raw) else { continue };
            out_vec.push(MachineComponent::new(name, &version, build_purl("gem", None, name, &version), "library", "ruby gems"));
        }
    }
    out_vec
}

async fn collect_cargo() -> SourceResult {
    const SRC: &str = "cargo install";
    match try_tool("cargo", &["install", "--list"]).await {
        ToolOutput::Ok(out) => {
            if out.trim().is_empty() {
                return collected(SRC, "no cargo-installed crates".to_string(), vec![]);
            }
            let comps = parse_cargo_list(&out);
            if comps.is_empty() {
                skipped(SRC, "cargo install --list output had no parsable entries".to_string())
            } else {
                collected(SRC, format!("{} cargo-installed crates", comps.len()), comps)
            }
        }
        ToolOutput::Missing(e) => skipped(SRC, format!("cargo not found ({e})")),
        ToolOutput::Failed(e) => skipped(SRC, format!("cargo install --list failed: {e}")),
    }
}

fn parse_cargo_list(out: &str) -> Vec<MachineComponent> {
    let mut out_vec = Vec::new();
    for line in out.lines() {
        // "ripgrep v13.0.0:" on its own line; the indented lines are binaries.
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let line = line.trim_end();
        let Some((name, rest)) = line.split_once(' ') else { continue };
        let ver = rest.trim().trim_end_matches(':').trim();
        let Some(version) = clean_version(ver) else { continue };
        out_vec.push(MachineComponent::new(name, &version, build_purl("cargo", None, name, &version), "library", "cargo install"));
    }
    out_vec
}

// ---------------------------------------------------------------------------
// misc helpers
// ---------------------------------------------------------------------------

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn os_label() -> String {
    match std::env::consts::OS {
        "macos" => "macOS".to_string(),
        "windows" => "Windows".to_string(),
        "linux" => match os_release_field("PRETTY_NAME") {
            Some(p) => p,
            None => "Linux".to_string(),
        },
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // --- version cleaning ---------------------------------------------------

    #[test]
    fn clean_version_strips_noise() {
        assert_eq!(clean_version("1.2.3").as_deref(), Some("1.2.3"));
        assert_eq!(clean_version(" v1.2.3 ").as_deref(), Some("1.2.3"));
        assert_eq!(clean_version("V13.0.0").as_deref(), Some("13.0.0"));
        assert_eq!(clean_version("13.0.6, 12.3.3").as_deref(), Some("13.0.6"));
        assert_eq!(clean_version("1.2.3,").as_deref(), Some("1.2.3"));
        assert_eq!(clean_version("1.2.3 beta").as_deref(), Some("1.2.3"));
        // a leading v only counts when a digit follows (e.g. "vendor" stays)
        assert_eq!(clean_version("vendor").as_deref(), Some("vendor"));
        assert_eq!(clean_version("   ").is_none(), true);
        assert_eq!(clean_version("").is_none(), true);
        // dpkg epoch/revision characters survive
        assert_eq!(clean_version("1:7.88.1-10+deb12u1").as_deref(), Some("1:7.88.1-10+deb12u1"));
    }

    // --- purl building --------------------------------------------------------

    #[test]
    fn purls_are_encoded_and_typed() {
        assert_eq!(build_purl("npm", None, "minimist", "1.2.0"), "pkg:npm/minimist@1.2.0");
        // scoped npm names: @ → %40, path separator stays
        assert_eq!(build_purl("npm", None, "@babel/core", "7.24.0"), "pkg:npm/%40babel/core@7.24.0");
        // names with spaces (macOS apps) are percent-encoded
        assert_eq!(build_purl("generic", Some("app"), "Google Chrome", "126.0"), "pkg:generic/app/Google%20Chrome@126.0");
        assert_eq!(build_purl("generic", Some("brew"), "wget", "1.21.2"), "pkg:generic/brew/wget@1.21.2");
        assert_eq!(build_purl("deb", Some("debian"), "curl", "7.88.1-10"), "pkg:deb/debian/curl@7.88.1-10");
        assert_eq!(build_purl("rpm", Some("fedora"), "bash", "5.2.15-3.fc39"), "pkg:rpm/fedora/bash@5.2.15-3.fc39");
        // namespace-less deb/rpm stays a valid purl for the matchers
        assert_eq!(build_purl("deb", None, "curl", "7.88.1-10"), "pkg:deb/curl@7.88.1-10");
    }

    #[test]
    fn pypi_names_are_normalised_in_purls() {
        assert_eq!(pypi_purl_name("python_Dateutil"), "python-dateutil");
        assert_eq!(pypi_purl_name("Jinja2"), "jinja2");
        assert_eq!(pypi_purl_name("typing...extensions"), "typing-extensions");
    }

    // --- Info.plist parsing ---------------------------------------------------

    const PLIST_SHORT_VERSION: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome &amp; Tools</string>
    <key>CFBundleShortVersionString</key>
    <string>126.0.6478.127</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
</dict>
</plist>"#;

    /// Some apps only ship CFBundleVersion (build number), not the short version.
    const PLIST_BUNDLE_VERSION_ONLY: &str = r#"<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>org.someapp.tools</string>
    <key>CFBundleVersion</key>
    <string>1160</string>
</dict>
</plist>"#;

    #[test]
    fn info_plist_parses_name_and_short_version() {
        let (name, version) = app_from_plist(PLIST_SHORT_VERSION, Path::new("/Applications/Google Chrome.app")).unwrap();
        assert_eq!(name, "Google Chrome & Tools");
        assert_eq!(version, "126.0.6478.127");
    }

    #[test]
    fn info_plist_falls_back_to_identifier_then_bundle_name() {
        // no CFBundleName → the bundle identifier is the next-best name
        let (name, version) = app_from_plist(PLIST_BUNDLE_VERSION_ONLY, Path::new("/Applications/SomeApp.app")).unwrap();
        assert_eq!(version, "1160");
        assert_eq!(name, "org.someapp.tools");
        // no name and no identifier at all → bundle file stem
        let bare = r#"<plist version="1.0"><dict><key>CFBundleVersion</key><string>1160</string></dict></plist>"#;
        let (name2, version2) = app_from_plist(bare, Path::new("/Applications/Fallback.app")).unwrap();
        assert_eq!(name2, "Fallback");
        assert_eq!(version2, "1160");
    }

    #[test]
    fn info_plist_without_version_is_skipped() {
        let xml = "<plist><dict><key>CFBundleName</key><string>NoVersion</string></dict></plist>";
        assert!(app_from_plist(xml, Path::new("/Applications/NoVersion.app")).is_none());
    }

    #[test]
    fn plist_parser_does_not_cross_keys_and_unescapes() {
        // the searched key exists but is followed by another key before a string
        let xml = "<dict><key>CFBundleName</key><key>CFBundleVersion</key><string>1.0</string></dict>";
        assert_eq!(plist_string_value(xml, "CFBundleName"), None);
        // numeric entities are decoded
        assert_eq!(xml_unescape("A &#38; B &#x26; C &amp; D"), "A & B & C & D");
    }

    #[test]
    fn app_walker_skips_binary_plists_and_counts_honestly() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("Good.app").join("Contents");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::write(good.join("Info.plist"), PLIST_SHORT_VERSION).unwrap();
        let binary = dir.path().join("Binary.app").join("Contents");
        std::fs::create_dir_all(&binary).unwrap();
        std::fs::write(binary.join("Info.plist"), b"bplist00\0\0\0binary-goes-here").unwrap();
        let noversion = dir.path().join("NoVer.app").join("Contents");
        std::fs::create_dir_all(&noversion).unwrap();
        std::fs::write(noversion.join("Info.plist"), "<plist><dict></dict></plist>").unwrap();
        let out = collect_apps_in(&[dir.path().to_path_buf()]);
        assert_eq!(out.scanned, 3);
        assert_eq!(out.components.len(), 1);
        assert_eq!(out.components[0].purl, "pkg:generic/app/Google%20Chrome%20%26%20Tools@126.0.6478.127");
        assert_eq!(out.binary_plists, 1);
        assert_eq!(out.without_version, 1);
    }

    // --- brew -----------------------------------------------------------------

    #[test]
    fn brew_json_parses_formulae_and_casks() {
        let v: Value = serde_json::from_str(
            r#"{
              "formulae": [
                {"name":"wget","versions":{"stable":"1.21.2","bottle":true}},
                {"name":"head-only","versions":{"stable":null}},
                {"name":"wget","versions":{"stable":"1.21.2"}}
              ],
              "casks": [
                {"token":"google-chrome","name":["Google Chrome"],"version":"126.0.6478.127"},
                {"token":"iterm2","name":["iTerm2"],"version":"3.4.23"}
              ]
            }"#,
        )
        .unwrap();
        let comps = parse_brew_json(&v);
        // duplicate (wget 1.21.2 twice) is kept here; dedupe happens in components()
        assert_eq!(comps.len(), 4);
        let wget = comps.iter().find(|c| c.name == "wget").unwrap();
        assert_eq!(wget.purl, "pkg:generic/brew/wget@1.21.2");
        assert_eq!(wget.cdx_type, "application");
        let chrome = comps.iter().find(|c| c.name == "google-chrome");
        assert!(chrome.is_some(), "casks must be collected by token");
    }

    /// Homebrew ≥7 (`brew list --json --versions`) shapes versions as arrays.
    #[test]
    fn brew_json_homebrew_7_array_versions_parse() {
        let v: Value = serde_json::from_str(
            r#"{
              "formulae": [
                {"name":"abseil","versions":["20260817.0"],"linked_version":"20260817.0","optlinked_version":"20260817.0","pinned_version":null},
                {"name":"multi","versions":["2.1.0","1.9.0"]}
              ],
              "casks": [
                {"token":"blender","versions":["5.3.0"],"pinned_version":null}
              ]
            }"#,
        )
        .unwrap();
        let comps = parse_brew_json(&v);
        assert_eq!(comps.len(), 3);
        assert_eq!(comps.iter().find(|c| c.name == "abseil").unwrap().purl, "pkg:generic/brew/abseil@20260817.0");
        // first array entry wins (newest installed)
        assert_eq!(comps.iter().find(|c| c.name == "multi").unwrap().version, "2.1.0");
        assert_eq!(comps.iter().find(|c| c.name == "blender").unwrap().purl, "pkg:generic/brew/blender@5.3.0");
    }

    #[test]
    fn inventory_dedupes_by_name_version_purl() {
        let inv = CollectedInventory {
            hostname: "h".into(),
            os: "macOS".into(),
            sources: vec![
                collected(
                    "homebrew",
                    "test".into(),
                    vec![
                        MachineComponent::new("wget", "1.21.2", "pkg:generic/brew/wget@1.21.2", "application", "homebrew"),
                        MachineComponent::new("wget", "1.21.2", "pkg:generic/brew/wget@1.21.2", "application", "homebrew"),
                    ],
                ),
                collected("npm global", "test".into(), vec![MachineComponent::new("wget", "1.21.2", "pkg:npm/wget@1.21.2", "library", "npm global")]),
            ],
        };
        let comps = inv.components();
        assert_eq!(comps.len(), 2, "same name+version but different purl stay; exact duplicates collapse");
        assert_eq!(comps[0].purl, "pkg:generic/brew/wget@1.21.2");
        assert_eq!(comps[1].purl, "pkg:npm/wget@1.21.2");
    }

    // --- npm / pip / gem / cargo ----------------------------------------------

    #[test]
    fn npm_ls_json_parses_nested_dependencies_and_scopes() {
        let v: Value = serde_json::from_str(
            r#"{
              "name": "global",
              "dependencies": {
                "minimist": {"version": "1.2.0"},
                "@vue/cli": {"version": "v5.0.8"},
                "broken": {}
              }
            }"#,
        )
        .unwrap();
        let comps = parse_npm_ls(&v);
        assert_eq!(comps.len(), 2);
        let mini = comps.iter().find(|c| c.name == "minimist").unwrap();
        assert_eq!(mini.purl, "pkg:npm/minimist@1.2.0");
        let vue = comps.iter().find(|c| c.name == "@vue/cli").unwrap();
        assert_eq!(vue.purl, "pkg:npm/%40vue/cli@5.0.8");
        assert_eq!(vue.version, "5.0.8");
        assert_eq!(vue.cdx_type, "library");
    }

    #[test]
    fn pip_json_parses_and_normalises_purl_names() {
        let v: Value = serde_json::from_str(
            r#"[
              {"name":"python-dateutil","version":"2.8.2"},
              {"name":"Jinja2","version":"3.1.2"},
              {"name":"typing_extensions","version":"4.9.0"},
              {"name":"no-version"}
            ]"#,
        )
        .unwrap();
        let comps = parse_pip_list(&v);
        assert_eq!(comps.len(), 3);
        let te = comps.iter().find(|c| c.name == "typing_extensions").unwrap();
        assert_eq!(te.purl, "pkg:pypi/typing-extensions@4.9.0");
        let j = comps.iter().find(|c| c.name == "Jinja2").unwrap();
        assert_eq!(j.purl, "pkg:pypi/jinja2@3.1.2");
    }

    #[test]
    fn gem_list_parses_multiple_and_default_versions() {
        let out = "*** LOCAL GEMS ***\n\nbigdecimal (default: 3.1.3)\nnokogiri (1.16.0 arm64-darwin, 1.15.4)\nrake (13.0.6)\nplain header line\n";
        let comps = parse_gem_list(out);
        let names: Vec<&str> = comps.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"bigdecimal"));
        assert!(names.contains(&"rake"));
        // both installed versions of nokogiri are honest inventory
        // (parse order follows the tool output: newest first)
        let noko: Vec<&MachineComponent> = comps.iter().filter(|c| c.name == "nokogiri").collect();
        assert_eq!(noko.len(), 2);
        assert_eq!(noko[0].purl, "pkg:gem/nokogiri@1.16.0");
        assert_eq!(noko[1].purl, "pkg:gem/nokogiri@1.15.4");
        let bd = comps.iter().find(|c| c.name == "bigdecimal").unwrap();
        assert_eq!(bd.version, "3.1.3");
    }

    #[test]
    fn cargo_install_list_parses_crate_lines_and_skips_bins() {
        let out = "fd-find v9.0.0:\n    fd\nripgrep v13.0.0:\n    rg\neza v0.18.0 :\n";
        let comps = parse_cargo_list(out);
        assert_eq!(comps.len(), 3);
        let rg = comps.iter().find(|c| c.name == "ripgrep").unwrap();
        assert_eq!(rg.purl, "pkg:cargo/ripgrep@13.0.0");
        assert_eq!(comps.iter().find(|c| c.name == "fd-find").unwrap().version, "9.0.0");
        assert_eq!(comps.iter().find(|c| c.name == "eza").unwrap().version, "0.18.0");
    }

    // --- dpkg / rpm -------------------------------------------------------------

    #[test]
    fn dpkg_output_parses_and_uses_distro_namespace() {
        // `+` in a dpkg version is purl-percent-encoded (%2B); the encoded form
        // is what the SBOM carries and what the engines echo back, so exact
        // purl matching in the correlator stays intact.
        let out = "curl\t7.88.1-10+deb12u1\nlibc6\t2.36-9+deb12u3\nbroken-line-no-tab\n";
        let comps = parse_dpkg(out, Some("debian"));
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].purl, "pkg:deb/debian/curl@7.88.1-10%2Bdeb12u1");
        assert_eq!(comps[0].cdx_type, "application");
        assert_eq!(comps[1].purl, "pkg:deb/debian/libc6@2.36-9%2Bdeb12u3");
        // without os-release the purl keeps the deb type only
        let nodistro = parse_dpkg("curl\t7.88.1-10\n", None);
        assert_eq!(nodistro[0].purl, "pkg:deb/curl@7.88.1-10");
    }

    #[test]
    fn rpm_output_parses_with_release() {
        let out = "bash\t5.2.15-3.fc39\nkernel\t6.5.6-300.fc39\nodd\t-\n";
        let comps = parse_rpm(out, Some("fedora"));
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].purl, "pkg:rpm/fedora/bash@5.2.15-3.fc39");
    }

    // --- winget / registry (fixtures; Windows itself is NOT verifiable here) -----

    #[test]
    fn winget_export_json_parses_packages_with_versions() {
        let v: Value = serde_json::from_str(
            r#"{
              "$schema": "https://aka.ms/winget-packages.schema.2.0.json",
              "Sources": [
                {"SourceId": "winget", "Packages": [
                  {"PackageIdentifier": "Git.Git", "Version": "2.45.1.0"},
                  {"PackageIdentifier": "NoVersion.App"},
                  {"PackageIdentifier": "Mozilla.Firefox", "Version": "126.0"}
                ]}
              ]
            }"#,
        )
        .unwrap();
        let comps = parse_winget_export(&v);
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].purl, "pkg:generic/app/Git.Git@2.45.1.0");
        assert_eq!(comps[1].name, "Mozilla.Firefox");
    }

    #[test]
    fn reg_query_output_pairs_displayname_and_version() {
        let names = parse_reg_query(
            "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{26A24AE4}\n    DisplayName    REG_SZ    Java 8 Update 281\n    Whatever    REG_DWORD    0x1\n\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Git_is1\n    DisplayName    REG_SZ    Git 2.45.1\n",
        );
        let versions = parse_reg_query(
            "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{26A24AE4}\n    DisplayVersion    REG_SZ    8.0.2810\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Git_is1\n    DisplayVersion    REG_SZ    2.45.1\n",
        );
        assert_eq!(names.len(), 2);
        assert_eq!(names[0].1, "Java 8 Update 281");
        // pair them by subkey
        let mut map: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
        for (sub, n) in names {
            map.insert(sub, (n, None));
        }
        for (sub, v) in versions {
            if let Some(e) = map.get_mut(&sub) {
                e.1 = Some(v);
            }
        }
        let java = map.values().find(|(n, _)| n.contains("Java")).unwrap();
        assert_eq!(java.1.as_deref(), Some("8.0.2810"));
    }

    // --- CycloneDX synthesis + existing parser -----------------------------------

    fn fixture_inventory() -> CollectedInventory {
        CollectedInventory {
            hostname: "test-host".into(),
            os: "macOS".into(),
            sources: vec![
                collected(
                    "npm global",
                    "fixture".into(),
                    vec![
                        MachineComponent::new("minimist", "1.2.0", "pkg:npm/minimist@1.2.0", "library", "npm global"),
                        MachineComponent::new("@vue/cli", "5.0.8", "pkg:npm/%40vue/cli@5.0.8", "library", "npm global"),
                    ],
                ),
                collected(
                    "homebrew",
                    "fixture".into(),
                    vec![MachineComponent::new("wget", "1.21.2", "pkg:generic/brew/wget@1.21.2", "application", "homebrew")],
                ),
                collected(
                    "pip (python)",
                    "fixture".into(),
                    vec![MachineComponent::new("typing_extensions", "4.9.0", "pkg:pypi/typing-extensions@4.9.0", "library", "pip (python)")],
                ),
                skipped("ruby gems", "gem not found (fixture)".to_string()),
            ],
        }
    }

    #[test]
    fn to_cyclonedx_produces_valid_cyclonedx_1_5() {
        let text = to_cyclonedx(&fixture_inventory(), "test-host");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], "1.5");
        assert!(v["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
        assert_eq!(v["version"], 1);
        let meta = &v["metadata"]["component"];
        assert_eq!(meta["type"], "device");
        assert_eq!(meta["name"], "This computer — test-host");
        assert_eq!(meta["bom-ref"], "machine:test-host");
        let comps = v["components"].as_array().unwrap();
        assert_eq!(comps.len(), 4, "three sources × one fixture component each");
        let mini = comps.iter().find(|c| c["name"] == "minimist").unwrap();
        assert_eq!(mini["purl"], "pkg:npm/minimist@1.2.0");
        assert_eq!(mini["type"], "library");
        assert_eq!(mini["version"], "1.2.0");
        let wget = comps.iter().find(|c| c["name"] == "wget").unwrap();
        assert_eq!(wget["type"], "application");
        assert_eq!(wget["purl"], "pkg:generic/brew/wget@1.21.2");
    }

    /// The contract: the synthesised SBOM must import cleanly through the
    /// existing parser — same one used for every imported SBOM.
    #[test]
    fn synthesised_sbom_passes_the_existing_sbom_parser() {
        let text = to_cyclonedx(&fixture_inventory(), "test-host");
        let parsed = crate::scanners::sbom::parse_sbom(&text, "proj-1").unwrap();
        assert_eq!(parsed.components.len(), 4);
        let mini = parsed.components.iter().find(|c| c.name == "minimist").unwrap();
        assert_eq!(mini.purl.as_deref(), Some("pkg:npm/minimist@1.2.0"));
        assert_eq!(mini.ecosystem, "npm");
        assert_eq!(mini.version.as_deref(), Some("1.2.0"));
        let wget = parsed.components.iter().find(|c| c.name == "wget").unwrap();
        assert_eq!(wget.ecosystem, "generic");
        let te = parsed.components.iter().find(|c| c.name == "typing_extensions").unwrap();
        assert_eq!(te.ecosystem, "pypi");
        // application + scoped libraries are top-level installs → direct
        assert!(mini.direct);
        assert!(wget.direct);
    }

    #[test]
    fn summary_reports_ok_and_skipped_sources_honestly() {
        let inv = fixture_inventory();
        let s = inv.summary();
        assert!(s.contains("3 sources ok"), "got: {s}");
        assert!(s.contains("skipped: ruby gems (gem not found (fixture))"), "got: {s}");
        assert!(s.contains("4 components"), "got: {s}");
    }

    // --- END-TO-END: machine SBOM → existing pipeline → finding -------------------

    /// The proof that the generated purls really match. A machine SBOM with
    /// minimist 1.2.0 (known vulnerable, CVE-2020-7598 affects < 1.2.3) goes
    /// through `run_scan` (imported-SBOM path) into the existing parser and
    /// inventory; then BOTH existing correlation paths must link a finding to
    /// the minimist component:
    /// 1. the own trace-engine against the seeded CVE store (the path
    ///    run_scan takes on machines with no scanner binary installed),
    /// 2. `correlate_with_identities` by purl, exactly as grype/OSV-Scanner
    ///    findings arrive (purl taken from the SBOM the tools echo back).
    /// Both are deterministic; no network, no scanner database.
    #[tokio::test]
    async fn machine_sbom_produces_finding_through_existing_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(&dir.path().join("t.db")).unwrap();
        db.set_setting("engines", &json!({"syft": false, "osv": false, "grype": false, "trivy": false})).unwrap();
        let ts = crate::db::now();

        // inventory with the known-vulnerable npm package
        let mut inv = fixture_inventory();
        inv.sources.retain(|s| s.source == "npm global"); // keep it focused
        let text = to_cyclonedx(&inv, "test-host");
        let sbom = dir.path().join("machine.cdx.json");
        std::fs::write(&sbom, &text).unwrap();

        // seed the local CVE/OSV store the same way the OSV/NVD sync does
        crate::cve::upsert_cve(
            &db,
            &crate::models::Cve {
                id: "CVE-2020-7598".into(),
                title: Some("minimist prototype pollution".into()),
                severity: "high".into(),
                cvss31_score: Some(7.5),
                affected_products: vec![crate::models::AffectedProduct {
                    vendor: "minimist".into(),
                    product: "minimist".into(),
                    versions: "< 1.2.3".into(),
                    cpe: None,
                    ecosystem: Some("npm".into()),
                }],
                fix_versions: vec!["1.2.3".into()],
                local_match: true,
                created_at: ts.clone(),
                updated_at: ts,
                ..Default::default()
            },
        )
        .unwrap();

        let p = crate::projects::create_project(
            &db,
            &crate::projects::NewProject {
                name: "machine-e2e".into(),
                source_type: "sbom".into(),
                local_path: Some(sbom.to_string_lossy().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let run = crate::scan::run_scan(&db, &p.id, &crate::scan::ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        assert_eq!(run.components, 2, "the machine SBOM must import through the existing parser");

        // (1) own matching engine — deterministic on every machine. run_scan
        // already runs trace_engine_matches + reconcile_findings internally
        // when no scanner binaries are installed (CI has none); with scanners
        // installed it skips the fallback. Reset its findings either way so
        // the manual pipeline below always starts from a clean slate.
        {
            let c = db.lock();
            c.execute(
                "DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE project_id = ?1)",
                rusqlite::params![p.id],
            )
            .unwrap();
            c.execute("DELETE FROM findings WHERE project_id = ?1", rusqlite::params![p.id]).unwrap();
        }
        let comps: Vec<crate::models::Component> = {
            let c = db.lock();
            let sql = format!("{} WHERE c.project_id = ?1", crate::projects::COMPONENT_SELECT);
            let rows: rusqlite::Result<Vec<crate::models::Component>> = c.prepare(&sql).unwrap().query_map(rusqlite::params![p.id], crate::projects::component_from_row).unwrap().collect();
            rows.unwrap()
        };
        let correlated = crate::scan::trace_engine_matches(&db, &p.id, &comps).unwrap();
        assert_eq!(correlated.len(), 1, "trace-engine must match minimist 1.2.0 against CVE-2020-7598");
        assert_eq!(correlated[0].component_id, comps.iter().find(|c| c.name == "minimist").unwrap().id);
        let stats = crate::scan::reconcile_findings(&db, &p.id, &run.id, &correlated).unwrap();
        assert!(stats.new >= 1, "the correlated match must become a recorded finding");

        // (2) grype-shaped purl correlation: the purl below is exactly what the
        // tools echo back from our SBOM (grype artifact.purl / OSV package.purl).
        let raw = crate::scanners::RawFinding {
            engine: crate::scanners::ENGINE_GRYPE.into(),
            vuln_id: "CVE-2020-7598".into(),
            cve_id: Some("CVE-2020-7598".into()),
            severity: "high".into(),
            fix_state: Some("fixed".into()),
            fixed_versions: vec!["1.2.3".into()],
            ..Default::default()
        };
        let items = vec![(Some("pkg:npm/minimist@1.2.0".to_string()), "minimist".to_string(), Some("1.2.0".to_string()), "npm".to_string(), raw)];
        let by_purl = crate::scan::correlate_with_identities(&db, &p.id, &items, false).unwrap();
        assert_eq!(by_purl.len(), 1, "a grype-style purl match must land on the recorded minimist component");
        assert_eq!(by_purl[0].component_id, comps.iter().find(|c| c.name == "minimist").unwrap().id);

        // the finding is in the DB, attached to the minimist component and purl
        let c = db.lock();
        let row: (String, String, Option<String>) = c
            .query_row(
                "SELECT f.vuln_id, c.name, c.purl FROM findings f JOIN components c ON c.id = f.component_id WHERE f.project_id = ?1 AND c.name = 'minimist'",
                rusqlite::params![p.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(row.0, "CVE-2020-7598");
        assert_eq!(row.2.as_deref(), Some("pkg:npm/minimist@1.2.0"), "the finding must match through the generated purl");
    }

    // --- live collection (real tools on this machine, bounded by timeouts) ---------

    /// Collect from the actual machine: never fails, output parses through the
    /// existing SBOM parser, and every component carries a valid purl.
    /// Slow-ish (spawns npm/pip/gem/cargo/brew with a 30 s cap each).
    #[tokio::test]
    async fn live_collect_never_fails_and_synthesises_parseable_sbom() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(&dir.path().join("t.db")).unwrap();
        let inv = collect(&db).await.unwrap();
        assert!(!inv.hostname.is_empty());
        assert!(!inv.os.is_empty());
        assert!(!inv.sources.is_empty(), "platform + language collectors must always be attempted");
        let text = to_cyclonedx(&inv, &inv.hostname);
        let parsed = crate::scanners::sbom::parse_sbom(&text, "proj-live").unwrap();
        for c in parsed.components.iter() {
            assert!(c.purl.as_deref().unwrap_or("").starts_with("pkg:"), "component {} must carry a purl", c.name);
            assert!(c.version.is_some(), "component {} must carry a version", c.name);
        }
        assert_eq!(parsed.components.len(), inv.total_components());
    }
}
