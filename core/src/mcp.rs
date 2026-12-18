//! Minimal Model Context Protocol (MCP) server over stdio — lets any MCP-capable
//! AI assistant (Claude Desktop, MCP clients, IDEs) read the local EPHEMORA TRACE
//! database directly. Read-only: the tools can list projects, list and inspect
//! findings and search stored advisories. Nothing here scans, fetches or writes.
//!
//! Start with `trace mcp` (add `--db <path>` for a non-default database).
//! Wire format: newline-delimited JSON-RPC 2.0 on stdin/stdout, exactly one
//! response line per request line; notifications (no `id`) get no response.
//! No external MCP SDK — the four methods that matter (`initialize`,
//! `tools/list`, `tools/call`, `ping`) are hand-rolled and unit-tested.
//!
//! Privacy: the server only ever reads the local database file it was opened
//! with. No network, no telemetry, no configuration changes from the AI side.

use crate::db::Db;
use crate::findings::FindingQuery;
use serde_json::{json, Value};
use std::io::BufRead;

/// Protocol version reported to clients that do not send one.
const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

// ── tool registry ────────────────────────────────────────────────────────────

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_projects",
            "description": "List every project in the local EPHEMORA TRACE database with component counts, open findings per severity and the last scan. Call this first to get project ids.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_findings",
            "description": "List vulnerability findings, sorted by severity (critical first). Optional filters: project (id or exact name), severity (critical|high|medium|low), status (open|in_progress|resolved|verified, default 'open'), kev (boolean, only actively exploited), q (text search in CVE id / component / title), limit (default 50, max 200).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "project id or exact project name" },
                    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low"] },
                    "status": { "type": "string", "description": "open | in_progress | resolved | verified (default open)" },
                    "kev": { "type": "boolean", "description": "only findings on CISA KEV (actively exploited)" },
                    "q": { "type": "string", "description": "text search" },
                    "limit": { "type": "integer", "description": "max results, default 50, max 200" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_finding",
            "description": "Full detail for one finding by id (as returned by list_findings): component and version, CVSS/EPSS/KEV, fix versions, workaround, verification state and history-relevant fields.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string", "description": "finding id" } },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        {
            "name": "search_advisories",
            "description": "Search the locally stored vulnerability advisories (CVE/OSV/GHSA records already synced by EPHEMORA TRACE) by id or free text. Returns id, title, severity, CVSS, EPSS, KEV flag and a summary excerpt. This searches stored data only — it does not query the network.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "q": { "type": "string", "description": "search text or advisory id" },
                    "limit": { "type": "integer", "description": "max results, default 10, max 50" }
                },
                "required": ["q"],
                "additionalProperties": false
            }
        }
    ])
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

// ── tool implementations (pure Db reads) ─────────────────────────────────────

fn tool_list_projects(db: &Db) -> Result<Value, String> {
    let projects = crate::projects::list_projects(db).map_err(|e| e.to_string())?;
    Ok(json!(projects.iter().map(|p| json!({
        "id": p.id,
        "name": p.name,
        "source_type": p.source_type,
        "components": p.components,
        "open_findings": p.open_findings,
        "critical": p.critical_findings,
        "high": p.high_findings,
        "outdated_components": p.outdated_components,
        "last_scan_at": p.last_scan_at,
        "last_scan_status": p.last_scan_status,
    })).collect::<Vec<_>>()))
}

fn tool_list_findings(db: &Db, args: &Value) -> Result<Value, String> {
    let get_s = |k: &str| args.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let status = get_s("status").unwrap_or_else(|| "open".into());
    let q = FindingQuery {
        project_id: None,
        component_id: None,
        status: Some(status),
        severity: get_s("severity"),
        engine: None,
        q: get_s("q"),
        kev: args.get("kev").and_then(Value::as_bool),
        task_id: None,
        unassigned: None,
    };
    let mut rows = crate::findings::list_findings(db, &q).map_err(|e| e.to_string())?;
    // Optional project filter by id OR exact name (ids are opaque for an AI).
    if let Some(proj) = get_s("project") {
        let matches_id = rows.iter().find(|f| f.project_id == proj).is_some();
        let name_hit: Option<String> = crate::projects::list_projects(db).ok()
            .and_then(|ps| ps.iter().find(|p| p.name == proj).map(|p| p.id.clone()));
        let pid = if matches_id { Some(proj.clone()) } else { name_hit };
        if let Some(pid) = pid {
            rows.retain(|f| f.project_id == pid);
        } else {
            rows.clear();
        }
    }
    rows.sort_by(|a, b| {
        sev_rank(&a.severity).cmp(&sev_rank(&b.severity))
            .then(b.kev.cmp(&a.kev))
            .then(b.epss.unwrap_or(0.0).total_cmp(&a.epss.unwrap_or(0.0)))
            .then(b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0)))
    });
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50).clamp(1, 200) as usize;
    Ok(json!(rows.iter().take(limit).map(|f| json!({
        "id": f.id,
        "vuln_id": f.vuln_id,
        "cve": f.cve_id,
        "title": f.cve_title,
        "severity": f.severity,
        "score": f.score,
        "epss": f.epss,
        "kev": f.kev,
        "status": f.status,
        "component": f.component_name,
        "version": f.component_version,
        "latest_version": f.component_latest,
        "ecosystem": f.ecosystem,
        "fixed_in": f.fix_versions,
        "fix_state": f.fix_state,
        "project": f.project_name,
        "engine": f.engine,
    })).collect::<Vec<_>>()))
}

fn tool_get_finding(db: &Db, args: &Value) -> Result<Value, String> {
    let id = args.get("id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        .ok_or_else(|| "missing required argument: id".to_string())?;
    let f = crate::findings::get_finding(db, id).map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no finding with id {id}"))?;
    Ok(json!({
        "id": f.id,
        "vuln_id": f.vuln_id,
        "cve": f.cve_id,
        "title": f.cve_title,
        "summary": f.cve_summary,
        "severity": f.severity,
        "score": f.score,
        "epss": f.epss,
        "kev": f.kev,
        "priority": f.priority,
        "status": f.status,
        "verified_at": f.verified_at,
        "component": f.component_name,
        "version": f.component_version,
        "latest_version": f.component_latest,
        "ecosystem": f.ecosystem,
        "fixed_in": f.fix_versions,
        "fix_state": f.fix_state,
        "workaround": f.workaround,
        "matched_rule": f.matched_rule,
        "engine": f.engine,
        "project": f.project_name,
        "notes": f.notes,
        "first_seen": f.first_seen,
        "last_seen": f.last_seen,
    }))
}

fn tool_search_advisories(db: &Db, args: &Value) -> Result<Value, String> {
    let q = args.get("q").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        .ok_or_else(|| "missing required argument: q".to_string())?;
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(10).clamp(1, 50) as i64;
    let cves = crate::cve::search_cves(db, q, limit).map_err(|e| e.to_string())?;
    Ok(json!(cves.iter().map(|c| json!({
        "id": c.id,
        "title": c.title,
        "severity": c.severity,
        "cvss31_score": c.cvss31_score,
        "epss": c.epss_score,
        "kev": c.kev,
        "published": c.published,
        "summary": c.summary.as_deref().map(|s| s.chars().take(400).collect::<String>()),
    })).collect::<Vec<_>>()))
}

// ── JSON-RPC handling ────────────────────────────────────────────────────────

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_result(id: Value, text: String, is_error: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": is_error }
    })
}

/// Handle one incoming JSON-RPC message. Returns the response to write back, or
/// `None` for notifications (no `id`) and for unparseable junk — callers decide
/// whether to log those.
pub fn handle_message(db: &Db, msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    // A message without an id is a notification: never answer it.
    let id = match id {
        Some(Value::Null) | None => return None,
        Some(id) => id,
    };
    match method {
        "initialize" => {
            let requested = msg.pointer("/params/protocolVersion").and_then(Value::as_str).unwrap_or("");
            let version = if requested.is_empty() { DEFAULT_PROTOCOL_VERSION } else { requested };
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "trace", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "EPHEMORA TRACE — local vulnerability intelligence. Read-only access to the user's local database: projects, findings, stored advisories. Start with list_projects; findings are sorted critical-first. All data stays on this machine."
                }
            }))
        }
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tool_definitions() } })),
        "tools/call" => {
            let name = msg.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
            let args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
            let outcome = match name {
                "list_projects" => tool_list_projects(db),
                "list_findings" => tool_list_findings(db, &args),
                "get_finding" => tool_get_finding(db, &args),
                "search_advisories" => tool_search_advisories(db, &args),
                other => Err(format!("unknown tool: {other}")),
            };
            Some(match outcome {
                Ok(v) => tool_result(id, serde_json::to_string_pretty(&v).unwrap_or_else(|_| "[]".into()), false),
                Err(e) => tool_result(id, format!("ERROR: {e}"), true),
            })
        }
        "shutdown" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "" => Some(rpc_error(id, -32600, "invalid request: missing method")),
        _ => Some(rpc_error(id, -32601, &format!("method not found: {method}"))),
    }
}

/// Serve MCP over stdio until stdin closes. One JSON object per line.
pub fn run_stdio(db: Db) -> anyhow::Result<()> {
    run_reader_writer(&db, std::io::stdin().lock(), std::io::stdout())
}

/// The actual line loop, split out so tests can feed pipes/cursors.
fn run_reader_writer<R: BufRead, W: std::io::Write>(db: &Db, input: R, mut out: W) -> anyhow::Result<()> {
    for line in input.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Result<Value, _> = serde_json::from_str(trimmed);
        let response = match parsed {
            Ok(msg) => handle_message(db, &msg),
            Err(e) => Some(rpc_error(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(resp) = response {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Component, Cve};

    fn seeded_db() -> Db {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        let p = crate::projects::create_project(&db, &crate::projects::NewProject {
            name: "MCP Demo Project".into(),
            source_type: "local".into(),
            source_uri: None,
            local_path: None,
            description: None,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
        let comp_id = crate::db::new_id();
        let comps = vec![Component {
            id: comp_id.clone(),
            project_id: p.id.clone(),
            name: "left-pad".into(),
            version: Some("1.3.0".into()),
            ecosystem: "npm".into(),
            latest_version: Some("1.3.17".into()),
            ..Default::default()
        }];
        crate::projects::store_inventory(&db, &p.id, None, &comps, &[], Some("test")).unwrap();
        crate::cve::upsert_cve(
            &db,
            &Cve {
                id: "CVE-2026-31337".into(),
                title: Some("MCP test vulnerability".into()),
                summary: Some("Seeded for the MCP tool tests.".into()),
                severity: "high".into(),
                cvss31_score: Some(8.1),
                epss_score: Some(0.31),
                kev: true,
                fix_versions: vec!["1.3.17".into()],
                created_at: ts.clone(),
                updated_at: ts.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, score, epss, kev, status, fix_versions, fix_state, matched_rule, first_seen, last_seen, status_changed_at)
                 VALUES (?1, ?2, ?3, 'GHSA-mcp-test-1', 'CVE-2026-31337', 'osv', 'high', 8.1, 0.31, 1, 'open', '[\"1.3.17\"]', 'fixed', 'ecosystem:npm', ?4, ?4, ?4)",
                rusqlite::params![crate::db::new_id(), p.id, comp_id, ts],
            )
            .unwrap();
        }
        db
    }

    fn call(db: &Db, name: &str, args: Value) -> (bool, Value) {
        let msg = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": name, "arguments": args } });
        let resp = handle_message(db, &msg).expect("tools/call must answer");
        assert_eq!(resp["id"], 7);
        let is_err = resp["result"]["isError"].as_bool().unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap().to_string();
        let parsed: Value = if is_err { Value::Null } else { serde_json::from_str(&text).expect("tool payload must be JSON") };
        (is_err, parsed)
    }

    #[test]
    fn initialize_echoes_client_protocol_version() {
        let db = seeded_db();
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2024-11-05", "clientInfo": { "name": "test" } } });
        let resp = handle_message(&db, &msg).unwrap();
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05", "client's version must be echoed");
        assert_eq!(resp["result"]["serverInfo"]["name"], "trace");
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        // No requested version → default.
        let msg = json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" });
        let resp = handle_message(&db, &msg).unwrap();
        assert_eq!(resp["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
    }

    #[test]
    fn notifications_and_junk_get_no_response() {
        let db = seeded_db();
        assert!(handle_message(&db, &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).is_none());
        assert!(handle_message(&db, &json!({ "jsonrpc": "2.0", "method": "initialize" })).is_none(), "request without id is a notification");
    }

    #[test]
    fn tools_list_contains_the_four_tools() {
        let db = seeded_db();
        let msg = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
        let resp = handle_message(&db, &msg).unwrap();
        let tools = resp["result"]["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names, vec!["list_projects", "list_findings", "get_finding", "search_advisories"]);
        for t in tools {
            assert!(t["inputSchema"].is_object(), "every tool needs an inputSchema: {t}");
            assert!(t["description"].as_str().unwrap_or("").len() > 20);
        }
    }

    #[test]
    fn list_projects_reports_seeded_project() {
        let db = seeded_db();
        let (is_err, v) = call(&db, "list_projects", json!({}));
        assert!(!is_err);
        let arr = v.as_array().expect("array of projects");
        assert_eq!(arr.len(), 1);
        let p = &arr[0];
        assert_eq!(p["name"], "MCP Demo Project");
        assert_eq!(p["source_type"], "local");
        assert_eq!(p["components"], 1);
        assert_eq!(p["open_findings"], 1);
        assert_eq!(p["high"], 1);
        assert!(p["id"].as_str().unwrap().len() > 5, "project id must be present for later calls");
    }

    #[test]
    fn list_findings_filters_sorts_and_resolves_project_by_name() {
        let db = seeded_db();
        let (is_err, v) = call(&db, "list_findings", json!({ "status": "open" }));
        assert!(!is_err);
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let f = &arr[0];
        assert_eq!(f["cve"], "CVE-2026-31337");
        assert_eq!(f["component"], "left-pad");
        assert_eq!(f["version"], "1.3.0");
        assert_eq!(f["fixed_in"], json!(["1.3.17"]));
        assert_eq!(f["kev"], true);
        assert_eq!(f["project"], "MCP Demo Project");
        // project filter by NAME must work too
        let (is_err, v) = call(&db, "list_findings", json!({ "project": "MCP Demo Project" }));
        assert!(!is_err);
        assert_eq!(v.as_array().unwrap().len(), 1);
        // severity + kev filters
        let (is_err, v) = call(&db, "list_findings", json!({ "severity": "critical" }));
        assert!(!is_err);
        assert_eq!(v.as_array().unwrap().len(), 0, "no critical findings seeded");
        let (is_err, v) = call(&db, "list_findings", json!({ "kev": true }));
        assert!(!is_err);
        assert_eq!(v.as_array().unwrap().len(), 1);
        // unknown project name → empty result, not an error
        let (is_err, v) = call(&db, "list_findings", json!({ "project": "does not exist" }));
        assert!(!is_err);
        assert_eq!(v.as_array().unwrap().len(), 0);
    }

    #[test]
    fn get_finding_returns_detail_and_unknown_id_errors() {
        let db = seeded_db();
        let (_, list) = call(&db, "list_findings", json!({}));
        let fid = list.as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        let (is_err, f) = call(&db, "get_finding", json!({ "id": fid }));
        assert!(!is_err);
        assert_eq!(f["id"], fid);
        assert_eq!(f["title"], "MCP test vulnerability");
        assert_eq!(f["matched_rule"], "ecosystem:npm");
        assert_eq!(f["summary"], "Seeded for the MCP tool tests.");
        let (is_err, _) = call(&db, "get_finding", json!({ "id": "nope" }));
        assert!(is_err, "unknown id must be a tool error");
        let (is_err, _) = call(&db, "get_finding", json!({}));
        assert!(is_err, "missing id must be a tool error");
    }

    #[test]
    fn search_advisories_finds_seeded_cve() {
        let db = seeded_db();
        let (is_err, v) = call(&db, "search_advisories", json!({ "q": "CVE-2026-31337" }));
        assert!(!is_err);
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], "CVE-2026-31337");
        assert_eq!(arr[0]["kev"], true);
        let (is_err, _) = call(&db, "search_advisories", json!({}));
        assert!(is_err, "missing q must be a tool error");
    }

    #[test]
    fn unknown_tool_and_unknown_method_are_errors() {
        let db = seeded_db();
        let (is_err, _) = call(&db, "delete_everything", json!({}));
        assert!(is_err, "unknown tool must return isError=true, never panic");
        let msg = json!({ "jsonrpc": "2.0", "id": 9, "method": "resources/list" });
        let resp = handle_message(&db, &msg).unwrap();
        assert_eq!(resp["error"]["code"], -32601);
        // Malformed request (no method)
        let msg = json!({ "jsonrpc": "2.0", "id": 10 });
        let resp = handle_message(&db, &msg).unwrap();
        assert_eq!(resp["error"]["code"], -32600);
    }

    #[test]
    fn run_loop_serves_one_line_one_response_and_survives_junk() {
        let db = seeded_db();
        let input = [
            "not json at all", // parse error → single -32700 response
            "",                // blank → skipped
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, // no answer
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        ]
        .join("\n");
        let mut out: Vec<u8> = Vec::new();
        run_reader_writer(&db, std::io::Cursor::new(input), &mut out).unwrap();
        let stdout = String::from_utf8(out).unwrap();
        let lines: Vec<Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 2, "parse error + tools/list; notification and blank line stay silent");
        assert_eq!(lines[0]["error"]["code"], -32700);
        assert!(lines[1]["result"]["tools"].is_array());
    }
}
