#!/usr/bin/env python3
"""End-to-end checks for the EPHEMORA TRACE HTTP API.

Portable port of the local verification script:
  - API root from EPHEMORA_API_URL (default http://127.0.0.1:47820; `/api` is appended)
  - session token from EPHEMORA_API_TOKEN (GitHub Actions helper: `X-Ephemora-Token` header,
    `?token=` for SSE)
  - no static proj.json: the project, finding and feed ids are discovered dynamically

Exit code is 1 when any check fails.
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = os.environ.get("EPHEMORA_API_URL", "http://127.0.0.1:47820").strip().rstrip("/")
if ROOT.endswith("/api"):
    ROOT = ROOT[:-4]
BASE = ROOT + "/api"
TOKEN = os.environ.get("EPHEMORA_API_TOKEN", "")


def req(method, path, body=None, raw=False, timeout=30, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    # Identify the non-browser client explicitly. Production rejects requests
    # that omit both browser metadata and a recognizable non-browser User-Agent.
    h = {"User-Agent": "trace/e2e"}
    if data:
        h["Content-Type"] = "application/json"
    if TOKEN:
        h["X-Ephemora-Token"] = TOKEN
    if headers:
        h.update(headers)
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            b = resp.read()
            return resp.status, (b if raw else json.loads(b.decode() or "null"))
    except urllib.error.HTTPError as e:
        b = e.read().decode(errors="replace")
        return e.code, {"error": b}
    except Exception as e:  # connection refused etc.
        return 0, {"error": str(e)}


def raw_status(path, headers=None):
    """Status code of a request with explicit headers (no implicit token).

    The explicit client identity keeps the origin gate's negative cases intact:
    missing/wrong tokens still reach token validation, while a hostile Origin
    still reaches the cross-origin rejection.
    """
    request_headers = {"User-Agent": "trace/e2e", **(headers or {})}
    r = urllib.request.Request(BASE + path, method="GET", headers=request_headers)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as e:
        e.read()
        return e.code
    except Exception:
        return 0


ok = 0
fail = []


def check(name, cond, extra=""):
    global ok
    if cond:
        ok += 1
        print(f"  ok  {name} {extra}")
    else:
        fail.append(name)
        print(f" FAIL {name} {extra}")


UNKNOWN_METADATA = {
    "unknown", "noassertion", "notspecified", "unspecified", "null", "none",
    "na", "n/a", "notavailable", "notreported",
}


def unknown_metadata(value):
    """Whether a string is a conservative-unknown sentinel, not a fact."""
    if not isinstance(value, str):
        return False
    normalized = "".join(
        c for c in value.strip().lower() if not c.isspace() and c not in "_-"
    )
    return normalized in UNKNOWN_METADATA


def structured_remediation_checks(findings, preferred_id=None):
    """Read-only checks for the detail contract and its local AI handoff.

    The fresh E2E fixture does not need an external scanner or a fabricated
    Apple inventory. Positive metadata values, when present in a real database,
    are checked for faithful handoff; absent values must remain null/empty.
    """
    if not findings:
        print("  note: no open findings; structured detail checks skipped")
        return

    selected = next(
        (f for f in findings if f.get("id") == preferred_id),
        findings[0],
    )
    fid = selected.get("id")
    if not fid:
        check("structured remediation detail", False, "finding has no id")
        return

    s, detail = req("GET", f"/findings/{fid}")
    finding = detail.get("finding") if isinstance(detail, dict) else None
    check(
        "structured remediation detail",
        s == 200 and isinstance(finding, dict) and finding.get("id") == fid,
        f"http={s}",
    )
    if s != 200 or not isinstance(finding, dict):
        return

    required = [
        "aliases", "affected_range", "affects_installed_version",
        "installed_satisfies_fix", "location", "owner", "managed_by",
        "upgrade_blocked", "remediation_constraint", "usage_signal",
        "corroborated_by", "published", "score_source", "cvss_vector",
        "cwes", "component_context",
    ]
    missing = [key for key in required if key not in finding]
    check("structured remediation fields present", not missing, str(missing))

    nullable_strings = [
        "affected_range", "location", "owner", "managed_by",
        "remediation_constraint", "usage_signal", "published", "score_source",
        "cvss_vector",
    ]
    check(
        "structured nullable string types",
        all(key in finding and (finding[key] is None or isinstance(finding[key], str)) for key in nullable_strings),
    )
    nullable_bools = ["affects_installed_version", "installed_satisfies_fix", "upgrade_blocked"]
    check(
        "structured nullable boolean types",
        all(key in finding and (finding[key] is None or isinstance(finding[key], bool)) for key in nullable_bools),
    )
    check(
        "structured list types",
        all(isinstance(finding.get(key), list) and all(isinstance(v, str) for v in finding[key]) for key in ["aliases", "corroborated_by", "cwes"]),
    )
    check(
        "legacy reachability is an optional nullable string",
        "reachability" not in finding or finding["reachability"] is None or isinstance(finding["reachability"], str),
    )

    affects = finding.get("affects_installed_version")
    satisfies = finding.get("installed_satisfies_fix")
    flags_valid = (
        affects is None and satisfies is None
    ) or (
        isinstance(affects, bool) and isinstance(satisfies, bool) and affects == (not satisfies)
    )
    check("version flags are complementary and nullable", flags_valid, f"affects={affects} satisfies={satisfies}")

    # A list row is not silently enriched with detail-only facts.
    detail_only = [
        "affected_range", "affects_installed_version", "installed_satisfies_fix",
        "location", "owner", "managed_by", "upgrade_blocked",
        "remediation_constraint", "usage_signal", "published", "score_source",
        "cvss_vector", "component_context",
    ]
    check(
        "list keeps detail-only values empty",
        all(selected.get(key) is None for key in detail_only),
        "list row must not pretend to be a detail response",
    )

    if selected.get("status") in ("open", "in_progress") and selected.get("fix_state") == "fixed":
        check(
            "open finding remains open with fix_state=fixed",
            finding.get("status") in ("open", "in_progress") and finding.get("fix_state") == "fixed",
            f"status={finding.get('status')} fix_state={finding.get('fix_state')}",
        )
    else:
        print("  note: selected finding does not exercise open + fix_state=fixed")

    metadata_keys = nullable_strings + ["upgrade_blocked"]
    check(
        "unknown metadata is not exposed as a fact",
        all(not unknown_metadata(finding.get(key)) for key in metadata_keys),
    )

    ctx = finding.get("component_context")
    check("component context is object or null", ctx is None or isinstance(ctx, dict))
    if isinstance(ctx, dict):
        ctx_required = [
            "component_id", "component_name", "installed_version",
            "sibling_open_findings", "consolidated_min_fix", "usage_signal",
            "reachability",
        ]
        check("component context fields present", all(key in ctx for key in ctx_required))
        check(
            "component context nullable string types",
            all(key in ctx and (ctx[key] is None or isinstance(ctx[key], str)) for key in ["installed_version", "consolidated_min_fix", "usage_signal", "reachability"]),
        )
        siblings = ctx.get("sibling_open_findings")
        siblings_valid = isinstance(siblings, list) and all(
            isinstance(sibling, dict)
            and sibling.get("id") != fid
            and sibling.get("status") in ("open", "in_progress")
            and isinstance(sibling.get("fix_versions"), list)
            for sibling in siblings
        )
        check("component context siblings are open and distinct", siblings_valid)
        check(
            "component context usage mirrors detail",
            ctx.get("usage_signal") == finding.get("usage_signal"),
            f"nested={ctx.get('usage_signal')} detail={finding.get('usage_signal')}",
        )
        check(
            "component context unknown signals stay null",
            all(not unknown_metadata(ctx.get(key)) for key in ["usage_signal", "reachability", "consolidated_min_fix"]),
        )

    s, pack_body = req("GET", f"/findings/{fid}/aipack")
    pack = pack_body.get("pack") if isinstance(pack_body, dict) else None
    check("AI pack is a local readable handoff", s == 200 and isinstance(pack, str) and bool(pack), f"http={s}")
    if not isinstance(pack, str):
        return
    pack_required = [
        "## Finding", "## Component", "## Vulnerability", "reachability: unknown",
        "Guardrails:", "do not execute commands",
    ]
    check("AI pack contains conservative read-only guardrails", all(part in pack for part in pack_required))

    handoff_ok = True
    for key in ["affected_range", "location", "owner", "managed_by", "remediation_constraint", "usage_signal", "score_source", "published", "cvss_vector"]:
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            handoff_ok = handoff_ok and f"- {key}: {value}" in pack
    if finding.get("aliases"):
        handoff_ok = handoff_ok and "- aliases:" in pack
    corroboration = finding.get("corroborated_by")
    if corroboration:
        valid_corroboration = isinstance(corroboration, list) and all(isinstance(v, str) for v in corroboration)
        handoff_ok = handoff_ok and valid_corroboration
        if valid_corroboration:
            expected_corroboration = ", ".join(corroboration)
            handoff_ok = handoff_ok and f"- corroborated_by: {expected_corroboration}" in pack
    if finding.get("cwes"):
        handoff_ok = handoff_ok and "- cwes:" in pack
    if isinstance(affects, bool) and isinstance(satisfies, bool):
        handoff_ok = handoff_ok and f"- affects_installed_version: {str(affects).lower()}" in pack
        handoff_ok = handoff_ok and f"- installed_satisfies_fix: {str(satisfies).lower()}" in pack
    if isinstance(ctx, dict):
        handoff_ok = handoff_ok and "## Component Context" in pack and "- sibling_open_findings:" in pack
        if ctx.get("consolidated_min_fix"):
            handoff_ok = handoff_ok and "- consolidated_min_fix:" in pack
    check("AI pack preserves recorded structured handoff fields", handoff_ok)


print(f"== boot / core ({BASE}) ==")
s, st = req("GET", "/status")
check("status running", s == 200 and isinstance(st, dict) and st.get("running"), f"http={s}")

print("== auth ==")
check("auth: missing token rejected (401)", raw_status("/status") == 401)
check("auth: wrong token rejected (401)", raw_status("/status", {"X-Ephemora-Token": "wrong-token"}) == 401)
check("auth: valid token accepted (200)", raw_status("/status", {"X-Ephemora-Token": TOKEN}) == 200 if TOKEN else False)
check(
    "auth: cross-site request rejected (403)",
    raw_status(
        "/status",
        {"X-Ephemora-Token": TOKEN, "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
    )
    == 403,
)

s, tools = req("GET", "/tools")
check("tools list", s == 200 and isinstance(tools, list) and len(tools) >= 4, [t.get("engine") for t in tools] if isinstance(tools, list) else "")
s, srcs = req("GET", "/sources")
check("sources list", s == 200 and isinstance(srcs, list) and len(srcs) >= 8)
s, exp = req("GET", "/exposure")
check("exposure", s == 200 and exp.get("projects_total", 0) >= 1, f"open={exp.get('open_findings')} crit={exp.get('critical_findings')}" if isinstance(exp, dict) else "")
s, boot = req("GET", "/bootstrap")
check("bootstrap", s == 200 and isinstance(boot, dict) and "status" in boot, list(boot.keys())[:6] if isinstance(boot, dict) else "")

print("== feed ==")
s, fs = req("GET", "/feed/stats")
check("feed stats", s == 200 and isinstance(fs, dict) and "total" in fs, f"total={fs.get('total')}" if isinstance(fs, dict) else "")
s, feed = req("GET", "/feed?per_page=5")
items = feed.get("items", []) if isinstance(feed, dict) else []
check("feed list", s == 200 and isinstance(feed, dict) and isinstance(feed.get("items"), list), f"total={feed.get('total') if isinstance(feed, dict) else '?'}")
if items:
    fid = items[0]["id"]
    s, fi = req("GET", f"/feed/{fid}")
    check("feed item", s == 200 and fi.get("item", {}).get("id") == fid)
s, found = req("GET", "/feed?q=CVE-2024-3094")
check("feed search", s == 200)

print("== cves ==")
s, cs = req("GET", "/cves/search?q=log4j")
check("cve search", s == 200 and isinstance(cs, list), f"{len(cs) if isinstance(cs, list) else ''}")
s, cs2 = req("GET", "/cves/search?q=vite")
check("cve search vite", s == 200 and isinstance(cs2, list) and len(cs2) > 0, f"n={len(cs2) if isinstance(cs2, list) else ''}")
cid0 = cs2[0]["id"] if isinstance(cs2, list) and cs2 else "CVE-2026-39365"
s, cv = req("GET", f"/cves/{cid0}")
cv = cv.get("cve", cv) if isinstance(cv, dict) else cv
check("cve detail", s == 200 and isinstance(cv, dict) and cv.get("id") == cid0, f"id={cid0} sev={cv.get('severity') if isinstance(cv, dict) else ''} title={str(cv.get('title') if isinstance(cv, dict) else '')[:40]}")
s, ex = req("GET", f"/cves/{cid0}/explain")
check("cve explain", s == 200 and isinstance(ex, dict) and len(ex.get("sentences", [])) > 0)

print("== project / findings ==")
# Discover the project dynamically: first project with >= 10 open findings.
s, projects = req("GET", "/projects")
pid = None
det = {}
for p in projects if isinstance(projects, list) else []:
    if p.get("open_findings", 0) >= 10:
        s2, d2 = req("GET", f"/projects/{p['id']}")
        if s2 == 200 and len(d2.get("findings", [])) >= 10:
            pid, det = p["id"], d2
            break
if pid is None and isinstance(projects, list):
    for p in projects:
        s2, d2 = req("GET", f"/projects/{p['id']}")
        if s2 == 200 and len(d2.get("findings", [])) >= 10:
            pid, det = p["id"], d2
            break
if pid is None:
    print("  note: no project with >= 10 findings found; run the suites against a seeded database")
else:
    print(f"  project {pid} ({det.get('project', {}).get('name', '?')})")
s, det = req("GET", f"/projects/{pid}") if pid else (0, {})
check("project detail", s == 200 and len(det.get("findings", [])) >= 10, f"comps={det.get('project', {}).get('components')} findings={len(det.get('findings', []))}")
s, comps = req("GET", f"/projects/{pid}/components") if pid else (0, {})
check("project components", s == 200, f"n={len(comps) if isinstance(comps, list) else comps.get('total') if isinstance(comps, dict) else ''}")
s, gr = req("GET", f"/projects/{pid}/graph") if pid else (0, {})
check("project graph", s == 200 and len(gr.get("nodes", [])) > 5, f"nodes={len(gr.get('nodes', []))} edges={len(gr.get('edges', []))}")
s, sb = req("GET", f"/projects/{pid}/sbom?format=cyclonedx") if pid else (0, {})
check("project sbom", s == 200 and ("bomFormat" in str(sb) or "components" in str(sb)))
s, vf = req("GET", f"/projects/{pid}/verification") if pid else (0, {})
check("project verification", s == 200)
s, fnd = req("GET", f"/findings?project_id={pid}&status=open") if pid else (0, [])
if not isinstance(fnd, list):
    fnd = []
check("findings list", s == 200 and len(fnd) > 0, f"n={len(fnd)}")
titled = [f for f in fnd if f.get("cve_title")]
check("findings titled", len(titled) > 0, f"{len(titled)}/{len(fnd)}")
check("no duplicate component+cve", len({(f["component_id"], f.get("cve_id") or f["vuln_id"]) for f in fnd}) == len(fnd))
vite = next((f for f in fnd if f.get("component_name") == "vite" and f.get("fix_versions")), None)
check("fixable vite finding exists", vite is not None)
if vite:
    s, fd = req("GET", f"/findings/{vite['id']}")
    check("finding detail", s == 200 and fd.get("finding", {}).get("id") == vite["id"] and "explanation" in fd)
    check("before evidence captured", bool(fd.get("evidence") and fd["evidence"].get("before_version")), str(fd.get("evidence", {}).get("before_version")))
    # patch priority / status
    s, r = req("PATCH", f"/findings/{vite['id']}", {"priority": "high"})
    check("finding priority patch", s == 200 and isinstance(r, dict) and r.get("priority") == "high")
    s, r = req("POST", f"/findings/{vite['id']}/comment", {"text": "Validated during local beta run."})
    check("finding comment", s == 200)

structured_remediation_checks(fnd, vite["id"] if vite else None)

s, ev = req("GET", "/remediation-events?limit=10")
check("remediation events", s == 200 and isinstance(ev, list) and len(ev) > 0)

print("== tasks ==")
s, ts = req("GET", "/tasks")
check("tasks list", s == 200)
t = {}
if vite:
    s, t = req(
        "POST",
        "/tasks",
        {
            "title": "Upgrade vite in storefront",
            "description": "Move off vite 5.x",
            "owner": "mimiai",
            "priority": "high",
            "due_date": "2026-12-31",
            "finding_ids": [vite["id"]],
        },
    )
    check("task create", s == 200 and isinstance(t, dict) and bool(t.get("id")), str(t)[:100])
else:
    check("task create", False, "no fixable vite finding")
if isinstance(t, dict) and t.get("id"):
    tid = t["id"]
    s, td = req("GET", f"/tasks/{tid}")
    check("task detail", s == 200 and len(td.get("findings", [])) == 1)
    s, r = req("PATCH", f"/tasks/{tid}", {"status": "in_progress"})
    check("task update", s == 200)
    s, tl = req("GET", "/tasks")
    check("task in list", s == 200 and any(x["id"] == tid for x in tl))

print("== watchlists ==")
s, wl = req("GET", "/watchlists")
check("watchlists list", s == 200 and isinstance(wl, list) and len(wl) > 0)
s, w = req(
    "POST",
    "/watchlists",
    {"name": "Vite advisories", "description": "Build toolchain watchlist", "items": [{"kind": "product", "value": "vite"}, {"kind": "vendor", "value": "vitejs"}]},
)
check("watchlist create", s == 200 and isinstance(w, dict) and bool(w.get("id")), str(w)[:80])
if isinstance(w, dict) and w.get("id"):
    s, wf = req("GET", f"/watchlists/{w['id']}")
    check("watchlist feed", s == 200)
    s, items = req("POST", f"/watchlists/{w['id']}/items", {"kind": "keyword", "value": "rollup"})
    check("watchlist add item", s == 200)

print("== notifications ==")
s, ns = req("GET", "/notifications?unread=true&limit=10")
check("notifications", s == 200 and isinstance(ns, list), f"n={len(ns) if isinstance(ns, list) else ns}")
if isinstance(ns, list) and ns:
    s, r = req("POST", f"/notifications/{ns[0]['id']}/read")
    check("notification read", s == 200)
s, r = req("POST", "/notifications/read-all")
check("notifications read all", s == 200)

print("== settings / system ==")
s, setg = req("GET", "/settings")
check("settings get", s == 200 and isinstance(setg, dict))
s, r = req("PATCH", "/settings", {"notify_scan_complete": True})
check("settings patch", s == 200)
s, lg = req("GET", "/log?limit=20")
check("activity log", s == 200 and isinstance(lg, list) and len(lg) > 0)
s, r = req("POST", "/engine/tick")
check("engine tick", s == 200)

print("== reports ==")
for scope in ["findings", "assets", "exposure", "tasks"]:
    for fmt in ["json", "csv", "html", "pdf"]:
        s, b = req("GET", f"/reports/{scope}/{fmt}", raw=True, timeout=30)
        okr = s == 200 and len(b) > 20
        if fmt == "pdf":
            okr = okr and b[:4] == b"%PDF"
        if fmt == "json":
            okr = okr and b[:1] in (b"{", b"[")
        check(f"report {scope}/{fmt}", okr, f"bytes={len(b)}")

print("== sse ==")
got = set()
try:
    sse_url = BASE + "/events" + (f"?token={TOKEN}" if TOKEN else "")
    sse_request = urllib.request.Request(
        sse_url, headers={"User-Agent": "trace/e2e"}
    )
    r = urllib.request.urlopen(sse_request, timeout=10)

    def reader():
        try:
            for line in r:
                line = line.decode(errors="replace").strip()
                if line.startswith("data:"):
                    got.add(line[5:].strip())
        except Exception:
            pass

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    time.sleep(0.4)
    req("POST", "/engine/tick")
    time.sleep(1.5)
    r.close()
except Exception as e:
    print("  sse error", e)
check("sse emits events", len(got) > 0, str(sorted(got)[:5]))

print("== 404 / errors ==")
s, r = req("GET", "/projects/does-not-exist")
check("404 project", s == 404 and isinstance(r, dict) and "error" in r)
s, r = req("GET", "/findings/does-not-exist")
check("404 finding", s == 404)

print(f"\nRESULT: {ok} checks ok, {len(fail)} failed")
if fail:
    print("FAILED:", fail)
    sys.exit(1)
