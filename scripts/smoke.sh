#!/usr/bin/env bash
# End-to-end smoke test against a throwaway database. No network access is
# required: it imports a bundled SBOM, scans it, and exercises the CLI + HTTP API.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT="${SMOKE_PORT:-47839}"
API="http://127.0.0.1:${PORT}/api"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ephemora-smoke.XXXXXX")"
DB="${TMP}/trace.db"
PID=""
# The server deliberately does not print credentials. Pass a throwaway token
# through the environment so this test can authenticate without reading logs.
TOKEN="${EPHEMORA_API_TOKEN:-}"
if [[ -z "$TOKEN" ]]; then
  TOKEN="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
fi
export EPHEMORA_API_TOKEN="$TOKEN"

cleanup() {
  if [[ -n "$PID" ]]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

pass=0; fail=0
check() { # check <name> <expected-substring> <actual>
  if grep -qF -- "$2" <<<"$3"; then pass=$((pass+1)); echo "  ok   $1";
  else fail=$((fail+1)); echo "  FAIL $1 (expected '$2')"; echo "$3" | head -5 | sed 's/^/       /'; fi
}
auth=(-H "X-Ephemora-Token: ${TOKEN}")
get() { curl -fsS -m 20 "${auth[@]}" "$API$1"; }
post() { curl -fsS -m 30 -X POST "${auth[@]}" -H 'Content-Type: application/json' ${2:+-d "$2"} "$API$1"; }
code() { curl -s -o /dev/null -m 10 -w '%{http_code}' "${auth[@]}" "$API$1"; }
code_noauth() { curl -s -o /dev/null -m 10 -w '%{http_code}' "$@"; }

if [[ ! -x target/debug/trace || "${REBUILD:-0}" == "1" ]]; then
  echo "▸ building CLI"
  cargo build -p ephemora-core --bin trace
fi
BIN="$PWD/target/debug/trace"
export EPHEMORA_DB="$DB"

echo "▸ starting engine on 127.0.0.1:${PORT} (db ${TMP}/trace.db)"
"$BIN" serve --addr "127.0.0.1:${PORT}" --db "$DB" >"${TMP}/serve.log" 2>&1 &
PID=$!
READY=0
for _ in $(seq 1 100); do
  auth=(-H "X-Ephemora-Token: ${TOKEN}")
  if curl -fsS -m 2 "${auth[@]}" "$API/status" 2>/dev/null | grep -q '"online":true'; then READY=1; break; fi
  if ! kill -0 "$PID" 2>/dev/null; then echo "server exited:"; cat "${TMP}/serve.log" | tail -20; exit 1; fi
  sleep 0.3
done
if [[ "$READY" != "1" || -z "$TOKEN" ]]; then echo "server did not become ready (token=${TOKEN:-missing}):"; cat "${TMP}/serve.log" | tail -20; exit 1; fi

echo "▸ API: auth"
check "auth: missing token rejected (401)" '401' "$(code_noauth "$API/status")"
check "auth: wrong token rejected (401)" '401' "$(code_noauth -H 'X-Ephemora-Token: wrong-token' "$API/status")"
check "auth: valid token accepted (200)" '200' "$(curl -s -o /dev/null -m 10 -w '%{http_code}' "${auth[@]}" "$API/status")"

echo "▸ API: system"
check "status online" '"online":true' "$(get /status)"
check "bootstrap has tools" '"tools"' "$(get /bootstrap)"
check "sources seeded (8)" '"patch_updates"' "$(get /sources)"
check "tools report" '"engine":"syft"' "$(get /tools)"
check "settings readable" '"notify_new_feed_items"' "$(get /settings)"

echo "▸ API: project add + scan (imported SBOM, no folder needed)"
PROJ=$(post /projects "$(python3 - <<'PY'
import json
sbom = __import__('os').path.abspath('examples/sample-sbom.cdx.json')
print(json.dumps({"name": "Smoke SBOM", "source_type": "sbom", "local_path": sbom, "scan": True}))
PY
)")
check "project created" '"name":"Smoke SBOM"' "$PROJ"
PID_PROJ=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$PROJ")

SCAN_OK=0
for _ in $(seq 1 120); do
  RUNS=$(get "/projects/${PID_PROJ}/verification")
  DETAIL=$(get "/projects/${PID_PROJ}")
  STATUS=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); r=d.get("runs") or []; print(r[0]["status"] if r else "none")' "$DETAIL")
  if [[ "$STATUS" == "ok" || "$STATUS" == "failed" ]]; then SCAN_OK=1; break; fi
  sleep 0.5
done
if [[ "$SCAN_OK" == "1" && "$STATUS" == "ok" ]]; then pass=$((pass+1)); echo "  ok   scan finished (ok)"; else fail=$((fail+1)); echo "  FAIL scan finished (status=$STATUS)"; fi

DETAIL=$(get "/projects/${PID_PROJ}")
check "6 components inventoried" '"components":6' "$DETAIL"
check "project scan has runs" '"runs":[' "$DETAIL"
check "project findings list" '"findings":[' "$DETAIL"

echo "▸ API: graph, SBOM, reports"
GRAPH=$(get "/projects/${PID_PROJ}/graph")
check "graph project node" '"type":"project"' "$GRAPH"
check "graph component nodes" '"type":"component"' "$GRAPH"
check "sbom cyclonedx" '"bomFormat": "CycloneDX"' "$(get "/projects/${PID_PROJ}/sbom?format=cyclonedx")"
check "sbom spdx" '"spdxVersion"' "$(get "/projects/${PID_PROJ}/sbom?format=spdx")"
check "report exposure json" '"exposure"' "$(get /reports/exposure/json)"
check "report exposure html" '<!doctype html>' "$(get /reports/exposure/html)"
check "report findings csv header" 'finding_id,status,severity' "$(get /reports/findings/csv)"
curl -fsS -m 20 "${auth[@]}" "$API/reports/exposure/pdf" -o "${TMP}/exposure.pdf"
check "report pdf header" '%PDF-' "$(head -c 5 "${TMP}/exposure.pdf")"
curl -fsS -m 20 "${auth[@]}" "$API/reports/feed/feed_csv" -o "${TMP}/feed.csv"
check "report feed csv header" 'detected_at,published_at,event_type' "$(head -c 200 "${TMP}/feed.csv")"

echo "▸ API: watchlists, tasks, notifications, engine, SSE"
WL=$(post /watchlists '{"name":"Smoke watchlist","description":"smoke"}')
check "watchlist created" '"Smoke watchlist"' "$WL"
WL_ID=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$WL")
check "watch item added" '"kind":"keyword"' "$(post "/watchlists/${WL_ID}/items" '{"kind":"keyword","value":"smoke-test-keyword"}')"
TASK=$(post /tasks '{"title":"Smoke task","priority":"high","description":"smoke"}')
check "task created" '"Smoke task"' "$TASK"
check "tasks list" '"Smoke task"' "$(get /tasks)"
check "notifications list" '[' "$(get '/notifications?unread=true&limit=5')"
check "engine tick" '"ok":true' "$(post /engine/tick)"
SSE=$(curl -sN -m 2 -H "X-Ephemora-Token: ${TOKEN}" "$API/events" || true)
if grep -q '^data: ping' <<<"$SSE"; then pass=$((pass+1)); echo "  ok   SSE stream emits"; else fail=$((fail+1)); echo "  FAIL SSE stream"; fi
check "404 unknown project" '404' "$(code /projects/does-not-exist)"
check "404 unknown finding" '404' "$(code /findings/does-not-exist)"

echo "▸ CLI (same database, while the server is running)"
check "cli status" 'unread feed' "$("$BIN" status)"
OUT=$("$BIN" project list --json)
check "cli project list --json" 'Smoke SBOM' "$OUT"
check "cli doctor" 'checks passed' "$("$BIN" doctor || true)"
"$BIN" report --scope findings --format json -o "${TMP}/cli-report.json"
check "cli report file written" '"title"' "$(cat "${TMP}/cli-report.json")"
"$BIN" settings set smoke_check true >/dev/null
check "cli settings set/get" 'true' "$("$BIN" settings get smoke_check)"
check "cli exposure json" '"projects_total"' "$("$BIN" exposure --json)"

echo
if [[ "$fail" -gt 0 ]]; then echo "SMOKE FAILED: ${pass} passed, ${fail} failed"; exit 1; fi
echo "SMOKE OK: ${pass} checks passed"
