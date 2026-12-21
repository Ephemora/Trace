#!/usr/bin/env bash
# End-to-end test orchestration for EPHEMORA TRACE.
#
# Fresh mode (default): builds the CLI if needed, starts `trace serve` on
# 127.0.0.1:47820 with a throwaway database, seeds one SBOM project, starts the
# Vite dev server on 127.0.0.1:5178, then runs:
#   tests/e2e/api-e2e.py, tests/e2e/ui-smoke.mjs, tests/e2e/ui-interact.mjs,
#   tests/e2e/behaviour-checks.mjs, tests/e2e/ui-overflow-audit.mjs
# Everything is stopped by the EXIT trap. No network access is required.
#
# External mode: if 47820 or 5178 is already in use, the script only runs the
# suites against existing services when both EPHEMORA_API_TOKEN and
# EPHEMORA_UI_URL are set. Otherwise it aborts with a clear message.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

API_PORT=47820
UI_PORT=5178
API_URL="http://127.0.0.1:${API_PORT}"
UI_URL="http://127.0.0.1:${UI_PORT}/#"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ephemora-e2e.XXXXXX")"
SHOTS="${TMPDIR:-/tmp}/ephemora-e2e-shots"
mkdir -p "$SHOTS"

API_PID=""
VITE_PID=""
TOKEN="${EPHEMORA_API_TOKEN:-}"
EXTERNAL=0

port_open() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

kill_tree() {
  local pid="$1" kid
  [[ -z "$pid" ]] && return 0
  for kid in $(pgrep -P "$pid" 2>/dev/null || true); do kill_tree "$kid"; done
  kill "$pid" 2>/dev/null || true
}

cleanup() {
  if [[ "$EXTERNAL" == "0" ]]; then
    kill_tree "$VITE_PID"
    kill_tree "$API_PID"
    # Belt and braces: make sure no processes started by this run survive.
    if [[ -n "$TMP" ]]; then
      pkill -f "trace serve --addr 127.0.0.1:${API_PORT} --db ${TMP}/trace.db" 2>/dev/null || true
    fi
    pkill -f "node_modules/.bin/vite --host 127.0.0.1 --port ${UI_PORT}" 2>/dev/null || true
    wait "$VITE_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
    rm -rf "$TMP"
  fi
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Detect existing services on the fixed ports.
# ---------------------------------------------------------------------------
API_BUSY=0; UI_BUSY=0
if port_open "$API_PORT"; then API_BUSY=1; fi
if port_open "$UI_PORT"; then UI_BUSY=1; fi

if [[ "$API_BUSY" == "1" || "$UI_BUSY" == "1" ]]; then
  if [[ -n "${EPHEMORA_API_TOKEN:-}" && -n "${EPHEMORA_UI_URL:-}" ]]; then
    echo "▸ using existing services (EPHEMORA_API_TOKEN + EPHEMORA_UI_URL set); ports ${API_PORT}/${UI_PORT} are busy"
    EXTERNAL=1
    export EPHEMORA_API_URL="${EPHEMORA_API_URL:-$API_URL}"
    export EPHEMORA_UI_URL
    export EPHEMORA_API_TOKEN
  else
    echo "ERROR: port ${API_PORT} (API) or ${UI_PORT} (UI) is already in use:" >&2
    [[ "$API_BUSY" == "1" ]] && echo "  - 127.0.0.1:${API_PORT} is busy (another trace serve?)" >&2
    [[ "$UI_BUSY" == "1" ]] && echo "  - 127.0.0.1:${UI_PORT} is busy (another Vite dev server?)" >&2
    echo "Stop the existing services (e.g. pkill -f 'trace serve'; pkill -f 'vite --host 127.0.0.1 --port ${UI_PORT}')" >&2
    echo "or run against them by setting EPHEMORA_API_TOKEN and EPHEMORA_UI_URL (and optionally EPHEMORA_API_URL)." >&2
    exit 1
  fi
else
  # ---------------------------------------------------------------------------
  # Fresh throwaway environment.
  # ---------------------------------------------------------------------------
  BIN="$ROOT/target/debug/trace"
  if [[ ! -x "$BIN" || "${REBUILD:-0}" == "1" ]]; then
    echo "▸ building CLI"
    cargo build -p ephemora-core --bin trace
  fi

  TOKEN="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
  export EPHEMORA_API_TOKEN="$TOKEN"
  echo "▸ starting engine on 127.0.0.1:${API_PORT} (throwaway db)"
  "$BIN" serve --addr "127.0.0.1:${API_PORT}" --db "${TMP}/trace.db" >"${TMP}/serve.out" 2>"${TMP}/serve.err" &
  API_PID=$!
  READY=0
  for _ in $(seq 1 150); do
    if curl -fsS -m 2 -H "X-Ephemora-Token: ${TOKEN}" "${API_URL}/api/status" 2>/dev/null | grep -q '"online":true'; then
      READY=1; break
    fi
    if ! kill -0 "$API_PID" 2>/dev/null; then
      echo "ERROR: trace serve exited early:" >&2
      exit 1
    fi
    sleep 0.3
  done
  if [[ "$READY" != "1" ]]; then
    echo "ERROR: trace serve did not become ready:" >&2
    exit 1
  fi
  # The osv source ships disabled on a fresh database. That fail-closes
  # network.osv(), so osv-scanner runs with --offline-vulnerabilities against
  # an empty local database, matches zero packages and still reports status ok.
  # The seed then has no findings and every findings-dependent check fails on
  # empty state instead of on the behaviour it is meant to cover.
  curl -fsS -m 10 -X PATCH \
    -H "X-Ephemora-Token: ${TOKEN}" \
    -H 'Content-Type: application/json' \
    -d '{"enabled":true}' \
    "${API_URL}/api/sources/osv" >/dev/null
  OSV_ENABLED=$(curl -fsS -m 10 -H "X-Ephemora-Token: ${TOKEN}" "${API_URL}/api/sources" \
    | python3 -c 'import json,sys
d = json.load(sys.stdin)
items = d if isinstance(d, list) else (d.get("sources") or [])
for s in items:
    if (s.get("key") or s.get("id")) == "osv":
        print("true" if s.get("enabled") else "false"); break
else:
    print("missing")' 2>/dev/null || echo "error")
  if [[ "$OSV_ENABLED" != "true" ]]; then
    echo "ERROR: could not enable the osv source (enabled=${OSV_ENABLED}); the seeded scan would match zero packages" >&2
    exit 1
  fi
  echo "▸ osv source enabled (online advisory matching)"
  echo "▸ seed project (SBOM import + scan)"
  SEED_BODY=$(python3 - "${ROOT}/examples/sample-sbom.cdx.json" <<'PY'
import json, sys
print(json.dumps({"name": "E2E SBOM", "source_type": "sbom", "local_path": sys.argv[1], "scan": True}))
PY
)
  SEED=$(curl -fsS -m 30 -X POST \
    -H "X-Ephemora-Token: ${TOKEN}" \
    -H 'Content-Type: application/json' \
    -d "$SEED_BODY" \
    "${API_URL}/api/projects")
  PROJ_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$SEED")
  SCAN_STATUS="none"
  DETAIL="{}"
  for _ in $(seq 1 240); do
    DETAIL=$(curl -fsS -m 10 -H "X-Ephemora-Token: ${TOKEN}" "${API_URL}/api/projects/${PROJ_ID}" 2>/dev/null || echo '{}')
    SCAN_STATUS=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); r=d.get("runs") or []; print(r[0]["status"] if r else "none")' "$DETAIL" 2>/dev/null || echo "error")
    if [[ "$SCAN_STATUS" == "ok" || "$SCAN_STATUS" == "failed" ]]; then break; fi
    sleep 0.5
  done
  if [[ "$SCAN_STATUS" != "ok" ]]; then
    echo "ERROR: seeded SBOM scan did not finish with status ok (status=${SCAN_STATUS})" >&2
    python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); r=d.get("runs") or []; print(r[0] if r else "no scan run recorded")' "$DETAIL" >&2 || true
    exit 1
  fi
  FCOUNT=$(curl -fsS -m 10 -H "X-Ephemora-Token: ${TOKEN}" "${API_URL}/api/findings?project_id=${PROJ_ID}&status=open" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)' 2>/dev/null || echo 0)
  if [[ "$FCOUNT" == "0" ]]; then
    echo "▸ note: seeded project has 0 open findings (scanner matcher may need tooling); API/UI checks continue"
  else
    echo "▸ seeded project ${PROJ_ID} with ${FCOUNT} open findings"
  fi

  echo "▸ starting Vite dev server on 127.0.0.1:${UI_PORT}"
  npx vite --host 127.0.0.1 --port "$UI_PORT" >"${TMP}/vite.log" 2>&1 &
  VITE_PID=$!
  UI_READY=0
  for _ in $(seq 1 150); do
    if curl -fsS -m 2 "http://127.0.0.1:${UI_PORT}/" >/dev/null 2>&1; then UI_READY=1; break; fi
    if ! kill -0 "$VITE_PID" 2>/dev/null; then
      echo "ERROR: Vite dev server exited early:" >&2
      tail -20 "${TMP}/vite.log" >&2 || true
      exit 1
    fi
    sleep 0.3
  done
  if [[ "$UI_READY" != "1" ]]; then
    echo "ERROR: Vite dev server did not answer on 127.0.0.1:${UI_PORT}:" >&2
    tail -20 "${TMP}/vite.log" >&2 || true
    exit 1
  fi

  export EPHEMORA_API_URL="$API_URL"
  export EPHEMORA_UI_URL="$UI_URL"
  export EPHEMORA_API_TOKEN="$TOKEN"
fi

# ---------------------------------------------------------------------------
# Run all suites; report every suite even if an earlier one fails.
# ---------------------------------------------------------------------------
RC=0
echo
echo "════════ api-e2e.py ════════"
python3 tests/e2e/api-e2e.py || RC=1

echo
echo "════════ ui-smoke.mjs ════════"
node tests/e2e/ui-smoke.mjs || RC=1
echo
echo "════════ ui-interact.mjs ════════"
node tests/e2e/ui-interact.mjs || RC=1
echo
echo "════════ behaviour-checks.mjs ════════"
node tests/e2e/behaviour-checks.mjs || RC=1
echo
echo "════════ ui-overflow-audit.mjs ════════"
node tests/e2e/ui-overflow-audit.mjs || RC=1

echo
if [[ "$RC" == "0" ]]; then echo "E2E OK"; else echo "E2E FAILED"; fi
exit "$RC"
