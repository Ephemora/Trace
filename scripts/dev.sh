#!/usr/bin/env bash
# Run the engine API and the Vite dev UI together (no desktop shell).
#   ./scripts/dev.sh            API on 127.0.0.1:47820, UI on 127.0.0.1:5178
#   API_PORT=47821 ./scripts/dev.sh
#   EPHEMORA_DB=/tmp/demo.db ./scripts/dev.sh
#   EPHEMORA_API_TOKEN='<local-only-development-secret>' ./scripts/dev.sh
# The API does not print the token; desktop injection is separate and this
# script does not provide a browser token handoff.
set -euo pipefail
cd "$(dirname "$0")/.."

API_PORT="${API_PORT:-47820}"
DB="${EPHEMORA_DB:-}"
if [[ -z "${SKIP_API:-}" && -z "${EPHEMORA_API_TOKEN:-}" ]]; then
  echo "Set EPHEMORA_API_TOKEN to a local development token before starting the API" >&2
  exit 1
fi
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT INT TERM

if [[ -z "${SKIP_API:-}" ]]; then
  echo "▸ starting engine API on http://127.0.0.1:${API_PORT}"
  args=(serve --addr "127.0.0.1:${API_PORT}")
  if [[ -n "$DB" ]]; then args+=(--db "$DB"); fi
  cargo run -p ephemora-core --bin trace -- "${args[@]}" &
  SERVER_PID=$!
  for _ in $(seq 1 90); do
    if curl -fsS -H "X-Ephemora-Token: ${EPHEMORA_API_TOKEN}" "http://127.0.0.1:${API_PORT}/api/status" >/dev/null 2>&1; then break; fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then echo "Engine exited early" >&2; exit 1; fi
    sleep 0.5
  done
fi

if [[ "$API_PORT" != "47820" ]]; then
  echo "▸ UI expects API on port ${API_PORT}; browser token handoff remains an open beta compatibility gate"
fi

echo "▸ starting UI on http://127.0.0.1:5178  (API: http://127.0.0.1:${API_PORT}; no token is printed)"
npm run dev
