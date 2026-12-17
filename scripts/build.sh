#!/usr/bin/env bash
# Build the CLI (release), the web UI and — with --desktop — the Tauri app bundle.
#   ./scripts/build.sh            CLI + web UI bundle (dist/)
#   ./scripts/build.sh --desktop  also runs `tauri build`
set -euo pipefail
cd "$(dirname "$0")/.."

echo "▸ frontend: typecheck + production build"
npm run build

echo "▸ CLI: cargo build --release -p ephemora-core --bin trace"
cargo build --release -p ephemora-core --bin trace

if [[ "${1:-}" == "--desktop" ]]; then
  echo "▸ desktop bundle: tauri build"
  npm run tauri build
fi

echo
echo "Artifacts:"
echo "  CLI      target/release/ephemora"
echo "  Web UI   dist/"
if [[ "${1:-}" == "--desktop" ]]; then echo "  Bundle   target/release/bundle/"; fi
