# Contributing to EPHEMORA TRACE

Thanks for considering a contribution! This guide covers how to build, test and submit changes.

By participating in this project you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). For security vulnerabilities, **do not open a public issue** — follow [SECURITY.md](SECURITY.md).

## Development setup

Requirements: **Rust 1.77+**, **Node.js 20+**, and the Tauri 2 platform prerequisites for your OS (see [docs/INSTALL.md](docs/INSTALL.md)). SQLite is bundled, no system package is needed. Optional scanners (`syft`, `grype`, `osv-scanner`, `trivy`, `git`, `docker`) are detected automatically; the built-in engine works without them.

```bash
npm install                         # frontend dependencies
npm run build                       # tsc --noEmit + vite build
cargo test -p ephemora-core        # engine library + CLI tests
cargo check -p ephemora-trace      # desktop shell
./scripts/smoke.sh                  # API + CLI smoke test on a throwaway database
npm run tauri dev                   # run the desktop app
```

Useful additional checks:

- **E2E (optional, needs Playwright/Chromium):** `npm run test:e2e` (or `bash tests/e2e/run.sh`) starts the API and Vite UI against a throwaway database; ports `47820` and `5178` must be free. CI installs Playwright and runs this suite, see [tests/e2e/README.md](tests/e2e/README.md) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Version metadata:** `python3 scripts/check_version_sync.py` verifies that `Cargo.toml`, `package.json`, `package-lock.json`, `src-tauri/tauri.conf.json` and `website/download.html` all use the same version.
- **Formatting/lints:** `cargo fmt --check`, `cargo clippy -p ephemora-core -- -D warnings`, and `npm run build` for TypeScript.

## Project layout and documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — crates, modules, data flow and events.
- [docs/DESIGN.md](docs/DESIGN.md) — design tokens, layout, components and UI interaction rules.
- [docs/API.md](docs/API.md) and [docs/CLI.md](docs/CLI.md) — the local HTTP API and CLI reference; update them when behaviour changes.
- [docs/SCANNERS.md](docs/SCANNERS.md) — external scanners and the built-in engine.
- [docs/SECURITY.md](docs/SECURITY.md) — threat model and network egress rules.

## Code style

- **Rust:** keep to `rustfmt` defaults; avoid adding dependencies unless necessary; no `unwrap()` on user- or network-controlled paths; keep the engine offline-friendly (no network calls except the documented sources).
- **TypeScript/React:** TypeScript strict mode (`npm run build` must pass); follow the existing component/style conventions and tokens from `docs/DESIGN.md`; user-facing strings belong in the existing i18n dictionaries where available.
- **Docs:** write clear, factual documentation — no overstated compatibility or security claims; use the product name **EPHEMORA TRACE** consistently.
- **Do not commit** `node_modules/`, `target/`, `dist/`, databases (`*.db`, `*.db-wal`, `*.db-shm`), `.env*` or personal data from `~/.ephemora-trace/`.

## Version bumps

The version lives in four places and is checked by `scripts/check_version_sync.py`:

1. `Cargo.toml` → `[workspace.package].version` (the crate manifests inherit it),
2. `package.json` → `version` (and the root entry in `package-lock.json`),
3. `src-tauri/tauri.conf.json` → `version`,
4. `website/download.html` → `CONFIG.VERSION`, asset links and `data-version-text` fallbacks.

Run `python3 scripts/check_version_sync.py` after editing.

## Pull requests

- Keep changes focused and describe **what** and **why** in the PR template.
- Add or update tests for behaviour changes and make sure the checks above pass.
- Include screenshots for visible UI changes.
- Do not include secrets, tokens, personal database content or real vulnerability data from private systems.
- Maintainers may ask for changes before merging; reviews are best-effort.

## Licensing and sign-off (DCO, no CLA)

The project is source-available under the [Functional Source License 1.1 (FSL-1.1-ALv2)](LICENSE.md). By submitting a contribution you agree that it is licensed under the same terms unless explicitly stated otherwise.

There is **no Contributor License Agreement (CLA)**. Instead, every commit must be signed off under the [Developer Certificate of Origin 1.1](https://developercertificate.org/): add `Signed-off-by: Your Name <your@email>` to the commit message, which `git commit -s` does automatically for you. By signing off you confirm that you wrote the change or have the right to submit it under the project license.
