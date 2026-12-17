## Summary

<!-- What does this PR change and why? Link related issues (e.g. "Fixes #123"). -->

## Type of change

- [ ] Bug fix
- [ ] New feature / enhancement
- [ ] Documentation / website
- [ ] CI / build / release tooling
- [ ] Dependency or license metadata update

## How was this tested?

<!-- Commands you ran and their results (e.g. cargo test -p ephemora-core, npm run build, ./scripts/smoke.sh). -->

## Checklist

- [ ] I read [CONTRIBUTING.md](../CONTRIBUTING.md) and my commits are signed off with `Signed-off-by` (`git commit -s`, DCO).
- [ ] Tests were added or updated for behaviour changes, and the relevant checks pass locally.
- [ ] `npm run build` passes for frontend changes; `cargo test -p ephemora-core` passes for engine changes.
- [ ] Version metadata is in sync (`python3 scripts/check_version_sync.py`) if a version was bumped.
- [ ] Documentation was updated where needed (`docs/API.md`, `docs/CLI.md`, `README.md`, …).
- [ ] No secrets, tokens, private database files or personal data are included; no real data from `~/.ephemora-trace/` is attached.
- [ ] For visible UI changes: screenshots are attached.
