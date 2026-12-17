# Examples

Small, deliberately outdated inputs for trying EPHEMORA TRACE without touching a real project.

## `sample-app/` — vulnerable npm project

A minimal Node project whose lockfile pins known-vulnerable releases (`vite 5.4.21`, `lodash 4.17.15`, `minimist 1.2.5`, `express 4.17.1`). The lockfile was generated with `npm install --package-lock-only`; nothing here is installed or executed by EPHEMORA TRACE.

```bash
# CLI
ephemora project add "Sample storefront" --type local --path examples/sample-app --scan
ephemora finding list --project <id> --status open
```

Or in the UI: **Assets → Add project → Local folder**, choose `examples/sample-app`, keep *Scan after adding* on.

After the scan you can try a fix end to end on a **copy** of the folder (the fixer edits the lockfile in place):

```bash
cp -R examples/sample-app /tmp/sample-app
ephemora project add "Sample copy" --type local --path /tmp/sample-app --scan
# find a vite finding, its component id, then:
ephemora component fix <component-id> --apply
ephemora finding verify <finding-id>
ephemora finding evidence <finding-id>
```

## `sample-sbom.cdx.json` — CycloneDX SBOM

A hand-written CycloneDX 1.4 document with six npm/PyPI components (including old `lodash`, `minimist`, `vite`, `requests` and `jinja2`). Import it as an SBOM project:

```bash
ephemora project add "Sample SBOM" --type sbom --sbom examples/sample-sbom.cdx.json --scan
```

Or **Assets → Add project → SBOM file**. Matching depends on the advisory data synced in your local database (run `ephemora feed sync osv` / `nvd` or wait for the first backfill; with `grype` or `osv-scanner` installed the SBOM is scanned by them directly).
