# Security Policy

TRACE by Ephemora is a security tool, so we appreciate responsible disclosure and ask that you give us a chance to fix issues before they become public.

## Reporting a vulnerability

**Do not report security vulnerabilities in public GitHub issues, discussions or pull requests.** Public reports can expose users before a fix is available.

Report vulnerabilities privately to the maintainer. **The private reporting channel is to be confirmed for the private start**; do not use public GitHub issues, discussions or pull requests as an alternative.

Include the affected version, reproduction steps, impact and any relevant logs — without real user data, API keys or database files.

> **Maintainers:** confirm the private reporting channel before publishing it. If GitHub Private Vulnerability Reporting is selected, enable it once in the repository settings (**Settings → Security → Private vulnerability reporting**); until then GitHub will not offer the private report form.

## Disclosure window

Please give us up to **90 days** from the report to investigate, fix the issue and publish an advisory before disclosing it publicly. We will coordinate with you and can agree on a different timeline when needed.

## Security model and scope

The threat model, network egress, local data storage and safety boundaries are documented in [`docs/SECURITY.md`](docs/SECURITY.md). Read it before reporting: some local-only behaviours are intentional (for example, the HTTP API binds to `127.0.0.1` and requires a per-process session token).

Only test against your own installation and data. Do not access other users' systems or data, and do not run denial-of-service or resource-exhaustion tests against public infrastructure.

Supported versions: security fixes target the current beta/prerelease line (`0.1.1-beta.1`); no stable release is implied.
