# TRACE by Ephemora — Controlled Glossary (i18n Wave 1)

This glossary defines which terms are **translated** in the UI and which stay
**English controlled terms** across every language. Rationale: the vulnerability-
management domain (CVE, SBOM, KEV, purl …) has no established German equivalents,
and mixed translations of the same concept would hurt scanability more than
English terms do. English is the source of truth; German is the first translation.

## Stays English (do NOT translate)

| Term | Why |
|---|---|
| CVE | Global identifier brand (MITRE). "Schwachstelle" is reserved for generic wording. |
| CVE ID (`CVE-2024-1234`) | Identifier, never translated. |
| KEV | CISA program name (Known Exploited Vulnerabilities). |
| SBOM | Industry standard acronym (Software Bill of Materials). |
| SPDX / CycloneDX | Format names. |
| purl | Package-URL spec term. |
| CPE | NIST term. |
| EPSS | FIRST metric name. |
| CVSS / CVSS score | FIRST standard; "CVSS-Wert" is acceptable in prose. |
| lockfile | Developer-standard term (package-lock.json & co). |
| feed sync | Feature name in the UI; sub-labels may be translated. |
| Scan / Rescan | Product feature name (also a loanword in German usage). |
| Findings | Product noun for scan results; "Funde" is forbidden. |
| Watchlist | Product feature name (also common in German UX). |
| Feed | Product noun for the vulnerability stream. |
| SBOM import | Feature name. |
| AI assistant | Feature name. |
| TRACE by Ephemora | Product name, never translated. |

## Translated in Wave 1 (DE/EN)

| English | German | Notes |
|---|---|---|
| Overview | Übersicht | Nav label. |
| My Exposure | Meine Exposition | Nav label. |
| Live CVE Feed | Live-CVE-Feed | Nav label. |
| Vulnerabilities | Vulnerabilities | Nav label — controlled term. |
| Assets | Assets | Nav label — noun stays English, no declension. |
| Findings | Findings | Nav label — controlled term. |
| Remediation | Remediation | Nav label — controlled term. |
| Audit | Audit | Nav label — chronological record of who changed which finding, when, and what changed. |
| Watchlists | Watchlists | Nav label — controlled term. |
| Reports | Berichte | Nav label. |
| System | System | Nav label. |
| Settings | Einstellungen | Nav label. |
| Scan now | Jetzt scannen | Button. |
| New watchlist | Neue Watchlist | Button; "Watchlist" stays. |
| New task | Neue Aufgabe | Button. |
| Severity | Schweregrad | Table column. |
| Critical / High / Medium / Low | Kritisch / Hoch / Mittel / Niedrig | Severity badges. |
| Exploited | Ausgenutzt | KEV/exploit badge; keep short. |
| Open / In progress / Resolved / Verified / Ignored | Offen / In Arbeit / Behoben / Bestätigt / Ignoriert | Finding status. |
| Awaiting verification | Wartet auf Bestätigung | UI label for the "Resolved" status — the finding was fixed in a scan but not yet verified by a rescan. The status pill shows "Resolved" with a tooltip explaining the waiting state. |
| Verified fixed | Behoben bestätigt | Count/row label for findings confirmed fixed by a rescan. Standard form across all pages (was inconsistent: "Verified resolved" vs "Verified fixed"). |
| Project | Projekt | Generic noun. |
| Task | Aufgabe | Generic noun. |
| Note | Notiz | Generic noun. |
| Nothing here yet | Noch nichts hier | Empty state. |
| Try again | Erneut versuchen | ErrorState retry button. |
| Language | Sprache | Settings row label. |
| System (default) | System (Standard) | Language picker option. |

## Engineering rules

- Single source: `src/lib/i18n.tsx` — typed dictionary, `t()` hook, **no** new
  runtime dependency. Key = English string role (`nav.overview`, `sev.high`, …).
- Language persisted in `localStorage["ephemora.lang"]`; missing key → system
  default; unknown value → English. English is the fallback for missing keys so
  tests stay stable.
- Never translate identifiers, product names, or the terms in the first table.
- Test harnesses must keep working: EN stays the default, so selectors like
  `/New watchlist/i` remain valid unless a test opts into DE.
