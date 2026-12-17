# EPHEMORA TRACE — Controlled Glossary (i18n Wave 1)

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
| AI Adviser | Feature name. |
| EPHEMORA TRACE | Product name, never translated. |

## Translated in Wave 1 (DE/EN)

| English | German | Notes |
|---|---|---|
| Overview | Übersicht | Nav label. |
| Assets | Assets | Nav label — noun stays English, no declension. |
| Findings | Findings | Nav label — controlled term. |
| Remediation | Remediation | Nav label — controlled term. |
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
| Open / Triaged / Fixed / Ignored | Offen / Eingestuft / Behoben / Ignoriert | Finding status. |
| Project | Projekt | Generic noun. |
| Task | Aufgabe | Generic noun. |
| Note | Notiz | Generic noun. |
| Nothing here yet | Noch nichts hier | Empty state. |
| Try again | Erneut versuchen | ErrorState retry button. |
| Language | Sprache | Settings row label. |
| System (default) | System (Standard) | Language picker option. |

## Wave 2 candidates (do not start without review)

- **French (fr-FR)** and **Japanese (ja-JP)**: same controlled-term list applies;
  FR tends to translate more (Carte / Actifs) — needs a native review pass.
- **Feed sync sub-labels**, **AI Adviser prose**, **Onboarding copy** beyond the
  existing DE/EN TEXTS map.

## Engineering rules

- Single source: `src/lib/i18n.tsx` — typed dictionary, `t()` hook, **no** new
  runtime dependency. Key = English string role (`nav.overview`, `sev.high`, …).
- Language persisted in `localStorage["ephemora.lang"]`; missing key → system
  default; unknown value → English. English is the fallback for missing keys so
  tests stay stable.
- Never translate identifiers, product names, or the terms in the first table.
- Test harnesses must keep working: EN stays the default, so selectors like
  `/New watchlist/i` remain valid unless a test opts into DE.
