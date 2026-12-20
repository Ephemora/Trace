# TRACE by Ephemora documentation

- [INSTALL.md](INSTALL.md) — requirements, build, run, configuration, troubleshooting
- [ARCHITECTURE.md](ARCHITECTURE.md) — crates, modules, data flow, events
- [SCANNERS.md](SCANNERS.md) — external scanners, built-in engine, SBOM
- [CLI.md](CLI.md) — every `trace` command
- [API.md](API.md) — local HTTP API + SSE
- [SECURITY.md](SECURITY.md) — network egress, storage, safety model
- [DESIGN.md](DESIGN.md) — tokens, layout, components, interaction rules

Screenshots live in [images/](images/).

## Offene Integrations-Abhängigkeiten (Abschlussreview)

Die folgenden Bereiche sind in dieser Runde **nicht als abgeschlossen nachgewiesen** und bleiben offene Release-Abhängigkeiten:

- **Core/Native:** Fix-Validierung, Datenbank-/Cache-Pfade, Multi-Engine-/Notification-Zustände, Token-/Origin-Gates, Source-Gates, Scan-Cancel und Desktop-API-Startup (SEC-01–SEC-13).
- **Frontend:** Desktop-Downloads/Previews, Routing-/Async-/Fokus-Verhalten, System-/Update-Zustände, lokalisierte Labels sowie manuelle Plattform-/Accessibility-Prüfung (UI-01–UI-11).
- **Security/Release:** ausstehende Audit-Entscheidung (SEC-14), untracked Release-Dateien, exakter Tag-/Clean-Checkout, macOS-Signing/Notarisierung sowie Plattform-Artefakte und externe URL-Prüfung (RC-01/RC-03/RC-07, REL-04–REL-07).

Diese Liste dokumentiert offene Prüfpunkte, keine Implementierungs- oder Release-Freigabe. Die detaillierte Checkliste bleibt unverändert.
