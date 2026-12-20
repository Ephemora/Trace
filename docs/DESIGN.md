# Design system — the paper archive

TRACE by Ephemora looks like a working archive on paper: warm newsprint, ink, redline marks and a single ledger of numbers. Every screen is a document you could print; colour is reserved for meaning (severity, state), never decoration.

## Tokens

Defined once in `src/styles/app.css` on `:root` and overridden under `:root[data-theme="dark"]`. The theme is set on `<html data-theme>` by the store (`system` follows `prefers-color-scheme`; `light` / `dark` are explicit) and remembered in `localStorage["ephemora.theme"]`.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--paper` | `#f2efe7` | `#15130f` | Page background |
| `--paper-2` | `#ebe7dc` | `#1b1915` | Hover / recessed areas |
| `--paper-3` | `#e3dfd3` | `#24211b` | Inputs, pressed states |
| `--surface` | `#faf8f3` | `#1e1c17` | Paper sheets (cards, tables) |
| `--ink` | `#1a1814` | `#ece6d8` | Primary text, headings |
| `--ink-2` | `#45413a` | `#c2bbab` | Body text |
| `--ink-3` | `#736d62` | `#948d7e` | Secondary text, labels |
| `--ink-4` | `#a39d91` | `#655f54` | Faint text, placeholders |
| `--red` / `--red-ink` | `#cf3421` / `#b42a19` | `#ff5a41` / `#ff6d57` | Redline accent: critical/high, KEV, unread marks, the slash in the logo, active state |
| `--red-wash` | `rgba(207,52,33,.10)` | `rgba(255,90,65,.13)` | Soft red backgrounds |
| `--green` | `#1e7b52` | `#3fbf87` | Verified, fixed, healthy |
| `--amber` | `#9a6212` | `#d99a3a` | Outdated, medium attention |
| `--rule` / `--rule-2` / `--rule-strong` | ink at 13% / 26% / 55% | paper at 11% / 22% / 50% | Hairlines: table rows, card borders, dividers |
| `--shadow-float`, `--shadow-sheet` | soft | deep | Popovers, modals, drawers |

Other layout tokens: `--side-w: 236px`, `--topbar-h: 52px`, `--radius: 3px`, `--ease: cubic-bezier(0.2, 0.7, 0.2, 1)`, `--focus: var(--red)`. Page widths: `.page` 1280 px, `.page.narrow` 1020 px, `.page.wide` 1440 px.

Type: **Inter** for interface text (bundled, weights 400–700), **IBM Plex Mono** for identifiers, versions, counts and timestamps (bundled). Numbers use tabular figures (`--tnum`). The scale is compact: 14 px body, 12–12.5 px secondary, 10–11 px labels/kickers in monospace, page titles 26–34 px with tight tracking.

Spacing follows a 4 px grid; radii are small (2–4 px) so panels read as paper sheets, not cards. Borders are 1 px hairlines — elevation is shown with a single soft shadow only for floating layers (popover, drawer, modal, toast).

## Logo and tray mark

The mark is a bold `O` with a red diagonal slash (`O`), drawn from a ring and a slash. The tray title alternates between `O` (normal / new) and `O!` (critical asset hit). The tray icon is a macOS template image (`src-tauri/icons/tray-template@2x.png`) so the system tints it; the app icon (`icons/icon.png` and derivatives) sits on a newsprint tile with the ink ring and red slash.

## Layout

```
┌──────────────┬────────────────────────────────────────────────────────────────┐
│ sidebar 236px│ topbar: breadcrumb · global search (⌘K) · engine light · theme · bell  │
│ brand        ├────────────────────────────────────────────────────────────────┤
│ Work areas   │ page (max 1280 px, narrow 1020 px)                                  │
│  Overview    │  page title + one-line description + actions                        │
│  My software │  optional ledger strip (numbers separated by hairlines)             │
│  Findings & fixes│  paper sheets: tables, lists, forms                                │
│  Reports & settings│                                                               │
│ Intelligence │  collapsible: Feed, Watchlists, Exposure, Vulnerabilities, Audit, System│
│ footer: monitoring light · PID · version · "local engine" · RAM                    │
└──────────────┴────────────────────────────────────────────────────────────────┘
```

The sidebar presents four work areas (Overview, My software, Findings & fixes, Reports & settings) and keeps advanced intelligence routes in a collapsible section. It highlights the active route with an ink bar and keeps the engine light plus version/“local engine” line pinned at the bottom. The top bar shows the current section, a global search box that searches CVEs, findings and projects from 2 characters (with `⌘K` / `Ctrl+K`), the engine activity line (`Working · NVD` / `next NVD in 12 min`), the theme button, and the notification bell with an unread count and a popover.

## Components

- **PageHead** — title, sub-line, actions; **SectionHead** — small bold label with a count/meta and an optional right-hand link, followed by a rule.
- **Paper sheet** (`.paper`) — white (or dark surface) rectangle with a hairline border and 4 px radius; content inside either uses a table (`.tbl`) or is padded (`.panel-pad`).
- **Ledger** (`.ledger`) — a horizontal strip of equal cells separated by hairlines: big number (mono or semibold), label, sub-label; a cell with `alert` paints the number red. Clicking a cell navigates to the filtered view. Used on Overview, Exposure and project pages.
- **Tables** (`.tbl`) — hairline row separators, small uppercase monospace headers, clickable rows, compact two-line cells (`.t-title` + `.t-sub`), unread rows tinted with `--red-wash`.
- **Badges** — `SeverityBadge` (text + colour: critical red, high red, medium amber/ink, low grey), `Score` (CVSS to one decimal in mono), `KevTag` (red outline "KEV"), `AssetTag` ("Affects your assets"), `Chip` (neutral/red/green/amber outline), `status-pill` for finding status (`open`, `in_progress`, `resolved`, `verified`, `ignored`).
- **Feed rows** (`.feed-row`) — timeline gutter (relative time, event type) + main column (kicker tags, title, clamp-2 summary); unread rows get a red left bar and a soft red wash; rows open the detail drawer.
- **Drawer** (right side sheet) — feed item detail: title, summary, score/KEV/CWE line, "What this means for you" box, dates, technical details, references, actions (Open full analysis, Post-ready text, Original, Dismiss).
- **Finding page** — two-column: left: "Fix it" (suggested version, Apply fix / Rescan now, manual command when a fixer cannot write), verification evidence card (before → after versions and matched identifiers), "Why this matters" explanation, notes, timeline; right: disposition buttons (Mark in progress, Add to a task, Ignore, I fixed it elsewhere), priority select, record key/value list, affected products.
- **Finding handoff and metadata** — the detail view is a readable, read-only handoff as well as a remediation workspace. Optional API fields render only when a value was actually recorded; `null`, empty or malformed metadata stays unknown and must not become a plausible-looking path, owner, manager, constraint or reachability claim. `component_context` is the structured location for sibling findings, usage/reachability signals and the consolidated fix target calculated over the current finding, its CVE branch and all open/in_progress siblings. Nested `component_context.reachability` is the source of truth; top-level `finding.reachability` is only a deprecated legacy fallback for older backends and never overrides a nested value. Aliases remain advisory identifiers, separate from engine corroboration. The AI handoff uses the same conservative facts and read-only guardrails. No Apple-specific installation path, owner or system-Ruby fact is inferred by the interface.
- **Graph** (`GraphView.tsx` + `Graph3D.tsx`) — Three.js/WebGL renders a deterministic 3D scene with graphology data and a ForceAtlas2-derived x/y layout plus stable depth layers. OrbitControls provide rotate/zoom/pan; a 2D canvas label layer keeps labels collision-free, and a separate keyboard/focus layer exposes nodes without requiring WebGL interaction. The default view is **Affected only**, with faceted filters and ego expansion in the URL. Click selects/focuses, double-click opens the component or CVE, hover shows a tooltip, and the controls include Fit/zoom/reset. Shared CVE nodes do not inherit the first finding's score, KEV or fix values; per-finding edge data is aggregated conservatively, with conflicts/unknown values left unknown. Edge geometry uses complete vec3 tuples with a zero draw range for empty graphs; edgeless and single-node layouts stay finite and never invent an edge.
- **Buttons** — `.btn` default (paper), `.btn.primary` (ink background, paper text), `.btn.ghost`, `.btn.danger`, sizes `xs`/`sm`; `.icon-btn` for icon-only actions; `.seg` segmented control for filters and theme.
- **Forms** — `.input`, `.select`, `.textarea` on `--paper-3` with hairline borders; `.field` with label above and `.hint` below; `.switch` (role=switch) toggles; `.dropzone` for SBOM files.
- **Modal** — centred sheet with header (icon, title, close), body and footer buttons; used for adding projects and watchlists.
- **Toasts** — bottom-right stack, dark ink background in light theme (light paper in dark), leading check/alert icon, auto-dismiss.
- **Empty states** — icon, short title, one sentence, primary action.
- **Banners** — tone info/warn/error cards at the top of a page or section.
- **Charts** — `ChartSpark` (inline SVG sparkline) for engine memory/CPU; a compact bars sparkline for distribution where needed.

## Interaction rules

- Every destructive action (remove project, delete watchlist, delete task) asks inline or through a confirmation; fixes and scans never run without an explicit click / command.
- Navigation is URL-driven: filters, tabs and search live in the hash query (`#/findings?status=open&severity=critical`, `#/assets/{id}?tab=graph`), so views can be bookmarked and the browser back button works.
- Loading uses skeletons shaped like the content; errors surface as a banner or toast with the server's message.
- Keyboard: `⌘K` / `Ctrl+K` focuses global search, `Esc` closes drawers/modals/popovers, graph supports drag, wheel-zoom with modifier and double-click to open, feed rows are focusable (`Enter`/`Space`).
- Motion is minimal: 120–200 ms opacity/transform transitions on popovers and drawers; no decorative animation. The engine light pulses only while work is in progress.

## Accessibility and states

- Text contrast is AA on both themes (ink on paper, paper on ink for primary buttons); colour is never the only signal — severity has text, KEV has a label, status has words, unread has a bar and a dot.
- Focus rings use `:focus-visible` with the redline colour at 2 px offset; switches and rows are real buttons or `role="switch"`/`role="button"` with `aria-label`s.
- Reduced motion: transitions are short and non-essential; nothing animates continuously except the working spinner.
- Every list has an explicit empty state; every error has text.
- Dark theme is a full inversion of the same tokens (warm near-black paper, warm off-white ink, brighter red and green for contrast) — no separate layout.
