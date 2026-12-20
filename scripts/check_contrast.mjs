#!/usr/bin/env node
/**
 * check_contrast.mjs — WCAG 2.x contrast guard for TRACE by Ephemora.
 *
 * Reads the design tokens straight from src/styles/app.css (light `:root` and
 * `:root[data-theme="dark"]`), composites translucent surfaces over their
 * backdrop, computes relative-luminance contrast ratios and fails (exit 1) if
 * any required pairing drops below its WCAG AA threshold:
 *
 *   - informative text ....................... >= 4.5 : 1  (WCAG 1.4.3)
 *   - UI controls / focus ring / state dots ... >= 3.0 : 1  (WCAG 1.4.11)
 *
 * Also guards the regressions that caused UX-02 / UX-03:
 *   - no hard-coded white text on red accents (`color: #fff`)
 *   - no `outline: none` that removes the focus ring
 *   - the red solid surfaces consume `--on-red` (dark ink in dark theme)
 *
 * Run: node scripts/check_contrast.mjs
 * No dependencies — plain Node >= 18.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const css = readFileSync(join(ROOT, "src/styles/app.css"), "utf8");

/* ---------- token extraction ---------- */

function block(selector) {
  const start = css.indexOf(selector);
  if (start === -1) throw new Error(`Token block not found: ${selector}`);
  const open = css.indexOf("{", start);
  const close = css.indexOf("}", open);
  return css.slice(open + 1, close);
}

function parseTokens(body) {
  const tokens = {};
  for (const m of body.matchAll(/--([a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    tokens[m[1]] = m[2].trim();
  }
  return tokens;
}

const light = parseTokens(block(":root {"));
const dark = { ...light, ...parseTokens(block(':root[data-theme="dark"] {')), "shadow-float": "0", "shadow-sheet": "0", "font-sans": "x", "font-mono": "x", "tnum": "x", ease: "x", "side-w": "0", "topbar-h": "0", radius: "0" };

/* ---------- colour maths ---------- */

function parseColor(value, tokens) {
  let v = String(value).trim();
  // resolve var(--x) chains (--focus: var(--red); --red: #cf3421) until a real colour is left
  for (let guard = 0; guard < 8; guard++) {
    const varMatch = v.match(/^var\(--([a-z0-9-]+)\)$/i);
    if (!varMatch) break;
    if (!(varMatch[1] in tokens)) throw new Error(`Unknown token --${varMatch[1]}`);
    v = tokens[varMatch[1]].trim();
  }
  if (v.startsWith("#")) {
    let h = v.slice(1);
    if (h.length === 3) h = h.split("").map((c) => c + c).join("");
    if (!/^[0-9a-f]{6}$/i.test(h)) throw new Error(`Unsupported hex: ${v}`);
    return { r: parseInt(h.slice(0, 2), 16), g: parseInt(h.slice(2, 4), 16), b: parseInt(h.slice(4, 6), 16), a: 1 };
  }
  const m = v.match(/^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i);
  if (m) return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
  throw new Error(`Unsupported colour: ${value}`);
}

function composite(fg, bg) {
  const a = fg.a;
  return { r: fg.r * a + bg.r * (1 - a), g: fg.g * a + bg.g * (1 - a), b: fg.b * a + bg.b * (1 - a), a: 1 };
}

function channel(c) {
  const s = c / 255;
  return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
}

function luminance(c) {
  return 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b);
}

function ratio(fg, bg) {
  const a = luminance(fg), b = luminance(bg);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

const hex = (c) => "#" + [c.r, c.g, c.b].map((x) => Math.round(x).toString(16).padStart(2, "0")).join("");

/**
 * Resolve a paint expression against the theme tokens and an opaque backdrop.
 * Supports:
 *   "ink"                              -> token colour (opaque)
 *   "red@.10 over paper-2"             -> translucent token composited over a base token
 */
function paint(expr, tokens, backdrop) {
  if (expr.includes(" over ")) {
    const [top, baseExpr] = expr.split(" over ").map((s) => s.trim());
    const base = paint(baseExpr, tokens, backdrop);
    const [name, alpha] = top.split("@");
    const baseColor = parseColor(`var(--${name})`, tokens);
    const layer = { ...baseColor, a: alpha !== undefined ? +alpha : baseColor.a };
    return composite(layer, base);
  }
  const c = parseColor(`var(--${expr})`, tokens);
  if (c.a < 1) {
    const b = backdrop ? parseColor(`var(--${backdrop})`, tokens) : null;
    // without an explicit backdrop the caller composites (test() pairs fg with its bg)
    if (!b) return c;
    return composite(c, b);
  }
  return c;
}

/* ---------- required pairings ---------- */

const TEXT_PAIRS = [
  // body & secondary ink on every paper/surface plane
  ...[
    "ink", "ink-2", "ink-3", "ink-muted", "red-ink", "green", "amber",
  ].flatMap((fg) => ["paper", "paper-2", "paper-3", "surface"].map((bg) => [fg, bg])),
  // form placeholders live on --surface (and occasionally --paper)
  ["ink-muted", "surface"],
  // chips / status pills / banners on their tinted washes, over each plane
  ["green", "green-wash over paper"],
  ["green", "green-wash over paper-2"],
  ["green", "green-wash over surface"],
  ["amber", "amber-wash over paper"],
  ["amber", "amber-wash over paper-2"],
  ["amber", "amber-wash over surface"],
  ["red-ink", "red-wash over paper"],
  ["red-ink", "red-wash over paper-2"],
  ["red-ink", "red-wash over surface"],
  // inverted surfaces
  ["on-red", "red"],
  ["paper", "ink"],
  ["ink", "red-wash over paper"], // e.g. .status-pill.resolved sits on paper-3, covered above
];

const UI_PAIRS = [
  // focus ring and control boundaries
  ["focus", "paper"],
  ["focus", "paper-2"],
  ["focus", "surface"],
  ["rule-strong", "paper"],
  ["rule-strong", "paper-2"],
  ["rule-strong", "surface"],
  // decorative token: dots, rules, decorative icons — never informative text
  // (the static guards below reject any `color: var(--ink-4)` in app.css)
  ["ink-4", "paper"],
  ["ink-4", "paper-2"],
  ["ink-4", "paper-3"],
  ["ink-4", "surface"],
  // switch tracks (off = ink-3, on = green) and state dots
  ["ink-3", "surface"],
  ["ink-3", "paper"],
  ["green", "surface"],
  ["red", "surface"],
  ["amber", "surface"],
];

const THRESHOLD_TEXT = 4.5;
const THRESHOLD_UI = 3.0;

const failures = [];
const rows = [];

function test(themeName, tokens, pairs, threshold, kind) {
  for (const [fgExpr, bgExpr] of pairs) {
    const fg = paint(fgExpr, tokens);
    const bg = paint(bgExpr, tokens);
    // translucent paints (rules, washes) sit ON the background they are paired with:
    // composite first, then measure against that same backdrop (WCAG 1.4.11 method)
    const effectiveFg = fg.a < 1 ? composite(fg, bg) : fg;
    const r = ratio(effectiveFg, bg);
    const ok = r >= threshold;
    rows.push({ themeName, kind, fgExpr, bgExpr, r, threshold, ok });
    if (!ok) failures.push(`${themeName} ${kind}: --${fgExpr.replace(/ /g, " --")} on --${bgExpr} = ${r.toFixed(2)}:1 (< ${threshold})`);
  }
}

for (const [themeName, tokens] of [["light", light], ["dark", dark]]) {
  test(themeName, tokens, TEXT_PAIRS, THRESHOLD_TEXT, "text");
  test(themeName, tokens, UI_PAIRS, THRESHOLD_UI, "ui");
}

/* ---------- static guards (UX-02/UX-03 regressions) ---------- */

const redSolidProblems = [];
// 1. hard-coded white text (the old dark-theme white-on-red failure)
for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
  const [, selector, body] = m;
  if (/(^|[;\s])color\s*:\s*(#fff(?:fff)?|white)\s*(;|!|$)/i.test(body)) {
    redSolidProblems.push(`hard-coded white text in ${selector.trim().slice(0, 60)}`);
  }
}
// 2. critical controls must keep a visible outline token
if (/outline\s*:\s*(none|0)\b/i.test(css)) redSolidProblems.push("app.css contains `outline: none/0` — removes the focus ring (UX-03)");
// 3. solid red surfaces use --on-red
for (const sel of [".score.sc-critical", ".btn.danger.solid", ".toast.error", ".tb-btn .badge", ".nav-item .nav-count.alert"]) {
  const idx = css.indexOf(sel);
  if (idx === -1) continue;
  const body = css.slice(css.indexOf("{", idx) + 1, css.indexOf("}", idx));
  if (!/color\s*:\s*var\(--on-red\)/.test(body)) redSolidProblems.push(`${sel} must use color: var(--on-red)`);
}
// 4. informative text must not use the decorative --ink-4 token in CSS
for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
  const [, selector, body] = m;
  if (/color\s*:\s*var\(--ink-4\)/.test(body) && !/line-through|text-decoration-color/.test(body)) {
    redSolidProblems.push(`${selector.trim().slice(0, 60)} uses --ink-4 for text colour`);
  }
}

/* ---------- report ---------- */

const pad = (s, n) => String(s).padEnd(n);
console.log("TRACE by Ephemora — contrast check (WCAG 2.x)\n");
for (const themeName of ["light", "dark"]) {
  console.log(`── ${themeName.toUpperCase()} ──`);
  for (const row of rows.filter((r) => r.themeName === themeName)) {
    const line = `${row.ok ? "PASS" : "FAIL"}  ${pad(row.kind, 4)} ${pad(row.fgExpr, 16)} on ${pad(row.bgExpr, 28)} ${row.r.toFixed(2).padStart(6)}:1  (>= ${row.threshold})`;
    console.log(line);
  }
  console.log("");
}

if (redSolidProblems.length) {
  console.log("Statische Guards:");
  for (const p of redSolidProblems) console.log("FAIL  " + p);
  console.log("");
}

const failed = failures.length + redSolidProblems.length;
if (failed) {
  console.error(`✗ ${failed} Kontrast-/Guard-Verstoß/Verstöße gefunden.`);
  process.exit(1);
}
console.log(`✓ Alle ${rows.length} Token-Paarungen erfüllen WCAG AA (Text >= 4.5:1, UI >= 3:1) in Light und Dark.`);
