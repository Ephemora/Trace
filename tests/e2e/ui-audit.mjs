// UI audit: visit every page, click every visible button, exercise every select.
// Flags: console errors, page errors, HTTP >= 400, and buttons with NO visible
// reaction (no DOM change, no request, no modal) — those feel "dead" to users.
// Skips: scan/sync (network + 3 GB grype downloads) and delete/remove (destructive).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

async function loadChromium() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_MODULE) candidates.push(process.env.PLAYWRIGHT_MODULE);
  candidates.push('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs', 'playwright');
  let lastErr;
  for (const c of candidates) {
    try {
      const mod = await import(c);
      const chromium = mod.chromium ?? mod.default?.chromium;
      if (chromium) return chromium;
    } catch (e) { lastErr = e; }
  }
  throw new Error(`Could not load Playwright (set PLAYWRIGHT_MODULE): ${lastErr?.message ?? 'no module'}`);
}

const uiRoot = (process.env.EPHEMORA_UI_URL || 'http://127.0.0.1:5178/#').replace(/\/+$/, '').replace(/#$/, '');
const base = `${uiRoot}/#`;
const apiRoot = (process.env.EPHEMORA_API_URL || 'http://127.0.0.1:47820').replace(/\/+$/, '').replace(/\/api$/, '');
const api = `${apiRoot}/api`;
const TOKEN = process.env.EPHEMORA_API_TOKEN || '';
const ah = TOKEN ? { 'X-Ephemora-Token': TOKEN } : {};

const SKIP_TEXT = /scan now|rescan|full scan|sync|delete|remove|destroy|revoke|purge/i;
const OUT = [];

const chromium = await loadChromium();
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 960 } });
if (TOKEN) await ctx.addInitScript((t) => { try { sessionStorage.setItem('ephemora.apiToken', t); } catch {} }, TOKEN);
// Seed the onboarding tour as "done" so a fresh context behaves like a returning
// user (the tour's modal scrim would otherwise swallow the first clicks/keys).
await ctx.addInitScript(() => { try { localStorage.setItem('ephemora.onboarding', 'done'); } catch {} });
// same pattern as qa-bughunt.mjs: point the app at the audited engine (EPHEMORA_API_URL),
// otherwise it falls back to the default port 47820 and CORS-rejects the custom origin
{
  const port = new URL(apiRoot).port;
  if (port && port !== '47820') await ctx.addInitScript((pt) => { try { sessionStorage.setItem('ephemora.apiPort', pt); } catch {} }, port);
}
const p = await ctx.newPage();

// error collectors, reset per test
let consoleErrs = [], pageErrs = [], httpErrs = [], reqCount = 0;
const resetCollectors = () => { consoleErrs = []; pageErrs = []; httpErrs = []; reqCount = 0; };
p.on('console', (m) => { if (m.type() === 'error') consoleErrs.push(m.text().slice(0, 160)); });
p.on('pageerror', (e) => pageErrs.push(String(e.message).slice(0, 160)));
p.on('response', (r) => { if (r.status() >= 400) httpErrs.push(`HTTP ${r.status()} ${r.url().slice(0, 120)}`); });
p.on('request', () => { reqCount++; });

const bodySig = () => p.locator('body').innerText().then(t => t.replace(/\s+/g, ' ').slice(0, 4000));

async function settle(ms = 500) { await p.waitForTimeout(ms); }

async function clickAndObserve(label, loc, route) {
  resetCollectors();
  const sigBefore = await bodySig();
  let modalBefore = await p.locator('.modal, [role="dialog"]').count();
  try { await loc.click({ timeout: 3000 }); } catch (e) {
    OUT.push({ route, control: label, result: 'CLICK-FAILED', detail: String(e.message).slice(0, 120) });
    await p.keyboard.press('Escape'); return;
  }
  await settle();
  const sigAfter = await bodySig();
  const modalAfter = await p.locator('.modal, [role="dialog"]').count();
  await p.keyboard.press('Escape'); await settle(150);
  const problems = [...pageErrs.map(x => `pageerror: ${x}`), ...consoleErrs.map(x => `console: ${x}`), ...httpErrs];
  if (problems.length) {
    OUT.push({ route, control: label, result: 'ERRORS', detail: problems.join(' | ').slice(0, 300) });
  } else if (sigAfter === sigBefore && modalAfter === modalBefore && reqCount === 0) {
    OUT.push({ route, control: label, result: 'SILENT (no reaction)', detail: '' });
  } else {
    const note = modalAfter > modalBefore ? 'modal opened' : (reqCount ? `${reqCount} req(s)` : 'UI changed');
    OUT.push({ route, control: label, result: 'ok', detail: note });
  }
}

async function auditSelects(route) {
  const sels = p.locator('select:visible');
  const n = await sels.count();
  for (let i = 0; i < n; i++) {
    const s = sels.nth(i);
    const opts = await s.locator('option').allInnerTexts().catch(() => []);
    if (opts.length < 2) continue;
    resetCollectors();
    const sigBefore = await bodySig();
    await s.selectOption({ index: 1 });
    await settle(450);
    const sigAfter = await bodySig();
    const problems = [...pageErrs.map(x => `pageerror: ${x}`), ...consoleErrs.map(x => `console: ${x}`), ...httpErrs];
    await s.selectOption({ index: 0 }).catch(() => {});
    await settle(250);
    if (problems.length) OUT.push({ route, control: `select[${i}] (${opts[0]?.trim()}…)`, result: 'ERRORS', detail: problems.join(' | ').slice(0, 300) });
    else if (sigAfter === sigBefore && reqCount === 0) OUT.push({ route, control: `select[${i}] (${opts[0]?.trim()}…)`, result: 'SILENT', detail: `${opts.length} options, no change on select` });
    else OUT.push({ route, control: `select[${i}] (${opts[0]?.trim()}…)`, result: 'ok', detail: `${opts.length} options` });
  }
}

// 1. discover nav routes from the rendered sidebar
await p.goto(base + '/', { waitUntil: 'networkidle' }); await settle(800);
const hrefs = await p.locator('a[href*="#"]').evaluateAll(as => [...new Set(as.map(a => a.getAttribute('href')))]);
const routes = [...new Set(['/', ...hrefs.map(h => h.replace(/^.*#/, '') || '/')])].filter(r => r.length < 60);
OUT.push({ route: 'DISCOVER', control: 'nav routes', result: 'ok', detail: routes.join(', ') });

for (const route of routes) {
  const url = route === '/' ? `${base}/` : `${base}/${route.replace(/^\/+/, '')}`;
  try { await p.goto(url, { waitUntil: 'networkidle' }); } catch { await p.goto(url); }
  await settle(700);

  // buttons: dedupe by visible text
  const btns = p.locator('button:visible');
  const bn = await btns.count();
  const seen = new Map(); // text -> index
  const plan = [];
  for (let i = 0; i < bn; i++) {
    const t = (await btns.nth(i).innerText().catch(() => '')).trim().replace(/\s+/g, ' ');
    if (!t || t.length > 40) continue;
    if (seen.has(t)) continue;
    seen.set(t, i);
    plan.push({ text: t, index: i });
  }
  for (const { text, index } of plan) {
    // fresh page per button for clean state
    try { await p.goto(url, { waitUntil: 'networkidle' }); } catch { await p.goto(url); }
    await settle(500);
    if (SKIP_TEXT.test(text)) { OUT.push({ route, control: text, result: 'skipped', detail: 'destructive/network' }); continue; }
    const loc = p.locator('button:visible', { hasText: text }).first();
    if (!(await loc.count())) { OUT.push({ route, control: text, result: 'VANISHED', detail: 'button gone after re-goto' }); continue; }
    await clickAndObserve(text, loc, route);
  }
  await auditSelects(route);
}

await b.close();
const bad = OUT.filter(o => o.result !== 'ok' && o.result !== 'skipped');
console.log('=== AUDIT RESULTS ===');
for (const o of OUT) console.log(`${o.result.padEnd(22)} ${o.route.padEnd(24)} ${o.control} ${o.detail ? '— ' + o.detail : ''}`);
console.log(`\nTOTAL: ${OUT.length} checks, ${OUT.filter(o => o.result === 'ok').length} ok, ${OUT.filter(o => o.result === 'skipped').length} skipped, ${bad.length} flagged`);
fs.writeFileSync('/tmp/ephemora-ui-audit.json', JSON.stringify(OUT, null, 2));
