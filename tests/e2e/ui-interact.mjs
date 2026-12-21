// Headless UI interaction test: creates a watchlist, toggles a setting, opens the
// system sources tab, adds a finding note, triggers a report and creates a project.
// Uses an authenticated browser context (token in sessionStorage) and screenshots
// in ${TMPDIR:-/tmp}/ephemora-e2e-shots.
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

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const sampleApp = path.resolve(repoRoot, 'examples', 'sample-app');

const uiRoot = (process.env.EPHEMORA_UI_URL || 'http://127.0.0.1:5178/#').replace(/\/+$/, '').replace(/#$/, '');
const base = `${uiRoot}/#`;
const apiRoot = (process.env.EPHEMORA_API_URL || 'http://127.0.0.1:47820').replace(/\/+$/, '').replace(/\/api$/, '');
const api = `${apiRoot}/api`;
const TOKEN = process.env.EPHEMORA_API_TOKEN || '';
const ah = { 'User-Agent': 'trace/e2e', ...(TOKEN ? { 'X-Ephemora-Token': TOKEN } : {}) };
const get = async p => (await fetch(api + p, { headers: ah })).json();
const SHOTS = path.join(process.env.TMPDIR || '/tmp', 'ephemora-e2e-shots');
fs.mkdirSync(SHOTS, { recursive: true });
const shot = (name) => path.join(SHOTS, `${name}.png`);

const chromium = await loadChromium();
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 960 } });
if (TOKEN) await ctx.addInitScript(t => { try { sessionStorage.setItem('ephemora.apiToken', t); } catch {} }, TOKEN);
// The first-run onboarding tour overlays the app with a modal scrim; a fresh
// Playwright context would never dismiss it, blocking every click below.
// Seed "done" like a returning user would have (see src/components/Onboarding.tsx).
await ctx.addInitScript(() => { try { localStorage.setItem('ephemora.onboarding', 'done'); } catch {} });
const p = await ctx.newPage();
const errs = []; p.on('pageerror', e => errs.push('PAGEERR ' + e.message)); p.on('console', m => m.type() === 'error' && errs.push('CONSOLE ' + m.text()));
p.on('response', r => { if (r.status() >= 400) errs.push(`HTTP ${r.status()} ${r.url()}`); });
let fails = 0;
const check = (name, ok, extra = '') => { if (!ok) fails++; console.log(`${ok ? ' ok ' : 'FAIL'} ${name} ${extra}`); };

// 1. Watchlists: create
await p.goto(base + '/watchlists', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(700);
await p.screenshot({ path: shot('watchlists') });
const addW = p.getByRole('button', { name: /New watchlist/i }).first();
check('watchlist new button exists', await addW.count() > 0);
if (await addW.count()) {
  await addW.click(); await p.waitForTimeout(500);
  await p.screenshot({ path: shot('watchlist-new') });
  const nameInput = p.locator('.modal input[type="text"], .modal input:not([type]), [role="dialog"] input').first();
  if (await nameInput.count()) {
    await nameInput.fill('UI smoke watchlist'); await p.waitForTimeout(200);
    const save = p.locator('.modal button, [role="dialog"] button').filter({ hasText: /Create|Save|Add watchlist/i }).first();
    if (await save.count()) await save.click();
    await p.waitForTimeout(1000);
    const wls = await get('/watchlists'); check('watchlist created via UI', wls.some(w => w.name === 'UI smoke watchlist'), JSON.stringify(wls.map(w => w.name)));
  }
}
await p.screenshot({ path: shot('watchlists-after') });

// 2. Settings: toggle notify_scan_complete
await p.goto(base + '/settings?tab=notifications', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(800);
await p.screenshot({ path: shot('settings'), fullPage: true });
const before = (await get('/settings'))['notify_scan_complete'];
const sw = p.locator('button[role="switch"][aria-label="Notify for finished scans"]');
check('settings switch found', await sw.count() > 0);
if (await sw.count()) { await sw.click(); await p.waitForTimeout(700); }
const beforeS = (await get('/settings'))['notify_scan_complete'];
check('settings toggle persisted', beforeS !== before, `${before} -> ${beforeS}`);

// 3. System: sources tab
await p.goto(base + '/system', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(900);
await p.screenshot({ path: shot('system'), fullPage: true });
await p.goto(base + '/system?tab=sources', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(1100);
const syncBtn = p.getByRole('button', { name: /Sync all enabled/i }).first();
check('system sync button exists', await syncBtn.count() > 0);
await p.screenshot({ path: shot('system-sources'), fullPage: true });

// 4. Finding detail: add comment
const fnd = await get('/findings?status=open&limit=1'); const fid = fnd[0]?.id;
if (fid) {
  // Reused database: the first open finding may already carry the note from a
  // previous run (then the app correctly hides "Add a note"). Reset it so the
  // flow below is testable on every run.
  await fetch(`${api}/findings/${fid}`, { method: 'PATCH', headers: { ...ah, 'Content-Type': 'application/json' }, body: JSON.stringify({ notes: null }) });
  await p.goto(`${base}/findings/${fid}`, { waitUntil: 'domcontentloaded' });
  const addNote = p.getByRole('button', { name: /Add a note|Edit note/i }).first();
  await addNote.waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  await p.screenshot({ path: shot('finding'), fullPage: true });
  if (await addNote.count()) { await addNote.click(); await p.waitForTimeout(300); }
  const ta = p.locator('textarea').first();
  await ta.waitFor({ state: 'visible', timeout: 5000 }).catch(() => {});
  if (await ta.count()) {
    await ta.fill('UI smoke note: triaged, patch planned for Friday.');
    await p.getByRole('button', { name: /Save note/i }).first().click(); await p.waitForTimeout(900);
    const det = await get('/findings/' + fid);
    check('note saved via UI', JSON.stringify(det).includes('UI smoke note'), `events=${det.events?.length}`);
  } else check('finding textarea exists', false);
  await p.screenshot({ path: shot('finding-after'), fullPage: true });
}

// 5. Reports: generate JSON/HTML download
await p.goto(base + '/reports', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(900);
await p.screenshot({ path: shot('reports'), fullPage: true });
const gen = p.getByRole('button', { name: /Download .* as JSON/i }).first();
check('reports JSON action button exists', await gen.count() > 0);
if (await gen.count()) { await gen.click(); await p.waitForTimeout(1200); await p.screenshot({ path: shot('reports-after'), fullPage: true }); }

// 6. Assets: add-project modal -> create new project pointing at examples/sample-app
await p.goto(base + '/assets', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(700);
await p.screenshot({ path: shot('assets'), fullPage: true });
const addBtn = p.getByRole('button', { name: /Add project|Add asset/i }).first();
await addBtn.click(); await p.waitForTimeout(500);
const modal = p.locator('.modal, [role="dialog"]').first();
await modal.locator('#ap-name').fill('UI created project');
await modal.locator('#ap-path').fill(sampleApp);
await p.screenshot({ path: shot('add-project'), fullPage: true });
const createB = modal.locator('button').filter({ hasText: /Add project/i }).last();
await createB.click(); await p.waitForTimeout(900);
const projs = await get('/projects');
check('project created via UI', projs.some(x => x.name === 'UI created project'), JSON.stringify(projs.map(x => x.name)));
await p.screenshot({ path: shot('assets-after'), fullPage: true });

console.log(`\nUI interact: failures=${fails}, errors=${errs.length}`); errs.slice(0, 12).forEach(e => console.log('  ', e));
await b.close();
process.exit(fails > 0 || errs.length > 0 ? 1 : 0);
