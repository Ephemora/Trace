// Headless UI smoke test: visits every route with an authenticated browser context
// (token injected into sessionStorage via addInitScript) and exercises the main
// shell interactions. Screenshots go to ${TMPDIR:-/tmp}/ephemora-e2e-shots.
import fs from 'node:fs';
import path from 'node:path';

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
const get = async p => (await fetch(api + p, { headers: ah })).json();
const SHOTS = path.join(process.env.TMPDIR || '/tmp', 'ephemora-e2e-shots');
fs.mkdirSync(SHOTS, { recursive: true });
const shot = (name, opts = {}) => path.join(SHOTS, `${name}.png`);

const chromium = await loadChromium();
const proj = await get('/projects');
const pid = proj[0]?.id;
const fnd = await get('/findings?status=open&limit=1');
const fid = fnd[0]?.id;
const feed = await get('/feed?per_page=1');
const itemId = feed.items?.[0]?.id;
const cves = await get('/cves/search?q=vite');
const cid = cves[0]?.id ?? 'CVE-2026-11270';
const tasks = await get('/tasks');
const tid = tasks[0]?.id;
const routes = [
  ['overview', '/'], ['exposure', '/exposure'], ['feed', '/feed'], ['feed-item', itemId ? `/feed?item=${itemId}` : '/feed'],
  ['watchlists', '/watchlists'], ['cves-search', '/cves?q=vite'], ['cve-detail', `/cves/${encodeURIComponent(cid)}`],
  ['assets', '/assets'], ['project', `/assets/${pid}`], ['project-components', `/assets/${pid}?tab=components`],
  ['project-graph', `/assets/${pid}?tab=graph`], ['project-scans', `/assets/${pid}?tab=scans`], ['project-sbom', `/assets/${pid}?tab=sbom`],
  ['findings', '/findings'], ['finding-detail', fid ? `/findings/${fid}` : '/findings'],
  ['remediation', '/remediation'], ['remediation-activity', '/remediation?tab=activity'],
  ['task-detail', tid ? `/remediation/tasks/${tid}` : '/remediation'],
  ['reports', '/reports'], ['system', '/system'], ['settings', '/settings'],
];
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 980 }, deviceScaleFactor: 2 });
if (TOKEN) await ctx.addInitScript(t => { try { sessionStorage.setItem('ephemora.apiToken', t); } catch {} }, TOKEN);
// Seed the onboarding tour as "done" so a fresh context behaves like a returning
// user (the tour's modal scrim would otherwise swallow the first clicks/keys).
await ctx.addInitScript(() => { try { localStorage.setItem('ephemora.onboarding', 'done'); } catch {} });
const page = await ctx.newPage();
const errs = [];
page.on('pageerror', e => errs.push('PAGEERROR ' + e.message));
page.on('console', m => { if (m.type() === 'error') errs.push('CONSOLE ' + m.text()); });
page.on('response', r => { if (r.status() >= 400 && r.url().includes('/api/')) errs.push(`HTTP ${r.status()} ${r.url()}`); });
let failures = 0;
for (const [name, route] of routes) {
  const before = errs.length;
  await page.goto(base + route, { waitUntil: 'networkidle', timeout: 30000 }).catch(e => { errs.push(`GOTO ${name}: ${e.message}`); });
  await page.waitForTimeout(700);
  const body = await page.evaluate(() => document.body.innerText.slice(0, 200).replace(/\n/g, ' | '));
  const newErrs = errs.slice(before);
  const heading = await page.evaluate(() => (document.querySelector('h1')?.textContent || document.querySelector('.page-title')?.textContent || '').slice(0, 70));
  const ok = newErrs.length === 0 && body.length > 20;
  if (!ok) failures++;
  console.log(`${ok ? ' ok ' : 'FAIL'} ${name.padEnd(20)} h1="${heading}" ${newErrs.length ? ':: ' + newErrs.slice(0,2).join(' ; ') : ''}`);
  if (name === 'overview' || name === 'exposure' || name === 'feed' || name === 'reports' || name === 'system') {
    await page.screenshot({ path: shot(name) });
  }
}

// interactions on overview
await page.goto(base + '/', { waitUntil: 'networkidle' });
await page.waitForTimeout(700);
// theme toggle (cycles system -> light -> dark via the topbar button)
const themeBtn = page.locator('button[aria-label^="Theme"]').first();
const a0 = await themeBtn.getAttribute('aria-label');
await themeBtn.click(); await page.waitForTimeout(500);
const a1 = await themeBtn.getAttribute('aria-label');
await themeBtn.click(); await page.waitForTimeout(500);
const tDark = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
await themeBtn.click(); await page.waitForTimeout(500);
const a3 = await themeBtn.getAttribute('aria-label');
const themeOk = a0 !== a1 && a1 !== a3 && tDark === 'dark';
console.log('theme toggle:', a0, '->', a1, '-> dark?', tDark, '->', a3, themeOk ? 'ok' : 'FAIL');
if (!themeOk) failures++;
// global search
const search = page.locator('input[placeholder*="Search"]').first();
await search.click(); await search.fill('log4j'); await page.waitForTimeout(800);
const sug = await page.evaluate(() => document.querySelectorAll('[role="option"], .combo-item, .search-item').length);
await page.screenshot({ path: shot('search') });
console.log('global search suggestions:', sug, sug > 0 ? 'ok' : 'FAIL');
if (!sug) failures++;
await page.keyboard.press('Escape');
// notifications popover
const bell = page.locator('button[aria-label*="otification"], button[title*="otification"]').first();
if (await bell.count()) { await bell.click(); await page.waitForTimeout(600); const pop = await page.evaluate(() => !!document.querySelector('.popover, .notif-pop, [data-popover]')); console.log('notifications popover:', pop ? 'ok' : 'FAIL'); if (!pop) failures++; await page.keyboard.press('Escape'); }
// feed drawer
await page.goto(base + '/feed', { waitUntil: 'networkidle' }); await page.waitForTimeout(800);
const row = page.locator('.feed-row').first();
if (await row.count()) { await row.click(); await page.waitForTimeout(900); const drawer = await page.evaluate(() => !!document.querySelector('.drawer, .feed-drawer, [role="dialog"]')); console.log('feed drawer opens:', drawer ? 'ok' : 'FAIL'); if (!drawer) failures++; await page.screenshot({ path: shot('feed-drawer') }); }
else { console.log('feed drawer opens: skipped (no feed items in database)'); }
// add project modal
await page.goto(base + '/assets', { waitUntil: 'networkidle' }); await page.waitForTimeout(800);
const addBtn = page.getByRole('button', { name: /Add project|Add asset/i }).first();
if (await addBtn.count()) { await addBtn.click(); await page.waitForTimeout(700); const modal = await page.evaluate(() => !!document.querySelector('.modal, [role="dialog"]')); console.log('add project modal:', modal ? 'ok' : 'FAIL'); if (!modal) failures++; await page.screenshot({ path: shot('add-project') }); }
console.log(`\nUI smoke: ${routes.length + 4} checks, failures=${failures}, console errors=${errs.length}`);
await browser.close();
process.exit(failures ? 1 : 0);
