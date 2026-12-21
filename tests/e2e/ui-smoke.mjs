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
const ah = { 'User-Agent': 'trace/e2e', ...(TOKEN ? { 'X-Ephemora-Token': TOKEN } : {}) };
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
const cid = cves[0]?.id ?? null;
const searchTerm = (proj[0]?.name || fnd[0]?.component_name || cves[0]?.id || '').trim() || null;
const tasks = await get('/tasks');
const tid = tasks[0]?.id;
const routes = [
  ['overview', '/'], ['exposure', '/exposure'], ['feed', '/feed'], ['feed-item', itemId ? `/feed?item=${itemId}` : '/feed'],
  ['watchlists', '/watchlists'], ['cves-search', '/cves?q=vite'],
  ...(cid ? [['cve-detail', `/cves/${encodeURIComponent(cid)}`]] : []),
  ['assets', '/assets'], ['project', `/assets/${pid}`], ['project-components', `/assets/${pid}?tab=components`],
  ['project-graph', `/assets/${pid}?tab=graph`], ['project-scans', `/assets/${pid}?tab=scans`], ['project-sbom', `/assets/${pid}?tab=sbom`],
  ['findings', '/findings'], ['finding-detail', fid ? `/findings/${fid}` : '/findings'],
  ['remediation', '/remediation'], ['remediation-activity', '/remediation?tab=activity'],
  ['task-detail', tid ? `/remediation/tasks/${tid}` : '/remediation'],
  ['reports', '/reports'], ['system', '/system'], ['settings', '/settings'],
];
if (!cid) console.log('cve-detail: skipped (no CVE search result in fixture)');
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 980 }, deviceScaleFactor: 2 });
if (TOKEN) await ctx.addInitScript(t => { try { sessionStorage.setItem('ephemora.apiToken', t); } catch {} }, TOKEN);
// Seed the onboarding tour as "done" so a fresh context behaves like a returning
// user (the tour's modal scrim would otherwise swallow the first clicks/keys).
await ctx.addInitScript(() => { try { localStorage.setItem('ephemora.onboarding', 'done'); } catch {} });
const page = await ctx.newPage();
const errs = [];
const apiEvents = [];
const redactUrl = raw => raw.replace(/([?&][^=]*(?:token|key|secret|auth)[^=]*=)[^&]*/gi, '$1<redacted>');
page.on('pageerror', e => errs.push('PAGEERROR ' + e.message));
page.on('console', m => { if (m.type() === 'error') errs.push('CONSOLE ' + m.text()); });
page.on('request', r => { if (r.url().includes('/api/')) apiEvents.push(`REQ ${r.method()} ${redactUrl(r.url())}`); });
page.on('requestfailed', r => { if (r.url().includes('/api/')) apiEvents.push(`FAILED ${redactUrl(r.url())} ${r.failure()?.errorText ?? ''}`); });
page.on('response', r => {
  if (!r.url().includes('/api/')) return;
  apiEvents.push(`RES ${r.status()} ${redactUrl(r.url())}`);
  if (r.status() >= 400) errs.push(`HTTP ${r.status()} ${redactUrl(r.url())}`);
});
let failures = 0;
let handoffChecks = 0;
for (const [name, route] of routes) {
  const before = errs.length;
  await page.goto(base + route, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(e => { errs.push(`GOTO ${name}: ${e.message}`); });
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

// Graph fullscreen control: native Fullscreen API or the in-app fallback must
// both enter and leave the graph's fullscreen state.
await page.goto(base + `/assets/${pid}?tab=graph`, { waitUntil: 'domcontentloaded' });
const fullscreenButton = page.locator('.graph-fullscreen-button');
await fullscreenButton.waitFor({ state: 'visible', timeout: 30000 }).catch(() => {});
const fullscreenAvailable = await fullscreenButton.count() > 0;
console.log('graph fullscreen button:', fullscreenAvailable ? 'ok' : 'FAIL');
if (!fullscreenAvailable) failures++;
if (fullscreenAvailable) {
  await fullscreenButton.click();
  await page.waitForTimeout(500);
  const fullscreenOn = await page.evaluate(() => {
    const el = document.querySelector('.graph-wrap');
    return !!el && (el.classList.contains('is-fullscreen') || document.fullscreenElement === el);
  });
  console.log('graph fullscreen on:', fullscreenOn ? 'ok' : 'FAIL');
  if (!fullscreenOn) failures++;
  await page.keyboard.press('Escape');
  await page.waitForTimeout(500);
  const fullscreenOff = await page.evaluate(() => {
    const el = document.querySelector('.graph-wrap');
    return !!el && !el.classList.contains('is-fullscreen') && document.fullscreenElement !== el;
  });
  console.log('graph fullscreen off:', fullscreenOff ? 'ok' : 'FAIL');
  if (!fullscreenOff) failures++;
}

// interactions on overview
await page.goto(base + '/', { waitUntil: 'domcontentloaded' });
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
if (searchTerm) {
  const searchApiStart = apiEvents.length;
  await search.click(); await search.fill(searchTerm);
  await page.waitForFunction(() => {
    const nodes = [...document.querySelectorAll('#sb-pop [role="option"]')];
    return nodes.some((node) => {
      const rect = node.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    });
  }, null, { timeout: 15000 }).catch(() => {});
  const sug = await page.evaluate(() => document.querySelectorAll('#sb-pop [role="option"]').length);
  await page.screenshot({ path: shot('search') });
  console.log('global search suggestions:', sug, sug > 0 ? 'ok' : 'FAIL');
  if (!sug) {
    failures++;
    console.log('global search API trace:\n' + apiEvents.slice(searchApiStart).join('\n'));
  }
  await page.keyboard.press('Escape');
} else {
  console.log('global search suggestions: skipped (no searchable fixture data)');
}
// notifications popover
const bell = page.locator('button[aria-label*="otification"], button[title*="otification"]').first();
if (await bell.count()) { await bell.click(); await page.waitForTimeout(600); const pop = await page.evaluate(() => !!document.querySelector('.popover, .notif-pop, [data-popover]')); console.log('notifications popover:', pop ? 'ok' : 'FAIL'); if (!pop) failures++; await page.keyboard.press('Escape'); }
// feed drawer
await page.goto(base + '/feed', { waitUntil: 'domcontentloaded' }); await page.waitForTimeout(800);
const row = page.locator('.feed-row').first();
if (await row.count()) { await row.click(); await page.waitForTimeout(900); const drawer = await page.evaluate(() => !!document.querySelector('.drawer, .feed-drawer, [role="dialog"]')); console.log('feed drawer opens:', drawer ? 'ok' : 'FAIL'); if (!drawer) failures++; await page.screenshot({ path: shot('feed-drawer') }); }
else { console.log('feed drawer opens: skipped (no feed items in database)'); }
// add project modal
await page.goto(base + '/assets', { waitUntil: 'domcontentloaded' }); await page.waitForTimeout(800);
const addBtn = page.getByRole('button', { name: /Add project|Add asset/i }).first();
if (await addBtn.count()) { await addBtn.click(); await page.waitForTimeout(700); const modal = await page.evaluate(() => !!document.querySelector('.modal, [role="dialog"]')); console.log('add project modal:', modal ? 'ok' : 'FAIL'); if (!modal) failures++; await page.screenshot({ path: shot('add-project') }); }
// Structured handoff/metadata regression: use a local, synthetic API response
// so this check does not need an external scanner, an AI provider or Apple
// inventory facts. The real finding supplies the surrounding detail shape.
async function structuredHandoffSmoke() {
  if (!fid) {
    console.log('structured handoff: skipped (no finding in database)');
    return;
  }
  const original = await get(`/findings/${fid}`);
  if (!original?.finding) {
    handoffChecks++;
    failures++;
    console.log('structured handoff detail: FAIL (detail unavailable)');
    return;
  }
  const mockDetail = JSON.parse(JSON.stringify(original));
  const finding = mockDetail.finding;
  Object.assign(finding, {
    status: 'open',
    fix_state: 'fixed',
    component_version: '1.0.0',
    fix_versions: ['1.0.1'],
    affected_range: '< 1.0.1',
    affects_installed_version: true,
    installed_satisfies_fix: false,
    location: '/opt/example/lib',
    owner: 'example-owner',
    managed_by: 'example-manager',
    upgrade_blocked: true,
    remediation_constraint: 'example constraint',
    usage_signal: 'example-usage-signal',
    aliases: ['GHSA-EXAMPLE'],
    corroborated_by: ['example-scanner'],
  });
  // Nested reachability is the current contract and must win over the
  // top-level legacy fallback. The second pass below removes the nested value
  // to verify that the legacy fallback still works for older backends.
  finding.reachability = 'example-legacy-reachability';
  finding.component_context = {
    component_id: finding.component_id,
    component_name: finding.component_name,
    installed_version: '1.0.0',
    sibling_open_findings: [{
      id: 'sibling-example',
      vuln_id: 'CVE-EXAMPLE-SIBLING',
      cve_id: 'CVE-EXAMPLE-SIBLING',
      severity: 'high',
      status: 'open',
      fix_versions: ['1.0.2'],
    }],
    consolidated_min_fix: '1.0.2',
    usage_signal: 'example-usage-signal',
    reachability: 'example-reachability-signal',
  };

  const pattern = `**/api/findings/${fid}`;
  await page.route(pattern, async route => {
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mockDetail) });
  });
  try {
    await page.goto(base + `/findings/${fid}`, { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.waitForTimeout(700);
    const text = await page.locator('body').innerText();
    const expected = [
      '< 1.0.1', '/opt/example/lib', 'example-manager', 'example constraint',
      'example-usage-signal', '1.0.2', 'CVE-EXAMPLE-SIBLING', 'GHSA-EXAMPLE',
      'example-scanner',
    ];
    const missing = expected.filter(value => !text.includes(value));
    handoffChecks++;
    const metadataOk = missing.length === 0;
    console.log(`structured handoff metadata: ${metadataOk ? 'ok' : 'FAIL'}${missing.length ? ` missing=${missing.join(', ')}` : ''}`);
    if (!metadataOk) failures++;

    handoffChecks++;
    const nestedReachabilityOk = text.includes('example-reachability-signal') && !text.includes('example-legacy-reachability');
    console.log(`structured handoff nested reachability precedence: ${nestedReachabilityOk ? 'ok' : 'FAIL'}`);
    if (!nestedReachabilityOk) failures++;

    handoffChecks++;
    const copyVisible = await page.getByRole('button', { name: /Copy for AI/i }).count() > 0;
    console.log(`structured handoff Copy for AI action: ${copyVisible ? 'ok' : 'FAIL'}`);
    if (!copyVisible) failures++;

    // Legacy fallback: nested is absent/null, so the documented top-level
    // value must become visible instead of being discarded.
    finding.component_context.reachability = null;
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.waitForTimeout(700);
    const legacyText = await page.locator('body').innerText();
    handoffChecks++;
    const legacyFallbackOk = legacyText.includes('example-legacy-reachability');
    console.log(`structured handoff legacy reachability fallback: ${legacyFallbackOk ? 'ok' : 'FAIL'}`);
    if (!legacyFallbackOk) failures++;
  } catch (error) {
    handoffChecks += 4;
    failures += 4;
    console.log(`structured handoff: FAIL (${error.message})`);
  } finally {
    await page.unroute(pattern);
  }
}
await structuredHandoffSmoke();

console.log(`\nUI smoke: ${routes.length + 4 + handoffChecks} checks, failures=${failures}, console errors=${errs.length}`);
await browser.close();
process.exit(failures ? 1 : 0);
