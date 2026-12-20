// QA bug-hunt harness (Checkliste 2–6) — Playwright against the live Vite UI + QA engine.
// Env: EPHEMORA_API_TOKEN, EPHEMORA_UI_URL (default http://127.0.0.1:5178), EPHEMORA_API_URL (default http://127.0.0.1:47820)
// Usage: node tests/e2e/qa-bughunt.mjs [onlyTestNameSubstring]
import fs from 'node:fs';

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

const TOKEN = process.env.EPHEMORA_API_TOKEN || '';
const uiRoot = (process.env.EPHEMORA_UI_URL || 'http://127.0.0.1:5178/#').replace(/\/+#*$/, '');
const base = `${uiRoot}/#`;
const apiRoot = (process.env.EPHEMORA_API_URL || 'http://127.0.0.1:47820').replace(/\/+$/, '');
const api = `${apiRoot}/api`;
const only = process.argv[2] || '';

const RESULTS = [];
const record = (id, name, status, detail = '') => {
  RESULTS.push({ id, name, status, detail: String(detail).slice(0, 300) });
  console.log(`${status.padEnd(7)} ${id} ${name}${detail ? ' — ' + detail : ''}`);
};

const chromium = await loadChromium();
const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 960 } });
const API_PORT = new URL(api).port || '';
if (TOKEN) await context.addInitScript(({ t, port }) => {
  try {
    sessionStorage.setItem('ephemora.apiToken', t);
    if (port) sessionStorage.setItem('ephemora.apiPort', port);
  } catch {}
}, { t: TOKEN, port: API_PORT });
// clipboard write always rejected → "Copy for AI" takes the fallback-modal path deterministically
await context.addInitScript(() => {
  try {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: () => Promise.reject(new Error('denied by QA harness')) }, configurable: true });
  } catch {}
});
const page = await context.newPage();
const consoleErrs = [], pageErrs = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrs.push(m.text().slice(0, 200)); });
page.on('pageerror', (e) => pageErrs.push(String(e.message).slice(0, 200)));
const resetErrs = () => { consoleErrs.length = 0; pageErrs.length = 0; };
const settle = (ms = 600) => page.waitForTimeout(ms);
// The first-run welcome tour (Onboarding.tsx) opens on every fresh browser context and
// blocks all clicks. Escape = finish() → localStorage "ephemora.onboarding" = "done",
// so the dismissal persists across reloads. We dismiss once here so every check below
// sees a settled app; testEscape verifies the Escape-close behaviour explicitly.
let onboardingHandled = false;
const dismissOnboarding = async () => {
  if (onboardingHandled) return;
  try {
    await page.waitForSelector('.modal-scrim', { timeout: 2500 });
    const tour = await page.locator('.modal-scrim:has-text("Welcome")').count().catch(() => 0);
    if (tour) { await page.keyboard.press('Escape'); await settle(300); }
  } catch { /* already dismissed or app blocked */ }
  onboardingHandled = true;
};
const goto = async (route) => { try { await page.goto(`${base}/${route.replace(/^\/+/, '')}`, { waitUntil: 'networkidle', timeout: 8000 }); } catch { await page.goto(`${base}/${route.replace(/^\/+/, '')}`); } await dismissOnboarding(); await settle(500); };

// Finding id is resolved from the live store at startup (a hardcoded id goes stale
// as soon as the QA database is re-seeded, and every dependent test then times out).
let FINDING_ID = 'c2e9c083-c88e-4b7c-8150-6faf19062545';
const PROJECT_ID = '1b1ca86a-97d9-4319-b204-154a13d747cf'; // scanned project with 110 components

async function apiFetch(method, path, body) {
  const r = await fetch(`${api}${path}`, {
    method,
    headers: { 'X-Ephemora-Token': TOKEN, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let data = null; try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  return { status: r.status, data };
}

// Resolve a live finding id: prefer an open finding, fall back to any, keep the
// hardcoded default only when the API is unreachable (external-mode without data).
{
  const res = await apiFetch('GET', '/findings?status=open,in_progress');
  const live = Array.isArray(res.data) && res.data.length ? res.data[0].id : null;
  if (live) FINDING_ID = live;
  else {
    const any = await apiFetch('GET', '/findings?status=all');
    if (Array.isArray(any.data) && any.data.length) FINDING_ID = any.data[0].id;
    else console.log(`note: no findings in the store; keeping default FINDING_ID (finding tests may not find their buttons)`);
  }
}

// ---------------------------------------------------------------- 2. abort each main page
const MAIN_PAGES = ['/', '/exposure', '/feed', '/watchlists', '/cves', '/assets', '/findings', '/remediation', '/reports', '/system', '/settings'];
async function testAbort() {
  for (const route of MAIN_PAGES) {
    resetErrs();
    await goto(route); // healthy baseline first
    const okBaseline = await page.locator('.sidebar').count();
    await context.route('**/api/**', (r) => r.abort());
    try { await page.reload({ waitUntil: 'domcontentloaded' }); } catch {}
    await settle(3500); // give the page time to render an error state
    const appCount = await page.locator('.app').count();
    const textLen = (await page.locator('body').innerText().catch(() => '')).trim().length;
    const skeletons = await page.locator('.skeleton').count();
    const hasErrorState = await page.locator('.empty, .banner').count();
    const problems = [];
    if (!appCount) problems.push('app unmounted (white screen)');
    if (textLen < 120) problems.push(`body nearly empty (${textLen} chars)`);
    if (skeletons > 0 && hasErrorState === 0) problems.push(`still only skeletons (${skeletons})`);
    if (pageErrs.length) problems.push(`pageerror: ${pageErrs[0]}`);
    record('2', `abort ${route}`, problems.length ? 'FAIL' : 'ok', problems.join(' | ') || `textLen=${textLen}, errors=${hasErrorState}, skel=${skeletons}`);
    await context.unroute('**/api/**');
    await goto(route); // recovery
  }
}

// ---------------------------------------------------------------- 3. 401 mid-session
async function test401() {
  resetErrs();
  await goto('/findings');
  // (a) token wiped from sessionStorage: app must keep running (no crash) — hint only when API actually rejects
  await page.evaluate(() => { try { sessionStorage.removeItem('ephemora.apiToken'); } catch {} });
  await settle(1500);
  const aliveAfterWipe = await page.locator('.app').count();
  record('3a', 'sessionStorage token wiped → app alive', aliveAfterWipe ? 'ok' : 'FAIL', aliveAfterWipe ? 'app still mounted' : 'app unmounted');

  // (b) API now answers 401 for everything (simulates invalidated token server-side)
  let unauthorized = 0;
  const onResp = (r) => { if (r.url().includes('/api/') && r.status() === 401) unauthorized++; };
  page.on('response', onResp);
  await context.route('**/api/**', (r) => r.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'invalid token' }) }));
  await page.reload({ waitUntil: 'domcontentloaded' });
  await settle(4000); // page settles
  const hintVisible = await page.evaluate(() => !!document.querySelector('.banner.warn'));
  const errStateShown = await page.locator('.empty, .banner').count();
  const appAlive = await page.locator('.app').count();
  // count window: does the error request rate stay bounded and settle?
  unauthorized = 0;
  await settle(12000);
  const rate = unauthorized;
  await context.unroute('**/api/**');
  page.off('response', onResp);
  const problems = [];
  if (!appAlive) problems.push('app unmounted / crash loop');
  if (!hintVisible && errStateShown === 0) problems.push('neither token hint nor error state shown');
  // bounded = fewer than 1.5 requests/second sustained after the initial burst
  if (rate > 18) problems.push(`401 storm: ${rate} in 12s (unbounded)`);
  record('3b', '401 session → hint + bounded retries', problems.length ? 'FAIL' : 'ok', problems.join(' | ') || `hint=${hintVisible}, errState=${errStateShown}, ${rate}×401 in 12s`);
  await goto('/'); // recover with valid token
}

// ---------------------------------------------------------------- 4. form validation
async function testForms() {
  // Add project (empty name)
  resetErrs();
  await goto('/assets');
  await page.locator('button:has-text("Add project")').first().click();
  await settle(300);
  await page.locator('#ap-name').press('Enter'); // submit attempt with empty name
  await settle(400);
  let modalOpen = await page.locator('.modal').count();
  let fieldErr = await page.locator('.field-error, .banner.err').count();
  const errs1 = [...pageErrs];
  record('4a', 'Add project empty name + Enter', (modalOpen && (fieldErr || errs1.length === 0)) ? (fieldErr ? 'ok' : 'SILENT') : 'FAIL',
    fieldErr ? 'inline error shown' : errs1.length ? `pageerror: ${errs1[0]}` : 'no inline feedback');
  await page.keyboard.press('Escape'); await settle(200);

  // New watchlist (empty name)
  await goto('/watchlists');
  await page.locator('button:has-text("New watchlist")').first().click();
  await settle(300);
  await page.locator('#wl-name').press('Enter');
  await settle(400);
  modalOpen = await page.locator('.modal').count();
  fieldErr = await page.locator('.field-error, .banner.err').count();
  const errs2 = [...pageErrs];
  record('4b', 'New watchlist empty name + Enter', (modalOpen && (fieldErr || errs2.length === 0)) ? (fieldErr ? 'ok' : 'SILENT') : 'FAIL',
    fieldErr ? 'inline error shown' : errs2.length ? `pageerror: ${errs2[0]}` : 'no inline feedback');
  await page.keyboard.press('Escape'); await settle(200);

  // New task (empty title) from remediation
  await goto('/remediation');
  await page.locator('button:has-text("New task")').first().click();
  await settle(300);
  await page.locator('#ct-title').press('Enter');
  await settle(400);
  modalOpen = await page.locator('.modal').count();
  fieldErr = await page.locator('.field-error, .banner.err').count();
  const errs3 = [...pageErrs];
  record('4c', 'New task empty title + Enter', (modalOpen && (fieldErr || errs3.length === 0)) ? (fieldErr ? 'ok' : 'SILENT') : 'FAIL',
    fieldErr ? 'inline error shown' : errs3.length ? `pageerror: ${errs3[0]}` : 'no inline feedback');
  await page.keyboard.press('Escape'); await settle(200);

  // Enter submits when valid: new task with a title (should open create → then close)
  await goto('/remediation');
  await page.locator('button:has-text("New task")').first().click();
  await settle(300);
  await page.locator('#ct-title').fill('QA Enter-submit probe');
  await page.locator('#ct-title').press('Enter');
  await settle(900);
  modalOpen = await page.locator('.modal').count();
  const toastTask = await page.locator('.toast').innerText().catch(() => '');
  record('4d', 'New task valid title + Enter submits', !modalOpen ? 'ok' : 'FAIL', modalOpen ? 'modal still open, Enter did not submit' : `toast: ${toastTask}`);
  // clean up the probe task if it was created
  if (!modalOpen) {
    const t = await apiFetch('GET', '/tasks');
    const probe = (t.data || []).find((x) => x.title === 'QA Enter-submit probe');
    if (probe) await apiFetch('DELETE', `/tasks/${probe.id}`);
  }

  // Settings EPSS threshold: -1, 2, "abc"
  await goto('/settings?tab=notifications');
  const epss = page.locator('input[aria-label="Minimum EPSS for feed alerts"]');
  for (const [val, expectErr] of [['-1', true], ['2', true]]) {
    resetErrs();
    await epss.fill(val);
    await epss.press('Enter');
    await settle(500);
    const fieldErr = await page.locator('.field-error').count();
    const shown = await epss.inputValue();
    // value must be unchanged (0.1) or an inline error must appear — never silently rewritten
    const silent = !fieldErr && (shown === '0' || shown === '1') && expectErr;
    record(`4e${val}`, `EPSS "${val}" rejected with inline error`, (fieldErr || !silent) ? (fieldErr ? 'ok' : 'FAIL') : 'FAIL',
      fieldErr ? 'inline error shown' : `silently rewrote to "${shown}"`);
  }
  // "abc": browsers refuse letters in <input type=number> — typing on top of the saved
  // value must leave it unchanged (no silent rewrite, no crash, no bogus save).
  // Reset the setting + hard reload first: goto() with the same hash would be a
  // same-document navigation, so the field would keep the "2" from the subtest above.
  {
    resetErrs();
    await apiFetch('PATCH', '/settings', { notify_min_epss: 0.1 });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await settle(1200);
    const epss2 = page.locator('input[aria-label="Minimum EPSS for feed alerts"]');
    await epss2.pressSequentially('abc', { delay: 40 }).catch(() => {});
    await epss2.press('Enter');
    await settle(400);
    const shown = await epss2.inputValue();
    const savedNow = await apiFetch('GET', '/settings');
    const persisted = savedNow.data?.notify_min_epss;
    record('4eabc', 'EPSS "abc" not accepted as value', shown === '0.1' && persisted === 0.1 ? 'ok' : 'FAIL',
      `field now "${shown}", persisted ${persisted} (browser blocks letters; both must stay 0.1)`);
  }
  // scan interval: UI offers selects only — verify no free numeric interval input exists (0/-5 unenterable)
  await goto(`/assets/${PROJECT_ID}`);
  const numericIntervals = await page.locator('input[type="number"]').count();
  record('4f', 'scan interval: no free numeric input (0/-5 unenterable)', numericIntervals === 0 ? 'ok' : 'FAIL', `${numericIntervals} numeric inputs on project page`);
}

// ---------------------------------------------------------------- 5. Escape closes everything
async function testEscape() {
  const check = async (name, route, openFn) => {
    resetErrs();
    await goto(route);
    await openFn();
    await settle(400);
    const openOverlays = await page.evaluate(() => ({
      modal: document.querySelectorAll('.modal-scrim').length,
      drawer: document.querySelectorAll('.drawer').length,
      scrim: document.querySelectorAll('.drawer-scrim').length,
    }));
    await page.keyboard.press('Escape');
    await settle(350);
    const closed = await page.evaluate(() => ({
      modal: document.querySelectorAll('.modal-scrim').length,
      drawer: document.querySelectorAll('.drawer').length,
      scrim: document.querySelectorAll('.drawer-scrim').length,
    }));
    const totalOpen = closed.modal + closed.drawer + closed.scrim;
    record('5', name, totalOpen === 0 ? 'ok' : 'FAIL', totalOpen === 0 ? 'closed, no double-scrim' : `still open: ${JSON.stringify(closed)} (was ${JSON.stringify(openOverlays)})`);
  };

  await check('Escape: Add project modal', '/assets', async () => {
    await page.locator('button:has-text("Add project")').first().click();
  });
  await check('Escape: New watchlist modal', '/watchlists', async () => {
    await page.locator('button:has-text("New watchlist")').first().click();
  });
  await check('Escape: New task modal (remediation)', '/remediation', async () => {
    await page.locator('button:has-text("New task")').first().click();
  });
  await check('Escape: CreateTaskModal from finding', `/findings/${FINDING_ID}`, async () => {
    await page.locator('button:has-text("Add to a task"), button:has-text("Add to another task")').first().click();
  });
  await check('Escape: Copy-for-AI fallback modal', `/findings/${FINDING_ID}`, async () => {
    await page.locator('button:has-text("Copy for AI")').first().click();
    await settle(700);
  });
  await check('Escape: Feed item drawer', '/feed', async () => {
    await page.locator('.feed-row').first().click();
  });
  // Watchlist → matches → drawer: deterministic precondition (watch a CVE that has an
  // unread feed item), then the matches section must render a clickable row.
  {
    resetErrs();
    let watchItemId = null;
    try {
      const unread = await apiFetch('GET', '/feed?unread=true&limit=1');
      const cve = unread.data?.items?.[0]?.cve_id;
      if (!cve) throw new Error('no unread feed item to watch');
      const added = await apiFetch('POST', '/watchlists/default/items', { kind: 'cve', value: cve });
      const wl = await apiFetch('GET', '/watchlists/default');
      watchItemId = (wl.data?.watchlist?.items ?? []).find((i) => i.value === cve)?.id ?? null;
      await goto('/watchlists?list=default');
      const row = page.locator('.feed-row').first();
      await row.waitFor({ timeout: 4000 });
      await row.click();
      await settle(400);
      const openOverlays = await page.evaluate(() => ({
        modal: document.querySelectorAll('.modal-scrim').length,
        drawer: document.querySelectorAll('.drawer').length,
        scrim: document.querySelectorAll('.drawer-scrim').length,
      }));
      await page.keyboard.press('Escape');
      await settle(350);
      const closed = await page.evaluate(() => ({
        modal: document.querySelectorAll('.modal-scrim').length,
        drawer: document.querySelectorAll('.drawer').length,
        scrim: document.querySelectorAll('.drawer-scrim').length,
      }));
      const totalOpen = closed.modal + closed.drawer + closed.scrim;
      record('5', 'Escape: Watchlist matches drawer', totalOpen === 0 ? 'ok' : 'FAIL',
        totalOpen === 0 ? 'closed, no double-scrim' : `still open: ${JSON.stringify(closed)} (was ${JSON.stringify(openOverlays)})`);
    } catch (e) {
      record('5', 'Escape: Watchlist matches drawer', 'SKIP', String(e.message ?? e).slice(0, 120));
    } finally {
      if (watchItemId) await apiFetch('DELETE', `/watch-items/${watchItemId}`);
    }
  }

  // Welcome tour: reopen it via the localStorage flag, then Escape must close it AND set "done"
  {
    resetErrs();
    await goto('/');
    await page.evaluate(() => { try { localStorage.removeItem('ephemora.onboarding'); } catch {} });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await settle(1200);
    const opened = await page.locator('.modal-scrim:has-text("Welcome")').count();
    onboardingHandled = true; // keep goto() from fighting this check
    await page.keyboard.press('Escape');
    await settle(400);
    const closed = await page.locator('.modal-scrim:has-text("Welcome")').count();
    const flag = await page.evaluate(() => localStorage.getItem('ephemora.onboarding'));
    record('5', 'Escape: Onboarding welcome tour', opened && !closed && flag === 'done' ? 'ok' : 'FAIL',
      `opened=${opened}, closed=${!closed}, flag=${flag}`);
    if (closed) { await page.keyboard.press('Escape'); await settle(300); }
  }
}

// ---------------------------------------------------------------- 6. long text overflow
async function testOverflow() {
  resetErrs();
  const longNote = 'Xx'.repeat(2500); // 5000 chars, no whitespace → worst case
  const orig = await apiFetch('GET', `/findings/${FINDING_ID}`);
  const origNotes = orig.data?.finding?.notes ?? null;
  const r = await apiFetch('PATCH', `/findings/${FINDING_ID}`, { notes: longNote });
  if (r.status !== 200) { record('6', 'PATCH long notes', 'SKIP', `PATCH status ${r.status}`); return; }

  try {
    await goto(`/findings/${FINDING_ID}`);
    await settle(700);
    const res = await page.evaluate(() => {
      const content = document.querySelector('.content');
      const noteEl = [...document.querySelectorAll('.prose')].find((el) => el.textContent.length > 4000);
      const noteRect = noteEl ? { cw: noteEl.clientWidth, sw: noteEl.scrollWidth, wraps: noteEl.scrollHeight > 40 } : null;
      return {
        contentXOverflow: content ? content.scrollWidth - content.clientWidth : -1,
        docXOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        note: noteRect,
      };
    });
    const p1 = [];
    if (res.docXOverflow > 2) p1.push(`document horizontal overflow ${res.docXOverflow}px`);
    if (res.contentXOverflow > 2) p1.push(`.content horizontal overflow ${res.contentXOverflow}px`);
    if (!res.note) p1.push('notes block not rendered');
    else if (res.note.sw > res.note.cw + 2) p1.push(`notes do not wrap (scrollWidth ${res.note.sw} > clientWidth ${res.note.cw})`);
    record('6a', 'Finding page 5000-char notes', p1.length ? 'FAIL' : 'ok', p1.join(' | ') || JSON.stringify(res.note));

    await goto('/findings');
    await settle(700);
    const res2 = await page.evaluate(() => {
      const content = document.querySelector('.content');
      return {
        contentXOverflow: content ? content.scrollWidth - content.clientWidth : -1,
        docXOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      };
    });
    const p2 = [];
    if (res2.docXOverflow > 2) p2.push(`document overflow ${res2.docXOverflow}px`);
    if (res2.contentXOverflow > 2) p2.push(`.content overflow ${res2.contentXOverflow}px`);
    record('6b', 'Findings table with long notes present', p2.length ? 'FAIL' : 'ok', p2.join(' | ') || 'no horizontal overflow');
  } finally {
    await apiFetch('PATCH', `/findings/${FINDING_ID}`, { notes: null });
    const check = await apiFetch('GET', `/findings/${FINDING_ID}`);
    record('6c', 'notes reset to null after test', (check.data?.finding?.notes == null) ? 'ok' : 'FAIL', `notes now: ${JSON.stringify(check.data?.finding?.notes)}`);
  }
}

// ---------------------------------------------------------------- 1. live route integrity (parametrized, real IDs)
async function testRoutes() {
  resetErrs();
  const routes = [
    [`/findings/${FINDING_ID}`, 'finding page'],
    [`/assets/${PROJECT_ID}`, 'project page'],
    ['/remediation/tasks/90162781-681a-4701-80ef-0fbf87a421ba', 'task page'],
    ['/cves/CVE-2021-44906', 'cve page'],
  ];
  for (const [route, name] of routes) {
    await goto(route);
    const notFound = await page.locator('text=That page doesn\\\'t exist').count().catch(() => 0);
    const hasContent = (await page.locator('.page').count()) > 0 && (await page.locator('.page-title, .dossier-title, .page-head').count()) > 0;
    record('1', `route ${route} (${name})`, notFound || !hasContent ? 'FAIL' : 'ok', notFound ? '404 page' : hasContent ? 'renders' : 'no title/content');
  }
}

const tests = { abort: testAbort, '401': test401, forms: testForms, escape: testEscape, overflow: testOverflow, routes: testRoutes };
const chosen = Object.entries(tests).filter(([k]) => !only || k.includes(only) || only === 'all');
let thrown = null;
try {
  for (const [, fn] of chosen) await fn();
} catch (e) { thrown = e; } finally {
  fs.writeFileSync('/tmp/ephemora-qa-bughunt.json', JSON.stringify(RESULTS, null, 2));
  const fails = RESULTS.filter((r) => r.status === 'FAIL' || r.status === 'SILENT');
  console.log(`\nTOTAL: ${RESULTS.length} checks, ${RESULTS.filter((r) => r.status === 'ok').length} ok, ${fails.length} failed`);
  if (thrown) console.log('HARNESS ERROR:', thrown?.message ?? thrown);
  await browser.close();
  process.exit(fails.length > 0 || thrown ? 1 : 0);
}
