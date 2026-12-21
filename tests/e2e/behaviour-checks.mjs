// Compact behaviour checks: Escape closes every modal, form validation, 401 mid-session.
const base = 'http://127.0.0.1:5178/' + (process.env.EPHEMORA_API_TOKEN ? `?token=${process.env.EPHEMORA_API_TOKEN}` : '') + '#';
const api = 'http://127.0.0.1:47820/api';
const TOKEN = process.env.EPHEMORA_API_TOKEN || '';
const ah = { 'User-Agent': 'trace/e2e', ...(TOKEN ? { 'X-Ephemora-Token': TOKEN } : {}) };
const get = async path => (await fetch(api + path, { headers: ah })).json();
const chromium = (await import('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs')).chromium;
const b = await chromium.launch();
const ctx = await b.newContext();
// Token enters via ?token= on the first goto (same path a real user takes from
// `ephemora serve` output). NO init-script injection: that would re-seed the
// token on every reload and make the 401 phase below impossible to reach.
// Seed the onboarding tour as "done" so a fresh context behaves like a returning
// user (the tour's modal scrim would otherwise swallow the first clicks/keys).
await ctx.addInitScript(() => { try { localStorage.setItem('ephemora.onboarding', 'done'); } catch {} });
const p = await ctx.newPage();
const errs = [];
p.on('pageerror', (e) => errs.push('PAGEERR ' + e.message));
let fails = 0;
const rep = (n, ok, d = '') => {
  if (!ok) fails++;
  console.log(`${ok ? ' ok ' : 'FAIL'} ${n}${d ? ' — ' + d : ''}`);
};
const modalCount = () => p.locator('.modal, [role="dialog"]').count();

// 1. Escape closes every known modal
const flows = [
  ['add project', '/assets', /Add project|Add another project/i],
  ['new watchlist', '/watchlists', /New watchlist/i],
  ['new task', '/remediation', /New task/i],
];
for (const [name, route, open] of flows) {
  await p.goto(base + route, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(600);
  const btn = p.getByRole('button', { name: open }).first();
  if (!(await btn.count())) { rep(`escape closes ${name} modal`, false, 'open button not found'); continue; }
  await btn.click(); await p.waitForTimeout(400);
  const opened = await modalCount();
  await p.keyboard.press('Escape'); await p.waitForTimeout(300);
  const closed = await modalCount();
  rep(`escape closes ${name} modal`, opened > 0 && closed === 0, `open=${opened} after-esc=${closed}`);
}
// 2. CreateTaskModal from a finding
await p.goto(base + '/findings', { waitUntil: 'domcontentloaded' });
const rowLink = p.locator('table tbody tr').first().locator('a.row-link').first();
await rowLink.waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
if (await rowLink.count()) {
  // Navigate through the actual CVE link; current table rows have no row onClick.
  await rowLink.click();
  const taskBtn = p.getByRole('button', { name: /Add to a task|Add to another task|Create task|New task/i }).first();
  await taskBtn.waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  if (await taskBtn.count()) {
    await taskBtn.click(); await p.waitForTimeout(400);
    const o = await modalCount();
    await p.keyboard.press('Escape'); await p.waitForTimeout(250);
    rep('escape closes finding task modal', o > 0 && (await modalCount()) === 0);
  } else rep('finding has task-create button', false, 'not found (may need open finding)');
}

// 3. Form validation: empty project name / empty watchlist / bad numbers
await p.goto(base + '/assets', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(600);
await p.getByRole('button', { name: /Add project|Add another project/i }).first().click(); await p.waitForTimeout(400);
await p.locator('.modal button, [role="dialog"] button').filter({ hasText: /^Add$|Add project|Save|Create/i }).first().click().catch(() => {});
await p.waitForTimeout(500);
const stillOpen = await modalCount();
const projList = await (await fetch(api + '/projects', { headers: ah })).json();
rep('empty project form does not create project', projList.every(x => x.name !== ''), `modal still open: ${stillOpen > 0}`);
await p.keyboard.press('Escape');

await p.goto(base + '/settings', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(500);
// EPSS threshold with invalid values — Notifications is a group button with aria-pressed
await p.getByRole('group').locator('button[aria-pressed]', { hasText: /Notifications/i }).first().click().catch(() => {}); await p.waitForTimeout(400);
const numInput = p.locator('input[type="number"][aria-label="Minimum EPSS for feed alerts"]').first();
if (await numInput.count()) {
  const epsBefore = (await get('/settings'))['notify_min_epss'];
  // invalid: rejected inline, not persisted (role=alert), field keeps the value for correction
  await numInput.fill('-1'); await numInput.press('Enter'); await p.waitForTimeout(300);
  const errShown = await p.locator('[role="alert"]').count() > 0;
  const epsAfter = (await get('/settings'))['notify_min_epss'];
  rep('epss input rejects "-1" with inline error, not persisted', errShown && epsAfter === epsBefore, `err=${errShown} persisted=${epsAfter}`);
  // valid: accepted and saved — poll for the persisted value: the PATCH can take
  // longer than a fixed wait when the engine is busy syncing sources
  await numInput.fill('0.9'); await numInput.press('Enter');
  let epsValid = null;
  for (let i = 0; i < 20 && epsValid !== 0.9; i++) { await p.waitForTimeout(150); epsValid = (await get('/settings'))['notify_min_epss']; }
  rep('epss input accepts 0.9 and persists', epsValid === 0.9, `persisted=${epsValid}`);
  await numInput.fill(String(epsBefore)); await numInput.press('Enter'); await p.waitForTimeout(200); // restore
} else rep('numeric settings input exists', false, 'no EPSS number input on notifications tab');

// 4. 401 mid-session: clear token, page should show auth hint, error requests bounded
await p.goto(base + '/feed', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(500);
let http401 = 0;
p.on('response', (r) => { if (r.status() === 401) http401++; });
await p.evaluate(() => sessionStorage.removeItem('ephemora.apiToken'));
// A hash-only goto does NOT reload the document, so the api module's in-memory
// token would survive and no 401 would ever happen. Reload for a true
// mid-session token loss (fresh modules, no token anywhere).
await p.reload({ waitUntil: 'domcontentloaded' }); await p.waitForTimeout(1500);
const bodyTxt = await p.locator('body').innerText();
// The login was removed on purpose (desktop app, no account): a mid-session
// token loss must show the neutral "no account needed — start the app" hint,
// not any token/account UI.
rep('401 mid-session shows neutral hint', /no account needed|connecting to the local engine/i.test(bodyTxt), 'body shows desktop hint');
rep('401 request storm bounded', http401 < 25, `${http401} x HTTP 401 after token loss`);

console.log('page errors:', errs.length ? errs.slice(0, 4) : 'none');
await b.close();
process.exit(fails > 0 || errs.length > 0 ? 1 : 0);
