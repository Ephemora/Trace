// Phase B: core loop as a user — add first project, run scan (explicitly), watch it live.
import fs from 'node:fs';
const SHOTS = '/tmp/ux-review';
const chromium = (await import('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs')).chromium;
const TOKEN = process.env.TOKEN, PORT = process.env.PORT || '47830';
const base = 'http://127.0.0.1:5178';
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 960 }, deviceScaleFactor: 2, storageState: SHOTS + '/ctx.json' });
await ctx.addInitScript(({ t, port }) => { try { sessionStorage.setItem('ephemora.apiToken', t); sessionStorage.setItem('ephemora.apiPort', port); } catch {} }, { t: TOKEN, port: PORT });
const p = await ctx.newPage();
const log = [];
const step = async (name, fn) => { try { await fn(); log.push('ok ' + name); } catch (e) { log.push('ERR ' + name + ': ' + e.message.split('\n')[0]); } };
const shot = (n) => p.screenshot({ path: `${SHOTS}/${n}.png` });

// load the app first (the tour opens on first paint), then dismiss it
await step('open-app', async () => { await p.goto(base + '/#/assets', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(1500); });
await step('dismiss-tour', async () => {
  const later = p.locator('.modal-scrim button').filter({ hasText: /later|skip tour|verstanden|später/i }).first();
  if (await later.count()) { await later.click(); await p.waitForTimeout(600); }
});
// follow the tour's CTA: Assets → Add project
await step('go-assets', async () => { await p.goto(base + '/#/assets', { waitUntil: 'networkidle' }); await p.waitForTimeout(800); await shot('B01-assets-empty'); });
await step('open-add-modal', async () => {
  await p.getByRole('button', { name: /Add project|Add another project/i }).first().click();
  await p.waitForTimeout(600); await shot('B02-add-project-modal');
});
await step('type-path', async () => {
  await p.getByPlaceholder('/Users/you/code/my-app').fill('/Users/mimiai/EPHEMORA TRACE/examples/sample-app');
  await p.locator('.modal input, [role="dialog"] input').first().fill('Sample App');
  await p.waitForTimeout(300); await shot('B03-path-typed');
});
await step('save-project', async () => {
  const save = p.locator('.modal button, [role="dialog"] button').filter({ hasText: /^Add$|Add project|Save|Create/i }).first();
  await save.click(); await p.waitForTimeout(1200); await shot('B04-after-save');
});
await step('find-scan-button', async () => {
  await p.waitForTimeout(600); await shot('B05-project-or-list');
});
// run the scan explicitly (the core promise: nothing scans on its own)
await step('click-scan', async () => {
  const scan = p.getByRole('button', { name: /Scan now|Scan/i }).first();
  if (await scan.count()) { await scan.click(); await p.waitForTimeout(800); await shot('B06-scan-started'); }
  else log.push('  no scan button found on page');
});
// watch the live project page
await step('watch-live', async () => {
  await p.waitForTimeout(4000); await shot('B07-scan-running');
  await p.waitForTimeout(6000); await shot('B08-scan-later');
  await p.waitForTimeout(10000); await shot('B09-scan-end');
});
console.log(log.join('\n'));
await ctx.storageState({ path: SHOTS + '/ctx.json' });
await b.close();
