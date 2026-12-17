// Phase D2: error paths — bad project path, AI without config, empty search.
import fs from 'node:fs';
const SHOTS = '/tmp/ux-review';
const chromium = (await import('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs')).chromium;
const TOKEN = process.env.TOKEN, PORT = '47830';
const base = 'http://127.0.0.1:5178';
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 960 }, deviceScaleFactor: 2, storageState: SHOTS + '/ctx.json' });
await ctx.addInitScript(({ t, port }) => { try { sessionStorage.setItem('ephemora.apiToken', t); sessionStorage.setItem('ephemora.apiPort', port); } catch {} }, { t: TOKEN, port: PORT });
const p = await ctx.newPage();
const log = [];
const step = async (name, fn) => { try { await fn(); log.push('ok ' + name); } catch (e) { log.push('ERR ' + name + ': ' + e.message.split('\n')[0]); } };
const shot = (n) => p.screenshot({ path: `${SHOTS}/${n}.png` });

await step('bad-path-modal', async () => {
  await p.goto(base + '/#/assets?add=1', { waitUntil: 'networkidle' }); await p.waitForTimeout(900);
  await p.getByPlaceholder('/Users/you/code/my-app').fill('/Users/mimiai/does-not-exist-xyz');
  await p.locator('.modal input, [role="dialog"] input').first().fill('Ghost Project');
  const save = p.locator('.modal button, [role="dialog"] button').filter({ hasText: /^Add$|Add project/i }).first();
  await save.click(); await p.waitForTimeout(1500); await shot('D4-bad-path-result');
});
await step('close-modal', async () => { await p.keyboard.press('Escape'); await p.waitForTimeout(400); });
await step('ai-without-server', async () => {
  await p.goto(base + '/#/findings', { waitUntil: 'networkidle' }); await p.waitForTimeout(900);
  await p.locator('table tbody tr').first().click(); await p.waitForTimeout(1200);
  const ai = p.getByRole('button', { name: /Ask AI|Ask the AI|AI/i }).first();
  if (await ai.count()) { await ai.click(); await p.waitForTimeout(2500); }
  await shot('D5-ai-no-server');
});
await step('copy-for-ai', async () => {
  const cp = p.getByRole('button', { name: /Copy for AI/i }).first();
  if (await cp.count()) { await cp.click(); await p.waitForTimeout(800); }
  await shot('D6-copy-for-ai');
});
await step('search-no-results', async () => {
  await p.getByPlaceholder(/Search CVEs/).click();
  await p.getByPlaceholder(/Search CVEs/).fill('zzzqqqxyzzy');
  await p.waitForTimeout(1000); await shot('D7-search-empty');
});
console.log(log.join('\n'));
await b.close();
