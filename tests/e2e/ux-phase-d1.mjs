// Phase D1: engine dies while user browses — what does the UI show? then recovery.
import fs from 'node:fs';
const SHOTS = '/tmp/ux-review';
const chromium = (await import('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs')).chromium;
const TOKEN = process.env.TOKEN, PORT = '47830';
const base = 'http://127.0.0.1:5178';
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 960 }, deviceScaleFactor: 2, storageState: SHOTS + '/ctx.json' });
await ctx.addInitScript(({ t, port }) => { try { sessionStorage.setItem('ephemora.apiToken', t); sessionStorage.setItem('ephemora.apiPort', port); } catch {} }, { t: TOKEN, port: PORT });
const p = await ctx.newPage();
await p.goto(base + '/#/overview', { waitUntil: 'networkidle' });
await p.waitForTimeout(1500);
for (let i = 1; i <= 6; i++) {
  await p.screenshot({ path: `${SHOTS}/D1-${String(i).padStart(2, '0')}-watch.png` });
  await p.waitForTimeout(5000);
}
// try to interact while down: click "Scan now"-ish nav to findings
await p.goto(base + '/#/findings', { waitUntil: 'domcontentloaded' });
await p.waitForTimeout(3000);
await p.screenshot({ path: SHOTS + '/D2-01-findings-while-down.png', fullPage: true });
await p.waitForTimeout(20000); // engine restarted externally around now
await p.goto(base + '/#/overview', { waitUntil: 'networkidle' });
await p.waitForTimeout(6000);
await p.screenshot({ path: SHOTS + '/D3-01-recovered.png' });
await b.close();
console.log('phase-d1 done');
