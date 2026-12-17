// Phase A: first-run experience — onboarding tour, step by step, fresh user.
import fs from 'node:fs';
const SHOTS = '/tmp/ux-review';
fs.mkdirSync(SHOTS, { recursive: true });
const chromium = (await import('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs')).chromium;
const TOKEN = process.env.TOKEN, PORT = process.env.PORT || '47830';
const base = 'http://127.0.0.1:5178';
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 960 }, deviceScaleFactor: 2 });
await ctx.addInitScript(({ t, port }) => { try { sessionStorage.setItem('ephemora.apiToken', t); sessionStorage.setItem('ephemora.apiPort', port); } catch {} }, { t: TOKEN, port: PORT });
const p = await ctx.newPage();
const log = [];
const step = async (name, fn) => { try { await fn(); log.push('ok ' + name); } catch (e) { log.push('ERR ' + name + ': ' + e.message.split('\n')[0]); } };

await step('open-first-paint', async () => {
  await p.goto(base + '/', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(2500);
  await p.screenshot({ path: SHOTS + '/A01-very-first-paint.png' });
});
// walk the tour: screenshot each step, click the primary button
for (let i = 2; i <= 10; i++) {
  await step('tour-step-' + (i - 1), async () => {
    const next = p.locator('.ob-card button, [class*="ob-"] button').filter({ hasText: /next|weiter|got it|finish|done|starten|los|verstanden|perfect|fertig/i }).last();
    if (await next.count()) {
      const label = (await next.innerText()).trim();
      log.push('  tour button: "' + label + '"');
      await next.click();
      await p.waitForTimeout(900);
      await p.screenshot({ path: SHOTS + `/A${String(i).padStart(2, '0')}-tour-step.png` });
      // stop if the tour scrim is gone
      if (!(await p.locator('.modal-scrim, .ob-scrim, [class*="ob-"]').count())) throw new Error('tour-closed');
    } else throw new Error('no-tour-button');
  }).catch(e => { if (!String(e).includes('tour')) throw e; });
  if (!(await p.locator('.modal-scrim, .ob-scrim, [class*="ob-"]').count())) break;
}
await step('overview-after-tour', async () => {
  await p.waitForTimeout(1200);
  await p.screenshot({ path: SHOTS + '/A11-overview-empty.png', fullPage: true });
});
await step('sidebar-first-impression', async () => {
  await p.screenshot({ path: SHOTS + '/A12-sidebar.png' });
});
console.log(log.join('\n'));
await ctx.storageState({ path: SHOTS + '/ctx.json' });
await b.close();
