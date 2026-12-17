// Phase C1: finding detail, note, task creation, CVE dossier, remediation.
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

await step('findings-list', async () => { await p.goto(base + '/#/findings', { waitUntil: 'networkidle' }); await p.waitForTimeout(900); await shot('C01-findings-list'); });
await step('open-critical-finding', async () => {
  await p.locator('table tbody tr').first().click(); await p.waitForTimeout(1200); await shot('C02-finding-detail');
});
await step('add-note', async () => {
  const note = p.getByPlaceholder(/note|notiz/i).first();
  if (await note.count()) { await note.fill('UX-Review: Testnotiz — betrifft unseren Build-Container?'); await p.keyboard.press('Tab'); await p.waitForTimeout(400); }
  const save = p.getByRole('button', { name: /save|add note|speichern/i }).first();
  if (await save.count()) { await save.click(); await p.waitForTimeout(600); }
  await shot('C03-note-added');
});
await step('add-to-task', async () => {
  const btn = p.getByRole('button', { name: /Add to a task|Add to another task/i }).first();
  if (await btn.count()) { await btn.click(); await p.waitForTimeout(500); await shot('C04-task-modal'); 
    const title = p.locator('.modal input, [role="dialog"] input').first();
    if (await title.count()) { await title.fill('UX-Review: rollup malware prüfen'); }
    const create = p.locator('.modal button, [role="dialog"] button').filter({ hasText: /Create task/i }).first();
    if (await create.count()) { await create.click(); await p.waitForTimeout(1200); }
    await shot('C05-task-created');
  } else log.push('  no add-to-task button');
});
await step('remediation-task-page', async () => {
  await p.goto(base + '/#/remediation', { waitUntil: 'networkidle' }); await p.waitForTimeout(900); await shot('C06-remediation');
  await p.locator('table tbody tr, .task-card, [class*="task"]').first().click().catch(() => {});
  await p.waitForTimeout(900); await shot('C07-task-detail');
});
await step('cve-dossier', async () => {
  await p.goto(base + '/#/cves', { waitUntil: 'networkidle' }); await p.waitForTimeout(800); await shot('C08-cves-list');
  await p.locator('table tbody tr').first().click(); await p.waitForTimeout(1400); await shot('C09-cve-dossier');
});
console.log(log.join('\n'));
await b.close();
