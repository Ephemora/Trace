// Phase C2: feed, CVE dossier, reports export, system, settings, search, notifications.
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

await step('feed-page', async () => { await p.goto(base + '/#/feed', { waitUntil: 'networkidle' }); await p.waitForTimeout(1200); await shot('C10-feed'); });
await step('feed-filter-critical', async () => {
  const f = p.getByRole('button', { name: /Critical/i }).first();
  if (await f.count()) { await f.click(); await p.waitForTimeout(900); await shot('C11-feed-critical'); }
});
await step('cves-list', async () => { await p.goto(base + '/#/cves', { waitUntil: 'networkidle' }); await p.waitForTimeout(900); await shot('C12-cves'); });
await step('cve-detail', async () => {
  await p.locator('text=/CVE-\\d{4}-\\d+/').first().click(); await p.waitForTimeout(1500); await shot('C13-cve-dossier');
});
await step('reports-page', async () => { await p.goto(base + '/#/reports', { waitUntil: 'networkidle' }); await p.waitForTimeout(900); await shot('C14-reports'); });
await step('export-pdf', async () => {
  const dl = p.waitForEvent('download', { timeout: 15000 }).catch(() => null);
  const btn = p.getByRole('button', { name: /PDF|Export/i }).first();
  if (await btn.count()) { await btn.click(); const d = await dl; log.push('  download: ' + (d ? d.suggestedFilename() : 'none')); }
  await p.waitForTimeout(800); await shot('C15-report-export');
});
await step('system-page', async () => { await p.goto(base + '/#/system', { waitUntil: 'networkidle' }); await p.waitForTimeout(900); await shot('C16-system'); });
await step('system-sources', async () => {
  await p.getByRole('tab', { name: /Sources|Quellen/i }).first().click(); await p.waitForTimeout(900); await shot('C17-system-sources');
});
await step('system-tools', async () => {
  await p.getByRole('tab', { name: /Tools|Werkzeuge/i }).first().click(); await p.waitForTimeout(900); await shot('C18-system-tools');
});
await step('settings-all', async () => { await p.goto(base + '/#/settings', { waitUntil: 'networkidle' }); await p.waitForTimeout(800); await shot('C19-settings-general'); });
await step('settings-notifications', async () => { await p.getByRole('tab', { name: /Notifications|Benachrichtigungen/i }).first().click(); await p.waitForTimeout(700); await shot('C20-settings-notifications'); });
await step('settings-data', async () => { await p.getByRole('tab', { name: /Data|Daten/i }).first().click(); await p.waitForTimeout(700); await shot('C21-settings-data'); });
await step('global-search', async () => {
  await p.keyboard.press('Escape');
  await p.locator('input[placeholder*="Search"], input[aria-label*="Search"]').first().click();
  await p.fill('lodash'); await p.waitForTimeout(900); await shot('C22-search-suggest');
  await p.keyboard.press('Escape');
});
await step('notifications-tray', async () => {
  await p.locator('button[aria-label*="otification"], .bell, header button').last().click();
  await p.waitForTimeout(800); await shot('C23-notifications');
});
console.log(log.join('\n'));
await b.close();
