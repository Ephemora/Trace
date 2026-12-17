// Focused first-run check: onboarding opens on a fresh browser profile,
// the background-service step offers yes/no/later (write buttons disabled
// outside the Tauri shell), "decide later" works, and the tour stays closed
// after finishing.
const chromium = (await import('/Users/mimiai/.local/lib/node_modules/playwright/index.mjs')).chromium;
const TOKEN = process.env.EPHEMORA_API_TOKEN;
const base = (process.env.EPHEMORA_UI_URL || 'http://127.0.0.1:5178').replace(/\/+$/, '');
const SHOTS = '/tmp/eph-onb-shots';
fs.mkdirSync(SHOTS, { recursive: true });
let ok = 0, fail = 0;
const check = (name, cond) => { if (cond) { ok++; console.log(' ok  ' + name); } else { fail++; console.log(' FAIL ' + name); } };
import fs from 'node:fs';

const b = await chromium.launch();
const p = await b.newPage({ viewport: { width: 1280, height: 860 } });
const url = `${base}/?token=${TOKEN}`;

// 1. First visit: tour opens automatically
await p.goto(url, { waitUntil: 'networkidle' });
await p.waitForTimeout(1200);
check('tour opens on first start', await p.locator('.modal-scrim [role="dialog"]').count() > 0);
await p.screenshot({ path: SHOTS + '/onb-1-welcome.png' });

// 2. Walk forward to the background step (index 3)
for (let i = 0; i < 3; i++) {
  await p.locator('.modal-foot button', { hasText: /Next|Weiter/ }).click();
  await p.waitForTimeout(500);
}
const bgTitle = await p.locator('.modal h2').innerText();
check('background step reached, title: ' + bgTitle, /background|Hintergrund/i.test(bgTitle));
check('step counter says 4 of 7', /4\s*(of|von)\s*7/i.test(await p.locator('.modal-foot, .modal').first().innerText()));
await p.screenshot({ path: SHOTS + '/onb-2-background.png' });

// 3. The three choices; write buttons are disabled outside the shell
const yesBtn = p.locator('.modal-body button', { hasText: /Yes, keep|Ja, im Hintergrund/ });
const noBtn = p.locator('.modal-body button', { hasText: /No, only|Nein, nur/ });
const laterBtn = p.locator('.modal-body button', { hasText: /Decide later|Später entscheiden/ });
check('all three choices present', (await yesBtn.count()) === 1 && (await noBtn.count()) === 1 && (await laterBtn.count()) === 1);
check('yes/no disabled outside the shell (write needs the Tauri shell)', await yesBtn.isDisabled() && await noBtn.isDisabled());
check('decide-later enabled', await laterBtn.isEnabled());

// 4. "Decide later" shows the neutral note
await laterBtn.click();
await p.waitForTimeout(300);
check('later note visible', await p.locator('.modal-body', { hasText: /Nothing changed|Nichts geändert/ }).count() > 0);
await p.screenshot({ path: SHOTS + '/onb-3-later.png' });

// 5. Walk to the end and finish. The last step has no "Next" — the tour is
// finished by its footer buttons ("Later" / "Add your first project").
for (let i = 0; i < 4; i++) {
  const next = p.locator('.modal-foot button', { hasText: /Next|Weiter/ });
  if (!(await next.count())) break;
  await next.click();
  await p.waitForTimeout(400);
}
const laterOut = p.locator('.modal-foot button', { hasText: /Later|Später/ });
if (await laterOut.count()) await laterOut.click();
await p.waitForTimeout(500);
check('tour closed after finish', (await p.locator('.modal-scrim').count()) === 0);
check('overview visible after tour', (await p.locator('h1').first().innerText()).length > 0);

// 6. Reload: tour stays closed
await p.reload({ waitUntil: 'networkidle' });
await p.waitForTimeout(1200);
check('tour does NOT reopen after reload', (await p.locator('.modal-scrim [role="dialog"]').count()) === 0);

// 7. Replay from Settings works and shows the current (unchanged) state
await p.goto(`${base}/#/settings`, { waitUntil: 'networkidle' });
await p.evaluate(() => window.dispatchEvent(new CustomEvent('ephemora:onboarding-replay')));
await p.waitForTimeout(600);
check('replay opens the tour', await p.locator('.modal-scrim [role="dialog"]').count() > 0);
for (let i = 0; i < 3; i++) {
  await p.locator('.modal-foot button', { hasText: /Next|Weiter/ }).click();
  await p.waitForTimeout(400);
}
check('replay: background step still offers all three choices',
  (await yesBtn.count()) === 1 && (await laterBtn.count()) === 1);
await p.screenshot({ path: SHOTS + '/onb-4-replay.png' });

await b.close();
console.log(`\nFIRST-RUN: ${ok} ok, ${fail} failed`);
process.exit(fail ? 1 : 0);
