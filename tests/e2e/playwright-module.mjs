// Playwright is not a project dependency: CI installs it with --no-save, so it
// lands in ./node_modules and resolves as the bare specifier "playwright".
// Local checkouts often keep a manual global install under ~/.local instead.
// Both are probed here so no suite carries a machine-specific absolute path.
import os from 'node:os';
import path from 'node:path';

export async function loadChromium() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_MODULE) candidates.push(process.env.PLAYWRIGHT_MODULE);
  candidates.push('playwright');
  candidates.push(path.join(os.homedir(), '.local/lib/node_modules/playwright/index.mjs'));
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