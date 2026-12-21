// Layout overflow audit: visits every route at several window widths and
// reports (1) horizontal document overflow and (2) overlapping text elements.
// Overlap detector compares leaf elements that directly contain text; pairs
// that intersect by more than a few pixels are reported with their texts so
// real bleed-overs (e.g. a long CVSS vector crossing into the next metric
// cell) are caught, while nested/parent-child pairs are ignored.
// Usage: node tests/e2e/ui-overflow-audit.mjs   (env like ui-smoke.mjs)
import fs from 'node:fs';
import path from 'node:path';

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

const uiRoot = (process.env.EPHEMORA_UI_URL || 'http://127.0.0.1:5178/#').replace(/\/+$/, '').replace(/#$/, '');
const base = `${uiRoot}/#`;
const apiRoot = (process.env.EPHEMORA_API_URL || 'http://127.0.0.1:47820').replace(/\/+$/, '').replace(/\/api$/, '');
const api = `${apiRoot}/api`;
const TOKEN = process.env.EPHEMORA_API_TOKEN || '';
const ah = { 'User-Agent': 'trace/e2e', ...(TOKEN ? { 'X-Ephemora-Token': TOKEN } : {}) };
const get = async p => (await fetch(api + p, { headers: ah })).json();
const SHOTS = path.join(process.env.TMPDIR || '/tmp', 'ephemora-overflow-shots');
fs.mkdirSync(SHOTS, { recursive: true });

const feed = await get('/feed?per_page=1');
const itemId = feed.items?.[0]?.id;
const cves = await get('/cves/search?q=CVE').catch(() => []);
// Prefer a CVE whose strip has every cell populated (score + vector + EPSS + KEV).
const withVector = cves.find(c => c.cvss31_vector) ?? cves[0];
let cid = withVector?.id ?? 'CVE-2024-1000001';
// The audit harness seeds a fully populated CVE; use it when present.
const seeded = await get(`/cves/${encodeURIComponent('CVE-2024-1000001')}`).catch(() => null);
if (seeded?.id) cid = seeded.id;
const tasks = await get('/tasks');
const tid = tasks[0]?.id;
const projects = await get('/projects');
const pid = projects[0]?.id ?? projects.projects?.[0]?.id;
const findings = await get('/findings?limit=1');
const fid = findings.findings?.[0]?.id ?? findings[0]?.id;

const routes = [
  ['overview', '/'], ['exposure', '/exposure'], ['feed', '/feed'], ['feed-item', itemId ? `/feed?item=${itemId}` : '/feed'],
  ['watchlists', '/watchlists'], ['cves-search', '/cves?q=CVE'], ['cve-detail', `/cves/${encodeURIComponent(cid)}`],
  ['assets', '/assets'], ['project', `/assets/${pid}`], ['project-components', `/assets/${pid}?tab=components`],
  ['project-graph', `/assets/${pid}?tab=graph`], ['project-scans', `/assets/${pid}?tab=scans`], ['project-sbom', `/assets/${pid}?tab=sbom`],
  ['findings', '/findings'], ['finding-detail', fid ? `/findings/${fid}` : '/findings'],
  ['remediation', '/remediation'], ['remediation-activity', '/remediation?tab=activity'],
  ['task-detail', tid ? `/remediation/tasks/${tid}` : '/remediation'],
  ['reports', '/reports'], ['system', '/system'], ['settings', '/settings'],
];
// The app enables rail mode automatically at <=860px; include narrow rail viewports.
const widths = [1440, 1100, 860, 375, 320];

const browser = await loadChromium().then(m => m.launch());
let problems = 0;

for (const width of widths) {
  const railMode = width <= 860;
  const ctx = await browser.newContext({ viewport: { width, height: 940 }, deviceScaleFactor: 2 });
  if (TOKEN) await ctx.addInitScript(t => { try { sessionStorage.setItem('ephemora.apiToken', t); } catch {} }, TOKEN);
  await ctx.addInitScript(() => { try { localStorage.setItem('ephemora.onboarding', 'done'); } catch {} });
  const page = await ctx.newPage();
  for (const [name, route] of routes) {
    await page.goto(base + route, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});
    await page.waitForTimeout(500);
    const res = await page.evaluate(() => {
      const doc = document.documentElement;
      const docOverflow = doc.scrollWidth - doc.clientWidth;
      // Leaf elements that directly contain text.
      const els = [...document.querySelectorAll('body *')].filter(el => {
        const cs = getComputedStyle(el);
        if (cs.display === 'none' || cs.visibility === 'hidden' || +cs.opacity === 0) return false;
        const r = el.getBoundingClientRect();
        if (r.width < 6 || r.height < 5) return false;
        if (r.right < -50 || r.left > innerWidth + 50) return false;
        return [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim().length > 1);
      });
      const describe = el => {
        const r = el.getBoundingClientRect();
        return {
          tag: el.tagName.toLowerCase(), cls: String(el.className.baseVal ?? el.className).slice(0, 60),
          text: (el.textContent || '').trim().slice(0, 60),
          rect: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)],
        };
      };
      // Visual truth: an element only counts as painted if the topmost element
      // at its centre is the element itself, a descendant or an ancestor.
      // This removes false positives from elements covered by overlay drawers.
      const painted = el => {
        const r = el.getBoundingClientRect();
        const cx = Math.min(Math.max(r.left + r.width / 2, 1), innerWidth - 1);
        const cy = Math.min(Math.max(r.top + r.height / 2, 1), innerHeight - 1);
        const top = document.elementFromPoint(cx, cy);
        return !!top && (top === el || el.contains(top) || top.contains(el));
      };
      // Inline elements can wrap onto several lines. Their bounding box is the
      // union of those lines and can falsely intersect a neighbouring link;
      // compare the actual text-node line boxes instead.
      const textRects = el => {
        // getClientRects preserves the individual line boxes of inline text.
        // For block/line-clamped elements it can describe hidden overflow;
        // their visible border box is the reliable comparison instead.
        if (!getComputedStyle(el).display.startsWith('inline')) return [el.getBoundingClientRect()];
        const rects = Array.from(el.getClientRects());
        return rects.length ? rects : [el.getBoundingClientRect()];
      };
      const pairs = [];
      for (let i = 0; i < els.length && pairs.length < 25; i++) {
        for (let j = i + 1; j < els.length && pairs.length < 25; j++) {
          const a = els[i], b = els[j];
          if (a.contains(b) || b.contains(a)) continue;
          if (!painted(a) || !painted(b)) continue;
          const ra = textRects(a), rb = textRects(b);
          const overlaps = ra.some(x => rb.some(y => {
            const ix = Math.min(x.right, y.right) - Math.max(x.left, y.left);
            const iy = Math.min(x.bottom, y.bottom) - Math.max(x.top, y.top);
            return ix > 8 && iy > 5;
          }));
          if (overlaps) pairs.push({ a: describe(a), b: describe(b) });
        }
      }
      const railLabel = document.querySelector('.nav-item .nav-text');
      const railActive = !!railLabel && getComputedStyle(railLabel).position === 'absolute';
      return { docOverflow, pairs, railActive };
    });
    const flagged = [];
    if (railMode && !res.railActive) flagged.push('rail mode not active');
    if (res.docOverflow > 2) flagged.push(`doc overflow +${res.docOverflow}px`);
    for (const p of res.pairs) {
      // Same-row neighbours that merely touch (<=12px) inside scroll
      // containers are often fine; real bleed shows bigger intersections.
      flagged.push(`overlap [${p.a.tag}.${p.a.cls} "${p.a.text}" x ${p.b.tag}.${p.b.cls} "${p.b.text}"] (${p.a.rect} vs ${p.b.rect})`);
    }
    if (flagged.length) {
      problems++;
      console.log(`FAIL ${railMode ? 'rail' : 'default'} ${width}px ${name.padEnd(20)} ${flagged.slice(0, 4).join(' | ')}`);
      await page.screenshot({ path: path.join(SHOTS, `${name}-${width}.png`), fullPage: false }).catch(() => {});
    } else {
      console.log(` ok  ${railMode ? 'rail' : 'default'} ${width}px ${name}`);
    }
  }
  await ctx.close();
}
await browser.close();
console.log(problems ? `\nAUDIT FAILED: ${problems} route/width combination(s) with layout problems. Shots: ${SHOTS}` : `\nAUDIT CLEAN: no overflow or text overlap on ${routes.length} routes x ${widths.length} widths.`);
process.exit(problems ? 1 : 0);
