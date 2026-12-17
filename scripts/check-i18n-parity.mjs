#!/usr/bin/env node
/**
 * i18n key-parity check: EN vs DE vs JA in src/lib/i18n.tsx.
 *
 * Compares the key set of every dictionary block (const en = { … } as const,
 * const de: Dict = { … }, const ja: Dict = { … }) against the English
 * dictionary — the source of truth for MessageKey. Exits non-zero when any
 * key is missing, extra or duplicated, so it can run in CI.
 */
import { readFileSync } from "node:fs";

const FILE = new URL("../src/lib/i18n.tsx", import.meta.url);
const src = readFileSync(FILE, "utf8");

/** Extract ordered `"key":` occurrences inside `const <name> … = { … };`. */
function blockKeys(name) {
  const start = src.indexOf(`const ${name}`);
  if (start === -1) throw new Error(`dictionary "${name}" not found`);
  // EN ends with `} as const;`, DE/JA end with `};` — take whichever comes first.
  const ends = ["\n} as const;", "\n};"]
    .map((m) => src.indexOf(m, start))
    .filter((i) => i !== -1);
  if (!ends.length) throw new Error(`end of dictionary "${name}" not found`);
  const body = src.slice(start, Math.min(...ends));
  // One pair per line is the convention; also catch the rare two-pairs line
  // (two literal spaces after the value's comma — not a newline).
  return [
    ...body.matchAll(/^\s{2}"([a-zA-Z0-9_.]+)":\s*"/gm),
    ...body.matchAll(/", {2}"([a-zA-Z0-9_.]+)":\s*"/g),
  ].map((m) => m[1]);
}

const en = blockKeys("en");
const de = blockKeys("de");
const ja = blockKeys("ja");
const enSet = new Set(en);
const deSet = new Set(de);
const jaSet = new Set(ja);

let failed = false;
const dup = (keys, name) => {
  const d = keys.filter((k, i) => keys.indexOf(k) !== i);
  if (d.length) { console.error(`✗ duplicate keys in ${name}: ${d.join(", ")}`); failed = true; }
};
dup(en, "en"); dup(de, "de"); dup(ja, "ja");

for (const [name, set] of [["de", deSet], ["ja", jaSet]]) {
  const missing = [...enSet].filter((k) => !set.has(k));
  const extra = [...set].filter((k) => !enSet.has(k));
  if (missing.length) { console.error(`✗ ${name}: missing ${missing.length} key(s): ${missing.join(", ")}`); failed = true; }
  if (extra.length) { console.error(`✗ ${name}: extra ${extra.length} key(s): ${extra.join(", ")}`); failed = true; }
}

console.log(`EN: ${enSet.size} keys | DE: ${deSet.size} keys | JA: ${jaSet.size} keys`);
if (failed) process.exit(1);
console.log("✓ key parity: every EN key exists exactly once in DE and JA, no extras");
