// Fails the build when the JavaScript the browser has to download grows past the budget in bundle-budget.json.
// "First load" is what index.html pulls in before anything is shown; the rest are page chunks loaded on demand.
import { readFileSync, readdirSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { join } from "node:path";

const dist = new URL("../dist/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const budget = JSON.parse(readFileSync(new URL("../bundle-budget.json", import.meta.url), "utf8"));
const assets = join(dist, "assets");
const gz = (f) => gzipSync(readFileSync(join(assets, f)), { level: 9 }).length / 1024;

const files = readdirSync(assets).filter((f) => f.endsWith(".js"));
const sizes = Object.fromEntries(files.map((f) => [f, gz(f)]));
const html = readFileSync(join(dist, "index.html"), "utf8");
const first = [...new Set([...html.matchAll(/(?:src|href)="\/assets\/([^"]+\.js)"/g)].map((m) => m[1]))];
const firstLoad = first.reduce((t, f) => t + (sizes[f] ?? 0), 0);
const total = Object.values(sizes).reduce((a, b) => a + b, 0);
const [biggest, biggestKb] = Object.entries(sizes).filter(([f]) => !first.includes(f)).sort((a, b) => b[1] - a[1])[0];

const rows = [
  ["first load", firstLoad, budget.firstLoadGzipKB],
  [`largest page chunk (${biggest})`, biggestKb, budget.maxChunkGzipKB],
  [`all JavaScript (${files.length} chunks)`, total, budget.totalGzipKB],
];
let failed = false;
for (const [name, kb, max] of rows) {
  const over = kb > max;
  failed ||= over;
  console.log(`${over ? "FAIL" : "ok  "}  ${name.padEnd(52)} ${kb.toFixed(1).padStart(7)} kB gzip   budget ${max} kB`);
}
if (failed) {
  console.error("\nA budget was exceeded. Look for a large import in code that every page loads (for example data used by only one page, which should be loaded on demand).");
  process.exit(1);
}
