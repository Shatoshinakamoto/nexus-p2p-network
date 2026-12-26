/**
 * package-smoke.mjs -- shows the built page package (dist-package/) in headless Chromium on a page that is not the
 * desktop app, with a small host of its own and no Tauri, under a strict Content-Security-Policy.
 *
 * Run: npm run build:package && npm run package-smoke   (needs Playwright with Chromium, as tests/ui-smoke.mjs)
 * Checks: the pages render, their commands reach the caller's host, no Tauri object is needed, nothing breaks the CSP
 * and no request leaves the test server. Trust boundary: test only, fixed answers, loopback server.
 * Dependencies: playwright (preinstalled in the build image; not an app dependency), Node standard library.
 */
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const app = join(dirname(fileURLToPath(import.meta.url)), "..");
const files = {
  "/": ["text/html", `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>host</title>
<link rel="stylesheet" href="/p2p-ai-pages.css"></head><body><div id="pages"></div>
<script type="module" src="/host.js"></script></body></html>`],
  "/host.js": ["text/javascript", `import { mountPages } from "/p2p-ai-pages.js";
window.calls = [];
window.unmount = mountPages(document.getElementById("pages"), {
  async call(cmd) { window.calls.push(cmd); throw "this host answers nothing"; },
});`],
  "/p2p-ai-pages.js": ["text/javascript", readFileSync(join(app, "dist-package", "p2p-ai-pages.js"))],
  "/p2p-ai-pages.css": ["text/css", readFileSync(join(app, "dist-package", "p2p-ai-pages.css"))],
};
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:";
const server = createServer((req, res) => {
  const f = files[new URL(req.url, "http://x").pathname]; // SECURITY: a fixed list of files, no paths from the request
  if (!f) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": f[0], "content-security-policy": csp });
  res.end(f[1]);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const errors = [], outside = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (/Content.Security.Policy/i.test(m.text())) errors.push(m.text()); });
  page.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("data:")) outside.push(r.url()); });
  await page.goto(base);
  await page.waitForSelector("nav button", { timeout: 10000 });
  const buttons = await page.locator("nav button").count();
  for (let i = 0; i < buttons; i++) await page.locator("nav button").nth(i).click({ timeout: 5000 });
  const calls = await page.evaluate(() => window.calls);
  assert.ok(calls.length > 0, "the pages asked the caller's host");
  assert.equal(await page.evaluate(() => "__TAURI_INTERNALS__" in window), false);
  assert.ok((await page.locator("#pages").innerText()).length > 100, "the pages show text");
  if (process.argv[2]) await page.screenshot({ path: process.argv[2] });
  await page.evaluate(() => window.unmount());
  assert.equal(await page.locator("#pages").innerHTML(), "", "unmount removes the pages");
  assert.deepEqual(errors, []);
  assert.deepEqual(outside, []);
  console.log(`package smoke passed: ${buttons} pages opened, ${new Set(calls).size} different commands reached the caller's host`);
} finally {
  await browser.close();
  server.close();
}
