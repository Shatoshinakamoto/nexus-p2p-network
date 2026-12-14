/**
 * scripts/lab_replica_e2e_browser.mjs -- the browser half of scripts/lab_replica_e2e.py (B5, 2026-12-12;
 * docs/commands/lab-replica-e2e.md). Not a product file: a test helper.
 *
 * Purpose: with a real Chromium (the pre-installed Playwright), either
 *   record <base-url> <har-path>   open the local test app and save everything the page loaded as a HAR file, or
 *   replay <base-url> <out-json>   open the replica of that app and write what the page showed as JSON.
 *
 * Trust boundary: only loopback URLs are accepted (http://127.0.0.1:<port>/), so the helper can never be pointed at
 * another site (CWE-918). Output is JSON data for the Python driver; page text is never evaluated.
 * Dependencies: playwright (pre-installed in the container; require('playwright') works from any folder).
 */
import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const [mode, base, outPath] = process.argv.slice(2);
// SECURITY: loopback http only, with a port and nothing else (CWE-918).
if (!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/$/.test(base ?? "") || !["record", "replay"].includes(mode) || !outPath) {
  console.error("usage: lab_replica_e2e_browser.mjs record|replay http://127.0.0.1:<port>/ <path>");
  process.exit(2);
}

const browser = await chromium.launch();
try {
  if (mode === "record") {
    // content "embed" keeps response bodies inside the HAR, like a browser's "Save all as HAR with content".
    const ctx = await browser.newContext({ recordHar: { path: outPath, content: "embed" } });
    const page = await ctx.newPage();
    await page.goto(base);
    await page.locator("#items li").nth(1).waitFor({ timeout: 15000 });
    await ctx.close(); // writes the HAR
  } else {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    const failed = [];
    page.on("requestfailed", (r) => failed.push(r.url()));
    const res = await page.goto(base);
    await page.locator("#items li").nth(1).waitFor({ timeout: 15000 });
    const missing = await page.request.get(base + "missing-page");
    const result = {
      status: res.status(),
      replica_header: res.headers()["x-p2p-replica"] ?? "",
      csp: res.headers()["content-security-policy"] ?? "",
      title: await page.title(),
      items: await page.locator("#items li").allInnerTexts(),
      cookies: (await ctx.cookies()).map((c) => ({ name: c.name, value: c.value, httpOnly: c.httpOnly })),
      missing_status: missing.status(),
      missing_body: await missing.text(),
      html: await page.content(),
      failed,
    };
    writeFileSync(outPath, JSON.stringify(result, null, 2));
  }
} finally {
  await browser.close();
}
