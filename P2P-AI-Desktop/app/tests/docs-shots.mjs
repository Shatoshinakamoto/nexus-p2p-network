/**
 * docs-shots.mjs -- takes the documentation screenshots of the desktop app: every page of the Node and Gateway views,
 * in light mode, plus a few in dark mode, saved as PNG files for the READMEs and the user guide.
 *
 * Purpose: keep the pictures in docs/images/desktop/ reproducible. It reuses the mocked Rust core from ui-smoke.mjs
 * (the same sample data the UI test checks), so the screenshots always match a view that passed the smoke test.
 * Run: npm run build && node tests/docs-shots.mjs [output folder]   (default: ../../docs/images/desktop)
 * Trust boundary: test and documentation only; nothing here ships in the app. The page is served from dist/ on
 * 127.0.0.1 under the app's real Content-Security-Policy, and no request leaves the machine.
 * Security: ui-smoke's sample data holds hostile strings on purpose (it proves they render as text, CWE-79). For the
 * pictures, `tidy` swaps them for plain names before React sees them; this changes only what the screenshots show.
 * Dependencies: playwright (preinstalled in the build image; not an app dependency), node:http, node:fs.
 */
import { createServer } from "node:http";
import { readFileSync, existsSync, mkdirSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "..", "dist");
const out = process.argv[2] ?? join(here, "..", "..", "..", "docs", "images", "desktop");
mkdirSync(out, { recursive: true });
const conf = JSON.parse(readFileSync(join(here, "..", "src-tauri", "tauri.conf.json"), "utf8"));
const csp = conf.app.security.csp;
const options = readFileSync(join(here, "..", "..", "..", "deploy", "volunteer", "options.json"), "utf8");

// The mock is the `mock` function of ui-smoke.mjs, taken as source text so the two never drift apart.
const smoke = readFileSync(join(here, "ui-smoke.mjs"), "utf8");
const start = smoke.indexOf("function mock(");
const end = smoke.indexOf("\nconst browser = ");
if (start < 0 || end < 0) throw new Error("ui-smoke.mjs changed shape: function mock(...) not found");
const mockSource = smoke.slice(start, end);

const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png" };
const server = createServer((req, res) => {
  const path = new URL(req.url, "http://x").pathname;
  const file = join(dist, path === "/" ? "index.html" : path);
  // SECURITY (test server): only files under dist/ are served, on loopback only.
  if (!file.startsWith(dist) || !existsSync(file)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream", "content-security-policy": csp });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}/`;

/** Runs in the page after the mock: wraps invoke and event callbacks so sample strings with markup become plain names. */
function tidy() {
  const named = {
    "<img src=x onerror=alert(1)>": "silver-lynx", "<b>bold</b>": "green-owl", "<i>m</i>": "llama3.2:3b",
    "RTX <b>4090</b>": "RTX 4090", "lab <em>west</em>": "lab-west", "Europe <b>x</b>": "Europe",
    "<img src=x>": "stun.example.org:3478", "<b>quota</b>": "quota",
  };
  const clean = (v) => {
    if (typeof v === "string") {
      if (!v.includes("<")) return v;
      if (named[v]) return named[v];
      return v.replace(/<script>.*?<\/script>/g, "").replace(/<img[^>]*>/g, "handler").replace(/<[^>]*>/g, "");
    }
    if (Array.isArray(v)) return v.map(clean);
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clean(x)]));
    return v;
  };
  const core = window.__TAURI_INTERNALS__;
  const invoke = core.invoke.bind(core);
  // load_options returns the options file as text; leave it as it is.
  core.invoke = async (cmd, args) => { const r = await invoke(cmd, args); return cmd === "load_options" ? r : clean(r); };
  const transform = core.transformCallback.bind(core);
  core.transformCallback = (fn) => transform((payload) => fn(clean(payload)));
}

const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "");
const browser = await chromium.launch();
const taken = [];

for (const scheme of ["light", "dark"]) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: scheme, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  await page.addInitScript(`(${mockSource})(${JSON.stringify(options)});`);
  await page.addInitScript(tidy);
  // The pictures walk every page, so the sidebar shows all of them (the app opens with the everyday pages, UIX-30).
  await page.addInitScript(() => localStorage.setItem("p2p-ai.level", "all"));
  await page.goto(base);
  await page.getByRole("heading", { level: 1, name: "Setup" }).waitFor();
  await page.getByPlaceholder("the deploy/volunteer folder of a release").fill("D:\\P2P-AI\\deploy\\volunteer");
  await page.getByRole("button", { name: "Open" }).click();
  await page.getByText("Options loaded.").waitFor();
  const shot = async (name) => {
    await page.waitForTimeout(700); // let charts and live logs settle
    const file = `${name}${scheme === "dark" ? "-dark" : ""}.png`;
    await page.screenshot({ path: join(out, file) });
    taken.push(file);
  };
  if (scheme === "dark") {
    // Dark mode: a handful of pages is enough to show the theme.
    await shot("setup");
    for (const [role, label] of [["Gateway", "Gateway overview"], ["Gateway", "Nodes and join files"], ["Node", "Models"]]) {
      await page.getByRole("radio", { name: role }).click();
      await page.locator("aside").getByRole("button", { name: label, exact: true }).click();
      await shot(`${role.toLowerCase()}-${slug(label)}`);
    }
    await ctx.close();
    continue;
  }
  const seen = new Set();
  for (const role of ["Node", "Gateway"]) {
    await page.getByRole("radio", { name: role }).click();
    const labels = await page.locator("aside nav button, aside button[aria-current], aside button").evaluateAll(
      (bs) => bs.filter((b) => !b.closest('[role="radiogroup"]')).map((b) => b.querySelector("span.flex-1")?.textContent ?? "").filter(Boolean));
    for (const label of labels) {
      const key = slug(label);
      if (seen.has(key)) continue;
      seen.add(key);
      await page.locator("aside").getByRole("button", { name: label, exact: true }).click();
      await shot(key === "setup" || key === "home" || key === "settings" ? key : `${role.toLowerCase()}-${key}`);
    }
  }
  await ctx.close();
}
await browser.close();
server.close();
console.log(`${taken.length} screenshots in ${out}:\n${taken.join("\n")}`);
