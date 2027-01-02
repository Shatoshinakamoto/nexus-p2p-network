// scripts/admin_pickers_check.mjs -- browser check of "pick instead of typing" on both gateway admin pages (UIX-30).
//
// Purpose: starts a real Go gateway and the real TypeScript gateway on this computer, each with fresh random secrets and
// an empty temporary folder, opens /admin in headless Chromium and uses it like a person who does not type: names and caps
// from a list, a key's data by its name, a model to explain, and the config wizard (presets, search, tick boxes, lists,
// Check settings, the .env). Every step is also done once by typing, because a list is only a suggestion.
// Run: node scripts/admin_pickers_check.mjs <go gateway binary> [folder for screenshots]
//   (build first: go build -o /tmp/gateway ./cmd/gateway, and npm run build in decentralized/gateway-core)
//
// Inputs: the two arguments. Outputs: PASS:/FAIL: lines; exit 0 all passed, 1 a check failed, 2 a setup error.
//
// Security: both gateways listen on loopback only and stop with this script; the secrets are made here with a CSPRNG,
// passed by environment (never argv, CWE-214), never printed, and gone afterwards. The page runs under its real
// Content-Security-Policy, so an inline script or style would show up as an error (CWE-79). Test only: not shipped.
// Dependencies: Playwright (preinstalled in the build image, or found through NODE_PATH); Node's standard library.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const goBin = process.argv[2] || "";
const tsMain = join(root, "decentralized", "gateway-core", "dist", "src", "main.js");
if (!existsSync(goBin) || !existsSync(tsMain)) {
  console.error("usage: node scripts/admin_pickers_check.mjs <go gateway binary> [screenshot folder]; build both gateways first");
  process.exit(2);
}
const work = mkdtempSync(join(tmpdir(), "admin-pickers-"));
const shots = process.argv[3] || join(work, "shots");
mkdirSync(shots, { recursive: true });

let failed = 0;
/** Prints one result line and counts failures. */
const check = (ok, text) => { console.log((ok ? "PASS: " : "FAIL: ") + text); if (!ok) failed++; };
const freePort = () => new Promise((ok) => { const s = createServer().listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => ok(p)); }); });

const children = [];
/**
 * Starts one gateway and waits until it answers.
 * @param {string} name for the folder and messages
 * @param {string} cmd program; @param {string[]} args its arguments; @param {object} extra more settings
 */
async function start(name, cmd, args, extra) {
  const port = await freePort(), key = randomBytes(32).toString("hex"), dir = join(work, name);
  mkdirSync(dir);
  // SECURITY: a short environment of our own, so no setting or secret of this shell reaches the test gateways.
  const child = spawn(cmd, args, { cwd: dir, stdio: "ignore", env: { PATH: process.env.PATH, HOME: dir,
    GATEWAY_LISTEN: "127.0.0.1:" + port, GATEWAY_ADMIN_KEY: key, GATEWAY_ATTACHMENT_DIR: join(dir, "attachments"),
    GATEWAY_WORKSPACE_DIR: join(dir, "workspaces"), ...extra } });
  children.push(child);
  const url = "http://127.0.0.1:" + port;
  for (let i = 0; i < 100; i++) {
    if (await fetch(url + "/admin").then((r) => r.ok, () => false)) return { url, key };
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(name + " gateway did not start");
}

/** Opens a page, connects, and collects every console error that is not an expected "this feature is off" answer. */
async function open(browser, gw, options) {
  const page = await browser.newPage(options), errors = [];
  page.setDefaultTimeout(8000);
  page.on("console", (m) => { if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(gw.url + "/admin");
  await page.fill("#key", gw.key);
  await page.click("#connect");
  await page.waitForFunction(() => document.getElementById("msg").textContent === "connected");
  const tab = async (t) => { await page.click(`[data-tab="${t}"]`); await page.waitForTimeout(400); };
  const list = (id) => page.locator(`#${id} + select[data-picker]`);
  return { page, errors, tab, list };
}

/** Makes a key by picking its name and cap, then one by typing both. */
async function keysFlow(p, name) {
  await p.tab("keys");
  await p.list("kname").selectOption("laptop");
  await p.list("kcap").selectOption("1000000");
  await p.page.click("#kcreate");
  await p.page.waitForFunction(() => document.getElementById("newkey").textContent.startsWith("New key"));
  await p.page.fill("#kname", "my own name");
  check(await p.list("kname").inputValue() === "", `${name}: typing another name clears the list's choice`);
  await p.page.fill("#kcap", "1234");
  await p.page.click("#kcreate");
  await p.page.waitForFunction(() => document.getElementById("keys").textContent.includes("my own name"));
  const table = await p.page.textContent("#keys");
  check(table.includes("laptop") && table.includes("1000000"), `${name}: a key made only by picking`);
  check(table.includes("1234"), `${name}: a key made by typing`);
}

let browser;
try {
  const [go, ts] = await Promise.all([
    start("go", goBin, [], { GATEWAY_NODE_LISTEN: "127.0.0.1:" + await freePort(), GATEWAY_ENROLL_TOKEN: randomBytes(32).toString("hex"),
      GATEWAY_NODE_KEY_FILE: join(work, "node.key") }),
    start("ts", process.execPath, [tsMain], {}),
  ]);
  browser = await chromium.launch();
  const wide = { viewport: { width: 1280, height: 900 }, colorScheme: "light" };

  // ---- the small page of the TypeScript gateway
  const t = await open(browser, ts, wide);
  await keysFlow(t, "TypeScript gateway");
  await t.page.screenshot({ path: join(shots, "ts-keys.png") });
  check(t.errors.length === 0, `TypeScript gateway: no page error (${t.errors[0] || "none"})`);

  // ---- the Go page
  const g = await open(browser, go, wide), page = g.page;
  await keysFlow(g, "Go gateway");
  await g.tab("data");
  const laptop = await g.list("dkey").locator("option", { hasText: "laptop" }).getAttribute("value");
  await g.list("dkey").selectOption(laptop);
  await page.click("#dsummary");
  await page.waitForFunction(() => document.getElementById("dresult").textContent.startsWith("Key exists"));
  check(true, "Go gateway: a key's data by its name, no id typed");
  await g.tab("scheduler");
  await g.list("exctx").selectOption("32768");
  await page.fill("#exmodel", "some-model:7b");
  await page.click("#explain");
  await page.waitForFunction(() => document.getElementById("exsummary").textContent !== "");
  check(true, "Go gateway: explain with a picked context and a typed model");

  await g.tab("wizard");
  await page.waitForSelector("#cfg-LISTEN");
  const count = () => page.textContent("#cfgcount");
  const common = parseInt(await count(), 10);
  check(common > 10 && common < 40, `wizard: opens with the common settings only (${await count()})`);
  await page.screenshot({ path: join(shots, "go-wizard.png") });
  const listen = page.locator("#cfg-LISTEN + select");
  check(await listen.inputValue() === "127.0.0.1:8080", "wizard: the list shows the value the field has");
  await listen.selectOption("0.0.0.0:8443");
  check((await page.inputValue("#envout")).includes("GATEWAY_LISTEN=0.0.0.0:8443"), "wizard: a picked value reaches the .env");
  await page.click("#genSecrets");
  await page.click("#validate");
  await page.waitForSelector("#vshow:not([hidden])");
  check((await page.textContent("#vresult")).includes("TLS_CERT"), `wizard: an open address without TLS is refused (${await page.textContent("#vresult")})`);
  await page.click("#vshow");
  check(await page.evaluate(() => document.activeElement.id) === "cfg-TLS_CERT", "wizard: one press leads to the setting the message names");
  await page.locator("#cfg-TLS_CERT + select").selectOption({ index: 1 });
  await page.fill("#cfgfind", "tls key");
  await page.locator("#cfg-TLS_KEY + select").selectOption({ index: 1 });
  await page.fill("#cfgfind", "api dialects");
  const boxes = page.locator("#settings fieldset input");
  await boxes.nth(1).uncheck();
  check(await page.inputValue("#cfg-API_DIALECTS") === "anthropic", "wizard: a tick box writes the word list");
  await page.fill("#cfg-API_DIALECTS", "responses");
  check(await boxes.nth(1).isChecked() && !(await boxes.nth(0).isChecked()), "wizard: typing a word ticks its box");
  await page.fill("#cfgfind", "no such setting at all");
  check((await page.textContent("#settings")).includes("No setting matches"), "wizard: an empty search says so");
  await page.fill("#cfgfind", "");
  await page.selectOption("#cfgshow", "changed");
  check(parseInt(await count(), 10) >= 5, `wizard: only what changed (${await count()})`);
  await page.selectOption("#cfgshow", "all");
  const secretLists = await page.$$eval('#settings input[type="password"]', (l) => l.filter((i) => i.nextElementSibling).length);
  check(secretLists === 0, "wizard: no secret has a list");
  const bare = await page.$$eval('#settings input[type="number"]', (l) => l.filter((i) => !i.nextElementSibling || i.nextElementSibling.hidden).map((i) => i.id));
  check(bare.length === 0, `wizard: every number has a list (${bare.join(", ") || "none without"})`);
  await page.click("#validate");
  await page.waitForFunction(() => document.getElementById("vresult").className === "ok");
  check(true, "wizard: the settings pass the gateway's own check");
  const preset = page.locator("#presets button");
  for (let i = 0; i < await preset.count(); i++) {
    await preset.nth(i).click(); await page.click("#genSecrets");
    await page.evaluate(() => { document.getElementById("vresult").className = ""; });
    await page.click("#validate");
    await page.waitForFunction(() => document.getElementById("vresult").className !== "");
    check(await page.getAttribute("#vresult", "class") === "ok", `wizard: preset "${await preset.nth(i).textContent()}" passes (${await page.textContent("#vresult")})`);
  }
  check(g.errors.length === 0, `Go gateway: no page error (${g.errors[0] || "none"})`);

  // ---- a phone, dark
  const m = await open(browser, go, { viewport: { width: 390, height: 844 }, colorScheme: "dark" });
  for (const x of ["keys", "scheduler", "data", "wizard"]) {
    await m.tab(x);
    if (x === "wizard") { await m.page.waitForSelector("#cfg-LISTEN"); await m.page.selectOption("#cfgshow", "all"); }
    const over = await m.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    check(over <= 1, `390 px: no sideways scroll on ${x} (${over})`);
    await m.page.screenshot({ path: join(shots, `go-phone-${x}.png`) });
  }
} catch (e) {
  check(false, "run stopped: " + String(e).slice(0, 600));
} finally {
  if (browser) await browser.close();
  children.forEach((c) => c.kill()); // only the gateways started here
  await new Promise((r) => setTimeout(r, 300));
  rmSync(work, { recursive: true, force: true });
}
console.log(failed ? `${failed} check(s) failed` : "all checks passed");
process.exit(failed ? 1 : 0);
