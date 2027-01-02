// The Workspaces page against a real gateway, provider and Docker engine (scripts/peer_spaces_e2e.py --web starts them):
// a person starts a container, uploads a project, runs a command and a server, opens the preview and closes it.
// Also checked: hostile file content stays text (CWE-79), and another signed-in person cannot see the workspace (CWE-639).
import { mkdirSync } from "node:fs";
import { expect, test, type Browser } from "@playwright/test";

test.skip(!process.env.E2E_SPACES_IMAGE, "needs scripts/peer_spaces_e2e.py --web");
const SERVER = `require("http").createServer((q,s)=>{s.setHeader("content-type","text/html");s.end("<h1>hello from the workspace</h1>")}).listen(3000,"0.0.0.0")`;

/** A new person, signed in, in a browser of their own. */
async function person(browser: Browser, name: string) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1400 } });
  const r = await ctx.request.post("/api/auth/register", { data: { email: `${name}${Date.now()}@e2e.test`, name, password: "user-password-12345" } });
  expect(r.ok(), await r.text()).toBeTruthy();
  return ctx;
}

test("a person works in a workspace on a provider's machine", async ({ browser }) => {
  const ctx = await person(browser, "maker");
  const page = await ctx.newPage();
  page.on("dialog", (d) => void d.accept());
  await page.goto("/app/workspaces");
  const form = page.getByTestId("space-start");
  await form.getByLabel("Image", { exact: false }).fill(process.env.E2E_SPACES_IMAGE!);
  await form.getByLabel("Name", { exact: true }).fill("Web shop");
  await form.getByRole("button", { name: "Start" }).click();
  await expect(page.getByTestId("space-facts")).toBeVisible({ timeout: 90_000 });

  // A file arrives and is listed; a name that looks like markup is only text.
  await page.locator("input[type=file]").first().setInputFiles({ name: "<img src=x onerror=alert(1)>.js", mimeType: "text/plain", buffer: Buffer.from(SERVER) });
  await expect(page.getByTestId("space-files")).toContainText("<img src=x onerror=alert(1)>.js");

  const command = page.getByLabel("Command", { exact: true });
  await command.fill("mv ./*.js server.js; id -u; echo '<b>bold</b>'; exit 3");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByTestId("space-output")).toContainText("1000\n<b>bold</b>");
  await expect(page.getByTestId("space-output")).toContainText("exit 3");

  await page.getByLabel(/Keep running/).check();
  await command.fill("node server.js");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByTestId("space-output")).toContainText("runs in the background");
  await page.waitForTimeout(1500); // the server needs a moment to listen

  await page.getByRole("button", { name: "Make a link" }).click();
  const [tab] = await Promise.all([ctx.waitForEvent("page"), page.getByRole("link", { name: "Open the page" }).click()]);
  await expect(tab.locator("h1")).toHaveText("hello from the workspace");
  expect(await tab.evaluate(() => window.opener)).toBeNull();
  await tab.close();

  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByTestId("space-files")).toContainText("server.js");
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Download", exact: true }).first().click()]);
  expect(file.suggestedFilename()).toBe("server.js");
  if (process.env.E2E_SHOTS) { mkdirSync(process.env.E2E_SHOTS, { recursive: true }); await page.screenshot({ path: `${process.env.E2E_SHOTS}/workspaces.png`, fullPage: true }); }

  // Somebody else sees nothing and gets a 404 for the id.
  const id = (await (await ctx.request.get("/api/workspaces/spaces")).json()).data[0].id;
  const other = await person(browser, "other");
  expect((await (await other.request.get("/api/workspaces/spaces")).json()).data).toEqual([]);
  expect((await other.request.get(`/api/workspaces/spaces/${id}`)).status()).toBe(404);
  // SECURITY: a write without the CSRF token is refused (CWE-352).
  expect((await ctx.request.delete(`/api/workspaces/spaces/${id}`)).status()).toBe(403);
  await other.close();

  await page.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByTestId("spaces")).not.toContainText("Web shop");
  await ctx.close();
});
