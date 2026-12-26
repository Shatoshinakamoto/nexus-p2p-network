// The Agent runs page with answers of a pretend gateway (the browser's requests are answered here): the place picker
// sends what is ticked, a tool of a place that is off is not sent, badges say what was reported and nothing more
// (CWE-451), a change during the run is sent at once, and a call is approved with the digest of what was shown (CWE-367).
import { mkdirSync } from "node:fs";
import { expect, test } from "@playwright/test";

const pid = "0123456789abcdef0123456789abcdef";
const id = `run_${pid}`;

test("choose where tools run, before and during a run", async ({ page }) => {
  const r = await page.request.post("/api/auth/register", { data: { email: `runs${Date.now()}@e2e.test`, name: "Runs", password: "user-password-12345" } });
  expect(r.ok(), await r.text()).toBeTruthy();
  const sent: Record<string, unknown>[] = [];
  let places: string[] | undefined;
  let waiting = true;
  await page.route("**/api/models", (x) => x.fulfill({ json: { models: [{ tag: "m1", name: "Model one" }] } }));
  await page.route("**/api/workspaces/**", (x) => {
    const p = new URL(x.request().url()).pathname.replace("/api/workspaces/", "");
    const post = x.request().method() === "POST" ? (x.request().postDataJSON() as Record<string, unknown>) : null;
    if (post) sent.push({ p, ...post });
    const run = () => ({ id, project_id: pid, model: "m1", state: "running", steps: 1, tool_calls: 1, created_at: 1, ...(places ? { tools_run_on: places } : {}) });
    const on = (w: string) => !places || places.includes(w);
    if (p === "projects") return x.fulfill({ json: { data: [{ id: pid, name: "Shop" }] } });
    if (p === "toolkits") return x.fulfill({ json: { enabled: true, data: [{ name: "k", tools: [
      { name: "read_file", access: "read", approval: "auto", agent_runs: true, runs_on: "provider", description: "" },
      { name: "todo_add", access: "read", approval: "auto", agent_runs: true, runs_on: "gateway", description: "" }] }] } });
    if (p === "shares") return x.fulfill({ json: { data: [{ id: "s1", project_id: pid, name: "laptop", runs_in: "container", calls: 0, tools: [{ name: "a" }] }, { id: "s2", project_id: pid, name: "friend", tools: [{ name: "b" }] }] } });
    if (p === "runs") { if (post) places = post.tools_run_on as string[] | undefined; return x.fulfill({ json: post ? run() : { data: [run()] } }); }
    if (p.endsWith("/places")) { places = (post!.tools_run_on as string[] | null) ?? undefined; return x.fulfill({ json: run() }); }
    if (p.endsWith("/approvals")) { if (post) waiting = false; return x.fulfill({ json: { data: waiting ? [{ id: "apr_1", tool: "peer_a", arguments: { path: "<b>x</b>" }, arguments_sha256: "ab".repeat(32), expires_at: 1 }] : [] } }); }
    if (p.endsWith("/tools")) return x.fulfill({ json: { policy: [
      { name: "todo_add", access: "read", approval: "auto", runs_on: "gateway", on: on("gateway") },
      { name: "peer_a", display_name: "laptop.files.write", access: "peer", approval: "required", runs_on: "mine", on: on("mine"), runs_in: "container" }],
      calls: [{ step: 1, call: 1, tool: "todo_add", runs_on: "gateway", state: "finished" }] } });
    return x.fulfill({ json: run() });
  });

  await page.goto("/app/runs");
  const form = page.getByTestId("run-start");
  await form.getByRole("combobox").nth(0).selectOption(pid);
  await form.getByRole("combobox").nth(1).selectOption("m1");
  await form.getByRole("textbox").fill("Tidy up");
  await expect(form).toContainText("in a container");
  await expect(form).toContainText("walls not reported"); // the friend's computer said nothing about walls
  await form.getByText("Tools (0 chosen)").click();
  await form.getByRole("checkbox", { name: /read_file/ }).check();
  await form.getByRole("checkbox", { name: /todo_add/ }).check();
  await form.getByRole("checkbox", { name: /A provider's machine \(1 tool/ }).uncheck();
  await expect(form.getByRole("checkbox", { name: /read_file/ })).toHaveCount(0);
  await form.getByRole("checkbox", { name: /^\s*laptop/ }).check();
  await form.getByRole("button", { name: "Start the run" }).click();
  await expect(page.getByTestId("run-detail")).toBeVisible();
  expect(sent[0]).toEqual({ p: "runs", project_id: pid, model: "m1", messages: [{ role: "user", content: "Tidy up" }], tools: ["todo_add"], tools_run_on: ["mine", "member", "gateway", "service"], tool_shares: ["s1"] });

  // The waiting call shows its exact arguments as text; allowing it names their digest.
  await expect(page.getByTestId("run-approval")).toContainText('"path": "<b>x</b>"');
  if (process.env.E2E_SHOTS) { mkdirSync(process.env.E2E_SHOTS, { recursive: true }); await page.screenshot({ path: `${process.env.E2E_SHOTS}/agent-runs.png`, fullPage: true }); }
  await page.getByRole("button", { name: "Allow this call" }).click();
  await expect(page.getByTestId("run-approval")).toHaveCount(0);
  expect(sent[1]).toMatchObject({ approval_id: "apr_1", decision: "approve", arguments_sha256: "ab".repeat(32) });

  // While it works: my own computer is switched off, and the page shows it as off.
  await page.getByTestId("run-detail").getByRole("checkbox", { name: /^My own computer/ }).click();
  await expect(page.getByTestId("run-tools")).toContainText("My own computer: off");
  expect(sent[2]).toMatchObject({ p: `runs/${id}/places`, tools_run_on: ["member", "gateway", "service"] });
});
