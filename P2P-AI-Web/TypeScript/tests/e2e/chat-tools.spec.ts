// The chat page with tools, against answers of a pretend gateway (the browser's requests are answered here): what is
// sent, what the user is told about places before the message, a change and an approval while the run works, and the
// answer that the server stored. Tool names and answers are untrusted and must appear as text (CWE-79, CWE-451).
import { mkdirSync } from "node:fs";
import { expect, test } from "@playwright/test";

const pid = "0123456789abcdef0123456789abcdef";
const id = `run_${pid}`;

test("send a chat message with tools, choose and change where they run", async ({ page }) => {
  const reg = await page.request.post("/api/auth/register", { data: { email: `chat${Date.now()}@e2e.test`, name: "Chat", password: "user-password-12345" } });
  expect(reg.ok(), await reg.text()).toBeTruthy();
  const sent: Record<string, unknown>[] = [];
  let places: string[] | undefined;
  let state = "running";
  let waiting = true;
  let asked = 0;
  await page.route("**/api/models", (x) => x.fulfill({ json: { models: [{ tag: "m1", name: "Model one", available: true, params_b: 7 }] } }));
  await page.route("**/api/ui/chat/tools**", (x) => {
    const body = x.request().postDataJSON() as { use: { tools_run_on?: string[] } };
    sent.push(body);
    places = body.use.tools_run_on;
    return x.fulfill({ json: { conversationId: "c1", runId: id } });
  });
  await page.route(`**/api/ui/chat/tools/${id}`, (x) => x.fulfill({ json: state === "completed" ? { done: true, content: "Done. <b>bold?</b>" } : { done: false, content: null } }));
  await page.route("**/api/workspaces/**", (x) => {
    asked++;
    const p = new URL(x.request().url()).pathname.replace("/api/workspaces/", "");
    const post = x.request().method() === "POST" ? (x.request().postDataJSON() as Record<string, unknown>) : null;
    if (post) sent.push({ p, ...post });
    const on = (w: string) => !places || places.includes(w);
    if (p === "projects") return x.fulfill({ json: { data: [{ id: pid, name: "Shop" }] } });
    if (p === "toolkits") return x.fulfill({ json: { enabled: true, data: [{ name: "k", tools: [
      { name: "read_file", access: "read", approval: "auto", agent_runs: true, runs_on: "provider", description: "" },
      { name: "todo_add", access: "read", approval: "auto", agent_runs: true, runs_on: "gateway", description: "" }] }] } });
    if (p === "shares") return x.fulfill({ json: { data: [{ id: "s1", project_id: pid, name: "laptop", runs_in: "container", calls: 0, tools: [{ name: "a" }] }] } });
    if (p.endsWith("/places")) places = (post!.tools_run_on as string[] | null) ?? undefined;
    if (p.endsWith("/approvals")) { if (post) { waiting = false; } return x.fulfill({ json: { data: waiting ? [{ id: "apr_1", tool: "peer_a", arguments: { path: "notes.txt" }, arguments_sha256: "ab".repeat(32), expires_at: 1 }] : [] } }); }
    if (p.endsWith("/tools")) return x.fulfill({ json: { policy: [
      { name: "todo_add", access: "read", approval: "auto", runs_on: "gateway", on: on("gateway") },
      { name: "peer_a", display_name: "laptop.files.write", access: "peer", approval: "required", runs_on: "mine", on: on("mine"), runs_in: "container" }],
      calls: [{ step: 1, call: 1, tool: "todo_add", runs_on: "gateway", state: "finished" }] } });
    return x.fulfill({ json: { id, project_id: pid, model: "m1", state, steps: 1, tool_calls: 1, created_at: 1, ...(places ? { tools_run_on: places } : {}) } });
  });

  await page.goto("/app");
  const message = page.getByLabel("Message", { exact: true });
  await expect(message).toBeVisible();
  expect(asked).toBe(0); // without Tools the page asks the gateway nothing about them
  await page.getByRole("button", { name: "Tools", exact: true }).click();
  const panel = page.getByTestId("chat-tools");
  await expect(page.getByTestId("chat-tools-summary")).toContainText("sent without tools");
  await panel.getByRole("combobox").selectOption(pid);
  await panel.getByText("Tools (0 chosen)").click();
  await panel.getByRole("checkbox", { name: /read_file/ }).check();
  await panel.getByRole("checkbox", { name: /todo_add/ }).check();
  await panel.getByRole("checkbox", { name: /^\s*laptop/ }).check();
  await panel.getByRole("checkbox", { name: /A provider's machine \(1 tool/ }).uncheck();
  // The provider's machine is off, so its tool is neither counted nor named in the summary.
  await expect(page.getByTestId("chat-tools-summary")).toContainText("may use 2 tools");
  await expect(page.getByTestId("chat-tools-summary")).not.toContainText("provider");
  const shot = async (name: string) => { if (process.env.E2E_SHOTS) { mkdirSync(process.env.E2E_SHOTS, { recursive: true }); await page.screenshot({ path: `${process.env.E2E_SHOTS}/${name}.png` }); } };
  await shot("chat-tools-choose");

  await message.fill("Tidy up");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByTestId("run-approval")).toContainText('"path": "notes.txt"');
  expect(sent[0]).toEqual({ conversationId: null, projectId: null, model: "m1", prompt: "Tidy up", use: { project_id: pid, tools: ["todo_add"], tools_run_on: ["mine", "member", "gateway", "service"], tool_shares: ["s1"] } });
  await expect(panel.getByRole("combobox")).toBeHidden(); // the picker makes room for the run
  await shot("chat-tools-running");
  await message.fill("And then?");
  await expect(page.getByRole("button", { name: "Send" })).toBeDisabled(); // the answer belongs before the next message

  await page.getByRole("button", { name: "Allow this call" }).click();
  await expect(page.getByTestId("run-approval")).toHaveCount(0);
  await page.getByTestId("run-detail").getByRole("checkbox", { name: /^My own computer/ }).click();
  await expect(page.getByTestId("run-tools")).toContainText("My own computer: off");
  expect(sent.slice(1)).toMatchObject([{ decision: "approve", arguments_sha256: "ab".repeat(32) }, { p: `runs/${id}/places`, tools_run_on: ["member", "gateway", "service"] }]);

  state = "completed";
  await expect(page.getByTestId("msg-assistant")).toHaveText("Done. <b>bold?</b>");
  await expect(page.getByRole("button", { name: "Send" })).toBeEnabled();
  await page.getByText("Tools of this answer and where they ran").click();
  await expect(page.getByTestId("run-calls")).toContainText("The gateway");
  await shot("chat-tools-done");
});
