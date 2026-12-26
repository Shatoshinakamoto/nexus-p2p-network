// Tests for a chat message with tools (src/lib/chat-tools.ts, TRC-6) against a pretend gateway and the real database:
// the choice of places reaches the gateway, a refused start stores nothing, only the owner gets the answer, and an
// answer is stored and metered once (CWE-639, CWE-362, CWE-20). Fixtures are random throwaway values, no credentials.
import { randomBytes } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gw = vi.hoisted(() => ({ calls: [] as { user: string; method: string; path: string; body: Record<string, unknown> | null }[], answer: (() => new Response("{}")) as () => Response }));
vi.mock("@/lib/workspaces", async (orig) => ({
  ...(await orig<typeof import("@/lib/workspaces")>()),
  callWorkspaces: vi.fn(async (user: string, method: string, t: { path: string }, body: string | null) => {
    gw.calls.push({ user, method, path: t.path, body: body ? JSON.parse(body) : null });
    return gw.answer();
  }),
}));

import { createApiKey } from "@/lib/auth";
import { runAnswer } from "@/lib/chat-tools";
import { openChat } from "@/lib/chat-store";
import { hashPassword } from "@/lib/crypto";
import { all, get, now, run, uid } from "@/lib/db";
import { resetRateLimits } from "@/lib/ratelimit";
import { resetQuotaState } from "@/lib/usage";
import { POST as start } from "@/app/api/ui/chat/tools/route";
import { POST as collect } from "@/app/api/ui/chat/tools/[run]/route";

const pid = "0123456789abcdef0123456789abcdef";
const newRun = () => `run_${randomBytes(16).toString("hex")}`;
const reply = (v: unknown, status = 200) => { gw.answer = () => Response.json(v, { status }); };

function mkUser(cap: number | null = null) {
  const id = uid();
  run("INSERT INTO users(id,email,name,role,password_hash,created_at,disabled,monthly_token_cap) VALUES(?,?,?,?,?,?,?,?)",
    id, `${id.slice(0, 8)}@fixture.test`, "F", "user", hashPassword(`T-${randomBytes(12).toString("hex")}`), now(), 0, cap);
  return { id, auth: { authorization: `Bearer ${createApiKey(id, "test").key}` } };
}
type U = ReturnType<typeof mkUser>;
const req = (path: string, body: unknown, u: U) => new Request(`http://app.test${path}`, { method: "POST", headers: { host: "app.test", "content-type": "application/json", ...u.auth }, body: JSON.stringify(body) });
const send = (u: U, extra: object = {}, use: object = {}) => start(req("/api/ui/chat/tools", { model: "m1", prompt: "Tidy up", use: { project_id: pid, tools: ["read_file"], ...use }, ...extra }, u), { params: Promise.resolve({}) });
const finish = (u: U, id: string) => collect(req(`/api/ui/chat/tools/${id}`, {}, u), { params: Promise.resolve({ run: id }) });
const stored = (u: U) => all<{ id: string; role: string; content: string }>("SELECT m.id,m.role,m.content FROM messages m JOIN conversations c ON c.id=m.conversation_id WHERE c.user_id=? ORDER BY m.created_at, m.rowid", u.id);
const metered = (u: U) => get<{ n: number; t: number }>("SELECT COUNT(*) n, COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage_events WHERE user_id=?", u.id)!;

beforeEach(() => { gw.calls.length = 0; resetRateLimits(); resetQuotaState(); });

describe("start", () => {
  it("sends the choice, the project's rules and the stored history as the user", async () => {
    const u = mkUser();
    const project = uid();
    run("INSERT INTO projects(id,owner_id,name,description,instructions,default_model,temperature,max_output_tokens,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)", project, u.id, "P", "", "Be brief.", null, 0.2, 333, now(), now());
    const id = newRun();
    reply({ id, state: "queued" });
    const r = await send(u, { projectId: project }, { tools_run_on: ["mine"], tool_shares: ["shr_0123456789abcdef"] });
    expect(r.status).toBe(200);
    const { conversationId, runId } = await r.json();
    expect(runId).toBe(id);
    expect(gw.calls).toEqual([{ user: u.id, method: "POST", path: "/v1/agents/runs", body: {
      project_id: pid, tools: ["read_file"], tools_run_on: ["mine"], tool_shares: ["shr_0123456789abcdef"], model: "m1", temperature: 0.2, max_tokens: 333,
      messages: [{ role: "system", content: "Be brief." }, { role: "user", content: "Tidy up" }] } }]);
    expect(stored(u)).toEqual([expect.objectContaining({ role: "user", content: "Tidy up" }), { id, role: "assistant", content: "" }]);
    // The empty answer of a run that still works is not history for the next message.
    expect(openChat(u.id, { conversationId, projectId: null, prompt: "next" }).messages.map((m) => m.content)).toEqual(["Tidy up", "next"]);
  });

  it("stores nothing when the gateway refuses or answers nonsense", async () => {
    const u = mkUser();
    reply({ error: { message: "tools are off", code: "tools_disabled" } }, 503);
    expect((await send(u)).status).toBe(503);
    for (const id of [undefined, 7, "../x", `run_${pid}\n`]) { reply({ id }); expect((await send(u)).status, String(id)).toBe(502); }
    expect(stored(u)).toEqual([]);
  });

  it("refuses strange bodies, other people's chats and a used-up allowance before the gateway is asked", async () => {
    const u = mkUser();
    const other = mkUser();
    reply({ id: newRun() });
    const { conversationId } = await (await send(other)).json();
    gw.calls.length = 0;
    const strange: [object, object][] = [[{}, { tools: [] }], [{}, { tools: ["../x"] }], [{}, { tools_run_on: ["moon"] }], [{}, { project_id: "x" }], [{}, { licence: {} }], [{ messages: [] }, {}]];
    for (const [extra, use] of strange) expect((await send(u, extra, use)).status, JSON.stringify([extra, use])).toBe(400);
    expect((await send(u, { conversationId })).status).toBe(404);
    expect((await send(mkUser(1))).status).toBe(429);
    expect(gw.calls).toEqual([]);
  });
});

describe("collect", () => {
  it("waits for the end, then stores and meters the answer once", async () => {
    const u = mkUser();
    const id = newRun();
    reply({ id });
    await send(u);
    reply({ id, state: "running" });
    expect(await (await finish(u, id)).json()).toEqual({ done: false, content: null });
    reply({ id, state: "completed", result: "All tidy.", usage: { prompt_tokens: 10, completion_tokens: 5 }, created_at: 1 });
    const two = await Promise.all([finish(u, id), finish(u, id)]);
    for (const r of two) expect(await r.json()).toEqual({ done: true, content: "All tidy." });
    expect(stored(u)[1].content).toBe("All tidy.");
    expect({ ...metered(u) }).toEqual({ n: 1, t: 15 });
  });

  it("gives another user, and an ordinary message id, nothing", async () => {
    const u = mkUser();
    const id = newRun();
    reply({ id });
    await send(u);
    gw.calls.length = 0;
    expect((await finish(mkUser(), id)).status).toBe(404);
    expect((await finish(u, stored(u)[0].id)).status).toBe(404);
    expect(gw.calls).toEqual([]);
  });

  it("does not wait for ever for a run that is gone, and stays unfinished on an outage", async () => {
    const u = mkUser();
    const id = newRun();
    reply({ id });
    await send(u);
    reply({ error: { message: "boom at 10.0.0.1", code: "x" } }, 500);
    const r = await finish(u, id);
    expect([r.status, (await r.text()).includes("10.0.0.1")]).toEqual([502, false]);
    expect(stored(u)[1].content).toBe("");
    reply({ error: {} }, 404);
    expect((await (await finish(u, id)).json()).done).toBe(true);
    expect(metered(u).n).toBe(0);
  });

  it("names every end in words and repeats only plain failure codes", () => {
    expect(runAnswer({ state: "waiting_approval" })).toBeNull();
    expect(runAnswer({ state: "cancelled" })).toContain("Stopped");
    expect(runAnswer({ state: "failed", error: { code: "tool_limit" } })).toContain("tool limit");
    expect(runAnswer({ state: "failed", error: { code: "<b>x</b>" } })).toBe("(The run failed.)");
    expect(runAnswer({ state: "completed", result: "" })).toContain("no answer");
    expect(runAnswer({ state: "completed", result: { a: 1 } })).toContain('"a": 1');
  });
});
