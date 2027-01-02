// File: decentralized/gateway/tests/hub_pool.test.ts
// Purpose: tests of pool requests (hub_pool.ts, DGW_HUB_POOL): the project pseudonym (HMAC, stable, never the project id),
//   the owner-only secret file, the answer rebuilt from allow-listed fields, and project chats through a fake hub: `always`
//   sends them with the hub user key, X-P2P-Project and X-P2P-Trust and charges the caller's key; `fallback` uses the hub only
//   when no local node can serve; a `private` request never leaves; hub failures become fixed texts; the hub's token counts
//   are limited and a request must fit into the key's month; settings checks.
// Fixtures are random throwaway keys only.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, chmodSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultConfig } from "p2p-gateway/config";
import { DecentralizedGateway } from "../src/dgateway.js";
import { defaultDConfig, dConfigFromEnv, DConfigError } from "../src/config.js";
import { loadOrCreatePoolSecret, projectPseudonym, poolAnswer, completionSse } from "../src/hub_pool.js";

const ADMIN = "admin-key-0123456789abcdef";

test("pseudonym: HMAC of the project id, 32 hex, stable, differs per secret and project", () => {
  const s1 = randomBytes(32), s2 = randomBytes(32);
  const p = projectPseudonym(s1, "prj-0123456789abcdef");
  assert.match(p, /^[0-9a-f]{32}$/); assert.equal(p, projectPseudonym(s1, "prj-0123456789abcdef"));
  assert.notEqual(p, projectPseudonym(s2, "prj-0123456789abcdef")); assert.notEqual(p, projectPseudonym(s1, "prj-0123456789abcdee"));
  assert.ok(!p.includes("0123456789abcdef"));
});

test("secret file: created owner-only on first start, refused when open to others or malformed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "pool-")); const f = path.join(dir, "secret");
  try {
    const a = loadOrCreatePoolSecret(f); assert.equal(a.length, 32); assert.deepEqual(loadOrCreatePoolSecret(f), a, "stable across starts");
    if (process.platform !== "win32") { assert.equal(statSync(f).mode & 0o777, 0o600); chmodSync(f, 0o644); assert.throws(() => loadOrCreatePoolSecret(f), /group or others/); chmodSync(f, 0o600); }
    writeFileSync(f, "nothex", { mode: 0o600 }); assert.throws(() => loadOrCreatePoolSecret(f), /64 lowercase hex/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("poolAnswer keeps text, finish reason and whole token counts only", () => {
  assert.deepEqual(poolAnswer({ choices: [{ message: { content: "hi", tool_calls: [{}] }, finish_reason: "length" }], usage: { prompt_tokens: 3, completion_tokens: 2.5 }, x: 1 }), { text: "hi", finish: "length", prompt: 3, completion: 0 });
  assert.equal(poolAnswer({ choices: [{ message: { content: 5 } }] }), null); assert.equal(poolAnswer("x"), null);
  const sse = completionSse("id1", "m", 1, { text: "hi", finish: "stop", prompt: 1, completion: 1 }, true);
  assert.ok(sse.endsWith("data: [DONE]\n\n")); assert.equal(sse.split("data: ").length - 1, 4);
});

test("settings: DGW_HUB_POOL needs a separate user key file and an absolute secret path", () => {
  const base = { DGW_HUB_ADMIN_URL: "https://h.example.org", DGW_HUB_MONITOR_KEY_FILE: "/m" };
  assert.equal(dConfigFromEnv(base).hub!.pool, undefined);
  assert.deepEqual(dConfigFromEnv({ ...base, DGW_HUB_POOL: "fallback", DGW_HUB_USER_KEY_FILE: "/u", DGW_HUB_PROJECT_SECRET_FILE: "/s" }).hub!.pool, { mode: "fallback", userKeyFile: "/u", secretFile: "/s" });
  for (const e of [{ DGW_HUB_POOL: "yes" }, { DGW_HUB_POOL: "always" }, { DGW_HUB_POOL: "always", DGW_HUB_USER_KEY_FILE: "/u" }, { DGW_HUB_POOL: "always", DGW_HUB_USER_KEY_FILE: "u", DGW_HUB_PROJECT_SECRET_FILE: "/s" },
    { DGW_HUB_POOL: "always", DGW_HUB_USER_KEY_FILE: "/m", DGW_HUB_PROJECT_SECRET_FILE: "/s" }])
    assert.throws(() => dConfigFromEnv({ ...base, ...e }), DConfigError, JSON.stringify(e));
});

async function fakeHub(userKey: string) {
  const seen: { auth: string; project: string; trust: string; pin: string; body: any }[] = []; let mode: "ok" | "busy" | "bad" = "ok";
  let usage: Record<string, unknown> = { prompt_tokens: 7, completion_tokens: 3 };
  const srv = http.createServer((req, res) => { let b = ""; req.on("data", (c) => { b += c; }); req.on("end", () => {
    const send = (st: number, j: unknown) => { res.writeHead(st, { "Content-Type": "application/json" }); res.end(JSON.stringify(j)); };
    if (req.url !== "/v1/chat/completions") return send(404, {});
    seen.push({ auth: String(req.headers.authorization), project: String(req.headers["x-p2p-project"]), trust: String(req.headers["x-p2p-trust"]), pin: String(req.headers["x-p2p-project-cluster"] ?? ""), body: JSON.parse(b) });
    if (req.headers.authorization !== "Bearer " + userKey) return send(403, {});
    if (mode === "busy") return send(503, { error: { message: "internal detail: member 10.0.0.9 down" } });
    if (mode === "bad") return send(200, { choices: [{ message: { content: { evil: true } } }] });
    send(200, { id: "hub-id", choices: [{ message: { role: "assistant", content: "pool says hi", tool_calls: [{ x: 1 }] }, finish_reason: "stop" }], usage, extra: "drop" });
  }); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  return { url: `http://127.0.0.1:${(srv.address() as any).port}`, seen, set: (m: typeof mode) => { mode = m; }, count: (u: typeof usage) => { usage = u; }, close: () => new Promise((r) => srv.close(r)) };
}

async function setup(mode: "always" | "fallback") {
  const dir = mkdtempSync(path.join(tmpdir(), "poolgw-")); const userKey = "hub-user-" + randomBytes(12).toString("hex");
  const w = (n: string, v: string) => { const f = path.join(dir, n); writeFileSync(f, v + "\n", { mode: 0o600 }); chmodSync(f, 0o600); return f; };
  const hub = await fakeHub(userKey);
  const cfg = defaultConfig(); cfg.adminKey = ADMIN;
  const gw = new DecentralizedGateway(cfg, { ...defaultDConfig(), projectsDir: path.join(dir, "p"),
    hub: { url: hub.url, keyFile: w("mon", "hub-monitor-" + randomBytes(12).toString("hex")), pool: { mode, userKeyFile: w("user", userKey), secretFile: path.join(dir, "secret") } } });
  const port = await gw.listen(0, "127.0.0.1");
  const call = async (m: string, p: string, key: string, body?: unknown, h: Record<string, string> = {}) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: m, headers: { Authorization: "Bearer " + key, "Content-Type": "application/json", ...h }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const t = await r.text(); let json: any = null; try { json = JSON.parse(t); } catch { /* sse */ } return { status: r.status, json, text: t, route: r.headers.get("x-p2p-route") };
  };
  const key = (await call("POST", "/v1/admin/keys", ADMIN, { name: "alice", min_trust: "trusted" })).json.key as string;
  const priv = (await call("POST", "/v1/admin/keys", ADMIN, { name: "bob", min_trust: "private" })).json.key as string;
  const prj = (await call("POST", "/v1/projects", key, { name: "Secret plans", instructions: "be brief" })).json.id as string;
  return { hub, userKey, key, priv, prj, call, close: async () => { await gw.close(); await hub.close(); rmSync(dir, { recursive: true, force: true }); } };
}

test("always: a project chat goes to the hub pool with the user key, pseudonym and trust, and the caller's key pays", async () => {
  const e = await setup("always");
  try {
    const r = await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", messages: [{ role: "user", content: "hello" }], max_tokens: 99999 });
    assert.equal(r.status, 200, r.text); assert.equal(r.route, "hub-pool");
    assert.equal(r.json.choices[0].message.content, "pool says hi"); assert.equal(r.json.choices[0].message.tool_calls, undefined); assert.equal(r.json.extra, undefined);
    const s = e.hub.seen[0];
    assert.equal(s.auth, "Bearer " + e.userKey); assert.match(s.project, /^[0-9a-f]{32}$/); assert.equal(s.trust, "trusted");
    assert.ok(!JSON.stringify(s).includes(e.prj) && !JSON.stringify(s).includes(e.key), "no project id or caller key at the hub");
    assert.equal(s.body.stream, false); assert.equal(s.body.tools, undefined); assert.ok(s.body.max_tokens <= 4096, "output cap"); assert.equal(s.body.messages[0].role, "system");
    const u = (await e.call("GET", "/v1/usage", e.key)).json; assert.equal(u.total_tokens, 10);
    // same project, same pseudonym; streaming answers as SSE
    const st = await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", stream: true, messages: [{ role: "user", content: "again" }] });
    assert.equal(st.status, 200); assert.match(st.text, /pool says hi/); assert.ok(st.text.endsWith("data: [DONE]\n\n")); assert.equal(e.hub.seen[1].project, s.project);
    // a private request never leaves this gateway (no local node: the local gateway answers 503)
    const p = await e.call("POST", "/v1/chat/completions", e.priv, { project: (await e.call("POST", "/v1/projects", e.priv, { name: "P" })).json.id, model: "m1", messages: [{ role: "user", content: "x" }] });
    assert.notEqual(p.route, "hub-pool"); assert.equal(e.hub.seen.length, 2);
    // a chat without a project is not pooled
    assert.notEqual((await e.call("POST", "/v1/chat/completions", e.key, { model: "m1", messages: [{ role: "user", content: "x" }] })).route, "hub-pool"); assert.equal(e.hub.seen.length, 2);
    // hub failures become fixed texts
    e.hub.set("busy"); const b = await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", messages: [{ role: "user", content: "x" }] });
    assert.equal(b.status, 503); assert.equal(b.json.error.message, "the hub's pool has no free capacity right now"); assert.ok(!b.text.includes("10.0.0.9"));
    e.hub.set("bad"); assert.equal((await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", messages: [{ role: "user", content: "x" }] })).status, 502);
  } finally { await e.close(); }
});

test("the hub's token counts are limited before the caller's key pays, and a request must fit into the key's month", async () => {
  const e = await setup("always");
  try {
    const mine = async () => { const u = (await e.call("GET", "/v1/usage", e.key)).json; return [u.prompt_tokens, u.completion_tokens]; };
    const ask = (key: string, project: string, max_tokens: number) => e.call("POST", "/v1/chat/completions", key, { project, model: "m1", messages: [{ role: "user", content: "hello" }], max_tokens });
    e.hub.count({ prompt_tokens: 1e9, completion_tokens: 1e9 });
    const r = await ask(e.key, e.prj, 20); assert.equal(r.status, 200, r.text);
    const [p, c] = await mine(); assert.ok(p > 0 && p < 3000, `prompt ${p}`); assert.equal(c, 20);
    assert.deepEqual([r.json.usage.prompt_tokens, r.json.usage.completion_tokens], [p, c], "shown as charged");
    e.hub.count({ prompt_tokens: 0, completion_tokens: -5 }); assert.equal((await ask(e.key, e.prj, 20)).status, 200); // "pool says hi": 3 tokens
    const [p2, c2] = await mine(); assert.ok(p2 > p, "an answer without counts is estimated"); assert.equal(c2 - c, 3);
    // SECURITY: a chat that cannot fit into the key's monthly cap never reaches the hub (CWE-770)
    const small = (await e.call("POST", "/v1/admin/keys", ADMIN, { name: "carol", min_trust: "trusted", monthly_token_cap: 200 })).json.key as string;
    const prj = (await e.call("POST", "/v1/projects", small, { name: "P" })).json.id as string; const seen = e.hub.seen.length;
    const no = await ask(small, prj, 200); assert.deepEqual([no.status, no.json.error.code, e.hub.seen.length], [429, "quota_exceeded", seen]);
    assert.equal((await ask(small, prj, 20)).route, "hub-pool");
  } finally { await e.close(); }
});

test("project pin: only the web admin pins a project to a hub cluster, and pool requests carry X-P2P-Project-Cluster", async () => {
  const e = await setup("always");
  try {
    const pin = (key: string, cluster: unknown) => e.call("PUT", `/v1/admin/hub/projects/${e.prj}/cluster`, key, { cluster });
    assert.equal((await pin(e.key, "eu")).status, 403, "a project owner cannot pin");
    for (const bad of ["EU", "../x", 5, "x".repeat(33)]) assert.equal((await pin(ADMIN, bad)).status, 400, String(bad));
    assert.equal((await e.call("PUT", "/v1/admin/hub/projects/prj-0000000000000000/cluster", ADMIN, { cluster: "eu" })).status, 404);
    const ok = await pin(ADMIN, "eu"); assert.equal(ok.status, 200); assert.deepEqual(ok.json, { id: e.prj, cluster: "eu" });
    assert.equal((await e.call("GET", `/v1/projects/${e.prj}`, e.key)).json.cluster, "eu");
    await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", messages: [{ role: "user", content: "x" }] });
    assert.equal(e.hub.seen.at(-1)!.pin, "eu"); assert.equal(e.hub.seen.at(-1)!.body.cluster, undefined);
    assert.equal((await pin(ADMIN, "")).json.cluster, "");
    await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", messages: [{ role: "user", content: "x" }] });
    assert.equal(e.hub.seen.at(-1)!.pin, "", "no header without a pin");
    const audit = JSON.stringify((await e.call("GET", "/v1/admin/audit", ADMIN)).json); assert.ok(audit.includes("/cluster"), "pins are audited");
  } finally { await e.close(); }
});

test("fallback: the pool answers only when no local node serves the model", async () => {
  const e = await setup("fallback");
  try {
    const r = await e.call("POST", "/v1/chat/completions", e.key, { project: e.prj, model: "m1", messages: [{ role: "user", content: "hello" }] });
    assert.equal(r.status, 200); assert.equal(r.route, "hub-pool"); assert.equal(e.hub.seen.length, 1);
  } finally { await e.close(); }
});
