// node_counts.test.ts -- a node's token counts are limited to what the request can have (src/node_counts.ts), and a chat
// that cannot fit into its key's monthly cap is refused before a node works on it (Gateway.capPrecheck).
//
// Security exercised: a count below 1, a fraction, a huge or infinite number, text and null cannot take tokens off a key
// (CWE-1284), a count above the request's size or output limit is lowered (CWE-770), an honest count is kept; plain and
// streamed answers and embeddings. Stored caps and counters that are not whole numbers >= 0 fail closed (CWE-636).
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultConfig } from "../src/config.js";
import { KeyStore, monthKey, promptEstimate } from "../src/core.js";
import { PROMPT_OVERHEAD_TOKENS, answerTokens, boundNodeCounts, embedTokenLimit } from "../src/node_counts.js";
import { Gateway } from "../src/server.js";

const ADMIN = "admin-key-0123456789abcdef";

test("boundNodeCounts keeps honest counts and corrects the rest", () => {
  const body = { options: { num_predict: 100 } }, size = 40, top = size + PROMPT_OVERHEAD_TOKENS;
  const none = undefined;
  const cases: [string, unknown, number | undefined, number | undefined][] = [
    ["honest", 12, 12, 12], ["one", 1, 1, 1], ["at the output limit", 100, 100, 100], ["above it", 101, 101, 100],
    ["at the prompt limit", top, top, 100], ["above both", top + 1, top, 100], ["huge", 1e300, top, 100],
    ["infinite", Infinity, top, 100], ["fraction above one", 7.9, 7, 7], ["fraction below one", 0.9, none, none],
    ["zero", 0, none, none], ["negative", -1, none, none], ["far negative", -1e300, none, none], ["not a number", NaN, none, none],
    ["text", "12", none, none], ["true", true, none, none], ["null", null, none, none], ["list", [12], none, none],
  ];
  for (const [name, v, prompt, reply] of cases) {
    const a = { prompt_eval_count: v, eval_count: v, done: true };
    boundNodeCounts(a, body, size, 4096);
    assert.deepEqual([a.prompt_eval_count, a.eval_count, a.done], [prompt, reply, true], name);
  }
  // Without a usable limit in the request the gateway's own one holds.
  for (const b of [{}, { options: {} }, { options: { num_predict: -1 } }, { options: { num_predict: "9" } }]) {
    const a = { eval_count: 1e9 }; boundNodeCounts(a, b, 0, 256); assert.equal(a.eval_count, 256, JSON.stringify(b));
  }
  for (const a of [null, undefined, "x", 5]) assert.doesNotThrow(() => boundNodeCounts(a as any, body, size, 256));
});

test("answerTokens estimates what is missing, and the reply never above what was asked for", () => {
  const body = { messages: [{ role: "user", content: "a".repeat(40) }], options: { num_predict: 50 } };
  assert.deepEqual(answerTokens({ prompt_eval_count: 12, eval_count: 3 }, body, "text", 256), [12, 3]);
  assert.deepEqual(answerTokens({}, body, "12345", 256), [10, 2]);
  assert.deepEqual(answerTokens({}, body, "x".repeat(1 << 20), 256), [10, 50]);
  assert.equal(embedTokenLimit(["é", "ab"]), 2 + 8 + 2 + 8);
});

test("promptEstimate: the numbers of the Go gateway (caps.go)", () => {
  const msgs = [{ role: "system", content: "abcd" }, { role: "user", content: "abcdefgh" }]; // 13 characters with the space
  assert.equal(promptEstimate(msgs, {}, 4096), 4 + 2 * 4 + 3 + 1);
  assert.equal(promptEstimate(msgs, { num_predict: 100 }, 4096), 4 + 2 * 4 + 3 + 100);
  assert.equal(promptEstimate(msgs, { num_predict: 9999 }, 4096), 4 + 2 * 4 + 3 + 4096, "lowered to the gateway's limit");
  for (const np of [-1, -2, 0]) assert.equal(promptEstimate(msgs, { num_predict: np }, 4096), 4 + 2 * 4 + 3 + 1, `num_predict ${np}`);
  assert.equal(promptEstimate([], {}, 4096), 4);
});

test("stored caps and counters that are no whole numbers >= 0 fail closed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "counts-")); const file = path.join(dir, "keys.json");
  try {
    const a = new KeyStore(ADMIN, 100, file); const ids = Array.from({ length: 6 }, (_, i) => a.create("k" + i, "user", 50)[0].id);
    a.dirty = true; a.save();
    const d = JSON.parse(readFileSync(file, "utf8"));
    [-5, 1.5, "50", {}].forEach((v, i) => { d.keys.find((k: any) => k.id === ids[i]).monthlyCap = v; });
    d.keys.find((k: any) => k.id === ids[4]).monthlyCap = null;
    d.usage = { [ids[5]]: { [monthKey()]: { prompt_tokens: -2e6, completion_tokens: "09", requests: 3 }, "2020-01": null }, other: null };
    writeFileSync(file, JSON.stringify(d));
    const b = new KeyStore(ADMIN, 100, file); const key = (i: number) => b.keys.get(ids[i])!;
    for (let i = 0; i < 4; i++) { assert.equal(b.fits(key(i), 1), false, `cap ${i} blocks`); assert.equal(b.report(ids[i]).remaining, 0); }
    assert.equal(b.fits(key(4), 1e12), true, "null is no limit"); assert.equal(b.report(ids[4]).monthly_cap, null);
    assert.deepEqual(b.used(ids[5]), { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, requests: 3 });
    assert.equal(b.fits(key(5), 50), true); assert.equal(b.fits(key(5), 51), false);
    assert.equal(b.fits(b.keys.get("admin-root")!, 1e15), true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

/** A gateway with one node (its own local Ollama) whose counts and reply text each test sets. */
async function rig() {
  const node = { counts: {} as Record<string, unknown>, text: "hi", hits: 0 };
  const srv = http.createServer((req, res) => {
    const parts: Buffer[] = []; req.on("data", (c) => parts.push(c)); req.on("end", () => {
      const send = (v: unknown) => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify(v) + "\n"); };
      if (req.url === "/api/tags") return send({ models: [{ name: "m", digest: "b".repeat(64) }] });
      node.hits++;
      if (req.url === "/api/embed") return send({ embeddings: JSON.parse(Buffer.concat(parts).toString()).input.map(() => [1, 2]), ...node.counts });
      send({ message: { role: "assistant", content: node.text }, done: true, ...node.counts });
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const gw = new Gateway({ ...defaultConfig(), adminKey: ADMIN, ipRateRps: 1000, ipRateBurst: 1000, keyRateRps: 1000, keyRateBurst: 1000 });
  const [n] = gw.registry.register("n1", "gpu", 24, 0, 0, `http://127.0.0.1:${(srv.address() as any).port}`, ["m"], false, true, "trusted");
  assert.ok(n);
  const base = `http://127.0.0.1:${await gw.listen(0, "127.0.0.1")}`;
  const call = async (p: string, key: string, body?: unknown) => {
    const r = await fetch(base + p, { method: body ? "POST" : "GET", headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text); } catch { /* stream */ }
    return { status: r.status, text, json, retry: r.headers.get("retry-after") };
  };
  const key = async (cap: number | null) => (await call("/v1/admin/keys", ADMIN, { name: "u", monthly_token_cap: cap })).json.key as string;
  return { node, call, key, close: async () => { await gw.close(); srv.closeAllConnections(); await new Promise((r) => srv.close(r)); } };
}
const chat = (content: string, extra: Record<string, unknown> = {}) => ({ model: "m", messages: [{ role: "user", content }], ...extra });

test("a node's false counts never lower a key's use and never use up its month", async () => {
  const e = await rig();
  try {
    for (const [name, v] of Object.entries({ negative: -1e6, huge: 1e300, large: 1e12, fraction: 0.5, text: "9", nothing: null })) {
      for (const stream of [false, true]) {
        e.node.counts = { prompt_eval_count: v, eval_count: v };
        const k = await e.key(100000);
        for (let i = 0; i < 2; i++) {
          const r = await e.call("/v1/chat/completions", k, chat("a", { stream, max_tokens: 50, stream_options: { include_usage: true } }));
          assert.equal(r.status, 200, `${name} ${stream}: ${r.text}`); assert.doesNotMatch(r.text, /_tokens":(-|"|\d*e|\d{6})/, `${name} ${stream}`);
        }
        const u = (await e.call("/v1/usage", k)).json;
        assert.ok(u.prompt_tokens >= 2 && u.prompt_tokens <= 2 * (400 + PROMPT_OVERHEAD_TOKENS), `${name} ${stream}: ${u.prompt_tokens}`);
        assert.ok(u.completion_tokens >= 2 && u.completion_tokens <= 100, `${name} ${stream}: ${u.completion_tokens}`);
        assert.equal(u.remaining, 100000 - u.total_tokens);
      }
    }
    // A reply far longer than asked for, without a count, is charged as what was asked for.
    e.node.counts = {}; e.node.text = "long ".repeat(1000); const k = await e.key(null);
    await e.call("/v1/chat/completions", k, chat("a", { max_tokens: 50 }));
    assert.equal((await e.call("/v1/usage", k)).json.completion_tokens, 50);
  } finally { await e.close(); }
});

test("the monthly cap holds for the next request too, before a node works on it", async () => {
  const e = await rig();
  try {
    e.node.counts = { prompt_eval_count: -1e6, eval_count: -1e6 };
    const k = await e.key(10); // the request is estimated as 9 tokens; the answer is then charged as an estimated 2
    assert.equal((await e.call("/v1/chat/completions", k, chat("a"))).status, 200);
    const hits = e.node.hits; const r = await e.call("/v1/chat/completions", k, chat("a"));
    assert.deepEqual([r.status, r.json.error.code, r.retry, e.node.hits], [429, "quota_exceeded", "3600", hits]);
    const big = await e.key(100);
    for (const p of ["/v1/chat/completions", "/api/chat", "/v1/completions", "/api/generate"]) {
      const b = { model: "m", stream: false, ...(p.endsWith("chat") || p.includes("chat/") ? { messages: [{ role: "user", content: "a" }] } : { prompt: "a" }),
        ...(p.startsWith("/v1") ? { max_tokens: 100 } : { options: { num_predict: 100 } }) };
      assert.equal((await e.call(p, big, b)).status, 429, `${p}: the output limit counts too`);
    }
    assert.equal(e.node.hits, hits);
    assert.equal((await e.call("/v1/chat/completions", big, chat("a", { max_tokens: 50 }))).status, 200);
    assert.equal((await e.call("/v1/chat/completions", ADMIN, chat("a", { max_tokens: 4096 }))).status, 200, "an admin key has no cap");
  } finally { await e.close(); }
});

test("embeddings: the node's count is limited to what the inputs can hold", async () => {
  const e = await rig();
  try {
    for (const [v, want] of [[7, 7], [1e8, 2 * 8 + 5], [-1e6, 2], [0, 2], ["9", 2]] as const) { // 5 bytes, estimated as 1 + 1
      e.node.counts = { prompt_eval_count: v }; const k = await e.key(null);
      assert.equal((await e.call("/v1/embeddings", k, { model: "m", input: ["abcd", "e"] })).status, 200);
      assert.equal((await e.call("/v1/usage", k)).json.prompt_tokens, want, `node reported ${v}`);
    }
  } finally { await e.close(); }
});
