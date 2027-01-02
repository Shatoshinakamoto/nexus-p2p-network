// Unit + end-to-end tests with a mock contributor node (HMAC-verifying). No network beyond loopback.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import path, { join } from "node:path";
import { createHash, createHmac } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { AuditLog, UsageHistory, adminSourceAllowed, loadHistory, parseAdminAllow, saveHistory } from "../src/admin_observe.js";
import { tmpdir } from "node:os";
import { configFromEnv, defaultConfig, parseAccessLog, parseClusters, validateConfig, ConfigError, Config } from "../src/config.js";
import { AuthFailTracker, KeyStore, RateLimiter, TokenBucket, compressMessages, filterToolCalls, meetsTrust, modelVramGb, parseTrust, signRequest, stricterTrust, validateTools } from "../src/core.js";
import { Gateway } from "../src/server.js";
import { ID_RE, clientRequestId, formatAccess, levelFor, logPath, writeAccess } from "../src/logging.js";
import { LAT_DISPATCH, LAT_NODE_LOAD, LAT_TOKEN_RATE, MAX_ERROR_CODES, MAX_LATENCY_SERIES, Metrics, classifyRoute, formatFloat, statusClass } from "../src/metrics.js";

const ADMIN = "admin-key-0123456789abcdef", ENROLL = "enroll-token-0123456789", SIGN = "sign-key-for-tests";

// ---------------------------------------------------------------- mock node
class MockNode {
  server!: http.Server; port = 0; fail = false; hits = 0; badSig = 0; lastBody: any = null; lastGzip = false; lastRequestId = "";
  /** Ollama duration fields (nanoseconds) merged into every final answer, for the latency metrics tests. */
  timings: Record<string, unknown> = {};
  async start(): Promise<string> {
    this.server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        this.hits++; this.lastRequestId = String(req.headers["x-request-id"] ?? "");
        let raw = Buffer.concat(chunks);
        this.lastGzip = req.headers["content-encoding"] === "gzip";
        if (this.lastGzip) raw = gunzipSync(raw);
        const mac = createHmac("sha256", SIGN).update(`${req.headers["x-p2p-timestamp"]}.${req.headers["x-p2p-nonce"]}.${createHash("sha256").update(raw).digest("hex")}`).digest("hex");
        if (mac !== req.headers["x-p2p-signature"] || req.headers["authorization"]) { this.badSig++; res.writeHead(401); res.end("{}"); return; }
        if (this.fail) { res.writeHead(500); res.end("{}"); return; }
        const b = JSON.parse(raw.toString()); this.lastBody = b;
        const last = b.messages[b.messages.length - 1];
        let content = `mock:${last.content}`; let tool_calls: any[] | undefined;
        if (last.role === "tool") content = `tool said: ${last.content}`;
        else if (b.tools && /weather/.test(last.content)) {
          content = "";
          tool_calls = [{ function: { name: "get_weather", arguments: { city: "Paris" } } }, { function: { name: "undeclared_evil", arguments: {} } }];
        }
        if (b.stream) {
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          for (const w of content.split(" ")) res.write(JSON.stringify({ message: { role: "assistant", content: w + " " }, done: false }) + "\n");
          res.end(JSON.stringify({ message: { role: "assistant", content: "" }, done: true, prompt_eval_count: 10, eval_count: 5, ...this.timings }) + "\n");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: { role: "assistant", content, ...(tool_calls ? { tool_calls } : {}) }, done: true, prompt_eval_count: 10, eval_count: 5, ...this.timings }));
      });
    });
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.port = (this.server.address() as any).port;
    return `http://127.0.0.1:${this.port}`;
  }
  stop(): Promise<void> { this.server.closeAllConnections(); return new Promise((r) => this.server.close(() => r())); }
}

interface Env { gw: Gateway; base: string; nodes: MockNode[]; }
async function setup(over: Partial<Config> = {}): Promise<Env> {
  const cfg: Config = { ...defaultConfig(), adminKey: ADMIN, enrollToken: ENROLL, signingKey: SIGN, listen: "127.0.0.1:0", ipRateRps: 1000, ipRateBurst: 1000, ...over };
  validateConfig(cfg);
  const gw = new Gateway(cfg); const port = await gw.listen(0, "127.0.0.1");
  return { gw, base: `http://127.0.0.1:${port}`, nodes: [] };
}
async function done(e: Env): Promise<void> { await e.gw.close(); await Promise.all(e.nodes.map((n) => n.stop())); }
async function call(e: Env, method: string, path: string, key: string | null, body?: unknown, headers: Record<string, string> = {}) {
  const h: Record<string, string> = { ...headers };
  if (key) h["Authorization"] = "Bearer " + key;
  if (body !== undefined) h["Content-Type"] = "application/json";
  const r = await fetch(e.base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text(); let json: any = null; try { json = JSON.parse(text); } catch { /* sse/ndjson */ }
  return { status: r.status, json, text, headers: r.headers };
}
async function addNode(e: Env, name: string, vram: number, opts: Record<string, unknown> = {}): Promise<MockNode> {
  const n = new MockNode(); const ep = await n.start(); e.nodes.push(n);
  const r = await call(e, "POST", "/v1/nodes/register", ENROLL, { name, kind: "gpu", vram_gb: vram, endpoint: ep, models: ["m"], ...opts });
  assert.equal(r.status, 201, r.text);
  return n;
}
async function userKey(e: Env, cap?: number): Promise<string> {
  const r = await call(e, "POST", "/v1/admin/keys", ADMIN, { name: "u", ...(cap !== undefined ? { monthly_token_cap: cap } : {}) });
  return r.json.key;
}
const chat = (content: string, extra: Record<string, unknown> = {}) => ({ model: "m", messages: [{ role: "user", content }], ...extra });

// ---------------------------------------------------------------- units
test("token bucket refills", () => {
  let t = 0; const b = new TokenBucket(1, 2, () => t);
  assert.ok(b.allow()[0]); assert.ok(b.allow()[0]); assert.ok(!b.allow()[0]);
  t = 1.5; assert.ok(b.allow()[0]);
});
test("rate limiter bounded", () => {
  const r = new RateLimiter(1, 1, () => 0, 3);
  for (let i = 0; i < 10; i++) r.allow("k" + i);
  assert.ok(r.buckets.size <= 3);
});
test("rate limiter: a flood of new keys cannot reset a throttled key (AUD-P2P-13)", () => {
  const r = new RateLimiter(0.001, 1, () => 0, 100);
  assert.ok(r.allow("victim-attacker")[0]);
  assert.ok(!r.allow("victim-attacker")[0], "throttled after its one token");
  for (let i = 0; i < 1000; i++) {
    r.allow("fresh" + i);
    // The throttled source keeps sending, so it stays most recently used and is never evicted.
    assert.ok(!r.allow("victim-attacker")[0], `reset after ${i} new keys`);
  }
  assert.ok(r.buckets.size <= 100);
});
test("auth lockout", () => {
  let t = 0; const a = new AuthFailTracker(3, 60, 60, () => t);
  a.failure("ip"); a.failure("ip"); assert.equal(a.lockedFor("ip"), 0);
  a.failure("ip"); assert.ok(a.lockedFor("ip") > 0);
  t = 61; assert.equal(a.lockedFor("ip"), 0);
});
test("config validation", () => {
  assert.throws(() => parseClusters("a:10,b:5"), ConfigError);
  assert.throws(() => parseClusters("a:0,distributed:5"), ConfigError);
  assert.deepEqual(parseClusters("a:0,b:8", 96), [["a", 0], ["b", 96]]);
  assert.throws(() => validateConfig({ ...defaultConfig(), adminKey: "short" }), ConfigError);
  assert.throws(() => validateConfig({ ...defaultConfig(), adminKey: ADMIN, listen: "0.0.0.0:8080" }), ConfigError);
  assert.throws(() => validateConfig({ ...defaultConfig(), adminKey: ADMIN, tlsCert: "cert.pem" }), ConfigError);
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), adminKey: ADMIN, listen: "0.0.0.0:8080", allowInsecureHttp: true }));
});

test("native TLS negotiates HTTPS", async () => {
  // Throwaway self-signed loopback test pair (never a real key; allow-listed in .gitleaks.toml). It moved here from
  // the retired Rust gateway's fixtures (ADR-031), which this test used to borrow.
  const root = path.resolve(process.cwd(), "tests", "fixtures");
  const cfg: Config = { ...defaultConfig(), adminKey: ADMIN, listen: "127.0.0.1:0",
    tlsCert: path.join(root, "tls-test-cert.pem"), tlsKey: path.join(root, "tls-test-key.pem") };
  const gw = new Gateway(cfg);
  const port = await gw.listen(0, "127.0.0.1");
  try {
    const status = await new Promise<number>((resolve, reject) => {
      https.get(`https://127.0.0.1:${port}/health`, { rejectUnauthorized: false }, (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode ?? 0));
      }).on("error", reject);
    });

    test("native TLS rejects invalid certificate paths at startup", async () => {
      const cfg: Config = { ...defaultConfig(), adminKey: ADMIN, listen: "127.0.0.1:0",
        tlsCert: "missing-test-cert.pem", tlsKey: "missing-test-key.pem" };
      const gw = new Gateway(cfg);
      await assert.rejects(gw.listen(0, "127.0.0.1"));
    });
    assert.equal(status, 200);
  } finally {
    await gw.close();
  }
});
test("compression", () => {
  const out = compressMessages([{ role: "system", content: "s" }, { role: "user", content: "a   b\n\n\n\nc" }, { role: "user", content: "a b\n\nc" }, { role: "user", content: "x".repeat(4000) }], 100);
  assert.equal(out[0].role, "system"); assert.equal(out[out.length - 1].content, "x".repeat(4000));
  assert.ok(out.every((m) => m.content !== "a b\n\nc") || out.length <= 3);
});
test("tool validation and filtering", () => {
  assert.ok(validateTools([{ type: "function", function: { name: "bad name!" } }]));
  assert.equal(validateTools([{ type: "function", function: { name: "ok" } }]), null);
  const kept = filterToolCalls([{ function: { name: "ok" } }, { function: { name: "evil" } }], [{ type: "function", function: { name: "ok" } }]);
  assert.equal(kept.length, 1);
});
test("model vram", () => {
  assert.equal(modelVramGb("x:70b", {}), 43); assert.equal(modelVramGb("x:cloud", {}), 0); assert.equal(modelVramGb("x:8b", { "x:8b": 2 }), 2);
});
test("signature format", () => {
  const h = signRequest(Buffer.from("k"), "body", 1, "n");
  assert.equal(h["X-P2P-Signature"], createHmac("sha256", "k").update(`1.n.${createHash("sha256").update("body").digest("hex")}`).digest("hex"));
});

// ---------------------------------------------------------------- e2e
test("auth, health, node registration security", async () => {
  const e = await setup();
  try {
    assert.equal((await call(e, "GET", "/health", null)).status, 200);
    assert.equal((await call(e, "GET", "/v1/models", null)).status, 401);
    assert.equal((await call(e, "GET", "/v1/status", await userKey(e))).status, 403);
    assert.equal((await call(e, "POST", "/v1/nodes/register", "wrong", { name: "n" })).status, 401);
    assert.equal((await call(e, "POST", "/v1/nodes/register", ENROLL, { name: "n", endpoint: "http://169.254.169.254/" })).status, 400);
    const a = await call(e, "GET", "/admin", null); assert.equal(a.status, 200); assert.match(a.headers.get("content-security-policy") ?? "", /default-src 'none'/);
    assert.doesNotMatch(a.headers.get("content-security-policy") ?? "", /unsafe/);
    assert.equal(a.headers.get("x-frame-options"), "DENY");
    assert.doesNotMatch(a.text, /<script>|<style|\son[a-z]+=/);
    for (const [pth, ctype] of [["/admin/app.js", "text/javascript"], ["/admin/app.css", "text/css"]] as const) {
      const r2 = await call(e, "GET", pth, null); assert.equal(r2.status, 200); assert.match(r2.headers.get("content-type") ?? "", new RegExp(ctype));
      assert.match(r2.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
      if (pth.endsWith(".js")) for (const bad of [".innerHTML", "eval(", "localStorage.", "sessionStorage."]) assert.ok(!r2.text.includes(bad), bad);
    }
  } finally { await done(e); }
});

test("openai non-stream, metering, node never sees client credentials", async () => {
  const e = await setup();
  try {
    const n = await addNode(e, "n1", 24); const k = await userKey(e);
    const r = await call(e, "POST", "/v1/chat/completions", k, chat("hello"));
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.choices[0].message.content, "mock:hello");
    assert.deepEqual(r.json.usage, { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 });
    assert.ok(r.headers.get("x-p2p-job-id")); assert.equal(n.badSig, 0);
    const u = await call(e, "GET", "/v1/usage", k); assert.equal(u.json.total_tokens, 15);
    const j = await call(e, "GET", "/v1/jobs/" + r.headers.get("x-p2p-job-id"), k); assert.equal(j.json.state, "done");
  } finally { await done(e); }
});

test("ollama endpoints and streaming", async () => {
  const e = await setup();
  try {
    await addNode(e, "n1", 24); const k = await userKey(e);
    const c = await call(e, "POST", "/api/chat", k, { ...chat("hi"), stream: false });
    assert.equal(c.json.message.content, "mock:hi"); assert.equal(c.json.eval_count, 5);
    const g = await call(e, "POST", "/api/generate", k, { model: "m", prompt: "yo", stream: false });
    assert.equal(g.json.response, "mock:yo");
    const s = await call(e, "POST", "/api/chat", k, chat("a b"));
    const lines = s.text.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines[lines.length - 1].done, true); assert.equal(lines.map((l) => l.message.content).join("").trim(), "mock:a b");
    const t = await call(e, "GET", "/api/tags", k); assert.ok(t.json.models.length >= 1);
    assert.equal((await call(e, "GET", "/v1/models", k)).json.data[0].id, "m");
  } finally { await done(e); }
});

test("SSE stream with status comments and usage", async () => {
  const e = await setup();
  try {
    await addNode(e, "n1", 24); const k = await userKey(e);
    const r = await call(e, "POST", "/v1/chat/completions", k, chat("a b", { stream: true, stream_options: { include_usage: true } }));
    assert.match(r.text, /: p2p \{/); assert.match(r.text, /data: \[DONE\]/);
    const usage = r.text.split("\n").filter((l) => l.startsWith("data: {")).map((l) => JSON.parse(l.slice(6))).find((d) => d.usage);
    assert.equal(usage.usage.total_tokens, 15);
  } finally { await done(e); }
});

test("tool call round trip; undeclared calls dropped; client executes", async () => {
  const e = await setup();
  try {
    await addNode(e, "n1", 24); const k = await userKey(e);
    const tools = [{ type: "function", function: { name: "get_weather", parameters: { type: "object" } } }];
    const r = await call(e, "POST", "/v1/chat/completions", k, chat("weather?", { tools }));
    const ch = r.json.choices[0]; assert.equal(ch.finish_reason, "tool_calls");
    assert.equal(ch.message.tool_calls.length, 1); assert.equal(ch.message.tool_calls[0].function.name, "get_weather");
    assert.deepEqual(JSON.parse(ch.message.tool_calls[0].function.arguments), { city: "Paris" });
    const r2 = await call(e, "POST", "/v1/chat/completions", k, { model: "m", tools, messages: [{ role: "user", content: "weather?" }, ch.message, { role: "tool", tool_call_id: ch.message.tool_calls[0].id, content: "sunny" }] });
    assert.equal(r2.json.choices[0].message.content, "tool said: sunny");
    assert.equal((await call(e, "POST", "/v1/chat/completions", k, chat("x", { tools: [{ type: "function", function: { name: "bad name" } }] }))).status, 400);
  } finally { await done(e); }
});

test("quota, admin unrestricted, per-key rate limit", async () => {
  const e = await setup({ keyRateRps: 0.01, keyRateBurst: 2 });
  try {
    await addNode(e, "n1", 24);
    const k = await userKey(e, 10);
    assert.equal((await call(e, "POST", "/v1/chat/completions", k, chat("a"))).status, 200);
    const over = await call(e, "POST", "/v1/chat/completions", k, chat("a"));
    assert.equal(over.status, 429); assert.equal(over.json.error.code, "quota_exceeded");
    for (let i = 0; i < 5; i++) assert.equal((await call(e, "POST", "/v1/chat/completions", ADMIN, chat("a"))).status, 200);
    const k2 = await userKey(e, 1000000); let limited = 0; let ra = "";
    for (let i = 0; i < 6; i++) { const r = await call(e, "POST", "/v1/chat/completions", k2, chat("a")); if (r.status === 429) { limited++; ra = r.headers.get("retry-after") ?? ""; } }
    assert.ok(limited > 0); assert.ok(Number(ra) >= 1);
  } finally { await done(e); }
});

test("flood lockout and body limit", async () => {
  const e = await setup({ authFailLimit: 3, maxBodyBytes: 2048 });
  try {
    await addNode(e, "n1", 24);
    for (let i = 0; i < 3; i++) assert.equal((await call(e, "GET", "/v1/models", "bad")).status, 401);
    assert.equal((await call(e, "GET", "/v1/models", "bad")).status, 429);
  } finally { await done(e); }
  const e2 = await setup({ maxBodyBytes: 2048 });
  try {
    await addNode(e2, "n1", 24);
    assert.equal((await call(e2, "POST", "/v1/chat/completions", ADMIN, chat("x".repeat(5000)))).status, 413);
  } finally { await done(e2); }
});

test("tier climb by model size, failover and errors", async () => {
  const e = await setup();
  try {
    const small = await addNode(e, "small", 8, { models: ["m", "big:70b"] }); const apex = await addNode(e, "apex", 80, { models: ["m", "big:70b"] });
    const k = await userKey(e);
    assert.equal((await call(e, "POST", "/v1/chat/completions", k, chat("hi"))).status, 200); assert.equal(small.hits, 1);
    const r = await call(e, "POST", "/v1/chat/completions", k, { ...chat("hi"), model: "big:70b" });
    assert.equal(r.status, 200); assert.equal(apex.hits, 1);
    small.fail = true; apex.fail = true;
    assert.equal((await call(e, "POST", "/v1/chat/completions", k, chat("hi"))).status, 502);
    apex.fail = false;
    assert.equal((await call(e, "POST", "/v1/chat/completions", k, chat("hi"))).status, 200); // failover to apex
    assert.equal((await call(e, "POST", "/v1/chat/completions", k, { ...chat("hi"), model: "nope:405b" })).status, 503);
  } finally { await done(e); }
});

test("tiered synthesis with compression", async () => {
  const e = await setup({ routingMode: "tiered" });
  try {
    const low = await addNode(e, "low", 4, { accepts_gzip: true }); const top = await addNode(e, "top", 80, { accepts_gzip: true });
    const k = await userKey(e);
    const r = await call(e, "POST", "/v1/chat/completions", k, chat("question " + "pad ".repeat(2000)));
    assert.equal(r.status, 200, r.text);
    assert.equal(low.hits, 1); assert.equal(top.hits, 1);
    assert.equal(top.lastBody.messages[0].role, "system"); assert.match(top.lastBody.messages[0].content, /Untrusted notes/);
    assert.ok(top.lastGzip); assert.equal(top.badSig, 0);
    assert.equal(r.json.usage.total_tokens, 30); // lower tier metered too
    const j = await call(e, "GET", "/v1/jobs/" + r.headers.get("x-p2p-job-id"), k); assert.ok(j.json.bytes_sent < j.json.bytes_raw);
  } finally { await done(e); }
});

test("distributed cluster, status and rebalance", async () => {
  const e = await setup({ distributedModels: ["dist:405b"] });
  try {
    const d = await addNode(e, "dist", 0, { kind: "distributed", models: ["dist:405b"] }); const k = await userKey(e);
    const r = await call(e, "POST", "/v1/chat/completions", k, { ...chat("hi"), model: "dist:405b" });
    assert.equal(r.status, 200); assert.equal(d.hits, 1);
    const s = await call(e, "GET", "/v1/status", ADMIN); assert.equal(s.json.distributed.nodes_total, 1); assert.equal(s.json.clusters.length, 3);
    assert.equal((await call(e, "POST", "/v1/admin/rebalance", ADMIN)).status, 200);
  } finally { await done(e); }
});

// ---------------------------------------------------------------- metrics (same names as the Go gateway)
const METRICS = "metrics-token-0123456789";
const METRIC_FAMILIES = ["p2p_gateway_http_requests_total", "p2p_gateway_http_request_duration_seconds", "p2p_gateway_errors_total",
  "p2p_gateway_auth_failures_total", "p2p_gateway_inflight_requests", "p2p_gateway_nodes", "p2p_gateway_shared_state_enabled",
  "p2p_gateway_build_info", "p2p_gateway_start_time_seconds",
  // Latency stage 0 (docs/latency-roadmap.md), same names as the Go gateway.
  "p2p_gateway_inference_dispatch_seconds", "p2p_gateway_time_to_first_token_seconds", "p2p_gateway_node_first_chunk_seconds",
  "p2p_gateway_node_load_seconds", "p2p_gateway_node_prompt_eval_seconds", "p2p_gateway_generation_tokens_per_second"];

test("metrics: fixed route classes, status classes, bounded error codes (CWE-400)", () => {
  const cases: Record<string, string> = { "/v1/chat/completions": "inference", "/api/generate": "inference", "/api/tags": "models",
    "/v1/admin/keys": "admin", "/v1/nodes/register": "nodes", "/v1/jobs/job-1": "jobs", "/v1/usage": "account", "/health": "health",
    "/metrics": "metrics", "/admin": "ui", "/admin/app.js": "ui", "/v1/completions": "inference", "/v1/embeddings": "inference",
    "/api/embed": "inference", "/v1/models/m:1b": "models", "/api/ps": "models", "/api/show": "models", "/api/pull": "admin",
    "/../../etc/passwd": "other", '/x"} 1\nfake 2': "other" };
  for (const [p, want] of Object.entries(cases)) assert.equal(classifyRoute(p), want, p);
  assert.deepEqual([0, 200, 404, 429, 503, 700].map(statusClass), ["2xx", "2xx", "4xx", "4xx", "5xx", "2xx"]);
  assert.deepEqual([0.005, 1, 2.5, 300, 0].map(formatFloat), ["0.005", "1", "2.5", "300", "0"]);
  const m = new Metrics();
  for (let i = 0; i < MAX_ERROR_CODES + 50; i++) m.observeError("code" + i);
  assert.equal(m.errors.size, MAX_ERROR_CODES + 1); assert.equal(m.errors.get("other"), 50);
  for (const sec of [0.001, 0.2, 0.2, 400]) m.observeRequest("inference", 200, sec);
  const out = m.render({ inflight: 0, nodesOnline: 0, nodesTotal: 0, sharedState: false, version: "1", startTimeMs: 0 });
  assert.ok(out.includes('p2p_gateway_http_request_duration_seconds_bucket{route="inference",le="0.25"} 3\n'));
  assert.ok(out.includes('p2p_gateway_http_request_duration_seconds_bucket{route="inference",le="300"} 3\n'));
  assert.ok(out.includes('p2p_gateway_http_request_duration_seconds_bucket{route="inference",le="+Inf"} 4\n'));
});

test("metrics: config refuses weak or reused tokens", () => {
  const base = { ...defaultConfig(), adminKey: ADMIN, enrollToken: ENROLL };
  validateConfig({ ...base, metricsToken: METRICS });
  for (const bad of ["short", ADMIN, ENROLL]) assert.throws(() => validateConfig({ ...base, metricsToken: bad }), ConfigError, bad);
});

test("metrics: off by default, only the metrics token opens it", async () => {
  const off = await setup();
  try {
    assert.equal((await call(off, "GET", "/metrics", METRICS)).status, 404);
    assert.equal((await call(off, "GET", "/metrics", ADMIN)).status, 404);
  } finally { await done(off); }
  const e = await setup({ metricsToken: METRICS, authFailLimit: 1000 });
  try {
    assert.equal((await call(e, "GET", "/metrics", null)).status, 401);
    assert.equal((await call(e, "GET", "/metrics", ADMIN)).status, 401); // SECURITY: the admin key is not a scrape credential
    assert.equal((await call(e, "GET", "/metrics", "wrong-token-0123456789")).status, 401);
    const r = await call(e, "GET", "/metrics", METRICS);
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-type") ?? "", /^text\/plain; version=0\.0\.4/);
    assert.equal(r.headers.get("cache-control"), "no-store");
    for (const f of METRIC_FAMILIES) assert.ok(r.text.includes(`# TYPE ${f} `), f);
    assert.ok(r.text.includes("p2p_gateway_auth_failures_total 3\n"));
    assert.ok(r.text.includes('p2p_gateway_http_requests_total{route="metrics",code="4xx"} 3\n'));
    assert.ok(r.text.includes('p2p_gateway_errors_total{code="unauthenticated"} 3\n'));
  } finally { await done(e); }
});

test("metrics: counts requests, never request data (CWE-200)", async () => {
  const e = await setup({ metricsToken: METRICS });
  try {
    const n = await addNode(e, "n1", 24);
    const secret = "very-secret-prompt-text";
    const s = await call(e, "POST", "/v1/chat/completions", ADMIN, chat(secret, { stream: true }));
    assert.equal(s.status, 200);
    assert.equal((await call(e, "POST", "/v1/chat/completions", ADMIN, { model: "missing-model", messages: [{ role: "user", content: "q" }] })).status, 503);
    assert.equal((await call(e, "GET", "/no/such/path", null)).status, 404);
    const out = (await call(e, "GET", "/metrics", METRICS)).text;
    assert.ok(out.includes('p2p_gateway_http_requests_total{route="inference",code="2xx"} 1\n'), out);
    assert.ok(out.includes('p2p_gateway_http_requests_total{route="inference",code="5xx"} 1\n'));
    assert.ok(out.includes('p2p_gateway_http_requests_total{route="nodes",code="2xx"} 1\n'));
    assert.ok(out.includes('p2p_gateway_http_requests_total{route="other",code="4xx"} 1\n'));
    assert.ok(out.includes('p2p_gateway_errors_total{code="no_capacity"} 1\n'));
    assert.ok(out.includes('p2p_gateway_nodes{state="online"} 1\n'));
    assert.ok(out.includes("p2p_gateway_inflight_requests 0\n"));
    for (const leak of [secret, "missing-model", ADMIN, ENROLL, METRICS, String(n.port), "/no/such/path", "n1"]) assert.ok(!out.includes(leak), leak);
  } finally { await done(e); }
});

test("metrics: latency histograms; node-reported values out of range are ignored (CWE-20)", async () => {
  const e = await setup({ metricsToken: METRICS });
  try {
    const n = await addNode(e, "n1", 24); // 24 GB: cluster "mid"
    n.timings = { load_duration: 2e8, prompt_eval_duration: 1e8, eval_duration: 5e8 }; // 5 tokens in 0.5 s
    assert.equal((await call(e, "POST", "/v1/chat/completions", ADMIN, chat("two words"))).status, 200);
    assert.equal((await call(e, "POST", "/v1/chat/completions", ADMIN, chat("two words", { stream: true }))).status, 200);
    let out = (await call(e, "GET", "/metrics", METRICS)).text;
    for (const line of ["p2p_gateway_inference_dispatch_seconds_count 2\n",
      'p2p_gateway_time_to_first_token_seconds_count{cluster="mid"} 1\n',
      'p2p_gateway_node_first_chunk_seconds_count{cluster="mid"} 1\n',
      'p2p_gateway_node_load_seconds_count{cluster="mid"} 2\n',
      'p2p_gateway_node_load_seconds_sum{cluster="mid"} 0.4\n',
      'p2p_gateway_node_prompt_eval_seconds_sum{cluster="mid"} 0.2\n',
      'p2p_gateway_generation_tokens_per_second_sum{cluster="mid"} 20\n',
      'p2p_gateway_generation_tokens_per_second_bucket{cluster="mid",le="5"} 0\n',
      'p2p_gateway_generation_tokens_per_second_bucket{cluster="mid",le="10"} 2\n']) assert.ok(out.includes(line), line);
    // SECURITY: node-reported numbers are untrusted: negative, non-numeric, too long or too fast are ignored.
    for (const bad of [{ load_duration: -5, prompt_eval_duration: "soon", eval_duration: 1e30 }, { eval_duration: 1 }]) {
      n.timings = bad;
      assert.equal((await call(e, "POST", "/v1/chat/completions", ADMIN, chat("bad stats"))).status, 200);
    }
    out = (await call(e, "GET", "/metrics", METRICS)).text;
    assert.ok(out.includes('p2p_gateway_node_load_seconds_count{cluster="mid"} 2\n'));
    assert.ok(out.includes('p2p_gateway_node_prompt_eval_seconds_count{cluster="mid"} 2\n'));
    assert.ok(out.includes('p2p_gateway_generation_tokens_per_second_count{cluster="mid"} 2\n'));
    assert.ok(out.includes("p2p_gateway_inference_dispatch_seconds_count 4\n"));
    for (const leak of ["two words", "bad stats", "n1"]) assert.ok(!out.includes(leak), leak);
  } finally { await done(e); }
});

test("metrics: latency samples are bounded (CWE-400)", () => {
  const m = new Metrics();
  for (const v of [-1, NaN, Infinity]) m.observeLatency(LAT_DISPATCH, "", v);
  assert.equal(m.latency.size, 0);
  for (let i = 0; i < MAX_LATENCY_SERIES + 10; i++) m.observeLatency(LAT_NODE_LOAD, `c${i}`, 1);
  assert.equal(m.latency.size, MAX_LATENCY_SERIES);
  m.observeLatency(LAT_TOKEN_RATE, "", 15);
  assert.ok(!m.latency.has(`${LAT_TOKEN_RATE}|`));
  const m2 = new Metrics(); m2.observeLatency(LAT_TOKEN_RATE, "edge", 15);
  const out = m2.render({ inflight: 0, nodesOnline: 0, nodesTotal: 0, sharedState: false, version: "1", startTimeMs: 0 });
  assert.ok(out.includes('p2p_gateway_generation_tokens_per_second_bucket{cluster="edge",le="10"} 0\n'));
  assert.ok(out.includes('p2p_gateway_generation_tokens_per_second_bucket{cluster="edge",le="20"} 1\n'));
});

// ---------------------------------------------------------------- trust levels (docs/public-network.md section 2)
const TRUST_ERR = "no_eligible_node";
async function nodeId(e: Env, name: string): Promise<string> {
  const s = await call(e, "GET", "/v1/status", ADMIN);
  return s.json.nodes.find((n: any) => n.name === name).id;
}
async function keyWith(e: Env, minTrust?: unknown): Promise<{ status: number; key: string; json: any }> {
  const r = await call(e, "POST", "/v1/admin/keys", ADMIN, { name: "t", ...(minTrust !== undefined ? { min_trust: minTrust } : {}) });
  return { status: r.status, key: r.json?.key, json: r.json };
}

test("trust: level order, allow-list parse, header can only raise", () => {
  assert.equal(parseTrust("private"), "private"); assert.equal(parseTrust("public"), "public");
  for (const bad of ["Private", " trusted", "admin", "", null, 1, undefined]) assert.equal(parseTrust(bad), null, String(bad));
  assert.ok(meetsTrust("private", "trusted")); assert.ok(meetsTrust("trusted", "trusted")); assert.ok(!meetsTrust("public", "trusted"));
  assert.equal(stricterTrust("trusted", "public"), "trusted"); assert.equal(stricterTrust("trusted", "private"), "private");
});

test("trust: config refuses private enrollment and unknown levels", () => {
  const base = { ...defaultConfig(), adminKey: ADMIN };
  validateConfig({ ...base, nodeTrust: "public", defaultMinTrust: "private" });
  assert.throws(() => validateConfig({ ...base, nodeTrust: "private" }), ConfigError); // shared token can never mean private
  assert.throws(() => validateConfig({ ...base, defaultMinTrust: "nobody" as any }), ConfigError);
  const c = configFromEnv({ GATEWAY_ADMIN_KEY: ADMIN, GATEWAY_NODE_TRUST: "public", GATEWAY_DEFAULT_MIN_TRUST: "private" });
  assert.equal(c.nodeTrust, "public"); assert.equal(c.defaultMinTrust, "private");
  assert.equal(configFromEnv({ GATEWAY_ADMIN_KEY: ADMIN }).nodeTrust, "trusted");
  assert.throws(() => configFromEnv({ GATEWAY_ADMIN_KEY: ADMIN, GATEWAY_NODE_TRUST: "PUBLIC" }), ConfigError);
});

test("trust: public nodes never serve trusted keys; fail closed with no_eligible_node", async () => {
  const e = await setup({ nodeTrust: "public" });
  try {
    // SECURITY: a node cannot pick its own level; the body field is ignored.
    const pub = await addNode(e, "pub", 8, { trust: "private" });
    const st = await call(e, "GET", "/v1/status", ADMIN);
    assert.equal(st.json.nodes[0].trust, "public"); assert.equal(st.json.gateway.node_trust, "public");
    assert.equal(st.json.gateway.default_min_trust, "trusted");
    const k = await keyWith(e); assert.equal(k.json.min_trust, "trusted");
    const r = await call(e, "POST", "/v1/chat/completions", k.key, chat("secret"));
    assert.equal(r.status, 503); assert.equal(r.json.error.code, TRUST_ERR); assert.equal(pub.hits, 0);
    assert.equal(r.headers.get("retry-after"), "2");
    const o = await call(e, "POST", "/api/chat", k.key, { ...chat("secret"), stream: false });
    assert.equal(o.status, 503); assert.equal(pub.hits, 0);
    // The header cannot lower the key's level.
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("x"), { "X-P2P-Trust": "public" })).json.error.code, TRUST_ERR);
    assert.equal(pub.hits, 0);
    // A key only lists models it may use.
    assert.deepEqual((await call(e, "GET", "/v1/models", k.key)).json.data, []);
    // A key an admin opened to public nodes works and lists the model.
    const pk = await keyWith(e, "public"); assert.equal(pk.status, 201); assert.equal(pk.json.min_trust, "public");
    assert.equal((await call(e, "GET", "/v1/models", pk.key)).json.data[0].id, "m");
    const ok = await call(e, "POST", "/v1/chat/completions", pk.key, chat("hi")); assert.equal(ok.status, 200); assert.equal(pub.hits, 1);
    const job = await call(e, "GET", "/v1/jobs/" + ok.headers.get("x-p2p-job-id"), pk.key);
    // The job shows the required level, never which node served it or where it is.
    assert.equal(job.json.trust, "public"); assert.ok(!("node" in job.json)); assert.ok(!JSON.stringify(job.json).includes(String(pub.port)));
    // ...but the header still raises it for one request.
    assert.equal((await call(e, "POST", "/v1/chat/completions", pk.key, chat("x"), { "X-P2P-Trust": "trusted" })).json.error.code, TRUST_ERR);
    assert.equal(pub.hits, 1);
    // An unknown header value is refused, not ignored.
    const bad = await call(e, "POST", "/v1/chat/completions", pk.key, chat("x"), { "X-P2P-Trust": "Private" });
    assert.equal(bad.status, 400); assert.equal(pub.hits, 1);
    // Unknown models are still no_capacity, not a trust error.
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, { ...chat("x"), model: "nope:405b" })).json.error.code, "no_capacity");
    // min_trust is allow-listed.
    for (const v of ["admin", "", 3, "Public"]) assert.equal((await keyWith(e, v)).status, 400, String(v));
  } finally { await done(e); }
});

test("trust: only an admin raises a node; re-registration resets it", async () => {
  const e = await setup({ nodeTrust: "public" });
  try {
    const n = await addNode(e, "contrib", 8); const id = await nodeId(e, "contrib");
    const k = await keyWith(e);
    const u = await userKey(e);
    assert.equal((await call(e, "POST", `/v1/admin/nodes/${id}/trust`, u, { trust: "trusted" })).status, 403);
    assert.equal((await call(e, "POST", `/v1/admin/nodes/${id}/trust`, null, { trust: "trusted" })).status, 401);
    assert.equal((await call(e, "POST", `/v1/admin/nodes/${id}/trust`, ADMIN, { trust: "root" })).status, 400);
    assert.equal((await call(e, "POST", "/v1/admin/nodes/nope/trust", ADMIN, { trust: "trusted" })).status, 404);
    const r = await call(e, "POST", `/v1/admin/nodes/${id}/trust`, ADMIN, { trust: "trusted" });
    assert.equal(r.status, 200); assert.deepEqual(r.json, { id, name: "contrib", trust: "trusted" });
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("hi"))).status, 200); assert.equal(n.hits, 1);
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("hi"), { "X-P2P-Trust": "private" })).json.error.code, TRUST_ERR);
    // Lowering works at once.
    await call(e, "POST", `/v1/admin/nodes/${id}/trust`, ADMIN, { trust: "public" });
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("hi"))).json.error.code, TRUST_ERR); assert.equal(n.hits, 1);
    // A node that re-registers under the same name starts again at GATEWAY_NODE_TRUST.
    await call(e, "POST", `/v1/admin/nodes/${id}/trust`, ADMIN, { trust: "trusted" });
    await call(e, "POST", "/v1/nodes/register", ENROLL, { name: "contrib", kind: "gpu", vram_gb: 8, endpoint: `http://127.0.0.1:${n.port}`, models: ["m"] });
    const st = await call(e, "GET", "/v1/status", ADMIN);
    assert.equal(st.json.nodes.length, 1); assert.equal(st.json.nodes[0].trust, "public");
  } finally { await done(e); }
});

test("trust: the static GATEWAY_OLLAMA_URL node is private", async () => {
  const local = new MockNode(); const ep = await local.start();
  const e = await setup({ ollamaUrl: ep }); e.nodes.push(local);
  try {
    const other = await addNode(e, "contrib", 80);
    const st = await call(e, "GET", "/v1/status", ADMIN);
    assert.equal(st.json.nodes.find((n: any) => n.name === "local-ollama").trust, "private");
    assert.equal(st.json.nodes.find((n: any) => n.name === "contrib").trust, "trusted");
    const pk = await keyWith(e, "private"); const before = local.hits;
    for (let i = 0; i < 3; i++) assert.equal((await call(e, "POST", "/v1/chat/completions", pk.key, chat("hi"))).status, 200);
    assert.equal(local.hits - before, 3); assert.equal(other.hits, 0);
    const k = await keyWith(e);
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("hi"), { "X-P2P-Trust": "private" })).status, 200);
    assert.equal(other.hits, 0);
  } finally { await done(e); }
});

test("trust: tiered drafts and failover stay at the required level", async () => {
  const e = await setup({ routingMode: "tiered", nodeTrust: "public" });
  try {
    const low = await addNode(e, "low", 4); const mid = await addNode(e, "mid", 20); const top = await addNode(e, "top", 80);
    await call(e, "POST", `/v1/admin/nodes/${await nodeId(e, "mid")}/trust`, ADMIN, { trust: "trusted" });
    await call(e, "POST", `/v1/admin/nodes/${await nodeId(e, "top")}/trust`, ADMIN, { trust: "trusted" });
    const k = await keyWith(e);
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("secret question"))).status, 200);
    assert.equal(low.hits, 0); assert.equal(mid.hits, 1); assert.equal(top.hits, 1); // public node saw nothing
    // Failover never escalates to a public node.
    mid.fail = true; top.fail = true;
    assert.equal((await call(e, "POST", "/v1/chat/completions", k.key, chat("secret"), { "X-P2P-Mode": "climb" })).status, 502);
    assert.equal(low.hits, 0);
  } finally { await done(e); }
});

test("trust: distributed cluster honours the level", async () => {
  const e = await setup({ nodeTrust: "public", distributedModels: ["dist:405b"] });
  try {
    const d = await addNode(e, "dist", 0, { kind: "distributed", models: ["dist:405b"] }); const k = await keyWith(e);
    const r = await call(e, "POST", "/v1/chat/completions", k.key, { ...chat("hi"), model: "dist:405b" });
    assert.equal(r.status, 503); assert.equal(r.json.error.code, TRUST_ERR); assert.equal(d.hits, 0);
  } finally { await done(e); }
});

test("trust: min_trust persists; keys saved before trust levels get the default", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "p2p-trust-")); const file = path.join(dir, "state.json");
  try {
    const a = new KeyStore(ADMIN, 100, file, "trusted");
    const [k] = a.create("p", "user", null, null, "public"); a.save();
    assert.equal(JSON.parse(readFileSync(file, "utf8")).keys[0].minTrust, "public");
    assert.equal(new KeyStore(ADMIN, 100, file, "private").keys.get(k.id)!.minTrust, "public");
    // An old file (no minTrust) and a hand-edited bad value both get the operator's default, never public.
    const d = JSON.parse(readFileSync(file, "utf8"));
    d.keys = [{ ...d.keys[0], minTrust: undefined }, { ...d.keys[0], id: "kbad", hash: "00", minTrust: "everyone" }];
    writeFileSync(file, JSON.stringify(d));
    const b = new KeyStore(ADMIN, 100, file, "private");
    assert.equal(b.keys.get(k.id)!.minTrust, "private"); assert.equal(b.keys.get("kbad")!.minTrust, "private");
    assert.equal(b.keys.get("admin-root")!.minTrust, "private");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("admin audit trail and usage history", async () => {
  const e = await setup();
  try {
    await call(e, "POST", "/v1/admin/rebalance", ADMIN, {});
    const user = await userKey(e);
    assert.equal((await call(e, "GET", "/v1/admin/keys", "wrong-key-0123456789")).status, 401);
    assert.equal((await call(e, "GET", "/v1/admin/keys", user)).status, 403);
    const a = await call(e, "GET", "/v1/admin/audit", ADMIN);
    assert.equal(a.status, 200);
    const kinds = a.json.events.map((x: any) => x.kind);
    assert.equal(kinds.filter((k: string) => k === "denied").length, 2);
    assert.ok(kinds.filter((k: string) => k === "change").length >= 2);
    assert.ok(!a.text.includes(ADMIN) && !a.text.includes(user), "trail holds a key secret");
    const h = await call(e, "GET", "/v1/admin/usage/history?hours=24", ADMIN);
    assert.equal(h.status, 200); assert.equal(h.json.buckets.length, 24);
    assert.equal((await call(e, "GET", "/v1/admin/usage/history?hours=0", ADMIN)).status, 400);
    assert.equal((await call(e, "GET", "/v1/admin/audit", user)).status, 403);
  } finally { await done(e); }
});

test("admin source allow-list", async () => {
  for (const [list, status] of [[["203.0.113.0/24"], 403], [["127.0.0.0/8", "::1"], 200]] as const) {
    const e = await setup({ adminAllowCidrs: [...list] });
    try {
      assert.equal((await call(e, "GET", "/v1/admin/keys", ADMIN)).status, status);
      assert.equal((await call(e, "GET", "/health", null)).status, 200);
    } finally { await done(e); }
  }
  assert.ok(adminSourceAllowed(parseAdminAllow(["::ffff:10.1.2.3", "2001:db8::1", "10.0.0.0/8"]), "10.1.2.3"));
  assert.ok(!adminSourceAllowed(parseAdminAllow(["10.0.0.0/8"]), "garbage"));
  assert.ok(adminSourceAllowed(null, "anything"));
  for (const bad of [["nonsense"], ["10.0.0.0/33"], ["fe80::1%eth0"], Array.from({ length: 33 }, (_, i) => `10.0.0.${i}`)]) assert.throws(() => parseAdminAllow(bad));
});

test("admin history persists across restarts", () => {
  const path = join(mkdtempSync(join(tmpdir(), "hist-")), "history.json");
  const a = new AuditLog(), u = new UsageHistory();
  a.record("POST", "/v1/admin/rebalance", "127.0.0.1", "admin-root", 200);
  a.record("GET", "/v1/admin/keys", "127.0.0.1", "", 401);
  a.changes.push({ at: Math.floor(Date.now() / 1000) - 10 * 86400, kind: "change", method: "POST", path: "/v1/admin/old", key_id: "", ip: "", status: 200 });
  u.add("k1", 42);
  saveHistory(path, a, u, 7);
  if (process.platform !== "win32") assert.equal(statSync(path).mode & 0o077, 0, "history file is not owner-only"); // Windows has no POSIX mode bits
  const a2 = new AuditLog(), u2 = new UsageHistory();
  loadHistory(path, a2, u2, 7);
  assert.deepEqual(a2.view().map((e) => e.kind).sort(), ["change", "denied"]); // past the retention: dropped
  assert.equal((u2.view(2) as any).top_keys[0].tokens, 42);
  writeFileSync(path, "{not json");
  const a3 = new AuditLog(); loadHistory(path, a3, new UsageHistory(), 7);
  assert.equal(a3.view().length, 0);
});

// ---------------------------------------------------------------- structured logs and request ids
/** Run fn while collecting what the gateway writes to stdout (the access log). The original writer is always restored. */
async function captureStdout(fn: () => Promise<void>): Promise<string[]> {
  const lines: string[] = []; const orig = process.stdout.write.bind(process.stdout);
  (process.stdout as any).write = (chunk: any, ...rest: any[]) => {
    const text = String(chunk);
    if (/(^|\s)request(\s|")|"msg":"request"/.test(text)) { lines.push(...text.split("\n").filter(Boolean)); return true; }
    return orig(chunk, ...rest);
  };
  try { await fn(); await new Promise((r) => setTimeout(r, 20)); } finally { (process.stdout as any).write = orig; }
  return lines;
}
test("log settings: format and access log must be explicit", () => {
  const base = { GATEWAY_ADMIN_KEY: ADMIN };
  assert.equal(configFromEnv(base).logFormat, "text"); assert.equal(configFromEnv(base).accessLog, true);
  assert.equal(configFromEnv({ ...base, GATEWAY_LOG_FORMAT: "JSON", GATEWAY_ACCESS_LOG: "off" }).logFormat, "json");
  assert.equal(parseAccessLog("No"), false);
  assert.throws(() => configFromEnv({ ...base, GATEWAY_LOG_FORMAT: "xml" }), /GATEWAY_LOG_FORMAT must be text or json/);
  // SECURITY: a typo must not turn the audit trail off (NIST AU-12)
  assert.throws(() => configFromEnv({ ...base, GATEWAY_ACCESS_LOG: "fales" }), /GATEWAY_ACCESS_LOG must be true or false/);
});
test("access line format: escaping, levels, probes", () => {
  assert.ok(ID_RE.test("abc-1.2:3_x")); assert.equal(clientRequestId("ok-1"), "ok-1");
  for (const bad of ["a b", "x\ny", "a\"b", "", "x".repeat(65), undefined, ["a", "b"]]) assert.equal(clientRequestId(bad as any), "");
  assert.equal(levelFor(200), "INFO"); assert.equal(levelFor(403), "WARN"); assert.equal(levelFor(503), "ERROR");
  assert.ok(Buffer.byteLength(logPath("/" + "é".repeat(200))) <= 128); assert.ok(!logPath("/" + "é".repeat(200)).includes("\uFFFD"));
  const f = { request_id: "req-1", method: "GET", route: "other", path: "/a b\n\"x", status: 404, duration_ms: 3, client_ip: "127.0.0.1", model: "evil\nlevel=INFO" };
  const j = formatAccess("json", f); assert.equal(j.split("\n").length, 1); // CWE-117: one line whatever the values hold
  const o = JSON.parse(j); assert.equal(o.level, "WARN"); assert.equal(o.msg, "request"); assert.equal(o.path, f.path); assert.ok(!("key_id" in o));
  const t = formatAccess("text", f); assert.equal(t.split("\n").length, 1); assert.ok(t.includes('path="/a b\\n\\"x"')); assert.ok(t.includes(" WARN request "));
  const out: string[] = [];
  assert.equal(writeAccess("json", { ...f, route: "health", status: 200 }, (l) => out.push(l)), false); // CWE-779
  assert.equal(writeAccess("json", { ...f, route: "health", status: 503 }, (l) => out.push(l)), true);
  assert.equal(out.length, 1);
});
test("request id on every response and one access line per request, without secrets", async () => {
  const e = await setup({ logFormat: "json" }); const node = await addNode(e, "n1", 24); const key = await userKey(e);
  try {
    let rid = "", denied: any, ok: any;
    const lines = await captureStdout(async () => {
      denied = await call(e, "GET", "/v1/models?token=query-secret-123", "wrong-key-000000000000", undefined, { "X-Request-Id": "bad id\twith tab" });
      ok = await call(e, "POST", "/v1/chat/completions", key, chat("my-private-prompt"), { "X-Request-Id": "client-42" });
      await call(e, "GET", "/health", null);
    });
    assert.equal(denied.status, 401); assert.match(denied.headers.get("x-request-id") ?? "", /^req-[0-9a-f]{16}$/);
    assert.equal(ok.status, 200, ok.text); rid = ok.headers.get("x-request-id") ?? ""; assert.match(rid, /^req-[0-9a-f]{16}$/);
    assert.notEqual(rid, denied.headers.get("x-request-id"));
    const objs = lines.map((l) => JSON.parse(l));
    assert.equal(objs.length, 2, lines.join("|")); // /health 200 is not logged
    const d = objs.find((o) => o.status === 401); const o = objs.find((x) => x.status === 200);
    assert.equal(d.level, "WARN"); assert.equal(d.error_code, "unauthenticated"); assert.equal(d.route, "models"); assert.equal(d.path, "/v1/models");
    assert.ok(!("client_request_id" in d)); assert.ok(!("key_id" in d)); // the unsafe client id is dropped (CWE-117)
    assert.equal(o.request_id, rid); assert.equal(o.client_request_id, "client-42"); assert.equal(o.route, "inference");
    assert.match(o.key_id, /^k/); assert.equal(o.model, "m"); assert.match(o.job_id, /^job-/); assert.equal(o.job_id, ok.headers.get("x-p2p-job-id"));
    assert.equal(o.node_attempts, 1); assert.ok(o.node); assert.ok(o.tier); assert.ok(o.duration_ms >= 0);
    // SECURITY: only the gateway's id reaches the node, never the client's (CWE-113)
    assert.equal(node.lastRequestId, rid);
    // SECURITY: no credential, query-string value, prompt or answer in any line (CWE-532)
    const all = lines.join("\n");
    for (const secret of [ADMIN, ENROLL, SIGN, key, "wrong-key-000000000000", "query-secret-123", "my-private-prompt", "mock:"]) assert.ok(!all.includes(secret), secret);
  } finally { await done(e); }
});
test("access log can be turned off; text format is one line", async () => {
  const off = await setup({ accessLog: false });
  try { assert.equal((await captureStdout(async () => { await call(off, "GET", "/v1/models", "wrong-key-000000000000"); })).length, 0); } finally { await done(off); }
  const e = await setup();
  try {
    const lines = await captureStdout(async () => { await call(e, "GET", "/v1/models", "wrong-key-000000000000"); });
    assert.equal(lines.length, 1); assert.match(lines[0], /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ WARN request request_id=req-[0-9a-f]{16} method=GET route=models path=\/v1\/models status=401 /);
  } finally { await done(e); }
});
