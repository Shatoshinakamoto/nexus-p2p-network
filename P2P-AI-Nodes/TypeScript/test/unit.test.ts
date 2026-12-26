// Unit tests driven by the shared cross-language vectors (spec/vectors.json).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { Identity, EnvelopeVerifier, authBytes, envelopeBytes } from "../src/crypto.js";
import { authorize } from "../src/policy.js";
import { cpuUtilFromTimes, CpuSampler, memFreeBytes, parseMeminfo, parseVmStat, ramReading, ramStatus, DEFAULT_CATALOG, selectModels, parseNvidiaSmi, parseRocmSmi, parseWmi, vendorFromText, defaultBackend, appleGpu } from "../src/models.js";
import { CompressionError, compressB64, decompressB64, sha256Hex } from "../src/compression.js";
import { preparePrompt, RateLimiter, outputTokenLimit, OptionsError, backendTimings, BACKEND_TIMING_FIELDS, Executor } from "../src/executor.js";
import { parse, ConfigError } from "../src/config.js";
import { PullQuota, capSize, quotaBytes, usedBytes } from "../src/pull_quota.js";
import { checkUrl, addressAllowed, PolicyError, policyLookup } from "../src/netpolicy.js";
import dns from "node:dns";

const here = path.dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(path.resolve(here, "../../../spec/vectors.json"), "utf8"));

test("peer id vector", () => {
  const i = new Identity(Buffer.from(V.peer_id.seed_hex, "hex"));
  assert.equal(i.publicKey.toString("hex"), V.peer_id.public_key_hex);
  assert.equal(i.peerId, V.peer_id.peer_id);
});

test("auth signature vector", () => {
  const a = V.auth; const i = new Identity(Buffer.from(V.peer_id.seed_hex, "hex"));
  const sb = authBytes(Buffer.from(a.client_nonce_hex, "hex"), Buffer.from(a.server_nonce_hex, "hex"), a.gateway_id);
  assert.equal(sb.toString("hex"), a.signed_bytes_hex);
  assert.equal(i.sign(sb).toString("hex"), a.signature_hex);
});

// NODE-SPEC 3.1 parsing, shared with the other four nodes: each malformed field has its own error code, and the replay
// cache keys on the decoded nonce, so re-cased hex can't replay an envelope (CWE-294).
for (const c of V.envelope_cases.cases) test("envelope case: " + c.name, () => {
  const ec = V.envelope_cases;
  const v = new EnvelopeVerifier(ec.gateway_id, Buffer.from(ec.gateway_public_key_hex, "hex"));
  if (c.first) assert.equal(v.verify({ ...ec.base, ...c.first }, ec.now).type, "health_check");
  const env: any = { ...ec.base, ...c.set };
  for (const k of c.remove) delete env[k];
  let got: string;
  try { got = v.verify(env, ec.now).type === "health_check" ? "ok" : "wrong command"; } catch (x: any) { got = x.code; }
  assert.equal(got, c.expect);
});

test("envelope vector and failures", () => {
  const e = V.envelope; const pub = Buffer.from(e.gateway_public_key_hex, "hex");
  const env = { payload_b64: e.payload_b64, signature_hex: e.signature_hex, gateway_id: e.gateway_id, issued_at_unix: 1000, expires_at_unix: 1100, nonce_hex: e.nonce_hex };
  assert.equal(envelopeBytes(e.gateway_id, 1000, 1100, Buffer.from(e.nonce_hex, "hex"), Buffer.from(e.payload_b64, "base64")).toString("hex"), e.signed_bytes_hex);
  const v = new EnvelopeVerifier("gw-1", pub);
  assert.equal(v.verify(env, 1010).type, "health_check");
  assert.throws(() => v.verify(env, 1010), { code: "replay" });
  const code = (mod: any, now = 1010, gid = "gw-1") => { try { new EnvelopeVerifier(gid, pub).verify({ ...env, ...mod }, now); return "none"; } catch (x: any) { return x.code; } };
  assert.equal(code({}, 1010, "other"), "untrusted_gateway");
  assert.equal(code({}, 1100), "expired");
  assert.equal(code({}, 900), "from_future");
  assert.equal(code({ expires_at_unix: 1500 }), "ttl_too_long");
  assert.equal(code({ signature_hex: "00".repeat(64) }), "bad_signature");
  assert.equal(code({ payload_b64: Buffer.from("{}").toString("base64") }), "bad_signature");
  assert.equal(code({ nonce_hex: "zz" }), "invalid_argument");
});

for (const c of V.policy) test("policy: " + c.name, () => assert.equal(authorize(c.policy, c.request, c.state), c.expect));

test("default catalog matches vectors", () => assert.deepEqual(DEFAULT_CATALOG, V.default_catalog));
for (const c of V.select) test("select: " + c.name, () => assert.deepEqual(selectModels(c.hardware, DEFAULT_CATALOG, c.max_models), c.expect));

test("compression vectors", () => {
  const c = V.compression;
  const out = decompressB64(c.gzip_b64, 1 << 20);
  assert.equal(out.toString(), c.plain_utf8); assert.equal(sha256Hex(out), c.plain_sha256);
  assert.equal(decompressB64(compressB64(Buffer.from("abc")), 10).toString(), "abc");
  assert.throws(() => decompressB64(c.bomb_gzip_b64, c.bomb_limit), CompressionError);
  assert.throws(() => decompressB64("!!!", 10), CompressionError);
  assert.throws(() => decompressB64(Buffer.from("notgzip").toString("base64"), 10), CompressionError);
});

test("preparePrompt files and limits", () => {
  const cfg = { max_decompressed_bytes: 1000, max_prompt_bytes: 500 };
  const f = { name: "a.txt", gzip_b64: compressB64(Buffer.from("filedata")), sha256: sha256Hex("filedata") };
  const out = preparePrompt({ prompt: "hi", files: [f] }, cfg);
  assert.ok(out.includes("filedata") && out.startsWith("hi"));
  assert.throws(() => preparePrompt({ prompt: "hi", files: [{ ...f, sha256: "0".repeat(64) }] }, cfg), CompressionError);
  assert.throws(() => preparePrompt({ prompt: "x".repeat(600) }, cfg), CompressionError);
  assert.throws(() => preparePrompt({ prompt: "  " }, cfg), CompressionError);
});

test("rate limiter", () => {
  let t = 0; const r = new RateLimiter(2, () => t);
  assert.ok(r.allow() && r.allow() && !r.allow());
  t = 30; assert.ok(r.allow());
});

test("config validation", () => {
  const good = { node_name: "n", gateway_url: "http://x", gateway_id: "g", gateway_public_key_hex: "a".repeat(64) };
  const c = parse(JSON.stringify(good));
  assert.equal(c.max_loaded_models, 2); assert.equal(c.tls.pin_sha256, "");
  for (const bad of [{}, { ...good, mode: "X" }, { ...good, gateway_url: "ftp://x" }, { ...good, gateway_public_key_hex: "zz" }, { ...good, rate_limit_per_min: 0 }])
    assert.throws(() => parse(JSON.stringify(bad)), ConfigError);
  assert.throws(() => parse("not json"), ConfigError);
});

test("nvidia-smi parse", () => {
  const g = parseNvidiaSmi("NVIDIA RTX 4090, 24564, 20000, 12, 45\ngarbage\n");
  assert.equal(g.length, 1); assert.equal(Math.round(g[0].vram_gb), 24); assert.equal(g[0].temp_c, 45);
  assert.equal(g[0].vendor, "nvidia"); assert.equal(g[0].backend, "cuda");
});

const ROCM = "device,Card Series,Card Model,Card Vendor,VRAM Total Memory (B),VRAM Total Used Memory (B),GPU use (%),Temperature (Sensor edge) (C)\ncard0,Radeon RX 7900 XTX,0x744c,Advanced Micro Devices,25753026560,1073741824,7,41\ngarbage,x\n";
const WMI = "AMD Radeon RX 6800|4293918720|Advanced Micro Devices, Inc.|31.0.1\nMicrosoft Basic Display Adapter|0|Microsoft|10\n";

test("rocm-smi parse (mocked)", () => {
  const g = parseRocmSmi(ROCM);
  assert.equal(g.length, 1); assert.equal(g[0].vendor, "amd"); assert.equal(g[0].backend, "rocm");
  assert.equal(Math.round(g[0].vram_gb), 24); assert.equal(Math.round(g[0].vram_free_gb!), 23);
  assert.equal(g[0].util_pct, 7); assert.equal(g[0].temp_c, 41); assert.equal(g[0].model, "Radeon RX 7900 XTX");
  assert.deepEqual(parseRocmSmi(""), []); assert.deepEqual(parseRocmSmi("a,b\n1,2\n"), []);
});

test("WMI parse (mocked AMD on Windows) + vendor-neutral helpers", () => {
  const g = parseWmi(WMI);
  assert.equal(g.length, 1); assert.equal(g[0].vendor, "amd"); assert.equal(g[0].backend, "directml"); assert.equal(g[0].driver, "31.0.1");
  assert.deepEqual(["NVIDIA RTX", "Radeon RX", "Intel Arc", "Apple M2", "x"].map(vendorFromText), ["nvidia", "amd", "intel", "apple", "other"]);
  assert.equal(defaultBackend("amd"), "rocm"); assert.equal(defaultBackend("intel"), "vulkan");
  const a = appleGpu("darwin", "arm64", 16); assert.equal(a[0].backend, "metal"); assert.equal(a[0].vram_gb, 12);
  assert.deepEqual(appleGpu("linux", "x64", 16), []);
});

test("enroll_token_file is read from its own file and fails closed", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const os = await import("node:os");
  const { readEnrollToken, ConfigError } = await import("../src/config.js");
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-enroll-"));
  const w = (n: string, s: string) => { const p = path.join(dir, n); writeFileSync(p, s); return p; };
  assert.equal(readEnrollToken(""), "");
  assert.equal(readEnrollToken(w("ok", "  enroll-token-0123456789\n")), "enroll-token-0123456789");
  for (const bad of ["short", "enroll token 0123456789", "enroll-token-0123\r\nX-Evil: 1"])
    assert.throws(() => readEnrollToken(w("bad", bad)), ConfigError);
  assert.throws(() => readEnrollToken(path.join(dir, "missing")), ConfigError);
});

// --- ollama_url policy (NODE-SPEC 10.1, SSRF defence CWE-918) ---
test("ollama_url vectors", () => {
  for (const c of V.ollama_url.urls) {
    if (c.expect === "ok") assert.doesNotThrow(() => checkUrl(c.url, c.allow_remote), c.url);
    else assert.throws(() => checkUrl(c.url, c.allow_remote), PolicyError, c.url);
  }
});

test("ollama address vectors", () => {
  for (const c of V.ollama_url.addresses)
    assert.equal(addressAllowed(c.ip, c.scheme, c.allow_remote), c.expect === "allow", `${c.ip} ${c.scheme} ${c.allow_remote}`);
});

test("config rejects metadata ollama_url and non-boolean ollama_allow_remote", () => {
  const base = { node_name: "n", gateway_url: "http://127.0.0.1:1", gateway_id: "g", gateway_public_key_hex: "0".repeat(64) };
  assert.throws(() => parse(JSON.stringify({ ...base, ollama_url: "http://169.254.169.254" })), ConfigError);
  assert.throws(() => parse(JSON.stringify({ ...base, ollama_url: "https://8.8.8.8", ollama_allow_remote: "yes" })), ConfigError);
  assert.equal(parse(JSON.stringify({ ...base, ollama_url: "https://8.8.8.8", ollama_allow_remote: true })).ollama_allow_remote, true);
});

test("policy lookup refuses a name that resolves to metadata (DNS rebinding)", async (t) => {
  t.mock.method(dns, "lookup", (_h: string, _o: any, cb: any) => cb(null, [{ address: "169.254.169.254", family: 4 }]));
  const err: any = await new Promise((resolve) => policyLookup("http", false)("rebind.example", { all: true }, (e: any) => resolve(e)));
  assert.ok(err instanceof PolicyError);
  t.mock.method(dns, "lookup", (_h: string, _o: any, cb: any) => cb(null, [{ address: "169.254.169.254", family: 4 }, { address: "127.0.0.1", family: 4 }]));
  const addr: any = await new Promise((resolve) => policyLookup("http", false)("mixed.example", {}, (_e: any, a: any) => resolve(a)));
  assert.equal(addr, "127.0.0.1");
});

// --- Windows CPU utilisation math (NODE-SPEC 8.1) ---
test("cpu_util_windows vectors", () => {
  for (const c of V.cpu_util_windows) assert.ok(Math.abs(cpuUtilFromTimes(c.prev, c.cur) - c.expect) < 1e-9, c.name);
});

test("cpu sampler keeps last value and throttles", () => {
  const seq = [{ idle: 0, kernel: 0, user: 0 }, { idle: 50, kernel: 80, user: 20 }, { idle: 40, kernel: 90, user: 20 }, { idle: 90, kernel: 190, user: 20 }];
  let i = 0;
  const s = new CpuSampler(() => seq[i++]);
  assert.equal(s.pct(0), 0);
  assert.equal(s.pct(100), 0);
  assert.equal(i, 1);
  assert.equal(s.pct(2000), 50);
  assert.equal(s.pct(4000), 50);
  assert.equal(s.pct(6000), 50);
});

// --- Output-token cap (NODE-SPEC 7, vectors max_tokens; CWE-770) ---
test("max_tokens vectors", () => {
  for (const c of V.max_tokens) {
    if (c.expect === "invalid_argument") assert.throws(() => outputTokenLimit(c.options, c.limit), OptionsError, c.name);
    else assert.equal(outputTokenLimit(c.options, c.limit), c.expect, c.name);
  }
  assert.equal(outputTokenLimit(undefined, 7), 7);
  for (const bad of [[], "x", 3]) assert.throws(() => outputTokenLimit(bad, 7), OptionsError);
});

for (const c of V.meminfo.linux) test("meminfo linux: " + c.name, () =>
  assert.deepEqual(parseMeminfo(c.text), [c.expect.total_bytes, c.expect.available_bytes]));
for (const c of V.meminfo.vm_stat) test("meminfo vm_stat: " + c.name, () => assert.equal(parseVmStat(c.text), c.expect_available_bytes));
for (const c of V.meminfo.reading) test("meminfo reading: " + c.name, () => {
  const [pct, avail] = ramReading(c.total_bytes, c.available_bytes);
  assert.ok(Math.abs(pct - c.expect.ram_util_pct) < 1e-9); assert.equal(avail, c.expect.available_bytes);
});

test("live RAM reading and mem_free_bytes", () => {
  const [pct, avail] = ramStatus(16 * 2 ** 30);
  assert.ok((avail === -1 && pct === 0) || (avail > 0 && pct >= 0 && pct <= 100));
  const gpus = [{ backend: "cuda", vram_gb: 4, vram_free_gb: 2 }, { backend: "rocm", vram_gb: 4, vram_free_gb: 1 },
    { backend: "metal", vram_gb: 8, vram_free_gb: 8 }, { backend: "directml", vram_gb: 4, vram_free_gb: 4 }];
  assert.equal(memFreeBytes(1000, 0, gpus), 1000 + 3 * 2 ** 30); // static VRAM values are not counted
  assert.equal(memFreeBytes(1000, 600, []), 600); // capped at the reported RAM (memory-limited Ollama)
  assert.equal(memFreeBytes(-1, 600, gpus), -1);
});

test("config max_ram_util_pct", () => {
  const base = { node_name: "n", gateway_url: "http://127.0.0.1:1", gateway_id: "g", gateway_public_key_hex: "0".repeat(64) };
  assert.equal(parse(JSON.stringify(base)).max_ram_util_pct, 95);
  assert.equal(parse(JSON.stringify({ ...base, max_ram_util_pct: 100 })).max_ram_util_pct, 100);
  assert.equal(parse(JSON.stringify({ ...base, max_ram_util_pct: 1.5 })).max_ram_util_pct, 1.5);
  for (const bad of [0, 0.5, 101, -1, "90", true, null, [90]])
    assert.throws(() => parse(JSON.stringify({ ...base, max_ram_util_pct: bad })), ConfigError, String(bad));
});

test("config max_output_tokens", () => {
  const base = { node_name: "n", gateway_url: "http://127.0.0.1:1", gateway_id: "g", gateway_public_key_hex: "0".repeat(64) };
  assert.equal(parse(JSON.stringify(base)).max_output_tokens, 4096);
  assert.equal(parse(JSON.stringify({ ...base, max_output_tokens: 256 })).max_output_tokens, 256);
  for (const bad of [0, -1, 1.5, "4096", true, null, 1048577, [4096]])
    assert.throws(() => parse(JSON.stringify({ ...base, max_output_tokens: bad })), ConfigError, String(bad));
});

// ---- NODE-SPEC 11: lifecycle (vectors "backoff") ----
import * as lc from "../src/lifecycle.js";

test("backoff vectors: delay, next, retryable, constants", () => {
  const b = V.backoff;
  for (const c of b.delay) assert.ok(Math.abs(lc.backoffDelay(c.backoff_s, c.r) - c.delay_s) < 1e-9, JSON.stringify(c));
  for (const c of b.next) assert.equal(lc.nextBackoff(c.backoff_s), c.next_s);
  for (const c of b.retry) assert.equal(lc.retryable(c.status), c.retry, String(c.status));
  assert.equal(lc.ATTEMPTS, b.attempts);
  assert.deepEqual(lc.RETRY_DELAYS_S, b.retry_delays_s);
  assert.equal(lc.SHUTDOWN_GRACE_S, b.shutdown_grace_s);
  for (let i = 0; i < 200; i++) { const d = lc.jittered(60); assert.ok(d >= 30 && d < 60); }
});

test("sendWithRetry: bounded, 4xx final, never during shutdown", async () => {
  const sleep = lc.timing.sleep; lc.timing.sleep = async () => {};
  try {
    const run = async (statuses: number[], stopping = () => false): Promise<[any, number]> => {
      let calls = 0;
      try {
        const r = await lc.sendWithRetry(async () => { calls++; const s = statuses[calls - 1]; if (s !== undefined) throw Object.assign(new Error(), { status: s }); return "ok"; },
          (e: any) => e.status, stopping);
        return [r, calls];
      } catch (e: any) { return [e.status, calls]; }
    };
    assert.deepEqual(await run([503]), ["ok", 2]);
    assert.deepEqual(await run([0, 429]), ["ok", 3]);
    assert.deepEqual(await run([503, 503, 503]), [503, 3]);
    assert.deepEqual(await run([404]), [404, 1]);
    assert.deepEqual(await run([401]), [401, 1]);
    assert.deepEqual(await run([503], () => true), [503, 1]);
  } finally { lc.timing.sleep = sleep; }
});

// platform_file (NODE-SPEC section 10): every node accepts and refuses the same files.
// Security: oversized and malformed records fail closed at start-up (CWE-20, CWE-770).
test("platform_file vectors", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const os = await import("node:os");
  const { readPlatform, ConfigError } = await import("../src/config.js");
  const vec = V.platform_file;
  assert.ok(vec.length > 0);
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-platform-"));
  vec.forEach((c: { name: string; content: string; ok: boolean }, i: number) => {
    const p = path.join(dir, `p${i}.json`);
    writeFileSync(p, c.content);
    if (c.ok) assert.equal(typeof readPlatform(p), "object", c.name);
    else assert.throws(() => readPlatform(p), ConfigError, c.name);
  });
  assert.equal(readPlatform(""), undefined);
  assert.throws(() => readPlatform(path.join(dir, "missing")), ConfigError);
});

// ---- NODE-SPEC 4.1: model disk quota (vectors "pull_quota") ----
test("pull_quota vectors", () => {
  assert.ok(V.pull_quota.length >= 20);
  for (const c of V.pull_quota) {
    const q = new PullQuota(c.quota_bytes, c.used_bytes);
    let got = q.start(), stop = -1;
    if (!got) for (let i = 0; i < c.events.length; i++) { got = q.feed(c.events[i]); if (got) { stop = i; break; } }
    if (!got) { assert.notEqual(c.used_after, null, c.name + " has no used_after"); got = q.finish(c.used_after); }
    assert.equal(got, c.expect === "ok" ? "" : c.expect, c.name);
    assert.equal(stop, c.stop_at ?? -1, c.name + " stop_at");
  }
});

test("config: CPU, GPU and temperature limits are bounded", () => {
  // Never negative or another type; a value above any reading becomes the bound (CWE-1284).
  const base = { node_name: "t", gateway_url: "http://g", gateway_id: "g", gateway_public_key_hex: "0".repeat(64) };
  for (const [k, top] of [["max_cpu_util_pct", 100], ["max_gpu_util_pct", 100], ["max_temp_c", 110]] as const) {
    for (const [v, want] of [[0, 0], [80.5, 80.5], [top, top], [950, top]] as const) assert.equal(parse(JSON.stringify({ ...base, [k]: v }))[k], want);
    for (const bad of [-1, "90", true, null, [90]]) assert.throws(() => parse(JSON.stringify({ ...base, [k]: bad })), new RegExp(k));
  }
});

test("pull_quota sizes and config", () => {
  assert.equal(quotaBytes(1.5), 1610612736); assert.equal(quotaBytes(0), 0);
  // SECURITY: a hostile size never counts negative, boolean, string or absurd (CWE-190, CWE-1287).
  const sizes: [unknown, number][] = [[10, 10], [-5, 0], [true, 0], ["9", 0], [null, 0], [undefined, 0], [2.7, 2], [1e300, 2 ** 51]];
  for (const [i, want] of sizes) assert.equal(capSize(i), want, String(i));
  assert.equal(usedBytes(new Array(5000).fill(2 ** 51)), 2 ** 53);
  assert.equal(usedBytes([10, -3, 2]), 12);
  const base = { node_name: "t", gateway_url: "http://g", gateway_id: "g", gateway_public_key_hex: "0".repeat(64) };
  assert.equal(parse(JSON.stringify(base)).max_model_disk_gb, 0);
  for (const ok of [2.5, 1048576]) assert.equal(parse(JSON.stringify({ ...base, max_model_disk_gb: ok })).max_model_disk_gb, ok);
  // SECURITY: a typo must not silently lift or break the quota (CWE-1287).
  for (const bad of [-1, 1048577, "10", true, null, [10], {}]) assert.throws(() => parse(JSON.stringify({ ...base, max_model_disk_gb: bad })), /max_model_disk_gb/);
});

test("backend timings: only whole numbers in [0, 2^53-1] are forwarded (NODE-SPEC 3.3, CWE-20)", () => {
  const all = (v: unknown) => Object.fromEntries(BACKEND_TIMING_FIELDS.map((f) => [f, v]));
  for (const v of [1500000, 0, Number.MAX_SAFE_INTEGER, 2.5e9]) assert.deepEqual(backendTimings(all(v)), all(v));
  for (const v of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, 2 ** 54, Infinity, NaN, "1500000", true, false, null, { ns: 1 }, [1]]) {
    assert.deepEqual(backendTimings(all(v)), {}, `value ${String(v)} forwarded`);
  }
  assert.deepEqual(backendTimings(undefined), {}); assert.deepEqual(backendTimings("done"), {}); assert.deepEqual(backendTimings({ done: true }), {});
  // Inherited fields are not forwarded.
  assert.deepEqual(backendTimings(Object.create({ load_duration: 5 })), {});
});

// NODE-SPEC 3.3: every token reaches the gateway, so the text it receives matches result_sha256. A backend stream
// that ended without a done chunk used to keep its last tokens; since 2026-11-12 the gateway fails such a job
// instead of returning the cut-off text as a success (CWE-354).
test("last tokens are sent when the backend stream ends without a done chunk", async () => {
  const c = parse(JSON.stringify({ node_name: "n", gateway_url: "http://x", gateway_id: "g", gateway_public_key_hex: "a".repeat(64) }));
  const cases: Array<[any[], number, string]> = [
    [[{ response: "a" }, { response: "b" }, { response: "c" }], 64, "abc"],
    [[{ response: "a" }, { response: "b", done: true, eval_count: 2 }], 64, "ab"],
    [["a", "b", "c", "d", "e", "f"].map((r) => ({ response: r })), 3, "abc"], // the token cap: each token once
  ];
  for (const [chunks, max, want] of cases) {
    const events: any[] = [];
    const ol = { async *stream() { yield* chunks; } } as any;
    const ex = new Executor(c, ol, (_j, e) => { events.push(e); });
    assert.equal(ex.admit("j1"), null);
    await ex.run("j1", "m", { prompt: "hi", options: { max_tokens: max } });
    const text = events.filter((e) => e.type === "token").map((e) => e.token).join("");
    const done = events[events.length - 1];
    assert.equal(done.type, "completed");
    assert.equal(text, want);
    assert.equal(done.result_sha256, sha256Hex(Buffer.from(want)));
  }
});
