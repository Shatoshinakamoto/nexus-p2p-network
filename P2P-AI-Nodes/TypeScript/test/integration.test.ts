// Integration tests: real Node against mock gateway + mock Ollama (real Ollama when P2P_REAL_OLLAMA=1).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parse } from "../src/config.js";
import { Node } from "../src/node.js";
import { compressB64, decompressB64, sha256Hex } from "../src/compression.js";
import { OllamaClient } from "../src/ollama.js";
import { ramStatus } from "../src/models.js";
import { MockGateway, MockOllama, waitFor, generateKeyPairSync } from "./mocks.js";

const D1 = "1".repeat(64), D2 = "2".repeat(64), D3 = "3".repeat(64);
process.env.P2P_NODE_GPU_PROBE = "0"; // deterministic: tests must not depend on the host GPU
const cmd = (id: string, type: string, body: any) => ({ command_id: id, type, [type]: body });

async function env(fn: (gw: MockGateway, ol: MockOllama, n: Node) => Promise<void>) {
  const gw = await new MockGateway().start();
  const ol = await new MockOllama({ "llama3.2:1b": D1, "llama3.2:3b": D2, "qwen2.5:7b": D3, "random-model:1": "f".repeat(64) }).start();
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-"));
  const cfg = parse(JSON.stringify({ node_name: "t", gateway_url: gw.url, gateway_id: "gw-1", gateway_public_key_hex: gw.pub.toString("hex"),
    identity_key_file: path.join(dir, "k"), ollama_url: ol.url, status_listen: "", hardware: { cpu_cores: 4, ram_gb: 16, gpus: [] }, compress_min_bytes: 16,
    // real loadavg-based CPU sampling on a busy CI runner must not trip the overload policy (limit is exclusive; sample caps at 100)
    max_cpu_util_pct: 100, max_ram_util_pct: 100 }));
  const n = new Node(cfg);
  try { await fn(gw, ol, n); } finally { n.shutdown(); await gw.close(); await ol.close(); }
}

test("models this node does not serve are not reported (shared Ollama, CWE-200)", () => env(async (gw, ol, n) => {
  ol.loaded.add("llama3.2:1b"); ol.loaded.add("random-model:1");
  await n.cycle();
  // allowed_models is empty: the default catalog decides, as for the policy.
  assert.deepEqual(gw.capabilities.loaded.map((m: any) => m.name), ["llama3.2:1b"]);
  assert.ok(!gw.capabilities.models.includes("random-model:1") && gw.capabilities.models.includes("llama3.2:3b"));
  assert.deepEqual(gw.heartbeats[gw.heartbeats.length - 1].status.loaded.map((m: any) => m.name), ["llama3.2:1b"]);
  // as in the Go node, the owner's model is invisible to every caller (limits, auto_load, idle detection)
  assert.equal((await n.idleProbe()).loaded_models, 1);
  n.cfg.allowed_models = ["random-model:1"];
  const caps: any = await n.capabilities();
  assert.deepEqual(caps.loaded.map((m: any) => m.name), ["random-model:1"]);
  assert.deepEqual(caps.models, ["random-model:1"]);
  assert.deepEqual(((await n.workerStatus()) as any).loaded.map((m: any) => m.name), ["random-model:1"]);
}));

test("register and capabilities", () => env(async (gw, ol, n) => {
  await n.cycle();
  assert.ok(gw.authOk); assert.equal(gw.capabilities.peer_id, n.ident.peerId);
  assert.equal(gw.capabilities.max_loaded_models, 2);
  assert.equal(gw.capabilities.serve_public_network, false);
  assert.equal(gw.capabilities.serve_master, false); // ADR-037: master work is opt-in
  assert.deepEqual(gw.capabilities.recommended_models, ["llama3.1:8b", "llama3.2:3b"]);
  assert.equal(gw.heartbeats.length, 1);
}));

test("auto_load recovers after the provider Ollama restarts", () => env(async (gw, ol, n) => {
  n.cfg.auto_load = true; n.cfg.allowed_models = ["not-installed:1", "llama3.2:3b"];
  await n.cycle(); await n.autoLoading;
  assert.deepEqual([...ol.loaded], ["llama3.2:3b"]);
  ol.loaded.clear(); // Ollama restarted: nothing loaded
  await n.cycle(); await n.autoLoading;
  assert.deepEqual([...ol.loaded], ["llama3.2:3b"]);
}));

test("auto_load is off by default, never pulls, and needs a model slot", () => env(async (gw, ol, n) => {
  assert.equal(n.cfg.auto_load, false);
  await n.cycle(); assert.equal(n.autoLoading, undefined); assert.equal(ol.loaded.size, 0);
  n.cfg.auto_load = true; n.cfg.allow_pull = true; n.cfg.allowed_models = ["evil-model:1"];
  await n.cycle(); await n.autoLoading;
  assert.equal(ol.loaded.size, 0); assert.equal(ol.installed["evil-model:1"], undefined);
  n.cfg.allowed_models = ["llama3.2:1b"]; n.cfg.max_loaded_models = 0;
  await n.cycle(); assert.equal(n.autoLoading, undefined); assert.equal(ol.loaded.size, 0);
  assert.throws(() => parse(JSON.stringify({ node_name: "t", gateway_url: "http://g", gateway_id: "g",
    gateway_public_key_hex: "0".repeat(64), auto_load: "yes" })), /auto_load/);
}));

test("gateway identity mismatch refused", () => env(async (gw, ol, n) => {
  gw.gatewayIdReply = "evil";
  await assert.rejects(n.register());
}));

test("load cap and unload", () => env(async (gw, ol, n) => {
  await n.cycle();
  gw.send(cmd("l1", "load_model", { model: { name: "llama3.2:1b", digest: D1 } }));
  gw.send(cmd("l2", "load_model", { model: { name: "llama3.2:3b", digest: D2 } }));
  gw.send(cmd("l3", "load_model", { model: { name: "qwen2.5:7b", digest: D3 } }));
  await n.cycle();
  await n.modelWork; // model commands end on the model worker
  assert.ok(gw.results.l1.ok && gw.results.l2.ok);
  assert.ok(!gw.results.l3.ok); assert.equal(gw.results.l3.error.message, "too_many_models");
  assert.deepEqual([...ol.loaded].sort(), ["llama3.2:1b", "llama3.2:3b"]);
  gw.send(cmd("u1", "unload_model", { digest: D1 }));
  await n.cycle();
  await n.modelWork; // model commands end on the model worker
  assert.ok(gw.results.u1.ok); assert.deepEqual([...ol.loaded], ["llama3.2:3b"]);
}));

test("model not in allowlist denied", () => env(async (gw, ol, n) => {
  await n.cycle();
  gw.send(cmd("x", "load_model", { model: { name: "random-model:1", digest: "f".repeat(64) } }));
  await n.cycle();
  await n.modelWork; // model commands end on the model worker
  assert.equal(gw.results.x.error.code, "permission_denied"); assert.equal(ol.loaded.size, 0);
}));

test("bad envelopes rejected, replay detected", () => env(async (gw, ol, n) => {
  await n.cycle();
  gw.send(cmd("e1", "health_check", {}), { expires: 1 });
  gw.send(cmd("e2", "health_check", {}), { gatewayId: "other" });
  gw.send(cmd("e3", "health_check", {}), { key: generateKeyPairSync("ed25519").privateKey });
  await n.cycle();
  for (const k of ["e1", "e2", "e3"]) assert.ok(!gw.results[k].ok, k);
  gw.send(cmd("ok", "health_check", {}));
  await n.cycle();
  assert.ok(gw.results.ok.ok);
  const e = gw.envelope(cmd("r", "health_check", {}));
  gw.queue.push(e, e);
  await n.cycle();
  assert.equal(gw.results.r.error.code, "replay");
}));

test("unknown command type rejected", () => env(async (gw, ol, n) => {
  await n.cycle();
  gw.send({ command_id: "sh", type: "exec_shell", exec_shell: { cmd: "calc" } });
  await n.cycle();
  assert.equal(gw.results.sh.error.code, "invalid_argument");
}));

test("inference streaming with compressed prompt and files", () => env(async (gw, ol, n) => {
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  const prompt = "hello world ".repeat(10);
  gw.send(cmd("r1", "run_inference", { job_id: "j1", model_digest: D1, prompt_gzip_b64: compressB64(Buffer.from(prompt)),
    options: { max_tokens: 64, temperature: 0.1, context_tokens: 512 },
    files: [{ name: "f.txt", gzip_b64: compressB64(Buffer.from("FILEBODY")), sha256: sha256Hex("FILEBODY") }] }));
  await n.cycle();
  assert.ok(await waitFor(() => (gw.events.j1 ?? []).some((e) => e.type === "completed")));
  const ev = gw.events.j1; assert.equal(ev[0].type, "queued");
  const text = ev.map((e) => e.token ?? "").join(""); const done = ev[ev.length - 1];
  assert.ok(text.includes("FILEBODY") && text.includes("hello"));
  assert.equal(decompressB64(done.result_gzip_b64, 1 << 20).toString(), text);
  assert.equal(done.result_sha256, sha256Hex(text));
  const sent = ol.requests.find((r) => r[0] === "/api/generate" && r[1].prompt)![1];
  assert.deepEqual(sent.options, { num_predict: 64, temperature: 0.1, num_ctx: 512 });
}));

test("output-token cap: num_predict always sent, stream cut at the cap", () => env(async (gw, ol, n) => {
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  const words = Array.from({ length: 40 }, (_, i) => `w${i}`).join(" ");
  gw.send(cmd("c1", "run_inference", { job_id: "jcap", model_digest: D1, prompt: words, options: { max_tokens: 3 } }));
  gw.send(cmd("c2", "run_inference", { job_id: "jdef", model_digest: D1, prompt: "a b" }));
  await n.cycle();
  const end = (j: string) => { const e = gw.events[j] ?? []; return e.length > 0 && ["completed", "error"].includes(e[e.length - 1].type); };
  assert.ok(await waitFor(() => ["jcap", "jdef"].every(end)));
  // Second round: max_concurrent_jobs is 2, so a third job sent at once could be refused as resource_exhausted.
  gw.send(cmd("c3", "run_inference", { job_id: "jbad", model_digest: D1, prompt: "a b", options: { max_tokens: -1 } }));
  await n.cycle();
  assert.ok(await waitFor(() => end("jbad")));
  const cap = gw.events.jcap; const done = cap[cap.length - 1];
  assert.equal(done.type, "completed"); assert.equal(done.tokens, 3);
  assert.equal(cap.map((e) => e.token ?? "").join(""), "echo:w0 w1 w2 "); // the mock prefixes "echo:"
  const gen = ol.requests.filter((r) => r[0] === "/api/generate" && r[1].prompt);
  assert.equal(gen.find((r) => r[1].prompt === words)![1].options.num_predict, 3);
  assert.equal(gen.find((r) => r[1].prompt === "a b")![1].options.num_predict, 4096);
  assert.equal(gen.filter((r) => r[1].prompt === "a b").length, 1); // the -1 job never reached Ollama
  const bad = gw.events.jbad; assert.equal(bad[bad.length - 1].error.code, "invalid_argument");
}));

test("completed event carries Ollama's backend timings, checked (NODE-SPEC 3.3)", () => env(async (gw, ol, n) => {
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  const end = (j: string) => { const e = gw.events[j] ?? []; return e.length > 0 && ["completed", "error"].includes(e[e.length - 1].type); };
  const run = async (job: string, prompt: string, extra: any = {}) => {
    gw.send(cmd("c-" + job, "run_inference", { job_id: job, model_digest: D1, prompt, ...extra }));
    await n.cycle();
    assert.ok(await waitFor(() => end(job)));
    const ev = gw.events[job]; const done = ev[ev.length - 1];
    assert.equal(done.type, "completed");
    return done;
  };
  const good = { load_duration: 1500000, prompt_eval_duration: 2500000, eval_duration: 3500000 };
  const picked = (d: any) => Object.fromEntries(Object.keys(good).filter((k) => k in d).map((k) => [k, d[k]]));
  ol.timings = { ...good };
  assert.deepEqual(picked(await run("jtime", "a b")), good);
  // The prompt token count and the reason "length" travel with it; any other reason does not.
  ol.timings = { prompt_eval_count: 7, done_reason: "length" };
  const long = await run("jlength", "a b");
  assert.deepEqual([long.prompt_eval_count, long.done_reason], [7, "length"]);
  ol.timings = { prompt_eval_count: 1e9 + 1, done_reason: "<b>x</b>" };
  const odd = await run("jodd", "a b");
  assert.ok(!("prompt_eval_count" in odd) && !("done_reason" in odd));
  // Hostile or broken backend numbers are left out; the job itself still completes.
  ol.timings = { load_duration: -5, prompt_eval_duration: "soon", eval_duration: 0.5 };
  assert.deepEqual(picked(await run("jbad", "a b")), {});
  // The output-token cap stops the stream before Ollama's final chunk: no timings are sent.
  ol.timings = { ...good };
  const words = Array.from({ length: 40 }, (_, i) => `w${i}`).join(" ");
  const cut = await run("jcap", words, { options: { max_tokens: 3 } });
  assert.deepEqual(picked(cut), {});
  assert.equal(cut.done_reason, "length"); // the node itself cut the answer
}));

test("resource admission refuses gateway overcommit (NODE-SPEC 4)", (t) => env(async (gw, ol, n) => {
  if (ramStatus(16 * 2 ** 30)[1] < 0) { t.skip("no RAM reading on this host"); return; }
  await n.cycle();
  ol.sizes["qwen2.5:7b"] = 2 ** 52; // 4 PiB: larger than any test machine's free memory
  gw.send(cmd("big", "load_model", { model: { name: "qwen2.5:7b", digest: D3 } }));
  gw.send(cmd("fits", "load_model", { model: { name: "llama3.2:1b", digest: D1 } }));
  await n.cycle();
  assert.ok(await waitFor(() => "big" in gw.results && "fits" in gw.results));
  assert.deepEqual(gw.results.big.error, { code: "resource_exhausted", message: "insufficient_memory" });
  assert.ok(gw.results.fits.ok);
  assert.deepEqual([...ol.loaded], ["llama3.2:1b"]); // the big model never reached Ollama
  // RAM use above the limit: no new load and no job. 1 % is below any real reading.
  n.cfg.max_ram_util_pct = 1;
  gw.send(cmd("hot", "load_model", { model: { name: "llama3.2:3b", digest: D2 } }));
  gw.send(cmd("job", "run_inference", { job_id: "jram", model_digest: D1, prompt: "a b" }));
  gw.send(cmd("again", "load_model", { model: { name: "llama3.2:1b", digest: D1 } })); // already loaded: a no-op, allowed
  await n.cycle();
  assert.ok(await waitFor(() => ["hot", "job", "again"].every((k) => k in gw.results)));
  assert.deepEqual(gw.results.hot.error, { code: "resource_exhausted", message: "overloaded" });
  assert.deepEqual(gw.results.job.error, { code: "resource_exhausted", message: "overloaded" });
  const ev = gw.events.jram; assert.equal(ev[ev.length - 1].error.code, "resource_exhausted");
  assert.ok(gw.results.again.ok);
  assert.deepEqual([...ol.loaded], ["llama3.2:1b"]);
}));

test("tool calls and chat messages", () => env(async (gw, ol, n) => {
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  gw.send(cmd("t1", "run_inference", { job_id: "jt", model_digest: D1, prompt: "", messages: [{ role: "user", content: "w?" }], tools: [{ type: "function", function: { name: "get_weather", parameters: {} } }] }));
  gw.send(cmd("t2", "run_inference", { job_id: "jc", model_digest: D1, prompt: "", messages: [{ role: "user", content: "hi" }] }));
  await n.cycle();
  assert.ok(await waitFor(() => ["jt", "jc"].every((j) => (gw.events[j] ?? []).some((e) => e.type === "completed"))));
  assert.equal(gw.events.jt.find((e) => e.tool_calls).tool_calls[0].function.name, "get_weather");
  assert.equal(gw.events.jc.map((e) => e.token ?? "").join(""), "hi there");
}));

test("public-network origin is refused unless the node opted in", () => env(async (gw, ol, n) => {
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  gw.send(cmd("pn1", "run_inference", { job_id: "jpn1", model_digest: D1, prompt: "a b", origin: "public_network" }));
  await n.cycle();
  assert.equal(gw.results.pn1.ok, false);
  assert.equal(gw.results.pn1.error.message, "origin_denied");
  assert.equal(gw.results.pn1.error.code, "permission_denied");
  assert.ok(await waitFor(() => (gw.events.jpn1 ?? []).some((e) => e.type === "error")));
  n.cfg.serve_public_network = true;
  gw.send(cmd("pn2", "run_inference", { job_id: "jpn2", model_digest: D1, prompt: "a b", origin: "public_network" }));
  await n.cycle();
  assert.ok(await waitFor(() => (gw.events.jpn2 ?? []).some((e) => e.type === "completed")));
  n.cfg.serve_public_network = false;
  gw.send(cmd("pn3", "run_inference", { job_id: "jpn3", model_digest: D1, prompt: "a b", origin: "owner" }));
  gw.send(cmd("pn4", "health_check", { origin: "public_network" }));
  await n.cycle();
  assert.ok(await waitFor(() => (gw.events.jpn3 ?? []).some((e) => e.type === "completed")));
  assert.equal(gw.results.pn4.ok, true);
}));

test("master origin is refused unless the node opted in (ADR-032, ADR-037)", () => env(async (gw, ol, n) => {
  n.cfg.serve_master = true;
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  gw.send(cmd("m1", "run_inference", { job_id: "jm1", model_digest: D1, prompt: "a b", origin: "master" }));
  await n.cycle();
  assert.ok(await waitFor(() => (gw.events.jm1 ?? []).some((e) => e.type === "completed")));
  n.cfg.serve_master = false;
  n.cfg.serve_public_network = true; // a public opt-in is not a master opt-in
  gw.send(cmd("m2", "run_inference", { job_id: "jm2", model_digest: D1, prompt: "a b", origin: "master" }));
  await n.cycle();
  assert.equal(gw.results.m2.ok, false);
  assert.equal(gw.results.m2.error.message, "origin_denied");
  assert.ok(await waitFor(() => (gw.events.jm2 ?? []).some((e) => e.type === "error")));
}));

test("inference policy and decompression bomb", () => env(async (gw, ol, n) => {
  await n.cycle();
  gw.send(cmd("n1", "run_inference", { job_id: "jn", model_digest: D1, prompt: "x" }));
  await n.cycle(); ol.loaded.add("llama3.2:1b");
  gw.send(cmd("n2", "run_inference", { job_id: "jctx", model_digest: D1, prompt: "x", options: { context_tokens: 1e6 } }));
  gw.send(cmd("n3", "run_inference", { job_id: "jbomb", model_digest: D1, prompt_gzip_b64: compressB64(Buffer.alloc(20_000_000)) }));
  await n.cycle();
  assert.equal(gw.results.n1.error.message, "not_loaded");
  assert.equal(gw.results.n2.error.message, "context_too_large");
  assert.ok(await waitFor(() => (gw.events.jbomb ?? []).some((e) => e.type === "error")));
  assert.equal(gw.events.jbomb.at(-1).error.code, "invalid_argument");
}));

test("concurrency limit and cancel", () => env(async (gw, ol, n) => {
  n.cfg.max_concurrent_jobs = 1;
  assert.equal(n.executor.admit("a"), null);
  assert.equal(n.executor.admit("b"), "resource_exhausted");
  n.executor.cancel("a"); n.executor.active.delete("a");
  assert.equal(n.executor.admit("c"), null);
}));

test("reconcile enforces hard cap", () => env(async (gw, ol, n) => {
  ["llama3.2:1b", "llama3.2:3b", "qwen2.5:7b"].forEach((m) => ol.loaded.add(m));
  await n.cycle();
  assert.ok(ol.loaded.size <= 2); assert.ok("active_jobs" in gw.heartbeats[0].status);
}));

test("re-register after 401", () => env(async (gw, ol, n) => {
  await n.cycle(); gw.token = "changed";
  await assert.rejects(n.cycle()); assert.equal(n.registered, false);
  await n.cycle(); assert.equal(n.registered, true);
}));

test("run once exit codes", () => env(async (gw, ol, n) => {
  assert.equal(await n.run(true), 0);
  await gw.close();
  const n2 = new Node(n.cfg); assert.equal(await n2.run(true), 1); n2.shutdown();
  // gw.close() called again in finally; make it harmless
  gw.server.close = ((cb?: any) => { cb?.(); return gw.server; }) as any;
}));

// ---- NODE-SPEC 11: cancellation, shutdown, retry, reconnect ----
const many = Array(200).fill("w").join(" ");

test("cancel_job ends a running job with cancelled", () => env(async (gw, ol, n) => {
  ol.loaded.add("llama3.2:1b"); ol.chunkDelay = 0.05;
  await n.cycle();
  gw.send(cmd("r", "run_inference", { job_id: "jc", model_digest: D1, prompt: many })); await n.cycle();
  assert.ok(await waitFor(() => (gw.events.jc ?? []).some((e) => e.type === "token")));
  gw.send(cmd("c", "cancel_job", { job_id: "jc" })); await n.cycle();
  assert.ok(await waitFor(() => gw.events.jc.at(-1).type === "error"));
  assert.deepEqual(gw.events.jc.at(-1).error, { code: "cancelled", message: "job cancelled" });
}));

test("shutdown ends running jobs with unavailable, stops heartbeats, closes the status server", () => env(async (gw, ol, n) => {
  ol.loaded.add("llama3.2:1b"); ol.chunkDelay = 0.05;
  const probe = (await import("node:net")).createServer(); await new Promise<void>((r) => probe.listen(0, "127.0.0.1", r));
  const port = (probe.address() as any).port; await new Promise((r) => probe.close(r));
  n.cfg.status_listen = `127.0.0.1:${port}`; n.cfg.heartbeat_interval_s = 0.05;
  gw.send(cmd("r", "run_inference", { job_id: "js", model_digest: D1, prompt: many }));
  const done = n.run();
  assert.ok(await waitFor(() => (gw.events.js ?? []).some((e) => e.type === "token")));
  const t0 = Date.now(); n.shutdown();
  assert.equal(await done, 0);
  assert.ok(Date.now() - t0 < 3000, "stopped at the next chunk, not after the grace period");
  assert.equal(n.drained, true);
  assert.deepEqual(gw.events.js.at(-1), { type: "error", error: { code: "unavailable", message: "node shutting down" } });
  const beats = gw.heartbeats.length; await new Promise((r) => setTimeout(r, 200)); assert.equal(gw.heartbeats.length, beats);
  const res = await fetch(`http://127.0.0.1:${port}/healthz`).then(() => "open", () => "closed"); assert.equal(res, "closed");
  gw.send(cmd("late", "run_inference", { job_id: "jl", model_digest: D1, prompt: "x" }));
  await n.handleEnvelope(gw.queue.pop());
  assert.equal(gw.results.late.error.code, "unavailable"); assert.equal(gw.events.jl.at(-1).error.code, "unavailable");
}));

test("shutdown abandons a job still waiting for Ollama after the grace period", () => env(async (gw, ol, n) => {
  ol.loaded.add("llama3.2:1b"); ol.hang = 3; n.cfg.heartbeat_interval_s = 0.05;
  const ex: any = n.executor; const orig = ex.waitIdle.bind(ex); ex.waitIdle = () => orig(0.3); // shorter grace for the test
  gw.send(cmd("r", "run_inference", { job_id: "jh", model_digest: D1, prompt: "x" }));
  const done = n.run();
  assert.ok(await waitFor(() => (gw.events.jh ?? []).some((e) => e.type === "scheduled")));
  const t0 = Date.now(); n.shutdown();
  assert.equal(await done, 0); assert.ok(Date.now() - t0 < 2000);
  assert.equal(n.drained, false); assert.equal(n.executor.activeJobs(), 1);
}));

test("terminal events and command results are retried (bounded; 4xx final)", () => env(async (gw, ol, n) => {
  const lc = await import("../src/lifecycle.js"); const sleep = lc.timing.sleep; lc.timing.sleep = async () => {};
  try {
    ol.loaded.add("llama3.2:1b"); await n.cycle();
    gw.failTerminal = 1; gw.failResults = 1;
    gw.send(cmd("r1", "run_inference", { job_id: "j1", model_digest: D1, prompt: "a b" })); await n.cycle();
    assert.ok(await waitFor(() => (gw.events.j1 ?? []).some((e) => e.type === "completed")));
    assert.equal(gw.terminalAttempts.j1, 2); assert.equal(gw.resultAttempts.r1, 2);
    gw.failTerminal = 5; gw.failStatus = 503;
    gw.send(cmd("r2", "run_inference", { job_id: "j2", model_digest: D1, prompt: "a b" })); await n.cycle();
    assert.ok(await waitFor(() => gw.terminalAttempts.j2 === 3)); await new Promise((r) => setTimeout(r, 200));
    assert.equal(gw.terminalAttempts.j2, 3); assert.ok(!gw.events.j2.some((e) => e.type === "completed"));
    gw.failTerminal = 1; gw.failStatus = 404;
    gw.send(cmd("r3", "run_inference", { job_id: "j3", model_digest: D1, prompt: "a b" })); await n.cycle();
    assert.ok(await waitFor(() => gw.terminalAttempts.j3 === 1)); await new Promise((r) => setTimeout(r, 200));
    assert.equal(gw.terminalAttempts.j3, 1);
  } finally { lc.timing.sleep = sleep; gw.failTerminal = 0; }
}));

test("reconnect backoff is jittered and doubles", () => env(async (gw, ol, n) => {
  await gw.close(); gw.server.close = ((cb?: any) => { cb?.(); return gw.server; }) as any;
  const waits: number[] = []; const rnd = Math.random; Math.random = () => 0.5;
  (n as any).sleep = async (s: number) => { waits.push(s); if (waits.length >= 4) n.shutdown(); };
  try { assert.equal(await n.run(), 0); } finally { Math.random = rnd; }
  assert.deepEqual(waits, [0.75, 1.5, 3, 6]);
}));

test("real ollama (opt-in)", { skip: !process.env.P2P_REAL_OLLAMA }, async () => {
  const c = new OllamaClient("http://127.0.0.1:11434");
  assert.ok(await c.alive());
  for (const t of await c.tags()) assert.equal(t.digest.length, 64);
});

test("platform_file is sent as platform in capabilities", () => env(async (gw, ol, n) => {
  const { writeFileSync } = await import("node:fs");
  await n.cycle();
  assert.equal(gw.capabilities.platform, undefined);
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-plat-"));
  const pf = path.join(dir, "platform.json");
  writeFileSync(pf, JSON.stringify({ capabilities_version: 1, os: { family: "linux", arch: "amd64" } }));
  const n2 = new Node({ ...n.cfg, platform_file: pf, identity_key_file: path.join(dir, "k2") });
  try {
    await n2.cycle();
    assert.equal(gw.capabilities.platform.os.family, "linux");
  } finally { n2.shutdown(); }
  writeFileSync(pf, '{"capabilities_version": 2}');
  assert.throws(() => new Node({ ...n.cfg, platform_file: pf, identity_key_file: path.join(dir, "k3") }));
}));

// ---- NODE-SPEC 4.1: model disk quota on the load_model pull path ----
const GIB = 2 ** 30;
async function pullEnv(quotaGb: number, used: number, fn: (gw: MockGateway, ol: MockOllama, n: Node) => Promise<void>) {
  const gw = await new MockGateway().start();
  const ol = await new MockOllama({ "llama3.2:1b": D1 }).start();
  ol.sizes["llama3.2:1b"] = used;
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-"));
  const cfg = parse(JSON.stringify({ node_name: "t", gateway_url: gw.url, gateway_id: "gw-1", gateway_public_key_hex: gw.pub.toString("hex"),
    identity_key_file: path.join(dir, "k"), ollama_url: ol.url, status_listen: "", hardware: { cpu_cores: 4, ram_gb: 16, gpus: [] },
    max_cpu_util_pct: 100, max_ram_util_pct: 100, allow_pull: true, max_model_disk_gb: quotaGb }));
  const n = new Node(cfg);
  try { await fn(gw, ol, n); } finally { n.shutdown(); await gw.close(); await ol.close(); }
}
const layer = (d: string, total: number, done = 0) => ({ status: "pulling", digest: "sha256:" + d, total, completed: done });
const LA = "a".repeat(64), PD = "e".repeat(64), OK = { status: "success" };
const crossing = [{ status: "pulling manifest" }, layer(LA, GIB + 1), ...Array.from({ length: 20 }, (_, i) => layer(LA, GIB + 1, i)), OK];
// Same cases as the Python node's test_pull_disk_quota and the Go node's TestPullDiskQuota:
// [name, quota GB, used, events, pulled size, code, message, installed, deleted, pulled]
const pullCases: [string, number, number, any[], number, string, string, boolean, boolean, boolean][] = [
  ["no quota", 0, 0, [OK], 1000, "permission_denied", "disk_quota_unset", false, false, false],
  ["installed models fill the quota", 1, GIB, [OK], 1000, "resource_exhausted", "disk_quota_exceeded", false, false, false],
  ["layer crosses the quota", 2, GIB, crossing, 1000, "resource_exhausted", "disk_quota_exceeded", false, false, true],
  ["ollama error", 5, 0, [{ status: "pulling manifest" }, { error: "pull model manifest: file does not exist" }], 1000, "internal", "pull failed", false, false, true],
  ["result above the quota is deleted", 2, GIB, [layer(LA, 10), OK], GIB + 1, "resource_exhausted", "disk_quota_exceeded", false, true, true],
  ["broken line after success", 5, 0, [OK, { __raw: "not json" }], 1000, "internal", "pull failed", true, false, true],
  ["fits", 2, GIB, [layer(LA, GIB / 2), OK], GIB / 2, "", "", true, false, true],
];
for (const [name, quota, used, events, size, code, msg, installed, deleted, pulled] of pullCases)
  test(`pull disk quota: ${name}`, () => pullEnv(quota, used, async (gw, ol, n) => {
    ol.pullEvents = events; ol.pullSize = size; ol.pullDelay = 0.02;
    await n.cycle();
    const start = Date.now();
    gw.send(cmd("p", "load_model", { model: { name: "llama3.1:8b", digest: PD } }));
    await n.cycle();
    assert.ok(await waitFor(() => gw.results.p !== undefined), "no result");
    const elapsed = Date.now() - start;
    const r = gw.results.p;
    if (!code) { assert.equal(r.ok, true, JSON.stringify(r)); assert.ok(ol.loaded.has("llama3.1:8b"), "loaded"); }
    else { assert.deepEqual(r.error, { code, message: msg }); assert.ok(!ol.loaded.has("llama3.1:8b"), "not loaded"); }
    assert.equal("llama3.1:8b" in ol.installed, installed, "installed");
    const pulls = ol.requests.filter(([p]) => p === "/api/pull");
    assert.equal(pulls.length, pulled ? 1 : 0, "pulls");
    for (const [, b] of pulls) assert.deepEqual(b, { model: "llama3.1:8b", stream: true });
    assert.equal(ol.requests.filter(([p]) => p === "/api/delete").length, deleted ? 1 : 0, "deletes");
    // SECURITY: stopped at the first layer report, not after the 20 progress lines that follow (CWE-400).
    if (name === "layer crosses the quota") assert.ok(elapsed < 20 * 20, `read the whole stream (${elapsed} ms)`);
  }));

test("allow_pull without max_model_disk_gb warns at start", async () => {
  const lines: string[] = []; const orig = console.error; console.error = (...a: any[]) => { lines.push(a.join(" ")); };
  try { await pullEnv(0, 0, async () => {}); } finally { console.error = orig; }
  assert.ok(lines.some((l) => l.includes("max_model_disk_gb is 0")), JSON.stringify(lines));
});
