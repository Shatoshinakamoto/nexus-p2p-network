// Tests of the job log lines (src/joblog.ts, NODE-SPEC 12): the shared "job_log" vectors (which gateway request ids
// are kept, CWE-117/CWE-113), ids and outcomes only (CWE-532), a forged newline cannot start a fake line, and a real
// run_inference through the node against the mock gateway writes both lines with the gateway's request id.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gatewayRequestId, logJobAccepted, logJobEnded, setJobLogSink, setJobJson } from "../src/joblog.js";
import { parse } from "../src/config.js";
import { Node } from "../src/node.js";
import { MockGateway, MockOllama, waitFor } from "./mocks.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(path.join(here, "..", "..", "..", "spec", "vectors.json"), "utf8")).job_log;
const D1 = "1".repeat(64);

function capture(): { lines: string[]; restore: () => void } {
  const lines: string[] = [];
  const old = setJobLogSink((l) => lines.push(l));
  return { lines, restore: () => { setJobLogSink(old); } };
}

test("job_log vectors: gateway request id", () => {
  for (const [v, want] of V.gateway_request_id) assert.equal(gatewayRequestId(v), want, JSON.stringify(v));
});

test("job log lines hold ids and outcomes only", () => {
  const c = capture();
  try {
    logJobAccepted("j1", { gateway_request_id: "req-0123456789abcdef", messages: "SECRET PROMPT" });
    logJobAccepted("j2\nFAKE", { gateway_request_id: "bad id\n" });
    logJobEnded("j1", { type: "completed", tokens: 3 });
    logJobEnded("j2", { type: "error", error: { code: "resource_exhausted\nX", message: "SECRET" } });
    logJobEnded("j3", { type: "error" });
  } finally { c.restore(); }
  assert.deepEqual(c.lines, [
    "job j1 accepted (gateway request req-0123456789abcdef)",
    "job j2FAKE accepted (gateway request -)",
    "job j1 ended: completed",
    "job j2 ended: error resource_exhaustedX",
    "job j3 ended: error unknown",
  ]);
  assert.ok(!c.lines.join("\n").includes("SECRET"));
});

test("a run through the node writes both lines", async () => {
  const gw = await new MockGateway().start();
  const ol = await new MockOllama({ "llama3.2:1b": D1 }).start();
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-"));
  const n = new Node(parse(JSON.stringify({ node_name: "t", gateway_url: gw.url, gateway_id: "gw-1",
    gateway_public_key_hex: gw.pub.toString("hex"), identity_key_file: path.join(dir, "k"), ollama_url: ol.url,
    status_listen: "", hardware: { cpu_cores: 4, ram_gb: 16, gpus: [] }, max_cpu_util_pct: 100, max_ram_util_pct: 100 })));
  const c = capture();
  try {
    await n.cycle(); ol.loaded.add("llama3.2:1b");
    gw.send({ command_id: "c1", type: "run_inference", run_inference: { job_id: "jx", model_digest: D1, prompt: "SECRET PROMPT",
      options: { max_tokens: 4 }, gateway_request_id: "req-00112233aabbccdd" } });
    await n.cycle();
    assert.ok(await waitFor(() => c.lines.some((l) => l.startsWith("job jx ended:"))));
    assert.equal(gw.results.c1.ok, true);
    assert.ok(c.lines.includes("job jx accepted (gateway request req-00112233aabbccdd)"), c.lines.join("\n"));
    assert.ok(!c.lines.join("\n").includes("SECRET"));
  } finally { c.restore(); n.shutdown(); await gw.close(); await ol.close(); }
});

// PRC-H-02: with JSON logs on the job lines are JSON objects carrying the structured fields event_id, peer_id, job_id,
// stage_id, model_digest and the timing fields of the ended line. A peer-influenced id is not written (CWE-117), and
// content (the prompt) is never present (CWE-532).
test("structured job log fields in JSON mode (PRC-H-02)", async () => {
  const gw = await new MockGateway().start();
  const ol = await new MockOllama({ "llama3.2:1b": D1 }).start();
  const dir = mkdtempSync(path.join(os.tmpdir(), "p2pnode-"));
  const n = new Node(parse(JSON.stringify({ node_name: "t", gateway_url: gw.url, gateway_id: "gw-1",
    gateway_public_key_hex: gw.pub.toString("hex"), identity_key_file: path.join(dir, "k"), ollama_url: ol.url,
    status_listen: "", hardware: { cpu_cores: 4, ram_gb: 16, gpus: [] }, max_cpu_util_pct: 100, max_ram_util_pct: 100 })));
  const c = capture();
  setJobJson(true);
  try {
    await n.cycle(); ol.loaded.add("llama3.2:1b");
    gw.send({ command_id: "c1", type: "run_inference", run_inference: { job_id: "jx", model_digest: D1,
      prompt: "SECRET PROMPT", options: { max_tokens: 4 }, gateway_request_id: "req-00112233aabbccdd", stage_id: "stg-1" } });
    await n.cycle();
    assert.ok(await waitFor(() => c.lines.some((l) => l.includes("ended"))));
    const objs = c.lines.filter((l) => l.startsWith("{")).map((l) => JSON.parse(l));
    assert.ok(objs.length >= 2, "expected at least the accepted and ended JSON lines");
    const acc = objs.find((o) => o.msg.includes("accepted"));
    const end = objs.find((o) => o.msg.includes("ended"));
    for (const f of ["event_id", "peer_id", "job_id", "stage_id", "model_digest", "gateway_request_id"]) {
      assert.ok(f in acc, `accepted line missing ${f}`);
      assert.ok(f in end, `ended line missing ${f}`);
    }
    assert.equal(acc.stage_id, "stg-1");
    assert.equal(acc.model_digest, D1);
    assert.match(String(acc.peer_id), /^[0-9a-f]+$/); // the node's own 32-hex ed25519 fingerprint, set at registration
    assert.ok("duration_ms" in end, "ended line carries duration_ms");
    assert.ok(!c.lines.join("\n").includes("SECRET"), "prompt content is never logged");
  } finally { setJobJson(false); c.restore(); n.shutdown(); await gw.close(); await ol.close(); }
});
