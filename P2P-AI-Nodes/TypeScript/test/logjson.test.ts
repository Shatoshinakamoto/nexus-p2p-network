// Tests of the opt-in JSON logs (src/logjson.ts, PRC-B-17): fields ts/level/msg, one line per call, log injection
// cannot forge a second line (CWE-117), Error stacks are not logged (CWE-532), only flag or env "1" enables it.
import test from "node:test";
import assert from "node:assert/strict";
import { enableJsonLogs, jsonLogLine, jsonLogsWanted } from "../src/logjson.js";

test("fields and one line", () => {
  const o = JSON.parse(jsonLogLine("warn", ["hello %s", "x"], new Date(0)));
  assert.deepEqual(o, { ts: "1970-01-01T00:00:00.000Z", level: "warn", msg: "hello x" });
});

test("log injection cannot forge a line", () => {
  const evil = 'a"\r\n{"ts":"x","level":"error","msg":"forged"}\x00\x1b[31m \u007f';
  const line = jsonLogLine("info", ["peer said", evil]);
  assert.ok(!new RegExp("[\x00-\x1f\x7f\u2028\u2029]").test(line), "no raw control chars");
  assert.equal(JSON.parse(line).msg, "peer said " + evil);
});

test("Error stacks are not logged", () => {
  const e = new Error("boom"); e.stack = "Error: boom\n    at /secret/path:1:1";
  const line = jsonLogLine("error", ["failed:", e]);
  assert.ok(!line.includes("/secret/path"));
  assert.ok(line.includes("boom"));
});

test("enableJsonLogs redirects console.error and restores", () => {
  const out: string[] = [];
  const orig = console.error;
  const restore = enableJsonLogs((l) => out.push(l));
  console.error("a\nb");
  restore();
  assert.equal(console.error, orig);
  assert.equal(out.length, 1);
  assert.equal(JSON.parse(out[0]).msg, "a\nb");
});

test("wanted: allow-list", () => {
  assert.equal(jsonLogsWanted(false, { P2P_NODE_LOG_JSON: "yes" }), false);
  assert.equal(jsonLogsWanted(false, { P2P_NODE_LOG_JSON: "1" }), true);
  assert.equal(jsonLogsWanted(true, {}), true);
  assert.equal(jsonLogsWanted(false, {}), false);
});
