// File: decentralized/gateway-core/tests/request_target.test.ts
// Purpose: one request of a stranger never ends the gateway: request targets that a URL parser refuses, a path that starts
//   with two slashes, and a handler that throws are each answered on their own while the gateway goes on serving
//   (CWE-248, CWE-400, CWE-436, NIST SC-5). Before 2026-12-22 the first case ended the whole process.
// Inputs: none. Network: loopback only. An unhandled rejection makes node:test fail the running test, so a regression of
//   the process-ending kind cannot pass unnoticed.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { defaultConfig } from "../src/config.js";
import { requestUrl } from "../src/request_target.js";
import { Gateway } from "../src/server.js";

const ADMIN = "admin-key-0123456789abcdef"; // test value, not a real key

/** Targets nobody may stop the gateway with. The last two hide an admin path from a proxy that filters by path. */
const BROKEN = ["//", "///", "//:x", "//[", "//%zz", "/\\", "/\\evil.example/health", "http://", "http://[/", "//x/v1/admin/keys", "/\\x/v1/admin/keys"];

function gateway(cls = Gateway): Gateway {
  return new cls({ ...defaultConfig(), adminKey: ADMIN, enrollToken: "enroll-token-0123456789", signingKey: "sign-key-for-tests", ipRateRps: 1000, ipRateBurst: 1000 });
}

/** Sends one request line exactly as written (fetch would tidy it up) and returns the whole answer; "" when there was none. */
function raw(port: number, target: string): Promise<string> {
  return new Promise((ok) => {
    let a = "";
    const s = net.connect(port, "127.0.0.1", () => s.write(`GET ${target} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${ADMIN}\r\nConnection: close\r\n\r\n`));
    s.on("data", (b) => { a += b; }); s.on("close", () => ok(a)); s.on("error", () => ok(a));
  });
}

test("a request target is read without a throw, and only a path with one leading slash or a full address counts", () => {
  for (const t of BROKEN) assert.equal(requestUrl(t), null, t);
  assert.equal(requestUrl(undefined)!.pathname, "/");
  assert.equal(requestUrl("/v1/models?x=//y")!.pathname, "/v1/models");
  assert.equal(requestUrl("/v1//models")!.pathname, "/v1//models");
  assert.equal(requestUrl("/v1/jobs?after=3")!.searchParams.get("after"), "3");
  // RFC 9112 section 3.2.2: a server accepts the absolute form, the host in it means nothing here.
  assert.equal(requestUrl("http://gateway.example/v1/models")!.pathname, "/v1/models");
});

test("a broken request target is refused with 400 and the gateway goes on serving", async () => {
  const gw = gateway(); const port = await gw.listen(0, "127.0.0.1");
  try {
    for (const t of BROKEN) {
      const a = await raw(port, t);
      assert.match(a, /^HTTP\/1\.1 400 /, t); // the admin key is right, so the admin paths would have answered 200
      assert.match(a, /exactly one slash/, t);
      assert.match(await raw(port, "/health"), /^HTTP\/1\.1 200 /, `alive after ${t}`);
    }
  } finally { await gw.close(); }
});

test("a handler that throws answers 500, or closes a started answer, and the gateway goes on serving", async () => {
  class Faulty extends Gateway {
    override async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
      if (req.url === "/early") throw new Error("a detail nobody outside may read");
      if (req.url === "/late") { res.writeHead(200, { "Content-Length": "10" }); res.write("half"); throw new Error("late"); }
      return super.handle(req, res);
    }
  }
  const gw = gateway(Faulty); const port = await gw.listen(0, "127.0.0.1");
  const log = console.error; const seen: unknown[][] = [];
  console.error = (...a: unknown[]) => { seen.push(a); };
  try {
    const early = await raw(port, "/early");
    assert.match(early, /^HTTP\/1\.1 500 /);
    assert.doesNotMatch(early, /detail/, "the client never sees the reason (CWE-209)");
    assert.match(await raw(port, "/late"), /half$/);
    assert.match(await raw(port, "/health"), /^HTTP\/1\.1 200 /);
    assert.equal(seen.length, 2, "both are in the gateway's own log");
  } finally { console.error = log; await gw.close(); }
});
