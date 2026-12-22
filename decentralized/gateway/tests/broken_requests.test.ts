// File: decentralized/gateway/tests/broken_requests.test.ts
// Purpose: one request of a stranger never ends the decentralized gateway. Two ways to do that existed until 2026-12-22,
//   both without a key: a request target that a URL parser refuses ("GET // HTTP/1.1"), on the client API, the node
//   listener and the loopback proxy; and, with projects on, a client that broke off in the middle of a chat request,
//   which a phone that loses its connection does by accident (CWE-248, CWE-400, NIST SC-5).
// Inputs: none. Network: loopback only; keys are test values. node:test fails a test on an unhandled rejection.
import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultConfig } from "p2p-gateway/config";
import { GatewayKey } from "p2p-decentralized-protocol";
import { DecentralizedGateway } from "../src/dgateway.js";
import { defaultDConfig } from "../src/config.js";
import { NodeAttach } from "../src/node_attach.js";

const BROKEN = ["//", "///", "//:x", "//[", "/\\", "http://", "//x/v1/admin/decentralized"];

/** Sends bytes as they are; `cut` breaks the connection off 100 ms later instead of waiting for the answer. */
function raw(port: number, text: string, cut = false): Promise<string> {
  return new Promise((ok) => {
    let a = "";
    const s = net.connect(port, "127.0.0.1", () => { s.write(text); if (cut) setTimeout(() => s.destroy(), 100); });
    s.on("data", (b) => { a += b; }); s.on("close", () => ok(a)); s.on("error", () => ok(a));
  });
}
const get = (target: string) => `GET ${target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`;
const post = (target: string) => `POST ${target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}`;

function gateway(dir: string): DecentralizedGateway {
  const c = { ...defaultConfig(), adminKey: "admin-key-0123456789abcdef", enrollToken: "enroll-token-0123456789", signingKey: "sign-key-for-tests", ipRateRps: 1000, ipRateBurst: 1000 };
  return new DecentralizedGateway(c, { ...defaultDConfig(), projectsDir: dir });
}

test("a broken request target is refused and the gateway goes on serving", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dgw-")); const gw = gateway(dir); const port = await gw.listen(0, "127.0.0.1");
  try {
    for (const t of BROKEN) {
      assert.match(await raw(port, get(t)), /^HTTP\/1\.1 400 /, t);
      assert.match(await raw(port, get("/health")), /^HTTP\/1\.1 200 /, `alive after ${t}`);
    }
  } finally { await gw.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("the node listener and its loopback proxy answer 404 to a broken request target", async () => {
  const gw = gateway("");
  const na = new NodeAttach(gw, new GatewayKey(randomBytes(32)), { listen: "127.0.0.1:0", keyFile: "", allowedPeers: [], tlsCert: "", tlsKey: "", allowInsecureHttp: false });
  const port = await na.start();
  const proxy = (na as unknown as { proxyPort: number }).proxyPort;
  try {
    for (const p of [port, proxy]) for (const t of BROKEN) assert.match(await raw(p, post(t)), /^HTTP\/1\.1 404 /, t);
  } finally { await na.close(); await gw.close(); }
});

test("a client that breaks off in the middle of a chat request stops nothing", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dgw-")); const gw = gateway(dir); const port = await gw.listen(0, "127.0.0.1");
  const log = console.error; const seen: unknown[][] = [];
  console.error = (...a: unknown[]) => { seen.push(a); };
  try {
    await raw(port, `POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"model"`, true);
    await new Promise((r) => setTimeout(r, 100));
    assert.match(await raw(port, get("/health")), /^HTTP\/1\.1 200 /);
    assert.equal(seen.length, 0, "a lost connection is no fault of the gateway and fills no log");
  } finally { console.error = log; await gw.close(); rmSync(dir, { recursive: true, force: true }); }
});
