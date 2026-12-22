// File: decentralized/gateway/tests/advert_send.test.ts
// Purpose: the advertisement POST's address check and error reporting (PC finding 2026-12-12, docker-hub-site: every
//   Compose address is private, the advert was refused at connect time and the error was swallowed, last_status 0).
// Covers: production still refuses private and loopback directories (CWE-918); DGW_DISCOVERY_PRIVATE_ALLOW (INSECURE —
//   DEV ONLY) opens only the listed ranges, never loopback, never ranges wider than /16 or /48; a failed send is kept as
//   a fixed reason word in the admin view and logged once per reason (CWE-117, CWE-532, CWE-779).
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Registry } from "p2p-gateway/core";
import { Advertiser, directoryLookup, sendErrorReason } from "../src/advertiser.js";
import { AllowList } from "../src/allow.js";
import { dConfigFromEnv, defaultDConfig, DConfigError, type DecentralizedConfig } from "../src/config.js";

/** Runs a lookup for an IP literal (no DNS traffic) and resolves with the error code or "ok". */
function look(fn: ReturnType<typeof directoryLookup>, host: string): Promise<string> {
  return new Promise((ok) => (fn as any)(host, { all: false }, (err: NodeJS.ErrnoException | null) => ok(err ? String(err.code) : "ok")));
}
const allow = (...e: string[]) => new AllowList(e, "DGW_DISCOVERY_PRIVATE_ALLOW", false, [16, 48]);

test("production lookup refuses private and loopback directory addresses", async () => {
  const f = directoryLookup(false, null);
  for (const h of ["10.1.2.3", "172.29.71.5", "192.168.1.1", "127.0.0.1"]) assert.equal(await look(f, h), "EADDRNOTALLOWED", h);
  assert.equal(await look(f, "8.8.8.8"), "ok");
});

test("DGW_DISCOVERY_PRIVATE_ALLOW opens only the listed range and never loopback", async () => {
  const f = directoryLookup(false, allow("172.29.71.0/24", "127.0.0.1"));
  assert.equal(await look(f, "172.29.71.5"), "ok");
  assert.equal(await look(f, "172.29.72.5"), "EADDRNOTALLOWED", "outside the range");
  assert.equal(await look(f, "10.0.0.1"), "EADDRNOTALLOWED");
  assert.equal(await look(f, "127.0.0.1"), "EADDRNOTALLOWED", "loopback stays refused even when listed");
  assert.equal(await look(f, "8.8.8.8"), "ok", "public addresses are unaffected");
  // Cloud metadata addresses stay refused even when their range is listed (CWE-918).
  const meta = directoryLookup(false, allow("169.254.0.0/16", "100.100.100.0/24", "fd00:ec2::/48"));
  for (const ip of ["169.254.169.254", "100.100.100.200", "fd00:ec2::254"]) assert.equal(await look(meta, ip), "EADDRNOTALLOWED", ip);
  assert.equal(await look(meta, "100.100.100.7"), "ok", "the rest of a listed range");
});

test("config: the range list is validated and over-broad ranges are refused", () => {
  const base = { DGW_DISCOVERY_ADVERTISE: "on", DGW_DISCOVERY_DIRECTORIES: "https://directory.example", DGW_DISCOVERY_KEY_FILE: "/tmp/k",
    DGW_DISCOVERY_PUBLIC_URL: "https://site.example" };
  assert.deepEqual(dConfigFromEnv({ ...base }).discoveryPrivateAllow, [], "off by default");
  assert.deepEqual(dConfigFromEnv({ ...base, DGW_DISCOVERY_PRIVATE_ALLOW: "172.29.71.0/24" }).discoveryPrivateAllow, ["172.29.71.0/24"]);
  for (const bad of ["10.0.0.0/8", "0.0.0.0/0", "fd00::/8", "directory", "172.29.71.0/x", "172.29.71.0/24/1"])
    assert.throws(() => dConfigFromEnv({ ...base, DGW_DISCOVERY_PRIVATE_ALLOW: bad }), DConfigError, bad);
});

test("sendErrorReason maps codes to fixed words and never returns message text", () => {
  const e = (code: string) => Object.assign(new Error("secret detail\nwith a newline"), { code });
  assert.equal(sendErrorReason(e("EADDRNOTALLOWED")), "address_not_allowed");
  assert.equal(sendErrorReason(e("ECONNREFUSED")), "connection_refused");
  assert.equal(sendErrorReason(e("ERR_TLS_CERT_ALTNAME_INVALID")), "tls_name_mismatch");
  assert.equal(sendErrorReason(new Error("timeout")), "timeout");
  assert.equal(sendErrorReason(e("SOMETHING_ELSE")), "send_failed");
});

test("a refused send is kept as last_error and logged once per reason; success clears it", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "adv-"));
  const posts: string[] = [];
  const srv = http.createServer((req, res) => { req.resume(); req.on("end", () => { posts.push("x"); res.writeHead(201); res.end("{}"); }); });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  const port = (srv.address() as any).port;
  // A name, not an IP literal: Node's http skips the lookup hook for literals (the config refuses private literals).
  const url = `http://localhost:${port}`;
  const cfg: DecentralizedConfig = { ...defaultDConfig(), advertise: true, directories: [url], keyFile: path.join(dir, "k"),
    publicUrl: "https://site.example", attachUrl: "https://site.example", intervalSec: 600 };
  const errs: string[] = []; const logs: string[] = [];
  const oe = console.error, ol = console.log;
  console.error = (m: string) => { errs.push(String(m)); }; console.log = (m: string) => { logs.push(String(m)); };
  try {
    // Production settings: the loopback directory is refused at connect time.
    const a = new Advertiser(cfg, new Registry([["edge", 0]], 30), { nodeGatewayId: "pending", nodePublicKeyHex: "00".repeat(32) });
    await a.publishOnce(); await a.publishOnce();
    assert.equal(posts.length, 0, "nothing reached the private directory");
    assert.equal(a.dirs[0].lastStatus, 0);
    assert.equal(a.dirs[0].lastError, "address_not_allowed");
    const st = a.status() as any;
    assert.equal(st.directories[0].last_error, "address_not_allowed");
    assert.equal(errs.filter((m) => m.includes("address_not_allowed")).length, 1, "logged once, not every interval");
    assert.ok(errs[0].includes("DGW_DISCOVERY_PRIVATE_ALLOW"), "the log line says how a test stack opts in");
    assert.ok(!errs.join("\n").includes("\n"), "one line per log entry");
    // The lab switch (allowPrivate, tests only) reaches it: the error clears and success is logged once.
    const b = new Advertiser({ ...cfg, directories: [`http://127.0.0.1:${port}`] }, new Registry([["edge", 0]], 30), { nodeGatewayId: "pending", nodePublicKeyHex: "00".repeat(32) }, true);
    await b.publishOnce();
    assert.equal(b.dirs[0].lastStatus, 201);
    assert.equal(b.dirs[0].lastError, "");
    assert.equal(logs.filter((m) => m.includes("accepted")).length, 1);
  } finally { console.error = oe; console.log = ol; srv.close(); rmSync(dir, { recursive: true, force: true }); }
});
