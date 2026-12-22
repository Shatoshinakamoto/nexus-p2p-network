// File: decentralized/gateway/tests/peers.test.ts
// Purpose: tests of the admin overview and the peer view: another gateway found through a directory, verified, probed and
//   listed with measured latency; forged adverts and bad probes excluded; self skipped; blocked addresses refused.
// INSECURE - DEV ONLY: allowPrivate lets the lab use loopback http servers; production never sets it.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultConfig } from "p2p-gateway/config";
import { DecentralizedGateway } from "../src/dgateway.js";
import { defaultDConfig, dConfigFromEnv, DConfigError } from "../src/config.js";
import { loadHistory, PeerView, safeGet } from "../src/peers.js";

const ADMIN = "admin-key-0123456789abcdef";
const freePort = (): Promise<number> => new Promise((ok) => { const s = net.createServer(); s.listen(0, "127.0.0.1", () => { const p = (s.address() as net.AddressInfo).port; s.close(() => ok(p)); }); });
const cfg = () => { const c = defaultConfig(); c.adminKey = ADMIN; c.enrollToken = "enroll-token-0123456789"; c.signingKey = "sign"; c.ipRateRps = 1000; c.ipRateBurst = 1000; return c; };

function directory() {
  const adverts: string[] = [];
  const srv = http.createServer((req, res) => {
    const ch: Buffer[] = []; req.on("data", (c) => ch.push(c));
    req.on("end", () => {
      if (req.method === "POST") { adverts.push(Buffer.concat(ch).toString()); res.writeHead(201); res.end("{}"); return; }
      res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ adverts }));
    });
  });
  return new Promise<{ srv: http.Server; url: string; adverts: string[] }>((ok) => srv.listen(0, "127.0.0.1", () => ok({ srv, url: `http://127.0.0.1:${(srv.address() as net.AddressInfo).port}`, adverts })));
}

async function remoteGateway(dirUrl: string, dir: string, name: string) {
  const port = await freePort(); const url = `http://127.0.0.1:${port}`;
  const g = new DecentralizedGateway(cfg(), { ...defaultDConfig(), advertise: true, directories: [dirUrl], keyFile: path.join(dir, name), publicUrl: url, attachUrl: url, region: "eu" }, true);
  g.registry.register("rn", "gpu", 24, 32, 8, "http://127.0.0.1:9", ["llama3.2:1b"], false, true, "trusted");
  await g.listen(port, "127.0.0.1");
  return g;
}

test("admin overview lists own nodes and a verified, probed peer; it needs the admin key", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dgw-pe-")); const d = await directory();
  const remote = await remoteGateway(d.url, dir, "remote.key");
  const mine = new DecentralizedGateway(cfg(), { ...defaultDConfig(), peerDirectories: [d.url] }, true);
  mine.registry.register("my-node", "gpu", 16, 32, 8, "http://127.0.0.1:9", ["m1", "m2"], false, true, "private");
  const port = await mine.listen(0, "127.0.0.1");
  try {
    await remote.advertiser!.publishOnce();
    assert.equal((await fetch(`http://127.0.0.1:${port}/v1/admin/overview`)).status, 401);
    const r = await (await fetch(`http://127.0.0.1:${port}/v1/admin/overview/refresh`, { method: "POST", headers: { Authorization: "Bearer " + ADMIN } })).json() as any;
    assert.equal(r.own.nodes_total, 1); assert.equal(r.own.nodes[0].name, "my-node"); assert.equal(r.own.nodes[0].trust, "private");
    assert.ok(!JSON.stringify(r).includes("127.0.0.1:9"), "node endpoints must not appear");
    assert.equal(r.peers.list.length, 1);
    const p = r.peers.list[0];
    assert.equal(p.gateway_id, remote.advertiser!.key.id); assert.equal(typeof p.median_ms, "number"); assert.deepEqual(p.models, ["llama3.2:1b"]);
    assert.deepEqual(p.nodes, { private: 0, trusted: 1, public: 0 }); assert.ok(p.probe_ok >= 1); assert.equal(p.probe_fail, 0); assert.equal(p.region, "eu");
    // a second refresh accumulates the observed counts
    const before = mine.peers!.list()[0].probe_ok; await mine.peers!.refresh(); assert.equal(mine.peers!.list()[0].probe_ok, before + 1);
    // overview without peers configured says so
    const lone = new DecentralizedGateway(cfg()); const lp = await lone.listen(0, "127.0.0.1");
    const lo = await (await fetch(`http://127.0.0.1:${lp}/v1/admin/overview`, { headers: { Authorization: "Bearer " + ADMIN } })).json() as any;
    assert.equal(lo.peers.enabled, false); assert.deepEqual(lo.peers.list, []);
    // attach and advice are reported off when not configured
    assert.deepEqual(lo.attach, { enabled: false }); assert.deepEqual(lo.federation, { enabled: false }); assert.deepEqual(lo.advice, { enabled: false, model: "" });
    assert.equal((await fetch(`http://127.0.0.1:${lp}/v1/admin/overview/refresh`, { method: "POST", headers: { Authorization: "Bearer " + ADMIN } })).status, 404);
    await lone.close();
  } finally { await mine.close(); await remote.close(); d.srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("forged adverts, a bad probe and the gateway itself are not listed as healthy peers", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dgw-pe-")); const d = await directory();
  const good = await remoteGateway(d.url, dir, "good.key");
  const self = new DecentralizedGateway(cfg(), { ...defaultDConfig(), advertise: true, directories: [d.url], keyFile: path.join(dir, "self.key"), publicUrl: "http://127.0.0.1:1", attachUrl: "http://127.0.0.1:1", peerDirectories: [d.url] }, true);
  try {
    await good.advertiser!.publishOnce(); await self.advertiser!.publishOnce();
    const forged = d.adverts[0].replace('"region":"eu"', '"region":"xx"'); d.adverts.push(forged, "{not json", "x".repeat(5000));
    const dead = await remoteGateway(d.url, dir, "dead.key"); await dead.advertiser!.publishOnce();
    await dead.close(); // its advert stays in the directory but the probe cannot be answered
    await self.peers!.refresh();
    const byId = new Map(self.peers!.list().map((p) => [p.gateway_id, p]));
    assert.ok(!byId.has(self.advertiser!.key.id), "self skipped");
    assert.equal(typeof byId.get(good.advertiser!.key.id)!.median_ms, "number");
    assert.equal(byId.get(dead.advertiser!.key.id)!.median_ms, null); assert.equal(byId.get(dead.advertiser!.key.id)!.probe_fail, 1);
    assert.ok(Object.values(self.peers!.lastErrors).some((e) => e.split(",").includes("bad_signature")), JSON.stringify(self.peers!.lastErrors));
    assert.ok(![...byId.values()].some((p) => p.region === "xx"), "forged advert not listed");
  } finally { await self.close(); await good.close(); d.srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("blocked addresses and oversized or redirecting answers are refused", async () => {
  let hits = 0;
  const srv = http.createServer((q, r) => { hits++; if (q.url === "/redir") { r.writeHead(302, { Location: "http://127.0.0.1:1/" }); r.end(); } else { r.writeHead(200); r.end("x".repeat(500)); } });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  const base = `http://127.0.0.1:${(srv.address() as net.AddressInfo).port}`;
  try {
    // SECURITY: an address and a name that lead inside are refused before a request is sent (the ranges: protocol tests).
    for (const u of [base, base.replace("127.0.0.1", "localhost"), base.replace("127.0.0.1", "[::ffff:127.0.0.1]")]) await assert.rejects(safeGet(u + "/ok", 1000), /request failed/, u);
    assert.equal(hits, 0);
    await assert.rejects(safeGet(base + "/redir", 100, true), /status 302/);
    await assert.rejects(safeGet(base + "/big", 100, true), /too large|request failed/);
    assert.equal((await safeGet(base + "/ok", 1000, true)).length, 500);
  } finally { srv.close(); }
});

test("DGW_PEER_DIRECTORIES rules", () => {
  assert.deepEqual(dConfigFromEnv({}).peerDirectories, []);
  assert.deepEqual(dConfigFromEnv({ DGW_PEER_DIRECTORIES: "https://a.example.org, https://b.example.org" }).peerDirectories.length, 2);
  for (const bad of ["http://a.example.org", "https://127.0.0.1", Array.from({ length: 9 }, (_, i) => `https://d${i}.example.org`).join(",")])
    assert.throws(() => dConfigFromEnv({ DGW_PEER_DIRECTORIES: bad }), DConfigError, bad);
});

test("directory outage keeps the last good peers, flagged stale, until their adverts expire; reputation fields are measured here", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dgw-pe-")); const d = await directory();
  const remote = await remoteGateway(d.url, dir, "remote.key");
  let t = Math.floor(Date.now() / 1000);
  const mine = new DecentralizedGateway(cfg(), { ...defaultDConfig(), peerDirectories: [d.url] }, true, () => t);
  await mine.listen(0, "127.0.0.1");
  try {
    await remote.advertiser!.publishOnce();
    await mine.peers!.refresh();
    const p0 = mine.peers!.list()[0];
    assert.equal(p0.stale, false); assert.equal(typeof p0.first_seen_unix, "number"); assert.equal(p0.reliability, null, "fewer than 3 probes: no score");
    await mine.peers!.refresh(); await mine.peers!.refresh();
    assert.equal(mine.peers!.list()[0].reliability, 1);
    // the directory goes away: the peer stays, flagged stale, with its first_seen unchanged
    d.srv.closeAllConnections(); await new Promise<void>((r) => d.srv.close(() => r()));
    await mine.peers!.refresh();
    const p1 = mine.peers!.list();
    assert.equal(p1.length, 1); assert.equal(p1[0].stale, true); assert.equal(p1[0].first_seen_unix, p0.first_seen_unix);
    assert.ok(Object.keys(mine.peers!.lastErrors).length > 0);
    // after the advert's own expiry the stale record is dropped
    t = p1[0].advert_expires_unix + 1;
    await mine.peers!.refresh();
    assert.equal(mine.peers!.list().length, 0);
  } finally { await mine.close(); await remote.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("peer observations survive a restart through the state file; a damaged file is ignored", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "dgw-ps-")); const d = await directory(); const file = path.join(dir, "peers.json");
  const remote = await remoteGateway(d.url, dir, "remote.key");
  try {
    await remote.advertiser!.publishOnce();
    const a = new PeerView([d.url], () => "", true, 3, undefined, file);
    await a.refresh(); await a.refresh(); await a.refresh();
    const p = a.list()[0]; assert.equal(p.probe_ok, 3); assert.equal(p.reliability, 1);
    assert.ok(existsSync(file) && !existsSync(file + ".tmp"));
    if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600);
    const doc = JSON.parse(readFileSync(file, "utf8"));
    assert.deepEqual(Object.keys(doc.peers), [p.gateway_id]); assert.deepEqual(Object.keys(doc.peers[p.gateway_id]).sort(), ["fail", "first", "last", "ok", "recent"]); // ids and counters only

    // a new process: first seen and the counts continue instead of starting over
    const b = new PeerView([d.url], () => "", true, 3, undefined, file);
    await b.refresh();
    const q = b.list()[0]; assert.equal(q.first_seen_unix, p.first_seen_unix); assert.equal(q.probe_ok, 4); assert.equal(q.reliability, 1);

    assert.equal(q.reliability_recent, 1); assert.equal(JSON.parse(readFileSync(file, "utf8")).peers[p.gateway_id].recent, "1111");
    const now = Math.floor(Date.now() / 1000); const id = "ab".repeat(20);

    // a long good history does not hide a peer that went bad lately: lifetime stays high, the last 20 show it
    writeFileSync(file, JSON.stringify({ version: 1, peers: { [p.gateway_id]: { first: now - 90 * 86400, last: now - 60, ok: 5000, fail: 20, recent: "0".repeat(20) } } }));
    const w = new PeerView([d.url], () => "", true, 3, undefined, file); await w.refresh();
    const bad = w.list()[0]; assert.equal(bad.reliability, 1); assert.equal(bad.reliability_recent, 0.05);
    assert.equal(JSON.parse(readFileSync(file, "utf8")).peers[p.gateway_id].recent.length, 20, "window stays at 20");

    // validation: any bad entry drops the whole file
    assert.equal(loadHistory(file, now).size, 1);
    const load = (doc: unknown) => { writeFileSync(file, typeof doc === "string" ? doc : JSON.stringify(doc)); return loadHistory(file, now).size; };
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 2, fail: 1 } } }), 1);
    assert.equal(load("{not json"), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 2, fail: 1, recent: "110" } } }), 1);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 2, fail: 1, recent: "1x0" } } }), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 2, fail: 1, recent: "1".repeat(21) } } }), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 2, fail: 1, recent: 7 } } }), 0);
    assert.equal(load({ version: 2, peers: {} }), 0);
    assert.equal(load({ version: 1, peers: [] }), 0);
    assert.equal(load({ version: 1, peers: { "../x": { first: 1, last: 2, ok: 0, fail: 0 } } }), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: -1, fail: 0 } } }), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 1.5, fail: 0 } } }), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now + 99999, last: now + 99999, ok: 1, fail: 0 } } }), 0); // claims to be seen in the future
    assert.equal(load({ version: 1, peers: { [id]: { first: now, last: now - 5, ok: 1, fail: 0 } } }), 0);
    assert.equal(load({ version: 1, peers: { [id]: { first: now - 10, last: now, ok: 1, fail: 0 }, ["cd".repeat(20)]: "x" } }), 0);
    assert.equal(load("x".repeat((1 << 20) + 1)), 0);
    assert.equal(loadHistory(path.join(dir, "missing.json"), now).size, 0);
    // a view started on a damaged file works and overwrites it with a good one
    writeFileSync(file, "{broken");
    const c = new PeerView([d.url], () => "", true, 3, undefined, file); await c.refresh();
    assert.equal(c.list()[0].probe_ok, 1); assert.equal(JSON.parse(readFileSync(file, "utf8")).version, 1);

    // config: the path must be absolute
    assert.throws(() => dConfigFromEnv({ DGW_PEER_STATE_FILE: "peers.json" } as NodeJS.ProcessEnv), DConfigError);
  } finally { await remote.close(); d.srv.close(); rmSync(dir, { recursive: true, force: true }); }
});
