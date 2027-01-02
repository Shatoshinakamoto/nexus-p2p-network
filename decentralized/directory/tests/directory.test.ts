// Directory tests: hostile publishers (CWE-345, CWE-294, CWE-770, CWE-400), listing, and direct HTTPS (NIST SC-8).
import { test } from "node:test";
import assert from "node:assert/strict";
import { AddressInfo } from "node:net";
import { GatewayKey, signAdvert } from "../../protocol/src/index.js";
import { Store } from "../src/store.js";
import { makeServer, Limiter } from "../src/server.js";

const NOW = 1800000100;
const body = (seq: number, expires = 1800003600) => ({
  endpoints: { api: "https://gw.example.org/", attach: "https://gw.example.org:8090/", probe: "https://gw.example.org/v1/probe" },
  node_gateway_id: "gw-1", node_public_key: "11".repeat(32), seq, issued_at: 1800000000, expires_at: expires, enrollment: "open" as const, offers_public: true, hub_url: "", hub_public_key: "",
  summary: { models: ["m"], nodes: { private: 0, trusted: 0, public: 1 }, region: "eu" }, terms_url: "", contact: "",
});
const k1 = new GatewayKey(Buffer.alloc(32, 1));
const k2 = new GatewayKey(Buffer.alloc(32, 2));

test("store: valid record kept, higher seq replaces, lower or equal refused, expired dropped", () => {
  const s = new Store();
  assert.ok(s.publish(signAdvert(k1, body(5)), NOW).ok);
  assert.deepEqual((s.publish(signAdvert(k1, body(5)), NOW) as any).error, "stale_seq");
  assert.deepEqual((s.publish(signAdvert(k1, body(4)), NOW) as any).error, "stale_seq");
  assert.ok(s.publish(signAdvert(k1, body(6)), NOW).ok);
  assert.equal(s.list(NOW).length, 1);
  assert.equal(s.list(1800003600).length, 0);
});

test("store: forged, tampered and garbage records are refused; cap blocks new ids but not refresh", () => {
  const s = new Store(1);
  const t = signAdvert(k1, body(1)).replace('"offers_public":true', '"offers_public":false');
  assert.equal((s.publish(t, NOW) as any).error, "bad_signature");
  assert.equal((s.publish("garbage", NOW) as any).error, "bad_json");
  assert.ok(s.publish(signAdvert(k1, body(1)), NOW).ok);
  assert.equal((s.publish(signAdvert(k2, body(1)), NOW) as any).error, "full");
  assert.ok(s.publish(signAdvert(k1, body(2)), NOW).ok);
});

test("store: the cached listing changes after a publish and after an expiry, and only then", () => {
  const s = new Store();
  s.publish(signAdvert(k1, body(1)), NOW);
  const a = s.listing(NOW);
  assert.equal(s.listing(NOW + 1), a);
  s.publish(signAdvert(k1, body(2)), NOW);
  const b = s.listing(NOW);
  assert.notEqual(b.etag, a.etag);
  assert.deepEqual(b.list, s.list(NOW));
  const c = s.listing(1800003600);
  assert.equal(c.list.length, 0);
  assert.notEqual(c.etag, b.etag);
});

test("limiter: burst then refuse, refill over time, bounded keys", () => {
  const l = new Limiter(2, 3);
  assert.ok(l.allow("a", 0)); assert.ok(l.allow("a", 0)); assert.ok(!l.allow("a", 0));
  assert.ok(l.allow("a", 31000));
  for (const k of ["b", "c", "d", "e"]) l.allow(k, 0);
});

test("http: publish, list with ETag, size cap, content type, unknown route", async () => {
  const srv = makeServer(new Store(), { now: () => NOW, ratePerMin: 1000 });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const post = (b: string, ct = "application/json") => fetch(base + "/v1/adverts", { method: "POST", headers: { "content-type": ct }, body: b });
    assert.equal((await post(signAdvert(k1, body(1)))).status, 200);
    assert.equal((await post(signAdvert(k1, body(1)))).status, 409);
    assert.equal((await post("x".repeat(5000))).status, 413);
    assert.equal((await post("{}", "text/plain")).status, 415);
    assert.equal((await post("{}")).status, 400);
    const g = await fetch(base + "/v1/adverts");
    const j: any = await g.json();
    assert.equal(j.adverts.length, 1);
    assert.equal(g.headers.get("x-content-type-options"), "nosniff");
    assert.equal((await fetch(base + "/v1/adverts", { headers: { "if-none-match": g.headers.get("etag")! } })).status, 304);
    assert.equal((await fetch(base + "/nope")).status, 404);
    assert.equal((await fetch(base + "/healthz")).status, 200);
  } finally { srv.close(); srv.closeAllConnections(); }
});

test("http: rate limit returns 429", async () => {
  const srv = makeServer(new Store(), { now: () => NOW, ratePerMin: 2 });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const codes: number[] = [];
    for (let i = 0; i < 4; i++) codes.push((await fetch(base + "/healthz")).status);
    assert.deepEqual(codes, [200, 200, 429, 429]);
  } finally { srv.close(); srv.closeAllConnections(); }
});

test("store: one source cannot hold more than its share of ids; others, refreshes and expiry are unaffected", () => {
  const s = new Store(100, false, 2);
  const k3 = new GatewayKey(Buffer.alloc(32, 3));
  assert.ok(s.publish(signAdvert(k1, body(1)), NOW, "10.0.0.1").ok);
  assert.ok(s.publish(signAdvert(k2, body(1)), NOW, "10.0.0.1").ok);
  assert.equal((s.publish(signAdvert(k3, body(1)), NOW, "10.0.0.1") as any).error, "source_limit");
  assert.ok(s.publish(signAdvert(k1, body(2)), NOW, "10.0.0.1").ok, "refreshing an id it holds is fine");
  assert.ok(s.publish(signAdvert(k3, body(1)), NOW, "10.0.0.2").ok, "another source is not limited");
  assert.ok(s.publish(signAdvert(k1, body(3)), NOW, "10.0.0.9").ok, "a refresh from elsewhere does not move the id");
  assert.equal((s.publish(signAdvert(new GatewayKey(Buffer.alloc(32, 4)), body(1)), NOW, "10.0.0.1") as any).error, "source_limit", "still counted for the first source");
  // after the records expire the source can publish again
  assert.ok(s.publish(signAdvert(new GatewayKey(Buffer.alloc(32, 4)), { ...body(1, 1800009000), }), 1800003700, "10.0.0.1").ok);
  // no source (unknown) and limit 0 mean no limit
  const u = new Store(100, false, 0);
  for (let i = 1; i <= 5; i++) assert.ok(u.publish(signAdvert(new GatewayKey(Buffer.alloc(32, 40 + i)), body(1)), NOW, "x").ok);
});

// The shared vector advert is byte-identical to what the ORIGINAL Go gateway signs (Go test TestDiscoveryMatchesSharedVectors
// in P2P-AI-Gateways/Go builds it and compares), so accepting it here shows a Go gateway's advert is accepted by this directory.
test("store accepts the advert the original Go gateway signs (shared vector)", async () => {
  const { readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const p = fileURLToPath(new URL("../../../../protocol/vectors/vectors.json", import.meta.url) /* from dist/directory/tests */);
  const v = JSON.parse(readFileSync(p, "utf8")) as { now: number; advert: string };
  const s = new Store();
  assert.ok(s.publish(v.advert, v.now).ok);
  assert.deepEqual(s.list(v.now), [v.advert]);
});

test("serves HTTPS directly when given a certificate (DIRECTORY_TLS_*), TLS 1.2 or newer only", async (t) => {
  const { spawnSync } = await import("node:child_process"); const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os"); const path = await import("node:path"); const https = await import("node:https"); const tlsMod = await import("node:tls");
  const dir = mkdtempSync(path.join(tmpdir(), "dirtls-"));
  try {
    // INSECURE - DEV ONLY: throw-away self-signed certificate for 127.0.0.1.
    const r = spawnSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", path.join(dir, "k.pem"), "-out", path.join(dir, "c.pem"),
      "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], { stdio: "ignore" });
    if (r.status !== 0) { t.skip("openssl not available"); return; }
    const cert = readFileSync(path.join(dir, "c.pem")), key = readFileSync(path.join(dir, "k.pem"));
    const srv = makeServer(new Store(10), { tls: { cert, key } });
    await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
    const port = (srv.address() as { port: number }).port;
    try {
      const code = await new Promise<number>((ok, bad) => https.get({ host: "127.0.0.1", port, path: "/healthz", ca: cert }, (res) => { res.resume(); ok(res.statusCode ?? 0); }).on("error", bad));
      assert.equal(code, 200);
      const old = await new Promise<string>((ok) => { const s = tlsMod.connect({ host: "127.0.0.1", port, ca: cert, maxVersion: "TLSv1.1", minVersion: "TLSv1" }, () => { s.end(); ok("connected"); }); s.on("error", () => ok("refused")); });
      assert.equal(old, "refused", "TLS 1.1 is refused");
    } finally { await new Promise((ok) => srv.close(ok)); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("limiter (AUD-PRV-01): a flood of new sources cannot reset a throttled source", () => {
  const l = new Limiter(2, 100);
  // The victim spends its whole burst and is refused.
  assert.ok(l.allow("victim", 0)); assert.ok(l.allow("victim", 0)); assert.ok(!l.allow("victim", 0));
  // An attacker sends from many new sources, interleaved with the victim's continued requests.
  for (let i = 0; i < 1000; i++) {
    l.allow("attacker-" + i, 0);
    if (i % 50 === 0) assert.ok(!l.allow("victim", 0), "victim must stay throttled at i=" + i);
  }
  assert.ok(l.size <= 100, "map stays bounded");
  assert.ok(!l.allow("victim", 0), "victim still throttled after the flood");
});

test("limiter: evicts least recently used, keeps the bound, and a clock step back mints no tokens", () => {
  const l = new Limiter(1, 3);
  for (const k of ["a", "b", "c"]) assert.ok(l.allow(k, 1000));
  assert.ok(!l.allow("a", 1000)); // a used again: now most recent
  assert.ok(l.allow("d", 1000)); // evicts b (least recently used), not a
  assert.equal(l.size, 3);
  assert.ok(!l.allow("a", 1000), "a kept its empty bucket");
  assert.ok(!l.allow("a", 0), "time going backwards refills nothing");
});
