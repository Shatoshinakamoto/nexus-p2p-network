// File: tests/client_ip.test.ts (identical in P2P-AI decentralized/directory and the private master repository, master/registry)
// Purpose: hostile-header tests for client_ip.ts (finding P7-S1): spoofed X-Forwarded-For from an untrusted peer,
//   entries typed in front of a trusted proxy's entry, malformed and oversized headers, /0 and bad settings, and the
//   server end to end with a loopback "tunnel" peer. Security: CWE-348, CWE-290, CWE-20, CWE-400, CWE-770.
import { test } from "node:test";
import assert from "node:assert/strict";
import { AddressInfo } from "node:net";
import { request } from "node:http";
import { clientIp, parseClientIpHeader, parseTrustedProxies, rateKey } from "../src/client_ip.js";
import { Limiter, makeServer } from "../src/server.js";
import { Store } from "../src/store.js";

const TUNNEL = parseTrustedProxies("172.31.250.10,172.31.250.11");

test("client_ip: no trusted proxies means the peer is always used, whatever the headers say", () => {
  assert.equal(clientIp("198.51.100.7", { "x-forwarded-for": "203.0.113.1" }, null), "198.51.100.7");
  assert.equal(clientIp("::ffff:198.51.100.7", {}, null), "198.51.100.7");
  assert.equal(clientIp(undefined, {}, null), "?");
});

test("client_ip: an untrusted peer cannot choose its address (the old leftmost rule's hole)", () => {
  assert.equal(clientIp("198.51.100.7", { "x-forwarded-for": "203.0.113.1" }, TUNNEL), "198.51.100.7");
  assert.equal(clientIp("198.51.100.7", { "cf-connecting-ip": "203.0.113.1" }, TUNNEL, "cf-connecting-ip"), "198.51.100.7");
});

test("client_ip: from the tunnel, X-Forwarded-For is read right to left; typed entries in front are ignored", () => {
  // Cloudflare appends the real client (203.0.113.77) after whatever the client sent (a spoofed 192.0.2.1).
  assert.equal(clientIp("172.31.250.10", { "x-forwarded-for": "192.0.2.1, 203.0.113.77" }, TUNNEL), "203.0.113.77");
  // A chain of trusted proxies is skipped.
  assert.equal(clientIp("172.31.250.10", { "x-forwarded-for": "203.0.113.77, 172.31.250.11" }, TUNNEL), "203.0.113.77");
  // Repeated headers are joined in order.
  assert.equal(clientIp("172.31.250.10", { "x-forwarded-for": ["192.0.2.1", "203.0.113.77"] }, TUNNEL), "203.0.113.77");
  // IPv4-mapped tunnel peer and IPv6 clients.
  assert.equal(clientIp("::ffff:172.31.250.10", { "x-forwarded-for": "2001:db8::5" }, TUNNEL), "2001:db8::5");
});

test("client_ip: malformed, oversized or ambiguous headers fall back to the proxy's own address", () => {
  const p = "172.31.250.10";
  assert.equal(clientIp(p, {}, TUNNEL), p);
  assert.equal(clientIp(p, { "x-forwarded-for": "203.0.113.77:443" }, TUNNEL), p);
  assert.equal(clientIp(p, { "x-forwarded-for": "[2001:db8::5]" }, TUNNEL), p);
  assert.equal(clientIp(p, { "x-forwarded-for": "fe80::1%eth0" }, TUNNEL), p);
  assert.equal(clientIp(p, { "x-forwarded-for": "not-an-ip, 203.0.113.77" }, TUNNEL), p);
  assert.equal(clientIp(p, { "x-forwarded-for": Array(33).fill("203.0.113.1").join(",") }, TUNNEL), p);
  assert.equal(clientIp(p, { "x-forwarded-for": "1".repeat(1025) }, TUNNEL), p);
  assert.equal(clientIp(p, { "cf-connecting-ip": ["203.0.113.1", "203.0.113.2"] }, TUNNEL, "cf-connecting-ip"), p);
  assert.equal(clientIp(p, { "cf-connecting-ip": "203.0.113.9" }, TUNNEL, "cf-connecting-ip"), "203.0.113.9");
});

test("client_ip settings: CIDR, /0 refused, bad entries refused, entry cap, header allow-list", () => {
  const t = parseTrustedProxies("10.0.0.0/8, 2001:db8::/32")!;
  assert.equal(t.count, 2);
  assert.equal(clientIp("10.1.2.3", { "x-forwarded-for": "203.0.113.4" }, t), "203.0.113.4");
  assert.equal(clientIp("2001:db8::1", { "x-forwarded-for": "203.0.113.4" }, t), "203.0.113.4");
  assert.equal(parseTrustedProxies(" , "), null);
  assert.throws(() => parseTrustedProxies("0.0.0.0/0"), /every address/);
  assert.throws(() => parseTrustedProxies("::/0"), /every address/);
  assert.throws(() => parseTrustedProxies("10.0.0.0/33"));
  assert.throws(() => parseTrustedProxies("example.org"));
  assert.throws(() => parseTrustedProxies("10.0.0.1/8/1"));
  assert.throws(() => parseTrustedProxies(Array.from({ length: 33 }, (_, i) => `10.0.0.${i + 1}`).join(",")), /at most 32/);
  assert.equal(parseClientIpHeader(""), "x-forwarded-for");
  assert.equal(parseClientIpHeader("CF-Connecting-IP"), "cf-connecting-ip");
  assert.throws(() => parseClientIpHeader("x-anything"));
});

test("limiter: when the key map is full the oldest key is dropped, other clients keep their limits", () => {
  const l = new Limiter(1, 2);
  assert.ok(l.allow("victim", 0)); assert.ok(!l.allow("victim", 0)); // victim used its one request
  assert.ok(l.allow("a", 0));
  assert.ok(l.allow("b", 0)); // map full: drops the oldest ("victim"), not everything
  assert.ok(!l.allow("b", 0)); // b is still limited (a clear() would have reset it)
});

/** Sends one GET with the given headers and returns the status. */
function get(port: number, headers: Record<string, string>): Promise<number> {
  return new Promise((resolve, reject) => {
    const r = request({ host: "127.0.0.1", port, path: "/healthz", headers }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
    r.on("error", reject); r.end();
  });
}

test("http: spoofed X-Forwarded-For cannot skip the rate limit from an untrusted peer", async () => {
  const srv = makeServer(new Store(), { ratePerMin: 2, trusted: parseTrustedProxies("192.0.2.200") });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  try {
    const codes = [];
    for (let i = 0; i < 4; i++) codes.push(await get(port, { "x-forwarded-for": `203.0.113.${i + 1}` }));
    assert.deepEqual(codes, [200, 200, 429, 429]);
  } finally { srv.close(); }
});

test("http: from a trusted peer each forwarded client gets its own budget", async () => {
  const srv = makeServer(new Store(), { ratePerMin: 1, trusted: parseTrustedProxies("127.0.0.1,::1") });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  try {
    assert.equal(await get(port, { "x-forwarded-for": "192.0.2.1, 203.0.113.1" }), 200);
    assert.equal(await get(port, { "x-forwarded-for": "192.0.2.2, 203.0.113.1" }), 429); // same real client, new spoofed prefix
    assert.equal(await get(port, { "x-forwarded-for": "203.0.113.2" }), 200);
  } finally { srv.close(); }
});

test("rateKey: an IPv6 /64 is one source; IPv4 and mapped IPv4 are unchanged (P7-S3, CWE-770)", () => {
  assert.equal(rateKey("203.0.113.9"), "203.0.113.9");
  assert.equal(rateKey("::ffff:203.0.113.9"), "203.0.113.9");
  assert.equal(rateKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
  assert.equal(rateKey("2001:0db8:0001:0002::1"), "2001:db8:1:2::/64");
  assert.equal(rateKey("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(rateKey("2001:db8:1:2::ffff:192.0.2.1"), "2001:db8:1:2::/64");
  assert.equal(rateKey("::1"), "0:0:0:0::/64");
  assert.equal(rateKey("fe80::1%eth0"), "fe80:0:0:0::/64");
  // Different /64s stay different sources.
  assert.notEqual(rateKey("2001:db8:1:2::1"), rateKey("2001:db8:1:3::1"));
  // Not an address (cannot come from clientIp, which falls back to the peer): unchanged, never throws.
  assert.equal(rateKey(""), "");
});

test("Limiter behind rateKey: 2^64 addresses of one /64 share one budget (P7-S3)", () => {
  const lim = new Limiter(3);
  let ok = 0;
  for (let i = 1; i <= 10; i++) if (lim.allow(rateKey(`2001:db8:1:2::${i.toString(16)}`), 0)) ok++;
  assert.equal(ok, 3);
  assert.ok(lim.allow(rateKey("2001:db8:1:3::1"), 0), "a neighbouring /64 has its own budget");
});
