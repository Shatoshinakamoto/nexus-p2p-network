// Hostile-input tests for the discovery protocol (CWE-345, CWE-294, CWE-918, CWE-20).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonicalize, parseStrict, GatewayKey, signAdvert, verifyAdvert, shouldReplace, validateEndpoint, addressBlocked, connectLookup, answerProbe, verifyProbe, newNonce, isDevOrchestrator } from "../src/index.js";

const key = new GatewayKey(Buffer.alloc(32, 7));
const NOW = 1800000100;
const body = () => ({
  endpoints: { api: "https://gw.example.org/", attach: "https://gw.example.org:8090/", probe: "https://gw.example.org/v1/probe" },
  node_gateway_id: "gw-1", node_public_key: "11".repeat(32), seq: 1, issued_at: 1800000000, expires_at: 1800003600, enrollment: "approval" as const, offers_public: false, hub_url: "", hub_public_key: "",
  summary: { models: ["llama3.2:1b"], nodes: { private: 0, trusted: 1, public: 2 }, region: "eu" }, terms_url: "", contact: "",
});
const good = () => signAdvert(key, body());
const mutate = (f: (o: any) => void) => { const o = JSON.parse(good()); f(o); return JSON.stringify(o); };

test("canonical JSON sorts keys, drops whitespace, refuses floats and duplicates", () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, "x"] }), '{"a":[true,null,"x"],"b":1}');
  assert.throws(() => canonicalize({ a: 1.5 }));
  assert.throws(() => parseStrict('{"a":1,"a":2}'));
  assert.throws(() => parseStrict('{"a":1.5}'));
  assert.throws(() => parseStrict("x".repeat(9000)));
  assert.throws(() => parseStrict("[[[[[[[[1]]]]]]]]"));
  assert.doesNotThrow(() => parseStrict('{"a":{"a":1},"b":[{"a":1},{"a":2}]}'));
});

test("a valid advertisement verifies", () => {
  const r = verifyAdvert(good(), NOW);
  assert.ok(r.ok);
});

test("tampering, wrong id, wrong key, unknown field, bad enrollment and bad endpoints are refused", () => {
  const err = (t: string, allowPrivate = false) => { const r = verifyAdvert(t, NOW, allowPrivate); return r.ok ? "ok" : r.error; };
  assert.equal(err(mutate((o) => { o.offers_public = true; })), "bad_signature");
  assert.equal(err(mutate((o) => { o.gateway_id = "0".repeat(40); })), "bad_id");
  assert.equal(err(mutate((o) => { o.public_key = Buffer.alloc(32, 1).toString("base64"); })), "bad_id");
  assert.equal(err(mutate((o) => { o.extra = 1; })), "bad_shape");
  assert.equal(err(mutate((o) => { o.node_public_key = "zz"; })), "bad_shape");
  assert.equal(err(mutate((o) => { o.node_gateway_id = "a b"; })), "bad_shape");
  assert.equal(err(mutate((o) => { o.enrollment = "anyone"; })), "bad_enrollment");
  // hub fields: both or neither; the URL follows the endpoint rules; the key is 64 hex. (Mutations also break the
  // signature, so shape errors must come first.)
  assert.equal(err(mutate((o) => { o.hub_url = "https://gw.example.org:8443/"; })), "bad_shape");
  assert.equal(err(mutate((o) => { o.hub_public_key = "22".repeat(32); })), "bad_shape");
  assert.equal(err(mutate((o) => { o.hub_url = "http://gw.example.org/"; o.hub_public_key = "22".repeat(32); })), "bad_shape");
  assert.equal(err(mutate((o) => { o.hub_url = "https://gw.example.org:8443/"; o.hub_public_key = "ZZ"; })), "bad_shape");
  assert.equal(err(mutate((o) => { o.endpoints.api = "http://gw.example.org/"; })), "bad_endpoint");
  assert.equal(err(mutate((o) => { o.endpoints.probe = "https://127.0.0.1/"; })), "bad_endpoint");
  assert.equal(err(mutate((o) => { delete o.sig; })), "bad_signature");
  assert.equal(err("not json"), "bad_json");
  assert.equal(err("{" + '"a":1,'.repeat(1000) + '"b":1}'), "too_large");
});

test("expiry, future issue, lifetime over 24h and replayed seq", () => {
  assert.equal((verifyAdvert(good(), 1800003600) as any).error, "expired");
  assert.equal((verifyAdvert(good(), 1799990000) as any).error, "bad_time");
  assert.throws(() => signAdvert(key, { ...body(), expires_at: 1800000000 + 86401 }));
  const a1 = (verifyAdvert(signAdvert(key, body()), NOW) as any).advert;
  const a2 = (verifyAdvert(signAdvert(key, { ...body(), seq: 2 }), NOW) as any).advert;
  assert.ok(shouldReplace(undefined, a1));
  assert.ok(shouldReplace(a1, a2));
  assert.ok(!shouldReplace(a2, a1));
  assert.ok(!shouldReplace(a1, a1));
});

test("endpoint validation refuses SSRF targets, userinfo, fragments and non-https", () => {
  for (const u of ["https://localhost/", "https://10.0.0.1/", "https://192.168.1.2/", "https://169.254.169.254/", "https://0x7f.1/", "https://2130706433/", "https://[::1]/", "https://u:p@a.example/", "https://a.example/#x", "ftp://a.example/", "http://a.example/", "x"])
    assert.equal(validateEndpoint(u), null, u);
  assert.ok(validateEndpoint("https://gw.example.org:8090/x"));
  assert.ok(validateEndpoint("http://127.0.0.1:8080/", true)); // INSECURE — DEV ONLY switch
});

test("probe: right key verifies; replay, wrong nonce, wrong key, bad nonce and old timestamp fail", () => {
  const n = newNonce();
  const r = answerProbe(key, n, NOW)!;
  assert.ok(verifyProbe(r, n, key.publicKey, key.id, NOW));
  assert.ok(!verifyProbe(r, newNonce(), key.publicKey, key.id, NOW));
  const other = new GatewayKey(Buffer.alloc(32, 9));
  assert.ok(!verifyProbe(r, n, other.publicKey, key.id, NOW));
  assert.ok(!verifyProbe({ ...r, gateway_id: other.id }, n, key.publicKey, other.id, NOW));
  assert.ok(!verifyProbe(r, n, key.publicKey, key.id, NOW + 10000));
  assert.equal(answerProbe(key, "zz", NOW), null);
  assert.equal(answerProbe(key, "A".repeat(32), NOW), null);
  assert.ok(!verifyProbe(null, n, key.publicKey, key.id, NOW));
});

test("shared vectors verify (other languages must reproduce these bytes)", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  assert.ok(verifyAdvert(v.advert, v.now).ok);
  const a = (verifyAdvert(v.advert, v.now) as any).advert;
  assert.ok(verifyProbe(v.probe, "00112233445566778899aabbccddeeff", Buffer.from(a.public_key, "base64"), a.gateway_id, v.now));
  assert.equal(canonicalize(JSON.parse(v.advert)), v.advert); // wire text is canonical
});

// ADR-026 (2026-11-16): the optional reach object and relay-name endpoints.
test("reach vectors: the relayed advert verifies and every refusal case fails with its code", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  const r = verifyAdvert(v.advert_reach, v.now);
  assert.ok(r.ok);
  assert.deepEqual((r as any).advert.reach, { relays: ["https://relay.example.org/"], rendezvous: ["https://hub.example.org/"] });
  assert.equal(canonicalize(JSON.parse(v.advert_reach)), v.advert_reach);
  assert.equal(v.advert_reach_refused.length, 11);
  for (const c of v.advert_reach_refused) {
    const got = verifyAdvert(c.text, v.now);
    assert.equal(got.ok, false, c.name);
    assert.equal((got as any).error, c.error, c.name);
  }
});

test("rendezvous-only reach vectors (2026-12-07): no relay, rendezvous plus STUN verifies; every refusal fails on shape", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  const r = verifyAdvert(v.advert_reach_rendezvous, v.now);
  assert.ok(r.ok);
  assert.deepEqual((r as any).advert.reach, { relays: [], rendezvous: ["https://hub.example.org/"], stun: ["stun.example.org:3478", "203.0.113.9:3478"] });
  assert.equal(canonicalize(JSON.parse(v.advert_reach_rendezvous)), v.advert_reach_rendezvous);
  assert.equal(v.advert_reach_rendezvous_refused.length, 13);
  for (const c of v.advert_reach_rendezvous_refused) {
    const got = verifyAdvert(c.text, v.now);
    assert.equal(got.ok, false, c.name);
    assert.equal((got as any).error, c.error, c.name);
  }
});

test("client_access vectors: the listed-for-users record verifies, every refused case fails on shape", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  const r = verifyAdvert(v.advert_client, v.now);
  assert.ok(r.ok, JSON.stringify(r));
  const c = (r as any).advert.client_access;
  assert.equal(c.mode, "signup");
  assert.deepEqual(c.features, ["chat", "openai_api"]);
  assert.equal(canonicalize(JSON.parse(v.advert_client)), v.advert_client);
  assert.equal(v.advert_client_refused.length, 14);
  for (const x of v.advert_client_refused) {
    const got = verifyAdvert(x.text, v.now);
    assert.equal(got.ok, false, x.name);
    assert.equal((got as any).error, x.error, x.name);
  }
  // A plain advert has no client_access: nothing changes for records without it.
  assert.equal((verifyAdvert(v.advert, v.now) as any).advert.client_access, undefined);
});

test("offers vectors: the own-sandbox record verifies, every refused case fails on shape", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  const r = verifyAdvert(v.advert_offers, v.now);
  assert.ok(r.ok, JSON.stringify(r));
  assert.deepEqual((r as any).advert.offers, { sandbox: true });
  assert.equal(canonicalize(JSON.parse(v.advert_offers)), v.advert_offers);
  assert.equal(v.advert_offers_refused.length, 5);
  for (const x of v.advert_offers_refused) {
    const got = verifyAdvert(x.text, v.now);
    assert.equal(got.ok, false, x.name);
    assert.equal((got as any).error, x.error, x.name);
  }
  // Records without offers are unchanged.
  assert.equal((verifyAdvert(v.advert, v.now) as any).advert.offers, undefined);
});

test("tls pin vectors (ADR-037 P4): the pinned record verifies, every malformed pin fails on shape", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  const r = verifyAdvert(v.advert_tls_pin, v.now);
  assert.ok(r.ok, JSON.stringify(r));
  assert.equal((r as any).advert.tls_pin_sha256, "ab".repeat(32));
  assert.equal(canonicalize(JSON.parse(v.advert_tls_pin)), v.advert_tls_pin);
  assert.equal(v.advert_tls_pin_refused.length, 6);
  for (const x of v.advert_tls_pin_refused) {
    const got = verifyAdvert(x.text, v.now);
    assert.equal(got.ok, false, x.name);
    assert.equal((got as any).error, x.error, x.name);
  }
  // SECURITY: the pin is inside the signed body; changing it breaks the signature (CWE-345).
  const tampered = JSON.parse(v.advert_tls_pin);
  tampered.tls_pin_sha256 = "cd".repeat(32);
  const t = verifyAdvert(canonicalize(tampered), v.now);
  assert.equal((t as any).error, "bad_signature");
  assert.equal((verifyAdvert(v.advert, v.now) as any).advert.tls_pin_sha256, undefined);
});

test("signAdvert refuses a relay name for another gateway and accepts plain adverts without reach", () => {
  const other = "0".repeat(40) + ".reach.p2p-ai.invalid";
  assert.throws(() => signAdvert(key, { ...body(), endpoints: { ...body().endpoints, api: `https://${other}/` }, reach: { relays: ["https://relay.example.org/"], rendezvous: [] } }));
  assert.ok(verifyAdvert(signAdvert(key, body()), NOW).ok);
});

test("connect-time check: private, mapped and odd resolved addresses are blocked; public ones pass (DNS rebinding, CWE-918, CWE-367)", async () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "::1", "::", "fc00::1", "fd12::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1",
    "168.63.129.16", "192.0.2.1", "fec0::1", "fd00:ec2::254", "::ffff:7f00:1", "100::1", "4000::1", "2606:4700:4700::1111%eth0", "not-an-ip", ""])
    assert.equal(addressBlocked(ip), true, ip);
  for (const ip of ["93.184.215.14", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"]) assert.equal(addressBlocked(ip), false, ip);
  // The lookup function: "localhost" resolves to loopback, so the connect is refused before any socket opens.
  const look = (allowPrivate: boolean, all: boolean) => new Promise<{ err: NodeJS.ErrnoException | null; address: unknown }>((ok) =>
    connectLookup(allowPrivate)("localhost", { all } as any, (err: NodeJS.ErrnoException | null, address: unknown) => ok({ err, address })));
  for (const all of [false, true]) {
    const r = await look(false, all); assert.equal(r.err?.code, "EADDRNOTALLOWED", `all=${all}`);
    const dev = await look(true, all); assert.equal(dev.err, null, `allowPrivate all=${all}`); // INSECURE — DEV ONLY flag
  }
  // The flag opens private addresses, never the ones of a cloud metadata service (CWE-918).
  for (const ip of ["169.254.169.254", "100.100.100.200", "fd00:ec2::254"])
    assert.equal(await new Promise((ok) => connectLookup(true)(ip, { all: true }, (err) => ok(err?.code))), "EADDRNOTALLOWED", ip);
  // A real request through the lookup is refused, and never reaches the local listener.
  const http = await import("node:http"); let hits = 0;
  const srv = http.createServer((_q, s) => { hits++; s.end("x"); }); await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as { port: number }).port;
  const code = await new Promise<string>((ok) => http.get({ host: "localhost", port, agent: false, lookup: connectLookup(false) }, () => ok("connected"))
    .on("error", (e: NodeJS.ErrnoException) => ok(e.code ?? "error")));
  srv.close(); assert.equal(code, "EADDRNOTALLOWED"); assert.equal(hits, 0);
});

test("ADR-039 M0 vectors: sandbox_os and dev-orchestrator records verify, every refused case fails on shape", () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/vectors.json", import.meta.url), "utf8"));
  const os = verifyAdvert(v.advert_sandbox_os, v.now);
  assert.ok(os.ok, JSON.stringify(os));
  assert.deepEqual((os as any).advert.offers, { sandbox: true, sandbox_os: ["linux", "universal"] });
  assert.equal(v.advert_sandbox_os_refused.length, 6);
  const orch = verifyAdvert(v.advert_dev_orchestrator, v.now);
  assert.ok(orch.ok, JSON.stringify(orch));
  assert.equal((orch as any).advert.role, "dev-orchestrator");
  assert.equal((orch as any).advert.open_slots.big_nexus, 10);
  assert.ok(isDevOrchestrator((orch as any).advert));
  const gw = verifyAdvert(v.advert_gateway_role, v.now);
  assert.ok(gw.ok, JSON.stringify(gw));
  assert.ok(!isDevOrchestrator((gw as any).advert));
  assert.ok(!isDevOrchestrator((verifyAdvert(v.advert, v.now) as any).advert));
  assert.equal(v.advert_role_refused.length, 13);
  for (const x of [...v.advert_sandbox_os_refused, ...v.advert_role_refused]) {
    const got = verifyAdvert(x.text, v.now);
    assert.equal(got.ok, false, x.name);
    assert.equal((got as any).error, x.error, x.name);
  }
  // SECURITY: the role is inside the signed body; a directory cannot turn a gateway into a dev-orchestrator (CWE-345).
  const tampered = JSON.parse(v.advert_dev_orchestrator);
  tampered.role = "gateway";
  delete tampered.open_slots;
  assert.equal((verifyAdvert(canonicalize(tampered), v.now) as any).error, "bad_signature");
});
