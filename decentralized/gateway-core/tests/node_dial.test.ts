// File: decentralized/gateway-core/tests/node_dial.test.ts
// Purpose: which addresses a node that registered itself may have (node_dial.ts, address_rule.ts): the test vectors shared
//   with the Go gateway, and the running gateway with nodes behind names. Names are answered by a table in the test and
//   every server is on loopback, so nothing leaves the machine: a loopback address stands for "inside the operator's network".
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import type { LookupAddress } from "node:dns";
import { addressAllowed, classifyAddress } from "../src/address_rule.js";
import { AddressError, MAX_PRIVATE_HOSTS, NodeRule } from "../src/node_dial.js";
import { Config, ConfigError, configFromEnv, defaultConfig } from "../src/config.js";
import { Gateway } from "../src/server.js";

const ADMIN = "admin-key-0123456789abcdef", ENROLL = "enroll-token-0123456789", SIGN = "sign-key-for-tests";
/** Repository root, seen from decentralized/gateway-core/dist/tests. */
const repoFile = (p: string): string => readFileSync(new URL("../../../../" + p, import.meta.url), "utf8");
const cases = JSON.parse(repoFile("P2P-AI-Gateways/conformance/node-endpoints.json")) as {
  refused: string[]; private: string[]; accepted: Record<string, string>; listed_hosts: string[]; listed: Record<string, boolean>; bad_hosts: string[];
};

/** A resolver that answers from a table which a test can change; other names fail like unknown ones. */
function table(hosts: Record<string, string[]>) {
  const asked: string[] = [];
  const resolve: ConstructorParameters<typeof NodeRule>[2] = (host, _opts, cb) => {
    asked.push(host);
    const found = (hosts[host] ?? []).map((address): LookupAddress => ({ address, family: address.includes(":") ? 6 : 4 }));
    setImmediate(() => (found.length ? cb(null, found) : cb(Object.assign(new Error("unknown name"), { code: "ENOTFOUND" }), [])));
  };
  return { hosts, asked, resolve };
}

/** A loopback server that counts its requests. */
async function serve(handler: http.RequestListener): Promise<{ port: number; hits: () => number; stop: () => Promise<void> }> {
  let n = 0;
  const srv = http.createServer((req, res) => { n++; handler(req, res); });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  return { port: (srv.address() as AddressInfo).port, hits: () => n, stop: () => { srv.closeAllConnections(); return new Promise((ok) => srv.close(() => ok())); } };
}
/** A node that answers chat (plain and streamed) and embeddings. */
const node: http.RequestListener = (req, res) => {
  const parts: Buffer[] = [];
  req.on("data", (c) => parts.push(c)); req.on("end", () => {
    const b = JSON.parse(Buffer.concat(parts).toString());
    if (req.url === "/api/embed") { res.end(JSON.stringify({ embeddings: b.input.map(() => [0.5, 0.25]), prompt_eval_count: 1 })); return; }
    if (b.stream) for (const content of ["hel", "lo"]) res.write(JSON.stringify({ message: { role: "assistant", content }, done: false }) + "\n");
    res.end(JSON.stringify({ message: { role: "assistant", content: b.stream ? "" : "hello" }, done: true, prompt_eval_count: 1, eval_count: 1 }) + "\n");
  });
};
const signal = (): AbortSignal => AbortSignal.timeout(5000);

test("address classes match the Go rule's test vector, and both TypeScript copies are the same", () => {
  const v = JSON.parse(repoFile("P2P-AI-Nodes/Go/netguard/testdata/address-classes.json")) as { cases: [string, string, string][] };
  assert.ok(v.cases.length > 80);
  for (const [ip, want, why] of v.cases) assert.equal(classifyAddress(ip), want, `${ip} (${why})`);
  for (const ip of ["", "localhost", "1.2.3", "1.2.3.4.5", "1.2.3.04", "0x7f000001", "2130706433", "[::1]", "::1%lo", "8.8.8.8:80", " 8.8.8.8", "2606:4700::1::1"]) assert.equal(classifyAddress(ip), "never", ip);
  assert.ok(addressAllowed("8.8.8.8", false)); assert.ok(!addressAllowed("10.0.0.1", false)); assert.ok(addressAllowed("10.0.0.1", true));
  assert.ok(!addressAllowed("192.0.2.1", false)); assert.ok(!addressAllowed("169.254.169.254", true));
  assert.equal(repoFile("decentralized/protocol/src/address_rule.ts"), repoFile("decentralized/gateway-core/src/address_rule.ts"));
});

test("endpoint texts match the test vector shared with the Go gateway", () => {
  const closed = new NodeRule(false), open = new NodeRule(true), listed = new NodeRule(false, cases.listed_hosts);
  const long = ["http://" + "a".repeat(512), `http://${"a".repeat(64)}.example.org`, `http://${"a.".repeat(127)}org`];
  for (const raw of [...cases.refused, ...long, undefined, null, 5, {}]) for (const r of [closed, open, listed]) {
    const { endpoint, problem } = r.check(raw);
    assert.equal(endpoint, undefined, `accepted: ${String(raw)}`);
    assert.ok(typeof raw !== "string" || raw.length <= 6 || !problem!.includes(raw), "the refusal repeats the input"); // CWE-209
  }
  for (const raw of ["http://user:pass@node.example.org", "http://@node.example.org"])
    assert.equal(open.check(raw).problem, "endpoint must be http(s) without credentials", raw);
  for (const raw of cases.private) {
    for (const r of [closed, listed]) assert.equal(r.check(raw).problem, "private endpoints disabled", raw);
    assert.equal(open.check(raw).problem, undefined, raw);
  }
  for (const [raw, want] of Object.entries(cases.accepted)) for (const text of [raw, want]) assert.equal(closed.check(text).endpoint, want, text);
  for (const [raw, ok] of Object.entries(cases.listed)) assert.equal(listed.check(raw).problem === undefined, ok, raw);
});

test("GATEWAY_NODE_PRIVATE_HOSTS: empty by default, host:port entries only, never an address that no setting may open", () => {
  const read = (v?: string): Config => configFromEnv({ GATEWAY_ADMIN_KEY: ADMIN, ...(v === undefined ? {} : { GATEWAY_NODE_PRIVATE_HOSTS: v }) });
  assert.deepEqual(read().nodePrivateHosts, []); assert.deepEqual(read("").nodePrivateHosts, []);
  const r = new NodeRule(false, read(" Host.Docker.Internal:11500 , [FD12::7]:443,10.0.0.5:80 ").nodePrivateHosts);
  for (const ok of ["http://10.0.0.5", "http://[::ffff:10.0.0.5]", "https://[fd12:0::7]"]) assert.equal(r.check(ok).problem, undefined, ok);
  for (const bad of [...cases.bad_hosts, Array<string>(MAX_PRIVATE_HOSTS + 1).fill("10.0.0.5:80").join(",")])
    assert.throws(() => read(bad), (e: Error) => e instanceof ConfigError && e.message.startsWith("GATEWAY_NODE_PRIVATE_HOSTS ") && !e.message.includes(bad), bad);
});

test("a connection is judged by the address it goes to, on every connection (CWE-918, CWE-367)", async () => {
  const srv = await serve(node);
  const dns = table({ "loop.example.org": ["127.0.0.1"], "mapped.example.org": ["::ffff:127.0.0.1"], "many.example.org": ["::1", "10.0.0.1", "127.0.0.1"],
    "metadata.example.org": ["169.254.169.254", "fd00:ec2::254"], "listed.example.org": ["127.0.0.1"], "listed-metadata.example.org": ["169.254.169.254"],
    "listed-mixed.example.org": ["169.254.169.254", "127.0.0.1"] });
  const at = (host: string, port = srv.port): string => `${host}:${port}`;
  const closed = new NodeRule(false, ["listed.example.org", "listed-metadata.example.org", "listed-mixed.example.org"].map((h) => at(h)), dns.resolve);
  const open = new NodeRule(true, [], dns.resolve);
  const call = async (r: NodeRule, hostport: string): Promise<number> => {
    const res = await r.call("http://" + hostport, "/api/embed", Buffer.from('{"input":["x"]}'), {}, signal());
    await res.arrayBuffer(); return res.status;
  };
  try {
    for (const h of ["loop.example.org", "mapped.example.org", "many.example.org", "metadata.example.org", "listed-metadata.example.org", "127.0.0.1", "[::ffff:127.0.0.1]", "169.254.169.254"])
      await assert.rejects(call(closed, at(h)), AddressError, h);
    for (const h of ["metadata.example.org", "169.254.169.254", "[fd00:ec2::254]"]) await assert.rejects(call(open, at(h)), AddressError, "open rule, " + h);
    await assert.rejects(call(closed, at("listed.example.org", srv.port === 65535 ? 1 : srv.port + 1)), AddressError, "listed host, other port");
    assert.equal(srv.hits(), 0);
    for (const h of ["listed.example.org", "listed-mixed.example.org"]) assert.equal(await call(closed, at(h)), 200, h);
    assert.equal(await call(open, at("loop.example.org")), 200);
    // The name changes its address: the next connection is judged again.
    dns.hosts["listed.example.org"] = ["169.254.169.254"]; closed.close();
    await assert.rejects(call(closed, at("listed.example.org")), AddressError);
  } finally { closed.close(); open.close(); await srv.stop(); }
});

test("call: answers stream, the signal ends them, a redirect is returned and odd answers fail", async () => {
  let elsewhere = 0;
  const srv = await serve((req, res) => {
    if (req.url === "/slow") { res.write("first"); return; }
    if (req.url === "/redirect") { res.writeHead(307, { Location: "/elsewhere" }); res.end(); return; }
    if (req.url === "/elsewhere") elsewhere++;
    if (req.url === "/empty") { res.writeHead(204); res.end(); return; }
    if (req.url === "/odd") { res.writeHead(799); res.end("x"); return; }
    if (req.url === "/cut") { res.writeHead(200, { "Content-Length": "10" }); res.write("abc"); setTimeout(() => res.destroy(), 20); return; }
    res.end(`${req.method} ${req.headers["content-length"]} ${req.headers["x-test"]} ${req.headers.host}`);
  });
  const r = new NodeRule(true), base = `http://127.0.0.1:${srv.port}`;
  const call = (path: string, s = signal()): Promise<Response> => r.call(base, path, Buffer.from("body"), { "X-Test": "1" }, s);
  try {
    assert.equal(await (await call("/")).text(), `POST 4 1 127.0.0.1:${srv.port}`);
    assert.equal((await call("/redirect")).status, 307); assert.equal(elsewhere, 0); // SECURITY: never followed (CWE-601)
    const empty = await call("/empty"); assert.equal(empty.status, 204); assert.equal(await empty.text(), "");
    await assert.rejects(call("/odd")); await assert.rejects((await call("/cut")).text());
    const stop = new AbortController(); const slow = await call("/slow", stop.signal); const body = slow.body!.getReader();
    assert.equal(Buffer.from((await body.read()).value!).toString(), "first");
    stop.abort(); await assert.rejects(body.read());
    await assert.rejects(call("/", AbortSignal.abort()));
  } finally { r.close(); await srv.stop(); }
});

test("gateway: a node cannot aim it inside; retries, streams and embeddings go through the same rule; the operator gets one log line", async () => {
  const inside = await serve(node), good = await serve(node), own = await serve((req, res) => {
    if (req.url === "/api/tags") { res.end(JSON.stringify({ models: [{ name: "own" }] })); return; }
    node(req, res);
  });
  const dns = table({ "inside.example.org": ["127.0.0.1"], "good.example.org": ["127.0.0.1"] });
  const hosts = [`good.example.org:${good.port}`];
  const cfg: Config = { ...defaultConfig(), adminKey: ADMIN, enrollToken: ENROLL, signingKey: SIGN, listen: "127.0.0.1:0", ipRateRps: 1000, ipRateBurst: 1000,
    keyRateRps: 1000, keyRateBurst: 1000, allowPrivateNodes: false, nodePrivateHosts: hosts, ollamaUrl: `http://127.0.0.1:${own.port}` };
  const gw = new Gateway(cfg); (gw as { nodeRule: NodeRule }).nodeRule = new NodeRule(false, hosts, dns.resolve);
  const base = `http://127.0.0.1:${await gw.listen(0, "127.0.0.1")}`;
  const post = async (path: string, key: string, body: unknown): Promise<{ status: number; text: string }> => {
    const res = await fetch(base + path, { method: "POST", headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    return { status: res.status, text: await res.text() };
  };
  const register = (name: string, endpoint: string, vram: number): Promise<{ status: number; text: string }> =>
    post("/v1/nodes/register", ENROLL, { name, kind: "gpu", vram_gb: vram, endpoint, models: ["m"] });
  const chat = (model: string, stream = false) => post("/v1/chat/completions", ADMIN, { model, stream, messages: [{ role: "user", content: "hi" }] });
  const warn = console.warn; const lines: string[] = []; console.warn = (...a: unknown[]) => { lines.push(a.join(" ")); };
  try {
    // The text of the name says nothing, so the registration stands, like that of a node that is down.
    assert.equal((await register("inside", `http://inside.example.org:${inside.port}`, 8)).status, 201);
    const r = await chat("m"); assert.equal(r.status, 502, r.text);
    assert.match(r.text, /node unreachable/); assert.doesNotMatch(r.text, /allowed/); // CWE-209: the client does not learn why
    assert.equal((await post("/v1/embeddings", ADMIN, { model: "m", input: "x" })).status, 502);
    assert.equal(inside.hits(), 0, "requests that reached the inside service");
    const about = lines.filter((l) => l.includes("was not called"));
    assert.equal(about.length, 1, "log lines in a minute"); assert.match(about[0], /node inside .*GATEWAY_NODE_PRIVATE_HOSTS/);
    assert.doesNotMatch(about[0], /example\.org|127\.0\.0\.1/);
    // The retry goes to the listed node, and only there.
    assert.equal((await register("inside", `http://inside.example.org:${inside.port}`, 8)).status, 201);
    assert.equal((await register("good", `HTTP://Good.example.org:${good.port}/`, 24)).status, 201);
    assert.match((await chat("m")).text, /hello/); assert.match((await chat("m", true)).text, /hel[^]*lo/);
    assert.equal((await post("/v1/embeddings", ADMIN, { model: "m", input: "x" })).status, 200);
    assert.equal(good.hits(), 3); assert.equal(inside.hits(), 0);
    // The operator's own backend is no claim of a node: it is called although it is on a private address.
    assert.match((await chat("own")).text, /hello/); assert.equal(dns.asked.includes("127.0.0.1"), false);
    for (const [ep, why] of [[`http://127.0.0.1:${inside.port}`, /private endpoints disabled/], [`http://good.example.org:${good.port}/api`, /scheme, host and port only/],
      ["http://169.254.169.254", /not allowed/], [undefined, /invalid endpoint/]] as const) {
      const bad = await register("bad", ep as string, 24); assert.equal(bad.status, 400); assert.match(bad.text, why);
    }
  } finally { console.warn = warn; await gw.close(); await Promise.all([inside, good, own].map((s) => s.stop())); }
});

test("gateway: a node's redirect is an error, not an instruction (CWE-601)", async () => {
  const target = await serve(node), hop = await serve((_req, res) => { res.writeHead(307, { Location: `http://127.0.0.1:${target.port}/api/chat` }); res.end(); });
  const gw = new Gateway({ ...defaultConfig(), adminKey: ADMIN, enrollToken: ENROLL, signingKey: SIGN, listen: "127.0.0.1:0" });
  const base = `http://127.0.0.1:${await gw.listen(0, "127.0.0.1")}`;
  const post = (path: string, key: string, body: unknown) => fetch(base + path, { method: "POST", headers: { Authorization: "Bearer " + key }, body: JSON.stringify(body) });
  try {
    const node = { name: "hop", kind: "gpu", vram_gb: 24, endpoint: `http://127.0.0.1:${hop.port}`, models: ["m"] };
    for (const [path, body] of [["/v1/chat/completions", { messages: [{ role: "user", content: "x" }] }], ["/v1/chat/completions", { stream: true, messages: [{ role: "user", content: "x" }] }],
      ["/v1/embeddings", { input: "x" }]] as const) {
      assert.equal((await post("/v1/nodes/register", ENROLL, node)).status, 201);
      const text = await (await post(path, ADMIN, { model: "m", ...body })).text();
      assert.match(text, /upstream_error/, path);
    }
    assert.equal(hop.hits(), 3); assert.equal(target.hits(), 0, "requests that followed the redirect");
  } finally { await gw.close(); await hop.stop(); await target.stop(); }
});
