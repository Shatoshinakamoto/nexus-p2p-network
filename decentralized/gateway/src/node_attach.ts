// File: decentralized/gateway/src/node_attach.ts
// Purpose: the signed node attachment protocol (NODE-SPEC section 3) for the TypeScript gateway, so the five p2pnode
//   implementations can attach to it the way they attach to the Go gateway: hello, auth (Ed25519 challenge), capabilities,
//   heartbeat (the command channel), events and command_result. Chat requests reach an attached node as signed
//   `run_inference` commands. Not implemented here (the node is told nothing about them): the workspace extension,
//   `run_job` sandbox runs, inputs by reference and open enrollment.
// How it plugs in: an attached node is registered in the base gateway's Registry with a loopback "proxy" endpoint
//   (http://127.0.0.1:<port>/n/<random>) that speaks the Ollama /api/chat form, so the base gateway's routing, trust levels,
//   failover, quotas and metering treat it like any HTTP node. The proxy turns each request into a signed command.
// Inputs (untrusted): node requests on the attach listener (DGW_NODE_LISTEN), node events and results.
// Security controls:
//   - CWE-306: no hello without the enrollment token (constant-time compare); failures feed the per-IP lockout (CWE-307);
//   - CWE-287: the node proves an Ed25519 key over fresh nonces and the gateway id; peer_id must be sha256(key)[0:40];
//     a nonce pair is single use and expires after 60 s (CWE-294);
//   - commands are Ed25519-signed envelopes with a 60 s life and a random nonce; nodes pin the gateway public key (CWE-345);
//   - the trust level of an attached node is the gateway's GATEWAY_NODE_TRUST, never anything the node sends (CWE-807);
//   - CWE-770: bounded peers, pending hellos, command queue, event buffer, request bodies; CWE-319: a non-loopback listener
//     needs TLS unless DGW_NODE_ALLOW_INSECURE_HTTP=true (INSECURE - DEV ONLY);
//   - the loopback proxy path holds a random 128-bit secret per node and is bound to 127.0.0.1 (CWE-306);
//   - CWE-532: prompts, tokens and keys are never logged.
// Dependencies: node:crypto/http only.
import http from "node:http";
import https from "node:https";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { GatewayKey, verifySig } from "p2p-decentralized-protocol";
import { requestUrl, type Gateway } from "p2p-gateway";
import type { Node } from "p2p-gateway/core";
const modelKey = (name: string): string => (name.endsWith(":latest") ? name.slice(0, -7) : name);

type Json = Record<string, any>;
export interface NodeAttachConfig { listen: string; keyFile: string; allowedPeers: string[]; tlsCert: string; tlsKey: string; allowInsecureHttp: boolean }

const MAX_PEERS = 1024, MAX_PENDING = 4096, PENDING_TTL_S = 60, CMD_TTL_S = 60, MAX_QUEUE = 256, PER_HEARTBEAT = 32, MAX_EVENTS = 4096, MAX_RESULT = 8 << 20;
const AUTH_TAG = Buffer.from("P2PNODE-AUTH-V1"), CMD_TAG = Buffer.from("P2PNODE-CMD-V1");
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const safeEq = (a: string, b: string) => { const x = createHash("sha256").update(a).digest(), y = createHash("sha256").update(b).digest(); return timingSafeEqual(x, y); };
const hexOf = (v: unknown, n: number): Buffer | null => (typeof v === "string" && v.length === n * 2 && /^[0-9a-fA-F]+$/.test(v) ? Buffer.from(v, "hex") : null);
const be16 = (n: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const be64 = (n: number) => { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(n)); return b; };

export const authBytes = (cn: Buffer, sn: Buffer, gid: string): Buffer => Buffer.concat([AUTH_TAG, cn, sn, Buffer.from(gid)]);
export const envelopeBytes = (gid: string, issued: number, expires: number, nonce: Buffer, payload: Buffer): Buffer =>
  Buffer.concat([CMD_TAG, be16(Buffer.byteLength(gid)), Buffer.from(gid), be64(issued), be64(expires), be16(nonce.length), nonce, payload]);

interface Job { events: Json[]; wake?: () => void; overflow: boolean }
interface Peer {
  id: string; pub: Buffer; tokenHash: string; open: false; caps?: Json; name: string; loaded: Map<string, string>;
  queue: Json[]; results: Map<string, (r: Json) => void>; jobs: Map<string, Job>; lastSeen: number; node?: Node; secret: string; active: number;
}
class HttpErr extends Error { constructor(public status: number, public code: string, msg = code) { super(msg); } }

export class NodeAttach {
  readonly key: GatewayKey;
  private pending = new Map<string, { cn: Buffer; sn: Buffer; pub: Buffer; at: number }>();
  private peers = new Map<string, Peer>();
  private sessions = new Map<string, Peer>();
  private bySecret = new Map<string, Peer>();
  private srv?: http.Server | https.Server; private proxy?: http.Server; private proxyPort = 0;
  private allowed: Set<string> | null;
  constructor(private gw: Gateway, key: GatewayKey, private cfg: NodeAttachConfig, private now: () => number = () => Math.floor(Date.now() / 1000)) {
    this.key = key;
    this.allowed = cfg.allowedPeers.length ? new Set(cfg.allowedPeers) : null;
  }
  /** The id nodes put in `gateway_id`: derived from the node key, so it cannot be claimed without the key. */
  get gatewayId(): string { return this.key.id; }

  async start(): Promise<number> {
    const [host, portText] = splitListen(this.cfg.listen);
    const loopback = host === "127.0.0.1" || host === "::1" || host === "localhost";
    if (!loopback && !this.cfg.tlsCert && !this.cfg.allowInsecureHttp) throw new Error("DGW_NODE_LISTEN is not loopback: set DGW_NODE_TLS_CERT and DGW_NODE_TLS_KEY (or DGW_NODE_ALLOW_INSECURE_HTTP=true, INSECURE - DEV ONLY)");
    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => { void this.handle(req, res); };
    this.srv = this.cfg.tlsCert ? https.createServer({ cert: readFileSync(this.cfg.tlsCert), key: readFileSync(this.cfg.tlsKey) }, handler) : http.createServer(handler);
    this.proxy = http.createServer((req, res) => { void this.handleProxy(req, res); });
    await new Promise<void>((r, j) => { this.proxy!.once("error", j); this.proxy!.listen(0, "127.0.0.1", r); });
    this.proxyPort = (this.proxy.address() as { port: number }).port;
    return await new Promise<number>((r, j) => { this.srv!.once("error", j); this.srv!.listen(Number(portText), host, () => r((this.srv!.address() as { port: number }).port)); });
  }
  async close(): Promise<void> {
    for (const s of [this.srv, this.proxy]) if (s) await new Promise<void>((r) => { s.close(() => r()); (s as any).closeAllConnections?.(); });
  }

  // ---------------------------------------------------------------- node-facing protocol
  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const ip = req.socket.remoteAddress ?? "?";
    try {
      if (req.method !== "POST") throw new HttpErr(404, "not_found", "not found");
      const lock = this.gw.fails.lockedFor(ip);
      if (lock > 0) throw new HttpErr(429, "rate_limited", "too many failures");
      const path = requestUrl(req.url)?.pathname ?? ""; // not a path: no route, so 404 below
      const body = await this.readBody(req);
      let out: Json;
      switch (path) {
        case "/v1/node/hello": out = this.hello(req, body, ip); break;
        case "/v1/node/auth": out = this.auth(body, ip); break;
        case "/v1/node/capabilities": out = this.capabilities(this.session(req, ip), body); break;
        case "/v1/node/heartbeat": out = this.heartbeat(this.session(req, ip), body); break;
        case "/v1/node/events": out = this.events(this.session(req, ip), body); break;
        case "/v1/node/command_result": out = this.commandResult(this.session(req, ip), body); break;
        default: throw new HttpErr(404, "not_found", "not found");
      }
      send(res, 200, out);
    } catch (e) {
      if (e instanceof HttpErr) send(res, e.status, { error: { message: e.message, type: e.code, code: e.code } });
      else { console.error("node attach: internal error"); send(res, 500, { error: { message: "internal error", type: "internal", code: "internal" } }); }
    }
  }

  private async readBody(req: http.IncomingMessage): Promise<Json> {
    const lim = this.gw.cfg.maxBodyBytes; const chunks: Buffer[] = []; let n = 0;
    for await (const ch of req) { n += (ch as Buffer).length; if (n > lim) throw new HttpErr(413, "too_large", "request too large"); chunks.push(ch as Buffer); }
    let b: any; try { b = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { throw new HttpErr(400, "invalid_request", "invalid JSON"); }
    if (!b || typeof b !== "object" || Array.isArray(b)) throw new HttpErr(400, "invalid_request", "body must be an object");
    return b;
  }

  private hello(req: http.IncomingMessage, b: Json, ip: string): Json {
    const tok = /^Bearer (.+)$/.exec(String(req.headers.authorization ?? ""))?.[1] ?? "";
    // SECURITY: no token, no attachment (CWE-306); a failure counts toward the per-IP lockout (CWE-307).
    if (!this.gw.cfg.enrollToken || !safeEq(tok, this.gw.cfg.enrollToken)) { this.gw.fails.failure(ip); throw new HttpErr(401, "unauthenticated", "invalid enrollment token"); }
    const ident = b.identity; const pub = ident && typeof ident === "object" ? hexOf(ident.public_key_hex, 32) : null; const cn = hexOf(b.client_nonce_hex, 32);
    if (b.protocol_version !== 1 || !pub || !cn || ident.key_algorithm !== "ed25519") throw new HttpErr(400, "invalid_request", "invalid hello");
    const pid = sha(pub).slice(0, 40);
    if (ident.peer_id !== pid) throw new HttpErr(400, "invalid_request", "peer_id does not match the public key");
    if (this.allowed && !this.allowed.has(pid)) throw new HttpErr(403, "permission_denied", "peer not allowed"); // CWE-284
    const t = this.now();
    for (const [k, p] of this.pending) if (t - p.at > PENDING_TTL_S) this.pending.delete(k);
    if ((!this.peers.has(pid) && this.peers.size >= MAX_PEERS) || (!this.pending.has(pid) && this.pending.size >= MAX_PENDING)) throw new HttpErr(503, "registry_full", "node capacity reached");
    const sn = randomBytes(32);
    this.pending.set(pid, { cn, sn, pub, at: t });
    return { gateway_id: this.gatewayId, server_nonce_hex: sn.toString("hex") };
  }

  private auth(b: Json, ip: string): Json {
    const pid = String(b.peer_id ?? ""); const sig = hexOf(b.signature_hex, 64);
    const p = this.pending.get(pid); this.pending.delete(pid); // SECURITY: single use (CWE-294)
    if (!p || this.now() - p.at > PENDING_TTL_S) { this.gw.fails.failure(ip); throw new HttpErr(401, "unauthenticated", "no pending hello"); }
    if (!sig || !verifySig(p.pub, authBytes(p.cn, p.sn, this.gatewayId), sig)) { this.gw.fails.failure(ip); throw new HttpErr(401, "unauthenticated", "bad signature"); }
    const token = randomBytes(32).toString("hex");
    const old = this.peers.get(pid);
    const peer: Peer = { id: pid, pub: p.pub, tokenHash: sha(token), open: false, name: old?.name ?? "", loaded: old?.loaded ?? new Map(), queue: old?.queue ?? [], results: old?.results ?? new Map(),
      jobs: old?.jobs ?? new Map(), lastSeen: this.now(), node: old?.node, secret: old?.secret ?? randomBytes(16).toString("hex"), active: 0, caps: old?.caps };
    if (old) this.sessions.delete(old.tokenHash); // a re-auth ends the old session; jobs and queue carry over
    this.peers.set(pid, peer); this.sessions.set(peer.tokenHash, peer); this.bySecret.set(peer.secret, peer);
    return { session_token: token };
  }

  private session(req: http.IncomingMessage, ip: string): Peer {
    const tok = /^Bearer (.+)$/.exec(String(req.headers.authorization ?? ""))?.[1] ?? "";
    const p = tok ? this.sessions.get(sha(tok)) : undefined;
    if (!p) { this.gw.fails.failure(ip); throw new HttpErr(401, "unauthenticated", "invalid session"); }
    return p;
  }

  private setLoaded(p: Peer, v: unknown): void {
    if (!Array.isArray(v)) return;
    const m = new Map<string, string>();
    for (const e of v.slice(0, 64)) if (e && typeof e.name === "string" && e.name.length < 200 && typeof e.digest === "string" && /^(sha256:)?[0-9a-f]{64}$/i.test(e.digest)) m.set(e.name, e.digest.replace(/^sha256:/i, "").toLowerCase());
    p.loaded = m;
  }

  private capabilities(p: Peer, b: Json): Json {
    if (b.peer_id !== p.id) throw new HttpErr(400, "invalid_request", "invalid capabilities");
    p.caps = b; p.lastSeen = this.now();
    p.name = typeof b.node_name === "string" ? b.node_name : "";
    this.setLoaded(p, b.loaded);
    this.syncNode(p, true);
    return {};
  }

  private heartbeat(p: Peer, b: Json): Json {
    p.lastSeen = this.now();
    const st = b.status && typeof b.status === "object" ? b.status : {};
    if (Number.isInteger(st.active_jobs) && st.active_jobs >= 0 && st.active_jobs < 1e6) p.active = st.active_jobs;
    this.setLoaded(p, st.loaded);
    this.syncNode(p, false);
    return { commands: p.queue.splice(0, PER_HEARTBEAT) };
  }

  private events(p: Peer, b: Json): Json {
    const j = typeof b.job_id === "string" ? p.jobs.get(b.job_id) : undefined;
    if (typeof b.job_id !== "string" || !b.event || typeof b.event !== "object") throw new HttpErr(400, "invalid_request", "invalid event");
    if (j) { if (j.events.length >= MAX_EVENTS) j.overflow = true; else j.events.push(b.event); j.wake?.(); } // SECURITY: bounded (CWE-770)
    return {};
  }

  private commandResult(p: Peer, b: Json): Json {
    const id = typeof b.command_id === "string" ? b.command_id : "";
    const cb = p.results.get(id); p.results.delete(id);
    if (b.capabilities && typeof b.capabilities === "object") this.setLoaded(p, b.capabilities.loaded);
    cb?.(b);
    return {};
  }

  /** Adds or refreshes the Registry entry that routing uses. Trust is the gateway's GATEWAY_NODE_TRUST (CWE-807). */
  private syncNode(p: Peer, full: boolean): void {
    const caps = p.caps; if (!caps) return;
    const reg = this.gw.registry; const models = [...p.loaded.keys()].sort();
    if (p.node && !full && reg.nodes.get(p.node.id) === p.node) { reg.heartbeat(p.node, models); this.setDigests(p.node, p); return; }
    const devs: any[] = Array.isArray(caps.devices) ? caps.devices.slice(0, 16) : [];
    const num = (v: unknown, max: number) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.min(v, max) : 0);
    const vram = devs.reduce((s, d) => s + num(d?.vram_total_bytes, 2 ** 50) / 2 ** 30, 0);
    const ram = num(caps.system_ram_bytes, 2 ** 50) / 2 ** 30; const cores = Math.floor(num(caps.cpu_cores, 4096));
    const name = (`${p.name || "node"}-${p.id.slice(0, 6)}`).replace(/[^\w .@-]/g, "_").slice(-64);
    const [n] = reg.register(name, vram > 0 ? "gpu" : "cpu", Math.min(vram, 4096), Math.min(ram, 65536), cores, `http://127.0.0.1:${this.proxyPort}/n/${p.secret}`, models, false, false, this.gw.cfg.nodeTrust);
    p.node = n; this.setDigests(n, p);
  }
  private setDigests(n: Node, p: Peer): void { n.digests = new Map([...p.loaded].map(([name, d]) => [modelKey(name), d] as [string, string])); }

  // ---------------------------------------------------------------- gateway -> node
  private sign(cmd: Json): Json {
    const payload = Buffer.from(JSON.stringify(cmd)); const t = this.now(); const nonce = randomBytes(16);
    const sig = this.key.sign(envelopeBytes(this.gatewayId, t, t + CMD_TTL_S, nonce, payload));
    return { payload_b64: payload.toString("base64"), signature_hex: sig.toString("hex"), gateway_id: this.gatewayId, issued_at_unix: t, expires_at_unix: t + CMD_TTL_S, nonce_hex: nonce.toString("hex"), command_id: cmd.command_id };
  }
  private enqueue(p: Peer, type: string, body: Json, wantResult: boolean): { cid: string; result?: Promise<Json> } | null {
    if (p.queue.length >= MAX_QUEUE) return null;
    const cid = randomBytes(8).toString("hex"); let result: Promise<Json> | undefined;
    if (wantResult) result = new Promise<Json>((r) => p.results.set(cid, r));
    p.queue.push(this.sign({ command_id: cid, type, [type]: body }));
    return { cid, result };
  }

  private async handleProxy(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    // SECURITY: read without a throw; this line stands outside the try block, where a throw would end the process (CWE-248).
    const m = /^\/n\/([0-9a-f]{32})\/api\/chat$/.exec(requestUrl(req.url)?.pathname ?? "");
    const p = m ? this.bySecret.get(m[1]) : undefined;
    if (req.method !== "POST" || !p) return send(res, 404, { error: "not found" });
    const ac = new AbortController(); res.on("close", () => { if (!res.writableEnded) ac.abort(); });
    try {
      const chunks: Buffer[] = []; let n = 0; const lim = this.gw.cfg.maxBodyBytes;
      for await (const ch of req) { n += (ch as Buffer).length; if (n > lim * 4) return send(res, 413, { error: "too large" }); chunks.push(ch as Buffer); }
      let raw = Buffer.concat(chunks); if (req.headers["content-encoding"] === "gzip") raw = gunzipSync(raw, { maxOutputLength: lim * 8 });
      await this.dispatch(p, JSON.parse(raw.toString("utf8")), res, ac.signal);
    } catch { if (!res.headersSent) send(res, 502, { error: "node error" }); else res.end(); }
  }

  private async dispatch(p: Peer, body: Json, res: http.ServerResponse, signal: AbortSignal): Promise<void> {
    const model = String(body.model ?? ""); const stream = body.stream === true;
    const offlineMs = this.gw.cfg.heartbeatTimeoutSec * 1000, timeoutMs = this.gw.cfg.nodeTimeoutSec * 1000;
    if ((this.now() - p.lastSeen) * 1000 > offlineMs) return send(res, 503, { error: "node offline" });
    const digest = [model, model + ":latest", model.replace(/:latest$/, "")].map((c) => p.loaded.get(c)).find(Boolean);
    if (!digest) return send(res, 503, { error: "model not loaded on node" });
    const jobId = randomBytes(8).toString("hex"); const job: Job = { events: [], overflow: false };
    const o = body.options && typeof body.options === "object" ? body.options : {}; const opts: Json = {};
    for (const [k, s] of [["max_tokens", "num_predict"], ["temperature", "temperature"], ["context_tokens", "num_ctx"]] as const) if (o[s] != null) opts[k] = o[s];
    const run: Json = { job_id: jobId, model_digest: digest, messages: Array.isArray(body.messages) ? body.messages : [], origin: "public", options: opts };
    for (const k of ["tools", "files"]) if (body[k] != null) run[k] = body[k];
    const q = this.enqueue(p, "run_inference", run, true);
    if (!q) return send(res, 503, { error: "node busy" });
    p.jobs.set(jobId, job);
    const done = (completed: boolean) => { p.jobs.delete(jobId); if (!completed) { p.results.delete(q.cid); this.enqueue(p, "cancel_job", { job_id: jobId }, false); } };
    const ack = await Promise.race([q.result!, sleep(Math.min(timeoutMs, offlineMs), signal)]);
    if (!ack || ack.ok !== true) { done(false); return send(res, 503, { error: ack ? "node rejected job: " + String(ack.error?.code ?? "error").replace(/[^a-z_]/g, "").slice(0, 40) : "node timeout" }); }
    const prompt = (run.messages as any[]).reduce((s, m) => s + (typeof m?.content === "string" ? m.content.length : 0), 0); const promptTokens = Math.max(1, Math.ceil(prompt / 4));
    const deadline = Date.now() + timeoutMs; let text = ""; const calls: any[] = []; let started = false; let final: Json = {};
    for (;;) {
      if (job.overflow) { done(false); return fail(res, started, "resource_exhausted"); }
      const ev = job.events.shift();
      if (!ev) {
        if (signal.aborted) return done(false);
        if (Date.now() > deadline) { done(false); return fail(res, started, "deadline_exceeded"); }
        if ((this.now() - p.lastSeen) * 1000 > offlineMs) { done(false); return fail(res, started, "unavailable"); }
        await new Promise<void>((r) => { const t = setTimeout(r, 1000); job.wake = () => { clearTimeout(t); r(); }; });
        continue;
      }
      if (ev.type === "token") {
        const tok = typeof ev.token === "string" ? ev.token : ""; const tc = Array.isArray(ev.tool_calls) ? ev.tool_calls : [];
        if (text.length + tok.length > MAX_RESULT) { done(false); return fail(res, started, "resource_exhausted"); }
        if (stream) { if (!started) { started = true; res.writeHead(200, { "Content-Type": "application/x-ndjson" }); } res.write(JSON.stringify(chunk(model, tok, tc, false, {}, 0)) + "\n"); }
        else { text += tok; calls.push(...tc); }
      } else if (ev.type === "completed") {
        if (!stream && !text) text = decodeResult(ev);
        final = ev; done(true);
        if (stream) { if (!started) res.writeHead(200, { "Content-Type": "application/x-ndjson" }); res.end(JSON.stringify(chunk(model, "", [], true, final, promptTokens)) + "\n"); }
        else send(res, 200, chunk(model, text, calls, true, final, promptTokens));
        return;
      } else if (ev.type === "error") { done(true); return fail(res, started, "node_error"); }
    }
  }
}

function fail(res: http.ServerResponse, started: boolean, code: string): void {
  if (started) { res.write(JSON.stringify({ error: "node error" }) + "\n"); res.end(); } else send(res, 503, { error: "node error: " + code });
}
function sleep(ms: number, signal: AbortSignal): Promise<null> { return new Promise((r) => { const t = setTimeout(() => r(null), ms); signal.addEventListener("abort", () => { clearTimeout(t); r(null); }, { once: true }); }); }

/** Ollama /api/chat object (what the base gateway parses). Timings are untrusted: only whole numbers in [0, 2^53-1] pass. */
export function chunk(model: string, text: string, calls: any[], done: boolean, final: Json, promptTokens: number): Json {
  const message: Json = { role: "assistant", content: text }; if (calls.length) message.tool_calls = calls;
  const o: Json = { model, created_at: new Date().toISOString(), message, done };
  if (done) {
    o.prompt_eval_count = promptTokens; o.done_reason = "stop";
    o.eval_count = typeof final.tokens === "number" && final.tokens >= 0 ? Math.min(Math.floor(final.tokens), 1e9) : 0;
    for (const f of ["load_duration", "prompt_eval_duration", "eval_duration"]) { const v = final[f]; if (Number.isInteger(v) && v >= 0 && v <= Number.MAX_SAFE_INTEGER) o[f] = v; }
  }
  return o;
}

/** Unpacks result_gzip_b64, bounded and checked against result_sha256 (CWE-409, CWE-345). "" when absent or bad. */
export function decodeResult(ev: Json): string {
  if (typeof ev.result_gzip_b64 !== "string" || !ev.result_gzip_b64) return "";
  try {
    const raw = gunzipSync(Buffer.from(ev.result_gzip_b64, "base64"), { maxOutputLength: MAX_RESULT });
    if (typeof ev.result_sha256 === "string" && ev.result_sha256 && !safeEq(sha(raw), ev.result_sha256.toLowerCase())) return "";
    return raw.toString("utf8");
  } catch { return ""; }
}

function splitListen(l: string): [string, string] {
  const m = /^(\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(l); if (!m) throw new Error("DGW_NODE_LISTEN must be host:port");
  return [m[1].replace(/^\[|\]$/g, ""), m[2]];
}
function send(res: http.ServerResponse, status: number, body: unknown): void {
  const data = Buffer.from(JSON.stringify(body)); res.writeHead(status, { "Content-Type": "application/json", "Content-Length": data.length }); res.end(data);
}
