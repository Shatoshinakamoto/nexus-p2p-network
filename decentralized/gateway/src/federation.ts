// File: decentralized/gateway/src/federation.ts
// Purpose: federation MEMBER for the TypeScript main gateway (platform roadmap phase 7, docs/features/federation-member.md).
//   The gateway joins a hub over an outbound HTTPS link, reports a coarse capacity record every 5 s, and runs the only two
//   signed commands a hub may send: fed_infer (one non-streaming chat request) and fed_cancel. Same wire protocol as the Go
//   member, so the Go hub (and any conforming hub) works unchanged.
// Inputs: DecentralizedConfig (DGW_FEDERATION_*), the hub's answers (untrusted), the base gateway (registry, key store).
// Outputs: HTTPS POSTs to the hub; fed_infer runs through the gateway's OWN public API on loopback with an in-memory
//   internal key, so routing, trust levels, model catalog, quotas and rate limits are the base gateway's, not a copy.
// Security controls:
//   - https only, TLS 1.2+, verification on, optional private CA, no redirects, bounded answers (CWE-319, CWE-295, CWE-601, CWE-770);
//   - commands: strict envelope parser, pinned hub keys (1-2), lifetime <= 300 s, 30 s skew, tagged signature layout, replay
//     cache until expiry that fails closed when full (CWE-345, CWE-294, CWE-190);
//   - only fed_infer / fed_cancel exist; any other type is refused (NIST AC-6, CWE-269);
//   - effective trust = max(request min_trust, DGW_FEDERATION_MIN_NODE_TRUST); private requests are refused (NIST AC-4);
//   - capacity record carries model names, digests and node counts per level only (CWE-200);
//   - secrets (enrollment token, key seed) live in owner-only files and are never logged or returned (CWE-532, CWE-732);
//   - the internal key's secret is random per process, kept in memory and used on loopback only (CWE-798).
// Dependencies: node:https, node:crypto, p2p-decentralized-protocol (key + signature helpers), p2p-gateway (registry, keys).
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { GatewayKey, verifySig } from "p2p-decentralized-protocol";
import { checkOptions } from "p2p-gateway/options";
import { meetsTrust, stricterTrust, modelBase, MODEL_NAME_RE, type ApiKey, type Json, type Trust } from "p2p-gateway/core";
import type { Gateway } from "p2p-gateway";
import { loadOrCreateKey } from "./advertiser.js";
import { ConnectProxyAgent, type ConnectProxy } from "./connect_proxy.js";

export const HEARTBEAT_MS = 5000;
export const MAX_BACKOFF_MS = 60000;
const MAX_SMALL = 64 << 10, MAX_HEARTBEAT_ANSWER = 16 << 20, MAX_TTL = 300, MAX_SKEW = 30, REPLAY_CAP = 16384;
const MAX_MESSAGES = 256, MAX_ANSWER_BYTES = 4 << 20, COMMANDS_PER_HEARTBEAT = 32, MAX_MODELS = 256, REPORT_SLOTS = 64;
const ID_RE = /^[A-Za-z0-9._:-]{1,64}$/, TOKEN_RE = /^[\x21-\x7e]{16,512}$/;
const AUTH_TAG = Buffer.from("P2PFED-AUTH-V1"), CMD_TAG = Buffer.from("P2PFED-CMD-V1");
const INFER_FIELDS = ["request_id", "model", "messages", "options", "min_trust", "stream", "user"];

export interface FederationConfig {
  hubUrl: string; tokenFile: string; keyFile: string; hubKeys: string[]; caFile: string;
  /** DGW_FEDERATION_PROXY (ADR-026 phase 3): CONNECT proxy for the hub link only, e.g. the reach sidecar for a hub behind NAT. */
  proxy?: ConnectProxy | null;
  minNodeTrust: Trust; maxConcurrent: number; monthlyTokens: number; models: string[];
}

/** Reads an owner-only secret file (<= 4096 bytes). Errors never contain file content. */
export function readSecretFile(path: string, label: string): string {
  const st = statSync(path);
  if (!st.isFile()) throw new Error(`${label} must be a regular file`);
  if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Error(`${label} must not be readable by group or others`);
  if (st.size > 4096) throw new Error(`${label} is too large`);
  return readFileSync(path, "utf8").trim();
}

const be16 = (n: number): Buffer => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const be64 = (n: number): Buffer => { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(n)); return b; };
/** NODE-SPEC 3.1 layout: tag || u16 len(hub) || hub || i64 issued || i64 expires || u16 len(nonce) || nonce || payload. */
export function envelopeBytes(tag: Buffer, hubId: string, issued: number, expires: number, nonce: Buffer, payload: Buffer): Buffer {
  return Buffer.concat([tag, be16(Buffer.byteLength(hubId)), Buffer.from(hubId), be64(issued), be64(expires), be16(nonce.length), nonce, payload]);
}
export const authBytes = (cn: Buffer, sn: Buffer, hubId: string): Buffer => Buffer.concat([AUTH_TAG, cn, sn, Buffer.from(hubId)]);

const hexBytes = (s: unknown, min: number, max = min): Buffer | null =>
  typeof s === "string" && /^([0-9a-fA-F]{2})+$/.test(s) && s.length / 2 >= min && s.length / 2 <= max ? Buffer.from(s, "hex") : null;

/** Verifies hub command envelopes against the pinned keys. */
export class EnvelopeVerifier {
  private seen = new Map<string, number>();
  constructor(private keys: Buffer[], private maxBytes: number) {}
  /** @returns the command object, or a fixed error code. */
  verify(raw: unknown, hubId: string, now: number): { cmd: Json } | { code: string } {
    const allowed = ["payload_b64", "signature_hex", "gateway_id", "issued_at_unix", "expires_at_unix", "nonce_hex", "command_id"];
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { code: "invalid_argument" };
    const e = raw as Json;
    for (const k of Object.keys(e)) if (!allowed.includes(k) || e[k] === null) return { code: "invalid_argument" };
    for (const k of allowed.slice(0, 6)) if (!(k in e)) return { code: "invalid_argument" };
    if (typeof e.payload_b64 !== "string" || typeof e.gateway_id !== "string" || !Number.isSafeInteger(e.issued_at_unix) || !Number.isSafeInteger(e.expires_at_unix)
      || (e.command_id !== undefined && typeof e.command_id !== "string")) return { code: "invalid_argument" };
    const nonce = hexBytes(e.nonce_hex, 16, 64), sig = hexBytes(e.signature_hex, 64);
    const payload = /^[A-Za-z0-9+/]*={0,2}$/.test(e.payload_b64) ? Buffer.from(e.payload_b64, "base64") : null;
    if (!nonce || !sig || !payload || payload.toString("base64") !== e.payload_b64) return { code: "invalid_argument" };
    if (!hubId || e.gateway_id !== hubId) return { code: "untrusted_hub" };
    const issued = e.issued_at_unix as number, expires = e.expires_at_unix as number;
    if (expires <= issued || expires - issued > MAX_TTL) return { code: "ttl_too_long" };
    if (issued > now + MAX_SKEW) return { code: "from_future" };
    if (now >= expires) return { code: "expired" };
    if (payload.length > this.maxBytes) return { code: "too_large" }; // before any further work (CWE-770)
    const msg = envelopeBytes(CMD_TAG, hubId, issued, expires, nonce, payload);
    if (!this.keys.some((k) => verifySig(k, msg, sig))) return { code: "bad_signature" };
    // SECURITY: the replay key is the decoded nonce (a re-cased hex copy is the same nonce); entries live until expiry.
    const key = nonce.toString("hex");
    if (this.seen.has(key)) return { code: "replay" };
    if (this.seen.size >= REPLAY_CAP) for (const [n, x] of this.seen) if (x <= now) this.seen.delete(n);
    if (this.seen.size >= REPLAY_CAP) return { code: "replay_cache_full" }; // fail closed
    this.seen.set(key, expires);
    let cmd: unknown; try { cmd = JSON.parse(payload.toString("utf8")); } catch { return { code: "invalid_argument" }; }
    if (!cmd || typeof cmd !== "object" || Array.isArray(cmd)) return { code: "invalid_argument" };
    if (e.command_id !== undefined && (cmd as Json).command_id !== e.command_id) return { code: "invalid_argument" };
    return { cmd: cmd as Json };
  }
}

export interface FedRequest { id: string; model: string; msgs: Json[]; opts: Json; minTrust: Trust; user: string }
export type Parsed = { req: FedRequest } | { code: string; message: string };

/** Strict fed_infer parser: unknown fields, private requests and streaming are refused. */
export function parseFedInfer(b: unknown, maxBytes: number): Parsed {
  const bad = (code: string, message: string): Parsed => ({ code, message });
  if (!b || typeof b !== "object" || Array.isArray(b)) return bad("invalid_request", "fed_infer must be an object");
  const o = b as Json;
  for (const k of Object.keys(o)) if (!INFER_FIELDS.includes(k)) return bad("invalid_request", "fed_infer has an unknown field");
  if (typeof o.request_id !== "string" || !ID_RE.test(o.request_id)) return bad("invalid_request", "request_id must be 1-64 of [A-Za-z0-9._:-]");
  if (typeof o.model !== "string" || !MODEL_NAME_RE.test(o.model)) return bad("invalid_request", "invalid model name");
  if ("stream" in o && o.stream !== false) return bad("unsupported", "streaming federated requests are not supported yet; send stream false");
  let user = "";
  if ("user" in o) { if (typeof o.user !== "string" || !ID_RE.test(o.user)) return bad("invalid_request", "user must be 1-64 of [A-Za-z0-9._:-]"); user = o.user; }
  if (o.min_trust === "private") return bad("private_not_federated", "private requests are never federated");
  if (o.min_trust !== "trusted" && o.min_trust !== "public") return bad("invalid_request", "min_trust must be trusted or public");
  if (!Array.isArray(o.messages) || o.messages.length < 1 || o.messages.length > MAX_MESSAGES) return bad("invalid_request", "messages must be a list of 1-256 messages");
  let total = 0; const msgs: Json[] = [];
  for (const m of o.messages) {
    if (!m || typeof m !== "object" || Object.keys(m).length !== 2 || typeof m.content !== "string" || !["system", "user", "assistant"].includes(m.role))
      return bad("invalid_request", "each message holds exactly a role (system, user or assistant) and a string content");
    total += Buffer.byteLength(m.content);
    if (total > maxBytes) return bad("too_large", "messages are too large");
    msgs.push({ role: m.role, content: m.content });
  }
  const opts: Json = {};
  if (o.options !== undefined && o.options !== null) {
    if (typeof o.options !== "object" || Array.isArray(o.options)) return bad("invalid_request", "options must be an object");
    for (const [k, v] of Object.entries(o.options as Json)) {
      if (!["temperature", "num_predict", "top_p", "top_k", "seed", "stop", "num_ctx"].includes(k)) return bad("invalid_request", "options has an unknown key");
      opts[k] = v;
    }
    const err = checkOptions(opts);
    if (err) return bad("invalid_request", err);
  }
  return { req: { id: o.request_id, model: o.model, msgs, opts, minTrust: o.min_trust as Trust, user } };
}

/** Maps a gateway error answer to the member protocol's error codes. */
export function errorCode(status: number, message: string): string {
  const m = message.toLowerCase();
  if (status === 404) return "model_not_found";
  if (status === 429) return m.includes("quota") || m.includes("monthly") ? "quota_exceeded" : m.includes("concurrent") ? "concurrency_limit" : "rate_limit_exceeded";
  if (status === 503) return m.includes("trust level") ? "no_eligible_node" : m.includes("busy") ? "overloaded" : "no_capacity";
  return "upstream_error";
}

/** Rebuilds a node answer from allow-listed fields (CWE-345); text cut at 4 MiB on a character boundary. */
export function fedAnswer(res: Json, model: string, p: number, k: number): Json {
  let content = typeof res?.message?.content === "string" ? res.message.content : "";
  let reason = res?.done_reason === "length" ? "length" : "stop"; let truncated = false;
  if (Buffer.byteLength(content) > MAX_ANSWER_BYTES) {
    content = Buffer.from(content).subarray(0, MAX_ANSWER_BYTES).toString("utf8").replace(/�$/, ""); truncated = true; reason = "length";
  }
  return { model, message: { role: "assistant", content }, done_reason: reason, truncated, usage: { prompt_tokens: p, completion_tokens: k } };
}

interface Running { ac: AbortController; user: string; cancelled: boolean }

export class FederationMember {
  readonly key: GatewayKey;
  readonly memberId: string;
  state: "starting" | "connected" | "disconnected" | "left" = "starting";
  lastErr = "";
  counts = { accepted: 0, completed: 0, failed: 0, cancelled: 0, refused: 0, rejected: 0, results_not_sent: 0 };
  private token: string;
  private base: string;
  private hubKeys: Buffer[];
  private verifier: EnvelopeVerifier;
  private agent: https.Agent;
  private hubId = "";
  private session = "";
  private running = new Map<string, Running>();
  private perUser = new Map<string, number>();
  private reports = 0;
  private apiKey?: ApiKey; private apiSecret = "";
  private stopped = false; private timer?: NodeJS.Timeout; private ctl = new AbortController();
  private lastCapacity: Json | null = null;

  constructor(private gw: Gateway, private cfg: FederationConfig, private selfBase: () => string, private clock: () => number = () => Math.floor(Date.now() / 1000),
    private auditFn: (event: string, f: Json) => void = (e, f) => console.log(JSON.stringify({ log: "federation", event: e, ...f }))) {
    this.token = readSecretFile(cfg.tokenFile, "federation token file");
    if (!TOKEN_RE.test(this.token)) throw new Error("federation token file must contain a 16-512 character token");
    this.key = loadOrCreateKey(cfg.keyFile);
    this.memberId = this.key.id;
    this.hubKeys = cfg.hubKeys.map((h) => { const b = hexBytes(h, 32); if (!b) throw new Error("DGW_FEDERATION_HUB_KEYS entries must be 64 hex characters"); return b; });
    this.verifier = new EnvelopeVerifier(this.hubKeys, gw.cfg.maxBodyBytes + 4096);
    this.base = cfg.hubUrl.replace(/\/+$/, "");
    // SECURITY: with DGW_FEDERATION_PROXY the same TLS options (CA, TLS 1.2+, the hub host as servername) apply inside the
    // CONNECT tunnel, so verification is unchanged and the proxy and relay see only ciphertext (CWE-295, NIST SC-8).
    const agentOpts: https.AgentOptions = { minVersion: "TLSv1.2", keepAlive: true, ...(cfg.caFile ? { ca: readFileSync(cfg.caFile) } : {}) };
    this.agent = cfg.proxy ? new ConnectProxyAgent(cfg.proxy, agentOpts) : new https.Agent(agentOpts);
    // The operator left earlier: stay out across restarts until the marker file is removed (NIST AC-2(3)).
    if (existsSync(cfg.keyFile + ".left")) this.state = "left";
  }
  private log(event: string, f: Json = {}): void { this.auditFn(event, f); }

  start(): void { if (!this.timer && this.state !== "left") { this.timer = setTimeout(() => void this.loop(), 0); this.timer.unref(); } }
  stop(): void { this.stopped = true; this.ctl.abort(); if (this.timer) clearTimeout(this.timer); for (const r of this.running.values()) r.ac.abort(); this.agent.destroy(); }

  /** One POST to the hub: no redirects, bounded answer, 15 s timeout. Resolves {status, body}. */
  private call(path: string, bearer: string, body: unknown, limit: number): Promise<{ status: number; data: Buffer }> {
    return new Promise((resolve, reject) => {
      const payload = Buffer.from(JSON.stringify(body));
      const u = new URL(this.base + path);
      const req = https.request({ method: "POST", hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, agent: this.agent, timeout: 15000,
        signal: this.ctl.signal, headers: { "Content-Type": "application/json", "Content-Length": payload.length, "Accept": "application/json",
          ...(bearer ? { Authorization: "Bearer " + bearer } : {}) } }, (res) => {
        const chunks: Buffer[] = []; let n = 0;
        res.on("data", (c: Buffer) => { n += c.length; if (n > limit) { req.destroy(new Error("answer_too_large")); return; } chunks.push(c); });
        res.on("end", () => resolve({ status: res.statusCode ?? 0, data: Buffer.concat(chunks) })); // 3xx is returned as a status, never followed
        res.on("error", reject);
      });
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", (e) => reject(new Error(e.message === "answer_too_large" ? "answer_too_large" : "hub_unreachable")));
      req.end(payload);
    });
  }

  private async connect(): Promise<void> {
    const cn = randomBytes(32);
    const h = await this.call("/v1/member/hello", this.token, { protocol_version: 1, identity: { member_id: this.memberId, public_key_hex: this.key.publicKey.toString("hex"), key_algorithm: "ed25519" },
      client_nonce_hex: cn.toString("hex"), software: "p2p-decentralized-gateway-ts" }, MAX_SMALL);
    if (h.status === 401 || h.status === 403) throw new Error("enrollment_refused");
    let hello: Json = {}; try { hello = JSON.parse(h.data.toString("utf8")); } catch { /* checked below */ }
    const sn = hexBytes(hello.server_nonce_hex, 32);
    if (h.status !== 200 || !sn || typeof hello.hub_id !== "string" || !ID_RE.test(hello.hub_id)) throw new Error("bad_hub_answer");
    // SECURITY: the hub id is part of every signed command; a different id on a reconnect stops the link (fail closed).
    if (this.hubId && this.hubId !== hello.hub_id) throw new Error("hub_id_changed");
    const sig = this.key.sign(authBytes(cn, sn, hello.hub_id));
    const a = await this.call("/v1/member/auth", "", { member_id: this.memberId, signature_hex: sig.toString("hex") }, MAX_SMALL);
    if (a.status === 401 || a.status === 403) throw new Error("auth_refused");
    let auth: Json = {}; try { auth = JSON.parse(a.data.toString("utf8")); } catch { /* checked below */ }
    if (a.status !== 200 || typeof auth.session_token !== "string" || !TOKEN_RE.test(auth.session_token)) throw new Error("bad_hub_answer");
    if (this.state === "left") throw new Error("left");
    this.hubId = hello.hub_id; this.session = auth.session_token; this.state = "connected"; this.lastErr = "";
    this.log("joined", { hub_id: this.hubId, member_id: this.memberId });
  }

  private async heartbeat(): Promise<void> {
    const tok = this.session, hubId = this.hubId;
    const rec = this.capacity();
    const r = await this.call("/v1/member/heartbeat", tok, { capacity: rec }, MAX_HEARTBEAT_ANSWER);
    if (r.status === 401) { if (this.session === tok) this.session = ""; throw new Error("session"); }
    let hb: Json = {}; try { hb = JSON.parse(r.data.toString("utf8")); } catch { /* checked below */ }
    if (r.status !== 200 || !Array.isArray(hb.commands)) throw new Error("bad_hub_answer");
    this.lastCapacity = rec;
    hb.commands.forEach((raw: unknown, i: number) => {
      if (i >= COMMANDS_PER_HEARTBEAT) { if (i === COMMANDS_PER_HEARTBEAT) { this.counts.rejected += hb.commands.length - i; this.log("command_rejected", { code: "too_many_commands" }); } return; } // CWE-770
      this.handle(raw, hubId);
    });
  }

  private async loop(): Promise<void> {
    let backoff = 1000;
    while (!this.stopped && this.state !== "left") {
      let wait = HEARTBEAT_MS;
      try {
        if (!this.session) { await this.connect(); wait = 0; } else await this.heartbeat();
        backoff = 1000;
      } catch (e) {
        const code = e instanceof Error ? e.message : "error";
        if (code === "session") wait = 0;
        else {
          if (this.state === "connected") this.state = "disconnected";
          if (this.lastErr !== code) { this.lastErr = code; this.log("link_error", { code }); }
          wait = backoff + Math.floor(Math.random() * (backoff / 2 + 1)); backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
          if (code === "hub_id_changed") return; // stop until a restart
        }
      }
      if (wait > 0) await new Promise<void>((r) => { this.timer = setTimeout(r, wait); this.timer.unref(); });
    }
  }

  /** Verifies one envelope and dispatches its command. Nothing from an unverified envelope is acted on or answered. */
  handle(raw: unknown, hubId: string): void {
    const v = this.verifier.verify(raw, hubId, this.clock());
    if ("code" in v) { this.counts.rejected++; this.log("command_rejected", { code: v.code }); return; }
    const cmd = v.cmd, cid = cmd.command_id, typ = cmd.type;
    if (typeof cid !== "string" || !ID_RE.test(cid) || typeof typ !== "string") { this.counts.rejected++; this.log("command_rejected", { code: "invalid_argument" }); return; }
    if (Object.keys(cmd).length !== 3 || !(typ in cmd)) return this.refuse(cid, "", "invalid_request", "a command holds exactly command_id, type and its body");
    if (this.state === "left") return;
    if (typ === "fed_infer") this.startInfer(cid, cmd[typ]);
    else if (typ === "fed_cancel") this.cancel(cid, cmd[typ]);
    else this.refuse(cid, "", "unsupported_command", "this member runs only fed_infer and fed_cancel");
  }

  private refuse(cid: string, reqId: string, code: string, message: string): void {
    this.counts.refused++; this.log("command_refused", { command_id: cid, request_id: reqId, code });
    this.report({ command_id: cid, ...(reqId ? { request_id: reqId } : {}), status: "refused", error: { code, message } });
  }

  private startInfer(cid: string, body: unknown): void {
    const p = parseFedInfer(body, this.gw.cfg.maxBodyBytes);
    if ("code" in p) return this.refuse(cid, "", p.code, p.message);
    const req = p.req, limit = this.cfg.maxConcurrent, perUser = Math.max(1, Math.floor(limit / 2));
    if (this.cfg.models.length && !this.cfg.models.includes(req.model)) return this.refuse(cid, req.id, "invalid_request", "model is not offered to the federation");
    if (this.running.has(req.id)) return this.refuse(cid, req.id, "duplicate_request", "this request is already running");
    // SECURITY: federation slots, and at most half for one hub user (CWE-770, NIST SC-5).
    if (this.running.size >= limit || (req.user && (this.perUser.get(req.user) ?? 0) >= perUser)) return this.refuse(cid, req.id, "busy", "the member has no free federation slot");
    const job: Running = { ac: new AbortController(), user: req.user, cancelled: false };
    this.running.set(req.id, job); if (req.user) this.perUser.set(req.user, (this.perUser.get(req.user) ?? 0) + 1);
    this.counts.accepted++;
    void this.runInfer(cid, req, job).finally(() => {
      this.running.delete(req.id);
      if (req.user) { const n = (this.perUser.get(req.user) ?? 1) - 1; if (n <= 0) this.perUser.delete(req.user); else this.perUser.set(req.user, n); }
    });
  }

  /** The internal key: random in-memory secret, name "federation", capped monthly tokens. Recreated if an admin deleted it. */
  private internalKey(): { key: ApiKey; secret: string } {
    if (!this.apiKey || !this.gw.keys.keys.has(this.apiKey.id)) {
      for (const k of [...this.gw.keys.keys.values()]) if (k.name === "federation") this.gw.keys.delete(k.id); // stale key from an earlier run
      const [k, s] = this.gw.keys.create("federation", "user", this.cfg.monthlyTokens, null, this.cfg.minNodeTrust, this.cfg.models.length ? this.cfg.models : undefined);
      this.apiKey = k; this.apiSecret = s;
    }
    return { key: this.apiKey, secret: this.apiSecret };
  }

  private async runInfer(cid: string, req: FedRequest, job: Running): Promise<void> {
    const t0 = Date.now(), need = stricterTrust(req.minTrust, this.cfg.minNodeTrust);
    const finish = (counter: keyof FederationMember["counts"], outcome: string, out: Json, extra: Json = {}): void => {
      this.counts[counter]++;
      this.log("fed_infer", { command_id: cid, request_id: req.id, model: req.model.slice(0, 200), trust: need, ...(req.user ? { user: req.user } : {}), outcome, duration_ms: Date.now() - t0, ...extra });
      this.report({ ...out, command_id: cid, request_id: req.id });
    };
    try {
      const { secret } = this.internalKey();
      const timer = setTimeout(() => job.ac.abort(), (this.gw.cfg.nodeTimeoutSec + 30) * 1000); timer.unref();
      let r: { status: number; body: Json };
      // The options go in as the hub set them: this gateway's own chat route bounds the output length (capOutput) and
      // checks the internal key's monthly cap against the limit that was asked for (capPrecheck).
      try { r = await this.loopback(secret, need, { model: req.model, messages: req.msgs, stream: false, options: req.opts }, job.ac.signal); }
      finally { clearTimeout(timer); }
      if (job.cancelled) return finish("cancelled", "cancelled", { status: "cancelled" });
      if (r.status !== 200) {
        const msg = String(r.body?.error?.message ?? r.body?.error ?? "request failed").slice(0, 200);
        const code = errorCode(r.status, msg);
        return finish("failed", code, { status: "error", error: { code, message: msg } });
      }
      const p = Number(r.body.prompt_eval_count) || 0, k = Number(r.body.eval_count) || 0;
      finish("completed", "ok", { status: "ok", result: fedAnswer(r.body, req.model, p, k) }, { prompt_tokens: p, completion_tokens: k });
    } catch {
      if (job.cancelled) return finish("cancelled", "cancelled", { status: "cancelled" });
      finish("failed", "internal", { status: "error", error: { code: "internal", message: "the member could not run the request" } });
    }
  }

  /** POST /api/chat to this gateway on loopback as the internal key. SECURITY: plain HTTP on 127.0.0.1 only (the member is refused with TLS_CERT). */
  private loopback(secret: string, need: Trust, body: Json, signal: AbortSignal): Promise<{ status: number; body: Json }> {
    return new Promise((resolve, reject) => {
      const u = new URL(this.selfBase()); const data = Buffer.from(JSON.stringify(body));
      const req = http.request({ method: "POST", hostname: u.hostname, port: u.port, path: "/api/chat", signal, headers: { "Content-Type": "application/json", "Content-Length": data.length,
        Authorization: "Bearer " + secret, "X-P2P-Trust": need } }, (res) => {
        const chunks: Buffer[] = []; let n = 0;
        res.on("data", (c: Buffer) => { n += c.length; if (n > MAX_ANSWER_BYTES * 2 + 65536) req.destroy(new Error("too_large")); else chunks.push(c); });
        res.on("end", () => { let b: Json = {}; try { b = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* non-JSON: empty */ } resolve({ status: res.statusCode ?? 0, body: b }); });
      });
      req.on("error", reject); req.end(data);
    });
  }

  private cancel(cid: string, body: unknown): void {
    const id = body && typeof body === "object" && !Array.isArray(body) && Object.keys(body).length === 1 ? (body as Json).request_id : undefined;
    if (typeof id !== "string" || !ID_RE.test(id)) return this.refuse(cid, "", "invalid_request", "fed_cancel holds exactly a request_id");
    const j = this.running.get(id); if (j) { j.cancelled = true; j.ac.abort(); }
    this.log("fed_cancel", { command_id: cid, request_id: id, cancelled: !!j });
    this.report({ command_id: cid, request_id: id, status: "ok", result: { cancelled: !!j } });
  }

  /** Sends a result, best effort; at most 64 in flight (CWE-770). */
  private report(out: Json): void {
    if (this.reports >= REPORT_SLOTS || !this.session) { this.counts.results_not_sent++; return; }
    this.reports++;
    void this.call("/v1/member/command_result", this.session, out, MAX_SMALL).then((r) => { if (r.status < 200 || r.status > 299) this.counts.results_not_sent++; })
      .catch(() => { this.counts.results_not_sent++; }).finally(() => { this.reports--; });
  }

  /** Capacity record (section 2.2): coarse numbers only, built with the routing rules (online, failures, catalog digests). */
  capacity(): Json {
    const reg = this.gw.registry, levels: Trust[] = ["private", "trusted", "public"];
    const byModel = new Map<string, { digests: Set<string>; nodes: Record<string, number> }>();
    for (const n of reg.nodes.values()) {
      if (!reg.online(n) || n.failures >= 3 || n.cluster === "distributed" || !meetsTrust(n.trust, this.cfg.minNodeTrust)) continue;
      for (const m of n.models) {
        if (this.cfg.models.length && !this.cfg.models.includes(m)) continue;
        if (reg.catalogReason(n, m)) continue;
        const e = byModel.get(m) ?? { digests: new Set<string>(), nodes: {} }; byModel.set(m, e);
        e.nodes[n.trust] = (e.nodes[n.trust] ?? 0) + 1;
        const d = n.digests.get(modelBase(m)) ?? n.digests.get(m); if (d) e.digests.add(d.startsWith("sha256:") ? d : "sha256:" + d);
      }
    }
    const models = [...byModel.keys()].sort().slice(0, MAX_MODELS).map((name) => {
      const e = byModel.get(name)!; const nodes: Json = {};
      for (const l of levels) if (meetsTrust(l, this.cfg.minNodeTrust)) nodes[l] = e.nodes[l] ?? 0;
      return { name, digests: [...e.digests].sort(), nodes };
    });
    const free = Math.min(this.cfg.maxConcurrent - this.running.size, this.gw.cfg.maxConcurrentPerKey - (this.apiKey ? (this.gw.keyInflight.get(this.apiKey.id) ?? 0) : 0),
      this.gw.cfg.maxConcurrentGlobal - this.gw.globalInflight);
    const used = this.apiKey ? this.gw.keys.used(this.apiKey.id).total_tokens : 0;
    return { version: 1, models, free_slots: Math.max(free, 0), max_concurrent: this.cfg.maxConcurrent, min_node_trust: this.cfg.minNodeTrust,
      quota_remaining_tokens: Math.max(this.cfg.monthlyTokens - used, 0) };
  }

  /** Leave at once: drop the link, cancel running requests, tell the hub once (best effort). */
  async leave(): Promise<void> {
    const tok = this.session; this.state = "left"; this.session = "";
    for (const r of this.running.values()) { r.cancelled = true; r.ac.abort(); }
    if (tok) { try { await this.call("/v1/member/leave", tok, { member_id: this.memberId }, MAX_SMALL); } catch { /* best effort */ } }
    try { writeFileSync(this.cfg.keyFile + ".left", new Date().toISOString() + "\n", { mode: 0o600 }); } catch { /* the link is down either way */ }
    this.log("left", {});
    this.stop();
  }

  /** Status for the admin route: no token, session or hub text. */
  status(): Json {
    return { state: this.state, member_id: this.memberId, hub_id: this.hubId || null, last_error: this.lastErr || null, running: this.running.size,
      counts: { ...this.counts }, capacity: this.lastCapacity };
  }
}
