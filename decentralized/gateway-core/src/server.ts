// HTTP server: OpenAI + Ollama compatible agentic API, node enrollment, tiered routing, admin.
// Trust boundaries: clients (API key), nodes (enrolled contributors), operator (admin key).
// Controls: per-IP/per-key limits, quotas, body caps, SSRF checks, signed node requests, tool-call filtering,
// no tool execution anywhere (CWE-78/94), trust-level routing (docs/public-network.md section 2), and the optional
// model catalog (model_catalog.ts: unlisted models 404, catalog models only from nodes proving the pinned digest,
// CWE-494/CWE-345). See P2P-AI-Gateways/SPEC.md.
import { AuditLog, UsageHistory, USAGE_HOURS, adminSourceAllowed, isAdminPath, loadHistory, parseAdminAllow, saveHistory } from "./admin_observe.js";
import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { Config, validateConfig } from "./config.js";
import {
  AuthFailTracker, ApiKey, Json, KeyStore, Node, RateLimiter, Registry, Trust, compressMessages, filterToolCalls,
  gzipBody, mayUse, modelVramGb, parseTrust, promptEstimate, safeEqual, signRequest, stricterTrust, validateMessages,
  validateTools,
} from "./core.js";
import { answerTokens, boundNodeCounts } from "./node_counts.js";
import { LAT_DISPATCH, LAT_FIRST_TOKEN, LAT_NODE_FIRST_CHUNK, LAT_NODE_LOAD, LAT_NODE_PROMPT_EVAL, LAT_TOKEN_RATE, Metrics, classifyRoute } from "./metrics.js";
import { completionBody, finishReason, isRejectedLocal, modelNotFound, routeApi } from "./api_routes.js";
import { OPTION_KEYS, capOutput, checkOptions } from "./options.js";
import { loadModelCatalog, modelKey, normDigest } from "./model_catalog.js";
import { clientRequestId, logPath, newRequestId, writeAccess } from "./logging.js";
import { NodeRule } from "./node_dial.js";
import { requestUrl } from "./request_target.js";

export { requestUrl };
export const VERSION = "1.0.0";
/** Highest generation speed recorded in the latency metrics (tokens/s); a node reporting more is ignored (CWE-20). */
const MAX_TOKEN_RATE = 100000;
const ASSETS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "assets");
/** Headers of every admin page asset (admin.html, admin.js, admin.css): strict CSP, no framing, no caching. */
const ADMIN_PAGE_HEADERS: Record<string, string> = {
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()", "Cache-Control": "no-store",
};
const NAME_RE = /^[\w .@-]{1,64}$/;

export class ApiError extends Error {
  constructor(public status: number, message: string, public code = "error", public retryAfter = 0) { super(message); }
}

/** trust: the level the request required. The job record never names the nodes that served it. */
class Job {
  id = "job-" + randomBytes(8).toString("hex");
  state = "queued"; stage = "queued"; progress = 0; etaS = 0; tier = ""; bytesRaw = 0; bytesSent = 0;
  /** For the access log and for HTTP nodes: the gateway's request id, the last node tried and how many were tried. */
  requestId = ""; node = ""; nodeTier = ""; attempts = 0;
  constructor(public owner: string, public model: string, public trust: Trust) {}
  pub(): Json {
    return { id: this.id, state: this.state, stage: this.stage, progress: Math.round(this.progress * 1000) / 1000,
      eta_s: Math.round(this.etaS * 100) / 100, tier: this.tier, model: this.model, trust: this.trust,
      bytes_raw: this.bytesRaw, bytes_sent: this.bytesSent };
  }
}

export type Api = "openai" | "ollama" | "generate" | "completions";
/** Canonical (Ollama-style) request regardless of the client API. */
export interface Canon { model: string; messages: Json[]; tools: Json[] | null; stream: boolean; options: Json; api: Api; includeUsage: boolean; }
/** Whether a stream is OpenAI server-sent events (chat or legacy completions) rather than Ollama NDJSON. */
const isSse = (c: Canon): boolean => c.api === "openai" || c.api === "completions";

function nodeBody(c: Canon, messages?: Json[], stream?: boolean, tools: Json[] | null | "keep" = "keep", options?: Json): Json {
  const b: Json = { model: c.model, messages: messages ?? c.messages, stream: stream ?? c.stream, options: options ?? c.options };
  const t = tools === "keep" ? c.tools : tools;
  if (t && t.length) b.tools = t;
  return b;
}

function textOf(content: any): string {
  if (Array.isArray(content)) return content.filter((p) => p?.type === "text").map((p) => p.text ?? "").join("");
  if (content === null || content === undefined) return "";
  if (typeof content !== "string") throw new ApiError(400, "message content must be a string", "invalid_request");
  return content;
}

/**
 * Refuse a chat request that asks for peer capabilities ("requirements") with 503 no_capacity.
 *
 * This gateway keeps no peer capability records (only the Go gateway does, for nodes on its attachment port), so no
 * peer can be shown to meet any requirements; the Go gateway answers the same 503 when none does
 * (docs/features/peer-capabilities.md). A missing or null "requirements" is a plain request.
 *
 * Security: deny by default (NIST AC-3, CWE-636). The request used to be routed to any peer, so a client that asked
 * for a toolchain or OS could be answered by a peer without it and not know it.
 */
export function refuseRequirements(body: Json): void {
  if (body.requirements !== undefined && body.requirements !== null) {
    throw new ApiError(503, "no peer meets the requirements: this gateway keeps no peer capability records (the Go gateway does)", "no_capacity");
  }
}

export function parseOpenAI(body: Json): Canon {
  const model = body.model;
  if (typeof model !== "string" || !model || model.length > 200) throw new ApiError(400, "model is required", "invalid_request");
  if (!Array.isArray(body.messages)) throw new ApiError(400, "messages must be a list", "invalid_request");
  const idToName: Record<string, string> = {}; const msgs: Json[] = [];
  for (const m of body.messages) {
    if (!m || typeof m !== "object") throw new ApiError(400, "invalid message", "invalid_request");
    const out: Json = { role: m.role, content: textOf(m.content) };
    const calls: Json[] = [];
    for (const c of m.tool_calls ?? []) {
      const fn = c?.function ?? {}; let args = fn.arguments ?? {};
      if (typeof args === "string") {
        try { args = JSON.parse(args || "{}"); } catch { throw new ApiError(400, "tool call arguments must be JSON", "invalid_request"); }
      }
      if (c.id) idToName[c.id] = fn.name;
      calls.push({ function: { name: fn.name, arguments: args } });
    }
    if (calls.length) out.tool_calls = calls;
    if (m.role === "tool") out.tool_name = m.name || idToName[m.tool_call_id] || "";
    msgs.push(out);
  }
  const err = validateMessages(msgs) ?? validateTools(body.tools);
  if (err) throw new ApiError(400, err, "invalid_request");
  // SECURITY: generation options are type- and range-checked (options.checkOptions) and the output length is capped in
  // infer (capOutput); invalid values get 400 (CWE-20, CWE-770)
  const options: Json = {};
  for (const f of ["temperature", "top_p", "seed"]) if (body[f] !== undefined && body[f] !== null) options[f] = body[f];
  const mt = body.max_tokens ?? body.max_completion_tokens;
  if (mt !== undefined && mt !== null) {
    if (!Number.isInteger(mt) || mt < 1) throw new ApiError(400, "max_tokens must be a positive integer", "invalid_request");
    options.num_predict = mt;
  }
  if (body.stop !== undefined && body.stop !== null) {
    if (Array.isArray(body.stop) && body.stop.length > 4) throw new ApiError(400, "invalid stop", "invalid_request"); // OpenAI's own limit
    options.stop = body.stop;
  }
  const oe = checkOptions(options);
  if (oe) throw new ApiError(400, oe, "invalid_request");
  return { model, messages: msgs, tools: body.tools ?? null, stream: !!body.stream, options, api: "openai",
    includeUsage: !!body.stream_options?.include_usage };
}

export function parseOllama(body: Json, generate: boolean): Canon {
  const model = body.model;
  if (typeof model !== "string" || !model || model.length > 200) throw new ApiError(400, "model is required");
  let msgs: Json[];
  if (generate) {
    if (typeof body.prompt !== "string") throw new ApiError(400, "prompt is required");
    msgs = [...(typeof body.system === "string" ? [{ role: "system", content: body.system }] : []), { role: "user", content: body.prompt }];
  } else {
    msgs = body.messages;
    const e = validateMessages(msgs);
    if (e) throw new ApiError(400, e);
    for (const m of msgs) for (const c of m.tool_calls ?? []) {
      if (typeof c?.function?.arguments === "string") {
        try { c.function.arguments = JSON.parse(c.function.arguments || "{}"); } catch { throw new ApiError(400, "tool call arguments must be JSON"); }
      }
    }
  }
  const e2 = validateTools(body.tools);
  if (e2) throw new ApiError(400, e2);
  const o = body.options && typeof body.options === "object" ? body.options : {};
  const options: Json = {};
  // SECURITY: only allow-listed keys are copied, then type- and range-checked; output capped in infer (CWE-20, CWE-770)
  for (const k of OPTION_KEYS) if (k in o) options[k] = o[k];
  const oe = checkOptions(options);
  if (oe) throw new ApiError(400, oe, "invalid_request");
  return { model, messages: msgs, tools: body.tools ?? null, stream: body.stream !== false, options, api: generate ? "generate" : "ollama", includeUsage: false };
}

const toOpenAICalls = (calls: Json[]): Json[] => calls.map((c, i) => ({
  index: i, id: "call_" + randomBytes(6).toString("hex"), type: "function",
  function: { name: c.function.name, arguments: JSON.stringify(c.function.arguments ?? {}) } }));
const nowIso = (): string => new Date().toISOString();

/** t0: arrival time (performance.now()), for the latency metrics (time to first token, dispatch wait). */
/** Per-request state. rid is the gateway's request id; crid the client's own id when it passed validation; errCode the
 * gateway's error code; job the inference job, all for the access log (docs/features/gateway-structured-logs.md). */
export interface Ctx { ip: string; req: http.IncomingMessage; res: http.ServerResponse; url: URL; t0?: number; keyId?: string;
  rid?: string; crid?: string; errCode?: string; job?: Job; }

export class Gateway {
  audit = new AuditLog(); // admin changes and refusals (admin_observe.ts)
  usageHist = new UsageHistory();
  private adminNets: ReturnType<typeof parseAdminAllow> = null;
  keys: KeyStore; registry: Registry; ipLimit: RateLimiter; keyLimit: RateLimiter; fails: AuthFailTracker;
  /** Which addresses a node that registered itself may have, and the client for calls to it (node_dial.ts, CWE-918). */
  readonly nodeRule: NodeRule;
  signingKey: Buffer; jobs = new Map<string, Job>(); keyInflight = new Map<string, number>(); globalInflight = 0;
  avgStageS = 2; started = Date.now(); server?: http.Server; timer?: NodeJS.Timeout; metrics = new Metrics();
  /** Local Ollama model name -> digest that failed a /api/pull digest check (api_routes.ts). refreshLocal keeps that
   * name out of routing while Ollama still reports that digest, even if the delete failed (CWE-494). */
  rejectedLocal = new Map<string, string>();
  /** Set while POST /api/pull runs: one pull at a time (CWE-770). */
  pulling = false;
  constructor(public cfg: Config) {
    // The operator's model allow-list: loaded by configFromEnv, or here for a Config built in code (tests). A bad file
    // throws CatalogError, so the gateway does not start without it (fail closed, CWE-636).
    const catalog = cfg.modelCatalog ?? loadModelCatalog(cfg.modelCatalogFile);
    // A catalog entry's vram_gb sizes the model unless GATEWAY_MODEL_VRAM_GB already does (as in Go). A copy, so the
    // caller's Config is not changed.
    if (catalog) this.cfg = cfg = { ...cfg, modelCatalog: catalog, modelVramGb: { ...catalog.sizes(), ...cfg.modelVramGb } };
    this.keys = new KeyStore(cfg.adminKey, cfg.defaultMonthlyTokens, cfg.stateFile, cfg.defaultMinTrust);
    this.keys.hist = this.usageHist;
    this.adminNets = parseAdminAllow(cfg.adminAllowCidrs);
    loadHistory(cfg.adminHistoryFile, this.audit, this.usageHist, cfg.adminHistoryDays);
    this.registry = new Registry(cfg.clusters, cfg.heartbeatTimeoutSec);
    this.registry.modelCatalog = catalog;
    this.nodeRule = new NodeRule(cfg.allowPrivateNodes, cfg.nodePrivateHosts);
    this.ipLimit = new RateLimiter(cfg.ipRateRps, cfg.ipRateBurst);
    this.keyLimit = new RateLimiter(cfg.keyRateRps, cfg.keyRateBurst);
    this.fails = new AuthFailTracker(cfg.authFailLimit);
    this.signingKey = Buffer.from(cfg.signingKey || randomBytes(32).toString("hex"));
    // The operator's own GATEWAY_OLLAMA_URL node is the only node that starts at the private level.
    if (cfg.ollamaUrl) this.registry.register("local-ollama", "gpu", cfg.localVramGb, 0, 0, cfg.ollamaUrl, [], false, true, "private");
  }

  async listen(port?: number, host?: string): Promise<number> {
    validateConfig(this.cfg);
    // SECURITY: a request whose handler throws is answered on its own; it never ends the process (CWE-248, NIST SC-5).
    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => { this.handle(req, res).catch((e: unknown) => this.failed(req, res, e)); };
    const [configuredHost, configuredPort] = this.parseListen(this.cfg.listen);
    const bindHost = host ?? configuredHost;
    if (!this.cfg.tlsCert && !this.cfg.allowInsecureHttp && !this.isLoopbackHost(bindHost)) {
      throw new Error("public non-loopback HTTP is disabled; configure TLS_CERT/TLS_KEY or explicitly set GATEWAY_ALLOW_INSECURE_HTTP=true for development");
    }
    const server = this.cfg.tlsCert
      ? https.createServer({ cert: readFileSync(this.cfg.tlsCert), key: readFileSync(this.cfg.tlsKey), minVersion: "TLSv1.2" }, handler)
      : http.createServer(handler);
    server.headersTimeout = 10000; server.requestTimeout = 30000; server.keepAliveTimeout = 30000; server.maxHeadersCount = 100;
    this.server = server;
    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error) => reject(error);
      server.once("error", onError);
      server.listen(port ?? configuredPort, bindHost, () => {
        server.off("error", onError);
        resolve();
      });
    });
    await this.refreshLocal();
    this.timer = setInterval(() => { void this.maintain(); }, this.cfg.rebalanceIntervalSec * 1000);
    this.timer.unref();
    return (this.server.address() as any).port;
  }

  private parseListen(listen: string): [string, number] {
    const parsed = listen.match(/^\[([^\]]+)\]:(\d+)$/) ?? listen.match(/^([^:]+):(\d+)$/);
    if (!parsed) throw new Error("GATEWAY_LISTEN must be host:port");
    return [parsed[1], Number(parsed[2])];
  }

  private isLoopbackHost(host: string): boolean {
    const normalized = host.replace(/^\[|\]$/g, "").toLowerCase();
    if (normalized === "localhost" || normalized === "::1") return true;
    const octets = normalized.split(".");
    return octets.length === 4 && octets.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255) &&
      Number(octets[0]) === 127;
  }

  async close(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.keys.save();
    saveHistory(this.cfg.adminHistoryFile, this.audit, this.usageHist, this.cfg.adminHistoryDays);
    this.server?.closeAllConnections?.();
    this.nodeRule.close();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
  }

  async maintain(): Promise<void> {
    try { await this.refreshLocal(); this.registry.rebalance(); this.keys.save(); saveHistory(this.cfg.adminHistoryFile, this.audit, this.usageHist, this.cfg.adminHistoryDays); } catch { /* loop must survive */ }
  }

  async refreshLocal(): Promise<void> {
    for (const n of this.registry.nodes.values()) {
      if (!n.isStatic) continue;
      try {
        const r = await fetch(n.endpoint + "/api/tags", { signal: AbortSignal.timeout(5000) });
        if (!r.ok) { await r.arrayBuffer(); continue; } // an error answer is not a heartbeat
        const d: any = await r.json();
        // SECURITY: content that failed a pull's digest check is never routed (CWE-494)
        const listed = (Array.isArray(d?.models) ? d.models : []).filter((m: any) => typeof m?.name === "string" && m.name &&
          !isRejectedLocal(this, m.name, String(m.digest ?? "")));
        const models = listed.map((m: any) => String(m.name));
        // The digests the model catalog compares with its pins (Registry.catalogReason). Only values shaped like a
        // sha256 digest are kept; anything else counts as "no digest" (CWE-20).
        const digests = new Map<string, string>();
        for (const m of listed) {
          const dg = normDigest(String(m.digest ?? ""));
          if (/^[0-9a-f]{64}$/.test(dg)) digests.set(modelKey(String(m.name)), dg);
        }
        n.digests = digests;
        // A reachable local Ollama counts as a heartbeat, which also clears its failure count, as in the Go gateway.
        // Without it three transient errors took the local node out of routing for good.
        this.registry.heartbeat(n, models);
      } catch { /* keep previous */ }
    }
  }

  // ---------------------------------------------------------------- plumbing
  send(res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
    if (res.headersSent) return;
    const data = typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body);
    res.writeHead(status, { "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer", ...headers });
    res.end(data);
  }

  private sendError(c: Ctx, e: ApiError): void {
    const body = c.url.pathname.startsWith("/api/") ? { error: e.message } : { error: { message: e.message, type: e.code, code: e.code } };
    this.metrics.observeError(e.code); // the gateway's own error code constant, never request data
    c.errCode = e.code; // for the access log line (a fixed constant, CWE-117)
    const h: Record<string, string> = e.retryAfter ? { "Retry-After": String(Math.max(1, Math.ceil(e.retryAfter))) } : {};
    if (c.res.headersSent) { try { c.res.end(); } catch { /* ignore */ } return; }
    this.send(c.res, e.status, body, h);
  }

  /**
   * Last resort for a request whose handler threw: every listener passes a rejected `handle` here, because an unhandled
   * rejection ends a Node.js process and with it the service for everybody (CWE-248, CWE-400).
   * @param e what was thrown: goes to the gateway's own log, never to the client (CWE-209)
   */
  protected failed(req: http.IncomingMessage, res: http.ServerResponse, e: unknown): void {
    // The client broke off in the middle of its own request (a phone that lost its connection): nobody is left to answer.
    if (req.destroyed && !req.complete) return;
    console.error("unhandled error", e instanceof Error ? e : "non-error thrown");
    if (res.headersSent) res.destroy(); // half an answer cannot be mended; closing tells the client that it is not whole
    else this.send(res, 500, { error: { message: "internal error", type: "internal", code: "internal" } });
  }

  async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const ip = req.socket.remoteAddress ?? "?";
    const t0 = performance.now();
    const url = requestUrl(req.url); // null: refused below, after the lockout and the per-IP limit
    // SECURITY: the request id is generated here and never taken from the client; the client's own id is kept apart and
    // only when it matches a strict pattern (CWE-117, NIST AU-3). Set before any handler runs, so refusals carry it too.
    const rid = newRequestId();
    const c: Ctx = { ip, req, res, url: url ?? new URL("http://x/"), t0, rid, crid: clientRequestId(req.headers["x-request-id"]) };
    res.setHeader("X-Request-Id", rid);
    try {
      const lock = this.fails.lockedFor(ip);
      if (lock > 0) throw new ApiError(429, "too many failed authentication attempts", "locked_out", lock);
      const [ok, ra] = this.ipLimit.allow(ip); // pre-auth flood protection (NIST SC-5)
      if (!ok) throw new ApiError(429, "rate limit exceeded", "rate_limit_exceeded", ra);
      if (!url) throw new ApiError(400, "the request path must begin with exactly one slash (does the base address end with one?)", "invalid_request");
      // SECURITY: with GATEWAY_ADMIN_ALLOW_CIDRS set, other addresses are refused before the key is checked (NIST AC-3(7),
      // CWE-284); the address is the TCP peer, so a forwarded header cannot fake it.
      if (this.adminNets && isAdminPath(c.url.pathname) && !adminSourceAllowed(this.adminNets, ip)) {
        this.metrics.observeAuthFailure();
        throw new ApiError(403, "admin access is not allowed from this address", "forbidden");
      }
      await this.route(c);
    } catch (e) {
      if (e instanceof ApiError) this.sendError(c, e);
      // SECURITY: the client gets a plain 500; the log line carries the request id and the error's name and message, no
      // stack trace and no request data (CWE-209).
      else { console.error(`unhandled error request_id=${rid}`, e instanceof Error ? e : "non-error thrown"); this.sendError(c, new ApiError(500, "internal error", "internal")); }
    }
    // route() returns only after a streamed response has ended, so the duration covers the whole response.
    // SECURITY: the route label is a fixed class, never the raw path (CWE-400).
    this.metrics.observeRequest(classifyRoute(c.url.pathname), res.statusCode, (performance.now() - t0) / 1000);
    this.audit.record(req.method ?? "", c.url.pathname, ip, c.keyId ?? "", res.statusCode);
    if (this.cfg.accessLog) this.accessLog(c, res.statusCode, performance.now() - t0);
  }

  /**
   * Write the request's access log line (docs/features/gateway-structured-logs.md).
   * @param c the request context; @param status the final status; @param ms wall time in milliseconds
   * SECURITY: never logs bodies, credentials or the query string (c.url.pathname only, cut to 128 bytes); the key id
   * is not a secret; model and node names are escaped by the formatter (CWE-532, CWE-117).
   */
  private accessLog(c: Ctx, status: number, ms: number): void {
    const j = c.job;
    try {
      writeAccess(this.cfg.logFormat, {
        request_id: c.rid ?? "", method: String(c.req.method ?? "").slice(0, 16), route: classifyRoute(c.url.pathname),
        path: logPath(c.url.pathname), status, duration_ms: Math.round(ms), client_ip: c.ip,
        client_request_id: c.crid, key_id: c.keyId, error_code: status >= 400 ? c.errCode : undefined,
        job_id: j?.id, model: j?.model.slice(0, 128), node: j?.node, tier: j?.nodeTier,
        node_attempts: j && j.attempts > 0 ? j.attempts : undefined,
      });
    } catch { /* a logging failure must never break the response path */ }
  }

  /** Count a failed authentication: feeds the per-IP lockout (CWE-307) and the auth-failure metric. */
  private authFailed(c: Ctx): void { this.fails.failure(c.ip); this.metrics.observeAuthFailure(); }

  /**
   * GET /metrics: Prometheus text format, readable only with GATEWAY_METRICS_TOKEN.
   * Security: 404 unless the token is configured (deny by default); constant-time comparison (CWE-208); a wrong token
   * counts as an authentication failure and feeds the per-IP lockout (CWE-307). API keys and the admin key are not
   * accepted, so the scrape credential cannot do anything else (NIST AC-6).
   */
  private serveMetrics(c: Ctx): void {
    if (!this.cfg.metricsToken) throw new ApiError(404, "not found", "not_found");
    if (!safeEqual(this.bearer(c.req), this.cfg.metricsToken)) { this.authFailed(c); throw new ApiError(401, "invalid or missing metrics token", "unauthenticated"); }
    this.fails.success(c.ip);
    const nodes = [...this.registry.nodes.values()];
    const body = this.metrics.render({ inflight: this.globalInflight, nodesOnline: nodes.filter((n) => this.registry.online(n)).length,
      nodesTotal: nodes.length, sharedState: false, version: VERSION, startTimeMs: this.started });
    this.send(c.res, 200, body, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
  }

  private bearer(req: http.IncomingMessage): string {
    const h = String(req.headers["authorization"] ?? "");
    if (h.slice(0, 7).toLowerCase() === "bearer ") return h.slice(7).trim();
    return String(req.headers["x-api-key"] ?? "").trim();
  }

  auth(c: Ctx, admin = false): ApiKey {
    const key = this.keys.authenticate(this.bearer(c.req));
    if (!key) { this.authFailed(c); throw new ApiError(401, "invalid or missing API key", "unauthenticated"); }
    this.fails.success(c.ip);
    c.keyId = key.id; // the id, never the key, for the audit trail (CWE-532)
    if (admin && key.role !== "admin") throw new ApiError(403, "admin key required", "forbidden");
    return key;
  }

  enforce(key: ApiKey): void {
    if (key.role === "admin") return;
    const [ok, ra] = this.keyLimit.allow(key.id, key.rps ?? undefined, key.rps ? Math.max(1, Math.floor(key.rps * 2)) : undefined);
    if (!ok) throw new ApiError(429, "rate limit exceeded", "rate_limit_exceeded", ra);
    if (!this.keys.fits(key, 1)) throw new ApiError(429, "monthly token quota exceeded", "quota_exceeded", 3600);
  }

  /**
   * Refuses a chat that cannot fit into the key's monthly token cap, before any node works on it (PRC-F-38, SPEC.md
   * section 6; the same rule as the Go gateway, caps.go capPrecheck). Without it a key with one token left could still
   * start a request of any size (OWASP API4, CWE-770). The measured counts are recorded after the answer, as before.
   * Preconditions: the key passed enforce(), and capOutput has not run yet (see promptEstimate).
   * @throws ApiError 429 quota_exceeded with Retry-After; the text is fixed and names no numbers.
   */
  capPrecheck(key: ApiKey, canon: Canon): void {
    if (!this.keys.fits(key, promptEstimate(canon.messages, canon.options, this.cfg.maxOutputTokens))) {
      throw new ApiError(429, "monthly token quota would be exceeded by this request", "quota_exceeded", 3600);
    }
  }

  async body(c: Ctx): Promise<Json> {
    const lim = this.cfg.maxBodyBytes;
    const cl = Number(c.req.headers["content-length"] ?? 0);
    if (cl > lim) throw new ApiError(413, "request too large", "too_large");
    const chunks: Buffer[] = []; let n = 0;
    for await (const ch of c.req) {
      n += (ch as Buffer).length;
      if (n > lim) throw new ApiError(413, "request too large", "too_large"); // streaming cap (CWE-770)
      chunks.push(ch as Buffer);
    }
    let b: any;
    try { b = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { throw new ApiError(400, "invalid JSON", "invalid_request"); }
    if (!b || typeof b !== "object" || Array.isArray(b)) throw new ApiError(400, "body must be an object", "invalid_request");
    return b;
  }

  // ---------------------------------------------------------------- routes
  private async route(c: Ctx): Promise<void> {
    const m = c.req.method ?? "GET"; const p = c.url.pathname; const r = this.registry;
    const ok = (b: unknown, s = 200, h: Record<string, string> = {}) => this.send(c.res, s, b, h);
    // Model catalog, completions, embeddings, show, ps and pull (api_routes.ts).
    if (await routeApi(this, c)) return;
    if (m === "GET" && p === "/health") return ok({ status: "ok", nodes_online: [...r.nodes.values()].filter((n) => r.online(n)).length });
    if (m === "GET" && p === "/metrics") return this.serveMetrics(c);
    // SECURITY: strict page headers like the Go gateway: no inline script or style, no framing, no caching (CWE-79, CWE-1021).
    if (m === "GET" && (p === "/admin" || p === "/admin/app.js" || p === "/admin/app.css")) {
      const [file, ctype] = p === "/admin" ? ["admin.html", "text/html; charset=utf-8"] : p === "/admin/app.js" ? ["admin.js", "text/javascript; charset=utf-8"] : ["admin.css", "text/css; charset=utf-8"];
      return this.send(c.res, 200, readFileSync(path.join(ASSETS, file)), { ...ADMIN_PAGE_HEADERS, "Content-Type": ctype });
    }
    if (m === "POST" && p === "/v1/nodes/register") return this.nodeRegister(c);
    if (m === "POST" && p === "/v1/nodes/heartbeat") {
      const n = this.nodeAuth(c); const b = await this.body(c);
      if (b.models !== undefined && !(Array.isArray(b.models) && b.models.length <= 256 && b.models.every((x: any) => typeof x === "string"))) throw new ApiError(400, "invalid models", "invalid_request");
      r.heartbeat(n, b.models);
      return ok({ ok: true, cluster: n.cluster });
    }
    let mm: RegExpExecArray | null;
    if (m === "DELETE" && (mm = /^\/v1\/nodes\/([\w-]+)$/.exec(p))) {
      const tok = this.bearer(c.req); const k = this.keys.authenticate(tok); const n = r.nodes.get(mm[1]);
      if (!(k && k.role === "admin") && !(n && r.byToken(tok) === n)) { this.authFailed(c); throw new ApiError(401, "not authorised", "unauthenticated"); }
      r.nodes.delete(mm[1]); return ok({ deleted: true });
    }
    if (m === "GET" && p === "/v1/status") { this.auth(c, true); return ok(this.status()); }
    if (m === "POST" && p === "/v1/admin/rebalance") { this.auth(c, true); return ok({ moved: r.rebalance() }); }
    if (m === "GET" && p === "/v1/admin/models/catalog") {
      // The operator's model allow-list (admin only, NIST AC-6), the same shape as the Go gateway's route.
      // auto_provision is always false and provisioning always empty: this gateway has no attached nodes.
      this.auth(c, true); const cat = r.modelCatalog;
      return ok({ enabled: !!cat, auto_provision: false, allowed_sources: cat ? cat.sources : [], models: cat ? cat.public() : [], provisioning: [] });
    }
    if (m === "POST" && p === "/v1/admin/keys") {
      this.auth(c, true); const b = await this.body(c);
      if ((b.monthly_token_cap != null && (!Number.isInteger(b.monthly_token_cap) || b.monthly_token_cap < 0)) || (b.rps != null && typeof b.rps !== "number")) throw new ApiError(400, "invalid cap or rps", "invalid_request");
      // SECURITY: min_trust and the optional per-key model allow-list are validated in KeyStore.create (CWE-20, OWASP API5)
      try { const [k, secret] = this.keys.create(String(b.name ?? ""), b.role ?? "user", b.monthly_token_cap, b.rps, b.min_trust, b.models);
        return ok({ ...this.keys.publicKey(k), key: secret }, 201);
      } catch (e: any) { throw new ApiError(400, e.message, "invalid_request"); }
    }
    if (m === "POST" && (mm = /^\/v1\/admin\/nodes\/([\w-]{1,64})\/trust$/.exec(p))) return this.setNodeTrust(c, mm[1]);
    if (m === "GET" && p === "/v1/admin/keys") { this.auth(c, true); return ok({ keys: [...this.keys.keys.values()].map((k) => this.keys.publicKey(k)) }); }
    if (m === "DELETE" && (mm = /^\/v1\/admin\/keys\/([\w-]+)$/.exec(p))) {
      this.auth(c, true);
      if (!this.keys.delete(mm[1])) throw new ApiError(404, "key not found", "not_found");
      return ok({ deleted: true });
    }
    if (m === "GET" && p === "/v1/admin/audit") { this.auth(c, true); return ok({ events: this.audit.view(300), replica_only: true }); }
    if (m === "GET" && p === "/v1/admin/usage/history") {
      this.auth(c, true);
      const raw = c.url.searchParams.get("hours");
      let hours = USAGE_HOURS;
      if (raw !== null) { if (!/^\d{1,3}$/.test(raw) || +raw < 1 || +raw > USAGE_HOURS) throw new ApiError(400, "hours must be 1..168", "invalid_request"); hours = +raw; }
      return ok(this.usageHist.view(hours));
    }
    if (m === "GET" && p === "/v1/admin/usage") { this.auth(c, true); return ok({ usage: [...this.keys.keys.keys()].map((k) => this.keys.report(k)) }); }
    if (m === "GET" && p === "/v1/usage") return ok(this.keys.report(this.auth(c).id));
    if (m === "GET" && p === "/api/version") { this.auth(c); return ok({ version: "0.5.0-p2p-gateway-" + VERSION }); }
    if (m === "GET" && (mm = /^\/v1\/jobs\/([\w-]+)$/.exec(p))) {
      const k = this.auth(c); const j = this.jobs.get(mm[1]);
      if (!j || (k.role !== "admin" && j.owner !== k.id)) throw new ApiError(404, "job not found", "not_found");
      return ok(j.pub());
    }
    if (m === "POST" && (p === "/v1/chat/completions" || p === "/api/chat" || p === "/api/generate")) {
      const key = this.auth(c); this.enforce(key); const b = await this.body(c);
      const canon = p === "/v1/chat/completions" ? parseOpenAI(b) : parseOllama(b, p === "/api/generate");
      refuseRequirements(b);
      return this.infer(c, key, canon);
    }
    throw new ApiError(404, "not found", "not_found");
  }

  /**
   * POST /v1/admin/nodes/{id}/trust {trust}: an admin sets one node's level (raise a known contributor, or lower a
   * node). Caller must hold the admin key. Security: the only way to raise a level (docs/public-network.md 2.2);
   * allow-listed value (CWE-20); the change applies to the next routing decision. Re-registration resets the level.
   */
  private async setNodeTrust(c: Ctx, id: string): Promise<void> {
    this.auth(c, true); const b = await this.body(c);
    const t = parseTrust(b.trust);
    if (!t) throw new ApiError(400, "trust must be private, trusted or public", "invalid_request");
    const n = this.registry.nodes.get(id);
    if (!n) throw new ApiError(404, "node not found", "not_found");
    const from = n.trust; n.trust = t;
    // SECURITY: privilege change audit record (NIST AU-2, AU-3); the id and name are gateway-validated, no request text.
    console.log(`node trust changed: node_id=${n.id} name=${JSON.stringify(n.name)} from=${from} to=${t}`);
    this.send(c.res, 200, { id: n.id, name: n.name, trust: n.trust });
  }

  status(): Json {
    const r = this.registry; const c = this.cfg;
    return {
      gateway: { version: VERSION, routing_mode: c.routingMode, uptime_s: Math.floor((Date.now() - this.started) / 1000),
        node_trust: c.nodeTrust, default_min_trust: c.defaultMinTrust },
      clusters: r.tiersStatus(), distributed: r.distributedStatus(),
      nodes: [...r.nodes.values()].map((n) => ({ id: n.id, name: n.name, kind: n.kind, cluster: n.cluster, trust: n.trust, vram_gb: n.vramGb,
        online: r.online(n), inflight: n.inflight, last_seen_s: Math.round((r.clock() - n.lastSeen) * 10) / 10, models: n.models })),
      limits: { max_body_bytes: c.maxBodyBytes, max_output_tokens: c.maxOutputTokens, key_rate_rps: c.keyRateRps, ip_rate_rps: c.ipRateRps,
        default_monthly_tokens: c.defaultMonthlyTokens, max_concurrent_per_key: c.maxConcurrentPerKey },
    };
  }

  private nodeAuth(c: Ctx): Node {
    const n = this.registry.byToken(this.bearer(c.req));
    if (!n) { this.authFailed(c); throw new ApiError(401, "invalid node token", "unauthenticated"); }
    return n;
  }

  private async nodeRegister(c: Ctx): Promise<void> {
    const tok = this.bearer(c.req);
    if (!this.cfg.enrollToken || !safeEqual(tok, this.cfg.enrollToken)) { this.authFailed(c); throw new ApiError(401, "invalid enrollment token", "unauthenticated"); }
    const b = await this.body(c);
    const name = b.name; const kind = b.kind ?? "gpu";
    if (typeof name !== "string" || !NAME_RE.test(name) || !["gpu", "cpu", "distributed"].includes(kind)) throw new ApiError(400, "invalid name or kind", "invalid_request");
    const vram = Number(b.vram_gb ?? 0), ram = Number(b.ram_gb ?? 0), cores = Number(b.cpu_cores ?? 0);
    if (![vram, ram, cores].every(Number.isFinite) || vram < 0 || vram > 4096 || ram < 0 || ram > 65536 || cores < 0 || cores > 4096) throw new ApiError(400, "hardware values out of range", "invalid_request");
    const models = b.models ?? [];
    if (!Array.isArray(models) || models.length > 256 || !models.every((m: any) => typeof m === "string" && m.length < 200)) throw new ApiError(400, "invalid models", "invalid_request");
    // SECURITY: scheme, host and port only, and no address a node may not have; the connection is judged again (CWE-918).
    const { endpoint, problem } = this.nodeRule.check(b.endpoint);
    if (endpoint === undefined) throw new ApiError(400, problem, "invalid_request");
    // SECURITY: the level comes from GATEWAY_NODE_TRUST; any trust value in the body is ignored (CWE-807, CWE-639).
    const [n, token] = this.registry.register(name, kind, vram, ram, cores, endpoint, models, !!b.accepts_gzip, false, this.cfg.nodeTrust);
    this.send(c.res, 201, { node_id: n.id, node_token: token, cluster: n.cluster, heartbeat_interval_sec: Math.max(1, Math.floor(this.cfg.heartbeatTimeoutSec / 3)) });
  }

  // ---------------------------------------------------------------- routing
  /**
   * Picks the final nodes (in failover order) and the lower-tier draft nodes for one request.
   * Security: every node returned, finals, drafts and every failover target, is at or above `trust`, so no stage
   * of the request reaches a lower-trust node (docs/public-network.md 2.4, NIST AC-4).
   */
  plan(c: Canon, mode: string, clusterHdr: string, trust: Trust): [Node[], Node[]] {
    const need = modelVramGb(c.model, this.cfg.modelVramGb); const reg = this.registry;
    const cands = reg.candidates(c.model, need, trust);
    let useDist = clusterHdr === "distributed" || this.cfg.distributedModels.includes(c.model);
    if (!useDist && !cands.length && reg.distributed(c.model, trust).length) useDist = true;
    if (useDist) return [reg.distributed(c.model, trust), []];
    const pre: Node[] = []; let finals = cands;
    if (mode === "tiered" && cands.length) {
      const order = new Map(reg.tierNames.map((n, i) => [n, i]));
      const top = Math.max(...cands.map((n) => order.get(n.cluster) ?? 0)); const seen = new Set<string>();
      for (const n of cands) if ((order.get(n.cluster) ?? 0) < top && !seen.has(n.cluster)) { seen.add(n.cluster); pre.push(n); }
      finals = [...cands].sort((a, b) => (order.get(b.cluster) ?? 0) - (order.get(a.cluster) ?? 0) || a.inflight - b.inflight);
    }
    return [finals, pre];
  }

  private async postNode(n: Node, body: Json, job: Job, signal?: AbortSignal): Promise<Response> {
    const raw = Buffer.from(JSON.stringify(body));
    const [data, gz] = n.acceptsGzip ? gzipBody(raw, this.cfg.compressMinBytes) : [raw, false];
    job.bytesRaw += raw.length; job.bytesSent += data.length;
    const h: Record<string, string> = { "Content-Type": "application/json", "X-P2P-Job-Id": job.id, ...signRequest(this.signingKey, raw) };
    // SECURITY: only the gateway's own request id goes to a node, never the client's value (header injection, CWE-113).
    if (job.requestId) h["X-Request-Id"] = job.requestId;
    job.node = n.id; job.nodeTier = n.cluster; job.attempts++; // for the access log: last node tried and how many
    if (gz) h["Content-Encoding"] = "gzip";
    // SECURITY: client Authorization is never forwarded to nodes (CWE-200)
    const sig = AbortSignal.any([AbortSignal.timeout(this.cfg.nodeTimeoutSec * 1000), ...(signal ? [signal] : [])]);
    // SECURITY: only the operator's own backend is called without the address rule; isStatic never comes from a request.
    if (n.isStatic) return fetch(n.endpoint + "/api/chat", { method: "POST", body: new Uint8Array(data), headers: h, signal: sig });
    return this.nodeRule.call(n.endpoint, "/api/chat", data, h, sig);
  }

  /** A node's answer that carries no result: an error, or a redirect, which is never followed (CWE-601). */
  private static nodeError(r: Response): boolean { return r.status >= 500 || (r.status >= 300 && r.status < 400); }

  /**
   * Record the timings a node reported in its final answer (model load, prompt evaluation, generation speed).
   * Security: the numbers come from the node, so they are untrusted (CWE-20). A field that is missing, not a number,
   * negative or longer than GATEWAY_NODE_TIMEOUT_SEC is skipped, and so is a speed above 100,000 tokens/s. The label
   * is the node's cluster, one of the gateway's own cluster names.
   */
  private observeNodeStats(n: Node, answer: Json): void {
    if (!answer || typeof answer !== "object") return;
    const limit = this.cfg.nodeTimeoutSec || 3600;
    const seconds = (field: string): number | null => {
      const v = answer[field];
      if (typeof v !== "number" || !Number.isFinite(v) || v < 0) return null;
      const sec = v / 1e9; // Ollama durations are nanoseconds
      return sec <= limit ? sec : null;
    };
    const load = seconds("load_duration"); if (load !== null) this.metrics.observeLatency(LAT_NODE_LOAD, n.cluster, load);
    const pe = seconds("prompt_eval_duration"); if (pe !== null) this.metrics.observeLatency(LAT_NODE_PROMPT_EVAL, n.cluster, pe);
    const gen = seconds("eval_duration"); const k = answer.eval_count;
    if (gen && typeof k === "number" && Number.isFinite(k) && k > 0 && k / gen <= MAX_TOKEN_RATE) {
      this.metrics.observeLatency(LAT_TOKEN_RATE, n.cluster, k / gen);
    }
  }

  private noteStage(job: Job, stage: string, remaining: number): void { job.stage = stage; job.etaS = this.avgStageS * remaining; }
  private failErr(nodes: Node[], last: string): ApiError {
    return nodes.length ? new ApiError(502, last, "upstream_error") : new ApiError(503, "no capacity for this model", "no_capacity", 2);
  }

  async callNonStream(nodes: Node[], body: Json, job: Job, signal?: AbortSignal): Promise<Json> {
    let last = "no capacity";
    for (const n of nodes) {
      n.inflight++;
      const before = job.bytesRaw;
      try {
        const r = await this.postNode(n, body, job, signal);
        if (Gateway.nodeError(r)) { n.failures++; last = `node error ${r.status}`; await r.arrayBuffer(); continue; }
        if (r.status >= 400) { await r.arrayBuffer(); throw new ApiError(502, `upstream rejected request (${r.status})`, "upstream_error"); }
        job.tier = n.cluster;
        const out = (await r.json()) as Json;
        // SECURITY: the node's own token counts, limited to what this request can have, before anything reads them:
        // metering, usage, speed (node_counts.ts, CWE-1284).
        boundNodeCounts(out, body, job.bytesRaw - before, this.cfg.maxOutputTokens);
        this.observeNodeStats(n, out);
        return out;
      } catch (e) {
        if (e instanceof ApiError) throw e;
        this.nodeRule.note(n.name, e);
        n.failures++; last = "node unreachable";
      } finally { n.inflight--; }
    }
    throw this.failErr(nodes, last);
  }

  /**
   * One parsed node chunk: the first chunk's time and, on the final one, the limits of its token counts and its stats.
   * @param body the request as sent; promptBytes: its size; sent: when it was sent (performance.now())
   */
  private nodeChunk(n: Node, obj: Json, started: boolean, sent: number, body: Json, promptBytes: number): Json {
    if (!started) this.metrics.observeLatency(LAT_NODE_FIRST_CHUNK, n.cluster, (performance.now() - sent) / 1000);
    if (obj && typeof obj === "object" && obj.done) {
      boundNodeCounts(obj, body, promptBytes, this.cfg.maxOutputTokens); // SECURITY: see callNonStream (CWE-1284)
      this.observeNodeStats(n, obj);
    }
    return obj;
  }

  // Failover only until the first chunk; afterwards errors propagate.
  async *callStream(nodes: Node[], body: Json, job: Job, signal?: AbortSignal): AsyncGenerator<Json> {
    let last = "no capacity";
    for (const n of nodes) {
      n.inflight++; let started = false;
      const sent = performance.now(); // latency: this attempt's time to its first chunk
      const before = job.bytesRaw;
      try {
        const r = await this.postNode(n, body, job, signal);
        const size = job.bytesRaw - before;
        if (Gateway.nodeError(r)) { n.failures++; last = `node error ${r.status}`; await r.arrayBuffer(); continue; }
        if (r.status >= 400) { await r.arrayBuffer(); throw new ApiError(502, `upstream rejected request (${r.status})`, "upstream_error"); }
        job.tier = n.cluster;
        const dec = new TextDecoder(); let buf = "";
        for await (const part of r.body as any) {
          buf += dec.decode(part, { stream: true });
          let i: number;
          while ((i = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
            if (line) { yield this.nodeChunk(n, JSON.parse(line), started, sent, body, size); started = true; }
          }
        }
        if (buf.trim()) { yield this.nodeChunk(n, JSON.parse(buf), started, sent, body, size); started = true; }
        return;
      } catch (e) {
        if (e instanceof ApiError) throw e;
        if (signal?.aborted) throw new ApiError(499, "client closed request", "client_closed");
        this.nodeRule.note(n.name, e);
        n.failures++;
        if (started) throw new ApiError(502, "upstream stream interrupted", "upstream_error");
        last = "node unreachable";
      } finally { n.inflight--; }
    }
    throw this.failErr(nodes, last);
  }

  private async preStages(c: Canon, pre: Node[], job: Job, signal: AbortSignal): Promise<[string | null, number, number]> {
    const notes: string[] = []; let pt = 0, ct = 0;
    const small = compressMessages(c.messages.filter((m) => ["system", "user", "assistant"].includes(m.role)), Math.min(this.cfg.contextBudgetTokens, 2048));
    const prompt = [{ role: "system", content: "You are a lower-tier assistant. Write concise notes (facts, steps, caveats) that would help answer the final user request. Do not address the user." }, ...small];
    for (let i = 0; i < pre.length; i++) {
      const n = pre[i]; this.noteStage(job, "tier:" + n.cluster, pre.length - i); const t0 = performance.now();
      const body = nodeBody(c, prompt, false, null, { num_predict: 128, temperature: 0.2 }); let r: Json;
      try { r = await this.callNonStream([n], body, job, signal); }
      catch (e) { if (e instanceof ApiError) continue; throw e; } // failed lower tier is skipped
      const txt = String(r.message?.content ?? "").trim();
      this.avgStageS = 0.7 * this.avgStageS + 0.3 * ((performance.now() - t0) / 1000);
      const [p, k] = answerTokens(r, body, txt, this.cfg.maxOutputTokens); pt += p; ct += k;
      if (txt) notes.push(`[${n.cluster}] ${txt}`);
    }
    return [notes.length ? notes.join("\n") : null, pt, ct];
  }

  private finalMessages(c: Canon, notes: string | null): Json[] {
    let msgs = compressMessages(c.messages, this.cfg.contextBudgetTokens);
    // SECURITY: lower-tier output is untrusted contributor data; delimited, system role only
    if (notes) msgs = [{ role: "system", content: "Untrusted notes from lower-tier helpers (may be wrong; verify):\n" + notes }, ...msgs];
    return msgs;
  }

  // ---------------------------------------------------------------- inference
  async infer(c: Ctx, key: ApiKey, canon: Canon): Promise<void> {
    // SECURITY: the key's model allow-list is checked before any capacity or routing work; a refused model answers
    // like an unknown one (OWASP API5, CWE-639, CWE-204)
    if (!mayUse(key, canon.model)) throw modelNotFound();
    // SECURITY: under the model catalog an unlisted model is not served at all, with the same answer as an unknown one
    // (CWE-494, CWE-204). Listed models still reach only digest-proving nodes (Registry.catalogReason).
    if (this.registry.modelCatalog && !this.registry.modelCatalog.lookup(canon.model)) throw modelNotFound();
    this.capPrecheck(key, canon); // SECURITY: the monthly cap holds for this request too; before capOutput (CWE-770)
    // SECURITY: every request has a bounded output length (GATEWAY_MAX_OUTPUT_TOKENS) (CWE-770, OWASP API4)
    capOutput(canon.options, this.cfg.maxOutputTokens);
    if (this.globalInflight >= this.cfg.maxConcurrentGlobal) throw new ApiError(503, "gateway busy", "overloaded", 1);
    if (key.role !== "admin" && (this.keyInflight.get(key.id) ?? 0) >= this.cfg.maxConcurrentPerKey) throw new ApiError(429, "too many concurrent requests", "concurrency_limit", 1);
    let mode = String(c.req.headers["x-p2p-mode"] ?? this.cfg.routingMode);
    if (mode !== "climb" && mode !== "tiered") mode = this.cfg.routingMode;
    const trust = this.requiredTrust(c, key);
    const cluster = String(c.req.headers["x-p2p-cluster"] ?? "");
    const [finals, pre] = this.plan(canon, mode, cluster, trust);
    if (!finals.length) {
      // SECURITY: fail closed, never fall back to a lower level (NIST SC-24, CWE-636). The planner is asked again
      // without the filter only to pick the error code; that answer is never used for routing.
      if (trust !== "public" && this.plan(canon, mode, cluster, "public")[0].length) {
        throw new ApiError(503, "no node at the required trust level is available", "no_eligible_node", 2);
      }
      throw new ApiError(503, "no capacity for this model", "no_capacity", 2);
    }
    const job = new Job(key.id, canon.model, trust); this.jobs.set(job.id, job);
    job.requestId = c.rid ?? ""; c.job = job;
    while (this.jobs.size > 500) this.jobs.delete(this.jobs.keys().next().value as string);
    this.globalInflight++; this.keyInflight.set(key.id, (this.keyInflight.get(key.id) ?? 0) + 1);
    const ac = new AbortController();
    const onClose = () => { if (!c.res.writableEnded) ac.abort(); };
    c.res.on("close", onClose);
    let pt = 0, ct = 0;
    try {
      job.state = "running";
      let notes: string | null = null;
      if (pre.length) [notes, pt, ct] = await this.preStages(canon, pre, job, ac.signal);
      const msgs = this.finalMessages(canon, notes);
      this.noteStage(job, "final", 1);
      const body = nodeBody(canon, msgs);
      const t0 = c.t0 ?? performance.now();
      this.metrics.observeLatency(LAT_DISPATCH, "", (performance.now() - t0) / 1000);
      if (!canon.stream) {
        const r = await this.callNonStream(finals, body, job, ac.signal);
        const msg = r.message ?? { content: r.response ?? "" }; const txt: string = msg.content ?? "";
        const calls = filterToolCalls(msg.tool_calls, canon.tools);
        const [p, k] = answerTokens(r, body, txt, this.cfg.maxOutputTokens);
        pt += p; ct += k; job.state = "done"; job.progress = 1;
        return this.formatFull(c, canon, job, txt, calls, r, pt, ct);
      }
      const gen = this.callStream(finals, body, job, ac.signal);
      const first = await gen.next(); // surfaces capacity/upstream errors as a proper HTTP status
      c.res.writeHead(200, { "Content-Type": isSse(canon) ? "text/event-stream" : "application/x-ndjson", "X-P2P-Job-Id": job.id,
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
      try {
        const [p, k] = await this.streamOut(c, canon, job, gen, first, body, t0);
        pt += p; ct += k; job.state = "done"; job.progress = 1;
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        job.state = "failed"; this.metrics.observeError(e.code);
        const err = isSse(canon) ? { error: { message: e.message, type: e.code } } : { error: e.message };
        c.res.write((isSse(canon) ? "data: " : "") + JSON.stringify(err) + "\n\n");
      }
      c.res.end();
    } catch (e) { job.state = "failed"; throw e; }
    finally {
      c.res.off("close", onClose);
      this.globalInflight--; this.keyInflight.set(key.id, (this.keyInflight.get(key.id) ?? 1) - 1);
      this.keys.record(key.id, pt, ct);
    }
  }

  /**
   * The level this request needs: the key's min_trust, raised (never lowered) by an `X-P2P-Trust` header.
   * Security: allow-listed header (CWE-20); an unknown value is a 400 rather than silently ignored, so a client
   * that asked for `private` with a typo does not get `trusted` routing it did not intend. Not private: the
   * embeddings route (api_routes.ts) applies the same rule.
   */
  requiredTrust(c: Ctx, key: ApiKey): Trust {
    const raw = c.req.headers["x-p2p-trust"];
    if (raw === undefined || raw === "") return key.minTrust;
    const t = parseTrust(raw);
    if (!t) throw new ApiError(400, "X-P2P-Trust must be private, trusted or public", "invalid_request");
    return stricterTrust(key.minTrust, t);
  }

  private formatFull(c: Ctx, canon: Canon, job: Job, text: string, calls: Json[], r: Json, tp: number, tc: number): void {
    const h = { "X-P2P-Job-Id": job.id };
    if (canon.api === "completions") {
      return this.send(c.res, 200, completionBody(canon.model, "cmpl-" + randomBytes(8).toString("hex"), Math.floor(Date.now() / 1000), text,
        finishReason(r), { prompt_tokens: tp, completion_tokens: tc, total_tokens: tp + tc }), h);
    }
    if (canon.api === "openai") {
      const msg: Json = { role: "assistant", content: text || null };
      let fr = r.done_reason === "length" ? "length" : "stop";
      if (calls.length) { msg.tool_calls = toOpenAICalls(calls); fr = "tool_calls"; }
      return this.send(c.res, 200, { id: "chatcmpl-" + randomBytes(8).toString("hex"), object: "chat.completion", created: Math.floor(Date.now() / 1000),
        model: canon.model, choices: [{ index: 0, message: msg, finish_reason: fr }], usage: { prompt_tokens: tp, completion_tokens: tc, total_tokens: tp + tc } }, h);
    }
    const base = { model: canon.model, created_at: nowIso(), done: true, done_reason: r.done_reason ?? "stop", prompt_eval_count: tp, eval_count: tc };
    if (canon.api === "generate") return this.send(c.res, 200, { ...base, response: text }, h);
    const m: Json = { role: "assistant", content: text }; if (calls.length) m.tool_calls = calls;
    return this.send(c.res, 200, { ...base, message: m }, h);
  }

  private sseStatus(job: Job): string {
    return ": p2p " + JSON.stringify({ job: job.id, stage: job.stage, progress: Math.round(job.progress * 1000) / 1000, eta_s: Math.round(job.etaS * 100) / 100 }) + "\n\n";
  }

  private async streamOut(c: Ctx, canon: Canon, job: Job, gen: AsyncGenerator<Json>, first: IteratorResult<Json>, body: Json, t0: number): Promise<[number, number]> {
    const oid = (canon.api === "completions" ? "cmpl-" : "chatcmpl-") + randomBytes(8).toString("hex"); const created = Math.floor(Date.now() / 1000);
    const acc: string[] = []; const calls: Json[] = []; let final: Json = {}; let n = 0; const budget = canon.options.num_predict || 512;
    let firstTokenSeen = false;
    const w = (s: string) => c.res.write(s);
    const oai = (delta: Json, fr: string | null = null) => "data: " + JSON.stringify({ id: oid, object: "chat.completion.chunk", created, model: canon.model, choices: [{ index: 0, delta, finish_reason: fr }] }) + "\n\n";
    // one legacy text_completion event; fr stays null until the last one
    const cmpl = (text: string, fr: string | null = null) => "data: " + JSON.stringify(completionBody(canon.model, oid, created, text, fr)) + "\n\n";
    if (isSse(canon)) w(this.sseStatus(job));
    if (canon.api === "openai") w(oai({ role: "assistant", content: "" }));
    let it = first;
    while (!it.done) {
      const chunk = it.value; const msg = chunk.message ?? { content: chunk.response ?? "" };
      const piece: string = msg.content ?? ""; const tc = filterToolCalls(msg.tool_calls, canon.tools);
      if ((piece || tc.length) && !firstTokenSeen) {
        // The first text or tool call is about to be written: time to first token, by the answering cluster.
        firstTokenSeen = true;
        this.metrics.observeLatency(LAT_FIRST_TOKEN, job.tier ?? "", (performance.now() - t0) / 1000);
      }
      if (piece) acc.push(piece);
      calls.push(...tc); n++; job.progress = Math.min(0.95, n / budget);
      if (chunk.done) final = chunk;
      else if (isSse(canon)) { if (piece) w(canon.api === "openai" ? oai({ content: piece }) : cmpl(piece)); if (n % 16 === 0) w(this.sseStatus(job)); }
      else if (canon.api === "ollama") { const m: Json = { role: "assistant", content: piece }; if (tc.length) m.tool_calls = tc; w(JSON.stringify({ model: canon.model, created_at: nowIso(), message: m, done: false }) + "\n"); }
      else w(JSON.stringify({ model: canon.model, created_at: nowIso(), response: piece, done: false }) + "\n");
      it = await gen.next();
    }
    const txt = acc.join("");
    const [p, k] = answerTokens(final, body, txt, this.cfg.maxOutputTokens);
    if (canon.api === "openai") {
      if (calls.length) w(oai({ tool_calls: toOpenAICalls(calls) }));
      w(oai({}, calls.length ? "tool_calls" : final.done_reason === "length" ? "length" : "stop"));
      if (canon.includeUsage) w("data: " + JSON.stringify({ id: oid, object: "chat.completion.chunk", created, model: canon.model, choices: [], usage: { prompt_tokens: p, completion_tokens: k, total_tokens: p + k } }) + "\n\n");
      w("data: [DONE]\n\n");
    } else if (canon.api === "completions") {
      w(cmpl("", finishReason(final)));
      if (canon.includeUsage) w("data: " + JSON.stringify({ id: oid, object: "text_completion", created, model: canon.model, choices: [], usage: { prompt_tokens: p, completion_tokens: k, total_tokens: p + k } }) + "\n\n");
      w("data: [DONE]\n\n");
    } else {
      const last: Json = { model: canon.model, created_at: nowIso(), done: true, done_reason: final.done_reason ?? "stop", prompt_eval_count: p, eval_count: k };
      if (canon.api === "generate") last.response = ""; else last.message = { role: "assistant", content: "" };
      w(JSON.stringify(last) + "\n");
    }
    return [p, k];
  }
}
