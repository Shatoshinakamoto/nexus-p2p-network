// File: decentralized/gateway/src/dgateway.ts
// Purpose: the maintainer's main gateway (ADR-021 phase 4a): the proven TypeScript gateway (now decentralized/gateway-core, ADR-031,
//   which passes the shared conformance suite) plus the decentralized layer. This class only ADDS routes; every route
//   of the base gateway is handled by it unchanged, so conformance results carry over.
// Added routes (all off with 404 unless discovery is on):
//   GET /v1/probe?nonce=<32 hex>   signed latency probe, unauthenticated by design (answers a fixed form only)
//   GET /v1/admin/decentralized    admin: discovery status (key id, directories, last results)
//   GET /v1/admin/hub              admin: read-only view of a federation hub's members and clusters (hub_view.ts, DGW_HUB_ADMIN_URL)
//   PUT /v1/admin/hub/projects/{id}/cluster  admin: pin a project's pool requests to a hub cluster ({cluster: "" | name})
//   GET /v1/admin/hub/what-if?projects=N  admin: how the hub's pool would split N projects (placement mirror, advice only)
//   POST /v1/admin/hub/clusters, PATCH|DELETE /v1/admin/hub/clusters/{name}, POST /v1/admin/hub/members/cluster
//                                  admin: cluster changes sent to the hub with DGW_HUB_ADMIN_KEY_FILE (403 when not set)
//   /v1/accounts/*, /v1/admin/accounts*  optional email and password accounts (account_routes.ts, DGW_ACCOUNTS)
// Security controls: deny by default (404 when off), admin routes use the base gateway's auth and lockout (CWE-306,
//   CWE-307), probe input is validated before signing (CWE-20) and rate limited by the base gateway's per-IP limiter.
import type http from "node:http";
import { Readable } from "node:stream";
import { Gateway, ApiError, parseOpenAI, refuseRequirements, requestUrl, type Ctx } from "p2p-gateway";
import { mayUse } from "p2p-gateway/core";
import { answerTokens, boundNodeCounts } from "p2p-gateway/node_counts";
import { capOutput } from "p2p-gateway/options";
import { randomBytes } from "node:crypto";
import { loadOrCreatePoolSecret, projectPseudonym, poolAnswer, completionJson, completionSse } from "./hub_pool.js";
import type { Config } from "p2p-gateway/config";
import { AuthFailTracker } from "p2p-gateway/core";
import { Advertiser, loadOrCreateKey } from "./advertiser.js";
import { FederationMember } from "./federation.js";
import { AdminSecondFactor } from "./totp.js";
import { type DecentralizedConfig, defaultDConfig } from "./config.js";
import { ProjectStore, ProjectError } from "./projects.js";
import { PeerView } from "./peers.js";
import { WebApp } from "./static.js";
import { AllowList } from "./allow.js";
import { Decisions, recommend } from "./coordinator.js";
import { Advisor, AdviceError } from "./advice.js";
import { NodeAttach } from "./node_attach.js";
import { projectContext } from "./project_routes.js";
import { isProjectPath, projectRoute } from "./project_routes.js";
import { MissionEngine } from "./missions.js";
import { isMissionPath, isMissionAdminPath, missionRoute } from "./mission_routes.js";
import { AccountStore } from "./accounts.js";
import { HubClient, loadHubKey, whatIf, WHAT_IF_MAX, type ClusterChange } from "./hub_view.js";

/** The four cluster-change routes of the Federation Hub page (operator only). */
function isHubClusterPath(method: string | undefined, p: string): boolean {
  return (method === "POST" && (p === "/v1/admin/hub/clusters" || p === "/v1/admin/hub/members/cluster")) ||
    ((method === "PATCH" || method === "DELETE") && /^\/v1\/admin\/hub\/clusters\/[^/]+$/.test(p));
}
import { accountRoute, bearerOf, isAccountPath } from "./account_routes.js";
import type { ApiKey } from "p2p-gateway/core";

export class DecentralizedGateway extends Gateway {
  advertiser?: Advertiser;
  federation?: FederationMember;
  totp?: AdminSecondFactor;
  /** Failed second-factor attempts per IP: separate from the key tracker because a correct admin key resets that one (auth success). */
  private totpFails: AuthFailTracker;
  projects?: ProjectStore;
  peers?: PeerView;
  /** Experimental Auto Improve missions (DGW_AUTO_IMPROVE); undefined when off. */
  missions?: MissionEngine;
  web?: WebApp;
  private adminNet: AllowList;
  private selfBase = "";
  decisions: Decisions;
  advisor?: Advisor;
  nodeAttach?: NodeAttach;
  /** Read-only view of a federation hub (DGW_HUB_ADMIN_URL); undefined when off. */
  hub?: HubClient;
  /** Pool requests (DGW_HUB_POOL); undefined when off. The user key and secret stay in this process. */
  private pool?: { mode: "fallback" | "always"; userKey: string; secret: Buffer };
  /** Email and password accounts (DGW_ACCOUNTS); undefined when off. */
  accounts?: AccountStore;
  /** Port of the node attach listener once listening (0 when off). */
  nodePort = 0;
  constructor(cfg: Config, public dcfg: DecentralizedConfig = defaultDConfig(), allowPrivate = false, private clock?: () => number, accountsCost = 17) {
    super(cfg);
    this.adminNet = new AllowList(dcfg.adminAllow);
    this.totpFails = new AuthFailTracker(cfg.authFailLimit);
    if (dcfg.adminTotpFile) this.totp = new AdminSecondFactor(dcfg.adminTotpFile); // a bad file stops start-up (fail closed)
    this.decisions = new Decisions(dcfg.projectsDir ? dcfg.projectsDir + "/recommendations.json" : "");
    if (dcfg.webDir) this.web = new WebApp(dcfg.webDir);
    if (dcfg.projectsDir) this.projects = new ProjectStore(dcfg.projectsDir);
    // A damaged or group-readable accounts file stops start-up (fail closed, CWE-636).
    if (dcfg.hub) this.hub = new HubClient(dcfg.hub); // an unsafe key file stops start-up (fail closed)
    if (dcfg.hub?.pool) this.pool = { mode: dcfg.hub.pool.mode, userKey: loadHubKey(dcfg.hub.pool.userKeyFile, "DGW_HUB_USER_KEY_FILE"), secret: loadOrCreatePoolSecret(dcfg.hub.pool.secretFile) };
    if (dcfg.accounts) this.accounts = new AccountStore(dcfg.accounts, this.keys, accountsCost);
    // A damaged missions file stops start-up (fail closed).
    if (dcfg.missions && this.projects) this.missions = new MissionEngine(this, this.projects, dcfg.projectsDir + "/missions.json", dcfg.missions, () => this.selfBase);
    if (dcfg.peerDirectories.length) this.peers = new PeerView(dcfg.peerDirectories, () => this.advertiser?.key.id ?? "", allowPrivate, 3, clock, dcfg.peerStateFile);
    if (dcfg.advertise) {
      // The HTTP-registration node port has no signed attach identity yet: the advert names this gateway's discovery id
      // and key so the fields are well formed; nodes learn the enrollment token from the operator (enrollment is closed).
      this.advertiser = new Advertiser(dcfg, this.registry, { nodeGatewayId: "pending", nodePublicKeyHex: "00".repeat(32) }, allowPrivate, clock);
      const k = this.advertiser.key;
      (this.advertiser as unknown as { identity: { nodeGatewayId: string; nodePublicKeyHex: string } }).identity = { nodeGatewayId: k.id, nodePublicKeyHex: k.publicKey.toString("hex") };
    }
  }

  override async listen(port?: number, host?: string): Promise<number> {
    // The member calls this gateway's own API on loopback over plain HTTP, so it cannot run with TLS_CERT (fail closed, CWE-636).
    if (this.dcfg.federation && this.cfg.tlsCert) throw new Error("DGW_FEDERATION cannot be combined with GATEWAY_TLS_CERT: terminate TLS in front of a loopback listener");
    // Missions call this gateway on loopback over plain HTTP, so they cannot run with TLS_CERT (fail closed, CWE-636).
    if (this.dcfg.adviceModel && this.cfg.tlsCert) throw new Error("DGW_ADVICE_MODEL cannot be combined with GATEWAY_TLS_CERT: terminate TLS in front of a loopback listener");
    if (this.missions && this.cfg.tlsCert) throw new Error("DGW_AUTO_IMPROVE cannot be combined with GATEWAY_TLS_CERT: terminate TLS in front of a loopback listener");
    const p = await super.listen(port, host);
    if (this.dcfg.adviceModel) { this.selfBase = `http://${this.cfg.listen.startsWith("[") ? "[::1]" : "127.0.0.1"}:${p}`; this.advisor = new Advisor(this, this.dcfg.adviceModel, () => this.selfBase); }
    if (this.missions) { this.selfBase = `http://${this.cfg.listen.startsWith("[") ? "[::1]" : "127.0.0.1"}:${p}`; this.missions.start(); }
    if (this.dcfg.nodeAttach) {
      this.nodeAttach = new NodeAttach(this, loadOrCreateKey(this.dcfg.nodeAttach.keyFile), this.dcfg.nodeAttach);
      this.nodePort = await this.nodeAttach.start();
      console.error(`node attach: listening on port ${this.nodePort}; gateway_id=${this.nodeAttach.gatewayId} gateway_public_key_hex=${this.nodeAttach.key.publicKey.toString("hex")}`); // public values
      // The advert names the id and key nodes pin when they attach, so a node that discovered this gateway can verify it.
      if (this.advertiser) (this.advertiser as unknown as { identity: { nodeGatewayId: string; nodePublicKeyHex: string } }).identity = { nodeGatewayId: this.nodeAttach.gatewayId, nodePublicKeyHex: this.nodeAttach.key.publicKey.toString("hex") };
    }
    this.advertiser?.start();
    this.peers?.start();
    if (this.dcfg.federation) {
      const host = this.cfg.listen.startsWith("[") ? "[::1]" : "127.0.0.1";
      this.federation = new FederationMember(this, this.dcfg.federation, () => `http://${host}:${p}`, this.clock);
      this.federation.start();
    }
    return p;
  }
  override async close(): Promise<void> {
    this.missions?.stop();
    this.advertiser?.stop();
    this.peers?.stop();
    this.federation?.stop();
    await this.nodeAttach?.close();
    return super.close();
  }

  override async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = requestUrl(req.url);
    // SECURITY: a target that is not a path goes to the base gateway, which counts, refuses (400) and logs it (CWE-248).
    if (!url) return super.handle(req, res);
    if (this.totp && url.pathname.startsWith("/v1/admin/") && !(await this.secondFactor(req, res, url))) return;
    if (this.web && (req.method === "GET" || req.method === "HEAD") && this.web.owns(url.pathname)) return this.web.serve(req, res, url.pathname);
    if (isAccountPath(url.pathname)) {
      const c = await this.guarded(req, res, url, (cc) => accountRoute(this, this.accounts, cc));
      if (url.pathname.startsWith("/v1/admin/")) this.audit.record(req.method ?? "", url.pathname, c.ip, c.keyId ?? "", res.statusCode); // NIST AU-2
      return;
    }
    if (isMissionPath(url.pathname)) { await this.guarded(req, res, url, (c) => { if (isMissionAdminPath(url.pathname)) this.operatorGate(c); return missionRoute(this, this.projects, this.missions, c); }); return; }
    if (isProjectPath(url.pathname)) {
      const del = this.missions && req.method === "DELETE" ? /^\/v1\/projects\/(prj-[0-9a-f]{16})$/.exec(url.pathname) : null;
      await this.guarded(req, res, url, (c) => projectRoute(this, this.projects, c));
      if (del && res.statusCode === 200) this.missions!.forgetProject(del[1]); // no mission outlives its project
      return;
    }
    if ((req.method === "GET" && (url.pathname === "/v1/probe" || url.pathname === "/v1/admin/decentralized" || url.pathname === "/v1/admin/overview" || url.pathname === "/v1/admin/recommendations" || url.pathname === "/v1/admin/federation" || url.pathname === "/v1/admin/hub" || url.pathname === "/v1/admin/hub/what-if")) ||
        (req.method === "PUT" && /^\/v1\/admin\/hub\/projects\/[^/]+\/cluster$/.test(url.pathname)) ||
        isHubClusterPath(req.method, url.pathname) ||
        (req.method === "POST" && (url.pathname === "/v1/admin/overview/refresh" || url.pathname === "/v1/admin/federation/leave" || url.pathname === "/v1/admin/recommendations/advice" || /^\/v1\/admin\/recommendations\/rec-[0-9a-f]{12}\/(approve|dismiss)$/.test(url.pathname)))) {
      await this.guarded(req, res, url, (c) => this.decentralizedRoute(c)); return;
    }
    if (this.projects && req.method === "POST" && url.pathname === "/v1/chat/completions") return this.chatWithProject(req, res, url);
    const revoke = this.projects && req.method === "DELETE" ? /^\/v1\/admin\/keys\/([^/]+)$/.exec(url.pathname) : null;
    await super.handle(req, res);
    // Right to erasure: when the operator deletes a key and the base gateway accepted it, the key's projects go too (NIST SI-12).
    if (revoke && res.statusCode === 200) { try { this.purgeKey(decodeURIComponent(revoke[1])); } catch { /* malformed id: nothing to purge */ } }
  }

  /**
   * POST /v1/chat/completions with an optional `project` id: the project's instructions and the best memory/file excerpts
   * for the last user message are added as ONE leading system message, then the request goes to the base gateway unchanged
   * (so routing, trust levels, quotas and streaming are the base gateway's). Without `project` the body passes through.
   * SECURITY: the caller must be at least a viewer of the project (CWE-639); excerpts are labelled untrusted data and capped
   * (OWASP LLM01, CWE-770); the `project` field is removed before forwarding so nodes never see it.
   */
  private async chatWithProject(req: http.IncomingMessage, res: http.ServerResponse, url: URL): Promise<void> {
    const ip = req.socket.remoteAddress ?? "?";
    const c: Ctx = { ip, req, res, url };
    let buf: Buffer;
    try {
      const limit = this.cfg.maxBodyBytes; const chunks: Buffer[] = []; let n = 0;
      if (Number(req.headers["content-length"] ?? 0) > limit) throw new ApiError(413, "request too large", "too_large");
      for await (const ch of req) { n += (ch as Buffer).length; if (n > limit) throw new ApiError(413, "request too large", "too_large"); chunks.push(ch as Buffer); }
      buf = Buffer.concat(chunks);
      let body: any; try { body = JSON.parse(buf.toString("utf8")); } catch { body = null; }
      if (body && typeof body === "object" && !Array.isArray(body) && "project" in body) {
        const lock = this.fails.lockedFor(ip);
        if (lock > 0) throw new ApiError(429, "too many failed authentication attempts", "locked_out", lock);
        const key = this.auth(c);
        if (typeof body.project !== "string") throw new ApiError(400, "project must be a project id", "invalid_request");
        const m = this.projects!.access(body.project, key.id, key.role === "admin", "viewer");
        const msgs = Array.isArray(body.messages) ? body.messages : null;
        if (!msgs) throw new ApiError(400, "messages must be an array", "invalid_request");
        const last = [...msgs].reverse().find((x: any) => x && x.role === "user" && typeof x.content === "string");
        const hits = last ? this.projects!.search(m, (last.content as string).slice(0, 2000), 5) : [];
        const projectId = body.project as string;
        delete body.project;
        body.messages = [{ role: "system", content: projectContext(m.instructions, hits) }, ...msgs];
        buf = Buffer.from(JSON.stringify(body));
        if (this.pool && (await this.poolChat(c, key, body, projectId, this.projects!.clusterOf(m)))) return;
      }
    } catch (e) {
      const err = e instanceof ProjectError ? new ApiError(e.status, e.message, e.code) : e;
      if (err instanceof ApiError) { this.send(res, err.status, { error: { message: err.message, type: err.code, code: err.code } }); return; }
      throw e;
    }
    // Hand the (possibly rewritten) body to the base gateway as if it had arrived this way.
    const clone = Object.assign(Readable.from([buf]), { headers: { ...req.headers, "content-length": String(buf.length) }, method: req.method, url: req.url,
      socket: req.socket, httpVersion: req.httpVersion }) as unknown as http.IncomingMessage;
    return super.handle(clone, res);
  }

  /**
   * Pool request (DGW_HUB_POOL, federation-design.md 9.2 item 2): answers a project chat from the hub's pool when the mode is
   * `always`, or `fallback` and no local node can serve the model at the required trust. Returns false to let the local
   * gateway answer instead. Precondition: the caller authenticated the key and checked project access.
   * @throws ApiError for limits, a refused model or a hub failure (fixed texts).
   * Security: the same limits as a local request (rate, monthly cap, model allow-list, output cap, concurrency) apply first;
   *   a `private` request never leaves this gateway; only allow-listed fields go out and come back (see hub_pool.ts).
   */
  private async poolChat(c: Ctx, key: ApiKey, body: Record<string, unknown>, projectId: string, pin = ""): Promise<boolean> {
    const canon = parseOpenAI(body); refuseRequirements(body);
    const trust = this.requiredTrust(c, key);
    if (trust === "private") return false; // SECURITY: members are never private (NIST AC-4)
    if (canon.tools && canon.tools.length) return false; // the hub gives members text chats only; tool requests stay local
    if (this.pool!.mode === "fallback" && this.plan(canon, this.cfg.routingMode, "", trust)[0].length > 0) return false;
    this.enforce(key);
    // SECURITY: the key's model allow-list and the model catalog answer like an unknown model (OWASP API5, CWE-204)
    if (!mayUse(key, canon.model) || (this.registry.modelCatalog && !this.registry.modelCatalog.lookup(canon.model))) throw new ApiError(404, "model not found", "model_not_found");
    this.capPrecheck(key, canon); // SECURITY: the hub's answer counts towards this key's monthly cap; before capOutput (CWE-770)
    capOutput(canon.options, this.cfg.maxOutputTokens); // bounded output (CWE-770)
    if (this.globalInflight >= this.cfg.maxConcurrentGlobal) throw new ApiError(503, "gateway busy", "overloaded", 1);
    if (key.role !== "admin" && (this.keyInflight.get(key.id) ?? 0) >= this.cfg.maxConcurrentPerKey) throw new ApiError(429, "too many concurrent requests", "concurrency_limit", 1);
    // Only text messages and a few generation options go to the hub (it refuses anything else for member work anyway).
    const out: Record<string, unknown> = { model: canon.model, stream: false, max_tokens: canon.options.num_predict,
      messages: canon.messages.map((x) => ({ role: String(x.role), content: typeof x.content === "string" ? x.content : "" })) };
    for (const k of ["temperature", "top_p", "seed", "presence_penalty", "frequency_penalty"]) if (typeof body[k] === "number" && Number.isFinite(body[k])) out[k] = body[k];
    this.globalInflight++; this.keyInflight.set(key.id, (this.keyInflight.get(key.id) ?? 0) + 1);
    let r: Awaited<ReturnType<HubClient["poolChat"]>>;
    try { r = await this.hub!.poolChat(this.pool!.userKey, out, projectPseudonym(this.pool!.secret, projectId), trust, this.cfg.nodeTimeoutSec * 1000, pin); }
    finally { this.globalInflight--; this.keyInflight.set(key.id, (this.keyInflight.get(key.id) ?? 1) - 1); }
    if (!("json" in r)) throw new ApiError(r.status, r.error, r.status === 503 ? "no_capacity" : r.status === 404 ? "model_not_found" : r.status === 400 ? "invalid_request" : "hub_unreachable");
    const a = poolAnswer(r.json);
    if (!a) throw new ApiError(502, "the hub is unreachable or answered something unexpected", "hub_unreachable");
    // SECURITY: the hub's token counts are limited like a node's before they are charged and shown (CWE-1284).
    const counts = { prompt_eval_count: a.prompt, eval_count: a.completion }, sent = { messages: out.messages, options: canon.options };
    boundNodeCounts(counts, sent, Buffer.byteLength(JSON.stringify(out)), this.cfg.maxOutputTokens);
    [a.prompt, a.completion] = answerTokens(counts, sent, a.text, this.cfg.maxOutputTokens);
    this.keys.record(key.id, a.prompt, a.completion); // the caller's key pays, as for a local answer
    const id = "chatcmpl-" + randomBytes(12).toString("hex"), now = Math.floor(Date.now() / 1000);
    if (canon.stream) {
      c.res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-P2P-Route": "hub-pool" });
      c.res.end(completionSse(id, canon.model, now, a, canon.includeUsage));
    } else {
      c.res.setHeader("X-P2P-Route", "hub-pool");
      this.send(c.res, 200, completionJson(id, canon.model, now, a));
    }
    return true;
  }

  /**
   * Second factor for every /v1/admin/ route (DGW_ADMIN_TOTP_FILE). POST /v1/admin/totp/login {code} (admin key + a fresh code)
   * returns a 15-minute session; every other admin call must carry it in X-P2P-Admin-Session. Returns true to continue.
   * SECURITY: the admin key is checked first, so the factor is not an oracle for strangers; wrong codes and wrong sessions count
   * towards the per-IP lockout, a missing session does not (the web app asks for it on its first call) (CWE-307, NIST IA-2(1)).
   */
  private async secondFactor(req: http.IncomingMessage, res: http.ServerResponse, url: URL): Promise<boolean> {
    const c: Ctx = { ip: req.socket.remoteAddress ?? "?", req, res, url };
    try {
      const lock = Math.max(this.fails.lockedFor(c.ip), this.totpFails.lockedFor(c.ip));
      if (lock > 0) throw new ApiError(429, "too many failed authentication attempts", "locked_out", lock);
      this.auth(c, true);
      if (req.method === "POST" && url.pathname === "/v1/admin/totp/login") {
        const body = await this.body(c);
        if (!this.totp!.verifyCode(body.code)) { this.totpFails.failure(c.ip); throw new ApiError(401, "invalid code", "invalid_code"); }
        this.totpFails.success(c.ip);
        const s = this.totp!.newSession();
        if (!s) throw new ApiError(429, "too many admin sessions", "too_many_sessions", 60);
        this.send(res, 200, { session: s.token, expires_in: s.expiresIn });
        return false;
      }
      const sess = req.headers["x-p2p-admin-session"];
      if (sess === undefined) throw new ApiError(401, "second factor required", "second_factor_required");
      if (!this.totp!.validSession(Array.isArray(sess) ? sess[0] : sess)) { this.totpFails.failure(c.ip); throw new ApiError(401, "second factor required", "second_factor_required"); }
      return true;
    } catch (e) {
      if (e instanceof ApiError) { this.send(res, e.status, { error: { message: e.message, type: e.code, code: e.code } }, e.retryAfter ? { "Retry-After": String(Math.ceil(e.retryAfter)) } : {}); return false; }
      throw e;
    }
  }

  /** Runs a decentralized route behind the base gateway's lockout and per-IP limiter, with its error answer format. */
  private async guarded(req: http.IncomingMessage, res: http.ServerResponse, url: URL, fn: (c: Ctx) => void | Promise<void>): Promise<Ctx> {
    const ip = req.socket.remoteAddress ?? "?";
    const c: Ctx = { ip, req, res, url };
    try {
      const lock = this.fails.lockedFor(ip);
      if (lock > 0) throw new ApiError(429, "too many failed authentication attempts", "locked_out", lock);
      const [ok, ra] = this.ipLimit.allow(ip);
      if (!ok) throw new ApiError(429, "rate limit exceeded", "rate_limit_exceeded", ra);
      await fn(c);
    } catch (e) {
      if (e instanceof ApiError) this.send(res, e.status, { error: { message: e.message, type: e.code, code: e.code } }, e.retryAfter ? { "Retry-After": String(Math.max(1, Math.ceil(e.retryAfter))) } : {});
      else { console.error("unhandled error", e); this.send(res, 500, { error: { message: "internal error", type: "internal", code: "internal" } }); }
    }
    return c;
  }

  /**
   * Authentication for every route: an account session token ("dgs_...", DGW_ACCOUNTS) resolves to the account's own user key;
   * anything else is the base gateway's API key check. So quotas, rate limits, usage, projects and the chat APIs treat a
   * signed-in person exactly like their key. SECURITY: a session never grants admin (403), an unknown or expired session counts
   * towards the per-IP lockout like a wrong key (CWE-307), and the session token itself is never logged (CWE-532).
   */
  override auth(c: Ctx, admin = false): ApiKey {
    const tok = this.accounts ? bearerOf(c) : "";
    if (!tok.startsWith("dgs_")) return super.auth(c, admin);
    const s = this.accounts!.session(tok);
    if (!s) { this.fails.failure(c.ip); throw new ApiError(401, "session expired, sign in again", "unauthenticated"); }
    this.fails.success(c.ip);
    c.keyId = s.key.id;
    if (admin) throw new ApiError(403, "admin key required", "forbidden");
    return s.key;
  }

  /** Erases the projects and missions of a deleted key (right to erasure, NIST SI-12). Used when an account is deleted. */
  purgeKey(id: string): void {
    if (!this.projects) return;
    for (const pr of this.projects.list(id, false)) if (pr.owner === id) this.missions?.forgetProject(String(pr.id));
    this.projects.purgeOwner(id);
  }

  /** Operator routes: the peer must be on the allow-list (default loopback) AND present the admin key. 404 hides the route from others. */
  operatorGate(c: Ctx): void {
    if (!this.adminNet.allows(c.req.socket.remoteAddress)) throw new ApiError(404, "not found", "not_found"); // SECURITY: AC-3, SC-7
    this.auth(c, true);
  }

  private async decentralizedRoute(c: Ctx): Promise<void> {
    if (c.url.pathname === "/v1/admin/overview" || c.url.pathname === "/v1/admin/overview/refresh") {
      this.operatorGate(c); // network first, then the admin key (CWE-306)
      if (c.url.pathname.endsWith("/refresh")) { if (!this.peers) throw new ApiError(404, "not found", "not_found"); await this.peers.refresh(); }
      this.send(c.res, 200, this.overview());
      return;
    }
    if (c.url.pathname === "/v1/admin/hub") {
      // Federation Hub page: the hub's members (server-side fetch with the hub key) plus which member this gateway is.
      this.operatorGate(c);
      if (!this.hub) { this.send(c.res, 200, { configured: false }); return; }
      this.send(c.res, 200, { configured: true, self_member_id: this.federation?.status().member_id ?? null, can_edit_clusters: this.hub.canEditClusters, pool: this.pool?.mode ?? "off", ...(await this.hub.view()) });
      return;
    }
    if (c.url.pathname === "/v1/admin/hub/what-if") {
      // "What if" view: how the hub's pool would split N projects, by the TypeScript mirror of the hub's placement function.
      this.operatorGate(c);
      if (!this.hub) throw new ApiError(404, "not found", "not_found");
      const raw = c.url.searchParams.get("projects") ?? "";
      // SECURITY: a bounded whole number only, so one request cannot ask for unbounded hashing (CWE-400, CWE-20).
      if (!/^\d{1,5}$/.test(raw) || Number(raw) < 1 || Number(raw) > WHAT_IF_MAX) throw new ApiError(400, `projects must be a whole number from 1 to ${WHAT_IF_MAX}`, "invalid_request");
      const view = await this.hub.view();
      if (!view.ok) throw new ApiError(502, view.error ?? "the hub is unreachable", "hub_unreachable");
      this.send(c.res, 200, { ...whatIf(view, Number(raw)), note: "Advice only: the hub places projects itself and falls back to every eligible member." });
      return;
    }
    const pinPath = /^\/v1\/admin\/hub\/projects\/([^/]+)\/cluster$/.exec(c.url.pathname);
    if (pinPath && c.req.method === "PUT") {
      // Project pin: the web admin pins a project's pool requests to a hub cluster (sent as X-P2P-Project-Cluster).
      this.operatorGate(c); // SECURITY: operator only; project owners cannot steer placement (NIST AC-3)
      if (!this.projects || !this.hub) throw new ApiError(404, "not found", "not_found");
      const b = (await this.body(c)) as Record<string, unknown>;
      try {
        const m = this.projects.access(decodeURIComponent(pinPath[1]), c.keyId ?? "", true, "viewer");
        this.projects.setCluster(m, b.cluster);
        this.audit.record("PUT", c.url.pathname, c.ip, c.keyId ?? "", 200); // NIST AU-2
        this.send(c.res, 200, { id: m.id, cluster: this.projects.clusterOf(m) });
      } catch (e) { if (e instanceof ProjectError) throw new ApiError(e.status, e.message, e.code); throw e; }
      return;
    }
    if (isHubClusterPath(c.req.method, c.url.pathname)) {
      // Cluster changes from the web admin, sent to the hub with DGW_HUB_ADMIN_KEY_FILE (federation-design.md 9.2 item 4).
      this.operatorGate(c); // SECURITY: admin network and admin key first; a session is never admin (CWE-306, NIST AC-3)
      if (!this.hub) throw new ApiError(404, "not found", "not_found");
      const p = c.url.pathname, m = c.req.method;
      const body = m === "DELETE" ? {} : ((await this.body(c)) as Record<string, unknown>);
      const s = (v: unknown) => (typeof v === "string" ? v : "\u0000"); // a non-string fails the pure check below (CWE-20)
      const name = /^\/v1\/admin\/hub\/clusters\/([^/]+)$/.exec(p)?.[1] ?? "";
      const ch: ClusterChange = p === "/v1/admin/hub/members/cluster" ? { action: "move", member_id: s(body.member_id), cluster: s(body.cluster) }
        : p === "/v1/admin/hub/clusters" ? { action: "create", name: s(body.name), label: body.label === undefined ? "" : s(body.label) }
        : m === "PATCH" ? { action: "relabel", name, label: s(body.label) } : { action: "delete", name };
      const r = await this.hub.changeCluster(ch);
      // SECURITY: every change is written to this gateway's audit log with the admin key id and the outcome (NIST AU-2, AU-3).
      this.audit.record(m ?? "", p, c.ip, c.keyId ?? "", r.ok ? 200 : r.status);
      if (!r.ok) throw new ApiError(r.status, r.error, r.status === 403 ? "cluster_editing_off" : r.status === 502 ? "hub_unreachable" : r.status === 409 ? "conflict" : r.status === 404 ? "not_found" : "invalid_request");
      this.send(c.res, 200, { changed: true });
      return;
    }
    if (c.url.pathname.startsWith("/v1/admin/federation")) {
      this.operatorGate(c);
      if (!this.federation) throw new ApiError(404, "not found", "not_found");
      if (c.req.method === "POST") await this.federation.leave();
      this.send(c.res, 200, this.federation.status());
      return;
    }
    if (c.url.pathname.startsWith("/v1/admin/recommendations")) {
      this.operatorGate(c);
      const current = recommend(this.registry, this.peers?.list() ?? []);
      if (c.req.method === "GET") { this.send(c.res, 200, { data: this.decisions.apply(current), note: "Recommendations are advice; nothing changes until you run the steps yourself." }); return; }
      if (c.url.pathname === "/v1/admin/recommendations/advice") {
        if (c.req.method !== "POST") throw new ApiError(405, "use POST", "method_not_allowed");
        if (!this.advisor) throw new ApiError(404, "not found", "not_found");
        try { this.send(c.res, 200, { ...(await this.advisor.explain(this.decisions.apply(current))), note: "Model-written advice. Nothing reads it; run the steps yourself if you agree." }); }
        catch (e) { if (e instanceof AdviceError) throw new ApiError(e.status, e.message, e.code); throw e; }
        return;
      }
      const [, , , , id, action] = c.url.pathname.split("/");
      if (!this.decisions.decide(id, action === "approve" ? "approved" : "dismissed", current)) throw new ApiError(404, "recommendation not found", "not_found");
      this.send(c.res, 200, this.decisions.apply(current).find((r) => r.id === id));
      return;
    }
    if (!this.advertiser) throw new ApiError(404, "not found", "not_found"); // deny by default
    if (c.url.pathname === "/v1/probe") {
      const r = this.advertiser.probe(c.url.searchParams.get("nonce") ?? "");
      if (!r) throw new ApiError(400, "nonce must be 32 lowercase hex characters", "invalid_request");
      this.send(c.res, 200, r);
      return;
    }
    this.operatorGate(c);
    this.send(c.res, 200, this.advertiser.status());
  }

  /**
   * Admin overview: everything about this gateway's OWN nodes (the operator may see them) and, for other gateways, only what
   * they advertise plus what this gateway measured (latency, probe counts). A remote gateway's nodes are never fetched.
   * SECURITY: no endpoints, tokens or key material; node ids are this gateway's own opaque ids.
   */
  overview(): Record<string, unknown> {
    const now = this.registry.clock();
    const nodes = [...this.registry.nodes.values()].map((n) => ({ id: n.id, name: n.name, kind: n.kind, tier: n.cluster, trust: n.trust, online: this.registry.online(n),
      models: n.models.length, inflight: n.inflight, failures: n.failures, static: n.isStatic, last_seen_s: Math.max(0, Math.round(now - n.lastSeen)) }));
    return { gateway: { id: this.advertiser?.key.id ?? null, discovery: !!this.advertiser, projects: !!this.projects, uptime_s: Math.round((Date.now() - this.started) / 1000) },
      own: { nodes_total: nodes.length, nodes_online: nodes.filter((n) => n.online).length, inflight: this.globalInflight, nodes },
      peers: { enabled: !!this.peers, last_refresh_unix: this.peers?.lastRefreshUnix ?? 0, errors: this.peers?.lastErrors ?? {}, list: this.peers?.list() ?? [] },
      // What an operator copies into a node's node.json to attach it. Public values only: the enrollment token is never sent.
      attach: this.nodeAttach ? { enabled: true, gateway_id: this.nodeAttach.gatewayId, gateway_public_key_hex: this.nodeAttach.key.publicKey.toString("hex"), port: this.nodePort,
        tls: !!this.dcfg.nodeAttach?.tlsCert } : { enabled: false },
      advice: { enabled: !!this.advisor, model: this.advisor?.model ?? "" },
      // Federation membership as the admin page shows it (state, hub id, last error, counts). No session token, no key.
      federation: this.federation ? { enabled: true, ...this.federation.status() } : { enabled: false } };
  }
}
