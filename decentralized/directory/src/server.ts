// File: decentralized/directory/src/server.ts
// Purpose: HTTP front of the discovery directory: POST /v1/adverts, GET /v1/adverts, GET /healthz, and (opt-in, ADR-026
//   phase 3b) the reach rendezvous /v1/reach/* (rendezvous.ts).
// Trust boundary: every request is from an untrusted party. Controls: body cap 4 KiB and read timeout (CWE-400),
//   per-source token bucket (NIST SC-5), content-type check, no cookies, no CORS, no outbound requests (CWE-918),
//   generic errors with a machine code only, the advertisement text is never logged (CWE-532), nosniff header.
import { createServer, IncomingMessage, Server, ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { Store } from "./store.js";
import { OperatorGate } from "./operator.js";
import { Rendezvous } from "./rendezvous.js";
import { clientIp, ClientIpHeader, rateKey, TrustedProxies } from "./client_ip.js";

const MAX_BODY = 4096;

/**
 * Token bucket per source address: `rate` requests per minute, burst `rate`. Bounded map (CWE-770).
 *
 * The map is kept in least-recently-used order (a JavaScript Map iterates in insertion order, and every use
 * re-inserts the key at the end). When it is full, the least recently used source is evicted, one at a time.
 * SECURITY (AUD-PRV-01 / AUD-P2P, 2026-12-05): the old code cleared every bucket once `maxKeys` sources were
 * tracked, so a flood of new source addresses reset the limits of every other source, including a source that was
 * being throttled right now. Evicting only the least recently used entry means a source that is actively sending
 * (and so actively limited) stays at the end of the order and keeps its depleted bucket; an attacker must refresh
 * `maxKeys` distinct sources faster than the victim sends to push it out (NIST SC-5, CWE-770, CWE-400).
 */
export class Limiter {
  private b = new Map<string, { t: number; at: number }>();
  constructor(private rate: number, private maxKeys = 10000) {}
  /** Number of tracked sources (for tests and metrics; never above `maxKeys`). */
  get size(): number { return this.b.size; }
  /**
   * Spends one token for `key` at time `nowMs` (milliseconds).
   * @param key source address (untrusted; used only as a map key, never logged)
   * @param nowMs monotonic or wall clock time in ms; time going backwards refills nothing
   * @returns true when the request may proceed
   */
  allow(key: string, nowMs: number): boolean {
    let e = this.b.get(key);
    if (e) {
      this.b.delete(key); // re-inserted below: moves the key to the most recently used end
    } else {
      // SECURITY: bounded memory; evict only the least recently used source, never every bucket (CWE-770).
      while (this.b.size >= this.maxKeys) {
        const oldest = this.b.keys().next();
        if (oldest.done) break;
        this.b.delete(oldest.value);
      }
      e = { t: this.rate, at: nowMs };
    }
    this.b.set(key, e);
    // SECURITY: Math.max(0, ...) so a clock step backwards cannot mint tokens.
    e.t = Math.min(this.rate, e.t + (Math.max(0, nowMs - e.at) / 60000) * this.rate); e.at = Math.max(e.at, nowMs);
    if (e.t < 1) return false;
    e.t -= 1; return true;
  }
}

function send(res: ServerResponse, code: number, body: unknown, extra: Record<string, string> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(code, { "content-type": "application/json", "x-content-type-options": "nosniff", "cache-control": "no-store", ...extra });
  res.end(text);
}

/**
 * Builds the server. @param opts.now clock (seconds) for tests; @param opts.trusted proxies whose forwarded client address
 * is believed (client_ip.ts; null or absent = always the TCP peer); @param opts.clientIpHeader where they put it; @param opts.tls PEM certificate and key to serve HTTPS directly (TLS 1.2 minimum, NIST SC-8), else plain HTTP for a
 * TLS-terminating reverse proxy; @param opts.rendezvous serve the reach rendezvous on /v1/reach/* (off when absent).
 */
export function makeServer(store: Store, opts: { ratePerMin?: number; now?: () => number; trusted?: TrustedProxies | null; clientIpHeader?: ClientIpHeader; tls?: { cert: Buffer; key: Buffer }; rendezvous?: Rendezvous; operator?: OperatorGate; rateLimits?: boolean } = {}): Server {
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000));
  const lim = new Limiter(opts.ratePerMin ?? 60);
  // NR-17: DIRECTORY_RATE_LIMITS=off sets rateLimits false and skips the per-source token bucket.
  // SECURITY-WARNING: only for a private network or a test (NIST SC-5); default on.
  const rateLimits = opts.rateLimits !== false;
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    // SECURITY: the forwarded address is believed only from a trusted proxy peer, read right to left (client_ip.ts,
    // CWE-348); it feeds the limiter, the per-source caps and the rendezvous' own-address check.
    const src = clientIp(req.socket.remoteAddress, req.headers, opts.trusted ?? null, opts.clientIpHeader);
    // SECURITY: limits and per-source caps count an IPv6 /64 as one source (rateKey, P7-S3, CWE-770); the
    // rendezvous still gets the full address for its own-address check.
    const key = rateKey(src);
    if (rateLimits && !lim.allow(key, Date.now())) return send(res, 429, { error: "rate_limited" }, { "retry-after": "60" });
    // SECURITY: after the per-source limiter (NIST SC-5); the rendezvous adds its own limits (rendezvous.ts).
    if (opts.rendezvous && opts.rendezvous.handle(req, res, src)) return;
    const path = (req.url ?? "").split("?")[0];
    if (req.method === "GET" && path === "/healthz") return send(res, 200, { ok: true });
    if (req.method === "GET" && path === "/v1/adverts") {
      // ADR-039 M5: the ids this directory saw published by a signed-in operator (no operator ids, CWE-359).
      const { list, verified, etag } = store.listing(now());
      if (req.headers["if-none-match"] === etag) { res.writeHead(304, { etag }); return res.end(); }
      // Records are signed strings; the client verifies each one itself and never trusts this list (T5).
      return send(res, 200, { adverts: list, operator_verified: verified }, { etag });
    }
    if (req.method === "POST" && path === "/v1/adverts") {
      if (!String(req.headers["content-type"] ?? "").startsWith("application/json")) return send(res, 415, { error: "bad_content_type" });
      // NR-16: with DIRECTORY_OPERATOR=on every publish names the signed-in person who runs the gateway.
      // SECURITY: checked before the body is read; one refusal code for every bad token (CWE-203); a repeated header
      // is refused rather than guessed at (CWE-20). The token is never logged or stored (CWE-532).
      let operator = "", jti = "", exp = 0;
      if (opts.operator) {
        const raw = req.headers["x-p2p-operator"];
        if (raw === undefined) return send(res, 401, { error: "operator_required" });
        const r = opts.operator.check(typeof raw === "string" ? raw : undefined, now());
        if (!r.ok) return send(res, 401, { error: r.error });
        if (!opts.operator.hasRoom(now())) return send(res, 503, { error: "busy" }, { "retry-after": "60" });
        operator = r.operator; jti = r.jti; exp = r.exp;
      }
      let size = 0; const chunks: Buffer[] = []; let done = false;
      req.setTimeout(5000, () => { if (!done) { done = true; send(res, 408, { error: "timeout" }); req.destroy(); } });
      req.on("data", (c: Buffer) => {
        size += c.length;
        if (size > MAX_BODY && !done) { done = true; send(res, 413, { error: "too_large" }); req.destroy(); return; }
        chunks.push(c);
      });
      req.on("end", () => {
        if (done) return; done = true;
        // SECURITY (NR-16): a token whose id was used by another request while this body was read is refused here.
        if (opts.operator && jti && opts.operator.wasUsed(jti)) return send(res, 401, { error: "operator_invalid" });
        const r = store.publish(Buffer.concat(chunks).toString("utf8"), now(), key, operator);
        if (r.ok) {
          // SECURITY: one use per token for a publish that changed something here (CWE-294).
          if (opts.operator && jti) opts.operator.consume(jti, exp, now());
          return send(res, 200, { ok: true, gateway_id: r.id });
        }
        // 409 for a replayed seq so a publisher knows to increase it; 507 when full; 429 for a cap; 400 otherwise.
        const capped = r.error === "source_limit" || r.error === "operator_limit" || r.error === "orchestrator_limit";
        // 401 operator_required: a Dev-Orchestrator needs a signed-in operator (ADR-039 M5).
        return send(res, r.error === "stale_seq" ? 409 : r.error === "full" ? 507 : capped ? 429 : r.error === "operator_required" ? 401 : 400, { error: r.error });
      });
      return;
    }
    return send(res, 404, { error: "not_found" });
  };
  // SECURITY: TLS 1.2 is the floor (NIST SP 800-52r2); node's default cipher list, no client certificates.
  return opts.tls ? createTlsServer({ cert: opts.tls.cert, key: opts.tls.key, minVersion: "TLSv1.2" }, handler) : createServer(handler);
}
