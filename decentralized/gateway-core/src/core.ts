// Core building blocks: rate limiting, keys, metering, compression, registry, validation, trust levels.
// Controls: CWE-770 (buckets/caps), CWE-307 (lockout), CWE-208 (constant-time), NIST SC-5, IA-5. Node addresses: node_dial.ts.
// Trust levels (docs/public-network.md section 2): a node's level is set by the gateway, never by the node (CWE-807),
// and routing only uses nodes at or above the level a request needs (NIST AC-4, SC-24 fail closed).
// Model catalog (model_catalog.ts, GATEWAY_MODEL_CATALOG_FILE): under a catalog, Registry.catalogReason keeps every
// unlisted model and every node that does not prove the pinned digest out of routing (CWE-494, CWE-345).
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { gzipSync } from "node:zlib";
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { ModelCatalog, modelKey } from "./model_catalog.js";

export type Clock = () => number; // seconds
export const monoClock: Clock = () => performance.now() / 1000;
export type Json = Record<string, any>;

export class TokenBucket {
  tokens: number; last: number;
  constructor(public rate: number, public burst: number, private clock: Clock = monoClock) { this.tokens = burst; this.last = clock(); }
  allow(cost = 1): [boolean, number] {
    const now = this.clock();
    this.tokens = Math.min(this.burst, this.tokens + (now - this.last) * this.rate);
    this.last = now;
    if (this.tokens >= cost) { this.tokens -= cost; return [true, 0]; }
    return [false, this.rate > 0 ? (cost - this.tokens) / this.rate : 3600];
  }
}

// Keyed buckets with bounded memory (CWE-400).
// SECURITY (AUD-P2P-13, 2026-12-05): when the table is full it used to clear EVERY bucket, so an attacker who
// cycled through maxKeys fresh keys reset the limit of a source that was already throttled (CWE-770, CWE-799).
// Now the Map is kept in least-recently-used order (a used key is moved to the end) and eviction drops full
// buckets first, then only the oldest entries, so a busy, throttled key stays tracked. Same fix as the
// decentralized/directory limiter (AUD-P2P-12).
export class RateLimiter {
  buckets = new Map<string, TokenBucket>();
  constructor(public rate: number, public burst: number, private clock: Clock = monoClock, private maxKeys = 50000) {}
  /** Take one token for `key`. Returns [allowed, retryAfterSeconds]. Memory is bounded by maxKeys. */
  allow(key: string, rate?: number, burst?: number): [boolean, number] {
    let b = this.buckets.get(key);
    if (b) {
      // Move to the most-recently-used end so eviction never picks an active source first.
      this.buckets.delete(key);
    } else {
      if (this.buckets.size >= this.maxKeys) this.evict();
      b = new TokenBucket(rate ?? this.rate, burst ?? this.burst, this.clock);
    }
    this.buckets.set(key, b);
    return b.allow();
  }
  /** Make room for one key: drop buckets that are full again (no state lost), then the least recently used. */
  private evict(): void {
    const now = this.clock();
    for (const [k, b] of this.buckets) if (b.tokens + (now - b.last) * b.rate >= b.burst) this.buckets.delete(k);
    // SECURITY: Map iteration is insertion order = LRU order here; drop only as many as needed (never clear()).
    for (const k of this.buckets.keys()) {
      if (this.buckets.size < this.maxKeys) break;
      this.buckets.delete(k);
    }
  }
}

export class AuthFailTracker {
  fails = new Map<string, number[]>(); locked = new Map<string, number>();
  constructor(private limit: number, private window = 60, private lockout = 60, private clock: Clock = monoClock) {}
  lockedFor(ip: string): number {
    const until = this.locked.get(ip) ?? 0; const now = this.clock();
    if (until > now) return until - now;
    this.locked.delete(ip); return 0;
  }
  failure(ip: string): void {
    const now = this.clock();
    if (this.fails.size > 50000) this.fails.clear();
    const lst = (this.fails.get(ip) ?? []).filter((t) => now - t < this.window); lst.push(now);
    this.fails.set(ip, lst);
    if (lst.length >= this.limit) { this.locked.set(ip, now + this.lockout); this.fails.delete(ip); }
  }
  success(ip: string): void { this.fails.delete(ip); }
}

export const estimateTokens = (s: string): number => (s ? Math.ceil(s.length / 4) : 0);
/** The text of all messages, for token estimates. */
export const msgText = (msgs: readonly Json[]): string => msgs.map((m) => m.content ?? "").join(" ");
/** Tokens a chat template adds to each message and before the reply, and the least a reply can use. The same numbers as
 * the Go gateway (caps.go), so both gateways refuse the same request (SPEC.md section 6). Only the estimate of text that
 * is not ASCII differs: Go counts bytes, estimateTokens UTF-16 units. */
const EST_PER_MESSAGE_TOKENS = 4, EST_REPLY_PRIME_TOKENS = 3, EST_MIN_OUTPUT_TOKENS = 1;
/**
 * Estimated tokens of a chat before it is sent to a node: the messages' text, the chat template's own tokens and the
 * output limit the client set. Used to hold a key's monthly cap (KeyStore.fits).
 * @param messages validated messages; the body limit bounds their number and size
 * @param options checked options (options.ts checkOptions), BEFORE capOutput: afterwards the gateway's own default limit
 *   would look like one the client asked for. num_predict absent, -1 or -2 counts as the least a reply can use
 * @param maxOut the most tokens one reply may have (GATEWAY_MAX_OUTPUT_TOKENS); a larger num_predict is lowered to it
 * @returns a whole number >= EST_REPLY_PRIME_TOKENS + EST_MIN_OUTPUT_TOKENS
 */
export function promptEstimate(messages: readonly Json[], options: Json, maxOut: number): number {
  const asked = typeof options.num_predict === "number" ? Math.min(options.num_predict, maxOut) : 0;
  return estimateTokens(msgText(messages)) + messages.length * EST_PER_MESSAGE_TOKENS
    + EST_REPLY_PRIME_TOKENS + Math.max(asked, EST_MIN_OUTPUT_TOKENS);
}
export const monthKey = (ms = Date.now()): string => new Date(ms).toISOString().slice(0, 7);
export const sha256Hex = (b: string | Buffer): string => createHash("sha256").update(b).digest("hex");
export const safeEqual = (a: string, b: string): boolean => {
  const ha = createHash("sha256").update(a).digest(), hb = createHash("sha256").update(b).digest();
  return timingSafeEqual(ha, hb);
};

// ---- trust levels
/** Who may see a request: `private` (operator only) > `trusted` (approved contributors) > `public` (anyone). */
export type Trust = "private" | "trusted" | "public";
export const TRUST_LEVELS: readonly Trust[] = ["public", "trusted", "private"]; // ascending order of trust
/** Allow-list parse (CWE-20): returns the level, or null for anything else (no trimming of case or spaces). */
export const parseTrust = (v: unknown): Trust | null => (typeof v === "string" && (TRUST_LEVELS as readonly string[]).includes(v) ? v as Trust : null);
export const trustRank = (t: Trust): number => TRUST_LEVELS.indexOf(t);
/** True when a node at level `node` may serve a request that needs `required`. */
export const meetsTrust = (node: Trust, required: Trust): boolean => trustRank(node) >= trustRank(required);
/** The stricter of two requirements: a request header can only raise a key's requirement, never lower it. */
export const stricterTrust = (a: Trust, b: Trust): Trust => (trustRank(a) >= trustRank(b) ? a : b);

/**
 * An API key (hash only). minTrust: the lowest node level this key's requests may use (docs/public-network.md 2.3).
 * models: optional model allow-list (see mayUse); undefined/empty = every model.
 */
export interface ApiKey { id: string; name: string; role: "admin" | "user"; hash: string; monthlyCap: number | null; rps: number | null; minTrust: Trust; models?: string[]; }

// ---- model allow-lists
/** Accepted model names: Ollama names (llama3.2:1b, hf.co/org/x:Q4_K_M) without spaces, quotes or control characters. */
export const MODEL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$/;
export const MAX_KEY_MODELS = 64;

/**
 * Validate a key's model allow-list.
 * @param models undefined/null (no list) or an array of model names or prefixes ending in "*" ("*" alone allows all)
 * @returns an error message, or null when valid
 * Security: entries must match the model-name pattern, so no control characters reach logs or JSON (CWE-20,
 * CWE-117); at most 64 entries (CWE-770).
 */
export function validModelScope(models: unknown): string | null {
  if (models === undefined || models === null) return null;
  if (!Array.isArray(models) || models.length > MAX_KEY_MODELS) return "models must be a list of at most 64 model names";
  for (const m of models) {
    if (typeof m !== "string" || (m !== "*" && !MODEL_NAME_RE.test(m.endsWith("*") ? m.slice(0, -1) : m))) return "invalid model in models";
  }
  return null;
}

/** Drop a ":latest" tag, which Ollama treats as the same model. */
export const modelBase = (m: string): string => (m.endsWith(":latest") ? m.slice(0, -7) : m);

/**
 * Whether key may list and use model.
 * Security: the single entitlement check for the catalog and every inference route (OWASP API5, CWE-639); deny by
 * default once a list is set. Admin keys and keys without a list may use every model.
 */
export function mayUse(key: ApiKey | undefined, model: string): boolean {
  if (!key) return false;
  if (key.role === "admin" || !key.models?.length) return true;
  const b = modelBase(model);
  return key.models.some((e) => (e.endsWith("*") ? model.startsWith(e.slice(0, -1)) : modelBase(e) === b));
}
interface Usage { prompt_tokens: number; completion_tokens: number; requests: number; }

export class KeyStore {
  keys = new Map<string, ApiKey>(); byHash = new Map<string, string>();
  usage: Record<string, Record<string, Usage>> = {}; dirty = false;
  /** Hourly usage for the admin charts (admin_observe.ts); set by the server. */
  hist: { add(id: string, tokens: number): void } | null = null;
  /** defaultMinTrust: GATEWAY_DEFAULT_MIN_TRUST, used for the root admin key, new keys without min_trust and stored
   * keys written before trust levels existed. */
  constructor(adminKey: string, private defaultCap: number, private stateFile = "", private defaultMinTrust: Trust = "trusted") {
    this.add({ id: "admin-root", name: "root", role: "admin", hash: sha256Hex(adminKey), monthlyCap: null, rps: null, minTrust: defaultMinTrust });
    this.load();
  }
  private add(k: ApiKey): void { this.keys.set(k.id, k); this.byHash.set(k.hash, k.id); }
  create(name: string, role = "user", cap?: number | null, rps?: number | null, minTrust?: unknown, models?: unknown): [ApiKey, string] {
    if (role !== "user" && role !== "admin") throw new Error("role must be user or admin");
    if (!/^[\w .@-]{1,64}$/.test(name ?? "")) throw new Error("invalid name");
    // SECURITY: allow-list (CWE-20); an absent value takes the operator's default, never the most permissive level.
    const mt = minTrust === undefined || minTrust === null ? this.defaultMinTrust : parseTrust(minTrust);
    if (!mt) throw new Error("min_trust must be private, trusted or public");
    const scopeErr = validModelScope(models); // SECURITY: validated model allow-list (CWE-20)
    if (scopeErr) throw new Error(scopeErr);
    const secret = "p2p-" + randomBytes(32).toString("base64url"); // CSPRNG, 256-bit
    const key: ApiKey = { id: "k" + sha256Hex(secret).slice(0, 10), name, role, hash: sha256Hex(secret),
      monthlyCap: role === "admin" ? null : (cap ?? this.defaultCap), rps: rps ?? null, minTrust: mt,
      ...(Array.isArray(models) && models.length ? { models: [...models] as string[] } : {}) };
    this.add(key); this.dirty = true;
    return [key, secret];
  }
  delete(id: string): boolean {
    const k = this.keys.get(id);
    if (!k || id === "admin-root") return false;
    this.keys.delete(id); this.byHash.delete(k.hash); this.dirty = true; return true;
  }
  authenticate(token: string): ApiKey | undefined {
    // lookup by digest: no timing oracle on the secret
    const id = token ? this.byHash.get(sha256Hex(token)) : undefined;
    return id ? this.keys.get(id) : undefined;
  }
  record(id: string, p: number, c: number): void {
    this.hist?.add(id, p + c);
    const m = ((this.usage[id] ??= {})[monthKey()] ??= { prompt_tokens: 0, completion_tokens: 0, requests: 0 });
    m.prompt_tokens += p; m.completion_tokens += c; m.requests += 1; this.dirty = true;
  }
  used(id: string) {
    const m = this.usage[id]?.[monthKey()];
    const p = m?.prompt_tokens ?? 0, c = m?.completion_tokens ?? 0;
    return { prompt_tokens: p, completion_tokens: c, total_tokens: p + c, requests: m?.requests ?? 0 };
  }
  /**
   * The monthly token cap to enforce for a key; null = none (admin keys, and keys stored without a limit).
   * SECURITY: a stored cap that is not a whole number >= 0 (a damaged or hand-edited state file) counts as 0, so it
   * blocks the key; compared as it is, it would never be reached and the key would have no limit (CWE-636, CWE-20).
   */
  capOf(k: ApiKey): number | null {
    if (k.role === "admin" || k.monthlyCap === null) return null;
    return Number.isSafeInteger(k.monthlyCap) && k.monthlyCap >= 0 ? k.monthlyCap : 0;
  }
  /** Whether a key may use `tokens` more this month without passing its cap (PRC-F-38, OWASP API4, CWE-770). */
  fits(k: ApiKey, tokens: number): boolean {
    const cap = this.capOf(k);
    return cap === null || this.used(k.id).total_tokens + tokens <= cap;
  }
  report(id: string): Json {
    const k = this.keys.get(id)!; const u = this.used(id); const cap = this.capOf(k);
    return { key_id: id, name: k.name, role: k.role, period: monthKey(), ...u, monthly_cap: cap,
      remaining: cap === null ? null : Math.max(0, cap - u.total_tokens) };
  }
  publicKey(k: ApiKey): Json {
    return { id: k.id, name: k.name, role: k.role, monthly_cap: k.monthlyCap, rps: k.rps, min_trust: k.minTrust,
      models: k.models?.length ? [...k.models] : null };
  }
  save(): void {
    if (!this.stateFile || !this.dirty) return;
    this.dirty = false;
    const data = { keys: [...this.keys.values()].filter((k) => k.id !== "admin-root"), usage: this.usage };
    const tmp = this.stateFile + ".tmp";
    writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 }); // hashes only, owner-only
    try { chmodSync(tmp, 0o600); } catch { /* best effort on Windows */ }
    renameSync(tmp, this.stateFile);
  }
  private load(): void {
    if (!this.stateFile || !existsSync(this.stateFile)) return;
    const d = JSON.parse(readFileSync(this.stateFile, "utf8"));
    for (const k of d.keys ?? []) {
      // SECURITY: a malformed allow-list must not become "every model" (fail closed, CWE-636): the key is skipped,
      // so it does not authenticate.
      if (validModelScope(k?.models) !== null) { console.warn(`skipping key ${String(k?.id ?? "?").slice(0, 16)} in state file: invalid model allow-list`); continue; }
      // A key saved before trust levels existed has no minTrust: it gets the operator's default. An unknown value
      // (a hand-edited file) also gets the default, so a bad file can never widen a key to public.
      const stored = parseTrust(k.minTrust);
      this.add({ ...k, minTrust: stored ?? this.defaultMinTrust });
    }
    this.usage = d.usage ?? {};
    // SECURITY: a stored counter that is not a whole number >= 0 is not a use a cap can be compared with; it starts at
    // 0 again (CWE-636, CWE-1284). Since node_counts.ts no answer can bring one about.
    for (const months of Object.values(this.usage)) for (const u of Object.values(months ?? {})) {
      if (u) for (const f of ["prompt_tokens", "completion_tokens", "requests"] as const) if (!Number.isSafeInteger(u[f]) || u[f] < 0) u[f] = 0;
    }
  }
}

// ---- compression
export const compressText = (s: string): string => s.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
const text = (m: Json): string => m.content || "";

export function compressMessages(msgs: Json[], budget: number): Json[] {
  const out: (Json | null)[] = [];
  for (const orig of msgs) {
    const m = { ...orig };
    if (typeof m.content === "string") m.content = compressText(m.content);
    const prev = out[out.length - 1];
    if (prev && prev.role === m.role && prev.content === m.content && !m.tool_calls) continue;
    out.push(m);
  }
  let total = out.reduce((a, m) => a + estimateTokens(text(m!)), 0);
  for (let i = 0; total > budget && i < out.length - 1; i++) {
    if (out[i]!.role !== "system") { total -= estimateTokens(text(out[i]!)); out[i] = null; }
  }
  return out.filter((m): m is Json => m !== null);
}

export function gzipBody(data: Buffer, minBytes: number): [Buffer, boolean] {
  if (data.length < minBytes) return [data, false];
  const z = gzipSync(data, { level: 5 });
  return z.length < data.length ? [z, true] : [data, false];
}

// ---- validation
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
export function validateTools(tools: any): string | null {
  if (tools === undefined || tools === null) return null;
  if (!Array.isArray(tools) || tools.length > 128) return "tools must be a list of at most 128 entries";
  for (const t of tools) {
    const fn = t && typeof t === "object" && (t.type ?? "function") === "function" ? t.function : null;
    if (!fn || typeof fn !== "object" || !TOOL_NAME.test(String(fn.name ?? ""))) return "invalid tool definition";
    if (JSON.stringify(t).length > 32768) return "tool definition too large";
  }
  return null;
}
export function validateMessages(msgs: any): string | null {
  if (!Array.isArray(msgs) || !msgs.length || msgs.length > 4096) return "messages must be a non-empty list";
  for (const m of msgs) {
    if (!m || typeof m !== "object" || !["system", "user", "assistant", "tool"].includes(m.role)) return "invalid message role";
    if (m.content !== undefined && m.content !== null && typeof m.content !== "string") return "message content must be a string";
  }
  return null;
}
// SECURITY: drop model-emitted calls to functions the client did not declare.
export function filterToolCalls(calls: any, tools?: Json[] | null): Json[] {
  const allowed = new Set((tools ?? []).map((t) => t.function.name));
  return (Array.isArray(calls) ? calls : []).filter((c) => c && allowed.has(c.function?.name));
}
export function modelVramGb(model: string, overrides: Record<string, number>): number {
  if (model in overrides) return overrides[model];
  if (model.endsWith("-cloud") || model.includes(":cloud")) return 0;
  const m = /(\d+(?:\.\d+)?)b/.exec(model.toLowerCase());
  return m ? Math.round((parseFloat(m[1]) * 0.6 + 1) * 10) / 10 : 4;
}

export function signRequest(key: Buffer, body: Buffer | string, ts?: number, nonce?: string): Record<string, string> {
  const t = String(ts ?? Math.floor(Date.now() / 1000)); const n = nonce ?? randomBytes(16).toString("hex");
  const mac = createHmac("sha256", key).update(`${t}.${n}.${sha256Hex(Buffer.from(body))}`).digest("hex");
  return { "X-P2P-Gateway": "p2p-gateway", "X-P2P-Timestamp": t, "X-P2P-Nonce": n, "X-P2P-Signature": mac };
}

// ---- registry
/** trust: set by the gateway (static node = private, enrolled = GATEWAY_NODE_TRUST, or an admin), never by the node. */
export interface Node {
  id: string; name: string; kind: string; vramGb: number; ramGb: number; cpuCores: number; endpoint: string;
  models: string[]; acceptsGzip: boolean; tokenHash: string; cluster: string; lastSeen: number; inflight: number;
  failures: number; isStatic: boolean; trust: Trust;
  /** modelKey(name) -> sha256 hex of the content the node holds. Only the gateway fills it, from the local Ollama's
   * /api/tags (Gateway.refreshLocal); HTTP-registered nodes report names only, so theirs stays empty. */
  digests: Map<string, string>;
}
export function canServe(n: Node, model: string, needGb: number): boolean {
  if (n.models.length && !n.models.includes(model) && !n.models.includes(model + ":latest")) return false;
  return (n.kind === "cpu" ? n.ramGb * 0.8 : n.vramGb) >= needGb;
}

export class Registry {
  nodes = new Map<string, Node>();
  /** The operator's model allow-list (GATEWAY_MODEL_CATALOG_FILE); undefined = the catalog rules are off. */
  modelCatalog?: ModelCatalog;
  constructor(public clusters: [string, number][], private timeout: number, public clock: Clock = monoClock) {}
  /** Why n may not serve model under the model catalog ("" = it may; always "" without a catalog).
   * SECURITY: the digest is the model's identity (CWE-494, CWE-345, ADR-005). A node is used for a catalog model only
   * when it proves exactly the pinned digest, so a node serving other weights under the same tag gets no work.
   * Distributed workers get no signed execution plan in this gateway, so they cannot prove a digest either. */
  catalogReason(n: Node, model: string): string {
    const cat = this.modelCatalog;
    if (!cat) return "";
    const m = cat.lookup(model);
    if (!m) return "model not in the gateway catalog";
    const d = n.digests.get(modelKey(model)) ?? "";
    if (!d) return "node does not report the model's digest";
    if (d !== m.digest) return "node's model digest differs from the catalog";
    return "";
  }
  get tierNames(): string[] { return this.clusters.map((c) => c[0]); }
  assign(n: { kind: string; vramGb: number }): string {
    if (n.kind === "distributed") return "distributed";
    if (n.kind === "cpu") return this.clusters[0][0];
    let best = this.clusters[0][0];
    for (const [name, mn] of this.clusters) if (n.vramGb >= mn) best = name;
    return best;
  }
  /** trust comes from the caller (gateway config or the static-node rule), never from the node's request body. A
   * re-registration under the same name starts again at that level, so an admin promotion never outlives the record. */
  register(name: string, kind: string, vram: number, ram: number, cores: number, endpoint: string, models: string[],
    gz: boolean, isStatic = false, trust: Trust = "trusted"): [Node, string] {
    const token = randomBytes(32).toString("hex");
    const n: Node = { id: randomBytes(8).toString("hex"), name, kind, vramGb: vram, ramGb: ram, cpuCores: cores, endpoint, models,
      acceptsGzip: gz, tokenHash: sha256Hex(token), cluster: "", lastSeen: this.clock(), inflight: 0, failures: 0, isStatic, trust,
      digests: new Map() };
    n.cluster = this.assign(n);
    for (const [id, o] of this.nodes) if (o.name === name) this.nodes.delete(id);
    this.nodes.set(n.id, n);
    return [n, token];
  }
  byToken(token: string): Node | undefined {
    const h = sha256Hex(token);
    for (const n of this.nodes.values()) if (safeEqual(n.tokenHash, h)) return n;
    return undefined;
  }
  heartbeat(n: Node, models?: string[]): void { n.lastSeen = this.clock(); n.failures = 0; if (models) n.models = models; }
  online(n: Node): boolean { return n.isStatic || this.clock() - n.lastSeen <= this.timeout; }
  rebalance(): Json[] {
    const moved: Json[] = [];
    for (const n of [...this.nodes.values()]) {
      const c = this.assign(n);
      if (c !== n.cluster) { moved.push({ node: n.name, from: n.cluster, to: c }); n.cluster = c; }
      if (!n.isStatic && this.clock() - n.lastSeen > this.timeout * 10) this.nodes.delete(n.id);
    }
    return moved;
  }
  /** Online normal-cluster nodes that can serve the model at or above minTrust, by (tier, inflight).
   * SECURITY: minTrust is required so no caller can forget the trust filter (fail closed, NIST AC-4). */
  candidates(model: string, needGb: number, minTrust: Trust, cluster?: string): Node[] {
    const order = new Map(this.tierNames.map((n, i) => [n, i]));
    return [...this.nodes.values()]
      .filter((n) => this.online(n) && n.failures < 3 && n.cluster !== "distributed" && (!cluster || n.cluster === cluster) &&
        meetsTrust(n.trust, minTrust) && canServe(n, model, needGb) && !this.catalogReason(n, model)) // SECURITY: digest pin
      .sort((a, b) => (order.get(a.cluster) ?? 99) - (order.get(b.cluster) ?? 99) || a.inflight - b.inflight);
  }
  /** Online distributed-cluster nodes for the model at or above minTrust (same rule as candidates). */
  distributed(model: string, minTrust: Trust): Node[] {
    return [...this.nodes.values()]
      .filter((n) => this.online(n) && n.cluster === "distributed" && n.failures < 3 && meetsTrust(n.trust, minTrust) &&
        (!n.models.length || n.models.includes(model)) && !this.catalogReason(n, model)) // SECURITY: digest pin
      .sort((a, b) => a.inflight - b.inflight);
  }
  tiersStatus(): Json[] {
    return this.clusters.map(([name, mn], i) => {
      const ns = [...this.nodes.values()].filter((n) => n.cluster === name);
      return { name, tier: i, min_vram_gb: mn, apex: i === this.clusters.length - 1, nodes_total: ns.length,
        nodes_online: ns.filter((n) => this.online(n)).length, total_vram_gb: ns.reduce((a, n) => a + n.vramGb, 0) };
    });
  }
  distributedStatus(): Json {
    const ns = [...this.nodes.values()].filter((n) => n.cluster === "distributed");
    return { name: "distributed", nodes_total: ns.length, nodes_online: ns.filter((n) => this.online(n)).length,
      total_vram_gb: ns.reduce((a, n) => a + n.vramGb, 0) };
  }
}
