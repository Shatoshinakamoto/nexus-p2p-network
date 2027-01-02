// api_routes.ts -- model catalog, completions, embeddings, show, ps and pull routes (parity with the Go gateway's
// api_*.go and the Python gateway's api_routes.py).
//
// Purpose: stock OpenAI and Ollama clients (agents, RAG pipelines, the Ollama CLI) need more than chat. This module adds
//   GET  /v1/models, GET /v1/models/{id}, GET /api/tags, GET /api/ps   live catalog filtered by the key's allow-list
//   POST /api/show                                                    model metadata
//   POST /v1/completions                                              legacy OpenAI text completion
//   POST /v1/embeddings, POST /api/embed, POST /api/embeddings        embeddings via signed /api/embed node calls
//   POST /api/pull (admin)                                            pull into the gateway's own Ollama, digest checked
// Wire formats are those of the Go gateway (docs/features/gateway-api-routes.md). This gateway has no attached
// NODE-SPEC nodes, so /api/pull targets only the local Ollama ("peer_ids" answers 404).
//
// Inputs / trust boundaries: client bodies (untrusted, capped by GATEWAY_MAX_BODY_BYTES, validated here); node
// answers (untrusted contributor data, read through a size limit and validated); the local Ollama (operator trusted,
// bounded).
//
// Security controls:
//   - OWASP API5 / CWE-639: one entitlement check (core.mayUse) for listing and use; a refused model answers 404 like
//     an unknown one, so allow-lists cannot be probed (CWE-204).
//   - Trust levels (docs/features/gateway-trust-levels.md, NIST AC-4, SC-24): the catalog lists only models that
//     nodes at or above the key's min_trust serve; embeddings go only to nodes at or above the required level
//     (Gateway.requiredTrust, the same rule as chat), with no fallback to a lower level.
//   - OWASP API4 / CWE-770 / NIST SC-5: rate limit, quota and concurrency limits as for chat; <= 256 embedding inputs.
//   - CWE-400 / CWE-20: bounded reads of node and Ollama answers; vectors checked (count, equal length, finite).
//   - CWE-345 / CWE-522: node calls HMAC-signed; client credentials never forwarded; redirects not followed (CWE-918).
//   - CWE-200: /api/show never returns modelfile or license (paths on the gateway host); no endpoints or node ids.
//   - CWE-494 / NIST SI-7: a pulled model whose digest does not match, or cannot be read back, is kept out of routing
//     and deleted again (fail closed).
//   - NIST AC-6, AU-2: /api/pull is admin only, one at a time, and logged with the admin key id (never the key).
//   - CWE-494 / CWE-345: under GATEWAY_MODEL_CATALOG_FILE (model_catalog.ts) the lists show a model only where
//     routing would use it (listed, and the node proves the pinned digest); embeddings refuse unlisted models;
//     /api/pull pulls only catalog models and always checks the pinned digest (a different "digest" is 400).
//
// Dependencies: Node.js built-ins only (fetch, crypto).
import { createHash } from "node:crypto";
import type http from "node:http";
import type { Config } from "./config.js";
import {
  ApiKey, Json, KeyStore, MODEL_NAME_RE, Node, Registry, Trust, canServe, estimateTokens, gzipBody, mayUse, meetsTrust,
  modelBase, modelVramGb, signRequest, validateMessages,
} from "./core.js";
import { boundCount, embedTokenLimit } from "./node_counts.js";
import type { NodeRule } from "./node_dial.js";
import { checkOptions } from "./options.js";
import { ApiError, Canon, Ctx } from "./server.js";

export const MAX_EMBED_INPUTS = 256;
const MAX_EMBED_DIMS = 65536;
const MAX_EMBED_REPLY = 64 << 20;
const MAX_SHOW_BYTES = 4 << 20;
const SHOW_TIMEOUT_MS = 10_000;
export let pullTimeoutMs = 30 * 60 * 1000;
const DIGEST_RE = /^(sha256:)?[0-9a-f]{64}$/;
/** Digest stored for a local model name whose pull could not be checked: every digest of it is rejected. */
export const ANY_DIGEST = "*";
// Fields /api/show passes through from the local Ollama; "modelfile" and "license" are left out (CWE-200).
const SHOW_FIELDS = ["parameters", "template", "details", "model_info", "capabilities", "modified_at"];

/** What the routes need from the Gateway (server.ts). */
export interface Host {
  cfg: Config; registry: Registry; keys: KeyStore; started: number; signingKey: Buffer; readonly nodeRule: NodeRule;
  globalInflight: number; keyInflight: Map<string, number>;
  /** Local Ollama model name -> digest that failed a pull's digest check; never routed (CWE-494). */
  rejectedLocal: Map<string, string>;
  pulling: boolean;
  auth(c: Ctx, admin?: boolean): ApiKey;
  enforce(k: ApiKey): void;
  body(c: Ctx): Promise<Json>;
  send(res: http.ServerResponse, status: number, body: unknown, headers?: Record<string, string>): void;
  refreshLocal(): Promise<void>;
  infer(c: Ctx, key: ApiKey, canon: Canon): Promise<void>;
  /** The key's min_trust, raised (never lowered) by X-P2P-Trust; 400 for an unknown header value. */
  requiredTrust(c: Ctx, key: ApiKey): Trust;
}

const bad = (msg: string) => new ApiError(400, msg, "invalid_request");
/** One answer for unknown, unserved and not-allowed models (CWE-204). */
export const modelNotFound = () => new ApiError(404, "model not found", "model_not_found");
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v);
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/** Read a response body, failing when it exceeds limit bytes (CWE-400). */
export async function readLimited(r: Response, limit: number): Promise<Buffer> {
  const parts: Buffer[] = []; let n = 0;
  if (!r.body) return Buffer.alloc(0);
  for await (const ch of r.body as any) {
    n += (ch as Uint8Array).length;
    if (n > limit) throw new Error("response too large");
    parts.push(Buffer.from(ch as Uint8Array));
  }
  return Buffer.concat(parts);
}

/**
 * Validate a /v1/completions body and return the canonical request (api "completions").
 * Accepted: model, prompt (string or list of one string), max_tokens (default 16, as in the OpenAI API; lowered to
 * GATEWAY_MAX_OUTPUT_TOKENS), temperature, top_p and seed (ranges as in options.checkOptions), stop (string or <= 4
 * strings), stream, stream_options.include_usage, user (ignored). Refused with 400: suffix, echo, logprobs, n/best_of
 * other than 1, several prompts, token-id prompts (CWE-20).
 */
export function parseCompletion(b: Json): Canon {
  const model = b.model;
  if (typeof model !== "string" || !model || model.length > 200) throw bad("model is required");
  let prompt = b.prompt;
  if (Array.isArray(prompt)) {
    if (prompt.length !== 1 || typeof prompt[0] !== "string") throw bad("prompt must be a string or a list of one string");
    prompt = prompt[0];
  }
  if (typeof prompt !== "string") throw bad("prompt is required");
  if (b.suffix) throw bad("suffix is not supported");
  if (b.echo === true) throw bad("echo is not supported");
  if (b.logprobs !== undefined && b.logprobs !== null) throw bad("logprobs is not supported");
  for (const f of ["n", "best_of"]) if (b[f] !== undefined && b[f] !== null && b[f] !== 1) throw bad(f + " must be 1");
  const msgs = [{ role: "user", content: prompt }];
  const e = validateMessages(msgs);
  if (e) throw bad(e);
  const options: Json = { num_predict: 16 };
  if (b.max_tokens !== undefined && b.max_tokens !== null) {
    if (!isInt(b.max_tokens) || b.max_tokens < 1 || b.max_tokens > 1e6) throw bad("max_tokens must be a positive integer");
    options.num_predict = b.max_tokens;
  }
  for (const f of ["temperature", "top_p", "seed"]) if (b[f] !== undefined && b[f] !== null) options[f] = b[f];
  const stop = b.stop;
  if (typeof stop === "string") { if (stop.length > 200) throw bad("invalid stop"); options.stop = [stop]; }
  else if (Array.isArray(stop)) {
    if (stop.length > 4 || !stop.every((x) => typeof x === "string" && x.length <= 200)) throw bad("invalid stop");
    options.stop = stop;
  } else if (stop !== undefined && stop !== null) throw bad("invalid stop");
  const oe = checkOptions(options); // SECURITY: the same type and range checks as every inference API (CWE-20)
  if (oe) throw bad(oe);
  return { model, messages: msgs, tools: null, stream: b.stream === true, options, api: "completions",
    includeUsage: !!(b.stream_options && typeof b.stream_options === "object" && b.stream_options.include_usage) };
}

export const finishReason = (r: Json): string => (r.done_reason === "length" ? "length" : "stop");

/** A text_completion object (usage only on the non-streamed answer and the final usage event). */
export function completionBody(model: string, id: string, created: number, text: string, fr: string | null, usage?: Json): Json {
  const d: Json = { id, object: "text_completion", created, model, choices: [{ text, index: 0, logprobs: null, finish_reason: fr }] };
  if (usage) d.usage = usage;
  return d;
}

interface EmbedReq { model: string; inputs: string[]; api: "openai" | "ollama" | "legacy"; base64: boolean; node: Json; }

/** Validate an embeddings body for /v1/embeddings, /api/embed or /api/embeddings (CWE-20). */
export function parseEmbed(b: Json, path: string): EmbedReq {
  const model = b.model;
  if (typeof model !== "string" || !MODEL_NAME_RE.test(model)) throw bad("model is required");
  const api = path === "/v1/embeddings" ? "openai" : path === "/api/embed" ? "ollama" : "legacy";
  const field = api === "legacy" ? "prompt" : "input";
  const v = b[field]; let inputs: string[];
  if (typeof v === "string") inputs = [v];
  else if (Array.isArray(v) && api !== "legacy") {
    if (v.length < 1 || v.length > MAX_EMBED_INPUTS) throw bad(`input must hold 1 to ${MAX_EMBED_INPUTS} strings`);
    if (!v.every((x) => typeof x === "string")) throw bad("input must be a string or a list of strings");
    inputs = [...v];
  } else throw bad(v === undefined || v === null ? field + " is required" : field + " must be a string" + (api === "legacy" ? "" : " or a list of strings"));
  if (inputs.some((x) => x === "")) throw bad(field + " must not be empty");
  const fmt = b.encoding_format ?? "float";
  if (api === "openai" && fmt !== "float" && fmt !== "base64") throw bad("encoding_format must be float or base64");
  const node: Json = {};
  if (b.dimensions !== undefined && b.dimensions !== null) {
    if (!isInt(b.dimensions) || b.dimensions < 1 || b.dimensions > MAX_EMBED_DIMS) throw bad("dimensions out of range");
    node.dimensions = b.dimensions;
  }
  if (api !== "openai") {
    if (b.truncate !== undefined && b.truncate !== null) {
      if (typeof b.truncate !== "boolean") throw bad("truncate must be a boolean");
      node.truncate = b.truncate;
    }
    const o = b.options;
    if (o && typeof o === "object" && isInt(o.num_ctx) && o.num_ctx >= 1 && o.num_ctx <= 1 << 20) node.options = { num_ctx: o.num_ctx }; // SECURITY: allow-listed option only
  }
  return { model, inputs, api, base64: api === "openai" && fmt === "base64", node };
}

/** Node vectors: want rows of equal, bounded length holding finite numbers (CWE-20). */
export function validVectors(v: unknown, want: number): v is number[][] {
  if (!Array.isArray(v) || v.length !== want || want === 0 || !Array.isArray(v[0])) return false;
  const dims = v[0].length;
  if (!(dims > 0 && dims <= MAX_EMBED_DIMS)) return false;
  return v.every((x) => Array.isArray(x) && x.length === dims && x.every(isNum));
}

export function float32B64(vec: number[]): string {
  const b = Buffer.alloc(vec.length * 4);
  vec.forEach((f, i) => b.writeFloatLE(f, i * 4));
  return b.toString("base64");
}

// ---------------------------------------------------------------- catalog
interface CatalogEntry { id: string; providers: number; clusters: string[]; digests: string[]; http: number; }

/**
 * Models that an online node with fewer than 3 failures and enough memory serves now, filtered by key. A node past
 * its heartbeat timeout drops out at once (stale-node expiry), as routing stops using it.
 * Security: only nodes at or above the key's min_trust count, so a key never sees a model that only lower-trust
 * nodes serve (gateway-trust-levels.md, NIST AC-4); then the key's model allow-list (mayUse, OWASP API5).
 */
export function catalog(g: Host, key: ApiKey): CatalogEntry[] {
  const agg = new Map<string, { providers: number; clusters: Set<string>; http: number }>();
  for (const n of g.registry.nodes.values()) {
    if (!g.registry.online(n) || n.failures >= 3) continue;
    if (!meetsTrust(n.trust, key.minTrust)) continue; // SECURITY: trust filter, same rule as routing
    for (const m of n.models) {
      if (n.cluster !== "distributed" && !canServe(n, m, modelVramGb(m, g.cfg.modelVramGb))) continue;
      if (g.registry.catalogReason(n, m)) continue; // SECURITY: under the model catalog, the routing digest rule (CWE-494)
      const a = agg.get(m) ?? { providers: 0, clusters: new Set<string>(), http: 0 };
      a.providers++; a.clusters.add(n.cluster); if (n.cluster !== "distributed") a.http++;
      agg.set(m, a);
    }
  }
  return [...agg.entries()].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))
    .filter(([m]) => mayUse(key, m))
    .map(([id, a]) => ({ id, providers: a.providers, clusters: [...a.clusters].sort(), digests: [], http: a.http }));
}

function catalogEntry(g: Host, key: ApiKey, model: string): CatalogEntry | undefined {
  return catalog(g, key).find((c) => c.id === model || modelBase(c.id) === modelBase(model));
}

const openaiModel = (g: Host, c: CatalogEntry): Json => ({ id: c.id, object: "model", created: Math.floor(g.started / 1000), owned_by: "p2p-network",
  p2p: { providers: c.providers, clusters: c.clusters, digests: c.digests, embeddings: c.http > 0 } });
const ollamaModel = (c: CatalogEntry): Json => ({ name: c.id, model: c.id, size: 0, details: {}, p2p: { providers: c.providers, digests: c.digests } });

/** JSON with an ETag; 304 when If-None-Match matches. Per-key content: private, revalidate. */
function cacheable(g: Host, c: Ctx, body: unknown): void {
  const data = JSON.stringify(body);
  const tag = '"' + createHash("sha256").update(data).digest("hex").slice(0, 24) + '"';
  const h = { ETag: tag, "Cache-Control": "private, no-cache", Vary: "Authorization, x-api-key" };
  for (let t of String(c.req.headers["if-none-match"] ?? "").split(",")) {
    t = t.trim(); if (t.startsWith("W/")) t = t.slice(2);
    if (t === tag || t === "*") { c.res.writeHead(304, { ...h, "X-Content-Type-Options": "nosniff" }); c.res.end(); return; }
  }
  g.send(c.res, 200, data, h);
}

function staticEndpoint(g: Host, model?: string): string {
  for (const n of g.registry.nodes.values()) if (n.isStatic && (model === undefined || n.models.includes(model))) return n.endpoint;
  return "";
}

/**
 * Dispatch the routes of this module. Returns false for any other request (server.ts route() handles it).
 * Preconditions: the pre-auth IP limit and lockout already ran (Gateway.handle).
 */
export async function routeApi(g: Host, c: Ctx): Promise<boolean> {
  const m = c.req.method ?? "GET"; const p = c.url.pathname;
  if (m === "GET" && p === "/v1/models") {
    const k = g.auth(c);
    // SECURITY: deny by default (NIST AC-3): no peer capability records here, so for a requirements filter
    // (GET /v1/models?requirements=..., Go gateway) no peer qualifies and the list is empty, never unfiltered.
    const data = c.url.searchParams.has("requirements") ? [] : catalog(g, k).map((x) => openaiModel(g, x));
    cacheable(g, c, { object: "list", data }); return true;
  }
  if (m === "GET" && p.startsWith("/v1/models/")) {
    const k = g.auth(c); let id = "";
    try { id = decodeURIComponent(p.slice("/v1/models/".length)); } catch { /* invalid escape: not found */ }
    const e = MODEL_NAME_RE.test(id) ? catalogEntry(g, k, id) : undefined;
    if (!e) throw modelNotFound();
    cacheable(g, c, openaiModel(g, e)); return true;
  }
  if (m === "GET" && p === "/api/tags") { const k = g.auth(c); cacheable(g, c, { models: catalog(g, k).map(ollamaModel) }); return true; }
  if (m === "GET" && p === "/api/ps") { const k = g.auth(c); g.send(c.res, 200, { models: catalog(g, k).map((x) => ({ ...ollamaModel(x), size_vram: 0 })) }); return true; }
  if (m === "POST" && p === "/api/show") { await show(g, c); return true; }
  if (m === "POST" && p === "/v1/completions") {
    const key = g.auth(c); g.enforce(key); const b = await g.body(c);
    await g.infer(c, key, parseCompletion(b)); return true;
  }
  if (m === "POST" && (p === "/v1/embeddings" || p === "/api/embed" || p === "/api/embeddings")) { await embeddings(g, c); return true; }
  if (m === "POST" && p === "/api/pull") { await pull(g, c); return true; }
  return false;
}

async function show(g: Host, c: Ctx): Promise<void> {
  const key = g.auth(c); const b = await g.body(c);
  const model = b.model || b.name;
  if (typeof model !== "string" || !MODEL_NAME_RE.test(model)) throw bad("model is required");
  const e = catalogEntry(g, key, model);
  if (!e) throw modelNotFound();
  const out: Json = { details: {}, model_info: {}, capabilities: ["completion"] };
  const ep = staticEndpoint(g, e.id);
  if (ep) {
    try {
      const r = await fetch(ep + "/api/show", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ model: e.id }),
        redirect: "manual", signal: AbortSignal.timeout(SHOW_TIMEOUT_MS) });
      if (r.status === 200) {
        const meta = JSON.parse((await readLimited(r, MAX_SHOW_BYTES)).toString("utf8"));
        if (meta && typeof meta === "object") for (const f of SHOW_FIELDS) if (f in meta) out[f] = meta[f];
      } else await r.arrayBuffer().catch(() => undefined);
    } catch { /* best effort: fall back to the catalog answer */ }
  }
  out.p2p = { providers: e.providers, clusters: e.clusters, digests: e.digests };
  g.send(c.res, 200, out);
}

// ---------------------------------------------------------------- embeddings
async function embeddings(g: Host, c: Ctx): Promise<void> {
  const key = g.auth(c); g.enforce(key); const b = await g.body(c);
  const q = parseEmbed(b, c.url.pathname);
  if (!mayUse(key, q.model)) throw modelNotFound();
  // SECURITY: an unlisted model is not served under the model catalog (CWE-494); candidates() below also keeps only
  // nodes that prove the pinned digest.
  if (g.registry.modelCatalog && !g.registry.modelCatalog.lookup(q.model)) throw modelNotFound();
  if (g.globalInflight >= g.cfg.maxConcurrentGlobal) throw new ApiError(503, "gateway busy", "overloaded", 1);
  if (key.role !== "admin" && (g.keyInflight.get(key.id) ?? 0) >= g.cfg.maxConcurrentPerKey) throw new ApiError(429, "too many concurrent requests", "concurrency_limit", 1);
  // SECURITY: embedding inputs are prompts too, so they go only to nodes at or above the required level (the same
  // rule as chat, NIST AC-4, SC-24). No fallback: the unfiltered list only picks the error code (CWE-636).
  const trust = g.requiredTrust(c, key);
  const need = modelVramGb(q.model, g.cfg.modelVramGb);
  const cands = g.registry.candidates(q.model, need, trust);
  if (!cands.length) {
    if (trust !== "public" && g.registry.candidates(q.model, need, "public").length) {
      throw new ApiError(503, "no node at the required trust level is available", "no_eligible_node", 2);
    }
    throw new ApiError(503, "no capacity for this model", "no_capacity", 2);
  }
  g.globalInflight++; g.keyInflight.set(key.id, (g.keyInflight.get(key.id) ?? 0) + 1);
  let pt = 0; let vecs: number[][];
  try {
    [vecs, pt] = await callEmbed(g, cands, { model: q.model, input: q.inputs, ...q.node }, q.inputs.length);
    if (pt <= 0) pt = q.inputs.reduce((a, s) => a + estimateTokens(s), 0);
  } finally {
    g.globalInflight--; g.keyInflight.set(key.id, (g.keyInflight.get(key.id) ?? 1) - 1);
    g.keys.record(key.id, pt, 0);
  }
  if (q.api === "legacy") return g.send(c.res, 200, { embedding: vecs[0] });
  if (q.api === "ollama") return g.send(c.res, 200, { model: q.model, embeddings: vecs, prompt_eval_count: pt });
  g.send(c.res, 200, { object: "list", model: q.model, usage: { prompt_tokens: pt, total_tokens: pt },
    data: vecs.map((v, i) => ({ object: "embedding", index: i, embedding: q.base64 ? float32B64(v) : v })) });
}

/** Signed /api/embed on each node in turn; 404/405/501 = no embeddings there (skipped, not a failure). Returns the
 * vectors and the node's own prompt token count, limited to what the inputs can hold (0 = none; the caller estimates). */
async function callEmbed(g: Host, nodes: Node[], body: Json, want: number): Promise<[number[][], number]> {
  const raw = Buffer.from(JSON.stringify(body)); let last = "no capacity";
  for (const n of nodes) {
    const [data, gz] = n.acceptsGzip ? gzipBody(raw, g.cfg.compressMinBytes) : [raw, false];
    // SECURITY: signed like chat calls; the client's Authorization is never forwarded (CWE-345, CWE-522)
    const h: Record<string, string> = { "Content-Type": "application/json", ...signRequest(g.signingKey, raw) };
    if (gz) h["Content-Encoding"] = "gzip";
    n.inflight++;
    try {
      const signal = AbortSignal.timeout(g.cfg.nodeTimeoutSec * 1000);
      // SECURITY: only the operator's own backend is called without the address rule (node_dial.ts, CWE-918).
      const r = n.isStatic ? await fetch(n.endpoint + "/api/embed", { method: "POST", body: new Uint8Array(data), headers: h, redirect: "manual", signal })
        : await g.nodeRule.call(n.endpoint, "/api/embed", data, h, signal);
      if (r.status === 404 || r.status === 405 || r.status === 501) { await r.arrayBuffer().catch(() => undefined); last = "node does not offer embeddings"; continue; }
      if (r.status >= 500) { await r.arrayBuffer().catch(() => undefined); n.failures++; last = `node error ${r.status}`; continue; }
      if (r.status !== 200) { await r.arrayBuffer().catch(() => undefined); throw new ApiError(502, `upstream rejected request (${r.status})`, "upstream_error"); }
      const out = JSON.parse((await readLimited(r, MAX_EMBED_REPLY)).toString("utf8"));
      const vecs = out && typeof out === "object" ? out.embeddings : undefined;
      if (!validVectors(vecs, want)) { n.failures++; last = "node returned invalid response"; continue; } // SECURITY: untrusted node output validated (CWE-20)
      // SECURITY: the count is the node's claim and is charged to the caller's key (node_counts.ts, CWE-1284).
      return [vecs, boundCount(out.prompt_eval_count, embedTokenLimit(body.input))];
    } catch (e) {
      if (e instanceof ApiError) throw e;
      g.nodeRule.note(n.name, e);
      n.failures++; last = "node unreachable";
    } finally { n.inflight--; }
  }
  throw new ApiError(502, last, "upstream_error");
}

// ---------------------------------------------------------------- pull
async function pull(g: Host, c: Ctx): Promise<void> {
  const key = g.auth(c, true); const b = await g.body(c);
  const model = b.model || b.name;
  if (typeof model !== "string" || !MODEL_NAME_RE.test(model)) throw bad("model is required");
  let digest = b.digest || "";
  if (digest && (typeof digest !== "string" || !DIGEST_RE.test(digest))) throw bad("digest must be sha256 hex");
  if (digest.startsWith("sha256:")) digest = digest.slice(7);
  // SECURITY: under the model catalog only allow-listed models can be pulled, and always with the pinned digest, which
  // is then checked after the pull (CWE-494, CWE-345). A listed name also has an allow-listed registry host (CWE-829),
  // checked when the catalog was loaded.
  const cat = g.registry.modelCatalog;
  if (cat) {
    const entry = cat.lookup(model);
    if (!entry) throw new ApiError(404, "model is not in the gateway catalog", "model_not_found");
    if (digest && digest !== entry.digest) throw bad("digest differs from the gateway catalog");
    digest = entry.digest;
  }
  if (Array.isArray(b.peer_ids) ? b.peer_ids.length : b.peer_ids) throw new ApiError(404, "node attachment is off", "not_found"); // no attached nodes here
  if (b.local !== true) throw bad("no target: give local=true");
  if (g.pulling) throw new ApiError(409, "a pull is already running", "conflict", 30); // SECURITY: one pull at a time (CWE-770)
  g.pulling = true;
  let ok = false, code = "";
  try {
    console.log(`pull: admin key ${key.id} requested model ${model}, local=true`);
    [ok, code] = await pullLocal(g, model, digest);
    console.log(`pull: model ${model} on local ok=${ok} error=${code}`);
  } finally { g.pulling = false; }
  const res: Json = { target: "local", ok }; if (code) res.error = code;
  g.send(c.res, ok ? 200 : 502, { status: ok ? "success" : "failed", model, digest: digest || null, results: [res] });
}

async function pullLocal(g: Host, model: string, digest: string): Promise<[boolean, string]> {
  const ep = staticEndpoint(g);
  if (!ep) return [false, "no_local_ollama"];
  const call = (method: string, p: string, body?: Json) => fetch(ep + p, { method, headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined, redirect: "manual", signal: AbortSignal.timeout(pullTimeoutMs) });
  try {
    const r = await call("POST", "/api/pull", { model, stream: false });
    const st = r.status === 200 ? JSON.parse((await readLimited(r, 1 << 20)).toString("utf8")) : (await r.arrayBuffer(), {});
    if (!st || st.status !== "success") return [false, "pull_failed"];
    if (digest) {
      // The local Ollama's tags; null when they cannot be read (an error, an oversized or malformed answer).
      let list: Json[] | null = null;
      try {
        const t = await call("GET", "/api/tags");
        if (t.status === 200) {
          const tags = JSON.parse((await readLimited(t, 4 << 20)).toString("utf8"));
          if (Array.isArray(tags?.models)) list = tags.models;
        } else await t.arrayBuffer().catch(() => undefined);
      } catch { list = null; }
      const same = (x: Json) => x && typeof x === "object" && modelBase(String(x.name ?? "")) === modelBase(model);
      if (list === null || !list.some((x) => same(x) && String(x.digest ?? "").replace(/^sha256:/, "") === digest)) {
        // SECURITY: content that does not match the requested digest, or whose digest cannot be read back, is kept
        // out of routing and removed again (CWE-494, fail closed). The rejection is recorded first, so it stays out
        // of service if the delete fails.
        if (list === null) g.rejectedLocal.set(modelBase(model), ANY_DIGEST);
        for (const x of list ?? []) if (same(x)) g.rejectedLocal.set(String(x.name), String(x.digest ?? "").replace(/^sha256:/, ""));
        let removed = false;
        try { const d = await call("DELETE", "/api/delete", { model }); removed = d.status === 200; await d.arrayBuffer().catch(() => undefined); } catch { /* reported below */ }
        await g.refreshLocal(); // routing drops the rejected model at once
        const code = list === null ? "digest_unverified" : removed ? "digest_mismatch" : "digest_mismatch_not_removed";
        if (list === null || !removed) {
          console.warn(`pull: SECURITY: model ${model} could not be verified or deleted from the local Ollama (${code}); it is not routed, check and remove it by hand`);
        }
        return [false, code];
      }
    }
  } catch { return [false, "unreachable"]; }
  // the admin pulled this name again and it passed (or no digest was asked): route it again
  for (const name of [...g.rejectedLocal.keys()]) if (modelBase(name) === modelBase(model)) g.rejectedLocal.delete(name);
  await g.refreshLocal(); // the catalog shows the new model at once
  return [true, ""];
}

/**
 * Whether the local Ollama's model name currently has a digest rejected by a pull (a new digest is routed). A name
 * whose pull could not be checked is rejected with every digest until a later pull of it passes.
 */
export function isRejectedLocal(g: Pick<Host, "rejectedLocal">, name: string, digest: string): boolean {
  const d = g.rejectedLocal.get(name);
  if (d !== undefined && (d === ANY_DIGEST || d === digest.replace(/^sha256:/, ""))) return true;
  return g.rejectedLocal.get(modelBase(name)) === ANY_DIGEST;
}

/** Test hook: shorten the pull timeout. */
export function setPullTimeoutMs(ms: number): void { pullTimeoutMs = ms; }
