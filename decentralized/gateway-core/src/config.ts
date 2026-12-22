// Configuration (SPEC.md section 1). SECURITY: fail closed on weak/missing secrets (CWE-798).
import { readFileSync, statSync } from "node:fs";
import { Trust, parseTrust, safeEqual } from "./core.js";
import { parseAdminAllow } from "./admin_observe.js";
import { CatalogError, ModelCatalog, loadModelCatalog } from "./model_catalog.js";
import { NodeRule } from "./node_dial.js";

export class ConfigError extends Error {}

const SECRET_FILE_VARS = ["ADMIN_KEY", "ENROLL_TOKEN", "SIGNING_KEY", "METRICS_TOKEN"];
export const MAX_SECRET_FILE_BYTES = 4096;

/**
 * Returns a copy of env where GATEWAY_<NAME>_FILE supplies GATEWAY_<NAME> for the secret settings.
 * Security: secrets in files (Compose/Kubernetes secrets) stay out of `docker inspect` and
 * /proc/<pid>/environ (CWE-526, ASVS V2.10.4). Both forms set is an error; the file must be a regular,
 * non-empty file of at most 4 KiB (CWE-400); errors never include the content (CWE-209).
 */
export function withSecretFiles(env: Record<string, string | undefined>): Record<string, string | undefined> {
  const out = { ...env };
  for (const n of SECRET_FILE_VARS) {
    const path = (env[`GATEWAY_${n}_FILE`] ?? "").trim();
    if (!path) continue;
    if (env[`GATEWAY_${n}`]) throw new ConfigError(`set only one of GATEWAY_${n} and GATEWAY_${n}_FILE`);
    let v: string;
    try {
      const st = statSync(path);
      if (!st.isFile() || st.size > MAX_SECRET_FILE_BYTES) throw new Error("x");
      v = readFileSync(path, "utf8");
    } catch {
      throw new ConfigError(`GATEWAY_${n}_FILE must name a readable regular file of at most ${MAX_SECRET_FILE_BYTES} bytes`);
    }
    v = v.replace(/\r?\n$/, "");
    if (!v) throw new ConfigError(`GATEWAY_${n}_FILE is empty`);
    out[`GATEWAY_${n}`] = v;
  }
  return out;
}

export interface Config {
  listen: string; adminKey: string; enrollToken: string; ollamaUrl: string; localVramGb: number;
  clusters: [string, number][]; distributedModels: string[]; routingMode: "climb" | "tiered"; signingKey: string;
  maxBodyBytes: number; ipRateRps: number; ipRateBurst: number; keyRateRps: number; keyRateBurst: number;
  maxConcurrentPerKey: number; maxConcurrentGlobal: number; authFailLimit: number; defaultMonthlyTokens: number;
  heartbeatTimeoutSec: number; rebalanceIntervalSec: number; nodeTimeoutSec: number; compressMinBytes: number;
  contextBudgetTokens: number; allowPrivateNodes: boolean; modelVramGb: Record<string, number>; stateFile: string;
  /** GATEWAY_NODE_PRIVATE_HOSTS (comma-separated host:port, default empty): the nodes that may sit on a private address
   * while GATEWAY_ALLOW_PRIVATE_NODES is off (node_dial.ts). Never a cloud metadata address. */
  nodePrivateHosts: string[];
  /** GATEWAY_ADMIN_ALLOW_CIDRS: only these client addresses may use admin API paths (admin_observe.ts). */
  adminAllowCidrs: string[];
  /** GATEWAY_ADMIN_HISTORY_FILE keeps the admin usage history and audit trail across restarts; _DAYS is the audit retention. */
  adminHistoryFile: string; adminHistoryDays: number;
  tlsCert: string; tlsKey: string; allowInsecureHttp: boolean;
  /** Bearer token for GET /metrics (secret, from a secrets manager). Empty: the endpoint does not exist (404). */
  metricsToken: string;
  /** GATEWAY_NODE_TRUST: level of every node that enrolls with the shared token (trusted or public, never private). */
  nodeTrust: Trust;
  /** GATEWAY_DEFAULT_MIN_TRUST: the lowest node level a key may use when its admin did not set min_trust. */
  defaultMinTrust: Trust;
  /** Default and cap for the tokens one request may generate (options.ts capOutput; CWE-770). */
  maxOutputTokens: number;
  /** GATEWAY_MODEL_CATALOG_FILE: the operator's model allow-list with pinned digests (model_catalog.ts). Empty: off. */
  modelCatalogFile: string;
  /** GATEWAY_MODEL_AUTO_PROVISION: Go gateway only (needs attached nodes); validateConfig refuses true here. */
  modelAutoProvision: boolean;
  /** GATEWAY_LOG_FORMAT: "text" (default) or "json" (one JSON object per log line). */
  logFormat: "text" | "json";
  /** GATEWAY_ACCESS_LOG: one line per request; turning it off needs an explicit false (NIST AU-12). */
  accessLog: boolean;
  /** The loaded catalog (configFromEnv loads it, so a bad file is a configuration error at start-up); not an env var. */
  modelCatalog?: ModelCatalog;
}

export function parseClusters(spec: string, apex?: number): [string, number][] {
  const out: [string, number][] = [];
  for (const raw of spec.split(",")) {
    const part = raw.trim();
    if (!part) continue;
    const [name, v = "0"] = part.split(":");
    if (!/^[A-Za-z0-9_-]+$/.test(name.trim())) throw new ConfigError(`invalid cluster name ${name}`);
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0) throw new ConfigError(`invalid cluster vram in ${part}`);
    out.push([name.trim(), n]);
  }
  if (!out.length) throw new ConfigError("at least one cluster is required");
  if (apex !== undefined) out[out.length - 1][1] = apex;
  for (let i = 1; i < out.length; i++) if (out[i][1] <= out[i - 1][1]) throw new ConfigError("cluster min_vram_gb must be strictly ascending");
  if (new Set(out.map((c) => c[0])).size !== out.length || out.some((c) => c[0] === "distributed")) throw new ConfigError("cluster names must be unique and not 'distributed'");
  return out;
}

export function defaultConfig(): Config {
  return {
    listen: "127.0.0.1:8080", adminKey: "", enrollToken: "", ollamaUrl: "", localVramGb: 24,
    clusters: [["edge", 0], ["mid", 16], ["apex", 64]], distributedModels: [], routingMode: "climb", signingKey: "",
    maxBodyBytes: 4194304, ipRateRps: 20, ipRateBurst: 40, keyRateRps: 5, keyRateBurst: 10, maxConcurrentPerKey: 4,
    maxConcurrentGlobal: 256, authFailLimit: 10, defaultMonthlyTokens: 1000000, heartbeatTimeoutSec: 30,
    rebalanceIntervalSec: 15, nodeTimeoutSec: 300, compressMinBytes: 1024, contextBudgetTokens: 32768,
    allowPrivateNodes: true, nodePrivateHosts: [], modelVramGb: {}, stateFile: "", adminAllowCidrs: [], adminHistoryFile: "", adminHistoryDays: 30, tlsCert: "", tlsKey: "", allowInsecureHttp: false, metricsToken: "",
    nodeTrust: "trusted", defaultMinTrust: "trusted",
    maxOutputTokens: 4096, modelCatalogFile: "", modelAutoProvision: false, logFormat: "text", accessLog: true,
  };
}

export function configFromEnv(envIn: Record<string, string | undefined> = process.env): Config {
  const env = withSecretFiles(envIn);
  const g = (k: string, d = ""): string => env["GATEWAY_" + k] ?? d;
  const num = (k: string, d: number): number => {
    const v = Number(g(k, String(d)));
    if (!Number.isFinite(v)) throw new ConfigError(`GATEWAY_${k} must be a number`);
    return v;
  };
  const apex = g("APEX_MIN_VRAM_GB");
  let mv: Record<string, number> = {};
  try { mv = JSON.parse(g("MODEL_VRAM_GB") || "{}"); } catch { throw new ConfigError("GATEWAY_MODEL_VRAM_GB must be JSON"); }
  const c: Config = {
    listen: g("LISTEN", "127.0.0.1:8080"), adminKey: g("ADMIN_KEY"), enrollToken: g("ENROLL_TOKEN"),
    ollamaUrl: g("OLLAMA_URL").replace(/\/+$/, ""), localVramGb: num("LOCAL_VRAM_GB", 24),
    clusters: parseClusters(g("CLUSTERS", "edge:0,mid:16,apex:64"), apex ? Number(apex) : undefined),
    distributedModels: g("DISTRIBUTED_MODELS").split(",").map((s) => s.trim()).filter(Boolean),
    routingMode: g("ROUTING_MODE", "climb") as Config["routingMode"], signingKey: g("SIGNING_KEY"),
    maxBodyBytes: num("MAX_BODY_BYTES", 4194304), ipRateRps: num("IP_RATE_RPS", 20), ipRateBurst: num("IP_RATE_BURST", 40),
    keyRateRps: num("KEY_RATE_RPS", 5), keyRateBurst: num("KEY_RATE_BURST", 10),
    maxConcurrentPerKey: num("MAX_CONCURRENT_PER_KEY", 4), maxConcurrentGlobal: num("MAX_CONCURRENT_GLOBAL", 256),
    authFailLimit: num("AUTH_FAIL_LIMIT", 10), defaultMonthlyTokens: num("DEFAULT_MONTHLY_TOKENS", 1000000),
    heartbeatTimeoutSec: num("HEARTBEAT_TIMEOUT_SEC", 30), rebalanceIntervalSec: num("REBALANCE_INTERVAL_SEC", 15),
    nodeTimeoutSec: num("NODE_TIMEOUT_SEC", 300), compressMinBytes: num("COMPRESS_MIN_BYTES", 1024),
    contextBudgetTokens: num("CONTEXT_BUDGET_TOKENS", 32768),
    allowPrivateNodes: !["0", "false", "no", "off"].includes(g("ALLOW_PRIVATE_NODES", "true").toLowerCase()),
    nodePrivateHosts: g("NODE_PRIVATE_HOSTS").split(",").map((x) => x.trim()).filter((x) => x !== ""),
    modelVramGb: mv, stateFile: g("STATE_FILE"),
    adminAllowCidrs: g("ADMIN_ALLOW_CIDRS").split(",").map((x) => x.trim()).filter((x) => x !== ""),
    adminHistoryFile: g("ADMIN_HISTORY_FILE"), adminHistoryDays: Number(g("ADMIN_HISTORY_DAYS", "30")), tlsCert: g("TLS_CERT"), tlsKey: g("TLS_KEY"),
    allowInsecureHttp: ["1", "true", "yes", "on"].includes(g("ALLOW_INSECURE_HTTP", "false").toLowerCase()),
    metricsToken: g("METRICS_TOKEN"), maxOutputTokens: num("MAX_OUTPUT_TOKENS", 4096),
    // Parsed by validateConfig; an unknown value stays as typed so the error names it (fail closed, CWE-20).
    nodeTrust: g("NODE_TRUST", "trusted") as Trust, defaultMinTrust: g("DEFAULT_MIN_TRUST", "trusted") as Trust,
    modelCatalogFile: g("MODEL_CATALOG_FILE"),
    modelAutoProvision: ["1", "true", "yes", "on"].includes(g("MODEL_AUTO_PROVISION", "false").toLowerCase()),
    // An unknown value stays as typed so validateConfig names it (fail closed, CWE-20).
    logFormat: g("LOG_FORMAT", "text").trim().toLowerCase() as Config["logFormat"],
    accessLog: parseAccessLog(g("ACCESS_LOG", "true")),
  };
  validateConfig(c);
  // SECURITY: an unreadable, unsafe or invalid catalog stops start-up instead of serving without the allow-list
  // (fail closed, CWE-636). The message names the problem, never file content (CWE-117).
  try { c.modelCatalog = loadModelCatalog(c.modelCatalogFile); } catch (e) {
    if (e instanceof CatalogError) throw new ConfigError("GATEWAY_MODEL_CATALOG_FILE: " + e.message);
    throw e;
  }
  return c;
}

/**
 * Parse GATEWAY_ACCESS_LOG. Only explicit true/false spellings are accepted.
 * SECURITY: a typo must not silently turn the audit trail off, so anything else is a configuration error (NIST AU-12, CWE-20).
 */
export function parseAccessLog(v: string): boolean {
  const s = v.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(s)) return true;
  if (["0", "false", "no", "off"].includes(s)) return false;
  throw new ConfigError("GATEWAY_ACCESS_LOG must be true or false");
}

export function validateConfig(c: Config): void {
  if (c.logFormat !== "text" && c.logFormat !== "json") throw new ConfigError("GATEWAY_LOG_FORMAT must be text or json");
  try { parseAdminAllow(c.adminAllowCidrs); } catch (e) { throw new ConfigError((e as Error).message); }
  // SECURITY: a wrong entry stops the start instead of opening something else than the operator meant (CWE-1188, NIST CM-6).
  try { new NodeRule(false, c.nodePrivateHosts); } catch (e) { throw new ConfigError("GATEWAY_NODE_PRIVATE_HOSTS " + (e as Error).message); }
  if (!Number.isInteger(c.adminHistoryDays) || c.adminHistoryDays < 1 || c.adminHistoryDays > 90) throw new ConfigError("GATEWAY_ADMIN_HISTORY_DAYS must be 1..90");
  if (c.adminKey.length < 16) throw new ConfigError("GATEWAY_ADMIN_KEY is required and must be at least 16 characters");
  if (c.enrollToken && c.enrollToken.length < 16) throw new ConfigError("GATEWAY_ENROLL_TOKEN must be at least 16 characters");
  // SECURITY: the scrape token is its own least-privilege credential (NIST AC-6): long enough to resist guessing and
  // never equal to a secret that can do more (same rule as the Go gateway). safeEqual is constant-time (CWE-208).
  if (c.metricsToken && c.metricsToken.length < 16) throw new ConfigError("GATEWAY_METRICS_TOKEN must be at least 16 characters");
  if (c.metricsToken && (safeEqual(c.metricsToken, c.adminKey) || (!!c.enrollToken && safeEqual(c.metricsToken, c.enrollToken)))) {
    throw new ConfigError("GATEWAY_METRICS_TOKEN must differ from GATEWAY_ADMIN_KEY and GATEWAY_ENROLL_TOKEN");
  }
  if (c.routingMode !== "climb" && c.routingMode !== "tiered") throw new ConfigError("GATEWAY_ROUTING_MODE must be climb or tiered");
  // SECURITY: anyone holding the shared enrollment token would get this level, so it can never be private; an admin
  // raises single nodes instead (docs/public-network.md 2.2, CWE-807, NIST AC-6).
  if (c.nodeTrust !== "trusted" && c.nodeTrust !== "public") throw new ConfigError("GATEWAY_NODE_TRUST must be trusted or public");
  if (!parseTrust(c.defaultMinTrust)) throw new ConfigError("GATEWAY_DEFAULT_MIN_TRUST must be private, trusted or public");
  // Auto-provisioning sends signed load_model commands to attached NODE-SPEC nodes; this gateway has none, so the
  // setting is refused rather than silently ignored (docs/features/model-catalog.md).
  if (c.modelAutoProvision) throw new ConfigError("GATEWAY_MODEL_AUTO_PROVISION needs attached nodes, which only the Go gateway has");
  if (c.clusters.length < 1 || c.clusters.length > 16) throw new ConfigError("cluster count must be 1..16");
  if (c.maxBodyBytes < 1024) throw new ConfigError("GATEWAY_MAX_BODY_BYTES too small");
  if (!Number.isInteger(c.maxOutputTokens) || c.maxOutputTokens < 1 || c.maxOutputTokens > 1000000) throw new ConfigError("GATEWAY_MAX_OUTPUT_TOKENS must be 1..1000000");
  if (!!c.tlsCert !== !!c.tlsKey) throw new ConfigError("TLS_CERT and TLS_KEY must be set together");
  if (!c.tlsCert && !c.allowInsecureHttp && !isLoopbackListen(c.listen)) {
    throw new ConfigError("public non-loopback HTTP is disabled; configure TLS_CERT/TLS_KEY or explicitly set GATEWAY_ALLOW_INSECURE_HTTP=true for development");
  }
}

function isLoopbackListen(listen: string): boolean {
  const parsed = listen.match(/^\[([^\]]+)\]:(\d+)$/) ?? listen.match(/^([^:]+):(\d+)$/);
  if (!parsed) return false;
  const host = parsed[1].toLowerCase();
  if (host === "localhost") return true;
  if (host === "::1") return true;
  const octets = host.split(".");
  return octets.length === 4 && octets.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255) &&
    Number(octets[0]) === 127;
}
