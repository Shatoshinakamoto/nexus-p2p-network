// Inference readiness: can this deployment actually answer a chat request right now?
//
// Purpose: kept apart from the web liveness check (/api/health, which only proves the web process and its
// SQLite database work). Orchestrators restart a container whose *liveness* fails; they must not restart the
// web app just because the gateway or every node is down, so inference state lives in its own endpoint
// (/api/health/inference) for dashboards, load balancers and alerting.
// Inputs: operator configuration (GATEWAY_URL, keys, ENGINE_MODE) and the local peer/model tables.
// Outputs: a per-component verdict (ok | fail | unknown) with no hostnames, keys, node names or counts.
// Trust boundary: called from an unauthenticated route, so the work is bounded and cached.
// SECURITY:
//   * No SSRF (CWE-918): only the operator-configured GATEWAY_URL / OLLAMA_URL are contacted, never a URL
//     from the request.
//   * Bounded work (CWE-400): one cached result for CACHE_MS, short timeouts, so anonymous callers cannot
//     turn this endpoint into a load amplifier against the gateway.
//   * Minimal disclosure (CWE-200, ASVS V14.3): verdicts only; topology details stay behind the admin API.
// Dependencies: gateway.ts / network.ts / engine.ts helpers already used by the app.
import { config } from "./config";
import { gatewayEnabled, gatewayModels } from "./gateway";
import { listPeers } from "./network";
import { servingModelTags } from "./engine";

export type Verdict = "ok" | "fail" | "unknown";
export type Readiness = {
  status: "ready" | "not_ready";
  mode: "gateway" | "built-in";
  checks: Record<string, Verdict>;
  checked_at: string;
};

const CACHE_MS = 10_000;
const TIMEOUT_MS = 3_000;
let cache: { at: number; value: Readiness } | null = null;
let inflight: Promise<Readiness> | null = null;

/**
 * Gateway mode: gateway reachable, at least one node online, at least one model routable.
 * SECURITY: /health on the gateway needs no credentials; /v1/models uses a server-side key only.
 */
async function gatewayChecks(): Promise<Record<string, Verdict>> {
  const checks: Record<string, Verdict> = { gateway: "fail", nodes: "unknown", models: "unknown" };
  try {
    const r = await fetch(`${config.gatewayUrl}/health`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (r.ok) {
      checks.gateway = "ok";
      const j = (await r.json().catch(() => ({}))) as { nodes_online?: unknown };
      if (typeof j.nodes_online === "number") checks.nodes = j.nodes_online > 0 ? "ok" : "fail";
    }
  } catch {
    // SECURITY: the error text (it can include the internal URL) is deliberately not returned (CWE-209).
  }
  // The model list uses the service key, or the admin or key_issuer key when per-user keys replaced the service key.
  if (checks.gateway === "ok" && (config.gatewayKey || config.gatewayAdminKey || config.gatewayKeyIssuerKey)) {
    try {
      checks.models = (await gatewayModels()).length > 0 ? "ok" : "fail";
    } catch {
      checks.models = "fail";
    }
  }
  return checks;
}

/** Built-in mode: an active peer is online, a model is served, and the engine backend is usable. */
async function builtInChecks(): Promise<Record<string, Verdict>> {
  const online = listPeers().some((p) => p.status === "online" || p.status === "degraded");
  const checks: Record<string, Verdict> = { peers: online ? "ok" : "fail", models: servingModelTags().length > 0 ? "ok" : "fail" };
  if (config.engineMode === "simulated" || !config.ollamaUrl) {
    checks.engine = "ok"; // the simulated engine is always available (demo/test deployments)
  } else {
    try {
      const r = await fetch(`${config.ollamaUrl}/api/tags`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
      // "auto" falls back to the simulated engine, so an unreachable Ollama only fails strict "ollama" mode.
      checks.engine = r.ok ? "ok" : config.engineMode === "ollama" ? "fail" : "ok";
    } catch {
      checks.engine = config.engineMode === "ollama" ? "fail" : "ok";
    }
  }
  return checks;
}

/**
 * Returns the (cached) inference readiness.
 * @param nowMs clock override for tests.
 * @returns Readiness; status is "ready" only when every check is "ok" (fail closed: "unknown" is not ready).
 */
export async function inferenceReadiness(nowMs = Date.now()): Promise<Readiness> {
  if (cache && nowMs - cache.at < CACHE_MS) return cache.value;
  // SECURITY: concurrent callers share one probe (no thundering herd against the gateway, CWE-400).
  inflight ??= (async () => {
    const mode = gatewayEnabled() ? "gateway" : "built-in";
    const checks = mode === "gateway" ? await gatewayChecks() : await builtInChecks();
    const ready = Object.values(checks).every((v) => v === "ok");
    const value: Readiness = { status: ready ? "ready" : "not_ready", mode, checks, checked_at: new Date(nowMs).toISOString() };
    cache = { at: nowMs, value };
    return value;
  })().finally(() => { inflight = null; });
  return inflight;
}

/** Test hook: forget the cached result. */
export function resetReadinessCache() {
  cache = null;
}
