// Client for a real P2P-AI gateway (OpenAI-compatible + /v1/status, /v1/usage, /v1/jobs).
// Enabled when GATEWAY_URL is set. The web app keeps per-user accounts/caps; the gateway enforces its own
// per-key caps, rate limits and routing (3 tiers + distributed cluster), and meters the real node usage.
// SECURITY: bearer keys from env only (CWE-798); bounded timeouts; upstream error bodies are not reflected (CWE-209);
// the gateway URL is operator-configured, never user-supplied (no SSRF, CWE-918).
// Completions use the requesting user's own gateway key when per-user keys are on (gateway-credentials.ts);
// the shared GATEWAY_API_KEY is only used when they are off.
import { config } from "./config";
import { forgetRejectedKey, perUserKeysEnabled, processRevocations, userGatewayKey } from "./gateway-credentials";
import { accountGatewayToken, forgetAccountToken, isAccountUser } from "./universal-accounts";
import { ApiError } from "./errors";
import { newTraceContext } from "./tracecontext";
import { estimatePromptTokens, estimateTokens, makeUsage } from "./tokens";
import type { PipelineStage, PipelineStats, StreamEvent, ToolCall, Usage } from "./types";
import type { RunInput } from "./engine";

export const gatewayEnabled = () => config.gatewayUrl !== "";

// Read-only service calls (model list, job stats, service usage) use the shared service key, or the admin key
// when per-user keys replaced the service key, or the key_issuer key, which a gateway lets read the model list
// (key_issuer.go; an older gateway answers 403, so the admin key comes first). All stay server-side (CWE-522).
const serviceKey = () => config.gatewayKey || config.gatewayAdminKey || config.gatewayKeyIssuerKey;
const auth = (admin: boolean) => ({ Authorization: `Bearer ${admin ? config.gatewayAdminKey : serviceKey()}` });

/**
 * The bearer key for one user's completion.
 * @returns the user's own key (per-user mode) or the shared service key, and whether it is per-user.
 * @throws ApiError 502/503 when per-user keys are required but cannot be issued (fail closed, CWE-636).
 */
async function completionKey(userId: string | undefined): Promise<{ key: string; perUser: boolean; account?: boolean }> {
  // A person who signed in with a universal P2P-AI account (ADR-030 A3) reaches the gateway as that account: a
  // 5-minute token naming this gateway, never a key the web app made (universal-accounts.ts).
  // SECURITY: one credential per person either way, so the gateway's per-key limits and audit stay per person (NIST AU-10).
  if (userId && isAccountUser(userId)) return { key: await accountGatewayToken(userId), perUser: true, account: true };
  if (perUserKeysEnabled()) {
    // SECURITY: no anonymous completions in per-user mode; every gateway request is attributable (NIST AU-10).
    if (!userId) throw new ApiError(500, "Internal server error", "internal");
    void processRevocations(); // retry queued gateway-side deletes (throttled; never blocks the chat)
    return { key: await userGatewayKey(userId), perUser: true };
  }
  return { key: config.gatewayKey, perUser: false };
}

async function gw<T>(path: string, admin: boolean, timeoutMs = 10_000, bearer?: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${config.gatewayUrl}${path}`, { headers: bearer ? { Authorization: `Bearer ${bearer}` } : auth(admin), signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    throw new ApiError(502, "Gateway unreachable", "gateway_unreachable");
  }
  if (!res.ok) throw new ApiError(res.status === 401 || res.status === 403 ? 502 : res.status, `Gateway returned ${res.status}`, "gateway_error");
  return (await res.json()) as T;
}

export type GatewayStatus = {
  gateway: { version: string; routing_mode: string; uptime_s: number };
  clusters: { name: string; nodes_online: number; [k: string]: unknown }[];
  distributed: unknown;
  nodes: { id: string; name: string; kind: string; cluster: string; vram_gb: number; online: boolean; inflight: number; last_seen_s: number; models: string[] }[];
  limits: Record<string, number>;
};

export const gatewayStatus = () => gw<GatewayStatus>("/v1/status", true);
export const gatewayUsageAll = () => gw<{ usage: Record<string, unknown>[] }>("/v1/admin/usage", true);
/**
 * GET an optional admin route on the gateway with the admin key (server-side only, CWE-522).
 * @param path a fixed route of this code base, never a user-supplied path (CWE-918).
 * @returns the parsed JSON, or null when the gateway does not have the route (404).
 * @throws ApiError 502 when unreachable or the admin key is refused; other statuses pass through as in gw().
 */
export async function gatewayAdminGet(path: `/v1/admin/${string}`): Promise<unknown | null> {
  try { return await gw<unknown>(path, true); } catch (e) { if (e instanceof ApiError && e.status === 404) return null; throw e; }
}
export const gatewayServiceUsage =() => gw<Record<string, unknown>>("/v1/usage", false);
export type GatewayModelInfo = { id: string; providers: number; licence: string | null };

export async function gatewayModelDetails(): Promise<GatewayModelInfo[]> {
  const j = await gw<{ data: { id: string; p2p?: { providers?: number; licence?: string } }[] }>("/v1/models", false);
  return (j.data ?? []).map((m) => ({
    id: m.id,
    providers: typeof m.p2p?.providers === "number" ? m.p2p.providers : 1,
    licence: typeof m.p2p?.licence === "string" ? m.p2p.licence : null,
  }));
}

export async function gatewayModels(): Promise<string[]> {
  return (await gatewayModelDetails()).map((m) => m.id);
}

/** Maps a gateway job stage (queued | tier:<name> | final) onto the web pipeline stages. */
export function mapStage(stage: string): PipelineStage {
  if (stage.startsWith("tier:")) return stage === "tier:distributed" ? "distributed" : "map";
  if (stage === "final") return "compose";
  return "route";
}

type Chunk = { choices?: { delta?: { content?: string; tool_calls?: { index?: number; id?: string; function?: { name?: string; arguments?: string } }[] }; finish_reason?: string | null }[]; usage?: Usage; error?: { message?: string } };

/** Streams one completion through the gateway, emitting the same StreamEvents as the built-in engine. */
export async function* gatewayRun(input: RunInput): AsyncGenerator<StreamEvent> {
  const started = Date.now();
  const promptTokens = estimatePromptTokens(input.messages);
  // Request tracing: one trace context per completion, shown in the job's logs (a retry below is the same request, so the same trace).
  // SECURITY: built from CSPRNG ids only; nothing from the browser is copied into it (CWE-113, CWE-345).
  const trace = newTraceContext(config.tracingSample);
  yield { type: "job", jobId: "pending", mode: "gateway" };
  yield { type: "status", stage: "validate", progress: 0, message: "Submitting to gateway", etaMs: 0, logs: [`model ${input.model}, ~${promptTokens} prompt tokens`, `trace ${trace.traceId}`] };
  const body = JSON.stringify({
    model: input.model, stream: true, stream_options: { include_usage: true },
    messages: input.messages.map((m) => ({ role: m.role, content: m.content, ...(m.tool_calls ? { tool_calls: m.tool_calls } : {}), ...((m as { tool_call_id?: string }).tool_call_id ? { tool_call_id: (m as { tool_call_id?: string }).tool_call_id } : {}) })),
    ...(input.tools?.length ? { tools: input.tools } : {}),
    ...(input.temperature !== undefined ? { temperature: input.temperature } : {}),
    ...(input.maxTokens ? { max_tokens: input.maxTokens } : {}),
    // SECURITY (LIC-9, CWE-863): the project's licence block; the gateway validates and enforces it (narrow-only).
    ...(input.licence ? { licence: input.licence } : {}),
  });
  const send = async (key: string): Promise<Response | null> => {
    const headers: Record<string, string> = { Authorization: `Bearer ${key}`, "content-type": "application/json", traceparent: trace.traceparent };
    if (config.gatewayRoutingMode) headers["X-P2P-Mode"] = config.gatewayRoutingMode;
    try {
      return await fetch(`${config.gatewayUrl}/v1/chat/completions`, { method: "POST", headers, signal: input.signal, body });
    } catch {
      if (input.signal?.aborted) return null;
      throw new ApiError(502, "Gateway unreachable", "gateway_unreachable");
    }
  };
  let cred = await completionKey(input.userId);
  let res = await send(cred.key);
  if (!res) return;
  if (cred.perUser && (res.status === 401 || res.status === 403)) {
    // The gateway no longer knows this user's key (deleted by an operator, gateway state reset). Drop it and
    // retry exactly once with a freshly issued key. SECURITY: one retry only, so a misconfigured gateway
    // cannot make the web app hammer it or trip the gateway's per-IP auth-failure lockout (CWE-307 side).
    await res.body?.cancel().catch(() => undefined);
    if (cred.account) forgetAccountToken(input.userId!);
    else forgetRejectedKey(input.userId!, cred.key);
    cred = await completionKey(input.userId);
    res = await send(cred.key);
    if (!res) return;
  }
  if (!res.ok || !res.body) {
    const j = (await res.json().catch(() => ({}))) as { error?: { message?: string } };
    const msg = j.error?.message ?? `Gateway returned ${res.status}`;
    const status = res.status === 401 || res.status === 403 ? 502 : res.status;
    throw new ApiError(status, status === 502 ? "Gateway rejected the web app's credentials" : msg, "gateway_error", res.headers.get("retry-after") ? { "Retry-After": res.headers.get("retry-after")! } : {});
  }
  const jobId = res.headers.get("x-p2p-job-id") ?? "";
  const t0 = Date.now();
  let output = "";
  let usage: Usage | null = null;
  const calls = new Map<number, ToolCall>();
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i: number;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, i).trim();
      buf = buf.slice(i + 2);
      if (block.startsWith(": p2p ")) {
        try {
          const p = JSON.parse(block.slice(6)) as { job: string; stage: string; progress: number; eta_s: number };
          yield { type: "status", stage: mapStage(p.stage), progress: p.progress, message: `Gateway stage: ${p.stage}`, etaMs: Math.round(p.eta_s * 1000), logs: [`job ${p.job}`, `stage ${p.stage}`, `progress ${Math.round(p.progress * 100)}%`] };
        } catch { /* ignore malformed progress comment */ }
        continue;
      }
      if (!block.startsWith("data:")) continue;
      const data = block.slice(5).trim();
      if (data === "[DONE]") continue;
      let c: Chunk;
      try { c = JSON.parse(data) as Chunk; } catch { continue; }
      if (c.error) throw new ApiError(502, c.error.message ?? "Gateway stream error", "gateway_error");
      if (c.usage) usage = c.usage;
      const d = c.choices?.[0]?.delta;
      if (d?.content) { output += d.content; yield { type: "token", text: d.content }; }
      for (const t of d?.tool_calls ?? []) {
        const k = t.index ?? 0;
        const cur = calls.get(k) ?? { id: t.id ?? `call_${k}`, type: "function" as const, function: { name: "", arguments: "" } };
        if (t.function?.name) cur.function.name = t.function.name;
        if (t.function?.arguments) cur.function.arguments += t.function.arguments;
        calls.set(k, cur);
      }
    }
  }
  if (calls.size) yield { type: "tool_calls", tool_calls: [...calls.values()] };

  // Job record: final tier and the real wire bytes (compression between tiers).
  let tier = "";
  let rawBytes = 0;
  let sentBytes = 0;
  if (jobId) {
    try {
      // The gateway only shows a job to the key that created it (BOLA guard), so use the same key.
      const j = await gw<{ tier: string; bytes_raw: number; bytes_sent: number }>(`/v1/jobs/${encodeURIComponent(jobId)}`, false, 3000, cred.key);
      tier = j.tier; rawBytes = j.bytes_raw; sentBytes = j.bytes_sent;
    } catch { /* stats are best-effort */ }
  }
  const final = usage ?? makeUsage(promptTokens, estimateTokens(output));
  const stats: PipelineStats = {
    mode: "gateway", model: input.model, durationMs: Date.now() - started, usage: final,
    tokensPerSec: Math.round((final.completion_tokens / Math.max(Date.now() - t0, 1)) * 1000),
    clusters: tier ? [tier] : [], peers: 1, shards: 0, rawBytes, compressedBytes: sentBytes,
    compressionFormat: "gzip", savingsPct: rawBytes > 0 ? Math.max(0, (1 - sentBytes / rawBytes) * 100) : 0, stageMs: { compose: Date.now() - t0 },
  };
  yield { type: "done", stats };
}
