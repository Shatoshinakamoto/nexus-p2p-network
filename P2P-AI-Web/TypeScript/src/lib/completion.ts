// Guarded completion service shared by the web chat, OpenAI-compatible and Ollama-compatible endpoints:
// rate limit -> quota pre-flight -> concurrency slot -> pipeline -> usage metering (even on client abort).
import type { AuthContext } from "./auth";
import { getSettings, numSetting } from "./db";
import { acquire, rateLimit } from "./ratelimit";
import { planRoute, runPipeline, type RunInput } from "./engine";
import { gatewayEnabled } from "./gateway";
import { getLimits, recordUsage, reserveQuota } from "./usage";
import { estimatePromptTokens, estimateTokens, makeUsage } from "./tokens";
import type { StreamEvent } from "./types";

export type RunMeta = { projectId?: string | null; source: "web" | "openai" | "ollama" };

/** The request limit of a chat, plain or with tools. @throws ApiError 429 when it is used up (CWE-770). */
export function chatRateLimit(ctx: AuthContext) {
  const s = getSettings();
  if (ctx.role === "admin") {
    rateLimit(`chat:${ctx.id}`, 600, 60_000); // admins are unrestricted, but still flood-guarded
  } else {
    rateLimit(`chat:${ctx.id}`, numSetting(s, "rate_limit_max_requests"), numSetting(s, "rate_limit_window_sec") * 1000);
  }
}

/** Performs every admission check eagerly (throws ApiError) and returns the event stream. */
export function startRun(ctx: AuthContext, input: RunInput, meta: RunMeta): AsyncGenerator<StreamEvent> {
  chatRateLimit(ctx);
  const promptTokens = estimatePromptTokens(input.messages);
  const reserve = promptTokens + (input.maxTokens ?? 512);
  // SECURITY: check+reserve is one synchronous step, so concurrent requests cannot jointly exceed a cap (CWE-362).
  const quota = reserveQuota(ctx.id, reserve);
  let release: () => void;
  try {
    if (!gatewayEnabled()) planRoute(input.model, promptTokens); // 404/503 before any bytes are streamed (gateway mode: the gateway answers 503/404 itself)
    const slot = acquire(`user:${ctx.id}`, quota.limits.maxConcurrent);
    release = () => { slot(); quota.release(); };
  } catch (e) {
    quota.release();
    throw e;
  }

  async function* gen(): AsyncGenerator<StreamEvent> {
    let recorded = false;
    let out = "";
    const t0 = Date.now();
    try {
      // SECURITY: the user id comes from the authenticated context, never from the request (CWE-639).
      for await (const ev of runPipeline({ ...input, userId: ctx.id })) {
        if (ev.type === "token") out += ev.text;
        if (ev.type === "done") {
          recordUsage({ userId: ctx.id, projectId: meta.projectId, apiKeyId: ctx.apiKeyId, model: input.model, usage: ev.stats.usage, durationMs: ev.stats.durationMs, source: meta.source });
          recorded = true;
          ev.limits = getLimits(ctx.id);
        }
        yield ev;
      }
    } finally {
      try {
        if (!recorded) {
          recordUsage({ userId: ctx.id, projectId: meta.projectId, apiKeyId: ctx.apiKeyId, model: input.model, usage: makeUsage(promptTokens, estimateTokens(out)), durationMs: Date.now() - t0, source: meta.source });
        }
      } finally {
        release(); // always free the slot and reservation, even if metering failed
      }
    }
  }
  return gen();
}
