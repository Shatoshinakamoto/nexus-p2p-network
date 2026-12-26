/**
 * Job executor: validation, decompression, rate limiting, streaming from Ollama (NODE-SPEC 3.2, 3.3, 6, 7).
 *
 * Security controls: job admission limits (token bucket, concurrency), prompt size caps, and the output-token cap
 * (`outputTokenLimit`; NODE-SPEC 7, vectors `max_tokens`), which bounds how long one job can hold the GPU no matter
 * what the gateway asks for (CWE-770, NIST SP 800-53 SC-6).
 */
import type { Config } from "./config.js";
import { CompressionError, compressB64, decompressB64, sha256Hex } from "./compression.js";
import type { OllamaLike } from "./ollama.js";

export class RateLimiter {
  private tokens: number; private last: number;
  constructor(private perMin: number, private clock: () => number = () => performance.now() / 1000) { this.tokens = perMin; this.last = clock(); }
  allow(): boolean {
    const now = this.clock();
    this.tokens = Math.min(this.perMin, this.tokens + (now - this.last) * (this.perMin / 60));
    this.last = now;
    if (this.tokens >= 1) { this.tokens -= 1; return true; }
    return false;
  }
}

export function preparePrompt(body: any, cfg: Pick<Config, "max_decompressed_bytes" | "max_prompt_bytes">): string {
  let prompt: string = body.prompt ?? "";
  const dec = new TextDecoder("utf-8", { fatal: true });
  const lossy = new TextDecoder("utf-8");
  try {
    if (body.prompt_gzip_b64) prompt = dec.decode(decompressB64(body.prompt_gzip_b64, cfg.max_decompressed_bytes));
  } catch (e) { if (e instanceof CompressionError) throw e; throw new CompressionError("bad utf-8"); }
  let out = prompt;
  for (const f of body.files ?? []) {
    const data = decompressB64(f.gzip_b64 ?? "", cfg.max_decompressed_bytes);
    if (f.sha256 && sha256Hex(data) !== f.sha256) throw new CompressionError("file hash mismatch");
    out += `\n\n[file: ${String(f.name ?? "").slice(0, 128)}]\n${lossy.decode(data)}`;
  }
  if (Buffer.byteLength(out) > cfg.max_prompt_bytes) throw new CompressionError("prompt too large");
  if (!body.messages?.length && !out.trim()) throw new CompressionError("empty prompt");
  return out;
}

/** `options` in a run_inference body is invalid; the message is safe to return to the gateway. */
export class OptionsError extends Error {}

/**
 * Number of tokens a job may generate (NODE-SPEC section 7, vectors `max_tokens`).
 * @param options the `options` object of the run_inference body (undefined/null when absent).
 * @param limit config `max_output_tokens` (already validated, 1-1048576).
 * @returns `limit` when `options.max_tokens` is absent or null, else `min(max_tokens, limit)`.
 * @throws OptionsError when `options` is not an object or `max_tokens` is not a whole number >= 1.
 * SECURITY: the gateway (and the client behind it) chooses max_tokens; the node caps it with its own limit so a huge
 * or negative value (Ollama treats -1 as "no limit") cannot keep the GPU busy forever (CWE-770). Strict types:
 * `true`, `"100"` and `5.5` are refused rather than coerced (CWE-1287).
 */
export function outputTokenLimit(options: unknown, limit: number): number {
  if (options === undefined || options === null) return limit;
  if (typeof options !== "object" || Array.isArray(options)) throw new OptionsError("options must be an object");
  const v = (options as Record<string, unknown>).max_tokens;
  if (v === undefined || v === null) return limit;
  // SECURITY: Number.isInteger is false for strings, booleans, NaN, Infinity and fractions.
  if (typeof v !== "number" || !Number.isInteger(v)) throw new OptionsError("options.max_tokens must be a whole number");
  if (v < 1) throw new OptionsError("options.max_tokens must be at least 1");
  return Math.min(v, limit);
}

export type Emit = (jobId: string, ev: any) => void | Promise<void>;

/** Backend timings a completed event may carry (NODE-SPEC 3.3): Ollama's model load, prompt evaluation and generation times, in nanoseconds. */
export const BACKEND_TIMING_FIELDS = ["load_duration", "prompt_eval_duration", "eval_duration"] as const;
/** Largest prompt token count passed on (NODE-SPEC 3.3; CWE-20). */
export const MAX_PROMPT_EVAL_COUNT = 1e9;

/**
 * Backend timings of Ollama's final (done) chunk, as integers (NODE-SPEC 3.3).
 * @param final the decoded final chunk, or undefined when the stream ended without one (nothing is returned).
 * @returns only the fields that passed the check below; it may be empty.
 * SECURITY: the backend's answer is input, so a field is kept only when it is a whole number in [0, 2^53-1];
 * anything else is left out rather than clamped or guessed (CWE-20). Number.isSafeInteger is false for strings,
 * booleans, NaN, Infinity, fractions and anything above 2^53-1. The gateway range-checks the values again.
 */
export function backendTimings(final: unknown): Record<string, number | string> {
  const out: Record<string, number | string> = {};
  if (typeof final !== "object" || final === null) return out;
  for (const f of BACKEND_TIMING_FIELDS) {
    // Own properties only, so nothing inherited from a prototype is forwarded.
    if (!Object.prototype.hasOwnProperty.call(final, f)) continue;
    const v = (final as Record<string, unknown>)[f];
    if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) out[f] = v;
  }
  // The prompt token count, checked like the timings but with its own bound (the Go gateway bills with it).
  const n = Object.prototype.hasOwnProperty.call(final, "prompt_eval_count") ? (final as Record<string, unknown>).prompt_eval_count : undefined;
  if (typeof n === "number" && Number.isSafeInteger(n) && n >= 0 && n <= MAX_PROMPT_EVAL_COUNT) out.prompt_eval_count = n;
  // SECURITY: of the backend's stop reasons only the allow-listed word "length" is passed on (CWE-20).
  if (Object.prototype.hasOwnProperty.call(final, "done_reason") && (final as Record<string, unknown>).done_reason === "length") out.done_reason = "length";
  return out;
}

/** Fixed messages for the two ways a running job is stopped (NODE-SPEC 11; no internals, ASVS V7.4). */
export const STOP_MESSAGES: Record<string, string> = { cancelled: "job cancelled", unavailable: "node shutting down" };

/** Cancellation state of one admitted job: `cancelled` stops it, `code` says why (cancelled or unavailable). */
interface Job { cancelled: boolean; code: string }

export class Executor {
  limiter: RateLimiter;
  active = new Map<string, Job>();
  closing = false;
  counters = { jobs_ok: 0, jobs_failed: 0, jobs_rejected: 0 };
  constructor(private cfg: Config, private ollama: OllamaLike, private emit: Emit) { this.limiter = new RateLimiter(cfg.rate_limit_per_min); }

  /** Error code or null; registers the job as active. After shutdown() every job is refused with unavailable. */
  admit(jobId: string): string | null {
    if (this.closing) { this.counters.jobs_rejected++; return "unavailable"; }
    if (this.active.size >= this.cfg.max_concurrent_jobs || this.active.has(jobId) || !this.limiter.allow()) { this.counters.jobs_rejected++; return "resource_exhausted"; }
    this.active.set(jobId, { cancelled: false, code: "cancelled" });
    return null;
  }
  cancel(jobId: string) { const j = this.active.get(jobId); if (j) { j.cancelled = true; j.code = "cancelled"; } }
  /** NODE-SPEC 11 shutdown step 2: refuse new jobs and stop every admitted one with unavailable. */
  shutdown() { this.closing = true; for (const j of this.active.values()) { j.cancelled = true; j.code = "unavailable"; } }
  /** Resolves true once no job is active, or false after timeoutS seconds. */
  async waitIdle(timeoutS: number): Promise<boolean> {
    const end = Date.now() + timeoutS * 1000;
    while (this.active.size > 0) { if (Date.now() >= end) return false; await new Promise((r) => setTimeout(r, 20)); }
    return true;
  }
  activeJobs() { return this.active.size; }
  /** Free the slot of a job that did not go through run() (an `embed` request, embed.ts). */
  release(jobId: string) { this.active.delete(jobId); }

  private async fail(jobId: string, code: string, message: string) {
    this.counters.jobs_failed++;
    await this.emit(jobId, { type: "error", error: { code, message } });
  }

  async run(jobId: string, modelName: string, body: any): Promise<void> {
    const job = this.active.get(jobId) ?? { cancelled: false, code: "cancelled" };
    try {
      // Cancelled or shutting down before it started: never call Ollama (NODE-SPEC 11).
      if (job.cancelled) return await this.fail(jobId, job.code, STOP_MESSAGES[job.code]);
      await this.emit(jobId, { type: "scheduled" });
      let limit: number;
      try {
        body = { ...body, prompt: preparePrompt(body, this.cfg) };
        // SECURITY: checked before Ollama is called; the result is always sent as num_predict (CWE-770).
        limit = outputTokenLimit(body.options, this.cfg.max_output_tokens);
      } catch (e: any) {
        return await this.fail(jobId, "invalid_argument", e instanceof CompressionError || e instanceof OptionsError ? e.message : "bad prompt");
      }
      const text: string[] = []; let pending: string[] = []; let tokens = 0; let last = Date.now();
      let cut = false; // the node itself ended the answer at the token limit
      let final: unknown; // Ollama's done chunk, for the backend timings (NODE-SPEC 3.3)
      try {
        // Leaving the loop early (break/return) calls the generator's return(), which destroys the HTTP response.
        for await (const chunk of this.ollama.stream(modelName, body, limit)) {
          if (job.cancelled) return await this.fail(jobId, job.code, STOP_MESSAGES[job.code]);
          const msg = chunk.message ?? {};
          const tok: string = chunk.response || msg.content || "";
          if (msg.tool_calls?.length) await this.emit(jobId, { type: "token", token: "", tool_calls: msg.tool_calls });
          if (tok) { text.push(tok); pending.push(tok); tokens++; }
          if (pending.length && (pending.length >= 8 || Date.now() - last > 200 || chunk.done)) { await this.emit(jobId, { type: "token", token: pending.join("") }); pending = []; last = Date.now(); }
          if (chunk.done) { tokens = chunk.eval_count ?? tokens; final = chunk; break; }
          if (tokens >= limit) {
            // SECURITY: the backend ignored num_predict; stop reading so the cap still holds (CWE-770).
            if (pending.length) await this.emit(jobId, { type: "token", token: pending.join("") });
            pending = [];
            cut = true;
            break;
          }
        }
        // A backend stream that ends without a done chunk still leaves its last tokens here; they are sent, so the
        // text the gateway receives matches result_sha256 (NODE-SPEC 3.3; the gateway fails a job whose text does
        // not match, since 2026-11-12).
        if (pending.length) { await this.emit(jobId, { type: "token", token: pending.join("") }); pending = []; }
      } catch { return await this.fail(jobId, "internal", "inference backend error"); } // SECURITY: no internals leaked
      const raw = Buffer.from(text.join(""));
      const ev: any = { type: "completed", tokens, result_sha256: sha256Hex(raw), ...backendTimings(final), ...(cut ? { done_reason: "length" } : {}) };
      if (this.cfg.compress_results && raw.length >= this.cfg.compress_min_bytes) ev.result_gzip_b64 = compressB64(raw);
      await this.emit(jobId, ev);
      this.counters.jobs_ok++;
    } finally { this.active.delete(jobId); }
  }
}
