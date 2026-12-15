// joblog.ts - job log lines (NODE-SPEC section 12, request attribution), the TypeScript counterpart of the Go node's
// joblog.go: one line when a run_inference job is accepted, with the job id and the gateway's request id
// (gateway_request_id, the X-Request-Id the client got back), and one line when any job's terminal event is posted,
// with the outcome. With them an operator can follow one request from the client through the gateway's access log to
// this node.
//
// PRC-H-02: with JSON logs on (--log-json, via setJson), every line is a JSON object carrying the structured fields
// event_id, peer_id, job_id, stage_id, model_digest and the timing fields of the ended line
// (duration_ms, load_duration_ns, prompt_eval_duration_ns, eval_duration_ns, tokens), matching the Go node and the
// Python node's extra.fields. Off by default, so plain text is unchanged.
//
// Inputs / trust boundaries: values come from a verified (signed) gateway command but are treated as untrusted text.
//
// SECURITY controls:
//   - CWE-117 / CWE-113: the request id and stage id are kept only when they match ^[A-Za-z0-9._:-]{1,64}$; the model
//     digest is kept only when it is 64 lower-case hex; the job id and error code are cleaned of control and format
//     characters and cut (activity.cleanText). Only allow-listed values are written to the JSON, so a peer-influenced
//     id cannot add a key or break the line.
//   - CWE-532: only ids, outcome codes and numeric timings, never a prompt, answer, file, tool argument, key or token
//     (NIST AU-3). The event_id is a fresh random id so one record can be named in a report; the timing numbers come
//     from the terminal event and are only kept when they are safe integers.
//   - CWE-400: per-job context is bounded to MAX_CTX entries; an excess job just logs fewer fields.
//   - Shared vectors spec/vectors.json "job_log" keep all five nodes on the same rule.
//
// Dependencies: none beyond this package and node:crypto (already a dependency for the identity keys).
import { cleanText } from "./activity.js";
import { randomBytes } from "node:crypto";

const RID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const DIGEST_RE = /^[0-9a-f]{64}$/;

/** Where the lines go: stderr, like the node's other log lines. Tests replace it with setJobLogSink. */
let sink: (line: string) => void = (line) => console.error(line);

/** Replaces the log sink (tests); returns the previous one. */
export function setJobLogSink(f: (line: string) => void): (line: string) => void {
  const old = sink;
  sink = f;
  return old;
}

// PRC-H-02: set once by the CLI before work starts (like Go's JobLogJSON/JobLogPeerID). When on, every job line is a
// JSON object with the structured fields instead of the plain text line. peer id is set once at registration.
let jsonOn = false;
let peerId = "";

/** Enables the structured JSON job lines (call once before work starts, with the CLI's --log-json decision). */
export function setJobJson(on: boolean): void {
  jsonOn = on;
}

/** Records this node's peer id for the peer_id field of the job records (call once at registration, like Go/Python). */
export function setJobPeerId(id: string): void {
  peerId = typeof id === "string" && RID_RE.test(id) ? id : "";
}

/** The gateway_request_id when it is a string the allow-list accepts, else "" (left out). */
export function gatewayRequestId(v: unknown): string {
  return typeof v === "string" && RID_RE.test(v) ? v : "";
}

/** Bounded per-job context for the ended line (CWE-400); an excess job just logs fewer fields. */
const MAX_CTX = 4096;
type Ctx = { start: number; digest: string; stage: string; rid: string };
const CTX = new Map<string, Ctx>();

/** A fresh 16-hex event id so one log record can be named in a report (PRC-H-02). */
function eventId(): string {
  return "evt-" + randomBytes(8).toString("hex");
}

/** The allow-listed context fields of a body (model_digest, stage_id, gateway_request_id). */
function note(jobId: string, body: any): Ctx {
  const ctx: Ctx = { start: Date.now(), digest: "", stage: "", rid: "" };
  const d = body?.model_digest;
  const s = body?.stage_id;
  if (typeof d === "string" && DIGEST_RE.test(d)) ctx.digest = d;
  if (typeof s === "string" && RID_RE.test(s)) ctx.stage = s;
  ctx.rid = gatewayRequestId(body?.gateway_request_id);
  if (CTX.size < MAX_CTX) CTX.set(String(jobId), ctx);
  return ctx;
}

/** Builds the structured fields: event_id, peer_id, job_id, stage_id, model_digest and the timings (CWE-532: ids/codes/numbers only). */
function fields(jobId: string, accepted: Ctx | undefined, ended: any | null, timing: boolean): Record<string, unknown> {
  const f: Record<string, unknown> = { event_id: eventId(), peer_id: peerId, job_id: cleanText(String(jobId), 64) };
  if (accepted) {
    if (accepted.stage) f.stage_id = accepted.stage;
    if (accepted.digest) f.model_digest = accepted.digest;
    if (accepted.rid) f.gateway_request_id = accepted.rid;
  }
  if (timing) {
    if (accepted) f.duration_ms = Date.now() - accepted.start;
    for (const k of ["load_duration", "prompt_eval_duration", "eval_duration"]) {
      const v = ended ? ended[k] : undefined;
      // SECURITY: only safe integers are kept, so a peer cannot smuggle a key or an out-of-range value (CWE-20, CWE-532).
      if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) f[k + "_ns"] = v;
    }
    const tok = ended?.tokens;
    if (typeof tok === "number" && Number.isSafeInteger(tok) && tok >= 0) f.tokens = tok;
  }
  return f;
}

/** Writes the JSON job line when structured mode is on: one object, ts/level/msg + the fields. */
function jsonLine(level: "info", msg: string, f: Record<string, unknown>): string {
  const o: Record<string, unknown> = { ts: new Date().toISOString(), level, msg, ...f };
  // SECURITY: JSON.stringify escapes control characters; also escape the line separators (CWE-117) so one record is one line.
  return JSON.stringify(o).replace(new RegExp("[\\u007f\\u2028\\u2029]", "g"), (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** Writes the line for an accepted run_inference job. */
export function logJobAccepted(jobId: string, body: any): void {
  const ctx = note(jobId, body);
  const rid = ctx.rid || "-";
  const msg = `job ${cleanText(String(jobId), 64)} accepted (gateway request ${rid})`;
  if (jsonOn) sink(jsonLine("info", msg, fields(jobId, ctx, null, false)));
  else sink(msg);
}

/** Writes the line for a job's terminal event: "completed" or the error code. */
export function logJobEnded(jobId: string, event: any): void {
  let outcome = "completed";
  if (event?.type === "error") {
    const code = typeof event?.error?.code === "string" ? cleanText(event.error.code, 40) : "";
    outcome = "error " + (code || "unknown");
  }
  const msg = `job ${cleanText(String(jobId), 64)} ended: ${outcome}`;
  if (jsonOn) {
    const ctx = CTX.get(String(jobId));
    CTX.delete(String(jobId));
    sink(jsonLine("info", msg, fields(jobId, ctx, event, true)));
  } else sink(msg);
}
