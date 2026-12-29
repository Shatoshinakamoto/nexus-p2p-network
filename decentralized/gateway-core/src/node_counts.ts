// node_counts.ts -- limits for the token counts a node reports with its answer.
//
// Purpose: a node's final answer carries prompt_eval_count and eval_count. The gateway charges both to the caller's key
// (monthly cap), shows them as usage and records the node's speed from them. They are the node's own claim, and a
// contributor's node is not trusted. boundNodeCounts runs once, where an answer enters the gateway (callNonStream and
// callStream in server.ts), so every later reader sees counts that this request can really have. The same rule and
// numbers as in the Go gateway (P2P-AI-Gateways/Go/internal/gateway/node_counts.go).
//
// Inputs / trust boundary: a node's or a hub's decoded answer (untrusted) and the size and options of the request that
// the gateway itself sent. Output: the same answer, its two counts corrected in place. Nothing is logged.
//
// Security controls:
//   - CWE-20, CWE-1284, NIST SI-10: only a number of at least 1 is a count, and it is lowered to what the request
//     allows. So an answer can never change a key's monthly use by anything but what this request can have cost
//     (CWE-770, OWASP API4). Text is never a number here, so `+` cannot join a count to the sum as text.
//   - Fail safe (CWE-636): an unusable count is removed; answerTokens then charges the gateway's own estimate, under
//     the same output limit.
//
// Not covered: a count that is too low but at least 1 is believed. The gateway has no tokenizer of the model to check
// it with (docs/features/request-and-project-caps.md).
//
// Dependencies: none.
import { Json, estimateTokens, msgText } from "./core.js";

/** What a chat template may add to a prompt by itself: role markers, a default system prompt, tool instructions.
 * Generous on purpose, so that an honest node's count is never cut. */
export const PROMPT_OVERHEAD_TOKENS = 1024;

/**
 * One reported token count as a whole number.
 * @param v the reported value (untrusted, any type)
 * @param limit the most tokens there can be
 * @returns 1..limit with a fraction cut off, or 0 = no usable count (missing, not a number, below 1)
 */
export function boundCount(v: unknown, limit: number): number {
  return typeof v === "number" && v >= 1 && limit >= 1 ? Math.trunc(Math.min(v, limit)) : 0; // NaN fails both tests
}

/** The most tokens the answer to `body` may have: its options.num_predict, or maxOut without one. */
function outputLimit(body: Json, maxOut: number): number {
  const np = body.options?.num_predict;
  return typeof np === "number" && np >= 1 ? np : maxOut;
}

/**
 * Corrects the token counts of a node's final answer in place; an unusable one is removed.
 * @param answer the node's decoded answer or last stream chunk; anything but an object is left alone
 * @param body the request as sent to the node
 * @param promptBytes the size of that request in bytes; a token covers at least one byte of text
 * @param maxOut GATEWAY_MAX_OUTPUT_TOKENS
 */
export function boundNodeCounts(answer: Json, body: Json, promptBytes: number, maxOut: number): void {
  if (!answer || typeof answer !== "object") return;
  answer.eval_count = boundCount(answer.eval_count, outputLimit(body, maxOut)) || undefined;
  answer.prompt_eval_count = boundCount(answer.prompt_eval_count, promptBytes + PROMPT_OVERHEAD_TOKENS) || undefined;
}

/**
 * What one answer is charged with and shown as usage.
 * @param answer the final answer, already limited by boundNodeCounts
 * @param body the request as sent to the node
 * @param reply the text of the answer; together with the messages of `body` it gives the estimate where a count is missing
 * @returns [prompt tokens, reply tokens]. SECURITY: the estimate of the reply has the same limit as a count, so a node
 *   cannot use up a key's month with a text far longer than asked for (CWE-770).
 */
export function answerTokens(answer: Json, body: Json, reply: string, maxOut: number): [number, number] {
  return [answer.prompt_eval_count || estimateTokens(msgText(body.messages)),
    answer.eval_count || Math.min(estimateTokens(reply), outputLimit(body, maxOut))];
}

/** The most tokens a set of embedding inputs can have: one per byte of text and the few markers a model adds to each. */
export function embedTokenLimit(inputs: readonly string[]): number {
  const markers = 8;
  return inputs.reduce((n, s) => n + Buffer.byteLength(s) + markers, 0);
}
