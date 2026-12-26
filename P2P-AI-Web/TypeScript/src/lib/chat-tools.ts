// A chat message whose model may use tools (docs/features/tool-places.md; roadmap TRC-6).
//
// The gateway does the work as an agent run. This file starts the run with the chat's own history, keeps an empty answer
// in the conversation whose id is the run's id, and fills that answer in when the run has ended. The page follows the
// run through /api/workspaces/runs/..., the same allow-listed routes as the Agent runs page, so the places, the calls
// and the approvals behave the same in both.
//
// Inputs / trust boundary: the browser names a gateway project, tools, shares and places; the gateway answers with the
// run. Both are untrusted here.
// Security controls:
//   - The gateway decides which tools exist, who may use them, where they may run and which calls wait for the user
//     (tool_route.go, NIST AC-3, OWASP LLM06). This file only checks shapes, with unknown fields refused (CWE-20).
//   - Signed with the user's own gateway key (src/lib/workspaces.ts), so a run is always the user's (CWE-639).
//   - An answer is read from the gateway and never from the browser, stored once, and metered once, also when two tabs
//     ask at the same moment (CWE-362).
//   - The rate limit and the token limits of the plain chat apply (CWE-770).
// Dependencies: zod for the shape check, as everywhere in this app.
import { z } from "zod";
import type { AuthContext } from "./auth";
import { openChat, storePrompt } from "./chat-store";
import { chatRateLimit } from "./completion";
import { get, now, run } from "./db";
import type { RunInput } from "./engine";
import { ApiError } from "./errors";
import { PLACES } from "./places";
import { applyProject } from "./projects";
import { estimatePromptTokens, makeUsage } from "./tokens";
import { assertWithinQuota, recordUsage } from "./usage";
import { callWorkspaces, mapWorkspaces } from "./workspaces";

const RUN_ID = /^run_[0-9a-f]{32}$/;

/** Body of POST /api/ui/chat/tools. */
export const chatToolsSchema = z.object({
  conversationId: z.string().max(64).nullable().default(null),
  projectId: z.string().max(64).nullable().default(null),
  model: z.string().min(1).max(120),
  prompt: z.string().min(1).max(32_000),
  use: z.object({
    project_id: z.string().regex(/^[0-9a-f]{32}$/),
    tools: z.array(z.string().regex(/^[a-z][a-z0-9_]{0,63}$/)).max(64),
    tool_shares: z.array(z.string().min(1).max(64)).max(16).optional(),
    tools_run_on: z.array(z.enum(PLACES.map((p) => p.id) as [string, ...string[]])).max(PLACES.length).optional(),
  }).strict().refine((u) => u.tools.length + (u.tool_shares?.length ?? 0) > 0, "choose at least one tool"),
}).strict();

type RunView = { id?: unknown; state?: unknown; result?: unknown; error?: { code?: unknown }; usage?: { prompt_tokens?: unknown; completion_tokens?: unknown }; created_at?: unknown };

/** Calls one allow-listed agent-run route as the user. */
async function gatewayRun(userId: string, method: "GET" | "POST", path: string[], body: string | null): Promise<Response> {
  const t = mapWorkspaces(path, method, new URLSearchParams());
  if (!t) throw new ApiError(404, "Not found", "not_found");
  if (body !== null && Buffer.byteLength(body) > t.maxBody) throw new ApiError(413, "This chat is too long for a run with tools; start a new one", "too_large");
  return callWorkspaces(userId, method, t, body);
}

/**
 * Starts a run for the next message of a chat.
 * @returns `{conversationId, runId}`, or the gateway's refusal as it is (a short message and code).
 * @throws ApiError 404 for somebody else's conversation or project, 429 over a limit, 502 for a strange answer.
 * Security: nothing is stored when the gateway refuses, so a refused start leaves no empty message behind.
 */
export async function startChatTools(ctx: AuthContext, b: z.infer<typeof chatToolsSchema>): Promise<Response> {
  chatRateLimit(ctx);
  const chat = openChat(ctx.id, b);
  const input: RunInput = applyProject<RunInput>(chat.project, { model: b.model, messages: chat.messages });
  assertWithinQuota(ctx.id, estimatePromptTokens(input.messages) + (input.maxTokens ?? 512));
  const res = await gatewayRun(ctx.id, "POST", ["runs"], JSON.stringify({
    ...b.use, model: b.model, messages: input.messages.map((m) => ({ role: m.role, content: m.content })),
    ...(input.temperature !== undefined ? { temperature: input.temperature } : {}),
    ...(input.maxTokens !== undefined ? { max_tokens: input.maxTokens } : {}),
    // SECURITY: the project's licence rules go with a run with tools as with every other chat; the gateway enforces them.
    ...(input.licence ? { licence: input.licence } : {}),
  }));
  if (!res.ok) return res;
  const { id } = (await res.json()) as RunView;
  // SECURITY: the id becomes a key of this database and part of a path, so only the exact form is accepted (CWE-20).
  if (typeof id !== "string" || !RUN_ID.test(id)) throw new ApiError(502, "The gateway's answer was not understood", "gateway_error");
  const conversationId = storePrompt(ctx.id, b.conversationId, chat.projectId, b.model, b.prompt);
  run("INSERT INTO messages(id,conversation_id,role,content,created_at) VALUES(?,?,?,?,?)", id, conversationId, "assistant", "", now());
  return Response.json({ conversationId, runId: id }, { headers: { "Cache-Control": "no-store" } });
}

const count = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);

/** The text to keep for a run that has ended; null while it works. */
export function runAnswer(r: RunView): string | null {
  if (r.state === "completed") return (typeof r.result === "string" ? r.result : JSON.stringify(r.result ?? "", null, 2)) || "(The model gave no answer.)";
  if (r.state === "cancelled") return "(Stopped before there was an answer.)";
  if (r.state === "failed") {
    const code = r.error?.code;
    return `(The run failed${typeof code === "string" && /^[a-z_]{1,40}$/.test(code) ? `: ${code.replaceAll("_", " ")}` : ""}.)`;
  }
  return null;
}

/**
 * Stores the answer of a chat's run when the run has ended.
 * @param runId id from startChatTools(). @returns `{done, content}`; content is null while the run works.
 * @throws ApiError 404 when no conversation of this user holds the run.
 */
export async function collectChatTools(ctx: AuthContext, runId: string): Promise<{ done: boolean; content: string | null }> {
  const m = get<{ content: string; conversation_id: string; project_id: string | null; model: string | null }>(
    "SELECT m.content, m.conversation_id, c.project_id, c.model FROM messages m JOIN conversations c ON c.id=m.conversation_id WHERE m.id=? AND m.role='assistant' AND c.user_id=?", runId, ctx.id);
  if (!RUN_ID.test(runId) || !m) throw new ApiError(404, "Not found", "not_found");
  if (m.content !== "") return { done: true, content: m.content };
  const res = await gatewayRun(ctx.id, "GET", ["runs", runId], null);
  let r: RunView = {};
  let content: string | null;
  if (res.status === 404) content = "(The gateway no longer has this run.)"; // old runs are removed there; do not wait for ever
  else if (!res.ok) throw new ApiError(502, "The gateway did not say how the run ended", "gateway_error");
  else { r = (await res.json()) as RunView; content = runAnswer(r); }
  if (content === null) return { done: false, content: null };
  // SECURITY: only the request that fills the empty answer meters the run, so it is never counted twice (CWE-362).
  if (run("UPDATE messages SET content=? WHERE id=? AND content=''", content, runId).changes) {
    run("UPDATE conversations SET updated_at=? WHERE id=?", now(), m.conversation_id);
    const usage = makeUsage(count(r.usage?.prompt_tokens), count(r.usage?.completion_tokens));
    const started = count(r.created_at) * 1000;
    if (usage.total_tokens > 0) recordUsage({ userId: ctx.id, projectId: m.project_id, apiKeyId: ctx.apiKeyId, model: m.model ?? "unknown", usage, durationMs: started ? Math.max(0, now() - started) : 0, source: "web" });
  }
  return { done: true, content };
}
