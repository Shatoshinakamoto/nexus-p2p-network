// The stored side of a web chat, shared by the plain chat (api/ui/chat) and a chat with tools (src/lib/chat-tools.ts):
// find the conversation and its project, build the model's history, and store a new exchange.
//
// Inputs / trust boundary: conversation and project ids come from the browser.
// Security: every lookup is scoped by the signed-in user, so another user's id answers like an unknown one (OWASP
// API1, CWE-639). The history comes from the database, never from the browser. Bound parameters only (CWE-89).
// Dependencies: none beyond the project's database helper.
import { all, get, now, run, uid } from "./db";
import { ApiError } from "./errors";
import type { ProjectRow } from "./projects";
import type { ChatMessage } from "./types";

/** What the next message of a chat starts from. */
export type ChatContext = { projectId: string | null; project?: ProjectRow; messages: ChatMessage[] };

/**
 * Loads what the model gets for the next message: the last 30 stored messages and the new prompt.
 * @param userId signed-in user; @param b ids as the browser sent them, and the prompt.
 * @throws ApiError 404 for a conversation or project that is not the user's own.
 */
export function openChat(userId: string, b: { conversationId: string | null; projectId: string | null; prompt: string }): ChatContext {
  let projectId = b.projectId;
  if (b.conversationId) {
    const c = get<{ project_id: string | null }>("SELECT project_id FROM conversations WHERE id=? AND user_id=?", b.conversationId, userId);
    if (!c) throw new ApiError(404, "Conversation not found", "not_found");
    projectId = c.project_id;
  }
  const project = projectId ? get<ProjectRow>("SELECT * FROM projects WHERE id=? AND owner_id=?", projectId, userId) : undefined;
  if (projectId && !project) throw new ApiError(404, "Project not found", "not_found");
  // An empty answer belongs to a run with tools that has not ended yet; the model learns nothing from it.
  const history = b.conversationId
    ? all<ChatMessage>("SELECT role,content FROM messages WHERE conversation_id=? AND role IN ('user','assistant') AND content<>'' ORDER BY created_at, rowid", b.conversationId).slice(-30)
    : [];
  return { projectId, project, messages: [...history, { role: "user", content: b.prompt }] };
}

/**
 * Stores the user's message, in a new conversation when there is none yet.
 * @param conversationId a conversation that openChat() accepted for this user, or null.
 * @returns the id of the conversation.
 */
export function storePrompt(userId: string, conversationId: string | null, projectId: string | null, model: string, prompt: string): string {
  const id = conversationId ?? uid();
  if (!conversationId) {
    run("INSERT INTO conversations(id,user_id,project_id,title,model,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", id, userId, projectId, prompt.replace(/\s+/g, " ").slice(0, 60), model, now(), now());
  }
  run("INSERT INTO messages(id,conversation_id,role,content,created_at) VALUES(?,?,?,?,?)", uid(), id, "user", prompt, now());
  return id;
}
