// POST /api/ui/chat/tools/{run}: stores and returns the answer of a chat's run with tools, once it has ended.
// A POST, because it writes to the conversation: authed() then asks for the CSRF token (CWE-352).
// SECURITY: the run must belong to a conversation of the signed-in user (CWE-639); the answer comes from the gateway.
import { authed, json } from "@/lib/http";
import { collectChatTools } from "@/lib/chat-tools";

export const POST = authed<{ run: string }>(async (_req, ctx, { run }) => json(await collectChatTools(ctx, run)));
