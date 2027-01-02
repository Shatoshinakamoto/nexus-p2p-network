// POST /api/ui/chat/tools: sends a chat message whose model may use tools (src/lib/chat-tools.ts).
// SECURITY: authed() = session or API key, with CSRF and Origin checks for browser writes (CWE-352); the body has a
// strict shape (CWE-20); the gateway decides what the tools may do and where (docs/features/tool-places.md).
import { authed, readBody } from "@/lib/http";
import { chatToolsSchema, startChatTools } from "@/lib/chat-tools";

export const POST = authed(async (req, ctx) => startChatTools(ctx, await readBody(req, chatToolsSchema)));
