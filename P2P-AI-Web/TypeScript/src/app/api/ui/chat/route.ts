// Web chat endpoint (Server-Sent Events): streams stage progress + ETA + tokens, persists the conversation.
import { z } from "zod";
import { run, uid, now } from "@/lib/db";
import { openChat, storePrompt } from "@/lib/chat-store";
import { authed, readBody } from "@/lib/http";
import { ApiError } from "@/lib/errors";
import { startRun } from "@/lib/completion";
import { applyProject } from "@/lib/projects";
import type { StreamEvent } from "@/lib/types";
import { logError } from "@/lib/log";

const schema = z.object({
  conversationId: z.string().max(64).nullable().default(null),
  projectId: z.string().max(64).nullable().default(null),
  model: z.string().min(1).max(120),
  prompt: z.string().min(1).max(32_000),
});

export const POST = authed(async (req, ctx) => {
  const b = await readBody(req, schema);
  const { projectId, project, messages } = openChat(ctx.id, b);

  // Admission (rate limit, quota, capacity) happens here so failures are proper HTTP errors, not mid-stream.
  // applyProject puts the project's instructions first and fills in its temperature and output length (same rules as
  // the compatible APIs, src/lib/projects.ts).
  const stream = startRun(ctx, applyProject(project, { model: b.model, messages }), { projectId, source: "web" });

  const conversationId = storePrompt(ctx.id, b.conversationId, projectId, b.model, b.prompt);

  const enc = new TextEncoder();
  const body = new ReadableStream({
    async start(controller) {
      const send = (ev: StreamEvent) => controller.enqueue(enc.encode(`data: ${JSON.stringify(ev)}\n\n`));
      let out = "";
      let stats: StreamEvent | null = null;
      try {
        for await (const ev of stream) {
          if (ev.type === "token") out += ev.text;
          if (ev.type === "done") {
            stats = ev;
            const messageId = uid();
            run("INSERT INTO messages(id,conversation_id,role,content,stats,created_at) VALUES(?,?,?,?,?,?)", messageId, conversationId, "assistant", out, JSON.stringify(ev.stats), now());
            run("UPDATE conversations SET model=?, updated_at=? WHERE id=?", b.model, now(), conversationId);
            send({ ...ev, conversationId, messageId });
            continue;
          }
          send(ev);
        }
      } catch (e) {
        const msg = e instanceof ApiError ? e.message : "The network could not complete this request";
        if (!(e instanceof ApiError)) logError("[chat] stream failed", e instanceof Error ? e.message : e);
        send({ type: "error", message: msg });
      } finally {
        if (!stats && out) run("INSERT INTO messages(id,conversation_id,role,content,created_at) VALUES(?,?,?,?,?)", uid(), conversationId, "assistant", out, now());
        try { controller.close(); } catch { /* client went away */ }
      }
    },
    cancel() { void stream.return(undefined); },
  });
  return new Response(body, { headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store", "X-Accel-Buffering": "no" } });
});
