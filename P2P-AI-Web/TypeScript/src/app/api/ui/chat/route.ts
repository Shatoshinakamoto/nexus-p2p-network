// Web chat endpoint (Server-Sent Events): streams stage progress + ETA + tokens, persists the conversation.
import { z } from "zod";
import { all, get, run, uid, now } from "@/lib/db";
import { authed, readBody } from "@/lib/http";
import { ApiError } from "@/lib/errors";
import { startRun } from "@/lib/completion";
import { applyProject, type ProjectRow } from "@/lib/projects";
import type { ChatMessage, StreamEvent } from "@/lib/types";
import { logError } from "@/lib/log";

const schema = z.object({
  conversationId: z.string().max(64).nullable().default(null),
  projectId: z.string().max(64).nullable().default(null),
  model: z.string().min(1).max(120),
  prompt: z.string().min(1).max(32_000),
});

export const POST = authed(async (req, ctx) => {
  const b = await readBody(req, schema);
  let convId = b.conversationId;
  let projectId = b.projectId;
  if (convId) {
    const c = get<{ project_id: string | null }>("SELECT project_id FROM conversations WHERE id=? AND user_id=?", convId, ctx.id);
    if (!c) throw new ApiError(404, "Conversation not found", "not_found");
    projectId = c.project_id;
  }
  const project = projectId ? get<ProjectRow>("SELECT * FROM projects WHERE id=? AND owner_id=?", projectId, ctx.id) : undefined;
  if (projectId && !project) throw new ApiError(404, "Project not found", "not_found");

  const history = convId
    ? all<{ role: "user" | "assistant"; content: string }>("SELECT role,content FROM messages WHERE conversation_id=? AND role IN ('user','assistant') ORDER BY created_at, rowid", convId).slice(-30)
    : [];
  const messages: ChatMessage[] = [...history, { role: "user", content: b.prompt }];

  // Admission (rate limit, quota, capacity) happens here so failures are proper HTTP errors, not mid-stream.
  // applyProject puts the project's instructions first and fills in its temperature and output length (same rules as
  // the compatible APIs, src/lib/projects.ts).
  const stream = startRun(ctx, applyProject(project, { model: b.model, messages }), { projectId, source: "web" });

  if (!convId) {
    convId = uid();
    run("INSERT INTO conversations(id,user_id,project_id,title,model,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", convId, ctx.id, projectId, b.prompt.replace(/\s+/g, " ").slice(0, 60), b.model, now(), now());
  }
  const conversationId = convId;
  run("INSERT INTO messages(id,conversation_id,role,content,created_at) VALUES(?,?,?,?,?)", uid(), conversationId, "user", b.prompt, now());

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
