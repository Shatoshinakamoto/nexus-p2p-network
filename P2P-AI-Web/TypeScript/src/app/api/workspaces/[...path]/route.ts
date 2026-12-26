// /api/workspaces/*: allow-listed proxy to the gateway's workspace and agent-run routes as the signed-in user
// (src/lib/workspaces.ts).
// SECURITY: authed() = session or API key, CSRF and Origin checks for browser writes; the path and the query are
// matched against an allow-list; JSON bodies are bounded while they are read (CWE-400) and must be objects (CWE-20);
// an upload is passed on as a stream, and the gateway stops it at the workspace's own disk limit (CWE-352, CWE-918).
import { authed } from "@/lib/http";
import { ApiError } from "@/lib/errors";
import { callWorkspaces, mapWorkspaces } from "@/lib/workspaces";

type P = { path: string[] };

/**
 * Reads a JSON object body of at most `max` bytes and returns its text.
 * @throws ApiError 413 when it is larger, 400 when it is not a JSON object.
 */
async function jsonText(req: Request, max: number): Promise<string> {
  const reader = req.body?.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) { await reader.cancel(); throw new ApiError(413, "Request body too large", "too_large"); }
    parts.push(value);
  }
  const text = Buffer.concat(parts).toString("utf8") || "{}";
  let v: unknown;
  try { v = JSON.parse(text); } catch { throw new ApiError(400, "Body must be valid JSON", "invalid_json"); }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new ApiError(400, "Body must be a JSON object", "invalid_request");
  return JSON.stringify(v);
}

async function handle(req: Request, userId: string, p: P): Promise<Response> {
  const t = mapWorkspaces(p.path, req.method, new URL(req.url).searchParams);
  if (!t) throw new ApiError(404, "Not found", "not_found");
  let body: string | ReadableStream<Uint8Array> | null = null;
  if (t.flow === "upload") body = req.body ?? "";
  else if (req.method === "POST" || req.method === "PUT") body = await jsonText(req, t.maxBody);
  return callWorkspaces(userId, req.method, t, body, req.signal);
}

export const GET = authed<P>((req, ctx, p) => handle(req, ctx.id, p));
export const POST = authed<P>((req, ctx, p) => handle(req, ctx.id, p));
export const PUT = authed<P>((req, ctx, p) => handle(req, ctx.id, p));
export const DELETE = authed<P>((req, ctx, p) => handle(req, ctx.id, p));
