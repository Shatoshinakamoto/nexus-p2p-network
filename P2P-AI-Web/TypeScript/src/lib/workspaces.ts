// Workspaces and agent runs: a narrow, allow-listed proxy from the signed-in user to the P2P-AI gateway's workspace
// API (/v1/spaces, docs/features/peer-spaces.md) and to the agent-run routes with the place picker
// (/v1/agents/runs, docs/features/tool-places.md).
//
// Inputs: the browser's request path, query and body (untrusted). Outputs: the gateway's JSON answer, or the bytes of
// a file that the user keeps in a workspace.
// Trust boundary: browser -> this server -> gateway -> provider. The gateway and the provider's broker enforce every
// limit; this file only decides WHICH gateway routes a user may reach and WHOSE key signs the call.
// Security controls:
//   - Allow-list of method+path shapes with strict id formats; anything else is a 404 and never reaches the gateway
//     (CWE-918, CWE-20). The operator's view (?all=true) is not reachable from here.
//   - Only known query names pass, re-encoded, so a value can never add another parameter or path (CWE-74).
//   - The user's OWN gateway key signs the call; without per-user keys the pages refuse to work (OWASP API1, CWE-639,
//     fail closed CWE-636).
//   - A file of a workspace is a stranger's content: it is always an attachment with a neutral type and a sandbox
//     policy, so it can never open as a page of this site (CWE-79, CWE-434).
//   - Request bodies are bounded; uploads are streamed and never kept here (CWE-400). Failures carry only the
//     gateway's short message and code (CWE-209).
// Dependencies: none beyond fetch.
import { ApiError } from "./errors";
import { config } from "./config";
import { gatewayEnabled } from "./gateway";
import { perUserKeysEnabled, userGatewayKey } from "./gateway-credentials";

const PID = "[0-9a-f]{32}";
const SPACE = "sp_[0-9a-f]{32}";
const SNAP = "snap_[0-9a-f]{32}";
const RUN = "run_[0-9a-f]{32}";
const KB = 1024;

/** How a route's body and answer travel. json: both are JSON; upload: raw bytes in, JSON out; download: raw bytes out. */
export type Flow = "json" | "upload" | "download";
/** A checked call: the gateway path, how it travels, its time limit and the largest JSON body. */
export type Target = { path: string; flow: Flow; timeoutMs: number; maxBody: number };

type Rule = { methods: string[]; re: RegExp; to: (m: RegExpMatchArray) => string; flow?: Flow; timeoutMs?: number; maxBody?: number; query?: string[] };

const MIN = 60_000;
const rules: Rule[] = [
  { methods: ["GET"], re: /^offers$/, to: () => "/v1/spaces/offers" },
  { methods: ["GET"], re: /^spaces$/, to: () => "/v1/spaces" },
  // A compose document may be 256 KiB, and JSON escapes make it larger.
  { methods: ["POST"], re: /^spaces$/, to: () => "/v1/spaces", maxBody: 512 * KB },
  { methods: ["GET", "DELETE"], re: new RegExp(`^spaces/(${SPACE})$`), to: (m) => `/v1/spaces/${m[1]}`, timeoutMs: MIN },
  // A command may run for 30 minutes; the gateway ends it at the limit that was asked for.
  { methods: ["POST"], re: new RegExp(`^spaces/(${SPACE})/exec$`), to: (m) => `/v1/spaces/${m[1]}/exec`, timeoutMs: 33 * MIN, maxBody: 256 * KB },
  { methods: ["POST"], re: new RegExp(`^spaces/(${SPACE})/(pause|resume|renew|preview)$`), to: (m) => `/v1/spaces/${m[1]}/${m[2]}`, timeoutMs: MIN },
  { methods: ["POST"], re: new RegExp(`^spaces/(${SPACE})/snapshot$`), to: (m) => `/v1/spaces/${m[1]}/snapshot`, timeoutMs: 6 * MIN },
  { methods: ["GET"], re: new RegExp(`^spaces/(${SPACE})/logs$`), to: (m) => `/v1/spaces/${m[1]}/logs`, timeoutMs: MIN, query: ["service"] },
  { methods: ["GET", "POST"], re: new RegExp(`^spaces/(${SPACE})/files$`), to: (m) => `/v1/spaces/${m[1]}/files`, timeoutMs: 2 * MIN, query: ["path"] },
  { methods: ["GET"], re: new RegExp(`^spaces/(${SPACE})/(file|archive)$`), to: (m) => `/v1/spaces/${m[1]}/${m[2]}`, flow: "download", timeoutMs: 60 * MIN, query: ["path"] },
  { methods: ["PUT"], re: new RegExp(`^spaces/(${SPACE})/file$`), to: (m) => `/v1/spaces/${m[1]}/file`, flow: "upload", timeoutMs: 60 * MIN, query: ["path", "executable"] },
  { methods: ["PUT"], re: new RegExp(`^spaces/(${SPACE})/archive$`), to: (m) => `/v1/spaces/${m[1]}/archive`, flow: "upload", timeoutMs: 60 * MIN, query: ["path", "format"] },
  { methods: ["DELETE"], re: new RegExp(`^spaces/(${SPACE})/file$`), to: (m) => `/v1/spaces/${m[1]}/file`, timeoutMs: 2 * MIN, query: ["path"] },
  { methods: ["DELETE"], re: new RegExp(`^snapshots/(${SNAP})$`), to: (m) => `/v1/spaces/snapshots/${m[1]}`, timeoutMs: 2 * MIN },
  // Agent runs with a choice of where the tools run.
  { methods: ["GET"], re: /^projects$/, to: () => "/v1/projects" },
  { methods: ["GET"], re: /^toolkits$/, to: () => "/v1/toolkits" },
  { methods: ["GET"], re: /^shares$/, to: () => "/v1/tool-shares" },
  { methods: ["GET"], re: /^runs$/, to: () => "/v1/agents/runs", query: ["project_id", "limit"] },
  { methods: ["POST"], re: /^runs$/, to: () => "/v1/agents/runs", maxBody: 256 * KB },
  { methods: ["GET"], re: new RegExp(`^runs/(${RUN})$`), to: (m) => `/v1/agents/runs/${m[1]}` },
  { methods: ["GET"], re: new RegExp(`^runs/(${RUN})/tools$`), to: (m) => `/v1/agents/runs/${m[1]}/tools` },
  { methods: ["GET", "POST"], re: new RegExp(`^runs/(${RUN})/approvals$`), to: (m) => `/v1/agents/runs/${m[1]}/approvals` },
  { methods: ["POST"], re: new RegExp(`^runs/(${RUN})/(places|cancel)$`), to: (m) => `/v1/agents/runs/${m[1]}/${m[2]}` },
];

/** Allowed values of the query names; a path is checked again by the gateway and by the provider's broker. */
const queryValues: Record<string, RegExp> = {
  path: /^[^\u0000-\u001f\u007f]{1,1024}$/,
  service: /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/,
  format: /^(tar\.gz|tar|zip)$/,
  executable: /^true$/,
  project_id: new RegExp(`^${PID}$`),
  limit: /^\d{1,3}$/,
};

/**
 * Maps a browser path (the segments after /api/workspaces/) and query to a gateway call.
 * @param segments path segments from the route; @param method HTTP method; @param query the browser's query.
 * @returns the call, or null when the shape or method is not allowed.
 * @throws ApiError 400 when a query value of a known name is malformed.
 * Security: allow-list only; ids must match their exact formats, unknown query names are dropped (CWE-20, CWE-918).
 */
export function mapWorkspaces(segments: string[], method: string, query: URLSearchParams): Target | null {
  const joined = segments.join("/");
  for (const r of rules) {
    const m = joined.match(r.re);
    if (!m || !r.methods.includes(method)) continue;
    const q = new URLSearchParams();
    for (const name of r.query ?? []) {
      const all = query.getAll(name);
      if (all.length === 0 || all[0] === "") continue;
      if (all.length > 1 || !queryValues[name].test(all[0])) throw new ApiError(400, `${name} is not valid`, "invalid_request");
      q.set(name, all[0]);
    }
    const tail = q.toString();
    return { path: r.to(m) + (tail ? `?${tail}` : ""), flow: r.flow ?? "json", timeoutMs: r.timeoutMs ?? 30_000, maxBody: r.maxBody ?? 16 * KB };
  }
  return null;
}

/** File name of the gateway's answer, reduced to harmless characters (header injection, CWE-113). */
function safeName(header: string | null): string {
  const raw = header?.match(/filename="?([^";]+)"?/)?.[1] ?? "file";
  return raw.replace(/[^A-Za-z0-9._ -]/g, "_").slice(0, 120) || "file";
}

/**
 * Makes a mapped call as the user and returns the answer for the browser.
 * @param userId authenticated user (precondition: authed() ran); @param method HTTP method; @param t from mapWorkspaces;
 * @param body JSON text, a byte stream for an upload, or null; @param signal ends the gateway call with the browser's.
 * @throws ApiError 503 when the gateway or per-user keys are not configured; 502 when the gateway cannot be reached.
 */
export async function callWorkspaces(userId: string, method: string, t: Target, body: string | ReadableStream<Uint8Array> | null, signal?: AbortSignal): Promise<Response> {
  if (!gatewayEnabled()) throw new ApiError(503, "No gateway is configured", "gateway_disabled");
  // SECURITY: only a per-user key keeps users' workspaces apart; refuse rather than fall back to a shared key (CWE-636).
  if (!perUserKeysEnabled()) throw new ApiError(503, "Workspaces need per-user gateway keys (GATEWAY_PER_USER_KEYS)", "per_user_keys_required");
  const key = await userGatewayKey(userId);
  const limit = AbortSignal.timeout(t.timeoutMs);
  const init: RequestInit & { duplex?: "half" } = {
    method,
    headers: { Authorization: `Bearer ${key}`, ...(body !== null ? { "Content-Type": t.flow === "upload" ? "application/octet-stream" : "application/json" } : {}) },
    body,
    redirect: "error", // SECURITY: the key never follows a redirect to another host (CWE-918)
    signal: signal ? AbortSignal.any([signal, limit]) : limit,
  };
  if (t.flow === "upload") init.duplex = "half"; // needed by fetch to stream a body
  let res: Response;
  try {
    res = await fetch(`${config.gatewayUrl}${t.path}`, init);
  } catch {
    if (limit.aborted) throw new ApiError(504, "It did not finish in time", "timeout");
    throw new ApiError(502, "Gateway unreachable", "gateway_unreachable");
  }
  if (res.ok && t.flow === "download") {
    return new Response(res.body, {
      status: 200,
      headers: {
        // SECURITY: never the provider's type; the browser saves the file and does not open it (CWE-79, CWE-434).
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename="${safeName(res.headers.get("content-disposition"))}"`,
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "Cache-Control": "no-store",
      },
    });
  }
  let data: unknown = null;
  try { data = await res.json(); } catch { /* not JSON */ }
  const answer = (status: number, v: unknown) => new Response(JSON.stringify(v), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  if (res.ok) return answer(res.status, data);
  const e = (data as { error?: { message?: unknown; code?: unknown } } | null)?.error;
  const message = typeof e?.message === "string" ? e.message.slice(0, 300) : "Gateway refused the request";
  const code = typeof e?.code === "string" && /^[a-z_]{1,40}$/.test(e.code) ? e.code : "gateway_error";
  // A gateway 401 means this app's key is bad, not the browser's session: report it as a bad gateway.
  return answer(res.status === 401 ? 502 : res.status, { error: { message, code } });
}
