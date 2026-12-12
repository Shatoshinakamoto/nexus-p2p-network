// Route-handler helpers: auth, CSRF/Origin checks, body-size limit, zod validation, uniform errors.
// SECURITY: CSRF (CWE-352) via Origin check + double-submit token for cookie sessions; bearer API keys are
// CSRF-immune. Errors never leak internals (CWE-209). Input is schema-validated (ASVS V5).
import { z } from "zod";
import { ApiError } from "./errors";
import { authenticate, requireRole, type AuthContext } from "./auth";
import { config } from "./config";
import { safeEqual } from "./crypto";
import { rateLimit } from "./ratelimit";
import { mfaEnabled } from "./mfa";
import type { Role } from "./types";
import { logError } from "./log";

export function json(data: unknown, status = 200, headers: Record<string, string | string[]> = {}) {
  const h = new Headers({ "Content-Type": "application/json", "Cache-Control": "no-store" });
  for (const [k, v] of Object.entries(headers)) for (const x of Array.isArray(v) ? v : [v]) h.append(k, x);
  return new Response(JSON.stringify(data), { status, headers: h });
}

export function errorResponse(e: unknown): Response {
  if (e instanceof ApiError) return json({ error: { message: e.message, code: e.code } }, e.status, e.headers);
  if (e instanceof z.ZodError) {
    return json({ error: { message: "Invalid request", code: "invalid_request", issues: e.issues.map((i) => ({ path: i.path.join("."), message: i.message })) } }, 400);
  }
  logError("[api] unhandled error", e instanceof Error ? e.message : e);
  return json({ error: { message: "Internal server error", code: "internal" } }, 500);
}

export function clientIp(req: Request): string {
  if (config.trustProxy) {
    const xf = req.headers.get("x-forwarded-for");
    if (xf) return xf.split(",")[0].trim();
  }
  return "direct";
}

export async function readBody<T extends z.ZodTypeAny>(req: Request, schema: T): Promise<z.infer<T>> {
  const len = Number(req.headers.get("content-length") ?? 0);
  if (len > config.maxBodyBytes) throw new ApiError(413, "Request body too large", "too_large");
  const text = await req.text();
  if (text.length > config.maxBodyBytes) throw new ApiError(413, "Request body too large", "too_large");
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new ApiError(400, "Body must be valid JSON", "invalid_json");
  }
  return schema.parse(data);
}

function assertCsrf(req: Request, ctx: AuthContext) {
  if (ctx.via !== "session" || ["GET", "HEAD", "OPTIONS"].includes(req.method)) return;
  assertSameOrigin(req);
  const token = req.headers.get("x-csrf-token") ?? "";
  if (!token || !ctx.csrf || !safeEqual(token, ctx.csrf)) throw new ApiError(403, "Missing or invalid CSRF token", "csrf");
}

/** Rejects state-changing browser requests whose Origin is present and not this host (also "null"/malformed). */
export function assertSameOrigin(req: Request) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return;
  const origin = req.headers.get("origin");
  if (origin === null) return; // non-browser clients; cookie flows additionally need the CSRF token
  let originHost: string;
  try { originHost = new URL(origin).host; } catch { throw new ApiError(403, "Cross-origin request blocked", "csrf_origin"); }
  if (originHost !== req.headers.get("host")) throw new ApiError(403, "Cross-origin request blocked", "csrf_origin");
}

type Ctx<P> = { params: Promise<P> };
type Opts = { role?: Role; limit?: { perMin: number } };

/** Wraps a handler with authentication, role check, CSRF and a light per-user rate limit. */
export function authed<P = Record<string, never>>(handler: (req: Request, ctx: AuthContext, params: P) => Promise<Response> | Response, opts: Opts = {}) {
  return async (req: Request, route: Ctx<P>): Promise<Response> => {
    try {
      const ctx = requireRole(authenticate(req), opts.role);
      // SECURITY: with MFA_REQUIRE_ADMIN=true, privileged APIs need an admin who has turned MFA on
      // (NIST SP 800-53 IA-2(1); ASVS V2.2). Checked on every request, also for admin API keys.
      if (opts.role === "admin" && config.mfaRequireAdmin && !mfaEnabled(ctx.id)) {
        throw new ApiError(403, "Turn on two-factor authentication to use admin features", "mfa_required");
      }
      assertCsrf(req, ctx);
      rateLimit(`api:${ctx.id}`, opts.limit?.perMin ?? 240, 60_000);
      return await handler(req, ctx, await route.params);
    } catch (e) {
      return errorResponse(e);
    }
  };
}

/** Wraps an unauthenticated handler (login/register/public stats) with IP-based throttling. */
export function open<P = Record<string, never>>(handler: (req: Request, params: P) => Promise<Response> | Response, perMin = 60, bucket = "open") {
  return async (req: Request, route: Ctx<P>): Promise<Response> => {
    try {
      rateLimit(`${bucket}:${clientIp(req)}`, perMin, 60_000);
      return await handler(req, await route.params);
    } catch (e) {
      return errorResponse(e);
    }
  };
}
