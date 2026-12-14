// GET /api/auth/account/callback - the account service sends the browser back here with a sign-in code.
// Finishes the sign-in (src/lib/universal-accounts.ts finishLogin), starts a normal web session and goes to the app.
// SECURITY: every failure redirects to /login with a fixed error code from an allow-list, never the account service's
// text or the query (CWE-209, CWE-79, CWE-601: the redirect target is always this app's own path). The state cookie
// is cleared whatever happens (single use). Rate-limited per client address (CWE-307, CWE-770).
import { cookieHeaders, createSession, readCookie } from "@/lib/auth";
import { open } from "@/lib/http";
import { config } from "@/lib/config";
import { ApiError } from "@/lib/errors";
import { STATE_COOKIE, finishLogin } from "@/lib/universal-accounts";
import { logError } from "@/lib/log";

const CODES = new Set(["accounts_off", "account_cancelled", "account_state", "account_refused", "account_password_change", "account_disabled", "account_email_taken", "accounts_unreachable", "accounts_bad_answer"]);

export const GET = open(async (req) => {
  const secure = config.secureCookies ? "; Secure" : "";
  const clear = `${STATE_COOKIE}=; Path=/api/auth/account; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
  const back = (path: string, cookies: string[]) => {
    const h = new Headers({ Location: path, "Cache-Control": "no-store" });
    for (const c of cookies) h.append("Set-Cookie", c);
    return new Response(null, { status: 302, headers: h });
  };
  try {
    const { userId, created } = await finishLogin(new URL(req.url).searchParams, readCookie(req, STATE_COOKIE));
    const { token, csrf } = createSession(userId);
    return back(created ? "/app/welcome" : "/app", [clear, ...cookieHeaders(token, csrf)]);
  } catch (e) {
    const code = e instanceof ApiError && CODES.has(e.code) ? e.code : "account_failed";
    if (!(e instanceof ApiError)) logError("[universal-accounts] callback failed", e instanceof Error ? e.message : "error");
    return back(`/login?account_error=${code}`, [clear]);
  }
}, 20, "account-callback");
