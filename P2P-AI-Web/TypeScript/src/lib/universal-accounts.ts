// Universal P2P-AI accounts in the web app (ADR-030 phase A3): "Sign in with a P2P-AI account".
//
// Purpose: a person signs in to this web app with the account they keep at a P2P-AI account service (the "home",
// P2P-AI-Gateways/Go/cmd/p2p-accounts) instead of a password kept here. The web app then talks to its gateway with
// that account's own 5-minute tokens, so the gateway sees the person's account (its own user key, rate limits, caps
// and audit there), not a key the web app made for them.
//
// Flow (OAuth 2.0 authorization code with PKCE, RFC 6749 4.1 and RFC 7636, as a public web client):
//   GET /api/auth/account/start     -> random state + PKCE verifier; the state is kept as a short-lived HttpOnly
//                                      cookie and, hashed, in account_logins with the sealed verifier
//                                   -> 302 to <home>/authorize
//   GET /api/auth/account/callback  -> state from the query must equal the cookie (login CSRF, RFC 6749 10.12) and
//                                      be a live, unused row; the code is exchanged at <home>/token with the
//                                      verifier; GET <home>/v1/me gives the account's id, email and name; the
//                                      account's local user is found or created; its refresh token is sealed and
//                                      stored; a normal web session starts
//   chat, artifacts, experimental   -> accountGatewayToken(user) refreshes for a gateway token (resource = the
//                                      gateway's id, scope chat), one refresh at a time per user, cached until a
//                                      minute before it expires
//
// Inputs and trust boundaries:
//   * Query values from the browser at the callback (untrusted): allow-listed lengths and characters (CWE-20).
//   * Answers from the home (server to server, over https): parsed with bounded size and checked fields; their text
//     is never shown to the browser (CWE-209).
//   * Operator settings: WEB_ACCOUNTS_HOME, WEB_ACCOUNTS_CLIENT_ID, WEB_ACCOUNTS_REDIRECT_URL, WEB_ACCOUNTS_GATEWAY_ID,
//     WEB_DATA_KEY[_FILE] (docs/configuration/web-env.md, docs/features/web-account-sign-in.md).
//
// Security controls:
//   * Off unless all four settings and a data key are set (deny by default, NIST CM-7); a bad setting is refused at
//     first use and logged without its value (CWE-532).
//   * The home must be https; plain http only for a loopback address (INSECURE — DEV ONLY), the same rule the
//     gateway and account service use (CWE-319). Only that one configured origin is ever contacted (CWE-918), with
//     redirects refused (CWE-601) and bounded time and size (CWE-400).
//   * PKCE S256 with a 256-bit verifier and a 256-bit state, both from the CSPRNG (CWE-330); the state is bound to
//     the browser by an HttpOnly, SameSite=Lax cookie and is single use with a 10-minute life (CWE-352, CWE-294).
//   * Refresh tokens are sealed with AES-256-GCM bound to the user id (secretbox.ts; NIST SC-28, CWE-312); the home
//     rotates them on each use, and a refresh is never run twice at once for one user, because the home ends a
//     session whose old refresh token comes back (replay protection) (CWE-362).
//   * No account takeover by e-mail: a new account sign-in never joins a local user that signed up with a password;
//     linking existing users is ADR-030 phase A6. Account users are role "user" only (CWE-269, NIST AC-6).
//   * A failed refresh ends the person's web sessions at once (CWE-613).
//   * Audit records hold the local user id and the account id only, never tokens (NIST AU-2, CWE-532).
// Dependencies: none beyond Node and this app's own modules (fetch, node:crypto).
import { createHash } from "node:crypto";
import { audit, db, get, now, run, uid } from "./db";
import { randomToken, safeEqual } from "./crypto";
import { dataKey, open, seal } from "./secretbox";
import { ApiError } from "./errors";
import { destroyUserSessions } from "./auth";
import { logError } from "./log";

/** The state cookie (path-scoped to the account routes). */
export const STATE_COOKIE = "p2p_acct_state";
/** How long a started sign-in stays valid (the home's own sign-in page needs a few minutes at most). */
export const LOGIN_TTL_MS = 10 * 60_000;
const HOME_TIMEOUT_MS = 10_000;
const MAX_HOME_ANSWER = 64 * 1024;
/** Refresh a gateway token this long before it expires (tokens live 5 minutes). */
const EARLY_MS = 60_000;
const SCOPES = "account chat";

export type AccountsConfig = { home: string; clientId: string; redirect: string; gatewayId: string };

/**
 * Reads and checks the four WEB_ACCOUNTS_* settings.
 * @param env the environment (process.env; a parameter for tests)
 * @returns the settings, or null when the feature is off (none set)
 * @throws Error naming the bad setting (never its value) when some are set but not valid
 * Security: allow-lists every value (CWE-20); https only, except loopback http for development (CWE-319).
 */
export function readAccountsConfig(env: Record<string, string | undefined> = process.env): AccountsConfig | null {
  const home = (env.WEB_ACCOUNTS_HOME || "").trim().replace(/\/+$/, "");
  const clientId = (env.WEB_ACCOUNTS_CLIENT_ID || "").trim();
  const redirect = (env.WEB_ACCOUNTS_REDIRECT_URL || "").trim();
  const gatewayId = (env.WEB_ACCOUNTS_GATEWAY_ID || "").trim();
  if (!home && !clientId && !redirect && !gatewayId) return null;
  if (!home || !clientId || !redirect || !gatewayId) throw new Error("WEB_ACCOUNTS_HOME, WEB_ACCOUNTS_CLIENT_ID, WEB_ACCOUNTS_REDIRECT_URL and WEB_ACCOUNTS_GATEWAY_ID must be set together");
  if (!originOk(home, true)) throw new Error("WEB_ACCOUNTS_HOME must be an https URL without user info, query or fragment (http only for a loopback address)");
  // SECURITY: the account service's own client id rule (3-64 of a-z, 0-9, '-').
  if (!/^[a-z0-9-]{3,64}$/.test(clientId)) throw new Error("WEB_ACCOUNTS_CLIENT_ID must be 3-64 characters of a-z, 0-9 and '-'");
  if (!originOk(redirect, false) || !new URL(redirect).pathname.endsWith("/api/auth/account/callback")) {
    throw new Error("WEB_ACCOUNTS_REDIRECT_URL must be this app's https URL ending in /api/auth/account/callback (http only for a loopback address)");
  }
  // SECURITY: the gateway id rule of the account service and gateway (accounts.ValidAudience).
  if (!/^[a-z0-9._:-]{3,128}$/.test(gatewayId)) throw new Error("WEB_ACCOUNTS_GATEWAY_ID must be the gateway's GATEWAY_ID (3-128 of a-z, 0-9, '.', '_', ':', '-')");
  return { home, clientId, redirect, gatewayId };
}

/** True for an https URL (or http on a loopback IP literal) with no user info, query or fragment. */
function originOk(raw: string, allowPath: boolean): boolean {
  if (raw.length > 512) return false;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.username || u.password || u.search || u.hash || (!allowPath && u.pathname === "/")) return false;
  if (u.protocol === "https:") return true;
  // SECURITY-WARNING: plain http only for this machine (tests and the volunteer setup's website on
  // 127.0.0.1), INSECURE — DEV ONLY; a code or token never crosses a network in clear text (CWE-319).
  return u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "[::1]");
}

let cached: { raw: string; cfg: AccountsConfig | null; error: boolean } | undefined;

/** The checked settings, or null when off or invalid (an invalid set is logged once, without values). */
export function accountsConfig(): AccountsConfig | null {
  const raw = ["HOME", "CLIENT_ID", "REDIRECT_URL", "GATEWAY_ID"].map((k) => process.env[`WEB_ACCOUNTS_${k}`] || "").join("\u0000");
  if (cached?.raw !== raw) {
    try {
      cached = { raw, cfg: readAccountsConfig(), error: false };
    } catch (e) {
      logError(`[universal-accounts] off: ${e instanceof Error ? e.message : "bad settings"}`);
      cached = { raw, cfg: null, error: true };
    }
  }
  return cached.cfg;
}

/** Whether "Sign in with a P2P-AI account" is offered: valid settings and a data key for the refresh tokens. */
export const accountsEnabled = () => accountsConfig() !== null && dataKey() !== null;

const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const b64u = (b: Buffer) => b.toString("base64url");
const aad = (userId: string) => `account-refresh:${userId}`;

let tableReady = false;
/** Creates the two tables this module uses (once per process; IF NOT EXISTS keeps older databases working). */
function ensureTables() {
  if (tableReady) return;
  db().exec(`
CREATE TABLE IF NOT EXISTS account_logins (
  state_hash TEXT PRIMARY KEY, verifier_enc TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS account_links (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, home TEXT NOT NULL, account_id TEXT NOT NULL,
  refresh_enc TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE (home, account_id));`);
  tableReady = true;
}

/**
 * Starts a sign-in: makes the state and PKCE pair and returns where to send the browser.
 * @returns the home's /authorize URL and the state for the cookie
 * @throws ApiError 404 when the feature is off
 */
export function startLogin(): { url: string; state: string } {
  const cfg = accountsConfig();
  if (!cfg || !dataKey()) throw new ApiError(404, "Account sign-in is not set up here", "accounts_off");
  ensureTables();
  // SECURITY: 256-bit values from the CSPRNG (CWE-330); the verifier is 43 characters, inside RFC 7636's 43-128.
  const state = randomToken(32);
  const verifier = randomToken(32);
  const challenge = b64u(createHash("sha256").update(verifier).digest());
  run("DELETE FROM account_logins WHERE expires_at < ?", now());
  run("INSERT INTO account_logins(state_hash,verifier_enc,expires_at) VALUES(?,?,?)", hash(state), seal(verifier, `account-login:${hash(state)}`), now() + LOGIN_TTL_MS);
  const q = new URLSearchParams({ response_type: "code", client_id: cfg.clientId, redirect_uri: cfg.redirect, state, code_challenge: challenge, code_challenge_method: "S256", scope: SCOPES });
  return { url: `${cfg.home}/authorize?${q}`, state };
}

/** POST/GET to the configured home only, with bounded time and size; no redirects (CWE-918, CWE-601, CWE-400). */
async function home(path: string, init: { form?: Record<string, string>; bearer?: string } = {}): Promise<{ status: number; body: Record<string, unknown> }> {
  const cfg = accountsConfig();
  if (!cfg) throw new ApiError(404, "Account sign-in is not set up here", "accounts_off");
  let res: Response;
  try {
    res = await fetch(`${cfg.home}${path}`, {
      method: init.form ? "POST" : "GET",
      headers: { ...(init.form ? { "content-type": "application/x-www-form-urlencoded" } : {}), ...(init.bearer ? { authorization: `Bearer ${init.bearer}` } : {}) },
      body: init.form ? new URLSearchParams(init.form).toString() : undefined,
      redirect: "error",
      signal: AbortSignal.timeout(HOME_TIMEOUT_MS),
    });
  } catch {
    throw new ApiError(502, "The account service could not be reached", "accounts_unreachable");
  }
  const text = await res.text();
  if (text.length > MAX_HOME_ANSWER) throw new ApiError(502, "The account service sent an unexpected answer", "accounts_bad_answer");
  let body: Record<string, unknown> = {};
  try {
    const j = JSON.parse(text || "{}");
    if (j && typeof j === "object" && !Array.isArray(j)) body = j as Record<string, unknown>;
  } catch {
    // body stays empty: treated as an unexpected answer by the callers
  }
  return { status: res.status, body };
}

const str = (v: unknown, re: RegExp) => (typeof v === "string" && re.test(v) ? v : null);
const TOKEN_RE = /^[A-Za-z0-9._~+/=-]{16,4096}$/;

/**
 * Finishes a sign-in at the callback.
 * @param query the callback URL's search parameters (untrusted)
 * @param cookieState the state cookie's value (untrusted), or null
 * @returns the local user id to start a session for
 * @throws ApiError with a fixed code; the route turns it into a /login?account_error=<code> redirect
 */
export async function finishLogin(query: URLSearchParams, cookieState: string | null): Promise<{ userId: string; created: boolean }> {
  const cfg = accountsConfig();
  if (!cfg || !dataKey()) throw new ApiError(404, "Account sign-in is not set up here", "accounts_off");
  ensureTables();
  if (query.get("error")) throw new ApiError(400, "Sign-in was cancelled", "account_cancelled");
  const state = str(query.get("state"), /^[A-Za-z0-9_-]{43}$/);
  const code = str(query.get("code"), /^[!-~]{8,512}$/);
  // SECURITY: the state must be the one this browser started with (login CSRF, RFC 6749 10.12), constant time.
  if (!state || !code || !cookieState || !safeEqual(state, cookieState)) throw new ApiError(400, "The sign-in link is not valid", "account_state");
  // SECURITY: single use; the row is deleted before the code is spent, so a replayed callback finds nothing (CWE-294).
  const row = get<{ verifier_enc: string; expires_at: number }>("SELECT verifier_enc,expires_at FROM account_logins WHERE state_hash=?", hash(state));
  run("DELETE FROM account_logins WHERE state_hash=?", hash(state));
  const verifier = row && row.expires_at >= now() ? open(row.verifier_enc, `account-login:${hash(state)}`) : null;
  if (!verifier) throw new ApiError(400, "The sign-in link has expired", "account_state");

  const tok = await home("/token", { form: { grant_type: "authorization_code", code, code_verifier: verifier, client_id: cfg.clientId, redirect_uri: cfg.redirect, resource: cfg.home } });
  const refresh = str(tok.body.refresh_token, TOKEN_RE);
  const access = str(tok.body.access_token, TOKEN_RE);
  const accountId = str(tok.body.account_id, /^[A-Za-z0-9._@:-]{3,200}$/);
  if (tok.status !== 200 || !refresh || !access || !accountId) throw new ApiError(502, "The account service refused the sign-in", "account_refused");
  if (tok.body.password_change_required === true) {
    await revokeRefresh(refresh);
    throw new ApiError(400, "Pick your own password at the account service first", "account_password_change");
  }
  const me = await home("/v1/me", { bearer: access });
  // SECURITY: the profile must be the account the token was issued for (CWE-345).
  const email = str(me.body.email, /^[^\s@<>"]{1,64}@[^\s@<>"]{1,190}$/)?.toLowerCase() ?? null;
  if (me.status !== 200 || me.body.id !== accountId || !email || me.body.disabled === true) {
    await revokeRefresh(refresh);
    throw new ApiError(502, "The account service sent an unexpected answer", "account_refused");
  }
  const rawName = typeof me.body.name === "string" ? me.body.name.replace(/[\u0000-\u001f\u007f<>]/g, "").trim().slice(0, 80) : "";
  const name = rawName || email.split("@")[0].slice(0, 80);

  const sealedFor = (userId: string) => seal(refresh, aad(userId));
  const linked = get<{ user_id: string; disabled: number }>("SELECT l.user_id, u.disabled FROM account_links l JOIN users u ON u.id=l.user_id WHERE l.home=? AND l.account_id=?", cfg.home, accountId);
  if (linked) {
    if (linked.disabled) {
      await revokeRefresh(refresh);
      throw new ApiError(403, "This account is disabled here", "account_disabled");
    }
    run("UPDATE account_links SET refresh_enc=? WHERE user_id=?", sealedFor(linked.user_id), linked.user_id);
    tokens.delete(linked.user_id);
    audit(linked.user_id, "login_account", `account=${accountId}`);
    return { userId: linked.user_id, created: false };
  }
  // SECURITY: never join a local password user by e-mail (that would let whoever controls an account service take
  // over local users, CWE-287); linking comes with ADR-030 phase A6.
  if (get<{ id: string }>("SELECT id FROM users WHERE email=?", email)) {
    await revokeRefresh(refresh);
    throw new ApiError(409, "This e-mail already has a password account here", "account_email_taken");
  }
  const userId = uid();
  db().exec("BEGIN IMMEDIATE");
  try {
    // SECURITY: "!" is no valid hash (verifyPassword refuses it), so this user cannot sign in with a password;
    // role is always "user" (CWE-269).
    run("INSERT INTO users(id,email,name,role,password_hash,created_at) VALUES(?,?,?,?,?,?)", userId, email, name, "user", "!account", now());
    run("INSERT INTO account_links(user_id,home,account_id,refresh_enc,created_at) VALUES(?,?,?,?,?)", userId, cfg.home, accountId, sealedFor(userId), now());
    db().exec("COMMIT");
  } catch (e) {
    db().exec("ROLLBACK");
    throw e;
  }
  audit(userId, "register_account", `account=${accountId}`);
  return { userId, created: true };
}

/** Best effort: ends a session at the home (sign-in refused, or sign-out). Never throws. */
async function revokeRefresh(refresh: string) {
  const cfg = accountsConfig();
  if (!cfg) return;
  await home("/revoke", { form: { token: refresh, client_id: cfg.clientId } }).catch(() => undefined);
}

/** True when this local user signs in with a universal account. */
export function isAccountUser(userId: string): boolean {
  if (!accountsConfig()) return false;
  ensureTables();
  return get<{ user_id: string }>("SELECT user_id FROM account_links WHERE user_id=?", userId) !== undefined;
}

const tokens = new Map<string, { token: string; expires: number }>();
const inflight = new Map<string, Promise<string>>();

/**
 * A gateway token for an account user: audience = WEB_ACCOUNTS_GATEWAY_ID, scope chat, cached until a minute before
 * it expires. Concurrent calls share one refresh, because the home rotates the refresh token and ends the whole
 * session when an old one is used again (CWE-362).
 * Precondition: isAccountUser(userId).
 * @throws ApiError 401 when the account session ended (the person signs in again; their web sessions end, CWE-613)
 */
export function accountGatewayToken(userId: string): Promise<string> {
  const hit = tokens.get(userId);
  if (hit && hit.expires - EARLY_MS > now()) return Promise.resolve(hit.token);
  const running = inflight.get(userId);
  if (running) return running;
  const p = (async () => {
    const cfg = accountsConfig();
    if (!cfg) throw new ApiError(503, "Account sign-in is not set up here", "accounts_off");
    const row = get<{ refresh_enc: string; account_id: string }>("SELECT refresh_enc,account_id FROM account_links WHERE user_id=?", userId);
    const refresh = row ? open(row.refresh_enc, aad(userId)) : null;
    if (!row || !refresh) return ended(userId, "unreadable");
    const r = await home("/token", { form: { grant_type: "refresh_token", refresh_token: refresh, client_id: cfg.clientId, resource: cfg.gatewayId, scope: "chat" } });
    const access = str(r.body.access_token, TOKEN_RE);
    const next = str(r.body.refresh_token, TOKEN_RE);
    // A busy home (429) is not an ended session: the person keeps their sign-in and tries again.
    if (r.status === 429) throw new ApiError(503, "The account service is busy; try again shortly", "accounts_busy");
    if (r.status >= 400 && r.status < 500) return ended(userId, `status ${r.status}`);
    if (r.status !== 200 || !access || !next) throw new ApiError(502, "The account service could not issue a token", "accounts_bad_answer");
    run("UPDATE account_links SET refresh_enc=? WHERE user_id=?", seal(next, aad(userId)), userId);
    const ttl = typeof r.body.expires_in === "number" && r.body.expires_in > 0 && r.body.expires_in <= 3600 ? r.body.expires_in * 1000 : 300_000;
    tokens.set(userId, { token: access, expires: now() + ttl });
    return access;
  })().finally(() => inflight.delete(userId));
  inflight.set(userId, p);
  return p;
}

/** The account session is over: forget its token, end this person's web sessions, ask for a new sign-in. */
function ended(userId: string, why: string): never {
  tokens.delete(userId);
  destroyUserSessions(userId);
  audit(userId, "account_session_ended", why);
  throw new ApiError(401, "Your account sign-in has ended; sign in again", "account_signin_expired");
}

/** Drops a cached gateway token the gateway refused (401/403), so the next call refreshes. */
export function forgetAccountToken(userId: string) {
  tokens.delete(userId);
}

/**
 * Sign-out of an account user: ends the session at the home too (best effort), so the stored refresh token is
 * useless even if the database is copied later (CWE-613).
 */
export async function signOutAccount(userId: string) {
  if (!isAccountUser(userId)) return;
  const row = get<{ refresh_enc: string }>("SELECT refresh_enc FROM account_links WHERE user_id=?", userId);
  const refresh = row ? open(row.refresh_enc, aad(userId)) : null;
  tokens.delete(userId);
  if (refresh) await revokeRefresh(refresh);
}

/** Test hook: forget the cached settings and tokens. */
export function resetAccountsForTests() {
  cached = undefined;
  tableReady = false;
  tokens.clear();
  inflight.clear();
}
