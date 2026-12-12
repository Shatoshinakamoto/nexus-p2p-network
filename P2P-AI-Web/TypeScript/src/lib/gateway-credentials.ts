// Per-user gateway credentials: every web user gets their own P2P-AI gateway API key.
//
// Purpose: before this, every chat from every web user reached the gateway with ONE shared service key
// (GATEWAY_API_KEY). The gateway's per-key monthly caps, rate limits, concurrency limits and usage records
// therefore applied to the whole web app at once, one heavy user could exhaust everyone's quota, and the
// gateway's records could not tell users apart. Now the web app issues one gateway key per user through the
// gateway admin API (POST /v1/admin/keys) and uses it for that user's completions.
//
// Flow: completion for user U -> userGatewayKey(U) -> stored row? decrypt -> use
//                                                 -> none / cap changed / undecryptable -> issue a new key,
//                                                    store it encrypted, queue the old key for revocation.
// Revocation: deleting a gateway_credentials row (rotation, disable, user deletion) queues the old key id
// through a database trigger; processRevocations() calls DELETE /v1/admin/keys/{id} with retries.
//
// Inputs: user ids from authenticated contexts only; operator config (GATEWAY_URL, GATEWAY_KEY_ISSUER_KEY or
// GATEWAY_ADMIN_KEY, GATEWAY_PER_USER_KEYS, WEB_DATA_KEY[_FILE]).
// Trust boundary: web app -> gateway admin API (server to server). Keys never reach browsers or logs.
// SECURITY:
//   * Least privilege and accountability (NIST SP 800-53 AC-6, IA-2, IA-4, AU-10; OWASP API4:2023): each
//     user's traffic carries its own credential with its own cap; one key revoked does not affect others.
//   * Secrets at rest are AES-256-GCM sealed and bound to the user id (secretbox.ts; NIST SC-28, CWE-311,
//     CWE-312). The gateway stores only the key's SHA-256.
//   * Fail closed (CWE-636): when per-user keys are required but cannot be issued, chat is refused; it never
//     silently falls back to the shared key.
//   * Issued keys are role "user" only, never "admin" (CWE-269).
//   * With GATEWAY_KEY_ISSUER_KEY (a gateway key of role "key_issuer") the web server never needs the gateway
//     admin key for this: that key can only create user keys and delete the ones it created (NIST AC-6).
//   * Only the operator-configured GATEWAY_URL is contacted (no SSRF, CWE-918); bounded timeouts (CWE-400).
//   * Audit records for issue/rotate/revoke with key ids only, never secrets (NIST AU-2, AU-3; CWE-532).
// Dependencies: none beyond Node and the app's own modules.
import { all, audit, db, get, now, run } from "./db";
import { config } from "./config";
import { ApiError } from "./errors";
import { dataKey, open, seal } from "./secretbox";
import { getLimits } from "./usage";
import { logError } from "./log";

type CredRow = { user_id: string; key_id: string; secret_enc: string; cap_at_issue: number | null; created_at: number };
type Revocation = { key_id: string; user_id: string | null; queued_at: number; attempts: number; last_attempt_at: number | null };

const ADMIN_TIMEOUT_MS = 10_000;
const REVOKE_RETRY_MS = 60_000;
const aad = (userId: string) => `gateway-key:${userId}`;

/**
 * Whether completions use per-user gateway keys.
 *   GATEWAY_PER_USER_KEYS=true  -> required: missing admin key or data key is an error (fail closed).
 *   GATEWAY_PER_USER_KEYS=false -> the shared GATEWAY_API_KEY for everyone (legacy, single-tenant).
 *   auto (default)              -> on when an issuing key (GATEWAY_KEY_ISSUER_KEY or GATEWAY_ADMIN_KEY) and a
 *                                  valid data key are both configured.
 * @throws ApiError 503 when required but not configured.
 */
export function perUserKeysEnabled(): boolean {
  if (config.gatewayUrl === "") return false;
  const mode = config.gatewayPerUserKeys;
  if (mode === "false") return false;
  const ready = issuingKey() !== "" && dataKey() !== null;
  if (mode === "true" && !ready) {
    // SECURITY: generic message to the client; the operator sees the reason in the log (no secrets).
    logError("[gateway-credentials] GATEWAY_PER_USER_KEYS=true needs GATEWAY_KEY_ISSUER_KEY (or GATEWAY_ADMIN_KEY) and a valid WEB_DATA_KEY / WEB_DATA_KEY_FILE");
    throw new ApiError(503, "Gateway credentials are not configured", "gateway_credentials_unconfigured");
  }
  return ready;
}

/** The monthly cap the user's gateway key should carry: the web cap, or null (gateway default) when unlimited. */
function desiredCap(userId: string): number | null {
  const l = getLimits(userId);
  return l.unlimited || l.monthlyTokenCap === null ? null : l.monthlyTokenCap;
}

/**
 * The key that issues and revokes per-user keys: the key_issuer key when configured, else the admin key.
 * SECURITY: prefers the narrower credential (NIST AC-6); both stay server-side (CWE-522).
 */
function issuingKey(): string {
  return config.gatewayKeyIssuerKey || config.gatewayAdminKey;
}

/** Calls the gateway admin API. Upstream bodies are never reflected to clients (CWE-209). */
async function adminCall(method: "POST" | "DELETE", path: string, body?: unknown): Promise<{ status: number; json: unknown }> {
  let res: Response;
  try {
    res = await fetch(`${config.gatewayUrl}${path}`, {
      method,
      headers: { Authorization: `Bearer ${issuingKey()}`, ...(body ? { "content-type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(ADMIN_TIMEOUT_MS),
    });
  } catch {
    throw new ApiError(502, "Gateway unreachable", "gateway_unreachable");
  }
  return { status: res.status, json: await res.json().catch(() => null) };
}

/** Issues a new role-"user" gateway key for a web user. @returns the key id and the plaintext secret. */
async function issueKey(userId: string, cap: number | null): Promise<{ id: string; secret: string }> {
  // Name is informational on the gateway; the user id is a UUID, so it fits the gateway's name rule.
  const body: Record<string, unknown> = { name: `web-user-${userId}`, role: "user" };
  if (cap !== null) body.monthly_token_cap = cap;
  const r = await adminCall("POST", "/v1/admin/keys", body);
  const j = r.json as { id?: unknown; key?: unknown } | null;
  if (r.status !== 201 || typeof j?.id !== "string" || typeof j?.key !== "string" || !/^[\w-]{1,64}$/.test(j.id)) {
    logError(`[gateway-credentials] key issue failed with status ${r.status}`);
    throw new ApiError(502, "Gateway could not issue a credential", "gateway_credential_failed");
  }
  return { id: j.id, secret: j.key };
}

const inflight = new Map<string, Promise<string>>();

/**
 * Returns the user's gateway key, issuing or rotating it when needed.
 * Precondition: userId comes from an authenticated, enabled user (completion.ts).
 * Concurrent calls for one user share one issuance, so a burst of first requests creates one key.
 * @throws ApiError 502/503 when a key cannot be issued (fail closed).
 */
export function userGatewayKey(userId: string): Promise<string> {
  const running = inflight.get(userId);
  if (running) return running;
  const p = (async () => {
    const cap = desiredCap(userId);
    const row = get<CredRow>("SELECT * FROM gateway_credentials WHERE user_id=?", userId);
    if (row && row.cap_at_issue === cap) {
      const secret = open(row.secret_enc, aad(userId));
      if (secret) return secret;
      // Undecryptable (data key rotated or row tampered): treat as lost, revoke it and issue a new one.
      audit(null, "gateway_key_unreadable", `${userId} ${row.key_id}`);
    }
    const k = await issueKey(userId, cap);
    let sealed: string;
    try {
      sealed = seal(k.secret, aad(userId));
    } catch {
      // Cannot store it: do not keep an orphaned live key on the gateway.
      await adminCall("DELETE", `/v1/admin/keys/${encodeURIComponent(k.id)}`).catch(() => undefined);
      throw new ApiError(503, "Gateway credentials are not configured", "gateway_credentials_unconfigured");
    }
    // One transaction: the old row's delete trigger queues its key for revocation, the new row replaces it.
    db().exec("BEGIN IMMEDIATE");
    try {
      run("DELETE FROM gateway_credentials WHERE user_id=?", userId);
      run("INSERT INTO gateway_credentials(user_id,key_id,secret_enc,cap_at_issue,created_at) VALUES(?,?,?,?,?)", userId, k.id, sealed, cap, now());
      db().exec("COMMIT");
    } catch (e) {
      db().exec("ROLLBACK");
      throw e;
    }
    audit(null, row ? "gateway_key_rotated" : "gateway_key_issued", `${userId} ${k.id}${row ? ` replaces ${row.key_id}` : ""}`);
    void processRevocations();
    return k.secret;
  })().finally(() => inflight.delete(userId));
  inflight.set(userId, p);
  return p;
}

/**
 * Drops a stored key that the gateway rejected (401/403), so the next call issues a fresh one.
 * Only deletes the row if it still holds that key id (a concurrent rotation is left alone).
 */
export function forgetRejectedKey(userId: string, secret: string) {
  const row = get<CredRow>("SELECT * FROM gateway_credentials WHERE user_id=?", userId);
  if (row && open(row.secret_enc, aad(userId)) === secret) {
    run("DELETE FROM gateway_credentials WHERE user_id=? AND key_id=?", userId, row.key_id);
    audit(null, "gateway_key_rejected", `${userId} ${row.key_id}`);
  }
}

/**
 * Revokes a user's gateway key (user disabled). The row is deleted at once, so the web app stops using the
 * key immediately even if the gateway is unreachable; the gateway-side delete is retried until it succeeds.
 */
export async function revokeUserGatewayKey(userId: string, actor: string | null) {
  const row = get<CredRow>("SELECT key_id FROM gateway_credentials WHERE user_id=?", userId);
  if (!row) return;
  run("DELETE FROM gateway_credentials WHERE user_id=?", userId);
  audit(actor, "gateway_key_revoked", `${userId} ${row.key_id}`);
  await processRevocations(true);
}

let lastSweep = 0;
let sweeping: Promise<void> | null = null;

/**
 * Deletes queued keys on the gateway. 200 and 404 (already gone) both complete a revocation; anything else
 * is retried no sooner than REVOKE_RETRY_MS later. Runs at most once at a time.
 * @param force skip the once-per-interval throttle (used right after a disable).
 */
export function processRevocations(force = false): Promise<void> {
  if (sweeping) return sweeping;
  if (!force && Date.now() - lastSweep < 5_000) return Promise.resolve();
  // The same issuing key as for creating keys (key_issuer key, else admin key).
  if (config.gatewayUrl === "" || issuingKey() === "") return Promise.resolve();
  lastSweep = Date.now();
  sweeping = (async () => {
    const due = all<Revocation>(
      "SELECT * FROM gateway_key_revocations WHERE last_attempt_at IS NULL OR last_attempt_at < ? ORDER BY queued_at LIMIT 50",
      now() - (force ? 0 : REVOKE_RETRY_MS));
    for (const r of due) {
      let done = false;
      try {
        const res = await adminCall("DELETE", `/v1/admin/keys/${encodeURIComponent(r.key_id)}`);
        done = res.status === 200 || res.status === 404;
      } catch {
        done = false;
      }
      if (done) {
        run("DELETE FROM gateway_key_revocations WHERE key_id=?", r.key_id);
        audit(null, "gateway_key_deleted", `${r.user_id ?? ""} ${r.key_id}`);
      } else {
        run("UPDATE gateway_key_revocations SET attempts=attempts+1, last_attempt_at=? WHERE key_id=?", now(), r.key_id);
      }
    }
  })().catch((e) => {
    logError("[gateway-credentials] revocation sweep failed", e instanceof Error ? e.message : "");
  }).finally(() => { sweeping = null; });
  return sweeping;
}

/** Admin view: does the user have a gateway key, and which id (never the secret). */
export function gatewayKeyInfo(userId: string): { keyId: string; createdAt: number } | null {
  const r = get<CredRow>("SELECT key_id, created_at FROM gateway_credentials WHERE user_id=?", userId);
  return r ? { keyId: r.key_id, createdAt: r.created_at } : null;
}

/** Test hook. */
export function resetGatewayCredentialState() {
  inflight.clear();
  lastSweep = 0;
}
