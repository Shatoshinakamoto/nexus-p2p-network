// File: operator.ts (identical in P2P-AI decentralized/directory/src and the private master repository, master/registry/src)
// Purpose: NR-16 (docs/brainstorm/21-public-gateway-identity-limits-and-master-hosting.md): checks the signed-in
//   identity of the person who runs a gateway. With DIRECTORY_OPERATOR=on a publisher sends, next to its signed advert,
//   the header `X-P2P-Operator: <access token>` from the universal account service (ADR-030) with scope "operate" and
//   this directory's audience. The token's pairwise subject is the "operator" the per-person caps count (store.ts).
// Inputs / trust boundaries: the header is untrusted publisher input. The account service's public keys, issuer and
//   audience come from the operator of this directory (settings), and are trusted.
// Output: the operator id ("u_" + 26 base32 characters) or a refusal. Nothing here makes a network request (CWE-918).
// Token format (P2P-AI-Gateways/Go/internal/accounts/tokens.go): header.payload.signature, base64url without padding,
//   header exactly {"alg":"EdDSA","typ":"at+jwt","kid":...}, a closed set of claims.
// Security controls:
//   - Size cap before any parsing (4096 bytes, CWE-400); strict base64url (CWE-20).
//   - Only EdDSA with a pinned key chosen by kid; no "alg":"none" and no algorithm confusion (CWE-347, CWE-327).
//   - The signature is checked before any claim is believed (CWE-347).
//   - Closed claim set, exact issuer and audience, scope must hold "operate", lifetime at most 10 minutes, issued-at
//     not in the future (60 s skew), expiry in the future (CWE-294, CWE-613, NIST IA-5).
//   - One use per token id (jti) for publishes that succeed: a captured token cannot list a second gateway against
//     the same person here (CWE-294). The jti cache is bounded and drops entries once their token has expired
//     (CWE-770).
//   - One answer for every failure ("operator_invalid"), so the check is no oracle (CWE-203). The token is never
//     logged or stored (CWE-532, CWE-200).
// Dependencies: node:crypto only (Ed25519 verify, SHA-256), no packages.

import { createHash, createPublicKey, KeyObject, verify } from "node:crypto";

/** Largest token accepted (same as the Go service's MaxTokenBytes). */
export const MAX_OPERATOR_TOKEN_BYTES = 4096;
/** Most account-service keys one directory pins (key rotation needs two at a time; 8 leaves room). */
export const MAX_OPERATOR_KEYS = 8;
/** Bound on remembered token ids (each lives at most 10 minutes). */
export const MAX_OPERATOR_JTI = 50000;
/** The scope an operator token must carry. */
export const OPERATE_SCOPE = "operate";

const CLAIMS = new Set(["iss", "sub", "aud", "exp", "iat", "jti", "scope", "client_id", "sid"]);
const B64U = /^[A-Za-z0-9_-]*$/;
/** Pairwise subject shape made by the account service: "u_" + 26 lower-case base32 characters. */
const SUBJECT = /^u_[a-z2-7]{26}$/;

/** Settings of the operator check. */
export interface OperatorConfig {
  /** Exact `iss` claim, the account service's issuer URL. */
  issuer: string;
  /** Exact `aud` claim: this directory's audience (same rule as the service's ValidAudience). */
  audience: string;
  /** Pinned public keys by key id (first 16 hex characters of SHA-256 of the raw key). */
  keys: Map<string, KeyObject>;
}

/** Result of a check: the operator id, or a refusal code. */
export type OperatorResult = { ok: true; operator: string; jti: string; exp: number } | { ok: false; error: "operator_invalid" };

/**
 * Decodes strict base64url (no padding, only the URL alphabet).
 * @param s untrusted text
 * @returns the bytes, or null when it is not base64url
 */
function b64u(s: string): Buffer | null {
  if (!B64U.test(s) || s.length % 4 === 1) return null;
  return Buffer.from(s, "base64url");
}

/**
 * Key id of a raw Ed25519 public key: the first 16 hex characters of its SHA-256 (tokens.go KeyIDOf).
 * @param raw 32-byte public key
 */
export function operatorKeyId(raw: Buffer): string {
  return createHash("sha256").update(raw).digest("hex").slice(0, 16);
}

/**
 * Parses DIRECTORY_OPERATOR_KEYS: 1 to MAX_OPERATOR_KEYS raw Ed25519 public keys, base64url, comma-separated (the
 * `x` values that the account service's GET /v1/keys lists).
 * @param raw setting text
 * @returns the keys by key id
 * @throws Error with a message naming the setting (never the key text) when the list is empty, too long or malformed
 */
export function parseOperatorKeys(raw: string): Map<string, KeyObject> {
  const items = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (items.length < 1 || items.length > MAX_OPERATOR_KEYS) throw new Error(`DIRECTORY_OPERATOR_KEYS must list 1 to ${MAX_OPERATOR_KEYS} keys`);
  const out = new Map<string, KeyObject>();
  for (const it of items) {
    const b = b64u(it);
    if (!b || b.length !== 32) throw new Error("DIRECTORY_OPERATOR_KEYS entries must be 32-byte Ed25519 keys in base64url");
    // SECURITY: the key is built from its raw bytes as Ed25519 only (JWK OKP), so no other key type can sneak in.
    out.set(operatorKeyId(b), createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: it }, format: "jwk" }));
  }
  return out;
}

/**
 * Same rule as accounts.ValidAudience for a non-issuer audience: 3 to 128 characters of a-z, 0-9 and (after the first)
 * '.', '_', ':' and '-'.
 * @param aud candidate audience
 */
export function validOperatorAudience(aud: string): boolean {
  return /^[a-z0-9][a-z0-9._:-]{2,127}$/.test(aud);
}

/**
 * Checks an operator token. Does not mark it used: call {@link OperatorGate.consume} after a publish succeeds.
 * @param token header value (untrusted), or undefined when absent
 * @param cfg pinned issuer, audience and keys
 * @param now unix seconds
 * @returns the operator id or "operator_invalid"
 */
export function verifyOperatorToken(token: string | undefined, cfg: OperatorConfig, now: number): OperatorResult {
  const bad = { ok: false as const, error: "operator_invalid" as const };
  // SECURITY: size cap and shape check before decoding anything (CWE-400, CWE-20).
  if (typeof token !== "string" || token.length > MAX_OPERATOR_TOKEN_BYTES) return bad;
  const parts = token.split(".");
  if (parts.length !== 3) return bad;
  const hb = b64u(parts[0]), pb = b64u(parts[1]), sig = b64u(parts[2]);
  if (!hb || !pb || !sig || sig.length !== 64) return bad;
  let h: unknown, c: unknown;
  try { h = JSON.parse(hb.toString("utf8")); c = JSON.parse(pb.toString("utf8")); } catch { return bad; }
  if (!h || typeof h !== "object" || Array.isArray(h)) return bad;
  const hk = Object.keys(h as object).sort().join(",");
  const hh = h as Record<string, unknown>;
  // SECURITY: exact header, EdDSA only (CWE-347, CWE-327).
  if (hk !== "alg,kid,typ" || hh.alg !== "EdDSA" || hh.typ !== "at+jwt" || typeof hh.kid !== "string") return bad;
  const key = cfg.keys.get(hh.kid);
  if (!key) return bad;
  // SECURITY: the signature over "header.payload" is checked before any claim is used (CWE-347).
  if (!verify(null, Buffer.from(parts[0] + "." + parts[1], "ascii"), key, sig)) return bad;
  if (!c || typeof c !== "object" || Array.isArray(c)) return bad;
  const cl = c as Record<string, unknown>;
  for (const k of Object.keys(cl)) if (!CLAIMS.has(k)) return bad;
  const { iss, sub, aud, exp, iat, jti, scope } = cl;
  if (iss !== cfg.issuer || aud !== cfg.audience) return bad;
  if (typeof sub !== "string" || !SUBJECT.test(sub)) return bad;
  if (typeof jti !== "string" || jti.length < 1 || jti.length > 64) return bad;
  if (!Number.isInteger(exp) || !Number.isInteger(iat)) return bad;
  const e = exp as number, i = iat as number;
  // SECURITY: short lifetime, not expired, not issued in the future (CWE-294, CWE-613).
  if (e <= now || i > now + 60 || e - i > 600 || e < i) return bad;
  if (typeof scope !== "string" || !scope.split(" ").includes(OPERATE_SCOPE)) return bad;
  return { ok: true, operator: sub, jti, exp: e };
}

/**
 * The operator check with its one-use memory. One per server.
 */
export class OperatorGate {
  private used = new Map<string, number>();
  constructor(readonly cfg: OperatorConfig, private maxJti = MAX_OPERATOR_JTI) {}

  /**
   * Checks a token and refuses one whose id was already used for a successful publish.
   * @param token header value (untrusted)
   * @param now unix seconds
   */
  check(token: string | undefined, now: number): OperatorResult {
    const r = verifyOperatorToken(token, this.cfg, now);
    if (!r.ok) return r;
    this.sweep(now);
    // SECURITY: replay of a token already used here (CWE-294).
    if (this.used.has(r.jti)) return { ok: false, error: "operator_invalid" };
    return r;
  }

  /**
   * Marks a token id used after the publish it came with succeeded.
   * @returns false when the memory is full of live ids (the caller then refuses, fail closed, CWE-770)
   */
  consume(jti: string, exp: number, now: number): boolean {
    this.sweep(now);
    if (this.used.size >= this.maxJti) return false;
    this.used.set(jti, exp);
    return true;
  }

  /** True when a token id was already used for a successful publish (checked again after the body is read). */
  wasUsed(jti: string): boolean {
    return this.used.has(jti);
  }

  /** Room left in the one-use memory (checked before a publish, so a full memory refuses before anything changes). */
  hasRoom(now: number): boolean {
    this.sweep(now);
    return this.used.size < this.maxJti;
  }

  private sweep(now: number): void {
    // Map keeps insertion order, and later tokens usually expire later, so stop at the first live one.
    for (const [k, exp] of this.used) { if (exp > now) break; this.used.delete(k); }
  }
}
