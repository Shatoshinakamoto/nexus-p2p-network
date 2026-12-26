# Master scope grants (NR-13, RS-2b)

<!--
  Purpose: feature page for master_grants.go. Built 2026-12-07 by the thread "Restructure P2P-AI network for NEXUS
  nodes". Opt-in by the gateway owner: GATEWAY_MASTER_GRANTS=on.
-->

## 1. Overview

The maintainer wants the master gateway to administer opted-in gateways. The private master's threat model
(`docs/features/admin-scopes-threat-model.md`) left one residual risk open: the opt-in must come from each **gateway
owner**, not from the master's own configuration. RS-2b is that opt-in, on the gateway:

* The owner turns the feature on and pins the master's grant key.
* The master can then **read** (`observe`) or **dry-run** (`propose`) on that gateway's admin API, with a signed,
  expiring grant.
* The master can never apply changes: an `apply` grant is refused.

## 2. How it works

```mermaid
sequenceDiagram
  participant M as Master
  participant G as Opted-in gateway
  M->>M: sign grant {id, gateway, scope, session_key, not_before, expires} with the grant key
  M->>G: request + X-P2P-Master-Grant + X-P2P-Master-Request (signed by session_key)
  G->>G: pinned key? this gateway? scope observe/propose? in time? not revoked? fresh nonce? proof over method, path, body hash, grant id?
  G->>G: continue as admin_observe / admin_propose (admin_scopes.go allow-list)
  G-->>M: answer or 401/403
```

* **Grant header** `X-P2P-Master-Grant`:
  * Format: `base64url(payload).hex(sig)`.
  * The signature is over `P2P-AI-MASTER-GRANT-V1\n` + payload, by a key in `GATEWAY_MASTER_GRANT_KEYS`.
  * The payload is closed: `v` 1, `id` `g-<16 hex>`, `gateway` (must equal this gateway's `GATEWAY_ID`), `scope`
    (`observe` or `propose`), `session_key` (64 hex), `not_before`, `expires` (at most 30 days apart).
* **Request proof** `X-P2P-Master-Request`:
  * Format: `<unix>.<nonce 32 hex>.hex(sig)`.
  * The signature is made by the session key over `P2P-AI-MASTER-REQ-V1\n` + method, path, unix time, nonce,
    SHA-256 of the body and the grant id, each followed by a newline.
  * The time must be within 60 s and each nonce is used once.
* After the checks, the request is handled like a key with role `admin_observe` or `admin_propose`. The access log
  shows key id `master-grant:<id>`.
* **Local revocation:**
  * Through the setting `GATEWAY_MASTER_GRANTS_REVOKED`.
  * Through `POST /v1/admin/master/grants/revoke {"id":"g-..."}` with a full admin key. This is in memory; add the
    id to the setting to keep it after a restart.
  * `GET /v1/admin/master/grants` lists the grants seen, their uses and the revoked ids.

### 2.1 Owner opt-in signer (RS-6, `master_owner.go`)

The master only issues grants for a gateway whose **owner** signed an opt-in (the private master repository
`master/registry/src/optin.ts`). RS-6 lets the owner make that signature on the gateway itself, so the discovery key
never leaves it:

* `POST /v1/admin/master/optin {"master_grant_key":"<64 hex>","scopes":["observe","propose"],"days":90}` with the
  **full admin key** (role `admin`; a scoped key or a master grant is refused).
* The body is closed (exactly those three fields). `master_grant_key` must be one of `GATEWAY_MASTER_GRANT_KEYS`,
  `scopes` is `[]` (withdraw), `["observe"]` or `["observe","propose"]`, and `days` is 1 to 365.
* The gateway fills in `gateway` (`GATEWAY_ID`), `api_url` (the origin of `DISCOVERY_PUBLIC_URL`, lowercase host,
  `:443` dropped), `owner_key` (the discovery public key), `issued` and `expires`, and signs
  `P2P-AI-MASTER-OPTIN-V1\n` + canonical JSON with the discovery key.
* It answers `{optin, post_to:"/v1/master/optins"}`. The owner posts the `optin` text to the master. The gateway
  never contacts the master itself.

### 2.2 Released profile verifier (RS-6)

A change approved on the master (two people: author, approver, applier, where approver differs from applier) is
**released** to the owner as a signed document, never pushed. `POST /v1/admin/master/released/verify` (full admin
key, body at most 32 KiB) checks it before the owner applies it by hand:

* Ed25519 signature over `P2P-AI-MASTER-APPROVED-PROFILE-V1\n` + canonical JSON, by a pinned master grant key;
* `kind`, `v` 1, `gateway` equal to this `GATEWAY_ID`;
* `profile_hash` recomputed (SHA-256 of the canonical profile) and compared;
* approver and applier differ.

It answers `{valid: true, gateway, proposal, profile_hash, ...}` or a 400, and changes nothing. Applying stays with the owner (presets plus a restart).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged grant | Ed25519 over a domain-separated message, keys pinned by the owner; separate from the hub command keys | CWE-347, NIST IA-3, SC-13, SP 800-57 |
| Grant for another gateway reused here | `gateway` must equal `GATEWAY_ID` | CWE-863 |
| Copied grant header | Useless without the session key: every request carries a fresh proof | CWE-294, CWE-522 |
| Replay of a request | 60 s window and a one-time nonce (cache bounded to 4,096) | CWE-294, CWE-770 |
| Request changed in transit or by a proxy | Proof covers method, path and body hash | CWE-345 |
| Master changes the gateway | `apply` never accepted; the observe/propose allow-list of `admin_scopes.go` decides every route; revocation needs a full local admin key | NIST AC-6, CWE-269 |
| Opt-in signed by someone other than the owner | Only a full admin key reaches the opt-in route; the discovery key signs it and never leaves the gateway; the master key must already be pinned by the owner | NIST AC-6, IA-2, CWE-863 |
| Forged or changed released profile | Pinned-key signature, gateway id, recomputed profile hash, closed JSON with integers only | CWE-347, CWE-345, CWE-20 |
| One master operator approves and applies alone | The verifier refuses a document whose approver equals its applier | NIST AC-5 (separation of duties) |
| Oversized body | Opt-in body capped at 1 KiB, released documents at 32 KiB | CWE-400 |
| Long-lived access | 30-day maximum lifetime, plus revocation by the owner at any time | NIST AC-2(3) style |
| Guessing | Failures count toward the per-address auth lockout | NIST AC-7 |
| Information leaks | Fixed refusal text; only the grant id is logged | CWE-209, CWE-117 |

Prompt text and secrets stay out of reach because the observe and propose routes never return them (see
[admin scopes](admin-scopes.md) for the list).

## 4. How to use it

1. The gateway owner sets `GATEWAY_ADMIN_SCOPES=on`, `GATEWAY_MASTER_GRANTS=on` and
   `GATEWAY_MASTER_GRANT_KEYS=<the master's grant public key, 64 hex>`, then restarts.
2. The master signs a grant for this gateway's id and sends both headers on each request.
3. Opt in on the master (RS-6): `POST /v1/admin/master/optin` as in 2.1, then post the answer's `optin` to the
   master's `/v1/master/optins`. To withdraw, sign again with `"scopes":[]`.
4. Before applying a change the master released, check it: `POST /v1/admin/master/released/verify` with the document.
5. To end it early: `POST /v1/admin/master/grants/revoke {"id":"g-..."}`, and add the id to
   `GATEWAY_MASTER_GRANTS_REVOKED`.

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/sha256`).

## 6. Limitations and next steps

* The master side (issuing grants, opt-in store, MFA for operators, two-person apply) lives in the private master repository
  (`master/registry/src/admin_route.ts`, built 2026-12-07). Its key ceremony belongs with the master's other keys.
* The verifier only checks a released document. Applying it is still a manual owner step.
* There is no `apply` through grants by design. Changes stay with the gateway owner (RS-2d presets plus a restart).
* Revocation through the route is in memory. Keep it with the setting.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 403 `does not accept master grants` | `GATEWAY_MASTER_GRANTS` is off |
| 401 `master grant refused` | Bad signature, wrong gateway id, bad shape, `apply` scope, revoked, stale or replayed proof |
| 401 `not valid at this time` | Outside `not_before` / `expires` |
| 403 `may only read the observe routes` | The route is outside the grant's scope |
| 409 on `/v1/admin/master/optin` | Discovery keys or `DISCOVERY_PUBLIC_URL` / `GATEWAY_ID` are missing |
| 403 `that master key is not in GATEWAY_MASTER_GRANT_KEYS` | Pin the key in `GATEWAY_MASTER_GRANT_KEYS` first |
| 400 `not a valid released profile for this gateway` | Signed by an unpinned key, for another gateway, changed profile, or approver equals applier |
| 404 on either owner route | `GATEWAY_MASTER_GRANTS` is off |
| 429 | Too many failures from this address (auth lockout) |

## 8. Test evidence

`master_grants_test.go` covers:

* observe reads and propose dry runs;
* propose cannot store;
* 11 refused grants or proofs;
* a replayed nonce and a swapped body are refused;
* local revocation works, and a grant cannot reach the revoke route;
* off by default, and 6 bad settings are refused.

Run: `HistoryTest/runs/2026-12-07_045127Z_gateway_4067a45` (the new tests and the full gateway suite pass).

Cross-check with the master side: the private master repository, `master/registry/src/master_grants.ts` (Private `fe672eb`)
wrote `testdata/master-grants/vector.json` (fixed test seeds, no real keys). `TestMasterGrantVectorFromTheMasterSide`
accepts that grant and request as `admin_propose`, and refuses a replay, a changed body and an expired time.
Run: `HistoryTest/runs/2026-12-07_050011Z_gateway_4d7b434` (go vet, the 4 master grant tests and the full gateway suite pass).

RS-6 (`master_owner_test.go`): the owner opt-in and a released profile from the private master repository
`master_owner_vector.test.ts` (`testdata/master-owner/vector.json`, fixed test seeds) verify on the gateway; one
person as approver and applier is refused; the opt-in route signs only for a pinned key and a full admin key; both
routes are off without master grants and discovery. Run: `HistoryTest/runs/2026-12-07_073211Z_gateway_23033c6`
(go vet and the full Go gateway module pass); after merging main: `HistoryTest/runs/2026-12-07_075100Z_gateway_774ccd0` (pass).
