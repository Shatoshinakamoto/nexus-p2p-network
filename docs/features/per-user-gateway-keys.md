# Web app: per-user gateway keys

## Overview
In gateway mode the web app sends chats to a P2P-AI gateway. Until 2026-11-08 every chat from every web user
used **one shared service key** (`GATEWAY_API_KEY`). The gateway's per-key monthly caps, rate limits,
concurrency limits and usage records then applied to the whole web app at once. One heavy user could use up
everyone's gateway quota, and the gateway could not tell users apart.

Now the web app gives **each web user their own gateway key**. It issues the key through the gateway admin API
the first time the user chats, keeps it encrypted in its database, and uses it only for that user's requests.
No gateway change was needed: the Go gateway already had `POST/GET/DELETE /v1/admin/keys`.

## How it works

```mermaid
sequenceDiagram
  participant U as Web user
  participant W as Web app
  participant DB as SQLite (web_data)
  participant G as Gateway
  U->>W: chat (session or web API key)
  W->>DB: gateway_credentials row for this user?
  alt none, cap changed, or undecryptable
    W->>G: POST /v1/admin/keys {name: web-user-<id>, role: user, monthly_token_cap}
    G-->>W: {id, key}
    W->>DB: replace row (key sealed with AES-256-GCM), trigger queues the old key id
    W->>G: DELETE /v1/admin/keys/<old id> (retried until done)
  end
  W->>G: POST /v1/chat/completions, Bearer <the user's key>
  G-->>W: stream (caps, rate limit, concurrency for THIS key)
  W-->>U: stream
```

| Piece | File |
|---|---|
| Issue, rotate, revoke, retry queue | `P2P-AI-Web/TypeScript/src/lib/gateway-credentials.ts` |
| Encryption at rest | `P2P-AI-Web/TypeScript/src/lib/secretbox.ts` (also used for MFA seeds) |
| Tables + revoke trigger | `P2P-AI-Web/TypeScript/src/lib/db.ts`: `gateway_credentials`, `gateway_key_revocations`, trigger `gateway_credentials_revoke` |
| Chat path | `P2P-AI-Web/TypeScript/src/lib/gateway.ts` `gatewayRun` (with the user id from `completion.ts`) |
| Revoke on disable | `P2P-AI-Web/TypeScript/src/app/api/users/[id]/route.ts` |
| Admin view | `GET /api/users` shows `gatewayKey: {keyId, createdAt}` or `null` (never the secret) |

Rules:
* **Cap.** The key gets the user's effective web monthly cap. Unlimited users (admins, or the explicit
  "unlimited" default) get no cap value, so the gateway's `GATEWAY_DEFAULT_MONTHLY_TOKENS` applies. When the cap
  changes (per-user override, role, or default setting), the next chat rotates the key.
* **Role.** Always `user`. A web admin never gets a gateway admin key.
* **Rejected key.** If the gateway answers 401/403 (for example, an operator deleted the key, or the gateway lost
  its state), the web app drops the key, issues a new one and retries **once**.
* **Disable.** Disabling a user deletes the row at once, so the web app stops using the key immediately. The
  gateway-side delete runs right away and is retried later if the gateway is down.
* **Data key changed.** A key that can no longer be decrypted is treated as lost: a new key is issued and the
  old one is revoked.
* **Read-only calls** (model list, job stats, readiness) use the shared service key, or the admin key when no
  service key is set. Job stats use the key that ran the job, because the gateway only shows a job to its owner.

### Modes (`GATEWAY_PER_USER_KEYS`, Compose `WEB_GATEWAY_PER_USER_KEYS`)
| Value | Behaviour |
|---|---|
| `auto` (default) | On when an issuing key (`GATEWAY_KEY_ISSUER_KEY` or `GATEWAY_ADMIN_KEY`) and a valid data key are both set; otherwise the shared `GATEWAY_API_KEY`. |
| `true` | Required. If the issuing key or data key is missing, chat returns 503 and the log says why. Recommended for production. Any unrecognised value also means `true`, so a typo cannot quietly turn isolation off. |
| `false` | Always the shared key (single-tenant, legacy, `scripts/compose-smoke.py`). |

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| One user exhausting or abusing everyone's gateway quota | Separate key per user, with the gateway's per-key cap, rate limit and concurrency | OWASP API4:2023, NIST AC-6, SC-6 |
| Unattributable gateway traffic | Each gateway request carries the user's own key; key ids in the web audit log | NIST AU-3, AU-10, IA-4 |
| Database or backup leak exposes keys | AES-256-GCM sealed, random 96-bit IV, bound to `gateway-key:<user id>`; the key is not in the database or image; the gateway stores only SHA-256 | NIST SC-28, SC-13, CWE-311, CWE-312 |
| Ciphertext swapped between users | Associated data binds it to the user id; a swapped value fails to decrypt | CWE-639 |
| Disabled user keeps a working key | Row deleted at once and gateway delete retried; trigger queues every removed key | NIST AC-2(3), CWE-613, CWE-459 |
| Silent fallback to the shared key | Required mode fails closed with 502/503; the shared key is never used for a user in per-user mode | CWE-636 |
| Privilege escalation | Issued keys are role `user` only | CWE-269 |
| Web server compromise hands over the gateway | With `GATEWAY_KEY_ISSUER_KEY` the web app holds a `key_issuer` key instead of the admin key: the Go gateway lets it create only `user` keys and delete only the keys it created (others answer 404); every other route is 403; 5 requests/s per key | NIST AC-6, AC-3, CWE-269, CWE-639, CWE-770 |
| Secrets in logs | Audit and console messages carry key ids and status codes only; a test checks the audit log for key-shaped strings | CWE-532, NIST AU-9 |
| Gateway hammering | One retry on 401, one issuance per user at a time, 10 s admin-call timeout, revocation retries at most once a minute | CWE-400, CWE-307 |

These are engineering controls, not a compliance certification.

## How to use it
1. Generate a data key and keep it in your secrets manager:
   ```bash
   openssl rand -base64 32
   ```
2. Give the web app the gateway admin key and the data key. With Compose:
   ```bash
   export GATEWAY_ADMIN_KEY=...          # already needed by the gateway
   export WEB_DATA_KEY=...               # or mount a file and set WEB_DATA_KEY_FILE
   export WEB_GATEWAY_PER_USER_KEYS=true # production: required
   docker compose --profile p2p-node up -d --build --wait gateway web
   ```
   `WEB_GATEWAY_API_KEY` is no longer needed for chat.
   **Least privilege (Go gateway, recommended):** instead of handing the web app the admin key, create a
   `key_issuer` key once and give it that:
   ```bash
   curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" -H 'Content-Type: application/json' \
     -d '{"name":"web-app","role":"key_issuer"}' https://gateway.example.org/v1/admin/keys   # shows "key" once
   export WEB_GATEWAY_KEY_ISSUER_KEY=p2p-...   # from your secrets manager; or GATEWAY_KEY_ISSUER_KEY_FILE
   ```
   Then leave `GATEWAY_ADMIN_KEY` out of the web service if you do not need its admin status and usage views.
   Keys an admin created earlier are not the issuer's: the web app still revokes them through the admin key if
   it has one; otherwise delete them on the gateway once.
   Since 2026-12-26 the issuer key may also read `GET /v1/models`, so the model list works without another key.
3. Check: after a user chats, `GET /api/users` (as a web admin) shows a `gatewayKey` id for them, and
   `GET /v1/admin/keys` on the gateway lists `web-user-<user id>` with role `user`.

Rotating the data key: set the new value and restart. Stored gateway keys become unreadable; each is
re-issued on that user's next chat and the old one is revoked. (MFA enrollments sealed with the old key are
lost too; see the MFA page.)

Changing a key's limits (Go gateway, since 2026-11-17): `PATCH /v1/admin/keys/{id}` with the admin key and
`{"monthly_token_cap": 250000, "min_trust": "private"}`. Either field may be left out; `null` and `""` go back to the
gateway's defaults. The key keeps its id, secret and usage. Only user keys can be changed, and only these two fields
(anything else is 400). The desktop app's API keys page uses it for **Edit limits**. Evidence:
[run](../../HistoryTest/runs/2026-11-17_002559Z_gateway_6c76892/RUN.md).

## Dependencies
None added (Node `crypto`, `fetch`, `node:sqlite`).

## Limitations and known risks
* **The web app holds the gateway admin key** to issue keys. That was already true (admin status and usage
  views). A web compromise can still do anything the admin key can on the gateway. Keep the web on the
  internal network and rotate the admin key if the web host is compromised.
  `TODO(security)`: a gateway role that may only create and delete `user` keys would narrow this.
* **Rotation resets the gateway-side monthly count** for that user (a new key starts at zero). The web app's
  own monthly cap still counts all usage, so the user cannot go past it.
* **Gateway cap units.** The web cap counts weighted tokens (completion tokens can be weighted up); the gateway
  counts raw tokens. With weights of 1 or more, the gateway cap is never the tighter one.
* **Single web instance.** Issuance is de-duplicated within one process. Two web replicas sharing one SQLite
  file are not supported anyway.
* Keys of users who never chat again stay valid on the gateway until disabled. They are unusable without the
  data key and the web database together.

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Chat 503 `gateway_credentials_unconfigured` | Required mode without `GATEWAY_ADMIN_KEY` or a valid `WEB_DATA_KEY` / `WEB_DATA_KEY_FILE`. The web log says which. |
| Chat 502 `gateway_credential_failed` | The gateway refused to issue a key (wrong admin key, Redis-backed key store unavailable). Check the gateway log. |
| Keys keep being re-issued | The data key changes between restarts (not set from a stable secret), or caps change often. |
| `gateway_key_revocations` rows stay | The gateway was unreachable; they are retried on later chats. `attempts` counts tries. |
