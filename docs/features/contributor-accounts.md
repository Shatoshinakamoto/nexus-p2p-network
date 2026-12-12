# Contributor accounts with MFA bound to node keys, combined score, shared ledger

* **Status:** built 2026-12-12, **off by default** (`GATEWAY_CONTRIBUTOR_ACCOUNTS=off`). Closes PRC-B-31, PRC-B-32 and
  PRC-B-33 of [roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md).
  Requested by Pheonix (2026-12-12, thread "contributor accounts with MFA").
* **Design:** [public-network.md](../public-network.md) section 5 ("Contributor accounts") and section 6.
* **Code:** gateway `P2P-AI-Gateways/Go/internal/gateway/contributor_accounts.go` (bindings, routes, score),
  `credits_shared.go` (ledger in Redis), hooks in `node_approval.go`, `credits.go`, `accounts_accept.go`;
  account service `internal/accounts` (scope `contribute`); Go node `internal/node/contributor_proof.go` and
  `p2pnode --contributor-proof`.
* **Builds on:** [universal accounts](gateway-universal-accounts.md) (ADR-030), [MFA](mfa.md) in the
  [account service](account-service.md), [node approval](node-approval.md), [reputation](node-reputation.md),
  [contributor credits](contributor-credits.md), [gateway replicas](gateway-replicas.md).

## 1. Overview

On a public network the credits and the record of a node should belong to a **person** who proved who they are with
two factors, not to whatever API key an admin typed into an approval. This feature adds three things:

1. **Contributor accounts (PRC-B-31).** A person signs in with their universal account using a passkey, or password
   plus an authenticator code. Only such a sign-in gets the scope `contribute`. With it they bind each of their nodes
   to the account by proving they hold the node's Ed25519 identity key. A bound node's credits go to the account.
2. **Shared contribution ledger (PRC-B-32).** `GATEWAY_CREDITS` now works with `GATEWAY_REDIS_URL`: the ledger lives
   in Redis and every change is one optimistic transaction, so replicas share one balance.
3. **Combined score (PRC-B-33).** One score per contributor over all their bound nodes, shown to the contributor and
   to admins.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as contributor (desktop / CLI)
  participant H as account service (home)
  participant G as gateway (GATEWAY_ID = gw-x)
  participant N as node machine
  P->>H: sign in, scope "chat contribute" (passkey, or password + TOTP; password alone = 403)
  H-->>P: refresh token
  P->>H: POST /token resource=gw-x scope=contribute
  H-->>P: 5-min access token (aud gw-x, scope contribute, pairwise sub)
  P->>G: POST /v1/contributor/challenge (Bearer token)
  G-->>P: {challenge: p2pcb1_..., expires_at, sign_with}
  P->>N: p2pnode --contributor-proof KEYFILE --gateway-id gw-x --challenge p2pcb1_...
  N-->>P: {challenge, peer_id, public_key_hex, signature_hex}
  P->>G: POST /v1/contributor/nodes (the proof)
  G->>G: challenge single-use + same account? peer_id = sha256(pub)[:40]? Ed25519 signature valid?
  G-->>P: {bound: true}
  Note over G: admin approves the node: contributor_key = the account's gateway key
```

Signed message: `"P2P-AI-CONTRIBUTOR-BIND-v1" 0x00 gateway_id 0x00 challenge 0x00 peer_id`.

### 2.1 Routes

| Route | Who | What |
|---|---|---|
| `POST /v1/contributor/challenge` | account token with `contribute` | single-use challenge (256 random bits, 10 minutes, only for this account) |
| `POST /v1/contributor/nodes` | same | bind a node: body `{challenge, peer_id, public_key_hex, signature_hex}` |
| `GET /v1/contributor/nodes` | same | own nodes, credits and combined score |
| `GET /v1/contributor/score` | same | same answer as above |
| `DELETE /v1/contributor/nodes/{peer_id}` | same | unbind an own node (refused while it is quarantined) |
| `GET /v1/admin/contributors` | admin key | every contributor account key with its nodes and score |
| `DELETE /v1/admin/contributors/nodes/{peer_id}` | admin key | unbind any node |

| Answer | Meaning |
|---|---|
| 403 `forbidden` | not an account token with `contribute` (plain and admin keys too) |
| 400 `invalid_request` | bad format, unknown/used/expired/foreign challenge, peer id not the key's, bad signature |
| 409 `conflict` | node bound to another account; account at its node cap; an own node is quarantined |
| 404 `not_found` | contributor accounts off; unbinding a node that is not yours (same answer as not bound) |
| 503 `unavailable` | bindings could not be read or stored (Redis down): nothing is allowed |

### 2.2 Approvals and credits

| Mode | Bound node | Unbound node |
|---|---|---|
| `on` | approval books credits to the account; naming another `contributor_key` is 409 | as before (admin may name a key) |
| `require` | same | public-level approval refused (409); trusted/private as before; at serve time an unbound public node earns nothing |

At serve time the gateway looks up the binding first, so after an unbind the node earns for the approval's key
again (`on`) or for nobody (`require`, public nodes).

### 2.3 Combined score

```
pooled   = (sum good + 1) / (sum good + sum bad + 5)   bound nodes' reputation tallies pooled; prior 0.2
quality  = earned / (earned + voided)                  credits that were not voided by strikes; 1 with no history
combined = pooled x quality, held below GATEWAY_REPUTATION_QUARANTINE while any bound node is quarantined
```

Pooling uses the same prior as one node, so ten fresh nodes score like one fresh node (Sybil). The score is a report:
routing still uses each node's own reputation.

### 2.4 Shared ledger (replicas)

Redis keys (`P` = `GATEWAY_REDIS_PREFIX`): `P:credits:rec:<hash(key id)>` (one record as JSON), `P:credits:keys`
(set of key ids), `P:credits:node:<hash(node)>` (key ids holding pending credit of that node, for voiding; expires a
day after the holding period). Bindings: `P:contrib:bind` (hash peer id -> JSON) and `P:contrib:chal:<hash>`
(challenges, 10-minute expiry, taken with GETDEL). A change WATCHes the record, runs the same Go code as the local
ledger, and writes back in MULTI/EXEC; a conflict retries up to 8 times.

## 3. How it is secure

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Someone binds nodes with a stolen password (Spoofing) | `contribute` only after passkey with user verification or password + TOTP; never a default scope; only for a gateway audience | NIST SP 800-63B AAL2, IA-2(1), AC-6 |
| Plain or admin API key binds nodes | contributor routes require an account token whose scope was `contribute` | NIST AC-3, CWE-862 |
| Binding a node you do not hold | Ed25519 proof over a gateway-issued challenge; peer id must equal sha256(public key) | CWE-287, CWE-347, NODE-SPEC |
| Replayed or relayed proof | challenge random (256 bits), single use (consumed before checks), 10 minutes, tied to the account; gateway id inside the signed bytes; domain-separated prefix | CWE-294 |
| Taking over another person's node | one node, one account; unbinding someone else's node answers like "not bound" | CWE-639, CWE-203 |
| Sybil: many nodes, or shedding a bad node | per-account cap (default 8); pooled score with one prior; no new binding and no self-unbind while a node is quarantined | design 5 |
| Admin books a bound node's credits elsewhere | approval refuses another key (409); serve time uses the binding | NIST AC-3 |
| Double spending across replicas (Tampering) | ledger in Redis, optimistic transaction per record | CWE-362 |
| Tampered Redis record | records re-checked on read; an invalid record is neither trusted nor overwritten | CWE-345, CWE-20 |
| Redis down | bindings: 503; ledger: no credit booked, cover answers false (cap applies) | CWE-636 |
| Unbounded growth | 10,000 bindings, 4,096 open challenges, 10,000 ledger records, file 4 MiB, body 4 KiB | CWE-400, CWE-770 |
| Damaged bindings file | stops start-up; written atomically, owner-only | CWE-636, CWE-367, CWE-732 |
| Privacy | binding stores only the account's gateway key id; the gateway sees a pairwise subject, never the email | CWE-359 |
| Guessing proofs | a bad signature counts toward the per-IP lockout | CWE-307, NIST AC-7 |
| Audit | bind/unbind log key id and peer id (allow-listed formats); the home audits `contribute_needs_mfa` | NIST AU-2, CWE-117 |

These are implemented controls, not a compliance assessment. Email verification of the account is not checked by the
gateway (the Go account service has no email verification step yet); MFA is.

## 4. How to use it

Gateway (needs universal accounts and approvals):

```dotenv
GATEWAY_ID=gw-berlin-01
GATEWAY_ACCOUNTS_ACCEPT=on
GATEWAY_ACCOUNTS_HOMES=https://accounts.example.org|<x from /v1/keys>
GATEWAY_ACCOUNTS_KEY_FILE=/run/secrets/gateway_accounts_key
GATEWAY_NODE_REQUIRE_APPROVAL=true
GATEWAY_REPUTATION=on
GATEWAY_CREDITS=on
GATEWAY_CONTRIBUTOR_ACCOUNTS=require          # or on
GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE=/data/contributors.json   # single gateway; with GATEWAY_REDIS_URL leave empty
GATEWAY_CONTRIBUTOR_MAX_NODES=8
```

| Setting | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `GATEWAY_CONTRIBUTOR_ACCOUNTS` | enum | `off` | `off`, `on`, `require` | Turns the routes and the binding on. `require` refuses to approve unbound public nodes. Needs `ACCOUNTS_ACCEPT=on` and `NODE_REQUIRE_APPROVAL`. Recommended on a public network: `require`. |
| `GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE` | path | empty (memory) | writable path | Owner-only bindings file. Not with `GATEWAY_REDIS_URL` (bindings then live in Redis). |
| `GATEWAY_CONTRIBUTOR_MAX_NODES` | integer | `8` | 1..1000 | Nodes one account may bind. Lower is more Sybil-resistant. |
| `GATEWAY_CREDITS_FILE` | path | empty | | Now refused together with `GATEWAY_REDIS_URL` (the shared ledger lives in Redis). |

Contributor:

```bash
# 1. Sign in with a passkey or password + authenticator code, asking for "chat contribute" (desktop or p2pai CLI),
#    then get a token for the gateway with scope contribute. TOKEN below is that 5-minute token.
curl -s -X POST -H "Authorization: Bearer $TOKEN" https://gw.example.org/v1/contributor/challenge
# -> {"challenge":"p2pcb1_...","gateway_id":"gw-berlin-01","sign_with":"p2pnode --contributor-proof ..."}

# 2. On the node machine (reads the EXISTING key; never creates one; prints public values only)
p2pnode --contributor-proof /var/lib/p2pnode/identity.key --gateway-id gw-berlin-01 --challenge p2pcb1_... > proof.json

# 3. Bind
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data @proof.json https://gw.example.org/v1/contributor/nodes
curl -s -H "Authorization: Bearer $TOKEN" https://gw.example.org/v1/contributor/score
```

Admin: approve as usual (`POST /v1/admin/nodes/approve {"peer_id": ..., "trust": "public"}`); the answer's
`contributor_key` is the account's key. `GET /v1/admin/contributors` lists accounts and scores.

## 5. Dependencies

None new. Go standard library (`crypto/ed25519`, `crypto/rand`, `crypto/sha256`) and `github.com/redis/go-redis/v9`
v9.23.0 (already pinned in `go.mod`; tests use `miniredis/v2` v2.40.0, already pinned). No new third-party module, so
no new CVE surface; `go.mod` is unchanged.

## 6. Limitations and known risks

* The desktop app and p2pai CLI have no "contributor" screen yet: today the token is used with curl (follow-up).
* Email verification is not part of the account service yet, so "verified email" from design 5 is not enforced; MFA is.
* A session that was granted `contribute` keeps it until it ends, even if the person later removes their TOTP.
* Only the Go node has `--contributor-proof`; Rust/Python/TypeScript/C++ nodes are deprecated (ADR-034) and lack it.
* The combined score is a report; it does not change routing or caps.
* The shared ledger retries a busy record 8 times, then drops that one change (logged). Under extreme contention for
  one contributor a few served tokens may go uncounted (never over-counted).
* Moving an existing file ledger into Redis is not automatic: start replicas with an empty Redis ledger.
* Lua scripts for bindings use `cjson` (built into Redis); a Redis-compatible server without it cannot run them.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Start-up: `GATEWAY_CONTRIBUTOR_ACCOUNTS needs GATEWAY_ACCOUNTS_ACCEPT=on and ...` | accounts or approvals off | turn both on |
| Start-up: `..._FILE cannot be combined with GATEWAY_REDIS_URL` | file and Redis | remove the file setting |
| Sign-in page: "Contributing nodes needs a passkey or an authenticator code" | password-only sign-in asked for `contribute` | add TOTP or a passkey to the account |
| 403 on `/v1/contributor/...` | token lacks `contribute`, or an API key was used | ask the home for a token with `scope=contribute` |
| 400 "the challenge is unknown, used, expired..." | challenges are single use and 10 minutes | ask for a new one |
| 400 "signature does not prove..." | wrong key file or wrong `--gateway-id` | use the gateway id from the challenge answer |
| 409 on approve | node bound to an account and another key named, or `require` and not bound | drop `contributor_key`, or have the owner bind it |

## 8. Test evidence

* [HistoryTest/runs/2026-12-12_131348Z_gateway_d65d36d](../../HistoryTest/runs/2026-12-12_131348Z_gateway_d65d36d/RUN.md):
  `go vet ./...` + `go test ./...` of the gateway module (gateway, account service and the rest): 10 packages pass,
  0 fail.
* [HistoryTest/runs/2026-12-12_131744Z_gateway-race_d65d36d](../../HistoryTest/runs/2026-12-12_131744Z_gateway-race_d65d36d/RUN.md):
  race detector on the contributor, shared-ledger and credits tests and the `contribute`/`operate` scope tests: 16 pass.
* [HistoryTest/runs/2026-12-12_131828Z_node-go_d65d36d](../../HistoryTest/runs/2026-12-12_131828Z_node-go_d65d36d/RUN.md):
  Go node `cmd/p2pnode` + `internal/node` incl. `TestContributorProof`: pass.
* [HistoryTest/runs/2026-12-12_132224Z_gateway_bf3bc4f](../../HistoryTest/runs/2026-12-12_132224Z_gateway_bf3bc4f/RUN.md):
  the same gateway module suite after merging main (reach mode switch and others): pass.
* PC / live checks (not done here, listed in the single PC pass): a real passkey and TOTP sign-in on the desktop
  asking for `contribute`; a real two-replica gateway pair on Redis serving one contributor's capped key.
