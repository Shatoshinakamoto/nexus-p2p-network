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
  P->>H: sign in, scope "chat contribute" (passkey, or password + TOTP, password alone = 403)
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
| `require` | same | public-level approval refused (409), by the level the node really gets (since 2026-12-26 also an open-enrolled node approved with a higher `trust`); trusted/private as before; at serve time an unbound public node earns nothing |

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

These are implemented controls, not a compliance assessment. Email verification is enforced by the account
service, not the gateway: with `ACCOUNTS_EMAIL_VERIFY=require` the `contribute` scope is granted only to a confirmed
address (account-service.md, "Email verification"); MFA is always required.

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

### 4.1 Desktop app and `p2pnode --contributor` (added 2026-12-12)

The desktop app's **Account** page has a **Contribute this computer** panel (signed-in view; nothing happens until
the person presses a button). It binds the desktop's built-in Go node (`<setup>/builtin/node.json`) to the account:

1. The panel opens the account home's sign-in page asking for `contribute` (passkey or password + authenticator code).
   That session lives in memory only and is signed out right after the action (never written to disk).
2. The app gets a 5-minute gateway token with scope `contribute` for the `gateway_id` in `node.json`.
3. It runs `<setup>/native-bin/p2pnode --config <setup>/builtin/node.json --contributor bind|status|unbind` with the
   token on **standard input** (never argv or environment, CWE-214), and shows the one JSON line it prints.

The node does the gateway call with its own TLS settings (CA or pin, mTLS, relays) and its existing identity key, so
the desktop never reads the node key. The gateway serves the contributor's own routes (`challenge`, `nodes`,
`nodes/{peer}`, `score`) on the **node attachment port** too, because that is the `gateway_url` a node knows; the
admin contributor routes and every other API route stay off that port.

```bash
# by hand, same as the desktop does it (TOKEN = a gateway token with scope contribute)
printf '%s\n' "$TOKEN" | p2pnode --config node.json --contributor bind
printf '%s\n' "$TOKEN" | p2pnode --config node.json --contributor status
printf '%s\n' "$TOKEN" | p2pnode --config node.json --contributor unbind [--contributor-peer PEER]
```

| Flag | Type | Default | Allowed | Effect |
|---|---|---|---|---|
| `--contributor` | enum | empty | `bind`, `status`, `unbind` | Needs `--config`. Reads the token from stdin (one line, 20..4096 of `A-Z a-z 0-9 . _ ~ + / = -`). |
| `--contributor-peer` | hex | this node | 40 lowercase hex | Only with `unbind`: the peer id to unbind (one of the account's own). |

Output: one JSON object; `{"ok":true,"action":...,"peer_id":...,"gateway_id":...}` plus `answer` (bind/unbind) or
`summary` (status: the `/v1/contributor/score` answer). Exit codes: `0` done, `1` refused (the JSON has `status`,
`code`, `message` from the gateway), `2` bad input (no or malformed token, unknown action). The identity key file
must already exist; the command never creates one. The node also checks that the challenge's `gateway_id` equals
`gateway_id` in `node.json`, so a token or challenge for another gateway is refused.

Admin: approve as usual (`POST /v1/admin/nodes/approve {"peer_id": ..., "trust": "public"}`); the answer's
`contributor_key` is the account's key. `GET /v1/admin/contributors` lists accounts and scores.

## 5. Dependencies

None new. Go standard library (`crypto/ed25519`, `crypto/rand`, `crypto/sha256`) and `github.com/redis/go-redis/v9`
v9.23.0 (already pinned in `go.mod`; tests use `miniredis/v2` v2.40.0, already pinned). No new third-party module, so
no new CVE surface; `go.mod` is unchanged.

## 6. Limitations and known risks

* The desktop panel binds only the built-in Go node of that computer; other nodes are bound with
  `p2pnode --contributor` or curl. The p2pai CLI has no contributor command.
* The desktop panel needs the built-in node to have started once (its identity key must exist).
* "Verified email" from design 5 is enforced only when the account service runs with `ACCOUNTS_EMAIL_VERIFY=require`
  (off by default; it needs a mail relay or pickup folder). MFA is always enforced.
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
* [HistoryTest/runs/2026-12-12_141343Z_contributor-e2e_aa93421](../../HistoryTest/runs/2026-12-12_141343Z_contributor-e2e_aa93421/RUN.md):
  `scripts/contributor_desktop_e2e.py` with real binaries (account service, gateway with node port, `p2pnode`): TOTP
  sign-in with `contribute`, bind/status/unbind over the node port, refusals (password-only, no `contribute`, bad
  token, missing key, other gateway id), no token/TOTP secret/password in either log: 23 PASS, 0 FAIL. Before the
  node-port fix this path answered 404 (found by this script).
* [HistoryTest/runs/2026-12-12_141400Z_gateway_aa93421](../../HistoryTest/runs/2026-12-12_141400Z_gateway_aa93421/RUN.md):
  race detector on `TestContributor*` incl. `TestContributorRoutesOnNodePort` and `TestNodeAttach*`: pass.
* [HistoryTest/runs/2026-12-12_141454Z_node-go_aa93421](../../HistoryTest/runs/2026-12-12_141454Z_node-go_aa93421/RUN.md):
  `go vet` + `TestContributorAction`, `TestReadContributorToken` (race): pass.
* [HistoryTest/runs/2026-12-12_141504Z_desktop-core_aa93421](../../HistoryTest/runs/2026-12-12_141504Z_desktop-core_aa93421/RUN.md):
  desktop core `contributor.rs` tests: 5 pass.
* [HistoryTest/runs/2026-12-12_141511Z_desktop-ui-smoke_aa93421](../../HistoryTest/runs/2026-12-12_141511Z_desktop-ui-smoke_aa93421/RUN.md):
  desktop UI smoke (mocked IPC) incl. the contributor panel: 80 passed, 0 failed.
* [HistoryTest/runs/2026-12-12_141551Z_desktop-tauri_aa93421](../../HistoryTest/runs/2026-12-12_141551Z_desktop-tauri_aa93421/RUN.md):
  Tauri shell `cargo check` with the three new commands: pass.
* PC / live checks (not done here, listed in the single PC pass): a real passkey and TOTP sign-in on the desktop
  asking for `contribute`; a real two-replica gateway pair on Redis serving one contributor's capped key; the desktop
  **Contribute this computer** panel in a real window on Windows with the built-in node (bind, status, unbind).
