# 21 · Public gateways with a signed-in identity, per-user and per-address limits, and hosting the public master

<!--
  Purpose: plan for the owner's 2026-12-07 ask (thread "Restructure P2P-AI network for NEXUS nodes", NR-16..NR-19):
  per-user limits on how many Dev-Orchestrators one person runs at once; publicly listed gateways must carry a
  signed-in universal identity (ADR-030 accounts); per-address gateway caps; the rate limits as an on/off switch;
  and the private master gateway / federation as the final public service, run from the owner's Linux
  server through a Cloudflare Tunnel, with a Cloudflare Worker as a failsafe when that server is down.
  Trust boundaries: gateway operators (untrusted publishers), the account service (trusted issuer, pinned keys),
  the directory / master registry (enforces), Cloudflare (edge, sees TLS-terminated traffic), the owner's server.
  Status: plan; NR-16 and NR-17 built in the same change set as this page (see the plan file).
-->

**Status:** 2026-12-07. Plan with the first parts built. Ids NR-16 to NR-19 in
[NEXUS-NODES-RESTRUCTURE.md](../restructure/NEXUS-NODES-RESTRUCTURE.md).

## 1. The ask (owner, 2026-12-07, shortened)

1. Limit how many **Dev-Orchestrators** one user may run at the same time, the same way the network limits other
   things.
2. **Publicly run gateways** must have a **signed-in universal identity** attached, so limits can be per person.
3. **Only so many gateways per IP address**.
4. The rate limiting is a **switch**: it can be turned on or off.
5. The public network (STUN, directory, the master gateway / federation in the private master repository) is the final public
   service. The owner runs it from their own Linux server through a **Cloudflare Tunnel**, and a **Cloudflare Worker**
   keeps it answering when the server is down.

**Reading chosen for (1):** a "dev orchestration" is a Dev-Orchestrator (ADR-039, `GATEWAY_ROLE=dev-orchestrator`),
which is what a developer "sets up" on the network. ADR-039 choice O5 already said "one per account in the
directories"; this page makes it a setting with that default.

## 2. What exists today (checked 2026-12-07)

| Piece | Today | Where |
|---|---|---|
| Universal accounts | Account service (`p2p-accounts`), Ed25519 JWT access tokens, 5 min, one audience each, **pairwise subject** per audience, refresh tokens bound to a client, scopes `chat projects:* missions account` | `P2P-AI-Gateways/Go/internal/accounts`, ADR-030 |
| Directory / master registry | Verifies signed adverts; token bucket per source address (`DIRECTORY_RATE_PER_MIN`, 60); **at most 20 gateway ids per source address** (`DIRECTORY_MAX_PER_SOURCE`, 0 = off); 5000 records | `decentralized/directory`, Private `master/registry` |
| Client address behind Cloudflare | Trusted-proxy list + `cf-connecting-ip`, rightmost-untrusted rule | `client_ip.ts`, Go `client_ip.go` |
| Master on the owner's server | Compose: hub + registry + stuns, named tunnel profile (`cloudflared` pinned by digest), no inbound TCP | Private `deploy/compose.yml`, `docs/master-deploy.md` |
| Dev-Orchestrator adverts | `role: dev-orchestrator`, `open_slots`; nothing stops one person listing many | protocol `advert.ts` |
| Identity on an advert | **none**: an advert proves who holds the gateway key, not who runs it | |

So the missing parts are: who runs a gateway, per-person caps, a switch, and the failsafe.

## 3. Design

### 3.1 Operator identity on adverts (NR-16)

```mermaid
sequenceDiagram
  participant Op as Operator (desktop / CLI)
  participant Acc as Account service
  participant GW as Gateway / Dev-Orchestrator
  participant Dir as Directory / master registry
  Op->>Acc: sign in (PKCE, passkey/TOTP), scope "operate"
  Acc-->>Op: refresh token (bound to the client)
  Op->>GW: refresh token into a 0600 file
  loop every advert publish
    GW->>Acc: refresh_token grant, resource = directory audience, scope operate
    Acc-->>GW: 5-minute access token (sub = pairwise id for the directory) + rotated refresh token
    GW->>Dir: POST /v1/adverts + X-P2P-Operator: token
    Dir->>Dir: verify token (pinned keys, iss, aud, exp, scope) then caps per operator, per address
  end
```

* A new account **scope `operate`**, never in the default set: a person asks for it on purpose when they sign a
  gateway in. It is valid only at a directory audience (it gives nothing at a gateway).
* The directory sees only the **pairwise subject** for its own audience, so it can count one person's gateways but
  cannot link that person to their chat use at any gateway (CWE-359).
* The token travels in a header next to the advert, not inside it: the signed advert format does not change, old
  parsers are not touched, and the token never appears in `GET /v1/adverts` (CWE-200).
* Directory switch `DIRECTORY_OPERATOR=off|on`, default `off` (self-hosted directories keep working). The public master
  sets `on`. With it on, a publish without a valid token is refused with `operator_required` / `operator_invalid`.
* Disabling an account stops new tokens; the gateway's adverts then age out at their `expires_at` (at most one advert
  lifetime). No revocation list is needed at the directory.

### 3.2 Per-person and per-address caps, with a switch (NR-17)

| Setting | Default | What it caps |
|---|---|---|
| `DIRECTORY_MAX_PER_SOURCE` | 20 (exists) | distinct gateway ids one source address holds |
| `DIRECTORY_MAX_PER_OPERATOR` | 3 | distinct gateway ids (any role) one signed-in person holds |
| `DIRECTORY_MAX_ORCH_PER_OPERATOR` | 1 (ADR-039 O5) | Dev-Orchestrators one signed-in person holds at once |
| `DIRECTORY_RATE_LIMITS` | `on` | the switch: `off` turns off the token bucket, the per-source cap and the per-operator caps |

* Counting is on **new ids**; a gateway refreshing its own advert is never refused by a cap it already fits.
* A gateway moved to another account is counted against the new account (and released from the old one).
* `DIRECTORY_RATE_LIMITS=off` is **INSECURE — DEV ONLY / private networks**: it logs a warning at start. The record cap
  (5000), body cap and timeouts stay on whatever the switch says, because they protect the process itself (CWE-400).
* The public master's compose file sets: operator `on`, 3 gateways per person, 1 Dev-Orchestrator per person, 5 per
  address (a household or small office), rate limits `on`.

### 3.3 The gateway side (NR-18)

`GATEWAY_DISCOVERY_OPERATOR=on` with `GATEWAY_DISCOVERY_OPERATOR_ISSUER` (account service URL, https),
`_CLIENT` (the client that signed in), `_AUDIENCE` (the directory audience) and `_REFRESH_FILE` (0600). Before each
publish the gateway trades the refresh token for a fresh access token, writes the rotated refresh token back
atomically, and sends `X-P2P-Operator`. When the account service is down it skips that round and keeps the old advert
until it expires (fail closed: never publish without the token once switched on). The same applies to a
Dev-Orchestrator, which is the same Go gateway in another role.

### 3.4 The public master: tunnel first, Worker as failsafe (NR-19)

```mermaid
flowchart LR
  U[gateways, nodes, apps] --> CF[Cloudflare edge]
  CF -->|healthy| T[Tunnel] --> S[owner's Linux server: hub + registry + stuns]
  CF -->|origin down| W[Worker: read-only failsafe]
  S -->|every minute: signed lists| KV[Workers KV / R2 snapshot]
  W --> KV
```

* The server stays the only place that holds the master signing keys (`signed.ts` online key) and the hub keys.
* The server pushes a **snapshot** every minute: the master-signed gateway list, the signed Stuns list and the current
  advert texts (each already signed by its gateway). Pushing uses a Cloudflare API token scoped to that one KV
  namespace (least privilege, NIST AC-6).
* The **Worker** sits on the same hostnames. It forwards to the tunnel; when the origin fails (connection error, 502,
  503, 504, 530 or a 5 s timeout) it answers the **read** routes (`GET /v1/gateways`, `/v1/stuns`, `/v1/adverts`,
  `/healthz`) from the snapshot, with `x-p2p-failover: 1` and the snapshot age. Clients already check the master
  signature and each advert signature, so a snapshot cannot be forged by the Worker or by anyone who reads KV.
* Writes (`POST /v1/adverts`, rendezvous, hub member links, admin) answer `503 origin_down` with `retry-after`:
  the Worker holds no keys and accepts nothing it cannot verify. Gateways retry on their next interval.
* Lists carry `expires_at`; a snapshot older than that is not served (clients would refuse it anyway). So the failsafe
  covers outages up to one list lifetime (default 1 hour), after which clients fall back to their cached lists.
* STUN is UDP and does not go through Cloudflare; the stuns list already names more than one server, so peers keep
  using community Stuns while the owner's is down.

## 4. How it is secure

| Threat | Control | Reference |
|---|---|---|
| One person lists many gateways or Dev-Orchestrators (Sybil, slot hogging) | Signed-in identity + per-person caps; per-address cap | NIST IA-2, AC-7, SC-5; CWE-770 |
| Forged or replayed identity token | EdDSA only, pinned issuer keys, fixed header, audience = this directory, 5-minute lifetime, scope `operate` | CWE-347, CWE-294, NIST IA-5 |
| Directory learns who a person is elsewhere | Pairwise subject per audience | CWE-359, NIST SP 800-63C |
| Token leak through the list | Token never stored or listed; never logged | CWE-200, CWE-532 |
| Address spoofing behind the tunnel | Existing trusted-proxy rule (`cf-connecting-ip`, rightmost untrusted) | CWE-348 |
| Limits turned off by accident | Default `on`, warning at start, record and body caps always on | CWE-636, NIST CM-6 |
| Failsafe forges lists | Worker has no signing key; clients verify master and gateway signatures | CWE-345, NIST SC-8 |
| Stale lists served forever | Snapshot not served past its `expires_at` | CWE-613 |
| Cloudflare API token misuse | Token scoped to one KV namespace, stored as a server secret, never in the repo | NIST AC-6, SC-12 |

Residual risks: one person with many accounts still gets many caps (account registration has its own per-address
limit, and the master may require a passkey or TOTP to grant `operate`, open item); Cloudflare terminates TLS and
sees request contents (accepted in ADR-032).

## 5. Build order

| Id | Item | Repo |
|---|---|---|
| NR-16 | Scope `operate`; directory + master registry check `X-P2P-Operator` (`DIRECTORY_OPERATOR`) | P2P-AI accounts, directory; Private registry |
| NR-17 | Per-person caps and the `DIRECTORY_RATE_LIMITS` switch | P2P-AI directory; Private registry |
| NR-18 | Go gateway fetches and sends the operator token | P2P-AI gateway |
| NR-19 | Worker failsafe + snapshot push + compose settings | The private master repository, `deploy/cloudflare/` |
| later | Require passkey/TOTP for `operate`; desktop "Sign this gateway in" button; hub member joins checked the same way | P2P-AI, P2P-AI-Desktop |
