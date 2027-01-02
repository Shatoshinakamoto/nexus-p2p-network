# Federation hub (Go gateway)

* **Status:** built 2026-11-09 (platform roadmap phase 7, slice 7b). Design: [federation-design.md](federation-design.md).
  The member side is [federation-member.md](federation-member.md), which also defines the member protocol.
* **Code:** `P2P-AI-Gateways/Go/internal/gateway/federation_hub.go`, tests in `federation_hub_test.go`; the command
  `P2P-AI-Gateways/Go/cmd/federation-hub` ([../commands/federation-hub.md](../commands/federation-hub.md)).

## 1. Overview

A hub lets independent P2P-AI networks share work. Member gateways connect to the hub over HTTPS, report which models
they serve and at which trust levels, and run the chat requests the hub's own users send. To the hub's users nothing
changes: they call `POST /v1/chat/completions` (or the Ollama routes) with their hub key, and the hub's scheduler picks
a member the way it picks a node.

The hub is the Go gateway with one more listener. Its users, keys, quotas, rate limits, usage records, model catalog
and trust levels are the gateway's own; the members are new routing targets.

With `GATEWAY_FEDERATION_HUB_EXPERIENCE=true` (default false) the hub also relays **experience records** between
members that opted in (section 2.5); it checks them and keeps none.

What a hub does not do in this version: send tools, files, images or workspaces to members (plain chat only), stream
token by token from members (answers arrive whole and are streamed to the user in one piece), run on several replicas,
or let strangers join without a token and an approval.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as Hub admin
  participant H as Hub
  participant M as Member gateway
  participant U as Hub user
  A->>H: POST /v1/admin/federation/tokens
  H-->>A: token (shown once)
  Note over A,M: the member operator puts the token in GATEWAY_FEDERATION_TOKEN_FILE
  M->>H: hello (token), auth (Ed25519 signature)
  H-->>M: session token (member is pending)
  A->>H: POST /v1/admin/federation/members/approve {member_id, trust}
  loop every 5 s
    M->>H: heartbeat {capacity}
    H->>H: registry entries fed-<id>-trusted / fed-<id>-public
    H-->>M: signed commands
  end
  U->>H: POST /v1/chat/completions
  H->>H: route: a member entry is a candidate like a node
  H-->>M: fed_infer (in the next heartbeat answer)
  M->>H: command_result {status, result}
  H->>H: rebuild the answer, cap token counts
  H-->>U: answer
```

### 2.1 Joining

1. The hub admin issues an enrollment token: `POST /v1/admin/federation/tokens {label}`. The answer holds the token
   once (`p2pfed_` + 64 hex, `Cache-Control: no-store`); the hub keeps only its SHA-256.
2. The member operator sets `GATEWAY_FEDERATION_URL` to the hub's member listener, `GATEWAY_FEDERATION_HUB_KEYS` to
   the hub key (`GET /v1/admin/federation/hub` or `GET /v1/member/identity` on the member listener) and the token
   file, and starts the member.
3. The member's `hello` carries the token; its `auth` proves its key. On the first successful auth the token is
   bound to that member key, and the member is recorded as `pending`.
4. The hub admin approves it with a level: `trusted` for an operator the hub has vetted, `public` otherwise.
   Until then the member gets no work.

### 2.2 Routing entries and effective trust

Each heartbeat carries a capacity record (models, digests, node counts per level, max concurrency, quota left). The
hub validates it strictly and keeps, per approved member, up to two registry entries:

| Entry | Trust | Models |
|---|---|---|
| `fed-<12 hex>-trusted` | `trusted` | models the member has `trusted` or `private` nodes for, when the member is `trusted` at the hub |
| `fed-<12 hex>-public` | `public` | every other model the member has any node for |

So a request's level is met only when the member's level at the hub *and* its node level meet it. The command tells
the member the entry's level (`min_trust`), and the member applies its own `GATEWAY_FEDERATION_MIN_NODE_TRUST` on top.
Members are never `private`: a `private` request stays on the hub operator's own nodes. A member with no quota left,
or whose usage store is down, has no entries. `TestFederationHubQuotaExhaustion` checks it end to end: after the
request that uses up the member's cap, the next heartbeat takes its entries away and the hub answers `503` without
reaching the member's node.

Entries are updated in place on each heartbeat, so the scheduler's state for a member (quarantine after three
failures in a row, failure rate, speed) survives changes to its record. A digest pins the catalog check only when all
the member's nodes report the same digest for a model; with a model catalog, a member that reports none or several is
not used for that model.

### 2.3 Running a request

1. Routing (`plan`) leaves member entries out for requests with tools, files, attachments or a workspace, or with
   messages that hold anything but `role` (system, user, assistant) and text `content`.
2. The hub checks the member is online, approved and below its reported `max_concurrent`, and queues a signed
   `fed_infer`: `{request_id, model, messages, min_trust, stream: false, user, options?}`. `user` is
   `"u"` + 32 hex of HMAC-SHA256(pseudonym key, the hub key id): stable per hub user, meaningless to the member.
   `options` holds only the seven generation options the gateway accepts, already range-checked and with
   `num_predict` capped.
3. The member picks it up with its next heartbeat. If it does not within `GATEWAY_HEARTBEAT_TIMEOUT_SEC`, or no result
   arrives within `GATEWAY_NODE_TIMEOUT_SEC`, the hub gives up (and sends `fed_cancel` for a picked-up command); the
   gateway fails over to the next candidate.
4. The result is rebuilt from allow-listed fields: `message.content` (text, at most 4 MiB, valid UTF-8),
   `done_reason` (`stop` or `length`) and whole-number token counts. The prompt count is capped at the prompt's size in
   bytes plus 64, the completion count at the request's `num_predict`. Anything else fails the attempt.
5. When the hub user goes away, the hub sends `fed_cancel {request_id}`.

### 2.4 Leaving and revocation

* A member that leaves (`POST /v1/admin/federation/leave` on the member) ends its session; its entries leave routing at
  once and requests waiting on it fail over.
* `DELETE /v1/admin/federation/members/{member_id}` revokes a member: status `revoked`, its token revoked, session
  ended, entries removed, waiting requests failed over. A revoked member cannot be approved again; its operator joins
  with a new key and a new token.
* `DELETE /v1/admin/federation/tokens/{token_id}` revokes an unused token (or, for a used one, its member as above).
* On shutdown the hub ends every member session first, so requests waiting on members fail at once.

With `GATEWAY_BENCH_FEDERATION_HUB=queue` the hub also keeps the records of a
[shared benchmark queue](benchmark-queue.md#one-queue-across-a-federation-nbs-27)
(`POST /v1/member/bench/sync`, trusted members only, in memory).

### 2.6 Clusters and the monitor key (slice 7e, 2026-11-12)

The Federation Hub site (federation-design.md section 9) groups members and reads the hub without admin power:

* **Clusters** are named groups of members (`name` matches `^[a-z0-9][a-z0-9-]{0,31}$`, at most 64, a label of up to
  64 characters). They label and filter; they never change a member's trust. They are saved in the members file
  ([../files/federation-hub-members.md](../files/federation-hub-members.md)). A member that joins by open joining goes
  into the cluster `GATEWAY_FEDERATION_HUB_OPEN_CLUSTER` (default `volunteers`, created on first use, `none` = no
  cluster), so volunteers appear in one place. A cluster can be deleted only when it has no members.
* **Role `monitor`** for API keys (`POST /v1/admin/keys {"name": "site", "role": "monitor"}`): such a key may call
  `GET` on exactly `/v1/admin/federation/hub`, `/members`, `/clusters` and `/placement`. Every other route, admin or
  user, answers 403, checked before any handler. The site keeps this key server-side (`DGW_HUB_MONITOR_KEY_FILE`).
* **Extended members list**: every member also shows `cluster`, `kind` (`go`, `decentralized` or `unknown`, from its
  software string), `gateways` and `depth` (1 and 0 for a plain gateway, or what a child hub reports, section 2.8), and `reliability` =
  (ok + 1) / (ok + failed + 2) over its federated requests of the last 24 hours (0.5 for a new member; busy refusals
  and client cancels do not count).

### 2.7 Project placement (slice 7f, 2026-11-12)

The hub balances the site's projects over its members' pooled power (federation-design.md section 9.4):

* A request to the hub may carry **`X-P2P-Project`**, the site's pseudonym of a project: exactly one value of 32
  lowercase hex characters, otherwise the hub answers 400 `invalid_request`. Gateways without the hub ignore the
  header. The hub keeps the pseudonyms it saw in the last 30 days in memory (at most 100 000, the least recently seen
  dropped first); a restart forgets them.
* **Placement** is weighted rendezvous hashing: a member's power is `max_concurrent x reliability`; each project gets
  at least two members (a failover) and up to eight, until their power reaches the project's equal share of the pool.
  Members below reliability 0.2, offline, not approved or without a routing entry at the request's trust level are
  left out. The pure function is pinned by `decentralized/protocol/vectors/placement.json`, which the site's
  TypeScript mirror checks too.
* **Routing preference, not a filter**: the planner's candidates stay the same; only the order of the member entries
  changes, so the project's placed members are tried first and every other member is the fallback (a busy placed
  member never fails a request). The hub's own nodes keep the planner's order.
* **`GET /v1/admin/federation/placement`** (admin, monitor) shows counts only, never a pseudonym: `{projects,
  gateways_total, power_total, share, gateways_per_project, sampled, members: [{member_id, cluster, kind, gateways,
  slots, reliability, eligible, power, projects}]}`. Above 2 000 000 score evaluations (projects x eligible members)
  it counts an even sample of projects and scales the counts (`sampled: true`); such an answer is cached for 30 s.

* **Cluster pin**: a request may also carry `X-P2P-Project-Cluster` (one value, empty or a cluster name, else 400),
  sent by the site when its web admin pinned the project to a cluster. Only that cluster's eligible members are
  placed; a pin to a cluster without eligible members places nobody, so the planner's order stays. A pin never removes
  a candidate. (`X-P2P-Cluster` is a different header: the tier routing switch.)

### 2.8 Nested hubs (slice 7g, 2026-11-12)

A Go gateway may run as a hub and as a member of another hub at once (`GATEWAY_FEDERATION_HUB=on` and
`GATEWAY_FEDERATION=on`). Its member side reports its pool upward like any member: its capacity record counts its own
members' routing entries at their effective trust, so trust is the lowest along the chain without a new rule.

* **Record fields** `gateways`, `depth` and `kind` ([federation-member.md](federation-member.md) section 2.2) are sent
  only to a hub whose hello answer lists `nested_v1`. The members list, the placement view and placement power use
  them. A member whose `depth` is above 3 (`MaxFederationDepth`) gets no routing entry.
* **`hub_path`** in every `fed_infer` to a nested-aware member: the hubs the request crossed, root first. A hub adds
  its own id when it forwards. A gateway that is also a hub refuses a request whose `hub_path` holds its id or already
  has 4 entries (`federation_loop`), and its dispatch checks the same before queueing, so a request crosses at most 4
  hubs. A gateway never joins its own hub as a member.
* **Users stay pseudonymous along the chain**: a child hub passes the upstream user pseudonym through its own HMAC, so
  one root user is one user for per-user limits at every level, and no level learns another level's key ids.
* Key separation: the member key and token files must differ from the hub key and members files (start-up refuses).

### 2.5 Relaying experience records (optional, off by default)

`GATEWAY_FEDERATION_HUB_EXPERIENCE=true` opens `POST /v1/member/experience` on the member listener
([network-self-training.md](network-self-training.md) section 2.1b has the record shape). With the switch off the
route answers 403 `experience_relay_off`.

1. An approved member with a live session posts `{accept, records}`: `accept` says whether it wants other members'
   records, `records` holds 0 to 32 of its own. A member that is not approved gets 403; a second call within a
   minute gets 429 with `Retry-After`; a body of another shape gets 400 and counts as an invalid record.
2. The hub checks every record with the same function a receiver uses and refuses the ones that fail, one by one.
3. It sets the origin itself: `from` is `m-` plus the first 12 hex characters of the member id, and each record's
   `origin_trust` is lowered to the level the member was approved at. Nothing the sender wrote decides the origin.
4. It queues one signed `fed_experience {from, from_trust, records}` command for every other approved member whose
   last call said `accept: true` (at most 64 members; a member with 8 record commands already waiting is skipped, so
   inference commands always have room).
5. It answers `{accepted, refused, relayed_to}`, adds to the member's counters `experience_in`,
   `experience_refused` and the receivers' `experience_out` (shown by `GET /v1/admin/federation/members`), and
   writes one `experience_relayed` log record with counts only.

The hub stores no record and never reads one into anything.

### 2.9 Universal accounts (ADR-030 A2b, 2026-11-17)

With `GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME` and `_KEY`, the hub's hello lists `accounts_v1`, approved members' account
ids (`accounts_audience` in their records) are bound one per member, the hub lists them at the account service every
5 s and passes revocations on in a signed `fed_accounts` command. `GET /v1/admin/federation/members` shows
`accounts_audience`; `GET /v1/admin/federation/hub` shows `accounts: {home, last_sync, last_error, revocations_passed}`.
Details: [gateway-universal-accounts.md](gateway-universal-accounts.md) section 9.

## 3. How it is secure

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| A stranger joins (Spoofing) | Per-member enrollment token issued by an admin, stored as SHA-256 and looked up by digest; bound to the first member key that completes auth; Ed25519 challenge over both nonces and the hub id with its own tag; per-IP lockout and rate limit before auth; pending until approved | NIST IA-3, AC-2, AC-3; CWE-306, CWE-287, CWE-307, CWE-208 |
| A stolen token used by another key | The token binds to one member id; another key gets 403. Revocation ends it | NIST IA-5; CWE-294 |
| A member receives prompts above its level (Information disclosure) | Effective trust (section 2.2); `private` never federated; only plain chat leaves the hub; the user is a pseudonym | NIST AC-4; CWE-200 |
| A member lies in its record or answer (Tampering) | Strict record parser (unknown fields, types, ranges, names, digests, duplicates, 256 models); records are routing hints labelled `self_reported`; answers rebuilt from allow-listed fields; token counts capped by the request; per-member counters for admins | NIST SI-10; CWE-20, CWE-345 |
| A member fails or stalls requests (Denial of service) | Pickup and result timeouts with failover; at most the member's `max_concurrent` in flight to it; scheduler quarantine kept across record changes; bounded queues (64), heartbeat answers (32 commands, 12 MiB), bodies (64 KiB, 1 MiB for heartbeats, 25 MiB for results only while a request waits) | NIST SC-5; CWE-770, CWE-400, CWE-693 |
| Forged or replayed hub commands (Spoofing) | Ed25519 envelopes, NODE-SPEC 3.1 layout, tag `P2PFED-CMD-V1`, 120 s lifetime, random 16-byte nonce; the member verifies with the pinned hub key | NIST SC-8, SC-13; CWE-345, CWE-294 |
| Eavesdropping on the member link | HTTPS only on the member listener (TLS 1.2 minimum), no plaintext option even with `GATEWAY_ALLOW_INSECURE_HTTP` | NIST SC-8, SC-23; CWE-319 |
| Leaked secrets | Hub key and members file owner-only (a group- or other-readable members file stops start-up, checked on the open file); tokens shown once; no route returns a token, digest, session or key | NIST SC-12, SC-28; CWE-256, CWE-312, CWE-732, CWE-367, CWE-532 |
| Key reuse across purposes | The hub key must differ from the node command key and the plan key; a gateway cannot be member and hub | NIST SP 800-57; CWE-321 |
| No record of who did what (Repudiation) | Structured `federation_hub` log records for joins, approvals, revocations, token changes (with the admin key id) and every federated request (request id, member, model, level, outcome, duration, token counts), never prompts or answers | NIST AU-2, AU-3, AU-12; CWE-117, CWE-532 |
| Admin routes reached by users | All under `/v1/admin/` (deny-by-default `adminGuard`) and checked with an admin key | NIST AC-3, AC-6 |
| A member floods or poisons the others with experience records | Relay off by default; approved members only; one call a minute and 32 records a call per member; every record checked against a closed shape (menus, label grammar, the hub's own tool registry, counts up to 1,000,000); the origin and its level come from the hub's member file, not from the sender; at most 8 record commands wait per receiver; the hub keeps and logs no record content | NIST AC-3, AC-4, SC-5; CWE-20, CWE-345, CWE-770, CWE-532 |

These are implemented controls, not a compliance assessment.

## 4. How to use it

Hub operator (`deploy/gateway/.env` or the environment of `federation-hub`):

```bash
GATEWAY_ID=hub-1                          # the hub id members pin; [A-Za-z0-9._:-]{1,64}
GATEWAY_FEDERATION_HUB=on                  # implied by the federation-hub command
GATEWAY_FEDERATION_HUB_LISTEN=0.0.0.0:8443
GATEWAY_FEDERATION_HUB_KEY_FILE=/data/federation-hub.key
GATEWAY_FEDERATION_HUB_PUBKEY_FILE=/data/federation-hub.pub
GATEWAY_FEDERATION_HUB_MEMBERS_FILE=/data/federation-members.json
GATEWAY_FEDERATION_HUB_EXPERIENCE=false    # true: relay experience records between members that opted in (2.5)
GATEWAY_FEDERATION_HUB_OPEN_CLUSTER=volunteers  # cluster for open-joined members (2.6); none = no cluster
GATEWAY_FEDERATION_HUB_OPERATOR=off          # on: open joins need a signed-in operator, capped per person (operator-identity-and-limits.md 4.2)
GATEWAY_TLS_CERT=/run/secrets/tls.crt      # also used by the member listener
GATEWAY_TLS_KEY=/run/secrets/tls.key
```

```bash
# 1. Issue a token for a member (shown once)
curl -s https://hub.example.org:8080/v1/admin/federation/tokens \
  -H "Authorization: Bearer $ADMIN_KEY" -d '{"label":"network A"}'
# 2. After the member has started: see it pending, then approve it
curl -s https://hub.example.org:8080/v1/admin/federation/members -H "Authorization: Bearer $ADMIN_KEY"
curl -s https://hub.example.org:8080/v1/admin/federation/members/approve \
  -H "Authorization: Bearer $ADMIN_KEY" -d '{"member_id":"<40 hex>","trust":"trusted"}'
# 3. Revoke it later
curl -s -X DELETE https://hub.example.org:8080/v1/admin/federation/members/<40 hex> -H "Authorization: Bearer $ADMIN_KEY"
# 4. Group members (2.6): make a cluster, move a member in, list
curl -s https://hub.example.org:8080/v1/admin/federation/clusters \
  -H "Authorization: Bearer $ADMIN_KEY" -d '{"name":"eu-west","label":"EU west"}'
curl -s https://hub.example.org:8080/v1/admin/federation/members/cluster \
  -H "Authorization: Bearer $ADMIN_KEY" -d '{"member_id":"<40 hex>","cluster":"eu-west"}'
# 5. A read-only key for the Federation Hub site (shown once; keep it in a 0600 file on the site's server)
curl -s https://hub.example.org:8080/v1/admin/keys -H "Authorization: Bearer $ADMIN_KEY" -d '{"name":"site","role":"monitor"}'
curl -s https://hub.example.org:8080/v1/admin/federation/clusters -H "Authorization: Bearer $MONITOR_KEY"
```

The same actions are in the admin page's Federation tab ([gateway-admin-gui.md](gateway-admin-gui.md)): issue and revoke
tokens, approve or update a member's level and label, revoke members, and watch entries, capacity and counters.

Member operator: see [federation-member.md](federation-member.md) section 4, with `GATEWAY_FEDERATION_URL` set to the
member listener (`https://hub.example.org:8443`) and `GATEWAY_FEDERATION_HUB_KEYS` to the hub key.

Admin routes (admin only unless the row says monitor; 404 when the hub is off):

| Route | Answer |
|---|---|
| `GET /v1/admin/federation/hub` (admin, monitor) | `{enabled, hub_id, hub_public_key_hex, listen, members: {pending, approved, revoked}, connected, tokens}` |
| `GET /v1/admin/federation/members` (admin, monitor) | `{members: [{member_id, public_key_hex, label, status, trust, token_id, first_seen, approved_at?, approved_by?, connected, last_seen?, software?, in_flight?, entries?, capacity?, stats?, cluster, kind, gateways, depth, reliability, verification: "self_reported"}]}` |
| `POST /v1/admin/federation/members/approve` | body `{member_id, trust?: trusted\|public (default public), label?}` → `{member_id, status, trust}`; 404 unknown, 409 revoked |
| `DELETE /v1/admin/federation/members/{member_id}` | `{member_id, status: "revoked"}` |
| `POST /v1/admin/federation/tokens` | body `{label?}` → 201 `{token_id, label, token, note}` |
| `GET /v1/admin/federation/tokens` | `{tokens: [{token_id, label, created_at, created_by, member_id, revoked}]}` |
| `DELETE /v1/admin/federation/tokens/{token_id}` | `{token_id, revoked: true}` (or the member revocation for a used token) |
| `GET /v1/admin/federation/clusters` (admin, monitor) | `{clusters: [{name, label, members: [member_id], created_at, open}]}`; revoked members are not listed |
| `POST /v1/admin/federation/clusters` | body `{name, label?}` → 201 `{name, label, members: []}`; 400 bad name or field, 409 duplicate or 64 reached |
| `PATCH /v1/admin/federation/clusters/{name}` | body `{label}` → `{name, label}`; 404 unknown |
| `DELETE /v1/admin/federation/clusters/{name}` | `{name, deleted: true}`; 409 while non-revoked members are in it |
| `POST /v1/admin/federation/members/cluster` | body `{member_id, cluster}` (`""` = none) → `{member_id, cluster}`; 404 unknown member or cluster, 409 revoked |
| `GET /v1/admin/federation/placement` (admin, monitor) | `{projects, gateways_total, power_total, share, gateways_per_project, sampled, members: [{member_id, cluster, kind, gateways, slots, reliability, eligible, power, projects}]}` (section 2.7); counts only |

Member listener routes: `GET /health`, `GET /v1/member/identity` (public: hub id and key), and the member protocol
`POST /v1/member/{hello,auth,heartbeat,command_result,leave}`.

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/hmac`, `crypto/sha256`, `crypto/tls`, `net/http`). No new
third-party code; nothing to check against CVE databases beyond the Go toolchain itself (`govulncheck ./...`).

## 6. Limitations and known risks

* **Members see the prompts they serve**, as `trusted` nodes do. Effective trust limits which members those are.
* **Self-reported capacity and answers.** There is no proof that a member ran the model it claims; the catalog digest
  helps only when the member reports one digest. Per-member counters and revocation are the remedy.
* **Plain chat only, answers whole.** Tools, images, files and workspaces stay on the hub's own nodes; members answer
  whole, so the hub user sees no tokens until the member is done.
* **One replica.** Member sessions are in memory; `GATEWAY_REDIS_URL` is refused with the hub on.
* **Relayed experience records are members' claims.** The hub checks their shape, not their truth, and members must
  trust the hub for where a record came from: records are not signed by the sending member. A receiver sees a stable
  pseudonym per sender (`m-` and 12 hex characters). A hub older than a member refuses records that name tools it
  does not know.
* **Token counts are member-reported**, capped by the request. A member can under-report; the member's own records and
  the hub's per-member counters are what an operator compares.
* **A member's failures count toward quarantine**, including `busy` and `quota_exceeded` answers; it comes back after
  `GATEWAY_NODE_QUARANTINE_SEC`.
* **Request size**: a member refuses commands larger than its own `GATEWAY_MAX_BODY_BYTES` without an answer, so the
  hub's limit should not exceed the members'.
* **Nested facts are self-reported.** A child hub's `gateways` and `depth` are bounded and shown as self-reported;
  placement power uses its `max_concurrent` and the reliability the parent measures, not its gateway count. Lower its
  trust, move it to a cluster or revoke it if it misbehaves.
* **Placement counts what callers send.** Any hub API key can send `X-P2P-Project` values; many made-up values make
  the share smaller, so projects get the two-member minimum. That changes only the order members are tried in; the
  set is bounded at 100 000 and pseudonyms expire after 30 days. The placement view counts projects without
  their cluster pins (pins are not stored).
* **Tested end to end in Compose**, not yet with a real model: `scripts/p2p.py docker-federation` runs a hub and two
  members with mock Ollamas ([../commands/p2p-docker-federation.md](../commands/p2p-docker-federation.md)). Hostile
  members are covered by the Go tests only.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Start-up: `GATEWAY_FEDERATION_HUB needs GATEWAY_TLS_CERT and GATEWAY_TLS_KEY` | The member listener is HTTPS only. Set the certificate files |
| Start-up: `... must be readable and writable by its owner only (chmod 600)` | The members file holds the pseudonym key. `chmod 600` it |
| Start-up: `... holds an invalid member record` | The file was edited by hand. Restore it from a backup; records are never skipped |
| Start-up: `... holds an invalid cluster record` or `... names a cluster that does not exist` | A hand edit broke a cluster name or removed a cluster a member still names. Restore the file |
| A monitor key gets 403 | Expected on every route except GET on hub, members, clusters and placement |
| 400 `X-P2P-Project must be one value of 32 lowercase hex characters` | Send the site's pseudonym (32 lowercase hex), once; a project UUID from the web app is not one |
| Placement `projects` is 0 after a restart | Expected: the active-project set is kept in memory only and fills again as requests arrive |
| A child hub shows `entries` empty with `depth` 4 or more | The chain under it is too deep; flatten it (members of the grandchild join a higher hub) |
| Requests fail and the member log shows `federation_loop` | Two hubs are members of each other, or the chain is deeper than four hubs; revoke one direction |
| 400 `X-P2P-Project-Cluster must be one value: empty or a cluster name` | Send a cluster name (lowercase, digits, `-`, up to 32) or an empty value |
| 409 when deleting a cluster | Move its members out first (`POST /v1/admin/federation/members/cluster` with `"cluster": ""`) |
| Member log `enrollment_refused` | Unknown or revoked token, a token bound to another member key, or a revoked member (hub log says which) |
| Member is `pending` | Approve it: `POST /v1/admin/federation/members/approve` |
| Approved member, `entries` empty | Its record has no models with nodes, `quota_remaining_tokens` 0, `usage_unavailable`, or `max_concurrent` 0 |
| Users get 503 `no_eligible_node` | The request needs `trusted` (the default) and the member is `public`, or its nodes are below the level |
| Users get 502 `upstream_error` | Every candidate failed; `stats` in the members listing shows timeouts, refusals or invalid results |
| `invalid_records` keeps rising | The member sends a record this hub refuses (another protocol version or a modified member) |
