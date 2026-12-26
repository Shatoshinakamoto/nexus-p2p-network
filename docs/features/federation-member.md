# Federation member (Go gateway)

* **Status:** implemented in the Go gateway (2026-11-09), platform roadmap phase 7, slice 7a. This page also defines
  the member protocol; the hub that speaks it (slice 7b) is [federation-hub.md](federation-hub.md).
* **Design:** [federation-design.md](federation-design.md). Code:
  [federation_member.go](../../P2P-AI-Gateways/Go/internal/gateway/federation_member.go), tests in
  `federation_member_test.go`.

## 1. Overview

A federation **hub** lets independent P2P-AI networks share capacity: a request the hub receives can run on any
member network that serves the model at the trust level the request needs. This page covers the **member** side,
a Go gateway that joins a hub. When `GATEWAY_FEDERATION=on`, the gateway:

* opens an outbound HTTPS link to the hub (no new open port, like a node connecting to its gateway);
* reports a **capacity record** every 5 seconds: model names and digests, node counts per trust level, free slots and
  the remaining quota, never node ids or hardware;
* accepts exactly three signed commands: `fed_infer` (run one chat request) and `fed_cancel` (stop one), which run
  as the internal API key `federation` under its own limits, through the gateway's normal scheduler, trust levels
  and model catalog; and `fed_experience` (store experience records another member shared: data only, refused
  unless this gateway's operator opted in, section 2.6); and `fed_accounts` (ADR-030 A2b: the account service beside
  the hub and revocations for this gateway's account subjects, refused unless `GATEWAY_ACCOUNTS_ACCEPT=on`;
  [gateway-universal-accounts.md](gateway-universal-accounts.md) section 9);
* lets the operator leave at once (`POST /v1/admin/federation/leave`) and remembers it across restarts.

Federation is off by default, and there is no built-in hub: the operator sets the hub URL, the hub's key and the
enrollment token the hub operator gave them.

## 2. How it works

```mermaid
sequenceDiagram
  participant M as Member gateway
  participant H as Hub
  participant N as Member's node
  M->>H: POST /v1/member/hello (Bearer enrollment token)
  H-->>M: hub_id, server_nonce_hex
  M->>H: POST /v1/member/auth (Ed25519 signature)
  H-->>M: session_token
  loop every 5 s
    M->>H: POST /v1/member/heartbeat {capacity}
    H-->>M: {commands: [signed envelopes]}
  end
  M->>M: verify envelope, allow-list, effective trust, caps
  M->>N: the member's own signed run_inference (or HTTP node call)
  N-->>M: answer
  M->>H: POST /v1/member/command_result {status, result}
```

### 2.1 Member protocol (what a hub implements)

All calls are `POST` with a JSON body, over HTTPS, to paths under `GATEWAY_FEDERATION_URL`. The member never follows
a redirect. Answers larger than 64 KiB (16 MiB for a heartbeat) are refused.

| Path | Auth | Member sends | Hub answers |
|---|---|---|---|
| `/v1/member/hello` | `Bearer <enrollment token>` | `{protocol_version: 1, identity: {member_id, public_key_hex, key_algorithm: "ed25519"}, client_nonce_hex, software}` | `{hub_id, server_nonce_hex, features?}`; 401 or 403 when the token is refused. `features` holds `nested_v1` on a hub that takes the nested record fields (section 2.2) |
| `/v1/member/auth` | none | `{member_id, signature_hex}` | `{session_token}` (16-512 printable characters) |
| `/v1/member/heartbeat` | `Bearer <session_token>` | `{capacity: {...}}` (section 2.2) | `{commands: [envelope, ...]}`, at most 32; 401 makes the member join again |
| `/v1/member/command_result` | `Bearer <session_token>` | `{command_id, request_id?, status, result?, error?}` (section 2.4) | any 2xx |
| `/v1/member/leave` | `Bearer <session_token>` | `{member_id}` | any; sent once, best effort |
| `/v1/member/experience` | `Bearer <session_token>` | `{accept, records: [0 to 32]}` (section 2.6); sent only when `GATEWAY_EXPERIENCE_SHARE` or `GATEWAY_EXPERIENCE_ACCEPT_TRUST` is set, at most every 10 minutes | `{accepted, refused, relayed_to}`; 404, or 403 `experience_relay_off`, means this hub does not relay and is not asked again in this session |

* `member_id` is the first 40 hex characters of SHA-256 of the member's public key (the NODE-SPEC peer id rule).
* `hub_id` matches `[A-Za-z0-9._:-]{1,64}`. The member keeps the first `hub_id` it sees; a different one on a
  reconnect stops the link until a restart (`hub_id_changed`).
* The auth signature covers `"P2PFED-AUTH-V1" || client nonce (32 bytes) || server nonce (32 bytes) || hub_id`.
* A command envelope has the NODE-SPEC 3.1 fields `payload_b64`, `signature_hex`, `gateway_id` (the hub id),
  `issued_at_unix`, `expires_at_unix`, `nonce_hex` and an optional `command_id`, and nothing else. The signature
  covers `"P2PFED-CMD-V1" || u16 len(hub_id) || hub_id || i64 issued || i64 expires || u16 len(nonce) || nonce ||
  payload` (big-endian), signed with a key listed in `GATEWAY_FEDERATION_HUB_KEYS`. The payload is
  `{command_id, type, <type>: body}` with exactly those three keys.

### 2.2 Capacity record

```json
{"version": 1, "models": [{"name": "llama3.2:1b", "digests": ["sha256:..."],
  "nodes": {"private": 0, "trusted": 2}}], "free_slots": 2, "max_concurrent": 2,
  "quota_remaining_tokens": 998500, "min_node_trust": "trusted"}
```

`nodes` counts in-service nodes that hold the model, at each level from `GATEWAY_FEDERATION_MIN_NODE_TRUST` up. The
counts use the same rules as routing and `/v1/models` (heartbeat, quarantine, drain, memory, model catalog digests),
so the hub is never offered a model the member would refuse. At most 256 models. `free_slots` is the smallest of the
federation slots left, the gateway's per-key limit and its global limit. When the usage store cannot be read,
`quota_remaining_tokens` is 0 and `usage_unavailable` is true.

**Nested fields (slice 7g, 2026-11-12).** When the hub's hello answer lists `nested_v1`, the record also carries
`gateways`, `depth` and `kind` (all three or none): a plain gateway sends `1`, `0`, `"go"`; a gateway that is also a
hub sends `"hub"`, `gateways` = itself plus the sum over its approved, routed members (at most 100 000) and `depth` =
1 + its deepest such member (0 while it has none). A hub refuses a record with only some of them, `gateways` outside
1-100 000, a negative or fractional `depth` or another `kind`, and does not route a member whose `depth` is above 3.
An older hub never sees these fields.

**Trace context (2026-11-23).** When the hub's hello answer lists `trace_v1`, the record also carries
`"trace_context": true`: this member takes a `traceparent` in `fed_infer`. A hub refuses any other value of the
field, and sends `traceparent` only to members whose record carried it. An older hub never sees the field.

**Paid-job co-signing (2026-12-21, NSR-33f).** When the hub's hello answer lists `pay_attest_v1` (the hub runs
`GATEWAY_PAY_FEDERATION_PAYOUT=member`), the record also carries `"pay_attest": true`: this member signs the answer
of a paid job whose `fed_infer` carries `attest_nonce`. A hub refuses any other value of the field. An older hub
never sees it ([paid-jobs.md](paid-jobs.md)).

### 2.3 Commands

`fed_infer` body (unknown fields are refused):

| Field | Required | Rule |
|---|---|---|
| `request_id` | yes | `[A-Za-z0-9._:-]{1,64}`; unique among the member's running requests |
| `model` | yes | a model name (`modelNameRe`); must be in `GATEWAY_FEDERATION_MODELS` when that is set |
| `messages` | yes | 1-256 messages, each exactly `{role: system\|user\|assistant, content: string}`; content at most `GATEWAY_MAX_BODY_BYTES` in total |
| `options` | no | the generation options clients may send (`temperature`, `top_p`, `top_k`, `seed`, `num_ctx`, `num_predict`, `stop`), same ranges; output capped by `GATEWAY_MAX_OUTPUT_TOKENS` |
| `min_trust` | yes | `trusted` or `public`; `private` is refused (`private_not_federated`) |
| `stream` | no | `false` only in this slice (`true` answers `unsupported`) |
| `user` | no | an opaque per-hub-user pseudonym, `[A-Za-z0-9._:-]{1,64}`; one user holds at most half of the federation slots |
| `hub_path` | no | slice 7g: the ids of the hubs the request crossed, root first; 1-4 distinct hub ids. Sent only to a member whose record carried the nested fields. A member that is also a hub refuses the request (`federation_loop`) when the list holds its own hub id or already has 4 entries |
| `traceparent` | no | 2026-11-23: the hub's `node.attempt` span as a W3C trace context (version `00`, lower-case hex, non-zero ids); anything else is refused (`invalid_request`). Sent only to a member whose record carried `trace_context`. The member never continues the hub's trace: with tracing on it starts its own `federation.request` trace with its own sampling and records the hub's span only as a span link ([request-tracing.md](request-tracing.md)) |

| `attest_nonce` | no | 2026-12-21 (NSR-33f): the hub's paid-job nonce, 32 lower-case hex; anything else is refused (`invalid_request`). Sent only to a member whose record carried `pay_attest`. On success the member adds `member_attest` (hex Ed25519 signature with its federation key) to the result and logs `pay_attested=true` |

`fed_cancel` body: exactly `{request_id}`. The answer says whether the request was running (`cancelled: true`).

`fed_experience` body: exactly `{from, from_trust, records}` (section 2.6). An accepted command is not answered; a
refused one answers `refused`.

`fed_accounts` body: exactly `{home: {issuer, key}, revoked: [{sub, at}]}`; the home passes the same checks as a
`GATEWAY_ACCOUNTS_HOMES` entry, at most 256 revocations, each a pairwise subject (`u_` and 26 base32 characters) and a
whole Unix time not in the future. Not answered when accepted; `refused` with `accounts_off` or `invalid_request`
otherwise. The member adds `accounts_audience` (its `GATEWAY_ID`) to its capacity record only when the hub's hello lists
`accounts_v1` and this gateway accepts sign-ins.

### 2.4 Results

| `status` | When | Other fields |
|---|---|---|
| `ok` | `fed_infer` answered | `result: {model, message: {role: "assistant", content}, done_reason: stop\|length, truncated, usage: {prompt_tokens, completion_tokens}}`; content cut to 4 MiB |
| `ok` | `fed_cancel` | `result: {cancelled}` |
| `cancelled` | a `fed_infer` stopped by `fed_cancel` or a leave | none |
| `error` | the request ran into a gateway error | `error: {code, message}`: the gateway's own codes, for example `no_eligible_node`, `no_capacity`, `quota_exceeded`, `rate_limit_exceeded`, `model_not_found` |
| `refused` | a verified command the member will not run | `error: {code, message}`: `unsupported_command`, `invalid_request`, `private_not_federated`, `unsupported`, `too_large`, `busy`, `duplicate_request`, `experience_off` |

An envelope that fails verification gets no answer at all (section 3); it is counted and logged.

### 2.5 Effective trust and limits

A federated request runs as the internal key `federation` (role `user`; it has no secret and cannot be used on the
API). Its level is the higher of the request's `min_trust` and `GATEWAY_FEDERATION_MIN_NODE_TRUST` (default
`trusted`), so by default only trusted and private nodes see federated prompts. Its limits are
`GATEWAY_FEDERATION_MAX_CONCURRENT`, `GATEWAY_FEDERATION_MONTHLY_TOKENS`, the per-key rate limit
(`GATEWAY_KEY_RATE_RPS`), `GATEWAY_MAX_CONCURRENT_PER_KEY` and the gateway's global limit. A full gateway answers
`busy` or `overloaded` at once, so the hub can try another member. Usage is recorded under the key id `federation`
like any key's (state file or Redis).

### 2.6 Experience records (optional, off by default)

A member can send its own experience records to the hub and store the records other members sent
([network-self-training.md](network-self-training.md) section 2.1b has the record shape, the caps and the API). Both
directions are separate opt-ins and need `GATEWAY_EXPERIENCE=true`:

| Setting | Default | Effect |
|---|---|---|
| `GATEWAY_EXPERIENCE_SHARE` | `false` | after a heartbeat, at most every 10 minutes, the member posts its next 32 own records to `/v1/member/experience` |
| `GATEWAY_EXPERIENCE_ACCEPT_TRUST` | `none` | `trusted` or `public`: `fed_experience` commands are accepted and records of at least that origin level are stored; `none` refuses the command with `experience_off` |

`fed_experience` body: `from` (`m-` and 12 hex characters, the hub's pseudonym for the sending member), `from_trust`
(`trusted` or `public`, the level the hub approved the sender at) and `records` (at most 32). The member checks every
record again, lowers its `origin_trust` to `from_trust`, drops what is below its accept level and stores the rest in
`experience/foreign.json`, apart from its own records. The status route shows `experience_shared`,
`experience_received` and `experience_refused`; the log has `experience_shared`, `experience_received` and
`experience_unavailable` records with counts only.

### 2.7 Shared benchmark queue (optional, off by default)

With `GATEWAY_BENCH_SWARM_URL=federation` a trusted member exchanges signed benchmark records with the hub through
`POST /v1/member/bench/sync`, and may run other members' benchmark jobs:
[one queue across a federation](benchmark-queue.md#one-queue-across-a-federation-nbs-27).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A stolen or rogue hub key takes over the member | Only `fed_infer`, `fed_cancel`, `fed_experience` and `fed_accounts` exist; any other type is refused. `fed_accounts` can add one account service and revocations, never change keys, users or settings; an operator's pinned home for the same issuer wins (a rogue hub could sign people in through a home it controls, as any trusted home can, so join only hubs you trust). The first two run as the capped `federation` key; no command touches keys, users, files, nodes or settings. `fed_experience` is refused unless the operator opted in; it carries records in a closed shape (menus, a label grammar, tool names from the member's own registry, counts), which are stored apart from the member's own records under caps and are read by nothing that acts | NIST AC-6, AC-3; CWE-269, CWE-20 |
| A hub or another member plants misleading or instruction-like records | Each record is checked again on the member (the hub is trusted for where a record came from, not for its shape); origin levels are lowered to the sender's level and filtered; counts are replaced, not added; caps per origin and in total with the oldest first; an admin can delete one origin's records; nothing reads them into a prompt | OWASP LLM01; CWE-20, CWE-807, CWE-770 |
| Forged, altered or replayed commands | Strict envelope parser (missing, null, unknown or mistyped fields refused); pinned hub keys (one or two); lifetime at most 300 s, 30 s skew, overflow-safe TTL check; signature over the tagged layout; replay cache keyed on the decoded nonce, holding every nonce until its envelope expires; a full cache refuses commands | NIST SC-8, SC-13, IA-3; CWE-345, CWE-294, CWE-190 |
| A node signature reused as a hub command (or the reverse) | Separate tags (`P2PFED-AUTH-V1`, `P2PFED-CMD-V1` against `P2PNODE-*`) and a member key that must differ from the node and plan keys | NIST SP 800-57; CWE-323 |
| A man in the middle on the link | `https://` only (no plaintext option, even with `GATEWAY_ALLOW_INSECURE_HTTP`), TLS 1.2+, verification on, optional private CA, leaf pin, mutual TLS; no redirects, so the bearer token only goes to the hub URL | NIST SC-8, SC-23; CWE-319, CWE-295, CWE-601 |
| Prompts reach low-trust nodes | Effective trust (2.5); `private` requests are refused; the record lists only nodes at or above the minimum | NIST AC-4; CWE-200 |
| The member reveals its contributors | Counts per level only, never node ids, names, endpoints or hardware | NIST AC-4; data minimisation |
| Hostile request content | Allow-listed fields, messages rebuilt as role and content only, size and count bounds, the same option checks as client requests, model scope (`GATEWAY_FEDERATION_MODELS`) | NIST SI-10; CWE-20, CWE-770 |
| The hub floods the member | 32 commands per heartbeat, bounded answers, concurrency, per-user share, rate limit, monthly cap, the gateway's own admission control; at most 64 results in flight | NIST SC-5; CWE-770, CWE-400 |
| Node output spoofs fields | Results rebuilt from allow-listed fields; text cut at 4 MiB on a character boundary | CWE-345, CWE-20 |
| Secrets leak | The token comes from an owner-only file (never an environment value), the key from an owner-only seed file; neither is logged or shown by the status route; errors never contain file content | CWE-532, CWE-526, CWE-732, CWE-200 |
| No record of federated work | One structured `federation` log record per request (`command_id`, `request_id`, model, level, user pseudonym, token counts, outcome, duration, job id) and per link event (`joined`, `link_error`, `left`, `command_rejected`, `command_refused`); never prompt or answer text; hub values are pattern-checked first | NIST AU-2, AU-3, AU-12; CWE-117, CWE-532 |
| The member cannot leave a bad hub | `POST /v1/admin/federation/leave` drops the link and cancels running requests at once and writes a marker file; `GATEWAY_FEDERATION=off` plus a restart also works | NIST AC-2(3) |

This implements controls; it does not by itself make a deployment compliant with any framework.

## 4. How to use it

1. Get from the hub operator: the hub's member URL, its command public key (64 hex) and a member enrollment token.
2. Store the token in an owner-only file, for example a Docker or Kubernetes secret:
   `install -m 600 /dev/stdin /run/secrets/federation_token`.
   On Windows the program reads the file's access list. When other users may read the file it writes a warning at the start and
   goes on; limit the file to your own account in its security settings.
3. Set (placeholders):

   ```bash
   GATEWAY_FEDERATION=on
   GATEWAY_FEDERATION_URL=https://hub.example.org:8443
   GATEWAY_FEDERATION_HUB_KEYS=<64 hex from the hub operator>
   GATEWAY_FEDERATION_TOKEN_FILE=/run/secrets/federation_token
   GATEWAY_FEDERATION_KEY_FILE=/keys/federation_key        # created 0600 on first start
   GATEWAY_FEDERATION_MAX_CONCURRENT=2
   GATEWAY_FEDERATION_MONTHLY_TOKENS=1000000
   GATEWAY_FEDERATION_MIN_NODE_TRUST=trusted
   # optional: GATEWAY_FEDERATION_MODELS=llama3.2:1b,qwen2.5:7b
   # optional: GATEWAY_FEDERATION_CA_FILE, GATEWAY_FEDERATION_TLS_PIN_SHA256,
   #           GATEWAY_FEDERATION_CLIENT_CERT, GATEWAY_FEDERATION_CLIENT_KEY,
   #           GATEWAY_FEDERATION_PROXY (a hub behind NAT, below)
   ```

   **A hub behind NAT (ADR-026 phase 3).** When the hub has no open port, its operator runs `p2preach serve` next to
   it (forwarding the member port) and gives you the hub's relay name and relay. Run the reach sidecar
   (`p2pegress` in gateway mode with `P2P_EGRESS_GATEWAY_TARGETS=<hub id>.reach.p2p-ai.invalid:8443` and
   `P2P_EGRESS_REACH_RELAYS`, [p2pegress.md](../commands/p2pegress.md)) and point the link at it:

   ```bash
   GATEWAY_FEDERATION_URL=https://<hub id>.reach.p2p-ai.invalid:8443
   GATEWAY_FEDERATION_PROXY=http://reach-egress:3128   # http://host:port only: a CONNECT proxy for the hub link
   ```

   The proxy carries only ciphertext: TLS to the hub is verified inside the tunnel for the relay name (the hub's
   certificate must hold it), with the same CA, pin and client certificate settings. After the first connection the
   sidecar tries a hole punch, so later links may go directly over QUIC. Everything else on the gateway stays direct.
   Tested by `scripts/p2p.py docker-federation --via-reach` ([p2p-docker-federation.md](../commands/p2p-docker-federation.md#through-a-relay---via-reach)).

4. Start the gateway and check the link: `curl -s -H "Authorization: Bearer $ADMIN" https://gw.example/v1/admin/federation`.
   The answer has `state` (`starting`, `connected`, `disconnected` or `left`), `hub_id`, `member_id`,
   `member_public_key_hex` (give it to the hub operator for approval), `last_error` (a code), `last_heartbeat_at`,
   `last_capacity`, `in_flight`, `counts` (`accepted`, `completed`, `failed`, `cancelled`, `refused`, `rejected`,
   `results_not_sent`), `limits` and `usage`.
5. To leave: `curl -s -X POST -H "Authorization: Bearer $ADMIN" https://gw.example/v1/admin/federation/leave`.
   To join again later, delete `<GATEWAY_FEDERATION_KEY_FILE>.left` and restart.

Hub key rotation: list the old and the new key (`GATEWAY_FEDERATION_HUB_KEYS=<old>,<new>`), restart, and drop the old
one after the hub has switched. The order matters: the members must list both keys before the hub switches,
otherwise a member rejects the new key's commands (`rejected` grows) and runs nothing. `TestFederationHubKeyRotation`
runs the whole sequence with a real hub and member: old key alone, both keys with either signing, the new key alone, and a
member left on the old key alone (its node is never reached).

The settings, with types, ranges and security notes, are in the gateway specification
([P2P-AI-Gateways/SPEC.md](../../P2P-AI-Gateways/SPEC.md) section 1) and the admin config wizard (group
"federation").

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/tls`, `crypto/x509`, `net/http`, `log/slog`). No new third-party
code, so there is nothing new to check for CVEs; the Go toolchain is covered by `govulncheck` in CI.

## 6. Limitations and known risks

* **Hub tests in Go only so far.** The hub (slice 7b, [federation-hub.md](federation-hub.md)) is tested with real
  member gateways in Go tests; the Compose run with a hub and two members is slice 7c.
* **No streaming.** `fed_infer` returns the whole answer; streamed tokens come with the hub.
* **One replica.** Turn federation on for one gateway replica only. Several replicas with the same key file would join
  as the same member and share its quota through Redis, but each would run its own link.
* **Results can be lost.** A result is sent once; if the hub is unreachable at that moment (or more than 64 results
  are in flight), it is dropped and counted in `results_not_sent`, and the hub sees a timeout. The tokens stay charged.
* **Members see federated prompts.** The member's operator and the nodes that serve a request can read it, as with
  any `trusted` node today; effective trust limits who that can be.
* **Self-reported capacity.** The record is a routing hint for the hub, not proof.
* **Experience records are claims.** With `GATEWAY_EXPERIENCE_ACCEPT_TRUST` set, a hub (or a stolen hub key) can
  send records under any origin, within the caps; another member's counts cannot be verified. They are kept apart
  and nothing acts on them in this version. With `GATEWAY_EXPERIENCE_SHARE` set, other members that accept records
  learn this gateway's task types, operating-system labels (without image names), model names, tool sequences and
  counts under a stable pseudonym.
* **UBI and FIPS.** The member uses Go's TLS stack; in FIPS mode use a Go toolchain built for FIPS 140-3 (Go's
  `GOFIPS140` module) and keep Ed25519 out of FIPS-only deployments until it is approved there.

## 7. Troubleshooting

| `last_error` or symptom | Cause and fix |
|---|---|
| Start-up error `federation (GATEWAY_FEDERATION_*): ...` | A token or key file is missing, not a regular file, readable by group or others (`chmod 600`), the token is shorter than 16 characters or has spaces, the CA or client certificate does not load, or the key equals the node or plan key |
| `hub_unreachable` | DNS, firewall or proxy (`HTTPS_PROXY` is honoured, but not in [offer mode](public-offer.md), which also reaches public addresses only), or TLS failed: wrong CA file, pin mismatch, expired certificate |
| `enrollment_refused` | The hub refused the token: ask the hub operator for a new one |
| `auth_refused` | The hub refused the signature, or the member is not approved yet |
| `bad_hub_answer` | The hub answered with a redirect, an error status or a malformed body |
| `hub_id_changed` | The hub URL now reaches a different hub; check the URL, then restart |
| `federation_loop` | This gateway is also a hub and `GATEWAY_FEDERATION_URL` reaches its own hub (same hub id). Point it at the parent hub |
| `command_refused` with code `federation_loop` | The request already crossed this hub or four hubs: two hubs are members of each other, or the chain is too deep. Revoke one direction |
| `rejected` grows | Commands fail verification: wrong `GATEWAY_FEDERATION_HUB_KEYS` (a rotation not listed yet), clock skew over 30 s, or replays; the log has a `command_rejected` record with the code |
| Requests answer `no_eligible_node` | No node at the effective level holds the model; lower `GATEWAY_FEDERATION_MIN_NODE_TRUST` only if public nodes may see federated prompts |
| Requests answer `quota_exceeded` | `GATEWAY_FEDERATION_MONTHLY_TOKENS` is used up for this month |
