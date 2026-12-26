# Node port and federation hub port

These are the routes machines use to join a gateway: P2P nodes on the **node port**, member gateways on the **federation
hub port**. (The legacy NodeBridge adapter was removed with ADR-031.) People and apps never call them. The main API is on
[gateway.md](gateway.md).

The direction matters: **the node always calls the gateway.** There is no route for "the gateway sends a job to the
node". The gateway hands signed jobs back in the answer to the node's heartbeat. So a node's machine opens no port.

Normative protocol: [NODE-SPEC section 3](../../P2P-AI-Nodes/spec/NODE-SPEC.md) (message fields, signatures, retry
rules). Plain-language walk-through: [DEPLOYMENT.md](../../DEPLOYMENT.md#how-a-node-joins-a-gateway-in-plain-words).

## Node attachment protocol (Go gateway node port)

* **Address:** `GATEWAY_NODE_LISTEN`, `8090` in the Compose stacks. TLS is required off loopback.
* **Served by:** `P2P-AI-Gateways/Go/internal/gateway/node_attach.go`. The decentralized gateway serves the same steps on
  `DGW_NODE_LISTEN` (default `127.0.0.1:8091`, `decentralized/gateway/src/node_attach.ts`).
* **Called by:** all five nodes (`P2P-AI-Nodes/{Python,Go,Rust,TypeScript,CPP}`), with the same `node.json`.

```mermaid
sequenceDiagram
  participant N as Node
  participant G as Gateway node port
  N->>G: GET /v1/node/identity (optional: check the gateway key)
  N->>G: POST /v1/node/hello (enroll token, node public key, nonce)
  G-->>N: gateway_id, server nonce
  N->>G: POST /v1/node/auth (Ed25519 signature over both nonces)
  G-->>N: session token
  N->>G: POST /v1/node/capabilities (hardware, models, platform, sandbox)
  loop every few seconds
    N->>G: POST /v1/node/heartbeat (load, loaded models)
    G-->>N: signed commands (run_inference, load_model, run_job, ...)
    N->>G: POST /v1/node/events (tokens, progress)
    N->>G: POST /v1/node/command_result
  end
```

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/health` | none | Liveness of the node listener |
| `GET` | `/v1/node/identity` | none | The gateway's id and Ed25519 public key, so a node owner can compare it with the key file they were given |
| `POST` | `/v1/node/hello` | enroll token (unless open enrollment is on) | Step 1: the node sends `{protocol_version, identity:{peer_id, public_key_hex}, client_nonce_hex}`; the gateway answers `{gateway_id, server_nonce_hex}` |
| `POST` | `/v1/node/auth` | proof of the node key | Step 2: `{peer_id, signature_hex}` over both nonces and the gateway id; answers `{session_token}` |
| `POST` | `/v1/node/capabilities` | session token | Step 3: hardware, loaded models, mode, optional platform record and sandbox and web runner records |
| `POST` | `/v1/node/heartbeat` | session token | Step 4: `{status, wait_ms?}`; the answer carries the signed commands for this node. With `wait_ms` the gateway holds the request until a command is queued or the wait ends (at most 10 s and a third of `GATEWAY_HEARTBEAT_TIMEOUT_SEC`) and adds `held: true` (instant pickup, NODE-SPEC section 3) |
| `POST` | `/v1/node/events` | session token | Step 5: streaming events of a job (tokens, tool calls, progress, errors). One `token` event may carry many tokens (NODE-SPEC 3.3 "Token batching"); the body limit is `max(GATEWAY_MAX_BODY_BYTES, 64 KiB)` (ADR-055) |
| `POST` | `/v1/node/command_result` | session token | Step 6: the result of one command |
| `GET` | `/v1/node/files/{file_id}` | session token and `X-P2P-Grant` | Download one file the gateway granted to this node for this job (inputs, workspace copies) |
| `POST` | `/v1/node/files` | session token and `X-P2P-Grant` | Upload a changed workspace file under a per-collection grant (workspace sync delta) |
| `POST` | `/v1/node/model_call` | session token, and a run grant issued to this node | A tools node's model call under its foreman grant `{grant_id, messages, tools?, options?}`; the gateway routes it like an agent step and answers `{message, usage, job_id}`. The model is fixed by the grant; file, workspace and session ids are refused. 404 unless `GATEWAY_FOREMAN=on` ([foreman-run-grants.md](../features/foreman-run-grants.md)) |
| `POST` | `/v1/node/foreman_report` | session token, the grant's own node | End-of-loop report `{grant_id, status: done\|failed\|stopped\|budget, steps, summary}`; ends the grant, accepted once; the summary is returned marked untrusted; `GATEWAY_FOREMAN=on` |
| `POST` | `/v1/node/foreman_test` | session token, the grant's own node, and a grant with `max_test_runs` > 0 | Run the project's tests once under the foreman grant `{grant_id, framework, cwd?}` (framework one of `cargo`, `go`, `make`, `npm`, `pytest`, `unittest`); the gateway builds the fixed test argv itself, re-checks the owner key's exec and editor rights and the project copy, and answers the run_tests tool result. Each call spends one of the grant's test runs (a busy sandbox refunds it). Errors: 400 unknown field, 403 `test_runs_not_granted`, 409 `copy_changed`, 410 `grant_ended`, 429 `budget_exhausted` or `concurrency_limit` (one run at a time); 404 unless `GATEWAY_FOREMAN=on` ([foreman-run-grants.md](../features/foreman-run-grants.md)) |
| `GET` | `/v1/probe` | none | Signed latency probe on the node port `?nonce=<32 hex>`: `{gateway_id, nonce, ts, sig}`, the same form as on the API port; discovery (and LAN discovery) times it over the connection whose certificate it checked against the advert pin. `GATEWAY_DISCOVERY_ADVERTISE` or `GATEWAY_DISCOVERY_LAN` ([discovery-advertise.md](../features/discovery-advertise.md)) |
| `GET` | `/v1/discovery/advert` | none | The gateway's current signed advert (text, the canonical JSON the directories get), for LAN discovery: a node that found this gateway over multicast DNS fetches it here and keeps the gateway only if the signature verifies, the id matches the mDNS answer and the served certificate matches `tls_pin_sha256` (CWE-345, CWE-295). Cached 60 s. 404 unless `GATEWAY_DISCOVERY_LAN=on` ([lan-discovery.md](../features/lan-discovery.md)) |

The decentralized gateway also serves one internal loopback route of its own: `POST /n/{secret}/api/chat` on a
`127.0.0.1` proxy port. Its base library (gateway-core) routes chats to HTTP nodes, so each attached node is registered
there with this endpoint and a random 128-bit secret in the path (CWE-306); the proxy turns the Ollama-form request into a signed
`run_inference` command for that node. Nothing outside the gateway process calls it, and an unknown secret answers 404
(any other method or path also answers 404; `decentralized/gateway/src/node_attach.ts`). The removed NodeBridge had the same shape at `/n/{peer}/api/chat`.

What the gateway sends back on the heartbeat is a closed set of typed commands, each one an Ed25519-signed envelope with
expiry and a one-time number: `load_model`, `unload_model`, `run_inference`, `cancel_job`, `health_check`, `run_job`,
`cancel_run`, `eval_job`, on all five nodes `embed` (a node that answers it lists `embed_v1` in its capabilities `features`), on all five nodes `model_info` (listed as `model_info_v1`), and on the Go node also `web_fetch`, `session_open`, `session_op`, `run_workflow_task`, and `cancel_workflow_task` (`workflow_v1`, opt-in via `workflow_worker.enabled`) (NODE-SPEC section 3.2). A
node never runs a shell or a program for a command itself; `run_job` and sessions go to its sandbox runner. A node refuses
any envelope whose signature, gateway id, expiry or nonce is wrong.

### How it is secure

* **Enrollment.** `hello` needs the enrollment token, compared in constant time (CWE-306, CWE-208). Open enrollment is a
  separate, explicit setting ([open-enrollment.md](../features/open-enrollment.md)).
* **Identity.** The peer id is derived from the node's own Ed25519 key and proven by a signature over fresh nonces from
  both sides, so a replayed login fails (CWE-294, CWE-287).
* **Approval.** With `GATEWAY_NODE_REQUIRE_APPROVAL` an attached node gets no work until an admin approves it with hardware
  limits ([node-approval.md](../features/node-approval.md)).
* **Signed work.** Every job is signed by the gateway and checked by the node, which also enforces its own policy (model
  digest, limits, allowed operations) independently of the gateway (ADR-004, ADR-006, CWE-345).
* **Scoped file grants.** File routes need a grant that names the file or collection, the node and the job, and it expires
  (CWE-639, CWE-284).
* **Pre-auth limits.** Per-IP rate limit, body caps and lockout match the main API (CWE-770, CWE-307). Failed node
  sign-ins have their own counter since 2026-12-26: they no longer lock out API clients behind the same address, nor the other
  way round, and a good node sign-in does not clear the clients' count. A request with a
  live session token is charged to that node's own bucket instead, ten times the per-IP rate and burst (200/s and 400
  with the defaults; added 2026-11-12), so clients and other nodes behind the same address cannot use up a node's
  allowance and its token events are not refused with 429 under load (NIST SC-5).
* **Bounded holds.** A held heartbeat ends when a command is queued, when `wait_ms` passes, when the node disconnects
  or when the gateway stops. A `wait_ms` that is not a positive whole number is ignored (CWE-20). There is at most one
  held request per attached peer at a time in practice, and every request is still charged to the peer's bucket
  (CWE-400, NIST SC-5).
* **Departed nodes.** A node that closes its held heartbeat (it is stopping, or its connection broke) is taken out of
  routing at once and counts as offline until its next heartbeat, which routes it again. A command already queued for
  it stays queued, and a request waiting for that node's acknowledgement fails over within about a second instead of
  after the heartbeat timeout (fail closed for routing, NIST SC-5).
* **Complete answers.** A job's answer must match the `completed` event's `result_sha256` and, when the node sends it,
  `token_events` (NODE-SPEC 3.3). Otherwise a non-streamed answer is rebuilt from `result_gzip_b64` when possible, or the
  job fails as a node error; a stream ends with an error line, never a clean `done` (CWE-354, NIST SI-7; added
  2026-11-12).

## Federation member protocol

A gateway can join another gateway, the **federation hub**, as a member and answer the hub's users with its own nodes.
The member calls the hub, the same way a node calls a gateway.

* **Address:** `GATEWAY_FEDERATION_HUB_LISTEN` on the hub (for example `0.0.0.0:8443`, TLS). The hub can run inside the
  Go gateway (`GATEWAY_FEDERATION_HUB=on`) or alone (`P2P-AI-Gateways/Go/cmd/federation-hub`).
* **Served by:** `P2P-AI-Gateways/Go/internal/gateway/federation_hub.go`. **Called by:** the Go gateway's member side
  (`federation_member.go`) and the decentralized gateway (`decentralized/gateway/src/federation.ts`).
* **Reach rendezvous on this port:** with `GATEWAY_REACH_RENDEZVOUS=on` the hub port also serves the four
  `/v1/reach/*` routes listed in [gateway.md](gateway.md#reach-rendezvous-hole-punch-signaling), so members and nodes need one
  public address.
* Guides: [federation-hub.md](../features/federation-hub.md), [federation-member.md](../features/federation-member.md),
  [federation-design.md](../features/federation-design.md).

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/health` | none | Liveness of the hub listener |
| `GET` | `/v1/member/identity` | none | The hub's id and public key |
| `POST` | `/v1/member/hello` | member enrollment token | Start a session: protocol version, member public key, nonce |
| `POST` | `/v1/member/auth` | proof of the member key | `{member_id, signature_hex}`; answers a session token |
| `POST` | `/v1/member/heartbeat` | member session | Send capacity; the answer carries signed `fed_infer` and `fed_cancel` commands |
| `POST` | `/v1/member/command_result` | member session | Results and streamed output of a federated request |
| `POST` | `/v1/member/experience` | member session | Share experience records with the hub (`GATEWAY_FEDERATION_HUB_EXPERIENCE`) |
| `POST` | `/v1/member/embodied` | member session, approved member | Share embodied pack heads `{accept, heads[]}` (at most 32 heads, 16 KiB each, one call per minute); the hub verifies each head, stamps `from` and `from_trust` from its member file and relays them as a signed `fed_embodied_heads` command to accepting members, storing nothing; 403 `embodied_relay_off` unless `GATEWAY_EMBODIED_FEDERATION_HUB=on` ([embodied-commons.md](../features/embodied-commons.md) section 9, ENW-1) |
| `POST` | `/v1/member/bench` | member session, approved member at trust `trusted` | NBS-27: share benchmark result records `{accept, records[]}` (at most 8 signed `nexus-bench-result-v1` records of 256 KiB, one call per minute); the hub verifies each, stamps `from` and relays them as a signed `fed_bench_records` command to accepting trusted members, storing nothing; 403 `not_trusted` for a public member, 403 `bench_relay_off` unless `GATEWAY_BENCH_FEDERATION_HUB=on` (hello feature `bench_v1`; [benchmark-queue.md](../features/benchmark-queue.md) "Federation") |
| `POST` | `/v1/member/hub` | member session, approved member at trust `trusted` | Share community hub listings `{accept, manifests[], leases[]}` (at most 8 signed nexus-share manifests of 64 KiB and 16 leases, one call per minute); the hub verifies each record, stamps `from` and relays them as a signed `fed_hub_listings` command to accepting trusted members, storing nothing; 403 `not_trusted` for a public member, 403 `hub_relay_off` unless `GATEWAY_HUB_FEDERATION_HUB=on` (hello feature `hub_v1`; [community-hub.md](../features/community-hub.md) section 9, CSH-15) |
| `POST` | `/v1/member/boards` | member session, approved member at trust `trusted` | Exchange shared task boards `{boards: [{name, digest, envelope?}]}` (at most 8 per call, one call per 5 s); each envelope is Ed25519-signed; the hub answers with its merged boards (`GATEWAY_FABRIC_BOARDS=shared` on both sides, [sync-fabric.md](../features/sync-fabric.md)) |
| `POST` | `/v1/member/coord` | member session, approved member at trust `trusted` | One coordinator-queue operation for one of the member's keys `{op: list\|join\|view\|wait\|renew\|release, key_id, resource?, ticket?, units?, note?, timeout_s?}`; only resources created with `"shared": true`, acting only in the member's `fm:<member>:` namespace; 403 `coord_off` unless `GATEWAY_COORD_QUEUES_FEDERATION=on` ([coordinator-queues.md](../features/coordinator-queues.md), CWF-17) |
| `POST` | `/v1/member/a2a` | member session, approved member at trust `trusted` | A2A-4a: `{op: publish, card_url, key, card}` lists the member's own A2A card in the hub directory (card must verify with `key`, https, JSON-RPC on the card's host, printable name); `{op: withdraw}` removes it; 403 `a2a_dir_off` unless the hub runs `GATEWAY_A2A_DIRECTORY=on` ([a2a-server.md](../features/a2a-server.md#federation-agent-directory-a2a-4a)) |
| `POST` | `/v1/member/leave` | member session | Leave the federation |

The hub's admin routes (`/v1/admin/federation/*`) are on the main API: [gateway.md](gateway.md#administration).

**Security:** members are approved one by one by the hub admin, tokens are stored only as SHA-256 hashes, a revoked member's
session ends at once, and every command is signed by the hub (NIST AC-2, IA-3, CWE-345). Capacity a member reports is
labelled `verification: self_reported`.

## NodeBridge (removed)

NodeBridge translated between NODE-SPEC nodes and the older gateway contract for the Python, TypeScript and Rust
gateways. It was removed with them on 2026-11-17 ([ADR-031](../DECISIONS.md#adr-030--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge));
nodes attach to the Go gateway's node port above. The last commit with its source is 56e497b.

## Test evidence

* Attachment of all five node languages to the Go gateway: the Docker run
  `python scripts/p2p.py docker-p2p --node-lang <lang>` passed 189 of 189 checks for each language on 2026-11-07
  ([STATUS.md](../../STATUS.md)), and later runs are in `HistoryTest/runs/`.
* Decentralized gateway: `node decentralized/run.mjs check-nodes` ([decentralized-run.md](../commands/decentralized-run.md)).
* Route coverage of this page: [check-api-docs.md](../commands/check-api-docs.md#test-evidence).
