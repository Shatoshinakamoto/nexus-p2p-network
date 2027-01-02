# Design: several Go gateway replicas with attached nodes

* **Status:** design 2026-11-08. **Phase 1 built 2026-11-23** (`shared_nodes.go`: shared approvals and signing-key check). **Phase 2 built 2026-11-23 as the replica relay** (`shared_relay.go`, `GATEWAY_REPLICA_RELAY`, section 3.1): users on any replica reach every attached node; each node still talks to one home replica. Stateless attachment (any replica answering any node call, option C below) is not built. **2026-12-12 (PRC-A-06, PRC-B-01, PRC-B-16, PRC-B-41), all opt-in:** shared node sessions (`GATEWAY_NODE_SESSIONS=shared`, `shared_node_sessions.go`, section 3.2): any replica answers any node call by forwarding it to the session's replica, so the node port needs no source-IP affinity; shared GPU memory reservations for attached nodes (`GATEWAY_RELAY_SHARED_VRAM`, section 3.3); relayed jobs join the caller's trace (`GATEWAY_RELAY_TRACE_JOIN`, section 3.4). **PRC-B-01a (2026-12-12, opt-in):** option C step 2 as `GATEWAY_NODE_SESSIONS=failover` (`shared_node_failover.go`, section 3.5): another replica takes a stopped replica's node sessions over from sealed records (no new sign-in), and relayed chat jobs go through a command queue and an event stream in Redis, so they survive the crash of the node's replica.
* **Source:** `docs/MASTER-TODO.md` section 1 ("An attached node is held by one gateway replica only ... Design what happens with several gateway replicas", "Share node approvals across gateway replicas").

## 1. Overview

With `GATEWAY_REDIS_URL` set, several Go gateway replicas behind one load balancer already share rate limits, usage caps, concurrency leases, API keys, HTTP-registered nodes and job status ([gateway-shared-state.md](gateway-shared-state.md)). **Attached nodes are the exception**: everything about them lives in the memory of the replica the node talks to (`node_attach.go`, `nodeAttach`):

| State | Where it lives today | Why it matters with several replicas |
|---|---|---|
| Pending hello (nonces for the auth signature) | `nodeAttach.pending` | `hello` on replica A, `auth` on replica B: B answers 401 "no pending hello" |
| Session token (SHA-256 digest) | `nodeAttach.sessions` | Heartbeat on B: 401, the node re-authenticates over and over |
| Capabilities, loaded models, last seen | `attachedPeer` | B does not know the node exists |
| Queue of signed commands | `attachedPeer.queue` | A user request on B cannot reach a node attached to A |
| Result and event channels of running jobs | `attachedPeer.results`, `.jobs` | Events posted to B never reach the request waiting on A |
| Routing entry | local `Registry`, deliberately never shared (`syncNode`) | Correct today: only A can deliver, so only A routes |
| Approvals | `approvalStore`, one file per replica | Approval on A is unknown to B |
| Command-signing key | `GATEWAY_NODE_KEY_FILE`, one per replica | Each replica creates its own key unless they share the file; a node trusts one public key |

So with a load balancer in front of the node port, attachment breaks. With replicas that each have their own address, each node works with the replica it is configured for, but a user request only sees the nodes of the replica it landed on.

## 2. Options

| | A. One attachment replica | B. Sticky nodes, replicas forward to each other | C. Shared session and queues in Redis (any replica serves any node) |
|---|---|---|---|
| How | API replicas scale; one replica (or an active/standby pair) owns the node port; API replicas send jobs to it over an internal authenticated call | A node stays on one replica (consistent hashing on peer id at the load balancer). Shared registry says which replica holds which node; a request on B is forwarded to A | Nodes poll anyway. Pending hellos, sessions, queues, events and approvals move to Redis; any replica can answer any node call; the waiting request reads events from Redis |
| Fits the protocol | Yes | Needs a load balancer that hashes on something inside the request (peer id is in the body, not the TLS layer) | Yes: NODE-SPEC is request/response polling, no long-lived connection |
| New trust boundary | Replica to attachment replica | Replica to replica | Replicas to Redis (already exists for keys and limits) |
| Failure of one replica | Attachment down until standby takes over | Its nodes re-attach elsewhere after a timeout | Nothing node-specific is lost; in-flight jobs on that replica fail and can be retried |
| Latency | One internal hop per job | One hop when the request lands on the wrong replica | One Redis round trip per poll and per event batch |
| Work | Small | Medium, and load balancer specific | Large |

## 3. Recommendation

**Phase 0 (now, documented):** one replica serves the node port. API-only replicas are fine as long as they do not take node traffic and route nothing to attached nodes (they have none). `deploy/gateway/compose.yml` runs one replica. This is the supported setup until phase 2.

**Phase 1: share what is cheap and security relevant.** Built 2026-11-23 as below, with two refinements: a version counter `P:nodeappr:ver` so replicas reload the hash only when it changed (checked every 2 s instead of a Redis read per routing decision; the last good copy is used for at most 30 s without Redis, then nobody is approved), and the approvals file is imported once (`HSETNX`, Redis wins) and then no longer written. Tests: `shared_nodes_test.go`.
* Approvals in Redis (`P:nodeappr` hash, peer id to JSON limits), written by the admin API on any replica, read by every replica on each routing decision, same validation as the file today. Closes the "approvals per replica" accepted risk.
* One command-signing key for all replicas, from a secrets manager (Vault, Kubernetes or OpenShift secret with encryption at rest), mounted read-only as `GATEWAY_NODE_KEY_FILE`. Replicas must refuse to start if a replica with another public key is registered in Redis (`P:nodekey`), so a misconfigured replica cannot sign jobs nodes reject.

### 3.1 Phase 2 as built: the replica relay (2026-11-23)

Option C moves every part of a node's session into Redis. The node layer holds much more than the table in section 1 (sandbox runs and probes, web fetches, compose tests, workspace copies and their file grants, process sessions), so C would mean rewriting all of it. The relay gets the main benefit, **a user request on any replica reaching any attached node**, without moving the session: the node keeps one home replica, and jobs travel to that replica through Redis. Pheonix was asked to choose between the two on 2026-11-23; the relay was built first as the recommended option.

```mermaid
sequenceDiagram
  participant N as Node
  participant A as Replica A (home)
  participant R as Redis
  participant B as Replica B
  participant U as User
  N->>A: hello, auth, heartbeats (as before)
  A->>R: every 2 s: signed advert P:relay:node:<peer> (PX 10 s)
  B->>R: every 2 s: read adverts, route the node as a relayed entry
  U->>B: POST /api/chat
  B->>R: LPUSH P:relay:q:<A> signed forward request
  A->>R: BRPOP, check MAC, age, run-once marker
  A->>N: signed run_inference (as before)
  N->>A: events
  A->>R: XADD P:relay:out:<B> signed records acc, head, data..., end
  R->>B: XREAD (one reader per replica)
  B->>U: streamed answer
```

* **Adverts.** Each replica with the node listener publishes every routed, approved, live node (name, kind, hardware, models, loaded models with digests, devices, trust level, `serve_public_network`, `serve_master`, job limits) as `P:relay:node:<peer>` with a 10 s lifetime, plus the index set `P:relay:nodes` (at most 4,096). The others read them every 2 s and route the node as an attached entry with `relayHome` set. A node that is attached to the reading replica itself is routed directly (no relay hop). With approval on, the reading replica also checks the peer against the shared approvals.
* **Forward requests.** A relayed job is pushed to the home replica's list `P:relay:q:<replica>` (at most 1,024 waiting, 60 s lifetime). The home replica takes it with `BRPOP`, checks it and runs it with its normal attached-node code (`dispatchOrigin`), so approval, digest pinning, origin checks and failover detection all happen exactly as for a local request.
* **Answers.** The home replica writes numbered records to the caller's stream `P:relay:out:<caller>` (`acc` when it took the job, `head` with the status, `data` chunks of at most 16 KiB, `ka` keep-alives every 3 s, `end`). Each replica has one reader for its own stream and hands records to the waiting request.
* **Failure handling.** No `acc` within 5 s: the home replica is gone or busy, and the request fails over to another node. No record within 20 s after that: the request fails (`the node's gateway replica stopped answering`). A user who leaves sets `P:relay:stop:<job>`; the home replica checks these once a second and cancels the job. A busy node or a full home replica answers as busy (`X-P2P-Node-Busy`), so the scheduler tries the next node without counting a fault.
* **What a relayed node takes.** Chat (`/api/chat`, `/v1/chat/completions`, streamed or not). Embeddings, model info, model provisioning and unload commands, and the workspace tools stay with the home replica.

### 3.2 Option C step 1 as built: shared node sessions (2026-12-12, `GATEWAY_NODE_SESSIONS=shared`)

The relay made users on any replica reach every node. Shared sessions do the same for the node side: a node's
hello, auth, heartbeats, events, command results, foreman calls and workspace file calls may land on any replica.

```mermaid
sequenceDiagram
  participant N as node
  participant LB as round-robin load balancer
  participant A as replica A (holder)
  participant R as Redis
  participant B as replica B
  N->>LB: hello
  LB->>A: hello (pending kept on A)
  A->>R: SET P:nsess:hello:<peer> = A (60 s)
  N->>LB: auth
  LB->>B: auth
  B->>R: GET P:nsess:hello:<peer> -> A, A alive?
  B->>R: LPUSH P:nsess:q:<A> HMAC("ncall", A, call)
  R->>A: BRPOP, A runs /v1/node/auth itself
  A->>R: SET P:nsess:tok:<sha256(token)> = A.<peer>
  A->>R: XADD P:relay:out:<B> signed acc/head/data/end
  R->>B: XREAD, B answers the node
```

* **What is shared:** which replica holds each pending hello (`P:nsess:hello:<peer>`, 60 s), which replica holds each session (`P:nsess:tok:<sha256(token)>` = `<replica>.<peer>`, 30 min, refreshed at most once a minute on contact), and which replicas are alive (`P:nsess:live:<replica>`, 10 s, refreshed every 2 s; deleted on a clean stop).
* **What stays on the holder:** the session itself, the command queue, the running jobs' channels, workspace grants, probes. A node call that lands elsewhere is forwarded through Redis (`P:nsess:q:<replica>`) and answered through the relay's signed answer stream, so the holder runs its normal handler with its normal checks.
* **No secret goes to Redis:** the forwarding replica sends the SHA-256 digest of the session token and of the workspace grant token (`X-P2P-Grant`), which is how the holder already looks them up. The enrollment token is only read by hello, which is always answered locally.
* **A holder that stops:** its liveness mark expires within 10 s (at once on a clean stop); the next node call on another replica is not forwarded and gets 401, so the node signs in again there, which becomes its home. Jobs that were running on the stopped replica fail and can be retried, as in the original design.
* **Cost:** one Redis read (two for a non-local session) per node call that lands on a non-holder, plus the forward and the answer stream. Calls that land on the holder cost one in-memory lookup, as before.

### 3.3 Shared GPU memory reservations for attached nodes (2026-12-12, `GATEWAY_RELAY_SHARED_VRAM`)

With the switch on, an attached node's entry on its home replica and its relayed entries on the others take the same
Redis memory reservations that HTTP-registered nodes take (`shared_sched.go`, `P:vram:<d>:<sha256("peer:<peer id>")>`):
a model counts once per device, context memory adds up, and a request is admitted only if the total fits the device,
deployment-wide. Without Redis each replica's own ledger still limits the node (fail safe, the same rule as for HTTP
nodes).

### 3.4 Relayed trace joining (2026-12-12, `GATEWAY_RELAY_TRACE_JOIN`)

With the switch on, a relayed job's forward request carries the caller's W3C `traceparent` (its `node.attempt`
span) inside the HMAC. The home replica starts a `relay.serve` SERVER span as its child and records `node.ack_wait`,
`node.generate` and the `backend.*` spans under it, so one trace shows the whole path. The caller's sampling decision
is kept. Client `traceparent` headers never reach this path. See [request-tracing.md](request-tracing.md). Checked live on the PC (PC-RS-3, [record](../../HistoryTest/runs/2026-12-12_204740Z_gateway_ecb0cbf/RUN.md)): one trace per relayed job in Jaeger 2.23.0, no orphan spans, no prompt or key in any span. Jaeger 2.x answers 404 on the old `/api/services`; query `/api/v3/services` and `/api/v3/traces` instead.

### 3.5 Option C step 2 as built: failover (2026-12-12, `GATEWAY_NODE_SESSIONS=failover`, PRC-B-01a)

`failover` is `shared` (section 3.2) plus two pieces that remove the last dependency on one replica:

```mermaid
sequenceDiagram
  participant U as user
  participant C as replica C (has the request)
  participant R as Redis
  participant A as replica A (holds the session)
  participant B as replica B
  participant N as node
  U->>C: chat
  C->>R: SET P:nsess:job:<job>, P:nsess:cmd:<cid> (sealed)
  C->>R: LPUSH P:nsess:cmdq:<peer> sealed signed envelope, PUBLISH P:nsess:wake
  N->>A: heartbeat
  A->>R: pull P:nsess:cmdq:<peer>
  A->>N: commands
  N->>A: command_result, events (seq 1..)
  A->>R: XADD P:nsess:jev:<C> sealed records
  Note over A: A crashes
  N->>B: event seq k again, then the rest
  B->>R: CAS P:nsess:tok:<digest> A -> B, read P:nsess:snap:<digest>
  B->>R: XADD P:nsess:jev:<C>
  R->>C: XREAD, copies dropped by seq, answer to the user
```

* **Session takeover.** The holder keeps a sealed record of each session, `P:nsess:snap:<sha256(token)>`: the node's public key, whether it enrolled openly, and its last capabilities body exactly as the node sent it (at most 256 KiB, no secret). When a node call reaches a replica after the holder stopped, that replica claims the session with a compare-and-set on `P:nsess:tok:<digest>` (only one replica can win) and rebuilds it from the record, replaying the capabilities through the normal checks (`applyCaps`: sandbox and web runner acceptance, tool-host rules, approvals, digest pins). The node keeps its token and notices only one slower answer. A record that fails its MAC, names another peer or whose public key does not hash to the peer id is refused: the node gets 401 and signs in again. Dev-Orchestrator slot sessions are not moved.
* **When a holder counts as stopped.** Its liveness mark is gone, or it missed three refreshes (it is refreshed every 2 s with a 10 s lifetime; one late refresh does not count). A replica that comes back after such a silence checks its sessions' records and drops every session another replica took over, so a node is never served by two replicas.
* **Home-less relayed chat jobs.** A chat for a node held by another replica is no longer run by that replica (the relay of section 3.1). The replica with the user request signs the `run_inference` command itself (every replica holds the deployment's node key), writes the job's record (`P:nsess:job:<job>` and `P:nsess:cmd:<cid>`: job, command, peer, dispatching replica), puts the envelope on `P:nsess:cmdq:<peer>` and wakes the holder (`PUBLISH P:nsess:wake <peer>`). Whichever replica holds the session hands queued commands to the node with its heartbeat answer and passes the job's command result and events on to the dispatching replica's stream `P:nsess:jev:<replica>`. The dispatching replica collects them with the same code as a local job (result hash, token count, reasoning cap), so the answer is checked the same way. When the holder stops, the node's next calls reach another replica, which takes the session over and keeps passing events on: the job goes on.
* **Numbered events (`event_seq_v1`).** The auth answer lists the feature `event_seq_v1`. A node that sees it numbers each event of a job (`seq`: 1, 2, ...) and sends a lost one again after a network error or a 5xx answer (waits 0.5, 1, 2 and 4 s). The gateway drops an event whose number it already saw, locally and on the dispatching replica, so a copy never counts twice and the result hash stays right. Older nodes send no number and are unchanged; older gateways never list the feature, so a node never sends them copies.
* **Liveness of a home-less job.** It counts as alive while its records keep coming (within the heartbeat timeout) or while a replica holds the node (an advert, or the session on this replica). A node that is gone fails the job after the heartbeat timeout, as for a local job; a dispatching replica that gives up deletes the job's record (a command not yet taken is then dropped) and queues `cancel_job`.
* **What stays as in step 1.** Jobs whose user request is on the holder itself end with it (the user's connection is gone anyway). Model provisioning and workspace tools still run on the holder. Embeddings are home-less too since 2026-12-26 (below).
* **Embeddings (2026-12-26, `shared_embed.go`).** The calling replica signs the `embed` command, queues it for the node in Redis and reads the vectors from its own stream, as for chats, so a crash of the holder does not end the request. The node must advertise the model with the digest pinned in the operator catalog. The answer must fit `GATEWAY_MAX_BODY_BYTES`; a larger request goes to another node.
* **Rolling update to this version.** The advert of a node has a new field (`embeds`). A replica of an older version refuses adverts it does not know, so relayed nodes of new replicas are missing on old ones until those are updated too. Update all replicas in one go.

**Original design notes for step 2** (kept for reference; the built version above differs: no shared registry entry per peer, the job's event stream is per dispatching replica, and liveness replaces leases).
* `P:hello:<peer>`: pending hello nonces, 60 s TTL, deleted atomically on use (one-time, CWE-294).
* `P:nodesess:<sha256(token)>`: peer id and expiry; only digests stored (CWE-256).
* `P:nodepeer:<peer>`: capabilities, loaded models, last seen (Redis clock), like the HTTP registry.
* `P:nodeq:<peer>`: Redis list of **already signed** envelopes. A heartbeat on any replica pops at most `commandsPerHeartbeat` with one Lua script, so a command is delivered once.
* `P:jobev:<job>`: Redis stream of events per job, bounded (`MAXLEN`), 10 min TTL. The replica that holds the user's request reads it with `XREAD BLOCK`; `command_result` goes to `P:cmdres:<command>` the same way.
* Routing: every replica routes to every attached, approved node from the shared registry, as for HTTP nodes today.
* Fencing: each job has a lease (like `shared_leases.go`); a replica that dies stops renewing, and the job fails after the lease TTL instead of hanging.
* Scheduling: attached nodes then use the shared GPU memory reservations and operator states that HTTP-registered nodes already use (`shared_sched.go`, 2026-11-09; [gateway-scheduler.md](gateway-scheduler.md) section 2.8), so replicas cannot together over-commit an attached node's GPU.

**Not chosen:** B, because it ties correctness to load balancer configuration, and the peer id is only visible after TLS termination and body parsing.

## 4. How it stays secure

| Threat | Control | Reference |
|---|---|---|
| Redis read by an attacker | Only token digests, signed envelopes and job events are stored; no private key, no enrollment token. Redis over TLS (`rediss://`) with ACLs, on a private network | CWE-256, CWE-319, NIST SC-8, SC-28 |
| Redis written by an attacker | Equivalent to compromising the gateway (it could queue envelopes, but cannot sign new ones: the signing key never goes to Redis). Every record read back is validated again, as `shared_registry.go` does | CWE-345, CWE-20 |
| Replay of a queued command | Commands keep their 60 s lifetime and one-time nonce; nodes check both | CWE-294 |
| Double delivery | Pop with one Lua script; nodes deduplicate by command id | CWE-362 |
| Unbounded growth | Per-peer queue cap, stream `MAXLEN`, TTL on every key, caps on peers and pending hellos as today | CWE-770, NIST SC-5 |
| Redis down | Fail closed: node calls get 503 and nodes retry; no fallback to unsigned or local-only state | CWE-636 |
| Replicas with different signing keys | Start-up check against `P:nodekey` | NIST SP 800-57 |

### 4.1 How the relay stays secure

| Threat | Control | Reference |
|---|---|---|
| A Redis writer advertises a fake node, commands a node, or changes an answer | Every advert, forward request and answer record carries an HMAC-SHA256 with a key derived from the shared node signing seed (`HMAC(seed, "P2P-GATEWAY-RELAY-KEY-V1")`), bound to its purpose, destination replica, peer or job id and sequence number; checked in constant time. Without `GATEWAY_NODE_KEY_FILE` a Redis writer can do none of the three | CWE-345, NIST SC-8, SP 800-108 |
| Replay of a forward request | Run once (`P:relay:seen:<job>` `SET NX`, 10 min) and only within 30 s of its creation | CWE-294 |
| Dropped, repeated or reordered answer records | Records must arrive with sequence numbers 0, 1, 2, ... without gaps; anything else fails the job | CWE-345 |
| Bad advert fields | Size cap 16 KiB, strict JSON (unknown fields refused), every number range-checked, names against the registry pattern, model names and digests against allow-lists | CWE-20 |
| A relayed node's paid-job co-signature (NSR-33e) | An advert carries `attest_key` only for `job_attest_v1` nodes; the reader refuses a key that does not hash (sha256, first 40 hex) to the advertised peer id, inside the MAC-checked advert. The replica that writes the served record re-verifies the node signature and its binding to the node the job went to ([paid-jobs.md](paid-jobs.md)) | CWE-345, CWE-347 |
| A revoked node used through another replica | The home replica checks the approval again before every job; it stops advertising at once and the advert expires within 10 s | NIST AC-3, CWE-284 |
| Unbounded growth | Index, queue, stream (`MAXLEN ~ 100000`), request size (API body cap plus 64 KiB, at most 16 MiB) and relayed jobs in flight (256 served, 1,024 sent per replica) are capped; every key has a TTL | CWE-770, NIST SC-5 |
| Redis down | Relayed entries leave routing after 10 s; a forward request that cannot be queued fails over; there is no unsigned fallback | CWE-636 |
| A replica with another key | An API-only replica with the relay loads the existing key file (it never creates one) and checks it against `P:nodekey` at start | NIST SP 800-57 |
| Prompts in logs | Only peer ids, replica ids and fixed words are logged | CWE-532 |

## 5. How to use it

**With the relay (2026-11-23):**
1. Give every replica the same `GATEWAY_REDIS_URL`, `GATEWAY_REDIS_PREFIX` and the same `GATEWAY_NODE_KEY_FILE` (one key from a secrets manager, mounted read-only). Replicas without `GATEWAY_NODE_LISTEN` need the file too; it must already exist.
2. Set `GATEWAY_REPLICA_RELAY=true` on every replica.
3. Point each node at one replica's node port: either one address per replica, or a load balancer with **source-IP affinity** (L4) in front of port 8090, so a node's hello, auth and heartbeats reach the same replica. A node whose replica goes away gets 401 from the next one and attaches there on its own.
4. Port 8080 can sit behind any load balancer: every replica routes every node.

```bash
export GATEWAY_REDIS_URL='rediss://gateway:<password>@redis.internal:6380/0'
export GATEWAY_NODE_KEY_FILE=/run/secrets/gateway-node.key   # the same file on every replica
export GATEWAY_REPLICA_RELAY=true
```
Check: `GET /v1/status` (admin key) on any replica lists the other replicas' nodes; their log says `replica relay: peer <id> routed as <name> through replica <id>`.

| Setting | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_REPLICA_RELAY` | boolean | `false` | `true`, `1`, `yes`, `on` (anything else is off) | no | Turns the relay on. Needs `GATEWAY_REDIS_URL` and `GATEWAY_NODE_KEY_FILE` (start-up error otherwise). Secure value: on only when replicas share Redis over TLS (`rediss://`) with an ACL user; the relay key is only as safe as the node key file (owner-only, from a secrets manager). |

**Scaling switches (2026-12-12), all off by default:**

| Setting | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_NODE_SESSIONS` | enum | `local` | `local`, `shared`, `failover` | no | `shared`: any replica answers any node call (section 3.2). `failover`: `shared`, plus session takeover and home-less relayed chat jobs (section 3.5). Needs `GATEWAY_REPLICA_RELAY`. Secure value: `shared` or `failover` only with Redis over TLS and an ACL user; every record is HMAC-sealed with the relay key, tokens cross as digests only. `failover` also stores each node's capabilities record in Redis (hardware and model names, no secret). |
| `GATEWAY_RELAY_SHARED_VRAM` | boolean | `false` | `true`, `1`, `yes`, `on` | no | Shared GPU memory reservations for attached nodes (section 3.3). Needs `GATEWAY_REPLICA_RELAY`. Turning it on lowers over-commit risk (CWE-770). |
| `GATEWAY_RELAY_TRACE_JOIN` | boolean | `false` | `true`, `1`, `yes`, `on` | no | Relayed jobs join the caller's trace (section 3.4). Needs `GATEWAY_REPLICA_RELAY`; records only with `GATEWAY_TRACING=otlp`. Spans hold no prompt or answer (tracing.go allow-list). |
| `GATEWAY_UPLOAD_SHARED` | boolean | `false` | as above | no | Shared upload storage, see [upload-sessions.md](upload-sessions.md) section 8. Needs `GATEWAY_REDIS_URL`. |

```bash
# Two or more replicas behind any load balancer on BOTH ports (no source-IP affinity needed on 8090):
export GATEWAY_REDIS_URL='rediss://gateway:<password>@redis.internal:6380/0'
export GATEWAY_NODE_KEY_FILE=/run/secrets/gateway-node.key   # the same file on every replica
export GATEWAY_REPLICA_RELAY=true
export GATEWAY_NODE_SESSIONS=failover                         # or shared (no takeover, no home-less jobs)
export GATEWAY_RELAY_SHARED_VRAM=true
export GATEWAY_RELAY_TRACE_JOIN=true                          # with GATEWAY_TRACING=otlp
```
Check: the log says `node sessions: shared through Redis (replica <id>)` (`... with failover ...` for `failover`); a
node's log shows no repeated 401/re-auth while the load balancer alternates replicas. With `failover`, stopping a replica
logs `node sessions: took over peer <peer> from stopped replica <id>` on the replica the node reaches next.

**Without the relay:** run one gateway replica for nodes (`deploy/gateway/compose.yml` as shipped). API replicas with `GATEWAY_NODE_LISTEN` empty reach only HTTP-registered nodes.

## 6. Limitations and known risks

* Without the relay, attached nodes serve only requests that land on their replica.
* With the relay alone, a node still needs to reach one replica for its whole session: a load balancer without source-IP affinity in front of port 8090 breaks attachment (hello on one replica, auth on another). `GATEWAY_NODE_SESSIONS=shared` removes this (section 3.2).
* Shared sessions keep a home replica: when it stops, its running jobs fail and its nodes sign in again elsewhere (within the heartbeat timeout plus one sign-in: about 35 s with the defaults, measured on the owner's PC 2026-12-12; use `failover` for about 12 s). With `failover` the nodes keep their sessions and relayed chat jobs go on (section 3.5); jobs whose user was on the stopped replica, and other work (workspace tools, sandbox runs), still end with it. A node call that lands on a replica while the holder is stopped but not yet counted as stopped waits up to 5 s and gets 503; a numbered node sends it again. Each home-less job costs one Redis write per event on the holder plus one stream read on the dispatcher, and each heartbeat one queue read. A forwarded node call is capped at the relay's request size (API body cap plus 64 KiB, at most 16 MiB), so a larger workspace file upload must land on the holder. Open enrollment caps and the per-address enrollment limits are counted per replica.
* Relayed load is counted per replica: the calling replica counts its own relayed jobs, the home replica counts all jobs it runs, but the calling replica does not see the home replica's local load. A node that gets more than it takes refuses with `resource_exhausted`, which fails over as busy, not as a fault. Shared GPU memory reservations for attached nodes: `GATEWAY_RELAY_SHARED_VRAM` (section 3.3).
* Relayed nodes take chats and, with `failover`, embeddings (sections 3.1 and 3.5). Workspace tools, sandbox runs and web tools reach a node only from its home replica.
* Each relayed token costs one Redis round trip on the home replica and one stream read on the caller.
* Phase 2 adds Redis to the latency of every poll. The latency roadmap's stage 0 measurements (first-token time, per-hop latency) should be taken before and after.

## 7. Tests

Built (relay, `shared_relay_test.go`, two replicas on miniredis; `TestReplicaRelayRealRedis` on a real Redis when `P2P_TEST_REDIS_URL` is set): chat and streamed chat on B through A's node; busy answers fail over without a fault; tampered, copied and expired adverts are not routed; forged, misdirected, stale and replayed forward requests never reach the node; a forged answer record fails the job; a stopped home replica fails the request in about 5 s; config and key checks. PC (Windows) runs: [2026-11-23_043900Z_gateway_53fa5d8](../../HistoryTest/runs/2026-11-23_043900Z_gateway_53fa5d8/RUN.md) (**fail**: the admin settings list missed the new switch; relay tests passed) and, after the fix, [2026-11-23_044400Z_gateway_9a5fc47](../../HistoryTest/runs/2026-11-23_044400Z_gateway_9a5fc47/RUN.md) (**pass**: full module, and 11 of 11 real-Redis tests including `TestReplicaRelayRealRedis` on Redis 7.4).

Built 2026-12-12 (cloud, miniredis, race detector; [run](../../HistoryTest/runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md), 81 passed / 0 failed; whole module [run](../../HistoryTest/runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md), 10 of 10 packages): `shared_node_sessions_test.go` (a round-robin proxy in front of two node ports: hello on A, auth on B forwarded to A, heartbeats alternating, chat on both replicas; no session token in any Redis key or value; a stopped holder gives 401 instead of a forward; forged, misdirected, stale, off-list and replayed forwarded calls never run; config), `shared_attached_vram_test.go` (with the switch, two replicas plus a third reservation cannot over-commit an 8 GiB GPU; without it they can), `shared_relay_trace_test.go` (relay.serve and node.generate join the caller's trace; nothing recorded on the home replica with the switch off; no prompt or answer in the export). Multi-host checks (real Redis 7, two machines, a real load balancer) are listed for the PC pass: PC-RS-1..3 in [PARTIAL-ROW-CLOSURE-2026-12-12-B.md](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md).

Built 2026-12-12 for option C step 2 (`shared_node_failover_test.go`, two replicas on miniredis behind a switchable proxy; Go node `event_seq_test.go`): session takeover after the holder stops, with the node's own token and no token in Redis; a relayed chat (streamed and not) survives the crash of the node's replica, with the first event sent again after the crash and dropped as a copy; forged and other-peer queued commands never reach the node; an event for another node's job is not passed on; a tampered session record is not taken over (401); a holder silent for three refreshes counts as stopped, one late refresh does not; a replica back from such a silence drops the sessions taken from it; numbered copies are dropped on a single gateway too; config. Runs: [race run](../../HistoryTest/runs/2026-12-12_135948Z_gateway_17b20d2/RUN.md) (18 passed, 0 failed, 1 skipped: the real-Redis test), [gateway module](../../HistoryTest/runs/2026-12-12_140034Z_gateway_17b20d2/RUN.md), [Go node module](../../HistoryTest/runs/2026-12-12_140326Z_node-go_17b20d2/RUN.md). Multi-host check: PC-RS-4.

Earlier test plan for option C step 2 (covered above where built; the rest is PC-RS-4):

* Two replicas, one Redis: hello on A and auth on B; heartbeat alternating A/B; user request on B for a node polling A; events on A for a request on B.
* Approve on A, route on B; revoke on B, dispatch refused on A within one sync interval.
* Replica with a different signing key refuses to start.
* Redis stopped mid-job: 503 to the node, job error to the user, no hang past the lease TTL.
* Kill a replica mid-job: the job fails after the lease TTL; the node keeps working through the other replica.
