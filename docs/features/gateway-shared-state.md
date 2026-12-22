# Gateway shared state (Redis)

## 1. Overview
The Go gateway kept its rate limits in process memory and its API keys and monthly usage in a local JSON file (`GATEWAY_STATE_FILE`). That is correct for **one** gateway. With several replicas behind a load balancer, though, each replica had its own buckets, counters and key list. A client could multiply its rate limit by the replica count, exceed its monthly cap, and a key created or revoked on one replica was unknown on the others.

The node registry and job status had the same problem. A node that registered through replica A got a token that replica B did not know, so its next heartbeat through the load balancer could fail with 401 and the node re-registered, over and over. B never routed to it, and `GET /v1/jobs/{id}` answered 404 on every replica except the one that ran the job.

Per-key concurrency limits had it too: `GATEWAY_MAX_CONCURRENT_PER_KEY` was counted per replica, so a key could run N times its limit across N replicas.

The scheduler had it as well ([gateway-scheduler.md](gateway-scheduler.md)). Each replica's memory ledger saw only its own requests, so two replicas could each load a different model onto the same GPU of a shared node and promise it more memory than it has. An operator drain or quarantine (`POST /v1/admin/nodes/state`) reached only the replica that received it.

Setting `GATEWAY_REDIS_URL` moves all of this into Redis, so every replica enforces the same limits, quotas, concurrency budgets and keys, routes to the same nodes, respects the same GPU memory and operator states, and reports the same jobs. Without it, behaviour is unchanged.

## 2. How it works
```mermaid
flowchart LR
  c[Client] --> lb[Load balancer]
  lb --> a[Gateway A]
  lb --> b[Gateway B]
  a & b -->|EVALSHA token bucket| r[(Redis)]
  a & b -->|HINCRBY usage:month| r
  a & b -->|HGET keydigest -> keys| r
  n[Node] -->|register / heartbeat| lb
  a & b -->|Lua: register, heartbeat, remove, prune| r
  a & b -->|every 2 s: MULTI snapshot of nodes| r
  a & b -->|Lua: acquire / renew lease, ZREM on release| r
  a & b -->|Lua: reserve GPU memory per device; operator states| r
```
| State | Redis layout | Notes |
|---|---|---|
| Rate limits (per IP, per key) | `<prefix>:rl:<scope>:<sha256(id)>` hash `{tk, ts}`, expiring | Atomic Lua token bucket on the **Redis server clock**, so replicas never disagree on time |
| Monthly usage | `<prefix>:usage:<YYYY-MM>:<sha256(id)>` hash `{p, c, r}`, 400-day TTL | `HINCRBY` in a transaction |
| API keys | `<prefix>:keys` (id to JSON record) and `<prefix>:keydigest` (SHA-256 digest to id) | Only digests are stored, never secrets. `admin-root` stays local (from `GATEWAY_ADMIN_KEY`) |
| Nodes | `<prefix>:nodes` (node ID to JSON record: name, kind, endpoint, hardware, token digest), `<prefix>:nodetok` (token digest to ID), `<prefix>:nodename` (name to ID), `<prefix>:nodemodels` (ID to model list), `<prefix>:nodeseen` (sorted set: ID scored by last heartbeat on the Redis clock) | Register, heartbeat, remove and prune are atomic Lua scripts. Only token digests are stored. At most 10,000 nodes. The replica's own static `local-ollama` node is never shared |
| Job status | `<prefix>:job:<sha256(job id)>`, JSON `{owner, job}`, 1-hour TTL | Written when a job starts, changes stage and finishes. Read only by a replica that does not have the job in memory |
| Per-key concurrency leases | `<prefix>:lease:key:<sha256(key id)>` sorted set: one random 128-bit lease ID per in-flight request, scored by its expiry on the Redis clock. The set expires after 60 s without activity | Acquire is one Lua script (drop expired leases, count, add). A lease lives 30 s and is renewed every 10 s while the request runs, then removed. Admin keys are exempt, as they always were |
| GPU memory reservations on shared nodes | `<prefix>:vram:<device>:<sha256(node id)>` sorted set: one member per running request, `<random 128-bit id>\|<sha256(model)>\|<model milli-GB>\|<context milli-GB>`, scored by its expiry on the Redis clock | Acquire is one Lua script: drop expired reservations, add up what live ones hold (a model counts once per device, context memory adds up), admit only if the total with this request fits the device. Same 30 s lifetime and 10 s renewal as the concurrency leases. At most 1,024 per device. Applies to HTTP-registered nodes only (attached nodes are replica-local) |
| Node approvals (replicas phase 1, 2026-11-23) | `<prefix>:nodeappr` hash: peer id to one approval as JSON; `<prefix>:nodeappr:ver` counter raised by every change | Written by the approval admin API on any replica in one Lua script (with the 8,192 cap). Every replica keeps the last good copy and checks the counter at most every 2 s, reloading the hash only when it moved. The approvals file is imported once (Redis wins) and no longer written. Without Redis for 30 s no node counts as approved ([node-approval.md](node-approval.md), `shared_nodes.go`) |
| Node command-signing key (replicas phase 1, 2026-11-23) | `<prefix>:nodekey`: the **public** key (64 hex) | Written with `SET NX` by the first replica with the node listener; a replica with a different key refuses to start. Delete it once after a planned key change |
| Replica relay (phase 2, 2026-11-23, `GATEWAY_REPLICA_RELAY`) | `<prefix>:relay:nodes` set (index), `<prefix>:relay:node:<peer>` signed advert (10 s), `<prefix>:relay:q:<replica>` forward requests (list, 60 s), `<prefix>:relay:out:<replica>` answer records (stream), `<prefix>:relay:stop:<job>` and `<prefix>:relay:seen:<job>` (10 min) | Users on any replica reach nodes attached to another replica; every record is HMAC-signed with a key from the node key file ([gateway-replicas.md](gateway-replicas.md) section 3.1) |
| Operator node states | `<prefix>:nodeadmin` hash: node name to `<draining\|quarantined\|ready>\|<Redis time, ms>` | Written by `POST /v1/admin/nodes/state` on any replica before it applies the change itself; read by every replica on each refresh. A `ready` mark clears the drain or quarantine everywhere and lifts the automatic quarantine on the replicas that see it; marks are pruned after 1 hour. At most 4,096 names |

**Routing cache.** Each replica keeps its in-memory node registry as a routing cache, so choosing a node never waits on Redis. It refreshes the cache every 2 seconds (sooner if the heartbeat timeout is under 6 seconds) with one `MULTI` snapshot. Writes go to Redis first:
* **Register** stores the node and replaces any node with the same name, then adds it to the local cache. If Redis cannot store it, the node gets HTTP 503 and no token.
* **Heartbeat** looks the token digest up in Redis, so a node registered through another replica is accepted at once and loaded into this replica's cache. A node that was removed or re-registered elsewhere gets 401, and registers again.
* **Delete** (`DELETE /v1/nodes/{id}`, by the node itself or an admin) removes the node from Redis, and the other replicas drop it on their next refresh.
* **Prune**: during the regular rebalance, any replica deletes nodes with no heartbeat for 10 heartbeat timeouts, measured on the Redis clock.

**Concurrency leases.** A request first passes the replica's own checks (global limit and per-key count), which reserve its slot in the same critical section as the check. With Redis attached, a non-admin key then needs a lease: the acquire script admits it only while the key holds fewer live leases than `GATEWAY_MAX_CONCURRENT_PER_KEY`, deployment-wide, and otherwise the request gets 429 `concurrency_limit`. A background goroutine renews the lease every 10 seconds, and the lease is removed when the request ends, on success or error. If a replica crashes or loses Redis mid-request, its leases stop being renewed and expire after 30 seconds, so the key's slots come back without operator action. The global limit (`GATEWAY_MAX_CONCURRENT_GLOBAL`) stays per replica on purpose: it protects the replica's own memory, sockets and goroutines, which other replicas do not share.

**GPU memory reservations.** The scheduler first checks the request against the replica's own ledger, as before. On a shared (HTTP-registered) node it then reserves the memory in Redis for the device it chose: the model's estimate (counted once per device, however many requests on however many replicas use the model) and the request's extra context memory (`GATEWAY_KV_CACHE_RATIO`, which adds up per request). If the device's total across all replicas would go over its size, that node is skipped for this request, and the next candidate is tried; with no candidate left the request gets 503 `no_capacity`. The reservation is renewed while the request runs, removed when it ends, and expires after 30 seconds if a replica crashes. The Redis call runs outside the registry lock, and the fit is checked again afterwards. If Redis cannot answer, or holds a reservation the gateway cannot parse, the replica's own ledger alone decides (still limited, per replica), the same rule as the shared rate limits, so routing keeps working on the last good view. `p2p_gateway_scheduler_shared_reservations_total{result}` counts both cases.

**Operator node states.** `POST /v1/admin/nodes/state` (draining, quarantined, ready) writes to Redis first. If Redis cannot store it, the route answers 503 `shared_state_unavailable` and nothing changes on any replica. Otherwise the replica applies it at once and the others on their next refresh (about 2 seconds). `ready` also lifts each replica's automatic quarantine of that node once (a later quarantine from new failures stays). The automatic quarantine itself stays per replica: like failure counts, it is the replica's own observation of the node.

Last-seen times are kept on the Redis clock and converted to each replica's own clock on refresh, so replicas with skewed clocks still agree on which nodes are online. In-flight counts and failure counts stay per replica. They are this replica's own load and health observations, and a heartbeat through any replica resets the failure count, as it did before.
When Redis is attached at start-up, any keys from `GATEWAY_STATE_FILE` that Redis does not already have are imported (`HSETNX`, so Redis wins).

## 3. How it is secure
| Concern | Control | Reference |
|---|---|---|
| Limit bypass by spreading requests over replicas | One shared bucket per key or IP, evaluated atomically | CWE-770, NIST SC-5 |
| Quota bypass | Shared counters. Quota checks **fail closed** (HTTP 503 `usage_unavailable`) when Redis cannot answer | CWE-636, ASVS V1.14 |
| Revoked key still working on another replica | Every non-root key lookup reads Redis. A lookup error denies (401) | CWE-613, NIST AC-3 |
| Redis outage turning limits off | Rate limits fall back to the replica's **local** limiter (still enforced, per replica). They are never unlimited | NIST SC-5 |
| Silent half-configured cluster | An unreachable Redis at start-up stops the gateway (exit 1). Key creation fails if Redis cannot store the key | fail closed |
| Key-name injection or unbounded names | Request-derived IDs (client IP, key ID) are SHA-256 hashed before use in key names | CWE-74, CWE-400 |
| Plaintext credentials on the wire | `rediss://` (TLS >= 1.2, verification on) required for non-loopback Redis unless `GATEWAY_ALLOW_INSECURE_HTTP=true` (development only). With Sentinel or Cluster, plaintext is allowed only when **every** host (the URL host and each `addr=`) is loopback | CWE-319, NIST SC-8 |
| Certificate checks turned off from the URL | The client library's `skip_verify` option is refused at start-up in every mode, and the client builder forces verification on as well. With several hosts, each connection verifies the certificate of the host it dials (the server name is not pinned to the first host) | CWE-295, NIST SC-8 |
| Cluster scripts split across shards | In cluster mode every key name starts with the hash tag `{<prefix>}`, so all keys of a deployment share one hash slot and every multi-key Lua script and MULTI stays atomic (Redis refuses cross-slot ones with CROSSSLOT) | CWE-362 |
| Password leaks | URL never echoed in errors or logs. Treat `GATEWAY_REDIS_URL` as a secret | CWE-532, CWE-798 |
| Key secret exposure | Redis stores SHA-256 digests only | CWE-256 |
| Stalls | 500 ms per-operation timeout, 2 s dial timeout | CWE-400 |
| A node token valid on only one replica, or a stale node still accepted | Registration fails (503) unless Redis stores the node. Heartbeats and node deletes check Redis, where the token index must match the record's own digest | CWE-345, CWE-613, NIST IA-3 |
| Half-written or interleaved node records | Register, heartbeat, remove and prune run as atomic Lua scripts on the Redis clock | CWE-362 |
| A tampered Redis record pointing routing at an internal address | Every node read from Redis is validated again: ID, name, kind, token digest format, hardware ranges, model list, and the SSRF endpoint check. Invalid records are skipped and counted in the log | CWE-918, CWE-20 |
| Registry or job records growing without bound | At most 10,000 shared nodes (registration beyond that answers 503 `registry_full`). Job records expire after 1 hour and are capped at 16 KiB when read | CWE-770 |
| Reading another key's job | Job records carry the owner key ID. Only that key or an admin can read the job; anyone else gets 404, as if it did not exist | OWASP API1 (BOLA), CWE-639 |
| One key running N times its concurrency limit across N replicas | A deployment-wide lease set per key. Check and add are one Lua script, so replicas cannot race past the limit. Leases expire on the Redis clock, so crashed replicas give their slots back | CWE-770, CWE-362, NIST SC-5 |
| A Redis outage turning concurrency limits off | Acquiring a lease fails closed: the request is refused with 503 `shared_state_unavailable`, never admitted without a limit | CWE-636 |
| Releasing or extending another request's slot | Lease IDs are random 128-bit values that never leave the gateway. The key ID only appears hashed in the key name | CWE-639, CWE-74 |
| Two replicas together over-allocating a shared node's GPU | Per-device memory reservations in Redis, checked and added in one Lua script on the Redis clock; a model counts once, context memory adds up | CWE-770, CWE-362, NIST SC-5 |
| A crashed replica holding GPU memory forever | Reservations expire after 30 s without renewal | CWE-400 |
| A Redis outage or a corrupt reservation turning the memory check off | The replica's own ledger still limits the node (per replica), so a request is never placed unaccounted. A reservation that cannot be parsed is treated like an outage and logged | CWE-636, NIST SC-5 |
| An approval or a revocation known to one replica only | Approvals live in Redis; every replica rechecks within 2 s and dispatch checks the approval again. Every record read back is validated like a file record (peer id, limits, exact trust level) and one bad record fails the reload, so it is never half applied; a new replica refuses to start on it | CWE-20, CWE-345, NIST AC-3 |
| A Redis outage keeping a revoked node approved forever | The last good copy is used for at most 30 s, then no node counts as approved; approving or revoking answers 503 | CWE-636 |
| Replicas signing node commands with different keys | Start-up check against the public key in `<prefix>:nodekey`; the private seed never goes to Redis | NIST SP 800-57, CWE-321 |
| A drained or quarantined node still getting work through another replica | Operator states live in Redis and every replica applies them on each refresh. A change Redis cannot store answers 503 and is not applied anywhere | NIST SI-17, CWE-636 |
| Tampered operator states | Names are checked against the node-name allow-list and states against the closed set when read back; invalid entries are skipped and logged | CWE-20 |
| Model names or node IDs shaping Redis keys | Node IDs are hashed into key names, model names into reservation members; reservation IDs are random and never leave the gateway | CWE-74, CWE-639 |
| A Redis outage turning into a node re-registration storm | Node operations that cannot reach Redis answer 503 with `Retry-After`, never 401, and do not count as authentication failures. Routing continues on the last good cache | CWE-636, NIST SC-5 |

Redis itself must be protected: require auth (`requirepass` or ACL users), enable TLS, keep it on a private network, and turn on persistence (AOF) so quotas survive a restart.

## 4. How to use it
```bash
# Production: TLS + ACL user; the URL is a secret (env var or secrets manager)
export GATEWAY_REDIS_URL='rediss://gateway:<password>@redis.internal:6380/0'
export GATEWAY_REDIS_PREFIX=p2pgw          # optional, per deployment
P2P-AI-Gateways/Go/gateway                 # start N replicas with the same settings

# Development with the root compose file
GATEWAY_REDIS_URL=redis://redis:6379/0 docker compose --profile cache up -d
```

**Testing against a real Redis.** The unit tests use miniredis, which runs the Lua scripts in its own
interpreter. `shared_sched_redis_test.go` runs the scheduler scripts (memory reservations, renewal,
expiry, the caps, operator states, and two replicas routing through HTTP) on a real server. It is
skipped unless `P2P_TEST_REDIS_URL` is set. It writes only under a fresh random prefix
(`p2ptest<16 hex>`) and deletes only those keys, but point it at a throwaway server anyway:
```bash
redis-server --port 6391 --bind 127.0.0.1 --save "" --appendonly no --daemonize yes
cd P2P-AI-Gateways/Go
P2P_TEST_REDIS_URL=redis://127.0.0.1:6391/0 go test -race -run RealRedis ./internal/gateway/
redis-cli -p 6391 shutdown nosave
```
Redis 5 or newer is needed (the scripts read `TIME` before writing, which older servers refuse).
`P2P_TEST_REDIS_MODE` (`single`, `sentinel`, `cluster`) runs the same tests in another mode, and
[`scripts/redis_modes_e2e.sh`](../commands/redis-modes-e2e.md) starts throwaway local servers for all three.

### Sentinel and Cluster
`GATEWAY_REDIS_MODE` says how `GATEWAY_REDIS_URL` is read. More hosts go in repeated `addr=host:port`
query parameters. Any user name and password in the URL apply as shown in the table.

| Mode | URL names | Required | Credentials in the URL | Client |
|---|---|---|---|---|
| `single` (default) | one Redis server | - | `user:password@` is the server's | go-redis `Client` |
| `sentinel` | the Sentinels (first host plus `addr=`) | `master_name=<name>` | `user:password@` is the **Sentinels'**; the master's go in `username=` and `password=` | go-redis `FailoverClient`: asks the Sentinels for the master and follows a failover |
| `cluster` | Redis Cluster seed nodes (first host plus `addr=`) | no path, or `/0` (Cluster has database 0 only) | `user:password@` for every node | go-redis `ClusterClient`, keys under the hash tag `{<prefix>}` |

```bash
# Sentinel: three Sentinels watching the master set "p2p"
export GATEWAY_REDIS_MODE=sentinel
export GATEWAY_REDIS_URL='rediss://sentinel:<password>@s1.internal:26379?master_name=p2p&addr=s2.internal:26379&addr=s3.internal:26379&username=gateway&password=<master password>'

# Cluster: any reachable seed nodes; the client discovers the rest
export GATEWAY_REDIS_MODE=cluster
export GATEWAY_REDIS_URL='rediss://gateway:<password>@c1.internal:7000?addr=c2.internal:7000&addr=c3.internal:7000'
```

Cluster mode gives failover, not sharding: all of a deployment's keys sit in the one slot of its hash
tag, so one shard (and its replicas) holds them. That is by design, since the scripts must touch
several keys atomically, and the data set is small (keys, counters, leases, node records). Changing
the mode of an existing deployment changes the key names in cluster mode, so plan it like a move to
a new Redis: keys are imported again from the local state file only on first start.

In TLS modes with several hosts, every server's certificate must be valid for the address the
client dials: the Sentinels and master under the names or IPs Sentinel reports, the Cluster nodes
under the addresses in `CLUSTER SLOTS` (usually IP addresses, so the certificates need IP SANs).

## 5. Dependencies
| Name | Version | Purpose | CVE status |
|---|---|---|---|
| github.com/redis/go-redis/v9 | v9.23.0 (2026-10-05) | Official Redis client | No live lookup was possible from the build sandbox (vuln.go.dev blocked), 2026-11-02. CI `security-scans` runs govulncheck on every push. |
| github.com/alicebob/miniredis/v2 | v2.40.0 (2026-10-10) | In-process Redis for tests only (not linked into the binary) | Same as above |
| Go toolchain | go.mod now `go 1.26.0`, required by go-redis v9.23 | CI and `deploy/Dockerfile.gateway` use Go 1.27 | n/a |

## 6. Limitations and known risks
* A node registered or removed through one replica is seen by the others within one refresh (about 2 seconds). Heartbeats are exact at once, because they check Redis directly.
* In-flight counts (load balancing between nodes) and the global concurrency limit (`GATEWAY_MAX_CONCURRENT_GLOBAL`) stay per replica by design (see section 2). Per-key concurrency limits are deployment-wide.
* A replica that crashes mid-request holds its key's slot for up to 30 seconds (the lease lifetime) before the slot frees up.
* If a lease renewal fails during a request longer than 30 seconds (for example a short Redis outage), the request keeps running but its lease may expire, so for that moment the key can briefly run one request over its limit. The replica logs `concurrency lease renewal failed`.
* During a Redis outage, user-key inference is refused (503). This already happened because key lookups fail closed.
* Job status is best effort. If a status write fails, the job keeps running, and writes pause for 5 seconds so an outage costs one timeout per window, not three per request. A job started on another replica cannot be read while Redis is down (503).
* During a Redis outage, user keys stop working (fail closed) and rate limits are per replica. `admin-root` keeps working for recovery.
* Usage recorded during an outage goes to the local replica only and is not merged back.
* GPU memory reservations cover running requests. A model that another replica loaded and that is now idle is not counted (no replica holds a reservation for it); the node's Ollama evicts idle models itself, as it does with one replica.
* Attached nodes keep their exact per-replica ledger and per-replica operator states. Without `GATEWAY_REPLICA_RELAY` only the replica that holds the attachment can route to them; with it every replica can, through that replica ([gateway-replicas.md](gateway-replicas.md) section 3.1). Opt-in since 2026-12-12: `GATEWAY_RELAY_SHARED_VRAM` adds the shared GPU memory reservations for them (section 3.3 there), and `GATEWAY_NODE_SESSIONS=shared` lets any replica answer their node calls (section 3.2 there).
* Upload sessions and stored files stay on one replica's volume unless `GATEWAY_UPLOAD_SHARED=on` (2026-12-12): then a shared volume plus a Redis lock and version per index serve them from every replica ([upload-sessions.md](upload-sessions.md) section 8).
* The automatic quarantine after repeated failures stays per replica. Use `POST /v1/admin/nodes/state` with `quarantined` to take a node out on every replica.
* Cluster mode keeps all keys in one hash slot (see [Sentinel and Cluster](#sentinel-and-cluster)), so it adds failover but no write scaling.
* Sentinel and Cluster are tested against real local servers (`scripts/redis_modes_e2e.sh`, including a forced Sentinel failover), not yet against a managed service with TLS.

## 7. Troubleshooting
| Symptom | Cause and fix |
|---|---|
| `startup error: shared state (GATEWAY_REDIS_URL): cannot reach Redis` | Wrong host or port, auth failure, or TLS mismatch. Check `redis-cli -u "$GATEWAY_REDIS_URL" ping`. |
| `GATEWAY_REDIS_URL must use rediss://` | Use TLS, or for local development set `GATEWAY_ALLOW_INSECURE_HTTP=true`. |
| `GATEWAY_REDIS_URL lists several hosts (addr=)` | Set `GATEWAY_REDIS_MODE=sentinel` or `cluster`. |
| `GATEWAY_REDIS_MODE=sentinel needs ?master_name=` | Add the master set name the Sentinels monitor. |
| `GATEWAY_REDIS_URL must not set skip_verify` | Remove it. Give the gateway the CA that signed the Redis certificates instead (system trust store). |
| `CROSSSLOT Keys in request don't hash to the same slot` | A Redis Cluster used with `GATEWAY_REDIS_MODE=single` or unset. Set `GATEWAY_REDIS_MODE=cluster`. |
| `x509: certificate is valid for ..., not ...` with Sentinel or Cluster | A node's certificate does not cover the address the client dials. Add that name or IP to its SANs. |
| Every user key returns 401, admin works | Redis is down or unreachable. Look for `shared key lookup failed` in the logs. |
| `503 usage_unavailable` | Redis could not return usage for the quota check. Requests resume when Redis is back. |
| Nodes get `503 shared_state_unavailable` on register or heartbeat | Redis is unreachable from that replica. Nodes retry. Check `shared state unavailable` in the gateway log. |
| `503 registry_full` on node register | The shared registry holds 10,000 nodes. Remove stale nodes (`DELETE /v1/nodes/{id}` with the admin key) or wait for the prune. |
| `skipped N invalid node record(s) in shared state` in the log | Records in Redis failed validation (corrupt, or an endpoint the [node endpoint guard](node-endpoint-guard.md) refuses, for example after an update that made it stricter or after turning `GATEWAY_ALLOW_PRIVATE_NODES` off). The node can register again with an allowed address; otherwise inspect `<prefix>:nodes` and delete the bad entries. |
| Inference answers `503 shared_state_unavailable` for user keys | The gateway could not acquire a concurrency lease (or look up the key) in Redis. Check `shared state unavailable` in the log and Redis reachability. The `admin-root` key keeps working. |
| `429 concurrency_limit` although this replica is idle | The key has `GATEWAY_MAX_CONCURRENT_PER_KEY` requests running on other replicas. Raise the limit for the deployment, or wait. After a replica crash, slots free up within 30 seconds. |
| `concurrency lease renewal failed` in the log | Redis was unreachable while a request ran. The request continues, and the slot frees up within 30 seconds. Repeated warnings point at Redis connectivity. |
| `memory reservation renewal failed` in the log | Same cause, for a request's GPU memory reservation on a shared node. The request continues; after 30 seconds other replicas no longer count its memory until it ends. Repeated warnings point at Redis connectivity. |
| `503 no_capacity` on one replica although its own ledger shows room | Other replicas' running requests hold that GPU. `p2p_gateway_scheduler_shared_reservations_total{result="no_room"}` rises. Add capacity or wait; reservations of a crashed replica free up within 30 seconds. |
| `shared memory reservations unavailable` in the log | Redis could not answer (or held a reservation the gateway could not parse). Placement uses this replica's ledger alone until Redis is back; the line repeats at most every 30 seconds. Check Redis reachability, and look for members in `<prefix>:vram:*` that do not have four `\|`-separated fields. |
| `POST /v1/admin/nodes/state` answers `503 shared_state_unavailable` | Redis could not store the change, so no replica applied it. Retry when Redis is back. |
| A drain set on one replica does not show on another | Wait one refresh (2 s). Look for `shared node registry sync failed` or `skipped N invalid operator state(s)` in that replica's log. |
| A node shows on one replica only | Wait one refresh (2 s). If it persists, look for `shared node registry sync failed` in that replica's log. |
