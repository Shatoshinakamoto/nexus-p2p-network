# Go node serving several gateways or Dev-Orchestrators

ADR-039 phases M1a (scheduler, built 2026-12-01), M1b (one session per upstream, built 2026-12-02) and M1c (volunteer setup, join files, built 2026-12-02; EXPERIMENTAL). Plan: [multi-upstream-dev-orchestrators-plan.md](multi-upstream-dev-orchestrators-plan.md).
Spec: `P2P-AI-Nodes/spec/NODE-SPEC.md` sections 7 and 10.

## 1. Overview

A Go node can serve more than one upstream: its main gateway plus up to seven other gateways or the owner's
Dev-Orchestrators, listed in `upstreams`. Serving more upstreams must never overload the computer, and upstreams must
not see each other's work. M1a added the part that decides which upstream's job runs next: one shared job cap, a small
bounded queue per upstream, and two modes. M1b added one session per upstream, each with its own pin, node key, trust
mode and work folder.

- **main-first** (default): the main upstream always wins. Other upstreams are standby and only get work while the
  main one is quiet or offline.
- **parallel**: upstreams share the slots fairly by weight.

With no `upstreams` the queue is off and the node behaves exactly as before (admit, or refuse with
`resource_exhausted`). M1c adds the volunteer setup flags (`--also-join`, `--upstream-mode`,
`--help-dev-orchestrators`), the `upstreams_file` key and `p2pnode --join-check`, so a container node can serve more
gateways from their join files.

## 2. How it works

```mermaid
flowchart LR
  G1[main gateway] -->|run_inference| S{Scheduler}
  G2[standby upstream] -->|run_inference| S
  S -->|slot free and allowed| R[Executor.Run]
  S -->|no slot| Q[(queue per upstream, depth <= 16)]
  Q -->|slot freed: Kick| R
  Q -->|queue_wait_s passed| E[error resource_exhausted]
```

- `internal/node/scheduler.go`: `Scheduler` holds the cap (`max_concurrent_jobs`), the running count per upstream and
  the queues. `Submit` either starts a job, queues it (`queued`), or refuses it (`resource_exhausted`, `unavailable`).
  `Done` frees a slot and starts the next allowed waiter. A queued job that waits longer than `queue_wait_s` fails.
- Main-first: the main upstream can always use a free slot. A standby upstream starts a job only if the main one has
  nothing queued, sent no job for `main_idle_s` (or is offline), and `reserve_for_main` slots would still be free.
  Waiting main jobs are started before any standby job.
- Parallel: each upstream's share is `ceil(cap * weight / total weight)`. It may run more than its share only while no
  other upstream is waiting. Waiters are started in turn (round robin).
- `AllowLoad(up)`: a model load for a standby upstream is refused while the main upstream is running or waiting, so a
  standby request cannot evict the main model. Since 2026-12-26 `unload_model` from a standby upstream is refused in the
  same way (`resource_exhausted` / `main upstream busy`), checked on receipt and again when the command runs.
- `executor.go`: `Submit(up, id, start, expire)` checks rate limit, duplicates and shutdown first, then asks the
  scheduler. `Release` frees the slot when `Run` ends; `Cancel` removes a queued job. `Shutdown` expires every queued
  job (`unavailable`).
- `upstreams.go` (M1b): `NewNode` builds the main session, then one more session per `upstreams` entry. Each session
  signs in to its own gateway with its own TLS pin and enrollment token, verifies commands with that gateway's id and
  key, and by default uses its own node key (`identity_key_file` + `.` + name, made on first start). Sessions share the
  model backend, the executor and scheduler, the model lock and the activity list. `Run` on the main session starts a
  loop per extra session; `Shutdown` stops them all and the main session drains the shared executor once.
- Executor keys: the main upstream's job ids are used as they are; an extra upstream's are `<name>\x1f<job id>`. Job
  ids with control characters are refused, so no upstream can forge another's key. Events are routed by the name in
  the key to the right session (`RegisterEmit`), and `cancel_job` only reaches the sender's own jobs.
- Extra sessions do not run model housekeeping (Reconcile, auto-load) or idle-time self-training, and get no sandbox,
  web or compose runner and no status server: those stay with the main session.
- `node.go`: `run_inference` and `embed` go through the executor with the session's upstream name. The heartbeat `status` adds
  `available_slots`, `queued` and `standby` for the upstream it is sent to.

### What the Go gateway does with the heartbeat fields (M2, built 2026-12-06)

`P2P-AI-Gateways/Go/internal/gateway/upstream_load.go` reads the three fields from each attached node's heartbeat:

- **`standby: true`** (main-first mode while the node's main upstream is busy): the scheduler sends the node no new
  job. Explain shows "node is on standby: its main upstream is busy (ADR-039 main-first)". The node stays in the model
  list (it frees up when its main upstream goes quiet, so `/v1/models` does not flap) but does **not** count as
  capacity: `p2p.providers`, the federation capacity record and the discovery advert leave it out.
- **`available_slots`**: new work goes only into the slots the node says are free. The gateway's limit is its own
  in-flight count for the node when the heartbeat arrived plus the reported free slots, so jobs already running here
  are not counted twice. Explain shows "node has no free slot for this gateway (available_slots)".
- In both cases the failover wait (`failover_wait.go`) treats the node as busy, not gone, so a request waits a moment
  for it instead of failing at once.
- **`queued`** is shown to admins only, with the other two, in `GET /v1/status` under the node's
  `scheduler.upstream` (`{"standby", "available_slots", "queued"}`).
- A node that sends none of the fields (older Go nodes, non-Go nodes) is routed exactly as before.
- **On the node itself** (ADR-039 M4): the loopback `GET /status` carries `upstream_mode` and `upstreams` (name, kind,
  gateway id, online, running, queued, available, standby; main first, no token, URL or pin). The desktop app's
  Models page shows it as the **Upstreams** panel when the node serves more than one upstream.

```mermaid
sequenceDiagram
  participant N as Go node (2 upstreams)
  participant G as Go gateway (standby upstream)
  N->>G: heartbeat status {available_slots: 0, queued: 1, standby: true}
  G->>G: excludeReason: on standby, catalog: listed, providers 0
  Note over N: main gateway quiet for main_idle_s
  N->>G: heartbeat status {available_slots: 1, standby: false}
  G->>N: run_inference (one job, the free slot)
```

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A busy upstream (or many upstreams) exhausts CPU, RAM or GPU | One global cap for all upstreams; per-upstream queues bounded (0-16) and timed (1-300 s) | CWE-400, CWE-770, NIST SC-5 |
| A standby upstream starves the main one | main-first: reserve slots, main jobs first, standby only while main idle | NIST SC-5, AC-6 (least privilege for secondary upstreams) |
| A standby request evicts the main model | `AllowLoad` refuses standby loads and unloads while main is busy | CWE-400 |
| An unknown upstream name gets slots | `Submit` refuses names the scheduler was not built with | CWE-20, deny by default |
| Bad config values (huge queues, waits) | `validateUpstreamPolicy` allow-lists every key; out of range is a config error at start | CWE-20, ASVS V5.1 |
| Jobs lost or leaked on shutdown | Queued jobs expire with `unavailable` and leave the drain wait group | CWE-404 |
| Race conditions between timers and slot release | All state under one mutex; callbacks run outside the lock; tests run with `-race` | CWE-362 |
| One upstream reads another's tokens or results | Events routed by the upstream name in the executor key; an unknown name is dropped, never sent to main | NIST AC-4, CWE-200 |
| One upstream cancels or blocks another's job by reusing its id | Keys carry the upstream name; ids with control characters refused | CWE-20, NIST AC-4 |
| One upstream reads or prunes another's work copies | Extra upstreams' copies in `<workspace_root>.upstreams/<name>`, outside the main root (a folder inside could be named as a workspace id) | CWE-22, CWE-200, NIST SC-4 |
| Shared runner mixes upstreams' files | Sandbox, web and compose runners are not offered to extra upstreams | NIST AC-4 |
| Upstreams link the node across networks | Separate node key per upstream by default (`separate_node_keys`) | CWE-359 |
| A stranger's Dev-Orchestrator gets the node | Dev-Orchestrator entries refused unless `help_dev_orchestrators` is `ask` or `auto` | NIST AC-6, CWE-636 |
| One gateway listed twice to get two shares | Same gateway id or URL twice is a config error | CWE-770 |
| A hostile join file injects setup lines or values | `p2pnode --join-check` parses it strictly (64 KiB, unknown fields refused, fixed shapes) in a container with no network, no capabilities and a read-only root, the file on stdin; setup re-checks every printed value with its own patterns and refuses an unexpected line | CWE-20, CWE-93, NIST SC-7 |
| A join file's token leaks | printed once on stdout for setup, written only to `secrets/upstream_token_N`; never in an error, `.env`, `upstreams.json` or the log | CWE-522, CWE-532 |
| The relay becomes an open way out | `P2P_RELAY_TARGETS` lists exactly the main gateway and the extra ones (at most 8); loopback, link-local and (without `--gateway-on-lan`) private addresses refused; a relay name only with its own relays or rendezvous | CWE-918, NIST SC-7, AC-4 |
| One hub's relays used for another gateway (2026-12-07) | `P2P_RELAY_REACH_EXTRA` gives each relayed upstream its own dialer, chosen by the gateway id in the relay name; a relay name with no entry is refused | CWE-441, CWE-20 |
| A join file carries a key instead of a CA | the CA must be exactly one PEM certificate, checked by the node and again by setup | NIST SC-12 |
| Weak transport to an extra upstream | Same TLS and pin checks as the main gateway; a relay only with https | CWE-295, CWE-319 |
| A node lies in its heartbeat (M2) to get more work or to block routing | `available_slots`, `queued`, `standby` are strictly parsed (integral, 0-65535; `standby` only the JSON value true; a bad `available_slots` makes the whole report unknown = pre-M2 routing). They only narrow routing: the node's `max_concurrent_jobs`, `GATEWAY_NODE_MAX_INFLIGHT`, trust, approval and model checks still apply | CWE-20, CWE-807, NIST AC-6 |

New files written: one node key per extra upstream (same handling as the main key); with `setup.sh --also-join`,
`gateway/upstreams.json`, `gateway/upstream-upN-ca.pem` and `secrets/upstream_token_1`..`7`
([configuration/volunteer-compose.md](../configuration/volunteer-compose.md)). No new dependencies.

## 4. How to use it

Defaults need no change. To tune, add keys to `node.json` (Go node only):

```json
{
  "max_concurrent_jobs": 4,
  "upstream_mode": "main-first",
  "max_upstreams": 4,
  "queue_depth": 2,
  "queue_wait_s": 20,
  "main_idle_s": 30,
  "reserve_for_main": 1
}
```

| Key | Type | Default | Allowed | Meaning | Security note |
|---|---|---|---|---|---|
| `upstream_mode` | string | `main-first` | `main-first`, `parallel` | How slots are shared | `main-first` keeps the owner's main gateway first |
| `max_upstreams` | int | 4 | 1-8 | Upstreams the node may serve (used from M1b) | Lower is less exposure |
| `queue_depth` | int | 2 | 0-16 | Jobs that may wait per upstream (0 = refuse when full) | Bounded memory (CWE-770) |
| `queue_wait_s` | int | 20 | 1-300 | Longest wait before `resource_exhausted` | Bounded waits |
| `main_idle_s` | int | 30 | 0-3600 | Quiet time of the main upstream before standby work starts | Higher favours main |
| `reserve_for_main` | int | 1 | 0-64 (lowered to cap-1 when larger) | Slots standby upstreams may never take | Keeps room for main |

With a single upstream, `queue_depth` and `reserve_for_main` are ignored (behaviour as before M1).

To serve a second gateway (M1b), add it to `upstreams`:

```json
{
  "upstream_mode": "main-first",
  "help_dev_orchestrators": "off",
  "separate_node_keys": true,
  "upstreams": [
    {
      "name": "gw2",
      "kind": "gateway",
      "gateway_url": "https://gateway-2.example:8443",
      "gateway_id": "gw-2",
      "gateway_public_key_hex": "<64 hex chars from the gateway's advert or operator>",
      "enroll_token_file": "gw2-enroll.token",
      "tls": {"pin_sha256": "<the gateway certificate pin>"},
      "weight": 1,
      "mode": "PUBLIC"
    }
  ]
}
```

| Key | Type | Default | Allowed | Meaning | Security note |
|---|---|---|---|---|---|
| `upstreams` | list | `[]` | at most `max_upstreams` - 1 entries | Extra gateways or Dev-Orchestrators | Each gets its own session and checks |
| `upstreams[].name` | string | required | 1-32 of `a-z0-9-`, unique, not `main` | Name in logs, keys and folders | Allow-listed (CWE-22, CWE-117) |
| `upstreams[].kind` | string | `gateway` | `gateway`, `dev-orchestrator` | What the upstream is | Dev-Orchestrator needs opt-in |
| `upstreams[].gateway_url` | string | required | `http://` or `https://` | Where to connect | Use https with a pin |
| `upstreams[].gateway_id` | string | required | 1-128 visible characters, not used twice | Command signer id | Commands verified against it |
| `upstreams[].gateway_public_key_hex` | string | required | 64 hex | Command signing key | Wrong key = every command refused |
| `upstreams[].enroll_token_file` | path | none | file with 16-512 visible ASCII | This upstream's enrollment token | Secret: file mode 0600, never shared between upstreams |
| `upstreams[].tls` | object | none | like top-level `tls` | CA, client cert, pin | Pin each upstream (CWE-295) |
| `upstreams[].gateway_proxy` | string | none | like top-level `gateway_proxy`, https only | CONNECT relay | Relay sees only TLS bytes |
| `upstreams[].weight` | int | 1 | 1-100 | Parallel-mode share | - |
| `upstreams[].mode` | string | node `mode` | `PUBLIC`, `PRIVATE`, `TRUSTED`, `ADMIN_ONLY`, `DISABLED` | Trust mode for this upstream | Use `PRIVATE` for your own hub |
| `main_weight` | int | 1 | 1-100 | Main upstream's parallel-mode share | - |
| `help_dev_orchestrators` | string | `off` | `off`, `ask`, `auto` | Owner opt-in for Dev-Orchestrator entries; `auto` also allows the discovery pick `--join-pick-orch` (M5) | `off` refuses them (NIST AC-6) |
| `help_dev_allow_unverified` | bool | `false` | `true`, `false`; only with `help_dev_orchestrators: auto` | `--join-pick-orch` also takes hubs no directory names in `operator_verified` (ADR-039 M5) | keep `false`: a hub nobody signed in for has no per-person cap (CWE-770) |
| `master_root_keys` | list of strings | none | 0-2 canonical base64 Ed25519 public keys (32 bytes), no repeats | With keys, `--join-pick-orch` counts a hub as verified only from a master-signed `GET /v1/adverts/verified` list; `operator_verified` is ignored (ADR-039 follow-up, [dev-orchestrator.md](dev-orchestrator.md) 2.9) | public keys, not secrets; take them only from the project. A malformed key stops the start (CWE-636) |
| `separate_node_keys` | bool | `true` | `true`, `false` | Own node key per extra upstream | `true` keeps upstreams from linking the node |

### With the volunteer setup (M1c)

The gateway operator gives you a join file (`p2p-join/1`, the same file the desktop app reads). For a node that already
serves one remote gateway:

```sh
cd deploy/volunteer
./setup.sh --role node --gateway-url https://gw.example.org:8090 --gateway-id gw1 --pubkey-file gw.pub \
    --token-file gw.token --also-join gw2.p2p-join
# One more gateway found in a discovery directory (open join, no token), sharing the slots in parallel:
./setup.sh --force --role node --join auto --directories https://dir.example.org \
    --also-join auto --upstream-mode parallel
```

Setup checks each file with `p2pnode --join-check`, writes `gateway/upstreams.json` (names `up2` to `up8`), the
tokens into `secrets/upstream_token_N`, adds `compose.upstreams.yml` and extends the relay's list. In node.json terms,
`upstreams_file` replaces the inline list:

| Key | Type | Default | Allowed | Meaning | Security note |
|---|---|---|---|---|---|
| `upstreams_file` | path | none | relative to `node.json`'s folder, or absolute; not with `upstreams` | A JSON file holding the `upstreams` array | At most 64 KiB, one array, unknown keys refused (CWE-20); holds no secret |

`p2pnode --join-check < FILE` prints the checked values as `key=value` lines (exit 0) or the refused field's name
(exit 2). It reads no config and opens no connection.

`p2pnode --config FILE --join-pick-orch` (ADR-039 M5) needs `discovery` and `help_dev_orchestrators` set to `auto` (else
exit 2). It picks the fastest Dev-Orchestrator that a directory names as published by a signed-in person and that has
an open place for the node's `role`, and prints the `--join-pick` lines plus `role=dev-orchestrator` (exit 1 when none
qualifies; `--discover` shows no reasons for hubs, the setup log names the count). See
[dev-orchestrator.md](dev-orchestrator.md) section 2.7.

## 5. Dependencies

None added (Go standard library `sync`, `time`). CVE check: not applicable for new code; `govulncheck ./...` covers the
module.

## 6. Limitations and known risks

- Only the Go gateway reads the heartbeat fields (M2). The fields are as fresh as the last heartbeat, so between
  heartbeats a gateway may still send a job that then waits in the node's bounded queue. With the gateway replica
  relay (`GATEWAY_REPLICA_RELAY`), other replicas do not see standby or free slots; the home replica's own checks and
  the node's queue still apply.
- Extra upstreams get inference and embeddings, and work copies; sandbox jobs, web fetch and compose tests stay with
  the main gateway until per-upstream runners exist.
- The status page and activity list on the loopback status server cover all sessions together, without naming the
  upstream of each entry.
- With `discovery: auto` the picked main gateway is not checked against `upstreams`; list a gateway only once.
- Setup supports `--also-join` for role `node` only; a `both` computer (own gateway plus node) cannot serve another
  gateway yet. The desktop app has no Upstreams list yet: use `setup.sh` (the options appear in its generated list).
- Gateways behind NAT can be extra upstreams since 2026-12-07 (ADR-039 follow-up): the gateway relay keeps one
  dialer per relayed gateway (`P2P_RELAY_REACH_EXTRA`), and a main gateway behind NAT can be combined with extra ones.
  A gateway reached by hole punching only (rendezvous, no relay) needs STUN servers and has no relay fallback.
- Join files expire after at most 30 days, but the token stays in `secrets/` until setup runs again; ask an operator
  to revoke a token you no longer use.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `config: upstream_mode must be main-first or parallel` | Typo in `upstream_mode` |
| `config: reserve_for_main must be 0 to 64` | Out of range; values above `max_concurrent_jobs - 1` are lowered to it automatically |
| Jobs fail `resource_exhausted` after a wait | Queue full or `queue_wait_s` passed; raise `max_concurrent_jobs` only if the hardware has room |
| Standby work never starts | Main gateway keeps sending work, or `main_idle_s` is high; use `parallel` if both should share |
| `upstreams[N]: a dev-orchestrator needs help_dev_orchestrators ask or auto` | Set `help_dev_orchestrators` to say you want to help your own Dev-Orchestrator |
| `upstreams[N]: the same gateway is listed twice` | The id or URL equals the main gateway's or another entry's |
| A standby `load_model` fails `resource_exhausted` "main upstream busy" | main-first model-load guard; it works once main is idle |
| `setup: --also-join: a join file was refused` | The line above names the field (expired, wrong format, bad URL ...); ask the operator for a new file |
| `--also-join: gateway X is listed twice (or is the main gateway)` | That gateway is already served; drop the duplicate |
| `--also-join: gateway X has a private address` | Add `--gateway-on-lan` if it really is on your LAN |
| `upstream gw2: ...` at start | That upstream's key, token or TLS settings are wrong; the node does not start (fail closed) |

## 8. Test evidence

- Cloud: `go test ./internal/node -run 'Sched|ValidateUpstream' -race -count=3` and full `go test ./...`, `go vet ./...`
  (2026-12-01) — see the HistoryTest run linked in the PR.
- Cloud runs: `HistoryTest/runs/2026-12-02_000001Z_node-go_4a9ddce` (33 pass), `HistoryTest/runs/2026-12-02_000005Z_node-go_4a9ddce` (12 packages pass).
- PC: `HistoryTest/runs/2026-12-02_000904Z_local-ci_0ffec26` (3/4; go vet toolchain panic in the untouched gateway package) and re-run `HistoryTest/runs/2026-12-02_001430Z_local-ci_0ffec26` (test-all pass), so all 4 PC checks pass.
- M1b cloud: `HistoryTest/runs/2026-12-02_005232Z_node-go_75c3a9e` (63 pass: M1b and scheduler tests, race, x3) and
  `HistoryTest/runs/2026-12-02_005234Z_node-go_75c3a9e` (12 packages pass, vet clean). M1b PC: `HistoryTest/runs/2026-12-02_013904Z_local-ci_9f2d0ee` (3/4; gcc internal compiler error in untouched zstd C code) and re-run `HistoryTest/runs/2026-12-02_021911Z_local-ci_9f2d0ee` (test-all pass), so all 4 PC checks pass.
- M1c cloud: `HistoryTest/runs/2026-12-02_010720Z_node-go_f0550e1` (12 Go packages pass with `-race`, vet clean),
  `HistoryTest/runs/2026-12-02_010831Z_volunteer_f0550e1` (91 setup and entrypoint tests pass, options and bundle
  lists current) and `HistoryTest/runs/2026-12-02_010902Z_volunteer_f0550e1` (`docker compose config` of a generated
  stack). M1c PC run: linked in its PR.
- M2 (gateway reads the fields) cloud: `HistoryTest/runs/2026-12-06_052955Z_gateway_0919e88` (Go gateway `go vet` and `go test ./...`).
