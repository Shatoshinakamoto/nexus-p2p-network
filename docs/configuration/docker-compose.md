# Root `docker-compose.yml`

## Location, format and loading
* **File:** `docker-compose.yml` at the repository root. Compose Specification (YAML), project name `p2p-ai`.
* **Used by:** `scripts/p2p.py docker-p2p` (the real-Ollama Docker test, [commands/p2p-docker-smoke.md](../commands/p2p-docker-smoke.md)), `scripts/dev-stack.sh` / `scripts/dev-stack.ps1`, developers running `docker compose` directly, and CI (`docker compose config --quiet` in the `scripts` job, [scripts/compose-smoke.py](../commands/compose-smoke.md) in `compose-smoke`, image builds in `component-stack` and `build-images`).
* **Precedence:** values written in the file win over image defaults. `${VAR}` references are filled from the shell environment, then from a `.env` file next to the compose file (which must never hold real secrets or be committed). `${VAR:?message}` makes a variable required. `${VAR:-}` makes it optional, defaulting to empty.
* **Reload:** `docker compose up -d <service>` recreates a service whose configuration changed. Environment changes need a recreate, not a restart.
* **Purpose:** a **development** stack on one machine. Every host port is bound to `127.0.0.1`. For a compute supplier's machine use [peer-node-compose.md](peer-node-compose.md); see [DEPLOYMENT.md](../../DEPLOYMENT.md) for what production needs.

## The layout in one paragraph

`docker compose --profile p2p-node up` runs four long-running services that do the work, **gateway, p2p-node, p2p-ollama and web**, plus `ingress` (the only service that publishes host ports) and a one-shot `p2p-model-init` that downloads the model. There is no bridge container any more (2026-11-07): the Go gateway accepts nodes itself on a second port, 8090 (`GATEWAY_NODE_LISTEN`). On first start the gateway creates its own command-signing key on the `gateway_data` volume and writes **only the public key** to the `gateway_pub` volume. The node mounts that volume read-only at `/keys/gateway_public_key_hex`, calls `http://gateway:8090` with the enrollment token, proves its own identity key, and then polls for jobs. Every job is signed by the gateway and checked by the node before it runs. Only the node can reach Ollama.

```mermaid
flowchart LR
  host(("browser / API on 127.0.0.1")) --> ingress
  ingress -->|web_control| web
  ingress -->|web_control| gw["gateway :8080 API, :8090 nodes"]
  web -->|web_control| gw
  node["p2p-node (NODE_LANG)"] -->|provider_control, calls out to :8090| gw
  node -->|provider_backend| ollama["p2p-ollama"]
  gw -. gateway_pub volume, public key only .-> node
```

PostgreSQL is **optional and off by default** (profile `postgres`, 2026-11-08): the web app keeps its data in SQLite and nothing connects to a database server yet. It is there for trying a feature that will need one; see the `postgres` service below. A public gateway that peer nodes on other machines attach to has its own Compose file, [gateway-compose.md](gateway-compose.md).

## Required and optional variables
| Variable | Type | Default | Required | Used by | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_ADMIN_KEY` | secret string | none | yes | gateway, p2p-smoke | Admin bearer key. At least 16 characters; the gateway refuses shorter keys. Supply from a secrets manager or `scripts/dev-stack` (CWE-798). |
| `GATEWAY_ENROLL_TOKEN` | secret string | none | yes | gateway, p2p-node | Token a node must present to attach (and to register over HTTP). At least 16 characters. The node receives it as `P2P_NODE_ENROLL_TOKEN`; its entrypoint moves it into an owner-only tmpfs file and removes it from the node's environment. |
| `GATEWAY_SIGNING_KEY` | secret string | empty | only with HTTP-registered nodes | gateway | HMAC key for requests the gateway forwards to HTTP-registered nodes. Not used by attached nodes (their jobs are Ed25519-signed). Use at least 16 random characters. |
| `GATEWAY_ID` | `[A-Za-z0-9._-]{1,64}` | `p2p-gateway` | no | gateway, p2p-node | Name the gateway puts into every signed node command. The node is configured with the same value and refuses commands for any other gateway. |
| `GATEWAY_NODE_ALLOWED_PEERS` | comma-separated 40-hex peer ids | empty | no | gateway | Optional allow-list of node identities. Empty: any node with the token may attach. |
| `GATEWAY_NODE_REQUIRE_APPROVAL` | `true`, `false` | `false` | no | gateway | `true`: a new node gets no work until an admin approves it, and the gateway believes at most the approved hardware ([features/node-approval.md](../features/node-approval.md)). Recommended for any gateway that takes nodes from other people. Leave it off for `scripts/p2p.py docker-p2p`, whose smoke expects it off. |
| `GATEWAY_NODE_APPROVALS_FILE` | path | empty | no | gateway | Where approvals are kept across restarts, for example `/data/node-approvals.json` (on `gateway_data`). Only with approval on; the gateway refuses to start otherwise. With `GATEWAY_REDIS_URL` it is imported once into the shared approvals and then not used (replicas, [features/node-approval.md](../features/node-approval.md)). |
| `GATEWAY_WORKSPACE_SYNC` | `true`, `false` | `false` | no | gateway (Go) | Lets project editors copy a project's files to an attached Go node ([features/node-workspace-sync.md](../features/node-workspace-sync.md)). Security: the node holding a copy can read every file in it; keep it off unless the nodes are trusted with the files. |
| `GATEWAY_WORKSPACE_TOOLS` | `true`, `false` | `false` | no | gateway (Go) | Lets project members run workspace tools on the node copy: viewers the read tools, editors also the write tools ([features/node-workspace-tools.md](../features/node-workspace-tools.md#calling-tools-through-the-gateway)). Needs `GATEWAY_WORKSPACE_SYNC`; the gateway refuses to start otherwise. |
| `GATEWAY_AGENT_RUNS` | `true`, `false` | `false` | no | gateway (Go) | Turns on durable agent runs (`/v1/agents/runs`, [features/agent-runs.md](../features/agent-runs.md)). Security: a run uses its key's own limits and project role, re-checked at every step; read tools run at once, and each write call waits for the approval of the run's key (editors only); tools in a run need `GATEWAY_WORKSPACE_TOOLS`. |
| `GATEWAY_MCP_ENDPOINT` | `true`, `false` | `false` | no | gateway (Go) | Turns on the remote MCP endpoint (`/v1/projects/{id}/mcp`, [features/remote-mcp-endpoint.md](../features/remote-mcp-endpoint.md)) for MCP clients such as Hermes. Needs `GATEWAY_WORKSPACE_TOOLS`; the gateway refuses to start otherwise. Security: sessions are bound to one key, project and access value; read-only unless an editor asks for write access. |
| `GATEWAY_MCP_EXEC` | `true`, `false` | `false` | no | gateway (Go) | Allows MCP sessions opened with `?access=exec` to call sandbox tools; every call that runs code waits for an approval of the session's key (`/v1/projects/{id}/mcp/approvals`, [features/remote-mcp-endpoint.md](../features/remote-mcp-endpoint.md#exec-sessions-sandbox-tools-with-approvals)). Needs `GATEWAY_MCP_ENDPOINT` and `GATEWAY_EXEC` (`admin` or `all`); the gateway refuses to start otherwise. Security: secure value `false` unless the MCP client shows each approval to a person. |
| `GATEWAY_CONTEXT_POOL` | `true`, `false` | `false` | no | gateway (Go) | Turns on the per-project context pool (`/v1/projects/{id}/context`, the `context_search`, `context_outline` and `context_chunk` tools; [features/context-pool.md](../features/context-pool.md)). Stores derived data under `GATEWAY_WORKSPACE_DIR/context-pool`. Security: roles on every call, only text files whose digest matches, data deleted with the project. |
| `GATEWAY_ORCHESTRATION_TOOLS` | bool | `false` | no | gateway (Go) | Experimental `orchestration` toolkit (`environments` tool) ([features/toolkit-orchestration.md](../features/toolkit-orchestration.md)). |
| `GATEWAY_SHELL_SESSIONS` | bool | `false` | no | gateway (Go) | Experimental `shell-session` toolkit: long-running processes in a node's sandbox runner ([features/shell-session-tools.md](../features/shell-session-tools.md)). |
| `GATEWAY_CONTEXT_POOL_SUMMARY_MODEL` | model name | empty | no | gateway (Go) | Model for context pool summaries when a build names none; needs `GATEWAY_CONTEXT_POOL` ([features/context-pool.md](../features/context-pool.md#summaries)). |
| `GATEWAY_CONTEXT_POOL_EMBED_MODEL` | model name | empty | no | gateway (Go) | Embedding model for context pool vectors when a build names none; needs `GATEWAY_CONTEXT_POOL` ([features/context-pool.md](../features/context-pool.md#embeddings-and-hybrid-search)). |
| `GATEWAY_NODE_TRUST` | `trusted`, `public` | `trusted` | no | gateway | Trust level of every node that attaches or enrolls ([features/gateway-trust-levels.md](../features/gateway-trust-levels.md)). `private` is refused at start-up (the enrollment token is shared). `trusted` here because the one node is local; a gateway that takes nodes from strangers uses `public`. |
| `GATEWAY_DEFAULT_MIN_TRUST` | `private`, `trusted`, `public` | `trusted` | no | gateway | Lowest node level a key made without `min_trust` may use. Never `public` on a network with strangers' nodes: every such key would reach them. A request never falls back to a lower level (503 `no_eligible_node`). |
| `GATEWAY_LOG_FORMAT` | `text`, `json` | `text` | no | gateway | `json` writes every gateway log line as one JSON object ([features/gateway-structured-logs.md](../features/gateway-structured-logs.md)). |
| `GATEWAY_ACCESS_LOG` | `true`, `false` | `true` | no | gateway | One line per request with request id, key id, route, status, job, model and node; never prompts or secrets. Keep it on: it is the audit record (NIST AU-2, AU-12). |
| `GATEWAY_TRACING` | `off`, `otlp` | `off` | no | gateway (Go) | Opt-in request traces to an OpenTelemetry collector ([features/request-tracing.md](../features/request-tracing.md)); spans never hold prompts or secrets. Every key: [gateway-tracing.md](gateway-tracing.md). |
| `GATEWAY_TRACING_ENDPOINT` | URL | empty | with `otlp` | gateway (Go) | OTLP/HTTP base URL (`/v1/traces` is added); `https`, or `http` only to a local or private collector (CWE-319). |
| `GATEWAY_TRACING_SAMPLE` | 0-1 | `1` | no | gateway (Go) | Share of requests traced. |
| `GATEWAY_NEXUS_PARITY_LIST_FILE` | path | empty (off) | no | gateway (Go) | NEXUS Engine parity pass list ([files/nexus-parity-pass-list.md](../files/nexus-parity-pass-list.md), ADR-038 E3). The gateway believes a node's parity-passed models only when this list confirms them; shown in the admin status. Public, reviewed data; a bad file stops the start (fail closed). |
| `GATEWAY_PLAN_KEY_FILE` | path | empty (off) | no | gateway | Turns on signed execution plans for the distributed runtime ([features/gateway-plan-signing.md](../features/gateway-plan-signing.md)). Use a file on `gateway_data`, for example `/data/gateway-plan.key`. **Secret** key material: created owner-only on first start, refused if others can read it, and it must hold a different key from `GATEWAY_NODE_KEY_FILE` (the gateway refuses to start otherwise). |
| `GATEWAY_MODEL_IDLE_TTL_SEC` | seconds, 0-604800 | `900` | no | gateway | Release a model idle this long; attached nodes get a signed `unload_model` (their last model is kept). `0` = never ([features/gateway-scheduler.md](../features/gateway-scheduler.md)). |
| `GATEWAY_NODE_QUARANTINE_SEC` | seconds, 1-86400 | `30` | no | gateway | A node with 3 failures in a row gets no work this long (fail-safe, NIST SI-17). Heartbeats do not end it early. |
| `GATEWAY_REPUTATION` | bool | `false` | no | gateway | Rank 9a: score public nodes, slow-start new ones, quarantine a bad record until an admin clears it ([features/node-reputation.md](../features/node-reputation.md)). Recommended on for gateways that take strangers' nodes. |
| `GATEWAY_REPUTATION_HALF_LIFE_DAYS` | days, 0.01-365 | `7` | no | gateway | How fast old behaviour fades from a record. |
| `GATEWAY_REPUTATION_QUARANTINE` | 0.01-0.9 | `0.25` | no | gateway | Score below which a public node with enough record is quarantined (a new node scores 0.2). |
| `GATEWAY_REPUTATION_FILE` | path | empty | no | gateway | Owner-only file that keeps records and quarantines across restarts; a damaged file stops start-up (CWE-636). |
| `GATEWAY_CANARY_FILE` | path | empty | no | gateway | Rank 9b: the operator's pool of known-answer prompts ([features/node-output-checks.md](../features/node-output-checks.md)); needs `GATEWAY_REPUTATION`. An invalid file stops start-up. |
| `GATEWAY_CANARY_EVERY` | 2-10000 | `50` | no | gateway | Chance 1 in N that a completed public request is followed by a canary. |
| `GATEWAY_DUPLICATE_SHARE` | 0-0.5 | `0` | no | gateway | Share of temperature-0 public answers re-run on a trusted or private node and compared; uses that node's capacity. |
| `GATEWAY_DUPLICATE_MIN_SIMILARITY` | 0.05-1 | `0.5` | no | gateway | Word overlap below which a duplicate is a mismatch. |
| `GATEWAY_CREDITS` | bool | `false` | no | gateway | Rank 9c: tokens approved nodes serve become credits (no money) for the contributor key named in their approval, after a holding period, voided by strikes ([features/contributor-credits.md](../features/contributor-credits.md)). Needs `GATEWAY_REPUTATION` and `GATEWAY_NODE_REQUIRE_APPROVAL`. With `GATEWAY_REDIS_URL` the ledger is shared by every replica in Redis (PRC-B-32, [features/contributor-accounts.md](../features/contributor-accounts.md)). |
| `GATEWAY_CREDITS_HOLD_DAYS` | days, 0.01-90 | `7` | no | gateway | How long served tokens wait before they can be spent. |
| `GATEWAY_CREDITS_FILE` | path | empty | no | gateway | Owner-only ledger file; a damaged file stops start-up (CWE-636). Refused with `GATEWAY_REDIS_URL`. |
| `GATEWAY_CONTRIBUTOR_ACCOUNTS` | `off`, `on`, `require` | `off` | no | gateway | PRC-B-31: people signed in with an account and MFA (scope `contribute`) bind node keys to it; a bound node's credits go to the account. `require` refuses to approve unbound public nodes. Needs `GATEWAY_ACCOUNTS_ACCEPT=on` and `GATEWAY_NODE_REQUIRE_APPROVAL` ([features/contributor-accounts.md](../features/contributor-accounts.md)). |
| `GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE` | path | empty | no | gateway | Owner-only bindings file; a damaged file stops start-up. Refused with `GATEWAY_REDIS_URL` (bindings live in Redis). |
| `GATEWAY_CONTRIBUTOR_MAX_NODES` | integer, 1-1000 | `8` | no | gateway | Most nodes one contributor account may bind. |
| `GATEWAY_CREDITS_SOLVED_BONUS_PCT` | number, 0-50 | `0` (off) | no | gateway | P11-8: an agent run that ends completed with its last test passing adds this percent of its model tokens as a bonus, split 21/63/16 over small-model, top-tier and tools-node contributors. Needs `GATEWAY_CREDITS`. Keep it low (5-10) until you have reviewed real runs. |
| `GATEWAY_CREDITS_NEXUS_SAVED` | bool | `false` | no | gateway | Owner decision 2026-12-12 (opt-in): also credit prompt tokens a NEXUS node saved by packing, like served tokens; only NEXUS nodes or `nexus/` models, capped by the request's own prompt size so one request never earns more than with it off (CWE-20). Needs `GATEWAY_CREDITS`. |
| `GATEWAY_CONTRIBUTOR_TERMS_VERSION` | 1-32 of `A-Za-z0-9._-` | empty | no | gateway | Contributor terms version approvals must record; approvals under another version give no work. Needs approval. |
| `GATEWAY_NODE_MAX_INFLIGHT` | integer, 0-100000 | `0` | no | gateway | Per-node cap on concurrent requests (CWE-770). `0` = no cap. |
| `GATEWAY_NODE_ACK_TIMEOUT_SEC` | seconds, 1-3600 | `5` | no | gateway | An attached node that does not acknowledge a job within this time, or that used instant pickup and does not heartbeat again within this time plus its hold, is out of routing until its next heartbeat; the job fails over (availability, NIST SC-5; [features/gateway-scheduler.md](../features/gateway-scheduler.md) section 2.3). Since 2026-11-17 any request of the node (a token event, a result) counts as contact, and a node running a job it acknowledged gets `GATEWAY_HEARTBEAT_TIMEOUT_SEC` instead ("busy keep-alive"). |
| `GATEWAY_KV_CACHE_RATIO` | number, 0-1 | `0.025` | no | gateway | GB of context memory (KV cache) reserved per 1,000 tokens above `GATEWAY_DEFAULT_CONTEXT_TOKENS`, per GB of model estimate, for requests that ask for a longer `num_ctx` (CWE-400, CWE-770). `0` = off. Keep it on ([features/gateway-scheduler.md](../features/gateway-scheduler.md) section 2.7). |
| `GATEWAY_DEFAULT_CONTEXT_TOKENS` | integer, 256-131072 | `4096` | no | gateway | The context the model memory estimates already cover; only requests asking for more reserve extra memory. |
| `GATEWAY_CTX_AFFINITY` | `off`, `on` | `off` | no | gateway | ADR-048 D32: nodes whose loaded copy of the model already has a context at least the request's get +10 score, so the request does not make the backend reload the model. Reorders inside the filtered candidates only (NIST AC-4; [features/runtime-routing.md](../features/runtime-routing.md)). |
| `GATEWAY_KV_EXACT` | `off`, `on` | `off` | no | gateway | ADR-048 D2: when a node reported `kv_bytes_per_token` for the model, a long-context request reserves that figure x (context bucket - `GATEWAY_DEFAULT_CONTEXT_TOKENS`) instead of the `GATEWAY_KV_CACHE_RATIO` estimate, when planning and when reserving (CWE-770). |
| `GATEWAY_PREFIX_AFFINITY` | `off`, `on` | `off` | no | gateway | ADR-050: salted chained SHA-256 hashes of the message prefix (1 KiB blocks) point to the nodes that answered it; the holder of the longest match gets up to +20 score. Hashes only, never prompt text; salt per gateway start (CWE-200). |
| `GATEWAY_PREFIX_AFFINITY_ENTRIES` | integer, 256-1048576 | `65536` | no | gateway | Most prefix hashes kept; the least recently used is evicted first, never a mass clear (CWE-770, ADR-053). |
| `GATEWAY_TIER_SPILL_SEC` | seconds, 0-600 | `0` (off) | no | gateway | ADR-049: when the first candidate's expected wait (average job time x in-flight jobs / job slots) is above this and an idle node of a higher tier is a candidate, that node goes first. Trust and every other filter apply first. |
| `GATEWAY_SPEED_SCORE` | `tps` or `bandwidth` | `tps` | no | gateway | ADR-049 point 1: `bandwidth` scores node speed by tokens/s x model GB (delivered memory bandwidth) instead of tokens/s. Ordering only; any other word stops start-up. |
| `GATEWAY_ROUTE_SNAPSHOT` | `on`, `off` | `off` | no | gateway | ADR-051 R-2: requests rank a frozen copy of the routing state without the registry lock; acquire still re-checks the live node, so capacity stays exact ([features/gateway-extensions.md](../features/gateway-extensions.md)) |
| `GATEWAY_ROUTE_SNAPSHOT_MS` | integer, 1-1000 | `50` | no | gateway | Largest age of the routing snapshot; a bad value stops start-up (CWE-20) |
| `GATEWAY_TOOL_SCORE_MIN` | number 0-100 | `0` (off) | no | gateway | Tool-capability item 12: an agent run that asks for write or exec tools needs a model whose scorecard result is at least this (403 `model_below_tool_score` otherwise; an unscored model is below). Read-only runs are never gated. Recommended: 60 on gateways with public or trusted nodes. |
| `GATEWAY_TOOL_SCORES_FILE` | path | none | with `TOOL_SCORE_MIN` > 0 | gateway | The scores file (`{"version":1,"models":{NAME:PERCENT}}`, written by `toolcall_scorecard.py --save-score`). Must be a regular file not writable by group or others; a bad file stops start-up. |
| `GATEWAY_TOOL_SCORE_ALLOW` | comma list of model names (at most 64) | none | no | gateway | Operator override: these models keep write and exec tools whatever their score. |
| `GATEWAY_MODEL_CATALOG_FILE` | path | empty (off) | no | gateway | Model allow-list with pinned sha256 digests and allowed registry hosts ([files/model-catalog.md](../files/model-catalog.md)). Mount the file read-only into the gateway container. Unlisted models get 404; listed models are served only by nodes that report the pinned digest. A bad or group/other-writable file stops start-up. |
| `GATEWAY_MODEL_AUTO_PROVISION` | `true`, `false` | `false` | no | gateway | `true` (needs the catalog): the gateway sends an attached node a signed `load_model` for an `auto_provision` model no node holds ([features/model-catalog.md](../features/model-catalog.md)). Nodes still decide (`allow_pull`) and verify the digest. |
| `GATEWAY_METRICS_TOKEN` | secret string | empty | no | gateway | Bearer token for Prometheus metrics at `/metrics`. Empty turns the endpoint off ([features/gateway-metrics.md](../features/gateway-metrics.md)). |
| `GATEWAY_REDIS_URL` | secret URL | empty | no | gateway | Shared state across gateway replicas. With `--profile cache`: `redis://redis:6379/0`. A URL with a password is a secret. Attached nodes are not shared through Redis (one replica holds each node). |
| `GATEWAY_REDIS_MODE` | enum | `single` | no | gateway | How `GATEWAY_REDIS_URL` is read: `single`, `sentinel` (Sentinel hosts, `?master_name=` required) or `cluster` (Redis Cluster seed nodes). More hosts go in repeated `?addr=host:port`. See [gateway-shared-state.md](../features/gateway-shared-state.md#sentinel-and-cluster). |
| `WEB_GATEWAY_API_KEY` | secret string | empty | no | web (`GATEWAY_API_KEY`) | Gateway API key for chat through the gateway. Create one with `POST /v1/admin/keys`. |
| `WEB_DATA_KEY` | secret: base64 of 32 random bytes | empty | for per-user gateway keys and MFA | web | Encrypts the secrets the web app stores (per-user gateway keys, MFA seeds) with AES-256-GCM. Generate with `openssl rand -base64 32`; keep in a secrets manager. See [web-env.md](web-env.md). |
| `WEB_GATEWAY_PER_USER_KEYS` | `auto`, `true`, `false` | `auto` | no | web (`GATEWAY_PER_USER_KEYS`) | `auto`: each web user gets their own gateway key when `WEB_DATA_KEY` is set. `true` (production): required, chat refused otherwise. `false`: shared `WEB_GATEWAY_API_KEY`. [features/per-user-gateway-keys.md](../features/per-user-gateway-keys.md). |
| `WEB_SUPPORT_CONTACT` | `https:` or `mailto:` URL | empty | no | web (`SUPPORT_CONTACT`) | Operator contact linked from the public `/support` page. Other schemes are ignored. [features/support-page.md](../features/support-page.md). |
| `WEB_MFA_REQUIRE_ADMIN` | `true`, `false` | `false` | no | web (`MFA_REQUIRE_ADMIN`) | `true`: admin APIs refuse admins without two-factor authentication. Set it after the admins have enrolled. [features/mfa.md](../features/mfa.md). |
| `WEB_ADMIN_EMAIL`, `WEB_ADMIN_PASSWORD` | string, secret | empty | no | web (`ADMIN_EMAIL`, `ADMIN_PASSWORD`) | One-time bootstrap of the first web admin (password at least 12 characters). Ignored once an admin exists. Unset after first start. |
| `OLLAMA_MODEL` | Ollama tag | `llama3.2:1b` | no | p2p-model-init, p2p-node, p2p-smoke, ollama-model-init | Model downloaded by the init jobs and the only model the node serves (`P2P_NODE_MODELS`). |
| `NODE_LANG` | `python`, `go`, `rust`, `typescript`, `cpp` | `python` | no | p2p-node | Selects `deploy/Dockerfile.node.<lang>` and the image tag `p2p-ai/node:<lang>`. Any other value fails the build (no fallback). |
| `GATEWAY_LANG` | `go` (the only gateway since ADR-031; any other value fails the build) | `go` | no | gateway | Selects `deploy/Dockerfile.gateway.<lang>`. Only the Go gateway has `GATEWAY_NODE_LISTEN`, so the P2P profile needs `go`. |
| `GATEWAY_OLLAMA_URL` | URL or empty | empty | no | gateway | Default closed. The gateway has no network membership in either Ollama network. Direct gateway-to-Ollama compatibility is opt-in only through `docker-compose.direct.yml`. |
| `P2P_GATEWAY_HOST_PORT`, `P2P_WEB_HOST_PORT` | TCP ports | `8080`, `3000` | no | ingress | Loopback host ports. The P2P runner asks Docker for ephemeral ports and discovers the mappings after startup. The node port 8090 is never published. |
| `P2P_NODE_MAX_CPU_UTIL_PCT` | 1–100 | `100` | no | p2p-node | Node overload threshold. 100 (off) suits a single dev machine that also builds the images; production nodes keep 95 or lower. |
| `P2P_NODE_MAX_RAM_UTIL_PCT` | 1–100 | `100` | no | p2p-node | Node RAM threshold for new model loads and jobs (NODE-SPEC 4). 100 (off) here for the same reason; production nodes keep 95 or lower. |
| `P2P_NODE_PLATFORM` | `auto`, `off`, or a path inside the container | `auto` | no | p2p-node | Capability record v1 the node sends to the gateway: `auto` probes the image's toolchains ([commands/probe-platform.md](../commands/probe-platform.md)). A routing hint for `requirements`, never a permission ([features/peer-capabilities.md](../features/peer-capabilities.md)). |
| `P2P_NODE_MCP_NODE_PATH` | absolute path, or empty | empty (off) | no | p2p-node (Go) | `/usr/local/bin/node` (the Node.js 22 runtime in the Go node image) starts the node's workspace tool host ([features/node-workspace-tools.md](../features/node-workspace-tools.md#in-a-container)). Set with another `NODE_LANG`, the node exits at start. Security: the tools run confined to the node's workspace copies under the Node.js permission model; only commands signed by the gateway run them. |
| `P2P_NODE_MCP_READ_ONLY` | `0`, `1`, or empty | empty (`0`) | no | p2p-node (Go) | `1` offers only the read tools (list, stat, read, search). Needs `P2P_NODE_MCP_NODE_PATH`. |
| `P2P_NODE_SANDBOX_SOCKET` | path, or empty | empty (off) | no | p2p-node (every language) | `/run/p2p-sandbox/sandbox.sock` with `--profile sandbox`: the node forwards gateway-signed `run_job` commands to the `sandbox` runner ([features/sandbox-runner.md](../features/sandbox-runner.md)). Empty: the node refuses every run. |
| `GATEWAY_EXEC` | `off`, `admin`, `all` | `off` | no | gateway (Go) | `POST /v1/runs`: `off` answers 404; `admin` lets only the admin key run code in a node's sandbox; `all` any API key. Security: running code is off unless asked for (NIST CM-7); prefer `admin` on a shared stack. |
| `GATEWAY_RUN_PROBE` | `on`, `off` | `on` | no | gateway (Go) | Probe each runner's claimed toolchains with a fixed job; runs with `requirements` use only what the probe confirmed ([features/probe-jobs.md](../features/probe-jobs.md)). Keep `on` (CWE-345). |
| `SANDBOX_TOOLKIT` | empty or a `deploy/Dockerfile.sandbox.<toolkit>` suffix | empty | no | sandbox | Picks the runner image: empty is the base runner, `dev-core-debian12` and the others add toolchains ([features/dev-images.md](../features/dev-images.md)). A value with no Dockerfile fails the build. |
| `P2P_NODE_SELF_TRAINING` | `0`, `1` | `0` | no | p2p-node (every language) | `1` opts the node in to idle-time evaluation jobs ([features/network-self-training.md](../features/network-self-training.md) section 2.3f). Security: off by default; the gateway also needs `GATEWAY_SELF_TRAINING=true` before it sends any. |
| `P2P_NODE_SELF_TRAINING_IDLE_AFTER_S`, `P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY`, `P2P_NODE_SELF_TRAINING_WINDOWS`, `P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY`, `P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS` | see [commands/node-entrypoint.md](../commands/node-entrypoint.md) | empty (node defaults 600 s, 180 min, any time, `1`, `0`) | no | p2p-node | The caps of idle work. Any of them without `P2P_NODE_SELF_TRAINING=1` stops the node with exit 2. The node cannot see the GPU in Compose, so with a model loaded it is never idle unless `..._ALLOW_GPU_WITH_LOADED_MODELS=1`; set that only where nothing else uses the GPU. |
| `SMOKE_EXPECT_UNAVAILABLE`, `SMOKE_EXPECT_NODE_OFFLINE` | `0` or `1` | `0` | no | p2p-smoke | Test-only negative mode: require inference to fail with 5xx; the second flag waits for the node to be offline. |
| `P2P_OLLAMA_MEM_GB` | whole GiB | `8` | no | ollama, ollama-model-init, p2p-ollama, p2p-model-init, p2p-node | Memory limit of the Ollama containers (`mem_limit` and `memswap_limit`, so no swap). It must hold the model plus its context; llama3.2:1b needs about 3 GiB. The node reports it to the gateway as its RAM, because the node's own container has a 512 MiB limit. |
| `P2P_NODE_RAM_GB` | number | `${P2P_OLLAMA_MEM_GB:-8}` | no | p2p-node | RAM the node reports. Set it when the model's real memory differs from the Ollama limit. |
| `INGRESS_TLS_CERT`, `INGRESS_TLS_KEY` | file path | empty (plain HTTP) | no | ingress | Serve both ingress ports over HTTPS (TLS 1.2+). Both or neither; set by `deploy/everything/compose.tls.yml` ([features/everything-bundle.md](../features/everything-bundle.md)). The key is a secret: mount it read-only. |
| `P2P_NODE_IMAGE`, `P2P_GATEWAY_IMAGE`, `P2P_WEB_IMAGE`, `P2P_INGRESS_IMAGE`, `P2P_RUNTIME_TEST_IMAGE` | image reference | `p2p-ai/<name>:<tag>` | no | the matching service | Image tags to build or pull. Pin a digest when pulling a published image. |
| `POSTGRES_USER`, `POSTGRES_DB` | `[A-Za-z0-9_]` names | `p2p`, `p2p` | no | postgres | Database role and database created on first start (profile `postgres` only). |

`POSTGRES_PASSWORD` is not used: the optional PostgreSQL reads its password from the Compose secret file `.secrets/postgres_password` (below).

## Services

### `gateway`
| Key | Value | Security note |
|---|---|---|
| `build` | `deploy/Dockerfile.gateway.${GATEWAY_LANG:-go}` | Static Go binary, digest-pinned bases, UID 10001. The image creates `/data` (0700) and `/pub` (0755) owned by that user, and new named volumes copy that, so no capability is needed. |
| `environment.GATEWAY_LISTEN` | `0.0.0.0:8080` | API for web, ingress and API clients. |
| `environment.GATEWAY_NODE_LISTEN` | `0.0.0.0:8090` | Built-in node attachment (NODE-SPEC hello, auth, heartbeat, events, results). On `provider_control` only in practice: ingress forwards to 8080 alone and no host port maps 8090. `/v1/node/*` answers 404 on 8080. |
| `environment.GATEWAY_NODE_KEY_FILE` | `/data/gateway-node.key` | **Secret.** Ed25519 seed that signs node commands. Created owner-only (0600) on first start; the gateway refuses to start if others can read it (NIST SP 800-57). Lives on `gateway_data`, never on `gateway_pub`. With `GATEWAY_REDIS_URL` every replica with the node listener must use the same key (from a secrets manager); a replica with another key refuses to start ([features/gateway-replicas.md](../features/gateway-replicas.md)). |
| `environment.GATEWAY_NODE_PUBKEY_FILE` | `/pub/gateway_public_key_hex` | Public key only (64 hex), written atomically at start for nodes to mount. |
| `environment.GATEWAY_ID`, `GATEWAY_NODE_ALLOWED_PEERS`, `GATEWAY_NODE_REQUIRE_APPROVAL`, `GATEWAY_NODE_APPROVALS_FILE`, `GATEWAY_NODE_TRUST`, `GATEWAY_DEFAULT_MIN_TRUST` | see variables | Approval is off by default here and both trust levels are `trusted`: the one node is local. |
| `environment.GATEWAY_ADMIN_KEY`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY` | from the environment; the first two are required | See the variables table. |
| `environment.GATEWAY_OLLAMA_URL` / `GATEWAY_P2P_ONLY` | empty / `true` | The gateway refuses to start with an Ollama URL: every answer must come from a node. |
| `environment.GATEWAY_MAX_BODY_BYTES` | `16777216` | 16 MiB request body cap (CWE-770). A node's `/v1/node/events` body is read with at least 64 KiB even if this is lower (ADR-055). |
| `environment.GATEWAY_ALLOW_INSECURE_HTTP` | `true` | **INSECURE, DEV ONLY.** Plain HTTP on internal networks, for both listeners. A gateway that accepts nodes from other machines must set `GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY` (they cover the node port too) and remove this. |
| `environment.GATEWAY_ALLOW_PRIVATE_NODES` | `false` | No HTTP-registered node may sit on a private address, checked on every connection ([features/node-endpoint-guard.md](../features/node-endpoint-guard.md), CWE-918). For a single node on a private address add its `host:port` as `GATEWAY_NODE_PRIVATE_HOSTS`. Attached nodes are not affected. The direct overlay sets it back to `true` for its static Ollama node. |
| `environment.GATEWAY_REDIS_URL`, `GATEWAY_METRICS_TOKEN` | optional | See the variables table. |
| `environment.GATEWAY_STATE_FILE` | `/data/gateway-state.json` | API key digests (never the keys) and usage across restarts, written owner-only and atomically. |
| `cap_drop` / `security_opt` | `[ALL]` / `no-new-privileges:true` | No Linux capabilities, no privilege escalation (CIS Docker 5.3, 5.25). The `CHOWN`/`SETUID`/`SETGID` capabilities and `read_only: false` that commit `584a8e3` added were removed again on 2026-11-07: the image never needed them. |
| `read_only` / `tmpfs` | `true` / `/tmp`, 64 MiB, `noexec`, `nosuid`, `nodev` | Immutable root filesystem (CIS Docker 5.12). Writable: `/data`, `/pub`, `/tmp`. The size limit (2026-12-22) keeps files left there from using up the container's memory (CWE-400); uploads go to `/data`, not here. |
| `volumes` | `gateway_data:/data`, `gateway_pub:/pub` | Back up `gateway_data`: it holds the API keys and the node-signing key. If that key is lost, nodes must be given the new public key. |
| `stop_grace_period` | `1m` | Time for the last requests, their records and a payment that is being settled ([features/paid-jobs.md](../features/paid-jobs.md)). With Docker's default of 10 seconds the gateway could be killed between a charge and its receipt (CWE-404, added 2026-12-22). |
| `networks` | `web_control`, `gateway_bridge`, `provider_control` | `gateway_bridge` now carries only Redis (the name predates the removal of NodeBridge). No Ollama network. |
| `ports` | none | Host access goes through `ingress`. |
| `healthcheck` | `wget http://127.0.0.1:8080/health` | The public key is written before the gateway listens, so "healthy" means nodes can start. |

### `p2p-node` (profile `p2p-node`)
| Key | Value | Security note |
|---|---|---|
| `build` | `deploy/Dockerfile.node.${NODE_LANG:-python}` | All five images use [deploy/node-native-entrypoint.sh](../commands/node-entrypoint.md), which validates every `P2P_NODE_*` value with an allow-list and writes `/tmp/node.json` (owner-only). Non-root UID 10001. |
| `environment.P2P_NODE_GATEWAY_URL` | `http://gateway:8090` | The gateway's node port. |
| `environment.P2P_NODE_GATEWAY_ID` | `${GATEWAY_ID:-p2p-gateway}` | Must equal the gateway's `GATEWAY_ID`. |
| `environment.P2P_NODE_GATEWAY_PUBKEY_FILE` | `/keys/gateway_public_key_hex` | From the read-only `gateway_pub` mount. Every command signature is checked against it. |
| `environment.P2P_NODE_ENROLL_TOKEN` | `${GATEWAY_ENROLL_TOKEN}` | **Secret, DEV ONLY in the environment.** The entrypoint writes it to `/tmp/enroll_token` (0600, tmpfs) and unsets it before the node starts. `docker inspect` still shows container environment, so production nodes use a secret file (`P2P_NODE_ENROLL_TOKEN_FILE`, [peer-node-compose.md](peer-node-compose.md)). |
| `environment.P2P_NODE_OLLAMA_URL`, `P2P_NODE_MODELS`, `P2P_NODE_NAME` | `http://p2p-ollama:11434`, `${OLLAMA_MODEL}`, `docker-live-node` | The gateway lists the node as `docker-live-node-<6 hex of its peer id>`. |
| `volumes` | `gateway_pub:/keys:ro`, `p2p_node_data:/data`, `sandbox_sock:/run/p2p-sandbox:ro` | Public key read-only; `/data` holds the node's own identity key (owner-only, created on first start); the sandbox socket directory read-only (the node can connect, not create or remove files). |
| `cap_drop`, `security_opt`, `read_only`, `tmpfs` | all, no-new-privileges, `true`, `/tmp` | |
| `networks` | `provider_control`, `provider_backend` | Reaches the gateway's ports and its own Ollama, nothing else. |
| `depends_on` | `gateway` healthy, `p2p-ollama` healthy | |

### `sandbox` (profile `sandbox`)
The sandbox runner (`deploy/Dockerfile.sandbox`, [commands/p2psandbox.md](../commands/p2psandbox.md)), the same service as in `deploy/compose.yml`. Start it with `docker compose --profile p2p-node --profile sandbox up`, `GATEWAY_EXEC=admin` (or `all`) and `P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock`.

| Key | Value | Security note |
|---|---|---|
| `image`, `build` | `p2p-ai/sandbox:${SANDBOX_TOOLKIT:-dev}`, `deploy/Dockerfile.sandbox[.<toolkit>]` | |
| `network_mode` | `none` | No network at all; the runner refuses to start if it sees an interface besides loopback (NIST SC-7). |
| `cap_drop`, `security_opt`, `read_only` | all, no-new-privileges, `true` | CIS Docker 5.3, 5.12, 5.25. Each job is also confined to its own workspace with Landlock (`P2P_SANDBOX_CONFINE`, default `auto`). |
| `user`, `init` | `10002:10001`, `false` | Not root and not the node's UID; PID 1 so it can kill every leftover job process. |
| `tmpfs` | `/work` (512 MiB, `exec,nosuid,nodev`), `/tmp` (16 MiB, `noexec`) | Job workspaces in memory only. |
| `environment.P2P_SANDBOX_GATEWAY_ID`, `P2P_SANDBOX_GATEWAY_PUBKEY_FILE` | `${GATEWAY_ID:-p2p-gateway}`, `/keys/gateway_public_key_hex` | The runner checks every command's gateway signature itself (CWE-345). |
| `volumes` | `gateway_pub:/keys:ro`, `sandbox_sock:/run/p2p-sandbox` | The socket directory is a 1 MiB tmpfs owned by 10002, searchable by the node's group only (mode 0750). |
| `restart` | `unless-stopped` | Exit 3 means a job replaced the socket; the container restarts clean. |
| `depends_on` | `gateway` healthy | The runner reads the gateway's public key at start-up. |

### `p2p-ollama` and `p2p-model-init` (profile `p2p-node`)
`p2p-ollama` is the provider's own Ollama, pinned by digest, on `provider_backend` only, with no capabilities and a read-only root filesystem. `p2p-model-init` is a one-shot job: it starts its own loopback-only Ollama on the shared model volume, pulls `OLLAMA_MODEL` over `model_egress` (the only long-lived services never get egress), stops it, and warms the model up on `p2p-ollama`.

### `p2p-smoke` (profile `p2p-test`)
One-shot test container from `deploy/Dockerfile.node` (the test-tools image) running [deploy/smoke.py](../commands/p2p-docker-smoke.md): exactly one online node named `docker-live-node-<6 hex>`, the model advertised, 401/403 checks, a real completion through gateway → node → provider Ollama, the API routes, streamed answers of all four inference APIs, streams dropped by the client freeing their slots, and key revocation. On `web_control` only. The same image runs the network checker's probes inside the node's network namespace.

### `web`
| Key | Value | Security note |
|---|---|---|
| `build` | `P2P-AI-Web/TypeScript/Dockerfile` | Digest-pinned Node base, `npm ci` from the lockfile, standalone server without npm or dev dependencies, runs as user `p2p` (CWE-494, CIS Docker 4.1-4.3). |
| `environment.DB_PATH` | `/data/p2p.db` | SQLite database on the `web_data` volume, the app's only datastore. |
| `environment.GATEWAY_URL` | `http://gateway:8080` | Gateway mode. `OLLAMA_URL` is not set, so the web app has no route to any Ollama. |
| `environment.NODE_ENV` | `production` | `Secure` session cookies (browsers accept them on `http://127.0.0.1` and `http://localhost`). |
| `environment.GATEWAY_API_KEY`, `GATEWAY_ADMIN_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` | optional | See the variables table. Registration stays closed. |
| `environment.GATEWAY_PER_USER_KEYS`, `WEB_DATA_KEY` | `auto`, empty | Per-user gateway keys and the data key that seals stored secrets. All web variables: [web-env.md](web-env.md). |
| `volumes` | `web_data:/data` | Back it up. `docker compose down -v` deletes it. |
| `cap_drop`, `security_opt` | all, no-new-privileges | |
| `read_only` | `true` | Read-only root filesystem: the server code cannot be changed at run time (CIS Docker 5.12, NSA/CISA Kubernetes Hardening Guide). Tested 2026-11-08 with the standalone image: login, every page, chat and `/data` writes work. |
| `tmpfs` | `/tmp` (64 MiB) and `/app/.next/cache` (256 MiB, mode 1777), both `noexec,nosuid,nodev` | The only writable paths besides `web_data`. Size caps bound disk use (CWE-400); `noexec` stops running dropped files. |
| `healthcheck` | `GET /api/health` | Web liveness only (process + SQLite). Inference readiness is `GET /api/health/inference`, so a gateway outage does not restart web. See [features/health-endpoints.md](../features/health-endpoints.md). |
| `networks` | `web_control` | |

### `ingress`
| Key | Value | Security note |
|---|---|---|
| `build` | `deploy/Dockerfile.ingress` | Small static Go reverse proxy, non-root UID 10002. |
| upstreams | fixed `http://gateway:8080` and `http://web:3000` | No client-controlled upstream, no forward-proxy behaviour. The node port is not forwarded. |
| `ports` | `127.0.0.1:${P2P_GATEWAY_HOST_PORT-8080}:8080`, `127.0.0.1:${P2P_WEB_HOST_PORT-3000}:3000` | The only service publishing host ports. |
| `networks` | `web_control`, `host_access` | |

Ingress exists because Docker internal-only networks cannot publish host ports reliably (Docker Desktop in particular). Gateway and web stay on internal networks. See [Docker's networking guide](https://docs.docker.com/compose/how-tos/networking/) and [port publishing](https://docs.docker.com/engine/network/port-publishing/).

### Legacy and optional services
* `ollama` (profile `direct-ollama`): legacy Ollama on `direct_ollama`. The P2P test starts it on purpose as a **canary**: the network checker proves nothing but its own init job can reach it.
* `ollama-model-init` (profile `init`): model download for that legacy Ollama, same pull-through-own-server design.
* `p2p-runtime-tests` (profile `test`): builds `P2P-AI-Distributed/CPP/Dockerfile` and runs `./test_runtime` once.
* `redis` (profile `cache`): pinned by digest, on `gateway_bridge` only, no password here: add `requirepass` or ACLs and TLS before any other host can reach it.

### `postgres` (profile `postgres`, optional, off by default)
Nothing in the stack connects to it yet. Start it only when you work on a feature that needs it:
```bash
python deploy/generate_env.py --postgres          # once: writes .secrets/postgres_password
docker compose --profile postgres up -d --wait postgres
```

| Key | Value | Security note |
|---|---|---|
| `image` | `postgres:18.6-alpine@sha256:123b1799...7395` | Pinned by digest (index of all platforms, checked against Docker Hub on 2026-11-08). |
| `profiles` | `[postgres]` | Never starts with `up` unless the profile is named (NIST CM-7). |
| `user` | `70:70` | The image's `postgres` user from the start, so the entrypoint needs no root, `chown` or `gosu` and runs with no capabilities. The data volume inherits the image's ownership. |
| `environment.POSTGRES_PASSWORD_FILE` | `/run/secrets/postgres_password` | Password from the secret file, never from the environment (CWE-526), no default (CWE-798). |
| `environment.POSTGRES_INITDB_ARGS`, `POSTGRES_HOST_AUTH_METHOD` | `scram-sha-256` | Every local and network login needs the password, hashed with SCRAM-SHA-256 (NIST IA-5). `pg_hba.conf` has no `trust` line. |
| `environment.POSTGRES_USER`, `POSTGRES_DB` | `p2p`, `p2p` | See the variables table. |
| `secrets` | `postgres_password` from `./.secrets/postgres_password` | Git-ignored. `generate_env.py --postgres` makes the folder 0700 and the file 0644 (the container's UID 70 must read the bind-mounted file; the folder keeps other host users out). Compose only reads the file when the profile runs. |
| `volumes` | `postgres_data:/var/lib/postgresql` | PostgreSQL 18 keeps its data under `/var/lib/postgresql/18/docker`. Back it up once something uses it. |
| `cap_drop`, `security_opt`, `read_only`, `tmpfs` | `[ALL]`, `no-new-privileges:true`, `true`, `/tmp` and `/var/run/postgresql` | CIS Docker 5.3, 5.12, 5.25. The socket and lock files go to tmpfs. |
| `networks` | `database` (internal) | No host port and no other member: a service that starts using it must join `database` on purpose (NIST SC-7). |
| `healthcheck` | `pg_isready` | |

Verified 2026-11-08 on Linux Docker Engine 29.9.2: healthy, runs as `uid=70`, read-only root, `CapDrop [ALL]`, no published port; a login without a password and one with a wrong password are refused; a login with the secret works.

## Resource limits and seccomp
Every service has a memory limit (`mem_limit`, with `memswap_limit` equal so it cannot swap), a
process limit (`pids_limit`) and, where a fixed value is safe, a CPU limit (`cpus`). This bounds
what one runaway or attacked container can take from the host (CIS Docker 5.10, 5.11, 5.28;
NIST SP 800-53 SC-5).

| Service | `mem_limit` | `cpus` | `pids_limit` |
|---|---|---|---|
| `ollama`, `ollama-model-init`, `p2p-ollama`, `p2p-model-init` | `${P2P_OLLAMA_MEM_GB:-8}g` | none | 1024 |
| `gateway` | 512m | 2 | 256 |
| `p2p-node` | 512m | none | 256 |
| `sandbox` (profile `sandbox`) | 1g | 2 | 256 |
| `web` | 1g | 2 | 512 |
| `ingress` | 128m | 1 | 128 |
| `p2p-smoke` | 256m | 1 | 64 |
| `p2p-runtime-tests` | 1g | 2 | 256 |
| `redis` | 256m | 1 | 128 |
| `postgres` (optional profile) | 512m | 2 | 256 |

No CPU limit on Ollama and the node: Docker refuses to start a container whose `cpus` is higher
than the host's CPU count, and with no limit the node reports the host's CPU count, which is what
Ollama can use. To cap them, add `cpus:` in an override file (`docker compose -f docker-compose.yml
-f my-limits.yml ...`) and set `P2P_NODE_CPU_CORES` to the same number.

Seccomp: no service sets `seccomp=unconfined`, so Docker applies its default seccomp profile to
every container (CIS Docker 5.21). AppArmor's `docker-default` profile applies the same way on
hosts that have AppArmor (not inside Docker Desktop's VM). On 2026-11-08 the legacy `ollama` and
`ollama-model-init` services, `p2p-runtime-tests` and `redis` got the same `cap_drop: [ALL]` and
`no-new-privileges` as the rest; `redis` now starts as the image's `redis` user (`user: redis`)
with a read-only root filesystem.

Check all of it with [scripts/compose-hardening-check.py](../commands/compose-hardening-check.md):
statically from the file, or `--running p2p-ai` against a running stack (it also reads
`Seccomp: 2` from `/proc/1/status` in every container).

## Networks
| Network | Internal | Members | Purpose |
|---|---|---|---|
| `web_control` | yes | ingress, web, gateway, p2p-smoke | Browser and API traffic to web and gateway |
| `provider_control` | yes | gateway, p2p-node | Node calls the gateway's node port (8090) |
| `provider_backend` | yes | p2p-node, p2p-ollama, p2p-model-init | Provider-local Ollama only |
| `gateway_bridge` | yes | gateway, redis | Gateway shared state (name kept from the NodeBridge era) |
| `direct_ollama` | yes | ollama, ollama-model-init (and the gateway only with the direct overlay) | Legacy direct mode and the canary |
| `database` | yes | postgres (profile `postgres`) | Optional PostgreSQL; nothing else joins it yet |
| `model_egress` | no | p2p-model-init, ollama-model-init | One-shot model downloads only |
| `host_access` | no | ingress | Loopback-published host ports |

What this gives: the gateway and web cannot resolve or reach either Ollama; the node reaches only the gateway and its own Ollama, not web or ingress; nothing long-running has internet egress. The node can technically open the gateway's API port 8080 as well, because both ports are on one container address; that port still needs an API key, and the same API is already reachable through ingress. [scripts/p2p-network-check.py](../commands/p2p-docker-smoke.md) asserts the exact membership above plus 14 route probes and 3 host-port checks.

## Volumes
* `gateway_data`: API key digests, usage and the node-signing seed. `gateway_pub`: the public node key (mounted read-only by the node). `p2p_node_data`: the node's identity key. `p2p_ollama_data` / `ollama_data`: model caches. `web_data`: web SQLite database. `redis_data`: Redis append-only file. `sandbox_sock`: the sandbox runner's socket directory (tmpfs, profile `sandbox`). `postgres_data`: the optional PostgreSQL (profile `postgres`).
* Removed 2026-11-07 with NodeBridge: `p2p_bridge_key`, `p2p_bridge_pub`, `node_data`. Old copies are left alone by Compose; delete them with `docker volume rm <project>_p2p_bridge_key <project>_p2p_bridge_pub <project>_node_data` once unneeded.

## Examples

Development stack with the Go node (placeholders; use `scripts/dev-stack` or a secrets manager for real values):
```bash
export GATEWAY_ADMIN_KEY='<48 random hex characters>'
export GATEWAY_ENROLL_TOKEN='<48 random hex characters>'
export GATEWAY_SIGNING_KEY='<48 random hex characters>'
export NODE_LANG=go OLLAMA_MODEL=llama3.2:1b
docker compose --profile p2p-node up -d --build --wait gateway web p2p-ollama
docker compose --profile p2p-node run --rm p2p-model-init
docker compose --profile p2p-node up -d --build --wait p2p-node ingress
docker compose --profile p2p-node --profile p2p-test run --rm p2p-smoke
```

The full isolated test with fresh secrets, ports and volumes, for any node language:
```bash
python scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang go
```

Legacy direct gateway-to-Ollama compatibility (not the P2P architecture):
```bash
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama up --build --wait
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama --profile init run --rm ollama-model-init
```

## Troubleshooting
* **`node-native-entrypoint: set P2P_NODE_ENROLL_TOKEN_FILE ...`** (exit 2): no token reached the node. Set `GATEWAY_ENROLL_TOKEN`.
* **Gateway log `node attach: hello refused (bad enrollment token)`**: the node's token differs from the gateway's. Both come from `GATEWAY_ENROLL_TOKEN` here.
* **Node log about the gateway public key or a bad command signature**: the node has an old key. The key lives on `gateway_data`; if that volume was recreated, restart the node so it reads the new `gateway_pub` file.
* **`P2P_NODE_GATEWAY_PUBKEY_FILE is missing or unreadable`**: the gateway has not written `/pub/gateway_public_key_hex` yet. Start the node only after the gateway is healthy (the `depends_on` does this).
* **The node is online but chats fail with 503 "model not loaded"**: run `p2p-model-init`; the node re-loads an installed allowed model by itself (`auto_load`).

This Docker stack has been run end to end with the Python node through NodeBridge (2026-11-07, 201/0) and, in the bridge-less layout described here, with each of the five node images (2026-11-07, 189/0 each, Windows 11 / Docker Desktop). Linux Docker Engine and a multi-host run are the next gates in [NEXT_TODO.md](../../NEXT_TODO.md).
