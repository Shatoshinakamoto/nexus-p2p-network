# Gateway API (Go reference gateway, plus the Python, TypeScript and Rust gateways)

The gateway is the front door of the network. Apps, the web app and stock OpenAI or Ollama clients call it. It checks
the key, applies limits, picks a node and streams the answer back. This page lists **every route on the gateway's main
port**. The node port and the federation hub port are on [node-port.md](node-port.md).

* **Base URL:** `http://127.0.0.1:8080` in development (`GATEWAY_LISTEN`). Any non-loopback listener needs TLS
  (`GATEWAY_TLS_CERT`, `GATEWAY_TLS_KEY`).
* **Auth:** `Authorization: Bearer <key>` or `x-api-key: <key>`. "key" below means any valid API key, "admin" means a key
  with the admin role. Conventions, errors and limits: [README.md](README.md#conventions-shared-by-the-gateways).
* **Field-level detail:** [P2P-AI-Gateways/SPEC.md](../../P2P-AI-Gateways/SPEC.md) section 3, and the feature page linked in
  each row. This page says what each route is for. The spec and the feature pages say every field.
* **Source:** `P2P-AI-Gateways/Go/internal/gateway/` (`server.go` holds the main router; each `*_api.go` file holds one
  group).

The "Needs" column names the `GATEWAY_*` setting that must be on, when the route is not always available. With the
setting off, the route answers 404 or 503.

## Health, metrics and the admin page

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/health` | none | `{"status":"ok","nodes_online":N}` for load balancers and Compose health checks | [health-endpoints.md](../features/health-endpoints.md) |
| `GET` | `/metrics` | metrics token | Prometheus text: requests, errors, latency, node counts, scheduler state | `METRICS_TOKEN`; [gateway-metrics.md](../features/gateway-metrics.md) |
| `GET` | `/api/version` | key | Ollama-style `{"version": ...}` so Ollama clients start | |
| `GET` | `/admin` | none (the page asks for the admin key) | Operator page: overview, cluster map, live jobs, approvals, keys, federation, discovery, tool calls, config wizard | [gateway-admin-gui.md](../features/gateway-admin-gui.md) |
| `GET` | `/admin/app.js` | none | Script of the admin page (no inline scripts, strict CSP) | |
| `GET` | `/admin/app.css` | none | Style sheet of the admin page | |

## Models and inference (OpenAI and Ollama compatible)

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/v1/models` | key | OpenAI model list: the live catalog of models some node can serve now, filtered by the key's allow-list, with `ETag` and effective `p2p.licence` metadata (ADR-056 P4). `?requirements=` filters by node capabilities | [gateway-api-routes.md](../features/gateway-api-routes.md) |
| `GET` | `/v1/models/{id}` | key | One catalog entry; 404 when nobody serves it or the key may not use it | |
| `GET` | `/api/tags` | key | Ollama model list, same catalog | |
| `GET` | `/api/ps` | key | Ollama "running models": what online nodes have loaded | |
| `POST` | `/api/show` | key | Ollama model metadata | |
| `POST` | `/v1/chat/completions` | key | OpenAI chat: streaming (SSE), tools and tool calls, optional `requirements` (languages, OS, toolkits, and `min_score`: [minimum benchmark score](../features/minimum-score-routing.md)) and inline tool use through the `p2p` field, or a text longer than one context window with `p2p.mode` `map_reduce` ([long-text.md](../features/long-text.md)); `top_p`/`top_k`/`seed`/`stop`, `think`/`reasoning_effort` (reasoning as `reasoning_content`) and `response_format` ([chat-answer-options.md](../features/chat-answer-options.md)); paid capacity with `X-P2P-Pay: paid` + x402 `PAYMENT-SIGNATURE` (402 challenge, `PAYMENT-RESPONSE` + `X-P2P-Pay-Receipt` answer headers) or from a prepaid session with `X-P2P-Pay: session` + `X-P2P-Pay-Session` (`X-P2P-Pay-Session-Balance` answer header; optional `X-P2P-Budget: max=<micro_usd>` per-request cap, 402 `budget_exceeded` above it; [paid-jobs.md](../features/paid-jobs.md)) | [gateway-scheduler.md](../features/gateway-scheduler.md), [peer-capabilities.md](../features/peer-capabilities.md) |
| `POST` | `/v1/nexus/sessions/{id}/inject` | key (the key that opened the stream) | Add a message to a running NEXUS answer `{content, as?, when?, extend_tokens?}`; `202 {mode, queued, when}`; unknown or other keys' ids answer the same 404 | `ROUTING_SETUP_FILE` with `nexus.inject_relay`; [gateway-routing-setup.md](../features/gateway-routing-setup.md) |
| `POST` | `/api/chat` | key | Ollama chat, NDJSON streaming | |
| `POST` | `/api/generate` | key | Ollama generate (prompt in, text out) | |
| `POST` | `/v1/completions` | key | Legacy OpenAI text completion, SSE streaming | [gateway-api-routes.md](../features/gateway-api-routes.md) |
| `POST` | `/v1/messages` | key (`Authorization: Bearer` or `x-api-key`) | Anthropic Messages on the chat path: text, tool_use/tool_result, thinking, named-event streaming; server-tool declarations left out (`X-P2P-Tools-Dropped`); Anthropic error shape. 404 unless `GATEWAY_API_DIALECTS` lists `anthropic` | [gateway-api-dialects.md](../features/gateway-api-dialects.md) |
| `POST` | `/v1/messages/count_tokens` | key | Anthropic token count: `{input_tokens}` from the gateway's estimate; never reaches a node | [gateway-api-dialects.md](../features/gateway-api-dialects.md) |
| `POST` | `/v1/responses` | key | OpenAI Responses on the chat path: function calls, reasoning items, `text.format`, streaming with `sequence_number`; stateless (`store: false`, no `previous_response_id`); built-in tools left out (`X-P2P-Tools-Dropped`). 404 unless `GATEWAY_API_DIALECTS` lists `responses` | [gateway-api-dialects.md](../features/gateway-api-dialects.md) |
| `POST` | `/v1/embeddings` | key | OpenAI embeddings (`float` or `base64`), up to 256 inputs | |
| `POST` | `/api/embed` | key | Ollama embeddings (current form) | |
| `POST` | `/api/embeddings` | key | Ollama embeddings (older form) | |
| `POST` | `/api/pull` | admin | Ask chosen nodes (or the gateway's own Ollama) to download and load a model, digest checked | [model-catalog.md](../features/model-catalog.md) |
| `GET` | `/v1/tiers` | key | VRAM tiers in order with their smallest VRAM and the number of peers in service, then the split-model cluster. Counts only | [client-selection.md](../features/client-selection.md) |
| `GET` | `/v1/combos` | key | The owner's combos this key can use, with the number of models | [client-selection.md](../features/client-selection.md) |
| `GET` | `/v1/peers/capabilities` | key | Online routable peers with their self-reported platform record (languages, tools, OS) and sandbox probe state. No network ids or hardware; with `GATEWAY_PEER_PICK` on, a `peer_id` for `X-P2P-Peer` | [peer-capabilities.md](../features/peer-capabilities.md), [probe-jobs.md](../features/probe-jobs.md) |

Since 2026-12-08 every chat answer (`/v1/chat/completions`, `/v1/completions`, `/api/chat`, `/api/generate`; since 2026-12-12 also `/v1/messages` in the body or the `message_delta` event and `/v1/responses` in the response object) carries `served_model_engine` (`ollama`, `nexus-proxy` or, for a `nexus/` model, `nexus-native`; the engine kind only, never a node): in the non-stream body, and in the last stream chunk (the one with `finish_reason`; the last JSON line for Ollama-style streams). Headers cannot carry it because they leave before a node is picked ([served_engine.go](../../P2P-AI-Gateways/Go/internal/gateway/served_engine.go)).

Every inference route takes the optional header `X-P2P-Trust: private|trusted|public`, the lowest node trust level the
request may use ([gateway-trust-levels.md](../features/gateway-trust-levels.md)). Extension routes of a private build (ADR-051 RS-1) live only under `/v1/ext/` (any valid key) and `/v1/admin/ext/` (admin key); the public build answers 404 there ([features/gateway-extensions.md](../features/gateway-extensions.md)). Answers carry `X-P2P-Job-Id`, and, when the model's licence is known and `GATEWAY_LICENCE_RECEIPTS` is on (default), `X-P2P-Model-License` (SPDX) and `X-P2P-License-Obligations` (comma list) (ADR-056 D59). With `GATEWAY_LICENCE_SHARED_NETWORK` on (default) a model whose licence forbids hosting is refused with 403 `licence_conflict` ([configuration/model-licenses.md](../configuration/model-licenses.md)). Request policy narrowing (ADR-056 P2) also accepts optional headers `X-P2P-Project-License`, `X-P2P-Accept-Licenses` and `X-P2P-License-Use`, the OpenAI `p2p.license` / `licence` object (and Anthropic/Responses `licence` block), and any per-key `licence` ceiling; conflicts or unmatched requirements answer 403 `licence_conflict`.
On a Federation Hub the chat routes also take `X-P2P-Project`: the site's project pseudonym (32 lowercase hex, else
400), which makes the hub try that project's placed members first, and optionally `X-P2P-Project-Cluster` (a cluster
pin, empty or a cluster name) ([federation-hub.md](../features/federation-hub.md) section 2.7). Other gateways ignore
both.

## Jobs and usage

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/v1/jobs/{id}` | the job's key or admin | Job progress: state, stage, progress, ETA, tier, bytes; `nexus {original, packed, saved, receipt}` when a NEXUS node answered (ADR-061). Admins also see the scheduler's score breakdown | [nexus-receipts-chat-memory.md](../features/nexus-receipts-chat-memory.md) |
| `GET` | `/v1/jobs/{id}/files` | the job's key | The caller's artifacts of one job | [artifacts-and-exports.md](../features/artifacts-and-exports.md) |
| `GET` | `/v1/usage` | key | The key's own usage, cap and what is left this month; `nexus_tokens_saved` / `nexus_tokens_original` when NEXUS nodes answered this month; `tool_output_bytes_saved` / `tool_output_tokens_saved_est` (bytes / 4) when the tool-output reducers shortened this key's agent runs this month (B4, 2026-12-12) | [usage-page.md](../features/usage-page.md) |
| `GET` | `/v1/memory` | key | This key's chat memories `{entries: [{id, text, created_at, updated_at}], max_entries, max_text_bytes}` | `CHAT_MEMORY`; [nexus-receipts-chat-memory.md](../features/nexus-receipts-chat-memory.md) |
| `PUT` | `/v1/memory` | key | Replace this key's memories `{entries: [{id, text, created_at?, updated_at?}]}` (at most 200, text 1-1024 bytes), sealed at rest | `CHAT_MEMORY` |
| `DELETE` | `/v1/memory` | key | Delete all of this key's memories | `CHAT_MEMORY` |
| `GET` | `/v1/media/kinds` | key | Media kinds offered now, their limits, which trust levels have a node, daily use and the safeguards (ADR-062) | `MEDIA`; [media-jobs.md](../features/media-jobs.md) |
| `GET` | `/v1/media/jobs` | key | This key's media jobs, newest first (at most 100) | `MEDIA` |
| `POST` | `/v1/media/jobs` | key | Start a media job. Tool job: `{kind: "flow", flow, inputs?: {name: file_id}, trust?}` ([media jobs](../features/media-jobs.md)). Others: `{kind: image|speech|music|video, prompt, width?, height?, steps?, frames?, fps?, seed?, speed?, duration_s?, trust?, consent_id?}`; `202` job view, `422 content_blocked` with the rule name | `MEDIA` |
| `GET` | `/v1/media/jobs/{id}` | the job's key | Job state; when done `artifact_id`, `download_url`, `format`, `bytes` and the checked provenance `mark` | `MEDIA` |
| `POST` | `/v1/media/jobs/{id}/cancel` | the job's key | Cancel the job (the node's run stops too) | `MEDIA` |

## Node registration over HTTP (older gateway contract)

Nodes that speak the older contract register over plain HTTP calls on the main port. The five P2P nodes in this
repository use the node port instead ([node-port.md](node-port.md)).

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/nodes/register` | enroll token | Register a node `{name, kind, vram_gb, ram_gb, cpu_cores, endpoint, models}`; answers `{node_id, node_token, cluster}`, plus `state: "awaiting_approval"` and `approval_id` while `NODE_REQUIRE_APPROVAL` holds the server back ([node-approval.md](../features/node-approval.md)); 409 `name_in_use` when another address would replace a working node. `endpoint` is scheme, host and port only (400 otherwise), and the gateway calls it only at an allowed address | SPEC.md section 3; [node-endpoint-guard.md](../features/node-endpoint-guard.md) |
| `POST` | `/v1/nodes/heartbeat` | node token | Keep the registration alive, update the model list; answers `state` and `approval_id` while the server waits for approval | |
| `DELETE` | `/v1/nodes/{id}` | the node's token or admin | Deregister a node | |

## Files, uploads, artifacts and exports

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/files` | key | Upload a small file in one request (OpenAI-style file object), scanned and hashed. 413 over the size limit, 429 or 503 with `Retry-After` when too many arrive at once | `ATTACHMENT_DIR`; [upload-sessions.md, section 9](../features/upload-sessions.md#9-files-in-one-request) |
| `GET` | `/v1/files` | key | The key's own files | |
| `GET` | `/v1/files/{id}` | the file's key | One file's metadata and state | |
| `GET` · `HEAD` | `/v1/files/{id}/content` | the file's key | Download the content (Range, ETag, attachment headers) | |
| `DELETE` | `/v1/files/{id}` | the file's key | Delete a file | |
| `POST` | `/v1/uploads` | key | Start a resumable upload session `{filename, bytes, sha256, purpose?}` | `UPLOAD_DIR`; [upload-sessions.md](../features/upload-sessions.md) |
| `GET` | `/v1/uploads/{id}` | the session's key | Received parts and expiry | |
| `PUT` | `/v1/uploads/{id}/parts/{n}` | the session's key | Upload part `n` (raw body, `X-Content-SHA256`) | |
| `POST` | `/v1/uploads/{id}/complete` | the session's key | Verify size, SHA-256 and type; create the file record | |
| `DELETE` | `/v1/uploads/{id}` | the session's key | Abort and reclaim staged data | |
| `PUT` | `/v1/settings-shares/{id}` | none (`open`) or key (`keys`) | Store a NEXUS settings-share envelope (ciphertext, <= 256 KiB) with expiry, use limit and revoke hash | `SETTINGS_SHARES` (off by default); [settings-shares-relay.md](../features/settings-shares-relay.md) |
| `GET` | `/v1/settings-shares/{id}` | none (`open`) or key (`keys`) | Fetch the envelope (counts one use) | |
| `DELETE` | `/v1/settings-shares/{id}` | revoke token (+ key in `keys`) | Revoke a share (`X-Share-Revoke-Token`) | |
| `POST` | `/v1/admin/coord/resources` | admin | Create a shared resource `{name, capacity?, lease_s?, order?}`; `GET` lists, `DELETE .../{id}` removes | `COORD_QUEUES` (off by default); [coordinator-queues.md](../features/coordinator-queues.md) |
| `POST` | `/v1/coord/resources/{id}/join` | user | Join the queue `{units?, note?, class?}` (class human\|agent\|automation, SHP-N5) -> ticket (`GET /v1/coord/resources` lists counts) | |
| `GET` | `/v1/coord/tickets/{id}/wait` | owner | Long poll (`timeout_s` 0..50) until the ticket is granted or ends; `GET`, `POST .../renew`, `DELETE` (release) | |
| `PATCH` | `/v1/admin/coord/resources/{id}` | admin | Change `{human_keys?, takeover?}` of a resource (SHP-N5 person-first leases) | |
| `POST` | `/v1/coord/resources/{id}/disconnect` | admin or listed human | Emergency disconnect: end every holder, pause; `POST .../resume` grants again (SHP-N5) | |
| `GET` | `/v1/coord/resources/{id}/watch` | user | Read-only long poll (`since` version, `timeout_s` 0..50): resource counts and classes, no ids (SHP-N5) | |
| `GET` | `/v1/coord/hub/resources` | user | Member gateway: the hub's shared resources; `POST .../resources/{id}/join`, `/v1/coord/hub/tickets/{id}[/wait\|/renew]` as above (wait 0..25 s) | `COORD_QUEUES_FEDERATION` on hub and member (CWF-17) |
| `GET` | `/v1/fleet/log` | user (own log only) | SHP-N1: the caller's copy of its signed fleet membership log: `{fleet_id, head, ops[], state}`, ops parents first. `?removes=1` (the only query; anything else is 400): `ops[]` holds only the remove ops and their ancestors, which a device fetches and applies first | `FLEET_LOG` on\|bound (off by default); [fleet-membership-log.md](../features/fleet-membership-log.md); client: [`p2pnode --fleet-op`](../commands/p2pnode-fleet.md). API port only, not the node port |
| `POST` | `/v1/fleet/log` | user (own log only) | Offer `{ops:[...]}` (1..256 Ed25519-signed add/remove/label ops, any order) -> per-op `accepted`\|`duplicate`\|`rejected` + reason, new state; `bound`: genesis device must be a node bound to the caller's contributor account | |
| `DELETE` | `/v1/fleet/log` | user (own log only) | Drop this key's copy (devices keep the log; a new genesis may follow) | |
| `GET` | `/v1/fleet/devices` | user (own log only) | Live members `?label=work\|personal\|home\|lab\|server\|mobile\|shared` (optional filter), removed device keys, `locked` | |
| `POST` | `/v1/fleet/dispatch` | user (own fleet only) + signed ask | SHP-N6: read-only "where should this run?". Body `{ask:{v,what:"dispatch",fleet,signer,model?,label?,min_vram_gb?,issued_at,nonce,sig}}` signed by a live member device (Ed25519, 2-minute window, nonce once) -> `{ranked[], unavailable[], not_known[], read_only:true}` over the caller's fleet machines only; `403` for anyone who is not a live member of this key's fleet, `409 ask_replayed` | [fleet-dispatch.md](../features/fleet-dispatch.md); starts nothing |
| `POST` | `/v1/bench/jobs` | user | NBS-15: queue a benchmark job `{model_cid, suite, tier?, shards?, items?, needs, request_id?}` (NBS-16: Standard/Full without `shards` are split by `items`) -> job + signed receipt (201 new, 200 same request again); `GET /v1/bench/jobs` lists your jobs; prefix `/v1/bench` | `GATEWAY_BENCH=on` ([benchmark queue](../features/benchmark-queue.md)) |
| `GET` | `/v1/bench/jobs/{id}` | owner or admin | State, position, ETA, receipt; `network_job` (content id) when the job is known in the benchmark peer network; `DELETE` cancels | `GATEWAY_BENCH=on` |
| `GET` | `/v1/bench/jobs/{id}/shards/{n}/result` | owner or admin | NBS-17: the shard's uploaded result record (bytes match the logged SHA-256) | `GATEWAY_BENCH_RESULTS_DIR` set |
| `POST` | `/v1/bench/claim` | user (not the submitter) | `{caps:{disk_mb, ram_mb, vram_mb, modalities}}` -> oldest fitting shard + lease token, or 204. For a job of the benchmark peer network the lease also has `network_job_b64` (its signed job record) and `upload_required: true` | `GATEWAY_BENCH=on` |
| `POST` | `/v1/bench/leases/{heartbeat\|release\|submit}` | lease holder | `{job, shard, lease_token}`; release may add `refused: true` (do not offer this job to me again); submit adds `result_sha256`, `result_bytes` and the record itself in `result_b64` (needed when the lease said `upload_required`). For a job with `network_job_b64`: heartbeat may add `claim_b64` (the provider's signed claim), submit `part_b64` (its signed part record: which shard this result is); the answer says with `part_kept` whether it was taken. A claim or part record that doesn't fit is left out and costs the provider nothing (prefix `/v1/bench/leases`) | `GATEWAY_BENCH=on` |
| `GET` | `/v1/bench/log` | full admin | NBS-19: the signed queue log for an off-site replica, `?from=N` (1-based line), `?limit=M` (1-1000, 8 MiB a page); `{public_key, domain, head, from, lines[]}`, lines byte-identical to the file; 409 `not_durable` without `GATEWAY_BENCH_QUEUE_FILE`; 410 `compacted` for lines before the current file | `GATEWAY_BENCH=on` |
| `POST` | `/v1/bench/compact` | full admin | NBS-15: compact the queue log into a signed checkpoint that continues the chain; old file kept as `<file>.to-<n>.archived`; `{first_line, head, bytes_before, bytes_after, archived, jobs}`; 409 `not_durable` / `compaction_failed` | `GATEWAY_BENCH=on`, `GATEWAY_BENCH_QUEUE_FILE` |
| `GET` | `/v1/bench/queue` | user | Counts by state, queued shards, mean shard time (no key ids) | `GATEWAY_BENCH=on` |
| `GET` | `/v1/bench/jobs?all=true` | full admin | The newest 100 jobs of all keys, also those of other gateways and peers; `paused: true` marks a job that rests ([shared queue](../features/benchmark-queue.md#one-queue-across-a-federation-nbs-27)) | `GATEWAY_BENCH=on` |
| `POST` | `/v1/bench/adverts` | user | NBS-16: signed capability advert `{advert, signature}`; `GET` shows your advert and key id | `GATEWAY_BENCH=on` |
| `POST` | `/v1/bench/auto` | full admin | NBS-16: automatic Quick jobs for a catalog item, ordered by `posted_at` | `GATEWAY_BENCH=on` |
| `GET` | `/v1/bench/providers/me` | user | NBS-18: your verified-shard credits, strikes and quarantine | `GATEWAY_BENCH=on` |
| `GET` | `/v1/bench/providers` | full admin | NBS-18: every provider key with credits or strikes | `GATEWAY_BENCH=on` |
| `POST` | `/v1/bench/providers/{key}/reinstate` | full admin | NBS-18: clear a key's strikes (lifts quarantine; signed log line) | `GATEWAY_BENCH=on` |
| `GET` | `/v1/bench/federated` | user or admin key | NBS-27: signed benchmark result records learned from trusted federation members, newest first (500 at most; `total` counts all). Filters `model` (CID) and `benchmark` (id). Each entry: `sha256`, `from`, `seen_at`, `model_cid`, `benchmark`, `value_micro`, `n_items`, `created_at`, `producer_key`, `hybrid`, `bytes` | `GATEWAY_BENCH_FEDERATION=accept\|both`, or `GATEWAY_BENCH_SWARM=import\|both` (records with `from: "swarm"`); 404 otherwise |
| `GET` | `/v1/bench/swarm` | user or admin key | NBS-35: state of the relay to the benchmark peer network: `mode`, `sent`, `learned`, `refused`, `jobs` (off, witness, accept), `witnessed`, `jobs_queued`, `jobs_waiting`, `jobs_paused`, `jobs_skipped`, `jobs_refused`, `offer_after_min` (0 = no offers), `offered`, `taken`, `yielded`, `via` (runtime or federation), `records`, `last_ok_at`, `last_error` (a fixed code) ([benchmark swarm relay](../features/benchmark-swarm-relay.md)). Outbound only, not a gateway route: the relay calls `/v1/nexus/swarm/bench/records` and `/v1/nexus/swarm/bench/record` of the nexus-runtime on the same machine | `GATEWAY_BENCH_SWARM` other than off (404 otherwise) |
| `POST` | `/v1/member/bench/sync` | federation member session | NBS-27: exchange signed records of the shared benchmark queue (member listener; trusted members only; 256 records, 1 MiB a call) | hub with `GATEWAY_BENCH_FEDERATION_HUB=queue` |
| `GET` | `/v1/bench/federated/{sha256}` | user or admin key | NBS-27: the exact signed record text (verify and score it with `nexus-bench`) | as above; 64 lowercase hex only |
| `POST` | `/v1/bench/hf` | user or admin | NBS-39 developer API: `{repo, revision?, file?, suite, tier?, fresh?}` for a public Hugging Face model; the gateway pins the revision to a commit on the fixed host huggingface.co, refuses gated, private, pickle-only and digest-less repos, and queues (or finds) a normal benchmark job keyed by the model CID of the pinned weight files. `file` names one GGUF file of a repo; results that exist already finish the job at once unless `fresh` is true -> `nexus-bench-api-v1` answer (201 new, 200 same request again). Schema: [nexus-bench-api-v1](../files/nexus-bench-api-v1.md) | `GATEWAY_BENCH_HF=on` (and `GATEWAY_BENCH=on`; 404 otherwise) |
| `GET` | `/v1/bench/hf/{job}` | owner or admin | NBS-39: `nexus-bench-api-v1` answer for a job made by `POST /v1/bench/hf`: status, queue `{position, eta_s}`, `results[]` per finished shard with score, verdict and record link, the combined `score`, and beside it `network[]` (records of other gateways and peers) and `imported[]` (published scores with citations); other keys get 404 | `GATEWAY_BENCH_HF=on` |
| `POST` | `/v1/bench/calibrations` | full admin | NBS-18: queue a calibration job `{model_cid, suite, needs, reference_b64}` compared against the reference record | `GATEWAY_BENCH_RESULTS_DIR` set |
| `GET` | `/v1/training` | key | LTS-6: the board's id, your account id, limits, and your open jobs, claims and held credits. The two ids belong in a provider's signed offer | `GATEWAY_TRAIN_BOARD=on` ([training board](../features/training-board.md)) |
| `POST` | `/v1/training/records` | key | One signed record as the body, byte for byte, 256 KiB at most: an offer, a LoRA job, claim, result, verdict or comparison of two results (from the one who posted both jobs), a data key or benchmark proof (with `?claim=CID`), or a record of the distillation ledger -> its summary (201 new, 200 same record again). 400 `bad_record` names the check that failed | `GATEWAY_TRAIN_BOARD=on` |
| `GET` | `/v1/training/records` | key | Summaries in order of arrival, filters `?kind=`, `?job=`, `?signer=`, `?after=CID`, `?limit=`. Jobs for named machines and what belongs to them are listed for the parties only | as above |
| `GET` | `/v1/training/records/{cid}` | key that may see it | The exact signed bytes; an offer's bytes for its own key only | as above |
| `DELETE` | `/v1/training/records/{cid}` | poster or admin | Takes back an offer, a ledger record, or a job or claim whose data was not sent; held credits return | as above |
| `PUT` | `/v1/training/files/{cid}` | the party that owes the file | Upload: `{cid}` is the claim for sealed data, the content id for an adapter or receipt. The body is checked against the signed records while it arrives | as above, `GATEWAY_TRAIN_BOARD_FILE_MB`, `GATEWAY_TRAIN_BOARD_QUOTA_MB` |
| `GET` | `/v1/training/files/{cid}` | requester and chosen provider only | Download. An adapter fetched by the requester starts the seven days for its verdict | as above |
| `GET` | `/v1/training/demand` | key | DST-10c: task classes with 50 checked results or more, their share and the pass rate per tier, rounded | as above; numbers come from `climb_best.go` (ADR-052) |
| `GET` | `/v1/artifacts` | key | The key's artifacts (run outputs, exports), `?job_id=` filter | [artifacts-and-exports.md](../features/artifacts-and-exports.md) |
| `GET` | `/v1/artifacts/{id}` | the artifact's key | Metadata | |
| `GET` · `HEAD` | `/v1/artifacts/{id}/download` | the artifact's key | Content (Range, ETag), same safe headers as files | |
| `DELETE` | `/v1/artifacts/{id}` | the artifact's key | Delete | |
| `POST` | `/v1/exports` | key | Build a ZIP artifact from the key's file ids `{file_ids, filename?}` | |

## Workspaces (session workspaces)

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/workspaces` | key | Create or resume a workspace for an owner and session | `WORKSPACE_DIR`; [file-attachments-and-agentic-workspaces.md](../features/file-attachments-and-agentic-workspaces.md) |
| `GET` | `/v1/workspaces` | key | The key's workspaces | |
| `GET` | `/v1/workspaces/{id}` | the workspace's key | One workspace | |
| `DELETE` | `/v1/workspaces/{id}` | the workspace's key | Delete it | |

## Projects

Projects hold a versioned workspace of files, members with roles (owner, editor, viewer), snapshots and chat sessions.
A project the key cannot see answers 404. Guide: [projects-and-workspaces.md](../features/projects-and-workspaces.md).

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/projects` | key | Create `{name, description?}`; the key becomes owner | `ATTACHMENT_DIR` |
| `GET` | `/v1/projects` | key | Projects the key can access | |
| `GET` | `/v1/projects/{id}` | viewer | The project | |
| `PATCH` | `/v1/projects/{id}` | owner | Rename, describe, change `members` | |
| `DELETE` | `/v1/projects/{id}` | owner | Delete the project, its snapshots and files | |
| `GET` | `/v1/projects/{id}/workspace` | viewer | Workspace summary: version, file count, bytes | |
| `GET` | `/v1/projects/{id}/workspace/versions[/{n}]` | viewer | Version history (counts, key id, source; paths in the detail), `?limit=` | [projects-and-workspaces.md](../features/projects-and-workspaces.md#workspace-version-history) |
| `GET` | `/v1/projects/{id}/workspace/files` | viewer | Manifest entries, `?prefix=` | |
| `GET` · `HEAD` | `/v1/projects/{id}/workspace/files/{path}` | viewer | Entry metadata; `?download=1` returns the content | |
| `POST` | `/v1/projects/{id}/workspace/commit` | editor | Commit changes `{base_version, changes[], confirm_flow_change?}`; each change adds a file id, copies a path or deletes. Flow, instruction and check files (`.p2p/checks.json`): owner only, with `confirm_flow_change: true` (403 `flow_change_needs_owner`, 409 `flow_change_needs_confirmation`) | |
| `POST` | `/v1/projects/{id}/workspace/sync` | editor | Copy the current version to an attached Go node; optional body `{"os": "windows"}` puts it on a confirmed Windows sandbox runner (only then); `{"draft_id"}` copies a draft instead of main | `WORKSPACE_SYNC`; [node-workspace-sync.md](../features/node-workspace-sync.md) |
| `GET` | `/v1/projects/{id}/workspace/sync` | viewer | State of the copy and its delta; `?os=windows` names the Windows copy | `WORKSPACE_SYNC` |
| `GET` | `/v1/projects/{id}/copies` | viewer | Every node copy of the project, one per kind (default, windows), with state, version and `behind_main` | `WORKSPACE_SYNC`; [node-workspace-sync.md](../features/node-workspace-sync.md#one-copy-per-kind-adr-035-u1b-2026-11-24) |
| `POST` | `/v1/projects/{id}/workspace/sync/delta` | editor | Bring the node copy's changes back as the next version, when nothing conflicts; optional `{"os": "windows"}`; a copy made from a draft commits into that draft (`draft_id` may name it); `confirm_flow_change: true` lets the owner bring changed flow and instruction files into main | `WORKSPACE_SYNC` |
| `GET` | `/v1/projects/{id}/workspace/tools` | viewer | The workspace tools of the node copy; `?names=os` lists OS-named tools for every ready copy | `WORKSPACE_TOOLS`; [node-workspace-tools.md](../features/node-workspace-tools.md) |
| `POST` | `/v1/projects/{id}/workspace/tools/{tool}` | viewer (read tools), editor (write and exec tools) | Run one tool on the node copy `{arguments?, timeout_ms?, os?}` (`os: "windows"` picks the Windows copy); `{tool}` may be OS-named (`linux.filesystem.read_file`, `windows.exec.run_command`), which picks the copy strictly (`copy_os_unavailable`, `os_prefix_required`); exec tools also need `EXEC` for the key | `WORKSPACE_TOOLS`; [sandbox-workspace-tools.md](../features/sandbox-workspace-tools.md) |
| `GET` | `/v1/projects/{id}/context` | viewer | Context pool state: index version, staleness, build progress | `CONTEXT_POOL`; [context-pool.md](../features/context-pool.md) |
| `DELETE` | `/v1/projects/{id}/context` | editor | Delete the pool's index | `CONTEXT_POOL` |
| `POST` | `/v1/projects/{id}/context/build` | editor | Build the index (202), optionally with model-built summaries | `CONTEXT_POOL` |
| `DELETE` | `/v1/projects/{id}/context/build` | editor | Cancel a running build | `CONTEXT_POOL` |
| `POST` | `/v1/projects/{id}/context/search` | viewer | Ranked chunks for `{query, max_results?, path_prefix?}`, marked untrusted | `CONTEXT_POOL` |
| `GET` | `/v1/projects/{id}/flow` | viewer | The effective flow of the main version and where each value came from; `?name=` reads `.p2p-ai/flows/<name>.*`, `?preset=` previews a preset; notes and `AGENTS.md` come back marked untrusted. Flow problems are 422 with `code`, `path`, `line`, `files` | [files/flow-file.md](../files/flow-file.md) |
| `POST` | `/v1/projects/{id}/flow/validate` | viewer | Check a candidate file `{text, path? \| format?, convert_to?}` against this project's policy; optional conversion to another form | |
| `GET` | `/v1/projects/{id}/flow/settings` | viewer | The owner's flow settings, the gateway ceiling and the effective result | |
| `GET` | `/v1/projects/{id}/licence` | viewer | The project's effective licence acceptance as model routing applies it: `{object:"project.licence", project_id, active, required_flags, required_licences, accepted_licences, uses, allow_unknown, redistribute, registry{id:{spdx, flags}}}`; `active:false` = no licence block (built-in rules still apply); 503 `licence_unresolved` when the flow cannot be read | |
| `PUT` | `/v1/projects/{id}/flow/settings` | owner | Replace the owner's flow settings (`copy_kinds`, `sync_methods`, `public`, `allow_registries`, `auto_writes`, `auto_exec`, `default_preset`, `persist_universal`, `windows_backends`, `linux_backends`) | |
| `GET` | `/v1/projects/{id}/approval-window` | member | This key's approval window in the project (open, mode, ends_at, approved_calls) and the gateway's lengths and modes | `APPROVAL_WINDOW`; [approval-window-run-trees.md](../features/approval-window-run-trees.md) |
| `POST` | `/v1/projects/{id}/approval-window` | owner or editor (owner only when `owner_only`) | Open or replace this key's window; it keeps to the project's check commands of this moment `{minutes: 15\|30\|60 (120\|240 with APPROVAL_WINDOW_LONG), mode?: writes_checks\|writes_only\|any_command}` | `APPROVAL_WINDOW` |
| `DELETE` | `/v1/projects/{id}/approval-window` | member | Close this key's window now | `APPROVAL_WINDOW` |
| `PUT` | `/v1/projects/{id}/approval-window/settings` | owner | `{owner_only: true\|false}`: only the owner may open windows in this project | `APPROVAL_WINDOW` |
| `POST` | `/v1/projects/{id}/drafts` | editor | Start a draft line from the current main version `{label?}`; at most 16 per project | [project-drafts.md](../features/project-drafts.md) |
| `GET` | `/v1/projects/{id}/drafts` | viewer | List drafts, newest first, with `main_version` and `main_moved` | |
| `GET` | `/v1/projects/{id}/drafts/{draft_id}` | viewer | One draft | |
| `DELETE` | `/v1/projects/{id}/drafts/{draft_id}` | editor | Delete a draft; main is unchanged | |
| `GET` | `/v1/projects/{id}/drafts/{draft_id}/files` | viewer | The draft's manifest entries, `?prefix=` | |
| `GET` · `HEAD` | `/v1/projects/{id}/drafts/{draft_id}/files/{path}` | viewer | Entry metadata; `?download=1` returns the content | |
| `POST` | `/v1/projects/{id}/drafts/{draft_id}/commit` | editor | Commit changes to the draft `{base_version, changes[]}` (draft version, same change shapes as workspace commit) | |
| `POST` | `/v1/projects/{id}/drafts/{draft_id}/promote` | editor; owner when flow files change | Make the draft the next main version `{base_version?, confirm_flow_change?}`; 409 `version_conflict` if main moved, 403 `flow_change_needs_owner`, 409 `flow_change_needs_confirmation` | |
| `POST` | `/v1/projects/{id}/snapshots` | editor | Take a snapshot `{label?}` | [workspace-snapshots.md](../features/workspace-snapshots.md) |
| `GET` | `/v1/projects/{id}/snapshots` | viewer | List snapshots | |
| `DELETE` | `/v1/projects/{id}/snapshots/{snapshot_id}` | editor | Delete a snapshot | |
| `POST` | `/v1/projects/{id}/restore` | editor | Restore `{snapshot_id, base_version, confirm_flow_change?}` as the next version; flow, instruction and check files as for a commit | |
| `GET` | `/v1/projects/{id}/checkpoints` | viewer | `git_commit` checkpoints, newest first; `?local=pending` lists only those waiting for the person's own app to commit | [git-commit-tool.md](../features/git-commit-tool.md) |
| `GET` | `/v1/projects/{id}/checkpoints/{checkpoint_id}/patch` | viewer | The checkpoint's change as a `text/plain` patch, for review before it is applied | |
| `POST` | `/v1/projects/{id}/checkpoints/{checkpoint_id}/local` | editor | The app's outcome `{state: committed\|rejected\|failed, commit?, note?}`; accepted once, only for a pending checkpoint | |
| `POST` | `/v1/projects/{id}/exports` | viewer | ZIP of the workspace or a snapshot `{snapshot_id?, filename?}` | [artifacts-and-exports.md](../features/artifacts-and-exports.md) |
| `POST` | `/v1/projects/{id}/sessions` | editor | Start a chat session `{title?}` | |
| `GET` | `/v1/projects/{id}/sessions` | viewer | List sessions | |
| `GET` | `/v1/sessions/{id}` | viewer of its project | One session and its project id | |
| `POST` | `/v1/sessions/{id}/messages` | editor of its project | Append a persisted message `{role, content, model?, job_id?}` to the session history (bounded: 200 messages, 32 KiB/message, 1 MiB/session) | |
| `GET` | `/v1/sessions/{id}/messages` | viewer of its project | List session history messages in sequence order (`?after=<seq>&limit=<1..200>`) | |
| `POST` | `/v1/projects/{id}/mcp` | viewer; `?access=write` needs editor; `?access=exec` needs editor, `MCP_EXEC` and the exec policy | Remote MCP endpoint (Streamable HTTP, JSON-RPC 2.0): `initialize`, `tools/list`, `tools/call` on the project's workspace tools. Requests with an `Origin` header are refused | `MCP_ENDPOINT`; [remote-mcp-endpoint.md](../features/remote-mcp-endpoint.md) |
| `DELETE` | `/v1/projects/{id}/mcp` | the session's key | End the MCP session named by `Mcp-Session-Id` | `MCP_ENDPOINT` |
| `GET` | `/v1/projects/{id}/mcp/approvals` | the exec session's key (`Mcp-Session-Id`) | Pending calls of an `?access=exec` session that wait for approval, with their arguments and `arguments_sha256` | `MCP_EXEC`; [remote-mcp-endpoint.md](../features/remote-mcp-endpoint.md#exec-sessions-sandbox-tools-with-approvals) |
| `POST` | `/v1/projects/{id}/mcp/approvals` | the exec session's key; editor and exec policy | `{approval_id, decision: approve\|reject, arguments_sha256}`; the model's next identical call then runs once | `MCP_EXEC` |
| `GET` | `/v1/projects/{id}/experimental` | any member | The project's Auto Improve and Autopilot toggles | `AUTO_IMPROVE` or `AUTOPILOT`; [autopilot-and-auto-improve.md](../features/autopilot-and-auto-improve.md) |
| `PUT` | `/v1/projects/{id}/experimental` | owner | Switch Auto Improve, experience sharing, resource scope and Autopilot for the project | |
| `GET` | `/v1/projects/{id}/proposals` | any member | Auto Improve results | |
| `POST` | `/v1/projects/{id}/proposals/{proposal_id}/accept` | editor | Accept a proposal | |
| `POST` | `/v1/projects/{id}/proposals/{proposal_id}/dismiss` | editor | Dismiss a proposal | |
| `POST` | `/v1/projects/{id}/proposals/{proposal_id}/snooze` | editor | Snooze a proposal | |

## Agent runs, toolkits and sandbox runs

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/agents/runs` | project viewer; editor for write tools | Start a durable agent run `{project_id, model, messages, tools?, bundle?, os?, max_steps?, connectors?, connector_trust?, connector_approvals?, max_connector_calls?, parent_run?, tool_shares?}`; answers 202; `tool_shares` adds the tools members share from their own computers (run tool kind `peer`, [tool-shares.md](../features/tool-shares.md)); `parent_run` links the run under another run of the same key and `spawn_agent` in `tools` offers helper runs when `GATEWAY_SPAWN_AGENT` is on ([approval-window-run-trees.md](../features/approval-window-run-trees.md)); `connectors` adds the tools of signed-in connectors ([chat-connectors.md](../features/chat-connectors.md)); `os` is `linux`, `windows` or `macos` (a Linux baseline, labelled `os_baseline` in the run view); 409 `copy_os_mismatch` when `os` is not the copy's system; 403 `model_below_tool_score` when `GATEWAY_TOOL_SCORE_MIN` is on and the model's scorecard result is below it while write or exec tools are asked for ([tool-score-gate.md](../features/tool-score-gate.md)); headers `X-P2P-Route` (also `climb-best`) and `X-P2P-Task-Class` with engine routing on ([runtime-routing.md](../features/runtime-routing.md) 2.3) | `AGENT_RUNS`; [agent-runs.md](../features/agent-runs.md) |
| `GET` | `/v1/agents/runs` | key | The key's runs, newest first, `?limit=`; `?parent=<run or mission id>` lists the runs under one parent | `AGENT_RUNS` |
| `GET` | `/v1/agents/runs/{id}` | the run's key or admin | State, counters, final answer; `reduced_tool_bytes` when `GATEWAY_TOOL_OUTPUT_REDUCERS` shortened tool output ([tool-output-reducers.md](../features/tool-output-reducers.md)) | |
| `GET` | `/v1/agents/runs/{id}/events` | the run's key or admin | Event log as SSE, replay with `Last-Event-ID` or `?after=` | |
| `POST` | `/v1/agents/runs/{id}/cancel` | the run's key or admin | Stop the run and the node job it waits on; `?tree=1` (the run's key only) also stops its child runs | |
| `POST` `GET` `DELETE` | `/v1/remote/pairings`, `/v1/remote/pairings/{id}[/confirm]`, `/v1/remote/devices[/{id}]` | key (user or admin) | Pair, confirm, list and revoke phones; `/remote` and `/remote/api/*` are the phone page (cookie, no key) | `REMOTE_CONTROL`; [remote-control.md](../features/remote-control.md) |
| `POST` | `/v1/agents/runs/{id}/places` | the run's key | Choose where the run's tools may run from the next call on: `{"tools_run_on": ["provider","mine","member","gateway","service"]}`, `[]` for no tool, `null` for every place ([tool-places.md](../features/tool-places.md)) | `AGENT_RUNS` |
| `GET` | `/v1/agents/runs/{id}/tools` | the run's key or admin | Tool policy and every call's outcome | |
| `GET` | `/v1/agents/runs/{id}/approvals` | the run's key | The write call waiting for a decision | |
| `POST` | `/v1/agents/runs/{id}/approvals` | the run's key | Approve or reject it `{approval_id, decision, arguments_sha256}` | |
| `GET` | `/v1/agents/runs/{id}/artifacts` | the run's key | Files the run kept | |
| `GET` | `/v1/agents/bundles` | key | Named tool bundles (dev-core, dev-services, dev-multi-os, review, desktop-commander) and why tools are skipped | [tool-bundles.md](../features/tool-bundles.md) |
| `GET` | `/v1/toolkits` | key | Toolkits whose tools a model may call here: names, versions, access classes, argument schemas | [mcp-toolkits.md](../files/mcp-toolkits.md) |
| `GET` | `/v1/toolkits/stats` | admin | Tool-call counters and timings since start | |
| `GET` | `/v1/connectors` | key | Connectors the operator allows, with this key's sign-in state (`not_connected`, `connected`, `expired`); never tokens (`GATEWAY_CONNECTORS`) | [chat-connectors.md](../features/chat-connectors.md) |
| `GET` | `/v1/connectors/{id}` | key | One connector with this key's sign-in state | [chat-connectors.md](../features/chat-connectors.md) |
| `POST` | `/v1/connectors/{id}/connect` | key | Start an OAuth 2.1 sign-in: `{authorize_url, expires_at}` to open in the browser (10 minutes) | [chat-connectors.md](../features/chat-connectors.md) |
| `DELETE` | `/v1/connectors/{id}` | key | Revoke at the service (best effort) and delete this key's sign-in | [chat-connectors.md](../features/chat-connectors.md) |
| `GET` | `/v1/connectors/oauth/callback` | none (single-use state) | Where the service sends the browser back; answers a static page | [chat-connectors.md](../features/chat-connectors.md) |
| `GET` | `/v1/connectors/{id}/tools` | key | The tools this key gets from the connector in agent runs: model name, service tool name, `connector_access`, cleaned description, schema (CN2) | [chat-connectors.md](../features/chat-connectors.md) |
| `GET` | `/v1/connectors/settings` | key | This key's `connector_trust` and `connector_approvals` defaults | [chat-connectors.md](../features/chat-connectors.md) |
| `PUT` | `/v1/connectors/settings` | key | Set them: `{connector_trust: trusted\|any\|own, connector_approvals: reads_once\|every_call}` | [chat-connectors.md](../features/chat-connectors.md) |
| `GET` | `/v1/channels` | key | Chat channels this gateway offers (`telegram`, `slack`, `discord`) and this key's own links `{id, channel, user, model, created}` (`GATEWAY_CHANNELS`, PRV-23m H3) | [chat-channels.md](../features/chat-channels.md) |
| `POST` | `/v1/channels/links` | key | Link a chat-app account: `{code, model}` with the one-time code the bot sent; wrong codes count towards the address lockout; at most 5 links per key | [chat-channels.md](../features/chat-channels.md) |
| `DELETE` | `/v1/channels/links/{id}` | owner | Remove one of this key's links | [chat-channels.md](../features/chat-channels.md) |
| `POST` | `/v1/channels/slack/events` | Slack signature | Slack Events API: HMAC-SHA256 `X-Slack-Signature`, 5-minute window; direct messages only | [chat-channels.md](../features/chat-channels.md) |
| `POST` | `/v1/channels/discord/interactions` | Discord signature | Discord interactions (`/ask`, `/link`, `/unlink`): Ed25519 `X-Signature-Ed25519`, 5-minute window; ephemeral replies | [chat-channels.md](../features/chat-channels.md) |
| `POST` | `/v1/schedules` | key | Create a scheduled prompt `{prompt, model, repeat, title?, instructions?, kind?: ask\|plan\|auto, project_id?, trust?: trusted\|own\|key\|any, temperature?, max_tokens?}`; answers the schedule with `next_run` (`GATEWAY_SCHEDULES`, ADR-059) | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `GET` | `/v1/schedules` | key | This key's schedules with their text (unsealed for the owner) and `results_waiting` | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `GET` | `/v1/schedules/{id}` | owner | One schedule; another key's id answers 404 | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `PATCH` | `/v1/schedules/{id}` | owner | Change text, model, repeat, trust, temperature, max_tokens, or `state: active\|paused` | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `DELETE` | `/v1/schedules/{id}` | owner | Delete the schedule and its inbox | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `POST` | `/v1/schedules/{id}/run` | owner | Run now in the background (at most every 10 minutes; counts toward the caps) | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `GET` | `/v1/schedules/{id}/results` | owner | The inbox, newest first: `?limit=` (1-50), `?after=<answer id>` | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `DELETE` | `/v1/schedules/{id}/results/{rid}` | owner | Remove one answer once the app saved it | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `GET` | `/v1/schedules/projects/{pid}/auto` | project member | Whether scheduled Auto runs are on for the project | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `PUT` | `/v1/schedules/projects/{pid}/auto` | project owner | `{on: true\|false}`: the owner's opt-in to scheduled Auto runs (needs `GATEWAY_SCHEDULE_AUTO`) | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `GET` | `/v1/admin/schedules/stats` | admin | Counts by state, kind and trust; answers waiting; storage mode; never text or key ids | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `POST` | `/v1/admin/schedules/pause-all` | admin | Kill switch `{paused: true\|false}` (default true) | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `POST` | `/v1/feedback` | key | Rate one of this key's own answers finished in the last 7 days `{job, rating: up\|down, reason?: wrong\|unhelpful\|unsafe\|slow\|formatting\|other, comment?}` (`GATEWAY_FEEDBACK`) | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `GET` | `/v1/admin/feedback/stats` | admin | Up, down and reasons per model and engine `?days=` (1-90), `?model=`; never comments, node names or key hashes | [chat-schedules-feedback.md](../features/chat-schedules-feedback.md) |
| `POST` | `/v1/runs` | key (`EXEC=all`) or admin (`EXEC=admin`) | Run steps in one attached peer's sandbox runner and wait: `{steps, files?, inputs?, collect?, wall_s?, requirements?}`; returns evidence and an artifact. A Windows runner takes only runs whose `requirements` name `"os": "windows"` | `EXEC`; [sandbox-runner.md](../features/sandbox-runner.md), [probe-jobs.md](../features/probe-jobs.md) |
| `POST` | `/v1/audits/plan` | key or admin, per `EXEC` | How to audit one of your projects (AUDIT-SEC-11): `{files \| project_id, depth?, authorization}` returns `plan` (kinds of project, checks with `where` = `lab` or `own-computer`, review questions), `own_computer` and, for a project of up to 256 files, `lab_request` (the ready body for `/v1/labs`). Starts nothing. 404 unless `GATEWAY_OFFLINE_LAB=on` | `OFFLINE_LAB`, `EXEC`; [any-project-audit.md](../features/any-project-audit.md) |
| `POST` | `/v1/labs` | key or admin, per `EXEC` | Offline security lab (ADR-063): a sandbox-only pentest of your OWN code in a no-network lab runner. Strict allow-list body `{engine?, inputs, wall_s?, authorization?, max_findings?, approve_tools?}` — `inputs` is a `file_id` upload **xor** `project_id`+`path`; any other field is refused (`lab_field_not_allowed`), so there is no URL/host/IP to aim it anywhere. `approve_tools` (added 2026-12-12) is a list of at most 16 lab catalogue tool ids the caller approves for this lab only (for example `["whatweb"]`, which then fingerprints the loopback replica of an uploaded `.har` recording); each id must be allowed by `GATEWAY_OFFLINE_LAB_APPROVABLE`, else 403 `lab_tool_not_approvable`; a malformed or repeated list is 400. 404 unless `GATEWAY_OFFLINE_LAB=on` and `EXEC` on. Tools listed in `GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL` (empty by default; e.g. `rea`) also need an approval here. Returns the SARIF/Markdown report, `approved_tools` when any were approved, `require_approval` when the operator set extra gates, and a signed attestation that must name exactly the approved tools and the operator's gates (else 422 `lab_attestation_invalid`); rejects a run where egress was possible (`lab_egress_detected`) | `OFFLINE_LAB`, `EXEC`; [offline-security-lab.md](../features/offline-security-lab.md) |
| `POST` | `/v1/nexus/sweep` | key (model allowed for the key) | Sweep job: answer `question` over a large `text` or `documents` [{id, text}] by asking nodes about BM25-ranked slices in parallel until an answer is grounded (verbatim evidence in its slice); `{model, question, text\|documents, mode?, slice_bytes?, parallel?, max_tokens?, max_slices?}` → `{status, answer?, evidence?, answer_slice?, records, usage, question_sha256, corpus_sha256, untrusted: true}` | `NEXUS_SWEEP`; [nexus-sweep-jobs.md](../features/nexus-sweep-jobs.md) |
| `POST` | `/v1/nexus/council` | key (every seat model allowed for the key) | Council: 2-9 seats answer one question through the chat path; equal answers are grouped, an optional ballot round lets seats vote, and a NEXUS quorum rule (`majority`, `supermajority`, `unanimous`, `weighted_consensus`, `arbiter_veto`) approves or rejects the winner; `{question, context?, model?, seats:[{model?, role?, weight?, veto?}], voting_rule?, pass_threshold?, ballot?, max_tokens?}` → `{status, answer?, support, groups, seats, distinct_nodes, distinct_models, usage, question_sha256, receipt_sha256, untrusted: true}` | `NEXUS_COUNCIL`; [nexus-councils.md](../features/nexus-councils.md) |
| `POST` | `/v1/nexus/swarm` | key (model allowed for the key) | NEXUS swarm run: picks a head and 1-4 stage nodes that are in the same NEXUS swarm for the model at the key's trust level, signs a single-use 10-minute grant naming exactly them, sends it to each, runs on the head through the NEXUS swarm, then revokes it; `{model (.gguf name), messages\|prompt, max_tokens? (1-256), stages? (1-4), local_layers?, temperature?}` → `{object: "nexus.swarm", model, text, untrusted: true, grant_id, members, plan:[{role, layers}], usage, seconds}`; 503 `no_capacity` / `swarm_grant_refused`, 502 `swarm_run_failed` | `NEXUS_SWARM`; [nexus-swarm-grants.md](../features/nexus-swarm-grants.md) |
| `POST` | `/v1/nexus/swarm/moe-plan` | key (model allowed for the key) | Deterministic MoE expert slice planner: validates `{request, adverts}` (bounded `64 KiB`, enforces `min_trust >=` required trust; a node's trust is the one this gateway gave it, an unknown node is public, and `trust` in an advert is ignored) and returns `{object: "nexus.swarm.moe_plan", plan}` with balanced expert assignments and SHA-256 `plan_id`; 422 `no_capacity` when coverage is incomplete | `GATEWAY_NEXUS_SWARM=on` (404 otherwise) |
| `POST` | `/v1/foreman/grants` | user or admin key | Give a tools node a scoped run grant `{model, max_calls, max_tokens, width, ttl_s, ...}` so it can run an agent loop and make its model calls through this gateway (201); the gateway picks an approved tools node at the key's trust level | `FOREMAN=on`; [foreman-run-grants.md](../features/foreman-run-grants.md) |
| `POST` | `/v1/tool-shares` | project editor | Share picked local tools into a project `{project_id, name, tools:[{server, tool, level?, description?, parameters?}], ttl_s?}`; 201 | `TOOL_SHARES=on`; [tool-shares.md](../features/tool-shares.md) |
| `GET` | `/v1/tool-shares` | key | Live shares the key owns or whose project it can access | `TOOL_SHARES=on` |
| `GET` | `/v1/tool-shares/{id}` | sharer or project member | One share; 404 for others | `TOOL_SHARES=on` |
| `DELETE` | `/v1/tool-shares/{id}` | sharer | Stop the share; waiting calls get `share_ended` | `TOOL_SHARES=on` |
| `GET` | `/v1/tool-shares/{id}/calls` | sharer | Long poll (`?wait_s=0..30`, default 25) for the next call; also the heartbeat (60 s idle ends the share) | `TOOL_SHARES=on` |
| `POST` | `/v1/tool-shares/{id}/calls/{call_id}` | sharer | Answer a call `{result, is_error?, denied?}` (result at most 48 KiB) | `TOOL_SHARES=on` |
| `GET` | `/v1/foreman/grants/{id}` | the grant's key or admin | The grant's use so far (calls, tokens, state, report); another key's grant answers 404 | `FOREMAN=on` |
| `DELETE` | `/v1/foreman/grants/{id}` | the grant's key or admin | Revoke the grant at once | `FOREMAN=on` |
| `POST` | `/v1/workflows/dispatch` | user or admin key | WFR-8: validate a workflow-v1 task/lease strictly, bind caller tenant identity, and dispatch a signed `run_workflow_task` command to an approved `workflow_v1` worker node (`202` dispatch record). The key's lowest trust level, model list and licence rule hold for the step; `X-P2P-Trust` can only ask for more. 404 `model_not_found` for a model outside the key's list; 400 for a model without a prompt or the reverse. A finished step counts in `/v1/usage` | `WORKFLOW_DISPATCH=on`; [nexus-agent-workflow-integration.md](../features/nexus-agent-workflow-integration.md) |
| `GET` | `/v1/workflows/dispatch/{id}` | owner key or admin | Dispatch state, error code, and verified SHA-256 `WorkflowArtifactReceipt`; another key answers 404 | `WORKFLOW_DISPATCH=on` |
| `POST` | `/v1/workflows/dispatch/{id}/cancel` | owner key or admin | Mark a pending/running workflow dispatch cancelled and queue `cancel_workflow_task` to the assigned node | `WORKFLOW_DISPATCH=on` |

## Workspaces on providers' machines (PSB-3, Go gateway only)

[features/peer-spaces.md](../features/peer-spaces.md). Off unless `GATEWAY_SPACES` is `admin` or `all`. Every route needs
an API key or account token that the switch allows, and every workspace belongs to the key that opened it: to all others it
does not exist (404). JSON unless noted.

| Method | Path | Auth | What it does | Switch |
|---|---|---|---|---|
| `GET` | `/v1/spaces/offers` | key | What providers offer this key now: `kinds`, `isolations`, `free`, `memory_mb`, `disk_mb`, `cpus`, `max_ttl_s`, `snapshots`, `preview`, `data` | `SPACES` |
| `POST` | `/v1/spaces` | key | Open one, answers 202 with state `starting`. Fields: `kind` (`container`, `compose`, `vm`), `image` or `snapshot`, `compose` and `main`, `title`, `provider`, `isolation` (`container`, `gvisor`, `vm`), `private`, `join`, `name`, `memory_mb`, `disk_mb`, `cpus`, `ttl_s`, `idle_s`, `env`, `data`. An unknown field is refused | |
| `GET` | `/v1/spaces` | key | The key's workspaces and saved copies; `?all=true` (admin) lists who, where and since when, without content | |
| `GET` | `/v1/spaces/{id}` | the workspace's key | State, limits, services, end time, asked from the provider | |
| `DELETE` | `/v1/spaces/{id}` | the workspace's key or admin | Close it and remove everything in it | |
| `POST` | `/v1/spaces/{id}/exec` | the workspace's key | Run `command` (a shell line) or `argv`; `cwd`, `env`, `timeout_s` (1-1800), `service`, `background` (a job name), `vm` `{kernel, params, memory_mb}`. Output is marked `untrusted` | |
| `POST` | `/v1/spaces/{id}/pause`, `/resume`, `/renew` | the workspace's key | Freeze, wake, move the end time `{ttl_s}` | |
| `POST` | `/v1/spaces/{id}/snapshot` | the workspace's key | Save a copy on its provider `{title}` | |
| `POST` | `/v1/spaces/{id}/preview` | the workspace's key | Address of a page it serves `{port, service}`; the address works once, for a minute | `SPACES_PREVIEW_*` |
| `GET`, `PUT`, `DELETE` | `/v1/spaces/{id}/file?path=` | the workspace's key | One file; `PUT` takes the bytes, `?executable=true` | |
| `GET`, `POST` | `/v1/spaces/{id}/files?path=` | the workspace's key | List a folder, make a folder | |
| `GET`, `PUT` | `/v1/spaces/{id}/archive?path=` | the workspace's key | A folder as `.tar.gz`; `PUT` takes `format=tar.gz`, `tar` or `zip` | |
| `GET` | `/v1/spaces/{id}/logs?service=` | the workspace's key | The end of a service's log | |
| `DELETE` | `/v1/spaces/snapshots/{id}` | the copy's key | Remove a saved copy | |

The table's `/v1/spaces/{id}/{action}` routes answer 404 `not_found`, 409 `space_starting` or `space_unavailable`, 410
`space_ended`, 429 `space_limit`, 503 `provider_offline` and 504 `timeout` in the usual error shape.

## A2A protocol 1.0 (Go gateway only, `GATEWAY_A2A`)

Agent2Agent 1.0 in front of agent runs: an A2A task is an agent run (same id). Every operation needs the `A2A-Version: 1.0` header (or `?A2A-Version=1.0`); a missing header means 0.3 and is refused with `VersionNotSupported` (-32009). Guide: [a2a-server.md](../features/a2a-server.md).

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/.well-known/agent-card.json` | none | The signed Agent Card (JWS EdDSA over the RFC 8785 form); `ETag`, `If-None-Match` answers 304 | `A2A`; [a2a-server.md](../features/a2a-server.md) |
| `GET` | `/a2a/jwks.json` | none | The card's public key as a JWK Set (the signature's `jku`) | `A2A` |
| `GET` | `/a2a/directory` | key | Hub only: the federation A2A agent directory `{version, issuer, issuedAt, expiresAt, agents:[{id, name, cardUrl, key, publishedAt}], signatures}`, signed like the card with this hub's card key, valid one hour; lists only members approved at trust `trusted` right now; 404 when off | `A2A`, `A2A_DIRECTORY`, federation hub; [a2a-server.md](../features/a2a-server.md#federation-agent-directory-a2a-4a) |
| `POST` | `/a2a/v1` | key | JSON-RPC 2.0: `SendMessage`, `SendStreamingMessage` (SSE), `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask` (SSE); `GetExtendedAgentCard` answers -32007; `Create/Get/List/DeleteTaskPushNotificationConfig` with `A2A_PUSH` (else -32003) | `A2A`, `AGENT_RUNS` |
| `POST` | `/a2a/rest/message:send` | key | HTTP+JSON `SendMessage`: a new task starts a run (`metadata.nexus.{projectId, model, bundle, tools}`); a message with `taskId` answers the pending write approval with a data part `{decision, approvalId, argumentsSha256}` | `A2A` |
| `POST` | `/a2a/rest/message:stream` | key | `SendStreamingMessage` as SSE: the task, then `statusUpdate` / `artifactUpdate` events until a terminal or input-required state | `A2A` |
| `GET` | `/a2a/rest/tasks` | key | `ListTasks`: the key's own tasks, `?contextId=`, `?status=`, `?pageSize=` (1-100), `?pageToken=`, `?historyLength=`, `?statusTimestampAfter=`, `?includeArtifacts=` | `A2A` |
| `GET` | `/a2a/rest/tasks/{id}` | the task's key or admin | `GetTask`; another key's task answers 404 `TASK_NOT_FOUND` | `A2A` |
| `POST` | `/a2a/rest/tasks/{id}:cancel` | the task's key or admin | `CancelTask`; 409 `TASK_NOT_CANCELABLE` once terminal | `A2A` |
| `GET` | `/a2a/rest/tasks/{id}:subscribe` | the task's key or admin | `SubscribeToTask` as SSE; 400 `UNSUPPORTED_OPERATION` once terminal | `A2A` |
| `POST` | `/a2a/rest/tasks/{id}/pushNotificationConfigs` | the task's key | Register a webhook `{url, token?, authentication?{scheme: Bearer, credentials}}`; answers the config without secrets; 400 `PUSH_NOTIFICATION_NOT_SUPPORTED` when push is off | `A2A`, `A2A_PUSH`; [a2a-server.md](../features/a2a-server.md#push-notifications-a2a-4b) |
| `GET` | `/a2a/rest/tasks/{id}/pushNotificationConfigs` | the task's key | `{configs:[{id, taskId, url, authentication?{scheme}}], nextPageToken}` | `A2A`, `A2A_PUSH` |
| `GET` | `/a2a/rest/tasks/{id}/pushNotificationConfigs/{configId}` | the task's key | One config, without token or credentials | `A2A`, `A2A_PUSH` |
| `DELETE` | `/a2a/rest/tasks/{id}/pushNotificationConfigs/{configId}` | the task's key | Remove a webhook; `{}` | `A2A`, `A2A_PUSH` |
| `GET` | `/a2a/rest/extendedAgentCard` | key | Not offered: 400 `EXTENDED_AGENT_CARD_NOT_CONFIGURED` | `A2A` |

## Experimental features (Auto Improve, Autopilot, experience, self-training)

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/v1/experimental` | key | What this gateway offers, global caps, the key's use today | [autopilot-and-auto-improve.md](../features/autopilot-and-auto-improve.md) |
| `POST` | `/v1/missions` | project editor or owner | Start a mission (Auto Improve or Autopilot) | `AUTO_IMPROVE` or `AUTOPILOT` |
| `GET` | `/v1/missions` | key | The key's missions (admin: all) | |
| `GET` | `/v1/missions/stats` | key | Counters for the dashboards | |
| `GET` | `/v1/missions/{id}` | the mission's key, project owner or admin | One mission | |
| `GET` | `/v1/missions/{id}/events` | same | Status log, `?after=N` | |
| `GET` | `/v1/missions/{id}/dossier` | same | Autopilot completion record (404 until its checks pass) | |
| `POST` | `/v1/missions/{id}/pause` | the delegate key, project owner or admin | Pause | |
| `POST` | `/v1/missions/{id}/resume` | same | Resume | |
| `POST` | `/v1/missions/{id}/stop` | same | Stop | |
| `GET` | `/v1/experimental/experience` | key | Shared experience records, `?kind=&task_type=&limit=&origin=` | `EXPERIENCE`; [experience-store.md](../files/experience-store.md) |
| `POST` | `/v1/experimental/experience` | admin | Add a `fact` record | `EXPERIENCE` |
| `DELETE` | `/v1/experimental/experience/{id}` | admin | Remove one record | |
| `DELETE` | `/v1/experimental/experience/origin/{member}` | admin | Remove every record one federation member shared | |
| `GET` | `/v1/experimental/self-training` | key | Self-training settings, counters and stored scores | `SELF_TRAINING`; [network-self-training.md](../features/network-self-training.md) |

## Discovery

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/v1/sign-in` | none | How to sign in here with an account: `{object, gateway_id, account_services, scopes}`; 404 when this gateway takes no accounts | `GATEWAY_ACCOUNTS_ACCEPT`; [gateway-universal-accounts.md](../features/gateway-universal-accounts.md) |
| `GET` | `/v1/probe` | none | Signed latency probe `?nonce=<32 hex>`: `{gateway_id, nonce, ts, sig}` so a node can measure latency itself | `DISCOVERY_ADVERTISE`; [discovery-advertise.md](../features/discovery-advertise.md) |
| `GET` | `/v1/admin/discovery` | admin | Advertising state: gateway id, public key, directories and last results | `DISCOVERY_ADVERTISE` |
| `PUT` | `/v1/admin/discovery/operator` | admin | NR-18: store the operator's refresh token (`{"refresh_token": "p2prt_..."}`, 4 KiB, strict) in the 0600 refresh file; answer `{stored, audience}`, never the token. 404 when off | `DISCOVERY_OPERATOR` |
| `DELETE` | `/v1/admin/discovery/operator` | admin | NR-18: remove the operator sign-in (adverts stop until the next sign-in); answer `{stored: false}` | `DISCOVERY_OPERATOR` |

### Master grants and owner opt-in (NR-13, Go gateway only)

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/v1/admin/master/grants` | admin | Master grant state: pinned grant keys, revoked ids, grants seen; `POST /v1/admin/master/grants/revoke {"id"}` ends one early (in memory) | `GATEWAY_MASTER_GRANTS=on`; [master-scope-grants.md](../features/master-scope-grants.md) |
| `POST` | `/v1/admin/master/optin` | full admin key (role `admin`, not a grant or scoped key) | RS-6: sign the owner's opt-in `{master_grant_key, scopes, days}` with the gateway's discovery key (`scopes` is `[]` (withdraw), `["observe"]` or `["observe","propose"]`; `days` 1 to 365; the key must be one of `GATEWAY_MASTER_GRANT_KEYS`). Answers `{optin, post_to}`; the owner posts the text to the master's `/v1/master/optins`. 409 without discovery keys or a public URL | `GATEWAY_MASTER_GRANTS=on`, `DISCOVERY_ADVERTISE`; [master-scope-grants.md](../features/master-scope-grants.md) section 2.1 |
| `POST` | `/v1/admin/master/released/verify` | full admin key | RS-6: check a master-released profile document (at most 32 KiB): signature by a pinned master key, this gateway's id, version, profile hash, and approver differs from applier. Answers `{valid: true, gateway, proposal, profile_hash, ...}` or 400; never applies it | `GATEWAY_MASTER_GRANTS=on`; [master-scope-grants.md](../features/master-scope-grants.md) section 2.2 |

## Reach rendezvous (hole-punch signaling)

HTTPS fallback beside the relays for gateways behind NAT (ADR-026 phase 3b). The same four routes are served on the
federation hub's member port when the hub runs with the setting on, so members and nodes need one public address.

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/reach/register` | the gateway key's signature in the body | A gateway behind NAT registers for this host name; answers a 256-bit poll token | `REACH_RENDEZVOUS=on` (needs TLS); [reach-rendezvous.md](../features/reach-rendezvous.md) section 2.1 |
| `GET` | `/v1/reach/inbox` | Bearer poll token | Long poll (up to 25 s) for dial offers to that gateway; 204 when none | `REACH_RENDEZVOUS=on` |
| `POST` | `/v1/reach/answer` | Bearer poll token | The gateway's signed punch answer to one of its own offers | `REACH_RENDEZVOUS=on` |
| `POST` | `/v1/reach/connect` | none (the answer is signed by the gateway key, the dialer checks it) | A dialer asks for a gateway's punch answer; waits up to 6 s; 30 per minute per address | `REACH_RENDEZVOUS=on` |

## Embodied skill and atlas commons (EMB-40..42, Go gateway only)

Off by default: every route answers 404 unless `GATEWAY_EMBODIED_COMMONS=on`. Every route needs a key. Packs are
verified (Ed25519 signature, Merkle root, segment hashes) before they are stored and again when served; the commons
never decides trust for a node. Limits, privacy rules and storage are in
[embodied-commons.md](../features/embodied-commons.md).

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/embodied/packs` | key | Publish a signed pack `{pack, app_version}` (201; 200 when already held); 8 MiB per pack, one publish per key per 5 s | `GATEWAY_EMBODIED_COMMONS=on` |
| `GET` | `/v1/embodied/packs` | key | Pack summaries, best score first, `?app=&publisher=&fp=&intent=&limit=`; `intent` (a word of the remote-hands menu) keeps the packs with a verified skill for it, best reported on first. A pack with intent tags lists them as `intents: [{app, intent, skills, ok_votes, fail_votes, score}]` | [embodied-commons.md](../features/embodied-commons.md) section 14 |
| `GET` | `/v1/embodied/packs/{id}` | key | One pack summary (`id` is `pk_` + 32 hex) | |
| `DELETE` | `/v1/embodied/packs/{id}` | the uploader or admin | Remove a pack | |
| `GET` | `/v1/embodied/packs/{id}/pack` | key | The verified pack, re-encoded from verified values, `?segments=skills` for a subset | |
| `POST` | `/v1/embodied/packs/{id}/replays` | key | Replay counts `{app_version, ok, fail}`; one vote per key and app version, the latest replaces the earlier one. With `app` and `intent` beside them the report is about that intent only and leaves the pack's vote alone; 400 `no_such_skill` when the pack has no verified skill for the pair | [embodied-commons.md](../features/embodied-commons.md) section 14 |
| `GET` | `/v1/embodied/warnings` | key | App-update early warnings, `?app=`; listed only once at least k distinct keys reported (`GATEWAY_EMBODIED_WARN_K`, default 5, minimum 3) | |
| `GET` | `/v1/embodied/consensus` | key | Consensus skills or recipes, `?kind=skills\|recipes&app=&name=`: grouped by app, app fingerprint and name over the newest pack of each distinct publisher; listed only with at least k publishers (`GATEWAY_EMBODIED_WARN_K`); `agreed` when at least k publishers have the same whole list; per-step `agree` of `of`, `agreed`, `disputed`; never publisher keys or uploader ids (ENW-3, EMB-45) | [embodied-commons.md](../features/embodied-commons.md) section 12 |
| `GET` | `/v1/embodied/hub` | key | ENW-21: community hub listings (`embodied-pack`, `nxdb-pack`) whose pack this commons holds, each with the commons summary (`pack`: score, votes, warnings); `?cid=<manifest cid>` for one listing. 404 unless `GATEWAY_HUB=on` | [embodied-commons.md](../features/embodied-commons.md) section 13 |
| `POST` | `/v1/embodied/gaps` | key | Gap report: `{kind: cannot_do, app, app_version, intent}` (ENW-8) or `{kind: a11y, app, app_version, controls, unlabeled[, unreachable]}` (ENW-7; leave `unreachable` out when it was not measured, ENW-30); counts and menu words only, no free text; one entry per key per row, 200 per key per day | [embodied-commons.md](../features/embodied-commons.md) section 10 |
| `GET` | `/v1/embodied/gaps` | key | Bounty board, `?kind=&app=`: rows with at least k distinct reporters, most reported first, with `reporters` and medians; never reporter ids | |
| `GET` | `/v1/embodied/gaps/board` | key | ENW-29 gap board, `?app=&intent=&status=open\|closed`: the `cannot_do` gaps with at least k distinct reporters. Open rows list up to 5 `candidates` (packs with a verified skill for the intent, their reports, and how many good ones are still needed); closed rows name the pack that was proven first (`closed_by`, `closed_at`). Closed means at least k distinct keys reported that intent of that pack as working on that app version, and they are the majority; counts only, never key ids | [embodied-commons.md](../features/embodied-commons.md) section 14 |
| `GET` | `/v1/embodied/federated` | key | Pack heads learned from other federation members, `?app=&publisher=` (64 hex); `from`, `from_trust` stamped by the hub and a `fetch` link when the origin gave an https source; the gateway never fetches it | `GATEWAY_EMBODIED_FEDERATION=accept\|both`; [embodied-commons.md](../features/embodied-commons.md) section 9 |

## Community sharing hub (CSH-14, Go gateway only)

Off by default: every route answers 404 unless `GATEWAY_HUB=on`. Every route needs a key; writes count against the
key's rate limit. Manifests and leases are verified (canonical text, Ed25519 or hybrid Ed25519 + ML-DSA-65) before
they are stored and again at start-up; readers still verify everything themselves. Limits, privacy and storage are in
[community-hub.md](../features/community-hub.md).

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/hub/listings` | key | List a signed `nexus-share-v1` manifest `{manifest: "<exact text>"}` (201; 200 when already listed; 409 `conflict` when the publisher listed another manifest for the name and version); one listing per key per 2 s; a `model` listing also queues the NBS-16 Quick benchmark when `GATEWAY_BENCH=on` (`bench` in the answer: `queued`, `modality`, and `reason` when jobs are missing); the jobs belong to this key | `GATEWAY_HUB=on` |
| `GET` | `/v1/hub/listings` | key | Listings newest first, `?q=&kind=&category=&publisher=&mature=true&limit=&offset=`; each with `availability` (`providers`, `covered_until`, `recruit`). `needs_keepers=true`: only items with `recruit` true, fewest keepers first; items hosted elsewhere or learned from another member are left out | |
| `GET` | `/v1/hub/listings/{cid}` | key | One listing plus `manifest` (the signed text, byte for byte) | |
| `DELETE` | `/v1/hub/listings/{cid}` | the uploader or admin | Remove a listing and its leases | |
| `GET` | `/v1/hub/listings/{cid}/leases` | key | Active signed lease texts and `availability` | |
| `PUT` | `/v1/hub/listings/{cid}/car` | admin | Mirror the listed package: body is its CAR v1; every block hashed, root must equal the signed `root_cid`, DAG complete, size capped by the signed size; pointer-only, revoked and not-hostable model/dataset licences refused (CSH-14) | `GATEWAY_HUB_MIRROR=on` |
| `GET` | `/v1/hub/listings/{cid}/car` | key | The mirrored package as a CAR v1 (`application/vnd.ipld.car;version=1;order=dfs;dups=n`, root first); 404 when not mirrored | `GATEWAY_HUB_MIRROR=on` |
| `DELETE` | `/v1/hub/listings/{cid}/car` | admin | Stop mirroring; blocks no other mirror uses are removed | `GATEWAY_HUB_MIRROR=on` |
| `POST` | `/v1/hub/votes` | key | Post a signed `nexus-share-vote-v1` vote `{vote}` for a listed item; one per voter key and target, newer replaces older, publisher and revoked keys refused, 120 per API key per hour (CSH-25); packs answer 409 `scored_by_replays` (CSH-37) | |
| `GET` | `/v1/hub/listings/{cid}/votes` | key | Vote tally per target (Wilson lower bound) and the newest 500 signed vote texts; `scored_by` is `votes`, or `replays` for packs, whose score is at `GET /v1/embodied/hub?cid=` | |
| `POST` | `/v1/hub/leases` | key | Post a signed `nexus-share-lease-v1` lease `{lease}` for a listed manifest with the same root; one per provider key, newer replaces older, 64 providers per listing | |
| `GET` | `/v1/hub/manifests` | key | Signed manifest texts in listing order for node sync, `?after=<listed_at ms>&limit=&mature=true`; answer has `next_after` | |

Outbound (the gateway is the client): with `GATEWAY_HUB_REVOCATIONS_URL` set the hub fetches the master's signed list

| Method | Path | Auth | Description | Needs |
|---|---|---|---|---|
| `GET` | `/v1/hub/revocations` | none (on the master) | CSH-18: fetched from `GATEWAY_HUB_REVOCATIONS_URL` every `GATEWAY_HUB_REVOCATIONS_POLL_SEC`; used only when it verifies with `GATEWAY_HUB_REVOCATIONS_KEY`; revoked items are removed and refused (403 `revoked`); not served by the gateway ([community-hub.md](../features/community-hub.md) section 12) | `GATEWAY_HUB=on` |

## Remote hands, bodies and trust (EMB-43, ENW-2, ENW-5, ENW-6, ENW-9, Go gateway only)

Off by default: every route answers 404 unless `GATEWAY_EMBODIED_HANDS=on`. Every route needs a key; writes count
against the key's rate limit. The gateway is only a relay: a provider (a body owner's node) advertises a menu, a
requester submits an Ed25519-signed scope, and the provider re-verifies and admits the scope with its own owner policy
before it runs anything. Tasks name a commons skill, never free text. State is kept in memory only, so a gateway
restart ends every task (fail safe). Ids: provider `hp_` + 16 hex, task `ht_` + 16 hex, node key 64 hex. Guides:
[embodied-hands.md](../features/embodied-hands.md), [embodied-trust.md](../features/embodied-trust.md),
[embodied-body.md](../features/embodied-body.md).

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/embodied/hands` | key (provider) | Advertise a body `{node_key, os, capabilities, apps, sandboxes, devices, witness?, ttl_s?, executor_score?}` (`executor_score` `{model, card, results, proof, node_sig}`: ENW-22, needs `GATEWAY_BENCH_HOSTS=on`, 400 `bad_executor_score` when it does not verify) (allow-listed words; `ttl_s` 60 to 28,800, default 2 h; 4 open providers per key); answers `hp_...` | `GATEWAY_EMBODIED_HANDS=on`; [embodied-hands.md](../features/embodied-hands.md) |
| `DELETE` | `/v1/embodied/hands/{hp}` | the provider's key | Stop advertising; queued and running tasks become `stopped` | |
| `GET` | `/v1/embodied/bodies` | key | Directory of live providers, `?capability=&app=&os=`: menus, node public keys, `person_present`, `executor` (model tag, model CID, benchmark ids) and reputation only | |
| `POST` | `/v1/embodied/hands/{hp}/tasks` | key (requester) | Submit `{scope: {scope, sig}, task?: {pack: pk_..., skill}, min_score?: {benchmark, min\|max, ...}}` (`min_score` as in `requirements.min_score`; 409 `score_not_met`, 400 `min_score_off`); the gateway checks the scope's signature, node key, offered capability, app and sandbox, replay and caps; answers `ht_...` (queued) | |
| `GET` | `/v1/embodied/hands/{hp}/tasks` | the provider's key | Long poll for the next task with its exact signed scope, `?wait_s=0..30`; also the provider's sign of life (a provider that shows none for 90 s is dropped and its open tasks end as `stopped` / `provider_gone`; 404 for a dropped provider, which the provider helper answers by registering again). Optional `&present=0\|1` (ENW-20): 1 = the provider's own person is using the machine, so new submits get 409 `person_present` until a poll says 0 | |
| `POST` | `/v1/embodied/hands/{hp}/tasks/{ht}` | the provider's key | Final report, once: `{status: done\|refused\|failed\|stopped, receipt_digest?, steps?, error?, rehearsal?}`. 409 `receipt_reused` when a done report names a receipt digest that already counts for another task; the task stays running (ENW-27) | [embodied-trust.md](../features/embodied-trust.md) |
| `GET` | `/v1/embodied/hands/tasks/{ht}` | the requester or the provider's owner | Task status, `last_beat_ms`, `receipt_digest`, `steps`; other keys get 404. The task is brought up to date first, so a task whose provider went silent shows `stopped` / `provider_gone` at once. Read by the provider's owner while that provider runs the task, it counts as the provider's sign of life (ENW-PC-5: a provider cannot poll while it works); a requester's read and a read of a finished task never count, and no read moves the registration's `ttl_s` | |
| `DELETE` | `/v1/embodied/hands/tasks/{ht}` | the requester | Cancel the task | |
| `POST` | `/v1/embodied/hands/tasks/{ht}/heartbeat` | the requester | Lease heartbeat (at most one a second; send one at least every third of the lease); the provider stops when the lease runs out. 409 `task_ended` once the task is over, also when its provider was dropped | |
| `POST` | `/v1/embodied/hands/tasks/{ht}/logged` | the requester or the provider's owner | `{sth, index, proof}`: proves the task's receipt digest is in a signed transparency log (pinned `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS`, RFC 9162 inclusion); 409 `receipt_reused` when the receipt counts for another task (it is taken at the report) | [embodied-trust.md](../features/embodied-trust.md) |
| `POST` | `/v1/embodied/hands/tasks/{ht}/dispute` | the requester | `{reason: not_done\|wrong_result\|damage\|other}`; once per done task, within 7 days | |
| `POST` | `/v1/embodied/hands/tasks/{ht}/witness` | the requester | Ask an independent witness provider `{witness: hp_..., criterion}`; one pending ask, at most 3 witnesses per task | |
| `GET` | `/v1/embodied/hands/{hp}/witness` | the witness provider's key | Pending checks for this witness | |
| `POST` | `/v1/embodied/hands/{hp}/witness/{ht}` | the witness provider's key | Signed verdict `{verdict: confirmed\|rejected, sig}`; the gateway verifies the Ed25519 signature with the witness node key | |
| `GET` | `/v1/embodied/reputation/{node_key}` | key | Counts and score (Wilson lower bound of good tasks) of one node key (64 hex) | |
| `POST` | `/v1/embodied/body/signals` | key | Send a body signal `{cert: {text, sig}, signal: {text, sig}}`. The body cert (signed by the body's owner, or by the sending machine itself with a device list, ENW-26) and the sender node's signed signal are both verified (freshness 60 s, nonce once, sender in the cert) before it is queued, for 10 minutes, for the other nodes of the cert. Answer `{queued_for}`: how many other nodes the cert names, not how many had room. 400 `bad_cert`, `bad_signal`; 409 `duplicate`; 429 above 60 a minute, or above 512 different receivers (counted per body) in 10 minutes, per key | [embodied-body.md](../features/embodied-body.md) |
| `POST` | `/v1/embodied/body/pull` | key + node key | Take the waiting signals of a machine that is no hands provider (ENW-26): `{node, owners, ts, sig}`, where `owners` are the 1 to 255 bodies it listens to and `sig` is made with the node key over the node, the owners, the time and a hash of the API key of this call. Answer `{object: "list", data: [{cert, signal}], more}`, at most 128 signals, each handed out once; the machine verifies each one again. For the next 10 minutes only these bodies get a place in the machine's queues. 401 `bad_proof` | [embodied-body.md](../features/embodied-body.md) |
| `POST` | `/v1/embodied/hands/{hp}/signals` | the provider's key + node key | The same for a registered provider and one body: `{ts, sig, owner}` (`sig` by the node key over the pull proof); the same answer with `more` | [embodied-body.md](../features/embodied-body.md) |

## Contributor accounts (PRC-B-31, Go gateway only)

Off by default: every route answers 404 unless `GATEWAY_CONTRIBUTOR_ACCOUNTS=on` or `require` (needs
`GATEWAY_ACCOUNTS_ACCEPT=on` and `GATEWAY_NODE_REQUIRE_APPROVAL=true`). The contributor routes take only an account
sign-in token that carries the MFA-only scope `contribute`; plain API keys, even admin keys, get 403. The node
attachment listener serves the same four contributor routes, so `p2pnode --contributor` works with the node's own
`gateway_url`. Guide: [contributor-accounts.md](../features/contributor-accounts.md) section 2.1.

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `POST` | `/v1/contributor/challenge` | account token with `contribute` | Single-use challenge (256 random bits, 10 minutes, bound to this account) plus `gateway_id` and the `p2pnode --contributor-proof` line to sign it; 429 when too many are open | `GATEWAY_CONTRIBUTOR_ACCOUNTS` |
| `POST` | `/v1/contributor/nodes` | account token with `contribute` | Bind a node `{challenge, peer_id, public_key_hex, signature_hex}`; the challenge is used up first, then the key must hash to `peer_id` and the Ed25519 signature must verify; 409 when bound elsewhere or at `GATEWAY_CONTRIBUTOR_MAX_NODES` | |
| `GET` | `/v1/contributor/nodes` | account token with `contribute` | Own nodes, credits and combined score | |
| `GET` | `/v1/contributor/score` | account token with `contribute` | Same answer as `GET /v1/contributor/nodes` | |
| `POST` | `/v1/contributor/publishers` | account token with `contribute` | CSH-17: bind a nexus-share publisher key `{challenge, publisher_key_hex, signature_hex}`; the signature is Ed25519 over `NEXUS-SHARE-PUBLISHER-BIND-v1` 0x00 gateway_id 0x00 challenge 0x00 publisher_key_hex (`p2pshare publisher-proof`); 409 when bound to another account or at the per-account cap | `GATEWAY_CONTRIBUTOR_ACCOUNTS` + `GATEWAY_HUB`; [community-hub.md](../features/community-hub.md) section 11 |
| `GET` | `/v1/contributor/publishers` | account token with `contribute` | The account's own bound publisher keys | |
| `DELETE` | `/v1/contributor/publishers/{key}` | account token with `contribute` | Unbind one of the account's own publisher keys (64 hex); 404 otherwise | |
| `DELETE` | `/v1/contributor/nodes/{peer_id}` | account token with `contribute` | Unbind an own node (40 hex); 409 while it is quarantined; 404 for a node that is not yours (same answer as not bound) | |

## Administration

All `/v1/admin/*` routes need the admin key and are refused before routing otherwise. `GATEWAY_ADMIN_ALLOW_CIDRS` can
also limit them to listed networks. Every change is written to the audit log.

| Method | Path | Auth | What it does | Needs / more |
|---|---|---|---|---|
| `GET` | `/v1/status` | admin | Build info, clusters, every node with state, devices, resident models, speed and failure rate | [gateway-scheduler.md](../features/gateway-scheduler.md) |
| `POST` | `/v1/admin/keys` | admin or `key_issuer` | Create a key `{name, role?, monthly_token_cap?, rps?, models?, min_trust?, licence?}`; `role` is `user` (default), `admin`, `monitor` (read-only federation hub routes, [federation-hub.md](../features/federation-hub.md) 2.6), `admin_observe` / `admin_propose` (Go gateway with `GATEWAY_ADMIN_SCOPES=on`: read-only admin views, plus dry runs for propose; [admin-scopes.md](../features/admin-scopes.md)) or `key_issuer` (Go gateway: may only create `user` keys, delete the ones it created and read `GET /v1/models`; its keys carry `issuer`); `licence` binds a narrow-only per-key licence policy ceiling (`{accepted?, required?, forbid_uses?, unknown?, on_unresolved?}`, ADR-056 P2); a `key_issuer` key may ask only for `user` (403 otherwise, 429 above 5 per second); the secret is shown once. A field that the route does not know is a 400 that names it (since 2026-12-26; it used to be ignored) | [per-user-gateway-keys.md](../features/per-user-gateway-keys.md) |
| `PATCH` | `/v1/admin/keys/{id}` | admin | **Go gateway only.** Change a user key's limits in place: `{monthly_token_cap?, min_trust?, licence?}` (a whole number from 0 up or `null` for the default cap; `private`, `trusted`, `public` or `""` for the default level; validated narrow-only `licence` policy block or empty object to clear, ADR-056 P2). Any other field is refused with 400; admin and monitor keys and `admin-root` are refused; the id, secret and usage stay. Answers the key's public record (desktop app redesign R2) | [per-user-gateway-keys.md](../features/per-user-gateway-keys.md) |
| `GET` | `/v1/admin/keys` | admin | List keys (never the secrets) | |
| `GET` | `/v1/admin/recommend` | admin | Auto mode's ranked model pick for a machine, `?memory_gb=&decode_tps=&reference_params_b=&context_tokens=&max_slots=&use=` plus the licence policy; every number is bounds-checked (400 on a bad value) and the licence gate is the same as routing; reads no secrets, changes nothing | [model-catalog.md](../features/model-catalog.md) |
| `GET` | `/v1/admin/agents/runs?limit=N` | admin | **Go gateway only** (2026-11-17). Every key's agent runs, newest first (`limit` 1 to 1000, default 200): state, key id, model, step counts, approvals waiting, timestamps, plus `states` (counts) and `waiting_approval`. Never a run's result or a tool call's arguments. 404 when `AGENT_RUNS` is off; 400 for a bad `limit` (desktop app Agent runs page) | [agent-runs.md](../features/agent-runs.md) |
| `DELETE` | `/v1/admin/keys/{id}` | admin or `key_issuer` | Revoke a key; answers what data the key still holds. A `key_issuer` key may revoke only the `user` keys it created; any other id answers 404 | |
| `GET` | `/v1/admin/keys/{id}/data` | admin | What a key (also a deleted one, or `admin-root`) holds: uploads, files, artifacts, projects, memberships | [retention-and-data-deletion.md](../features/retention-and-data-deletion.md) |
| `DELETE` | `/v1/admin/keys/{id}/data` | admin | Delete all of it | |
| `GET` | `/v1/admin/accounts/feed` | admin | Revocation feed state of each pinned account home: `home`, `applied`, `last_sync`, `last_error`, plus `enabled` and `max_stale_sec`; never tokens or keys (PRC-B-39) | `GATEWAY_ACCOUNTS_ACCEPT=on`; [gateway-universal-accounts.md](../features/gateway-universal-accounts.md) |
| `GET` | `/v1/admin/contributors` | admin | Every contributor account key with its bound nodes and score | `GATEWAY_CONTRIBUTOR_ACCOUNTS`; [contributor-accounts.md](../features/contributor-accounts.md) |
| `DELETE` | `/v1/admin/contributors/nodes/{peer_id}` | admin | Unbind any node (40 hex), also a quarantined one; written to the log with the admin key id | `GATEWAY_CONTRIBUTOR_ACCOUNTS` |
| `GET` | `/v1/admin/contributors/publishers` | admin | Every bound publisher key with its account key id (CSH-17) | `GATEWAY_CONTRIBUTOR_ACCOUNTS` + `GATEWAY_HUB` |
| `DELETE` | `/v1/admin/contributors/publishers/{key}` | admin | Remove any publisher binding; logged with the admin key id | |
| `GET` | `/v1/admin/projects` | admin | Every project's metadata, `?owner=&orphaned=1&limit=&offset=` | |
| `POST` | `/v1/admin/projects/{id}/owner` | admin | Give a project to another user key `{owner_key_id}` | |
| `GET` | `/v1/admin/usage` | admin | Usage per key | |
| `GET` | `/v1/admin/usage/history` | admin | Hourly token and request buckets, top keys, and (Go gateway, 2026-11-17) `top_models`, `?hours=1..168` | [gateway-admin-gui.md](../features/gateway-admin-gui.md) |
| `GET` | `/v1/admin/usage/summary` | admin (or observe key) | Go gateway (B4, 2026-12-12): this month's prompt and completion tokens over every key, daily totals `?days=1..366` (default 365, oldest first, empty days included; 400 outside the range), `days_replica_only`, `cached_prompt_tokens: null` (not measured), and the tokens-saved ledger `saved` (NEXUS-reported and tool-output reducer savings, top ten keys, `replica_only: true`). Counts only, no prices | [usage-page.md](../features/usage-page.md) |
| `GET` | `/v1/admin/audit` | admin | Audit events, newest first: changes and denials with key id and IP, no bodies | |
| `GET` | `/v1/admin/jobs` | admin | Newest 100 jobs across replicas | |
| `GET` | `/v1/admin/nexus/receipts` | admin | Recent NEXUS answer receipts (job, model, tier, engine, time, receipt) and totals; never prompt or answer text or the owner key | `NEXUS_RECEIPTS_ADMIN`; [nexus-receipts-chat-memory.md](../features/nexus-receipts-chat-memory.md) |
| `GET` | `/v1/admin/config/schema` | admin | Every `GATEWAY_*` setting with type, default, range and help, presets, and lists of usual values (`choices`, `words`, `live`, `common`) | [gateway-presets.md](../features/gateway-presets.md) |
| `POST` | `/v1/admin/config/validate` | admin | Check a proposed `{env:{...}}` with the start-up rules; never echoes values. **Go gateway, 2026-11-17:** with `"overlay": true` the proposal is laid over the gateway's own running environment (secret files resolved as at start-up), so one change is judged against the real configuration; a proposed key wins even when empty (a removal); a base that cannot be read answers `valid: false` | |
| `POST` | `/v1/admin/scheduler/explain` | admin, `admin_observe` or `admin_propose` | Dry-run a placement `{model, context_tokens?, trust?}`: every candidate's score and every excluded node with the reason | [gateway-scheduler.md](../features/gateway-scheduler.md) |
| `GET` | `/v1/admin/reach/stats` | admin, `admin_observe` | Operator statistics of the volunteer relay this gateway offers in-process and of its HTTPS rendezvous: counts by `kind:outcome`, quota hits (rate, full, busy), bytes, the 50 busiest gateway ids; `null` for a service that is off; `registered`/`max_gateways` for the rendezvous. Counts only, never addresses | `REACH_RELAY_OFFER` or `REACH_RENDEZVOUS`; [nat-traversal-design.md](../features/nat-traversal-design.md) 4.9 |
| `GET` | `/v1/admin/fit` | admin, `admin_observe` | Fit cards per node and model: claimed rates, measured rates, samples, and whether a claim was discounted (predictions and measurements kept apart) | `FIT_ROUTING`; [fit-card-routing.md](../features/fit-card-routing.md) |
| `GET` | `/v1/admin/engine/shadow` | admin, `admin_observe` | Engine-routing shadow counters: how often `auto` would have changed the first node, per class and engine pool (counts only) | `ENGINE_ROUTING=shadow`; [engine-routing-shadow-and-replay.md](../features/engine-routing-shadow-and-replay.md) |
| `GET` | `/v1/admin/routing/setup` | admin | The live routing setup (combos, picker, decision model, NEXUS relay options) and its SHA-256 | `ROUTING_SETUP_FILE`; [gateway-routing-setup.md](../features/gateway-routing-setup.md) |
| `PUT` | `/v1/admin/routing/setup` | admin | Check, save (0600, atomic) and swap in a new routing setup | `ROUTING_SETUP_FILE` |
| `POST` | `/v1/admin/routing/setup/check` | admin | Check a routing setup without saving it | `ROUTING_SETUP_FILE` |
| `POST` | `/v1/admin/routing/dry-run` | admin | What `combo:auto` or a combo would do for `{model, messages, tools?, trust?}`: chosen combos, why, decision-model answer, eligible nodes per model (runs nothing) | `ROUTING_SETUP_FILE` |
| `POST` | `/v1/admin/routing/profiles/check` | admin, `admin_propose` | Dry run of a routing-studio preset: is it valid here, and which `GATEWAY_*` lines differ (changes nothing) | `ROUTING_PROFILES=on`; [routing-presets-endpoint.md](../features/routing-presets-endpoint.md) |
| `GET` | `/v1/admin/routing/profiles` | admin, `admin_observe` | Stored presets: name, target, sha256, saved time | `ROUTING_PROFILES=on` |
| `GET` | `/v1/admin/routing/profiles/{name}` | admin, `admin_observe` | One stored preset with a fresh check against this gateway | `ROUTING_PROFILES=on` |
| `POST` | `/v1/admin/routing/profiles/{name}` | admin | Validate, then store the preset under `name` (a record only; settings change only on restart) | `ROUTING_PROFILES=on` |
| `DELETE` | `/v1/admin/routing/profiles/{name}` | admin | Remove a stored preset | `ROUTING_PROFILES=on` |
| `GET` | `/v1/admin/fabric/boards` | admin, `admin_observe` | CRDT task boards: name, shared, task count, last change, last federation sync | `FABRIC_BOARDS=local\|shared`; [sync-fabric.md](../features/sync-fabric.md) |
| `GET` | `/v1/admin/fabric/boards/{name}` | admin, `admin_observe` | One board's live tasks and fields (task text is untrusted data) | `FABRIC_BOARDS` |
| `POST` | `/v1/admin/fabric/boards/{name}` | admin | `{op: add\|set\|claim\|remove\|share\|unshare\|delete, task, field, value, who}` | `FABRIC_BOARDS` |
| `GET` | `/v1/admin/master/grants` | admin | Master scope grants this gateway has seen (id, scope, expiry, uses, last use) and the revoked ids | `MASTER_GRANTS=on`; [master-scope-grants.md](../features/master-scope-grants.md) |
| `POST` | `/v1/admin/master/grants/revoke` | full admin only | Revoke one grant `{"id": "g-..."}` in memory (add it to `GATEWAY_MASTER_GRANTS_REVOKED` to keep it after a restart) | `MASTER_GRANTS=on` |
| `POST` | `/v1/admin/rebalance` | admin | Move nodes between clusters now | [cluster-architecture.md](../features/cluster-architecture.md) |
| `POST` | `/v1/admin/nodes/state` | admin | Set a node to `draining`, `quarantined` or `ready`: `{node \| peer_id, state}` (`peer_id` = an attached node's 40-hex id; `GET /v1/admin/nodes/attached` shows `admin_state`) | [node-lifecycle.md](../features/node-lifecycle.md) |
| `POST` | `/v1/admin/nodes/{peer}/trust` | admin | Set one node's trust level | [gateway-trust-levels.md](../features/gateway-trust-levels.md) |
| `GET` | `/v1/admin/orchestrator/slots` | admin | Dev-Orchestrator slot board: caps, places used, open slots, slot nodes, recent refusals, blocked keys (`blocked` list) (404 on a plain gateway) | `ROLE=dev-orchestrator`; [dev-orchestrator.md](../features/dev-orchestrator.md) |
| `POST` | `/v1/admin/orchestrator/slots/unblock` | admin (full key only) | `{"peer_id": "<40 hex>"}`: lift a blocked node key; 404 when not blocked | `ROLE=dev-orchestrator`; [dev-orchestrator.md](../features/dev-orchestrator.md) section 2.8 |
| `POST` | `/v1/admin/orchestrator/slots/release` | admin (full key only) | `{"peer_id": "<40 hex>"}`: free a slot node's place, end its session, hold it back 10 minutes; 404 when not on the board | `ROLE=dev-orchestrator`; [dev-orchestrator.md](../features/dev-orchestrator.md) section 2.8 |
| `GET` | `/v1/admin/nodes/attached` | admin | Nodes on the node port and, with approval on, servers registered over HTTP (`transport: "http"`, `node_id`, `endpoint`): peer or approval id, name, claimed hardware (with units when the node sends `quantities`), approval | `NODE_LISTEN`; [node-approval.md](../features/node-approval.md), [node-quantities.md](../features/node-quantities.md) |
| `POST` | `/v1/admin/nodes/approve` | admin | Approve a node with hardware limits `{peer_id, max_vram_gb?, max_ram_gb?, max_cpu_cores?}` (`peer_id` = the `approval_id` of an HTTP server); the answer's `effective_trust` is the level the node really gets | `NODE_REQUIRE_APPROVAL` |
| `DELETE` | `/v1/admin/nodes/approved/{peer_id}` | admin | Revoke an approval; the node leaves routing at once | |
| `GET` | `/v1/admin/models/catalog` | admin | The operator's model allow-list and provisioning in progress | `MODEL_CATALOG_FILE`; [model-catalog.md](../features/model-catalog.md) |
| `POST` | `/v1/admin/plans` | admin | Sign a sharded-inference plan (stages over layers) for stage workers | `PLAN_KEY_FILE`; [gateway-plan-signing.md](../features/gateway-plan-signing.md) |
| `POST` | `/v1/admin/plans/auto` | admin | Build and sign a plan from the `.nxm` slices attached nodes advertise `{model_sha256, name?, ttl_s?, max_stages?}`; 409 `no_slices`, `slices_gap`, `slices_conflict`, `single_node` | `NXM_PLANS=on` + `PLAN_KEY_FILE`; [nxm-auto-plans.md](../features/nxm-auto-plans.md) |
| `POST` | `/v1/admin/head-driver/plans` | admin | Approve a signed two-stage plan for the gateway-supervised head `{plan_b64, trust?}` (`public` default, `trusted` or `private`; any other field is refused); the plan is decoded canonically and its signature, gateway id and stages are checked; answers `{approved, plan_id, model, expires_at_s}` | `GATEWAY_HEAD_DRIVER=on` + `PLAN_KEY_FILE`; [gateway-head-driver.md](../features/gateway-head-driver.md) |
| `GET` | `/v1/admin/plans/key` | admin | The plan-signing public key and trust line for stage-worker trust files | `PLAN_KEY_FILE` |
| `GET` | `/v1/admin/federation` | admin | This gateway's federation member state and counters | `FEDERATION`; [federation-member.md](../features/federation-member.md) |
| `POST` | `/v1/admin/federation/leave` | admin | Leave the federation now and stay out after restarts | `FEDERATION` |
| `GET` | `/v1/admin/federation/hub` | admin, monitor | Hub status: members pending, approved, revoked; tokens | `FEDERATION_HUB`; [federation-hub.md](../features/federation-hub.md) |
| `GET` | `/v1/admin/federation/members` | admin, monitor | Members with status, trust, link state, last capacity, cluster, kind, gateways, depth and reliability | `FEDERATION_HUB` |
| `POST` | `/v1/admin/federation/members/approve` | admin | Approve a member `{member_id, trust?, label?}` | `FEDERATION_HUB` |
| `DELETE` | `/v1/admin/federation/members/{member_id}` | admin | Revoke a member and its token | `FEDERATION_HUB` |
| `POST` | `/v1/admin/federation/tokens` | admin | Create a member enrollment token (shown once) | `FEDERATION_HUB` |
| `GET` | `/v1/admin/federation/tokens` | admin | List tokens (never the secrets) | `FEDERATION_HUB` |
| `DELETE` | `/v1/admin/federation/tokens/{token_id}` | admin | Revoke a token | `FEDERATION_HUB` |
| `GET` | `/v1/admin/federation/clusters` | admin, monitor | Clusters with their member ids and which one takes open-joined members | `FEDERATION_HUB`; [federation-hub.md](../features/federation-hub.md) section 2.6 |
| `POST` | `/v1/admin/federation/clusters` | admin | Create a cluster `{name, label?}` (201) | `FEDERATION_HUB` |
| `PATCH` | `/v1/admin/federation/clusters/{name}` | admin | Change a cluster's label `{label}` | `FEDERATION_HUB` |
| `DELETE` | `/v1/admin/federation/clusters/{name}` | admin | Delete an empty cluster (409 while it has members) | `FEDERATION_HUB` |
| `POST` | `/v1/admin/federation/members/cluster` | admin | Move a member `{member_id, cluster}`; `""` takes it out | `FEDERATION_HUB` |
| `GET` | `/v1/admin/federation/placement` | admin, monitor | Project placement view: pool power, share per project and per-member counts (never pseudonyms) | `FEDERATION_HUB`; [federation-hub.md](../features/federation-hub.md) section 2.7 |
| `POST` | `/v1/admin/experimental/disable` | admin | Kill switch: stop all missions | |
| `POST` | `/v1/admin/experimental/enable` | admin | Turn missions back on | |
| `POST` | `/v1/admin/self-training/pause` | admin | Stop sending idle-time evaluations (kept after restart) | `SELF_TRAINING` |
| `POST` | `/v1/admin/self-training/resume` | admin | Send them again | `SELF_TRAINING` |
| `GET, POST` | `/v1/admin/uacl/policy` | admin | Read or update operator UACL Master Gateway granular + fine-grained opt-in consent policy. Only the names in `enforced_scopes` of the answer have an effect today; the other fields are stored and shown | `fullstack_uacl_and_mesh_api.go` |
| `GET, POST` | `/v1/admin/mesh/discovery` | admin | Read or update 5-tier failsafe + 8-transport polyglot zero-port-forward mesh discovery & peer ranking. `informational: true`: the list is fixed and the stored choice steers nothing yet. Also `first_discovery_tier`, `transport_ladder` (the operator's opt-in per transport; nothing is probed, so no health value) and the live counts of attached nodes | `fullstack_uacl_and_mesh_api.go` |
| `GET` | `/v1/p2p/diagnostics/public` | public (opt-in) | Zero-central-server decentralized opt-in diagnostics, benchmarks, and redacted debug feed (404 when not opted in) | `fullstack_uacl_and_mesh_api.go` |
| `GET` | `/v1/p2p/ledger/dual` | user | Read dual-ledger state: supported 12+ crypto chains, 12 public exchanges and the receipt count; the receipt list itself only for admin keys (2026-12-19) | `dual_ledger.go` |
| `POST` | `/v1/p2p/payment/match` | user | Match consumer & provider payment preferences (free-without-wallet, internal credits, auto-pay session batch, chains, exchanges) | `dual_ledger.go` |
| `GET` | `/v1/p2p/receipts` | admin | Look up recorded co-signed receipts: `?receipt_id=` (one, 404 when not held), `?chain=` (400 for an unsupported chain) or all, at most the newest 2,000. Other keys get 403, because a receipt names both parties' keys and amounts (2026-12-26) | `dual_ledger.go` |
| `POST` | `/v1/p2p/receipts` | user | Record a co-signed P2P usage & optional multi-chain/exchange crypto settlement receipt. Both Ed25519 signatures must verify over the canonical string (`NEXUS-DUAL-RECEIPT-v1\0` + receipt_id, mode, provider key, consumer key, prompt tokens, completion tokens, credits delta, crypto micro-USD, chain, exchange, tx hash, one per line); 400 on a bad receipt, 409 on a repeated receipt_id | `dual_ledger.go` |
| `POST` | `/v1/p2p/pay/quotes` | user | NSR-31, off unless `GATEWAY_PAY_QUOTES=on` (404 `pay_quotes_off`): price one paid job `{model, max_prompt_tokens, max_completion_tokens}` (1-2,000,000 each). Answers an x402 v2 `PaymentRequired` object (`accepts` per configured chain, CAIP-2 network, atomic amount of a USD-pegged asset, pay-to address) with the Ed25519-signed quote in extension `nexus-quote` (`NEXUS-PAY-QUOTE-v1`, key-bound, 30-600 s expiry, one-time use), or `{free:true}` when the price is 0; 503 `pay_quotes_busy` past 10,000 open quotes | `pay_quotes.go` |
| `GET` | `/v1/p2p/pay/quote-key` | user | NSR-31: the quote public key (hex), canonical prefix and TTL, so clients can pin the key that signs quotes | `pay_quotes.go` |
| `GET` | `/v1/p2p/pay/payouts` | user | NSR-33b, off unless `GATEWAY_PAY_FACILITATOR_URL` is set (404 `pay_off`): what is owed per payout key from co-signed served records (`{payout_key, micro_usd, jobs, co_signed_jobs}`); a contributor key sees only its own, admin keys see every key's (incl. `operator`) | `pay_served.go` |
| `POST` | `/v1/p2p/pay/payouts/paid` | admin | NSR-33c, off unless `GATEWAY_PAY_FACILITATOR_URL` is set (404 `pay_off`): records a payout the operator made, `{"payout_key","micro_usd","network","transaction"}` (CAIP-2 network of a supported chain). 201 with the signed `payout_paid` record; 404 `payout_unknown` (nothing owed), 409 `payout_exceeds_outstanding` / `payout_duplicate`, 400 bad body; non-admin keys 403 | `pay_paid.go` |
| `GET` | `/v1/p2p/pay/payouts/paid` | user | NSR-33c: newest payment records (own payout key; admins all, up to 500) | `pay_paid.go` |
| `POST` | `/v1/p2p/pay/sessions` | user | NSR-33d prepaid session: `{"deposit_micro_usd": N}` (10,000..10,000,000). Without `PAYMENT-SIGNATURE` 402 with an x402 quote for exactly N; with it, one facilitator verify + settle, then 201 `{session, record, receipt}`. 429 `session_limit` past 20 open sessions per key | `pay_session.go` |
| `GET` | `/v1/p2p/pay/sessions` | user | NSR-33d: own sessions (admins all) with deposit, spent, balance, refund due, state (`open`/`expired`/`closed`), running jobs | `pay_session.go` |
| `POST` | `/v1/p2p/pay/sessions/{id}/close` | user | NSR-33d: close own session (admins any) with no running jobs; writes `session_close` and a `refund_due` receipt for the unused balance. 404 `session_unknown`, 409 `session_closed` / `session_busy` | `pay_session.go` |
| `GET` | `/v1/p2p/pay/receipts` | user | NSR-33, off unless `GATEWAY_PAY_FACILITATOR_URL` is set (404 `pay_off`): the newest 200 gateway-signed payment receipts (`NEXUS-PAY-RECEIPT-v1`, status `settled` or `refund_due`) of the asking key; admin keys see every key's | `pay_settle.go` |
| `GET` | `/v1/p2p/marketplace/catalog` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on` (404 `a10_marketplace_off`): returns the 20 verified decentralized service primitives with license classes, copyleft isolation flags, and consent requirements, and `tenant_id`, the tenant of the asking API key | `a10_http.go`, `service_marketplace.go` |
| `POST` | `/v1/p2p/capacity/offers` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: verifies and registers an Ed25519-signed `nexus-provider-capacity/v1` offer with replay-nonce protection. A `provider_id` stays with its first key until 30 days after its last offer (kept in memory, so until a restart) | `a10_http.go`, `provider_capacity.go` |
| `POST` | `/v1/p2p/capacity/reserve` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: reserves capacity inside an active offer's declared idle budget and returns the `direct`/`rendezvous`/`relay` path and `expires_at`. Optional `ttl_seconds` (1 to 86400, default 3600); at most 100 open reservations per key; it also ends with the offer | `a10_http.go`, `provider_capacity.go` |
| `POST` | `/v1/p2p/capacity/release` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: releases the asking key's own reservation; another key's is 404 `reservation_unknown` | `a10_http.go`, `provider_capacity.go` |
| `POST` | `/v1/p2p/deploy-previews` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: records an immutable artifact preview behind a public HTTPS relay. The tenant is the asking key's: leave `tenant_id` out, another one is 403 `tenant_mismatch`. `secret_scan_ok` and `license_gate_ok` must be true but are the publisher's word (`gates` in the answer says so). At most 200 per key | `a10_http.go`, `deploy_preview.go` |
| `POST` | `/v1/p2p/deploy-previews/rollback` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: rolls back the asking key's project to a prior immutable deployment; `tenant_id` as above | `a10_http.go`, `deploy_preview.go` |
| `POST` | `/v1/p2p/usage-receipts` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: records an Ed25519-signed `nexus-usage-receipt/v1` meter snapshot with idempotency deduplication per provider and SHA-256 dispute chaining. The signing key must be that of the provider's current capacity offer (403 `receipt_key_unknown`) | `a10_http.go`, `usage_receipt.go` |
| `POST` | `/v1/web/read` | user | Off unless `GATEWAY_WEB_JOBS=true` (404 `web_jobs_off`). One page through a node: `{url, format markdown, text or json, links 0-1000, max_chars}`. 422 `page_unreadable`, 409 `other_site`, 429 `site_busy`, `web_day_limit` ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `POST` | `/v1/web/extract` | user | Fields of a page, each with its words on the page: `{url, model, schema}`. 400 `invalid_schema`, 502 `model_answer_invalid` ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `POST` | `/v1/web/jobs` | user | Start a job: `{kind: map, crawl, watch or research, …}`. 429 `web_job_limit`, 503 `storage` ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `GET` | `/v1/web/jobs` | user | The asking key's jobs ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `GET` | `/v1/web/jobs/{id}` | user | One job, with the changes of a watch or the answer of a research; another key's is 404 ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `DELETE` | `/v1/web/jobs/{id}` | user | End a job and delete what it found ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `GET` | `/v1/web/jobs/{id}/pages` | user | What a map or crawl found so far; `after` is the `next` of the page before ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `POST` | `/v1/web/jobs/{id}/stop` | user | End a job and keep what it found ([web-research.md](../features/web-research.md)) | `web_jobs.go` |
| `GET` | `/v1/p2p/directory` | user | Off unless `GATEWAY_DIRECTORY_FILE` is set (404 `directory_off`). Providers by `service`, with reach measured by this gateway, no score ([provider-directory.md](../features/provider-directory.md)) | `provider_directory.go` |
| `GET` | `/v1/p2p/pay/unit-prices` | user | DSV-80, off unless `GATEWAY_PAY_QUOTES=on`: price of each unit in micro-USD ([pay-quotes.md](../features/pay-quotes.md#units)) | `pay_units.go` |
| `POST` | `/v1/p2p/pay/unit-quotes` | user | DSV-80: signed x402 quote for `{units: [{unit, quantity_milli}], max_micro_usd?}`; 402 `budget_exceeded` ([pay-quotes.md](../features/pay-quotes.md#units)) | `pay_units.go` |
| `GET` | `/v1/buckets` | user | Off unless `GATEWAY_BUCKETS=true` (404 `buckets_off`). The asking key's buckets with files and bytes, `used_bytes`, `limit_bytes` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `POST` | `/v1/buckets` | user | Make a bucket: `{name, public?}`. 201; 409 `bucket_exists`, `too_many_buckets` (100 per key); 403 `public_buckets_off` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/buckets/{bucket}` | user | One bucket; another key's is 404 `bucket_not_found` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `PATCH` | `/v1/buckets/{bucket}` | user | `{public}`: open the bucket for everybody, or close it ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `DELETE` | `/v1/buckets/{bucket}` | user | Delete an empty bucket; `?force=true` deletes its files too ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/buckets/{bucket}/files` | user | List by name: `prefix`, `folders=true`, `after`, `limit` (1-1000, default 100); `next` is the `after` of the next page ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/buckets/{bucket}/files/{name}` | user | Download, with ranges and ETag (also `HEAD`); `?download=true` never shows it in the browser ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `PUT` | `/v1/buckets/{bucket}/files/{name}` | user | Store the body under this name; replaces a file unless `If-None-Match: *`. 413 `file_too_big`, 507 `storage_quota` or `storage_full` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `DELETE` | `/v1/buckets/{bucket}/files/{name}` | user | Delete a file ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `POST` | `/v1/buckets/{bucket}/uploads` | user | Start a resumable upload (tus 1.0.0: `Upload-Length`, `Upload-Metadata` with `name` and `type`); the address is in `Location` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `POST` | `/v1/buckets/{bucket}/links` | user | Make a signed link: `{file, method GET or PUT, expires_in 1-604800 (3600), max_bytes, replace, download}` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `DELETE` | `/v1/buckets/{bucket}/links` | user | End every link of the bucket ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `HEAD` | `/v1/bucket-uploads` | token `u` | Where an upload is. `PATCH` sends the next piece (at least 1 MiB, or the rest), `DELETE` cancels it, `OPTIONS` names the tus features ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/bucket-links` | token `t` | Use a link that reads (also `HEAD`). A link that uploads takes `PUT` with the file or `POST` for a resumable upload. 403 `link_not_valid` ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/bucket-public/{id}/{name}` | none | A file of a public bucket, only with `GATEWAY_BUCKETS_PUBLIC=true` (also `HEAD`) ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/admin/buckets` | admin | Every bucket with its key id, files and bytes; the state of the providers; no file names ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `DELETE` | `/v1/admin/buckets/{id}` | admin | Remove any bucket with its files ([file-buckets.md](../features/file-buckets.md)) | `buckets_http.go` |
| `GET` | `/v1/p2p/marketplace/catalog` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on` (404 `a10_marketplace_off`): returns the 20 verified decentralized service primitives with license classes, copyleft isolation flags, and consent requirements | `a10_http.go`, `service_marketplace.go` |
| `POST` | `/v1/p2p/capacity/offers` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: verifies and registers an Ed25519-signed `nexus-provider-capacity/v1` offer with replay-nonce protection and key-takeover refusal | `a10_http.go`, `provider_capacity.go` |
| `POST` | `/v1/p2p/capacity/reserve` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: reserves capacity inside an active offer's declared idle budget and returns the `direct`/`rendezvous`/`relay` path | `a10_http.go`, `provider_capacity.go` |
| `POST` | `/v1/p2p/capacity/release` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: releases a capacity reservation and restores idle budget | `a10_http.go`, `provider_capacity.go` |
| `POST` | `/v1/p2p/deploy-previews` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: publishes an immutable artifact preview through a public HTTPS relay after secret-scan and license-gate checks | `a10_http.go`, `deploy_preview.go` |
| `POST` | `/v1/p2p/deploy-previews/rollback` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: rolls back a tenant's project to a prior immutable deployment; refuses cross-tenant requests | `a10_http.go`, `deploy_preview.go` |
| `POST` | `/v1/p2p/usage-receipts` | user | A-10, off unless `GATEWAY_A10_MARKETPLACE=on`: records an Ed25519-signed `nexus-usage-receipt/v1` meter snapshot with idempotency deduplication and SHA-256 dispute chaining | `a10_http.go`, `usage_receipt.go` |
| `GET` | `/v1/agent/waits` | user | U40 (`WAIT-04`): lists this key's parallel wait timers (tenant-isolated, lazy allocation, zero idle goroutines) | `wait_pack_bench_api.go`, `internal/waitboard` |
| `POST` | `/v1/agent/waits` | user | U40 (`WAIT-04`): registers a bounded non-interrupting wait timer (`duration_secs` `1..900`, up to 16 active / 7,200 s budget per key, up to 8 `wake_on` event IDs) | `wait_pack_bench_api.go` |
| `DELETE` | `/v1/agent/waits/{id}` | user (owner only) | U40 (`WAIT-04`): cancels a wait timer owned by this key; unknown or other keys' IDs return uniform 404 (`CWE-639`) | `wait_pack_bench_api.go` |
| `POST` | `/v1/agent/waits/event` | user | U40 (`WAIT-04`): wakes every active wait timer of this key subscribed to `event_id` | `wait_pack_bench_api.go` |
| `POST` | `/v1/agent/waits/ready` | user | U40 (`WAIT-04`): filters candidate tasks to those whose `blocked_by` wait IDs have resolved for this key | `wait_pack_bench_api.go` |
| `GET` | `/v1/agent/waits/mcp-tools` | user | U40 (`WAIT-04` / `WAIT-06..10`): lists the 8 native `WaitBoard` & `WaitDAG` v2 MCP tool schemas (`nexus_wait_*`) | `wait_pack_bench_api.go`, `internal/waitboard` |
| `POST` | `/v1/agent/waits/mcp-call` | user | U40 (`WAIT-04`): dispatches one `nexus_wait_*` MCP call strictly bound to the authenticated tenant key (`CWE-639`) | `wait_pack_bench_api.go`, `internal/waitboard` |
| `GET` | `/v1/packs` | user | U42 (`PACK-02`): returns the 10 declarative opt-in domain starter packs (`default_enabled: false`, `silent_download_allowed: false`) | `wait_pack_bench_api.go`, `internal/domainpacks` |
| `POST` | `/v1/packs/validate-custom` | user | U42 (`PACK-02`): validates a user-supplied `nexus.custom-domain-packs.v1` JSON manifest (max 256 KiB / 64 packs, deny-by-default) | `wait_pack_bench_api.go`, `internal/domainpacks` |
| `POST` | `/v1/spec2proj/validate` | user | U42 (`PACK-04`): validates a `SPEC2PROJ` task DAG for acyclicity, relative-path safety (`CWE-22`), and zero concurrent file-ownership overlap | `wait_pack_bench_api.go`, `internal/domainpacks` |
| `POST` | `/v1/bench/badges` | user | U41 (`RUBRIC-05`): returns strictly separated labeled badges for task score, retrieval MRR, regression MAE, judge MAE (with calibrated `w_judge`), and Multi-Rater Agreement, plus `MEA`/`MRA` alias warnings | `wait_pack_bench_api.go`, `internal/benchmeta` |
| `POST` | `/v1/bench/distill-gate` | user | U41 (`RUBRIC-04/05`): gates candidate distillation/SFT samples by calibrated `w_judge` and enforces the CAD draft-only banner cap (`3/10`) | `wait_pack_bench_api.go`, `internal/benchmeta` |
| `POST` | `/v1/security/mcp-poison-scan` | user | Batch 46 (`OWASP LLM06`): scans untrusted MCP tool outputs for prompt-injection directives, hidden bidi/zero-width runes, secret prefixes, and caller canary leaks (zero raw secret echo) | `security_audit_api.go`, `internal/mcppoison` |
| `POST` | `/v1/security/mpa-verify` | user | Batch 46 (`RAND SL3–SL4`): verifies domain-separated `k-of-n` (`k >= 2`) Ed25519 Multi-Party Authorization export quorums separating `weights`, `code`, `adapter`, and `trust_list` | `security_audit_api.go`, `internal/mpagate` |
| `POST` | `/v1/security/anomaly-eval` | user | Batch 46 (`RAND SL3–SL4`): scores off-hours/holiday credential-ASN pivots, admin bursts, missing MPA receipts, and bulk egress spikes without logging raw secrets | `security_audit_api.go`, `internal/anomaly` |
| `GET` | `/v1/packs/llms-txt` | user | Batch 47 (`7K14OLdGvu8`): returns offline version-pinned `llms.txt` cheatsheets for all 10 domain starter packs (optional `?pack_id=`) | `batch47_api.go`, `internal/domainpacks` |
| `POST` | `/v1/packs/validate-contract` | user | Batch 47 (`7K14OLdGvu8`): validates static `needs`/`fails`/`provide` capability contracts and optional detached Ed25519 manifest signatures (`NEXUS-PACK-MANIFEST-V1`) | `batch47_api.go`, `internal/domainpacks` |
| `POST` | `/v1/security/format-check` | user | Batch 47 (`CWE-502`): validates model artifact paths against the non-executable allow-list (blocking `.pt`/`.pth`/`.bin`/`.pkl`/`.ckpt`/`.joblib`) | `batch47_api.go`, `internal/secscanpack` |
| `POST` | `/v1/spec2proj/affected-tests` | user | Batch 47 (`blood test` pattern): maps changed relative paths to minimal affected Go/Rust/TS/docs validation targets without shell execution | `batch47_api.go`, `internal/affectedtest` |
| `POST` | `/v1/tee/validate-profile` | user | Batch 47 (`FKyHOTY-9Jg`): validates H100/B200 confidential GPU TEE serving profiles and rejects the 30–40% synchronous bounce-buffer trap | `batch47_api.go`, `internal/teecfg` |
| `GET` | `/v1/toolchains` | user | Batch 48 (`Blood`/`FTLC`): lists the 7 opt-in deny-by-default developer/sandbox toolchain descriptors (`blood-check-exp`, `ftlc-dev-check`, and release compilers) | `batch48_api.go`, `internal/toolchains` |
| `POST` | `/v1/toolchains/check-release` | user | Batch 48 (`FTLC` dual-compiler gate): refuses `ftlc-dev-check` and `blood-check-exp` for signed production release artifacts and recommends the release fallback | `batch48_api.go`, `internal/toolchains` |
| `POST` | `/v1/bench/anti-goodhart-gate` | user | Batch 48 (`_ilmo4UVkdU`): blocks promotions where synthetic pass rates diverge from real-traffic/shadow parity or independent review is missing | `batch48_api.go`, `internal/agent` |
| `POST` | `/v1/rattle/validate-contract` | user | Batch 48 (`anthropics/rattle`): validates `requires`/`ensures` leaf invariant descriptors and witness references without executing code | `batch48_api.go`, `internal/rattlecheck` |
| `POST` | `/v1/openlife/evaluate` | user | Batch 49 (`OpenLife` `arXiv:2606.31046`): evaluates deny-by-default autonomous agent invariants (adaptive wakes, anti-slop cap, CAPTCHA pause, unsolicited-token quarantine, quote-only escrow, one-way doors) | `batch49_api.go`, `internal/openlife` |
| `POST` | `/v1/kv/stride-plan` | user | Batch 49 (`iPPLab/StrideKV`): uniform `s=2` batch-synchronized periodic KV refresh planner & adaptive stall estimator (realistic `+34.4%–66.0%` vs ShadowKV note) | `batch49_api.go`, `internal/stridekv` |
| `POST` | `/v1/kv/validate-receipt` | user | Batch 49 (`ashhart/HKV` `issues/1`): validates honest 4-bucket memory receipts (weights, SSM/linear state, active hot decode KV, cold SSD bytes) | `batch49_api.go`, `internal/kvreceipt` |
| `POST` | `/v1/swarm/validate-board` | user | Batch 49 (`huggingface/smol-swarm`): validates async shared message-board protocol (`PLAN`/`CLAIM`/`VERIFY`/`CHALLENGE`/`FINAL`, independent verify required) | `batch49_api.go`, `internal/smolswarm` |
| `POST` | `/v1/umfs/validate` | user | Batch 50 (`NEXUS-UMFS-v1`): validates detached model-format sidecars (chunk Merkle root, non-zero tail, norm check, `tensors_only_no_pickle`, super-weight preservation) | `batch50_api.go`, `internal/umfs` |
| `POST` | `/v1/hw/evaluate-placement` | user | Batch 50 (`20-PU × DDR/HBM × HDD/SSD/NVMe`): blocks HDD/SATA MoE streaming, isolates `Dory 2.0` `loop-k-*` pools, returns Möbius `Γ` impedance | `batch50_api.go`, `internal/hwtier` |
| `GET` | `/v1/heretic/descriptor` | user | Batch 50 (`p-e-w/heretic`, `AGPL-3.0`): returns opt-in arm's-length CLI-only descriptor (`default_enabled: false`, `silent_download_allowed: false`) | `batch50_api.go`, `internal/heretic` |
| `POST` | `/v1/openlife/recompute-grant` | user | Batch 51 (`Octopus-SI-OS` audit, MIT): pure recomputed effective-grant intersection (worker ceiling × narrowing EE chain × run bindings) with explicit refusal records | `batch51_api.go`, `internal/openlife` |
| `POST` | `/v1/littlebit/estimate-budget` | user | Batch 51 (clean-room sub-1-bit math, zero non-commercial code): theoretical FP16 vs target BPW footprint estimator with research-only production refusal (`422`) | `batch51_api.go`, `internal/littlebit` |
| `POST` | `/v1/agent/waits/dag/plan` | user | Wave N4 (`WAIT-06..10`, `NXH-CON-03`): creates or replaces a tenant-isolated `WaitDAG` v2 session (`nexus.wait_state.v1`, `1..900 s` timers, `<= 32` active parallel timers, `<= 128` subtasks, non-interrupting branch selection) | `wave4_api.go`, `internal/waitboard` |
| `POST` | `/v1/agent/waits/dag/step` | user | Wave N4 (`WAIT-06..10`, `NXH-CON-03`): advances active timers (`0..900 s`) and/or marks a subtask complete in a tenant-owned `WaitDAG` v2 session, returning the next `interrupts_foreground: false` branch (404 cross-tenant) | `wave4_api.go`, `internal/waitboard` |
| `POST` | `/v1/agent/waits/dag/wake` | user | Wave N4 (`WAIT-06..10`, `NXH-CON-03`): signals `event_id` in a tenant-owned `WaitDAG` v2 session to wake subscribed timers and select the next `interrupts_foreground: false` branch (404 cross-tenant) | `wave4_api.go`, `internal/waitboard` |
| `POST` | `/v1/agent/waits/dag/import` | user | Wave N6 (`WAIT-06..10`, `nexus.wait_state.v1`): strictly imports a bounded (`<= 64 KiB`) `WaitDAG` snapshot JSON payload (valid `session_id`, `1..900 s` timers, `<= 32` active parallel timers, `<= 128` subtasks, acyclic DAG) into the caller's tenant namespace | `wave4_api.go`, `internal/waitboard` |
| `GET` | `/v1/agent/waits/dag/export` | user | Wave N6 (`WAIT-06..10`, `nexus.wait_state.v1`): exports a tenant-owned `WaitDAG` snapshot as canonical `nexus.wait_state.v1` JSON for `?session_id=` (uniform 404 for unknown or cross-tenant sessions) | `wave4_api.go`, `internal/waitboard` |
| `POST` | `/v1/telemetry/physics` | user | Wave N4 (`NXH-PROD-03/04`): evaluates Black-Hole v7.1 `M/G/1` `rho`/`c_s^2`, honest 4-bucket KV sum, `FLM-05` `1 GiB` RAM floor, NVMe `16 GiB` floor, and `Dory 2.0` `k`-pool homogeneity; returns `429` with `Retry-After` at `rho >= 0.8` | `wave4_api.go`, `internal/physicstelem` |
| `POST` | `/v1/governance/repro-capsule` | user | Wave N4 (`NXH-PROD-05`): builds a secret-redacted `.nxcapsule` (`nexus.repro_capsule.v1`) sealed with a canonical SHA-256 digest (`CWE-532`) | `wave4_api.go`, `internal/wave4gov` |
| `POST` | `/v1/governance/canary-probe` | user | Wave N4 (`NXH-PROD-06`): records a tenant-isolated canary probe and demotes back to `last_known_good` within `<= 2` NaN/drift/5xx failures with a SHA-256 receipt | `wave4_api.go`, `internal/wave4gov` |
| `POST` | `/v1/governance/openlife-eval` | user | Wave N4 (`NXH-CON-06`): enforces `default_enabled: false`, `>= 60 s` wake floor, daily spend cap, `PAUSED_NEEDS_HUMAN` CAPTCHA pause, and unsolicited-token quarantine (`auto_claimed: false`) | `wave4_api.go`, `internal/wave4gov` |
| `POST` | `/v1/governance/residency-hhi` | user | Wave N4 (`NXH-ENT-07`): enforces `private`/`trusted`/`public` residency pinning (`private` never routes to `public`) and emits a Black-Hole v7.1 alert when provider `HHI > 0.25` | `wave4_api.go`, `internal/wave4gov` |
| `GET` | `/v1/admin/diagnostics/packages` | admin | Wave N11 (`BUILD-GUIDE §2.A`), off unless `NEXUS_ENABLE_DIAGNOSTICS_CALLERS=1` (`404` `diagnostics_callers_off`): lists the 15 wired safety/scheduling/stage internal packages and checks non-spawning `shellsession` and fail-closed `mtlspin` policy refusals | `wave_n11_pkg_callers.go` |
| `POST` | `/v1/admin/diagnostics/safety` | admin | Wave N11 (`BUILD-GUIDE §2.A`), off unless `NEXUS_ENABLE_DIAGNOSTICS_CALLERS=1`: runs bounded policy checks across `egressguard`, `replayfilter`, `secscan` (`net.none` argv/SARIF), non-spawning `shellsession`, `trustfilter`, and `mtlspin` | `wave_n11_pkg_callers.go` |
| `POST` | `/v1/admin/diagnostics/schedule` | admin | Wave N11 (`BUILD-GUIDE §2.A`), off unless `NEXUS_ENABLE_DIAGNOSTICS_CALLERS=1`: runs bounded scheduling checks across `fairsched`, `sjfqueue`, `cpuroute`, and `wanplace` | `wave_n11_pkg_callers.go` |
| `POST` | `/v1/admin/diagnostics/stage` | admin | Wave N11 (`BUILD-GUIDE §2.A`), off unless `NEXUS_ENABLE_DIAGNOSTICS_CALLERS=1`: runs bounded stage/gate checks across `stagelease`, `stagegate`, `stageckpt`, `squaregate`, and `peeradvcap` | `wave_n11_pkg_callers.go` |

## Other gateway languages (removed)

The Python, TypeScript and Rust gateways were removed on 2026-11-17
([ADR-031](../DECISIONS.md#adr-030--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge)).
The Go gateway is the only gateway. The TypeScript gateway's code is now `decentralized/gateway-core`, the base library of
the decentralized gateway ([decentralized.md](decentralized.md)), which serves the base routes of this page.

## How it is secure

* **Deny by default for admin.** `adminGuard` refuses every `/v1/admin/*` path without the admin key before any route
  runs, and each admin route checks again (CWE-862, NIST AC-3). Optional network allow-list `ADMIN_ALLOW_CIDRS`.
* **Object ownership.** Files, uploads, artifacts, runs, missions and sessions answer 404 to any key but their owner.
  Project routes check the member's role on every request (OWASP API1:2023, CWE-639).
* **Validation.** Ids must match fixed formats (`[0-9a-f]{32}` and similar), model names an allow-list pattern, bodies are
  type-checked and size-capped. `/v1/runs` refuses unknown fields (CWE-20, CWE-400).
* **Limits.** Per-IP and per-key rate limits, concurrency slots, monthly token caps, auth-failure lockout (CWE-307,
  CWE-770).
* **Downloads.** Content is served as an attachment with `X-Content-Type-Options: nosniff` and a sandbox CSP, so an
  uploaded file cannot run script in the browser (CWE-79).
* **Untrusted model input.** Context search results and tool output are marked `untrusted` and are passed to models as
  tool messages, never as system messages (OWASP LLM01).
* **MCP endpoint.** Browser requests (any `Origin`) are refused, the session is bound to its key, project and access
  value, and role is re-checked on every message (CWE-352, CWE-639).
* **Audit.** Admin changes and denials go to the audit log with key ids only (NIST AU-2, AU-3, CWE-532).

## Test evidence

* Gateway unit and conformance tests: `go test ./... -race` in `P2P-AI-Gateways/Go`, and `scripts/test-all.sh` (all four
  gateways and the conformance suite). Runs are archived under `HistoryTest/runs/`; see
  [HistoryTest/README.md](../../HistoryTest/README.md).
* Route coverage of this page: [check-api-docs.md](../commands/check-api-docs.md#test-evidence).
