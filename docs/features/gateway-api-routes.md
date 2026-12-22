# Model catalog, completions, embeddings, show, ps and pull (all four gateways)

## 1. Overview
Stock OpenAI and Ollama clients expect more than chat. Before this change the Go gateway answered `/v1/chat/completions`, `/api/chat`, `/api/generate`, `/v1/models`, `/api/tags` and `/api/version` only, so agents, retrieval (RAG) pipelines and the Ollama CLI failed on the first call to anything else. The model list was also the same for every key and did not say which models a key could actually use.

Added 2026-11-08 in the Go gateway (`P2P-AI-Gateways/Go/internal/gateway/api_*.go`) and, with the same wire formats, in the Python gateway (`P2P-AI-Gateways/Python/p2p_gateway/api_routes.py`, differences in 2.8), the TypeScript gateway (`P2P-AI-Gateways/TypeScript/src/api_routes.ts`) and the Rust gateway (`P2P-AI-Gateways/Rust/src/server/api_routes.rs`), differences in 2.9:

| Route | Auth | What it does |
|---|---|---|
| `GET /v1/models` | key | OpenAI model list: the **live catalog**, filtered by the key's model allow-list, with `ETag` |
| `GET /v1/models/{id}` | key | One model; 404 when nobody serves it or the key may not use it |
| `GET /api/tags` | key | Ollama model list, same catalog |
| `GET /api/ps` | key | Ollama "running models": what online nodes have loaded |
| `POST /api/show` | key | Ollama model metadata |
| `POST /v1/completions` | key | Legacy OpenAI text completion (prompt in, text out), streaming or not |
| `POST /v1/embeddings` | key | OpenAI embeddings (`float` or `base64`) |
| `POST /api/embed` · `POST /api/embeddings` | key | Ollama embeddings (current and older form) |
| `POST /api/pull` | **admin** | Ask chosen nodes (or the gateway's own Ollama) to download and load a model |

API keys can now carry a **model allow-list** (`models` when the key is created). The list decides what the key sees in the catalog and what it may call, everywhere.

Every inference API also validates its generation options and caps the output length (`GATEWAY_MAX_OUTPUT_TOKENS`, section 2.7).

All four gateways have these routes (the parity matrix is in `P2P-AI-Gateways/README.md`).

## 2. How it works

### 2.1 The live catalog
```mermaid
flowchart LR
  R[Registry: every node] --> F{in service?<br/>enough memory for the model?<br/>Go catalog: listed, pinned digest?}
  F -- no --> X[left out]
  F -- yes --> A[aggregate per model:<br/>providers, clusters, digests]
  A --> K{key allow-list<br/>MayUse}
  K -- no --> X
  K -- yes --> L["/v1/models, /api/tags, /api/ps"]
```
* A model is listed when at least one node advertises it **and routing would pick that node now**: the node is in service and has enough VRAM (or RAM for CPU nodes) on one device for the model's size estimate. Distributed-cluster nodes count for the models they list.
  * **Go gateway:** "in service" is the scheduler's node state ([gateway-scheduler.md](gateway-scheduler.md)). The node heartbeated within `GATEWAY_HEARTBEAT_TIMEOUT_SEC`, is not quarantined after three failures in a row (for `GATEWAY_NODE_QUARANTINE_SEC`), and is not drained by an admin. A node that is only busy, even at `GATEWAY_NODE_MAX_INFLIGHT`, stays listed so the list does not change with load.
  * **Go gateway with `GATEWAY_MODEL_CATALOG_FILE`:** a model is listed only when the operator's catalog has it and the node proves the pinned digest ([model-catalog.md](model-catalog.md)). This is the same check routing makes, so `/v1/models`, `/api/tags`, `/api/ps` and `/api/show` never offer a model the gateway would refuse. HTTP-registered nodes report no digests and contribute no models under a catalog.
  * **Python gateway:** "in service" means it heartbeated within the timeout and has fewer than three recent failures.
* **Stale-node expiry:** a node that stops heartbeating, or is quarantined or drained, leaves the catalog at the same moment routing stops using it (one heartbeat timeout for a silent node). The registry deletes it after ten timeouts (`Registry.Rebalance`, unchanged).
* Each entry has the standard OpenAI fields (`id`, `object`, `created`, `owned_by`) and a namespaced extension `p2p`: `providers` (how many nodes serve it), `clusters`, `digests` (content digests reported by attached nodes, sorted) and `embeddings` (true when at least one provider can take embeddings, see 2.4). Ids are the model names nodes report, so they are stable while a node serves the model. `created` is the gateway start time.
* `ETag` is a hash of the key's answer. Send it back in `If-None-Match` and the gateway answers `304 Not Modified` when nothing changed. `Cache-Control: private, no-cache` and `Vary: Authorization, x-api-key`, because the answer depends on the key.
* `/api/ps` lists the same models (a node only advertises loaded models). Sizes are not reported by nodes and are 0.

### 2.2 Model allow-lists on keys
`POST /v1/admin/keys {"name": "...", "models": ["llama3.2:1b", "qwen2.5*"]}`:
* An entry is a model name, or a prefix ending in `*`. `:latest` is ignored on both sides (`llama3.2` and `llama3.2:latest` are the same model). `*` alone allows everything.
* No `models` (or an empty list) means every model, as before. Admin keys are never limited.
* At most 64 entries; each must match `^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$` (plus an optional trailing `*`).
* The one check (`APIKey.MayUse`) is used by the catalog, `/v1/models/{id}`, `/api/show`, chat, generate, completions and embeddings. A model outside the list answers **404 "model not found"**, exactly like an unknown model.
* The list is stored with the key (state file and Redis). `GET /v1/admin/keys` shows it as `models` (`null` = every model). To change it, create a new key and delete the old one.

### 2.3 `/v1/completions`
The prompt becomes one user turn and runs through the normal inference path (`infer`): allow-list, rate limit, quota, concurrency slots, tier routing and failover, metering, job status (`X-P2P-Job-Id`, `/v1/jobs/{id}`). Only the response shape is different:
* non-streaming: `{"id":"cmpl-…","object":"text_completion","created","model","choices":[{"text","index":0,"logprobs":null,"finish_reason":"stop"|"length"}],"usage":{…}}`;
* streaming (`"stream": true`): SSE `data:` events of the same object with partial `text` and `finish_reason: null`, then one with the finish reason, a usage event when `stream_options.include_usage` is true, then `data: [DONE]`. The `: p2p {…}` status comments are sent as for chat.

Accepted fields: `model`, `prompt` (string, or a list of one string), `max_tokens` (default 16, as in the OpenAI API, and never more than `GATEWAY_MAX_OUTPUT_TOKENS`), `temperature`, `top_p` and `seed` (ranges in 2.7), `stop` (string or up to 4 strings), `stream`, `stream_options`, `user` (ignored). Refused with 400 instead of silently ignored: `suffix`, `echo: true`, `logprobs`, `n` or `best_of` other than 1, several prompts, token-id prompts.

### 2.4 Embeddings
```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant N1 as HTTP node A
  participant N2 as HTTP node B
  C->>G: POST /v1/embeddings {model, input[]}
  G->>G: auth, allow-list, rate limit, quota, slots
  G->>N1: POST /api/embed (HMAC-signed)
  N1-->>G: 404 (no embeddings here)
  G->>N2: POST /api/embed (HMAC-signed)
  N2-->>G: {embeddings[][], prompt_eval_count}
  G->>G: check count, equal length, finite values
  G-->>C: OpenAI / Ollama format, usage metered
```
* Sent to nodes reached **over HTTP** (the gateway's own Ollama, `GATEWAY_OLLAMA_URL`, and nodes registered with `POST /v1/nodes/register`, reached under the [node endpoint guard](node-endpoint-guard.md)) and, in the Go gateway since 2026-11-12, to **attached nodes whose capabilities list `embed_v1`** (below). For HTTP nodes the request is the Ollama `/api/embed` body with the same HMAC headers as chat calls; client credentials are never forwarded.
* Nodes are tried in routing order. A connection error, 5xx or invalid answer counts as a node failure and the next node is tried. 404, 405 and 501 mean "this node does not offer embeddings": skipped, not counted as a failure. Any other 4xx answers 502.
* **Attached nodes (Go gateway, 2026-11-12):** a node that lists `embed_v1` in its capabilities `features` gets the signed `embed` command (NODE-SPEC 3.2 "Embeddings"; all five nodes since 2026-11-12). The gateway checks again that the node is approved and online and that its loaded digest still matches the catalog pin, sends `{request_id, model_digest, input, truncate?, dimensions?, options.context_tokens?, origin}`, waits at most the node timeout plus one heartbeat timeout, and decodes `vectors_b64` (little-endian float32 per input) through the same checks as HTTP answers. A node refusal for its own policy (`permission_denied`, `failed_precondition`) or a full node (`resource_exhausted`) moves on to the next node without counting a failure; `invalid_argument` answers 502; anything else counts as a node failure. While a node has an embed outstanding its `command_result` may be up to 44 MiB. Requests with more than 8 MiB of input go to HTTP nodes only. Attached nodes without `embed_v1` (and federation members) are skipped; a model only they serve answers `503 "no node serving this model offers embeddings"`.
* Formats: `/v1/embeddings` returns `{"object":"list","data":[{"object":"embedding","index","embedding"}],"model","usage":{"prompt_tokens","total_tokens"}}`; `encoding_format: "base64"` gives little-endian float32 in base64. `/api/embed` returns `{"model","embeddings":[[…]],"prompt_eval_count"}`; `/api/embeddings` (`prompt` instead of `input`) returns `{"embedding":[…]}`.
* Accepted: `input` (a string or 1 to 256 non-empty strings), `dimensions` (1 to 65536, forwarded), and for the Ollama forms `truncate` and `options.num_ctx`. Token-id inputs are refused.
* Prompt tokens are metered on the key (`prompt_eval_count`, else the usual estimate) and count toward the monthly cap.

### 2.5 `/api/show`
`POST /api/show {"model": "..."}` (or `"name"`). The model must be in the key's catalog, otherwise 404.
* When the gateway's own Ollama serves it, its metadata is returned, reduced to `parameters`, `template`, `details`, `model_info`, `capabilities` and `modified_at`. `modelfile` and `license` are never returned: the modelfile names paths on the gateway host.
* Otherwise the Go gateway (since 2026-11-12) asks up to two attached nodes that serve the model at the key's trust level and list `model_info_v1` (NODE-SPEC 3.2, "Model metadata"; all five nodes). The node's record is checked again against the same allow-list (`sanitizeModelInfo`): `details` (format, family, families, parameter_size, quantization_level), `model_info` (`general.architecture`, `general.parameter_count` and `<arch>.context_length`, `embedding_length`, `block_count`, head counts, `feed_forward_length`, `vocab_size`) and `capabilities`. A contributor node never supplies `template`, `parameters`, `modelfile` or `license`. The record is cached per digest for 10 minutes (at most 256 digests). The wait is at most one heartbeat plus 10 s.
* When no node answers (no such node, a refusal, a timeout), the answer is `{"details":{},"model_info":{},"capabilities":["completion"]}`.
* Both carry `p2p: {providers, clusters, digests}`.

### 2.6 `/api/pull` (admin)
```mermaid
sequenceDiagram
  participant A as Admin
  participant G as Gateway
  participant N as Attached node
  participant O as Node's Ollama
  A->>G: POST /api/pull {model, digest?, peer_ids[], local?}
  G->>G: admin key, validate, one pull at a time
  G->>N: signed load_model {model:{name,digest}} (next heartbeat)
  N->>N: policy: allow_pull? model allowed? digest allowed?
  N->>O: pull, then compare digest
  N-->>G: command_result ok / error code
  G-->>A: {status, results:[{target, ok, error}]}
```
Request: `{"model": "llama3.2:1b", "digest": "sha256:<64 hex>", "peer_ids": ["<40 hex>", …], "local": true}`. `name` is accepted for `model`. Give `peer_ids`, `local: true`, or both.
* **Attached nodes (`peer_ids`)**: the gateway sends the signed `load_model` command NODE-SPEC already defines and waits for the node's result (up to 30 minutes). The node decides: it downloads only when its operator set `allow_pull: true` and the model is in its `allowed_models` (or its built-in catalog when that list is empty), and it refuses the result unless the downloaded model has exactly the signed digest. Without `digest`, the gateway uses the digest an attached node already reports for that model name, so "copy this model to more nodes" needs no digest; a model no node reports needs one. While a node loads the model, the Go scheduler shows it as `provisioning` (`GET /v1/status`, explain), and automatic provisioning does not pick it for another load. After a success the model counts as settling until the node's next heartbeat reports it, so automatic provisioning does not start a second download.
* **Under `GATEWAY_MODEL_CATALOG_FILE` (Go gateway):** only models in the catalog can be pulled (404 `model_not_found` otherwise), on nodes and into the local Ollama. The gateway always signs the catalog's pinned digest. A request without `digest` uses the pin, never a digest a node reports, and a request whose `digest` differs from the pin gets 400. A listed name's registry host is already in `allowed_sources`. Only approved peers get the command when node approval is on.
* **The gateway's own Ollama (`local: true`)**: Ollama `/api/pull` (not streamed). With `digest`, the gateway then checks `/api/tags`. A model with a different digest is first recorded as rejected, which keeps that name and digest out of routing and the catalog, and is then deleted (`/api/delete`); the target fails with `digest_mismatch`. If the delete fails too, the target fails with `digest_mismatch_not_removed`, the gateway logs a `SECURITY` line, and the model stays out of routing until an admin pulls that name again and it passes the check (or removes it by hand). The catalog is refreshed at once.
* **Digest that cannot be read back (`digest_unverified`).** If the local Ollama's `/api/tags` cannot be read after the pull (the call fails, answers an error, or the answer is too large or malformed), the gateway cannot tell what it installed, so it treats the pull as failed: the name is recorded as rejected for every digest (also in its `:latest` form), the delete is attempted, the log has a `SECURITY` line, and the target fails with `digest_unverified`. Before 2026-11-08 this case answered `unreachable` and left the unchecked model to be routed by the next refresh. A later pull of that name that passes the check routes it again.
* **The admin disconnecting does not skip the check.** The local pull runs to the end even when the admin's client goes away: the Go gateway uses a context the request's cancellation does not reach, the Rust gateway runs it in its own task, and Python (aiohttp, `handler_cancellation` off) and TypeScript (promises are not cancelled) do not cancel the handler.
* Answer: `{"status": "success"|"partial"|"failed", "model", "digest", "results": [{"target": "peer:<id>"|"local", "ok", "error"?}]}`. HTTP 200 when at least one target succeeded, 502 when none did. Error codes: the node's NODE-SPEC code (`permission_denied`, `invalid_argument`, `resource_exhausted`, …) or `not_attached`, `not_approved`, `node_busy` (command queue full), `timeout`, `cancelled`, `no_local_ollama`, `unreachable`, `pull_failed`, `digest_mismatch`, `digest_mismatch_not_removed`, `digest_unverified`.
* One pull at a time per gateway process: a second request gets `409` with `Retry-After: 30`.
* The node helper `nodeAttach.loadModel(ctx, peerID, name, digest, wait)` is the one place that sends `load_model`; the scheduler can reuse it.

### 2.7 Generation options and the output cap (all inference APIs)
Every inference API (OpenAI chat, `/v1/completions`, Ollama `/api/chat` and `/api/generate`) ends in one set of generation options that goes to a contributor's node and on to Ollama. Before this change only some were type-checked and nothing limited the output, so one request could keep a peer's GPU busy until the job timeout (in Ollama, `num_predict: -1` means "no limit", and `max_tokens: 1e15` passed). Now (`options.go` in Go, `options.py` in Python, `options.ts` in TypeScript, `options.rs` in Rust):

| Option | OpenAI field | Ollama field | Allowed | Otherwise |
|---|---|---|---|---|
| Output tokens | `max_tokens` / `max_completion_tokens` | `options.num_predict` | integer ≥ 1 (Ollama also `-1`/`-2`, "no limit") | 400 |
| Output cap | | | absent, `-1`, `-2` or larger than `GATEWAY_MAX_OUTPUT_TOKENS` → set to `GATEWAY_MAX_OUTPUT_TOKENS` | (lowered, not refused) |
| Temperature | `temperature` | `options.temperature` | number 0 to 2 | 400 |
| Top-p | `top_p` | `options.top_p` | number 0 to 1 | 400 |
| Top-k | | `options.top_k` | integer 0 to 1000 | 400 |
| Seed | `seed` | `options.seed` | integer, \|seed\| ≤ 2^53 | 400 |
| Context size | | `options.num_ctx` | integer 1 to 131072 | 400 |
| Stop sequences | `stop` (string or ≤ 4) | `options.stop` (string or ≤ 16) | strings of ≤ 200 bytes | 400 |
| Anything else | dropped | dropped | | never reaches a node |

`null` counts as absent. A request asking for more than the cap gets the cap and, when the model stops there, `finish_reason: "length"` (`done_reason: "length"` for Ollama clients), the usual signal for a length limit. `GET /v1/status` (admin) shows the cap as `limits.max_output_tokens`.

| Variable | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `GATEWAY_MAX_OUTPUT_TOKENS` | integer | `4096` | 1 to 1000000 | Default and maximum number of tokens one request may generate. Lower it on networks of small peers; raise it only together with `GATEWAY_NODE_TIMEOUT_SEC`. |

### 2.8 Python gateway differences
The Python gateway has the same routes, wire formats, allow-lists, ETags, option bounds and error codes, with these differences that come from what it supports:
* **No attached NODE-SPEC nodes.** It routes to HTTP nodes only (its own Ollama and `/v1/nodes/register` nodes). `/api/pull` therefore takes only `local: true`; `peer_ids` answers 404 "node attachment is off", as the Go gateway does when attachment is off. The catalog's `digests` lists are empty.
* **Key state** is its JSON state file (`GATEWAY_STATE_FILE`); there is no Redis store. A stored key whose `models` list does not validate is skipped at load (logged), so it stops working instead of gaining every model.
* **The local Ollama recovers.** Each successful `/api/tags` refresh of the gateway's own Ollama now counts as a heartbeat and clears its failure count, as in the Go gateway. Before, three transient errors took the local Ollama out of routing until a restart.

### 2.9 TypeScript and Rust gateway differences
The TypeScript and Rust gateways have the same routes, wire formats, allow-lists, ETags, option bounds and error codes. Like the Python gateway, they have no attached NODE-SPEC nodes, so `/api/pull` takes only `local: true` (`peer_ids` answers 404), the catalog's `digests` lists are empty, key state is the JSON state file, and a stored key whose `models` list does not validate is skipped at load. Also:
* **The local Ollama recovers** (TypeScript): the `/api/tags` refresh now counts as a heartbeat, as in Go and Python. Rust already did this.
* **Rust: no redirects.** The Rust gateway's HTTP client no longer follows redirects from nodes or the local Ollama (it followed up to 10 before), as the Go gateway. The `/api/tags` refresh is read through a 4 MiB limit and ignores error answers.
* **Rust: slots released on disconnect.** Embedding requests hold the concurrency slots and node in-flight counts in drop guards, so a client that disconnects mid-request cannot leak them; the prompt tokens are metered from the estimate in that case.
* **Rust: the state file's root key.** A record with the id `admin-root` in `GATEWAY_STATE_FILE` is ignored; the root key comes only from `GATEWAY_ADMIN_KEY`.
* **`GET /v1/models/{id}`** accepts the id percent-encoded (`llama3.2%3A1b`) or not; a bad escape answers 404.
* **Trust levels.** These two gateways (and the Python gateway since #74) also have node trust levels ([gateway-trust-levels.md](gateway-trust-levels.md)). The catalog (`/v1/models`, `/v1/models/{id}`, `/api/tags`, `/api/ps`) counts only nodes at or above the key's `min_trust`, and `/api/show` answers from that catalog. Embeddings go only to nodes at or above the level the request needs (the key's `min_trust`, raised by `X-P2P-Trust`), the same rule as chat: when only lower-level nodes serve the model the answer is 503 `no_eligible_node`, never a fallback. `/v1/completions` uses the chat routing path, so it already had the rule. The Python gateway applies the same rule since #74. The Go gateway gets trust levels later; its catalog has no trust filter yet.

## 3. How it is secure
Threat model (STRIDE, short): a user key tries to discover or use models it should not (information disclosure, elevation of privilege); a client sends oversized or odd bodies (denial of service, tampering); a contributor node returns bad vectors or huge answers (tampering, denial of service); someone uses pull to place unwanted content on nodes (tampering); details of the gateway host leak through metadata (information disclosure).

| Control | Where | Standard |
|---|---|---|
| One entitlement check for listing and use; refused = unknown (404) so allow-lists cannot be probed | `APIKey.MayUse`, `catalog`, `infer`, `embeddings`, `show` | OWASP API Security Top 10 (2023) API1/API5, CWE-639, CWE-204, NIST SP 800-53 AC-3, AC-6 |
| A stored allow-list that does not validate refuses the key instead of widening it | `KeyStore.load`, `decodeKey` | CWE-636 (fail closed), CWE-20 |
| Model names, allow-list entries, digests and peer ids checked against strict patterns; allow-list ≤ 64 entries | `modelNameRe`, `validModelScope`, `digestRe`, `peerIDRe` | CWE-20, CWE-117, OWASP ASVS V5.1 |
| Same rate limit, monthly quota and concurrency slots as chat for completions and embeddings; ≤ 256 inputs per embeddings call | `enforce`, `acquireSlots` | OWASP API4, CWE-770, NIST SC-5 |
| Node answers bounded (64 MiB embeddings, 4 MiB show) and validated (count, equal length, finite numbers) before use | `embedOnce`, `validVectors`, `localShow` | CWE-400, CWE-20, NIST SI-10 |
| Calls to HTTP nodes are HMAC-signed; client credentials never forwarded; redirects not followed | `embedOnce` (`SignRequest`), `pullLocal` | CWE-345, CWE-522, CWE-918 |
| `/api/show` never returns `modelfile`, `license`, peer ids or endpoints | `showFields` | CWE-200 |
| A contributor node cannot put markup, a template or large data in `/api/show` | allow-list of keys, shapes and counts on the node and again on the gateway (`sanitizeModelInfo`); 10-minute cache of at most 256 digests; at most two nodes per request | CWE-20, CWE-116, CWE-400 |
| Go gateway: the catalog lists only nodes in service, and under `GATEWAY_MODEL_CATALOG_FILE` only allow-listed models held with the pinned digest; embeddings answer 404 for models outside the catalog | `catalog` (`inServiceLocked`, `catalogReasonLocked`), `embeddings` | NIST SI-17, CWE-494, CWE-345, CWE-204 |
| Pull: admin only; signed `load_model`; node checks its own policy and the digest; local digest checked and a mismatch deleted; one pull at a time; ≤ 64 targets; under the Go catalog only listed models, always with the pinned digest | `pull`, `loadModel`, `pullLocal`, `ModelCatalog.PinnedDigest` | NIST AC-6, CWE-494, ADR-005, CWE-770 |
| Audit log of every pull request and every target's outcome, with the admin key id (never the key) | `pull` | NIST AU-2, AU-3 |
| Unsupported request features are refused with 400 instead of being ignored | `parseCompletion`, `parseEmbed` | CWE-20 |
| TypeScript, Rust and Python: the catalog and embeddings use only nodes at or above the required trust level; no fallback to a lower level | `catalog`, `embeddings` with `meetsTrust` / `Trust::meets`, `requiredTrust` / `required_trust` | NIST AC-4, SC-24, CWE-636 |
| Generation options type- and range-checked on every inference API; unknown option keys dropped; output length always capped (`GATEWAY_MAX_OUTPUT_TOKENS`), context size and stop lists bounded | `checkOptions`, `capOutput` (`options.go`, `options.py`, `options.ts`; Rust `check_options`, `cap_output` in `options.rs`) | CWE-20, CWE-770, OWASP API4, NIST SC-5 |
| A local model that fails the pull digest check, or whose digest cannot be read back, is kept out of routing before the delete, and stays out if the delete fails; the check runs even when the admin disconnects | `rejectLocal`/`isRejectedLocal`, `RefreshLocal`, `anyDigest` (Python and Rust: `rejected_local`, `refresh_local`; TypeScript: `rejectedLocal`, `refreshLocal`) | CWE-494, CWE-636 (fail closed), NIST SI-7 |

These are engineering controls; they do not by themselves make a deployment compliant with any standard.

## 4. How to use it
Create a key that may use only two model families:
```bash
curl -s -X POST https://gateway.example.com/v1/admin/keys \
  -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"rag-service","models":["nomic-embed-text","llama3.2*"],"monthly_token_cap":5000000}'
```
List what that key can use, and revalidate cheaply:
```bash
curl -s -D headers.txt https://gateway.example.com/v1/models -H "Authorization: Bearer $KEY"
curl -s -o /dev/null -w '%{http_code}\n' https://gateway.example.com/v1/models \
  -H "Authorization: Bearer $KEY" -H "If-None-Match: $(grep -i '^etag' headers.txt | cut -d' ' -f2 | tr -d '\r')"   # 304
```
Text completion and embeddings with the OpenAI Python SDK:
```python
from openai import OpenAI
c = OpenAI(base_url="https://gateway.example.com/v1", api_key=KEY)
print(c.completions.create(model="llama3.2:1b", prompt="Say hi", max_tokens=20).choices[0].text)
vecs = c.embeddings.create(model="nomic-embed-text", input=["first", "second"]).data
```
Ollama clients (`OLLAMA_HOST` pointed at the gateway with the key in a proxy, or plain curl):
```bash
curl -s https://gateway.example.com/api/embed -H "Authorization: Bearer $KEY" -d '{"model":"nomic-embed-text","input":["a","b"]}'
curl -s https://gateway.example.com/api/show  -H "Authorization: Bearer $KEY" -d '{"model":"llama3.2:1b"}'
curl -s https://gateway.example.com/api/ps    -H "Authorization: Bearer $KEY"
```
Copy a model that one node already has to two more nodes, then pull a new one into the gateway's own Ollama with a pinned digest:
```bash
curl -s -X POST https://gateway.example.com/api/pull -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" \
  -d '{"model":"llama3.2:1b","peer_ids":["<peer id 1>","<peer id 2>"]}'
curl -s -X POST https://gateway.example.com/api/pull -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" \
  -d '{"model":"nomic-embed-text","digest":"sha256:<64 hex>","local":true}'
```
Peer ids are in `GET /v1/admin/nodes/attached`. On each node, the operator must set `allow_pull: true` and list the model in `allowed_models` (node config, [NODE-SPEC](../../P2P-AI-Nodes/spec/NODE-SPEC.md) section 10).

Hermes: point a custom provider at `https://<gateway>/v1` with a key and `discover_models: true`; it reads `/v1/models` ([GO_FILE_AGENT_HERMES_API.md](../GO_FILE_AGENT_HERMES_API.md) section 3).

## 5. Dependencies
None added. TypeScript gateway: Node.js built-ins only (`fetch`, `crypto`). Rust gateway: crates it already used (axum 0.7, reqwest 0.12, serde_json, base64, sha2, regex), `Cargo.toml` and `Cargo.lock` unchanged. Python gateway: the routes use aiohttp, already its HTTP stack (version pinned in `P2P-AI-Gateways/Python/requirements.txt`, unchanged), and the standard library. Go gateway: standard library only (`crypto/sha256`, `encoding/binary`, `encoding/base64`, `net/http`, `regexp`). Module dependencies are unchanged (`go.mod`/`go.sum` not touched), so the CVE status is that of the existing Go module set; `govulncheck` could not be fetched in the cloud session on 2026-11-08 (see the SECURITY-LOG entry).

## 6. Limitations and known risks
* **Output cap is per request.** `GATEWAY_MAX_OUTPUT_TOKENS` bounds one request; the per-key rate limit, concurrency slots and monthly quota bound how many a key can run. Nodes still pass `num_predict` to Ollama as given, so a gateway built before 2026-11-08 relies on the job timeout.
* **Rejected local model as the only local model.** A node that reports no models counts as serving every model (unchanged router rule). If a pull's digest check fails, the delete fails too, and the gateway's own Ollama has no other model, its model list is empty and a request naming exactly that model could reach it. The pull answers `digest_mismatch_not_removed` and the log says to remove the model by hand; do that at once.
* **Embeddings through attached nodes need `embed_v1`.** Since 2026-11-12 the Go gateway and all five nodes support it. A node from an older release does not list the feature, so for it run embedding models on the gateway's own Ollama, on HTTP-registered nodes or on an updated node.
* **A short window after a pull.** Ollama lists a pulled model when it writes the manifest, at the end of the download; the gateway checks the digest right after Ollama answers. A rebalance-tick refresh that falls between the two could route the model for that moment. Pull with a digest when no clients are using that model name, or pull on a node first.
* **Pull and node heartbeats.** Fixed 2026-11-12: all five nodes run `load_model` on a background worker, so they keep heartbeating during a download (NODE-SPEC 3.2, "Model commands"). A node built before that stops heartbeating while it downloads a large model, and the gateway takes it out of routing until the download finishes.
* **One model, two names.** A model reported as `m` by one node and `m:latest` by another shows twice in the catalog. Routing treats them as the same.
* **Digests are reported by nodes.** For attached nodes the digest in the catalog is what the node says it has loaded (the node verified it against Ollama). The gateway cannot check the bytes itself. With `GATEWAY_MODEL_CATALOG_FILE` (Go gateway) the reported digest must equal the operator's pin, which stops a swapped tag but not a node that lies.
* **Allow-lists are per key, not per user.** The web app's users all share the web's gateway key unless it creates one key per user.
* **`/api/show` for contributor-only models** is minimal unless a node lists `model_info_v1` (all five nodes since 2026-11-12; an older node build does not). Contributor metadata is informational: a node could report a wrong context length within the allow-list, and the first answer for a digest is cached for 10 minutes. Nothing in it is used for routing or limits.
* **Batch completions** (several prompts in one request) are refused; send one request per prompt.

## 7. Troubleshooting
| Symptom | Cause and fix |
|---|---|
| `/v1/models` is empty | No node is online, nodes advertise no models yet (the local Ollama is refreshed every rebalance tick), the key's allow-list matches nothing, or nodes are too small for the model's size estimate (set `GATEWAY_MODEL_VRAM_GB`). Check `GET /v1/status` with the admin key. |
| 404 `model_not_found` for a model in `/api/tags` of the admin | The user key's allow-list does not include it. `GET /v1/admin/keys` shows the list. |
| TypeScript, Rust or Python: a model is missing for one key but the admin sees it, or embeddings answer 503 `no_eligible_node` | Only nodes below the key's `min_trust` (or the `X-P2P-Trust` level) serve it. `GET /v1/status` shows each node's `trust`; raise a known node with `POST /v1/admin/nodes/{id}/trust` or give the key a lower `min_trust` if that is acceptable for its data. |
| 503 `no node serving this model offers embeddings` | Only attached nodes without `embed_v1` serve the model (a node other than the Go node, or a Go node built before 2026-11-12). Update the node, or pull the model into the gateway's Ollama (`/api/pull` with `local: true`) or an HTTP node. |
| 502 from embeddings | The node's answer was not valid (wrong vector count, mixed lengths, NaN), or every node failed. The gateway log shows nothing about the content by design; test the node's `/api/embed` directly. |
| 400 on `/v1/completions` | A field the gateway refuses (`suffix`, `echo`, `logprobs`, `n`>1, a list of prompts). The message names it. |
| 400 on chat or generate after upgrading | A generation option is out of range or has the wrong type (for example `max_tokens: 0`, `temperature: 3`, `num_ctx: 1000000`, a stop list longer than 4 for OpenAI). The message names the option; see 2.7. |
| Answers stop early with `finish_reason: "length"` | The request asked for more than `GATEWAY_MAX_OUTPUT_TOKENS` (or nothing, and the default is the cap). Raise the variable if your peers can afford it. |
| `/api/pull` result `digest_mismatch_not_removed` | The local Ollama got content with another digest and refused the delete. The model is not routed; remove it with `ollama rm <model>` on the gateway host. |
| `/api/pull` result `digest_unverified` | The local Ollama's model list could not be read after the pull, so the gateway could not check the digest. The model is not routed. Check the gateway's Ollama (`ollama list` on the host), then pull again with the digest, or remove it with `ollama rm <model>`. |
| `/api/pull` result `permission_denied` | The node's operator has `allow_pull: false` or the model is not in its `allowed_models`. |
| `/api/pull` result `invalid_argument` "digest mismatch" on a node, or `digest_mismatch` locally | The registry served different content than the digest you gave. Check the digest; the content was not kept. |
| `/api/pull` 409 | Another pull is running on this gateway; retry after it finishes. |
| `/api/pull` result `timeout` | The node did not report within 30 minutes, or it is offline. Check the node's log. |
