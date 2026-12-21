# Native NEXUS lane in the Go node (NR-8)

Status: **built 2026-12-07** (restructure item NR-8, ADR-038 phase E4 follow-up). Go node and Go gateway only
(ADR-034: other node languages are deprecated).

## 1. Overview

A volunteer can run the NEXUS Engine **native runtime** (`nexus-runtime serve --profile p2p-ai`) next to Ollama. The
runtime serves NEXUS containers (`.nexus`, `.nxm`): ternary, Mamba-hybrid or converted models that Ollama cannot run.
NR-8 lets the Go node offer those models to the network as a third engine lane:

* the runtime's model `qwen-t` is served on the network as **`nexus/qwen-t`** (its own namespace, so it can never be
  mixed up with an Ollama model);
* the node advertises the lane as `{"kind": "nexus-native"}` in its capabilities `engines` list, so the gateway's
  `X-P2P-Engine-Policy: nexus-native` and `nexus` policies find it ([engine routing](engine-routing-and-auto-clusters.md));
* `GET /v1/models` tells clients which engine runs each model (`p2p.engine`, `p2p.engines`).

It differs from the NEXUS **proxy** ([nexus-model-engine.md](nexus-model-engine.md)): the proxy sits in front of
Ollama and runs the same Ollama models; the native lane runs NEXUS's own containers.

## 2. How it works

```mermaid
sequenceDiagram
  participant G as Gateway
  participant N as Go node
  participant R as nexus-runtime (p2p-ai profile)
  N->>R: GET /nexus/p2p/profile (bearer token)
  R-->>N: profile p2p-ai v1, service nexus-runtime, engine_version, features
  N->>R: GET /api/tags
  R-->>N: containers with their own 64-hex digests
  Note over N: keep only containers the parity pass list pins<br/>(runtime_model + runtime_digest + engine_version)
  N->>G: capabilities: models/loaded nexus/..., engines nexus-native, nexus_native record
  Note over G: keeps a nexus/ model only if ITS OWN pass list confirms it
  G->>N: run_inference (model_digest = container digest)
  N->>R: POST /api/chat or /api/generate, model name without nexus/
  R-->>N: Ollama-format NDJSON
  N-->>G: token events as for every other engine
```

Node (`P2P-AI-Nodes/Go/internal/node/native_lane.go`):

1. With `nexus_runtime_url` and `nexus_runtime_token_file` set, the node builds a second NEXUS client that must see
   the handshake service `nexus-runtime` (the proxy must say `nexus-proxy`; each refuses the other).
2. After each handshake (at start and every `NexusRecheck`, 60 s, on the heartbeat loop) it reads the runtime's
   `/api/tags` and keeps a container only when the parity pass list (`nexus_parity_list`) has an entry with the same
   `runtime_model`, `runtime_digest` and `engine_version`, not expired. If `allowed_models` is set, the exact
   `nexus/<name>` must be on it too.
3. Kept containers go into capabilities `models` and `loaded` (digest = the container's digest), and into heartbeat
   `loaded`. The `engines` list gains `{"kind":"nexus-native","features":[...]}` and a `nexus_native` record
   (`profile_version`, `engine_version`, `features`) is added. A change re-sends capabilities.
4. `run_inference` for a container digest runs on the runtime with the `nexus/` prefix removed. There is no fallback:
   Ollama does not have the model. `embed` for a native digest (ADR-038 E9b, 2026-12-07) also runs only on the
   runtime, through its OpenAI-form `/v1/embeddings` (the p2p profile has no `/api/embed`): the node strips the prefix,
   sends `{model, input, dimensions?}`, checks that every input index comes back exactly once, and returns the usual
   `embed` result. `model_info`, `load_model` and `unload_model` stay Ollama-only and refuse native models.
5. Ollama models whose name starts with `nexus/` are ignored everywhere (models, loaded, policy).

Gateway (`P2P-AI-Gateways/Go/internal/gateway/native_lane.go`):

1. On capabilities, `nativeModelsOf` keeps the node's `nexus/` entries only when the node offers the `nexus-native`
   lane, its `nexus_native` record is valid, and the gateway's own pass list (`GATEWAY_NEXUS_PARITY_LIST_FILE`) pins
   the same container and engine version. `setLoaded` drops every other `nexus/` name, so it is never routed.
2. `GET /v1/models` adds to each model's `p2p` object:
   * `engine`: `"nexus-native"` for a `nexus/` model, else `"ollama"`;
   * `engines`: the lane kinds of its current providers that can run it (`ollama`, `nexus-proxy`, `nexus-native`).

Pass list: entries may carry the optional pair `runtime_model` + `runtime_digest`
([../files/nexus-parity-pass-list.md](../files/nexus-parity-pass-list.md)). `scripts/nexus_parity_gate.py run`
records the runtime's container digest; `add` writes the pair.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| An unproven runtime build or container takes network traffic | Served only when the pass list pins container name, container digest and engine version (ADR-038 X1); no list = nothing served; the gateway re-checks against its own list | NIST SI-7, CM-7, AC-6, CWE-807 |
| An Ollama model renamed `nexus/x` poses as a native model | `nexus/` names dropped from every Ollama list on the node, and dropped by the gateway unless confirmed | CWE-436 |
| The proxy is taken for the runtime or the other way round | Handshake `service` must match exactly; `nexus_runtime_url` must differ from `nexus_url` | CWE-20, CWE-436 |
| Hostile runtime answers | Names and digests allow-listed, at most 64 models, bounded readers, lane feature words re-filtered | CWE-20, CWE-117, CWE-400 |
| SSRF through the runtime URL | Same NODE-SPEC 10.1 policy as `ollama_url` at config time and at connect time; redirects off | CWE-918, NIST SC-7 |
| Token leak | Token in a file only (32-4096 visible ASCII), only in the Authorization header to the runtime, never logged or in capabilities (tested) | CWE-798, CWE-532, CWE-113, NIST IA-5 |
| A broken runtime slows every request | Transport errors, 401/403 and 5xx (other than 501/503) take the lane down until the next good handshake | NIST SC-5 |
| Oversized requests | The profile's C8 limits (`nexus_max_*`) refuse locally before sending | CWE-770 |
| Licence pool ignored | A pool goes to the runtime only when the runtime's own handshake lists `licence_pool_v1`; the proxy's feature does not count | CWE-863 |

Standards applied: NIST SP 800-218 PW.1/PW.5/PW.8; SP 800-53 AC-6, CM-7, SC-5, SC-7, SI-7, SI-10, IA-5; OWASP ASVS
V5.1, V12.6; CWE Top 25 items CWE-20, CWE-918. Writing code to these controls is not a formal compliance assessment.

## 4. How to use it

1. Convert a model and start the runtime with the P2P-AI profile (nexus-engine repository):

   ```sh
   nexus-ollama compile qwen2.5-0.5b-instruct-q8_0.gguf -o models/qwen-t.nexus --policy q8_0
   umask 077; head -c 48 /dev/urandom | base64 | tr -d '/+=\n' > runtime.token
   nexus-runtime serve --models-dir models --port 11436 --profile p2p-ai --p2p-token-file runtime.token
   ```

2. Prove the container against Ollama and add it to the pass list (reviewed pull request):

   ```sh
   python3 scripts/nexus_parity_gate.py run --model qwen2.5:0.5b --runtime-model qwen-t \
     --runtime-url http://127.0.0.1:11436 --runtime-token-file runtime.token --out result.json
   python3 scripts/nexus_parity_gate.py add --list deploy/nexus/parity-pass-list.json --result result.json \
     --evidence <HistoryTest run folder> --nexus-ref <40-hex nexus-engine commit>
   ```

3. Node `node.json` (placeholders):

   ```json
   {
     "nexus_runtime_url": "http://127.0.0.1:11436",
     "nexus_runtime_token_file": "runtime.token",
     "nexus_parity_list": "parity-pass-list.json"
   }
   ```

4. Gateway: `GATEWAY_NEXUS_PARITY_LIST_FILE=/path/parity-pass-list.json` (the same reviewed list).
5. Check `GET /v1/models`: `nexus/qwen-t` with `"engine": "nexus-native"`. Call it like any model:
   `{"model": "nexus/qwen-t", "messages": [...]}`.

### Configuration keys (Go node)

| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `nexus_runtime_url` | string | empty (no lane) | `http(s)://host[:port]` under NODE-SPEC 10.1; not equal to `nexus_url` | no | The native runtime. Keep it local; remote needs `ollama_allow_remote` and https. |
| `nexus_runtime_token_file` | path | none | readable file, 32-4096 visible ASCII | yes with the URL | The runtime profile's bearer token. Owner-only file; never in the JSON. |
| `nexus_runtime_tls` | object | none | like `ollama_tls` | no | Trust for an https runtime URL; refused on http. |
| `nexus_parity_list` | path | none | pass-list file | needed to serve anything | Only containers pinned here are served. |
| `nexus_swarm_grants` | bool | false | true, false | no | ADR-038 E10/E9d: accept gateway-signed NEXUS swarm grants and relay them to the runtime (`nexus_swarm_grant` / `nexus_swarm_revoke` commands), report `nexus_native.swarm` in capabilities, and run `run_inference` with a `nexus_swarm` object as the head ([swarm grants](nexus-swarm-grants.md)). Off: those commands are refused with `permission_denied`. The runtime must also accept the gateway key (`nexus-runtime swarm grants on` + `add <key>`). |
| `nexus_max_tokens`, `nexus_max_body_bytes`, `nexus_max_concurrent` | integers | 4096, 4194304, 8 | profile ranges | no | Shared with the proxy; keep equal to the runtime's `--p2p-max-*` flags. |

Changes take effect on node restart.

## 5. Dependencies

None added: Go and Python standard library only. The runtime is a separate program (nexus-engine main, P2P-AI profile
version 1). Checked 2026-12-07: no new module, nothing new to CVE-check.

## 6. Limitations and known risks

* The pass list's parity gate compares a converted container with its Ollama source. NEXUS-only models with no
  Ollama source (ternary-from-scratch, Mamba hybrids) have no gate yet, so they cannot be served until a native-only
  proof exists (follow-up).
* The runtime reports no live per-model memory yet: native models report `vram_bytes` = the container's byte size
  (the quantised weights), so the gateway sizes the resident from real weights instead of its by-name fallback
  (which for a `nexus/` name with no parameter count was a flat 4 GB). `vram_bytes` is 0 only when the size is
  unknown, and the gateway then estimates (NR-8; `TODO(NR-8)`: use the runtime's live resident bytes once reported).
  NR-7 ([dual-engine-slot-split.md](dual-engine-slot-split.md)) splits slots between the engines under one budget.
* Model metadata (`model_info`) does not go to the runtime. Native embeddings ignore `truncate` and `num_ctx` (the
  OpenAI route has no such fields; the runtime truncates to its own context). Vectors from `nexus/x` and from Ollama's
  `x` are different spaces: the context pool keeps them apart because the model names differ.
* With `X-P2P-Engine-Policy: nexus-native` and an Ollama model name, routing still picks nodes with a native lane, which
  serve that model through Ollama; ask for a `nexus/` model to be sure it runs natively.
* The NEXUS swarm lane (`nexus-swarm`) is ADR-038 E10, not this item.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Start-up error `nexus_runtime_url needs nexus_runtime_token_file` | Set both keys, or neither |
| Warning `nexus_parity_list has no entries` | Expected until a pass is added; the lane is up but serves nothing |
| Log `NEXUS native runtime answered but is not a usable P2P-AI profile (not the nexus-runtime service)` | The URL points at the proxy (or another service); use the runtime's port |
| `nexus/...` missing from `/v1/models` | Gateway has no pass list, or its list does not pin this container digest and runtime version |
| Native job fails with `NEXUS native runtime not in use` | The runtime failed (5xx, wrong token, down); it comes back after the next good handshake (60 s) |

## 8. Test evidence

* `HistoryTest/runs/2026-12-07_085349Z_gateway_42967e2`: full Go gateway suite, pass.
* `HistoryTest/runs/2026-12-07_085610Z_node-go_42967e2`: full Go node suite, pass.
* `HistoryTest/runs/2026-12-07_085704Z_nexus-native-live_42967e2`: Go node native lane against a real
  `nexus-runtime` (qwen2.5 0.5B q8_0 `.nexus`): handshake, pinned container served, generate and chat, unpinned
  container refused; pass.
* `HistoryTest/runs/2026-12-07_085713Z_nexus-parity_42967e2`: parity gate script with the native pin, pass.
* E9b native embeddings: `HistoryTest/runs/2026-12-07_095037Z_nexus-native-live_cf1debd` (real runtime: generate,
  chat and 2 × 896-dim vectors through `/v1/embeddings`; pass). The run `095030Z` is **invalid** (the test skipped).
