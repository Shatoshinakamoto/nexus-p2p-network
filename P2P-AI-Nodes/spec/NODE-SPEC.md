# P2P-AI-Nodes — Node Specification v0.1

Normative spec implemented identically by `Python/`, `TypeScript/`, `Go/`, `Rust/`, `CPP/`.
Control-plane messages are the JSON mapping of `protocol/control/proto/p2p/v1/control.proto`
(read-only here). Conformance vectors: `spec/vectors.json` (every language's test suite consumes them).

## 1. Roles
A node supplies CPU/GPU capacity: it drives a **local Ollama** (`ollama_url`, default `http://127.0.0.1:11434`),
registers with a **gateway**, keeps **at most 2 models loaded** (hard cap, not configurable above 2), chooses models from
its hardware, enforces a **local resource policy**, and executes only **signed, typed commands**.
Node-initiated, outbound-only HTTP(S) — no inbound port is needed except the optional loopback status server.

## 2. Identity (CWE-321)
Ed25519 key; 32-byte seed stored hex in `identity_key_file` (created if absent). `peer_id` = first 40 hex chars of
`sha256(public_key)`.

### 2.1 Identity key file (CWE-732, CWE-59, CWE-367; NIST SP 800-57)
The seed is the node's signing secret, so every node handles the file the same way:
- **Content:** 64 hex characters; trailing whitespace (a newline from an editor) is ignored, anything else is refused.
  The file is at most 256 bytes. New files hold the 64 characters and a newline.
- **Create** (only when nothing is at the path): POSIX `open(O_CREAT|O_EXCL|O_NOFOLLOW, 0600)`; Windows `CreateFileW`
  with `CREATE_NEW` and the security descriptor `D:P(A;;FA;;;<user SID>)(A;;FA;;;SY)` (a protected DACL: nothing
  inherited, full control for the account the node runs as and SYSTEM only), applied atomically at creation. Neither
  opens or follows anything already at the path, so a planted link (even a dangling one) is refused. The seed comes
  from the OS CSPRNG; the file is flushed to disk before the key is used, and deleted again if writing fails.
- **Load:** the checks and the read use one open handle, so the checked file is the read file. It must be a regular
  file. On Windows it is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and a reparse point (symlink, junction) is refused.
- **Permissions on load:** POSIX: no group or other bits. Windows: every allow entry of the DACL names the node's
  account, SYSTEM or Administrators (the OpenSSH private-key rule); deny entries are fine; a NULL DACL or any other ACE
  type is unsafe. An unsafe file owned by the node's account (Windows: or by Administrators, the owner of files made
  by elevated processes) is tightened (POSIX `0600`, Windows the descriptor above) with a warning to rotate the key if
  other accounts could have read it. An unsafe file owned by anyone else is refused (deny by default).
- Any other open error (permission denied, a directory, a device) stops the node at start. Where the language allows
  it, the seed and its text are wiped from memory after use.

## 3. Wire protocol (JSON over HTTP/1.1; bytes are hex unless suffixed `_b64`)
| Step | Request | Response |
|---|---|---|
| 1 | `POST /v1/node/hello` `{protocol_version:1, protocol_min?, protocol_max?, identity:{peer_id, public_key_hex, key_algorithm:"ed25519"}, client_nonce_hex(32B)}` | `{gateway_id, server_nonce_hex(32B), protocol_version}` |
| 2 | `POST /v1/node/auth` `{peer_id, signature_hex}` | `{session_token, features?:[...]}` |
| 3 | `POST /v1/node/capabilities` `Capabilities` | `{}` |
| 4 | `POST /v1/node/heartbeat` `{status: WorkerStatus, wait_ms?}` | `{commands:[SignedEnvelope…], held?}` |
| 5 | `POST /v1/node/events` `{job_id, event, seq?}` | `{}` |
| 6 | `POST /v1/node/command_result` `{command_id, ok, error?:{code,message}, capabilities?}` | `{}` |

Steps 3-6 send `Authorization: Bearer <session_token>`. HTTP 401 ⇒ node re-runs steps 1-3. Failures ⇒ exponential backoff
(1 s → 60 s, with jitter; section 11), never crash. Heartbeat interval default 5 s; the heartbeat response is the command channel.

**Instant pickup** (optional; added 2026-11-12 for the Go node and the Go gateway; the Python, TypeScript, Rust and C++ nodes since 2026-11-15, so every node language sends `wait_ms`). Without it a command waits for the node's
next heartbeat, up to one interval. A node may send `wait_ms`, a whole number of milliseconds (the Go node sends its
interval, at most 10000). A gateway that supports it answers at once when a command is waiting, and otherwise holds the
request until one is queued or `wait_ms` has passed (the Go gateway also caps the hold at 10 s and at a third of its
heartbeat timeout, so a held node never looks offline), and adds `held: true`. After a held answer the node sends its next
heartbeat at once; housekeeping that ran on every heartbeat (Reconcile, section 5; auto_load) then runs at most once per
interval. A node must still sleep out the interval when `held` comes back early with no command, so a faulty gateway
cannot make it spin, and must cut a held request short when shutdown begins. A gateway may treat a node that closes its
held request as departed: no new work until its next heartbeat, and work waiting for it fails over (the Go gateway
does). Gateways that do not know `wait_ms` ignore it and answer at once without `held`; nodes that do not send it are
never held. Both keep the old behaviour.

**Engine demand** (optional; added 2026-12-07, NR-7). A Go gateway adds `engine_demand: {ollama, nexus}` (shares in
[0, 1], rounded to 0.01) to the heartbeat answer of a node whose native NEXUS models it routes. A dual-engine node
uses it to weigh its slot split and then sends `slots` on its `ollama` and `nexus-native` lanes; it refuses a
run_inference over an engine's slots as `resource_exhausted`. Nodes that do not know the field ignore it
([dual-engine-slot-split.md](../../docs/features/dual-engine-slot-split.md)).

**Dev-Orchestrator slot state** (optional; added 2026-12-06, ADR-039 M3d). A Dev-Orchestrator (a Go gateway with
`GATEWAY_ROLE=dev-orchestrator`) adds `orchestrator_slot: {state, pool, tools}` to the heartbeat answer of a node that
signed in without the enrollment token: `state` is `held`, `measuring` or `standby`, `pool` the model pool place held
(`""` = none) and `tools` the sandbox OSes it holds tools places for. It is informational; nodes that do not know it
ignore it. A slot that ends is signalled by the session ending (HTTP 401), after which the node signs in again
([dev-orchestrator.md](../../docs/features/dev-orchestrator.md)).

**Heartbeats while busy** (added 2026-11-17 after the first real-model load runs, where nodes' heartbeats came about
20 s late while a model ran and the gateway failed their jobs). A node SHOULD keep heartbeating on schedule while it runs
jobs: reads of the backend's status (Ollama `/api/tags`, `/api/ps`) on the heartbeat loop and in the policy check before
a job is acknowledged are bounded (all five nodes: 2 s), and after a timeout the node uses its last good
reading (at most 60 s old) instead of waiting. While it has no usable reading (first read, or the last one is older
than 60 s) the read gets a longer bound (30 s), since there is nothing to fall back on: a backend with many installed
models can take over 2 s to list them (seen on the PC, 2026-11-21). A node SHOULD also share status reads: callers
that ask while a read of the same path runs wait for it, and an answer younger than 500 ms is reused (the Go node),
because a shared backend may be rate-limited (ollama-guard: 20 requests a second for every node behind it). After the
node itself loads, unloads, pulls or deletes a model it reads again at once. A node SHOULD keep at most one read of
each status path in flight: a caller that stops waiting leaves the read running, and later callers join it, because a
read the node gave up on still holds a slot at a guard or proxy in front of the backend (PC run, 2026-11-22). A `429`
or `503` answer to a status read is load, not an outage: the last good reading is used, as for a timeout. A failed `/api/ps` read means "unknown",
not "nothing loaded": auto-load skips that round. Any other backend error is reported at once as before. A status read
that times out after the backend took the connection means "busy", not "gone": a node that fails fast on a backend it
cannot reach (a refused connect or a failed lookup) MUST NOT treat such a time-out as unreachable, and MUST NOT answer
from its last reading while it holds the backend for unreachable. A gateway SHOULD
count every authenticated request of a node (job events, command results, heartbeats) as proof that it is connected, and
give a node that is running a job it acknowledged at least its heartbeat timeout before taking it for gone; the Go
gateway does both.

**Auth signature** over `"P2PNODE-AUTH-V1" ‖ client_nonce ‖ server_nonce ‖ utf8(gateway_id)`.
The node refuses to proceed if `gateway_id` ≠ configured `gateway_id`.

**Capabilities** (`mode` ∈ PUBLIC|PRIVATE|TRUSTED|ADMIN_ONLY|DISABLED): `{peer_id, node_name, cpu_cores, system_ram_bytes,
devices:[{index,vendor,model,vram_total_bytes,vram_free_bytes,backend}], max_loaded_models, loaded:[{digest,name,vram_bytes}],
mode, recommended_models:[name], compression:["gzip"], limits?:{max_concurrent_jobs, rate_limit_per_min}}`.
`limits` (all five nodes since 2026-11-15) are the node's own section 7 limits as whole numbers. The Go gateway sends no
more jobs than they allow (in flight, and a mirror of the token bucket), so a node is rarely handed work it must refuse;
the node still enforces its own limits whatever the gateway does.
Optional model sizes (Go node, added 2026-12-06, ADR-039 M3): each `loaded` entry (capabilities and heartbeat
`status.loaded`) may carry `params_b`, the model's size in billions of parameters as the node's own backend reports it
(`/api/show`: `general.parameter_count`, else `details.parameter_size`), and the capabilities may carry
`model_class: {model, params_b, class}` for the biggest one (`class` small < 30B, medium < 600B, big). The node works
these out itself, so its owner sets no class. A gateway uses them only to choose a Dev-Orchestrator slot pool and
measures the class before using the slot; older gateways ignore them.
Optional `quantities` (Go node, added 2026-12-26, OMS-N2): `{vram, ram, bandwidth, latency}`, each a text with its unit, for
example `{"vram": "24GiB", "ram": "64GiB", "bandwidth": "12.5MB/s", "latency": "20ms"}`. `vram` is the largest single device.
Units: `B kB KB MB GB TB KiB MiB GiB TiB bit`, `ns us µs ms s min h d`, and one of each for a rate. A gateway that reads the
field answers 400 to a wrong dimension, an unknown unit, a bare number or an unknown name (CWE-1284); `vram` and `ram`
can only lower the byte fields. Older gateways ignore it; a node that leaves it out is treated as before.
Optional `platform`: the capability record v1 read from `platform_file` (section 10), sent unchanged. The Go gateway
validates it field by field and uses it only as a routing hint (`docs/features/peer-capabilities.md`).
Optional `sandbox` (all five nodes, when `sandbox_socket` is set and the runner answers): the runner's own
`GET /v1/sandbox/info` record `{version, network, limits{max_wall_s, max_steps, ...}, features, platform}`, to which the
node adds `node_features` (what the node itself handles: `inputs_v1` for inputs by reference, `workspace_v1` for
snapshots of a project copy when its workspace manager is on). The Go gateway sends
`run_job` only to a peer whose record has `network: "none"`, a `run_job` with `inputs` only when both `features` and
`node_features` list `inputs_v1` (`docs/features/sandbox-runner.md`), and one with `workspace` only when both list
`workspace_v1` and `limits.max_workspace_files` and `limits.max_workspace_bytes` are at least 1
(`docs/features/sandbox-workspace-tools.md`). The node re-sends its capabilities within 30 s
when the runner appears or goes away.
The record may carry `isolation` (added 2026-11-16, ADR-028; TandemForge's host runner sends `host-os` or `policy-only`
since 2026-11-17, and the Go gateway enforces the rules below): `container` (a container with no
network, read-only root, no capabilities, non-root, cgroup limits; a record without the field means `container`),
`host-os` (a host runner inside an OS sandbox whose self-test passed) or `policy-only` (a host runner with command
lists and path checks only, which must report `network: "host"`). Any other value makes the record invalid, and the
gateway sends no code to that peer. A gateway sends code to a `host-os` peer only with `GATEWAY_ACCEPT_HOST_RUNNERS`,
to a `policy-only` peer only with `GATEWAY_ACCEPT_POLICY_ONLY_RUNNERS` as well, and code with `origin: public_network`
to either only with `GATEWAY_PUBLIC_HOST_CODE`; all three default to off (`docs/features/tandemforge-interop.md`).
A Windows runner may also carry `backend` and `backends` (added 2026-11-30, with the Codex Windows sandbox helper):
`backend` is the sandbox in use, one of `vm` (the Windows VM, isolation `container`), `appcontainer`, `codex-elevated`
or `codex-restricted` (all three on the host, isolation `host-os`); `backends` lists every one the node can serve and
must hold `backend`. A value outside the list, a backend that does not match the isolation, or a backend on a
non-Windows runner makes the record invalid. A record without the field is read as `vm` (container) or `appcontainer`
(host-os). The Go gateway never sends code to a `codex-restricted` runner, and places a Windows project copy only on a
backend the project allows (`docs/features/node-workspace-sync.md`, "Windows sandbox backends").
A Linux container runner may carry `copy_kind: "universal"` (added 2026-11-30, ADR-035 U2; `P2P_SANDBOX_COPY_KIND`):
it is the universal sandbox container. The Go gateway places a project's universal copy only on such a runner and no
other copy there. Any other value, or the field on a runner that is not a Linux container, makes the record invalid.
Optional `features` (since 2026-11-12): node-level features outside the sandbox. `embed_v1` means the node answers the
`embed` command (section 3.2); a gateway sends `embed` only to a node that lists it. `model_info_v1` (since
2026-11-12; all five nodes) means the node answers `model_info` (section 3.2, "Model metadata"). `licence_pool_v1`
(Go node, since 2026-12-06, LIC-10b) means the node runs a `run_inference` body that carries `licence_pool`
(section 3.2) without the listed model parts; it is listed only while the node's engine is a forced NEXUS proxy that
lists the same feature, and may appear or go with the next capabilities update.
**WorkerStatus**: `{cpu_util_pct, gpu_util_pct, temperature_c, vram_free_bytes, loaded:[…], active_jobs}`.
Optional `net` (Go node, when `web_socket` is set, the web runner answers and it reports `network: "internal"`): the
runner's own `GET /v1/web/info` record `{version, network, tools["web_fetch"], limits{max_url_bytes, max_body_bytes,
max_text_bytes, max_links, max_redirects, timeout_s, max_concurrent}}`, sent unchanged. A runner that reports any
other network (it has a route of its own to the outside) is not advertised (`docs/features/web-fetch.md`), with one
exception (2026-12-07, ADR-057 NB7): `network: "unconfined"` (the desktop's unsandboxed native web runner) is
advertised when the node's config has `web_allow_unconfined: true` (requires `web_socket`), and a gateway uses it
only with `GATEWAY_NET_ACCEPT_UNCONFINED=true` (`docs/features/native-web-tools.md`).
Optional `compose` (Go node, since 2026-11-12, when `compose_socket` is set and the compose broker reports
`network: "none"` and `engine.ok: true`): the broker's own `GET /v1/compose/info` record `{version, network,
tools["compose_up_test"], engine{ok, version, api_version, min_version}, limits{...}, registries[]}`, sent unchanged
(`docs/commands/p2pcompose.md`). A broker with a network or without a usable engine is not advertised.

### 3.1 SignedEnvelope
`{payload_b64, signature_hex, gateway_id, issued_at_unix, expires_at_unix, nonce_hex}`; payload = UTF-8 JSON `GatewayCommand`.
Signed bytes = `"P2PNODE-CMD-V1"(14 ASCII) ‖ u16be len(gateway_id) ‖ gateway_id ‖ i64be issued ‖ i64be expires ‖
u16be len(nonce) ‖ nonce ‖ payload`.
Verification order (fail closed, each failure is a distinct error): well-formed fields → trusted `gateway_id` → TTL
(`expires-issued` ≤ 300 s) → not from future (skew 30 s) → not expired → Ed25519 signature → nonce not replayed (bounded
cache, 4096) → policy.

Well-formed fields (CWE-20, CWE-1287; vectors `envelope_cases`), else `invalid_argument`:
- The six fields above are required, under exactly these keys. A missing or `null` field is `invalid_argument`, never
  read as `""` or `0`. `command_id` is optional and only labels the result.
- `gateway_id`, `nonce_hex`, `signature_hex` and `payload_b64` are strings. `issued_at_unix` and `expires_at_unix` are
  JSON integers in the signed 64-bit range: not strings, booleans or numbers with a fraction.
- Hex has an even length and only `0-9a-fA-F` (no spaces). `payload_b64` is canonical standard base64: `=` padding,
  zero padding bits, no whitespace or line breaks.
- A present but wrong value is not a parse error: an empty `signature_hex` or a nonce shorter than 8 bytes is
  `bad_signature`.

The TTL check runs before the signature check, on unauthenticated values, so `expires - issued` must be computed
without overflow (CWE-190): `expires <= issued` is `ttl_too_long`, and otherwise the difference is taken as an unsigned
64-bit value. The replay cache keys on the decoded nonce bytes (or their lower-case hex), never on the received text:
hex is case-insensitive, so `A1B2…` and `a1b2…` are the same nonce and the second one is a `replay` (CWE-294).

### 3.2 GatewayCommand
`{command_id, type, <body>}` where type is one of (closed set — the node itself never runs a shell, a program or a
file operation for a command):
`load_model{model:{name,digest}}`, `unload_model{digest}`,
`run_inference{job_id, model_digest, prompt | prompt_gzip_b64, options{max_tokens,temperature,context_tokens,
top_p?,top_k?,seed?,stop?}, messages?, tools?, format?, think?, files?[{name, gzip_b64, sha256}], origin?,
gateway_request_id?}` (section 12; `top_p` 0..1, `top_k` integer 0..1000, `seed` integer |seed| <= 2^53, `stop` up to
16 strings of at most 200 bytes, `think` a boolean; added 2026-12-07, Go node: a value out of range is left out, never
passed to the backend; nodes that do not know a field ignore it),
`cancel_job{job_id}`, `health_check{}`,
`run_job{job_id, wall_s, steps[{argv[], cwd?, timeout_s?}], files?[{name, gzip_b64, sha256}],
inputs?[{path, sha256, bytes, file_id}], input_grant?, env?{}, collect?[], stop_on_failure?, origin?}`, `cancel_run{job_id}`,
`eval_job{job_id, model_digest, tasks[{id, prompt}], max_tokens}` (idle work, section 10; all five nodes).
`web_fetch{request_id, url, links?, origin?}` (Go node only so far; below).
`compose_up_test{request_id, compose, check?{service, command?}, timeout_s?, origin?}` (Go node only, since
2026-11-12; below).
`embed{request_id, model_digest, input[], truncate?, dimensions?, options?{context_tokens}, origin?}` (all five
nodes; below).
`model_info{request_id, model_digest, origin?}` (all five nodes, since 2026-11-12; below).
`media_job{job_id, kind, prompt, width?, height?, steps?, seed?, speed?, duration_s?, consent_id?, origin?}` (Go node
only, since 2026-12-07, ADR-062; below).
`session_open{session_id, wall_s?, idle_s?, files?, inputs?, input_grant?, env?, workspace?, origin?}` and
`session_op{session_id, op, proc_id?, argv?, cwd?, timeout_s?, data?, close_stdin?, offset?, max_bytes?, wait_ms?, origin?}`
(process sessions; Go and Python nodes; below).
`messages`/`tools` are OpenAI/Ollama chat-style (agentic/tool-call friendly); `tools` are forwarded to Ollama `/api/chat`
and `tool_calls` come back in events. `format` (optional, since 2026-11-11) is a JSON Schema object for the answer, forwarded to Ollama `/api/chat` as `format` (structured outputs); a node MUST drop it, not fail, when it is not an object, is larger than 16 KiB as JSON or nested deeper than 8 levels (CWE-400: Ollama compiles it into a grammar), and a node that does not implement it ignores it. Implemented in the Go and Python nodes; the Rust, TypeScript and C++ nodes ignore it. `origin` ∈ public|owner|trusted|admin (default `public`).

Model commands (`load_model`, `unload_model`; all five nodes since 2026-11-12; in Rust and C++ the CLI starts the
worker, and a node used as a library without it runs them inline): a pull can download for many minutes and loading a large model takes a while,
so a node SHOULD NOT run them on its heartbeat loop, or it stops heartbeating and the gateway takes it out of routing
until the command ends. The node queues each verified model command for one background model worker and goes on with
the loop. The worker runs them one at a time, **in the order received**, and the policy check (section 4, the
allow-list, the model cap, memory and the disk quota of section 4.1) runs when a command's turn comes, so an
`unload_model` ahead of a `load_model` frees its slot as before. A Go node with several upstreams in `main-first` mode
refuses `unload_model` from a standby upstream with `resource_exhausted` / `main upstream busy` while the main one has work
(since 2026-12-26; checked on receipt and again when the command runs). At most 8 commands wait behind the running one; one
more is refused with `resource_exhausted` / `model queue full` (CWE-770). After shutdown began no queued command starts
(`unavailable` / `shutting down`), and a running pull stops at its next progress line with the same answer; the node
waits for the worker as long as for running jobs (section 11). Work on the heartbeat loop never waits for the worker:
enforcing `max_loaded_models` skips a round while a model command runs. A running model command counts as real work for
idle-time self-training (section 10: not idle, and a running `eval_job` stops with `aborted` / `preempted`). The
gateway learns a load's outcome from its `command_result`, as before, and routes only to models a heartbeat reports
as loaded, so it never needs the command to finish within one heartbeat.

Embeddings (`embed`; all five nodes, listed as `embed_v1` in capabilities `features`): embedding vectors from a
loaded model, for the gateway's `/v1/embeddings`, `/api/embed` and `/api/embeddings` routes and the context pool's dense
retrieval. The node applies the **same policy as `run_inference`** (mode, origin, allow-list, the model must be loaded,
CPU/RAM/GPU limits, `context_tokens`, the public-network gate), so embedding is never a way around a rule that blocks a
chat. Bounds: `request_id` matches `^[A-Za-z0-9_-]{1,64}$`; `input` holds 1-256 non-empty strings of at most 8 MiB
together (token arrays are refused); `dimensions` is a whole number 1-65536; anything else is `invalid_argument`. An
embed request counts as a job (`max_concurrent_jobs`, the rate limit of section 7, shutdown and the idle detector), runs
off the heartbeat loop and gives the backend 120 s. The node calls Ollama `/api/embed` with its own model name and only
`input`, `truncate`, `dimensions` and `options.num_ctx`, reads at most 64 MiB, and accepts the answer only with exactly
one vector per input, equal lengths 1-65536 and finite values that fit a float32 (`internal` otherwise), and at most
32 MiB of vectors in total (`resource_exhausted`). A backend error is `unavailable`. The answer is
`command_result{ok:true, embed:{dims, vectors_b64[], prompt_eval_count}}`: one standard base64 string of `dims`
little-endian float32 values per input, in input order. Error messages are fixed and never echo the text or the
backend's error (CWE-209, CWE-532).

Media jobs (`media_job`; Go node only, added 2026-12-07, ADR-062 MJ1): a picture, speech or music file made by the
node's local NEXUS runtime (native lane). Off unless node.json lists `media_kinds`; the node then sends capabilities
`media{v:1, kinds[], signing_key{alg:"ed25519", key_id, public_key}}` while the native lane is up and the runtime's
`GET /v1/nexus/production/signing-key` answer is valid (`key_id` = first 16 hex of SHA-256 of the 32-byte key). Bounds,
the same as the gateway's: `job_id` `^mj_[0-9a-f]{16}$`; `kind` one of the listed kinds (else `failed_precondition` /
`media_kind_off`); `prompt` 1-4096 characters after trimming, no control characters except newline and tab; image
`width`/`height` multiples of 64 from 64 to 768 (default 512), `steps` 1-8 (default 1); speech `speed` 0.5-2; music
`duration_s` 1-30 (default 10); `seed` 0..2^53; `consent_id` `^consent-[0-9a-f]{32}$`. The node runs the locked
child-safety prompt rule itself (`invalid_argument` / `ms-child-safety-block`, no runtime call), counts the job against
`max_concurrent_jobs` and the rate limit, stops it on `cancel_job{job_id}` or shutdown (`cancelled` / `unavailable`)
and after 5 minutes. It calls `POST /v1/nexus/image/generate` (task `text-to-image`), `POST /v1/audio/speech` (WAV,
voice `media_voice`) or `POST /v1/nexus/audio/generate` (task `text-to-audio`), reads at most 24 MiB, and accepts only
a PNG (at most 8 MiB, the asked size) or WAV (at most 16 MiB) carrying a `nexus-synthetic-mark/1` mark whose payload
digest matches and whose Ed25519 signature verifies with the reported key (`internal` / `output_refused` otherwise).
Runtime answers map to fixed words: 400/413/422 or `ok:false` -> `invalid_argument` / `nexus_refused`, 401/403/451 ->
`permission_denied` / `nexus_refused`, 404/501/503 -> `failed_precondition` / `media_backend_missing`, 429 ->
`resource_exhausted` / `nexus_busy`, others -> `unavailable`. The answer is
`command_result{ok:true, media:{format: "png"|"wav", data_b64, sha256}}`. Role: a model command (a tools node refuses
it). Guide: `docs/features/media-jobs.md`.

Tool jobs (`media_job` with `kind: "flow"`; Go node only, added 2026-12-26): `{job_id, kind, flow, inputs?: {name:
base64}, origin?}`. The node reports the ready tools as `media.tools[]` (the wire `kinds` never holds `flow`; a gateway
derives it from `tools`). The flow has format `nexus-media-flow-v1`, at most 32 steps of offered tools and 8 inputs of
16 MiB together. The node applies the child-safety text rule to the flow's texts, runs it through the runtime with
`keep: false`, waits at most 15 minutes and cancels the runtime job on `cancel_job`. Answer:
`command_result{ok:true, media:{results:[{name, format: "png"|"wav"|"txt"|"json", data_b64, sha256}]}}`; every picture
and sound carries a signed AI mark or edit mark (`nexus-edit-mark/1`).

Model metadata (`model_info`; all five nodes, listed as `model_info_v1` in capabilities `features`): a small record of
a loaded model's metadata for the gateway's `POST /api/show`, so clients can read the family, size, quantization,
capabilities and context length of a model that lives only on contributor nodes. The node applies the **same policy as
`run_inference`** (mode, origin, allow-list, the model must be loaded, limits, the public-network gate). `request_id`
matches `^[A-Za-z0-9_-]{1,64}$` (`invalid_argument` otherwise). At most 2 run at once (`resource_exhausted`), off the
heartbeat loop, with a 10 s backend deadline; after shutdown began the answer is `unavailable`. The node calls Ollama
`/api/show` with only `{"model": <its own name>}`, reads at most 4 MiB (a backend error is `unavailable`), and sends
only this allow-list (anything else is dropped, never an error):
`command_result{ok:true, model_info:{details{format, family, families[], parameter_size, quantization_level},
model_info{...}, capabilities[]}}`, where `format` matches `^[a-z0-9_]{1,16}$`, `family` and each of at most 8
`families` `^[A-Za-z0-9_.-]{1,32}$`, `parameter_size` `^[0-9]{1,6}(\.[0-9]{1,3})?[KMBT]?$`, `quantization_level`
`^[A-Za-z0-9_]{1,16}$`; `model_info` holds at most 16 entries: `general.architecture` (`^[a-z0-9_-]{1,32}$`),
`general.parameter_count` and `<arch>.context_length|embedding_length|block_count|attention.head_count|
attention.head_count_kv|feed_forward_length|vocab_size` as whole numbers 0 to 2^53; `capabilities` holds only
`completion`, `tools`, `insert`, `vision`, `embedding` and `thinking`, each once. Go node (LIC-7, 2026-12-05): when the
backend is a NEXUS runtime its `nexus_licence` report is passed as optional `licence_hint{id, source?, conflict?,
components[]{component, licence}}`, ids `^[a-z0-9][a-z0-9.+-]{0,63}$`, at most 16 components; the gateway shows it as
advisory only. A `run_inference` body may carry `licence_pool: {"exclude": [part ids]}` (LIC-10, sent only to nodes
listing `licence_pool_v1`): 1..=64 ids of 1..=128 characters `A-Z a-z 0-9 . _ : / @ + -`, no other key. A node that
lists the feature forwards the ids to its NEXUS proxy as `nexus_licence_pool` and refuses the job with
`invalid_argument` when the list is malformed or the proxy no longer honours it; nodes that do not list the feature
refuse every such body with `invalid_argument`. The modelfile, template, parameters,
license and tokenizer data are never sent (they can name paths on the node's machine, and are large; CWE-200,
CWE-400). The gateway checks the same rules again.

`run_job` (all five nodes; the Python node lists `inputs_v1` and `sessions_v1` in `node_features`, plus `workspace_v1` when `workspace_root` is set (since 2026-11-17; without it it refuses `workspace` with `failed_precondition`); the TypeScript, Rust and C++ nodes list no `node_features` and refuse `inputs` and `workspace` with `failed_precondition`; `docs/features/sandbox-runner.md`): the node does **not** run it. Without
`sandbox_socket` it answers `permission_denied` / `sandbox_disabled`. With it, the node applies `mode` and the same
origin rule as `run_inference` (`DISABLED` ⇒ `disabled`, origin not served ⇒ `origin_denied`), allows one job at a time
(`resource_exhausted`), and passes the gateway's **SignedEnvelope unchanged** to the p2psandbox runner
(`POST /v1/sandbox/run {"envelope": …}` on the Unix socket). The runner verifies the envelope again with its own replay
cache, so neither the node nor a job can make it run anything the gateway did not sign. The node then sends
`command_result{ok:true, result:{evidence, artifact_zip_b64?}}` (`evidence.artifact` is
`{name, bytes, sha256, files:[{path, bytes, sha256}], skipped, truncated}`, one `files` entry per archive member, sorted
by path; the gateway checks each one against the archive), or `ok:false` with one of the codes
`invalid_argument, permission_denied, unauthenticated, expired, replay, resource_exhausted, internal, unavailable`
(any other runner code becomes `internal`; the runner's message is kept only up to 200 bytes). The node bounds the
runner's answer at 96 MiB and waits at most `wall_s` + 30 s.

Inputs by reference (`inputs` with `input_grant`, a 64-hex grant token): before forwarding, the node checks the list
(at most 256 entries; `sha256` 64 hex, `file_id` 32 hex, `bytes` a whole number ≥ 0, total at most 64 MiB; otherwise
`invalid_argument`), downloads each file from the gateway's node listener `GET /v1/node/files/{file_id}` with the
session token and `X-P2P-Grant: <input_grant>` (the workspace-sync download, section 3.4: size cap, SHA-256 check,
retries after 429/503) into a private temporary folder, and sends the content as `input_data` (one standard base64
string per input, in list order) next to the unchanged envelope: `POST /v1/sandbox/run {"envelope": …, "input_data": […]}`.
A download refused (403), gone (404/409) or not matching its digest is `aborted` / `a run input changed or is no longer
granted`; any other failure is `unavailable` / `run inputs could not be downloaded`. The temporary folder is removed
after the job. The runner checks each entry against the signed `inputs` (count, order, exact size, SHA-256) and writes
them with `files`; both share one count, byte budget and path namespace, and `path` must be canonical.

Workspace snapshots (`workspace: {workspace_id, max_files, max_bytes}`, Go node and runner 0.3.0+, for the gateway's
sandbox workspace tools): the steps run on a copy of the project copy `workspace_id` that this node holds (section 3.4).
The node checks the field (`workspace_id` a workspace-sync copy id, `prj-` and 32 hex; `max_files` 1-65536 and
`max_bytes` 1-268435456, whole numbers; otherwise `invalid_argument`). Without a workspace manager it answers
`failed_precondition`. It then takes the copy's workspace lock (busy: `aborted` / `workspace is busy`), lists every
regular file of the copy (a missing copy is `not_found`; a link, special file or name the runner refuses is
`failed_precondition`; more files or bytes than signed is `resource_exhausted`), re-opens each as the file it listed and
checks it still has the listed size and SHA-256 (`aborted` if not), releases the lock, and sends the files as
`workspace_files` (`[{path, data}]`, `data` standard base64, in path order; an empty copy is `[]`) next to the unchanged
envelope. The copy itself is never written: changes the steps make stay in the sandbox. The runner refuses a signed
`workspace` without `workspace_files`, and `workspace_files` without a signed `workspace`; it checks the count and
decoded size against the signed bounds and its own `P2P_SANDBOX_MAX_WORKSPACE_FILES` / `_BYTES`, canonical paths, no
repeats and no path that is also a folder of another one (against `files` and `inputs` too), and reports
`evidence.workspace: {workspace_id, files, bytes, manifest_sha256}` (the workspace-sync manifest digest of what it
received). Snapshot content cannot be checked against a signed hash (the node holds the copy); it is self-reported.

`eval_job` (all five nodes; idle-time self-training, ADR-023; vectors `self_training`): a few short prompts for one model the node has
loaded, answered at temperature 0 and graded by the gateway. A node MUST refuse it with `permission_denied` /
`self_training_disabled` before any other check unless `self_training.enabled` is true and `kinds` lists `eval`
(section 10). It then MUST check, in this order: the body (`model_digest` 64 lower-case hex; 1 to 16 `tasks`, each
`id` matching `^[a-z0-9_]{1,32}$` (the whole string) and unique, each `prompt` 1 to 1000 bytes of UTF-8;
`max_tokens` a whole number 1 to 256; unknown keys are ignored; otherwise `invalid_argument`, vectors
`self_training.eval_job`); `mode` not `DISABLED` (`permission_denied` / `disabled`); the digest is one of its own
installed models (`not_found`) and allowed by `allowed_models` (`permission_denied` / `model_not_allowed`); the model
is loaded right now (`failed_precondition` / `model_not_loaded`: an eval never loads or unloads a model); no other
eval is running (`resource_exhausted` / `busy`); the node is `idle_ready` by its own readings, with the day's minute
budget not spent (`resource_exhausted` / `not_idle`). The work runs in the background, one prompt at a time through
the backend's plain generation call with `temperature` 0, a fixed seed and `num_predict` = `max_tokens`; no tools, no
files, no sandbox. It MUST stop within `preempt_s` with `aborted` and one of the messages `preempted` (an inference
job, a sandbox job or a model load started), `idle_lost` (an idle condition the job did not cause itself turned
false; CPU and GPU utilisation are not judged while the job runs; vectors `self_training.eval_stop`), `model_unloaded`
or `shutdown`. To do so the node looks for real work and shutdown every 100 ms and takes a full idle probe every
`preempt_s` ÷ 2 seconds, not less than 0.5 s and not more than 2 s apart (vectors `self_training.eval_probe`); it
ends the running backend request itself and does not wait for the next token. Each prompt has a 120 s deadline
(`unavailable` / `backend unavailable`). On success it answers
`command_result{ok:true, eval:{model_digest, outputs[{id, text}], duration_ms}}` with every `text` trimmed (leading
and trailing white space removed, the ASCII white-space characters at least), valid UTF-8 and at most 400 bytes: a
character the cut would split is dropped whole and the result is not trimmed again (vectors
`self_training.eval_answer`). A node stops reading an answer once 3200 bytes arrived. The time spent, whatever the
outcome, counts against `max_minutes_per_day`.

`cancel_run{job_id}` (all five nodes): the gateway sends it when it stops waiting for a `run_job` (client gone,
timeout, peer offline). Without `sandbox_socket` it answers `permission_denied` / `sandbox_disabled`. With it, the node
passes the **SignedEnvelope unchanged** to `POST /v1/sandbox/cancel` on the runner's socket in every `mode` (stopping a
job never starts work), and answers `command_result{ok:true, result:{cancelled: bool}}` (`false` when that job is not
running; the runner then remembers the id for 2 minutes, so a `run_job` that arrives later does not run), or `ok:false`
with one of the codes above and the fixed message `sandbox refused the cancel`. The job's own `command_result` then
carries `evidence.status: "cancelled"`.

`session_open` / `session_op` (Go and Python nodes; `docs/features/sandbox-sessions.md`): process sessions in the
sandbox runner. Without `sandbox_socket` both answer `permission_denied` / `sandbox_disabled`. With it the node passes
the **SignedEnvelope unchanged** to `POST /v1/sandbox/session/open` (adding `input_data` and `workspace_files` exactly
as for a `run_job`) or `POST /v1/sandbox/session/op`, and answers `command_result{ok:true, result:{session}}` or
`{ok:true, result:{...}}` with the runner's answer, or `ok:false` with a known code (`not_found` for a session that
ended, `resource_exhausted`, `failed_precondition`, `aborted`, ...) and the runner's short message. The node's `mode`
and origin rule apply to `session_open` and every `op` except `close` and `stop`, which end work and are accepted in
every mode. The node lists `sessions_v1` in `sandbox.node_features`; the runner lists it in `sandbox.features`.

`web_fetch{request_id, url, links?, origin?}` (Go node only so far; `docs/features/web-fetch.md`): the node does
**not** fetch the page. It sits on the volunteer's network, so a fetch made by the node could reach the LAN. Without
`web_socket` it answers `permission_denied` / `net_tools_disabled`. With it, the node applies `mode` and the same
origin rule as `run_inference` (`DISABLED` => `disabled`, origin not served => `origin_denied`), refuses a `url` that
is not a string of 1-2048 bytes (`invalid_argument`), allows 4 fetches at a time (`resource_exhausted`), asks the
runner for its info record before **every** fetch and refuses unless it reports `network: "internal"`
(`unavailable`), and passes the gateway's **SignedEnvelope unchanged** to the p2pweb runner
(`POST /v1/web/fetch {"envelope": ...}` on the Unix socket). The runner verifies the envelope again with its own
replay cache, so the node can withhold a fetch but cannot change one. `request_id` is `wf_` and 16-64 lower-case hex
characters; `links: true` asks for the page's links. The node answers
`command_result{ok:true, result:{url, status, content_type, title, text, links?[{text, url}], bytes, truncated,
redirect_to?}}` (at most 4 MiB as JSON; the text is data from the internet and MUST be treated as untrusted), or
`ok:false` with one of `invalid_argument`, `permission_denied`, `unauthenticated`, `expired`, `replay`,
`resource_exhausted`, `internal`, `unavailable`, `invalid_url`, `refused`, `timeout`, `unreachable`,
`unsupported_content_type`, `too_many_redirects`, a fixed message of at most 200 bytes, and, when the runner gave
one, `error_reason` (`[a-z_]{1,40}`: the runner's or the egress proxy's fixed word, for example `ip_literal` or
`private_address`). The node logs nothing about the URL.

`compose_up_test{request_id, compose, check?{service, command?}, timeout_s?, origin?}` (Go node only, since
2026-11-12; `docs/features/compose-broker.md`): the node does **not** talk to a Docker engine. Without
`compose_socket` it answers `permission_denied` / `compose_tests_disabled`. With it, the node applies `mode` and the
same origin rule as `run_job` (`DISABLED` => `disabled`, origin not served => `origin_denied`), refuses a command
without a `compose` object (`invalid_argument`), runs one test at a time (`resource_exhausted`), asks the broker for
its info record before **every** test and refuses unless it reports `network: "none"` and `engine.ok: true`
(`unavailable`), and passes the gateway's **SignedEnvelope unchanged** to the broker (`POST /v1/compose/test
{"envelope": ...}` on the Unix socket, at most 13 minutes). The broker verifies the envelope again with its own replay
cache and checks `compose` again with the gateway's allow-list. `request_id` is `ct_` and 16-64 lower-case hex
characters; `compose` is the sanitized document of `compose_check`; `timeout_s` is 30 up to the volunteer's limit
(default 300). The node answers `command_result{ok:true, result:{request_id, outcome, reason?, services[{name, image,
image_id?, state, health?, exit_code?, oom_killed?, logs, logs_truncated?}], check?{service, mode, exit_code?, output?,
output_truncated?}, skipped?, findings?, duration_ms, cleanup, engine}}` (the broker's answer, at most 2 MiB; logs
and output are text the test's containers wrote and MUST be treated as untrusted), or `ok:false` with one of
`invalid_argument`, `permission_denied`, `unauthenticated`, `expired`, `replay`, `resource_exhausted`, `internal`,
`unavailable`, `refused`, `timeout`, `pull_failed` (any other code of the broker becomes `internal`), the broker's
message when it is at most 200 bytes (else a fixed one), and `error_reason` (`[a-z_]{1,40}`). The node logs nothing
of the document. The Go gateway sends it from the tool `compose_up_test` (toolkit `compose-test`, `GATEWAY_COMPOSE_TESTS`,
since 2026-11-12) only to nodes whose capabilities carry a valid `compose` record, one test per node at a time, with
`timeout_s` no higher than the record's `limits.max_timeout_s`, and never passes the node's message on.

`space_open{space_id, kind, ...}` and `space_op{space_id, op, args}` (optional, Go node only, since 2026-12-26;
`docs/features/peer-spaces.md`): workspaces that stay. As with `compose_up_test` the node does not talk to an engine: it
applies `mode` and the origin rule, asks the broker for its info record, refuses unless that says `network: "none"`,
`engine.ok: true` and holds a `spaces` object, and passes the **SignedEnvelope unchanged** to the broker
(`POST /v1/spaces` on the Unix socket). The `compose` capability record then carries `spaces{max, free, kinds[], isolations[],
memory_mb, cpus, disk_mb, max_ttl_s, max_idle_s, max_snapshots, preview, data[]}`. A node without a broker, or whose broker
lends none, answers `permission_denied` / `spaces_disabled` and MUST NOT report the object. Results are data that a
stranger's program made and MUST be treated as untrusted.

`run_grant` / `run_grant_revoke` (optional, NR-10, added 2026-12-05; Go gateway with `GATEWAY_FOREMAN=on`): sent only
to approved nodes with `role: tools` whose capabilities `features` list `foreman_v1` (since 2026-12-06), no result
expected. `run_grant{grant_id, model, max_calls, max_tokens, width, expires_at, goal, workspace_id?}` (goal at most
16384 bytes; workspace_id is the node's copy of the grant's project, when the grant names one) (`grant_id` is `fg_` and 24 lower-case hex characters) lets the node run an agent loop and make model calls
with `POST /v1/node/model_call {grant_id, messages, tools?, options?}` on the node listener (node session token; the
same message, tool and option rules as `/api/chat`; no `model`, `workspace_id`, `session_id` or file ids). The answer is
`{object:"foreman.model_call", grant_id, job_id, message, done_reason, usage{prompt_tokens, completion_tokens}}`, or 404
(not this node's grant), 410 `grant_ended`, 429 `budget_exhausted` / `concurrency_limit`. `run_grant_revoke{grant_id}`
asks the node to stop; the gateway refuses the grant's calls either way. Nodes that do not support it ignore both.
When the loop ends the node sends `POST /v1/node/foreman_report {grant_id, status, steps, summary}` (status `done` |
`failed` | `stopped` | `budget`, summary at most 8192 bytes, once per grant); it ends the grant (later calls 410).
**Go node** (since 2026-12-06): config `foreman` (bool, default `false`) opts in and adds `foreman_v1`; the loop offers
the model only `list_files`, `read_file`, `search_text`, `find_files` and (unless read-only) `write_file` of the
fs-workspace toolkit, runs them through the checked `workspace_tool` path on `workspace_id`, at most 2 loops and 200
steps, the grant's expiry as deadline; it has no shell or run tool.
Grant-scoped test runs (added 2026-12-07): `run_grant` may carry `max_test_runs` (1..50; only with `workspace_id`; a
bad value refuses the grant). The node may then send `POST /v1/node/foreman_test {grant_id, framework, cwd?}`
(framework `cargo` | `go` | `make` | `npm` | `pytest` | `unittest`); the gateway runs its exec-sandbox `run_tests` on
the grant's copy and answers `{object:"foreman.test_run", grant_id, result}` (untrusted evidence), or 400, 403
`test_runs_not_granted`, 404, 409 `copy_changed`, 410 `grant_ended`, 429 `budget_exhausted` / `concurrency_limit`.
The Go node offers the model `run_tests` only for such grants, forwards only `framework` and `cwd`, and counts runs.
Foreman guardrail (Go node, added 2026-12-08, optional): config `foreman_guardrail {enabled, max_turns, max_tokens,
max_side_effects, approval_at}` (defaults off / 100 / 1,000,000 / 20 / `destructive`; `max_side_effects` -1 = none, i.e.
read-only loops; bad values refuse the config) checks every model tool call with the shared guardrail before it runs
(`write_file`, `run_tests` are `write`, the rest `readonly`). A call that needs approval is refused (`guard_approval_required`,
nobody approves an unattended loop); refusals come back to the model as `{"error":"guard_<code>"}`; each decision is
logged with its sequence number, verdict and chain hash ([agent guardrail](../../docs/features/agent-guardrail.md)).

**Numbered events** (`event_seq_v1`, optional; added 2026-12-12, Go gateway and Go node, PRC-B-01a). A gateway that lists
`"event_seq_v1"` in the auth answer's `features` drops a job event whose `seq` it already saw for that job. A node that
sees the feature numbers every event of a job, starting at 1 (`seq`, a whole number next to `job_id`), and may send an
event again, with the same number, after a network error, a 429 or a 5xx answer (the Go node waits 0.5, 1, 2 and 4 s,
terminal events included). This lets a gateway replica take over a stopped replica's session mid-job without a copy
being counted twice. A node must not send copies to a gateway that did not list the feature (it would count them, and the
job's `result_sha256` check would fail). Unknown `features` entries are ignored.

**Slot updates** (`slot_update_v1`, optional; added 2026-12-26, Go gateway and Go node). A node that serves several gateways
reports its free slots with each heartbeat, so after a job of one gateway the others counted it as full for up to one
interval. To a gateway that lists `"slot_update_v1"` in the auth answer's `features` the node posts
`{"slot_update": {available_slots, queued, standby}}` (nothing else in the body, no `job_id`) to `/v1/node/events` as soon as
it has a free slot for that gateway again. The three fields mean the same as in the heartbeat status, and the next heartbeat
replaces them. The gateway needs the session token and ignores fields that are missing or out of range. The message names no
other gateway and no job (CWE-200). It is sent once; a lost one does no harm.

### 3.3 JobEvent (`event` object)
`{type: queued|scheduled|model_loading|token|completed|error, token?, tool_calls?, reasoning?, result_gzip_b64?, result_sha256?,
tokens?, token_events?, load_duration?, prompt_eval_duration?, eval_duration?, prompt_eval_count?, done_reason?,
nexus_tokens?{original, packed, saved}, nexus_receipt?{execution_mode?, runtime_mode?, quality_tier?, prefix_hash?, elapsed_ms?, images_deduped?},
error?{code,message}}`. Error codes = proto
`ErrorCode` names (lower-case). Messages never leak internals.

**Complete answers** (`completed`; added 2026-11-12). `result_sha256` is the lower-case hex SHA-256 of the whole generated
text: exactly the concatenation of every `token` the node sent for the job, in order, so a node must send every token,
including the last ones when the backend's stream ends without a `done` chunk. `token_events` (optional; the Go node sends
it) is the number of `token` events the node sent for the job, tool-call events included. Each event travels in its own
request, so one can be lost; the gateway therefore checks the text it received against `result_sha256` and, when present,
the count against `token_events`. On a mismatch a non-streamed answer is rebuilt from `result_gzip_b64` when it was sent
and the count matches; otherwise the job fails as a node error (the gateway may try another node) and the client never
gets a cut-off answer as a success (CWE-354). A node that sends neither field is not checked.

**Reasoning** (`reasoning` in a `token` event; added 2026-12-07, Go node). A thinking model's reasoning text (Ollama's
`message.thinking`) travels in a `token` event with an empty `token` and a `reasoning` string; an event never carries
both. Reasoning is not part of the answer: it is not in `result_sha256` or `result_gzip_b64`, but its events count in
`token_events`. The gateway caps one job's reasoning at 2 MiB (more is dropped, not the answer) and gives it to OpenAI
clients as `reasoning_content` and to Ollama clients as `message.thinking`.

**Token batching** (2026-12-04, ADR-055). A `token` event's `token` is any non-empty run of generated text, one token or
many; the gateway concatenates them, so batching never changes `result_sha256`. A node sends a job's events one at a
time and in order (one request in flight per job). It should send the first token on its own (time to first token) and
then everything that accumulated while the previous event was in flight, so a job's token rate is not capped at
"tokens per event ÷ gateway round trip". The Go node does this with one sender per job: at most 512 tokens and 16 KiB of
JSON-encoded text per event (a single larger token is sent alone, never split), a tool-call event closes the batch
before it, and with a gateway on the same machine fewer than 8 tokens wait at most 25 ms for company. The gateway reads
an authenticated peer's `/v1/node/events` body with a limit of `max(GATEWAY_MAX_BODY_BYTES, 64 KiB)`, so a lowered client
body limit never fails a job with 413 (CWE-770: the bound stays fixed). Older nodes that send fixed small batches stay
valid.

**Backend timings** (optional, `completed` only; latency stage 0). `load_duration`, `prompt_eval_duration` and `eval_duration`
are copied from the backend's final (`done: true`) chunk: Ollama's model load, prompt evaluation and generation times, in
nanoseconds. A node sends a field only when the backend reported it as a whole JSON number in [0, 2^53−1] (so every language
holds it exactly), and sends it as an integer. Anything else (missing, negative, fractional, too large, a string or a boolean)
is left out, never clamped or guessed. A job that ends without a final chunk (the output-token cap stopped the stream) sends
none. The gateway treats all three as untrusted: it range-checks them again and uses them only for its latency metrics and
its generation-speed estimate; they are not passed on to clients (CWE-20).

**Prompt token count** (optional, `completed` only; Go node since ADR-038 E2, all five nodes since 2026-12-26). `prompt_eval_count`
is copied the same way from the final chunk when it is a whole number in [0, 10^9]. The Go gateway range-checks it
again (`nodePromptTokens`) and uses it for the prompt token count in usage and in the final Ollama-style chunk.

**Cut answers** (optional, `completed` only; all five nodes and the Go gateway, added 2026-12-26). `done_reason` is `"length"`
when the engine says so, or when the node itself stopped at its output limit. No other value is sent, and the gateway reads
every other value as an ordinary end. Clients then see `finish_reason: "length"` (or the word of their dialect).

**Requests the engine refuses** (Go node and Go gateway, added 2026-12-26). When the engine answers 400, 422 or 501 before the
first token, or fails on pictures or tools that the model cannot take by its own `capabilities`, the job ends with the error
`invalid_argument`. It says that the request is at fault, not the node: the gateway does not count it as a failure of the
node, tries the next one, and answers 400 `unsupported_request` when all refuse.

**NEXUS Engine token ledger** (optional, `completed` only; Go node only, added 2026-12-04, ADR-054 C2). When the call
was served by a NEXUS Engine proxy, `nexus_tokens{original, packed, saved}` holds the prompt tokens before and after
the proxy's context packing, read from its `x-nexus-original-tokens`, `x-nexus-packed-tokens` and
`x-nexus-tokens-saved` headers. A node sends it only when all three are whole numbers in [0, 10^9] with saved ≤ original,
and removes any field of that name from backend chunks first, so a backend body cannot forge it. The gateway checks the
values again and uses them for its metrics and, since ADR-061 NI1, on the job record of a `nexus-proxy` node's
answer for the job's own key (`GET /v1/jobs/{id}` field `nexus`, and `/v1/usage` monthly savings); they are never part
of an answer body (CWE-20).

**NEXUS answer receipt** (optional, `completed` only; Go node only, added 2026-12-07, ADR-061 NI1). `nexus_receipt`
holds what the NEXUS proxy or native runtime said about the answer in an allow-list of response headers:
`execution_mode` (`x-nexus-execution-mode`), `runtime_mode` (`x-nexus-runtime-mode`), `quality_tier`
(`x-nexus-quality-tier`), each a lower-case word of 1-24 characters matching `^[a-z][a-z0-9_-]{0,23}$`;
`prefix_hash` (`x-nexus-prefix-hash`, 64 lower-case hex); `elapsed_ms` (`x-nexus-elapsed-ms`, whole number up to one
day) and `images_deduped` (`x-nexus-vision-images-deduped`, whole number up to 100000). Invalid fields are dropped;
no valid field means no receipt. Like `nexus_tokens`, the node removes the field from every backend chunk first, and
the gateway checks it again. It never holds node identity.

**Job attestation** (optional, `completed` only; Go node, added 2026-12-21, NSR-33b; Python node the same day, `p2pnode/job_attest.py`). A node that can sign lists
`job_attest_v1` in capabilities `features`. For a paid job the gateway puts `attest_nonce` (32 lower-case hex, random
per job) in the signed `run_inference` command, and only for nodes that list the feature. The node then adds
`node_attest` to its `completed` event: the lower-case hex Ed25519 signature, made with its identity key (the key of
`hello`), over `"NEXUS-JOB-ATTEST-v1\0"` followed by `job_id`, `attest_nonce`, `model_digest` (all from the
command), `tokens` (decimal) and `result_sha256` joined with `"\n"`. A node signs only well-formed values and never
fails a job for this; no nonce means no signature (free jobs). The gateway verifies the signature with the key the
session proved, never trusts any other field name for it, and writes a co-signed record that pays the node's
contributor (gateway `pay_served.go`). Shared vector: `P2P-AI-Nodes/Go/internal/node/testdata/job-attest-vector.json`
(same file in the gateway's testdata).

### 3.4 Node workspace extension (optional; Go node, and the Python node in part)
Not part of the closed set above and not in `spec/vectors.json`: a node that does not implement it never advertises
it and answers these types `unknown_op`, and the gateway sends them only to a node that advertises them. The Go node
implements `workspace_*` and `archive_*` commands on folders under `workspace_root` (config key, absolute
path, default `<temp dir>/p2pnode-workspaces`). The Python node (since 2026-11-17, ADR-028 phase 5b) implements
`workspace_materialize`, `workspace_drop` and `workspace_prune` only, lists `features:["sync_v1", "prune_v1"]`, and is
off by default: it answers them `unknown_op` and lists no `workspace` until `workspace_root` is set; it also refuses a
materialize with `resource_exhausted` when all copies together would exceed `workspace_max_bytes`. Capabilities add
`workspace:{features:["sync_v1", "prune_v1", "delta_v1"], max_files, max_bytes, max_file_bytes}`, plus `"tools_v1"` and a
`tools` object while the workspace toolkit runs (`workspace_tool` below). Every one of these commands goes through
policy op `WORKSPACE` (section 4) before it runs.

`workspace_materialize{workspace_id, project_id, version, files:[{path, sha256, bytes, file_id}], total_bytes,
manifest_sha256, grant, origin}` builds an exact copy of a gateway workspace version:
- Refused with `invalid_argument` unless every path is canonical, relative and portable (no control characters, no
  `<>"|?*`, no Windows device names, no trailing dot or space, no duplicate ignoring case, no file used as a
  directory), `sha256` is 64 lower-case hex, `file_id` 32 lower-case hex, `grant` 64 lower-case hex, sizes are whole
  numbers, and `total_bytes` and `manifest_sha256` match the list; with `resource_exhausted` when the list exceeds the
  advertised limits.
- `manifest_sha256` = SHA-256 over, for each file in byte order of `path`: `path "\n" sha256 "\n" decimal(bytes) "\n"`.
- A file is copied from the current copy when that file has the same size and SHA-256; otherwise it is downloaded with
  `GET /v1/node/files/{file_id}`, headers `Authorization: Bearer <session_token>` and `X-P2P-Grant: <grant>`, reading
  at most `bytes + 1` bytes. 429/503 are retried (5 attempts, `Retry-After` up to 30 s); 401 ⇒ `unavailable` and the
  node re-registers; 403 ⇒ `permission_denied`; 404/409 ⇒ `aborted`; other ⇒ `unavailable`. A size or digest
  mismatch ⇒ `data_loss`.
- The tree is built in a hidden sibling folder and swapped in only when complete; on error the old copy is unchanged.
  Files are created exclusively with mode 0600. One materialize or drop per workspace at a time (else `aborted`).
- Success result: `{workspace_id, version, files, bytes, fetched, reused, manifest_sha256}`.

`workspace_drop{workspace_id, origin}` deletes the copy and its manifest file; success result `{}`.

`workspace_prune{keep:[workspace_id], origin}` (feature `prune_v1`; the gateway sends it once per node session, after
capabilities) deletes every copy under `workspace_root` whose id is not in `keep`: the folder `prj-<32 hex>`,
`.meta-<id>.json` (and its `.tmp-` file) and hidden `.sync-<id>-…`/`.old-<id>-…` folders. Nothing else is a candidate.
Every `keep` entry must match `prj-[0-9a-f]{32}` and there are at most 10000, else `invalid_argument` and nothing is
deleted. A copy whose materialize or drop is running is skipped. Runs before the next command of the same heartbeat.
Success result: `{removed, kept, busy}`.

`workspace_delta{workspace_id, project_id, version, manifest_sha256, grant, max_changes, max_bytes, max_file_bytes,
origin}` (feature `delta_v1`) sends the changes made to a copy back to the gateway; the copy itself is not changed:
- Refused with `invalid_argument` unless `workspace_id` matches `prj-[0-9a-f]{32}`, `grant` and `manifest_sha256` are
  64 lower-case hex, `version` is a whole number and the three limits are positive whole numbers (each capped by the
  node's own limits); with `aborted` when the copy's materialize, drop or delta is running, or when its
  `.meta-<id>.json` does not hold exactly `version` and `manifest_sha256`; with `not_found` when there is no copy.
- The copy is walked without following links. Any entry that is not a folder or a regular file, any path that would
  be refused by `workspace_materialize`, two names that differ only in case, or a file that is also a folder ignoring
  case ⇒ `failed_precondition`, before anything is sent. A file must still be the same file (same inode and size)
  when it is opened, else `aborted`. More files or bytes than the node's limits ⇒ `resource_exhausted`.
- A file is a change when its path is not in the manifest or its size or SHA-256 differs; a manifest path that is gone
  is deleted. More than `max_changes` changes plus deletions, a changed file over `max_file_bytes`, or changes over
  `max_bytes` in total ⇒ `resource_exhausted`.
- Each change is sent with `POST /v1/node/files`, headers `Authorization: Bearer <session_token>`, `X-P2P-Grant:
  <grant>`, `X-Content-SHA256: <sha256>`, `X-P2P-Path: <path, percent-encoded>`, `Content-Length: <bytes>`; the answer
  is `200 {file_id}` (32 lower-case hex). 429/503 are retried as for downloads; 401 ⇒ `unavailable` and the node
  re-registers; 403 ⇒ `permission_denied`; 409 ⇒ `aborted`; 413/507 ⇒ `resource_exhausted`; 415 ⇒
  `failed_precondition`; 400 ⇒ `invalid_argument`; other ⇒ `unavailable`.
- Success result: `{workspace_id, version, base_manifest_sha256, manifest_sha256, files, bytes, changes:[{path,
  file_id}], deleted:[path]}`, where `manifest_sha256` is the digest (as above) of the whole tree that was walked.

`workspace_tool{workspace_id, tool, arguments, timeout_ms?, origin}` (feature `tools_v1`; Go config block `mcp_host`,
off by default) runs one tool of the node's built-in MCP toolkit in one workspace folder. While the toolkit runs,
capabilities add `workspace.tools:{toolkit, version, manifest_sha256, read_only, network_isolated, tools:[{name,
write}]}` (write tools are left out when `read_only`). The toolkit is `fs-workspace` 1.4.0: `list_files`, `stat_file`,
`read_file`, `search_text`, `find_files`, `file_info`, `extract_text`, `workspace_snapshots`, `workspace_diff` (read-only) and `write_file`, `make_directory`, `move_path`, `delete_path`,
`workspace_snapshot`, `workspace_restore`, `workspace_snapshot_drop`; argument schemas
are the MCP `inputSchema` of each tool (guide `docs/features/node-workspace-tools.md`).
- Snapshot tools (1.3.0; `workspace_diff` 1.4.0, which compares the workspace with a snapshot and changes nothing;
  guide `docs/features/workspace-snapshots.md`) keep up to 4 copies of a workspace's files in
  `.snap-<workspace_id>` under the workspace root. They are refused with `failed_precondition` unless `workspace_id` is a
  project copy (`prj-<32 hex>`). The node deletes that folder on `workspace_drop`, on `workspace_prune` (also when only
  the folder is left) and after every successful `workspace_materialize` of that workspace.
- Refused with `invalid_argument` unless `workspace_id` matches `[A-Za-z0-9][A-Za-z0-9._-]{0,79}` and does not start
  with `.`, `tool` is in the pinned manifest, `arguments` is an object, and every path argument is a canonical portable
  path as for `workspace_materialize` (or `""` where the tool means the workspace itself) not using the reserved prefix
  `.p2p-tmp-`; `resource_exhausted` when `arguments` encode to more than 4 MiB; `permission_denied` for a write tool on a
  read-only node; `not_found` when the folder does not exist or is a link; `unavailable` when the toolkit is not running
  or the workspace's materialize, drop, delta or another tool call is running.
- The deadline is `timeout_ms` (at least 1000) capped by `mcp_host.call_timeout_s`; when it passes the node sends MCP
  `notifications/cancelled` and answers `deadline_exceeded`.
- Success result: `{workspace_id, tool, is_error, untrusted: true, structured | text}`. A tool that ran and failed is
  `ok: true` with `is_error: true` and `structured.error{code, message}`. `untrusted` means the result is data for the
  model, never instructions.

### 3.5 Discovery, suggest mode (optional; all five nodes, ADR-021)
`p2pnode --discover` (needs `discovery: "suggest"`) asks each directory for `GET /v1/adverts`, verifies every record
(format and checks in `docs/features/decentralized-protocol.md`: Ed25519 over canonical JSON, id derived from the key, `seq`,
24 h maximum lifetime, https-only public endpoints, unknown fields refused), drops denylisted gateways, `closed`
enrollment, regions not in `discovery_allow_regions`, and (with `discovery_require_terms`) gateways without a terms URL,
then probes each remaining gateway `discovery_probes` times with `GET <probe>?nonce=<32 hex>` and keeps the **median
round trip measured by the node**. A probe answer must echo the nonce, name the gateway and verify under the advertised
key, or the gateway is dropped. Output is JSON `{gateways:[{gateway_id, api, attach, enrollment, region, terms_url, models,
median_ms, public_key, node_gateway_id, node_public_key}], rejected:{reason per id or directory}}`, best first. The node never connects, never changes
`gateway_url` and never receives a token. Connections refuse loopback, private, link-local and metadata addresses after name
resolution, never follow redirects, and cap answer sizes (CWE-918, CWE-400).

**ADR-039 M0 (all node languages, added 2026-12-01).** Adverts may carry `offers.sandbox_os` (1-4 of `linux`,
`windows`, `mac`, `universal`, only with `sandbox` true) and `role` / `open_slots`
([decentralized-protocol.md](../../docs/features/decentralized-protocol.md)). Every node must accept `role: "gateway"`
and `offers.sandbox_os`. Auto-join must never pick a record with `role: "dev-orchestrator"`: the Go node verifies it and
lists it as rejected with `dev-orchestrator (opt-in only)`; the deprecated nodes refuse it with `bad_shape`. Helping a
Dev-Orchestrator needs the owner's opt-in (`help_dev_orchestrators`, ADR-039 phase M1/M4, Go node only).

**ADR-037 P4 (Go node, added 2026-12-01).** An advert may carry the signed `tls_pin_sha256` (SHA-256 of the gateway's
TLS leaf). The Go node's entries then carry `tls_pin_sha256` and `relays` (the advert's relays when the attach address
is a relay name, else `[]`); its probe of such a gateway trusts that leaf alone, so a gateway with its own private CA
can be probed, and a probe answered by any other certificate fails. In `discovery: "auto"` the node sets `tls.pin_sha256`
and `tls.pin_only` from the chosen advert (an operator pin is a config error there) and rejoins the same gateway when
its advertised pin changes. `p2pnode --config F --join-pick` (needs `discovery: "auto"`) runs one auto-mode pick and
prints `attach`, `gateway_id`, `public_key`, `tls_pin`, `relays`, `rendezvous` (2026-12-07), `advert_id` and `median_ms` as `key=value` lines,
each matched against an exact pattern first (CWE-93); exit 0 picked, 1 none qualifies, 2 bad config. It never connects
for work and never uses a token. It skips rendezvous-only gateways (up to 8 times) unless `--join-pick-punch` is given;
`--join-pick-orch` never prints one.

## 4. Policy (ADR-004/006; vectors `policy`)
Operator policy: `enabled, mode, trusted_gateways[], allowed_digests[] (sha256 hex), max_loaded_models (≤2 effective),
max_context_tokens, max_gpu_util_pct, max_cpu_util_pct, max_temp_c, max_ram_util_pct`. Config `allowed_models` may list names; names are
resolved to digests from Ollama `/api/tags` — authorization is always by digest. Decision order:
`enabled && mode≠DISABLED` → `disabled`; gateway ∈ trusted → `untrusted_gateway`; op:
- `HEALTH_CHECK`,`CANCEL_JOB`: ok.
- `LOAD_MODEL`: `bad_digest` → `model_not_allowed` → `too_many_models` (unloaded ∧ loaded ≥ min(max,2)); then, only
  when the digest is not loaded yet: `overloaded` (as below) → `insufficient_memory`
  (`mem_free_bytes ≥ 0 ∧ model_size_bytes > mem_free_bytes`).
- `UNLOAD_MODEL`: `not_loaded`.
- `RUN_INFERENCE`: `origin_denied` (PUBLIC any; PRIVATE owner; TRUSTED owner|trusted; ADMIN_ONLY admin) → `not_loaded`
  → `context_too_large` → `overloaded` (gpu, cpu or ram util, or temp, above its limit; `>`, so a value equal to the
  limit passes).
- `WORKSPACE` (Go node extension, section 3.4): `origin_denied` with the `RUN_INFERENCE` origin rule.
- anything else: `unknown_op`.

Resource admission (reject gateway overcommit; CWE-770, CWE-400). The node fills these itself at authorization time and
never takes them from the gateway:
- state `ram_util_pct`: from section 8.2; 0 when unknown.
- state `mem_free_bytes`: available RAM (8.2), capped at the RAM the node reports (`hardware.ram_gb`, detected or set
  in the config, so a node whose Ollama runs in a memory-limited container can set that limit), plus the live free
  VRAM of `cuda`/`rocm` GPUs (the same probe that gives `gpu_util_pct`); −1 when RAM is unknown, which skips the memory
  check. Static VRAM values (Apple unified memory, Windows WMI) are not counted.
- request `model_size_bytes`: the model's `size` in the node's own Ollama `/api/tags`; 0 when unknown (for example a
  model that `allow_pull` will download), which skips the memory check.
`insufficient_memory` and `overloaded` are sent as error code `resource_exhausted`. The check is a lower bound (Ollama
also needs room for the context), so it refuses loads that cannot fit, not every load that might not.

### 4.1 Model disk quota (`max_model_disk_gb`; vectors `pull_quota`; CWE-400, CWE-770)
A `load_model` whose digest is not in Ollama's `/api/tags` makes the node pull the model, but only with `allow_pull`
and after the section 4 policy passed. Config `max_model_disk_gb` (number 0-1048576, default 0; all five nodes; a
boolean, string or anything outside the range is a config error) bounds the disk the installed models may use.
`quota_bytes = floor(max_model_disk_gb × 2^30)`. `used_bytes` is the sum of the `size` of every model in `/api/tags`
(a missing, boolean, negative or non-numeric size counts 0; a size is floored and counts at most 2^51; a node with
fixed-width integers may stop the sum at 2^62, which changes no verdict because every quota is below 2^51). The node:
1. `quota_bytes` 0 ⇒ `disk_quota_unset` (`permission_denied`): with no quota, every pull is refused and Ollama is not
   called. Nodes log a warning at start when `allow_pull` is on without a quota.
2. `used_bytes ≥ quota_bytes` ⇒ `disk_quota_exceeded` (`resource_exhausted`), Ollama not called.
3. Pulls with `POST /api/pull {"model": name, "stream": true}` and reads the NDJSON progress objects in order. For each:
   - an `error` field that is not null ⇒ `pull_failed` (`internal`, message `pull failed`), stop;
   - `status` exactly `"success"` marks the pull as finished;
   - a string `digest` with a numeric (not boolean) `total ≥ 0` is a layer: `t = min(floor(total), 2^51)`,
     `layer[digest] = max(layer[digest], t)`. A 65th distinct digest ⇒ `pull_failed`, stop. When
     `used_bytes + Σ layer > quota_bytes` ⇒ `disk_quota_exceeded`, stop reading, which cancels the download (Ollama keeps
     the partial file for a later resume; it is not counted);
   - anything else is ignored.
   A stream that ends without `"success"`, a read error or a line that is not JSON ⇒ `pull_failed`.
   A pull has no whole-request timeout. It fails with `pull_failed` after 30 minutes without any data (Ollama sends
   no progress while it checksums a large download, which took more than 5 minutes for a 40 GB model), so a stalled
   backend cannot hold the node's model lock forever.
4. After success the node reads `/api/tags` again. `used_bytes > quota_bytes` ⇒ it deletes the pulled model
   (`DELETE /api/delete {"model": name}`) and answers `disk_quota_exceeded`.
5. Then the digest check: the pulled model must have the signed digest (`digest mismatch`, ADR-005).

The quota counts every installed model at its full `size`, so models that share layers count more than once (the safe
direction). It covers what the gateway can make the node download; models the operator installs by hand are counted
but never deleted.

## 5. Model selection (vectors `select`)
Budget: GPU present → `0.9 × max single-GPU VRAM GB`; else `0.5 × RAM GB` and only models ≤14 B params.
Candidates: `size_gb ≤ budget`, sorted params desc then name asc. Primary = first. If cap ≥ 2: secondary = first remaining
candidate with `size_gb ≤ budget − primary.size_gb` and `params_b ≤ 4` ("fast tier"). Cap = min(max_models, 2).
Built-in catalog = `vectors.default_catalog`. Loading uses Ollama `keep_alive:-1` (`/api/generate`, empty prompt);
unload `keep_alive:0`. Reconcile on every heartbeat (at most once per interval with instant pickup, section 3): if `/api/ps`
shows > cap models, unload the surplus.

## 6. Compression (vectors `compression`)
Codec `gzip` (mandatory baseline, available in every language's stdlib/crate), base64 in JSON. Prompts/files ≥
`compress_min_bytes` (default 1024) may arrive as `*_gzip_b64`; node decompresses with a **hard output cap**
(`max_decompressed_bytes`, default 16 MiB) — exceeding ⇒ `invalid_argument` (decompression-bomb defence, CWE-409).
Completed events carry `result_gzip_b64`+`result_sha256` when `compress_results` and size ≥ threshold. With `result_copy: on_request` (ADR-048 A6) the `result_gzip_b64` copy is sent only when the signed `run_inference` sets `result_copy: true` (gateways do for non-streamed jobs). Each `loaded` entry may carry `context_tokens` (the backend's loaded context, /api/ps `context_length`) and `kv_bytes_per_token` (f16 KV cache bytes per token from /api/show); both are whole numbers and only order or size routing. File `sha256`
is verified after inflate.

### 1.1 Protocol version negotiation (added 2026-12-12, PRC-B-54)
A node may send `protocol_min` and `protocol_max` (whole numbers 1-1000, `min <= max`, both or neither) in `hello` (and in
`POST /v1/nodes/register`). The gateway picks the highest version in both ranges (`min(protocol_max, gateway max)`, today
1) and answers it as `protocol_version`. No overlap: HTTP 426, error code `unsupported_protocol_version`. A malformed or
half-given range: 400 `invalid_request`. A node that sends neither is a v1 node (backward compatible; `protocol_version:1`
alone is still accepted). A node must refuse a gateway answer it does not speak (the C++ node announces 1..1 and does so since 2026-12-12, PRC-F-32). Attested hardware claims are not part
of this (they need real TPM/GPU attestation; roadmap PRC-B-54 HW).

### 7.1 The node's own limits on register and heartbeat (added 2026-12-12, PRC-B-52)
Attached nodes send `limits` in `capabilities`. Nodes using the older HTTP path (`POST /v1/nodes/register`, `POST
/v1/nodes/heartbeat`) may send `max_concurrent_jobs` (1-1024) and `rate_limit_per_min` (1-100000) in either body; out of
range or non-whole values are a 400, absent ones leave the last value. The gateway schedules within the smaller of
`GATEWAY_NODE_MAX_INFLIGHT` and the node's own value, and the node still refuses excess work itself. In shared (Redis)
mode these two fields are carried only on the replica that took the register or heartbeat.

## 7. Resource and rate limits
Token bucket for `run_inference` (`rate_limit_per_min`, default 60) and `max_concurrent_jobs` (default 2); excess ⇒
`resource_exhausted`. `max_prompt_bytes` (default 1 MiB) caps the aggregate UTF-8 prompt, serialized chat messages, tool definitions and inflated file attachments. When files or an additional prompt accompany chat messages, the node appends that context to the final user turn; it must not silently drop attachments because the Ollama chat endpoint ignores a separate prompt field. Local limits apply regardless of gateway signature.

**Several upstreams** (ADR-039 M1, Go node only, added 2026-12-01). One `max_concurrent_jobs` cap covers every
upstream (gateway or Dev-Orchestrator) together, so serving more upstreams never runs more jobs at once (CWE-400,
CWE-770; NIST SC-5). Each upstream has a bounded queue (`queue_depth`, default 2; a job waits at most `queue_wait_s`,
default 20 s, then fails `resource_exhausted`; a node shutting down fails it `unavailable`). `upstream_mode`
`main-first` (default): the main upstream always goes first; a standby upstream starts a job only while the main one
has nothing queued and sent no job for `main_idle_s` (default 30 s) or is offline, and only while `reserve_for_main`
(default 1) slots stay free. `parallel`: each upstream gets a weighted fair share `ceil(cap * weight / total)` and may
go over it only while no other upstream waits; queued work starts in turn. With one upstream, queues are off and the
node admits or refuses exactly as before. A model load for a standby upstream is refused while the main upstream is
running or waiting for work. Heartbeat `status` (Go node) adds `available_slots`, `queued` and `standby` for the
upstream it is sent to; gateways ignore status keys they do not know. The Go gateway (ADR-039 M2) sends no new job
while `standby` is true, only as many as `available_slots` allows, and does not count a standby node as capacity; it
reads the fields strictly and they can only narrow routing.

**Output-token cap** (vectors `max_tokens`; CWE-770). Config `max_output_tokens` (integer 1-1048576, default 4096; anything else
is a config error) bounds every generation. `options.max_tokens` absent or `null` ⇒ the limit; an integer ≥ 1 (an integral JSON number such as
`5.0` counts) ⇒ `min(value, limit)`; anything else (0, negative, fractional, string, boolean, array, object) ⇒
`invalid_argument` before Ollama is called. The node always sends the result to Ollama as `num_predict` (Ollama's own
default is unlimited), and it also stops reading the stream once that many tokens have arrived, in case the backend
ignores the option.

## 8. Hardware detection
Vendor-neutral GPU detection (NVIDIA CUDA, AMD ROCm/HIP, Vulkan, etc.). Order: config `hardware.gpus` override →
detect: logical cores, RAM (OS API), then GPUs from, in order (all fixed argv, no shell, 5 s timeout; a tool that is
missing, exits non-zero or is too slow counts as no output, and a slow one is killed; Rust and C++ also keep at most
1 MiB of its output. All five nodes meet this since 2026-11-12, when the Rust and C++ nodes got their time limit):
1. `nvidia-smi --query-gpu=name,memory.total,memory.free,utilization.gpu,temperature.gpu --format=csv,noheader,nounits` → vendor `nvidia`, backend `cuda`.
2. `rocm-smi --showproductname --showmeminfo vram --showuse --showtemp --csv` → vendor `amd`, backend `rocm`.
3. Windows fallback: PowerShell `Get-CimInstance Win32_VideoController` (name, AdapterRAM, vendor, driver; Basic/Remote/Virtual adapters skipped) → backend `directml`/`vulkan`. **Caveat:** WMI `AdapterRAM` is 32-bit (≤4 GiB) and under-reports large cards; use `hardware.gpus` for exact VRAM.
4. Apple Silicon (arm64 darwin): vendor `apple`, backend `metal`, VRAM estimated as 75 % of RAM.
Absent ⇒ CPU node. `P2P_NODE_GPU_PROBE=0` disables host probing (deterministic tests).
Registration/heartbeat `devices[]` entries: `index, vendor (nvidia|amd|intel|apple|other), model, vram_total_bytes, vram_free_bytes,
backend (cuda|rocm|vulkan|metal|directml|cpu), driver` (`driver` optional, added; older consumers ignore it). Gateways tier by VRAM only,
never by vendor. Not implemented: `amd-smi`, DXGI, Intel on Linux (only via `hardware.gpus`). AMD support is verified with mocked
`rocm-smi`/WMI output only (no AMD hardware available).

### 8.1 CPU utilisation (`cpu_util_pct`; vectors `cpu_util_windows`)
Reported in every heartbeat and used by the `overloaded` policy check (`max_cpu_util_pct`).
- Linux/macOS: 1-minute load average ÷ logical cores × 100, capped at 100.
- Windows (all five nodes): busy percent from two `GetSystemTimes` samples (100 ns ticks; kernel time includes idle
  time) taken at least 1 s apart: `100 × (1 − Δidle ÷ (Δkernel + Δuser))`. A pair with no elapsed time, a counter that
  went backwards, or Δidle > Δtotal gives no new reading and the previous value is kept. The node takes the first
  sample at start; until a second one exists the value is 0 (unknown, never blocks). The TypeScript node gets the same
  counters from `os.cpus()` (kernel = sys + irq + idle, user = user + nice).

### 8.2 RAM use (`ram_util_pct`, available RAM; vectors `meminfo`)
Read when a command is authorized. −1 means unknown.
- Linux: `/proc/meminfo`. A line is whitespace-separated `<Name>: <digits> kB` with exactly three fields; `MemTotal`
  and `MemAvailable` (first occurrence) × 1024. A missing or malformed line, more than 15 digits, or a result ≥ 2^53
  gives −1 for that value.
- macOS: total = the detected RAM (`hw.memsize`). Available = (`Pages free` + `Pages inactive` + `Pages speculative`) ×
  page size, from `vm_stat`: the page size comes from `(page size of <N> bytes)` on the first line (1-1048576), and a
  page line is `<Name>: <digits>` with an optional trailing `.`. Any of them missing or malformed, more than 15 digits,
  or a result ≥ 2^53 gives −1.
- Windows: `GlobalMemoryStatusEx` `ullTotalPhys` and `ullAvailPhys`.
- Reading: total ≤ 0 or available < 0 → unknown (`ram_util_pct` 0, available −1). Otherwise available is clamped to
  total and `ram_util_pct = 100 × (total − available) ÷ total`.
Inside a container `/proc/meminfo` shows the host's memory, which is where a local Ollama runs. The readings describe the
node's host, so they say nothing useful about a remote Ollama (`ollama_allow_remote`).

## 9. Local status server (optional, loopback only)
`status_listen` (default `127.0.0.1:8081`; empty disables; non-loopback refused): `GET /healthz`, `GET /status`
(JSON: `peer_id`, `mode`, `registered`, `version`, `loaded` (model names), `hardware` {`cpu_cores`, `ram_gb`,
`gpus`: a list of objects with at least `vendor`, `model`, `vram_gb`}, `counters`, `active_jobs`). Every language
returns all of these keys. The Go node also returns (ADR-039 M4, 2026-12-07) `upstream_mode` (`main-first` or
`parallel`) and `upstreams`: one object per upstream, main first, with `name`, `kind` (`gateway` or
`dev-orchestrator`), `gateway_id`, `online`, `running`, `queued`, `available` and `standby` (no token, URL or pin). Go node only (2026-12-22, SHP-N3,
`docs/features/reach-post-quantum.md`): `gateway_key_exchange`, and `key_exchange` in every `upstreams` entry, name the key
exchange of the newest TLS connection to that gateway: `post-quantum hybrid`, `classical`, `unknown`, `refused` (the
connection was refused for it) or empty (none yet, or plain http). No mutation endpoints; never secrets (no key, token or config file contents).

### 9.1 Activity list (`GET /activity`, added 2026-11-17; Go node first)
`GET /activity?limit=N` (N 1 to 500; missing or out of range means 100) answers `{"object":"list","data":[...],"total":T}`:
the last commands the gateway sent this node, newest first, and `T` = commands recorded since the node started. Each
entry: `time` (unix seconds of arrival), `command` (the command type, or `unverified` for an envelope that failed
verification), `tool` and `path` (`workspace_tool` only: the tool's name and its `path` argument), `workspace`
(`workspace_*` and `archive_*`), `model` (`load_model`: the model name), `outcome` (`ok`, `refused` = the node said no,
`failed` = codes `internal`, `unavailable`, `deadline_exceeded`, `forwarded` = handed to a runner that sends the result
itself), `code` (the error code when not ok) and `ms` (arrival to result, or to the hand-off). Empty fields may be
left out. **Metadata only:** never a prompt, an answer, file contents, a key, a token or any other argument
(CWE-200, CWE-532). Every string is cut (command 40, tool 64, workspace 80, model 120, path 256 characters) and has
control and format characters removed (CWE-117). The list is a ring of at most 500 entries, and at most 256 commands
wait for a result; when more arrive the oldest waiting one is recorded as `forwarded` (CWE-400). Methods other than
GET answer 405. A node without the list answers 404, and clients must accept that. Implemented: Go (2026-11-17),
Python, TypeScript, Rust and C++ (2026-11-21).

Conformance vectors (`vectors.json` key `activity`): `text` (cleaning and cutting by code points), `outcome` (ok and
code to outcome and kept code), `begin` (which fields an entry keeps per command type; never contents or other
arguments) and `limit`. The limit is read from the first `limit` query parameter after URL decoding and must be an
optional `+` or `-` sign followed by 1 to 18 ASCII digits and nothing else (no spaces, no other digits such as `²`);
anything else, or a value outside 1 to 500, means 100. The vector `q` values are decoded values, so a test encodes
them before putting them in a query string.

### 9.2 File history of project copies (`GET /changes`, added 2026-11-17; Go node first)
For each project copy (`prj-<32 hex>`, made by `workspace_materialize`) the node keeps a history of what changed in
it: after every successful (`is_error` false) `workspace_tool` call of `write_file` (`created` or `changed`; a write
that leaves the bytes the same records nothing), `make_directory` (`mkdir`, only when the folder is new),
`move_path` (`moved`, with `from`), `delete_path` (`deleted`) and `workspace_restore` (`restored`, `files` = files put
back plus removed), and after every `workspace_materialize` (`synced`, with `version` and `files`). Each entry:
`time` (unix seconds), `kind`, `path` (workspace-relative; the new path for `moved`), `from`, `dir` (the path is a
folder), `bytes_before`, `bytes_after`, `added` and `removed` (line counts, counted as multisets of lines so equal to
a line diff when no line moved) with `lines` true when they are known (regular text files of at most 1 MiB without
NUL bytes, read without following links), `files`, `version`, `source` (`tool` or `sync`) and `tool`.
**Metadata only:** file contents are read only to count lines and are never stored or served (CWE-200).

`GET /changes` answers `{"object":"list","data":[{"workspace","last_time","bytes"}]}`, the copies with a history,
most recently changed first. `GET /changes?workspace=<id>&limit=N` (N 1 to 1000; missing or out of range means 200)
answers `{"object":"list","workspace":id,"data":[...]}`, newest first; an id that is not a copy id answers 400 before
any file is opened (CWE-22). Methods other than GET answer 405; a node without the history answers 404.

The history is kept in `.hist-<id>.jsonl` directly under `workspace_root` (owner-only, created without following a
link, appended under the copy's sync lock), survives restarts, and is removed with the copy by `workspace_drop` and
`workspace_prune`. A history over 1 MiB is cut to its newest half; a read uses at most the last 2 MiB (CWE-400).
Writing it never fails the command it records. Paths are cut to 512 characters and cleaned like 9.1 (CWE-117).
Implemented: Go (2026-11-17) and Python (2026-11-21), the nodes with project copies. Changes made by other means (a
sandbox job, a process session) are not in it. Conformance vectors (`vectors.json` key `file_history`): `line_counts`
and `tool_changes` (path states before and after a write tool and the entries it records, minus `time`).

## 10. Config (`node.json`; every language reads the same file)
See `node.example.json`. Keys: node_name, gateway_url, gateway_id, gateway_public_key_hex, identity_key_file, enroll_token_file, ollama_url,
mode, max_loaded_models, allowed_models, allow_pull, max_model_disk_gb (section 4.1), max_context_tokens, max_gpu_util_pct, max_cpu_util_pct, max_temp_c,
max_ram_util_pct, heartbeat_interval_s, rate_limit_per_min, max_concurrent_jobs, compress_min_bytes, compress_results,
result_copy (always|on_request, ADR-048 A6), ctx_buckets (bool, ADR-048 D32), concurrency_from_ollama (bool, ADR-048 A7),
max_decompressed_bytes, max_prompt_bytes, max_output_tokens, ollama_allow_remote, tls{ca_file,client_cert_file,client_key_file,pin_sha256,pin_only},
status_listen, hardware{cpu_cores,ram_gb,gpus[{vendor,model,vram_gb}]}, platform_file. Go node only (OMS-N2): link_bandwidth ("12.5MB/s"), link_latency ("20ms"). All nodes: sandbox_socket. Go node only: sandbox_addr (loopback `127.0.0.1:<port>` of a Windows runner on the same computer, instead of sandbox_socket; ADR-036). Go and Python nodes: workspace_root (section 3.4). Python node only: gateway_dial, workspace_max_bytes. Python and Go nodes (Go since 2026-12-07): reach{relays,ca_file,allow_private_relay,punch,rendezvous,stun}. Go node only: web_socket, web_allow_unconfined (NB7), compose_socket, gateway_proxy,
mcp_host{enabled,node_path,read_only,call_timeout_s,max_concurrent,max_output_bytes,network_isolation} (section 3.4,
`workspace_tool`; guide `docs/features/node-workspace-tools.md`).
Go node only (ADR-038 E1, added 2026-12-01): model_engine (`auto` default | `ollama` | `nexus-proxy`; `nexus-runtime`
is reserved and refused), nexus_url (default `http://127.0.0.1:11435`, the section 10.1 policy with ollama_allow_remote),
nexus_token_file (32-4096 visible ASCII, required for `nexus-proxy`), nexus_tls{...} (like ollama_tls). With `auto` and
a token, inference (run_inference, embed, eval jobs) goes to a NEXUS Engine proxy whose `GET /nexus/p2p/profile`
answers profile `p2p-ai`, version 1, service `nexus-proxy`; an early Nexus failure falls back to ollama_url. Model
management stays on ollama_url. Capabilities then carry `model_engine` (`ollama` | `nexus-proxy`) and, while Nexus is
in use, `nexus{profile_version, engine_version, features[]}`. Guide: `docs/features/nexus-model-engine.md`.
All nodes, optional (ADR-041 NX-1, added 2026-12-05): capabilities may carry `engines`, a list of at most 4
`{kind, front_of?, slots?, features[]}` with kind `ollama` | `nexus-proxy` | `nexus-native` | `nexus-swarm`,
`front_of` only `ollama` (proxy), `slots` 1-256, features matching `^[a-z0-9][a-z0-9-]{0,31}$` (at most 16). A node
must advertise only lanes it can serve. Gateways that predate it ignore the field; a gateway that reads it derives
`[ollama]` (or `[ollama, nexus-proxy]` from `model_engine`) when it is missing or invalid. The Go node sends it; the
Python, Rust, TypeScript and C++ nodes send `[{"kind":"ollama"}]` (NR-9, 2026-12-05: they have no NEXUS backend).
Guide: `docs/features/engine-routing-and-auto-clusters.md`.
Go node only (NR-8, added 2026-12-07): nexus_runtime_url (default empty = no native lane; section 10.1 policy, not equal
to nexus_url), nexus_runtime_token_file (32-4096 visible ASCII, required with the URL), nexus_runtime_tls{...}. The node
then talks to `nexus-runtime serve --profile p2p-ai` (handshake service `nexus-runtime`) and serves a runtime container
as model `nexus/<name>` only when nexus_parity_list pins its name (`runtime_model`), container digest (`runtime_digest`)
and the runtime's engine_version. Such models appear in capabilities `models` and `loaded` and heartbeat `loaded`
(digest = container digest, vram_bytes 0); `engines` gains `{kind: "nexus-native", features[]}` and capabilities carry
`nexus_native{profile_version, engine_version, features[]}`. run_inference for a native digest runs only on the runtime
(prefix removed, no fallback); embed for a native digest (ADR-038 E9b, added 2026-12-07) also runs only on the runtime,
through its `/v1/embeddings` (prefix removed; `truncate` and `context_tokens` are not passed on; same `embed` result);
model_info, load_model and unload_model refuse native models. Any node: an
Ollama model named `nexus/...` must not be advertised or served. A gateway routes a `nexus/` model only when its own
pass list confirms it. Guide: `docs/features/nexus-native-lane.md`.
All nodes, optional (NR-15, added 2026-12-07): capabilities may carry `fit_card` = `{models: [{model, decode_tps, prefill_tps?}]}`, at most 64 models, model names up to 200 bytes, decode_tps in (0, 100000], prefill_tps in (0, 10000000]; no other keys. A malformed card is ignored as a whole. It is a claim: the gateway measures every (node, model) pair itself and discounts a claim its measurements undercut by more than 20 %. Guide: `docs/features/fit-card-routing.md`.
All nodes, optional (NR-15 signed cards, added 2026-12-07): capabilities may carry `fit_signed` = `[{model, card}]`, at most 8, where `card` is the text of a signed `nexus-fit-card-v1` measured card (at most 64 KiB) and `model` a tag the node reports in `models`. The gateway uses a card only when its signer is pinned in `GATEWAY_FIT_CARD_KEYS`; anything else is ignored entry by entry.
Go node only (ADR-062 MJ1, added 2026-12-07): media_kinds (list of `image`, `speech`, `music`, `flow`, no repeats; default
empty = media off; needs nexus_runtime_url) and media_voice (NEXUS voice for speech, `^[A-Za-z0-9._-]{1,64}$`, default
`default`). Anything else is a start error. See `media_job` in section 3.2.
Go node only (NR-15, added 2026-12-07): fit_report (path, default empty = no card): a `nexus-fit --eta X --json` report,
at most 1 MiB and 256 rows; fit_models (object, 1-64 entries, required with fit_report): report model name (GGUF base
name, `^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$`) to the served model tag. The node then sends `fit_card` with
`decode_tps` = `predicted_tok_s` for the mapped models it may serve and has installed, skipping `does-not-fit` rows. A
bad file, a mapped name missing from the report, a mapped row without `predicted_tok_s`, a tag mapped twice or a
speed outside (0, 100000] is a start error. Read once at start.
Go node only (NR-15 signed cards, added 2026-12-07): fit_signed_cards (object, at most 8 entries, default empty): served model tag to a signed measured fit card file (`nexus-fit --card measured --sign`, at most 64 KiB, relative paths from the config folder). The node sends `fit_signed` for tags it reports. A missing, oversized, unsigned or non-measured card is a start error. Read once at start.
Go node only (NBS-45, added 2026-12-22): bench_host_cards (object, at most 8 entries, default empty): served model tag to a benchmark host bundle file (`p2pbench host-card`, relative paths from the config folder). The node sends `bench_hosts` (`[{model, card, results, proof}]`, at most 1 MiB together) for tags it reports, only when the bundle verifies for its own id and that tag. A bad tag, an empty path or more than 8 entries is a start error; a missing or bad file is not sent. Files are looked at again once a minute.
Go node only (SHP-N11, added 2026-12-26): fleet_usage_file (string, default `""` = off): file in which the node counts its
model jobs, tokens and agent loops per UTC day and model for the owner's own machines (`p2pnode --view-op usage-show`);
relative paths from the config folder; created with mode 0600. It holds model names and numbers only, never a job id,
account, prompt or answer, and is not sent to a gateway. A file that cannot be written never stops a job. Read once at
start. Guide: `docs/features/fleet-views.md`.
Go node only (P11-5/P11-7, added 2026-12-07): power_mode (`""` default | `eco`) and draftless_spec (list of at most 4
from `ngram`, `prompt_lookup`, `mtp`, `grammar_jump`, no repeats; sorted at start). Anything else is a start error. The
node then sends capabilities `power_mode: "eco"` and `draftless_spec[]` only when set. They are routing hints only:
the gateway (GATEWAY_PHASE_ROUTING=on) prefers eco nodes for short prompts and draftless nodes for copy-heavy tool turns,
inside its existing ranking tiers; they grant nothing and never change GPU power limits. Guide:
`docs/features/phase-routing.md`.
Go node only (ADR-054 C1, added 2026-12-04): nexus_max_tokens (1-131072, default 4096), nexus_max_body_bytes
(1024-67108864, default 4194304), nexus_max_concurrent (1-256, default 8): the proxy's C8 limits, same names and ranges
as its flags. In `auto` a call over the token or body limit, or while this node already has nexus_max_concurrent calls
at the proxy, goes straight to ollama_url; with `nexus-proxy` a call over the token or body limit fails locally. A valid
optional handshake record `limits{max_tokens, max_body_bytes, max_concurrent}` replaces the three keys. A 503 or 429
answer to the handshake keeps the last state (busy, not gone). The contract both repositories rely on is
`deploy/nexus/profile-contract.json` (`scripts/nexus_profile_contract.py check`).
Go node only (ADR-038 E3, added 2026-12-02): nexus_parity_list (path, default empty = no list): the NEXUS Engine parity
pass list (`deploy/nexus/parity-pass-list.json`, format in `docs/files/nexus-parity-pass-list.md`), strictly parsed at
start; a bad file is a start error. While Nexus is in use, `nexus` then also carries `parity_models[{model, digest}]`:
the servable installed models whose name, Ollama digest and the handshake's engine_version match an unexpired entry.
The gateway re-checks every claim against its own list; the claim grants nothing by itself. `nexus-runtime` stays
refused until the native backend exists (ADR-038 E4).
Go node only (ADR-039 M1a, added 2026-12-01): upstream_mode (`main-first` default | `parallel`), max_upstreams (1-8,
default 4), queue_depth (0-16, default 2), queue_wait_s (1-300, default 20), main_idle_s (0-3600, default 30),
reserve_for_main (0-64, default 1; lowered to max_concurrent_jobs - 1 when larger). Any other value is a config error. Section 7
says what they do. Guide: `docs/features/multi-upstream-nodes.md`.
Go node only (ADR-039 M1b, added 2026-12-02): upstreams (list, at most max_upstreams - 1 entries) of
`{name, kind, gateway_url, gateway_id, gateway_public_key_hex, enroll_token_file, tls{...}, gateway_proxy, reach{...}, weight, mode}`
(name 1-32 of `a-z0-9-`, unique, not `main`; kind `gateway` (default) | `dev-orchestrator`; the same gateway id or URL
twice, including the main one, is a config error; other fields like the top-level keys; weight 1-100, default 1),
main_weight (1-100, default 1), help_dev_orchestrators (`off` default | `ask` | `auto`; `off` refuses dev-orchestrator
entries), separate_node_keys (boolean, default true: each extra upstream uses `identity_key_file` + `.` + name). Each
entry is one more session with its own hello, sign-in, heartbeats and command verification. All sessions share
max_concurrent_jobs and the rate limit (section 7). Job ids with control characters are refused (`invalid_argument`).
Extra upstreams keep work copies in `<workspace_root>.upstreams/<name>` and are not offered the sandbox, web or compose
runners.
Go node only (ADR-039 M1c, added 2026-12-02): upstreams_file (path, relative to the config's folder) names a JSON file
holding the `upstreams` array instead (at most 64 KiB, exactly one array, unknown keys refused, then checked like
`upstreams`; relative paths inside it resolve against its own folder). Setting both `upstreams` and `upstreams_file`
is a config error. `p2pnode --join-check` reads a gateway join file (`p2p-join/1`, the rules of the desktop app's
join reader) on stdin and prints `gateway_url`, `gateway_id`, `public_key`, `tls_pins`, `ca_pem_b64`, `relays`,
`rendezvous`, `expires`, `role` (`gateway` or `dev-orchestrator`; added ADR-039 M4) and `enroll_token` (empty in a
Dev-Orchestrator's slot invitation, the only file that may leave it out) as `key=value` lines (exit 0), or names the refused field on stderr without
its value (exit 2). It reads no config and opens no connection.

`workspace_root` on the **Python node** (string, default empty = project copies off; added 2026-11-17 for ADR-028
phase 5b): an absolute, normalized folder (no NUL, at most 4096 characters) that holds the copies, mode 0700. Setting
it is the operator's opt-in. `workspace_max_bytes` (whole number, default 2147483648 = 2 GiB, range 1 MiB to 1 TiB;
**Python node only**) caps all copies together.

`gateway_dial` (string, default empty; **Python node only**, added 2026-11-16 for ADR-026 and ADR-028 phase 3): a
loopback `host:port` (`127.0.0.1:PORT`, `[::1]:PORT` or `localhost:PORT`, which means 127.0.0.1) that the gateway
connection's TCP goes to instead of the `gateway_url` host, for a local forwarder such as `p2preach dial` in front of a
gateway behind NAT (`https://<id>.reach.p2p-ai.invalid:PORT`). TLS still checks the `gateway_url` host name, the CA
and the pins end to end, so the forwarder and the relay carry only encrypted bytes. It needs an `https://` gateway URL
and is refused with `discovery: "auto"`; any other value is a config error. Empty: a direct connection. The Go node's
`gateway_proxy` (an HTTP CONNECT relay) is the other way to reach such a gateway.

`reach` (object; **Python node only**, added 2026-11-17 for ADR-026 phase 2b): the node's own relay dial, so no
`p2preach dial` process is needed. `relays` (0 to 4 distinct `https://host[:port][/]` URLs, default `[]` = off; public
hosts only unless `allow_private_relay` is `true`; never link-local, multicast or a relay name), `ca_file` (PEM bundle
for the relays' certificates, default the system roots), `allow_private_relay` (boolean, default `false`). Relays need a
`gateway_url` of the form `https://<gateway id>.reach.p2p-ai.invalid[:PORT]` and are refused together with
`gateway_dial` or `discovery: "auto"`. The node then listens on 127.0.0.1 (a random port) and carries each gateway
connection through the first relay that answers `DIAL`; TLS to the gateway stays end to end as with `gateway_dial`.
`punch` (boolean, default `true`): after the first relayed connection, punch a direct QUIC path through both NATs with
the Go agent's protocol (needs the optional `aioquic` package; without it the relay carries everything and the log says
so). `rendezvous` (0 to 4 https URLs, the same rules as `relays`): HTTPS rendezvous services for the punch signaling,
tried after the relays. `stun` (0 to 4 `host:port`, public hosts only): extra STUN servers; the relays are always STUN
servers too. With no relay, `punch` and at least one `stun` server are required and every connection waits for the
direct path. Guide: `docs/features/python-node-reach.md`.

`max_ram_util_pct` (number 1-100, default 95; all five nodes): RAM use above this refuses `load_model` and
`run_inference` with `overloaded` (section 4). 100 turns the RAM check off. Anything else is a config error.
`max_cpu_util_pct`, `max_gpu_util_pct` (at most 100) and `max_temp_c` (at most 110), all five nodes since 2026-12-26: a larger value
is set to the bound with a line on stderr, because it would switch the check off unnoticed; a negative value or one that is
not a number is a config error.

`enroll_token_file` (string, default empty; all five nodes): path of a file holding the gateway enrollment token
(16-512 visible ASCII characters, surrounding whitespace ignored; relative paths resolve next to the config). When set,
the node sends `Authorization: Bearer <token>` on `hello` only. The Go gateway's node listener requires it; NodeBridge
ignores it. A missing or malformed file is a config error. The token is a secret: keep it in its own owner-only file
(for example a Docker secret), never in `node.json`.

`platform_file` (string, default empty; all five nodes, each with tests against the shared `platform_file` vectors):
path of a JSON file holding the capability record v1 (OS, architecture, toolchains; `docs/platform-roadmap.md`
section 3). Relative paths resolve next to the config. When set, the node reads at most 16384 bytes at start-up and
sends the object as `platform` in every capabilities message. The node checks only the shape: a file that is missing,
larger than 16384 bytes, not a JSON object, or whose `capabilities_version` is not the number 1 is a config error
(exit 2). Field rules are the gateway's job. The node images write the file with `deploy/probe-platform.sh`.

`sandbox_socket` (string, default empty; all nodes; Unix hosts only for Rust and C++, which refuse it on Windows): absolute path, at most 100 bytes, of a p2psandbox runner's Unix
socket (`docs/features/sandbox-runner.md`, `docs/commands/p2psandbox.md`). Empty ⇒ every `run_job` is refused. A
relative or longer path is a config error (exit 2). The runner is a separate container with no network; the node only
connects to the socket.

`web_socket` (string, default empty; Go node only): absolute path, at most 100 bytes, of a p2pweb runner's Unix socket
(`docs/features/web-fetch.md`, `docs/commands/p2pweb.md`). Empty => every `web_fetch` is refused. A relative or
longer path is a config error (exit 2). The runner is a separate container attached only to an internal network
whose single way out is the egress proxy; the node only connects to the socket.

`compose_socket` (string, default empty; Go node only, added 2026-11-12): absolute path, at most 100 bytes, of a
p2pcompose broker's Unix socket (`docs/features/compose-broker.md`, `docs/commands/p2pcompose.md`). Empty => every
`compose_up_test` is refused. A relative or longer path is a config error (exit 2). The broker is a separate
container with no network that alone holds the Docker engine's socket; the node only connects to the broker's socket.

`gateway_proxy` (string, default empty; Go node only, added 2026-11-12): `http://host:port` of a CONNECT relay that
the gateway connection goes through (the all-in-one stack's gateway relay, `p2pegress` mode `gateway`,
`docs/features/egress-proxy.md` section 2.1). Only the scheme `http`, a host and a port 1-65535 are allowed: no user
name or password, path, query or fragment. It needs an `https://` `gateway_url` (the relay then sees only TLS bytes,
never the token) and a fixed gateway, so it is a config error together with `discovery` `"auto"`, with an http
`gateway_url`, or in any other shape (exit 2). The node never takes a proxy from `HTTP_PROXY`, `HTTPS_PROXY` or
similar variables, with or without this key. Empty => a direct connection.

`reach` (object, default empty; Python node since 2026-11-17, Go node since 2026-12-07, ADR-026 phase 6,
`docs/features/native-reach.md`): the node's own relay and hole-punch dialer for a gateway behind NAT. Keys:
`relays` (0-4 public `https` URLs), `rendezvous` (0-4 `https` URLs), `stun` (0-4 `host:port`, required without relays),
`punch` (bool, default `true`), `ca_file` (PEM bundle for the relays' TLS; empty = system roots), `allow_private_relay`
(bool, default `false`; LAN and tests only). Go only (2026-12-07, ADR-026 phase 7, `docs/features/turn-relay.md`): `turn`
(object: `borrow` bool, `urls` 0-4 `turn:`/`turns:` URLs, `secret_file` path, `ttl_s` 120-3600 or 0 = 600, `ca_file`);
it needs relays or rendezvous (or `discovery` `"auto"`, where it is the one `reach` key allowed) and `punch`; `urls`
need `secret_file`; an empty block, a bad URL or an unsafe secret file is a config error (exit 2). Go only (2026-12-22,
SHP-N2/N4, `docs/features/relay-dial-allow-list.md` section 4.3): `dialer_key_file` (path to a 64-hex Ed25519 seed,
owner-only; relative to the config file; may be `identity_key_file`) and `gateway_public_key` (canonical base64, must
match the id in `gateway_url`): the node proves this key to relays in dial allow-list mode. Both or neither; they need
`relays`, make `punch` default to `false`, and are a config error with `punch` true, `rendezvous`, `stun` or `turn`. Go only (2026-12-22, SHP-N3,
`docs/features/reach-post-quantum.md`): `require_post_quantum` (bool, default `false`): refuse every connection to this
gateway, on any path, whose TLS key exchange is not a post-quantum hybrid. It needs an `https` `gateway_url` or `discovery`
`"auto"` (where it is allowed, applies to the probes and is kept for each picked gateway), and stays in force under
`reach_mode` `public` and `off`. The Python node, which cannot tell a session's key exchange, refuses `true` (exit 2). With
relays or rendezvous set, a Go node's connection to the gateway is TLS 1.3 only, and `gateway_url` must be
`https://<gateway id>.reach.p2p-ai.invalid:PORT`; it is a config error together with `gateway_proxy`, in `discovery`
`"auto"` (Go: filled from each picked advert there), with duplicates, more than 4 entries, a private relay without
`allow_private_relay`, rendezvous with `punch` false, or no relay and no STUN server (exit 2). The node's TLS runs end
to end inside every path. Go: each `upstreams[]` entry may carry its own `reach`; the main one is never inherited.

`auto_load` (bool, default `false`; implemented by all five nodes, each with tests): on each cycle, when Ollama reports
no loaded model, load the first `allowed_models` entry that is already installed (or the first installed recommended
model when the list is empty), in the background, at most one at a time. It never pulls, and it is skipped when
`max_loaded_models` is 0. A non-boolean value is a config error. Use it on Docker/provider nodes so a node recovers by
itself after its Ollama restarts. **Go node (2026-11-15):** with an `allowed_models` list it loads every allowed,
installed model that is not loaded yet, in list order, until `min(max_loaded_models, 2)` are loaded, so a coding model
and an embedding model listed together are both served (the volunteer setup's own gateway with its context pool). An
embedding-only model refuses the empty `/api/generate` with 400; on exactly that status the Go node loads (and unloads)
it through `/api/embed` with the same `keep_alive`. With an empty list it still loads only one model. The Python,
TypeScript, Rust and C++ nodes keep the one-model rule for now.

`serve_public_network` (bool, default `false`; **built in all five nodes**): when `false`, any command whose
body has `origin: "public_network"` is refused with `permission_denied` / `origin_denied` before any handler runs
(health checks and cancels excepted; `run_inference` also posts the error event). This is the node's own enforcement of the
opt-out; the gateway filters too (docs/features/decentralized-network-design.md section 4.1). A non-boolean value is a config error.
The node reports the setting in its `capabilities` message as `serve_public_network` (strict boolean; **all five nodes**). The gateway
sends public-network work only to a node that reported `true`; a node that reports nothing counts as `false`.

`serve_master` (bool, default `false`; **built in all five nodes**, ADR-032 M5, added 2026-11-21, opt-in since ADR-037: Go 2026-11-30, the other four 2026-12-26): the same gate for
`origin: "master"`, the work of the P2P-AI master gateway. Off unless the operator turns it on
(NIST CM-7); `false` refuses it with `permission_denied` / `origin_denied`. It is separate from `serve_public_network`, so a
node can serve the master but not strangers' open hubs. A non-boolean value is a config error. Reported in
`capabilities` as `serve_master`; the gateway sends master work only to a node that reported `true` (a node that
reports nothing counts as `false`). Master code is a stranger's code for host runners, like public-network code.
The volunteer node image sets it from `P2P_NODE_SERVE_MASTER` (`1` or `0`).

`role` (string, default `"both"`; **Go node only**, ADR-037 P3, added 2026-12-01): which work the node takes.
`"both"`: models and tools (the behaviour before P3). `"models"`: inference and model commands only; the node reports no
sandbox, web or compose runner and an empty workspace feature list, and refuses tool commands (`run_job`,
`cancel_run`, `session_open`, `session_op`, `web_fetch`, `web_browse`, `compose_up_test`, `workspace_*`, `archive_*`) with `permission_denied` / `role_denied`.
`"tools"`: tool commands only; the node never asks Ollama (no tags, no loads, no auto-load), reports no models and
refuses model commands (`run_inference`, `embed`, `model_info`, `load_model`, `unload_model`,
`eval_job`, `train_job`) with `permission_denied` /
`role_denied`. The check runs before any handler (and before the idle-work gate). Reported in `capabilities` as
`role`; the gateway ignores loaded models from a `"tools"` node and sends no tools to a `"models"` node. Any other
value is a config error. The volunteer node image sets it from `P2P_NODE_ROLE`.

`discovery` (`"off"` default, or `"suggest"`; **all five nodes**) with `discovery_directories` (1-8 https URLs),
`discovery_denylist` (gateway ids), `discovery_allow_regions`, `discovery_require_terms` (bool), `discovery_want_sandbox` (bool, Go node, ADR-037 P4: keep only gateways whose signed advert has `offers.sandbox` true; refused with discovery `off`), `discovery_lan` (bool, default false, Go node, ADR-026 option B, 2026-12-07: also find gateways on this LAN over multicast DNS and keep those whose signed advert, fetched from them, names the answering gateway id and whose served certificate matches the signed `tls_pin_sha256`; with it `discovery_directories` may be empty; refused with discovery `off`; `docs/features/lan-discovery.md`) and `discovery_probes`
(1-10, default 5): see section 3.5. `"auto"` is a config error until it exists.

Advert `reach` (ADR-026; **Go node**, rendezvous-only form added 2026-12-07): `relays` (0-4 public https URLs, never a
relay name), `rendezvous` (0-4, same rules) and optional `stun` (0-4 public `host:port`, port 1-65535; the key is present
only when the list is set, so older adverts keep their exact bytes). Accepted when there is at least one relay, or at
least one rendezvous service and one STUN server (a rendezvous-only advert: the node punches a direct path and has no
relay fallback). Anything else is `bad_shape` (vectors `advert_reach_rendezvous`, `advert_reach_rendezvous_refused`).
The volunteer setup's `--join auto` skips rendezvous-only gateways, because its relay sidecar cannot punch. The
deprecated non-Go nodes still refuse rendezvous-only adverts.

`self_training` (object, default `{"enabled": false}`; **all five nodes**, ADR-023 slices S2a and S2b; vectors
`self_training`; `docs/features/network-self-training.md` section 4.1): the operator's opt-in to idle-time self-training with its caps. Keys: `enabled` (bool, default false),
`kinds` (list of `"eval"` and/or `"train"`, default `["eval"]`; empty with enabled=true is a config error), `idle_after_s`
(60-86400, default 600), `windows` (0-8 local-time ranges `"HH:MM-HH:MM"`, each part exactly two ASCII digits, no sign
or space; a range may wrap midnight, the start is inside and the end is not, start = end refused; empty = always), `max_minutes_per_day` (1-1440, default 180), `max_disk_gb` (0-`max_model_disk_gb` cap, default 20),
`max_gpu_util_pct` (0-100, default 10), `allow_gpu_with_loaded_models` (bool, default false), `require_no_user_input`
(bool, default true; applies on hosts that report user input, today Windows with the Go, Python or Rust node), `never_on_battery` (bool, default true; an
unknown power source counts as on battery; the TypeScript node reads the power source on Linux only and reports it as unknown on Windows and macOS, where Node.js has no call for it and no program is run to find out; on Linux a battery whose `scope` is `Device`, a wireless mouse or keyboard,
is not the machine's battery and is ignored: vectors `self_training.power_supply`), `preempt_s` (1-120, default 10). Every range is checked at start-up whether or
not the block is enabled (exit 2 on a value outside it). When enabled, the heartbeat `status` carries `idle_ready` (bool)
and `idle_blocked_by` (fixed tokens: `active_jobs`, `sandbox_busy`, `auto_load`, `cpu_util`, `ram_util`, `gpu_util`,
`gpu_unknown_model_loaded`, `temperature`, `outside_windows`, `on_battery`, `battery_unknown`, `user_input`,
`minutes_budget`, `disk_budget`, `settling`, and `idle_work` while an idle job runs; always in the order of the vectors
`self_training.blockers`), the capabilities message carries `self_training` (`enabled`, and when true
`kinds`, `windows`, `max_minutes_per_day`, `max_gpu_util_pct`, `preempt_s`), and the loopback `/status` shows the same
plus `minutes_used_today`. The commands `eval_job` and `train_job` are refused with `permission_denied` /
`self_training_disabled` before any handler unless `enabled` is true and the command's kind is listed. `eval_job` is
described in section 3.2; `train_job` has no handler (an allowed command ends as `unknown_op`). Idle is judged by the node from its own readings only.
A value of the wrong JSON type (`"yes"` or `1` for a boolean, `"600"` or `true` for a number, a fraction for a whole
number) is a config error; unknown keys inside the block are ignored (vectors `self_training.config`). The settling
period is measured on a clock that a change of the wall clock does not move; the daily budget follows the local date.

`tls{...}` configures the node-to-gateway HTTPS trust (CA, optional mTLS client identity and SHA-256 leaf certificate pin).
`pin_sha256` is a string: empty (no pin), or one to four SHA-256 digests of the leaf certificate DER (64 hex characters,
colons and upper case allowed) separated by commas, with spaces around the commas ignored. The leaf must match **one**
of them; the pin is checked after the chain and host name, never instead. The second and later pins are backups, so an
operator can publish the next certificate's pin before switching to it. A malformed entry (including an empty one, as
in a trailing comma) or more than four pins is a config error, never "no pin" (since 2026-11-12, all five nodes).
`pin_only` (bool, default false; **Go node**, ADR-037 P4, added 2026-12-01) trusts the gateway by the pin alone, with no
chain or host-name check, for a gateway with its own private CA whose pin came from its signed advert. It needs a pin
and refuses `ca_file` (config errors); the pin check runs on every handshake.
`ollama_tls{...}` is an optional independent trust policy for the node-to-provider-Ollama HTTPS connection; it must never reuse gateway credentials implicitly. TLS options on an HTTP URL are rejected. Certificate/key paths are resolved relative to the node config file. The Go reference node implements this independent provider trust policy first; the other language ports must add equivalent behavior and conformance tests before claiming parity.

### 10.1 `ollama_url` policy (SSRF defence, CWE-918; vectors `ollama_url`)
The node only talks to its *own* provider Ollama. `ollama_allow_remote` (bool, default `false`; a non-boolean is a config
error) is the only switch. Every language implements the same two checks, and both fail closed.

**Config-time check of the URL text** (exit code 2 on failure). The URL is parsed by this rule, not by a URL library,
so that every language accepts exactly the same strings:
1. It starts with `http://` or `https://` (lower case).
2. The rest contains none of `@ ? # % \`, whitespace or control characters (no userinfo, query, fragment, escapes).
3. Authority = up to the first `/`; the path after it must be empty or `/`.
4. Host: `[v6]` (must parse as IPv6) or a name/IPv4 without `:`. Optional `:port` = 1-5 digits, 1-65535.
5. Host is lower-cased and one trailing `.` removed. A host made of digits and dots, or starting with `0x`, must be a
   strict dotted quad (four decimal octets 0-255, no leading zeros), else rejected (`127.1`, `2130706433`, `0x7f.0.0.1`,
   `010.0.0.1`). Names: labels of `[a-z0-9_-]`, 1-63 chars, not starting or ending with `-`, total ≤ 253.
6. Names `metadata`, `metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal` are
   rejected. An IP literal must pass the address check below.

**Connect-time check of every resolved address** (DNS-rebinding safe: the node connects only to addresses that pass,
and fails the request when none do). IPv4-mapped (`::ffff:0:0/96`) and NAT64 (`64:ff9b::/96`) addresses are checked
as their embedded IPv4 address. Classes:
- *blocked, always*: `0.0.0.0/8`, `169.254.0.0/16` (cloud metadata), `224.0.0.0/4`, `240.0.0.0/4`, `100.100.100.200`,
  `168.63.129.16`, `::`, `fe80::/10`, `ff00::/8`, `fd00:ec2::254`.
- *local, allowed*: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7` (Docker
  networks and `host.docker.internal` are in these ranges).
- *remote*: everything else, including CGNAT `100.64.0.0/10`. Allowed only when `ollama_allow_remote` is `true`
  **and** the URL is `https://` (prompts never cross the internet in clear text).

The policy covers `ollama_url` only; `gateway_url` is expected to be remote.

CLI (all languages): `--config <file>` (or env `P2P_NODE_CONFIG`), `--once` (register + one heartbeat cycle, then exit),
`--print-capabilities`, `--version`. Exit codes: 0 ok, 1 runtime failure, 2 invalid config/usage.
`allowed_models` empty ⇒ every model in the built-in catalog is allowed (still digest-checked); non-empty ⇒ only those.
The same set limits what the node sees of a shared Ollama: loaded models outside it are not advertised (capabilities
`loaded`, heartbeat `status.loaded`), not counted against `max_loaded_models`, not unloaded and do not stop `auto_load`
(CWE-200, NIST AC-3). Capabilities `models` lists only allowed installed models.

## 11. Lifecycle: reconnect, retry, cancellation, shutdown (vectors `backoff`)
Every node behaves the same way. SECURITY/availability: CWE-400, CWE-404, NIST SP 800-53 SC-5, SC-24 (fail in a known
state).

**Reconnect.** A failed cycle (network error, non-2xx answer, bad JSON, gateway identity mismatch) never stops the node.
It waits `delay = b × (0.5 + r ÷ 2)`, with `r` uniform in [0, 1) from the language's ordinary (non-secret) random
generator, then tries again. `b` starts at 1 s, becomes `min(60, 2 × b)` after each failure and goes back to 1 s after a
successful cycle. The jitter spreads the reconnects of many nodes when a gateway restarts. HTTP 401 on any authenticated
call drops the session; the next cycle registers again (steps 1-3).

**Retry.** Terminal job events (`completed`, `error`) and command results are sent at most 3 times, 0.5 s and then 1 s
apart. A further attempt is made only after a network error (status 0 in the vectors), 429 or 5xx; any other answer
(including 401 and 404) ends the attempts. All other events (`token`, `scheduled`, ...) are sent once, because their order
matters, except that a node may send one again after a **429** with the same attempts and delays (the Go node does, since
2026-11-12): a 429 means the gateway refused the request before reading it, and the node sends a job's events one at a
time, so the order is kept and the gateway cannot see it twice. Nothing is retried once shutdown has begun. A retried event can reach the gateway twice when only the answer was
lost; the gateway ignores events for a job that has already ended.

**Cancellation.** `cancel_job` ends a running job with `error{code: cancelled, message: "job cancelled"}`. The node checks
for cancellation before it calls Ollama and after every streamed chunk, and closes the Ollama stream when it stops.
Since 2026-12-04 (ADR-055) the Go node also closes the backend request at once, also while the backend is still reading
the prompt and has sent no chunk yet (a long prefill), so the slot is free in about one scheduler tick instead of after
the prefill; the other ports should do the same (an HTTP request bound to a cancellable context or abort signal).

**Shutdown.** SIGINT or SIGTERM starts it; on Windows also Ctrl+C and Ctrl+Break (Go and TypeScript also handle closing
the console window, because their runtimes deliver it as a signal). In this order:
1. No further heartbeat is sent, so no new command arrives, and the status server closes. A command still being handled
   that would start a job is refused with `unavailable`.
2. Every admitted job is cancelled and ends with `error{code: unavailable, message: "node shutting down"}`, so the
   gateway can fail over at once instead of waiting for the heartbeat timeout.
3. The node waits at most 5 s (`shutdown_grace_s`) for its jobs to end, then exits with code 0. A node that closes
   the backend request on cancel (the Go node since ADR-055) ends a job in its prefill within that time. A job still
   waiting for the backend's first chunk after that is abandoned: its connection closes with the process, and the gateway sees the
   node stop heartbeating. A background `auto_load` still waiting for Ollama is treated the same way: the node never
   waits for it past the grace period.

Loaded models stay loaded in Ollama; the next start reconciles them. `--once` keeps its meaning: one cycle, wait for the
jobs it started, exit 0 or 1. The codes `cancelled` and `unavailable` are lower-case names that the draft proto
`ErrorCode` does not list yet; gateways treat any `error` event as the end of the job.

## 12. Job log lines (request attribution, added 2026-11-21; all five nodes)
So one id ties a client's request, the gateway's access log and the node's log together, the Go gateway puts its own
request id (the `X-Request-Id` it returns, `req-` and 16 hex) in `run_inference` as `gateway_request_id`. The field is
optional, inside the signed command, and a node that does not know it ignores it. Every node writes two log lines per
`run_inference` job it accepts:

* when it accepts the job: the job id and the gateway request id;
* when it posts a terminal event (`completed` or `error`) for any job (also refusals, run_job and eval_job): the job
  id and the outcome (`completed`, or the error code).

The wording and format follow the node's own log style; the fields are fixed. **SECURITY:** the gateway request id is
kept only when it matches `^[A-Za-z0-9._:-]{1,64}$` and is otherwise left out (CWE-117, CWE-113); the job id and the
error code are cleaned and cut like section 9.1 (64 and 40 characters). The lines never hold a prompt, an answer,
file contents, tool arguments, a key or a token (CWE-532, NIST AU-3 without content). Vectors: `job_log`
(`gateway_request_id` cases: the value sent, and what the node logs, `""` = left out).
