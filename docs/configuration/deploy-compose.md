# `deploy/compose.yml` (integration test stack)

## Location, format and loading

* **File:** `deploy/compose.yml`. Compose Specification (YAML), project name `p2p-ai-integration`.
* **Used by:** `deploy/smoke.py` runs ([commands/compose-smoke.md](../commands/compose-smoke.md)), the Docker test
  matrix on the maintainer's PC (`run_deploy.py` with an ephemeral-ports override), and developers testing one node
  language against the Go gateway.
* **Precedence:** values in the file win over image defaults. `${VAR}` is filled from the shell, then from the file
  given with `--env-file` (normally `deploy/.env`, written by `python deploy/generate_env.py`; never commit it).
  `${VAR:?message}` makes a variable required, `${VAR:-x}` gives a default.
* **Reload:** `docker compose -f deploy/compose.yml --env-file deploy/.env up -d --build <service>` recreates a changed
  service. Environment changes need a recreate, not a restart.
* **Real Ollama instead of the mock:** add `-f deploy/compose.ollama.yml` (and `deploy/gpu/nvidia.yml` or `amd.yml`); see [../tutorials/gpu-ollama.md](../tutorials/gpu-ollama.md). Quit any Ollama running outside Docker first: it can clash on port 11434 and GPU memory.
* **Purpose:** a **development and integration** stack: Go gateway, one node, a mock Ollama, and optionally the
  sandbox runner. CPU only. Not a public or volunteer deployment: use
  [peer-node-compose.md](peer-node-compose.md) for a compute supplier and `deploy/gateway/compose.yml` for a public
  gateway.

```sh
python deploy/generate_env.py
docker compose -f deploy/compose.yml --env-file deploy/.env up --build --wait
docker compose -f deploy/compose.yml --env-file deploy/.env --profile test run --rm smoke
```

## Variables

| Variable | Type | Default | Required | Used by | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_ADMIN_KEY` | secret string | none | yes | gateway, smoke | Admin bearer key, at least 16 characters (the gateway refuses shorter). From `generate_env.py` or a secrets manager (CWE-798) |
| `GATEWAY_ENROLL_TOKEN` | secret string | none | yes | gateway, node | Token a node must present to attach. The node's entrypoint moves it to an owner-only tmpfs file. **INSECURE, DEV ONLY:** `docker inspect` shows it in the node's environment (CWE-526); production uses a secret file |
| `GATEWAY_SIGNING_KEY` | secret string | none | yes | gateway | HMAC key for HTTP-registered nodes (not used by attached nodes) |
| `GATEWAY_NODE_REQUIRE_APPROVAL` | `true`, `false` | `false` | no | gateway, smoke | `true`: the node gets no work until approved; the smoke then tests approval ([features/node-approval.md](../features/node-approval.md)) |
| `GATEWAY_EXEC` | `off`, `admin`, `all` | `off` | no | gateway | Who may call `POST /v1/runs` ([features/sandbox-runner.md](../features/sandbox-runner.md)). `off` answers 404. Secure value: `off`, or `admin` outside a test |
| `GATEWAY_LICENCE_POOLS` | `true`, `false` | `false` | no | gateway | LIC-10: route a model whose OPTIONAL catalogue manifest units do not fit the request's licences, with those units left out, only to nodes listing `licence_pool_v1` ([features/licence-routing.md](../features/licence-routing.md) §9.4). Since 2026-12-06 (LIC-10b) a Go node lists it only while its engine is a forced NEXUS proxy that honours pools. Secure value: `false` unless your nodes run that setup (NIST AC-3) |
| `GATEWAY_MODEL_LICENCES_FILE` | path | empty (off) | no | gateway | ADR-056: model licence facts (`deploy/model-licenses.json`), used after the catalogue entry; strict, a bad file stops start-up ([model-licenses.md](model-licenses.md)). Secure value: the reviewed file, mounted read-only |
| `GATEWAY_MODEL_LICENCES_UNVERIFIED` | `on`, `off` | `off` | no | gateway | Also use facts entries marked `verified: false` (family rules). Secure value: `off` |
| `GATEWAY_LICENCE_SHARED_NETWORK` | `on`, `off` | `on` | no | gateway | ADR-056 L0: refuse models whose licence forbids hosting (MNPL) with 403 `licence_conflict`. Secure value: `on`; `off` only for a gateway that serves its owner alone |
| `GATEWAY_LICENCE_RECEIPTS` | `on`, `off` | `on` | no | gateway | ADR-056 D59: answers carry `X-P2P-Model-License` and `X-P2P-License-Obligations` |
| `GATEWAY_LICENCE_ATTESTERS` | comma-separated 40-hex peer ids, at most 16 | empty (off) | no | gateway | LIC-7b: nodes whose licence report (fresh `model_info`, bound to the catalogue's pinned digest, one registry id, no conflict) may fill a model's MISSING catalogue licence for routing. A declared catalogue licence always wins; until a report arrives the model stays `unknown`. Every recorded attestation goes to the audit trail. Security: list only nodes you run yourself, because their report is trusted for routing (NIST AC-3, CWE-345). Secure value: empty |
| `GATEWAY_WORKSPACE_SYNC` | `true`, `false` | `false` | no | gateway | Copy projects to the attached Go node ([features/node-workspace-sync.md](../features/node-workspace-sync.md)). Secure value: `false` unless projects are copied to nodes (NIST CM-7) |
| `GATEWAY_WORKSPACE_TOOLS` | `true`, `false` | `false` | no | gateway | Workspace tools on a project's node copy; needs `GATEWAY_WORKSPACE_SYNC`. The sandbox tools (`run_command`, `run_tests`, git) also need `GATEWAY_EXEC` and the `sandbox` profile ([features/sandbox-workspace-tools.md](../features/sandbox-workspace-tools.md)). Secure value: `false` unless used |
| `GATEWAY_RUN_PROBE` | `on`, `off` | `on` | no | gateway | With runs on, probe each runner's claimed toolchains and match run `requirements` only on what the probe confirmed ([features/probe-jobs.md](../features/probe-jobs.md)). `off` matches the self-reported record. Secure value: `on` (CWE-345) |
| `GATEWAY_TOOLCHAIN_MANIFEST_FILE` | path | empty | no | gateway | Signed toolchain manifest; with `GATEWAY_TOOLCHAIN_MANIFEST_KEY_FILE` (the release `cosign.pub`) and an optional `GATEWAY_TOOLCHAIN_MANIFEST_BUNDLE_FILE` it raises probed runners with a listed image digest to the level `manifest` ([features/toolchain-manifests.md](../features/toolchain-manifests.md)). Not passed by this test stack; set it in `.env` for a gateway that should use it. Secure value: set, with the key pinned from a trusted source (CWE-347) |
| `NODE_LANG` | `python`, `go`, `rust`, `typescript`, `cpp` | `python` | no | node | Which node image to build and run (`deploy/Dockerfile.node.<lang>`). Every language forwards sandbox runs and takes runs with inputs by reference; only `go` takes workspace tools |
| `P2P_MODEL` | model tag | `mock-model:1b` | no | mock-ollama, node, smoke | The model the mock serves and the node allows |
| `GATEWAY_CONTEXT_POOL_SIZE` | `standard`, `large` | `standard` | no | gateway | Context pool size preset; `large` fits 100 to 500 MB codebases and is meant only for 64 GB+ unified-memory machines (the `unified-64` and `unified-128` hardware profiles). Needs `GATEWAY_CONTEXT_POOL=true`. Security: fixed, finite limits; an unknown value stops the gateway ([features/context-pool.md](../features/context-pool.md#size-presets)). |
| `P2P_EMBED_MODEL` | model tag | empty | no | node, gateway, autopilot-e2e | Optional embedding model the node also serves; becomes the gateway's `GATEWAY_CONTEXT_POOL_EMBED_MODEL` and needs `GATEWAY_CONTEXT_POOL=true` (else the gateway refuses to start). Security: allow-listed by the node entrypoint; builds run under the editor's key ([features/embedding-retrieval.md](../features/embedding-retrieval.md)). |
| `P2P_OLLAMA_NUM_PARALLEL` | 1-4 or empty | empty (Ollama's default) | no | ollama (`compose.ollama.yml`) | Answer slots per loaded model (`OLLAMA_NUM_PARALLEL`). 2 lets two eval tasks share one pass over the weights on a CPU (about 1.4x combined writing speed, [features/cpu-speedups.md](../features/cpu-speedups.md)); each slot reserves its own KV cache, so RAM use grows. No security effect |
| `P2P_HOST_OLLAMA_NUM_GPU`, `P2P_HOST_OLLAMA_NUM_THREAD` | 0-999, 1-256 or empty | empty | no | ollama-guard (`compose.host-ollama.yml`) | Operator-set `num_gpu` / `num_thread` written into every inference call to the host Ollama (0 GPU layers = CPU-only eval rounds). The node cannot set them. A bad value stops the guard ([features/host-ollama.md](../features/host-ollama.md)) |
| `P2P_REPLAY_MODE`, `P2P_REPLAY_DIR`, `P2P_REPLAY_NORMALIZE`, `P2P_REPLAY_UPSTREAM` | `record`/`replay`/`hybrid`, host path, 0/1, `http://host:port` | required, required, `1`, `http://ollama:11434` | with `compose.replay.yml` | ollama-replay | Record/replay proxy between node and Ollama for engine-only eval rounds ([commands/ollama-replay.md](../commands/ollama-replay.md)). The folder holds prompts and answers: keep it outside the repository. TEST ONLY |
| `P2P_NODE_PLATFORM` | `auto`, `off`, absolute path | `auto` | no | node | Capability record v1 ([features/peer-capabilities.md](../features/peer-capabilities.md)); a routing hint only |
| `P2P_NODE_MAX_CPU_UTIL_PCT` | 1-100 | `100` | no | node | The node's overload threshold. 100 here because image builds share the host; real nodes keep 95 |
| `P2P_NODE_RAM_GB` | number | `4` | no | node | RAM the node advertises for models. The models run in the mock Ollama, not in the node's 512 MiB container, so the node must not report its own limit (the gateway would then size every model as too big and answer 503). Real stacks report the Ollama host's memory |
| `P2P_NODE_SANDBOX_SOCKET` | absolute path | empty | no | node | Empty: the node refuses `run_job`. With the `sandbox` profile (any `NODE_LANG`): `/run/p2p-sandbox/sandbox.sock` |
| `P2P_NODE_WEB_SOCKET` | absolute path | empty | no | node | Empty: the node answers every `web_fetch` with `net_tools_disabled` and advertises no `net` record. With the `web` profile and `NODE_LANG=go` (the only node that forwards `web_fetch`; the entrypoint refuses it for the others): `/run/p2p-web/web.sock` ([features/web-fetch.md](../features/web-fetch.md)) |
| `GATEWAY_NET_TOOLS` | `off`, `admin`, `all` | `off` | no | gateway, web-e2e | Who may use `web_fetch` and `web_browse` ([configuration/gateway-compose.md](gateway-compose.md)). Secure value: `off`, or `admin` to try it. Needs `GATEWAY_WORKSPACE_SYNC` and `GATEWAY_WORKSPACE_TOOLS` |
| `GATEWAY_COMPOSE_TESTS` | `true`, `false` | `false` | no | gateway | Offers `compose_up_test` on volunteers' compose brokers ([configuration/gateway-compose.md](gateway-compose.md), [features/compose-broker.md](../features/compose-broker.md)). Needs `GATEWAY_WORKSPACE_TOOLS` and `GATEWAY_EXEC`. Secure value: `false` |
| `GATEWAY_SPACES_AGENTS` | boolean | `false` | no | gateway | Models in agent runs may use workspaces (toolkit `space`). Secure value: `false` unless wanted |
| `GATEWAY_SPACES`, `GATEWAY_SPACES_PER_KEY`, `GATEWAY_SPACES_FILE`, `GATEWAY_SPACES_PREVIEW_LISTEN`, `GATEWAY_SPACES_PREVIEW_ORIGIN` | word, integer, path, address, address | `off`, `2`, empty, empty, empty | no | gateway | Workspaces on attached providers' machines ([configuration/gateway-compose.md](gateway-compose.md), [features/peer-spaces.md](../features/peer-spaces.md)). Secure value: `off`, or `admin` to try it. This stack publishes no preview port; previews need one, behind TLS |
| `GATEWAY_NET_ALLOWED_HOSTS`, `GATEWAY_NET_MAX_TEXT_BYTES` | list, integer | empty, `65536` | no | gateway | Hosts an agent run may fetch from without asking its owner, and the most page text per call. Keep the list empty or short: every entry is a host a model can send data to in an address without a person seeing it |
| `P2P_EGRESS_MODE` | `docs`, `open` | `docs` | no | egress, web-e2e | The egress proxy's mode ([features/egress-proxy.md](../features/egress-proxy.md)): `docs` lets only the built-in documentation and package sites plus `P2P_EGRESS_ALLOW_HOSTS` through; `open` every public host but `P2P_EGRESS_BLOCK_HOSTS`. Private, loopback, link-local and metadata addresses are refused in both. Secure value: `docs` |
| `P2P_EGRESS_ALLOW_HOSTS`, `P2P_EGRESS_BLOCK_HOSTS`, `P2P_EGRESS_RATE_PER_MIN`, `P2P_EGRESS_MAX_MB_PER_DAY` | lists, integers | empty, empty, `60`, `500` | no | egress | The volunteer's own list additions and limits ([configuration/compose-egress.md](compose-egress.md)) |
| `SMOKE_WEB_ALLOWED_URL`, `SMOKE_WEB_UNLISTED_URL`, `SMOKE_WEB_PRIVATE_URL` | URL or `-` | `https://docs.python.org/3/`, `https://example.com/`, empty | no | web-e2e | Pages the real-stack check fetches: one the proxy allows, one it does not list (checked in mode `docs` only), and a public name that resolves to a private address (empty skips it). `-` skips the checks that need the internet ([commands/smoke-web.md](../commands/smoke-web.md)) |
| `SMOKE_MODEL`, `SMOKE_AUTO_APPROVE` | model tag, `0`/`1` | empty, `0` | no | web-e2e, toolkits-e2e | With a real model, the agent-run part of the check. **INSECURE, DEV ONLY:** `SMOKE_AUTO_APPROVE=1` approves without a person, throw-away stacks only |
| `SANDBOX_TOOLKIT` | empty, `dev-core-debian12`, `dev-core-ubi9`, `dev-core-ubuntu2604` | empty | no | sandbox | Which runner image the `sandbox` service builds: empty is `deploy/Dockerfile.sandbox` (sh, coreutils, Python 3.13); a name is `deploy/Dockerfile.sandbox.<name>` with git, gcc/g++/make, Python with pytest and Node.js ([features/dev-images.md](../features/dev-images.md)). Tools only: the isolation is the same. A name with no Dockerfile fails the build |
| `SMOKE_SANDBOX` | `0`, `1` | `0` | no | smoke | `1` runs the `/v1/runs` checks (any `NODE_LANG`; needs `GATEWAY_EXEC` and `P2P_NODE_SANDBOX_SOCKET` above) |
| `SMOKE_SANDBOX_NO_INPUTS` | `0`, `1` | `0` | no | smoke | `1` (with `SMOKE_SANDBOX=1`) when the node does not download run inputs by reference (no current `NODE_LANG` needs it since 2026-11-12; kept for older node images): the inputs check then expects `503` for a run with inputs instead of running it |
| `SMOKE_SANDBOX_DEV_CORE` | `0`, `1` | `0` | no | smoke | `1` also runs the dev-core checks: C and C++ through make, Node.js, pytest and git in one job, and routing by requirements. Needs a `dev-core-*` `SANDBOX_TOOLKIT` |
| `SMOKE_WORKSPACE_TOOLS` | `0`, `1` | `0` | no | smoke | `1` (with `SMOKE_SANDBOX=1`, `GATEWAY_WORKSPACE_SYNC=true`, `GATEWAY_WORKSPACE_TOOLS=true`) copies a project to the node and checks the sandbox workspace tools: the copy's files, writes that stay in the sandbox, no network, the project's tests, argv only, editors only |

No value in this file is a real secret: the three required secrets come from `deploy/.env`, which `generate_env.py`
fills with random values. Rotate them if the file is ever shared.

## Services

### Shared hardening (`x-hardening`, used by `mock-ollama`, `gateway`, `node`, `smoke`)

| Key | Value | Security effect |
|---|---|---|
| `cap_drop` | `[ALL]` | No Linux capabilities (CIS Docker 5.3) |
| `security_opt` | `no-new-privileges:true` | setuid files cannot raise privileges (CIS Docker 5.25) |
| `read_only` | `true` | Immutable root filesystem (CIS Docker 5.12) |
| `tmpfs` | `/tmp`; the gateway's has 64 MiB, `noexec`, `nosuid`, `nodev` | Scratch space that never reaches disk. The gateway's limit (2026-12-22) keeps leftovers from using up its memory (CWE-400) |
| `restart` | `"no"` | A test stack: a crash stays visible |
| `networks` | `[p2p]` | One private bridge network; only the gateway API port is published, on loopback |

Each service also has its own resource limits (CIS Docker 5.10, 5.11, 5.28; NIST SC-5), checked by
`scripts/compose-hardening-check.py` ([commands/compose-hardening-check.md](../commands/compose-hardening-check.md)):

| Service | `mem_limit` (= `memswap_limit`) | `cpus` | `pids_limit` |
|---|---|---|---|
| `mock-ollama` | 128m | 1 | 64 |
| `gateway` | 512m | 2 | 256 |
| `node` | 512m | no cap | 256 |
| `smoke` | 256m | 1 | 64 |
| `sandbox` | 1g | 2 | 256 |

### `gateway`

Go gateway image (`deploy/Dockerfile.gateway`). Listens on 8080 (API, published as `127.0.0.1:8080`) and 8090 (node
attachment, not published). Keeps its node-signing key on `gateway_data` and writes only the public key to
`gateway_pub`. `GATEWAY_P2P_ONLY=true` (it never talks to Ollama itself) and `GATEWAY_ALLOW_PRIVATE_NODES=false`
([node endpoint guard](../features/node-endpoint-guard.md), CWE-918). **INSECURE, DEV ONLY:** `GATEWAY_ALLOW_INSECURE_HTTP=true`, plaintext on the private network; use TLS for
anything reachable from other hosts. Healthy once `/health` answers.

### `node`

The node of `NODE_LANG`. Waits for a healthy gateway and mock Ollama, and for a healthy `sandbox` when that profile is
on (`required: false`, so it is skipped otherwise). Volumes: `gateway_pub` read-only at `/keys`, `node_data` at `/data`
(its identity key), `sandbox_sock` **read-only** at `/run/p2p-sandbox` (it can connect to the socket but cannot create
or remove files there).

| Key | Value | Why | Security impact |
|---|---|---|---|
| `dns_opt` | `["timeout:1", "attempts:2"]` | On Docker Desktop a lookup of a stopped container's name takes 4 to 8 s before it fails ([measured](../../HistoryTest/runs/2026-11-15_200609Z_node-typescript_202df90/RUN.md)); with these options about 2 s (3 s in Node.js, [measured](../../HistoryTest/runs/2026-11-15_200817Z_node-typescript_202df90/RUN.md)). A node whose backend died then opens its backend breaker sooner, and the jobs it was just sent fail over sooner. Every name the node resolves here is a compose service, which answers in milliseconds. | Availability only (NIST SC-5). Never on a node that resolves public names: the peer-node and volunteer stacks set it only on Go nodes that resolve Compose names alone and use the looser bounded `compose.direct-gateway*.yml` value (`timeout:2, attempts:1`) where a slow public resolver could otherwise fail lookups ([peer-node-compose.md](peer-node-compose.md); `scripts/test_node_dns_opt.py` checks every layout). |

### `mock-ollama`

A test-only Ollama stand-in (`deploy/mock_ollama.py`) that serves `P2P_MODEL`.

The script also reads these variables (native test scripts set them; Compose leaves them at their defaults):

| Variable | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `MOCK_OLLAMA_MODELS` | comma list | none (required) | model names | The models it serves. |
| `MOCK_OLLAMA_PORT` | integer | `11434` | 1-65535 | Listen port. |
| `MOCK_OLLAMA_HOST` | string | `0.0.0.0` | `0.0.0.0`, `127.0.0.1` | Bind address; native scripts use loopback. |
| `MOCK_OLLAMA_SLOW_PULL_S` | integer | `0` | 0-900 | Stream `/api/pull` progress for that many seconds ([pull-heartbeat-e2e.md](../commands/pull-heartbeat-e2e.md)). |
| `MOCK_OLLAMA_HANG_S` | integer | `0` | 0-120 | Wait that many seconds before each `/api/generate` answer (added 2026-11-15, [selftrain-e2e.md](../commands/selftrain-e2e.md) idle-lost mode). |
| `MOCK_OLLAMA_BUSY_S` | integer | `0` | 0-120 | Busy-model mode (added 2026-11-17, [busy-heartbeat-e2e.md](../commands/busy-heartbeat-e2e.md)): every chat or generate with text streams for that many seconds (ten chunks a second), and `GET /api/ps` or `/api/tags` waits while such a generation runs (at most the same time), as a busy real model looked from the nodes in the PC runs. Test only; bounded, so no request can hold a thread longer. |
| `MOCK_OLLAMA_BUSY_STALL` | integer | `1` | 0, 1 | With busy-model mode: `1` makes `/api/ps` and `/api/tags` wait while a slow stream runs (the 2026-11-17 PC behaviour); `0` lets them answer at once (the real Ollama of the 2026-11-21 PC runs). Added 2026-11-21, `busy_heartbeat_e2e.py --mock-no-stall`. | Test-only mock; closed allow-list (CWE-20). |
| `MOCK_OLLAMA_TAGS_MS` | integer | `0` | 0-10000 | Every `/api/tags` waits this many milliseconds, like a host Ollama with many models installed (the PC: about 2300 ms with 54 models). Added 2026-11-21, `busy_heartbeat_e2e.py --mock-tags-ms`. | Test-only mock; bounded delay (CWE-400). |

Security: each value is checked against its range and the mock exits 2 otherwise (CWE-20); the hang is capped at
120 s per request (CWE-400). Test only, never in a production stack.

### `smoke` (profile `test`)

Runs `deploy/smoke.py` once against the gateway ([commands/compose-smoke.md](../commands/compose-smoke.md)).

### `sandbox` (profile `sandbox`)

The `p2psandbox` runner (`deploy/Dockerfile.sandbox`, or `deploy/Dockerfile.sandbox.<SANDBOX_TOOLKIT>` for a dev-core
image; [commands/p2psandbox.md](../commands/p2psandbox.md), [features/dev-images.md](../features/dev-images.md)). The
image is tagged `p2p-ai/sandbox:<SANDBOX_TOOLKIT>` (`p2p-ai/sandbox:dev` for the base). Every key below is part of the
isolation; do not remove any of them.

| Key | Value | Security effect |
|---|---|---|
| `network_mode` | `none` | No network interface but loopback; the runner also checks this and refuses to start otherwise (NIST SC-7) |
| `cap_drop` | `[ALL]` | No capabilities (CIS Docker 5.3) |
| `security_opt` | `no-new-privileges:true` | No privilege gain through setuid (CIS Docker 5.25). Docker's default seccomp profile stays on: never add `seccomp=unconfined` (CIS Docker 5.21) |
| `read_only` | `true` | Jobs cannot change the image's files (CIS Docker 5.12) |
| `user` | `"10002:10001"` | Not root, and not the node's UID 10001; the shared group lets the node use the 0660 socket (CWE-250) |
| `init` | `false` | The runner must be PID 1 to kill leftover job processes; it refuses to start otherwise |
| `pids_limit` | `256` | Fork-bomb bound for the whole container (CIS Docker 5.28) |
| `mem_limit`, `memswap_limit` | `1g` | Memory bound, no extra swap (CIS Docker 5.10) |
| `cpus` | `2` | CPU bound (CIS Docker 5.11) |
| `ulimits.core` | `0` | No core dumps (they could hold job data) |
| `tmpfs /work` | `rw,exec,nosuid,nodev,size=512m,uid=10002,gid=10001,mode=0700` | Job workspaces in memory, size-bounded. `exec` is written out because Docker mounts a tmpfs `noexec` by default, which would stop a job from running a program it compiled. `nosuid` and `nodev` stay |
| `tmpfs /tmp` | `rw,nosuid,nodev,noexec,size=16m,...,mode=0700` | Small scratch space; jobs use the workspace's own `.tmp` |
| `environment` | `P2P_SANDBOX_GATEWAY_ID: p2p-gateway`, `P2P_SANDBOX_GATEWAY_PUBKEY_FILE: /keys/gateway_public_key_hex` | The gateway whose signature the runner accepts |
| `volumes` | `gateway_pub:/keys:ro`, `sandbox_sock:/run/p2p-sandbox` | The public key (read-only) and the socket directory |
| `healthcheck` | Python connects to the socket every 3 s | Healthy once the runner serves |
| `restart` | `"no"` | Exit 3 (socket replaced by a job) stays visible in a test run. A production deployment restarts it |

### `egress` and `web` (profile `web`)

The egress proxy `p2pegress` ([commands/p2pegress.md](../commands/p2pegress.md)) and the web runner `p2pweb`
([commands/p2pweb.md](../commands/p2pweb.md)): a volunteer node's way to read public web pages for `web_fetch`
([features/web-fetch.md](../features/web-fetch.md)). The same settings as in `deploy/compose.egress.yml`
([compose-egress.md](compose-egress.md)), with two differences: the web runner reads the gateway's real public key
from `gateway_pub` (no test key pair) and waits for the gateway to be healthy. The layout is the control:

| Key | Value | Security effect |
|---|---|---|
| `egress.networks` | `[net-internal, net-out]` | The only container with a route out; no `ports:`, so the volunteer's connection is not offered to anyone else (NIST SC-7) |
| `web.networks` | `[net-internal]` | No route out and none to the LAN; the runner refuses to start if it finds a default route (fail closed) |
| `node.networks` | `[p2p]` (from `x-hardening`) | The node never joins `net-internal` or `net-out`; the read-only `web_sock` socket is its only path to the runner |
| `web.user` | `"10005:10001"` | Its own UID, the node's group, so the node can use the 0660 socket and nothing else |
| `cap_drop`, `security_opt`, `read_only` | `[ALL]`, `no-new-privileges:true`, `true` | As for the sandbox (CIS Docker 5.3, 5.12, 5.25); Docker's default seccomp profile stays on |
| `mem_limit`, `cpus`, `pids_limit`, `ulimits.core` | `128m`/`256m`, `1`, `64`, `0` | Bounds for the proxy and the runner (CIS Docker 5.10, 5.11, 5.28; CWE-770) |
| `web.volumes` | `gateway_pub:/keys:ro`, `web_sock:/run/p2p-web` | The gateway's public key, whose signature the runner checks on every command, and the socket directory. No project folder and no workspace |
| `egress.environment` | `P2P_EGRESS_MODE` and the list and limit variables above | The volunteer's choice of what may be reached |

### `web-e2e` (profile `webtest`)

Runs `deploy/smoke_web.py` once against the gateway ([commands/smoke-web.md](../commands/smoke-web.md)). Same
hardening as `smoke`. Needs the `web` profile, `NODE_LANG=go`, `P2P_NODE_WEB_SOCKET`, and `GATEWAY_NET_TOOLS`,
`GATEWAY_WORKSPACE_SYNC`, `GATEWAY_WORKSPACE_TOOLS` on the gateway.

## Networks

`p2p`: one bridge network for `mock-ollama`, `gateway`, `node`, `smoke` and the other test clients. The sandbox is
on no network. With the `web` profile: `net-internal` (`internal: true`, no route out) for the web runner and the
proxy, and `net-out` (an ordinary bridge) for the proxy only.

## Volumes

| Volume | Holds | Notes |
|---|---|---|
| `gateway_data` | The gateway's node-signing key (owner-only) and state | Secret key material: never mount it into another service |
| `gateway_pub` | `gateway_public_key_hex`, public | Read-only in the node and the sandbox |
| `node_data` | The node's identity key | Owner-only file inside |
| `sandbox_sock` | The runner's socket | `driver_opts`: tmpfs, `size=1m,uid=10002,gid=10001,mode=0750`: owned by the runner, searchable by the node's group, nobody else |
| `web_sock` | The web runner's socket | `driver_opts`: tmpfs, `size=1m,uid=10005,gid=10001,mode=0750`; read-only in the node |

## Example: test the sandbox runner

```sh
export NODE_LANG=go GATEWAY_EXEC=all P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock SMOKE_SANDBOX=1
docker compose -f deploy/compose.yml --env-file deploy/.env --profile sandbox up --build --wait
docker compose -f deploy/compose.yml --env-file deploy/.env --profile sandbox --profile test run --rm smoke
docker compose -f deploy/compose.yml --env-file deploy/.env --profile sandbox --profile test down -v
```

To also test the sandbox workspace tools on a project copy, add
`GATEWAY_WORKSPACE_SYNC=true GATEWAY_WORKSPACE_TOOLS=true SMOKE_WORKSPACE_TOOLS=1` to the `export` line.

## Example: test web fetch through the whole chain

Needs Docker and the internet (the page checks; set the three `SMOKE_WEB_*_URL` to `-` without it).

```sh
export NODE_LANG=go P2P_NODE_WEB_SOCKET=/run/p2p-web/web.sock GATEWAY_NET_TOOLS=admin \
  GATEWAY_WORKSPACE_SYNC=true GATEWAY_WORKSPACE_TOOLS=true GATEWAY_AGENT_RUNS=true
docker compose -f deploy/compose.yml --env-file deploy/.env --profile web up --build --wait
docker compose -f deploy/compose.yml --env-file deploy/.env --profile web --profile webtest run --rm --build web-e2e
docker compose -f deploy/compose.yml --env-file deploy/.env --profile web --profile webtest down -v
```

Mode `open` with a name that resolves to a private address: add `P2P_EGRESS_MODE=open
SMOKE_WEB_PRIVATE_URL=https://192.168.1.1.nip.io/` to the `export` line.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `required variable GATEWAY_ADMIN_KEY is missing` | Run `python deploy/generate_env.py` and pass `--env-file deploy/.env` |
| `sandbox` exits 2 | Read `docker compose logs sandbox`: usually the network check (keep `network_mode: none`) or an `init: true` override |
| Smoke `/v1/runs` checks get 404 | `GATEWAY_EXEC` was not passed to the gateway (export it before `up`) |
| `web-e2e`: `web_fetch` never becomes available | `NODE_LANG` is not `go`, `P2P_NODE_WEB_SOCKET` is empty, or the `web` service is not healthy (`docker compose logs web`: exit 2 means it found a default route) |
| `web-e2e`: every page is `unreachable` | The machine reaches the internet through a TLS-inspecting proxy: the web runner needs that proxy's CA file in `SSL_CERT_FILE` (an override file for the `web` service). There is no switch to turn verification off |
