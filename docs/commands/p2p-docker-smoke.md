# Docker P2P node integration smoke test (`scripts/p2p.py docker-p2p`)

## Purpose

Prove both real provider inference paths:

    API client → Go gateway (node port 8090) → P2P-AI node → provider-local Ollama
    Web frontend → Go gateway (node port 8090) → P2P-AI node → provider-local Ollama

The node can be any of the five implementations (`--node-lang`). It attaches to the gateway's own node
port with the enrollment token; there is no bridge container (2026-11-07).

The web path exercises the actual web server's authenticated HTTP session, CSRF and /api/chat
flow through the fixed-upstream ingress. With `--browser` (2026-11-21) a real Chromium also uses the app
through the ingress and proves it cannot reach Ollama ([Browser stage](#browser-stage---browser)); with
`--e2e-check` the native matrix's API check `scripts/e2e_check.py` runs through the same ingress
([e2e_check stage](#e2e_check-stage---e2e-check)). Request ids across every service are logged since
NODE-SPEC section 12 (2026-11-21).

This test uses a real Ollama container and downloaded model, not the mock Ollama from deploy/compose.yml.
It deliberately starts two separate Ollama services:
- legacy Ollama canary on direct_ollama;
- provider Ollama on provider_backend.

The default gateway has no network membership in either Ollama network and has GATEWAY_OLLAMA_URL empty.
The P2P request must therefore be executed by the registered provider node.

## Run

From the repository root:

**Windows 11 (PowerShell):**

    python scripts/p2p.py docker-p2p --model llama3.2:1b
    python scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang go

**Linux/macOS (Bash):**

    bash scripts/p2p.sh docker-p2p --model llama3.2:1b --node-lang rust

### Options

| Option | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `--model` | Ollama tag | `llama3.2:1b` | `[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}` | Model downloaded into the provider Ollama and served by the node. Anything else exits 2 before Docker runs. |
| `--node-lang` | string | `python` | `python`, `go`, `rust`, `typescript`, `cpp` | Node image to build (`deploy/Dockerfile.node.<lang>`). Allow-listed because it becomes part of a Dockerfile path. |
| `--latency-baseline` | integer N | `0` (off) | 0-200 | After the smoke checks and the web smoke, send N streamed and N non-streamed fixed requests and record the gateway's latency histograms ([latency-baseline.md](latency-baseline.md)). Turns on the run's `/metrics` with a new random token that reaches only the gateway and the baseline script, through the environment, and is redacted from reports and logs. A value outside 0-200 exits 2 before Docker runs. |
| `--no-build` | flag | off | | Use the `p2p-ai/*` images already on this host (built from the same Dockerfiles) instead of building them; Compose is told `--pull never`, so a missing image stops the run instead of being fetched. |
| `--no-pull` | flag | off | | Do not download the model: copy it from a local Ollama models folder into this run's provider Ollama volume ([No-download model](#no-download-model---no-pull)). Saves the download on every run. |
| `--models-dir` | folder | `OLLAMA_MODELS`, else `~/.ollama/models` | an existing folder | With `--no-pull`: the Ollama models folder (with `manifests-v2/` or `manifests/`, and `blobs/`) to copy the model from. Mounted read-only. Without `--no-pull` it exits 2. |
| `--backend` | string | `cpu` | `cpu`, `gpu` | `gpu` is opt-in: reserves GPU device(s) for the provider Ollama through a generated Compose override and bounds the jobs; prints a warning that the GPU may also draw the display ([features/docker-gpu-backend.md](../features/docker-gpu-backend.md)). |
| `--gpu-count` | integer | `1` | 1-8, only with `--backend gpu` | Number of GPU devices to reserve. With `--backend cpu` any value but 1 exits 2. |
| `--e2e-check` | flag | off | | After the API smoke and before the web smoke, run `scripts/e2e_check.py` through the ingress (18 checks: keys, OpenAI and Ollama APIs, streams, a client tool call, caps, rate limit). The admin key reaches it through `E2E_ADMIN_KEY` only. |
| `--browser` | flag | off | | After the API smoke and before the web smoke (which revokes the web's temporary gateway key at its end), run the web app's Compose Playwright test `P2P-AI-Web/TypeScript/tests/compose` in a real Chromium against the ingress. Needs Node.js and `npm ci` in `P2P-AI-Web/TypeScript` (exit 2 otherwise). |
| `--chromium` | file | none | an existing file | With `--browser`: a Chromium binary for Playwright (`PW_CHROMIUM_PATH`), for machines whose browser revision differs from the project's Playwright. Give it a browser you trust. |
| `--keep` | flag | off | | Leave the stack, its volumes and the private env file in place for inspection. |
| `--report` | file path | none | a file in an existing directory, not a symbolic link | Write a JSON test report (commit, host, Docker, model digest, every step), secrets redacted. See [p2p-test-report.md](p2p-test-report.md). |
| `--logs` | directory path | none | a directory, not a symbolic link | Save every container log of the run to `DIR/<project>.log` before cleanup, secrets redacted, owner-only. See [p2p-test-report.md](p2p-test-report.md). |

Exit code: 0 when every stage passes; otherwise the exit code of the first failing step (2 for a bad option,
or for a passing run whose `--report` could not be written); 3 before any build when rootless Podman lacks the `memory`, `pids` or `cpu` cgroup controllers, for example Podman's WSL machine on Windows: use Docker Desktop there, see [container-engines](../features/container-engines.md)). Every `docker-*` command and `stack-up` make this check.

The runner creates a random Compose project, unique networks/volumes, and fresh per-run gateway credentials
in a temporary secret file. It asks Docker to allocate ephemeral loopback-only ingress ports and discovers
the assigned ports after startup. The runner does not read or reuse deploy/.env.

By default it removes only that run's containers, networks, volumes and secret file. The model is downloaded
again on the next run. Add --keep to retain the isolated stack and its temporary env file for diagnostics.
The runner prints the project and env-file path when --keep is used. On Windows, restrictive ACL behavior
for the temporary secret file still requires a runtime verification.

## What it verifies

1. Both the legacy canary and provider Ollama are running and healthy.
2. The Go gateway is configured with GATEWAY_OLLAMA_URL empty and is not attached to either Ollama network.
3. The provider model is pulled and warmed only on provider-local Ollama.
4. The gateway creates its Ed25519 node-signing key on its own volume and writes only the public key to the
   `gateway_pub` volume, which the node mounts read-only.
5. The node calls the gateway's node port with the enrollment token, proves its identity key, and is
   attached before network assertions begin (the gateway's node-port `/health` reports it).
6. Inspect actual Docker network membership and require the exact expected network set for gateway, web, ingress, node, legacy canary and provider Ollama; any extra network attachment fails the test.
7. Gateway, web, ingress and the node cannot reach the legacy Ollama canary. Gateway, web and ingress cannot
   reach provider Ollama. Only the provider node can reach its provider Ollama.
8. Web can reach the gateway API; the node can reach the gateway's node port but cannot reach web or resolve
   ingress; web and ingress cannot reach the node. Node probes run in a throw-away sidecar container that
   joins the node's network namespace (no capabilities, read-only, unprivileged), because the Go, Rust and C++
   images have no Python.
9. An authenticated OpenAI-compatible chat request travels gateway → P2P node → provider Ollama
   and returns non-empty content. Unauthenticated requests are rejected. The temporary user API key is
   revoked in a finally block and a follow-up request with that key must be rejected.
   With the same key (2026-11-08) the smoke also checks the catalog and API routes: `/v1/models` and
   `/api/ps` list the routed model, `/api/show` answers without the modelfile, `/v1/completions` returns
   text through the node, `/v1/embeddings` returns vectors or the clear 503 for attached-only models,
   a user key gets 403 on `/api/pull`, and a key limited to another model neither lists nor calls it
   (404). See [features/gateway-api-routes.md](../features/gateway-api-routes.md).
   Streaming (added 2026-11-08, `stream_checks`): `/v1/chat/completions` with `stream: true` must answer
   `text/event-stream` with text chunks, a `finish_reason` of `stop` or `length`, the usage chunk that
   `stream_options.include_usage` asks for, and `data: [DONE]` last; `/v1/completions` the same without the
   usage chunk; `/api/chat` and `/api/generate` must stream `application/x-ndjson` whose last object has
   `done: true` and no error; `/api/generate` must also answer without streaming.
   Cancellation (added 2026-11-08, `cancellation_checks`): the smoke reads the per-key concurrency limit
   from `/v1/status` (`limits.max_concurrent_per_key`, 4 by default), then opens that many streams plus two,
   one after another, and drops each TCP connection after its first text chunk. Every stream must get a slot
   within 8 s, so a stream the client dropped must have freed both the key's gateway slot (otherwise 429
   `concurrency_limit`) and the node's job slot (otherwise 503 from the node). The node's in-flight count in
   `/v1/status` must return to 0, and a normal request must then complete. With the real model these are
   ordinary generations capped at 256 tokens; the runner prints an INFO line with the time taken.
10. The fixed-upstream ingress exposes only loopback host ports for gateway and web, and the node protocol is
    not reachable through it (`/v1/node/identity` on the API port answers 404).
11. The existing gateway/web smoke runs against the same base-only Compose project: web admin login, session cookies, CSRF rejection, model listing, web `/api/chat` through the P2P node, gateway restart persistence, post-restart web chat, and temporary key revocation.
12. During both node-offline and provider-Ollama-offline tests, the same authenticated web smoke must observe gateway and web inference fail with HTTP 5xx; the frontend must not synthesize a response or use a direct Ollama fallback.
13. The network checker runs again after gateway restart/recovery to prove the node re-registers and both Ollama routes remain blocked.
14. Stop the only P2P node; the gateway must return 5xx rather than falling back to either Ollama or a simulated response. Restore the node and verify peer/network recovery.
15. Keep the node online but stop provider Ollama; inference must again fail with 5xx. Restore Ollama and the node, recheck isolation and require a successful recovery inference.

The web smoke uses the actual web server's authenticated HTTP/session/CSRF API; `--browser` adds the real browser UI test. Negative outage checks currently accept the 5xx class; stable error-code assertions remain open. Embeddings: since Ollama 0.40 a model without the `embedding` capability (llama3.2:1b, granite4:3b) is refused by Ollama, and the gateway answers 502 `upstream_error` "node error"; the smoke accepts that refusal for such a model only (2026-11-21). A clearer error code for it is a follow-up. Cancellation reaching the provider's Ollama is proved only on the mock stack (`deploy/compose.yml`, below); per-request node execution attribution, GPU inference, multi-host operation, and sharded model execution remain separate gates. Those are separate acceptance gates in NEXT_TODO.md.

### Cancellation on the mock stack

`deploy/compose.yml` runs the same `deploy/smoke.py` against the test-only mock Ollama
(`deploy/mock_ollama.py`). There the smoke also sets `SMOKE_MOCK_OLLAMA_URL=http://mock-ollama:11434`:
the cancellation streams carry the text `[mock-slow-stream]`, which makes the mock stream 400 small chunks
50 ms apart (about 20 s) instead of answering at once. Because the generation would still be running,
an 8 s wait for each next slot cannot pass unless cancellation works end to end. The mock counts the slow
streams it started and the ones whose reader closed the connection early (`GET /mock/stats`, private
compose network only), and the smoke requires the two counts to be equal: the node closed its Ollama
request for every stream the client dropped. Mutation checks (2026-11-08): a gateway that never frees a
key's slot, a gateway that does not send `cancel_job` to the node, a Python node that ignores
`cancel_job`, and a gateway that leaves out `data: [DONE]` each make the smoke fail.

The mock reuses the node suite's `OllamaHandler` (`P2P-AI-Nodes/Python/tests/mocks.py`) with its own owner
class, so the two can drift apart. `scripts/test_mock_ollama.py` (no Docker; `python3 -I
scripts/test_mock_ollama.py`) parses both handlers and fails when the compose `Mock` lacks an attribute
either one reads, then serves the mock on a loopback port and calls every route a node uses (`/api/tags`,
`/api/ps`, `/api/version`, `/api/generate` load, unload and generate, `/api/chat`, `/api/pull`,
`/mock/stats`, and an unknown route that must answer 404). It was added on 2026-11-09 after `/api/tags`
and `/api/generate` raised `AttributeError` on main while this smoke still passed (chat does not read
those attributes).

### No-download model (`--no-pull`)

Instead of `p2p-model-init` (which downloads the model through `model_egress`), the runner reads the model's
manifest in the local models folder, lists the blobs it
names, and copies only those into the run's `p2p_ollama_data` volume. Then it loads the model once, as
model-init does after a pull.

The manifest is looked up in both Ollama layouts, newest first: `manifests-v2/ollama.com/<namespace>/<model>/<tag>`
(Ollama 0.40 and newer, seen on Windows with 0.40.22 on 2026-12-12) and `manifests/registry.ollama.ai/<namespace>/<model>/<tag>`.
A name with its own registry host is looked up under that host only. Whatever layout it was found in, the copy is
written in the `manifests/registry.ollama.ai/...` layout, which the stack's Ollama reads. A missing model's error lists
every path that was tried.

* The copy runs in a throw-away container of the image `p2p-ollama` already runs (no pull), with
  `--network none --cap-drop ALL --security-opt no-new-privileges:true --read-only`, the models folder
  mounted read-only and the run's volume as the only writable place.
* Every name part is allow-listed (no `..`, nothing hidden; CWE-22). The manifest must be a regular file
  of at most 1 MiB and every digest `sha256:<64 hex>`. Symbolic links are refused (CWE-59), with one exception:
  Ollama 0.40+ on Linux stores a `manifests-v2/.../<tag>` entry as a link to the manifest's own blob
  (`../../../../blobs/sha256-<hex>`). Such a link is followed only when it resolves to a regular file directly in
  the folder's `blobs/`, and the manifest's bytes must hash to that blob name (NIST SI-7); the copy then reads that
  blob file, never the link (2026-12-19).
* Each blob is checked with `sha256sum` against its name after the copy and before it is put in place,
  inside the container, so a file changed between the runner's check and the copy is still caught
  (CWE-367, NIST SI-7). The paths reach the fixed copy script as separate arguments, never through a
  shell string (CWE-78).
* The report records `model_source` (`pulled` or `local folder (--no-pull)`) next to the model's digest.

Example on the PC with the host Ollama's models: `python scripts/p2p.py docker-p2p --no-pull` (the default
folder is `OLLAMA_MODELS` or `%USERPROFILE%\.ollama\models`).

### e2e_check stage (`--e2e-check`)

`scripts/e2e_check.py` is the check the native matrix (`p2p.py matrix`) runs. With `--e2e-check` it runs
against the Compose stack's ingress (`--min-nodes 1`), so the API checks the maintainer ran against
NodeBridge and the host matrix also cover the container stack: no key and a wrong key are refused, a user
key cannot read admin status, OpenAI chat with usage and the job record, SSE, Ollama `/api/chat`,
`/api/generate` NDJSON, `/api/tags` and `/v1/models`, a client-executed tool call and its round trip, a
large prompt with byte counters, metering, the monthly cap (429) and the per-key rate limit (429).
The tool call needs a model that calls tools (granite4:3b and llama3.2:1b do).

### Browser stage (`--browser`)

`P2P-AI-Web/TypeScript/tests/compose/p2p-route.spec.ts` (Playwright, one test). `playwright.config.ts`
runs only `tests/compose`, starts no web server and uses `E2E_COMPOSE_WEB_URL` (must be
`http://127.0.0.1:<port>`) when the runner sets it.

1. The login page carries the app's CSP with `connect-src 'self'`.
2. The run's web admin (random per run) signs in, sends a chat message, and a model answer arrives whose
   details say it was served by the gateway.
3. Every request the browser made while doing that went to the web origin (the ingress), nothing else.
4. Top-level navigations (each in a fresh page) to the web origin succeed (the control), and to every Ollama
   address a browser could try fail with a network error: `http://p2p-ollama:11434`, `http://ollama:11434`,
   and `http://127.0.0.1:11434` and `http://localhost:11434`. Navigation is used because Chromium refuses a
   page's `fetch` to another local address outright, so a fetch probe cannot tell "no route" from "blocked"
   (found while building the test, 2026-11-21). When something on the host already answers on
   127.0.0.1:11434 (a host Ollama, which is not part of this stack), the runner prints an INFO line and
   leaves those two out.

The admin password reaches Playwright through its environment only (CWE-214); the run's gateway secrets
are removed from that environment.

## Related tests

| Command | Purpose |
|---|---|
| python scripts/p2p.py docker-node | Fast CPU-only Docker component integration (deploy/compose.yml) using test mock Ollama |
| python scripts/p2p.py docker-p2p [--node-lang L] | Real provider Ollama + Go gateway + node of language L with network-isolation canary |
| python scripts/p2p.py docker-multi [--node-lang L] | Two nodes with their own mock Ollamas: per-model routing, failover, node stop and restart ([p2p-docker-multi.md](p2p-docker-multi.md)) |
| python scripts/p2p.py docker-negative [--node-lang L] | Forged commands to a real node, rogue-node attacks on the gateway, a stale node ([p2p-docker-negative.md](p2p-docker-negative.md)) |
| python scripts/p2p.py docker-restart [--node-lang L] | Gateway and node restarts and key rotations ([p2p-docker-restart.md](p2p-docker-restart.md)) |
| python scripts/p2p.py docker-federation [--node-lang L] | A federation hub and two member gateways: enrollment, approval, effective trust, routing by level, revocation, hub restart ([p2p-docker-federation.md](p2p-docker-federation.md)) |
| python scripts/p2p.py docker-hub-site [--node-lang L] | Hub mode: the federation stack plus the Federation Hub site; the site's hub view, cluster changes, project chats through the hub's pool, no project pseudonym in the hub's admin answers ([p2p-docker-hub-site.md](p2p-docker-hub-site.md)) |
| python scripts/p2p.py matrix | Host Ollama + Go gateway + Python/TypeScript/Go/Rust/C++ nodes |
| python scripts/p2p.py matrix --gateways all | Full four-gateway × five-node host matrix |

On Linux/macOS, prefix these commands with bash scripts/p2p.sh; on Windows, use python scripts/p2p.py.

## Security boundaries

- web and ingress use web_control; gateway and node use provider_control (the gateway's node port 8090 is never
  published to the host); gateway_bridge carries only Redis.
- Only the node and provider Ollama are long-running members of provider_backend. Model-init joins temporarily.
- The legacy canary is isolated on direct_ollama. The gateway is not attached to this network unless the explicit
  legacy-only docker-compose.direct.yml overlay is supplied. Never use that overlay in P2P tests or provider deployments.
- Only the one-shot model-init containers receive model_egress. The fixed-upstream ingress is the only service
  attached to host_access and the only service publishing gateway/web ports, bound to 127.0.0.1.
- The gateway's node-signing key stays on the gateway-only `gateway_data` volume. The node receives only the
  public key. The enrollment token reaches the node as an environment value (dev only) and is moved into an
  owner-only tmpfs file before the node starts. The node's own identity uses its own volume.
- Containers use non-root users, drop capabilities, enable no-new-privileges and use read-only root filesystems
  where their writable state is mounted separately.
- The test uses plaintext HTTP only inside an isolated local development Compose network. It is not a public
  volunteer-network deployment configuration.

## Diagnostics and cleanup

Default cleanup removes the random test project and its volumes. With --keep, use the exact project name and
temporary env-file path printed by the runner:

    docker compose -p <printed-project> -f docker-compose.yml --env-file <printed-env-file> --profile p2p-node --profile direct-ollama --profile p2p-test logs
    docker compose -p <printed-project> -f docker-compose.yml --env-file <printed-env-file> --profile p2p-node --profile direct-ollama --profile p2p-test down --volumes --remove-orphans

Never substitute another project's env file or use a broad docker volume prune for test cleanup.

## Test evidence

* 2026-11-21, cloud, Go node, llama3.2:1b, Ollama 0.40.13, `--no-build --no-pull --e2e-check --browser`: pass.
  Network checks 17/17 (three times), smoke 31/31 (twice), e2e_check 18/18, browser test 1/1 (chat through
  the P2P route; the only origin contacted was the web; every Ollama address unreachable by name or by
  refused connection), web smoke 21/21, outage smokes 8/8 and web outage smokes 19/19 (twice)
  ([run](../../HistoryTest/runs/2026-11-21_182844Z_docker-p2p_d372a09/RUN.md)). Images were built in the cloud
  from these Dockerfiles with the proxy CA as a BuildKit secret; the model was copied with `--no-pull`.
  Three earlier runs that day failed and are kept with notes: the browser stage after the web smoke
  ([run](../../HistoryTest/runs/2026-11-21_181550Z_docker-p2p_ecf8cbd/RUN.md)), no web data key
  ([run](../../HistoryTest/runs/2026-11-21_181930Z_docker-p2p_feadb7c/RUN.md)) and a fetch probe that
  Chromium blocks ([run](../../HistoryTest/runs/2026-11-21_182524Z_docker-p2p_8c52841/RUN.md)).
* Runner unit tests 55/55 ([run](../../HistoryTest/runs/2026-11-21_181540Z_p2p-runner_ecf8cbd/RUN.md)).
* Not yet on the PC: the same flags with the PC's host Ollama models (`--no-pull`) and the other four
  node images.
