# Node-side and helper APIs

These APIs run on or next to a volunteer's node. None of them is reachable from the internet: they listen on loopback, on
a Unix socket shared by two containers, or inside a private Compose network. The node's own connection to a gateway is on
[node-port.md](node-port.md).

```mermaid
flowchart LR
  subgraph volunteer[Volunteer machine]
    M[Node Manager 127.0.0.1:8095] -->|loopback| S[Node status 127.0.0.1:8081]
    N[Node] --- S
    N -->|Unix socket| SB[Sandbox runner]
    N -->|Unix socket| WR[Web runner]
    WR -->|internal network| EG[Egress proxy :3128]
    N -->|local| O[Ollama :11434]
    N -.->|host Ollama option| GD[Ollama guard] --> HO[Host Ollama]
  end
  EG -->|public internet, ports 80 and 443 only| NET[(Internet)]
  N -->|outbound only| GW[Gateway node port]
```

## Node status port

Every node (Python, Go, Rust, TypeScript, C++) can serve a small read-only status API. NODE-SPEC section 9.

* **Address:** `status_listen` in `node.json`, default `127.0.0.1:8081`. Empty turns it off. A non-loopback address is
  refused at start.
* **Source:** `P2P-AI-Nodes/Go/internal/node/node.go` (and the same routes in each language's node file).

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/healthz` | none (loopback only) | `{"ok": true}` |
| `POST` | `/v1/lab/chat` | none (Unix socket only, offline-lab runner via the shared socket) | Offline-lab model broker (ADR-063): the no-network lab runner asks the node's local model to triage findings. Chat only — body allow-list `{messages, max_tokens?}`, roles `system`/`user`/`assistant`, no tools/URLs/file refs; rate-limited, one at a time. [offline-security-lab.md](../features/offline-security-lab.md) |
| `GET` | `/status` | none (loopback only) | `peer_id`, `mode`, `registered`, `version`, loaded models, hardware (`cpu_cores`, `ram_gb`, `gpus`), counters, active jobs, `readings` (`cpu_util_pct`, `gpu_util_pct`, `ram_util_pct`, `temp_c`, null when unknown, and the four `max_*` limits; Go node, G3) |
| `GET` | `/activity?limit=N` | none (loopback only) | All five nodes (Go 2026-11-17; Python, TypeScript, Rust and C++ 2026-11-21): the last commands from the gateway, newest first, metadata only (type, workspace tool and path, model name, outcome, error code, ms). N is 1 to 500, default 100. Older node builds answer 404. Writes answer 405. NODE-SPEC 9.1 |
| `GET` | `/changes` | none (loopback only) | Go (2026-11-17) and Python (2026-11-21) nodes, the two that hold project copies: the copies with a file history, `[{workspace, last_time, bytes}]`, most recently changed first. The other nodes answer 404. NODE-SPEC 9.2 |
| `GET` | `/changes?workspace=<prj id>&limit=N` | none (loopback only) | That copy's changes, newest first: kind (`created`, `changed`, `deleted`, `moved`, `mkdir`, `restored`, `synced`), path, sizes, lines added and removed, tool, time. Metadata only, never contents. N is 1 to 1000, default 200; an id that is not a copy id answers 400. Writes answer 405. NODE-SPEC 9.2 |

**Security:** no route changes anything, and the answer never holds a key, token or config file content (CWE-200).
Loopback only (NIST SC-7).

## Node Manager

The browser dashboard for the person who runs the node: start and stop it, edit settings, paste the enrollment token,
watch the log. Guide: [node-manager.md](../features/node-manager.md). Command: [p2pmanager.md](../commands/p2pmanager.md).

* **Address:** `127.0.0.1:8095`. **Source:** `P2P-AI-Nodes/Python/p2pmanager/server.py`.

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/login?token=<one-time token>` | one-time launch token | Exchange the token the tray app opened the browser with for a session cookie, then redirect to `/` |
| `GET` | `/` | session cookie | The dashboard page |
| `GET` | `/static/{file}` | session cookie | The page's script and style sheet |
| `GET` | `/api/session` | session cookie | The session's CSRF token, needed for every POST |
| `GET` | `/api/status` | session cookie | Node health and status, plus the supervised process state |
| `GET` | `/api/config` | session cookie | A redacted view of `node.json` and the editable fields |
| `GET` | `/api/logs` | session cookie | The node's recent output lines, `?after=N` |
| `GET` | `/api/about` | session cookie | `{manager_version}` for the About panel |
| `POST` | `/api/node/start` | session cookie and CSRF | Start the node this manager supervises |
| `POST` | `/api/node/stop` | session cookie and CSRF | Stop it |
| `POST` | `/api/config` | session cookie and CSRF | Change allow-listed `node.json` settings (validated, atomic write) |
| `POST` | `/api/enroll-token` | session cookie and CSRF | Store the gateway enrollment token in its own owner-only file |

**Security:** loopback bind and a `Host` check against DNS rebinding (CWE-350), a single-use launch token that lives two
minutes (CWE-306), a `SameSite=Strict` `HttpOnly` cookie, the `X-P2PM-CSRF` token plus a same-origin `Origin` and a JSON
content type on every POST (CWE-352), allow-listed settings
only (CWE-20), secrets written to owner-only files and never shown back (CWE-522).

## Sandbox runner

Runs build and test jobs for the gateway in a locked-down container next to the node. Guides:
[sandbox-runner.md](../features/sandbox-runner.md), [sandbox-sessions.md](../features/sandbox-sessions.md). Command:
[p2psandbox.md](../commands/p2psandbox.md).

* **Address:** Unix socket `/run/p2p-sandbox/sandbox.sock`, on a tmpfs volume shared only with the node container.
* **Source:** `P2P-AI-Nodes/Go/internal/sandbox/server.go`. Called by every node's sandbox client.

| Method | Path | Body | What it does |
|---|---|---|---|
| `GET` | `/v1/sandbox/info` | none | `{version, network, limits, features, platform}`; the node puts it in its capabilities |
| `POST` | `/v1/sandbox/run` | `{envelope, input_data?}` | Run a gateway-signed `run_job` and return its evidence (exit codes, output, artifact) |
| `POST` | `/v1/sandbox/cancel` | `{envelope}` | Stop a running job, with a gateway-signed `cancel_run` |
| `POST` | `/v1/sandbox/session/open` | `{envelope, input_data?, workspace_files?}` | Open a process session (`session_open`, feature `sessions_v1`) |
| `POST` | `/v1/sandbox/session/op` | `{envelope}` | One session operation: start, read, write, stop, list or close |

**Security:** the runner checks the gateway's Ed25519 signature itself with its own replay cache, so even a compromised
node cannot run anything the gateway did not sign (CWE-345, CWE-294). No network by default, one job at a time, bounded
bodies, fixed error codes (CWE-770, CWE-209).

## Web runner

Fetches public web pages for the `web_fetch` tool and, in the browser image, opens them in a headless browser for
`web_browse`, through the egress proxy only. Guides: [web-fetch.md](../features/web-fetch.md),
[web-browse.md](../features/web-browse.md). Command: [p2pweb.md](../commands/p2pweb.md).

* **Address:** Unix socket `/run/p2p-web/web.sock`. **Source:** `P2P-AI-Nodes/Go/internal/webrunner/server.go`.

| Method | Path | Body | What it does |
|---|---|---|---|
| `GET` | `/v1/web/info` | none | `{version, network, tools, limits}` and, in the browser image, `browser`; advertised only when `network` is `internal` |
| `POST` | `/v1/web/fetch` | `{envelope}` | Fetch one URL from a gateway-signed `web_fetch` and return text and links, marked untrusted |
| `POST` | `/v1/web/browse` | `{envelope}` | Browser image only: open the URL of a gateway-signed `web_browse` in a new headless Chromium, run its steps, return the accessibility snapshot, the steps' outcomes, `left_site` and `redirect_to` |

**Security:** signed requests only, an internal network whose one way out is the egress proxy, size and redirect limits,
a concurrency cap (CWE-918, CWE-400); browser jobs call only allow-listed Playwright MCP tools, a new profile each
(OWASP LLM06, CWE-459).

## Egress proxy

The only container of a node with a way out to the internet. It lets the web runner reach public sites on ports 80 and
443 and refuses the volunteer's LAN, the host, other containers and cloud metadata addresses. Guide:
[egress-proxy.md](../features/egress-proxy.md). Command: [p2pegress.md](../commands/p2pegress.md).

* **Address:** `P2P_EGRESS_LISTEN`, default `:3128`, on the runner's internal network only.
* **Source:** `P2P-AI-Nodes/Go/cmd/p2pegress/main.go`, rules in `P2P-AI-Nodes/Go/internal/egress/`.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/healthz` | Liveness |
| `CONNECT` | `host:443` | HTTPS tunnel to an allowed public host |
| `GET` and others | `http://host/...` (absolute URL) | Plain HTTP request to an allowed public host |

Mode `docs` allows a built-in documentation host list plus `P2P_EGRESS_ALLOW_HOSTS`; mode `open` allows any public host.
Rate, daily volume, connection count and connection lifetime are capped.

**Security:** private, loopback, link-local and metadata addresses are refused after DNS resolution, so a name that
points at the LAN is still blocked (CWE-918, NIST SC-7). Fails closed on any bad setting, never runs as root (CWE-250),
logs host names only (CWE-532).

## What a node calls on its Ollama

A node is a client of its own Ollama. These are the only Ollama routes the nodes call, so they are the routes the Ollama
guard must allow. Source: each node's Ollama client (for example `P2P-AI-Nodes/Go/internal/node/ollama.go`).

| Method | Path | Why |
|---|---|---|
| `GET` | `/api/tags` | Which models are installed |
| `GET` | `/api/ps` | Which models are loaded |
| `GET` | `/api/version` | The Ollama version for the capability record |
| `POST` | `/api/chat` | Run a chat job |
| `POST` | `/api/embed` | Embedding vectors for a signed `embed` (all five nodes, since 2026-11-12) |
| `POST` | `/api/generate` | Run a generate job, and load or unload a model (empty prompt) |
| `POST` | `/api/pull` | Download a model for a signed `load_model` (digest checked afterwards) |
| `DELETE` | `/api/delete` | Remove an installed model, for example when a finished pull leaves the models above the disk quota |

A Go node whose engine is the NEXUS proxy (`nexus-proxy`) also calls `POST /api/nexus/sessions/{id}/inject` on that proxy
for a signed `inject_job` from its gateway (ADR-039 M9 inject relay, `P2P-AI-Nodes/Go/internal/node/nexus_inject.go`; the
id is the proxy's own 32-hex session id, the body `{content, as, when, extend_tokens}`). It never goes to plain Ollama.

A Go node with the native NEXUS lane calls `POST /v1/embeddings` (OpenAI form) on its local `nexus-runtime` for a
signed `embed` command whose model is a `nexus/` model (ADR-038 E9b, `P2P-AI-Nodes/Go/internal/node/native_lane.go`):
the `nexus/` prefix is removed, the profile's input limits apply and every returned index is checked. It never goes to
plain Ollama ([features/nexus-native-lane.md](../features/nexus-native-lane.md)).

A Go node with `media_kinds` set (ADR-062 MJ1, `P2P-AI-Nodes/Go/internal/node/media_job.go`) calls its local
`nexus-runtime` for a signed `media_job`: `GET /v1/nexus/production/signing-key` after each good handshake (the key
it reports in capabilities `media`), and `POST /v1/nexus/image/generate`, `POST /v1/audio/speech`,
`POST /v1/nexus/audio/generate` or `POST /v1/nexus/video/generate` per job. Answers are read through 24 MiB and the file must carry a NEXUS mark signed
by that key ([features/media-jobs.md](../features/media-jobs.md)). With `flow` in `media_kinds` (2026-12-26) it also
calls `GET /v1/nexus/media/tools`, `POST /v1/nexus/media/flow/run`, `GET /v1/nexus/media/flow/jobs/{id}` and
`POST /v1/nexus/media/flow/cancel`. The runtime serves these in the P2P-AI profile only with `--p2p-media`.

All five nodes call `/api/embed` (for `embed`, since 2026-11-12). The
Ollama guard also allows `/api/embeddings` and `/api/show` for other clients of the host Ollama.

The node's `ollama_url` must be local; remote addresses are refused unless `ollama_allow_remote` is set (NODE-SPEC
section 10.1, CWE-918).

## Deploy helpers

### Ollama guard

An allow-listing proxy between a node container and an Ollama server running on the host (for AMD GPUs on Windows, where
Docker cannot pass the GPU in). Opt-in with `setup.sh --host-ollama` or `setup.ps1 -HostOllama`. Guide:
[host-ollama.md](../features/host-ollama.md). Source: `deploy/ollama_guard.py`.

* **Address:** `GUARD_LISTEN`, default `0.0.0.0:11434` inside the private Compose network. Upstream `GUARD_UPSTREAM`,
  which must name `host.docker.internal` while `GUARD_HOST_ONLY=1` (the default since 2026-11-12: the host only, never the LAN).

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/tags` · `/api/version` · `/api/ps` | Forwarded |
| `POST` | `/api/chat` · `/api/generate` · `/api/embed` · `/api/embeddings` · `/api/show` | Forwarded after a strict body check (key allow-list, model name pattern, capped options) |
| any | anything else | 403, never forwarded (pull, push, create, delete, copy, blobs, `/v1/*`) |

**Security:** fixed upstream, path chosen from the table and never from the client (CWE-918, CWE-441); only
`Content-Type` and `Accept` go upstream; rate, concurrency, size and time limits (CWE-770); logs carry no prompts (CWE-532).

### Ingress proxy

A fixed-upstream reverse proxy that is the only container on the host-facing network of the development stack. It
publishes the gateway and the web app on loopback ports. Source: `deploy/ingress/main.go`. Settings:
`INGRESS_GATEWAY_UPSTREAM`, `INGRESS_WEB_UPSTREAM`, optional `INGRESS_TLS_CERT` and `INGRESS_TLS_KEY`. It forwards every
path to its one upstream, so it adds no routes of its own.

### Mock Ollama (test only)

A deterministic Ollama stand-in for Compose tests: no model download, no GPU. Never expose it. Source:
`deploy/mock_ollama.py`.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/tags` · `/api/ps` · `/api/version` | Fixed answers for the installed test models |
| `POST` | `/api/chat` · `/api/generate` | Answer "hi there"; a prompt with `[mock-slow-stream]` streams slowly for cancellation tests |
| `GET` | `/mock/stats` | Counters the smoke tests read (slow streams, generations per model) |

## Package seeding helper (p2pshare serve)

`p2pshare serve` (`P2P-AI-Nodes/Go/cmd/p2pshare/main.go`, CSH-16) answers nexus-share block requests from its block
store. Loopback (`127.0.0.1:7740`) unless `--allow-remote`; put TLS and access control in front when it is reachable
from other machines. Page: [p2pshare.md](../commands/p2pshare.md).

| Method | Path | Body | What it does |
|---|---|---|---|
| `POST` | `/v1/share/exchange` | one exchange request (binary, at most 16.7 KB: HAVE of up to 256 CIDs or GET of one block) | Answers `application/octet-stream`: status byte, then the HAVE bitmap or the block (re-hashed before it is sent). GET answers `busy` when `--max-inflight` uploads are running; other methods 405, larger bodies 413 |

## Peer hosting (p2phost serve)

`p2phost serve` (`P2P-AI-Nodes/Go/internal/peerhost/provider.go`, DSV-03, DSV-10..13) keeps blocks for owners the operator
entered. Loopback `127.0.0.1:7743`, or through relays with no open port. **Every caller needs TLS 1.3 with an Ed25519 device
key**; that key is the identity. `p2phost push`, `check`, `get`, `recover` and a following provider are the clients
(`P2P-AI-Nodes/Go/internal/peerhost/client.go`). Page: [peer-hosting.md](../features/peer-hosting.md).

| Method | Path | What | Refusals (`{"error": CODE}`) |
|---|---|---|---|
| `POST` | `/v1/peer/exchange` | The same HAVE and GET as `p2pshare` above. A private block is "not held" to everybody but its owner | 413 `too_big`; status byte `busy` outside the hours or the day's upload |
| `PUT` | `/v1/peer/blocks/{cid}` | An owner stores one block, checked against its hash; removed after an hour when no claim names it | 403 `not_an_owner`, 400 `bad_cid`, `bad_block`, 507 `owner_full`, `store_full`, 503 `busy` |
| `PUT` | `/v1/peer/holds/{id}` | An owner claims a site or a private list: the signed head and, for a private list, the blocks of its files | 403 `not_an_owner`, 409 `older_release`, `same_number_other_release`, `held_for_another_key`, `blocks_missing`, 400 for a head that is not valid, 403 `site_refused`, 507 `owner_full`, `too_many_holds` |
| `DELETE` | `/v1/peer/holds/{id}` | The owner gives a claim up | 404 `not_held`, also for another owner's |
| `GET` | `/v1/peer/heads/{id}` | The signed head; of a private list only to its owner | 404 `not_held` |
| `GET` | `/v1/peer/status` | The caller's own account: open now, bytes used, limit | 403 `no_key` |

With `web.listen`, `GET` and `HEAD` on `http(s)://SITE-ID.DOMAIN/...` show the sites this provider keeps. No other path exists.

## Fleet log carrier (p2pnode --fleet-op serve)

`P2P-AI-Nodes/Go/internal/node/fleet_peer.go`, started only by `p2pnode --fleet-op serve --fleet-listen 127.0.0.1:PORT`
([p2pnode-fleet.md](../commands/p2pnode-fleet.md), SHP-N1). Loopback only; another of the person's machines reaches it
through a reach port forward. Every request needs `Authorization: Bearer <shared token>` and a loopback `Host`.

| Method | Path | What | Refusals |
|---|---|---|---|
| `GET` | `/v1/fleet/log` | This machine's verified copy: `{object:"fleet.log", fleet_id, ops[]}`, parents first. `?removes=1`: only the remove ops and their ancestors | 401 `unauthorized`, 403 `forbidden` (Host), 400 `invalid_request` (any other query), 503 `unavailable` (the file does not verify), 503 `busy` |
| `POST` | `/v1/fleet/log` | `{ops:[...]}` (1..256, 256 KiB): each op verified, removals first, the rest all or nothing -> `{object:"fleet.result", results:[{index, hash, status, reason}], added}`; `reason` is a fixed word (`forged`, `truncated`, `other_fleet`, ...) | as above, 413 `too_large` |

Anything else is 404 `not_found` or 405 `method_not_allowed`. There is no `DELETE` and no `/v1/fleet/devices` here.

## Gateway routes that node tools call

Three node-side tools call gateway routes on their own. They serve nothing: each is a client of the gateway, listed here
so every route literal in the node source is accounted for. The routes themselves are documented on
[gateway.md](gateway.md).

| Tool | Calls | Why | Secrets |
|---|---|---|---|
| `p2pnode --contributor` (`P2P-AI-Nodes/Go/internal/node/contributor_bind.go`) | `POST /v1/contributor/challenge`, `POST /v1/contributor/nodes`, `GET /v1/contributor/score`, `DELETE /v1/contributor/nodes/{peer_id}` | Bind or unbind this node's existing key to a contributor account and print the combined score ([contributor-accounts.md](../features/contributor-accounts.md) section 4.1). Signs the challenge with the node's own identity key, which never leaves the machine | The 5-minute account token with scope `contribute`; never printed |
| `p2pnode --fleet-op` (`P2P-AI-Nodes/Go/internal/node/fleet_sign.go`) | `GET /v1/fleet/log` (also with `?removes=1`), `POST /v1/fleet/log` (the gateway's API port, or another machine's `serve`, `--fleet-gateway`) | Fetch, verify, keep and extend the owner's signed fleet log with this node's identity key ([p2pnode-fleet.md](../commands/p2pnode-fleet.md)). The key never leaves the machine | The owner's gateway API key, from `P2P_FLEET_API_KEY` or an owner-only file; never printed |
| `p2pnode --fleet-op dispatch` (`P2P-AI-Nodes/Go/internal/node/fleet_ask.go`) | `POST /v1/fleet/dispatch` (the gateway's API port) | Asks, signed with this node's identity key, which of the owner's machines suits a model best; read-only, starts nothing ([fleet-dispatch.md](../features/fleet-dispatch.md)) | The owner's gateway API key, as above |
| `p2pshare lease --gateway URL` (`P2P-AI-Nodes/Go/cmd/p2pshare/main.go`) | `POST /v1/hub/leases` | Post each newly signed provider lease to a gateway's community hub ([p2pshare.md](../commands/p2pshare.md), [community-hub.md](../features/community-hub.md) section 10). Redirects are never followed | Gateway key from `P2PSHARE_API_KEY_FILE` (mode 0600); https only unless `--allow-http` (**INSECURE — DEV ONLY**) |
| `p2phands serve` and `p2phands request` (`P2P-AI-Nodes/Go/cmd/p2phands/main.go`; the provider side goes through the `P2P-AI-Nodes/Go/embodiedhands` package) | Provider: `POST /v1/embodied/hands`, `DELETE /v1/embodied/hands/{hp}`, `GET /v1/embodied/hands/{hp}/tasks`, `POST /v1/embodied/hands/{hp}/tasks/{ht}`, `GET /v1/embodied/hands/tasks/{ht}`, and when enabled `GET /v1/embodied/hands/{hp}/witness`, `POST /v1/embodied/hands/{hp}/witness/{ht}`, `POST /v1/embodied/body/signals`, `POST /v1/embodied/hands/{hp}/signals`. Requester: `POST /v1/embodied/hands/{hp}/tasks`, `GET /v1/embodied/hands/tasks/{ht}`, `POST /v1/embodied/hands/tasks/{ht}/heartbeat` | Provider and requester sides of remote hands ([p2phands.md](../commands/p2phands.md), [embodied-hands.md](../features/embodied-hands.md)) | Gateway key from `P2P_HANDS_KEY_FILE` (mode 0600); https only unless `--allow-http` (**INSECURE — DEV ONLY**) |

## Test evidence

* Node suites per language (`scripts/test-all.sh`), the sandbox session e2e ([sandbox-session-e2e.md](../commands/sandbox-session-e2e.md)),
  the web chain check ([smoke-web.md](../commands/smoke-web.md)) and the Ollama guard tests (`scripts/test_ollama_guard.py`).
  Runs are archived under `HistoryTest/runs/`.
* Route coverage of this page: [check-api-docs.md](../commands/check-api-docs.md#test-evidence).
