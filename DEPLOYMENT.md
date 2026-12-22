# P2P-AI Deployment Guide

How to run P2P-AI (Distributed AI Inference Network) with Docker Compose for development, and what has to change before anything is exposed to other machines. Every statement here describes the current code. Planned features are marked as planned.

> **Status.** P2P-AI is pre-release. The root `docker-compose.yml` is a **development** stack: every port is bound to loopback and the gateway serves plain HTTP inside a private Docker network. Use it to try the system, not to serve users. See [Production checklist](#production-checklist) and [docs/production-readiness.md](docs/production-readiness.md).
>
> For the CI-verified component stack (Go gateway and one node, CPU and mock Ollama only), see [`deploy/README.md`](deploy/README.md). To offer a machine's CPU or GPU to someone else's gateway, see [Run a peer node](#run-a-peer-node).

## Contents
1. [Components](#components)
2. [Quick start (Docker Compose)](#quick-start-docker-compose)
3. [Run a peer node](#run-a-peer-node) and [a public gateway](#run-a-public-gateway)
4. [Running without Docker](#running-without-docker)
5. [Configuration](#configuration)
6. [Production checklist](#production-checklist)
7. [Health checks and logs](#health-checks-and-logs)
8. [Scaling](#scaling)
9. [Troubleshooting](#troubleshooting)
10. [API reference](#api-reference)
11. [License](#license)

## Components

```mermaid
flowchart LR
  B[Browser / API client] --> I[Loopback ingress]
  I --> W[Web frontend]
  I --> G[Go gateway]
  W -->|gateway API only| G
  N[P2P node] -->|calls out to node port 8090: enroll, heartbeat, results| G
  G -.->|signed jobs, returned on the heartbeat| N
  N -->|provider-local only| O[Provider Ollama]
  N <-->|mTLS / signed stage data, future| T[Other provider node]
  G -.->|control plane only| H[Shard plan coordinator]
```

| Component | Source | Port | Purpose |
|---|---|---|---|
| Web front-end | `P2P-AI-Web/TypeScript` (Next.js 16, Node 22) | 3000 | Accounts, chat, admin pages. Stores users, sessions, keys and usage in **SQLite** (`node:sqlite`) at `DB_PATH`. |
| Go gateway | `P2P-AI-Gateways/Go` (Go 1.26, standard library only) | 8080 (API), 8090 (nodes) | OpenAI and Ollama compatible API, API keys, rate limits, node registry and routing. Nodes attach to its node port directly; there is no separate bridge container. |
| Provider Ollama | `ollama/ollama` image, pinned by digest | private container network | Provider-local model backend. Only its P2P node can reach it; gateway does not have direct network membership. |
| Redis (optional) | `redis:7-alpine`, pinned by digest | 6379 (container only) | Shared gateway state for several replicas (`GATEWAY_REDIS_URL`). |
| Nodes | `P2P-AI-Nodes/*` | none (outbound only) | Provider-owned workers in five languages (Python, Go, Rust, TypeScript, C++). Each calls the gateway's node port, proves its own key and runs the gateway's signed jobs on its own Ollama. `NODE_LANG` picks the language. |
| Stage worker | `P2P-AI-Distributed/CPP` (`p2p_stage_worker`) | operator's choice | Tail stage of two-node sharded inference over mTLS. See [docs/commands/p2p-stage-worker.md](docs/commands/p2p-stage-worker.md). |
| Runtime tests | `P2P-AI-Distributed/CPP/Dockerfile` | none | One-shot C++ runtime test image (`--profile test`). |

PostgreSQL is optional and off by default: `docker compose --profile postgres up -d postgres` after `python deploy/generate_env.py --postgres`. The web app uses SQLite and nothing in the stack reads PostgreSQL yet, so it never starts unless you ask for it. See [docs/configuration/docker-compose.md](docs/configuration/docker-compose.md#postgres-profile-postgres-optional-off-by-default).

### How a node joins a gateway, in plain words
Think of the gateway as a dispatch office and each node as a driver with their own truck (their own Ollama).

1. **The driver phones in.** The node always starts the call: it connects to the gateway's node port (8090). The gateway never calls the node, so a node's machine needs no open port.
2. **The driver shows the invitation.** The node presents the enrollment token the gateway operator handed out. Without it the gateway hangs up.
3. **The driver proves who they are.** The node signs a challenge with its own private key. Its peer id comes from that key, so nobody else can pretend to be that node.
4. **The driver checks the dispatcher's stamp.** Every job the gateway sends is signed with the gateway's private key. The node has the matching public key (`gateway_public_key_hex`) and refuses any job whose signature, gateway id, expiry or one-time number is wrong.
5. **Work flows.** On every heartbeat the node asks for work, runs the job on its own Ollama, and sends the answer back.

In the development stack the gateway writes its public key into the `gateway_pub` volume, and the node mounts that volume read-only at `/keys`. The gateway's private key stays on the gateway's own `gateway_data` volume. On another machine the operator gives the public key file out by hand, or the node owner reads it from `GET https://<gateway>:8090/v1/node/identity` and compares it with the file they were given.

## Quick start (Docker Compose)

Requirements: Docker Engine 24+ (or Docker Desktop) with Compose v2.17+, about 8 GB of RAM, and disk space for one Ollama model.

### 1. Run the canonical P2P integration
The recommended development test creates a unique isolated Docker project, fresh per-run secrets, a legacy Ollama canary on a separate network, a provider Ollama, the Go gateway, the web front end and one node. The gateway has no direct Ollama network membership:

```bash
python scripts/p2p.py docker-p2p --model llama3.2:1b                   # Windows 11, Python node
python scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang go    # any of python, go, rust, typescript, cpp
bash scripts/p2p.sh docker-p2p --model llama3.2:1b --node-lang rust    # Linux/macOS
```

This proves the API and web chat paths through the P2P node, and the network isolation around it. A real browser test remains a separate TODO. Every option and check: [docs/commands/p2p-docker-smoke.md](docs/commands/p2p-docker-smoke.md).

To run the same layout yourself (gateway, web, one node and its provider Ollama):
```bash
export GATEWAY_ADMIN_KEY=... GATEWAY_ENROLL_TOKEN=... GATEWAY_SIGNING_KEY=... OLLAMA_MODEL=llama3.2:1b
docker compose --profile p2p-node up --build --wait -d p2p-ollama            # provider Ollama, internal network only
docker compose --profile p2p-node run --rm p2p-model-init                     # download and warm the model once
NODE_LANG=go docker compose --profile p2p-node up --build --wait -d gateway web p2p-node ingress
docker compose exec gateway wget -q -O - http://127.0.0.1:8090/health         # {"status":"ok","nodes":1}
```

### 2. Legacy direct compatibility stack (not P2P)
The wrapper scripts below retain the old direct gateway-to-Ollama path for compatibility testing only:
```bash
bash scripts/dev-stack.sh          # Linux, macOS
pwsh scripts/dev-stack.ps1         # Windows
```
They also download the small default model (`llama3.2:1b`). Stop with `bash scripts/dev-stack.sh down`.

To run Compose yourself, export the three required gateway secrets first (each at least 16 random characters, for example from `python3 -c 'import secrets; print(secrets.token_hex(24))'`):
```bash
export GATEWAY_ADMIN_KEY=... GATEWAY_ENROLL_TOKEN=... GATEWAY_SIGNING_KEY=...
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama up --build --wait
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama --profile init run --rm ollama-model-init
```

### 3. Create the first web admin (legacy direct compatibility stack)
The web app has **no default accounts** and registration is closed. Create the first admin once by starting the web service with a bootstrap email and password (at least 12 characters; documented placeholders are refused):
```bash
WEB_ADMIN_EMAIL=you@example.com WEB_ADMIN_PASSWORD='a-long-unique-passphrase' docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama up -d web
```
The admin is created only if none exists. Then restart without those variables so the password does not stay in the container environment:
```bash
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama up -d web
```

### 4. Connect the web app to the gateway (legacy direct compatibility stack)
The web app calls the gateway with a gateway API key. Create one with the admin key and pass it in:
```bash
curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" -H 'Content-Type: application/json' \
  -X POST http://127.0.0.1:8080/v1/admin/keys -d '{"name":"web","monthly_token_cap":1000000}'
export WEB_GATEWAY_API_KEY=<the key from the response>
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama up -d web
```
The response shows the key once; the gateway stores only its SHA-256 digest, in `GATEWAY_STATE_FILE` on the `gateway_data` volume, so the key keeps working after gateway restarts. Without a key the gateway answers 401, and the web app reports `Gateway returned 401` (HTTP 502) for chat and model lists.

### 5. Check the legacy compatibility stack
```bash
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama ps  # legacy compatibility services
curl -s http://127.0.0.1:8080/health       # gateway
curl -s http://127.0.0.1:3000/api/health   # web: {"status":"ok"}
```
Open http://127.0.0.1:3000 and sign in with the admin you created.

For a full end-to-end check (authentication, chat through the gateway and the web, CSRF, and that gateway keys survive a restart), run `python3 -I scripts/compose-smoke.py` against the legacy direct overlay. It recreates the web container and restarts the gateway, so use it on a development stack. See [docs/commands/compose-smoke.md](docs/commands/compose-smoke.md). CI runs it on every change.

## Run a peer node
A peer node is how someone offers their machine's CPU or GPU to a gateway that runs elsewhere. It runs only two containers, `ollama` and `p2p-node`, from [`deploy/peer-node/compose.yml`](deploy/peer-node/compose.yml). No gateway, web or database runs on that machine, and no port is opened on it.

The gateway operator hands out four things: the node address (`https://<host>:8090`), the gateway id, the public key (64 hex, not secret) and an enrollment token (secret). Then one command sets up and starts the node:
```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey <64 hex> --token-file ~/Downloads/enroll_token          # Windows: deploy\peer-node\setup.ps1
```
It checks Docker, validates every value, checks the key against the live gateway over verified https, writes `.env`, `gateway/` and `secrets/` with safe permissions, downloads the model and starts both containers. Options (GPU, private CA, certificate pin, published image): [docs/commands/peer-node-setup.md](docs/commands/peer-node-setup.md). Doing the same by hand: [docs/configuration/peer-node-compose.md](docs/configuration/peer-node-compose.md).

The peer node refuses any `http://` gateway address and reads the token from a Compose secret file, not the environment.

## Run a public gateway
The gateway that peer nodes attach to needs TLS on its node port and the port published to the networks the nodes come from; the development compose file does neither. [`deploy/gateway/compose.yml`](deploy/gateway/compose.yml) runs the Go gateway alone with TLS on both ports, node approval on, the node port published and the API on loopback:
```bash
cd deploy/gateway && cp .env.example .env && chmod 600 .env    # fill in GATEWAY_ID and three secrets
mkdir -p tls && cp fullchain.pem tls/gateway.crt && cp privkey.pem tls/gateway.key
sudo chown 10001:10001 tls/gateway.key && chmod 600 tls/gateway.key
docker compose up -d --build --wait
docker compose exec gateway cat /pub/gateway_public_key_hex    # the public key for node owners
```
Reference: [docs/configuration/gateway-compose.md](docs/configuration/gateway-compose.md). Run one replica for the node port ([docs/features/gateway-replicas.md](docs/features/gateway-replicas.md)). Both files together pass the one-host TLS test, `scripts/peer-node-tls-test.sh` ([docs/commands/peer-node-tls-test.md](docs/commands/peer-node-tls-test.md)); the run on two machines is planned in [docs/testing/two-host-tls-test-plan.md](docs/testing/two-host-tls-test-plan.md).

## Running without Docker

| Component | Commands | Reference |
|---|---|---|
| Go gateway | `cd P2P-AI-Gateways/Go && go build -o gateway ./cmd/gateway`, then set `GATEWAY_ADMIN_KEY` and either `GATEWAY_OLLAMA_URL` (direct) or `GATEWAY_NODE_LISTEN`, `GATEWAY_NODE_KEY_FILE` and `GATEWAY_ENROLL_TOKEN` (nodes attach), and run `./gateway` | [P2P-AI-Gateways/Go/README.md](P2P-AI-Gateways/Go/README.md), [SPEC.md](P2P-AI-Gateways/SPEC.md) |
| Web front-end | `cd P2P-AI-Web/TypeScript && npm ci && cp .env.example .env && npm run dev` | [web README](P2P-AI-Web/TypeScript/README.md) |
| Ollama | install from ollama.com, `ollama serve`, `ollama pull llama3.2:1b` | https://ollama.com |
| Nodes | per language | [P2P-AI-Nodes/README.md](P2P-AI-Nodes/README.md), [docs/tutorials-quickstart.md](docs/tutorials-quickstart.md) |
| C++ runtime and stage worker | `cmake -S P2P-AI-Distributed/CPP -B build && cmake --build build && ctest --test-dir build` | [P2P-AI-Distributed/CPP/BUILD.md](P2P-AI-Distributed/CPP/BUILD.md) |

The legacy Go gateway that used to be in `p2p-ai-model-network/gateway` never compiled and was removed on 2026-11-08.

## Configuration

* **Compose file:** every service, variable and security setting is documented in [docs/configuration/docker-compose.md](docs/configuration/docker-compose.md). The peer-node file: [docs/configuration/peer-node-compose.md](docs/configuration/peer-node-compose.md) and its installer [docs/commands/peer-node-setup.md](docs/commands/peer-node-setup.md). The public gateway file: [docs/configuration/gateway-compose.md](docs/configuration/gateway-compose.md). The node image entrypoint and its `P2P_NODE_*` variables: [docs/commands/node-entrypoint.md](docs/commands/node-entrypoint.md).
* **Gateway:** `GATEWAY_*` variables, listed in [P2P-AI-Gateways/SPEC.md](P2P-AI-Gateways/SPEC.md) and `P2P-AI-Gateways/.env.example`. Native TLS: [P2P-AI-Gateways/docs/TLS.md](P2P-AI-Gateways/docs/TLS.md). Shared state: [docs/features/gateway-shared-state.md](docs/features/gateway-shared-state.md).
* **Web front-end** (read in `P2P-AI-Web/TypeScript/src/lib/config.ts`):

| Variable | Default | Description and security impact |
|---|---|---|
| `DB_PATH` | `./data/p2p.sqlite` (image: `/data/p2p.db`) | SQLite file. Keep it on a persistent volume that only the service user can write. |
| `NODE_ENV` | unset | `production` turns on `Secure` cookies by default. |
| `ENGINE_MODE` | `auto` | `auto` uses Ollama when reachable, `simulated` never calls it, `ollama` requires it. |
| `OLLAMA_URL` | empty | Ollama base URL for direct mode. |
| `GATEWAY_URL` | empty | Gateway base URL. Empty turns gateway mode off. |
| `GATEWAY_API_KEY` | empty | Secret. Gateway API key used for chat. |
| `GATEWAY_ADMIN_KEY` | empty | Secret. Used server-side only, for read-only status and usage pages. Leave empty unless you need those pages. |
| `GATEWAY_ROUTING_MODE` | empty | `climb` or `tiered`, sent as `X-P2P-Mode`. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | empty | One-time bootstrap of the first admin (12+ characters). Unset after the first start. |
| `ALLOW_REGISTRATION` | `false` | Only the exact value `true` opens self-registration. |
| `COOKIE_SECURE` | `true` when `NODE_ENV=production` | Never set `false` outside local development. |
| `TRUST_PROXY` | `false` | `true` only behind a reverse proxy you control, which sets `X-Forwarded-For`. Otherwise clients can spoof their IP for rate limits. |
| `SESSION_TTL_SEC` | `604800` (7 days) | Session lifetime. |
| `MAX_BODY_BYTES` | `1000000` | Request body limit. |
| `SIMULATED_PEERS` | `true` | Show simulated peers in direct mode. |
| `SIM_SPEED` | `1` | Speed factor for the simulated pipeline (tests). |

Secrets (`GATEWAY_*_KEY`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY`, `GATEWAY_API_KEY`, `ADMIN_PASSWORD`, Redis URLs with passwords) come from the environment or a secrets manager. They must never be written into compose files, `.env` files in git, or images.

## Production checklist
None of these are done by the development compose file. Formal compliance (NIST, STIG, CIS) needs an assessment; this list is engineering guidance.

1. **TLS everywhere off the host.** Give the gateway a certificate (`GATEWAY_TLS_CERT`, `GATEWAY_TLS_KEY`; it covers the node port 8090 too) or terminate TLS at a reverse proxy, and remove `GATEWAY_ALLOW_INSECURE_HTTP`. The gateway refuses a non-loopback node listener without TLS unless that flag is set. Put the web app behind an HTTPS reverse proxy and set `TRUST_PROXY=true` only there. Nodes use `https://` gateway URLs (`P2P_NODE_REQUIRE_HTTPS=1`, which the peer-node file sets) with CA or pin settings. Use `rediss://` for Redis on any other network.
2. **Secrets from a manager** (Vault, Kubernetes or OpenShift Secrets with encryption at rest), rotated, at least 16 random characters. Never reuse the development secrets created by `scripts/dev-stack`.
3. **No private node addresses** unless your nodes really live on a private network: set `GATEWAY_ALLOW_PRIVATE_NODES=false` (the gateway's default is `true`; the development compose files already set `false`, except the legacy direct overlay) so a node registering over HTTP cannot point the gateway at loopback or RFC 1918 services (SSRF, CWE-918). To allow single private nodes, list their `host:port` in `GATEWAY_NODE_PRIVATE_HOSTS` instead of opening all of them. Nodes on the node port are never called back, so they are not affected. Link-local and cloud metadata addresses are always blocked. How it works: [docs/features/node-endpoint-guard.md](docs/features/node-endpoint-guard.md).
4. **Enrollment token as a file.** Give peer nodes the token as a secret file (`P2P_NODE_ENROLL_TOKEN_FILE`), never as an environment value, and rotate it by changing `GATEWAY_ENROLL_TOKEN`. Optionally pin which nodes may attach with `GATEWAY_NODE_ALLOWED_PEERS`.
5. **Approve nodes before they get work** on any gateway that takes nodes from other people: `GATEWAY_NODE_REQUIRE_APPROVAL=true` with `GATEWAY_NODE_APPROVALS_FILE` on the `gateway_data` volume. An admin approves each peer id with the most VRAM, RAM and cores the gateway should believe; higher claims are cut down to those limits. See [docs/features/node-approval.md](docs/features/node-approval.md).
6. **Per-user gateway keys for the web app.** Set `WEB_DATA_KEY` (base64 of 32 random bytes, from your secrets manager; or mount it and set `WEB_DATA_KEY_FILE`) and `WEB_GATEWAY_PER_USER_KEYS=true`, so each web user chats with their own gateway key and the gateway's caps and limits apply per user. `WEB_GATEWAY_API_KEY` is then not needed. See [docs/features/per-user-gateway-keys.md](docs/features/per-user-gateway-keys.md).
7. **Two-factor authentication for admins.** Turn MFA on for every admin account (**Security** page, needs `WEB_DATA_KEY`), then set `MFA_REQUIRE_ADMIN=true` on the web service (Compose: `WEB_MFA_REQUIRE_ADMIN=true`) so admin APIs refuse any admin without it. See [docs/features/mfa.md](docs/features/mfa.md).
8. **Images pinned by digest**, scanned by trivy in CI, and rebuilt when Dependabot proposes base-image updates.
9. **Least privilege.** Containers run as non-root with no capabilities and `no-new-privileges`. Keep the read-only root filesystems of the gateway and the web app.
10. **Backups** of the `web_data` volume (SQLite), the `gateway_data` volume (gateway API key digests, usage, the gateway's node-signing key and the node approvals file) and, if used, Redis. Test restores. Losing the node-signing key means every node needs the new public key. `scripts/backup.py` does both and checks the result ([docs/commands/backup.md](docs/commands/backup.md)); store the backups encrypted, they hold private keys. Keep `WEB_DATA_KEY` in the secrets manager, **not** with the `web_data` backup: the backup alone must not be enough to read the sealed gateway keys and MFA seeds, and without the key those are lost (gateway keys are re-issued; users re-enroll MFA).
11. **Monitoring** of `/health`, `/api/health` (web liveness), `/api/health/inference` (whether chat can be served; see [docs/features/health-endpoints.md](docs/features/health-endpoints.md)), the gateway's `/metrics` (with its own `GATEWAY_METRICS_TOKEN`), and the security events in the logs (failed logins, rejected keys, the gateway's `WARN` access lines for 401, 403 and 429, `handshake_failed` and `session_rejected` from stage workers). Use `GATEWAY_LOG_FORMAT=json` when a log pipeline reads them.

## Health checks and logs

| Endpoint | Service | Meaning |
|---|---|---|
| `GET /health` | gateway | Process is up. |
| `GET /health` on port 8090 | gateway node port | `{"status":"ok","nodes":N}`: how many nodes are attached. Not published to the host in development; use `docker compose exec gateway wget -q -O - http://127.0.0.1:8090/health`. |
| `GET /v1/node/identity` on port 8090 | gateway node port | `gateway_id` and `gateway_public_key_hex`, public. |
| `GET /api/health` | web | 200 `{"status":"ok"}` when the SQLite database answers, 503 otherwise. |
| `ollama list` (container check) | ollama | Ollama answers. |
| `GET /metrics` | gateway | Prometheus metrics (requests, errors, latency, load, nodes, authentication failures). Only when `GATEWAY_METRICS_TOKEN` is set, and only with that token. See [docs/features/gateway-metrics.md](docs/features/gateway-metrics.md). |

Logs go to stdout and stderr. `docker compose logs -f gateway web ollama` follows them. Collect them with your log pipeline (journald, Loki, ELK) and keep them per your retention policy (NIST AU-11).

The gateway writes one access line per request with a request id that it also returns as `X-Request-Id`, so a user can quote the id of a failed request. Set `GATEWAY_LOG_FORMAT=json` for one JSON object per line. Prompts, answers, keys and tokens are never logged; key ids and client IPs are, so restrict who can read the logs. See [docs/features/gateway-structured-logs.md](docs/features/gateway-structured-logs.md).

## Scaling
* **Gateway:** run several replicas behind a load balancer with `GATEWAY_REDIS_URL` set. Rate limits, usage, API keys, the node registry, job status and per-key concurrency limits are shared. The global concurrency limit (`GATEWAY_MAX_CONCURRENT_GLOBAL`) stays per replica, because it protects each replica's own resources.
* **Web front-end:** one instance. SQLite on a local volume does not support several writers on different hosts.
* **Compute:** add nodes: another `p2p-node` service, or a [peer node](#run-a-peer-node) on another machine. An attached node is held by the one gateway replica it connected to; several replicas behind one node address are not supported yet (design: [docs/features/gateway-replicas.md](docs/features/gateway-replicas.md)). Sharded inference across two machines uses the C++ runtime and `p2p_stage_worker`. It is not yet wired into the gateway's live path (NEXT_TODO.md P1).

## Troubleshooting

| Symptom | Check |
|---|---|
| `docker compose up` stops with `Set GATEWAY_ADMIN_KEY` | Export the three gateway secrets or use `scripts/dev-stack`. |
| Gateway unhealthy | `docker compose logs gateway`. Ollama must be healthy first; secrets must be at least 16 characters. |
| Cannot sign in to the web app | No admin exists yet. See [step 3](#3-create-the-first-web-admin-legacy-direct-compatibility-stack). Check `docker compose logs web` for `[bootstrap]` messages. |
| Web app shows `Gateway returned 401` | Set `WEB_GATEWAY_API_KEY` ([step 4](#4-connect-the-web-app-to-the-gateway-legacy-direct-compatibility-stack)). If it worked before a gateway restart, the key was not persisted: check `docker compose logs gateway` for `saving GATEWAY_STATE_FILE failed`. |
| Gateway exits with `startup error: state file (GATEWAY_STATE_FILE)` | The file on `gateway_data` exists but is not valid JSON or cannot be read. The gateway refuses to start rather than lose the keys. Restore it from a backup, or move it aside to start with no keys. |
| Chat returns no model | Run the `ollama-model-init` step (P2P layout: `docker compose --profile p2p-node run --rm p2p-model-init`), or `docker compose exec ollama ollama pull <model>`. |
| Node port `/health` shows `"nodes":0` | `docker compose logs p2p-node gateway`. `hello refused (bad enrollment token)` means the node's token differs from `GATEWAY_ENROLL_TOKEN`; a missing public key means the gateway had not written `gateway_pub` yet (restart the node). |
| Node exits with code 2 at start | A `P2P_NODE_*` value is missing or invalid; the message names it. See [docs/commands/node-entrypoint.md](docs/commands/node-entrypoint.md). |
| Web data or gateway keys lost after `down` | `docker compose down -v` deletes volumes, including `web_data` and `gateway_data`. Use `down` without `-v`. |

## API reference
* Every HTTP route of every service, with auth and a plain description: [docs/api/](docs/api/README.md). A check keeps
  it complete (`python3 scripts/check_api_docs.py`).
* Gateway contract for every gateway language: [P2P-AI-Gateways/SPEC.md](P2P-AI-Gateways/SPEC.md).
* Web front-end routes: [docs/api/web.md](docs/api/web.md).
* Runtime protocol (sharded inference): `P2P-AI-Distributed/CPP/protocol/protocol-v0.1.md`.

## License
Apache License 2.0. Copyright 2026 Johnathan Edward Brown. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
