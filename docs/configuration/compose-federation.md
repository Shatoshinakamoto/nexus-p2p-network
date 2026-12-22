# `deploy/compose.federation.yml` (federation test overlay)

## What it is
A test-only Compose overlay on `deploy/compose.yml` for the federation test, [commands/p2p-docker-federation.md](../commands/p2p-docker-federation.md): a federation hub, two member gateways (each with its own node and mock Ollama), a one-shot PKI service, a one-shot token service and a smoke service. It is not a deployment file; a real hub and real members are configured as in [commands/federation-hub.md](../commands/federation-hub.md) and [features/federation-member.md](../features/federation-member.md).

* **Location:** `deploy/compose.federation.yml`.
* **Format:** Compose Specification YAML with `extends` and the `!reset` and `!override` merge tags (Docker Compose v5.6.1 tested). An older Compose that rejects a tag must be updated.
* **Load order:** always after `deploy/compose.yml` (`-f deploy/compose.yml -f deploy/compose.federation.yml`). Later files win; `!reset` clears a value and `!override` replaces one instead of merging.
* **Profiles:** `fed-init`, `fed-setup` and `smoke-fed` are in profile `test-fed`, so `--profile test` never starts them and `up` without the profile starts only the hub, the members, their nodes and mocks.
* **Reload:** `docker compose ... up -d <service>` recreates a changed service. The runner builds a fresh project for every run.
* **Secrets:** none in this file. Every `${...:?}` variable comes from the per-run env file the runner writes; the hub's command key, the members file, the TLS key, the member tokens and the member identity keys are created owner-only inside volumes at run time.

## Keys

| Service and key | Value | Required | What it does and its security effect |
|---|---|---|---|
| `x-fed-hardening` | `cap_drop: [ALL]`, `no-new-privileges`, `read_only`, tmpfs `/tmp`, `restart: "no"`, network `p2p` | yes | The same controls as `compose.yml`'s anchor, repeated because YAML anchors do not cross files (CIS Docker 5.x). Every service added here uses it or `extends` a hardened service. The `hub` replaces `/tmp` with one of 64 MiB, `noexec`, `nosuid`, `nodev` (2026-12-22, CWE-400), like the gateways. |
| `fed-init.image`, `command` | `p2p-ai/node:dev`, `python fed_init.py` | yes | The run's PKI (`deploy/fed_init.py`): a P-256 CA kept in memory only and the hub's certificate for the name `hub`. The test-tools image has the pinned `cryptography` package. |
| `fed-init.environment.FED_INIT_OUT`, `FED_INIT_CA` | `/data`, `/pub` | yes | Where the hub's key (0600) and certificate go, and where the CA certificate goes. Both directories belong to UID 10001 in the image, so the new volumes do too. |
| `fed-init.volumes` | `hub_tls:/data`, `fed_ca:/pub` | yes | The hub's TLS material and the shared CA. `fed-init` is the only writer of either. |
| `hub.image`, `build`, `entrypoint` | `p2p-ai/gateway:dev`, `deploy/Dockerfile.gateway`, `["federation-hub"]` | yes | The gateway image with the `federation-hub` command, which refuses `GATEWAY_EXEC` other than `off` and a member role (least functionality, NIST CM-7). |
| `hub.environment.GATEWAY_ID` | `fed-hub-1` | yes | The hub id members pin together with its key. The smoke checks it on the member listener's identity route. |
| `hub.environment.GATEWAY_ADMIN_KEY`, `GATEWAY_SIGNING_KEY` | `${FED_HUB_ADMIN_KEY:?}`, `${FED_HUB_SIGNING_KEY:?}` | yes | The hub's own secrets, distinct from both members' (CWE-798). Required: a missing value stops `config`. |
| `hub.environment.GATEWAY_FEDERATION_HUB`, `_HUB_LISTEN` | `on`, `0.0.0.0:8443` | yes | The member listener, HTTPS only, inside the compose network. No host port is published for it. |
| `hub.environment.GATEWAY_FEDERATION_HUB_KEY_FILE`, `_HUB_PUBKEY_FILE`, `_HUB_MEMBERS_FILE` | `/data/federation-hub.key`, `/data/federation-hub.pub`, `/data/federation-members.json` | yes | Created owner-only on `hub_data` at first start. The members file keeps approvals across the hub restart the test performs ([files/federation-hub-members.md](../files/federation-hub-members.md)). |
| `hub.environment.GATEWAY_TLS_CERT`, `GATEWAY_TLS_KEY` | `/tls/hub.crt`, `/tls/hub.key` | yes | TLS for the API and the member listener (CWE-319). The key is 0600 and owned by UID 10001 on `hub_tls`. |
| `hub.environment.GATEWAY_P2P_ONLY` | `"true"` | yes | No Ollama fallback: the hub serves only through approved members. |
| `hub.environment.GATEWAY_DEFAULT_MIN_TRUST` | `public` | yes | Keys without their own level may use public entries, so one smoke key can test both levels by raising the level per request with `X-P2P-Trust`. A real hub keeps the default `trusted` unless its operator wants public members used by default. |
| `hub.environment.GATEWAY_EXEC` | `"off"` | yes | No code or tool execution on the hub (the command refuses anything else). |
| `hub.volumes` | `hub_data:/data`, `hub_tls:/tls:ro` | yes | State and keys on the hub's own volume; the TLS material read-only. |
| `hub` has no `healthcheck` | | | The image has no HTTPS client that takes a CA file. `fed-setup` and the smoke wait for the hub over verified HTTPS instead. |
| `fed-setup.command`, `environment.SMOKE_PHASE` | `python smoke_federation.py`, `setup` | yes | Issues one token per member through the hub's admin API and writes each into that member's token volume (0600, `O_EXCL`); prints the hub's public key for the runner. |
| `fed-setup.environment.SMOKE_HUB`, `SMOKE_HUB_MEMBER`, `SMOKE_CA_FILE` | `https://hub:8080`, `https://hub:8443`, `/fedca/ca.pem` | yes | HTTPS only, verified with the run's CA (CWE-295). |
| `fed-setup.environment.FED_HUB_ADMIN_KEY` | `${FED_HUB_ADMIN_KEY:?}` | yes | The hub's admin key, sent only as a bearer header. |
| `fed-setup.environment.SMOKE_TOKEN_A_DIR`, `SMOKE_TOKEN_B_DIR` | `/data`, `/pub` | yes | The two token volumes, mounted at the image's UID 10001 directories. |
| `fed-setup.volumes` | `fed_ca:/fedca:ro`, `fed_token_a:/data`, `fed_token_b:/pub` | yes | The only service that mounts both token volumes; each member mounts only its own (NIST AC-6). |
| `gateway.ports` | `!reset []` | yes | Member A (compose.yml's `gateway`) publishes no host port here (CIS Docker 5.13). |
| `gateway.environment.GATEWAY_FEDERATION`, `_URL`, `_HUB_KEYS` | `on`, `https://hub:8443`, `${FED_HUB_KEY:-}` | yes | Member A joins the hub. The key is empty until the runner has read it from `fed-setup`; a member with an empty key list refuses to start (fail closed). |
| `gateway.environment.GATEWAY_FEDERATION_TOKEN_FILE`, `_KEY_FILE`, `_CA_FILE` | `/fedtoken/token`, `/data/federation-member.key`, `/fedca/ca.pem` | yes | The token `fed-setup` wrote (must be 0600), the member's identity seed (created 0600), and the CA the member verifies the hub with. |
| `gateway.environment.GATEWAY_FEDERATION_MIN_NODE_TRUST` | `trusted` | yes | Member A federates only on nodes at level trusted (its node is, by `compose.yml`'s default `GATEWAY_NODE_TRUST`). |
| `gateway.environment.GATEWAY_FEDERATION_MAX_CONCURRENT`, `_MONTHLY_TOKENS` | `"2"`, `"1000000"` | yes | The member's caps towards the hub (the defaults, written out). |
| `gateway.volumes` | adds `fed_token_a:/fedtoken:ro`, `fed_ca:/fedca:ro` | yes | Member A's token read-only and the CA; `compose.yml`'s `gateway_data` and `gateway_pub` stay. |
| `mock-ollama-b.extends`, `environment.MOCK_OLLAMA_MODELS` | `compose.yml` service `mock-ollama`; `${P2P_MODEL_B:-mock-model-b:1b}` | yes | Member B's provider Ollama offers model B only, so the smoke can tell the members apart by their mocks' counters. |
| `gateway-b.extends` | `compose.yml` service `gateway` | yes | Copies the image, hardening, limits and health check. |
| `gateway-b.ports` | `!reset []` | yes | No host port for member B either. |
| `gateway-b.environment.GATEWAY_ID` | `p2p-gateway-b` | yes | Member B's own gateway id; its node pins it (`P2P_NODE_GATEWAY_ID`). |
| `gateway-b.environment.GATEWAY_ADMIN_KEY`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY` | `${FED_B_ADMIN_KEY:?}`, `${FED_B_ENROLL_TOKEN:?}`, `${FED_B_SIGNING_KEY:?}` | yes | Member B's own secrets, distinct from member A's and the hub's. |
| `gateway-b.environment.GATEWAY_NODE_TRUST` | `public` | yes | Member B's nodes are public. The hub must therefore list B's entry as `public` even though the test approves B as `trusted` (effective trust), which the smoke checks. |
| `gateway-b.environment.GATEWAY_NODE_REQUIRE_APPROVAL`, `GATEWAY_EXEC` | `"false"`, `"off"` | yes | No node approval step and no execution in this test. |
| `gateway-b.environment.GATEWAY_FEDERATION*` | as member A, with `GATEWAY_FEDERATION_MIN_NODE_TRUST: public` | yes | Member B federates on its public nodes. Same token file path and CA file, on B's own volumes. |
| `gateway-b.volumes` | `!override [gateway_b_data:/data, gateway_b_pub:/pub, fed_token_b:/fedtoken:ro, fed_ca:/fedca:ro]` | yes | B's own state, its node public key, its own token, the CA. `!override` keeps A's volumes out. |
| `node-b.extends`, `depends_on` | `compose.yml` service `node`; `!override`: `gateway-b` healthy, `mock-ollama-b` healthy | yes | B's node waits for B's gateway and mock only. |
| `node-b.environment.P2P_NODE_NAME`, `P2P_NODE_GATEWAY_URL`, `P2P_NODE_GATEWAY_ID`, `P2P_NODE_ENROLL_TOKEN`, `P2P_NODE_OLLAMA_URL`, `P2P_NODE_MODELS` | `compose-node-b`, `http://gateway-b:8090`, `p2p-gateway-b`, `${FED_B_ENROLL_TOKEN:?}`, `http://mock-ollama-b:11434`, `${P2P_MODEL_B:-mock-model-b:1b}` | yes | B's node attaches to B's gateway with B's enrollment token and serves model B. |
| `node-b.volumes` | `!override [gateway_b_pub:/keys:ro, node_b_data:/data]` | yes | B's gateway public key read-only and the node's own identity key. |
| `smoke-fed.command`, `profiles` | `python smoke_federation.py`, `[test-fed]` | yes | The checks; `SMOKE_PHASE` is set per phase by the runner with `run -e`. |
| `smoke-fed.environment` | `SMOKE_HUB`, `SMOKE_HUB_MEMBER`, `SMOKE_CA_FILE`, `FED_HUB_ADMIN_KEY`, `SMOKE_MEMBER_A`, `SMOKE_MEMBER_B`, `GATEWAY_ADMIN_KEY`, `FED_B_ADMIN_KEY`, `SMOKE_MODEL`, `SMOKE_MODEL_B`, `SMOKE_MOCK_A_URL`, `SMOKE_MOCK_B_URL` | yes | The hub over verified HTTPS, the members' admin APIs (plain HTTP, private network only) and the mocks' counters. See the variable table in [commands/p2p-docker-federation.md](../commands/p2p-docker-federation.md). |
| `smoke-fed.volumes` | `fed_ca:/fedca:ro` | yes | The CA only. The smoke never sees a token file or a key. |
| `volumes` | `hub_data`, `hub_tls`, `fed_ca`, `fed_token_a`, `fed_token_b`, `gateway_b_data`, `gateway_b_pub`, `node_b_data` | yes | All per run, removed by `down --volumes` at the end. |

## Example
The runner does all of this (and in this order, because the hub key is read between two steps); by hand, from the repository root, with an env file that sets the eight secrets (never commit it):
```
C="docker compose -p p2p-ai-fed-manual -f deploy/compose.yml -f deploy/compose.federation.yml --env-file <private env file>"
$C --profile test-fed run --rm --no-deps fed-init
$C up -d --no-deps hub
$C --profile test-fed run --rm --no-deps fed-setup        # prints FED_HUB_KEY=<64 hex>; append it to the env file
$C up --wait -d
$C --profile test-fed run --rm --no-deps -e SMOKE_PHASE=pending smoke-fed
$C --profile test-fed run --rm --no-deps -e SMOKE_PHASE=routed smoke-fed
$C --profile test-fed down --volumes --remove-orphans
```

## Misconfiguration risks
* **Publishing a port again** (dropping a `ports: !reset []`) exposes a member that speaks plain HTTP (INSECURE — DEV ONLY) or the hub's admin API, and collides with the developer stack on 8080.
* **Giving both members the same token volume** lets the second member's hello fail (a token binds to one member key) or, with a shared key volume, makes both one member. Keep one token volume and one data volume per member.
* **Mounting `hub_tls` writable anywhere but `fed-init`** or writing the CA key would let another service issue certificates the members trust. `fed_init.py` never writes the CA key.
* **Setting `GATEWAY_FEDERATION_HUB_KEYS` to a fixed value** instead of `${FED_HUB_KEY:-}` would make the members trust a key that is not this run's hub, so every command signature would fail; the runner's hand-over exists to avoid that.
* **Changing `GATEWAY_NODE_TRUST` on `gateway-b`** to `trusted` removes the effective-trust check (the smoke then fails `A has one trusted entry, B one public entry`), and that check is the point of running two members at different levels.
* **A `GATEWAY_DEFAULT_MIN_TRUST` of `public` on a real hub** lets every key without its own level use public members by default. It is a test setting here.
