# `deploy/sharded/compose.yml` and `deploy/Dockerfile.stage`

## What they are
The Compose file and image for the two-container sharded inference test. Run them through [`scripts/p2p.py docker-sharded`](../commands/p2p-docker-sharded.md), which sets the variables below and runs the services in order. They are a **test harness, not a deployment**:
* the CA is created per run and thrown away;
* the gateway answers plain HTTP on an internal network;
* the stages run on one host.

The production pieces they exercise are documented in their own pages: [p2p-stage-head](../commands/p2p-stage-head.md), [p2p-stage-worker](../commands/p2p-stage-worker.md), [gateway-plan-signing](../features/gateway-plan-signing.md) and [stage-worker-files](../files/stage-worker-files.md).

**Location and loading.**
* `deploy/sharded/compose.yml` is read by `docker compose -f deploy/sharded/compose.yml`. Its build context is the repository root (`../..`).
* Variables come from the runner's per-run env file (`--env-file`). A variable in the calling shell would win over the file, so the runner removes `SHARD_ADMIN_KEY` and `SHARD_NET_PREFIX` from its own environment first.
* There is nothing to reload: every run starts fresh.

## Variables

| Name | Type | Default | Allowed values | Required | Description and security impact |
|---|---|---|---|---|---|
| `SHARD_ADMIN_KEY` | secret string | none | at least 16 characters | yes | The gateway's admin key (`GATEWAY_ADMIN_KEY`), also used by `shard-init` to read the plan key and sign plans. The runner creates it with `secrets.token_urlsafe(32)` per run. There is no default, so the file cannot start with a known key (CWE-798). Never commit a value. |
| `SHARD_NET_PREFIX` | three IPv4 octets | `10.213.77` | `A.B.C`, each 0-255 | no | The internal network is `A.B.C.0/24`. Gateway `.5`, head `.10`, tail `.11`, setup `.20`. The tail's certificate carries `IP:A.B.C.11` because the head dials that literal. |
| `SHARD_MODEL_URL` | https URL | empty (the pinned huggingface.co URL) | `https://`, no spaces, at most 2048 characters | no | A mirror for the model download. The SHA-256 pin is in `shard_e2e.py` and cannot be changed from here (CWE-494). |

`SHARD_TEST_ROOT` is read by `shard_e2e.py` but never set by this file. It moves the volume paths under another directory so that the script itself can be tried outside Docker.

## Services

| Service | Image (target) | Profile | Network | Volumes (mode) | What it does |
|---|---|---|---|---|---|
| `model-init` | `p2p-ai/stage-tools:dev` (`tools`) | `init` | `egress` | `shard_models` (rw) | `shard_e2e.py fetch-model`: downloads the pinned model once and checks its SHA-256 every run. The only service with internet access. |
| `gateway` | `p2p-ai/gateway:dev` (`deploy/Dockerfile.gateway`) | none | `shard` `.5` | `gateway_data` (rw) | Go gateway with plan signing on. Health check on `/health`. No published port. |
| `shard-init` | `tools` | `init` | `shard` `.20` | `head_secrets`, `tail_secrets`, `shard_shared` (rw) | `shard_e2e.py init`: CA, certificates, seeds, trust files, three signed plans. Starts after the gateway is healthy. |
| `tail` | `p2p-ai/stage:dev` (`stage`) | none | `shard` `.11` | `tail_secrets`, `shard_shared`, `shard_models` (ro); `tail_state` (rw) | `p2p_stage_worker` for layers 12-23, listening on `A.B.C.11:7400`, ledger in `/state/ledger`, `--recv-timeout-ms 120000`. |
| `head-check` | `tools` | `test` | `shard` `.10` | `head_secrets`, `shard_shared`, `shard_models` (ro) | `shard_e2e.py check`: runs `p2p_stage_head` and the checks listed in the command page. |
| `model-tests` | `tools` | `test` | none (`network_mode: none`) | `shard_models` (ro) | `shard_e2e.py model-tests`: `test_inference` and `test_sharded` with the pinned model. |

Settings common to every service (anchor `x-hardening`):

| Setting | Value | Security effect |
|---|---|---|
| `user` | `10001:10001` | Unprivileged user, the same UID that owns the volume directories (CWE-250, CIS Docker 4.1). |
| `cap_drop` | `[ALL]` | No Linux capabilities (CIS Docker 5.3, NIST AC-6). The worker listens on port 7400, so it needs none. |
| `security_opt` | `no-new-privileges:true` | No privilege gain through setuid files (CIS Docker 5.25). |
| `read_only` | `true` | Immutable root filesystem. Only the volumes and the `/tmp` tmpfs are writable (CIS Docker 5.12). |
| `tmpfs` | `/tmp`; the gateway's has 64 MiB, `noexec`, `nosuid`, `nodev` (2026-12-22) | Scratch space in memory. The setup step keeps the CA key here and deletes it. |
| `restart` | `"no"` | One-shot test run; nothing restarts behind the runner's back. |

Resource caps (anchors `x-limits-small` and `x-limits-model`):

| Anchor | Services | `mem_limit` | `pids_limit` | Security effect |
|---|---|---|---|---|
| `x-limits-small` | `model-init`, `gateway`, `shard-init` | `1g` | `256` | A runaway download, signer or setup step cannot take the host's memory or process table (CIS Docker 5.10, 5.28; NIST SC-6; CWE-400). |
| `x-limits-model` | `tail`, `head-check`, `model-tests` | `4g` | `512` | The same for the model processes. Sized for the pinned 0.5B model (about 430 MB): a stage maps its half plus KV cache and compute buffers, and `head-check` and `model-tests` also run the whole model once for the baseline. 512 leaves room for llama.cpp's one thread per CPU. |

`scripts/compose-hardening-check.py --placeholders -f deploy/sharded/compose.yml --profile init --profile test` checks all of these (84 checks; [../commands/compose-hardening-check.md](../commands/compose-hardening-check.md)). A larger model needs a larger `mem_limit` on the three model services; a container that hits its cap is killed with exit code 137.

Gateway settings in this file: `GATEWAY_LISTEN=0.0.0.0:8080`, `GATEWAY_ID=gw-shard` (the plans' `gateway_id`, which both stages pin with `--trusted-gateway gw-shard`; both stages also pin the SPIFFE trust domain `p2p-ai-shard.test` with `--trust-domain`, the domain in every node certificate's URI SAN), `GATEWAY_PLAN_KEY_FILE=/data/plan-signing.key`, `GATEWAY_P2P_ONLY=true`, `GATEWAY_LOG_FORMAT=json` and `GATEWAY_ALLOW_INSECURE_HTTP=true`. The last one is **INSECURE — DEV ONLY**: it is acceptable here only because the network is internal and has no published port. Every gateway variable is described in `P2P-AI-Gateways/SPEC.md`.

## Networks and volumes

| Name | Kind | Purpose and security effect |
|---|---|---|
| `shard` | `internal: true`, fixed `/24` | The stages, the gateway and the setup step. No route off the host (NIST SC-7). Fixed addresses because the head dials an IPv4 literal that the tail's certificate names. |
| `egress` | default bridge | Only `model-init`, for the model download. |
| `head_secrets` | per run | `node-a.key`, `node-a.seed` (0600), `node-a.pem`, `trust.txt` (0644). Mounted read-only by the head only. |
| `tail_secrets` | per run | The same files for `node-b`. Mounted read-only by the tail only. |
| `shard_shared` | per run | Public material: `ca.pem`, `plan-1.b64`, `plan-2.b64`, `plan-wrong-model.b64`, `plans.json` (plan ids and hashes). |
| `tail_state` | per run | The worker's plan ledger (0600 in a 0700 directory). |
| `gateway_data` | per run | The gateway's plan-signing key (created 0600 by the gateway) and its working directories. |
| `p2p-ai-shard-models` | external, kept | The model cache (about 430 MB). The runner creates it. `down --volumes` does not remove it. Remove it with `docker volume rm p2p-ai-shard-models`. |

The volume directories are created in the images, owned by UID 10001. The private ones have mode 0700. Docker copies this owner and mode into a new named volume, so the containers keep a read-only root filesystem without any `chown` at start.

## `deploy/Dockerfile.stage`

| Target | Contents | Used by |
|---|---|---|
| `build` | Ubuntu 26.04 (pinned digest), g++, CMake, Ninja, OpenSSL headers, Python | Builds the runtime with `-DP2PGPU_WITH_LLAMA=ON` (Release) and runs `ctest`; a failing test stops the build. |
| `stage` | Ubuntu 26.04, `libssl3t64`, `p2p_stage_worker`, `p2p_stage_head` | `tail` |
| `tools` | `stage` plus `openssl`, `python3`, `infer_cli`, `test_sharded`, `test_inference`, `shard_e2e.py` | `model-init`, `shard-init`, `head-check`, `model-tests` |

Supply chain:
* The base image is pinned by digest. It is the same digest as `P2P-AI-Distributed/CPP/Dockerfile`, so there is one image to patch.
* APT packages come from the Ubuntu archive snapshot at `ARG APT_SNAPSHOT` (`deploy/apt-install-pinned.sh`, [files/os-package-pinning.md](../files/os-package-pinning.md)), so every build installs the same versions; each image lists them in `/usr/share/p2p-ai/apt-packages.txt`.
* llama.cpp v0.8.0 (commit `8642541b…`), zstd, lz4 and libsodium are downloaded by CMake and checked against the SHA-256 pins in `P2P-AI-Distributed/CPP/CMakeLists.txt`.
* No model or key is baked into an image.
* CVE status: no live scan of these images has been run yet. After building, run `trivy image p2p-ai/stage:dev` and `trivy image p2p-ai/stage-tools:dev`.

## Annotated example
The runner writes this env file per run, with mode 0600 or an owner-only ACL on Windows. The value shown is a placeholder.
```
# Random per run; never reuse or commit.
SHARD_ADMIN_KEY=<random 43-character value from secrets.token_urlsafe(32)>
# Internal test network 10.213.77.0/24.
SHARD_NET_PREFIX=10.213.77
```

## Risks of misconfiguring it
* **Reusing this file as a deployment.** It has plain HTTP to the gateway, a throw-away CA and no CRL. For a real deployment follow the command pages: a CA you operate, `--crl`, TLS on the gateway and the file modes in [files/stage-worker-files.md](../files/stage-worker-files.md).
* **Publishing a port or dropping `internal: true`** would expose the plain-HTTP admin endpoint to other machines.
* **Running with `--keep` and forgetting it** leaves test keys on the volumes. They are only valid for this throw-away CA and network, but remove them with the printed `down` command.
