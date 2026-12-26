# `p2psplit` (the split helper)

## Purpose
`p2psplit` runs one big model across two GPUs of this computer as a [split session](../features/split-sessions.md) of the volunteer gateway in the same setup folder. It is what the desktop app's **Split a big model across my GPUs** checkbox uses.

- `init` prepares everything once. It reads the model's layer count from the GGUF file, hashes the file, makes a small name-constrained CA with the stage certificates, makes the two identity seeds, and writes the gateway's pipelines file.
- `run` starts the tail stage (`p2p_stage_worker`) and the head node (`p2pshard`) and keeps them running until it is stopped. p2pshard keeps the head resident: the head loads its layers once, before the node registers, and every answer reuses them.

`setup.sh --split-model` runs `init` itself. The desktop app runs `run` while it is open (Models page, **Split model**).

Source: `P2P-AI-Nodes/Go/cmd/p2psplit`, `internal/splitlocal`.

## Synopsis
```
p2psplit init  --setup DIR --model FILE.gguf [--split K] [--backend B] [--head-gpu I] [--tail-gpu J]
               [--name NAME] [--model-sha256 HEX] [--n-ctx N] [--listen IPV4:PORT] [--tail-port P] [--max-new-tokens N]
               [--engine auto|cpp|nexus]
p2psplit run   --setup DIR [--bin DIR] [--engine auto|cpp|nexus]
p2psplit check --setup DIR [--bin DIR] [--engine auto|cpp|nexus]
p2psplit version
```

## Build
The helper and the three native programs go in one folder, `deploy/volunteer/split-bin/` by default. `setup.sh` looks in the folder named by `P2P_SPLIT_BIN` instead when that is set.
```
cd P2P-AI-Nodes/Go
go build -trimpath -o ../../deploy/volunteer/split-bin/p2psplit ./cmd/p2psplit
go build -trimpath -o ../../deploy/volunteer/split-bin/p2pshard ./cmd/p2pshard
# Windows: GOOS=windows ... -o .../p2psplit.exe and .../p2pshard.exe
# Then p2p_stage_head and p2p_stage_worker from P2P-AI-Distributed/CPP with -DP2PGPU_WITH_LLAMA=ON
# -DP2PGPU_LLAMA_VULKAN=ON -DP2PGPU_ENABLE_MTLS=ON (BUILD.md), copied into the same folder.
```

## Privileges
Run it as an **ordinary user**; it refuses root (CWE-250). It needs:
- read access to the setup folder (`.env`, `secrets/`, `tls/ca/ca.pem`) and the model file;
- write access to `split/` and `split-gateway/` in the setup folder;
- the GPUs, as any program that uses Vulkan, CUDA or ROCm does.

It listens on one address, never `0.0.0.0`.

## Commands and options
| Command / flag | Argument | Default | Allowed | Description | Security |
|---|---|---|---|---|---|
| `init` | | | | Prepares `split/` and `split-gateway/` (see Files). Running it again makes new keys and a new CA. It reuses the earlier SHA-256 when the same file (path, size and modification time) was hashed before | The CA key exists only in memory during `init` (CWE-798) |
| `run` | | | | Asks the gateway for its plan key, writes the trust files and the p2pshard config, copies two gateway secrets into `split/`, starts the tail, waits until it has loaded, then starts p2pshard. If either one stops, the other is stopped and `run` exits 1. SIGINT or SIGTERM stops both cleanly | Gateway called over HTTPS with the setup's CA pinned and no redirects (CWE-295, CWE-601) |
| `check` | | | | Checks the state, the model file and that the programs of the chosen engine are in `--bin` (C++: `p2pshard`, `p2p_stage_head`, `p2p_stage_worker`; NEXUS: `p2pshard`, `nexus-runtime`). Prints the engine and why. Starts nothing | |
| `version` | | | | Prints the version | |
| `--setup` | folder | none (required) | a folder `setup.sh` set up | The volunteer setup folder (`deploy/volunteer`) | |
| `--bin` | folder | the folder of `p2psplit` itself | | Where `p2pshard`, `p2p_stage_head` and `p2p_stage_worker` are (`.exe` on Windows) | Keep it writable only by you: it names the programs that run (CWE-426) |
| `--model` | file | none (init: required) | GGUF v2 or v3 | The model to split | Untrusted input. Only the header is parsed, with bounds; both stages hash the file again at load (CWE-494) |
| `--split` | layer | about 70 % of the layers | 1 to layers-1 | First layer of the tail. The head runs `[0, K)` | |
| `--backend` | name | `vulkan` | `cpu`, `vulkan`, `rocm`, `hip`, `cuda`, `metal` | Backend of both stages | |
| `--head-gpu`, `--tail-gpu` | index | `0`, `1` | 0-63 | GPU of each stage. Give the head the card with more memory | |
| `--name` | name | file name + `:split` | `[A-Za-z0-9._:/@+-]{1,256}` | Model name clients ask the gateway for | |
| `--model-sha256` | hex | computed | 64 hex | Skips hashing when the digest is already known | A wrong value only makes both stages refuse to load (fail closed) |
| `--n-ctx` | tokens | `4096` | 16-32768 | Context size of both stages | |
| `--listen` | `IPV4:PORT` | `127.0.0.1:11500`; on Linux the `docker0` address | port 1024-65535, not `0.0.0.0` | Where p2pshard listens, so the gateway container reaches it as `host.docker.internal` | This computer only (NIST SC-7) |
| `--tail-port` | port | `7400` | 1024-65535 | The tail's port on 127.0.0.1 | Loopback only; mTLS |
| `--max-new-tokens` | count | `512` | 1-4096 | Upper bound per answer | CWE-770 |
| `--engine` | name | `auto` | `auto`, `cpp`, `nexus` | Added 2026-12-07 (ADR-038 E5). Stage engine of both stages. `init` stores it in `state.json`; `run` and `check` may override it for one run. `auto` uses NEXUS Engine (`nexus-runtime stage worker` / `stage head`) when the backend is `cpu`, `nexus-runtime` is in `--bin` and the split CA has no URI name constraint (setups from before 2026-12-07 have one: run `init` again), else the C++ stages. `nexus` that cannot run is refused, never switched. With `--engine nexus` and no `--backend`, `init` picks `cpu`. `run` writes the engine it used and why to `split/run.json` (the desktop Split page shows it) | Closed allow-list; the choice only picks which operator-installed program runs (CWE-20, CWE-426) |

## Environment
| Variable | Effect |
|---|---|
| `P2PSPLIT_TEST_ALLOW_ROOT=1` | Test only: allows root (cloud test containers). Never set it on a real machine |
| `P2P_SPLIT_BIN` | Read by `setup.sh`, not by `p2psplit`: the folder with the helper programs |
| `P2P_SPLIT_PORT` | Read by `compose.split.yml`, not by `p2psplit` (2026-12-22): the port of `--listen`, default `11500`. Set it in `deploy/volunteer/.env` when you ran `init` yourself with another port; the gateway calls the head node only on this port |

**Limits file:** this program follows the computer's [limits file](../configuration/lend-limits.md) (`P2P_LEND_LIMITS`), row DSV-72. It starts `p2pshard`, which refuses new requests while
you do not lend. Your own gateway counts as lending unless its id is in `own_gateways`.

## Files
| Path | Mode | Holds |
|---|---|---|
| `split/` | 0700; on Windows a protected DACL (this account, SYSTEM, Administrators) | `state.json`, `ca.pem`, `head.pem/key`, `tail.pem/key`, `https.pem/key`, `head.seed`, `tail.seed`. At run time also `run.json` (engine used and why), `head.trust`, `tail.trust`, `p2pshard.json`, copies of `enroll_token` and `signing_key`, `tail.ledger` and `logs/` (`helper.log`, `tail.log`, `p2pshard.log`). Every file is 0600 |
| `split-gateway/` | 0755, files 0644 | `pipelines.json` and `ca/ca.pem`, mounted read-only into the gateway by `compose.split.yml`. Public data only. Both stages list `device_index` 0 on purpose: each stage process sees only the one GPU it was started on (`head_gpu`, `tail_gpu` in `state.json`) |

The helper's CA has critical name constraints. It can only vouch for `host.docker.internal`, `host.containers.internal` and `127.0.0.0/8`. The gateway trusts it for calling nodes, and the constraints keep that trust from reaching any other site. Since 2026-12-07 (ADR-038 E5) it has no URI name constraint: rustls, which the NEXUS stage uses, refuses any CA with one. That constraint was defence in depth only, because the CA key is thrown away at the end of `init`, so no further certificate can come from it, and the stages accept only the two peer ids in their trust files.

## Exit codes and output
| Code | Meaning |
|---|---|
| 0 | `init` or `check` passed, `run` was stopped cleanly, `version` |
| 1 | `run`: a stage stopped. The message holds that stage's last log line |
| 2 | Usage, state or setup problem: missing `.env`, a bad model file, a bad option, a missing program, or running as root |

`run` prints progress lines such as `p2psplit: ready; the gateway serves the split model NAME`.

## Examples
```
# 1. What setup.sh --split-model runs (then the gateway starts with the overlay)
split-bin/p2psplit init --setup . --model D:/models/qwen2.5-32b-instruct-q4_k_m.gguf --split 46 --head-gpu 0 --tail-gpu 1
# 2. Check, then run in a terminal (Ctrl+C stops both stages)
split-bin/p2psplit check --setup .
split-bin/p2psplit run --setup .
# 3. One GPU only, for a test: both stages on GPU 0
split-bin/p2psplit init --setup . --model small.gguf --head-gpu 0 --tail-gpu 0
```
Test: [split-helper-e2e.md](split-helper-e2e.md).
