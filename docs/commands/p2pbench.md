# `p2pbench`: opt-in benchmark provider (NBS-17)

Source: `P2P-AI-Nodes/Go/cmd/p2pbench` and `P2P-AI-Nodes/Go/internal/benchprov`. Queue side:
[benchmark queue](../features/benchmark-queue.md). Plan rows: [NETWORK-BENCHMARK-SCORING](../roadmap/NETWORK-BENCHMARK-SCORING.md).

## Purpose

Lets a machine owner donate benchmark runs. `p2pbench` measures what the host can offer (free disk above a floor,
available RAM, optional VRAM, modalities), claims the oldest benchmark shard that fits from a gateway's queue, runs the
operator's runner program in a fresh workspace, submits the result digest (optionally the small result record) and
deletes the workspace. Nothing is kept after a job unless the operator opts in with `--keep-dir` (owner rule
2026-12-21). Workspaces left by a crash are removed at the next start.

## Synopsis

```text
p2pbench run   --gateway URL --key-file FILE --scratch DIR --runner /abs/prog [--runner-arg A]... [flags]
p2pbench once  ...same flags...   # at most one shard, then exit
p2pbench check ...same flags...   # validate settings, no network (key file optional)
p2pbench version
```

Privileges: an ordinary user. It refuses to run as root (CWE-250): it needs only its scratch folder and the network.

## Flags

| Flag | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `--gateway` | URL | (required) | `https://host[:port]`; `http://` only to a loopback address | The gateway with `GATEWAY_BENCH=on` | No user info, path or query; the API key never goes over plain http to another host (CWE-319) |
| `--key-file` | path | (required for run/once) | regular file, mode 0600 on POSIX, ≤ 1 KiB | This provider's gateway API key | Never logged, never passed to the runner (CWE-522, CWE-526) |
| `--scratch` | path | (required) | existing absolute folder (not a link) | Parent of the per-job workspaces `nexus-bench-<16 hex>` (0700) | Only folders with that exact name pattern are ever deleted |
| `--floor-mb` | int | 20480 | ≥ 0 | Free disk always kept for the system | Free space is measured with the unprivileged figure (statfs `Bavail`, `GetDiskFreeSpaceEx`) |
| `--ram-mb` | int | 0 | ≥ 0 | RAM offered; 0 = measure available RAM (Linux, Windows; on macOS set it) | |
| `--vram-mb` | int | 0 | ≥ 0 | Free VRAM offered; 0 = no GPU jobs | GPU display-safety rules apply to the runner |
| `--runner` | path | (required) | absolute program path | The benchmark runner (for example a script calling `nbs_adapters.py`) | Started without a shell (CWE-78) |
| `--runner-arg` | string | none | repeatable | Arguments for the runner, passed as is | No shell expansion |
| `--modality` | string | `text` | text, vision, image, video, audio, retrieval, omni; repeatable | What this host benchmarks | |
| `--pass-env` | name | none | `[A-Z_][A-Z0-9_]*`, not `NEXUS_BENCH_*`; repeatable | Extra environment variable passed to the runner | Pass only what the runner needs (CWE-526) |
| `--run-timeout` | duration | `2h` | ≥ 1m | Longest time one shard may run; the runner is killed after it | CWE-400 |
| `--heartbeat` | duration | `1m` | ≥ 1s, below the gateway's `GATEWAY_BENCH_LEASE_SEC` | Lease heartbeat interval; a 409 stops the runner at once | |
| `--upload` | bool | false | | Also upload `result.json` (≤ 1 MiB) so the job's owner can download it (gateway needs `GATEWAY_BENCH_RESULTS_DIR`). Leases of verified or calibration jobs (NBS-18) say `upload_required` and are uploaded even without this flag; for them the runner gets the lease's `item_shard` / `item_shards` as `NEXUS_BENCH_SHARD` / `NEXUS_BENCH_SHARDS` | The gateway checks bytes against the digest |
| `--keep-dir` | path | empty | absolute folder | Opt-in copy of each `result.json` as `<sha256>.json` (0600) | Default keeps nothing |
| `--advert-key` | path | empty | regular file, mode 0600 on POSIX, Ed25519 PKCS#8 (DER as `nexus-bench` writes `bench-ed25519.pk8`, or PEM) | NBS-16: before claiming, sign and post a capability advert (free disk, RAM, VRAM, modalities, 1 slot; 1 hour, renewed every 10 minutes or when the caps grow); leases bound to another key are given back | Use the same key the runner signs results with, or the gateway refuses the uploaded record; the key stays in memory and never reaches the runner (CWE-522) |

| `--hf` | bool | true | `--hf=false` turns it off | NBS-41: take Hugging Face jobs. The pinned model is downloaded from huggingface.co into the workspace, checked, and deleted with it ([feature page](../features/benchmark-hf-provider.md)) | Off = no connection to Hugging Face, such leases are given back. Hosts, files and licences are fixed lists ([hf-provider-lists](../files/hf-provider-lists.md)) |

Claims always send `slots: 1` (this client runs one shard at a time), so a gateway with random assignment never
draws it while it is busy.

## Vault commands (NBS-19)

`p2pbench vault-key --out FILE` writes a new X25519 vault key (64 hex, created new, mode 0600) and prints
`{"vault_public_key": "<64 hex>"}`; give the public key to the master admin who releases a sealed pack to your job.
`p2pbench vault-open --key FILE --envelope FILE --pack ID --job ID --out FILE` opens the envelope from the master's
release (`POST /v1/master/admin/bench/vault/release` in nexus-p2p-private) and writes the sealed items (created new,
mode 0600). Put `--out` inside the job's workspace so it is deleted with it.

| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--out` | path | (required) | new file | Key file (vault-key) or items file (vault-open) | Created new (never overwritten), owner-only (CWE-732) |
| `--key` | path | (required for vault-open) | regular file, mode 0600 on POSIX, 64 hex | This provider's X25519 vault key | Never printed (CWE-532) |
| `--envelope` | path | (required for vault-open) | regular file ≤ 130 MiB | The master's release answer | Strict JSON, unknown fields refused (CWE-20) |
| `--pack`, `--job` | string | (required for vault-open) | 64 hex; `[a-z0-9_-]{1,64}` | The pack and job you expect | An envelope for another pack or job is refused (`wrong_pack_or_job`); both are also bound into the key and the AES-GCM AAD (CWE-345) |

Errors (exit 1): `bad_envelope`, `wrong_pack_or_job`, `cannot_open` (another key, or a changed byte), `digest_mismatch`,
key-file errors, `out_exists_or_unwritable`. Both commands refuse root (exit 2). Crypto: X25519 + HKDF-SHA256 +
AES-256-GCM from the Go standard library; tests open a real envelope made by the master's TypeScript code
([2026-12-22_065902Z_bench_ef8b95f](../../HistoryTest/runs/2026-12-22_065902Z_bench_ef8b95f/RUN.md)).

## The runner contract

The runner starts in the workspace (also `$HOME` and `$TMPDIR`) with only `PATH`, the variables named by `--pass-env`
and: `NEXUS_BENCH_WORKSPACE`, `NEXUS_BENCH_JOB`, `NEXUS_BENCH_SHARD`, `NEXUS_BENCH_SHARDS`, `NEXUS_BENCH_MODEL_CID`,
`NEXUS_BENCH_SUITE`, `NEXUS_BENCH_TIER` (all validated by pattern before use). For a Hugging Face job (NBS-41) it also
gets `NEXUS_BENCH_MODEL_DIR` (the verified download, `<workspace>/model`), `NEXUS_BENCH_HF_REPO` and
`NEXUS_BENCH_HF_REVISION`; it must benchmark that folder, and must not turn on `trust_remote_code`. For other jobs it
fetches the model itself. It fetches the pack, runs the
shard and writes `result.json` (a regular file, not a link) in the workspace: normally the signed
`nexus-bench-result-v1` record from `nexus-bench sign-result`. Exit 0 = success; exit 3 = this
host will never run this kind of job (the gateway stops offering it here); any other code = failed, the shard goes back
to the queue. Its output goes to `runner.log` in the
workspace (capped at 1 MiB) and is deleted with it.

## Exit codes and output

Ctrl+C, SIGTERM and SIGHUP (a closed terminal) stop the job, give the shard back and delete the workspace.

0 success (or idle for `once`); 1 a job failed (`once`); 2 bad arguments, bad config or running as root. Log lines go
to stderr and name only job ids, shard numbers and byte counts.

## Examples

```sh
# Basic: check the settings
p2pbench check --gateway https://gw.example --scratch /srv/bench --runner /opt/bench/run-shard.sh
# Common: run forever for text benchmarks, keep 50 GiB free
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --floor-mb 51200 --runner /opt/bench/run-shard.sh --modality text
# No Hugging Face downloads on this machine
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --runner /opt/bench/run-shard.sh --hf=false
# Hugging Face jobs with the ready-made runner: docs/commands/p2pbench-nexus-hf-runner.md
# Advanced: a GPU host, result upload, pass the runner its Hugging Face token variable
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --vram-mb 22000 --modality text --modality vision --upload --pass-env HF_TOKEN \
  --runner /opt/bench/run-shard.sh --runner-arg --threads --runner-arg 8
```

## Test evidence

- Unit tests: `go test -race ./internal/benchprov` (5 tests: keep-nothing on success, failure and lost lease; release
  before running a shard that does not fit; no inherited secrets; linked `result.json` and hostile leases refused;
  stale-workspace sweep touches only its own names and never follows links; config checks).
- End to end: `scripts/real/nbs_provider_e2e.sh` with a real gateway, `p2pbench` as a non-root user and the NEXUS
  adapters on the native runtime: [`HistoryTest/runs/2026-12-21_113729Z_bench_e074ef1`](../../HistoryTest/runs/2026-12-21_113729Z_bench_e074ef1/RUN.md) (pass).

- Hugging Face jobs: [unit tests](../../HistoryTest/runs/2026-12-22_075440Z_bench_948f2ae/RUN.md) and [one live download](../../HistoryTest/runs/2026-12-22_075451Z_bench_948f2ae/RUN.md).

## Limitations

- Needs and caps are self-stated; NBS-16 derives needs from model and pack sizes and checks signed adverts.
- A Hugging Face job that failed for a passing reason (network, unknown CDN host, full disk) goes back to the head of the
  queue and may be offered to this provider again; a declined one (licence, exit code 3) is not ([details](../features/benchmark-hf-provider.md#6-limitations-and-known-risks)).
- Except for Hugging Face jobs, fetching the model is the runner's job, and so is the pack; the provider client does not yet use the community block exchange.
- On macOS available RAM is not measured: set `--ram-mb`.
