# `scripts/bench/p2pbench_nexus_hf_runner.py` - benchmark a downloaded Hugging Face model (NBS-41)

**Purpose.** The runner to give [`p2pbench`](p2pbench.md) on a machine that takes Hugging Face jobs. It serves the model
folder `p2pbench` has downloaded and verified with nexus-engine's native `nexus-runtime`, runs one shard with the
[NEXUS adapters](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/commands/nbs-adapters.md), signs the
result record (Ed25519 and ML-DSA-65) and stops the server. Feature page:
[benchmark-hf-provider](../features/benchmark-hf-provider.md).
**Privileges:** normal user (`p2pbench` refuses root). **Runs on:** Linux, macOS and Windows; so far it has only run on Linux.
**Needs:** Python 3.11+ and either a [benchmark kit](bench-kit.md) or a nexus-engine checkout with `nexus-runtime` (release)
and `nexus-bench` built.

**Synopsis.** It has no flags. `p2pbench` starts it. `scripts/bench/p2pbench-nexus-hf-runner.sh` beside it starts the same
program under one name, for Linux and macOS:

```sh
export NBS_ENGINE=/opt/nexus-engine NBS_PACK_ROOT=/srv/packs NBS_KEY_DIR=~/.config/p2pbench/keys
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --advert-key "$NBS_KEY_DIR/bench-ed25519.pk8" --runner /opt/nexus-p2p-network/scripts/bench/p2pbench-nexus-hf-runner.sh \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_KEY_DIR
```

On Windows, or with a benchmark kit, name Python as the runner (one line; PowerShell):

```powershell
$env:NBS_KIT = "D:\p2p\bench-kit"; $env:NBS_KEY_DIR = "D:\p2p\keys"
& "$env:NBS_KIT\bin\p2pbench.exe" run --gateway https://gw.example --key-file D:\p2p\key.txt --scratch D:\p2p\scratch --advert-key "$env:NBS_KEY_DIR\bench-ed25519.pk8" --runner "$env:NBS_KIT\python\python.exe" --runner-arg -I --runner-arg "$env:NBS_KIT\adapters\p2pbench_nexus_hf_runner.py" --pass-env NBS_KIT --pass-env NBS_KEY_DIR
```

## Environment variables

Every folder and program is an absolute path.

| Name | Required | Default | Allowed | Meaning |
|---|---|---|---|---|
| `NBS_KIT` | this or the next two | | folder | A [benchmark kit](bench-kit.md): programs, adapters and packs in one folder. When it is set, `NBS_ENGINE`, `NBS_PACK_ROOT` and `NBS_RUNTIME` are not read |
| `NBS_ENGINE` | without `NBS_KIT` | | folder | nexus-engine checkout |
| `NBS_PACK_ROOT` | without `NBS_KIT` | | folder | One verified pack folder per suite (`gsm8k`, `math-500`, `bbh`, `ifeval`, `mmlu-pro`). A suite without a folder is declined for good |
| `NBS_KEY_DIR` | yes | | owner-only folder | The result-signing keys. Use its `bench-ed25519.pk8` as `--advert-key` too |
| `NBS_RUNTIME` | no | `$NBS_ENGINE/target/release/nexus-runtime` | program | Another build of the runtime |
| `NBS_LIMIT` | no | quick 100, standard 400, full 0 (= all) | 0-999999 | Questions in the **whole** job, not in one shard. Leave it alone on a shared network: providers with different numbers make shards that do not add up |
| `NBS_HARDWARE` | no | `cpu-provider` | `[a-z0-9-]{1,48}` | Hardware class written into the record; it is public |

The `NEXUS_BENCH_*` variables come from `p2pbench` ([runner contract](p2pbench.md#the-runner-contract)).

## Which file is benchmarked

`p2pbench` downloads one model: a safetensors model with all its files, or one GGUF model. The gateway decides which one
([rules](../files/nexus-bench-api-v1.md#which-files-are-pinned)), and the runner has the same order for folders that hold more:

1. A safetensors model in the repo's top folder (needs `config.json`).
2. Else the first GGUF model whose name has `q8_0`, `q6_k`, `q5_k_m`, `q4_k_m`, `q4_0` or `f16`, in that order.
3. Else the only GGUF model. Several unknown ones are declined.

A GGUF model that is split into parts (`name-00001-of-00003.gguf`, ...) counts as one and is run when all parts are there.
Vision projectors (`mmproj`) and `imatrix` files are not models. The file, or the first part, is written into the record's
`model_name`, for example `owner/name (model-q8_0.gguf)`.

The server gets the model as hard links in a folder of its own. On a disk without hard links (exFAT) the files are moved
there instead, so the model never takes its space twice.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `result.json` written |
| 3 | This host will never run this job: no pack for the suite, no usable model file, or the runtime refuses the model. The gateway counts it in `refusals` and stops offering it here |
| 2 | A setting or the installation is wrong; standard error says which. May be retried |
| 1, other | Failed, may be retried: the runtime stopped, an adapter error, a stop signal |

## Security

- The server listens on 127.0.0.1 on a free port. It is the runner's own child process, is stopped on every normal way
  out, and an answer counts only while it still runs (CWE-290). `kill -9` on the runner alone can leave it running; when
  `p2pbench` stops a job, it ends the whole group. Other users of the same machine can reach the port while a job runs.
- The server does not get the `NBS_*` variables, so the program that reads a stranger's model is not told where the
  signing key is (CWE-526).
- CPU only: no GPU option is passed, so the display is never at risk.
- Weights are checked by SHA-256 before the runner starts, but they are still a stranger's files read by the runtime. Use
  a separate user account for `p2pbench` (CWE-250).
- Everything is written inside the workspace, which `p2pbench` deletes. No repo code runs and there is no
  `trust_remote_code`.

## Tests

`python3 -I scripts/test_p2pbench_hf_runner.py` (three seconds, no engine and no network): the choice of the model file with
the 26 cases that the gateway and `p2pbench` use too (`P2P-AI-Nodes/Go/internal/benchprov/testdata/hf-pick.json`), bad
settings, a whole shard with stand-in programs, a runtime that refuses or stops, and a stop signal.

## Real check: `scripts/real/nbs_hf_runner_e2e.sh`

Starts a gateway, asks for GSM8K on a real Hugging Face model in 4 shards, and lets two providers answer. Then a second
developer asks for the same and must get that score at once. It downloads the model five times (about 1.4 GB for the default
model) and needs 1 to 4 minutes. With `NBS_GGUF` it also runs that model twice through the runner, whole and split into three
files, and compares the score of every question; this adds about a minute and needs room for the model twice. Run it as a
normal user.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `NBS_ENGINE`, `NBS_PACK` | yes | | nexus-engine checkout; the verified `gsm8k` pack folder |
| `GATEWAY_BIN`, `P2PBENCH_BIN` | yes | | The two built programs |
| `NBS_HF_REPO` | no | `HuggingFaceTB/SmolLM2-135M-Instruct` | Model to ask for |
| `NBS_HF_FILE` | no | the gateway chooses | One `.gguf` file of that repo |
| `NBS_LIMIT` | no | 8 | Questions in the whole job |
| `NBS_GGUF` | no | | A GGUF file on this computer, only read, for the comparison with a split model |

Results on a cloud CPU, the first two on 2026-12-22, the third on 2026-12-26:

| Model | Questions | Score | Run |
|---|---|---|---|
| SmolLM2-135M-Instruct | 40 | 0.00 | [082624Z](../../HistoryTest/runs/2026-12-22_082624Z_bench_421d221/RUN.md) |
| Qwen2.5-0.5B-Instruct | 12 | 0.33 | [083049Z](../../HistoryTest/runs/2026-12-22_083049Z_bench_421d221/RUN.md) |
| Qwen2.5-0.5B-Instruct-GGUF, `q2_k` file | 8 | 0.125 | [225411Z](../../HistoryTest/runs/2026-12-26_225411Z_bench_83854f9/RUN.md) |

The second run was made because a score of zero cannot show that scoring and combining work. The same Qwen model scored
0.51 on 100 questions as a Q4_K_M GGUF; 12 questions are far too few to compare the two. These are pipeline checks.
