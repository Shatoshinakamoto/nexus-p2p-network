# `scripts/split_session_e2e.py`

## Purpose
This is an end-to-end test of [split sessions](../features/split-sessions.md) on one host, using real binaries and a real model, with no containers. It runs on Linux and Windows. It creates everything it needs in a private temporary directory:
- a disposable P-256 CA and one certificate per stage (its key is deleted right after);
- the identity seeds, trust files, enrollment token, signing key, pipelines file and p2pshard config.

It then starts the gateway, the tail worker and p2pshard, and checks:
1. a non-streamed answer through the gateway's `/api/chat` (200, text, `eval_count`);
2. a streamed answer (200 with a done line), with the same greedy text as the first, each request on its own fresh plan;
3. one audit line `plan signed for request` per request, each with its own plan id;
4. two `event=session_ok` lines from the tail;
5. p2pshard refuses an unsigned request (401);
6. a correctly signed request with a forged plan is refused by the head (502, and the head's exit code 2 is logged);
7. the prompt text appears in no log.

With `--second-split` (2026-12-26) it starts a middle stage and a spare machine as well and also checks:

8. a redundant sample ran on the spare (`GATEWAY_SHARD_SAMPLE_SHARE`), and both pipelines gave the same text;
9. a direct three-stage run answers; the head is killed in the middle of an answer, the checkpoint file does not show the prompt, and the resumed answer equals the whole one;
10. with the tail gone, the answer moves to the spare and is the same.

## Synopsis
```
python3 scripts/split_session_e2e.py --gateway BIN --p2pshard BIN --head BIN --worker BIN --model FILE.gguf
    --layers N --split K [--backend cpu|vulkan|rocm|hip|cuda|metal] [--head-gpu I] [--tail-gpu J]
    [--second-split M] [--activation-codec none|lz4|zstd|adaptive|f16]
    [--model-sha256 HEX] [--tokens N] [--n-ctx N] [--out DIR] [--keep]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--gateway`, `--p2pshard`, `--head`, `--worker` | path | required | The Go gateway, p2pshard, `p2p_stage_head` and `p2p_stage_worker` binaries under test |
| `--model` | path | required | The GGUF file |
| `--layers` | int | required | The model's layer count |
| `--split` | int | required | First tail layer. The head runs `[0, split)` and the tail `[split, layers)` |
| `--second-split` | int | none | First layer of the third stage, between `--split` and `--layers`. The middle stage runs `[split, second-split)`. Adds the checks 8 to 10 |
| `--activation-codec` | choice | `none` | Codec of every hop: `none`, `lz4`, `zstd`, `adaptive` or `f16` |
| `--backend` | choice | `cpu` | Backend of both stages |
| `--head-gpu`, `--tail-gpu` | int | 0 | Local GPU index of each stage (for example 0 and 1 for two cards) |
| `--model-sha256` | hex | computed | Skips hashing a large file when you already know its digest |
| `--tokens` | int | 12 | New tokens per answer (1-512) |
| `--n-ctx` | int | 2048 | Context size of both stages |
| `--out` | dir | none | Writes `results.json` and the programs' own logs (gateway, tail, p2pshard) for the HistoryTest record |
| `--keep` | flag | off | Keeps the private work directory with its keys. **Debugging only**: it holds the run's secret keys |

**Needs:** Python 3.10+ and `openssl` on PATH (on Windows, MSYS2's `mingw64\bin`).
**Privileges:** an ordinary user. On Windows the work directory is under `%TEMP%`, which only that user, SYSTEM and Administrators can open, so the seed and key checks pass.

## Security
- Every key is created per run from the OS CSPRNG and deleted at the end (CWE-798).
- Private files are created 0600 under umask 077 (CWE-732).
- No shell is used (CWE-78), and keys are never printed (CWE-532).
- The gateway and p2pshard listen on 127.0.0.1 only and use plain HTTP there. **INSECURE — DEV ONLY**; the stages always use mTLS.
- Child processes start hidden and at below-normal priority on Windows.

## Exit codes and output
Exit codes: 0 when all checks passed, 1 when any failed, 2 on a setup problem.

Output: one `PASS` or `FAIL` line per check, the answer text, and the summary `split session e2e: N passed, M failed`.

## Examples
```
# Linux CPU, Qwen2.5-0.5B (24 layers) split in half
python3 scripts/split_session_e2e.py --gateway gateway --p2pshard p2pshard --head build/p2p_stage_head \
  --worker build/p2p_stage_worker --model qwen2.5-0.5b-instruct-q4_0.gguf --layers 24 --split 12 --out out/
# Three stages and a spare, half-precision activations
python3 scripts/split_session_e2e.py --gateway gateway --p2pshard p2pshard --head build/p2p_stage_head \
  --worker build/p2p_stage_worker --model qwen2.5-0.5b-instruct-q8_0.gguf --layers 24 --n-ctx 512 \
  --split 8 --second-split 16 --activation-codec f16 --out out/
# Windows, two GPUs through Vulkan
python scripts\split_session_e2e.py --gateway gateway.exe --p2pshard p2pshard.exe --head p2p_stage_head.exe ^
  --worker p2p_stage_worker.exe --model qwen2.5-32b.gguf --layers 64 --split 46 --backend vulkan --head-gpu 0 --tail-gpu 1
```
