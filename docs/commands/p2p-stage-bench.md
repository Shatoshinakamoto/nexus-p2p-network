# `p2p_stage_bench`

## Purpose
Measures what the options of split inference cost and save. It produced
[split-pipeline-benchmarks.md](../features/split-pipeline-benchmarks.md) and
[tensor-parallel-evaluation.md](../features/tensor-parallel-evaluation.md). It prints one JSON object per line. Source:
`P2P-AI-Distributed/CPP/runtime/src/stage_bench_main.cpp`. Built with the runtime; `--mode pipeline` needs
`-DP2PGPU_WITH_LLAMA=ON`.

## Synopsis
```
p2p_stage_bench --mode pipeline --model MODEL.gguf --model-sha256 HEX [--tokens N] [--prompt-tokens N] [--threads N]
p2p_stage_bench --mode collectives [--ranks N] [--rounds N]
```

| Flag | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `--mode` | name | none, required | `pipeline`, `collectives` | `pipeline`: a real model as head and tail, for every codec, chunk size and link, and the value of the cache. `collectives`: ring all-reduce and the tensor-parallel estimate |
| `--model` | path | none | GGUF file | Required for `pipeline` |
| `--model-sha256` | hex | none | 64 hex characters | Required for `pipeline`; another file is refused (CWE-494) |
| `--tokens` | integer | 16 | 2-512 | New tokens per run |
| `--prompt-tokens` | integer | 128 | 16-4096 | Prompt length |
| `--threads` | integer | 0 | 0-1024 | Compute threads, 0 = all |
| `--ranks` | integer | 2 | 2-8 | Number of members of the ring |
| `--rounds` | integer | 20 | 1-1000 | Repeats per size (at most 5 on slow links) |

Reads no environment variables. Privileges: an ordinary user.

## Output and exit codes
`run` rows hold the link, codec, chunk size, prefill and decode times, bytes sent, and how many tokens equal those of the
first run. `kv_cache`, `all_reduce` and `tensor_parallel_estimate` rows hold what their names say. Messages of the model
loader go to stderr. Exit code 0: done; 1: a run failed; 2: wrong flags.

## Security
**INSECURE, DEV ONLY:** both ends run in one process on 127.0.0.1 without TLS and with throw-away keys (CWE-319). Links
other than `loopback` are emulated by waiting; they are a model of a link, not a measurement of one.

## Examples
```bash
p2p_stage_bench --mode collectives
p2p_stage_bench --mode pipeline --model qwen2.5-0.5b-instruct-q8_0.gguf \
  --model-sha256 "$(sha256sum qwen2.5-0.5b-instruct-q8_0.gguf | cut -d' ' -f1)" --threads 4 2>/dev/null > bench.jsonl
p2p_stage_bench --mode collectives --ranks 4 --rounds 100
```
