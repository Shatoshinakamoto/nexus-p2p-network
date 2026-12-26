# `p2p_stage_plan`

## Purpose
Chooses which machines run a split model, in which order and with how many layers, from **measured** links. It prints the
`stages` list for the gateway's [pipelines file](../configuration/gateway-sharded-pipelines.md), or refuses with the reason
when no placement is fast enough. Source: `P2P-AI-Distributed/CPP/runtime/src/stage_plan_main.cpp`; the cost model is in
[pipeline-chains.md](../features/pipeline-chains.md), section 2. Added 2026-12-26.

## Synopsis
```
p2p_stage_plan --layers N --layer-mib N --n-embd N
               --device ID=FREE_MIB:US_PER_LAYER ...
               --link A,B=KBPS:RTT_US:JITTER_US[:LOSS_PPM] ...
               [--overhead-mib N] [--activation f32|f16] [--max-token-ms N]
```

| Flag | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `--layers` | integer | none, required | 1-4096 | Transformer layers of the model |
| `--layer-mib` | integer | none, required | 1-1048576 | Memory of one layer with its KV cache, MiB. File size divided by the layers, plus the cache, is a good estimate |
| `--n-embd` | integer | none, required | 1-1048576 | Width of the model's hidden vector (`embedding_length` in the GGUF file) |
| `--device` | text, 1-7 times | none, required | id of `[A-Za-z0-9._-]{1,128}`; 1-1073741824 MiB; 1-1000000000 µs | A machine: its peer id, free memory and the time of one layer for one token. The **first** one is the head |
| `--link` | text, up to 21 times | none | two ids given with `--device`; 1-10000000000 kbit/s; 0-60000000 µs twice; 0-1000000 or `unknown` | A measured link, once per pair, in either order. A pair without a link is never used as a hop |
| `--overhead-mib` | integer | 0 | 0-1048576 | Memory every machine needs besides the layers |
| `--activation` | name | `f32` | `f32`, `f16` | `f16` when the head runs with `--activation-codec f16` |
| `--max-token-ms` | integer | 1000 | 1-3600000 | Slowest generated token you accept. A slower placement is refused |

5 % of each machine's memory stays free. Links that lose more than 5 % of their packets are not used.
Reads no environment variables and no files. Privileges: an ordinary user.

## Where the figures come from
`p2p_stage_head ... --probe on` prints `link bandwidth_kbps=... rtt_us=... jitter_us=... loss_ppm=...`
([p2p-stage-head.md](p2p-stage-head.md)). It measures the hop to the next stage, so run it once per pair. The time per
layer is the time of a token on one machine divided by its layers; [`p2p_stage_bench`](p2p-stage-bench.md) reports it.

## Output and exit codes
JSON on standard output: `stages` (copy it into the pipelines file), `token_ms` (estimated time of one token) and
`network_ms` (the part spent on the links). Exit code 0: a plan; when it has one stage only, the head alone is fastest and
no pipeline is needed (a pipelines file needs at least two). 1: refused, with the reason on standard error. 2: wrong flags.

## Security
The program opens no connection and holds no key. Its result is advice: the gateway checks the pipelines file, and every
stage checks the signed plan. Flags are checked against allow-lists (CWE-20), refused values are not printed (CWE-117), and
an id cannot break the printed JSON (CWE-116). At most 7 machines are searched (CWE-400).

## Examples
```bash
# Two machines on a 1 Gbit/s network
p2p_stage_plan --layers 24 --layer-mib 100 --n-embd 4096 \
  --device pc-head=1500:200 --device pc-b=1500:200 --link pc-head,pc-b=940000:300:50:0

# Three machines, half-size activations, nothing slower than 150 ms per token
p2p_stage_plan --layers 64 --layer-mib 420 --n-embd 5120 --activation f16 --max-token-ms 150 \
  --device pc-head=20000:900 --device pc-b=8000:1500 --device pc-c=12000:1100 \
  --link pc-head,pc-b=940000:300:50:0 --link pc-head,pc-c=200000:4000:500:unknown --link pc-b,pc-c=940000:300:60:0
```
