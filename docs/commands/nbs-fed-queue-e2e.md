# `nbs_fed_queue_e2e.sh`: one benchmark queue across a federation (NBS-27)

`scripts/real/nbs_fed_queue_e2e.sh` starts a real federation hub and two real member gateways over TLS and follows two
jobs through them, with the standard runner, a real model and `nexus-bench` (Rust) as the judge
([rules](../features/benchmark-queue.md#one-queue-across-a-federation-nbs-27)):

1. A model is listed at both members. A job posted at gateway A, which has no free provider, is offered after a minute.
   Gateway B queues it, one of its providers runs it and a second one checks it. A ends with the verified result.
2. The hub and gateway A are restarted. A job in two shards: A's own provider runs one and a provider of B the other.
3. `nexus-bench` accepts the records that A hands out, and the two shards are every second answer of job 1.

| Variable | Required | Meaning |
|---|---|---|
| `GATEWAY_BIN` | yes | built gateway (`cd P2P-AI-Gateways/Go && go build -trimpath -o OUT ./cmd/gateway`) |
| `P2PBENCH_BIN` | yes | built `p2pbench` (`cd P2P-AI-Nodes/Go && go build -trimpath -o OUT ./cmd/p2pbench`) |
| `NBS_ENGINE` | yes | nexus-engine checkout with built `target/debug/nexus-bench` and `target/debug/nexus-share` |
| `NBS_PACK` | yes | verified gsm8k pack folder |
| `NBS_MODEL_FILE`, `NBS_MODEL` | yes | the GGUF file and its tag |
| `NBS_ENDPOINT` | yes | `http://127.0.0.1:port` of a server that has this model loaded |
| `NBS_LIMIT` | no | questions per job, an even number, default 6 |

Privileges: an ordinary user; the script stops when run as root (CWE-250). Network: loopback only. TLS uses the test
certificate of the repository for `127.0.0.1`, and every client checks it. Keys and tokens are random, live in an
owner-only temporary folder that is removed on exit, and are never printed (CWE-532). The model server behind
`NBS_ENDPOINT` is yours and is never stopped.

No flags. Exit code 0: pass; otherwise the last lines name what failed and show the ends of the logs. About 4 minutes on
a CPU with the 0.5B model, two of them the wait before the offers.

```bash
GATEWAY_BIN=/tmp/gateway P2PBENCH_BIN=/tmp/p2pbench NBS_ENGINE=/path/to/nexus-engine NBS_PACK=/data/packs/gsm8k \
NBS_MODEL_FILE=/models/qwen2.5-0.5b-instruct-q4_k_m.gguf NBS_MODEL=qwen2.5-0.5b-instruct-q4_k_m \
NBS_ENDPOINT=http://127.0.0.1:11520 bash scripts/real/nbs_fed_queue_e2e.sh
```

What it does not show: computers on different networks (everything runs on one machine), Windows and macOS.

Test evidence: [225415Z](../../HistoryTest/runs/2026-12-26_225415Z_bench_fdd7d95/RUN.md) passed; [225416Z](../../HistoryTest/runs/2026-12-26_225416Z_bench_fdd7d95/RUN.md) failed once without a found cause.
