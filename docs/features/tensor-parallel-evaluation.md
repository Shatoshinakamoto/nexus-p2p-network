# Tensor parallelism over a network: evaluation and decision

Evaluated 2026-12-26 after chains of stages were correct and measured ([pipeline-chains.md](pipeline-chains.md)).
**Decision: not built for serving. The split by layers stays.**

## 1. The question

A split by layers sends one hidden vector per hop and token. Tensor parallelism splits every matrix instead. All machines
then work on the same token at the same time, but they must add up their partial results twice in every layer
(all-reduce). Can that pay between separate machines?

## 2. What was built to answer it

`collectives.hpp`: ring all-reduce, all-gather and reduce-scatter over the runtime's transports, with length and sequence
checks and a deadline. It is for measuring only and nothing in the serving path uses it. `test_pipeline` checks the
results; [`p2p_stage_bench --mode collectives`](../commands/p2p-stage-bench.md) measures them.

## 3. Results

Two machines, links other than loopback emulated ([run](../../HistoryTest/runs/2026-12-26_140422Z_stage-bench_c57ba5e/RUN.md)).

One all-reduce of a hidden vector:

| Vector | loopback | LAN 1 Gbit | WiFi | WAN 50 Mbit |
|---|---|---|---|---|
| 896 (0.5B class) | 0.11 ms | 0.68 ms | 4.6 ms | 41 ms |
| 4,096 (7B class) | 0.11 ms | 0.86 ms | 5.2 ms | 43 ms |
| 8,192 (70B class) | 0.10 ms | 1.0 ms | 5.8 ms | 46 ms |

Network time per token, calculated from these figures (two all-reduces per layer) against one hop of a layer split:

| Model class | Link | Tensor parallel | Split by layers |
|---|---|---|---|
| 7B, 32 layers | LAN | 55 ms | 0.4 ms |
| 7B | WiFi | 333 ms | 4.7 ms |
| 7B | WAN | 2,777 ms | 43 ms |
| 70B, 80 layers | LAN | 162 ms | 0.6 ms |
| 70B | WAN | 7,350 ms | 45 ms |

## 4. Decision

* At best, two machines halve the computing time of a token. On a 1 Gbit network a 7B model would have to need more than
  about 110 ms of computing per token before that gain covers the 55 ms of network time. A machine that slow is better
  helped by a smaller quantization. On WiFi and over the internet it never pays.
* Latency causes the cost, not bandwidth, so compression does not help.
* Several GPUs **inside one machine** are different, because their links take microseconds. That is the business of the
  engine on that machine (llama.cpp, vLLM), not of this network.

Look at it again if a transport with round trips of about 10 µs between machines (RDMA) is ever built.

## 5. Security

The collectives sign nothing and are not reachable from any program that serves requests. The benchmark uses loopback
only (CWE-319).
