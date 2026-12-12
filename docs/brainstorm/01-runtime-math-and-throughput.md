# 01 · Runtime math: faster tokens, parallel prompts, smaller resident models

<!--
  Purpose: software-only ways to raise token rate and fit more models in the same memory, each tied to the code
  that would change and to a number from scripts/capacity_model.py. Part of the Brainstormed.md notebook.
  Trust boundaries touched: none in code (plan page). Ideas that touch the node, the gateway or a model engine name
  the boundary in their own row.
  Status: brainstorm 2026-12-03. Nothing on this page is built unless a row says "existing".
-->

**Status:** brainstorm, 2026-12-03. Every number comes from [calculations.md](calculations.md), which
`scripts/capacity_model.py` generates. These are upper bounds and expectations, not measurements. Code changes
must wait for the auto-benchmark in [02](02-auto-benchmark-and-recommendation.md) or `scripts/cpu_bench.py` to
confirm them (CLAUDE.md: measure before optimizing).

**Rule kept throughout:** no hardware changes. Each idea changes software, settings, file formats or scheduling.

## 1. What actually limits the token rate

A token is produced in two phases.

* **Prefill** reads the prompt. It is a matrix-matrix product (GEMM), so it is **compute-bound**.
* **Decode** writes the answer one token at a time. Each step is a matrix-vector product (GEMV): every active
  weight is read once to produce a single token. Decode is therefore **memory-bandwidth-bound**:

```
decode tok/s  <=  bandwidth / (active weight bytes + KV bytes read per step)
```

At 2k context and batch 1, the upper bounds in calculations.md section 2 are:

| Model (Q4_K_M) | DDR5 dual channel | RTX 3060 | RX 7900 XT | RTX 4090 |
|---|---:|---:|---:|---:|
| qwen2.5:7b | 19 | 76 | 169 | 213 |
| qwen3:30b-a3b (MoE, 3.3B active) | 41 | 163 | 363 | 458 |
| qwen2.5:32b | 4 | 18 | 40 | 50 |

Real engines reach roughly 50 to 80 % of these bounds. Three consequences follow:

1. **Bytes moved per token is the only lever for single-stream speed.** Smaller formats, MoE, KV quantization and
   fewer attention layers all help. Algorithms that reduce multiplications, such as Strassen, do not (section 5).
2. **Batching is nearly free.** One weight read serves every sequence in the batch, so more streams on one loaded
   copy add throughput without adding weight memory (section 2).
3. **MoE models are the best value for capacity.** qwen3:30b-a3b decodes like a 3B model while it holds 30B of
   knowledge. The node catalog has no MoE entry today: `DefaultCatalog` in
   `P2P-AI-Nodes/Go/internal/node/models.go` lists dense models only. The setup profile `unified-64` already picks
   `qwen3-coder:30b`.

## 2. RT-1 Parallel prompting on one loaded copy (no second load)

**Existing:**
* `deploy/volunteer/setup.sh` hardware profiles set `OLLAMA_NUM_PARALLEL=2` for every profile, from CPU to
  `unified-128`.
* Ollama shares the weights across slots, and each slot gets its own KV cache of `num_ctx` tokens.
* The gateway caps work per node with `JobLimit` and `GATEWAY_NODE_MAX_INFLIGHT` (`scheduler.go`).
* ADR-039 slot caps (big Nexus 10 / Ollama 5, medium 20 / 10, small 40 / 20) are accepted but not built.

**Calculation** (calculations.md section 3): qwen2.5:7b Q4_K_M on an RTX 3060 with 4k context per slot and a q8_0
KV cache.

| Slots | Aggregate tok/s (upper bound) | Per stream | Extra memory |
|---:|---:|---:|---:|
| 1 | 76 | 76 | 0.12 GB |
| 2 (today) | 148 | 74 | 0.25 GB |
| 8 | 513 | 64 | 1.00 GB |
| 16 | 871 | 54 | 2.00 GB |

**Idea (proposed): dynamic slot count.**
* Replace the fixed `2` with
  `slots = floor((usable_memory - weights - overhead) / (num_ctx × kv_bytes_per_token))`.
* Cap the result by the ADR-039 class caps and by a per-stream floor of 15 tok/s, so interactive users never fall
  below reading speed.
* The node reports `slots` in its capabilities. The gateway already reads `JobLimit` and uses it as the
  concurrency cap.

**Idea (proposed): prefix sharing for agent loops.**
* In an agent loop, step N+1 repeats step N's prompt plus one tool result. `scripts/cpu_bench.py` already
  measures this "prefix call", and Ollama reuses the KV cache when a request lands on the same slot.
* The gateway gains a **prefix affinity** term in the score: route a run's next step to the node and model that
  served the previous step. This extends today's `affinity` weight of 25, which rewards resident models.
* Expected effect: prefill drops from the whole conversation to the new turn only. The measured Phase E2 numbers
  (−47 to −52 % total prompt tokens through ToolCards) stack with it.

**First controlled experiment.**
* Run `cpu_bench.py --parallel 1,2,4,8` on the PC with `OLLAMA_NUM_PARALLEL=8`.
* Plot aggregate and per-stream tok/s against the table above. The measured/predicted ratio is the machine's
  `eta`, which 02 reuses.

## 3. RT-2 Exact KV accounting (audit finding)

**Existing:**
* The gateway estimates model memory as `round(params_B × 0.6 + 1, 1)` (`core.go` `ModelVRAMGB`).
* It estimates context memory as `0.025 × that × (ctx − 4096) / 1000` (`scheduler.go` `KVExtraGB`).
* The comment says the second rule is "a conservative rule of thumb, not a model-specific figure".

**Calculation** (calculations.md section 1), at 32k context:

| Model | Real KV (f16) | Gateway rule | Rule / real |
|---|---:|---:|---:|
| llama3.2:3b | 3.76 GB | 2.08 GB | **0.63x** (under: risk of out-of-memory) |
| llama3.1:8b | 4.29 GB | 4.16 GB | 1.11x |
| qwen2.5:7b | 1.88 GB | 4.01 GB | 2.44x |
| qwen3:30b-a3b | 3.22 GB | 13.83 GB | **4.91x** (over: refuses placements that fit) |
| llama3.1:70b | 10.74 GB | 31.11 GB | 3.31x |

The rule happens to fit Llama 3.1 8B, the model it was tuned on. Grouped-query attention varies the KV size per
parameter by about 8x across families, so one constant cannot fit them all.

**Idea (proposed).**
* The node reads four numbers from Ollama `/api/show` `model_info`: `block_count`, `attention.head_count_kv`,
  `attention.key_length` and `attention.value_length`. The NEXUS runtime has the same values in its manifest.
* The node reports `kv_bytes_per_token` per model, along with the KV cache type in use (f16 or q8_0, from
  `OLLAMA_KV_CACHE_TYPE`).
* The gateway uses `ctx × kv_bytes_per_token` when the node reported it, and falls back to today's rule otherwise.
* Trust boundary: the value is self-reported by the node. Bound it to the range 1 KiB to 4 MiB per token
  (CWE-20). A node that lies about it can only hurt its own placements, because `fitLocked` still checks its
  device sizes.

**Effect.**
* On a 24 GB card, qwen3:30b-a3b at 32k context fits with room to spare. Today's rule says it needs about 32 GB
  in total.
* Getting the KV size right is the cheapest throughput gain on this page: it is a one-function change with no new
  runtime.

## 4. RT-3 Smaller resident models, more of them at once

calculations.md section 4 shows llama3.1:8b in a 21.6 GB budget (a 24 GB card at 90 %, the node's own `0.9`
factor in `SelectModels`):

| Format | Bits/weight | Weights | Copies that fit | Slots on one copy |
|---|---:|---:|---:|---:|
| f16 | 16.0 | 16.06 GB | 1 | 9 |
| Q4_K_M | 4.85 | 4.87 GB | 3 | 29 |
| ternary, 2-bit packing (NEXUS today) | 2.01 | 2.02 GB | 8 | 34 |
| ternary, base-3 packing (proposed) | 1.61 | 1.61 GB | 9 | 35 |

Ideas, from most to least proven:

1. **KV q8_0 everywhere (existing in the GPU profiles).**
   * It halves context memory, and llama.cpp reports minimal quality loss.
   * The `cpu` profile leaves it unset. Measure it there before changing anything, because CPU flash-attention
     support differs by build.
2. **MoE first in the catalog (proposed).**
   * Add MoE entries to `DefaultCatalog`: `qwen3:30b-a3b`, and `gpt-oss:20b` once its licence check passes.
   * Make the selection score active parameters for speed and total parameters for quality, as in 02.
3. **One base, many adapters (proposed).**
   * Several fine-tunes of one base cost one base plus small LoRA deltas, instead of N full copies (the S-LoRA
     idea).
   * NEXUS already trains LoRA (`train-lora --lr auto`) and signs `.nxu` generations. The node would advertise
     `base@digest + adapters[]`, and the gateway would route by adapter.
4. **Base-3 ternary packing (research target, NEXUS side).**
   * `nexus-ternary-kernels` packs 4 trits per byte (2 bits). Five trits fit one byte (3^5 = 243 ≤ 256), giving
     1.6 bits per weight, 20 % fewer bytes per token. A 243-entry lookup table decodes one byte into five int8
     values.
   * llama.cpp's `TQ1_0` (1.69 bpw) shows the layout is practical.
   * Gate: it must stay bit-identical to the 2-bit path on the parity vectors.
5. **Ternary and Mamba models are a quality question, not a packing question (research target).**
   * Post-training ternarization of an ordinary model loses a lot of quality. The BitNet b1.58 2B4T report trains
     natively in ternary to avoid this, and says its native model beats INT4 post-training-quantized Qwen2.5-1.5B
     while using 0.4 GB of non-embedding memory.
   * "Mamba in the Llama" (NeurIPS 2024) distils a transformer into a hybrid that keeps a quarter of its attention
     layers. It reports chat quality close to the teacher, and its hybrid speculative decoder runs at
     1.6 to 1.9x speed.
   * So the network should hold **natively trained or distilled** ternary/hybrid models, each with its own
     measured quality, and never present a post-training-ternarized model as equal to the original. 04 turns this
     into the advert rule.
6. **Shared page cache for the same weights file (existing OS behaviour; proposed use).**
   * Ollama and `nexus-runtime` both memory-map GGUF. When both open the **same blob** (ADR-038 Part B uses
     Ollama's own blob file "no second copy"), the CPU RAM pages are shared by the OS.
   * GPU memory is not shared, so the gateway must count VRAM per engine but RAM once (04 section 4).

## 5. RT-4 Matrix math, honestly: Strassen, AlphaTensor, Gaussian, Pythagorean, Fibonacci

### 5.1 Strassen and AlphaTensor

calculations.md section 10:

| Case | Naive | With fast matrix multiplication | Useful for P2P-AI? |
|---|---|---|---|
| 4096² GEMM (prefill, big batches) | 6.9 × 10¹⁰ multiplies | Strassen down to 64, then naive: 3.1 × 10¹⁰ (−55 %) | Only in theory. Strassen needs extra additions and temporary memory and is less numerically stable in fp16. Quantized kernels de-quantize on the fly, so cutting multiplies does not cut the bytes read. |
| 4096 × 4096 matrix times a vector (decode) | 1.7 × 10⁷ | **No saving possible.** Reading the matrix is already O(n²). | No |
| 4×4 over GF(2) | 64 | 49 (Strassen twice); 47 (AlphaTensor) | No. Finite field only. |

**Decision for the brainstorm:** do not build Strassen or AlphaTensor kernels. Wikipedia's Strassen article says
that "for small matrices, highly optimized implementations of the conventional algorithm are generally faster".
LLM decode never sees the large GEMMs where Strassen wins.

Two parts of this line of work do transfer:

* **The method.**
  * AlphaTensor framed algorithm discovery as a single-player game: TensorGame, searched with AlphaZero.
  * AlphaDev learned latency and correctness *estimators* instead of measuring every candidate. It measured
    under 0.002 % of the programs it generated.
  * AlphaEvolve evolves code against an evaluator, and recovered 0.7 % of stranded data-centre resources through a
    scheduler heuristic.
  * P2P-AI has a scheduler with six hand-set weights (`wAffinity 25, wHeadroom 10, wQueue 30, wSpeed 25, wHealth 10,
    wLatency 20` in `scheduler.go`). That is exactly the kind of heuristic these systems tune. See EV-1 in
    [Brainstormed.md section 10](Brainstormed.md#10-evolve-and-learn-the-control-plane-ev-1-to-ev-4), and MP-5 in
    [03](03-mid-prompt-and-long-horizon-agents.md) for the same idea applied to agent harnesses.
* **Fewer multiplications already exist in ternary.** A ternary matvec has no multiplications at all: it adds or
  subtracts each activation, then applies one scale per row (nexus-ternary-kernels). That is the practical form
  of "fewer multiplies".

### 5.2 Gaussian

* **Gaussian-quantile codebooks (research target).** Trained weights are roughly normally distributed.
  NormalFloat-4 (QLoRA) puts its 16 levels at Gaussian quantiles, so each level is used about equally. This
  matters for NEXUS's own converters, and the measured perplexity decides.
* **Kalman filter instead of the EWMA for node speed (proposed, gateway).**
  * Today `n.sched.tps` is an EWMA, and an unmeasured node gets a neutral half-score.
  * A scalar Kalman filter keeps a mean *and* a variance per node. The scheduler can then use an
    upper-confidence-bound score (`mean + c·σ`) to try new nodes a little, and `mean − c·σ` for latency-critical
    requests.
  * The change is about 30 lines in `Release`, plus tests.
  * This is the textbook exploration/exploitation answer to "a new node gets no traffic until it has a record"
    (reputation slow start, rank 9a).
* **Bayesian optimisation (optional).** A Gaussian-process tuner for multi-knob settings in 02 is an option.
  Golden-section search (5.4) is simpler and enough for one knob at a time.

### 5.3 Pythagorean

* **Variances add, standard deviations add in quadrature.**
  * For a pipeline of independent stages, `σ_total = sqrt(σ₁² + σ₂² + …)`, while the means simply add.
  * Two stages with 20 ± 6 ms each give 40 ± 8.5 ms, not 40 ± 12.
  * The gateway can then predict a split pipeline's p95 as `μ + 1.645·σ_total`. That lets it choose between a
    split pipeline and a single bigger node by a latency target (proposed, `sharded_pipelines.go` planning).
* **Cosine similarity and RMSNorm are Pythagorean norms.**
  * ToolCards ranks tools by BM25 plus cosine. Normalising embeddings once at index time (unit length) turns every
    later cosine into a single dot product.
  * This is a NEXUS-side micro-optimisation. Measure it there.

### 5.4 Fibonacci and the golden ratio

* **Golden-section search for tuning (proposed, 02).**
  * Throughput as a function of one knob (`num_parallel`, `num_batch`, split layer) is usually unimodal: it rises,
    then falls once memory or compute runs out.
  * Golden-section search shrinks the interval by 1/φ ≈ 0.618 per probe. calculations.md section 11:
    `num_parallel` 1..16 needs 7 probes instead of 16, and the split layer 1..63 needs 10 instead of 63.
  * At about 25 s per probe that is 4 minutes instead of 26.
* **Fibonacci hashing for placement (proposed).**
  * Multiply a 64-bit key by 2⁶⁴/φ (`11400714819323198485`) and take the top bits. This spreads sequential keys
    (session ids, slice numbers) evenly over buckets.
  * Use it for slice-to-peer assignment in the NEXUS swarm (E10) and for request-to-replica stickiness.
  * Pair it with rendezvous hashing when nodes come and go, so only 1/n of the keys move.
* **Fibonacci back-off (proposed).** Retry waits of 1, 1, 2, 3, 5, 8 s grow by about 1.618 per step instead of 2.
  A full node gets a retry sooner than with doubling, and the wait stays bounded. It fits `failover_wait.go`'s
  bounded wait after `503 no_capacity`.

## 6. RT-5 Thermodynamics and physics, used for real

| Idea | The physics | Where | Label |
|---|---|---|---|
| **Little's law** `L = λW` | Requests in the system = arrival rate × time in system | Slots needed per model: 30 req/min × 12 s = 6 concurrent | proposed (05 sizing) |
| **Erlang C** | M/M/c queue: P(wait) for c servers | Cluster size N per class: 30 req/min of 12 s answers needs 11 slots for P(wait) ≤ 5 % (calculations.md section 9) | proposed |
| **Boltzmann / softmax temperature** | `p_i ∝ exp(−E_i/T)` | (a) Sampling temperature, which already exists. (b) **Soft routing**: pick a node with probability ∝ `exp(score/T)` instead of always the top one. This spreads load and keeps measurements fresh. T → 0 gives today's argmax. | proposed |
| **Simulated annealing** | Accept a worse state with `exp(−Δ/T)` while cooling | Placing MoE expert slices and layer stages over peers (E10) to minimise `max(stage time)` plus transfer cost | research target |
| **Entropy as a signal** | `H = −Σ p log p` of the next-token distribution | Escalate a tier when the small model's mean token entropy over the answer is high. This is the confidence trigger of speculative cascades (Google Research, ICLR 2025). Needs logprobs from the engine: the NEXUS runtime can expose them. | proposed (08) |
| **Diffusion (heat equation) load balancing** | Load flows down the gradient: `x_i += α Σ_j (x_j − x_i)` | Federation hubs shift queued work to neighbouring hubs in proportion to the queue difference (Cybenko 1989). Converges with only local information, so no global coordinator is needed. | research target (federation) |
| **Hysteresis (Schmitt trigger)** | Two thresholds stop oscillation | Cluster split and merge (05), engine switching (04), and the ladder going down (08) all use an up threshold above the down threshold | proposed |
| **Thermal throttling** | Sustained power makes clocks drop | The auto-benchmark measures a 60 s sustained run, not a 5 s burst, and the gateway's EWMA already tracks the slowdown. Report tok/s per watt where the OS exposes power (NVML, ROCm SMI). | proposed |

## 7. RT-6 The assembly line (Henry Ford, then Toyota)

| Line idea | P2P-AI equivalent | State |
|---|---|---|
| **Moving line**: work flows past fixed stations | Pipeline parallelism: layer stages on different GPUs (C++ runtime, NEXUS cube slices RCR-1) | existing (C++ M1 single host) |
| **Line balancing**: equal time per station | Choose the layer split by *measured* stage time, not memory alone. See the table below. | proposed |
| **Takt time**: pace = slowest station | Pipelined throughput = 1 / max(stage time) | arithmetic |
| **Small batches through the line** | Microbatches cut the GPipe bubble `(p−1)/(m+p−1)`: 2 stages lose 50 % at m = 1, 20 % at m = 4, 11 % at m = 8 | proposed (needs several streams per session, or several sessions; the stage worker has `--sessions 1-16` already) |
| **Interchangeable parts** | One descriptor per model (UMD in 02), so any engine on any node can take the job | proposed |
| **Kanban / pull** | Nodes *pull* work: they call out and get jobs in the heartbeat answer (architecture since ADR-001) | existing |
| **WIP limits** | ADR-039 slot caps; `JobLimit`; per-node rate | Done: existing (closed 2026-12-12; remaining work: PRC-C-17) |
| **Jidoka: stop the line on a defect** | Verifier fails, so stop streaming, retry or escalate (08). The S5 split session's "no silent switch after the first token" rule. | Done: existing (closed 2026-12-12: C++ ladder verifier and the Go gateway tier check `GATEWAY_TIER_PROMPT_CHECK` stop the line; remaining work: PRC-H-05) |
| **Andon cord** | Any node can raise "busy" without penalty: `Outcome.Busy` is not a fault (`scheduler.go` comment, load test 2026-11-12) | existing |

**Line balancing on the maintainer's PC** (calculations.md section 7; Qwen2.5-32B Q4_K_M split across the RX 7900 XT
at 800 GB/s and the RX 580 at 256 GB/s):

| Split | Stage A | Stage B | 1 stream (upper) | Many streams, pipelined (upper) |
|---|---:|---:|---:|---:|
| 46:18 (today) | 17.7 ms | 21.6 ms | 25.4 tok/s | 46.2 tok/s |
| 49:15 (balanced) | 18.9 ms | 18.0 ms | 27.1 tok/s | **53.0 tok/s (+15 %)** |
| 56:8 | 21.6 ms | 9.6 ms | 32.1 tok/s | 46.4 tok/s |

The best split depends on the workload. One user wants as many layers as possible on the fast card (56:8
maximises single-stream speed, if 17.2 GB plus KV fits in 20 GB). Many users want the balanced 49:15.

**Idea (proposed):** `p2psplit --objective latency|throughput`. The splitter computes both candidates from measured
per-layer times (02's golden-section probe over the split layer) and the memory each stage has free.

## 8. RT-7 Quantum mimicry on classical hardware (no quantum speed-up claimed)

Microsoft's concept pages define the ideas used below:

* **Superposition:** `|ψ⟩ = α|0⟩ + β|1⟩`.
* **Interference:** amplitudes add or cancel, amplifying good outcomes.
* **Amplitude amplification and oracles.**
* **Measurement collapse.**
* **Teleportation:** a state is moved using a shared resource plus classical bits.
* **Error correction:** Shor's 9-qubit, Steane's 7-qubit and surface codes, with current hardware error rates of
  1 % to 0.1 % per gate.

Classical hardware **cannot** reproduce quantum speed-ups. For example, Grover's √N search has no classical
equivalent. But each idea has a classical cousin that is cheap and useful:

| Quantum idea | Classical technique | P2P-AI use | Cost / bound |
|---|---|---|---|
| **Superposition**: many states at once | **Branching with a shared prefix.** Fork N sampling branches from one prefilled KV cache (copy-on-write), so N candidates cost one prefill plus N decodes | Best-of-N and self-consistency on one node; the "parallel" mode of 08 | Decode is batched (section 2), so N = 4 branches ≈ 3.7x one branch's tokens per second in aggregate |
| **Interference**: amplitudes add and cancel | (a) **Self-consistency voting**: answers that agree add up. (b) **Contrastive decoding**: score = log p_expert − λ·log p_amateur, a "destructive" term that cancels generic tokens | Councils (ADR-038 X4 C4); quorum rules | Needs logprobs for (b): NEXUS runtime |
| **Amplitude amplification / oracle** | **Verifier-guided resampling**: sample, check with an oracle (tests, compiler, schema), resample the failures | "Till solved" routing (08); ERA tree search (03) | Classically about 1/p samples for success rate p (quantum would be about 1/√p) |
| **Measurement / collapse** | **Commit point**: keep candidates private until one passes, then stream it | "Verify, then stream" mode for public-network answers | Adds latency; the user chooses |
| **Entanglement**: correlated outcomes | **Shared randomness (coupled sampling).** Draft and target use the same uniform draws, which keeps speculative decoding exact | Speculative decoding inside one node (section 9) | Free |
| **Teleportation**: move a state with little classical data | **Session migration.** Move a session's state to another node. For a Mamba / hybrid model the state is small and fixed: hybrid-8b-1:7 keeps 0.54 GB of KV at 32k against 4.29 GB for a full-attention 8B (calculations.md section 1) | Drain a node mid-session; move to a bigger tier mid-answer ("ladder up without re-prefill") | Within one engine and one model digest only; signed transfer |
| **Error correction (repetition, syndromes)** | **Redundant execution plus cheap syndromes.** Run on 3 nodes and take a 2-of-3 vote. Per-node bad rate 5 % drops to 0.725 %, at 3x the cost (calculations.md section 8). Syndrome: compare `result_sha256`, which the node already sends in `completed` (`executor.go`), for greedy runs on the same engine and digest | Spot-checking public nodes (reputation, rank 9a), instead of trusting a single answer | GPU float order differs across hardware, so compare digests only within one engine/GPU class. Otherwise compare per-token argmax agreement. |
| **Dirac notation / Born rule** | Route as a **probability vector** over tiers, updated like a Markov chain | The ladder (08) learns `P(solved | tier, task class)` | Plain Bayes |

## 9. RT-8 Speculative decoding: inside a node, not across the WAN

calculations.md section 12 uses the standard formula `E[tokens per target pass] = (1 − α^(k+1)) / (1 − α)`:

| α | k | Tokens per pass | Speed-up, draft 20x cheaper | Same, with a 40 ms WAN hop per verify |
|---:|---:|---:|---:|---:|
| 0.7 | 4 | 2.77 | 2.31x | **0.72x (slower)** |
| 0.8 | 5 | 3.69 | 2.95x | 0.94x |
| 0.9 | 6 | 5.22 | 4.01x | 1.32x |

**Rule:**
* Draft and target live on the **same node**. For example, a 1B draft co-resident with an 8B target costs about
  1.3 GB more for about 2 to 3x speed.
* NEXUS has speculative decoding built (`serving-runtime.md`; ADR-038 C7).
* The network decides only *which node gets the pair*. This follows CLAUDE.md's rule on WAN tensor parallelism:
  this table is the measurement plan, not a claim.

## 10. Experiment queue for this page

| # | Experiment | Success evidence | Guardrail |
|---|---|---|---|
| 1 | RT-2: node reports `kv_bytes_per_token`; gateway uses it | Placements that fit are no longer refused (qwen3:30b-a3b at 32k on 24 GB); no out-of-memory in a 1-hour load test | Bounds check; fall back to today's rule |
| 2 | RT-1: `cpu_bench.py --parallel` sweep 1..8 on the PC | Measured aggregate within 50-80 % of the table; per-stream ≥ 15 tok/s at the chosen slot count | Keep 2 when the curve is flat |
| 3 | RT-6: measure per-layer stage time; try 49:15 vs 46:18 | +10 % aggregate with 4 sessions; no change in greedy tokens (parity) | Memory headroom ≥ 1 GB on each card |
| 4 | RT-4: Kalman speed estimate behind a flag | Fewer cold-start misroutes in the replayed trace (`ollama_replay.py`) | Off by default |
| 5 | RT-7: 2-of-3 digest spot check for public nodes at 2 % sampling | Detects an injected faulty node within 100 requests | Only same-engine, same-digest groups |
