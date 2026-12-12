# Two-node layer-sharded GGUF inference (MVP, NOT production, NOT public)

## Overview
One Qwen2 transformer is split across two nodes: node A (head) runs the token embedding and layers `[0,k)`;
node B (tail) runs layers `[k,N)`, the output norm, LM head and greedy argmax. Only f32 hidden states flow A→B and a
token id flows B→A. Each node loads only the tensors of its own layers (verified in the test: A 177 MB, B 245 MB of a
428 MB file).

## Why not llama.cpp RPC
Pinned llama.cpp (8642541b…) has no public layer-range API, and `tools/rpc/README.md` calls the RPC backend a
proof-of-concept that is "fragile and insecure; never run on an open network" (no auth, no encryption, raw tensor
payloads). It is **not used**. Instead `ggml_stage.cpp` implements the Qwen2 forward pass directly on the pinned ggml
(f32 KV cache; CPU, and one GPU per stage since 2026-11-17) and `stage_protocol.cpp` carries it over the existing framed `Channel`.

## How it works
```mermaid
sequenceDiagram
  participant G as Gateway (signs plan)
  participant A as Node A (stage 0)
  participant B as Node B (stage 1)
  G->>A: ExecutionPlan (Ed25519)
  A->>B: Open{plan} signed by A (seq 0)
  B->>B: verify A sig, ledger, gateway sig, TTL, digest, layer range
  B-->>A: Ack (signed)
  loop each token
    A->>B: Activation{n_past,hidden} signed (seq n)
    B-->>A: TokenEvent{pos,token} signed
  end
```

## How it is secure
- Every message: Ed25519 over domain `P2PGPU-STAGE-V1`|direction|type|session|seq|plan hash|body (CWE-345/347).
- Plan authorization via `authorize_plan` (trusted gateway, TTL, digest allow-list, own stage); layer range must match
  loaded stage.
- Replay: strict `SequenceGuard`, `n_past` continuity, in-memory replay cache and persistent `PlanLedger`
  (restart-safe, fail-closed). Forged Open does not burn a plan (signature checked before ledger add).
- Bounds before allocation: tokens/frame, context, embd, finite floats, channel payload cap.
- Plaintext transport refused unless `allow_plaintext_dev_only` (INSECURE — DEV ONLY).
- Over `MtlsTransport`/`MtlsListener` (the production transport) the certificate identity of the peer must equal the
  plan's peer id for the other stage: the tail checks the head's certificate peer id (its SPIFFE ID, mtls-transport.md) against `stages[0].peer_id`, and the
  head checks the tail's against `stages[1].peer_id` before sending the plan. A valid certificate for another node is
  refused even if that node holds the right message key (CWE-287/CWE-290, NIST IA-3). Tested by `mtls_loopback`
  cases 12-14.
- Every frame send has a deadline (`send_timeout_ms`, default 10 s) as well as every receive, so a peer that stops
  reading cannot stall the other stage (CWE-400).
- Refusals are Error frames ([protocol-v0.2.md](../../protocol/protocol-v0.2.md) section 7). Once the head's signed
  Open has verified, the tail signs its refusal (the `ErrorCode` only, no text) for the session, the sequence it
  answers and the plan, so the head reports the real reason (`PlanReplay`, `PlanExpired`, `NotAssigned`, ...).
  Before that the tail sends an unsigned byte and signs nothing, so an unauthenticated peer cannot collect signed
  statements (no signing oracle). The head believes only a signature from the plan's tail for its own session,
  sequence and plan; a forged, replayed or unsigned Error still ends the session, as `InvalidTransition`
  (CWE-345, CWE-209). Tested by `sharded_inference` (forged Error cases, signed refusals for replay, expiry, model,
  layer split and context cap).
- Standards referenced: CWE-20/294/319/345/347/770, NIST SP 800-53 SC-8/SC-13/IA-3/SI-10. Not a compliance claim.

## Limitations (honest)
- **No confidentiality on the plaintext dev transport**: activations leak prompt content. Use `MtlsTransport` (verified
  end to end by `mtls_loopback` case 12, POSIX only). The tail runs as `p2p_stage_worker` (root
  `docs/commands/p2p-stage-worker.md`), which only speaks mTLS. The head runs as `p2p_stage_head` (root
  `docs/commands/p2p-stage-head.md`) with a gateway-signed plan; it is not called by the gateway's routing yet.
- Exactly 2 stages, qwen2, qwen3 and qwen3moe only, greedy only. Up to 16 sessions per worker (session slots, 2026-11-23), taking turns on one device. GPU stages (one device each) since 2026-11-17, see GPU stages; run on two real AMD GPUs in one PC on 2026-11-23, not yet on two machines.
- Both nodes need the model file. No mid-session migration. Not integrated with the gateway/web. Not production-ready.
- Tail compute is trusted for result correctness (a malicious tail can return wrong tokens; no verification).
- Numerics: f32 KV cache vs llama.cpp's f16 cache; output matched baseline for the tested prompt only. On a model with nearly tied logits (the random Q8_0 MoE fixture) the two can pick a different token after a few steps.

## Qwen3 (dense)
Since 2026-11-17 the stage executor also runs `general.architecture = "qwen3"`. The differences from qwen2 are all in
attention. Q, K and V have no biases. Each query and key head gets an RMS norm (`blk.N.attn_q_norm.weight`,
`attn_k_norm.weight`, `head_dim` values) before RoPE. The head size comes from `qwen3.attention.key_length` and may
differ from `n_embd / n_head` (Qwen3-0.6B: 1024 / 16 = 64, but heads are 128). The architecture is an allow-list:
anything other than qwen2, qwen3 and qwen3moe is refused before a tensor is read. Test evidence: Qwen3-0.6B Q8_0 split 14:14 gives the same 12 tokens as single-node
llama.cpp, on the CPU ([run](../../../../HistoryTest/runs/2026-11-17_125720Z_sharded_9ff9c55/RUN.md)) and with both
stages on Vulkan/llvmpipe ([run](../../../../HistoryTest/runs/2026-11-17_125859Z_sharded_9ff9c55/RUN.md)).

## Qwen3 MoE (`qwen3moe`)
Since 2026-11-17 the stage executor also runs Qwen3 mixture-of-experts files (`general.architecture = "qwen3moe"`,
for example Qwen3-30B-A3B and qwen3-coder:30b). Attention is the qwen3 block above. The FFN of each layer is a set of
`expert_count` experts of which `expert_used_count` run for each token:

```mermaid
flowchart LR
  X[normed FFN input] --> R[router ffn_gate_inp, softmax]
  R --> T[top-k experts per token]
  T --> N[weights renormalised over the k chosen]
  X --> E[k experts: SwiGLU via mul_mat_id on ffn_gate_exps, ffn_up_exps, ffn_down_exps]
  T --> E
  E --> S[weighted sum over k]
  N --> S
  S --> O[+ residual]
```

The graph is the same, op for op, as llama.cpp's `build_moe_ffn` for qwen3moe (softmax gating, `norm_w = true`, no
expert biases, optional `expert_weights_scale`), so a split run can be compared with single-node llama.cpp. Each
expert tensor is a 3D stack `[n_embd, expert_feed_forward_length, expert_count]` (down: `[ff, n_embd, count]`) and
is read with `ggml_mul_mat_id`. On a GPU, each expert stack is probed with a `mul_mat_id` op before it is placed on
the device, and stays in host memory if the device cannot run it.

How it is secure:
- `expert_count` (1 to 512), `expert_used_count` (1 to min(count, 32)) and `expert_feed_forward_length`
  (1 to 262144) are bounded before any tensor shape is derived from them; `expert_weights_scale` must be finite and
  not negative (CWE-20, CWE-190, CWE-770). Every expert tensor must have exactly the 3D shape the metadata implies.
- The expert indices come from the router's top-k inside the graph, never from a peer, so `mul_mat_id` cannot be
  steered outside the expert stacks (CWE-125, CWE-129).
- The graph's node limit grows with the active-expert count as well as the layer count (CWE-617).
- `test_sharded` writes ten small GGUF headers (missing keys, too many experts, more active than total, a too-large
  expert FFN, a negative or infinite scale, another MoE architecture) and checks each is refused, plus one valid
  header that must be accepted.

Test fixture: `tools/make_tiny_qwen3moe.py` writes a tiny random qwen3moe GGUF (4 layers, 8 experts top-2, 128-wide,
fixed seed, tokenizer copied from a real Qwen3 GGUF) in f32 or Q8_0. The real qwen3-coder:30b model was run on 2026-11-23 on
two GPUs and matches single-node llama.cpp (see Results on real GPUs).

```bash
python3 -I tools/make_tiny_qwen3moe.py --tokenizer-from Qwen3-0.6B-Q8_0.gguf \
  --gguf-py /path/to/llama.cpp/gguf-py --type f32 --out tiny-qwen3moe-f32.gguf
P2PGPU_TEST_MODEL=tiny-qwen3moe-f32.gguf P2PGPU_TEST_MODEL_SHA256=<sha256> build/test_sharded
```

Test evidence:
- f32 fixture: the split gives the same 12 tokens as single-node llama.cpp, on the CPU ([run](../../../../HistoryTest/runs/2026-11-17_131828Z_sharded_8bd0142/RUN.md)) and with both
  stages on Vulkan/llvmpipe ([run](../../../../HistoryTest/runs/2026-11-17_132529Z_sharded_8bd0142/RUN.md)).
- Q8_0 fixtures (experts only, or all matrices): the CPU split starts the same as llama.cpp and then picks a different token a few steps in. The
  cause is llama.cpp's f16 KV cache and flash attention against this executor's f32 KV cache, on a random model whose
  top two logits are nearly tied: with the baseline switched to an f32 KV cache and no flash attention (a temporary
  test patch, kept in the run), both Q8_0 fixtures match all 12 tokens ([run](../../../../HistoryTest/runs/2026-11-17_132313Z_sharded_8bd0142/RUN.md)). On Vulkan the Q8_0 fixtures
  also differ (experts only: at the 12th token; all matrices: a few tokens in) ([run](../../../../HistoryTest/runs/2026-11-17_132529Z_sharded_8bd0142/RUN.md)); Vulkan's quantized matrix kernels round the activations differently.
  A real model, whose logits are not near-tied, is the better check (the dense Qwen3-0.6B Q8_0 matches on both).

## GPU stages
Since 2026-11-17 each stage can run on one GPU instead of the CPU (`GgmlStageConfig::backend` and
`gpu_device_index`; `--backend` and `--gpu-device` on both binaries). Vulkan is the first target because one build
drives AMD (including cards ROCm dropped, such as the RX 580), NVIDIA and Intel on Windows and Linux.

```mermaid
flowchart LR
  F[GGUF file, digest-checked] -->|only this stage's tensors| W[weights in GPU memory]
  K[KV cache in GPU memory] --> S
  W --> S[ggml scheduler]
  S -->|ops the GPU backend supports| G[GPU backend, e.g. Vulkan0]
  S -->|any op it lacks| C[CPU backend]
  S --> O[hidden states or token id to the stage protocol]
```

How it works:
1. `resolve_inference_device` (gguf_inference.hpp) turns (kind, index) into the ggml device name, with the same
   rules as the whole-model engine: the kind must be compiled in and present, and the index counts only devices
   of that kind.
2. Before anything is allocated, the stage estimates what it needs (its weights, its f32 KV cache, 5% + 256 MiB for
   compute buffers) and compares that with the device's free memory. Too little is a clear `ResourceExhausted`.
3. Weights and KV cache are allocated in the device's own buffers; tensors are copied in from the file one by one.
4. Each step builds the graph as before and runs it through one `ggml_backend_sched` (device first, CPU last),
   which also copies to and from the CPU for any op the device backend lacks. Only the final hidden states (head)
   or token id (tail) are read back to host memory for the stage protocol.

How it is secure:
- The requested backend is never substituted: not built, no device, or an index past the last device fails the
  load with `DeviceInvalid` (CWE-636 fail closed). `--backend auto` and lists are refused, so a node cannot claim
  GPU capacity it is not using.
- Memory is checked before allocation (CWE-400, CWE-770), and the graph size grows with the stage's layer count, so
  a long stage cannot overflow ggml's fixed graph (CWE-617).
- The device name reported in logs comes from the driver and is cut to printable ASCII (CWE-117).
- Nothing else changes: plans, signatures, replay checks and mTLS are the same for CPU and GPU stages.

Results on real GPUs (2026-11-23, one PC, Vulkan, head on an RX 7900 XT with 20 GB, tail on an RX 580 with 8 GB; every
weight on the GPUs, none in host memory):

| Model | Split | Check | Speed (12 tokens, incl. prefill) | Run |
|---|---|---|---|---|
| Qwen2.5-0.5B Q4_0 | 12:12 | equals single-node llama.cpp | 1.99 tokens/s | [run](../../../../HistoryTest/runs/2026-11-23_034600Z_sharded_901474c/RUN.md) |
| Qwen2.5-32B Q4_K_M (19.9 GB, fits neither card) | 42:22 | refused before allocating: tail needs 7478 MiB, 7402 free | - | [run](../../../../HistoryTest/runs/2026-11-23_034800Z_sharded_901474c/RUN.md) |
| Qwen2.5-32B Q4_K_M | 46:18 | runs, coherent text (no CPU baseline) | 4.92 tokens/s | [run](../../../../HistoryTest/runs/2026-11-23_035000Z_sharded_901474c/RUN.md) |
| qwen3-coder:30b (MoE, Ollama's blob in place) | 36:12 | equals single-node llama.cpp | 3.80 tokens/s | [run](../../../../HistoryTest/runs/2026-11-23_035300Z_sharded_901474c/RUN.md) |

Build on Windows: [run](../../../../HistoryTest/runs/2026-11-23_033300Z_sharded_901474c/RUN.md). Choose the split so the smaller card gets fewer layers: the free-memory
check refuses a stage that does not fit, with the numbers, before anything is allocated.

Limitations: one device per stage; f32 KV cache; one PC so far (two machines not yet run). The cloud check uses Mesa's software Vulkan driver (llvmpipe), which runs
the real Vulkan code path on the CPU: it proves the code, not GPU speed.

Test evidence: CPU build [run](../../../../HistoryTest/runs/2026-11-17_091006Z_sharded_8639108/RUN.md), Vulkan build with both stages on Mesa llvmpipe [run](../../../../HistoryTest/runs/2026-11-17_091053Z_sharded_8639108/RUN.md) (both 2026-11-17, cloud, single host).

## Long-running tail worker (`p2p_stage_worker`)
`run_stage_worker()` (`stage_worker.hpp`) accepts mTLS connections and serves each with ONE `StageServer`
that lives for the whole process, so the in-memory replay cache spans every session. Worker mode
(`expected_session_id = 0`) takes the session id from the gateway-signed plan: the channel starts unbound and is bound
to the plan's session (`Channel::bind_session`, one-shot) only after the gateway signature, TTL, allow-list, replay
checks, this node's layer range and the head's Open signature have all been verified. A plan with session 0 is refused.
The ledger drops expired entries as it adds new ones, so a worker that runs for days never fills it up. Failed
handshakes and rejected sessions are logged (sanitized, UTC timestamps) and never stop the loop. Tested by
`mtls_loopback` cases 15-20 and `sharded_inference` (worker mode, ledger bounds).

### Session slots: several sessions per worker (rank 10, 2026-11-23)
The KV cache per stage already existed (`GgmlStageExecutor` keeps each stage's keys and values and its position, so a
decode step sends one token's activations, not the whole context). What was missing is serving more than one session
at a time without loading the weights twice.

* **Executor.** `GgmlStageConfig::sessions` (1 to 16, `kMaxStageSessions`) gives the stage that many *slots*. Each slot
  has its own KV-cache context and device buffer (per local layer two f32 tensors `[kv_dim, n_ctx]`) and its own
  position; the weights and the one ggml scheduler are shared. `session(i)` returns a `StageCompute` view of slot `i`
  (`GgmlStageSession`); the executor itself is slot 0. Every graph run and every reset takes one mutex, because the
  scheduler and its compute buffers are not thread-safe, so slots take turns on the device. The device memory check at
  load counts the KV caches of all slots.
* **Server.** `StageServer::serve_session(ch, compute, &steps)` serves one session on a given slot and may run on several
  threads. The shared replay cache and plan ledger are behind one mutex, and the replay check, `authorize_plan` and the
  ledger record of a plan are one step under it, so two heads that open the same plan at the same moment get one
  session between them.
* **Worker.** `run_stage_worker(listener, cfg, slots, ...)` takes 1 to 16 distinct tail slots of the same stage. It waits
  for a free slot before it accepts a connection, then serves the session on its own thread. While every slot is busy
  nothing is accepted. One slot keeps the old behaviour exactly (served inline, one at a time). The binary's flag is
  `--sessions` (default 1). Log lines name the slot.

```mermaid
flowchart LR
  A[head 1] -- mTLS --> W
  B[head 2] -- mTLS --> W
  subgraph W[p2p_stage_worker --sessions 2]
    S[StageServer: replay cache + ledger, one lock]
    S --> V0[slot 0: KV cache 0]
    S --> V1[slot 1: KV cache 1]
    V0 --> E[weights once + scheduler, one lock]
    V1 --> E
  end
```

Security: slots are distinct and zeroed before and after each session, so a session never reads another's cached keys
and values (CWE-226, CWE-200); a slot listed twice is refused (CWE-362). The slot count is bounded and the memory check
includes every slot (CWE-770). The worker never holds more connections than slots (CWE-400). Shared replay state and
the audit log are behind locks (CWE-362, CWE-294).

Limits: slots share one device and run one graph at a time, so they raise throughput when sessions wait on the network
or on the head's layers, not raw compute. Batching several sessions into one graph is not built. Tests: `mtls_loopback`
case 32 (two heads served at the same time, checked with a rendezvous; the same plan opened twice at once; slot guards;
`--sessions`), and the real-model part of `sharded_inference` (two sessions interleaved step by step on slots 0 and 1
give exactly the tokens of lone runs; a slot's position is its own).
Evidence: PC run [2026-11-23_110642Z_sharded_c685296](../../../../HistoryTest/runs/2026-11-23_110642Z_sharded_c685296/RUN.md) (Windows, RX 7900 XT, qwen2.5:3b: test_sharded 156/0, test_mtls 378/0); cloud ThreadSanitizer sanity [2026-11-23_110230Z_sharded_c685296](../../../../HistoryTest/runs/2026-11-23_110230Z_sharded_c685296/RUN.md).

## Head driver (`p2p_stage_head`)
`stage_head.hpp` holds the head side: strict decoding of the gateway's `plan_b64` (`decode_plan_b64`), the head's own
authorization of the plan before it loads anything (`authorize_head_plan`: `authorize_plan` with this node's policy,
plus exactly two stages, this node is stage 0, the tail's key is pinned), bounded prompt input, a terminal filter for
model output, and one `StageHead` session over `MtlsTransport` (`run_stage_head_session`, the tail's SPIFFE peer id must be the
plan's stage-1 peer). The binary loads only the plan's stage-0 layers (digest-checked) and the tokenizer. Tested by
`mtls_loopback` cases 21-25, including a session against `run_stage_worker` with a plan that travelled as `plan_b64`,
and ctest `stage_head_usage` and `stage_head_no_argv_prompt`. The two-container test with the real model and a plan signed by the Go gateway is root `scripts/p2p.py docker-sharded` (root `docs/commands/p2p-docker-sharded.md`).

## Cancel, streaming and version negotiation (2026-12-12)
- **Cancel (PRC-E-16, PRC-F-11).** `StageHeadConfig::cancel_requested` is polled before every step. When it fires, the head sends the sealed Cancel, `generate()` returns the tokens so far with `cancelled = true`, and the tail ends the session `Ok`, resets its KV state and frees the slot. `p2p_stage_head` sets it from SIGINT/SIGTERM (handlers installed only while a session runs, so an idle head still dies on SIGTERM) and, in serve mode, from `P2PHEAD1 CANCEL` or EOF on stdin. Bounded cleanup: if the head vanishes or stalls, the tail's receive deadline ends the session; if the tail vanishes, the head's receive deadline does. Tests: `test_sharded` (mid-generation cancel with slot release and reuse, cancel before the first step, forged Cancel is `BadSignature`, head dropped, head stalled, tail dropped) and `test_mtls` 25b (the same over mTLS through `run_stage_worker`).
- **Streaming (PRC-F-10).** `on_token` per generated token; serve mode `RUNS` answers with bounded `TOKEN` frames (256 bytes each, 1 MiB per request); one-request mode `--stream on`. Model text is control-filtered per piece (CWE-150).
- **Version negotiation (PRC-F-09).** Opt-in signed range in the Open, signed selected version in the Ack, no downgrade, a refused version does not burn the plan. Details: `protocol/protocol-v0.2.md` section 8.
- **Not covered by a run of the binary:** the stdin watcher and the signal path of `p2p_stage_head` need a real model (llama.cpp); the library paths they call are tested. The Windows watcher branch has not been compiled.
- **Open (PRC-F-37 split):** the tail's output is still trusted; redundant sampling needs a second tail (three nodes) and a drift check needs a prompt/response judge, so neither is built here.
- Evidence: `HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000`.

## Use / tests
`ctest -R sharded_inference` (protocol tests over loopback plaintext with mock stages), `ctest -R mtls_loopback` (the same
protocol over mTLS, plus identity-binding attacks). The real-model test needs
`-DP2PGPU_WITH_LLAMA=ON` and `P2PGPU_TEST_MODEL`, optionally `P2PGPU_TEST_MODEL_SHA256`).

## Dependencies / licenses
llama.cpp/ggml MIT, libsodium ISC, Qwen2.5-0.5B-Instruct Apache-2.0. Live CVE lookup not performed this iteration.

## Troubleshooting
Tail `recv() timed out`: raise `recv_timeout_ms` (CPU prefill can take seconds).
