# Project A -- TODO   ([ ] not started, [~] partial, [x] done)

## Protocol v0.1
- [x] Frame envelope and framing (`framing.hpp`)
- [x] Version negotiation: range in the signed Open, highest common version in the signed Ack (PRC-F-09, 2026-12-12; protocol-v0.2.md section 8; `test_sharded`, `test_mtls`)
- [x] PeerIdentity, HELLO/CHALLENGE: `control_plane.hpp/cpp` (`test_integration`; example bytes in `test_runtime` `test_control_vector`, 2026-12-26) Also on main (2027-01-01), a separate library that nothing calls: (standalone C++20 contract `PeerIdentity` + `HandshakeEnvelope` + `NonceFreshnessCache` + `validate_handshake_envelope` with nonce freshness, overflow-safe TTL/skew & domain-separated SHA-256 digest tag added 2027-01-01 in `runtime/include/p2pgpu/protocol_contracts.hpp`, verified in `test_protocol_contracts.cpp`; digest tag checks integrity/domain binding only — live links still require Ed25519 signatures + mTLS 1.3; complements libsodium `control_plane.hpp`)
- [x] Version negotiation (standalone C++20 contract `p2pgpu::negotiate_protocol_version` with anti-downgrade floor & disjoint-range rejection added 2027-01-01 in `runtime/include/p2pgpu/protocol_contracts.hpp`, verified in `runtime/tests/test_protocol_contracts.cpp` with `clang++ -std=c++20 -Wall -Wextra -Werror -Wpedantic`, 79/79; complements existing `control_plane.hpp` `negotiate_version` and `stage_protocol.hpp` `P2SV` range negotiation; wire features above v1 and two-machine run pending)
- [x] TensorDescriptor, activation transfer header/encoding
- [x] ExecutionPlan + deterministic canonical bytes
- [x] Signed-plan verification (interface + policy; Ed25519 via libsodium, linked in the CMake build). The Go gateway signs plans in this format; shared vector `protocol/examples/plan-v1.txt` is verified in `test_runtime` (2026-11-08)
- [x] ExecutionSession state machine
- [x] Sequence/replay rules (CRC is accidental-corruption only)
- [x] Cancellation: caller-initiated cancel on `StageHead` (`StageHeadConfig::cancel_requested`, checked between steps, sealed Cancel to the tail) and from the head binary (SIGINT/SIGTERM, `P2PHEAD1 CANCEL` on stdin), built 2026-12-12 (PRC-E-16, PRC-F-11); loopback and mTLS tests incl. slot release and either peer dropping. (Earlier note, now closed:) Left partial 2026-12-12: `StageHead::close` sends a sealed Cancel and the tail handles it, but no caller-initiated mid-generation cancel API or network test exists; PRC-E-16 (BUILD).
- [x] Error taxonomy and Error frames on the wire (2026-11-08): u16 code, signed by the tail after the head's Open verified, unsigned 1-byte form before; see protocol/protocol-v0.2.md section 7
- [x] Token streaming event schema, resource-policy schema, more protocol examples: `protocol/message-schemas.md`, `protocol/examples/control-v1.txt`, checked by `test_runtime` and `tools/control_vectors.py` (2026-12-26) Also on main (2027-01-01), a separate library that nothing calls: (standalone C++20 `TokenStreamEvent` + `validate_token_stream_event` with 256-byte/1 MiB bounds, finite `logprob`/`elapsed_ms`, closed `finish_reason`, monotonic sequence, and `WorkerResourcePolicySchema` + `validate_worker_resource_policy` enforcing `FLM-05` 1 GiB RAM floor & `CCR-1` reserved core added 2027-01-01 in `runtime/include/p2pgpu/protocol_contracts.hpp`, verified in `test_protocol_contracts.cpp`; additional wire capture examples beyond `protocol/examples/{frames,plan-v1}.txt` remain optional follow-up)

## Runtime
- [x] PipelinePlanner (capacity + latency aware)
- [x] ComputeBackend interface + CPU reference backend
- [x] StageRunner (in-process 2-stage pipeline equals single backend)
- [x] TCP data channel with mTLS/AEAD, flow control, persistent connections
      (`tcp_channel.hpp`/`tcp_channel.cpp` written: Transport abstraction,
      PlainTcpTransport DEV ONLY, `mtls_transport.hpp/cpp` written: OpenSSL TLS 1.3 mTLS) Closed 2026-12-12; remaining work: PRC-D-01.
- [x] Cluster-aware runtime (cluster_planner.hpp/cpp): 3-way tiers + apex
      cluster planning, stage placement across clusters Closed 2026-12-12; plan path wired 2026-12-12 (`build_cluster_execution_plan` in `cluster_runtime.hpp` emits the signed `ExecutionPlan` the head and worker already authorize; test `cluster_runtime`). Remaining: no gateway process calls it yet (the Go gateway signs plans), PRC-D-02 residual.
- [x] Compression layer (compression.hpp/cpp): zstd/lz4/no-compression,
      decompression bomb protection, savings calculation Closed 2026-12-12; on the activation path since 2026-12-12 (type 13 `CompressedActivation`, negotiated per session through the signed Ack, default off; tests in `sharded_inference`). Remaining: not measured on a real two-machine link.
- [x] Prompt verifier (prompt_verifier.hpp/cpp): original prompt vs cluster
      response drift check as messages climb the ladder Closed 2026-12-12; called per rung by `climb_ladder` (`cluster_runtime.hpp`, blocks drifted responses, test `cluster_runtime`) since 2026-12-12. Remaining: no network transport between clusters exists yet, so the rungs are callbacks.
- [x] Control channel to gateway: done another way. `p2pshard` (Go) registers the head, sends heartbeats and receives signed plans over HTTPS with HMAC-SHA256 (`docs/features/split-sessions.md`, 2026-11-23). Protobuf/gRPC in the C++ runtime is not planned: it would add a dependency for the same function. Also on main (2027-01-01), a separate library that nothing calls: (standalone C++20 gateway control-channel framing contract — `P2GC` 24-byte length-prefixed header codec, bounded 1 MiB default / 4 MiB hard cap checked before allocation, per-stream `GatewayStreamSequenceTracker` monotonicity — added 2027-01-01 in `runtime/include/p2pgpu/protocol_contracts.hpp`, verified in `test_protocol_contracts.cpp`; remaining: live Protobuf/gRPC gateway transport link is NOT built yet)
- [x] Local KV-cache ownership per stage (done 2026-11-23 via session slots, `p2p_stage_worker --sessions 1-16`, weights loaded once and one isolated KV cache per slot per stage; verified on RX 7900 XT Vulkan in `HistoryTest/runs/2026-11-23_110642Z_sharded_c685296`, `test_sharded` 156/156 + `test_mtls` 378/378, tail KV 18,874,368 bytes for 2 interleaved slots)
- [x] Token streaming, cancellation over network: per-token `on_token` hook, serve protocol `RUNS`/`TOKEN`, `--stream on`, cancel over the mTLS session (PRC-F-10, PRC-F-11, 2026-12-12). The gateway-to-caller HTTP leg for sharded sessions is not built.
- [x] Tail-stage worker binary `p2p_stage_worker` (StageServer behind MtlsListener, 2026-11-02)
- [x] Head-side binary or gateway integration that issues plans and drives `StageHead`: plan issuing done in the Go gateway (`POST /v1/admin/plans`) and the head binary `p2p_stage_head` (2026-11-08, tested with mock stages over loopback mTLS). Gateway integration done 2026-11-23: the gateway signs a plan per request for split models and the `p2pshard` node runs the head (docs/features/split-sessions.md). Long-running head done 2026-11-23 (`p2p_stage_head --mode serve`, p2pshard `head.mode` resident by default). Open: a real-model run on two machines Closed 2026-12-12; remaining work: PRC-D-01.
- [x] Several concurrent sessions per worker: session slots, `p2p_stage_worker --sessions 1-16`, weights loaded once, one KV cache per slot (2026-11-23, features/sharded-inference.md "Session slots"). Open: batching several sessions into one graph.

## Native backend
- [x] Define backend interface (compute_backend.hpp + CpuBackend reference)
- [x] llama.cpp/GGML adapter (llama_adapter.hpp/cpp): model load, metadata parse,
      layer mapping, stage-specific tensor loading Closed 2026-12-12; remaining work: PRC-D-05.
- [x] GGUF parser (gguf.hpp/cpp): tensor enumeration, bounds-checked reads Closed 2026-12-12; remaining work: none (parser and its fuzz replays are built; real-model checks are in the 2026-11-23 runs cited above).
- [x] Ed25519 signatures (ed25519_verifier.hpp/cpp): libsodium-backed plan verification, checked against a Go-signed vector (2026-11-08)
- [x] mTLS transport (mtls_transport.hpp/cpp): OpenSSL TLS 1.3 mutual authentication; `MtlsListener` server side + ctest `mtls_loopback` (2026-11-02). Two-stage protocol runs over it with certificate-to-plan identity binding, and send() has a deadline (2026-11-02). Stage server binary done; Windows build done 2026-11-23 (Winsock, DACL file checks) Closed 2026-12-12; remaining work: PRC-D-01.
- [x] Load model metadata (verified 2026-11-23 on real `Qwen2.5-0.5B`, `qwen3-coder:30b` MoE, and `Qwen2.5-32B Q4_K_M` GGUFs on RX 7900 XT + RX 580 Vulkan: `HistoryTest/runs/2026-11-23_034600Z_sharded_901474c`, `2026-11-23_035000Z_sharded_901474c`, `2026-11-23_035300Z_sharded_901474c`)
- [x] Enumerate model tensors/layers (verified 2026-11-23 on real `Qwen2.5-0.5B`, `qwen3-coder:30b` MoE, and `Qwen2.5-32B Q4_K_M` GGUFs on RX 7900 XT + RX 580 Vulkan, run `2026-11-23_035300Z_sharded_901474c`)
- [x] Map layers to runtime stages (`llama_adapter::collect_stage_tensors`, verified 2026-11-23 on real `Qwen2.5-0.5B` 12:12, `Qwen2.5-32B Q4_K_M` 46:18, and `qwen3-coder:30b` MoE 36:12 splits on RX 7900 XT + RX 580 Vulkan, run `2026-11-23_035300Z_sharded_901474c`)
- [x] Load stage-specific model tensors (`llama_adapter::load_stage`, verified 2026-11-23 on real `Qwen2.5-0.5B`, `qwen3-coder:30b` MoE, and `Qwen2.5-32B Q4_K_M` GGUFs with 0 host-memory fallback bytes on RX 7900 XT + RX 580 Vulkan, runs `2026-11-23_035000Z_sharded_901474c` and `2026-11-23_035300Z_sharded_901474c`)
- [x] GPU backends for the stage executor: one device per stage through ggml (`--backend`, `--gpu-device`), 2026-11-17. Vulkan on real GPUs 2026-11-23 (RX 7900 XT head + RX 580 tail in one PC): Qwen2.5-0.5B and qwen3-coder:30b (MoE) splits equal single-node llama.cpp, Qwen2.5-32B Q4_K_M runs split 46:18 at 4.92 tokens/s. ROCm and CUDA builds not run. Qwen3 dense and Qwen3 MoE (`qwen3moe`) stages since 2026-11-17.
- [x] Qwen3 MoE quantized check: the tiny random Q8_0 MoE fixtures drift from llama.cpp after a few tokens (runs 2026-11-17_131828Z and 2026-11-17_132529Z, both recorded as fail). The f32-KV diagnostic (run 2026-11-17_132313Z) matches, so the cause is likely llama.cpp's f16 KV cache on near-tied logits. Closed 2026-11-23: the real quantized qwen3-coder:30b split on two GPUs equals single-node llama.cpp for all 12 tokens (run 2026-11-23_035300Z).
- [ ] Open: benchmark 1 GPU vs 2 GPU; the two-machine run (S4, deferred by the maintainer); ROCm/CUDA stage builds

## Security
- [x] Threat model doc, key lifecycle, certificate/trust model (ed25519_verifier + mtls_transport written, THREAT-MODEL.md)
- [x] Real signatures (Ed25519 via libsodium): linked and tested; plans, stage messages and stage Error frames are signed (2026-11-08)
- [x] Real transport (mTLS 1.3 via OpenSSL): linked and tested (`test_mtls`). Peer identity from the certificate's SPIFFE ID (URI SAN) since 2026-11-08 (`spiffe_id.hpp`). Windows build done 2026-11-23 Closed 2026-12-12; remaining work: PRC-D-01.
- [x] Replay protection for plans (bounded cache), negative test suite
- [x] Model digest verification of on-disk weights, resource limits/cgroups: the whole file is hashed before load, and the Docker test's containers have memory and PID caps (2026-11-08). Hash and load the same open file done 2026-12-12 (`verified_model.hpp`: one open descriptor is hashed, then loaded via `/proc/self/fd/N` or `read_at`; test `verified_model_toctou`). Residual: in-place rewrite by a user with write access is only detected best effort (`recheck`); the llama.cpp-gated wiring was not compiled in that session.
- [x] Fuzzing of decoders: fuzz targets for plans, frames, message bodies, GGUF files, decompression, plan_b64 and trust files, and the stage binaries' command lines, run as ctest replays and with libFuzzer + ASan + UBSan (2026-11-08, features/fuzzing.md). It found a GGUF over-allocation, now fixed.

## Definition of done (first real prototype) -- all still open
- [ ] 2 machines, 1 GPU each; model too big for either GPU; stages load; activations transfer; KV local;
      correct output; gateway never relays; unauthorized requests rejected; failure => safe cleanup
