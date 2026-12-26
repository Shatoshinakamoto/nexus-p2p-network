# Changelog (Keep a Changelog)
## [Unreleased]
### Added (2026-12-26, distributed runtime rows)
- Middle stages: `StageServer` opens the next hop itself; `p2p_stage_worker --next`, `p2p_stage_head --next`; plans of 2 to 64 stages. `session_checkpoint.hpp` (sealed checkpoints, `generate_with_recovery`), `fair_scheduler.hpp`, `link_metrics.hpp`, `link_planner.hpp`, `adaptive_compression.hpp`, `collectives.hpp` (evaluation only), `p2p_stage_bench`.
- Stage protocol version 2: link probe and f16 activations (`protocol/protocol-v0.2.md` section 10).
- `protocol/message-schemas.md`, `protocol/examples/control-v1.txt`, `tools/control_vectors.py`. Fuzz cases for f16 activations and sealed checkpoints.
- Tests: `test_pipeline`, `test_mtls` cases 33 to 35. Evidence: `HistoryTest/runs/2026-12-26_135343Z_cpp-distributed_bec0678`, `HistoryTest/runs/2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e`. Page: `docs/features/pipeline-chains.md` in the repository root.
### Fixed (2026-12-26)
- `Lz4Compression`: arithmetic on a null pointer inside lz4 for an empty input and for a declared size of 0 (UBSan, `fuzz_decompress`).
### Added (2026-12-12, PRC-E-16, PRC-F-09, PRC-F-10, PRC-F-11, PRC-F-39)
- `StageHeadConfig::cancel_requested` (polled between steps; sealed Cancel to the tail; `StageGeneration::cancelled`), `StageHeadConfig::on_token` (one call per token), `StageHeadHooks` for `run_stage_head_session`. `p2p_stage_head`: SIGINT/SIGTERM cancel (exit 3), `--stream on`, serve lines `RUNS`/`TOKEN`/`CANCEL`/`CANCELLED` with a stdin watcher thread (links Threads).
- Stage Open version negotiation (opt-in `StageHeadConfig::negotiate_version`, `StageServerConfig::protocol_min/max`, `--protocol-range MIN:MAX` on both binaries); signed range trailer in the Open, 11-byte Ack; legacy Open/Ack unchanged. Spec: `protocol/protocol-v0.2.md` sections 8 and 9.
- CMake option `P2PGPU_SANITIZE` (ASan + UBSan for the whole build). First run found one real bug (below).
- Tests: `test_sharded` 181/181 (cancel mid-generation with slot release, forged Cancel, head/tail dropping or stalling, negotiation matrix, downgrade by stripping the range), `test_mtls` 407/407 (cancel, streaming and negotiation over mTLS, serve line parsing). Evidence: `HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000`, `HistoryTest/runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000`.
### Fixed (2026-12-12, PRC-F-39)
- `authorize_plan` (`execution_plan.hpp`): `expires_at_s - issued_at_s` could overflow int64 on a hostile plan (undefined behaviour, found by UBSan in `runtime_unit`); now computed with `__builtin_sub_overflow` and refused as `PlanTtlTooLong` (CWE-190).
### Added (2026-12-12, PRC-D-02/03/04/06)
- `verified_model.hpp/.cpp`: model opened once, hashed from the open descriptor, loaded via `stable_path()` or `read_at()`; `validate_gguf_for_inference` has a `VerifiedModelFile` overload and `GgufInferenceEngine::load`, `GgmlStageExecutor::load` and `ggml_stage_layer_count` use it (CWE-367). Test `verified_model_toctou`.
- `cluster_runtime.hpp/.cpp`: `build_cluster_execution_plan` (cluster_planner to a signed `ExecutionPlan`) and `climb_ladder` (PromptVerifier after every rung, drift blocked by default). Test `cluster_runtime`.
- Frame type 13 `CompressedActivation`, `StageServerConfig::accept_activation_compression`, `StageHeadConfig::activation_compression`; negotiated through a 9-byte signed Ack, default off, bounded decompression. `framing.hpp` `known_type` now allows 13. Tests: `sharded_inference` (round trip, refusal without announcement, 40 MiB bomb, relabelled type).
### Added (2026-11-23, session slots, rank 10)
- `GgmlStageConfig::sessions` (1-16) and `GgmlStageExecutor::session(i)`: one KV cache per slot, weights once, graph runs serialized. Thread-safe `StageServer::serve_session(ch, compute, &steps)`. `run_stage_worker` with a slot list and `p2p_stage_worker --sessions`. Tests: `mtls_loopback` case 32, real-model slot interleaving in `sharded_inference`. Root docs/CHANGELOG.md, 2026-11-23.
### Added (2026-11-17, Qwen3 MoE stages)
- Stage executor runs `qwen3moe`: softmax router, top-k experts, renormalised weights, `mul_mat_id` SwiGLU experts (the graph of llama.cpp's `build_moe_ffn`). Expert hyperparameters bounded; expert stacks probed with `mul_mat_id` before GPU placement; graph size grows with the active experts. `tools/make_tiny_qwen3moe.py` writes a tiny random MoE fixture. Tests: root docs/CHANGELOG.md, 2026-11-17.
### Added (2026-11-17, GPU stages)
- `GgmlStageConfig::backend` / `gpu_device_index` and `--backend` / `--gpu-device` on both stage binaries: one GPU device per stage through ggml, CPU fallback per op, host memory for weights the device cannot use, free-memory check before allocation, fail closed on a missing backend or device. Tests: root docs/CHANGELOG.md, 2026-11-17.
### Changed (2026-11-08, SPIFFE peer identity) -- breaking for node certificates
- `MtlsTransport` takes the peer id from the certificate's one URI SAN, a SPIFFE ID `spiffe://<trust-domain>/peer/<id>` (new header `spiffe_id.hpp`, strict SPIFFE ID rules), instead of the subject CN. The CN is ignored. A certificate with no URI SAN, two URIs, two SAN extensions, a malformed SPIFFE ID or an embedded NUL byte fails the handshake. New `MtlsTransport::Config::trust_domain` pins the trust domain; empty accepts any domain under the pinned CA.
- `p2p_stage_worker` and `p2p_stage_head`: new optional `--trust-domain DOMAIN`; `--peer-id` is now `[A-Za-z0-9._-]{1,128}` (no `:`, which a SPIFFE path cannot hold).
- Certificates with the node id in the CN only must be reissued with the URI SAN. The Docker test (`deploy/sharded/shard_e2e.py`) issues `spiffe://p2p-ai-shard.test/peer/<id>` and both stages pin that domain.
- Tests: `test_mtls` 284/0 (cases 26 to 31: parser forms, CN-only, ambiguous identities, trust domains, SAN over CN, embedded NUL, CLI flags). `fuzz_text` checks the parser (selector 6). 11 of 11 mutants caught.
### Changed (2026-11-08, threat model reviewed)
- `docs/THREAT-MODEL.md` checked against the code. Corrected: the client edge is TLS 1.2 or later and only when a certificate is configured (not "TLS 1.3"), the plan-signing key is an owner-only file (not "offline/HSM"), and logs are structured and sanitized but not tamper-evident. Added: an on-path attacker and a local-user actor, an operator-files boundary, the stage Error frames, and the replay ledger. The checklist now has a status, evidence and the open gaps for each control, and an Accepted Risks table replaces the outdated "no authenticated transport in v0.1" line.
- `docs/TODO.md`: real signatures ticked; mTLS and model digest entries now name what is still open.
### Added (2026-11-08, signed Error frames)
- Stage protocol Error frames (protocol/protocol-v0.2.md section 7). Once the head's signed Open has verified, the tail seals its refusal: the `ErrorCode` as u16, signed for the session, the sequence of the head frame it answers and the plan hash. `StageHead` reports that code (`PlanReplay`, `PlanExpired`, `BadSignature`, `UntrustedSigner`, `ModelNotAllowed`, `NotAssigned`, `ResourceExhausted`, ...) instead of a generic `InvalidTransition`, so `p2p_stage_head` prints `session failed [PlanReplay]`. Before the Open verifies, the tail still sends the unsigned one-byte form, which the head does not believe. New wire helpers `encode_stage_error` / `decode_stage_error`.
- `test_sharded`: the head now checks the tail's code for replay, expiry, TTL, model, layer split and context cap. Eight forged Error cases (zero signature, old one-byte form, wrong signer, sequence, session, type or plan, unknown code) must end as `InvalidTransition`, and an unauthenticated Open must get the one-byte form. 99/0.
- `deploy/sharded/shard_e2e.py`: the replay step also requires the head to print `[PlanReplay]`.
### Added (2026-11-08, fuzz targets)
- `runtime/fuzz/`: fuzz targets for every decoder that reads bytes from a peer, a model file or an operator file. `plan` covers `decode_plan`. `frame` covers `decode_frame` and `decode_compressed_frame`. `messages` covers both `decode_activation` formats, Hello, Challenge, Register, RegisterAck, the resource policy and checkpoints. `gguf` covers `GGUFFile` open, parse and `read_tensor`. `decompress` covers `CompressionEngine` decompress and the compress round trip. `text` covers `decode_plan_b64`, `load_trust_file`, both stage binaries' argument parsers and the two output filters. Each target checks the decoder's own promises (canonical re-encoding, bounds, caps, ranges, filtered output), not only "no crash". See features/fuzzing.md.
- Two ways to run each target. `fuzz_<target>` is a regression replay built with any compiler and run by ctest (`fuzz_*`, about 2 seconds in total): seeds, truncations, bit flips and fixed-seed mutations, with a 16 MiB single-allocation guard. `-DP2PGPU_FUZZ=ON` (Clang only) also builds `fuzz_<target>_libfuzzer` for coverage-guided runs with AddressSanitizer and UBSan.
- `test_integration`: a GGUF header that claims 1 << 20 tensors on a small file must be refused before the tensor table is reserved.
### Fixed (2026-11-08, found by fuzzing)
- `GGUFFile::parse` reserved memory for the header's tensor count before checking it against the file. A 354-byte file with one flipped bit made it reserve 20 MiB, and a count of 1 << 20 (the cap) about 80 MiB, for entries it never filled. The count must now fit in the bytes left in the file (at least 33 bytes per tensor entry), otherwise `Truncated`. Found by the `fuzz_gguf` allocation guard.
- Clang builds without llama.cpp failed under `-Werror`: `kMaxPromptBytes` in `gguf_inference.cpp` is only used by the llama.cpp path (`-Wunused-const-variable`). It now lives in that path. GCC does not warn about it, so GCC builds were not affected.
### Changed (2026-11-08)
- BUILD.md: the fuzz targets, the `P2PGPU_FUZZ` option, and the correct `_FORTIFY_SOURCE` level (3, release builds only; the page said 2).
### Added (2026-11-08, head-side driver)
- `p2p_stage_head`: runs the head stage of a two-stage sharded model with a gateway-signed plan (`plan_b64` from the Go gateway). It checks the plan itself before loading anything (pinned gateway key, lifetime, model digest, this node is stage 0 of two, the tail's key is pinned), loads only its stage-0 layers and the tokenizer, connects to `p2p_stage_worker` over mTLS (the tail's CN must be the plan's stage-1 peer) and prints the generated text. The prompt comes from a file or stdin, never argv; model output is filtered of terminal control characters. Docs: root `docs/commands/p2p-stage-head.md`.
- Library pieces in `stage_head.hpp`: `parse_stage_head_args`, `decode_plan_b64`, `load_plan_file`, `authorize_head_plan`, `read_prompt`, `sanitize_model_output`, `run_stage_head_session`.
- `cli_args.hpp`: the strict value parsers, now shared by the worker and the head (no behaviour change for the worker).
- Tests: `mtls_loopback` cases 21-25 (head argument parsing, `plan_b64` decoding, head plan authorization, prompt bounds and output filter, head session against `run_stage_worker` with replay and wrong-tail refusals); ctest `stage_head_usage` and `stage_head_no_argv_prompt`.
### Added (2026-11-08, gateway-signed plan vector)
- `protocol/examples/plan-v1.txt`: an `ExecutionPlan` signed by the Go gateway's plan signer with a public test-only seed. `test_runtime` decodes it with `decode_plan`, verifies it with `Ed25519Verifier`, authorizes it for both stages with `authorize_plan` (and checks replay, expiry, a wrong key and an untrusted gateway), and checks that every single-bit change of the encoded plan is refused. It looks for the file in `$P2PGPU_PLAN_VECTOR`, the source tree (`P2PGPU_PLAN_VECTOR_SRC`, set by CMake) and `./protocol/examples` (the runtime image). Gateway side: root `docs/features/gateway-plan-signing.md`.
### Fixed (2026-11-02, GCC 14+ build)
- The runtime image now builds on Ubuntu 26.04 (Dependabot #25), whose newer GCC rejected `test_mtls` and `test_sharded` under `-Werror`: `-Warray-bounds` on the mock tail stage in `runtime/tests/stage_test_rig.hpp`, which read the last token's hidden row without checking `n_tokens` or the buffer size. The mock now returns `InvalidArgument` for `n_tokens == 0` or a short `hidden` buffer. Test-only code, no runtime change. Verified with g++-14 (Release, `-Werror`, ctest 11/11) and g++-13 (ctest 11/11).
### Added (2026-11-02, tail-stage worker binary)
- `p2p_stage_worker`: long-running tail-stage server. It loads its layer range of a SHA-256-pinned GGUF file once and serves two-stage sessions over mTLS (`MtlsListener`) until SIGINT or SIGTERM. Every control is mandatory: client certificates, gateway-signed plans, the model pin, a persistent ledger, and no plaintext mode. `--print-public-key SEED` prints a node's public key for peers' trust files. Docs: root `docs/commands/p2p-stage-worker.md` and `docs/files/stage-worker-files.md`.
- Library pieces in `stage_worker.hpp`: `parse_stage_worker_args`, `load_identity_seed`, `load_trust_file`, `sanitize_for_log`, `run_stage_worker`.
- Worker mode in `StageServer` (`expected_session_id = 0`): the session id comes from the signed plan, and the channel is bound to it only after verification (`Channel::bind_session`, one-shot).
- Tests: `mtls_loopback` cases 15-20 (accept loop with a rogue-CA handshake, two good sessions, a replay and a wrong-certificate head; config guards; argument parsing; seed and trust file checks; log sanitizer). `sharded_inference` worker-mode and ledger-bounds cases. New ctest `stage_worker_print_public_key` and `stage_worker_usage`.
### Fixed (2026-11-02, plan ledger)
- `PlanLedger` only dropped expired entries when it was loaded, and a `StageServer` loads it once. A long-running tail would therefore refuse every plan with `ResourceExhausted` after 4096 sessions until restarted. `add()` now drops expired entries first and rewrites the file atomically, and the file is created owner-only. `add()` takes the current time.
### Changed (2026-11-02)
- `test_mtls` counts one check per log line instead of one per character, so its total dropped from 761 to 138 with no loss of coverage.
### Added (2026-11-02, two-stage protocol over mTLS)
- `Transport::peer_identity()` (mTLS: verified certificate CN; empty for plaintext) and `Channel::transport_peer_identity()`.
- `StageServer`/`StageHead` bind the transport identity to the signed plan on authenticated transports: the head's certificate CN must equal `stages[0].peer_id`, and the tail's must equal `stages[1].peer_id`. `NotAssigned` otherwise.
- `send_timeout_ms` on `Transport::send()`, `Channel::send_frame()` (default `kDefaultSendTimeoutMs` = 10 s) and on `StageServerConfig`/`StageHeadConfig`.
- `test_mtls` cases 11-14 (49 checks): send deadline, the two-stage protocol over mTLS with plaintext not allowed (output equals the local reference), and both identity-binding attacks. `test_integration`: plain TCP send deadline. Shared fixtures moved to `runtime/tests/stage_test_rig.hpp`.
### Fixed (2026-11-02, send deadlines)
- `MtlsTransport::send()` and `PlainTcpTransport::send()` could block forever on a peer that stopped reading. The plain transport also wrote on a blocking socket without `MSG_NOSIGNAL`, so a vanished peer could raise SIGPIPE. Both now keep one deadline and close the transport on timeout.
### Added (2026-11-02, mTLS listener + loopback tests)
- `MtlsListener`: server side of the mTLS transport (bind/listen/accept with a bounded TLS 1.3 handshake and mandatory client certificates). `MtlsTransport::accept()` pointed to a listener that did not exist, so no node could accept mTLS before this.
- `test_mtls` (ctest `mtls_loopback`, 32 checks): real loopback handshakes with a throw-away PKI covering the good path, untrusted CA (both sides), identity and SAN mismatch, a revoked client certificate, and handshake and read deadlines. See features/mtls-transport.md.
### Fixed (2026-11-02, mTLS)
- A configured CRL is now enforced (`X509_V_FLAG_CRL_CHECK`). Before, it was loaded but revoked certificates were still accepted. `check_crl` without `crl_path` now fails.
- A client dropping mid-handshake raised `SIGPIPE` and killed the whole process. OpenSSL I/O now runs with SIGPIPE blocked per thread.
- `recv()` hung forever on a silent peer once TLS 1.3 session tickets arrived (poll saw data, then SSL_read blocked). The socket is non-blocking after the handshake, and recv keeps one deadline across internal records. The client handshake is now bounded by `connect_timeout_ms`.
- `MtlsTransport` moves are deleted. The defaulted move copied the fd, so the moved-from destructor closed a live socket.
### Changed (2026-11-02)
- GCC builds no longer fail `-Werror` on `-Wfree-nonheap-object` / `-Wstringop-overflow` false positives from libstdc++ at -O3 (still reported as warnings). See SECURITY-LOG.
### Fixed (2026-11-02)
- `mtls_transport.cpp` now compiles when OpenSSL is present (undeclared `ssl_err`, missing `<openssl/x509v3.h>`), and `MtlsTransport::recv` honors its `recv_timeout_ms` read deadline.
### Added (2026-11-01, CUDA/ROCm llama.cpp backends)
- Stricter configure checks for `P2PGPU_LLAMA_CUDA` (nvcc + cuBLAS) and `P2PGPU_LLAMA_HIP` (hip/hipblas/rocblas >= 6.1, `ROCM_PATH`); optional `P2PGPU_CUDA_ARCHITECTURES` / `P2PGPU_HIP_ARCHITECTURES`. ctest `gpu_option_configure` (offline) and conditional `gpu_smoke_cuda` / `gpu_smoke_rocm` (Skipped when no device/model). BUILD.md now separates compiled / enumerated / executed support. No GPU build was executed.
### Added (2026-11-01, distributed layer sharding)
- Added two-node layer-sharded Qwen2 GGUF inference MVP (stage_protocol, ggml_stage, test_sharded). Dev-only, not production.
### Added (2026-11-01, real GGUF inference)
- `GgufInferenceEngine` (`gguf_inference.hpp/.cpp`), `infer_cli`, `test_inference` (ctest `gguf_inference_boundaries`): real prompt/completion through pinned llama.cpp v0.8.0, optional `-DP2PGPU_WITH_LLAMA=ON`; `P2PGPU_LLAMA_{CUDA,HIP,VULKAN,METAL}` options with configure-time SDK checks; fail-closed backend selection; optional SHA-256 model pin. Deterministic CPU reference backend unchanged.
### Added (2026-11-01)
- `backend_registry`: backend availability/preference/fallback selection with injectable probe; optional build-guarded Vulkan/CUDA/HIP device *detection* (no GPU compute yet); `test_backend` (ctest `backend_selection`). See BUILD.md capability matrix.
### Added
- GGUF model file parser (`gguf.hpp`/`gguf.cpp`): header validation, bounds-checked metadata
  and tensor enumeration, tensor data reads with overflow-safe size computation.
- llama.cpp/GGML adapter (`llama_adapter.hpp`/`llama_adapter.cpp`): GGUF model load,
  metadata extraction, tensor-to-layer mapping, stage-specific tensor loading,
  ComputeBackend interface implementation.
- TCP data channel (`tcp_channel.hpp`/`tcp_channel.cpp`): Transport abstraction
  (swap-in for mTLS/AEAD), PlainTcpTransport (POSIX sockets, DEV ONLY -- unencrypted),
  credit-flow-controlled Channel layered on any Transport, framed send/receive using
  protocol v0.1 framing. Bounded buffers, read deadlines, credit-based backpressure.
- Cluster-aware planner (`cluster_planner.hpp`/`cluster_planner.cpp`): 3-way cluster
  tiers (standard/aggregator/apex-prep) plus optional 4th apex cluster (≥64-96 GB VRAM)
  for final synthesis. Layer distribution across tiers with capacity validation.
- Compression layer (`compression.hpp`/`compression.cpp`): CompressionEngine with
  NoCompression default, zstd/lz4/toon swap-in interface, bounded decompression
  (anti bomb), compression savings calculation. For prompts, files, activations.
- Prompt verifier (`prompt_verifier.hpp`/`prompt_verifier.cpp`): original prompt
  vs cluster response drift verification as messages climb the cluster ladder.
  Keyword overlap heuristic, per-tier thresholds, chain verification.
- Ed25519 signatures (`ed25519_verifier.hpp`/`ed25519_verifier.cpp`): libsodium-backed
  Ed25519 signature verification for signed execution plans. Fail-closed by default;
  trusted keys registered via pinned configuration. Replaces DenyAllVerifier.
- mTLS transport (`mtls_transport.hpp`/`mtls_transport.cpp`): OpenSSL TLS 1.3
  mutual authentication transport for worker-to-worker activation transfer.
  Certificate chain verification, peer identity binding, CRL support.
  Replaces PlainTcpTransport for production use.
- Threat model (`docs/THREAT-MODEL.md`): threat actors, assets, trust boundaries,
  mitigations, accepted risks, and security checklist.
- Unit tests expanded: compression tests (none, zstd, bomb protection, savings),
  cluster planner tests (basic, insufficient capacity), Ed25519 verifier tests
  (unknown signer, bad signature length, invalid key hex), prompt verifier tests
  (consistent, empty response, chain verification).

## [0.1.0] - 2026-10-28
### Added
- Header-only C++20 runtime: result/error taxonomy, tensor descriptors, activation encoding, framing with CRC32
  and replay guard, ExecutionPlan + canonical bytes + worker authorization, replay cache, pipeline planner,
  ComputeBackend + CPU reference backend, ExecutionSession state machine, StageRunner.
- Protocol v0.1 draft, smoke demo, 66-check test suite, Makefile with hardened flags.

## [0.2.0-dev] - 2026-05
### Added
- CMake build with hash-pinned zstd/lz4/libsodium; Windows (Winsock) + POSIX TCP; PlainTcpListener.
- Control plane: HELLO/CHALLENGE/REGISTER/REGISTER_ACK, version + compression negotiation, resource policy schema, Ed25519 registration signatures (control_plane.hpp).
- Checkpoint/recovery (StageRunner::checkpoint/resume), metrics (Prometheus text), adaptive compression, GgufCpuBackend (real GGUF weights on CPU), Python frame reference + interop ctest, protocol v0.2 spec and example frames.
### Fixed
- GGUF v3 parser rewritten; planner capacity check; Result<void>/Codec compile errors; mtls syntax error and hardening (FAIL_IF_NO_PEER_CERT, hostname check); strict hex parsing for keys.
