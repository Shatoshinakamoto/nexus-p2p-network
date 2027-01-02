# Security Log

## 2026-12-26 -- lz4 null pointer arithmetic; controls of chains, checkpoints and queues
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none. CWE-476, CWE-918, CWE-311, CWE-770.
- **Severity:** not scored. Undefined behaviour without a wrong read or write seen.
- **Affected:** `runtime/src/compression.cpp`; new stage options.
- **What changed:** an empty input and a declared output size of 0 use the end of a small array instead of a null pointer. A middle stage connects only to peers on the operator's `--next` list. Checkpoints are encrypted and authenticated. Waiting connections, sessions per peer and probe frames have limits.
- **Why it is secure now:** no undefined arithmetic on peer-supplied sizes (NIST SI-10); addresses never come from a plan (NIST AC-3); data at rest is protected (NIST SC-28; the cipher is not FIPS-approved).
- **Verification:** 24 of 24 under ASan and UBSan, `HistoryTest/runs/2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e`.
## 2026-12-12 -- UBSan finding: signed overflow in plan lifetime check; sanitizer build added (PRC-F-39)
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none assigned. CWE-190 (integer overflow), CWE-754.
- **Severity:** not scored. A plan is signature-checked later in `authorize_plan`, but the lifetime check runs first on attacker-influenced timestamps; effect was undefined behaviour in a comparison that already refused such a plan in practice. Low.
- **Affected:** `runtime/include/p2pgpu/execution_plan.hpp` `authorize_plan`.
- **What changed:** `expires_at_s - issued_at_s` uses `__builtin_sub_overflow`; an unrepresentable span is `PlanTtlTooLong`. New CMake option `P2PGPU_SANITIZE` (ASan + UBSan, no recovery).
- **Why it is secure now:** no undefined arithmetic on peer-supplied values (NIST SI-10, SSDF PW.8; CWE-190). The whole ctest suite runs clean under ASan + UBSan with leak detection.
- **Verification:** `ctest` under sanitizers 21/21, `HistoryTest/runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000`. Before the fix `runtime_unit` failed with `signed integer overflow: 1794700600 - -9223372035060075808`.
## 2026-12-12 -- Model TOCTOU closed (same open file), compressed activations negotiated and bounded
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-367 (TOCTOU), CWE-409 / CWE-770 (decompression bomb, resource limits), CWE-345.
- **Severity:** not scored (local-attacker race; compression is off by default).
- **Affected:** `verified_model.cpp`, `gguf_inference.cpp`, `ggml_stage.cpp`, `stage_protocol.cpp`, `framing.hpp`.
- **What changed:** hash, parse and load use one open file; frame type 13 only after the tail's signed Ack announces it, decompression capped at the largest legal activation body, signature covers the frame type.
- **Why it is secure now:** the swap-between-hash-and-load race is closed for rename/replace; compression is deny-by-default and bounded. In-place rewrite by a writer is detected best effort only (accepted risk, THREAT-MODEL.md).
- **Verification:** `ctest` in a Release build, 21 of 21 passed on 2026-12-12 (Linux, g++, llama.cpp not built). No HistoryTest run folder was archived in this session.
## 2026-11-23 -- Session slots: several sessions per tail worker
- See the root docs/SECURITY-LOG.md entry "Sharded inference session slots (rank 10)" (KV isolation per slot, CWE-226/CWE-200; atomic plan replay check, CWE-294/CWE-362; bounded slots and memory check, CWE-770; no accept while busy, CWE-400).

## 2026-11-08 -- Peer identity from the certificate's SPIFFE ID, not its common name
- **Type:** hardening
- **CVE / CWE / advisory:** none (project code). CWE-295 (improper certificate validation), CWE-290 (spoofing), CWE-170 (improper NUL termination), RFC 9525 (CN-ID no longer used for identity).
- **Severity:** not scored (no known exploit; the CN was only as strong as the private CA's issuing discipline)
- **Affected:** `runtime/include/p2pgpu/spiffe_id.hpp` (new), `runtime/src/mtls_transport.cpp`, `runtime/include/p2pgpu/mtls_transport.hpp`, `runtime/src/stage_worker.cpp`, `runtime/src/stage_head.cpp`, both stage `main` files, `deploy/sharded/shard_e2e.py`, `deploy/sharded/compose.yml`.
- **What changed:** the peer id was the subject CN, free text that also names hosts and that some CAs fill from requests. It is now the `<id>` of the certificate's only URI SAN, parsed by the SPIFFE ID rules (lowercase scheme, `[a-z0-9._-]` trust domain, path exactly `/peer/<id>`, no query, fragment, port, user info, percent-encoding or dot segments, at most 2048 bytes). A second URI, a second SAN extension and an embedded NUL byte are refused. An optional pinned trust domain (`--trust-domain`) scopes a CA that serves several networks. Errors are fixed messages.
- **Why it is secure now:** the identity comes from one typed name, checked the same way on both ends of every stage connection (NIST SP 800-53 IA-3, IA-5(2); OWASP ASVS V9.2). This is not a compliance claim.
- **Verification:** `test_mtls` 284/0 (new cases 26 to 31); `ctest` 19/19; `fuzz_text` replay passes and libFuzzer (Clang 18, ASan + UBSan, 150 s) ran 4.1M inputs with no finding; 11 mutants of the parser, the URI count, the trust-domain checks and the CLI alphabet are all caught. Certificates made by `shard_e2e.py`'s `issue_node_cert` authenticate over the transport with the pinned domain and are refused under another domain.

## 2026-11-08 -- Threat model corrected and accepted risks recorded
- **Type:** accepted risk (documentation of existing residual risks; no code change)
- **CVE / CWE / advisory:** none. CWE-367 (model file hash then reopen), CWE-295 (common-name identity), CWE-532 / CWE-540 (old development secrets in git history).
- **Severity:** not scored
- **Affected:** `docs/THREAT-MODEL.md`, `docs/TODO.md`
- **What changed:** three claims that overstated the protection were corrected (TLS 1.3 at the client edge, HSM-held plan keys, tamper-evident audit logs). Accepted risks recorded with what limits each: no Byzantine tolerance, worker operators see plaintext, a stolen plan key, the model-file TOCTOU, common-name peer identity, logs that are not tamper-evident, and development secrets in git history (commit 3a6d2fd; rotate them).
- **Why it is secure now:** readers no longer rely on controls that do not exist (NIST SP 800-218 PO.5, SP 800-53 RA-3, PL-2). This is not a compliance claim.
- **Verification:** each control in the checklist was matched to code or a test (`stage_worker.cpp` seed and trust-file checks, `mtls_transport.cpp` TLS 1.3 pin, `gguf_inference.cpp` digest check, `plan_sign.go`, `logging.go`, `server.go`). `gitleaks git` on the repository history (2026-11-08): six findings, five in the old root `.env` of 3a6d2fd and one documentation placeholder.

## 2026-11-08 -- Signed Error frames between head and tail
- **Type:** hardening
- **CVE / CWE / advisory:** none (project code); CWE-345 (data authenticity), CWE-209 (error detail to a peer)
- **Severity:** no CVSS assigned (pre-release). Before this change the tail's refusal was one unsigned byte that the head ignored, so an operator saw only "tail rejected session" and the reason lived only in the tail's log.
- **Affected:** runtime/src/stage_protocol.cpp (`StageServer::serve_session`, `StageHead::open`, `StageHead::step`), runtime/include/p2pgpu/stage_protocol.hpp, protocol/protocol-v0.2.md, runtime/tests/test_sharded.cpp
- **What changed:** after the head's signed Open is verified, refusals are sealed by the tail like every other message (domain, direction, type Error, session, the sequence answered, plan hash), with the code only. The head believes a code only from the plan's tail for its own session, sequence and plan, and only a known code. Before the Open verifies, the tail sends the unsigned byte and signs nothing.
- **Why it is secure now:** a network attacker cannot make the head report a false reason (it can still cut the connection, as before) (CWE-345, NIST SC-8). An unauthenticated peer cannot get tail-signed statements (no signing oracle). The body is a code from a fixed list, never text (CWE-209). This is not a compliance claim.
- **Verification:** ctest 19/19 (GCC 14, `-Werror`), `test_sharded` 99/0. Mutants: believing unsigned errors, signing before the Open verified, answering sequence 0 always, dropping the code range check, never signing: each makes a test fail (5 of 5).
## 2026-11-08 -- GGUF tensor table over-allocation fixed; fuzz targets for every decoder
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none (project code); CWE-789, CWE-770 (fixed); the fuzz targets check CWE-125, CWE-787, CWE-190, CWE-409, CWE-347, CWE-117, CWE-150
- **Severity:** no CVSS assigned (pre-release). A tiny GGUF file made the parser reserve up to about 80 MiB before it failed (memory exhaustion, availability). Nothing was read out of bounds.
- **Affected:** runtime/src/gguf.cpp (`GGUFFile::parse`), runtime/src/gguf_inference.cpp (Clang build), runtime/fuzz/ (new), CMakeLists.txt, runtime/tests/test_integration.cpp
- **What changed:** `parse` refuses a tensor count larger than the rest of the file can hold (at least 33 bytes per entry) before reserving for it. There are six fuzz targets with invariant checks, run as ctest replays with a 16 MiB single-allocation guard and, with Clang, as libFuzzer binaries with ASan and UBSan. See features/fuzzing.md.
- **Why it is secure now:** allocation while parsing is bounded by the input size (NIST SC-5, SI-10). Every untrusted-input parser is under dynamic testing (SSDF PW.8, SA-11(8)). Not a compliance claim.
- **Verification:** The allocation guard found the bug (a 20,971,680-byte request from a 354-byte file). The new test_integration check fails without the fix (1 failure) and passes with it (255/0). ctest fuzz_* passes (GCC 14, -Werror). libFuzzer with ASan, UBSan and -malloc_limit_mb=16 ran 3 minutes per target, 168M runs in total, with no findings. Root docs/SECURITY-LOG.md has the per-target counts.
## 2026-11-02 -- Tail-stage worker binary; plan ledger no longer fills up
- **Type:** hardening + patch
- **CVE / CWE / advisory:** none (project code); CWE-400 (ledger never pruned on a long-running server), CWE-294, CWE-287/CWE-290, CWE-319, CWE-367, CWE-494, CWE-732, CWE-226, CWE-117, CWE-770
- **Severity:** no CVSS assigned (pre-release). The ledger issue would have made any long-running tail refuse all work after 4096 sessions (availability). It did not affect shipped code, because no binary ran a long-lived `StageServer` before this change.
- **Affected:** runtime/include/p2pgpu/{stage_worker.hpp (new), stage_protocol.hpp, tcp_channel.hpp}, runtime/src/{stage_worker.cpp (new), stage_worker_main.cpp (new), stage_protocol.cpp}, CMakeLists.txt, runtime/tests/{test_mtls.cpp, test_sharded.cpp, stage_worker_pubkey.cmake (new)}
- **What changed:** new `p2p_stage_worker` serves the tail stage behind `MtlsListener`.
  - Mandatory controls: client certificates; a gateway-signed plan whose head peer id equals the certificate CN; a persistent ledger; the model SHA-256 pin, which is also the only allowed plan digest.
  - No plaintext mode. One `StageServer` for the process lifetime, so the replay cache spans sessions.
  - Deadlines on accept, handshake, send and receive. One session at a time.
  - The seed and trust files are opened, then checked with `fstat`. The seed must be 0600 or stricter and is wiped after use. The trust file must not be writable by group or others and is capped at 1 MiB.
  - The peer CN is sanitized before logging, and protocol error details are not logged.
  - `PlanLedger::add` now drops expired entries and rewrites the file atomically (owner-only) before the capacity check.
- **Why it is secure now:** deny by default, with no insecure defaults reachable from the command line (NIST AC-3, CM-7). Mutual authentication is bound to the authorization (IA-3). Replay protection survives restarts and long uptimes (SC-23, CWE-294). Availability is bounded under hostile peers (SC-5). Audit records carry UTC timestamps and cannot be forged by peer input (AU-3, CWE-117). Not a compliance claim.
- **Verification:** ctest 11/11 (Ubuntu 24.04, OpenSSL 3.0, GCC, `-Werror`). `test_mtls` 138/138, `test_sharded` 74/74, plus the `stage_worker_print_public_key` script test. Its expected public key was derived independently with `openssl pkey`. Mutation checks, each made alone and reverted:
  - removing the ledger purge fails 4 `sharded_inference` checks;
  - removing the trust-file write-permission check fails 2 checks;
  - dropping `O_NONBLOCK` from the seed open makes `test_mtls` hang on the FIFO case until killed.

  OpenSSL and libsodium are distro packages. No live CVE lookup was possible from the sandbox (NVD and OSV are blocked).
## 2026-11-02 -- Stage protocol over mTLS: identity binding and send deadlines
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none (project code); CWE-400 (unbounded send), CWE-248 (SIGPIPE on the plain transport), CWE-287/CWE-290 (certificate identity not bound to the plan)
- **Severity:** no CVSS assigned (pre-release; no shipped binary runs the stage protocol over the network yet). A peer that stopped reading could stall a stage indefinitely.
- **Affected:** runtime/include/p2pgpu/{tcp_channel,mtls_transport,stage_protocol}.hpp, runtime/src/{tcp_channel,mtls_transport,stage_protocol}.cpp
- **What changed:** `send()` on both transports has one overall deadline (default 10 s) and closes the transport on timeout. The plain transport writes with `MSG_DONTWAIT | MSG_NOSIGNAL` after `poll()` (non-blocking per call on Windows). On an authenticated transport, `StageServer` and `StageHead` require the peer certificate CN to equal the plan's peer id for the other stage.
- **Why it is secure now:** no I/O path waits without a bound (NIST SC-5). TLS identity and Ed25519 message identity must agree, so one node's valid certificate cannot carry another node's session (NIST IA-3, ASVS V4.1.1 deny by default).
- **Verification:** ctest 9/9 (Ubuntu 24.04, OpenSSL 3.0, GCC, `-Werror`). `mtls_loopback` 49/49 and `test_integration` 253/253. Mutation checks: removing the tail binding fails 3 checks in case 13, removing the head binding fails 3 checks in case 14, and an unbounded mTLS send or a blocking plain send makes the test hang until killed (exit 124).
## 2026-11-02 -- mTLS transport: CRL enforcement, SIGPIPE crash, read-deadline hang, server side
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none (project code); CWE-299 (revocation not checked), CWE-400/CWE-248 (remote process kill via SIGPIPE; unbounded read), CWE-672 (fd used after move), CWE-287 (no server-side client auth existed)
- **Severity:** no CVSS assigned (pre-release, transport not yet wired into a shipped path). The SIGPIPE issue is the most serious: any unauthenticated TCP client could terminate a listening node.
- **Affected:** runtime/include/p2pgpu/mtls_transport.hpp, runtime/src/mtls_transport.cpp
- **What changed:** the CRL is loaded and `X509_V_FLAG_CRL_CHECK` is set, and `check_crl` without `crl_path` fails closed. OpenSSL handshake, read, write and shutdown calls run under a per-thread SIGPIPE guard. Sockets are non-blocking after the handshake, and `recv()` keeps one deadline across TLS 1.3 post-handshake records. The client handshake is bounded by `connect_timeout_ms`. A new `MtlsListener` requires client certificates (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`), refuses `verify_peer=false`, bounds the handshake, and sets FD_CLOEXEC. `MtlsTransport` is no longer movable.
- **Why it is secure now:** mutual TLS 1.3 with CA chain, SAN, CN-identity and CRL checks (NIST SC-8, SC-13, IA-3; ASVS V9). Availability under hostile peers (NIST SC-5).
- **Verification:** `ctest` 9/9 on Ubuntu 24.04, OpenSSL 3.0, g++ Release with -Werror. `test_mtls` 32/32, stable over 5 runs. Each bug was reproduced by the new test before its fix: SIGPIPE exit 141, recv hang (timeout 124), and the revoked-certificate checks fail with the CRL flag removed (30/32). OpenSSL comes from the distro; no live CVE lookup was performed.
## 2026-11-02 -- Accepted risk: two GCC -O3 diagnostics are warnings, not errors
- **Type:** accepted risk
- **CVE / CWE / advisory:** none
- **Severity:** n/a (build configuration)
- **Affected:** CMakeLists.txt `p2pgpu_harden()` (GCC only, when `P2PGPU_WERROR=ON`)
- **What changed:** added `-Wno-error=free-nonheap-object -Wno-error=stringop-overflow`. With -O3, GCC 13/14 (local) and 15 (ubuntu-latest CI) flag libstdc++ `std::vector` growth paths reached from correct code (`bytes.hpp` put_u8/put_u32 via `encode_activation`, `Lz4Compression::compress`), so the Linux build failed.
- **Why it is acceptable:** the flagged sites only push_back/resize a locally owned vector; there is no pointer arithmetic or manual free. Both diagnostics still print, every other warning still fails the build, and FORTIFY_SOURCE=3, stack protector and RELRO are unchanged. Re-evaluate on each compiler bump (TODO(security) in CMakeLists.txt).
- **Verification:** every runtime/src, runtime/tests and tools .cpp compiled with the CI flags (`-O3 -Wall -Wextra -Wpedantic -Werror`) on g++-13 and g++-14: 5 files failed before, 0 after. GCC 15 verified via GitHub Actions.
## 2026-11-02 -- mTLS transport: restore TLS error handling and enforce read deadline
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-754 (unchecked SSL_get_error result), CWE-400 (unbounded blocking read)
- **Severity:** n/a (pre-release; code did not compile with OpenSSL present, so no shipped binary was affected)
- **Affected:** runtime/src/mtls_transport.cpp
- **What changed:** `MtlsTransport::send`/`recv` again store the `SSL_get_error` result they branch on (it had been discarded, so the file failed to build wherever OpenSSL is found, e.g. the Linux CI runner). Added `<openssl/x509v3.h>` for `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`. `recv` now honors `recv_timeout_ms` via `poll()` (skipped while `SSL_pending` has buffered plaintext), matching `PlainTcpTransport`.
- **Why it is secure now:** WANT_READ/WANT_WRITE/ZERO_RETURN are distinguished from hard TLS failures (fail closed on the rest), the strict hostname-wildcard check stays in force (CWE-297), and a silent peer can no longer stall a worker indefinitely (NIST SC-5 resource availability).
- **Verification:** reproduced the CI errors with `g++ -std=c++20 -Wall -Wextra -Werror -fsyntax-only` (5 errors on the old file, 0 after). Full CMake build/ctest runs in GitHub Actions (sandbox could not fetch pinned deps). No mTLS-specific unit test exists yet: TODO(security) add a loopback handshake/timeout test.
## 2026-11-01 -- GPU backend configure checks fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-755 (no silent downgrade to CPU)
- **Severity:** n/a
- **Affected:** CMakeLists.txt, runtime/tests/gpu_option_configure.cmake, runtime/tests/test_inference.cpp
- **What changed:** CUDA/HIP options verify the full SDK (nvcc, cuBLAS / hip, hipblas, rocblas >= 6.1) before configuring; GPU smoke tests report Skipped (exit 77), never Passed, without a device/model. No new dependencies (llama.cpp pin unchanged, tarball SHA-256 re-verified).
- **Why it is secure now:** a misconfigured GPU request errors at configure/load time instead of running on a different backend.
- **Verification:** ctest 7/7 default and WITH_LLAMA (CPU) on Windows/MinGW; `gpu_option_configure` passed (SDK absent). GPU kernels NOT executed (no CUDA/ROCm SDK or hardware here). Live CVE lookup not performed.
## 2026-11-01 -- Optional llama.cpp dependency and GGUF inference adapter
- **Type:** hardening (new third-party dependency, opt-in)
- **CVE / CWE / advisory:** none known to the author; live CVE lookup NOT performed (see below). CWE-755, CWE-770, CWE-20, CWE-494
- **Severity:** n/a
- **Affected:** CMakeLists.txt, runtime/src/gguf_inference.cpp, include/p2pgpu/gguf_inference.hpp
- **What changed:** llama.cpp v0.8.0 (commit 8642541b255bfb5dc39cd351a178be09013a55d6, MIT) fetched only when `P2PGPU_WITH_LLAMA=ON`, tarball SHA-256 pinned (1688A167…53A4); no network features (OpenSSL/curl off, tools/server off). Untrusted GGUF validated by the bounds-checked parser before llama.cpp parses it; optional model SHA-256 pin; size/context/prompt/token bounds; prompt special-token parsing disabled; no backend fallback.
- **Why it is secure now:** supply-chain pin (SLSA/NIST 800-161 style) and fail-closed selection. llama.cpp itself parses model files in C++ and has had memory-safety advisories historically: treat models as untrusted, run with least privilege, keep llama.cpp updated. Residual risk accepted: crafted models that pass our pre-check can still reach llama.cpp parsing.
- **Verification:** configure/build/ctest 6/6 (default and WITH_LLAMA); sha256 of tarball computed locally. Run `osv-scanner`/GitHub Advisory lookup for llama.cpp before release.
## 2026-10-28 -- Initial secure-by-default design
- **Type:** hardening
- **CVE / CWE / advisory:** none; addresses CWE-20, CWE-130, CWE-190, CWE-294, CWE-345, CWE-770, CWE-841
- **Severity:** n/a (pre-release)
- **Affected:** runtime/include/p2pgpu/*
- **What changed:** length-before-allocation framing, overflow-checked tensor sizes, replay guards, bounded state,
  deny-by-default plan authorization, fail-closed verifier.
- **Why it is secure now:** worker-side enforcement per ADR-006; ASVS V4/V5 style validation at trust boundaries.
  This is NOT a compliance claim; formal assessment is required.
- **Verification:** `make test` (66 checks), ASan+UBSan run clean.
## 2026-10-28 -- Accepted risks (open)
- **Type:** accepted risk
- No authenticated/encrypted transport yet; CRC32 gives no authenticity. No real signature scheme; test verifier is
  INSECURE -- DEV ONLY. Do not deploy on untrusted networks until both are implemented.
## 2026-10-29 -- TCP data channel added (DEV ONLY transport)
- **Type:** hardening
- **CVE / CWE / advisory:** none; addresses CWE-400, CWE-119, CWE-319, CWE-294, CWE-209, CWE-362
- **Severity:** n/a (pre-release)
- **Affected:** runtime/include/p2pgpu/tcp_channel.hpp, runtime/src/tcp_channel.cpp, runtime/tests/test_runtime.cpp
- **What changed:** Added `Transport` abstraction (mTLS/AEAD swap-in), `PlainTcpTransport` (POSIX sockets,
  UNENCRYPTED, DEV ONLY), `CreditWindow` (credit-based backpressure), `Channel` (framed send/recv with credit
  consumption/grant). Bounded buffers, length-before-allocation, flow control, session-scoped channels.
- **Why it is secure now:** Credit window bounds in-flight data per channel (CWE-400). All socket I/O bounds-checked
  (CWE-119). Frame validation delegates to framing.hpp (magic, version, CRC, sequence replay, payload cap).
  Plaintext transport explicitly labeled DEV ONLY; `is_encrypted()` returns false so callers can gate on it.
  Error details never contain keys, peer IDs, or prompts (CWE-209).
- **Why it is NOT yet production-ready:** PlainTcpTransport provides no encryption/authentication. No reconnection
  logic. No read deadline enforcement on blocking sockets. Do not deploy on untrusted networks.
- **Verification:** Unit tests added to test_runtime.cpp. Not yet compiled —
  run `make test` when g++ is available.
## 2026-10-29 -- Ed25519 signatures + mTLS transport added (production crypto)
- **Type:** hardening
- **CVE / CWE / advisory:** none; addresses CWE-321, CWE-345, CWE-319, CWE-293
- **Severity:** n/a (pre-release)
- **Affected:** runtime/include/p2pgpu/ed25519_verifier.hpp, runtime/src/ed25519_verifier.cpp,
  runtime/include/p2pgpu/mtls_transport.hpp, runtime/src/mtls_transport.cpp
- **What changed:** Added `Ed25519Verifier` (libsodium-backed Ed25519 signature
  verification for signed execution plans) and `MtlsTransport` (OpenSSL TLS 1.3
  mutual authentication transport for worker-to-worker activation transfer).
  Both are fail-closed: unknown signer IDs and unverified certificates are rejected.
  Trusted keys and certificate paths come from pinned configuration, never hard-coded.
- **Why it is secure now:** Ed25519 provides strong data authenticity (CWE-345)
  via libsodium (NIST SC-13). mTLS provides encrypted and authenticated transport
  (CWE-319) with mutual peer authentication (CWE-293). Key management uses pinned
  trust configuration (CWE-321). Certificate chain, expiry, and optional CRL
  validation enforced.
- **Verification:** Unit tests added (unknown signer, bad signature length,
  invalid key hex). Not yet compiled — run `make test` with -DHAVE_SODIUM
  -DHAVE_OPENSSL and -lsodium -lssl -lcrypto when libraries are available.

## 2026-05 -- v0.2 hardening
- **Type:** hardening
- **CVE / CWE / advisory:** none claimed; CWE-20, CWE-190, CWE-125, CWE-409, CWE-770, CWE-345/294, CWE-297
- **Severity:** n/a (pre-release); no live CVE lookup performed -- deps pinned by SHA-256 (zstd 1.5.7, lz4 1.10.0, libsodium 1.0.20); run osv-scanner/trivy before release
- **Affected:** gguf.cpp, compression.cpp, tcp_channel.cpp, cluster_planner.cpp, control_plane.cpp, ed25519_verifier.cpp, mtls_transport.cpp
- **What changed:** bounds/overflow-checked GGUF v3; decompression-bomb caps before allocation; fatal framing errors (no resync); planner never exceeds tier VRAM; domain-separated, nonce-bound registration signatures; strict hex parsing; mTLS requires client cert + hostname match.
- **Why it is secure now:** fail-closed decoders with trailing-byte rejection; pinned trust keys; fuzz-style prefix tests.
- **Verification:** ctest 4/4 (137 + 248 checks + interop). **Accepted risk:** mtls_transport.cpp not compiled/tested (no OpenSSL); PlainTcp is DEV ONLY.

## 2026-11-01 - Backend selection fails closed
- **Type:** hardening; **CVE:** none (CWE-755, CWE-117)
- **What changed:** required-but-unusable GPU backend errors instead of silently using CPU; driver device names sanitized and bounded.
- **Verification:** ctest backend_selection (mock inventory); SDK paths not built/run.


## 2026-11-01 - Sharded inference protocol
- **Type:** hardening
- **CVE / CWE:** none; CWE-294/345/347/770
- **What changed:** signed per-message protocol, plan ledger, bounds; llama.cpp RPC rejected as unauthenticated/unencrypted.
- **Why secure now:** Ed25519 per message, plan auth, replay protection; plaintext only with dev opt-in. No confidentiality without mTLS (accepted risk).
- **Verification:** ctest sharded_inference (71 checks incl. tamper/replay/restart) passed.
