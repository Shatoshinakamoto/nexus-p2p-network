# Partial-row closure and residual tracker, part D (2026-12-12)

Owner, 2026-12-12: close the partial rows in the roadmap docs honestly. Method is the same as nexus-engine's
`docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md`. A row is marked `[x]` only when the work the row itself describes is
built and has evidence in the repo. Everything still missing is an unchecked `PRC-D-nn` item below, so a closed row
never hides work.

Kinds: **PC** = needs the owner's Windows PC; **BUILD** = code not written yet; **HW** = needs hardware the project
lacks; **OWNER** = needs an owner decision, deployment or credential.

Scope: `docs/roadmap/EMBODIED-NETWORK-PLAN.md`, `P2P-AI-Distributed/CPP/docs/TODO.md`,
`P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md`. No new code was written in this pass and no test was run: closures rest
on the tests and archived runs already cited in those docs (existence of the cited files and `HistoryTest` run
folders was checked; results were not re-run).

## P2P-AI-Distributed/CPP/docs/TODO.md

- [ ] PRC-D-01 (HW) Two-machine real-model run over the mTLS channel with one GPU per machine (S4, deferred by the
  maintainer): covers the TCP data channel, the head-side driver and the mTLS transport rows.
- [x] PRC-D-02 (BUILD) Wire `cluster_planner` into the gateway or runtime plan path; today only `test_runtime` calls it.
  Built 2026-12-12: `runtime/include/p2pgpu/cluster_runtime.hpp`, `runtime/src/cluster_runtime.cpp`, `runtime/tests/test_cluster_runtime.cpp`; `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build && ctest --test-dir build -R cluster_runtime`: 42 checks passed (plan authorized by `authorize_plan`, tamper and 11 fail-closed cases). Honest limit: no gateway process calls it yet.
- [x] PRC-D-03 (BUILD) Use the compression layer on the activation path (negotiated per session); today only tests call it.
  Built 2026-12-12: `framing.hpp` (type 13), `stage_protocol.hpp/.cpp`, cases in `runtime/tests/test_sharded.cpp`; `ctest --test-dir build -R sharded_inference` passed 132 of 132 checks (mock stages over loopback; zstd and lz4 round trip equals the reference, default off, refusal without announcement, 40 MiB bomb refused, relabelled type is BadSignature). Honest limit: not run over mTLS or on a real link.
- [x] PRC-D-04 (BUILD) Call the prompt verifier as messages climb the cluster ladder; today only tests call it.
  Built 2026-12-12: `climb_ladder` in `cluster_runtime.hpp/.cpp`, `runtime/tests/test_cluster_runtime.cpp`; `ctest --test-dir build -R cluster_runtime`: passed (drifted tier 2 stops the climb, advisory mode, order, size and responder-error cases). Honest limit: rungs are callbacks; no inter-cluster network transport exists.
- [ ] PRC-D-05 (HW) ROCm and CUDA stage builds on real hardware, and the 1-GPU vs 2-GPU benchmark (both already listed
  as open under "Native backend").
- [x] PRC-D-06 (BUILD) Hash and load the same open file so the model cannot be swapped between hash and load (TOCTOU,
  CWE-367; llama.cpp reopens the path today, see THREAT-MODEL.md Accepted Risks).
  Built 2026-12-12: `verified_model.hpp/.cpp`, `runtime/tests/test_verified_model.cpp`, wired into `gguf_inference.cpp` and `ggml_stage.cpp`; `ctest --test-dir build -R verified_model_toctou`: 26 checks passed (rename-over swap after the hash still reads the hashed inode; in-place rewrite detected). Honest limits: the llama.cpp-gated edits were not compiled (llama.cpp could not be fetched offline) and the Windows branch was not compiled; a writer can still rewrite the same inode in place.

## P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md

- [x] PRC-D-07 (BUILD) Private/trusted scheduling in the Python gateway (the Go gateway enforces it in Closed 2026-12-12 as obsolete: ADR-031 (2026-11-17) removed the Python gateway; the Go gateway enforces private/trusted scheduling (`trust.go`).
  `P2P-AI-Gateways/Go/internal/gateway/trust.go`, tests `TestTrust*`; this text said "not yet in Go", which is stale).
  Progress 2026-12-12: not built. The Python gateway was retired by ADR-031 (2026-11-17) and `P2P-AI-Gateways/Python`
  no longer exists, so there is nothing to add the filter to. Needs an owner decision: close as obsolete (Go is the
  only gateway and enforces trust) or restore the Python gateway. Stays open.
- [ ] PRC-D-08 (OWNER) Rotate every secret that was in the root `.env` committed once (commit 3a6d2fd); it stays in git
  history, so treat those values as known.
- [ ] PRC-D-09 (OWNER) Ship the security logs to an append-only store if tamper evidence is wanted (logs are not
  tamper-evident today).
- [x] PRC-D-10 (OWNER) Restore CI scans (`govulncheck`, `pip-audit`, `npm audit`, trivy). Closed 2026-12-26: all four and
  `cargo audit` passed in the job "Dependency scans and SBOM" of [run 51941691355](https://github.com/Shatoshinakamoto/nexus-p2p-network/actions/runs/51941691355) of 2026-12-26 on `main` (f66277201).

## Left partial (not built, so not closed)

Cancellation (`TODO.md`, "Cancellation (in-process Cancel frame handled; no network path yet)"): `StageHead::close`
does send a sealed Cancel frame and the tail handles it, but no test covers a caller-initiated mid-generation cancel
over the network with slot release, and the separate `[ ]` row "Token streaming, cancellation over network" is open.
The row itself is the open work.

`EMBODIED-NETWORK-PLAN.md` (16 rows). The built parts are the signed pack commons (EMB-40..42), the scope grammar
with lease fields and revocation check (`P2P-AI-Nodes/Go/embodiedscope`), the receipt-log verifier
(`P2P-AI-Nodes/Go/receiptlog`) and the pack reader (`embodiedpack`). The rows below describe network behaviour that is
not written, so they stay partial; the row text is the work item. Private master code stays in the private master repository.

- EMB-43 Remote hands: scope grammar done; node executor and gateway dispatch not written.
- EMB-44 Rehearsal service: design only; needs the EMB-43 executor first.
- EMB-45 Errand recipe commons: design only; needs a pack format change agreed with the nexus thread.
- EMB-47 Consent and identity: scope ids and revocation check done; master revocation list lives in the private master repository and
  voice consents and vault policies are not signed in this format yet.
- ENW-2 Body directory, ENW-3 Consensus skills, ENW-4 Split-knowledge errands, ENW-5 Witnessed done, ENW-7
  Accessibility gap reports, ENW-8 Exploration bounty board, ENW-9 One owner one body, ENW-11 Pack provenance,
  ENW-13 Receipt-backed reputation, ENW-14 Vocal and sound commons, ENW-15 Physical rehearsal: design only, no code.
- ENW-6 Lease and dead-man stop: lease fields exist in the scope; the executor that stops at a lapsed lease is not
  written (depends on EMB-43).
