# 14 · Runtime restructure, cross-repo execution plan, and software-only gains (Pass 6)

Date: 2026-12-04. Status: **Proposed / planning record** (no runtime code change in this commit).

This page turns the 2026-12-04 brainstorm request into concrete, testable work items across
`P2P-AI`, `nexus-engine`, `P2P-AI-IDE`, and the private master repository (with `arena-nexus-engine` used as
context only). It follows the project rule: **no hardware changes, no model-weight changes**.
All gains come from runtime execution, scheduling, routing, memory layout, context handling,
protocol/tooling, packaging, and operator UX.

Grounding already in this repo:
- [Brainstormed.md](Brainstormed.md) / D1-D30 / EV1-EV4.
- [01-runtime-math-and-throughput.md](01-runtime-math-and-throughput.md), [calculations.md](calculations.md),
  `scripts/capacity_model.py` (roofline, batching, recommend, ladder, Erlang C, pipeline, vote table).
- Nexus live path E1-E3 and open E0b/E4-E11 ([features/nexus-network-runtime-plan.md](../features/nexus-network-runtime-plan.md)).
- Multi-upstream M0-M1b and open M1c/M2-M12 ([features/multi-upstream-dev-orchestrators-plan.md](../features/multi-upstream-dev-orchestrators-plan.md)).
- Licence D29/D30 landed core (registry, flow, bridge, profile, detector, routing outcomes); UI/profile store still open.

## 1. What can improve without changing hardware or model weights

These are software-only levers. Each must be measured before becoming default (SSDF PW.8 / PW.9).

| Lever | Why it helps (mechanism) | Proof / guardrail | Primary repo |
|---|---|---|---|
| Continuous batching / slot packing | Amortizes weight reads across requests; raises aggregate tok/s when memory-bound. | D1 sweep `cpu_bench.py --parallel`; keep per-stream floor. No double model load. | P2P-AI |
| Prefix/KV reuse by content hash | Repeated system/tool/project prefix is prefill work done once; lowers TTFT and prompt tokens. | D9 working-set; hit-rate counter; no cross-tenant reuse without same hash+policy. | P2P-AI, nexus-engine |
| Mid-prompt / working-set context | "Infinite context" is a control problem: keep only relevant slices hot; evict/compress cold state. | D9 task success at equal token budget; cite selected slices. | P2P-AI |
| Tool-output distillation (MCP/tool cards) | Tool schemas/results dominate tokens; pass compact typed cards, not full verbose blobs. | Token-count before/after; same tool-call correctness. | P2P-AI, nexus-engine |
| Vision token budgeting | Downscale/tile/region-of-interest by task; send structured visual facts when enough. | Accuracy on fixed image tasks vs token cost. | nexus-engine |
| Engine-aware routing (auto/nexus/ollama) | Pick engine class by measured capability + parity + licence + capacity. | E2/E3 parity gate; no silent swap; refusal reasons recorded. | P2P-AI |
| Speculative small->large ladder | Cheap model drafts/filters; expensive model verifies/solves hard cases only. | D22 ladder table/eval set; cost and pass-rate. | P2P-AI |
| Tool-only sandbox nodes | Separate "can execute tools" from "can generate tokens"; schedule both. | D18/D19; no model required on tool node. | P2P-AI |
| Automatic cluster formation | Removes manual pool tuning; keeps shard sizes stable as volunteers join/leave. | D17 simulation + Erlang C sizing; off by default. | P2P-AI |
| Prebuilt artifact/cache lanes | Reuse build/test/container layers by digest; compile once, fan out. | Build minutes saved; digest-pinned inputs. | P2P-AI, the private master repository |

## 2. Runtime math (use as upper bounds, not promises)

The existing `scripts/capacity_model.py` already encodes the useful formulas; new runtime decisions
should consume measured inputs instead of fixed guesses.

- **Memory bandwidth roofline (decode):** `tok/s_upper ~= BW_bytes_s / bytes_per_token`. For
  weight-dominant decode, bytes/token is close to active weight bytes read per token; batch adds KV
  reads. `capacity_model.py:decode_tps_upper` is the reference.
- **KV footprint:** `KV_bytes = 2 * layers * kv_heads * head_dim * bytes * seq * batch`.
  Use node-reported `kv_bytes_per_token` (D2) instead of fixed 2.5% rule.
- **Parallel slots (same model, no second load):** one resident weight set + `S` KV caches.
  Feasible when `weights + sum(KV_i) + runtime_overhead <= budget`. This is memory packing, not
  model duplication.
- **Queueing (Erlang C):** for arrival rate λ and service rate μ per server, load ρ=λ/(cμ)<1.
  Use `erlang_c`/`servers_needed` for gateway/cluster sizing; measure λ/μ from real traces.
- **Pythagorean / Euclidean scoring:** normalize heterogeneous metrics (quality, latency, cost,
  energy, risk) to 0..1 and score by weighted distance to an ideal point. Keep weights explicit
  and replayable (EV-1 guardrail).
- **Gaussian / uncertainty:** treat benchmark points as noisy samples; keep mean and variance.
  Prefer a measured value with confidence interval over a single optimistic number.
- **Fibonacci / golden-step search:** use golden-section (already in `capacity_model.golden_probes`)
  for 1D parameter tuning (slot count, batch wait, cache budget) to reduce probe count.
- **Little's Law:** `L = λW` for in-flight requests; exposes hidden queue growth before OOM/timeout.
- **Amdahl/Gustafson view:** parallelize prefill, retrieval, tool execution, and verification;
  do not claim linear speedup for sequential decode.

## 3. "Assembly line" (Henry Ford) applied to LLM/runtime execution

The assembly line maps to staged, bounded, observable work — not to skipping verification.

Stations (each bounded, typed, fail-closed):

    [ingress] -> [plan/slice] -> [retrieve/context pack] -> [prefill/KV warm]
    -> [decode/execute tools] -> [verify/test] -> [repair loop] -> [commit/report]

Design rules:
- **Specialized stations:** planner, retriever, coder, tool runner, verifier, summarizer can be
  different model classes/routes.
- **Takt time:** set per-stage SLO budgets (TTFT, tool latency, verify latency); queue when budget
  exceeded instead of unbounded fan-out.
- **Interchangeable parts:** typed artifacts (prompt slice, tool card, diff, test result, evidence
  record) with schema versioning.
- **Quality gate at station:** fail closed (CWE-20/CWE-863) before promoting artifact downstream.
- **Small WIP:** cap in-flight jobs per node/cluster (existing slot/queue controls).

## 4. Quantum-mimicry on classical hardware (no quantum claim)

These are classical analogies only. They must not be described as quantum speedup.

| Analogy | Classical implementation | Safety/limit |
|---|---|---|
| Superposition | Keep K candidate plans/patches/routings in parallel sandboxes. | Bounded K; budgeted CPU/RAM. |
| Interference | Score candidates by tests/lint/policy; reinforce passing evidence, discard failing. | Deterministic evaluator is authority. |
| Measurement/commit | Only a verified candidate can be merged/returned as "done". | No silent auto-merge on failing checks. |
| Error correction | k-of-n redundant checks for critical decisions (route/licence/policy). | Record dissent; majority is not enough for security gates. |
| Annealing | Temperature/schedule for exploration early, greedy/verified late. | Fixed seeds/budgets for reproducibility. |
| Entropy trigger | Escalate to larger model only when uncertainty/conflict is high. | D22 ladder budgets. |

## 5. Mid-prompt / cogenerative / long-horizon flow

Goal: finish work larger than one prompt/context window with small local models where possible.

1. **State object:** goal, constraints, repo map, plan DAG, done/failed checks, artefact refs.
2. **Working-set selector:** choose top-N files/chunks by lexical+symbol+recency+failure signals.
3. **Mid-prompt injection point:** before each generation step, inject only selected state delta
   (not whole history). This is "mid-prompt" as a runtime control loop.
4. **Action loop:** propose -> apply in sandbox/worktree -> run tests -> capture error -> repair.
5. **Checkpoint:** persist state/events (NexusStore/flow events) so resume does not replay full chat.
6. **Stop conditions:** pass criteria met, budget exhausted, or human approval needed.

Security: tool outputs and retrieved text are untrusted data (prompt-injection surface); keep
system/policy channels separate from content; never execute model-suggested shell without policy.

## 6. Nexus-engine / .nxm / tool & vision token reduction

Concrete Nexus-facing work (details in nexus-engine roadmap/docs):
- **Middleware/adapter mode:** present Nexus as an engine class behind existing Ollama/flow APIs.
- **Format path:** import GGUF/safetensors/ONNX/Ollama manifests into `.nxm` where converter/parity
  exists; refuse unsupported conversions with explicit reason.
- **No silent quality loss:** parity/eval gate before "nexus" is advertised as equivalent.
- **MCP token reduction:** schema cards, lazy tool expansion, tool-result summarisation, dedupe.
- **Vision token reduction:** tile/ROI selection, perceptual hash cache, structured visual summaries.
- **GPU safety:** follow `docs/security/gpu-safety-rules.md` — no GPU work without operator
  confirmation; no `Instance::default()`/`Backends::all()`/OpenGL/`Maintain::Wait` in new code.

## 7. Network/gateway orchestration (P2P-AI)

- Advertise engine class/capabilities (`ollama`, `nexus-proxy`, future `nexus-native`) and model
  licence/format evidence.
- Scheduler inputs: measured ETA, KV fit, queue depth, engine parity, licence decision, trust.
- Mixed fleet policy: hard/long-context/high-value jobs prefer parity-proven Nexus lanes; small
  interactive jobs can use fast bruteforce Ollama lanes.
- Tool-only nodes: node advertises `sandbox/tools` capability without model; planner pairs it with
  model node via run grant and sync fabric (D18/D19).
- Auto clustering: bounded shard/cluster manager (D17) with explicit max size and churn dampening.

## 8. Repo split and private frontend (the private master repository)

- Keep public P2P-AI as the protocol/gateway/node public release surface.
- The private master repository consumes public gateway module; do not fork protocol logic.
- Private adds: master admin UI, routing studio, run explorer, policy/licence/profile editors,
  operator audit views. No secrets in docs.
- P2P-AI-IDE remains public product; private fork only after explicit release/maintainer decision.

## 9. Security & source audit (this pass)

Code audit scope (2026-12-04, local): `internal/licence/*`, `internal/gateway/routing_profile.go`,
`internal/gateway/models_catalog.go`, `internal/flow/licence_*`, and this doc set.

Checks performed:
- `cd P2P-AI-Gateways/Go && go test ./internal/licence ./internal/gateway ./internal/flow -count=1` (pass).
- `cd P2P-AI-Gateways/Go && go vet ./internal/licence ./internal/gateway ./internal/flow` (pass).

Findings/notes:
- **No unsafe package / no shell execution / no deserialisation of untrusted binaries** in the
  audited licence/routing path; inputs are JSON with strict field allow-lists and size/length caps.
- **Fail-closed preserved:** unknown licence, invalid profile key, incompatible/conflicting
  constraints, or missing evidence do not route.
- **CVE status:** no live dependency CVE scan was run in this session. Do not claim "CVE-free".
  Run before release: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .`;
  from repo root `trivy fs --scanners vuln,secret,misconfig .` (or approved equivalent).

## 10. Next concrete implementation queue

1. Finish D29/D30 profile-store end-to-end wiring (desktop/web checkbox producers are mounted; web `lib/licence.ts` reconciled to Go registry 2026-12-05; still need per-project profile persistence that re-sends the produced block into project/flow (desktop equivalent pending). **CI mirror sync-check landed 2026-12-05** (`scripts/licence_mirror_sync_check.py` + `scripts/test_licence_mirror_sync_check.py`, wired into the CI `scripts` job; authoritative = in-repo Go registry, nexus JSON cross-check when the sibling repo is present or `--require-nexus`)).
2. D31 (gateway manifest gate landed 2026-12-05): runtime licence manifest conjunction is enforced in `internal/licence` (`LicencePoolDenied`, `Candidate.Manifest`, `evaluateManifest`, bounded/scrubbed, synthetic merge-inheritance test). Remaining D31 work: NEXUS-owned authoritative per-component licence emission across formats (GGUF/safetensors/ONNX/PyTorch/Ollama manifests/blobs/`.nxm` v2/v2.1 composites/merged adapters), aggregate AND-of-required-parts stamping for merges, end-to-end manifest population into gateway candidates, and CI mirror sync-check (landed 2026-12-05 for the three consumer mirrors + Go registry).
3. Add engine-aware routing profile execution tests (E2 lane + licence lane + refusal order).
3. D2 node-reported `kv_bytes_per_token`; D1 parallel sweep harness evidence on owner machine.
4. D18 tool-only node advert + gateway pairing contract (no model required).
5. D17 cluster simulation + bounded auto-cluster manager behind feature flag.
6. Nexus `.nxm` import parity matrix and token-reduction benchmark harness (nexus-engine).
7. The private master's routing studio skeleton consuming public profile schema (private repo).
