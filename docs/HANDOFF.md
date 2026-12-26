# Session handoff: in-flight work and how to pick it up

<!--
  Purpose: let a new agent session (in P2P-AI or in the private master repository) continue earlier work immediately, without the
  earlier chat. Chats are not shared between sessions; this file, the git history and the linked pages are.
  Every session that leaves work in flight adds or updates an entry here and keeps the "Open next" list true.
  Trust boundaries: none (documentation). Never put secrets, tokens, private hostnames or key material here:
  this repository is planned to become public (brainstorm/06 section 5).
-->

**How to use this file.** Start a new session with the prompt in [the next section](#prompt-for-a-new-session). The
agent reads this file, checks the "Open next" list against the repository, picks the first open item that is not
blocked, and updates this file before it ends.

**Rules for every session:**
* Keep each entry short: state, evidence and next steps.
* Detail lives in the linked pages, in [DECISIONS.md](DECISIONS.md), in [MASTER-TODO.md](MASTER-TODO.md) and in
  [`NEXT_TODO.md`](../NEXT_TODO.md).
* Mark an item done only with evidence: a commit, a pull request, or a `HistoryTest/runs/...` id.

## Prompt for a new session

Copy one of these into the new session.

**In P2P-AI:**

> Continue the work recorded in `docs/HANDOFF.md`. If the branch `arena/ba6119b1-p2p-ai` (pull request #658
> https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/658; Pass 5 was #657, already merged) is not merged into your base yet, fetch it first: `git fetch origin arena/ba6119b1-p2p-ai`, then read its
> files with `git show origin/arena/ba6119b1-p2p-ai:docs/HANDOFF.md`. Check the "Open next" list against the
> repository, tell me what is done and what is next, then do the first unblocked item. Follow CLAUDE.md and
> AI_INSTRUCTIONS.md. Update `docs/HANDOFF.md`, the TODO lists and the CHANGELOG before you finish. Private code lives
> only in the private master repository, never in this public one.

**In the private master repository** (the agent must also be able to read the public repository):

> Read `docs/HANDOFF.md` and `docs/brainstorm/06-repo-split-private-master.md` and
> `docs/brainstorm/08-private-frontend-and-routing-studio.md` in Shatoshinakamoto/nexus-p2p-network (branch
> `arena/ba6119b1-p2p-ai` if it is not merged). First list what is already in this repository (ADR-032 phase 3:
> registry, root-hub Compose deploy, copied `decentralized/` code). Then plan RS-2: `cmd/master-gateway` on the
> public gateway's extension package, and the admin frontend skeleton. Do not copy member-side code here; it stays
> public (brainstorm/06 section 2). Record progress back in P2P-AI's `docs/HANDOFF.md` through a pull request
> there.

## Entries (newest first)

### 2026-12-05: NEXUS-node restructure NR-1..NR-4 (engine lanes, engine routing, routing modes, auto clusters)

### 2026-12-04: Pass 10, license-aware routing planned; reference rules built (same branch, PR #658)

**State.** The design and its reference rules are done and tested. The gateway, API and UI are proposed. The
maintainer asked for requests that carry the project's license, a checkbox multi-select of acceptable model licenses
(like an effort selector), automatic license detection, and routing that never passes work to a conflicting model.
**Open next below is the current list**; it replaces Pass 9's list, adding items 2, 3 and 4 and closing the A10 gap
(D63).

**What Pass 10 added** (ADR-056, proposed; [brainstorm/14](brainstorm/20-license-aware-routing.md)):

| Item | Where | Evidence |
|---|---|---|
| Reference rules: 11 restriction bits per model license; project policy from an SPDX expression (bounded parser); `allowed ⇔ group ticked ∧ (bits & forbidden) = 0`; every stage of a job must pass; M/M/1 cost of a narrower policy | `scripts/license_policy.py` | `HistoryTest/runs/2026-12-04_032953Z_license-policy_3a0bcdd` (25 tests); 5/5 mutants killed |
| Golden tables: 21 models × 8 presets, multi-stage jobs, capacity, detection margin, this repository detected | `docs/brainstorm/license-matrix.md` (generated) | regenerate with the command in `docs/commands/license-policy.md` |
| Project detection: manifests, SPDX headers, text scored by min(word-set, bigram) Dice ≥ 98 with a 2-point margin. 45/47 choosealicense.com licenses named, 0 wrong; AFL/OSL go back to the user | same script | license-matrix §5 |
| Page 20 (D53–D63), ADR-056, command page | `docs/brainstorm/`, `docs/DECISIONS.md`, `docs/commands/license-policy.md` | — |

**Key facts for the next session:**
- **License belongs to the tag/digest, not the family.** Qwen2.5 0.5B, 7B and 14B are Apache-2.0, while Qwen2.5 3B
  and Qwen2.5-Coder 3B are the non-commercial Qwen Research license.
- **Finding L-F1:** `deploy/ollama-models.json` and `P2P-AI-Web/TypeScript/src/lib/seed.ts` ship those 3B models.
- **MNPL forbids hosted serving even free of charge,** so a `NO_HOST` model never runs on a shared network.
- **No reviewed model license claims rights in outputs,** so the project license sets defaults and a strict-open
  suggestion, not blocks. Strict-open would keep 43 % of models on the reference table.
- **Hooks for P1/P2:**
  - `CatalogModel` (`models_catalog.go:92`);
  - `plan()` (`server.go:2191`);
  - the side models in `config.go:243/348/351`;
  - the `requiredTrust` pattern (`trust.go:114`).

**Open next** (current list, in order):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-053 and ADR-056. ADR-054 and ADR-055 are built; review
   them like code. **Review every model license entry** in `scripts/license_policy.py` (`MODELS`; "family rule"
   rows were not re-read).
2. ☑ **ADR-056 P1 (built 2026-12-08, [features/licence-routing.md](features/licence-routing.md) 9.8):**
   - catalog `license`, `license_bits` and `training_data` from a reviewed `deploy/model-licenses.json`;
   - `NO_HOST` refused at load on shared gateways;
   - receipt headers;
   - a Go table test that reproduces license-matrix §2 (queue row 26);
   - fix **L-F1** (annotate or replace the 3B models).
3. ☐ **ADR-056 P2:**
   - request policy (headers and `p2p.license`), narrow-only, as with `X-P2P-Trust`;
   - 403 `license_conflict`;
   - filter the side models, tiered drafts, `auto`, failover and federation;
   - then P3 (the web project form block plus client detection) and P4 (gateway classification of Ollama license
     layers).
4. ☐ **D63 (A10):** forward `top_p`, `top_k`, `seed` and `stop` to attached nodes (`node_attach.go` maps only three
   options); update NODE-SPEC's option list.
5. ☐ **A1 live:** run the node on the PC against a remote VPS gateway; per-job tok/s should be ≥ 95 % of local decode.
   This is queue row 24. Archive the run in HistoryTest.
6. ☐ **D52:** port A1 and A9 to the Python, TypeScript, Rust and C++ nodes (NODE-SPEC now says "should").
7. ☐ **Upstream asks to nexus-engine (ADR-054 U1–U3).** Then bump `nexus_ref`.
8. ☐ **Pass 8 live check** against a real `nexus-proxy` at `a8fd0d7`.
9. ☐ **D43 experiment** (queue row 22), then ADR-050 prefix affinity.
10. ☐ **ADR-038 E5** (engine-aware scoring), then G5 and G6. D50 (Hedge inside `auto`) fits here.
11. ☐ **Port the mirror's changes** to the real private master repository from branch `arena/ba6119b1-p2p-ai` (not merged here).
12. ☐ **ADR-048 rest:** A2 ctx buckets, then gateway ctx affinity; A6 result copy on request.
13. ☐ **ADR-053 step 4:** look for map resets and per-address IPv6 keys in the gateway's limiters and caches.
14. ☐ **Experiments 1 and 2**; **`BenchmarkRank1024`**, then ADR-051 R-1 and R-2; queue rows 21, 23 and 25.
15. ☐ **ADR-049 and ADR-050** after trace replays; **RS-1 / R-3 package seams**, then RS-2a–d.
16. ☐ **Pass 7 leftovers:** the private SECURITY-LOG entry for the routing studio; the per-/64 note in
    `docs/master-registry.md` in the private master repository.
17. ☐ **RS-5 hard gate** before going public (delete the mirror and the zip and remove them from history).
18. ☐ **Merge PR #658 into `main`.**

### 2026-12-04: Pass 9, node streaming and cancel built; brainstorm page 19 (same branch, draft PR #658)

**State.** Done and tested in Go and Python. The maintainer re-sent the Pass 5 brief. This pass continued it: it built
the two cheapest, largest audit findings and extended the brainstorm with page 19. **Open next below is the current
list**; it replaces Pass 8's list.

**What Pass 9 added** (ADR-055; [brainstorm/13](brainstorm/19-serving-phases-energy-and-queues.md)):

| Item | Where | Evidence |
|---|---|---|
| A1: per-job token sender (first token alone, ≤ 512 tokens and ≤ 16 KiB encoded per event); mock at 100 ms: 78 → 165 tok/s | node `executor_sender.go`, `executor.go` | `HistoryTest/runs/2026-12-04_010415Z_node-go_fea64e6`; `executor_stream_test.go` |
| A9: per-job context; cancel and shutdown close the backend request during prefill (30 s → 0.2 s) | node `executor.go`, `ollama.go` (`StreamCtx`), `nexus_backend.go` | same run; `TestCancelReachesPrefill`, `TestShutdownStopsJobsStuckInOllama` |
| Gateway: `/v1/node/events` body floor of 64 KiB for authenticated peers | gateway `node_attach.go` | `2026-12-04_010511Z_gateway-go_fea64e6`; `TestNodeEventBodyFloor` |
| NODE-SPEC 3.3 "Token batching"; §11 cancel and shutdown wording | `P2P-AI-Nodes/spec/NODE-SPEC.md` | — |
| Page 19 (D43–D52) and calculations §18–23 (`agent`, `migrate`, `queue`, `sketch`, `energy`, `hedge`) | `docs/brainstorm/`, `scripts/capacity_model.py` | `2026-12-04_010723Z_capacity-model_fea64e6` (48 tests) |

**Open next** (Pass 9 list, superseded by Pass 10's list below):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-053. ADR-054 and ADR-055 are built; review them like
   code.
2. ☐ **A1 live:** run the node on the PC against a remote VPS gateway; per-job tok/s should be ≥ 95 % of local decode.
   This is queue row 24. Archive the run in HistoryTest.
3. ☐ **D52:** port A1 and A9 to the Python, TypeScript, Rust and C++ nodes (NODE-SPEC now says "should").
4. ☐ **Upstream asks to nexus-engine (ADR-054 U1–U3).** Then bump `nexus_ref`.
5. ☐ **Pass 8 live check** against a real `nexus-proxy` at `a8fd0d7`.
6. ☐ **D43 experiment** (queue row 22): drafting on/off × prefix affinity on/off on one recorded agent run. Then
   ADR-050 prefix affinity, the lever page 19 §2 ranks first.
7. ☐ **ADR-038 E5** (engine-aware scoring), then G5 and G6. D50 (Hedge inside `auto`) fits here.
8. ☐ **Sync the mirror back** to the real private master repository.
9. ☐ **ADR-048 rest:** A2 ctx buckets, then gateway ctx affinity; A6 result copy on request.
10. ☐ **ADR-053 step 4:** look for map resets and per-address IPv6 keys in the gateway's limiters and caches.
11. ☐ **Experiments 1 and 2**; **`BenchmarkRank1024`**, then ADR-051 R-1 and R-2; queue rows 21 and 23 (D47).
12. ☐ **ADR-049 and ADR-050** after trace replays; **RS-1 / R-3 package seams**, then RS-2a–d.
13. ☐ **Pass 7 leftovers:** the private SECURITY-LOG entry for the routing studio; the per-/64 note in
    `docs/master-registry.md` in the private master repository.
14. ☐ **RS-5 hard gate** before going public (delete the mirror and the zip and remove them from history).
15. ☐ **Merge PR #658 into `main`.**

### 2026-12-04: Pass 8, P2P-AI ↔ NEXUS Engine compatibility (same branch, draft PR #658)

**State.** Done and tested in Go (Go 1.27.4 from PyPI `go-bin` in the sandbox; first Go runs on this branch). Scope
set by the maintainer: compatibility, communication and API use between P2P-AI and nexus-engine only. The NEXUS
Desktop work (Develop tab, routing designer, CLI) is **out of scope here**: it lives in another repository. Its "Open
next" list is superseded by Pass 9's list above.

**What Pass 8 added** (ADR-054; guide [features/nexus-model-engine.md](features/nexus-model-engine.md) §2.1):

| Item | Where | Evidence |
|---|---|---|
| C1: node knows the proxy's C8 limits (`nexus_max_*`, optional handshake `limits`), local admission, busy handshake keeps state | node `nexus_backend.go`, `httpc.go`, `config.go`; entrypoint `P2P_NODE_NEXUS_MAX_TOKENS`; `compose.nexus.yml` | `HistoryTest/runs/2026-12-04_002149Z_node-go_87674d6`, `2026-12-04_002543Z_entrypoint_3ec25b6` |
| C2: token ledger `nexus_tokens` → `p2p_gateway_nexus_prompt_tokens_total` | node `nexus_backend.go`, `executor.go`; gateway `node_attach.go`, `metrics.go`, `server.go` | node run above; `2026-12-04_002249Z_gateway-go_87674d6` |
| C3: tool requests skip `nexus-proxy` nodes without `tool-calls-out`; admin `nexus_features` | gateway `node_model_engine.go`, `server.go`, `core.go` | gateway run above |
| C4: caps re-sent on version/features/limits change (G1); 501 per request (G3) | node `nexus_backend.go`, `node.go` | node run above |
| Contract file and two-sided checker | `deploy/nexus/profile-contract.json`, `scripts/nexus_profile_contract.py` | `2026-12-04_002529Z_nexus-contract_87674d6` (matches nexus-engine `a8fd0d7`) |
| Docs: ADR-054, NODE-SPEC 3.3 (`prompt_eval_count`, `nexus_tokens`) and §10 keys, command and file pages, metrics page | `docs/` | — |

**How to get Go in a new sandbox** (no Go tarball access): `pip install go-bin==1.27.4`, then a `-modfile` copy of each
`go.mod` that maps `golang.org/x/{sys,crypto,net}` and `go.uber.org/{atomic,mock}` to their `github.com/golang/*` and
`github.com/uber-go/*` mirrors and `go.yaml.in/yaml/v3` to a local clone of `github.com/yaml/go-yaml` v3.0.6;
`GOPROXY=direct GOSUMDB=off GOFLAGS=-mod=mod`. Gateway tests need a writable `/data`. Never edit the real `go.mod`.

**Open next** (current list, in order):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-053; ADR-054 is built (review it like code).
2. ☐ **Upstream asks to nexus-engine (ADR-054 U1–U3),** in that repository: send `limits{}` in the handshake; keep
   the handshake out of the concurrency cap; teach `verify_p2p_advert` ADR-039 `role`/`open_slots` and document
   `mac` ↔ `macos`; run `scripts/nexus_profile_contract.py check --nexus-src .` in its CI. Then bump `nexus_ref`.
3. ☐ **Pass 8 live check:** run `TestNexusLiveProxy` plus one ledger and one over-limit call against a real
   `nexus-proxy` at `a8fd0d7`; archive in HistoryTest.
4. ☐ **ADR-038 E5 (engine-aware scoring)** using `p2p_gateway_nexus_prompt_tokens_total` as the input; G5 (`p2p.stage`
   tool cards) and G6 (engine choice for plain inference) after it.
5. ☐ **Port the Pass 7 private changes** (P7-S2, P7-F2, routing studio) from branch `arena/ba6119b1-p2p-ai`, folder
   the folder with the mirror of the private repository, into the real private master repository; that mirror was not merged here.
6. ☐ **ADR-048, node only** (Go now runs in the sandbox, see above): A1 one sender goroutine per job, A9 per-job
   context into `Ollama.Stream`, A6 result copy on request. Prefer page 17 R-4 `jobstream`.
7. ☐ **ADR-053 step 4:** grep the gateway's limiters and caches for map resets and per-address IPv6 keys, then apply
   evict-or-refuse with a fill test (Go is available now).
8. ☐ **A2 ctx buckets**, then gateway ctx affinity.
9. ☐ **Experiments 1 and 2**; **`BenchmarkRank1024`**, then ADR-051 R-1 and R-2; queue row 21 (ADR-052).
10. ☐ **ADR-049 and ADR-050** after trace replays; **RS-1 / R-3 package seams**, then RS-2a–d.
11. ☐ **Pass 7 leftovers:** private SECURITY-LOG entry for the routing studio; the per-/64 note in
    `docs/master-registry.md` in the private master repository.
12. ☐ **RS-5 hard gate:** before P2P-AI goes public, delete the folder with the mirror of the private repository and the uploaded zip of the private master repository
    **and** remove them from history (`git filter-repo ... --invert-paths`), then run the history and secrets scan.
13. ☐ **Merge PR #658 into `main`.**

### 2026-12-03: Pass 7, the private master repository's code read and changed through a local mirror (same branch, draft PR #658)

**State.** Done and tested in TypeScript and Python. Go is still not available in the sandbox. The private
repository's code now sits in this repository at the folder with the mirror of the private repository, imported from the maintainer's
the uploaded zip of the private master repository (commit `bcbec64`), because the Arena GitHub app gets HTTP 403 on the real repository.
**Update 2026-12-05:** the mirror of the private repository from PR 658 was **not merged** into public P2P-AI (maintainer's decision 2026-12-05); its changes stay on branch `arena/ba6119b1-p2p-ai` until ported to the real private master repository. Its "Open next" list is superseded by Pass 8's
list above.

**What Pass 7 added:**

| Item | Where | Evidence |
|---|---|---|
| Local mirror of the private master repository, export-ignored, kept out of the docs bundle | the folder with the mirror of the private repository, `.gitattributes`, `scripts/build_docs_bundle.py` | secret scan on import; LOCAL-MIRROR.md |
| P7-S1: directory and registry believe forwarded client addresses only from trusted proxies | `decentralized/directory/src/client_ip.ts` (same file in the registry) | directory 24/24 `HistoryTest/runs/2026-12-03_233011Z_directory_df710fd`; registry 34/34 `HistoryTest/runs/2026-12-03_233030Z_master-registry_df710fd` in the private master repository |
| P7-S2: Stuns probe pacing never flushed (private) | `master/registry/src/stuns.ts` in the private master repository | test fails on the old code |
| P7-S3: rendezvous budget never cleared; IPv6 /64 is one source | `rendezvous.ts`, `client_ip.ts` `rateKey` (both repos) | test fails on the old code (reverted locally to check) |
| P7-F2: private protocol pin `29eced7` → `0a0ef43`, with a drift test | `master/PROTOCOL_PIN` in the private master repository, `registry/tests/protocol_pin.test.ts` | `bad_shape` with the old pin |
| Routing studio (Routing tab, dry run, no network) | `master/web/src/{routing.ts,pages/RoutingStudio.tsx}` in the private master repository, `docs/master-routing-studio.md` | web 70/70 `HistoryTest/runs/2026-12-03_233132Z_master-web_df710fd` in the private master repository, `tsc` clean, build OK |
| Ladder Markov chains, classifier cost; calculations.md §17 | `scripts/capacity_model.py` (`yoyo`) | 40/40 `HistoryTest/runs/2026-12-03_233018Z_docs_df710fd` |
| Audit page; ADR-052 (climb from per-class best start), ADR-053 (evict or refuse, never clear); D39–D42; queue row 21; page 08 default changed | [brainstorm/12](brainstorm/18-private-master-audit-and-routing-studio.md), [DECISIONS.md](DECISIONS.md) | — |

**Open next** (Pass 7 list, superseded by Pass 8's list above):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-053.
2. ☐ **Port the mirror's changes** to the real private master repository from branch `arena/ba6119b1-p2p-ai` (the mirror was
   not merged into public P2P-AI, 2026-12-05).
3. ☐ **ADR-048, node only, the first Go code** (unchanged from Pass 6 item 2): A1 one sender goroutine per job, A9
   per-job context into `Ollama.Stream`, A6 result copy on request. Prefer page 17 R-4 `jobstream`.
4. ☐ **ADR-053 step 4 (needs Go):** grep the gateway's limiters and caches for map resets and per-address IPv6
   keys, then apply evict-or-refuse with a fill test.
5. ☐ **A2 ctx buckets**, then gateway ctx affinity.
6. ☐ **Experiments 1 and 2** (D2 KV accounting and D36 `q8_0`; D1 `--parallel` sweep and A7).
7. ☐ **`BenchmarkRank1024`**, then ADR-051 R-1 and R-2.
8. ☐ **Queue row 21 (ADR-052):** measure per-attempt overhead and "previous task's class" accuracy from `route`
   records; replay through `capacity_model.py yoyo`.
9. ☐ **ADR-049 and ADR-050** after trace replays.
10. ☐ **RS-1 / R-3 package seams**, then RS-2a–d (page 18 §5) in the private web app and gateway.
11. ☐ **RS-5 hard gate:** before P2P-AI goes public, delete the folder with the mirror of the private repository and the uploaded zip of the private master repository
    **and** remove them from history (`git filter-repo ... --invert-paths`), then run the history and secrets
    scan.
12. ☐ **Merge PR #658 into `main`.**


### 2026-12-03: Pass 6, brainstorm deepened (same branch, draft PR #658; Pass 5's #657 is merged)

**State.** Docs and the offline script are finished. No Go code was changed, because there is no Go toolchain in
the sandbox. This pass added a line-level source audit, new research and a restructure plan. **Open next below is
the current list**; it replaces Pass 5's list, which is kept for history.

**What Pass 6 added:**

| Item | Where |
|---|---|
| Hot-path audit A1–A9 (streaming cap, ctx reload thrash, mixed-model speed score, tier-first sort, serial section, duplicate result, slot coupling, cancel not reaching prefill) and prefix affinity | [brainstorm/09](brainstorm/15-source-audit-hot-path.md) |
| Rotation quantization and rotated KV, MPO compression, operation sets, session migration, EP and model merging | [brainstorm/10](brainstorm/16-quantum-gates-tensor-networks-and-evolution.md) |
| Restructure: registry facade, routing snapshot, package seams, node `jobstream` | [brainstorm/11](brainstorm/17-restructure-registry-snapshot-and-packages.md) |
| `capacity_model.py` commands `stream`, `kvfmt`, `tensor`, `prefix`; calculations.md §13–16; 32/32 tests, `HistoryTest/runs/2026-12-03_225701Z_docs_d48eb1e` | `scripts/`, [calculations.md](brainstorm/calculations.md) |
| Proposed ADR-048 to ADR-051 | [DECISIONS.md](DECISIONS.md) |
| D31–D38, EV-5, EV-6, queue rows 16–20 | [brainstorm/Brainstormed.md](brainstorm/Brainstormed.md) |

**Open next** (Pass 6 list, superseded by Pass 7's list above; the line numbers are at commit e5e7b4e):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-051.
2. ☐ **ADR-048, node only, the first code to write** (needs Go):
   * A1: one sender goroutine per job (`executor.go:472`, `node.go:140`, `:277`);
   * A9: a per-job context into `Ollama.Stream` (`ollama.go:376`, `:378`), cancelled from `Executor.Cancel`;
   * A6: the result copy only on request.

   Prefer the single `jobstream` type of page 17 R-4. Test against a fake gateway with 100 ms delay (page 15 §8).
3. ☐ **A2, ctx buckets** (`node_attach.go:1336` → `ollama.go:360`), then gateway ctx affinity.
4. ☐ **Experiment 1 (D2):** node-reported `kv_bytes_per_token`; also D36 `q8_0` KV with that accounting.
5. ☐ **Experiment 2 (D1):** `cpu_bench.py --parallel` sweep; A7 couples `max_concurrent_jobs` to
   `OLLAMA_NUM_PARALLEL` in `setup.sh`.
6. ☐ **`BenchmarkRank1024`**, then ADR-051 R-1 (registry facade with a CI grep guard on `.Reg.mu`) and R-2
   (snapshot).
7. ☐ **ADR-049 and ADR-050** (`B_eff` score, tier spill, prefix affinity), after trace replays.
8. ☐ **RS-1 / R-3 (public package seams)**, then RS-2 in the private master repository. RS-2 is blocked on repository access.
9. ☐ **Experiment 3 (D6 `eta` probe)** and the remaining queue: D9, D14, D17, D22, D19, EV-1, EV-5, D4.
10. ☐ **RS-5:** history and secrets scan before going public.
11. ☐ **Merge PR #658 into `main`.** (✅ PR #657, Pass 5, was merged as `cd7848b8`.)


**State.** Built and on `main`, opt-in (off by default). Plan, status of every ask and the next items (NR-5..NR-14):
[restructure/NEXUS-NODES-RESTRUCTURE.md](restructure/NEXUS-NODES-RESTRUCTURE.md). Feature page:
[features/engine-routing-and-auto-clusters.md](features/engine-routing-and-auto-clusters.md).

**Facts a new session needs:** the tier stays `Node.Cluster`; the automatic cluster is the separate label
`Node.Shard`, so tier routing and federation tier names are untouched. Engine routing runs only in the chat path
(`server.go`, after plan() and the hub block); agent runs keep `preferNexusInCluster` until NR-5. The licence thread
owns `internal/licence`, the routing_profile licence lane and model_info; keep out of them.

**Open next:** NR-5 (until-solved and policies on agent runs), NR-6 (shard-aware routing), NR-8 (native lane, PC).

### 2026-12-03: licence selection, auto-detection and licence-based routing (D29/D30, page 12)

**State.** Design only — nothing built, no Go code changed. The page and every index were updated and
the docs bundle was rebuilt.

**What exists:**

| Item | Where | Evidence |
|---|---|---|
| Licence selection, auto-detection and licence-based routing design (D29/D30) | [brainstorm/12-license-selection-and-routing.md](brainstorm/12-license-selection-and-routing.md) | 24 KB, 12 sections |
| Brainstorm index: D1–D30, experiment queue items 14–15 | [brainstorm/Brainstormed.md](brainstorm/Brainstormed.md) §7c and §9 | — |
| Topic pages 01–12 (page 12 is licences) | [brainstorm/](brainstorm/) | — |
| Proposed ADR-046 (selection and detection) and ADR-047 (licence-based routing) | [DECISIONS.md](DECISIONS.md) | — |
| Index, TODO and changelog entries | [README.md](README.md), [MASTER-TODO.md](MASTER-TODO.md), [CHANGELOG.md](CHANGELOG.md) | — |

**Key design points a new session must not lose:** the end user picks accepted licences as checkboxes
per project and per request, and a request may **narrow** the set, never widen it; detection is layered
(signed UMD → NEXUS component record → GGUF/safetensors/Ollama metadata as evidence → licence file
at a commit → `unknown`), and the whole SPDX expression is kept as evidence, so an unmapped part
surfaces as `unknown` rather than silently becoming permissive. Routing emits five outcomes —
`routed`, `licence_denied`, `licence_conflict`, `licence_unknown`, `no_licence_compatible` — and an
incompatible model is never substituted in. The built-in conflict rule mirrors nexus-engine's
UNX-SR-22 (unknown plus a named requirement refuses; both `commercial-allowed` and `non-commercial`
refuses) and is not configurable away per request. `p2p.model_engine` keeps its exact contract, and
`served_model_engine` still exposes only the engine kind, never node names.

**Facts a new session needs:**
* The gateway drops the node's `license` field on purpose (`sanitizeModelInfo` allow-list in
  `P2P-AI-Gateways/Go/internal/gateway/node_model_info.go`, and `api_models.go`'s CWE-200 comment),
  so detection must read the signed UMD or weight metadata, not `/api/show` on the gateway.
* `docs/files/licence-policy.md` is **dependency-only** and was deliberately scoped out of this design;
  do not describe per-model licensing as existing.
* The UMD's `licence` object carries only `spdx` + `redistribution` — exactly the gap page 12 fills.
* `nexus-engine` holds the proven vocabulary and aggregation: `registry/unx-license-flags.json`
  (17 licences, 11 flags) and `nexus_detect::license_aggregate` (most-restrictive union, `unknown`
  never permissive). Reuse it rather than reimplementing; UNX-SR-22 is the reference conflict rule.
* P2P-AI-main is **not a git repository** (`git rev-parse` → "fatal: not a git repository"), so none
  of the above is committed; the owner commits with their own tooling.

**Open next** (in order; ✅ means done, with evidence):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-047. Each item below that depends on an ADR waits
   for that decision.
2. ☐ **Experiment 14 (D29 / page 12):** run the 17-licence / 11-flag registry and SPDX aggregation in a
   P2P-AI test — every id resolves, an unmapped string becomes `unknown`, `AND` takes the worst part,
   `OR` records the branch chosen. Acceptance: 100 % of registry ids resolve and 100 % of unmapped
   inputs are `unknown`, never a permissive default.
3. ☐ **Experiment 15 (D30 / page 12):** route on a synthetic 20-model set with planted licences
   (permissive, NC, copyleft, unknown, contradictory) and assert that each of the five outcomes fires
   in order and that no incompatible model is ever chosen; the engine filter is untouched.
4. ☐ **Experiment 1 (D2 / RT-2):** node-reported `kv_bytes_per_token`, used by the gateway in place of the
   fixed rule (`scheduler.go`, `core.go`, node capabilities). Needs Go and the PC for the 1-hour load test.

**What exists:**

| Item | Where | Evidence |
|---|---|---|
| Brainstorm index: ideas D1–D30, EV-1 to EV-4, experiment queue | [brainstorm/Brainstormed.md](brainstorm/Brainstormed.md) | — |
| Topic pages 01–12: runtime math, Auto, agents, NEXUS routing, auto-clustering, repo split, tool-only nodes and sync, private frontend and routing studio, terminal and CLI, develop tab, source attribution, licence selection and routing | [brainstorm/](brainstorm/) | — |
| Capacity model and generated numbers | `scripts/capacity_model.py`, [brainstorm/calculations.md](brainstorm/calculations.md), [command page](commands/capacity-model.md) | 27/27, `HistoryTest/runs/2026-12-03_222809Z_docs_ddb6783` |
| Proposed ADR-040 to ADR-047 (all **Proposed**) | [DECISIONS.md](DECISIONS.md) | — |
| Credits (FocusQueue as inspiration only: no licence, no code) | [`CREDITS.md`](../CREDITS.md), pointer in `NOTICE` | — |
| The private master repository exists (ADR-032 phase 3 merged there 2026-11-21) | [brainstorm/06](brainstorm/06-repo-split-private-master.md) section 1 | Maintainer, 2026-12-03 |

**Facts a new session needs:**
* **No access to the private master repository yet.** The Arena GitHub integration gets HTTP 403 on it. The maintainer must grant
  the Arena GitHub app access to that repository before an agent can read or push there.
* **One branch per session.** An Arena session works on one branch of one repository. Work in the private master repository needs
  its own session.
* **Regenerate after script changes.** After any change to `scripts/capacity_model.py`, run
  `python3 -I scripts/capacity_model.py report --out docs/brainstorm/calculations.md`, then
  `python3 -I -m unittest discover -s scripts -p test_capacity_model.py`.
* **Rebuild the bundle after doc changes.** After doc changes, run `python3 scripts/build_docs_bundle.py`, so that
  `DOCUMENTATION.md` stays current (`--check` must pass).
* **Measure before building.** The repo rules apply: every brainstorm number is an upper bound until an experiment
  measures it.

**Open next at the end of Pass 5** (superseded by the Pass 6 list above):

1. ☐ **Maintainer:** accept, change or reject ADR-040 to ADR-047. Each item below that depends on an ADR waits
   for that decision.
2. ☐ **Experiment 1 (D2 / RT-2):** node-reported `kv_bytes_per_token`, used by the gateway in place of the
   fixed rule (`scheduler.go`, `core.go`, node capabilities). Needs Go and the PC for the 1-hour load test.
3. ☐ **Experiment 2 (D1 / RT-1):** `python3 scripts/cpu_bench.py --parallel N` sweep 1..8 on the PC (the tool
   exists). Change `OLLAMA_NUM_PARALLEL=2` in `deploy/volunteer/setup.sh` only after the sweep is recorded.
4. ☐ **Experiment 3 (D6 / ADR-040):** an `eta` probe with three engines on the PC, where the prediction must be
   within ±20 % of the measurement.
5. ☐ **RS-1 (public):** the gateway extension package (`gateway/ext`) and the `@p2p-ai/ui` package. RS-2 in
   the private master repository depends on it.
6. ☐ **RS-2 (private):** `cmd/master-gateway` and the admin frontend skeleton in the private master repository. Blocked on
   repository access and RS-1.
7. ☐ **Remaining experiment queue** (Brainstormed.md section 9): D9, D14, D17, D22, D19, EV-1, D4.
8. ☐ **RS-5:** history and secrets scan before P2P-AI goes public.
9. ☐ **Merge PR #657 (the brainstorm branch) into `main`**, so that new sessions start from it.
