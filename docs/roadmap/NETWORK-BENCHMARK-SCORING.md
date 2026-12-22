# Network benchmark scoring: P2P-AI side (NBS rows)

Status: **In progress** (2026-12-21). NBS-15 and NBS-17 built (single gateway, [`p2pbench`](../commands/p2pbench.md); [benchmark queue](../features/benchmark-queue.md)); the rest are planned. The full plan, formulas and owner decisions live in nexus-engine
[`docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md),
with the benchmark catalog and Hugging Face card survey in
[`docs/research/benchmark-catalog-2026-12.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/benchmark-catalog-2026-12.md).
This page lists only the rows this repository owns.

## What it is

Every model posted to the community catalog gets benchmarked automatically by providers who opt in (`bench.run`),
across text, vision, image, video, audio, retrieval and any-to-any benchmarks. Scores are normalised to a common
"gap closed" scale, combined per capability axis, per model type and into one NEXUS Universal Score that compares
any two models. Published scores of closed and open models (Epoch AI, LMArena, Hugging Face eval results, vendor
model cards) are imported with citations and provenance badges instead of re-running everything.

## What this repository builds

| Id | Task | Builds on |
|---|---|---|
| NBS-15 | **Done 2026-12-22** (built 2026-12-21) (`bench_queue.go`; log compaction **done 2026-12-22**, `bench_compact.go` `POST /v1/bench/compact`; shared queue across replicas over Redis **done 2026-12-22**, `bench_shared.go`). Durable FIFO benchmark queue on the gateway hub: order = gateway's signed receipt time (for automatic jobs, the model's **catalog posting time**), append-only signed log (SQLite WAL; shared Redis stream across replicas), job states `queued -> leased -> running -> submitted -> verifying -> done`, lease + heartbeat, an expired shard returns to its **original position**, idempotent job ids, per-user caps that never reorder earlier jobs, position/ETA API. Off by default (`GATEWAY_BENCH`) | `shared_sched.go` replica patterns, `embodied_commons.go` storage rules |
| NBS-16 | **Done 2026-12-22** (catalog hook in `community_hub.go` since 90902ab0; auto-sharding: Standard/Full jobs without `shards` split by `items` and `GATEWAY_BENCH_SHARD_ITEMS`, `benchAutoShards`). Earlier: **built 2026-12-21** (`bench_sched.go`: `GATEWAY_BENCH_ASSIGN=random` crypto-RNG offers in queue order, `GATEWAY_BENCH_ADVERTS` signed capability adverts bound to the lease and the result key, `POST /v1/bench/auto` Quick jobs ordered by posting time with derived needs; p2pbench `--advert-key`). Open: the hub calling `/v1/bench/auto` on publish (CSH-14), auto-splitting Standard/Full suites into shards from item counts. Scheduler: split suites into shards, offer shards only to providers whose signed capability advert covers the model size, pack size, scratch space, RAM/VRAM and modality; random assignment (crypto RNG); automatic Quick-tier jobs for new catalog items | CSH-14 hub routes |
| NBS-17 | **Built 2026-12-21** (`P2P-AI-Nodes/Go/cmd/p2pbench`, `internal/benchprov`; gateway result records `GATEWAY_BENCH_RESULTS_DIR`; signed adverts added with NBS-16). Go provider client: `bench.run` switch and caps, eligibility check before claiming (free disk with the free-space floor, memory, modality), **ephemeral per-job workspace deleted after submit or after a crash** (nothing kept unless the operator opts in to seeding or pack caching), claim / lease / heartbeat / submit, signed result receipts | `compute_receipts.go` |
| NBS-18 | **Built 2026-12-22** (`bench_verify.go`: `GATEWAY_BENCH_VERIFY_PERMILLE` crypto-RNG re-runs by a key that has not run the slice, item-by-item tolerance `GATEWAY_BENCH_VERIFY_TOLERANCE`, tie-break, `corrected` / `needs_attention`, admin calibration jobs, strikes and quarantine `GATEWAY_BENCH_MAX_STRIKES`, credits per verified shard, all in the signed log; p2pbench honours `item_shard` and `upload_required`). Credits into the contributor ledger **done 2026-12-22** (`bench_credits.go`, `GATEWAY_BENCH_CREDIT_TOKENS`). Open: looser per-item checks for sampled generators (with NBS-5..11). Verification: random 10-20 % re-runs by a second provider, per-item tolerance checks, calibration jobs on reference models, reputation strikes and quarantine, credits per verified shard | `reputation.go`, `output_checks.go`, credits ledger |
| NBS-19 (gateway and provider parts) | **Built 2026-12-22** (`bench_log.go`: `GET /v1/bench/log` signed queue log pages, full admin key, for the master replica; `p2pbench vault-key` / `vault-open` open sealed items the master releases to one job. nexus-p2p-private owns row NBS-19). Open: envelope handed out with the lease | NBS-15 |
| NBS-27 | **Partial 2026-12-22** (`bench_federation.go`: signed result records shared between trusted members, `POST /v1/member/bench`, hello feature `bench_v1`, `fed_bench_records`, `GET /v1/bench/federated[/{sha256}]`; Go verifier `sharepkg.VerifyBenchResult` with Rust vectors). Open: sharing queued jobs between gateways (one queue across a federation). Federation of queues and score snapshots between gateways (hello feature `bench_v1`, trusted members only) | CSH-15 |
| NBS-39 | **Built 2026-12-22** (`bench_hf.go`, `GATEWAY_BENCH_HF`; schema [nexus-bench-api-v1](../files/nexus-bench-api-v1.md)). Developer benchmark API for Hugging Face models (engine plan 8.8): `POST /v1/bench/hf` `{repo, revision?, suite, tier?}` pins the revision to a commit on the fixed host huggingface.co, refuses gated/private/pickle-only repos, computes the model CID from the pinned LFS SHA-256 digests and queues an idempotent ordinary job; `GET /v1/bench/hf/{job}` answers `nexus-bench-api-v1`. Since the same day also (`bench_hf_store.go`): scores from verified records and a combined score in the answer, model details kept on disk by their CID, licence refusals, `refused` answers. Open: reuse of other keys' results and imported results, per-file GGUF selection | NBS-15, NBS-32, NBS-35 |
| NBS-40 (gateway half) | **Built 2026-12-22** with NBS-39: the relay side of the developer API. Open: the desktop app's optional "Benchmark provider" component bundling nexus-engine and the benchmark software (off by default; GPU display-safety rule and free-space floor) | NBS-39, NBS-17 |
| NBS-41 (provider half) | **Built 2026-12-22** (`P2P-AI-Nodes/Go/internal/benchprov/hf.go`, `p2pbench --hf`; [feature page](../features/benchmark-hf-provider.md), [lists](../files/hf-provider-lists.md)). Hugging Face fetch for providers: lease object `hf` checked against the model CID and Hugging Face's own list, commit-pinned URLs, redirects only to reviewed hosts, SHA-256 per weight file, no pickle or repo code, licence check, free-disk floor, everything deleted afterwards. Gateway side done (`hf` on the lease, `refused` answers). Runner that serves the downloaded folder: [p2pbench-nexus-hf-runner](../commands/p2pbench-nexus-hf-runner.md), checked end to end with two real models. Open: CDN hosts seen outside the United States; Windows check | NBS-17, NBS-39 |
| NBS-45 | **Built 2026-12-22** ([minimum-score routing](../features/minimum-score-routing.md)): nodes show signed scores for their own copy of a model, a request or tier can ask for a minimum score, refusals give counted reasons. Open: passing cards through a federation, Python nodes |
| NBS-46 | **Built 2026-12-22** ([`p2pbench own`](../commands/p2pbench.md#own-nbs-46)): scores the owner's own models while the machine is idle, stops for a user's job. Open: a run on Windows |
| NBS-35 | Open (owner rule 2026-12-22: benchmarking is decentralized like the sharing hub; engine plan section 8.7). The gateway becomes an optional relay: import/export of signed job, claim and result records between its queue and the peer swarm | NBS-32, NBS-34 |
| NBS-36 | Open. `p2pbench` decentralized mode: claim from the swarm or any relay, not one gateway URL | NBS-33, NBS-35 |

Rules carried over: the gateway is never a trust anchor for scores (anyone can recompute from signed inputs), no IPs
or local paths in result bundles, caps per key and per gateway, log only key id / job id / size, commits signed off
(`git commit -s`, DCO).

## Security notes (planned controls)

CWE-345/347 (signed submissions, receipts and score snapshots), CWE-330 (crypto RNG for provider assignment and
verification sampling), CWE-400/770 (caps, queue limits, lease timeouts), CWE-200/CWE-359 (result bundles carry no
provider files or paths; ephemeral workspaces), CWE-367 (atomic queue log writes), CWE-117/532 (log hygiene),
NIST SI-7 (redundant re-runs and calibration jobs), NIST AU-10 (append-only signed queue log).
