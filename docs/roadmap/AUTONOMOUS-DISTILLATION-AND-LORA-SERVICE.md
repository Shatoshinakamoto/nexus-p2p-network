# Autonomous distillation and LoRA training service: this repository's rows (DST, LTS)

Status: **In progress** (2026-12-26). The full plan, the choice rule, the licence table and the measured results live in
nexus-engine
[`docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md).
This page lists only what this repository owns. Asked for by the owner on 2026-12-22.

## What it is

Benchmark records decide which model is proven better at a skill, item by item, and that model teaches the other. Nothing is
picked at random. Every choice, training result and re-check is a signed record in its signer's own hash chain, so any peer
can recompute it without a server. The same records describe LoRA training jobs, which run on the person's own machine, on
machines they named, or on opted-in providers.

**Who can read the training data:** a provider that trains on it can read it. The job record says where the data may go, and
only data its owner marked public may go to strangers.

## What this repository builds

| Id | Task | Builds on | Status |
|---|---|---|---|
| DST-10a | Go reader for the four record kinds with vectors signed by the Rust writer ([page](../features/distil-ledger-reader.md)) | `sharepkg` | **Done 2026-12-22** |
| DST-14 (Go half) | The reader accepts the row-by-row answer counts and applies the same whole-number gate as the Rust reader | DST-10a | **Done 2026-12-22** |
| DST-10b | Gateway as an optional carrier of records between peers, off by default, caps per key; never a trust anchor ([training board](../features/training-board.md)) | DST-10a | **Done 2026-12-26** |
| DST-10c | Demand per task class and tier (ADR-052 counters of `climb_best.go`) at `GET /v1/training/demand`, so the engine can train the skill that fails most. `distil-auto` and the lessons of the engine's server read it from a file (`demand_file`) | `climb_best.go` | **Done 2026-12-26** |
| DST-11 (witness) | [`p2pwitness`](../commands/p2pwitness.md): the newest record of each chain goes into the receipt log of a master as a SHA-256; the kept proofs find a chain that was written anew, also for a peer that joined later. Works with the log as it is, so nexus-p2p-private needs no change. The lineage view is the other half, in nexus-p2p-ide | `receiptlog`, EMB-46 | **Done 2026-12-26** |
| LTS-6 | Provider offers with their own switch and caps, LoRA jobs, claims, sealed data and adapters over the board, credits when the requester accepts; [`p2pai train`](../commands/p2pai-train.md) for both sides. The click-through in the desktop is row LTS-8 | nexus-engine LTS-3, `credits.go` | **Done 2026-12-26** |
| LTS-7, DST-8 (Go half) | The reader, the training board and `p2pai train` carry two more record kinds: whether two machines that did the same training agree, and benchmarks without and with an adapter | nexus-engine LTS-7 and DST-8 | **Done 2026-12-26** |
| LTS-8 (Go half) | [`p2pai train carry`](../commands/p2pai-train.md#carry): the jobs, sealed data, adapters and verdicts of NEXUS Desktop over a gateway | nexus-engine LTS-8 | **Done 2026-12-26** |

## What this changes in ADR-023 (network self-training)

[Network self-training](../features/network-self-training.md) kept slice S5 (training on a node) as a design until the owner
asked for it, and did not propose S6 (sharing adapters between operators). The owner asked for both on 2026-12-22. The trainer
is nexus-engine's native one (`nexus-runtime train-lora` and `distil`), so S5's separate Python trainer image is not needed.
Adapters are the signed `.nxu` files nexus-engine already checks, stored switched off on arrival.

## Rules carried over

The gateway is never the authority on who may teach. No IP addresses or local paths in records. Caps per key and per gateway.
Logs carry key id, record CID and size only. Commits are signed off (`git commit -s`).
