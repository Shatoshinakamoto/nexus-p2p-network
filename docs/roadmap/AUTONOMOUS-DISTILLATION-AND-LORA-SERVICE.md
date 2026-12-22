# Autonomous distillation and LoRA training service: this repository's rows (DST, LTS)

Status: **In progress** (2026-12-22). The full plan, the choice rule, the licence table and the measured results live in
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
| DST-10b | Gateway as an optional relay of records between peers, off by default, caps per key; never a trust anchor | DST-10a, `bench_federation.go` | Open |
| DST-10c | Export demand per task class and tier (ADR-052 maths in `climb_best.go`, `internal/sched/ladder_index.go`), so the engine trains the skill that is asked for most | `climb_best.go` | Open |
| LTS-6 | Provider advert for LoRA training with its own switch and caps, optional relay of `nexus-lora-job-v1`, credits when the requester accepts the adapter | nexus-engine LTS-3, `bench_sched.go`, `credits.go` | Open |

## What this changes in ADR-023 (network self-training)

[Network self-training](../features/network-self-training.md) kept slice S5 (training on a node) as a design until the owner
asked for it, and did not propose S6 (sharing adapters between operators). The owner asked for both on 2026-12-22. The trainer
is nexus-engine's native one (`nexus-runtime train-lora` and `distil`), so S5's separate Python trainer image is not needed.
Adapters are the signed `.nxu` files nexus-engine already checks, stored switched off on arrival.

## Rules carried over

The gateway is never the authority on who may teach. No IP addresses or local paths in records. Caps per key and per gateway.
Logs carry key id, record CID and size only. Commits are signed off (`git commit -s`).
