# Omasheet concepts: rows for nexus-p2p-network (OMS plan)

Status: **all four rows built** (2026-12-26). The full plan, with the 17 concepts studied from
[omasheet](https://github.com/librasteve/omasheet) (MIT; ideas only, no code copied) and the rows of every repo, lives
in nexus-engine: [docs/roadmap/OMASHEET-CONCEPTS-PLAN.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/OMASHEET-CONCEPTS-PLAN.md). The shared `.nxs` sheet format (OMS-X1) is
specified once, in [nexus-engine docs/files/nxs-sheet-format.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nxs-sheet-format.md); its first implementation is
`crates/nexus-sheet` in nexus-engine (OMS-E1, built 2026-12-21).

This page copies this repo's rows so they can be ticked here. Rule kept from the owner (2026-12-06, amended
2026-12-13): a row is built only where a measurement shows a gain on the speed / accuracy / usage triangle, and
anything kept that is slower is switchable.

## 3.3 nexus-p2p-network (OMS-N)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-N1 | Exact money: credits ledger and x402 price quotes on a decimal type (no float anywhere in the path); conversions only through a dated rates snapshot, and each quote carries "rates as of" | Property tests: sum of splits == total, no rounding drift over 1M transfers | **Done 2026-12-26**: whole tokens and integer micro-USD throughout, exact split, one dated copy of the rates per quote, `extra.ratesAsOf` ([quotes](../features/pay-quotes.md), [credits](../features/contributor-credits.md)); `exact_money_test.go` |
| OMS-N2 | Quantity-typed node adverts (bandwidth, VRAM, latency) with units; gateway refuses a wrong dimension or unknown unit (CWE-1284) | Gateway tests | **Done 2026-12-26**: [node quantities](../features/node-quantities.md), shared unit table `P2P-AI-Nodes/Go/quantity`; only the Go node sends them |
| OMS-N3 | Benchmark scores shown with uncertainty from repeated runs (`value(se)`), feeding NBS | Score pages show `(se)` | **Done 2026-12-26** in the benchmark API (`se_micro`, `text`, `repeats`; [schema](../files/nexus-bench-api-v1.md)). This repository has no score page of its own, so there was none to change |
| OMS-N4 | Network status report rendered from sheets per release (C8) | Reproducible bytes with fixed `--now` | **Done 2026-12-26**: [`network_status.py`](../commands/network-status.md), [report](../features/network-status-report.md); two renders gave the same bytes |

## Shared rows

- OMS-X1: one `.nxs` format spec in nexus-engine; link it, don't fork it.
- OMS-X2: credit omasheet as an idea source in `CREDITS.md` when this repo's first OMS row lands. **Done 2026-12-26.**
- Agent checker loop (OMS-E6 / OMS-I3 / OMS-T2) is one shared registry; agree it with the Sheprd test rail (SHP-8)
  before building.
