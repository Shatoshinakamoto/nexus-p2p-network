# Polyglot Zero-Trust Network, Crypto Payments, RustyFiles MCP & Loop Engineering Plan (`P2P-NEXT-*`)

**Date:** 2026-12-18  
**Status:** Active Implementation (Rust core & Go gateway HTTP endpoints implemented and tested; desktop Tauri UI views & standalone RustyFiles fork packaging remain open)  
**Scope:** `nexus-p2p-network` (`P2P-AI-Desktop`, `P2P-AI-Gateways`, `P2P-AI-Nodes`, `decentralized/`, `protocol/`), with downstream sync to `nexus-engine` (which bundles `nexus-p2p-network`).

---

## 0. Executive Summary

This roadmap captures four major architectural expansions for `nexus-p2p-network`:

1. **Native Filesystem & Execution MCP Toolkit (`P2P-NEXT-FS-*`)**: Replace fragile `npx @modelcontextprotocol/server-filesystem` + separate `windows-exec`/`exec` toolkits with our own customized fork/binary of [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (MIT, Rust + GPUI) featuring a built-in MCP server, recursive per-folder capability controls (`read-only`, `write-only`, `read-write`, `exec-allowed`, `denied`) configurable in RustyFiles Explorer and `P2P-AI-Desktop`, and native cross-platform process execution (Windows, macOS, Linux).
2. **Loop Engineering, Ralph Loop & LoopTroop Integration (`P2P-NEXT-LOOP-*`)**: Incorporate deterministic agent loops, fresh-context Ralph-Loop recovery (`cursor/plugins/ralph-loop`), multi-model LLM-Council planning & isolated Git worktree Kanban delivery (`looptroop-ai/LoopTroop`), and the 5-primitive + external `STATE.md` / `loop-init` / `loop-audit` / `loop-cost` framework (`cobusgreyling/loop-engineering`).
3. **ZettaBlock / Kite AI-Inspired Decentralized LLM & Multi-Chain Crypto Payment Network (`P2P-NEXT-PAY-*`)**: Research-backed architecture inspired by [ZettaBlock / Kite AI](https://zettablock.com/) (12+ chains, `<100ms` custom SQL/GraphQL/REST APIs, 1,000+ QPS, Agent Passports, x402/AP2/MCP payment rails) to let users **rent and earn cryptocurrency** for compute, models, and tools directly in `P2P-AI-Desktop`, while **preserving the original internal credit ledger** (`docs/features/contributor-credits.md`) and extending it with a dual-copy P2P ledger + cryptographic P2P receipts + multi-chain blockchain settlement receipts.
4. **Polyglot Zero-Trust Centralized & Decentralized Network Fallbacks (`P2P-NEXT-NET-*`)**: Deepen both centralized and decentralized network topologies with polyglot, multi-transport, zero-trust fallback ladders so the network stays live and self-healing under NATs, firewalls, regional outages, or gateway failures.

> **Sync Note for `nexus-engine`:** Once these desktop displays, MCP toolkit binaries, and ledger/network capabilities land in `nexus-p2p-network`, the bundled copy of `nexus-p2p-network` inside `nexus-engine` will be out of sync and must be updated alongside `nexus-engine`'s own roadmap (`docs/roadmap/RUSTYFILES-LOOP-CRYPTO-NETWORK-PLAN.md`).

---

## 1. Native Filesystem & Cross-Platform Execution MCP Toolkit (`P2P-NEXT-FS-*`)

### 1.1 Why `@modelcontextprotocol/server-filesystem` + separate `exec` fails today
- **Sanitization & parsing friction:** The npm/npx `@modelcontextprotocol/server-filesystem` server suffers from rigid path/encoding sanitization edge cases and inconsistent handling across Windows/POSIX paths, causing LLMs to abandon MCP file tools and fall back to writing ad-hoc shell/Python scripts to edit files.
- **Missing native execution:** Because `server-filesystem` only handles filesystem operations, operators must wire separate `windows-exec` or `exec` MCP servers, fragmenting permissions, audit logs, and sandboxing.
- **Poor user visibility:** Users lack a visual explorer where they can interactively pick folders, inspect recursive permissions, and toggle `read-only` / `write-only` / `read-write` / `exec` per directory tree.

### 1.2 Architecture: Customized `rustyfiles` Fork + Binary MCP Toolkit
- **Upstream base:** [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (MIT license, Rust + GPUI, non-freezing background-thread directory listing, tabs, dual panes, archive browsing, instant name-index search, bulk rename, undo).
- **Our fork (`nexus-files` / `rustyfiles-mcp`):**
  1. **Embedded MCP Server Mode:** Runs as a lightweight stdio / loopback Streamable-HTTP MCP server alongside (or headless inside) the RustyFiles binary.
  2. **Granular Recursive Access Control Matrix:**
     - Configured directly from a dedicated **MCP Access & Policy** section in RustyFiles Explorer **and** mirrored in `P2P-AI-Desktop` (as an optional replacement for `filesystem` with desktop display integration).
     - Per-root and per-subfolder recursive rules:
       - `read-only` (list, stat, read, search, hash)
       - `write-only` (create/append/drop-box without reading existing files)
       - `read-write` (read, atomic write, structured diff/patch edit, mkdir, rename, undo)
       - `exec-allowed` (allow running commands scoped to this working directory)
       - `denied` (explicitly blocked even if parent is allowed; default for `.git/hooks`, `.env`, SSH/wallet keys)
     - **Security controls:** Canonical path resolution (CWE-22), symlink/junction escape prevention, atomic temp-file + rename writes (CWE-367), bounded read/diff sizes (CWE-400), and full audit trail.
  3. **Built-in Cross-Platform Execution (`Windows`, `macOS`, `Linux`):**
     - Native process runner inside the same binary MCP toolkit (eliminating `windows-exec` / `exec` as separate servers).
     - Integrates with `p2p-nativebox` (`linux-native` Landlock/seccomp, `windows-mxc`, macOS `sandbox-exec`) when sandboxing is enabled, or policy-gated direct execution with argv allowlists, timeout/output caps, and environment scrubbing.

| ID | Milestone | Target | Status |
|---|---|---|---|
| `P2P-NEXT-FS-01` | Fork `gelenmedya/rustyfiles` (MIT), add headless/IPC MCP server entrypoint (`stdio` + loopback HTTP) | `P2P-AI-Desktop/core/src/files_mcp.rs` | Done (2026-12-26, built differently: an own server inside P2P-AI Desktop, no fork, so no second program to install and update. `stdio` only: the AI apps on the same computer can start it that way, and a loopback HTTP port would be one more thing to protect. [Page](../features/desktop-file-tool.md)) |
| `P2P-NEXT-FS-02` | Implement recursive folder capability policy engine (`read-only`, `write-only`, `read-write`, `exec-allowed`, `denied`) with CWE-22/CWE-367 guards (`P2P-AI-Desktop/core/src/rustyfiles.rs`) | `P2P-AI-Desktop/core` | Done (2026-12-18; used since 2026-12-26: until then nothing in the app called it) |
| `P2P-NEXT-FS-03` | Build native cross-platform `exec` tool (Windows/macOS/Linux) (`P2P-AI-Desktop/core/src/rustyfiles.rs`; `p2p-nativebox` hook pending) | `P2P-AI-Desktop/core` + `P2P-AI-Nodes` | Partial |
| `P2P-NEXT-FS-04` | Add MCP Policy Explorer UI in RustyFiles + optional `filesystem` replacement & display panel in `P2P-AI-Desktop` | `P2P-AI-Desktop/app` | Done (2026-12-26: panel **Folders for AI apps** on the page Files and history, with the text that replaces the app's `filesystem` server and the last calls. The Windows window is still to be looked at on a PC) |

---

## 2. Loop Engineering, Ralph Loop & LoopTroop Integration (`P2P-NEXT-LOOP-*`)

### 2.1 Research Synthesis
- **Ralph Loop (`cursor/plugins/ralph-loop`):** Avoids "context rot" in long-running chats by running an iterative loop where each iteration starts with a fresh context window, reads persisted state from local files/git, executes one bounded step, runs verification, and commits progress via stop-hooks/scratchpads.
- **LoopTroop (`looptroop-ai/LoopTroop`):** Local GUI orchestrator combining:
  - **LLM-Council Planning:** Multiple models collaborate/critique to produce a vetted plan.
  - **Ralph-Loop Recovery:** Automated retry loops fed with targeted test/build failure logs.
  - **Isolated Git Worktrees:** Atomic per-task worktrees preventing file collisions across parallel agents.
  - **Kanban Human-Gated Delivery:** Visual board where humans approve before merging.
- **Loop Engineering (`cobusgreyling/loop-engineering`):** Shifts from manual micro-prompting to deterministic agent loops built on 5 primitives + external memory:
  1. **Scheduling** (cron / `/loop` / background sweeps)
  2. **Worktrees** (isolated parallel execution)
  3. **Skills** (reusable intent)
  4. **Connectors** (MCP tools — e.g., our RustyFiles MCP)
  5. **Sub-agents** (Maker/Checker separation)
  6. **External State** (`STATE.md` outside model context) + CLI hygiene (`loop-init`, `loop-audit`, `loop-cost`).

### 2.2 Planned Integration into `nexus-p2p-network`
- **Distributed Ralph-Loop Worker Mode:** Gateway/Desktop can dispatch bounded loop iterations across P2P nodes with fresh context per iteration, passing only `STATE.md` + git diff + failing test tail (synergizes with `nexus-engine` mid-prompt working-set packing).
- **LLM-Council & Maker/Checker across Heterogeneous Peers:** Route planning to a council of diverse peer models, execution to coder nodes/worktrees, and verification to independent checker nodes (tying into existing `P2P-AI` 3-tier climb & solved-run bonus).
- **Desktop Kanban & Cost/Audit Controls:** Add a Loop Orchestrator view in `P2P-AI-Desktop` with worktree isolation, token/crypto budget caps (`loop-cost`), and loop health checks (`loop-audit`).

| ID | Milestone | Target | Status |
|---|---|---|---|
| `P2P-NEXT-LOOP-01` | Define `STATE.md` + git-worktree loop envelope schema (`P2P-AI-Desktop/core/src/loop_engine.rs`) | `P2P-AI-Desktop/core` | Done |
| `P2P-NEXT-LOOP-02` | Implement Ralph-Loop fresh-context iteration runner with failure-log recovery & `loop-cost` token/spend caps (`P2P-AI-Desktop/core/src/loop_engine.rs`; `P2P-AI-Gateways/Go/internal/loopguard`) | `P2P-AI-Desktop/core` + `P2P-AI-Nodes` | Done (library/contract + unit tests; `loop_engine.rs` + Go `internal/loopguard` iteration/wall-time/no-progress budget guard; remote node dispatch and gateway HTTP wiring pending) |
| `P2P-NEXT-LOOP-03` | Add LLM-Council planning + Maker/Checker peer verification + Kanban human-gate UI in `P2P-AI-Desktop` (core logic in `loop_engine.rs` + Go `internal/loopcouncil`) | `P2P-AI-Desktop` | Done (library/contract + unit tests; `loop_engine.rs` + Go `internal/loopcouncil` Maker/Checker separation, quorum tally, and forward-only Kanban human gate; Tauri UI shell and gateway HTTP wiring pending) |

---

## 3. ZettaBlock / Kite AI-Inspired Decentralized LLM & Crypto Payment Network (`P2P-NEXT-PAY-*`)

### 3.1 Multi-Chain & Exchange Architecture (12+ Public Chains, 12 Public Exchanges — No External ZettaBlock Dependency)
We are **not** using ZettaBlock as an external service; instead we adopt the same architectural goals natively:
- **12+ Public Crypto Chains:** Native support for Ethereum, Polygon, Arbitrum, Optimism, Base, Avalanche, KiteL1, BNB Smart Chain, Sui, Solana, zkSync Era, Linea, and Scroll with `<100ms` local/edge receipt caching.
- **12 Public Crypto Exchanges:** Built-in adapter registry for 12 public crypto exchanges (Coinbase, Binance, Kraken, OKX, Bybit, KuCoin, Gate.io, Bitfinex, HTX, Bitget, MEXC, Crypto.com) for price quoting, conversion, and payout routing.
- **Free Services Without Wallet:** Users can use free-tier and internal-credit-tier services **without connecting any crypto wallet**.
- **Auto-Payment & Post-Session Batch Charging:**
  - Users can **enable or disable auto-payments** at any time, with explicit **purchase agreement** before paid sessions.
  - **Session-end batch settlement:** Usage is accumulated during a session and charged once after the session ends for cheaper total transaction fees (with automatic charging/paying when enabled).
- **Payment-Type Matching & Automatic Pairing:** Providers and consumers each declare accepted/allowed payment types (`free`, `internal_credits`, `crypto_wallet`, `auto_pay_session_batch`, `prepaid_escrow`) and supported chains/exchanges; the router automatically pairs mutually compatible peers.
- **Automatic Payment Distribution:** Automatically splits and distributes session payouts across participating contributors (model nodes, tool nodes, relays) according to accepted payment types and usage shares.

### 3.2 Dual-Ledger Architecture (Internal Credits + Crypto Payments)
We **preserve** the existing internal credit ledger (`docs/features/contributor-credits.md`, "credits, no money") and **extend** it with an opt-in decentralized crypto & P2P receipt layer:

```mermaid
flowchart TB
  U[End User / Agent] -->|Request + Agent Passport / Credit Key| G[Gateway or Direct P2P Peer]
  G -->|Execute Inference / Tool| P[Provider Node]
  P -->|Signed Usage Receipt| R1[Provider Local Ledger Copy]
  U -->|Co-signed Usage Receipt| R2[End-User Local Ledger Copy]
  R1 <-->|Gossip / Sync| L[Decentralized Public P2P Ledger]
  L -->|Mode A: Credits| C[Internal Credit Ledger - offer, earn, redeem]
  L -->|Mode B: Crypto| B[Multi-Chain Settlement - 12+ Chains / x402 / Stablecoins]
```

1. **Original Internal Credit Ledger (Mode A — Preserved):**
   - Users offer compute/tools, earn held/verified credits (voidable on canary/duplicate strike), and redeem credits for network tokens.
   - **Dual-copy property:** Both the provider and the end-user maintain their own verifiable local copy of ledger entries and receipts, reconciled against centralized/decentralized gateways.
2. **Decentralized Crypto Payment & Rental Layer (Mode B — New Opt-In):**
   - **Rent & Earn Crypto in `P2P-AI-Desktop`:** Node operators set per-1M-token, per-GPU-second, or per-tool-call pricing; users pay via connected wallets or Agent Passports with strict spending caps.
   - **Dual Receipt Proofing:**
     - **P2P Ledger Receipt:** Ed25519 co-signed receipt (request hash, token/tool counts, latency, timestamp, provider & consumer pubkeys) stored in both parties' local ledgers and optionally anchored to the public P2P ledger.
     - **Blockchain Settlement Receipt:** Batched or streaming on-chain/L2/channel settlement receipts across **12+ supported chains** (EVM L1/L2s, Avalanche subnets, Solana, Sui, etc.) with `<100ms` local/edge receipt verification cache so payment checks never bottleneck inference latency.
   - **x402 / MCP Payment Compatibility:** Support HTTP `402 Payment Required` (x402) and MCP payment metadata headers for autonomous agent-to-agent commerce.

| ID | Milestone | Target | Status |
|---|---|---|---|
| `P2P-NEXT-PAY-01` | Dual-copy P2P Usage Receipt schema, dual-ledger HTTP APIs (`/v1/p2p/ledger/dual`, `/v1/p2p/payment/match`, `/v1/p2p/receipts`), charging strategies & rate filters (`P2P-AI-Desktop/core/src/crypto_ledger.rs`, `P2P-AI-Gateways/Go/internal/gateway/dual_ledger.go`, `P2P-AI-Gateways/Go/internal/paydual`) | `P2P-AI-Desktop/core` + `P2P-AI-Gateways` | Done (library/contract + unit tests; `crypto_ledger.rs`, `dual_ledger.go` signature checks/admin list, and Go `internal/paydual` canonical Ed25519 dual-copy receipt validator; request-path persistence and wiring pending — see `docs/features/network-selection-and-9router-plan.md` §4.1) |
| `P2P-NEXT-PAY-02` | Agent Passport wallet abstraction, free-without-wallet mode, opt-in auto-pay toggle, post-session batch settlement & automatic multi-contributor distribution (`crypto_ledger.rs`, `dual_ledger.go`, `internal/paydual`) | `P2P-AI-Desktop/core` + `P2P-AI-Gateways` | Done (library/contract + unit tests; Go `internal/paydual` `WalletPolicy` free-without-wallet, opt-in capped auto-pay, and exact `SettleBatch` distribution + `crypto_ledger.rs`/`dual_ledger.go`; live wallet/request-path settlement wiring pending — see NSR-32/33) |
| `P2P-NEXT-PAY-03` | Multi-chain (13 chains) & 12 public exchange registry with `<100ms` receipt-index cache (`crypto_ledger.rs`, `dual_ledger.go`, `internal/paydual`; live RPC broadcast adapters pending) | `P2P-AI-Desktop/core` + `P2P-AI-Gateways` | Done (library/contract + unit tests; Go `internal/paydual` 13-chain `ChainRegistry` and 12 `DefaultExchangeIDs` aligned 2027-01-01 with `crypto_ledger.rs`/`dual_ledger.go` using netstring framing, bounded O(1) `ReceiptIndex`; live RPC broadcast adapters pending) Also built 2026-12-26: `GET /v1/p2p/receipts` looks up receipts for admin keys; the `<100ms` target is not measured |
| `P2P-NEXT-PAY-04` | Desktop UI for Rent/Earn Crypto, dual-ledger viewer (Credits + Crypto), and receipt explorer | `P2P-AI-Desktop/app` | Partial (2027-01-01: `src/dualLedger.ts`, `src/components/DualLedgerCard.tsx` mounted on `pages/Usage.tsx`, and `tests/dual-ledger.test.ts` verified via `npm test` 83/83; `tsc --noEmit` / `vite build` require `node_modules` install, and live Tauri IPC wiring to `/v1/p2p/ledger/dual` plus real wallet signing remain pending; 2026-12-26: read-only receipt explorer on its own page, [page](../features/payment-receipts.md); no rent or earn settings while settlement is off.) |

---

## 4. Polyglot Zero-Trust Centralized & Decentralized Network Fallbacks (`P2P-NEXT-NET-*`)

To guarantee the network stays **live, reachable, and verifiable** even when individual transports, clouds, gateways, or NATs fail, we expand both planes with **polyglot zero-trust fallback ladders**.

### 4.1 Polyglot Zero-Trust Centralized Concept (Multi-Runtime, Multi-Transport, Multi-Store)
Even in centralized/federated gateway deployments, no single language runtime, protocol, or backing store should be a single point of failure:
- **Polyglot Gateway & Relay Diversity:** Primary Go gateway (`P2P-AI-Gateways/Go`) backed by hot-standby polyglot edge relays (Rust `p2pnode` relay, TypeScript `decentralized/gateway-core` edge worker, Python/C++ health-check/routing sidecars) sharing the same Ed25519 job envelope and `control.proto` contract.
- **Multi-Transport Ingress Ladder:** Clients and nodes auto-failover across:
  1. `HTTP/3 (QUIC)` → 2. `HTTPS (HTTP/2)` → 3. `WebSocket (WSS)` → 4. `gRPC over mTLS` → 5. `SSE long-poll tunnel` → 6. `Anycast / CDN-fronted fallback`.
- **Polyglot State & Ledger Failover:** Seamless fallback across `Redis` (optimistic locking) → `PostgreSQL` → `SQLite WAL` (local node/gateway) → `in-memory CRDT snapshot` so brief database partitions do not drop active sessions or receipts.
- **Zero-Trust Enforcement:** Every hop requires mTLS or Ed25519-signed request/job envelopes, short-lived scoped tokens, and strict `Role` checks regardless of which fallback transport or language runtime handled the packet.

### 4.2 Polyglot Zero-Trust Decentralized Concept (Multi-Mesh, Multi-Discovery, Self-Healing)
When centralized gateways are unreachable, censored, or offline:
- **Polyglot Discovery Ladder:** Nodes discover peers via:
  1. `libp2p Kademlia DHT` → 2. `mDNS / LAN multicast` → 3. `Blockchain / Smart-Contract bootstrap registry` → 4. `Nostr / IPFS IPNS signed peer-list` → 5. `Gossip peer-exchange (PEX)` → 6. `Static signed seedlist`.
- **Multi-Transport NAT & Data-Plane Ladder:**
  1. `Direct QUIC / TCP + mTLS` → 2. `WebRTC ICE / STUN hole-punch` → 3. `Decentralized TURN / peer-relay` → 4. `Store-and-forward gossip relay` → 5. `Optional Tor / I2P onion transport` for censorship resistance.
- **Zero-Trust Peer Verification:** Untrusted peers are never trusted by IP or transport; every inference/tool result is verified via Ed25519 signatures, canary prompts, duplicate spot-checks, and `k-of-n` quorum agreement before credits or crypto receipts finalize.

| ID | Milestone | Target | Status |
|---|---|---|---|
| `P2P-NEXT-NET-01` | Formalize Centralized Polyglot Fallback Ladder (QUIC/HTTP2/WSS/gRPC/SSE + Redis/PG/SQLite-WAL/CRDT failover) (`P2P-AI-Desktop/core/src/polyglot_mesh.rs`) | `P2P-AI-Desktop/core` + `P2P-AI-Gateways` | Done |
| `P2P-NEXT-NET-02` | Formalize Decentralized Polyglot Fallback Ladder (DHT/mDNS/Chain-registry/Nostr/PEX + QUIC/WebRTC/TURN/Gossip/Onion) (`P2P-AI-Desktop/core/src/polyglot_mesh.rs`) | `P2P-AI-Desktop/core` + `decentralized/` | Done |
| `P2P-NEXT-NET-03` | Expose live transport-ladder health, active fallback tier, and zero-trust proof status in `/v1/admin/mesh/discovery` (`dual_ledger.go`, `internal/loopguard`; `P2P-AI-Desktop/app` UI view pending) | `P2P-AI-Desktop` + `P2P-AI-Gateways` | Done (library/contract + unit tests; Go `internal/loopguard` `SummarizeTransportLadder` + `/v1/admin/mesh/discovery` in `dual_ledger.go`; wiring helper into the HTTP endpoint and `P2P-AI-Desktop/app` UI view pending) Also built 2026-12-26: `first_discovery_tier`, `transport_ladder` and the attached node counts in the answer, and the parser `MeshDiscoveryStatus` in `polyglot_mesh.rs`. Still open: a real probe per transport, proof status, the desktop view |
