# Universal NEXUS P2P Network Roadmap, Web GUI & Website Expansion Plan (`UP2P-*` / `GUI-P2P-*`)

Date: 2026-12-17. Synthesizes all `nexus-p2p-network` goal streams (Go federated gateways, 5-language outbound compute nodes, `p2preach` NAT traversal, `p2p-accounts` universal auth, Federation Hub, universal OS/WFP/Codex/bubblewrap sandboxes, C++20 distributed sharded inference, NEXUS Engine routing, and `NXDB` snapshot replication) into universal primitives plus creative expansions for both the **P2P-AI Web GUI** (`P2P-AI-Web`) and the **Vercel Documentation Site** (`p2p-ai-docs.vercel.app`).

---

## 1. Cross-Category Universal Unification Matrix

| Universal Primitive | Unifies Across `nexus-p2p-network` | Shared Contract |
|---|---|---|
| **U-P2P-1 · Universal Multi-Format Capability Advert** | Go gateway, 5-language nodes, `nexus-engine` (`NFL-1..15`), C++20 sharding | Signed node capability adverts carry `NFL` container format, architecture family (Dense, MoE, Mamba/SSM, Spatial/Graph, ONNX, Ternary 1.58-bit, Any-to-Any Omni), tool-calling support, SPDX licence, and measured tok/s fit card. |
| **U-P2P-2 · Universal Trust-Tier & Zero-Egress Envelope** | `p2p-winbox-codex`, `codexbox-linux`, `nativebox`, Docker/Podman, gateway routing | One fail-closed trust-tier policy (`trusted` / `verified` / `community`) paired with zero-egress sandbox isolation, Ed25519 signed receipts, and `served_model_engine` attribution on every response. |
| **U-P2P-3 · Universal Content-Addressed Chunk Plane** | Model sharding, `NXDBPRT1` partition sync, `.nxu` lesson/adapter bundles | 64 KiB SHA-256 Merkle chunk exchange across `p2preach` QUIC/UDP tunnels so nodes fetch model slices, `NXDB-60` tensor partitions, and knowledge snapshots over one resumable protocol. |

---

## 2. Unrestricted Creative Universal Roadmap Expansions (`UP2P-1`..`UP2P-8`)

| ID | Capability | Scope & Value | Status |
|---|---|---|---|
| `UP2P-1` | **Heterogeneous Speculative Edge-Head + Peer-Tail Decoding** | Run a tiny local 1.58-bit ternary or Mamba draft model on the user's laptop while verifying speculative token batches on a stronger remote GPU peer over `p2preach` QUIC — cutting WAN round-trips by 3–5×. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-2` | **Verifiable Compute Receipts & Reputation Escrow** | Attach lightweight spot-checked logit/activation hashes and Ed25519 receipts to peer inference batches so gateways automatically rank honest, fast nodes and quarantine tampered or low-precision peers. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-3` | **Federated Any-to-Any Omni & Multi-Model Pipeline Routing** | Route multi-stage requests (e.g., Speech ONNX node -> Mamba context node -> Vision/Video DiT node) across specialized peers with automatic failover and end-to-end latency budgets. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-4` | **Peer-Assisted `NXDB-60` & Knowledge Partition Swarm** | Allow gateways to advertise and serve read-only `NXDB` Merkle partitions (`nxdb serve` / `NXDB-57`) so distributed teams share curated documentation and theorem libraries with cryptographic proof of every byte. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-5` | **Adaptive WAN Sharded Inference with Live Tail Migration** | Extend the C++20 Vulkan two-GPU sharding engine (`Qwen2.5-32B` split) to migrate active tail layers seamlessly to a standby peer if a worker disconnects mid-stream. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-6` | **Zero-Knowledge Hardware & Licence Attestation** | Let compute providers prove GPU/VRAM capacity, sandbox confinement mode, and allowed model licence scope without leaking private host topology or local file paths. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-7` | **Autonomous Peer Mesh Chaos & Fault-Injection Harness** | Continuously test packet loss, NAT rebinding, rogue node injection, and prompt-injection fencing across segmented Docker networks (`189+` probe matrix). | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UP2P-8` | **Sovereign LAN / Air-Gapped Team Mesh Preset** | One-command local-subnet discovery + Ed25519 team trust root so an office or home lab pools multiple PCs/GPUs with zero public internet dependency. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |

---

## 3. Creative Web GUI (`P2P-AI-Web`) & Website (`p2p-ai-docs`) Expansions (`GUI-P2P-1`..`GUI-P2P-6`)

| ID | Surface | Creative Feature |
|---|---|---|
| `GUI-P2P-1` | Web GUI + Website | **Live 3D Mesh Topology & Sharding Flow Map**: Real-time interactive 3D graph showing connected gateways, 5-language compute nodes, NAT hole-punch tunnels, active layer-shard splits, and per-hop RTT/tok/s telemetry. |
| `GUI-P2P-2` | Web GUI | **Trust-Tier & Licence Routing Policy Builder**: Visual rule editor for configuring `X-P2P-Trust`, SPDX licence allow-lists, per-key monthly token caps, and `served_model_engine` fallback chains with dry-run simulation. |
| `GUI-P2P-3` | Web GUI | **Live Multi-Node Sharding & GPU Split Studio**: Visual slider to partition model layers across local + peer GPUs (e.g., 46:18 Vulkan split), showing predicted VRAM usage, PCIe/WAN transfer time, and live decode speed. |
| `GUI-P2P-4` | Web GUI | **Sandbox Execution & WFP Netblock Live Inspector**: Inspect active sandbox sessions (`winbox-codex`, `codexbox-linux`, Docker `--network=none`), blocked egress attempts, and downloadable audit receipts. |
| `GUI-P2P-5` | Web GUI | **Universal Accounts (`p2p-accounts`) Passkey & Federation Console**: Manage WebAuthn passkeys, TOTP, OAuth PKCE clients, and cross-gateway federation trusts from one zero-secret dashboard. |
| `GUI-P2P-6` | Website (`p2p-ai-docs`) | **Interactive Gateway & Node-Language Matrix + Live Loopback Tester**: Filterable 5-language parity table (`Go`, `Rust`, `Python`, `TypeScript`, `C++20`) paired with loopback health/routing probes and all 68 dual-engine 3D Visual Labs. |
