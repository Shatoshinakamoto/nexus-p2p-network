# Universal Architecture

One picture of the whole system, valid for every implementation language. Names: **P2P-AI-Nodes** (compute suppliers), **P2P-AI-Gateways** (coordinator), **P2P-AI-Web** (frontend, `P2P-AI-Web/TypeScript/`). Older detail: [architecture.md](architecture.md).

```mermaid
flowchart LR
  U[User / app / agent] -->|HTTPS Ollama or OpenAI-style API| G[P2P-AI-Gateways]
  W[web frontend] --> G
  G -->|control: signed plans, mTLS| T1[Tier 1 standard cluster]
  G --> T2[Tier 2 aggregator cluster]
  G --> T3[Tier 3 apex-prep cluster]
  G --> T4[4th: distributed-model cluster]
  T1 -->|compressed partial results| T2 --> T3 --> A[Apex cluster >= 64 GB VRAM]
  T4 <-->|direct activation channel, mTLS| T4
  N[P2P-AI-Nodes software] --- T1
```

## Single-node provider inference path (v1 — mandatory baseline)

The normal request path is web/API → gateway → provider P2P node → provider-local Ollama.
The provider node owns the Ollama connection and initiates its authenticated outbound peer session: it
connects to the gateway's node port (8090), presents the enrollment token, proves its own Ed25519 key, and
receives jobs the gateway signed with its own Ed25519 key on each heartbeat. The Go gateway does this in
process (`GATEWAY_NODE_LISTEN`, 2026-11-07). NodeBridge, the earlier separate adapter between NODE-SPEC and the
gateway registration/HMAC contract, remains only for the Python, TypeScript and Rust gateways.
The gateway is the control-plane scheduler and API boundary; it must not have direct network access to a
provider's Ollama service in P2P deployments.

```mermaid
flowchart TD
  C[Client] --> I[Fixed-upstream ingress]
  I --> W[Web frontend]
  I --> G[P2P gateway API]
  W --> G
  N[Provider P2P node] -->|outbound: enroll, heartbeat, results| G
  G -.->|signed jobs on the heartbeat| N
  N --> O[Provider-local Ollama]
```

Legacy direct gateway-to-Ollama development is available only through the explicit
`docker-compose.direct.yml` compatibility overlay. It is not the P2P architecture and is not valid
evidence for P2P acceptance.

## The three tiers plus the fourth cluster

1. **Climb:** lower-tier clusters (small GPUs/CPUs) each answer a share of the request. Their results are compressed and passed up. A higher tier re-checks them against the **original prompt** (drift check) and refines them. The apex cluster (min VRAM configurable, default 64 GB) writes the final answer.
2. **Fourth cluster:** many nodes jointly run **one** large model, split by layers (pipeline parallelism, ADR-002). Activations flow node to node directly; the gateway never relays tensors (ADR-001). This enables models and contexts bigger than any single GPU.
3. **CPU nodes** join a CPU-offload cluster (`GATEWAY_ENABLE_CPU_OFFLOAD_CLUSTER`).
4. **Rule:** at most 2 models loaded per node (`GATEWAY_STRICT_MAX_MODELS_PER_PEER`).

## Planes

| Plane | Carries | Transport | Owner |
|---|---|---|---|
| Client | prompts, streamed tokens, tool calls | HTTPS JSON/SSE | Gateways |
| Control | enrol, heartbeat, signed execution plans, model load | NODE-SPEC over HTTPS, node-initiated, to the gateway's node port (Go gateway built in; NodeBridge for the other gateways); versioned gRPC/Protobuf over mTLS is planned (`control.proto`) | Gateways + Nodes |
| Data | activations/KV frames | framed binary TCP + mTLS, direct worker-to-worker; never through gateway or web | Nodes |

## The four original projects

| # | Project | Where | Status |
|---|---|---|---|
| 1 | Supplier daemon | Nodes | done; closed 2026-12-12, remaining work: PRC-B-54, PRC-B-55, PRC-A-12 |
| 2 | Gateway peer | Gateways | done; closed 2026-12-12, remaining work: PRC-B-01a, PC-RS-1 to PC-RS-3 |
| 3 | Public API + frontend | Gateways + web | done; closed 2026-12-12, remaining work: PRC-B-40 |
| 4 | Ollama fork (virtual GPU) | none | deferred (ADR-014) |

## Repository layout

`P2P-AI-Nodes/<Lang>/` and `P2P-AI-Gateways/<Lang>/` hold one implementation per language; `P2P-AI-Web/TypeScript/` is the only web implementation (moved from `p2p-ai-model-network/web/` on 2026-11-08) and `P2P-AI-Distributed/CPP/` holds the C++ distributed runtime (moved from `distributed-ai-model-network/` on 2026-11-08). Legacy `p2p-ai-model-network/` holds code not yet migrated. Status per requirement: [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md).
