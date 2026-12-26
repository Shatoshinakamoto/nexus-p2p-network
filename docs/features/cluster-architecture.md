# Cluster Architecture — 3-Way Tiers + 4th Apex Cluster

> **Early design, kept for its reasoning.** Today the gateway has the tiers that `GATEWAY_CLUSTERS` names (default
> `edge:0,mid:16,apex:64`, by GPU memory) and two modes (`GATEWAY_ROUTING_MODE`): `climb`, where one node answers and a
> higher tier takes over when it fails, and `tiered`, where one node of each lower tier writes notes for the top tier.
> The prompt is not cut into shards, and the JSON settings below are not read by any program. See
> [universal-architecture.md](../universal-architecture.md) and [SPEC.md](../../P2P-AI-Gateways/SPEC.md).

## Overview

The P2P Network GPU uses a **3-way cluster design with a 4th apex cluster** for
distributed inference. Requests climb from lower-end clusters up to higher-end
clusters for progressive synthesis, producing a thorough final response.

```
Client Request
     │
     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Tier 1: Standard GPU/CPU Clusters (8-32 GB VRAM)               │
│  • Input shard processing                                       │
│  • Parallel shard execution across workers                      │
│  • Compressed partial responses                                 │
└─────────────────────────────────────────────────────────────────┘
     │  compressed shard responses
     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Tier 2: Aggregator Clusters (32-64 GB VRAM)                    │
│  • Partial synthesis of tier 1 outputs                          │
│  • Cross-shard context merging                                  │
│  • Compressed aggregate responses                               │
└─────────────────────────────────────────────────────────────────┘
     │  compressed aggregate
     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Tier 3: Apex Prep Clusters (64-96 GB VRAM)                     │
│  • Final preparation before apex                                │
│  • Context consolidation                                        │
└─────────────────────────────────────────────────────────────────┘
     │  compressed prep
     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Tier 4: Apex Cluster (≥64-96 GB VRAM, configurable)            │
│  • Final thorough response synthesis                            │
│  • Higher context capabilities                                  │
│  • Response verification against original prompt                │
└─────────────────────────────────────────────────────────────────┘
     │  final response
     ▼
   Client
```

## Cluster Tiers

| Tier | Name | VRAM Range | Purpose |
|------|------|------------|---------|
| 1 | Standard GPU/CPU | 8-32 GB | Input shard processing, parallel execution |
| 2 | Aggregator | 32-64 GB | Partial synthesis, cross-shard merging |
| 3 | Apex Prep | 64-96 GB | Final preparation before apex |
| 4 | Apex | ≥64-96 GB (configurable) | Final thorough response synthesis |

## Configuration

Cluster behavior is configured via the gateway admin:

```json
{
  "targetClusterSplits": 3,
  "apexClusterMinVramGb": 64,
  "enableApexSynthesis": true,
  "maxClustersPerRequest": 8,
  "enableCpuFallback": true,
  "compressionFormat": "zstd-json-binary"
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `targetClusterSplits` | 3 | Number of worker clusters (1-8) |
| `apexClusterMinVramGb` | 64 | Minimum VRAM for apex cluster (32-128 GB) |
| `enableApexSynthesis` | true | Enable apex final synthesis |
| `maxClustersPerRequest` | 8 | Max clusters used per request |
| `enableCpuFallback` | true | Enable CPU-only peer mesh |
| `compressionFormat` | `zstd-json-binary` | Wire compression format |

## How Requests Climb the Ladder

1. **Tier 1 (Standard):** The gateway shards the input prompt and attached files
   across standard GPU/CPU workers. Each worker processes its shard independently
   and produces a compressed partial response.

2. **Tier 2 (Aggregator):** Compressed shard responses are decompressed and
   merged by aggregator clusters. Cross-shard context is reconciled.

3. **Tier 3 (Apex Prep):** The aggregate is prepared for final synthesis,
   resolving any remaining context gaps.

4. **Tier 4 (Apex):** The apex cluster (≥64-96 GB VRAM) runs a higher-end
   model to produce the final thorough response. This enables higher context
   capabilities than any single tier could achieve alone.

## Prompt Rechecking (Ladder Verification)

As responses climb from tier to tier, each tier **rechecks its output against
the original prompt** to detect drift, hallucination, or missing context:

- **Keyword overlap heuristic:** Response should contain key concepts from the
  original prompt.
- **Stricter thresholds at higher tiers:** Apex (tier 4) requires ≥30% keyword
  overlap; tier 1 requires ≥15%.
- **Response length check:** Responses much longer than the prompt may
  indicate hallucination.
- **Chain verification:** All per-tier results are aggregated; any drift is
  reported to the client.

## Compression (Eco-Friendly Bandwidth)

All inter-cluster traffic uses configurable compression:

- **zstd-json-binary** (default): 3.85x compression, fast dictionary for LLM
- **toon-compact**: 3.45x, token-oriented object notation
- **lz4-msgpack**: 2.95x, ultra-low latency wire

Compression applies to:
- User prompts before cluster dispatch
- Attached files before cluster transfer
- Inter-cluster activation transfers (optional, deferred)

Decompression is bounds-checked (64 MiB cap) to prevent decompression bombs.

## Latency Characteristics

| Hop | Base Latency | Notes |
|-----|-------------|-------|
| Tier 1 processing | 10 ms | Input shard processing |
| Tier 2 aggregation | 25 ms | Cross-shard merging |
| Tier 3 prep | 50 ms | Context consolidation |
| Tier 4 apex | 100 ms | Final synthesis (higher context) |
| Inter-cluster transfer | 5 ms per hop | Compressed transfer |

Total estimated latency for a 4-tier request: ~190 ms + model inference time.

## Security

- Cluster assignments come from signed execution plans (ADR-005)
- Workers validate their own cluster membership and capacity (ADR-006)
- Gateway is control plane only; cluster data flows worker-to-worker (ADR-001)
- Compressed data is validated after decompression (CWE-409)
- Prompts are never logged (privacy)

## Limitations

- Apex synthesis requires ≥64 GB VRAM per apex peer (configurable)
- WAN tensor parallelism is not a practical first target
- Compression is optional; uncompressed path always works
- Real mTLS/AEAD transport is TODO (PlainTcpTransport is DEV ONLY)
