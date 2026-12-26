# Distributed AI Model Network - Multi-GPU Distributed Inference

This document explains how the P2P AI Network distributes a single large AI model across multiple physical GPUs across different peers in the network. This enables running models that are too large for any single GPU by splitting them into pipeline stages.

## The Problem: Single GPU Limitations

Modern large language models (LLMs) require massive VRAM:

| Model | Parameters | Approx. Size (Q4_K_M) | Min VRAM Required |
|-------|------------|----------------------|-------------------|
| Llama 3.1 8B | 8 billion | ~4.7 GB | ~8 GB |
| Qwen 2.5 32B | 32 billion | ~19 GB | ~24 GB |
| Llama 3.1 70B | 70 billion | ~40 GB | ~48 GB |
| DeepSeek R1 671B | 671 billion | ~380 GB | ~512 GB |

No single consumer GPU has enough VRAM to run 70B+ models. Even enterprise GPUs like the NVIDIA H100 (80GB VRAM) cannot run a 70B model at reasonable context lengths.

## The Solution: Pipeline Parallelism Across Multiple GPUs

Instead of running the entire model on one GPU, we **partition the model's layers across multiple physical GPUs** owned by different peers in the network.

### How Pipeline Parallelism Works

```
Model Architecture (e.g., Llama 3.1 70B):
Layer 0: Embedding
Layer 1-31: Transformer Layers
Layer 32: Output Norm + LM Head

Pipeline Partition (3 Workers):

Worker A (GPU Peer 1):
├── Layer 0: Embedding
├── Layer 1-10: Transformer layers
└── Sends activations to Worker B

Worker B (GPU Peer 2):
├── Layer 11-21: Transformer layers (receives activations from A)
├── Sends activations to Worker C

Worker C (GPU Peer 3 - APEX):
├── Layer 22-31: Transformer layers (receives activations from B)
├── Layer 32: Output Norm + LM Head
└── Generates final output tokens
```

Each worker:
1. Loads only its assigned model layers into VRAM
2. Receives activations from the previous stage
3. Computes its layers
4. Sends output activations to the next stage
5. The final stage generates output tokens

### Memory Requirements Per Worker

For a 70B model (40GB at Q4_K_M) partitioned across 3 workers:

| Worker | Layers | VRAM Required | Can Fit On |
|--------|--------|---------------|------------|
| Worker A | Layers 0-10 (11 layers) | ~14 GB | RTX 4090 (24GB) ✅ |
| Worker B | Layers 11-20 (10 layers) | ~13 GB | RTX 4090 (24GB) ✅ |
| Worker C | Layers 21-31 + Output (12 layers) | ~15 GB | RTX 4090 (24GB) ✅ |

Without pipeline parallelism, you would need a single GPU with ~40GB+ VRAM (A100 80GB or H100 80GB+).

---

## Run it

The programs that exist today split a model into **exactly two halves** (a head and a tail). The pictures with three
workers on this page explain the idea only.

- [`p2pshard`](commands/p2pshard.md) runs the head half on one node and answers the gateway; the tail half runs separately.
- [`p2psplit`](commands/p2psplit.md) starts both halves on one computer to try it.
- [`P2P-AI-Distributed/CPP`](../P2P-AI-Distributed/CPP/README.md) has the stage programs and their build steps.

`P2P-AI-Nodes/Python/src/worker.py` is an early sketch, not part of this path. Do not use it on a network.

---

## P2P Network GPU vs Traditional Ollama Provider

| Aspect | Traditional Ollama | P2P Network GPU Network |
|--------|-------------------|------------------------|
| **Model Execution** | Single machine runs entire model | Model split across multiple GPUs on multiple peers |
| **Maximum Model Size** | Limited by single GPU VRAM | Can run models larger than any single GPU |
| **Hardware Required** | Single high-end GPU | Multiple peers with any GPU/CPU combination |
| **Cost** | Expensive high-end GPU required | Pool existing hardware from multiple contributors |
| **Availability** | Single point of failure | Distributed - if one peer fails, others continue |
| **Scalability** | Limited by hardware | Scale by adding more peers |
| **Control** | Centralized | Distributed - anyone can contribute |

### Why Use P2P Network GPU Instead of Traditional Ollama?

**Scenario: Running Llama 3.1 70B**

| Approach | Hardware Required | Cost Estimate | Feasibility |
|----------|------------------|---------------|-------------|
| Traditional Ollama | NVIDIA H100 80GB (~$25,000+) | $25,000+ | Expensive, limited availability |
| P2P Network GPU | 3 × RTX 4090 24GB (~$3,600 total) | ~$3,600 | Affordable, distributed |

### How Model Loading Differs

**Traditional Ollama:**
```
User Request → Single Ollama Instance → Single GPU Loads Entire Model → Generate Response
```

**P2P Network GPU:**
```
User Request → Gateway Splits Model → Worker A (Layers 0-10) → Worker B (Layers 11-20) → Worker C (Layers 21-31 + Output) → Final Response
```

---

## Configuring for Distributed Model Execution

### Cluster Requirements for Large Models

To run a specific model across multiple peers, the cluster must have sufficient combined VRAM:

| Model | Min VRAM per Peer | Min Peers | Recommended Configuration |
|-------|------------------|-----------|---------------------------|
| Llama 3.1 8B | 8 GB | 1-2 | 1-2 × RTX 4090 (24GB) |
| Llama 3.1 70B | 24 GB | 2-4 | 2-4 × RTX 4090 (24GB) or 1-2 × RTX 4090 + H100 |
| Qwen 2.5 72B | 40 GB | 2-4 | 2 × RTX 4090 + 1 × H100 |
| DeepSeek R1 671B | 200+ GB | 8-16 | Multiple H100s or A100s |

---

## How Distributed Model Execution Differs from Traditional Ollama

| Aspect | Traditional Ollama | P2P Network GPU Distributed |
|--------|-------------------|----------------------------|
| **Model Storage** | Entire model on one GPU | Model layers split across peers |
| **VRAM Requirement** | Must fit entire model on one GPU | Each peer only needs VRAM for its assigned layers |
| **Maximum Model Size** | Limited by largest single GPU | Limited by combined VRAM of all peers in pipeline |
| **Inference Path** | Single GPU processes entire request | Activations flow through pipeline stages |
| **Failure Tolerance** | Single point of failure | Other stages can continue if one peer fails (with rescheduling) |
| **Scaling** | Buy bigger GPU | Add more peers to the network |

### Example: Running a 70B Model Across 3 Peers

**Peer 1 (RTX 4090 24GB):**
- Loads layers 0-10 (embedding + first 10 transformer layers)
- VRAM used: ~14 GB
- Sends activations to Peer 2

**Peer 2 (RTX 4090 24GB):**
- Loads layers 11-20 (middle transformer layers)
- VRAM used: ~13 GB
- Receives activations from Peer 1, sends to Peer 3

**Peer 3 (RTX 4090 24GB - APEX):**
- Loads layers 21-31 + output head
- VRAM used: ~15 GB
- Receives activations from Peer 2, generates final output

**Total VRAM used across network: ~47 GB** (enough for a 70B model that requires ~40GB)

Each peer only needs ~24GB VRAM, making it possible to run models that would otherwise require a single GPU with 40GB+ VRAM.

---

## Contributing Compute Power

To become a P2P network contributor:

Install a node: [compute supplier tutorial](tutorials/README.md) or the [volunteer setup](features/volunteer-all-in-one.md).

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Connection refused | Check gateway URL and network connectivity |
| TLS fingerprint mismatch | Verify TLS pin matches gateway certificate |
| Out of VRAM | Reduce model size or use CPU offload |
| Slow inference | Check network bandwidth between peers |
| Model not loading | Verify model is in catalog and peer meets VRAM requirements |

---

## Resources

- [Project Homepage](https://p2p-network-gpu.example.com)
- [Documentation](https://docs.p2p-network-gpu.example.com)
- [Discord Community](https://discord.gg/p2p-network-gpu)
- [GitHub Repository](https://github.com/p2p-network-gpu/p2p-network-gpu)

> **Note**: The example URLs above show production TLS-enabled configurations using port 8443 and domain names. For local testing without TLS, use `http://127.0.0.1:8080` instead.

