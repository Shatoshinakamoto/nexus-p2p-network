# P2P-AI-Gateways (Project B)

> Part of [P2P-AI](../README.md). **Use it:** [tutorial part 5](../tutorial.md#5-run-a-gateway-without-docker) · **Docker:** [host a network](../dockers.md#5-host-a-network-the-peer-gateway) · **API:** [gateway routes](../docs/api/gateway.md), [node port](../docs/api/node-port.md) · **Develop:** [per-language guide](../docs/tutorials/language-dev-guide.md)

Gated gateway peer: HTTPS endpoint that authenticates peers/users, rate limits and flood-protects, routes
across configurable tiered clusters (low-end climbing to the high-end apex, plus a special `distributed`
cluster), compresses context between tiers, streams status/progress, meters tokens, and exposes
Ollama- and OpenAI-compatible agentic APIs (tool calls are client-executed; the gateway and nodes never run tools).

The contract is [`SPEC.md`](SPEC.md). **There is one gateway: [`Go/`](Go/README.md)** (standard library, `go test -race ./...`).
It is the only gateway with the node port (nodes attach over the network with enrollment, approval and TLS),
`/v1/runs`, capability records, missions, federation and discovery.

The Python, TypeScript and Rust gateways and NodeBridge were removed on 2026-11-17
([ADR-031](../docs/DECISIONS.md#adr-030--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge));
the last commit that has them is 56e497b. The TypeScript gateway's code lives on as the base library of the
decentralized gateway, in [`decentralized/gateway-core`](../decentralized/gateway-core/README.md). Nodes still come in five
languages (`P2P-AI-Nodes/`) and all attach to the Go gateway.

The Go gateway and the decentralized gateway must also pass the **conformance suite** in [`conformance/`](conformance/): 129
requests on loopback with a mock node (`python3 conformance/run.py --gateway go,dts`; without the option it checks the Go
gateway only; see [docs/features/gateway-conformance.md](../docs/features/gateway-conformance.md)). CI on Linux runs both.

## Docs
- [`.env.example`](.env.example): all configuration keys.
- [`docs/GUI-PLAN.md`](docs/GUI-PLAN.md), [`docs/LATENCY-SECURITY.md`](docs/LATENCY-SECURITY.md)
- [`docs/TLS.md`](docs/TLS.md), [`docs/CHANGELOG.md`](docs/CHANGELOG.md), [`docs/SECURITY-LOG.md`](docs/SECURITY-LOG.md)

Protocol dirs (`P2P-AI-Distributed/CPP/protocol`, `protocol/control`) are unmodified. The Go gateway signs execution plans with Ed25519 ([docs/features/gateway-plan-signing.md](../docs/features/gateway-plan-signing.md)); gRPC between gateway and workers is a roadmap item.
