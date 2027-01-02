# P2P-AI-Nodes (Project A)

> Part of [P2P-AI](../README.md). **Use it:** [lend your computer](../tutorial.md#4-lend-your-computer-to-a-network) · **Docker:** [peer node](../dockers.md#4-lend-your-computer-the-peer-node) · **API:** [node port](../docs/api/node-port.md), [node-local services](../docs/api/node-local.md) · **Develop:** [per-language guide](../docs/tutorials/language-dev-guide.md)

> **Go only in setups (ADR-034, 2026-11-23).** Every setup (the desktop app, `deploy/volunteer`, `deploy/peer-node`) runs the **Go node**. The Python, TypeScript, Rust and C++ nodes are **deprecated**: their code and tests stay here so they can be ported forward once the full network layout is tested, but no setup offers them (`deploy/peer-node` refuses them unless `P2P_ALLOW_DEPRECATED_NODE=1`, which only our own tests set). The developer and test stacks (`docker-compose.yml`, `deploy/compose.yml`) still build them for those tests. See [ADR-034](../docs/DECISIONS.md#adr-034--go-nodes-only-in-setups-deprecate-the-python-typescript-rust-and-c-nodes-keep-their-code).

The software contributors run to supply CPU/GPU power. A node runs local **Ollama** models, registers with a gateway, receives **signed commands**, enforces a local **resource policy**, and streams results back. The same node spec is implemented in five languages.

Contract: [`spec/NODE-SPEC.md`](spec/NODE-SPEC.md). Conformance vectors: [`spec/vectors.json`](spec/vectors.json) (regenerate with `python spec/gen_vectors.py`). Every implementation is tested against the same vectors plus a mock gateway and mock Ollama.

| Language | Folder | Build / test | Verified result |
|---|---|---|---|
| Python | [`Python/`](Python/README.md) | `python -m pytest tests` | 64 passed, 1 skipped |
| TypeScript | [`TypeScript/`](TypeScript/README.md) | `npm ci && npm test` | 64 pass, 0 fail, 1 skipped |
| Go | [`Go/`](Go/README.md) | `go test ./...` | ok |
| Rust | [`Rust/`](Rust/README.md) | `cargo test` | 23 passed |
| C++ | [`CPP/`](CPP/README.md) | `cmake -S . -B build -G Ninja && cmake --build build && ctest --test-dir build` | 25 passed |

The skipped/opt-in test is the real-Ollama test (`P2P_REAL_OLLAMA=1`); Ollama was not installed on the build machine of this table. Runs with a real Ollama are archived in [`HistoryTest/`](../HistoryTest/README.md) (area `ollama` and the Docker matrix runs).

## Feature parity

| Feature | Py | TS | Go | Rust | C++ |
|---|---|---|---|---|---|
| Registration (hello/auth/capabilities), gateway identity check | ✅ | ✅ | ✅ | ✅ | ✅ |
| Heartbeat + signed-command loop, backoff, re-register on 401 | ✅ | ✅ | ✅ | ✅ | ✅ |
| Ed25519 envelope verification (TTL, skew, replay cache) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Policy engine (modes, allowlist, digests, limits) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Max 2 loaded models (hard cap) + reconcile | ✅ | ✅ | ✅ | ✅ | ✅ |
| Hardware detection + model recommendation (CPU/GPU) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Ollama client (tags/ps/load/unload/pull/stream) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Prompt/file gzip compression, bomb cap, sha256 check | ✅ | ✅ | ✅ | ✅ | ✅ |
| Result compression | ✅ | ✅ | ✅ | ✅ | ✅ |
| Tool-call / chat passthrough (Ollama `/api/chat`) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Rate limit + concurrency limit + cancel | ✅ | ✅ | ✅ | ✅ | ✅ |
| Resource admission: RAM limit, memory fit on load, no load when busy ([NODE-SPEC 4, 8.2](../docs/features/node-resource-admission.md)) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Graceful shutdown, cancellation, bounded retries, jittered reconnect ([NODE-SPEC 11](../docs/features/node-lifecycle.md)) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Owner-only identity key file: 0600 / protected DACL at creation, no links, unsafe files tightened or refused ([NODE-SPEC 2.1](../docs/features/node-key-file.md)) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Signed envelopes parsed the same way: strict fields, overflow-free TTL check, replay cache on the decoded nonce ([NODE-SPEC 3.1](../docs/features/node-command-envelopes.md), vectors `envelope_cases`) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Loopback status endpoint (`/healthz`, `/status`) | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ollama_url` SSRF policy, checked on every resolved address (NODE-SPEC 10.1) | ✅ | ✅ | ✅ | ✅ | ✅ (local only: no Ollama https) |
| TLS to gateway (https) | ✅ | ✅ | ✅ | ✅ | ✅ (OpenSSL build; Windows: sidecar) |
| mTLS / CA file / cert pinning | ✅ | ✅ | ✅ | ✅ ([rustls](../docs/features/node-gateway-tls.md)) | ✅ |
| Status dashboard (Node Manager, [`Python/p2pmanager`](../docs/features/node-manager.md)) | ✅ | ✅ | ✅ | ✅ | ✅ (not run here) |
| Config GUI | tkinter (`Python/gui`, deleted 2026-12-12) | plan | plan | plan | plan |

Known gaps: the Windows (MinGW) C++ build has no TLS and needs a TLS-terminating sidecar for https (commands remain Ed25519-signed regardless); the Windows key file code of the Go, Rust, Python and TypeScript nodes ([NODE-SPEC 2.1](../docs/features/node-key-file.md)) has been run on one Windows 11 PC only (not on Windows Server, domain accounts or network drives); the Python Tkinter GUI was syntax-checked but never launched (the Node Manager dashboard works with every node and replaces it).

## Common CLI

All nodes: `--config <file> [--once] [--print-capabilities] [--version]`. Exit codes: 0 ok, 1 runtime failure, 2 bad config. Config: [`spec/node.example.json`](spec/node.example.json). Never put secrets in config; the identity key is a hex seed file (`*.key`, git-ignored).

## Docs

See [`docs/README.md`](docs/README.md): features, security model, API surfaces, latency, GUI plan, changelog, security log.
