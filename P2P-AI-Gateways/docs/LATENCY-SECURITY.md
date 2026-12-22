# Latency improvements and security controls

## Latency
- Streaming end to end (SSE/NDJSON); failover only before the first chunk.
- Least-inflight routing within a tier; keep-alive connection pooling to nodes.
- gzip and context budgeting between tiers (lower tiers get <=2048 tokens, 128 predicted tokens).
- Tiered mode uses cheap lower tiers for notes so the apex only synthesizes.
- Background rebalancing and heartbeat expiry keep dead nodes out of routing.

## Security (CWE / ASVS refs)
| Control | Reference |
|---|---|
| API keys stored as SHA-256 hashes, shown once | CWE-256, ASVS V2 |
| Constant-time enroll-token compare | CWE-208 |
| Per-IP and per-key token buckets, concurrency caps, auth-failure lockout | CWE-770, CWE-307, API4 |
| Body size cap, tool/message validation | CWE-400, CWE-20 |
| SSRF guard on node endpoints, on every connection (`ALLOW_PRIVATE_NODES`, `NODE_PRIVATE_HOSTS`) | CWE-918, CWE-367 |
| HMAC-signed gateway-to-node requests with timestamp and nonce | CWE-345 |
| Client credentials never forwarded to nodes | CWE-201 |
| Lower-tier output treated as untrusted notes (prompt-injection containment) | OWASP LLM01 |
| Tools never executed by gateway/nodes; undeclared tool calls dropped | CWE-94 |
| Security headers, CSP on admin page | ASVS V14 |

## Roadmap
Ed25519-signed execution plans, gRPC/mTLS per `control.proto`. (Native TLS for Rust: done 2026-11-01. Header-read and
TLS handshake timeouts in Rust: done 2026-11-12, see `TLS.md`.)
