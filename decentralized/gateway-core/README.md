# Gateway core (TypeScript library of the decentralized gateway)

> Part of [P2P-AI](../../README.md). Used by [`decentralized/gateway`](../gateway/README.md). Decision:
> [ADR-031](../../docs/DECISIONS.md#adr-030--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge).

This was the standalone TypeScript gateway (`P2P-AI-Gateways/TypeScript`). Since ADR-031 (2026-11-17) the Go gateway is
the only standalone gateway, and this code is kept only as the base library the decentralized gateway imports
(package name `p2p-gateway`, exports `.`, `./core`, `./node_counts`, `./options`, `./config`). Change it only for the decentralized
gateway; do not ship it on its own. It follows the gateway contract [`P2P-AI-Gateways/SPEC.md`](../../P2P-AI-Gateways/SPEC.md).
Zero runtime dependencies: `node:http(s)`, `fetch`, `node:crypto`, `node:zlib`.

## Build / test
```bash
cd decentralized/gateway-core
npm ci
npm test        # tsc + node:test: unit + e2e with a mock node and TLS (throw-away pair in tests/fixtures/)
```
`src/main.ts` can still start it alone for debugging on loopback (`npm start`); deployments use the decentralized
gateway or the Go gateway.

## Configuration, commands, curl examples
The same `GATEWAY_*` variables, endpoints, headers and admin GUI at `/admin` as the Go gateway's base API; see
[`P2P-AI-Gateways/README.md`](../../P2P-AI-Gateways/README.md) and [`SPEC.md`](../../P2P-AI-Gateways/SPEC.md). TLS via both `GATEWAY_TLS_CERT` and
`GATEWAY_TLS_KEY` (min TLS 1.2). Public non-loopback HTTP is rejected unless
`GATEWAY_ALLOW_INSECURE_HTTP=true` is explicitly set for development; loopback HTTP remains available.
Nodes that register an address (`POST /v1/nodes/register`) are called at public addresses only when
`GATEWAY_ALLOW_PRIVATE_NODES=false`; `GATEWAY_NODE_PRIVATE_HOSTS` opens single private `host:port` pairs. The rule is judged on
every connection: [docs/features/node-endpoint-guard.md](../../docs/features/node-endpoint-guard.md).
Trust levels: nodes are `private` (the `GATEWAY_OLLAMA_URL` node), `trusted` or `public`, and a request only reaches
nodes at or above its key's `min_trust` (or a stricter `X-P2P-Trust` header). Settings `GATEWAY_NODE_TRUST` and
`GATEWAY_DEFAULT_MIN_TRUST`; see [docs/features/gateway-trust-levels.md](../../docs/features/gateway-trust-levels.md).
Monitoring: set `GATEWAY_METRICS_TOKEN` to publish Prometheus metrics at `/metrics`; only that token can read them. Same
metrics as the Go gateway, see [docs/features/gateway-metrics.md](../../docs/features/gateway-metrics.md).

Model catalog: set `GATEWAY_MODEL_CATALOG_FILE` to the operator's allow-list (the Go gateway's file format). Unlisted models
answer 404, and a listed model is served only by the local Ollama when it holds the pinned digest. See
[docs/features/model-catalog.md](../../docs/features/model-catalog.md) section 2.1.

Reverse-proxy termination is also supported; see [`P2P-AI-Gateways/docs/TLS.md`](../../P2P-AI-Gateways/docs/TLS.md). The shared test certificate
is for tests only.

Model catalog, completions, embeddings, show and pull (same formats as the Go gateway, see
[`../../docs/features/gateway-api-routes.md`](../../docs/features/gateway-api-routes.md)):
```bash
# a key limited to some models (names or prefix*); refused models answer 404
curl -s -X POST localhost:8080/v1/admin/keys -H "Authorization: Bearer $ADMIN" -d '{"name":"rag","models":["nomic-embed-text","llama3*"]}'
curl -s localhost:8080/v1/models -H "Authorization: Bearer $KEY"          # live catalog, ETag
curl -s localhost:8080/v1/completions -H "Authorization: Bearer $KEY" -d '{"model":"granite4:3b","prompt":"Say hi","max_tokens":20}'
curl -s localhost:8080/v1/embeddings -H "Authorization: Bearer $KEY" -d '{"model":"nomic-embed-text","input":["a","b"]}'
curl -s localhost:8080/api/show -H "Authorization: Bearer $KEY" -d '{"model":"granite4:3b"}'
# admin: pull into the gateway's own Ollama (GATEWAY_OLLAMA_URL), digest checked
curl -s -X POST localhost:8080/api/pull -H "Authorization: Bearer $ADMIN" -d '{"model":"nomic-embed-text","digest":"sha256:<64 hex>","local":true}'
```
Generation options are range-checked and the output is capped by `GATEWAY_MAX_OUTPUT_TOKENS` (default 4096). A chat that cannot fit into its
key's monthly cap is refused before a node works on it, and a node's token counts are limited before the key is charged
([docs/features/request-and-project-caps.md](../../docs/features/request-and-project-caps.md)).

## Security notes
CWE-306/307/770/918/208/639/494; per-key model allow-lists (one check, refused = 404); output length capped; keys hashed (SHA-256); HMAC-signed node requests over the uncompressed body; streaming body cap;
no tool execution; undeclared model tool calls dropped. Dev dependencies only (`typescript`, `@types/node`);
`npm audit` reported 0 vulnerabilities when this was written — re-run `npm audit`.
