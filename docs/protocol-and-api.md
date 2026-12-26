# Protocol and API Reference (universal)

> The route-by-route developer reference is [docs/api/](api/README.md) (2026-11-12). This page stays the summary of the
> protocols every language shares, with what is implemented and what is only specified.

Normative spec shared by all languages. Legend: **[impl]** exists in code, **[partial]**, **[spec]** specified only (not implemented). Quick curl examples: [network-api.md](network-api.md); CLI: [commands.md](commands.md).

## 1. Ollama-compatible surface (Gateways)

| Endpoint | Status | Notes |
|---|---|---|
| `POST /api/chat` | [impl] all 4 gateways | `model`, `messages[]`, `stream` (NDJSON/SSE). Max body `GATEWAY_MAX_REQUEST_BYTES` (16 MiB). |
| `POST /api/generate` | [impl] all 4 gateways | `model`, `prompt`, `stream`. |
| `GET /api/tags` | [impl] all 4 gateways | Model catalog (tag, digest, VRAM, tier). |
| `GET /health` | [impl] all 4 gateways | `{"status","ollama_reachable","timestamp"}`; worker also `GET /status`, `GET /models`. |
| `GET /api/version` | [impl] all 4 gateways | |
| `/api/show`, `/api/ps`, `/api/embed`, `/api/embeddings`, `/api/pull` | [impl] all four gateways | `pull` admin-only, a signed node operation. See [features/gateway-api-routes.md](features/gateway-api-routes.md). |

## 2. OpenAI-compatible surface [impl] (`/v1/chat/completions`, `/v1/models`; `/v1/completions` and `/v1/embeddings` [impl] all four gateways)

- `POST /v1/chat/completions` (stream via SSE `data: {...}` ending `data: [DONE]`), `GET /v1/models` (Go: live, per-key catalog), `POST /v1/completions`, `POST /v1/embeddings`.
- Request: `model`, `messages[{role,content}]`, `stream`, `temperature`, `max_tokens`, `tools`, `tool_choice`.
- Response includes `usage{prompt_tokens,completion_tokens,total_tokens}`.
- Errors: `{"error":{"message","type","code"}}`.

## 3. Agentic / tool-call surface [impl] (client-executed; e2e-verified, see [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) R-021)

1. Client sends `tools:[{type:"function",function:{name,description,parameters(JSON Schema)}}]`.
2. Model replies with `tool_calls:[{id,type:"function",function:{name,arguments(JSON string)}}]`, `finish_reason:"tool_calls"`.
3. **The client executes the tool** and sends `{role:"tool",tool_call_id,content}`.
4. Gateway validates `arguments` against the schema and caps count/size. **Contributor nodes never execute tools** (ADR-004, only typed inference operations). A gateway-side tool executor is a later, separately sandboxed component.
5. Ollama form: `message.tool_calls[].function{name,arguments(object)}` and `role:"tool"` messages.

## 4. Authentication, rate limits, metering

| Topic | Design | Status |
|---|---|---|
| Auth | `Authorization: Bearer <api-key>` (keys hashed at rest, shown once, scoped, revocable); web users use signed, HttpOnly, SameSite session cookies. | [impl] gateways: hash-only keys; web: opaque server-side sessions + CSRF (R-032, R-054). |
| Roles | `admin` unrestricted; `user` restricted; `disabled`. | [impl] web and gateways |
| Rate limits | Per key and per IP: requests/min and tokens/min, token-bucket; reply `429` with `Retry-After`. Fail **closed**. | [impl] gateways (per-key/IP, lockout) and web `lib/ratelimit.ts`; in-memory, single process |
| Caps | Monthly tokens/requests per user/project. | [impl] per-key monthly token caps in both gateways (`DEFAULT_MONTHLY_TOKENS`) and web `api/usage`; monthly request and per-project caps in the Go gateway (PRC-F-35, [request-and-project-caps.md](features/request-and-project-caps.md)) |
| Metering | Tokens as reported by the model tokenizer (`prompt_eval_count`, `eval_count` in Ollama; `usage` in OpenAI). Pre-check with estimate, reconcile after completion. | [impl] reported counts, limited to what the request can have, with an estimate fallback (`EstimateTokens`); check with an estimate before a node works on the request (PRC-F-38), in both gateways since 2026-12-26 |

## 5. Status codes

`400` invalid JSON/parameters, `401` missing/invalid credentials, `403` forbidden, `404` unknown model, `413` body too large, `429` rate/cap exceeded, `502/503` no capable cluster or backend down, `504` stream timeout (`GATEWAY_STREAM_TIMEOUT`).

## 6. Control plane (Gateways <-> Nodes) [spec; schema in `protocol/control/proto/p2p/v1/control.proto`]

`HELLO` (versions, capabilities) -> `CHALLENGE` (nonce) -> `REGISTER` (signed identity, VRAM/CPU/RAM/bandwidth, `--max-models`) -> periodic `HEARTBEAT` -> `EXECUTION_PLAN` (Ed25519-signed, model digest, layer range, expiry, nonce) -> `STATUS`/`ABORT`. Failure recovery = abort + reschedule (ADR-007). Workers re-validate every plan against local policy (ADR-006).

**Implemented 2026-12-12 (Go gateway, all nodes):** `hello` and `POST /v1/nodes/register` accept `protocol_min`/`protocol_max`; the gateway answers the highest common `protocol_version` or HTTP 426 `unsupported_protocol_version`; senders of neither are v1. Register and heartbeat accept the node's own `max_concurrent_jobs` and `rate_limit_per_min` (bounded; the gateway schedules within the smaller of its cap and the node's). See NODE-SPEC 1.1 and 7.1.

## 7. Data plane (Nodes <-> Nodes)

Framed binary TCP over mTLS, credit-based flow control, sequence numbers + nonce replay cache, optional zstd/lz4 payload compression. See `P2P-AI-Distributed/CPP/protocol/protocol-v0.1.md`.

## 8. Streaming progress events

Frontend SSE events: stage name, percent, ETA, comment text (`P2P-AI-Web/TypeScript/src/lib/engine.ts`). Final event carries usage and compression savings.
