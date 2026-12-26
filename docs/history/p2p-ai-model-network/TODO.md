# Project B -- TODO   ([ ] not started, [~] partial, [x] done)

Reviewed 2026-12-26 against the code. This is an old plan: `[x]` with a note means that the step was built elsewhere or is
carried by the newer row named there.

## Protocol
- [x] control.proto v0.1 (identity, capabilities, typed commands, signed envelope, job events) compiles and passes `buf lint`; `buf breaking` guards field numbers and JSON names (2026-11-08). Service renamed `GatewayService`.
- [x] Version negotiation, plan wire format shared with Project A, resource-policy schema, examples. Built elsewhere: `protocol_min`/`protocol_max` in the node hello (`P2P-AI-Nodes/spec/NODE-SPEC.md`), signed plans in the gateway (`plan_sign.go`), node policy checked by `P2P-AI-Nodes/spec/vectors.json`, `node.example.json`

## Ollama Integration (ADR-014: wrap, don't fork)
The facade that was written here (`gateway/internal/ollama`: types, adapters, handlers, tests) never compiled and was
removed with the legacy gateway on 2026-11-08. The Ollama-compatible API now lives in all four gateways in
`../P2P-AI-Gateways/` (see its SPEC.md). Open work is tracked in `../../docs/MASTER-TODO.md`.
- [x] map_reduce orchestration: shard → dispatch → aggregate → compose across workers. Built 2026-12-26 for API clients ([long-text.md](../../features/long-text.md)); what is missing is in the row of [architecture.md](../../architecture.md) "Execution Modes"
- [x] pipeline mode: route through Project A's distributed runtime. Built as split models ([split-sessions.md](../../features/split-sessions.md)); runs on two machines are PRC-A-07 and PRC-D-01

## Worker
- [x] Policy gate: closed op set, digest allowlist, model cap, limits. The legacy `worker/internal/policy` copy was removed 2026-11-08; the rules are in every node (`P2P-AI-Nodes`, shared vectors in `spec/vectors.json`)
- [x] (built in the nodes, `P2P-AI-Nodes/`: signed commands with replay protection over pinned TLS instead of mTLS, hardware readings, model pulls, Ollama adapter, jobs in a separate sandbox) mTLS identity, signed-envelope verification + replay cache, capability/resource monitor, model manager, Ollama/llama.cpp adapter, job executor

## Gateway
Removed 2026-11-08. The legacy `gateway/` (scheduler, cluster scheduler, compression config, Ollama facade) never
compiled. Registry, peer auth, heartbeats, tiers, plan signing and queues are in `../P2P-AI-Gateways/`. The scheduler's
ideas (model affinity, caps, eviction) are tracked in `../../docs/MASTER-TODO.md` section 6; the old code can be read
in git history at commit `d3d57a6` (the last `main` that still had it).
- [x] Worker-to-gateway Connect stream (gRPC+Protobuf over mTLS). Built differently: the node opens an HTTPS connection to the gateway (NODE-SPEC). Whether gRPC is still wanted is the owner's row PRC-G-14

## Clients
- [x] (built: `P2P-AI-Clients/`, `P2P-AI-Web/`) CLI, Go/TS/Python SDKs, React admin UI + chat with job-event progress

## Security
- [x] (built: [security-model.md](../../security-model.md), the runtime's [THREAT-MODEL.md](../../../P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md), [ci-security-scanning.md](../../features/ci-security-scanning.md); a key service for the plan key is PRC-A-23) Threat model, key lifecycle, trust domains, file-chunk/hash cache policy, audit tests, dependency/SBOM scanning in CI

## Verification debt
- [x] `buf build`/`buf lint` for `control.proto` in `scripts/lint-all.*` and a CI job (2026-11-08)
