# Gateway API conformance suite

Status (2026-12-26): **built**. 129 cases in six profiles; both gateways, the Go one (`P2P-AI-Gateways/Go`) and the
TypeScript one (`decentralized/gateway`), pass 129 of 129. It is the "API fixtures" part of the shared conformance suite in [language-roadmap.md](../language-roadmap.md)
(MASTER-TODO section 11). Files: `P2P-AI-Gateways/conformance/` (`cases.json`, `run.py`, `mock_node.py`,
`test_run.py`). Command reference: [commands/gateway-conformance.md](../commands/gateway-conformance.md). Fixture
format: [files/gateway-conformance-cases.md](../files/gateway-conformance-cases.md).

## 1. Overview

Both gateways implement one contract, `P2P-AI-Gateways/SPEC.md`. Each has its own tests, written in its own
language by whoever built it, so nothing checked that they answer the same request the same way. Differences
creep in: a status code here, an error code there, a security control one gateway has and another does not. (The suite
was written for four gateways; the Python and Rust ones were removed with ADR-031.)

The conformance suite sends the same requests to every gateway and checks the answers against one set of
expectations. A gateway conforms when every case passes. The suite is also the gate for a future port: a new gateway
language is done when it passes the suite.

The shared conformance suite has three parts:

| Part | Where | Who must pass it |
|---|---|---|
| Golden NODE-SPEC frames (peer ids, auth, envelopes, policy, catalog, compression, platform records) | `P2P-AI-Nodes/spec/vectors.json` | all five nodes (their own test suites read the file) |
| Signed execution plans | the shared Go/C++ plan vector ([gateway-plan-signing.md](gateway-plan-signing.md)) | the Go gateway and the C++ stage worker |
| Gateway API fixtures | `P2P-AI-Gateways/conformance/cases.json` (this page) | both gateways |
| Addresses a node may register | `P2P-AI-Gateways/conformance/node-endpoints.json` ([files/gateway-conformance-cases.md](../files/gateway-conformance-cases.md#node-endpointsjson)) | Go and TypeScript gateway, in their unit tests |

## 2. How it works

```mermaid
flowchart LR
  r[run.py] -->|reads, validates| c[cases.json]
  r -->|builds, starts on 127.0.0.1| g[gateway under test]
  r -->|starts| m[mock_node.py: fixed answers]
  g -->|/api/chat, /api/tags ... signed| m
  r -->|requests per case| g
  r -->|checks answers, and what reached the node| v{PASS / FAIL / SKIP}
```

1. `run.py` validates `cases.json` against an allow-list of keys (a typo is an error, not a check that never runs).
2. For each gateway and each **profile** (a gateway configuration), it starts mock nodes on loopback, starts the
   gateway with fresh random secrets and the profile's `GATEWAY_*` settings, and waits for `/health`.
3. It runs the profile's cases in order. A case is one request plus expectations: status, JSON fields and types,
   lengths, headers, text that must or must not be in the body, the SSE or NDJSON stream format and the streamed
   text, and checks on the last request the mock node received. A case can save a value (a key, a node id, a job id)
   for later cases.
4. It stops the gateway and the mocks, then moves to the next profile.

The mock node answers like Ollama with fixed text (`conformance reply`, 7 prompt and 3 completion tokens), three-number
vectors for embeddings (4 prompt tokens), and model metadata that includes a modelfile and a license, which no gateway
may pass on. The message `TOOLCALL` makes it return two tool calls, one the client declared and one it did not. A mock
started as `broken` answers 500 to every request.

Profiles:

| Profile | Gateway setup | What it covers (cases) |
|---|---|---|
| `static` | the gateway's own node (`GATEWAY_OLLAMA_URL` = mock), which is `private`; `GATEWAY_MAX_BODY_BYTES=65536`, `GATEWAY_MAX_OUTPUT_TOKENS=256` | health; auth and roles; `x-api-key`; metrics token; model lists with `ETag` and 304; one model and an unknown one; loaded models; model metadata without modelfile or license; OpenAI and Ollama chat and generate, streaming and not; legacy text completions (default 16 tokens, streaming, `n` and `echo` refused); embeddings in three forms, signed, at most 256 inputs; options type-checked and the output-token cap (also for "no limit"); jobs and who may read them; tool definitions and dropped undeclared tool calls; validation; body limit; monthly quota and usage; key listing without secrets; trust allow-lists and headers; status; unknown routes; key deletion (67) |
| `registered` | no own node; nodes register over HTTP and start `public` (`GATEWAY_NODE_TRUST=public`) | registration, enrollment token, SSRF guard, heartbeat, node tokens, deregistration; trust levels end to end: no fallback (`no_eligible_node`), header raises but never lowers, lists filtered by level, admin level changes, reset on re-registration, the node never choosing its level; one model, loaded models, metadata, embeddings and completions under the same level rules (38) |
| `failover` | a `broken` edge node and a good mid node that accepts gzip | climb failover, the serving tier, gzip of node request bodies, 502 when every node fails (8) |
| `lockout` | `GATEWAY_AUTH_FAIL_LIMIT=3` | failed-auth lockout, even for a valid key afterwards (5) |
| `tiered` | a `draft` edge node and a final mid node, requests with `X-P2P-Mode: tiered` | the draft request (not streamed, `num_predict` 128, no tools, the last user message kept), the final request (the notes first as one system message with the untrusted marker, then the original messages and the client's tools, signed), a streamed tiered answer (6) |
| `tiered-broken` | a `broken` edge node and a good mid node, `X-P2P-Mode: tiered` | a failed draft is skipped and the answer still comes; with no notes the final node gets only the original messages (5) |

## 3. How it is secure

The suite is test code, but it handles secrets and starts processes, and its purpose is to verify security controls.

| Concern | Control | Reference |
|---|---|---|
| Secrets in output, logs or reports | Every secret is generated per run with `secrets`, passed only in the child's environment, and redacted (`<redacted>`) from every printed line, kept log and JSON report; a failed "must not echo" check never prints the value it found | CWE-798, CWE-532 |
| A developer's own settings change the result | Every inherited `GATEWAY_*` variable is removed before a gateway starts | NIST SA-11 (repeatable tests) |
| Something outside the machine reaches the test gateways | Gateways and mocks bind to `127.0.0.1` only | NIST SC-7 |
| Fixture data reaches a shell | Processes start from fixed argument lists, no shell (except `npm` on Windows, which is a `.cmd`); case data is only sent as HTTP | CWE-78 |
| A hung gateway or request | Per-request timeout (default 30 s), 60 s start-up limit, every gateway is terminated (then killed) when its profile ends | CWE-400 |
| A check that silently never runs | The fixture format is an allow-list; unknown keys, duplicate ids, unknown profiles and a missing `status` stop the run (exit 2); the runner's own tests feed each check a wrong answer and expect a failure | CWE-20 |

Security controls of the gateways that the suite checks on both:

| Control | Cases | Reference |
|---|---|---|
| Authentication on every API route, two header forms, roles | `auth.*`, `keys.deleted-key-refused` | NIST IA-2, AC-3; OWASP API2 |
| Failed-auth lockout | `lockout.*` | CWE-307, NIST AC-7 |
| Metrics only with the metrics token, never the admin key | `metrics.*` | NIST AC-6 |
| Keys never listed in clear | `keys.list-without-secrets` | CWE-200, CWE-312 |
| Job records only for their owner or an admin, without node names | `jobs.*` | CWE-639, CWE-200 |
| Node requests signed, client credentials never forwarded | `chat.openai`, `completions.text`, `embeddings.openai`, `trust.public-key-served`, `trust.embeddings-public-key` (mock checks) | SPEC section 7; CWE-522 |
| Undeclared tool calls dropped; tool definitions validated | `tools.*` | SPEC section 7; OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency |
| Body limit, quotas with `Retry-After`, output-token cap, embedding input cap | `validation.body-too-large`, `quota.*`, `limits.*`, `embeddings.too-many-inputs` | CWE-770, CWE-400, NIST SC-5 |
| Model metadata without the node's modelfile and license | `models.show` | CWE-200 |
| SSRF guard on node endpoints | `register.metadata-endpoint-refused` | CWE-918 |
| Enrollment token and node tokens | `register.bad-token`, `auth.user-key-cannot-enroll`, `heartbeat.bad-token`, `deregister.other-node-token` | CWE-306, NIST IA-3 |
| Trust levels: allow-lists, no fallback, header only raises, node never chooses its level, visibility | `trust.*`, `register.node-cannot-choose-level` | CWE-807, CWE-636, CWE-20, NIST AC-4, SC-24 |
| Bad values not echoed | `trust.header-unknown` | CWE-79, CWE-117 |
| Lower-tier draft text reaches the final model only as a marked, untrusted system note; drafts get no tools | `routing.tiered-*` (mock checks) | SPEC section 4; OWASP Top 10 for LLM Applications 2025, LLM01 Prompt Injection and LLM06 Excessive Agency |

Passing the suite shows the gateways behave the same for these requests; it is not a security assessment and does
not make any gateway compliant with a standard.

## 4. How to use it

```bash
# Both gateways (builds them first).
python3 P2P-AI-Gateways/conformance/run.py --gateway go,dts

# The Go gateway only (the default), one area, a JSON report.
python3 P2P-AI-Gateways/conformance/run.py --only trust --report conformance.json

# The runner's own tests (no gateway needed).
python3 -m unittest P2P-AI-Gateways/conformance/test_run.py
```

`scripts/test-all.sh` runs the runner's tests and then both gateways, so CI's `test-all` job on Linux does too.
`scripts/test-all.ps1` (Windows) still checks the Go gateway only: the other one has not been tried there yet. A run of
both takes about half a minute with the builds.

To add a case, edit `cases.json` ([files/gateway-conformance-cases.md](../files/gateway-conformance-cases.md)), run
the suite on both gateways, and fix the one that fails. A case may be limited to some gateways only with a
`skip_reason`; that marks a known parity gap, and the gap belongs in `P2P-AI-Gateways/README.md`'s parity table.

## 5. Dependencies

| Name | Version | Purpose | CVE status |
|---|---|---|---|
| Python standard library | 3.9 or newer | runner, mock node, runner tests | no third-party code added |
| The gateways' toolchains | as pinned by each gateway | building the gateway under test | unchanged by this suite |

## 6. Limitations and known risks

- Only the routes both gateways have. Go-only features (node port, approvals, Redis, uploads, projects, workspace
  copies and tools, plans) are tested by the Go gateway's own tests. `/api/pull` is not in the suite (it needs a
  registry digest to check against).
- Not yet covered: the distributed cluster, rebalancing, per-key request rates, native TLS, and the compression of
  the draft context (the fixtures are too short to be trimmed). `tiered` routing is covered since 2026-11-09. Rate limits are set high so the suite measures behaviour, not its own speed.
- Closed 2026-12-26: the TypeScript gateway had failed `quota.exceeded` and `usage.own`
  ([run](../../HistoryTest/runs/2026-12-22_170912Z_gateway-conformance_6726078/RUN.md)), because it refused a request only when
  a key's monthly cap was already used up. It now estimates the request first, as the Go gateway does
  ([request-and-project-caps.md](request-and-project-caps.md)). CI had not noticed, because its scripts called the suite
  with its default, the Go gateway only.
- The mock node is not a real model; the real-model runs stay `scripts/e2e-matrix.*` and the Docker runs.
- Cases check the contract, not exact wording: error messages are checked for type, not text. One exception: the
  untrusted-notes line that `tiered` mode puts before draft text is checked word for word, because that line is the
  control that tells the final model the notes are untrusted (SPEC section 4).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Exit 2, `cases.json: ...` | The fixture file has an unknown key, a duplicate id or an unknown profile | Fix the file; the message names the case |
| Exit 2, `build failed: npm ci` without network | npm cannot fetch the packages of the lockfile | Run it once with network; after that `node_modules` is there and `npm ci` is left out |
| `FAIL ... gateway exited at start` | The gateway refused its settings | Run with `-v` or `--keep-logs DIR` and read the log |
| `variable x is not set (an earlier setup case failed)` | A case that saves `x` failed first | Fix the first failing case of that profile |
| Every case of one profile fails at once | The gateway did not answer `/health` within 60 s | Check that nothing else uses loopback ports heavily; read the kept log |

## 8. Test evidence

- [HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95](../../HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95/RUN.md): 129 of 129
  with the Go gateway and with the TypeScript gateway.
