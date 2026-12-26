# Monthly request caps, per-project caps and the pre-dispatch cap check

Roadmap: PRC-F-35, PRC-F-38. Code: `P2P-AI-Gateways/Go/internal/gateway/caps.go` and `node_counts.go`; tests `caps_test.go` and
`node_counts_test.go`. The TypeScript gateway has the token cap, its check before dispatch and the limits for a node's
counts (`decentralized/gateway-core/src/core.ts`, `server.ts`, `node_counts.ts`), but not the three opt-in caps.

## 1. Overview
A user key already had a monthly token cap (`MonthlyCap`, `DEFAULT_MONTHLY_TOKENS`). Three opt-in caps are added to the same key record, and the token cap is now also checked **before** a request is dispatched, using a token estimate.

| Cap | Meaning | Default |
|---|---|---|
| `monthly_request_cap` | requests per UTC month for the key | off |
| `project_monthly_token_cap` | tokens per UTC month for each project of the key | off |
| `project_monthly_request_cap` | requests per UTC month for each project of the key | off |

A project is named by the request header `X-P2P-Project` (32 lowercase hex characters, the same pseudonym the Federation Hub uses). A request without the header counts under the bucket `none`, so leaving the header out does not skip a project cap.

## 2. How it works
```mermaid
flowchart LR
  R[request] --> E[enforce: token cap, request cap]
  E --> P[capPrecheck: used + estimate vs caps]
  P -->|fits| D[dispatch to node]
  P -->|does not fit| X[429 quota_exceeded]
  D --> M[RecordModel: measured counts]
  D --> Q[recordProject: project counters]
```
- Estimate = `EstimateTokens(prompt)` + 4 per message (chat-template role and separator tokens) + 3 (reply prime) + the output limit the client asked for (`max_tokens`/`num_predict`, lowered to `GATEWAY_MAX_OUTPUT_TOKENS`), or at least 1 output token when none is asked for. The template part was added 2026-12-12 after a PC run (182647Z_gateway_72e270e) showed a one-word request passing a 5-token cap and then measuring far above it; all additions saturate (no overflow). The check refuses when used + estimate is above a token cap, or when the request count has reached a request cap.
- After completion the existing metering records the measured counts (estimate fallback when a node reports none); project counters are updated with the same numbers. That is the reconciliation: the estimate only gates admission, it is never billed.
- **Limits for a node's counts** (2026-12-26). The measured counts are what the node says, and a contributor's node is not trusted. They are corrected once, where the answer enters the gateway, before metering, usage, credits or the speed estimate read them:

| Count | Taken when | Lowered to |
|---|---|---|
| reply (`eval_count`) | a number of at least 1; a fraction is cut off | the request's output limit (`num_predict`, else `GATEWAY_MAX_OUTPUT_TOKENS`) |
| prompt (`prompt_eval_count`) | the same | the bytes of the request sent to the node (attachments unpacked) + 1024 for what a chat template adds |
| embeddings (`prompt_eval_count`) | the same | the bytes of all inputs + 8 for each input |
| tokens of a swarm run | a number of at least 0 | the request's `max_tokens` |

  A count that is not taken is treated as missing, so the gateway's own estimate is charged. The estimate of a reply has the same limit as its count. Chats, streams, agent runs, drafts of lower tiers and the answers of a federation hub (`DGW_HUB_POOL`) all go through it; a hub had the same rule for its members already.
- A key that has a credits record keeps the existing credit logic for tokens (credits may cover overage); its request and project caps still apply.
- Persistence: key caps are fields of the key record (state file / Redis, as the token cap). Project counters are stored in the key store's usage map under `<key id>|p|<project>` and saved in `GATEWAY_STATE_FILE` with the other counters. With shared state (Redis) the key-level request count is shared; **project counters are per replica**.

## 3. How it is secure
- Admin-only configuration: `PATCH /v1/admin/keys/{id}` (user keys only; admin, monitor, issuer keys and admin-root refused) - NIST AC-6, CWE-269.
- Values are whole numbers 0 to 1e15, or `null` for off; negative, fractional, NaN, string and huge values are 400 (CWE-20, CWE-190). A negative value read from a damaged state file blocks (cap 0), never "no cap" (fail closed, CWE-636).
- A node's own token counts are limited to what the request can have (CWE-1284, CWE-20, CWE-770). A stored counter that is no use a cap can be compared with is set to 0 when it is read, in the state file and in Redis (CWE-636).
- Saturating addition on every sum (CWE-190). The header is validated (exactly one 32-hex value) and never echoed (CWE-117).
- At most 1024 distinct projects per key per month are tracked, and old months of a project are dropped (CWE-770, OWASP API4).
- A usage-service error denies the request (503, CWE-636).
- Month boundary is UTC. A clock that moves backwards reopens the older month's counters (no free reset); a clock that moves forward starts the month early. Both are bounded by the host clock (documented limit).

## 4. How to use it
```
curl -X PATCH $GW/v1/admin/keys/$KEY_ID -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"monthly_request_cap": 5000, "project_monthly_token_cap": 200000, "project_monthly_request_cap": 1000}'
```
Send `null` to switch a cap off. `GET /v1/admin/keys` and the PATCH answer show the three caps (`null` = off). A client then sends `X-P2P-Project: <32 hex>` with each request. Refusals are 429 `quota_exceeded` with `Retry-After: 3600`.

## 5. Dependencies
None new (Go standard library, Node.js built-ins). CVE check: not applicable, no dependency added (2026-12-12, 2026-12-26).

## 6. Limitations and known risks
- Estimate is ceil(bytes/4) plus template overhead plus the requested output; it can be wrong either way. The output part is an upper bound, so a request near the cap may be refused although it would have finished under it. Mitigation: raise the cap or send a smaller `max_tokens`.
- A node's count that is too low but at least 1 is believed: the gateway has no tokenizer of the model to check it with. So a node can still charge less than it did, but never more than the request allows.
- Agent runs, the missions and schedules that start them, and the missions of the TypeScript gateway do not estimate their steps. They stop when the cap is reached, so the last step can go over it by one answer.
- For text that is not ASCII the two gateways estimate differently: Go counts bytes, TypeScript UTF-16 units.
- Requests in flight at the same moment are not reserved; the count rises when they finish, so a burst can pass a request cap by up to the key's concurrency limit.
- Project counters are per replica with Redis. Combo model tries each count as a request.
- Changing the token-cap check from "used >= cap" to "used + estimate > cap" means a key with few tokens left can be refused earlier than before (test `TestChatWithAttachmentResolves` was changed from a 1-token cap to 1000 for this reason).

## 7. Troubleshooting
- 429 with the message "would be exceeded": lower `max_tokens`, or raise the cap. 400 "X-P2P-Project must be one value of 32 lowercase hex characters": fix the header; keys without project caps ignore the header.

## 8. Test evidence
[HistoryTest run 2026-12-12_141236Z_gateway-caps_9654735](../../HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md) (`go test ./...`: 11 packages passed, 0 failed).

[HistoryTest run 2026-12-26_133427Z_ci-replay_e2a4b95](../../HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95/RUN.md): limits of token counts and the monthly cap in both gateways
(Go with the race detector, TypeScript 82 + 90 tests, 129 shared API cases each, 24 deliberate faults noticed).
