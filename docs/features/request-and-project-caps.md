# Monthly request caps, per-project caps and the pre-dispatch cap check (Go gateway)

Roadmap: PRC-F-35, PRC-F-38. Code: `P2P-AI-Gateways/Go/internal/gateway/caps.go`; tests `caps_test.go`.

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
- A key that has a credits record keeps the existing credit logic for tokens (credits may cover overage); its request and project caps still apply.
- Persistence: key caps are fields of the key record (state file / Redis, as the token cap). Project counters are stored in the key store's usage map under `<key id>|p|<project>` and saved in `GATEWAY_STATE_FILE` with the other counters. With shared state (Redis) the key-level request count is shared; **project counters are per replica**.

## 3. How it is secure
- Admin-only configuration: `PATCH /v1/admin/keys/{id}` (user keys only; admin, monitor, issuer keys and admin-root refused) - NIST AC-6, CWE-269.
- Values are whole numbers 0 to 1e15, or `null` for off; negative, fractional, NaN, string and huge values are 400 (CWE-20, CWE-190). A negative value read from a damaged state file blocks (cap 0), never "no cap" (fail closed, CWE-636).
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
None new (Go standard library). CVE check: not applicable, no dependency added (2026-12-12).

## 6. Limitations and known risks
- Estimate is ceil(bytes/4) plus template overhead plus the requested output; it can be wrong either way. The output part is an upper bound, so a request near the cap may be refused although it would have finished under it. Mitigation: raise the cap or send a smaller `max_tokens`.
- Requests in flight at the same moment are not reserved; the count rises when they finish, so a burst can pass a request cap by up to the key's concurrency limit.
- Project counters are per replica with Redis. Combo model tries each count as a request.
- Changing the token-cap check from "used >= cap" to "used + estimate > cap" means a key with few tokens left can be refused earlier than before (test `TestChatWithAttachmentResolves` was changed from a 1-token cap to 1000 for this reason).

## 7. Troubleshooting
- 429 with the message "would be exceeded": lower `max_tokens`, or raise the cap. 400 "X-P2P-Project must be one value of 32 lowercase hex characters": fix the header; keys without project caps ignore the header.

## 8. Test evidence
[HistoryTest run 2026-12-12_141236Z_gateway-caps_9654735](../../HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md) (`go test ./...`: 11 packages passed, 0 failed).
