# Paid chat jobs (x402 settlement, NSR-33)

## 1. Overview

Free use of the network is the default and is unchanged. A client that wants **paid** capacity adds
`X-P2P-Pay: paid` to a chat request (`/v1/chat/completions`, `/api/chat`, `/api/generate`). The gateway then
asks for payment with a standard x402 v2 HTTP 402 answer that carries a signed quote
([pay-quotes.md](pay-quotes.md), NSR-31). The client pays on one of the chains the quote offers and sends the
request again with the payment. The gateway has the operator's **x402 facilitator** check and settle the payment.
Then it signs a receipt, keeps it in a ledger file and runs the job.

The gateway never holds a payer's key and does no chain work itself. Checking signatures, broadcasting and
confirming transactions is the facilitator's job, as defined by x402 v2 (section 7). This is how the gateway
covers all 13 chains: it supports whatever chains the chosen facilitator supports.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as Client (9Router wallet)
  participant G as Gateway
  participant F as x402 facilitator
  participant N as Node
  C->>G: POST /v1/chat/completions + X-P2P-Pay: paid
  G-->>C: 402 + PAYMENT-REQUIRED (signed quote for this key + job)
  C->>C: verify quote signature, check own caps, sign payment
  C->>G: same request + PAYMENT-SIGNATURE (x402 PaymentPayload, quote echoed)
  G->>G: quote = ours, unexpired, this key + job, option offered; take quote once
  G->>F: POST /verify, then POST /settle
  F-->>G: isValid / success + transaction
  G->>G: sign receipt, append to ledger (fsync)
  G->>N: run job (completion limit = quoted limit) + attest_nonce in the signed command
  N-->>G: answer + node_attest (node's Ed25519 signature, NSR-33b)
  G->>G: verify node signature, append co-signed "served" record + payout split
  G-->>C: answer + PAYMENT-RESPONSE + X-P2P-Pay-Receipt
```

- **Job price**: the quote covers an estimated prompt size plus the completion limit. The prompt estimate is
  about 1 token per 3 bytes of message content, plus 8 per message. The completion limit is the request's
  `max_tokens`, capped at `GATEWAY_MAX_OUTPUT_TOKENS`. The gateway pins the job's completion limit to the quoted
  value, so a job never produces more than was paid for. Sending the same request again gives the same job hash.
- **Ordering**: "upfront" (x402 v2 section 6.1). The payment is verified and settled before the job runs.
  Streamed answers send their headers first, so the receipt has to exist before the job starts.
- **Receipts**: Ed25519 over `"NEXUS-PAY-RECEIPT-v1\0"` followed by these fields joined with `"\n"`: receipt_id,
  status, quote_id, gateway_id, key_id, model, price_micro_usd, fee_micro_usd, network, asset, amount, pay_to,
  payer, transaction, at. The key is the same pay key that signs quotes, under a different prefix, so a receipt
  and a quote can never be swapped. Status is `settled`, or `refund_due` when the job failed before answering.
  `GET /v1/p2p/pay/receipts` lists the asking key's receipts.
- **Co-signed served records** (NSR-33b, 2026-12-21, `pay_served.go`): for a paid job the gateway draws a 128-bit
  nonce. An attached node that lists the `job_attest_v1` feature gets it inside the signed `run_inference`
  command (`attest_nonce`) and signs its `completed` event with its identity key ([NODE-SPEC 3.3 "Job
  attestation"](../../P2P-AI-Nodes/spec/NODE-SPEC.md)): `"NEXUS-JOB-ATTEST-v1\0"` + job_id, nonce, model_digest,
  tokens, result_sha256 joined with `"\n"`. The gateway verifies it with the key the node proved at hello and
  appends a `"kind":"served"` line to the pay ledger, signed by the pay key under `"NEXUS-PAY-SERVED-v1\0"` over
  every field (including the node's signature), so the record carries both signatures.
- **Payout split**: in a co-signed record from a node bound to a contributor (node approval `contributor_key` or a
  contributor account), the quoted price (`payout_micro_usd`) is owed to that contributor and the gateway fee
  (`fee_micro_usd`) to the operator; they add up to what was paid. Anything not co-signed (plain HTTP nodes,
  federation members, nodes attached to another replica, old nodes, a bad signature) pays the `operator` in full.
  `GET /v1/p2p/pay/payouts` shows totals (own key; admins all). The gateway holds no payer key, so the operator
  pays these out; the ledger is the signed record of what is owed.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Fake or edited quote (cheaper amount, other pay-to) | Echoed quote must verify with the gateway's pay key; the chosen option must equal one the signed quote offered, field by field | CWE-347, CWE-345 |
| Replay or parallel reuse of one payment | Quote bound to key + job hash, taken once **before** the facilitator call; chain nonces (EIP-3009) checked by the facilitator | CWE-294 |
| Another key's quote or receipts | Quote must name the asking key; receipt list filtered by key (admins see all) | CWE-639, OWASP API1 |
| Job larger than paid | Completion limit pinned to the quote; prompt estimate is part of the job hash | CWE-770 |
| Hostile facilitator text echoed to clients | Only plain `[a-z0-9_]` reason codes are passed on, everything else becomes `payment_refused` | CWE-117, CWE-79 |
| SSRF through the facilitator setting | URL fixed at start, https (http only to loopback, DEV ONLY), no redirects, 20 s timeout, 64 KiB answers | CWE-918, CWE-319 |
| Lost or edited payment records | Signed receipts, fsync per line, 0600 file, symlinks refused, every line verified at start (fail closed) | NIST AU-9, AU-10 |
| Secrets in logs | Facilitator token from an owner-only file, never logged; payment signatures never logged | CWE-532 |
| Oversized payment header | One header of at most 16 KiB; strict x402 v2 shape | CWE-20, CWE-400 |

Writing code this way does not by itself make the gateway compliant with any standard; that needs an assessment.

## 4. How to use it

1. Turn on quotes ([pay-quotes.md](pay-quotes.md)): `GATEWAY_PAY_QUOTES=on`, plus the key file and the price list.
2. Choose an x402 facilitator that supports the chains in your price list, and set:
   `GATEWAY_PAY_FACILITATOR_URL=https://facilitator.example`,
   `GATEWAY_PAY_LEDGER_FILE=/var/lib/gateway/pay-ledger.jsonl`, and, if the facilitator wants one,
   `GATEWAY_PAY_FACILITATOR_TOKEN_FILE=/run/secrets/facilitator.token` (0600).
3. Client side (by hand; 9Router's network wallet does this for you, NSR-32):

   ```bash
   # 1) ask: get the 402 and its quote
   curl -si -H "Authorization: Bearer $KEY" -H 'X-P2P-Pay: paid' -H 'Content-Type: application/json' \
     -d '{"model":"qwen2.5:7b","max_tokens":200,"messages":[{"role":"user","content":"hi"}]}' \
     https://gateway.example/v1/chat/completions
   # 2) pay: build an x402 v2 PaymentPayload for one "accepts" entry, echo the quote in
   #    extensions["nexus-quote"].info, base64 it, send the same body again with PAYMENT-SIGNATURE: <base64>
   ```

## 5. Dependencies

Go standard library only. No new modules.

## 6. Limitations & known risks

- **Trust in the facilitator**: a facilitator that reports a settlement that never happened would get jobs run
  for free. Use one you trust, and reconcile receipts against the chain using the `transaction` field.
- **Settle state unknown**: if `/settle` times out, the answer is 502 `pay_settle_unknown` and the quote id is
  logged. The operator checks the chain and refunds if the money moved. The same goes for `settlement_pending`.
- **Refunds are not automatic**: `refund_due` entries are signed records for the operator, and nothing is sent
  back automatically.
- **Paid tool runs** (the `p2p` field) are refused with 400 for now.
- **Payouts are owed, not sent**: the gateway records what each contributor is owed; the operator pays it out
  (the gateway never holds a payer key). Marking payouts as paid is not built yet.
- **Co-signing reaches only nodes attached to the replica that took the payment**; relayed, federated and HTTP
  nodes are recorded as not co-signed (operator payout). Python nodes do not sign yet.
- **Not done yet**: settling in batches at session end.
- Open quotes live in memory, so a restart makes clients ask for a new quote. The ledger survives restarts.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 404 `pay_off` | Facilitator URL not set (or quotes off) |
| 402 `quote_other_job` | The retried body differs from the one quoted (model, `max_tokens` or messages); ask for a new quote |
| 402 `quote_used_or_expired` | Quote already used or older than `GATEWAY_PAY_QUOTE_TTL`; ask for a new one |
| 402 `option_not_offered` | The `accepted` option doesn't match the quote exactly |
| 502 `pay_facilitator` | Facilitator unreachable; nothing was charged |
| Start error "line N does not parse or verify" | The ledger was edited or belongs to another pay key; restore it from backup |
| Served record `co_signed: false` | Node doesn't list `job_attest_v1` (update it), isn't attached to this replica, or its signature failed (log `pay node attestation did not verify`) |
| Start error "unknown ledger record kind" | A line with an unknown `kind`; the ledger was edited or written by a newer gateway |

## 8. Test evidence

`pay_settle_test.go`, run against a fake facilitator. It covers: free path unchanged, 402 challenge, pay and run
with a verified receipt, edited and replayed payments, another key's quote, facilitator refusals with hostile
reason text, settle failure, refund_due after a failed job, ledger reload and tamper refusal, and the off switch
and config checks. Run: [HistoryTest/runs/2026-12-20_103613Z_gateway_d8dec17](../../HistoryTest/runs/2026-12-20_103613Z_gateway_d8dec17/RUN.md).

NSR-33b (`pay_served_test.go`, node `job_attest_test.go`): shared attestation vector on both sides, forged and tampered signatures, mixed-ledger reload and tamper refusal, end-to-end co-signed payout to a contributor, payouts visibility, operator payout for a node without the feature. Runs: gateway [HistoryTest/runs/2026-12-21_115120Z_gateway_7197867](../../HistoryTest/runs/2026-12-21_115120Z_gateway_7197867/RUN.md) (22 packages pass); node [HistoryTest/runs/2026-12-21_114758Z_node-go_7197867](../../HistoryTest/runs/2026-12-21_114758Z_node-go_7197867/RUN.md) (1 failing assertion on the feature list, updated) and re-run [HistoryTest/runs/2026-12-21_114943Z_node-go_7197867](../../HistoryTest/runs/2026-12-21_114943Z_node-go_7197867/RUN.md) (pass).
