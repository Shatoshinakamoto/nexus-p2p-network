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
  G->>G: quote = ours, unexpired, this key + job, option offered, take quote once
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
- **The ledger file** (`pay_settle.go`, `line_log.go`): one line per record, on the disk before the step goes on.
  - *Room first.* Right before every charge the gateway writes blank test lines, as long as the records of all payments
    that are being charged at that moment (8 KiB each), and removes them again. When they do not fit, nobody is charged,
    and payments go on by themselves as soon as there is room. If a record itself is written only in part, that part is
    removed.
  - *Two gateways.* The old gateway may still finish its last payments when the new one has started. They take turns with
    a file lock (`internal/filelock`), and each reads what the other has added before it looks at a balance, charges
    somebody or writes.
  - *Damage.* A line that does not verify or fit, a line without its end, or a file that has become shorter stops all
    payments until the file is repaired and the gateway restarted. The gateway never changes such a file.
  - The gateway keeps the file open and closes it when it stops. A record that comes after that is refused, not lost.
- **A charge that has begun is finished** (`pay_settle.go` `paySettle`, `server.go` `endRequests`). A client that goes
  away does not cancel it. When the gateway stops, new payments are refused before the charge (503, "nothing was
  charged"), and the stop waits up to 22 seconds for the facilitator's answer, writes the receipt and gives the job two
  more seconds. A paid job that is cut off before its answer has begun gets its `refund_due` record before the file is
  closed. The log line `pay settling` comes before every charge, so a charge without a result can be found even after a
  crash.
- **Nothing charged, nothing used up.** When the gateway answers "nothing was charged" (the facilitator does not answer
  the check, no room in the ledger, the gateway is stopping), the quote can be used again until it expires, with the same
  signed payment.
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
- **Marking payouts as paid** (NSR-33c, 2026-12-21, `pay_paid.go`): after paying a contributor from their own
  wallet, an admin records it with `POST /v1/p2p/pay/payouts/paid`
  `{"payout_key","micro_usd","network","transaction"}`. The gateway appends a `"kind":"payout_paid"` line signed
  under `"NEXUS-PAY-PAID-v1\0"` (kind, paid_id, gateway_id, payout_key, micro_usd, network, transaction,
  admin_key_id, at). A payment can never be more than is still outstanding for that key, the same transaction
  counts once per key, and the `operator` key cannot be "paid". The payout totals then show `paid_micro_usd`,
  `outstanding_micro_usd` and `payments`; `GET /v1/p2p/pay/payouts/paid` lists the payment records (own key;
  admins all), so a contributor can look their transaction up on chain. The transaction is the admin's
  statement: the gateway has no chain client and does not check it.
- **Federated paid jobs** (NSR-33f, 2026-12-21, `pay_federation.go`): who is owed the price of a paid job that a
  federation member answers is the hub's choice, `GATEWAY_PAY_FEDERATION_PAYOUT`. `operator` (default): the hub keeps
  price and fee, the record is not co-signed. `member`: the hub's hello lists `pay_attest_v1`; a member that takes it
  sends `"pay_attest": true` in its capacity record; the hub then puts the paid job's nonce in `fed_infer`
  (`attest_nonce`) and the member signs its answer with its federation identity key in the node attestation format
  (`"NEXUS-JOB-ATTEST-v1\0"` + request id, nonce, `sha256:`+SHA-256 of the model name, completion tokens, SHA-256 of
  the text). The hub verifies it with the approved member's registered key, against the tokens it charged and the
  text it received, and writes a co-signed served record: price owed to `fed-<member id>`, fee to the hub. A missing
  or wrong signature pays the hub operator, as before. The member logs `pay_attested=true` on its `fed_infer` audit
  line as its own record.
- **Prepaid sessions** (NSR-33d, 2026-12-21, `pay_session.go`, the plan's "session-end batch settlement"): one
  chain payment for many jobs. `POST /v1/p2p/pay/sessions {"deposit_micro_usd": N}` (N from 10,000 to 10,000,000,
  that is 0.01 to 10 USD) answers 402 with a quote for exactly N (model `nexus-session`, no gateway fee, job hash
  bound to the key and N). Paid the usual way, it is settled **once**, and the answer (201) holds the session id
  (`ps_` + 32 hex), the `session_open` record and the settled receipt. Chat requests with `X-P2P-Pay: session`
  and `X-P2P-Pay-Session: <id>` are priced like a paid job (rate card + gateway fee) and drawn from the balance
  with no chain call; the answer carries `X-P2P-Pay-Session-Balance`. A job that fails before answering gets its
  draw back. A client can send its per-request cap as `X-P2P-Budget: max=<micro_usd>` (NSR-30, optionally with
  `;day=<micro_usd>;chains=<id,...>`, which are the client's own rules and only shape-checked), or `free` for no paid
  draws at all: a job priced above `max` (or any priced job under `free`) answers 402 `budget_exceeded` and nothing
  is drawn. A malformed header answers 400. Served records and the payout split work exactly as for paid jobs. `POST
  /v1/p2p/pay/sessions/<id>/close` (owner or admin), or the maintenance sweep once the session is 24 h old, writes
  `session_close` with the unused balance and a signed `refund_due` receipt in the deposit's own asset and network
  (amount scaled to the unused part, rounded down). `GET /v1/p2p/pay/sessions` lists sessions with deposit,
  spent, balance and state. Session records (`session_open`, `session_draw`, `session_return`, `session_close`)
  are signed under `"NEXUS-PAY-SESSION-v1\0"` and re-checked against the balance when the ledger loads.
- **Co-signing across replicas** (NSR-33e, 2026-12-21): a paid job that lands on one replica and runs on a node
  attached to another replica of the same deployment is co-signed too. Through the replica relay the node's home
  replica asks for and checks the signature; with failover node sessions the replica that took the payment sends
  the command itself, using the co-signing key from the home replica's advert (`attest_key`, which must hash to
  the peer id). Either way the replica that writes the served record verifies the node signature again, checks
  that the key hashes to the peer id and that the peer is the node the job went to.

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
| Charging for a job whose payment cannot be recorded (disk full, file damaged, gateway stopping) | The file is checked before the quote is used, and right before the charge the gateway tests with a real write whether all open payments have room: 503 `pay_ledger_unavailable`, nothing is charged | CWE-636, NIST AU-5 |
| A charge without a receipt because the client left, the job failed badly or the gateway stopped | The charge has its own time limit (20 s) and does not end with the request; the stop counts charges and requests itself and waits for them and for the records of cut-off jobs; a job that ends with a program error is recorded as failed | CWE-636, CWE-404, CWE-755, NIST AU-10 |
| Two gateways on one ledger file: a lost record, or a balance that is spent twice | A lock on the file for each step; under the lock the gateway first reads and checks what the other one has added; it removes only bytes that it has just written itself | CWE-362, CWE-367, NIST AU-9 |
| Secrets in logs | Facilitator token from an owner-only file, never logged; payment signatures never logged | CWE-532 |
| Recording a payout that was not owed, or twice | Admin key only; amount at most what is outstanding (checked under the ledger lock); one transaction per key; every line re-checked at start | NIST AC-3/AC-6, CWE-841, CWE-294 |
| A federation member claims more than it served, or another member's job | Member signature checked with the approved member's registered key (hash = member id), over the hub's own token count and the hash of the text the hub received; one nonce per paid job; nonce only to members that advertised the feature, only in member mode | CWE-345, CWE-347, CWE-294, NIST AC-6 |
| Spending a session twice in parallel, or another key's session | Every draw checked against the balance and written under the ledger lock; sessions bound to the paying key (others see "unknown"); draw returned once, session closed once | CWE-362, CWE-841, CWE-639 |
| Edited session lines (raise a draw, repeat a line) | Signed records; the loader rebuilds every balance and refuses a line that does not fit | NIST AU-9, AU-10 |
| A relayed node's signature credited to another node, or a forged advert key | Served-record writer re-verifies the node signature, the key-to-peer-id hash and that the peer ran the job; adverts are MAC-checked and their key must hash to the peer id | CWE-345, CWE-347 |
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

4. Prepaid session (one chain payment for many jobs):

   ```bash
   # open: 402 with a quote for 0.50 USD, then the same POST with PAYMENT-SIGNATURE -> 201 {"session":{"session_id":"ps_..."}}
   curl -si -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d '{"deposit_micro_usd":500000}' https://gateway.example/v1/p2p/pay/sessions
   # use: no chain call per job; X-P2P-Pay-Session-Balance in the answer
   curl -s -H "Authorization: Bearer $KEY" -H 'X-P2P-Pay: session' -H "X-P2P-Pay-Session: $SID" \
     -H 'X-P2P-Budget: max=20000' -H 'Content-Type: application/json' \
     -d '{"model":"qwen2.5:7b","max_tokens":200,"messages":[{"role":"user","content":"hi"}]}' \
     https://gateway.example/v1/chat/completions
   # close: the unused balance becomes a refund_due receipt for the operator
   curl -s -X POST -H "Authorization: Bearer $KEY" https://gateway.example/v1/p2p/pay/sessions/$SID/close
   ```

5. Operator: record a payout made to a contributor.

   ```bash
   curl -s -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
     -d '{"payout_key":"k3f9...","micro_usd":1250000,"network":"eip155:8453","transaction":"0x..."}' \
     https://gateway.example/v1/p2p/pay/payouts/paid
   ```

## 5. Dependencies

Go standard library only. No new modules.

## 6. Limitations & known risks

- **Trust in the facilitator**: a facilitator that reports a settlement that never happened would get jobs run
  for free. Use one you trust, and reconcile receipts against the chain using the `transaction` field.
- **Settle state unknown**: if `/settle` times out, the answer is 502 `pay_settle_unknown` and the quote id is
  logged. The operator checks the chain and refunds if the money moved. The same goes for `settlement_pending`.
- **A streamed answer that breaks off** after its first words counts as answered: there is no `refund_due` record, and a
  prepaid session keeps the price. Such a job has a `settled` receipt or a session draw, but no `served` record. Whether it
  should be refunded is open ([NSR-33g](network-selection-and-9router-plan.md)).
- **A disk that fills up during a charge or a job**: the test for room was right when it was made, but another program can
  use up the space in the seconds after it. The client has its signed receipt and the job runs, but the record is only in
  the log (`pay ledger write FAILED`, with all that is needed to enter it later). Nobody else is charged until there is
  room again.
- **Two gateways at the same time** are meant for the short change from an old one to a new one. On a drive without file
  locks, such as some network drives, they do not see each other: stop the old one first there. A session that expires or
  is closed by its owner while the old gateway still runs a job from it does not wait for that job; if the job then fails,
  its price is not given back by itself.
- **A ledger file that only allows appending** (`chattr +a`): the gateway cannot remove anything there. Every payment then
  leaves a blank line of 8 KiB, which does no harm. After a record that was written only in part, payments stop until that
  part has been removed by hand and the gateway restarted.
- **Time to stop**: usually a few seconds, and up to 45 while a payment is being settled. Give the service manager a
  minute before it ends the program (`stop_grace_period: 1m` in our compose files; Docker's default is 10 seconds). A
  program that is killed in that time can leave a charge without a receipt; the log line `pay settling` shows it.
- **Refunds are not automatic**: `refund_due` entries are signed records for the operator, and nothing is sent
  back automatically.
- **Paid tool runs** (the `p2p` field) are refused with 400 for now.
- **Payouts are owed, not sent**: the gateway records what each contributor is owed; the operator pays it out
  (the gateway never holds a payer key) and records it with `POST /v1/p2p/pay/payouts/paid`. The transaction id
  is not checked on chain by the gateway.
- **Co-signing reaches attached nodes** on any replica of the deployment, and federation members when the hub runs
  `GATEWAY_PAY_FEDERATION_PAYOUT=member` (below). HTTP nodes are recorded as not co-signed (operator payout).
  Go and Python nodes sign (`job_attest_v1`); the other deprecated node languages do not.
- **Federation payouts are owed to the member operator, not its nodes**: the member gateway's own ledger does not
  record the job; the member operator pays its contributors from what the hub pays it. Payout key `fed-<member id>`
  is readable by hub admins only.
- **Replica rollout**: adverts with the new `attest_key` field are refused by replicas older than 2026-12-21
  (strict JSON), so upgrade all replicas together; relayed routing resumes once they match.
- **Sessions**: a deposit is held for up to 24 h; the unused part becomes `refund_due`, refunded by the
  operator like any other. Each replica keeps its own ledger, so a session works on the replica that opened it.
- **Payout and session ledgers are per replica** (one ledger file per gateway process).
- Open quotes live in memory, so a restart makes clients ask for a new quote. The ledger survives restarts.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 404 `pay_off` | Facilitator URL not set (or quotes off) |
| 402 `quote_other_job` | The retried body differs from the one quoted (model, `max_tokens` or messages); ask for a new quote |
| 402 `quote_used_or_expired` | Quote already used or older than `GATEWAY_PAY_QUOTE_TTL`; ask for a new one |
| 402 `option_not_offered` | The `accepted` option doesn't match the quote exactly |
| 502 `pay_facilitator` | Facilitator unreachable; nothing was charged |
| 503 `pay_ledger_unavailable` | Nothing was charged. The log line `pay refused` has the reason: the gateway is stopping; or the disk is full, and payments go on by themselves when there is room again; or another program has locked the ledger file; or the file is damaged (log line `pay ledger stopped`, with the line number). In the last case restore the file from backup, or remove an unfinished last line, and restart the gateway |
| Start error "GATEWAY_PAY_LEDGER_FILE is locked by another program" | Another gateway, or a tool, has kept the file locked for five seconds. End it, then start this gateway again |
| Start error "line N does not parse or verify", or the same in the log line `pay ledger stopped` | The ledger was edited or belongs to another pay key; restore it from backup |
| Served record `co_signed: false` | Node doesn't list `job_attest_v1` (update it), isn't attached to this replica, or its signature failed (log `pay node attestation did not verify`) |
| Start error "line N is a record of an unknown kind" | A line with an unknown `kind`; the ledger was edited or written by a newer gateway |
| 409 `payout_exceeds_outstanding` / `payout_duplicate` | The amount is more than is still owed, or that transaction is already recorded for that key |
| 402 `budget_exceeded` | The job costs more than the `X-P2P-Budget` max the client sent; raise the client's per-request cap or ask for fewer tokens |
| 400 `invalid_request` naming `X-P2P-Budget` | Send one header like `max=20000` or `max=20000;day=500000;chains=base,solana` (known keys, each once, whole numbers above 0) |
| 402 `session_exhausted` | The job costs more than the session balance; close it and open a new one |
| 404 `session_unknown` | Wrong id, another key's session, or a session opened on another replica |
| 409 `session_busy` on close | Jobs are still running on it; close again when they finish |

## 8. Test evidence

Payments at a stop, payments that cannot be recorded, two gateways on one ledger, half written lines (2026-12-26,
`pay_stop_test.go`, `pay_ledger_close_test.go`, `pay_ledger_turns_test.go`, `line_log_test.go`). Runs: Linux with `-race`
[HistoryTest/runs/2026-12-26_125917Z_gateway_271869e](../../HistoryTest/runs/2026-12-26_125917Z_gateway_271869e/RUN.md);
Windows build under Wine [HistoryTest/runs/2026-12-26_130214Z_gateway_271869e](../../HistoryTest/runs/2026-12-26_130214Z_gateway_271869e/RUN.md).

`pay_settle_test.go`, run against a fake facilitator. It covers: free path unchanged, 402 challenge, pay and run
with a verified receipt, edited and replayed payments, another key's quote, facilitator refusals with hostile
reason text, settle failure, refund_due after a failed job, ledger reload and tamper refusal, and the off switch
and config checks. Run: [HistoryTest/runs/2026-12-20_103613Z_gateway_d8dec17](../../HistoryTest/runs/2026-12-20_103613Z_gateway_d8dec17/RUN.md).

NSR-33b (`pay_served_test.go`, node `job_attest_test.go`): shared attestation vector on both sides, forged and tampered signatures, mixed-ledger reload and tamper refusal, end-to-end co-signed payout to a contributor, payouts visibility, operator payout for a node without the feature. Runs: gateway [HistoryTest/runs/2026-12-21_115120Z_gateway_7197867](../../HistoryTest/runs/2026-12-21_115120Z_gateway_7197867/RUN.md) (22 packages pass); node [HistoryTest/runs/2026-12-21_114758Z_node-go_7197867](../../HistoryTest/runs/2026-12-21_114758Z_node-go_7197867/RUN.md) (1 failing assertion on the feature list, updated) and re-run [HistoryTest/runs/2026-12-21_114943Z_node-go_7197867](../../HistoryTest/runs/2026-12-21_114943Z_node-go_7197867/RUN.md) (pass).

NSR-33c/d/e (`pay_paid_test.go`: payout rules, reload and tamper refusal, end to end admin-only recording with own-key listing; `pay_session_test.go`: deposit quote binding both ways, one settle for three jobs, balance header, pinned completion limit, other key's session unknown, draw returned on a failed job, exhaustion, close and scaled refund receipt, reload, expiry sweep, per-key limit, ledger tamper refusal; `pay_replica_test.go`: co-signed served record on the paying replica through the relay and through failover node sessions, a wrong signer not credited, advert key binding). Run: [HistoryTest/runs/2026-12-21_122543Z_gateway_f5eba60](../../HistoryTest/runs/2026-12-21_122543Z_gateway_f5eba60/RUN.md) (full gateway module with `-race`, pass).

NSR-30 (`pay_session_test.go` TestPaySessionFlow): `X-P2P-Budget` cap below the job price and `free` answer 402 `budget_exceeded` with nothing drawn, malformed headers (negative, repeated key, unknown key or chain, zero, `free` mixed with keys, over 256 bytes) answer 400, a header within the cap runs. Run: [HistoryTest/runs/2026-12-21_125032Z_gateway_d2f63db](../../HistoryTest/runs/2026-12-21_125032Z_gateway_d2f63db/RUN.md) (full gateway module with `-race`, 22 packages pass).

NSR-33f + Python node signing (`pay_federation_test.go`: member signature round trip and 9 refusal cases, the payout switch, a raw member co-signed and five not-co-signed cases, a real member gateway end to end; `P2P-AI-Nodes/Python/tests/test_job_attest.py`: the Go vector byte for byte, paid-only signing, malformed values refused). Runs: gateway [HistoryTest/runs/2026-12-21_130828Z_gateway_62a1258](../../HistoryTest/runs/2026-12-21_130828Z_gateway_62a1258/RUN.md) (full module with `-race`, 22 packages pass); Python node [HistoryTest/runs/2026-12-21_131347Z_node-python_62a1258](../../HistoryTest/runs/2026-12-21_131347Z_node-python_62a1258/RUN.md) (1085 pass, 8 skipped).
