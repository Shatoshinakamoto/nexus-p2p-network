# Contributor credits (no money) and the contributor terms version

Rank 9c of the roadmap, built 2026-11-23 in the Go gateway. Design: [public-network.md](../public-network.md)
sections 5 and 6. Code: `P2P-AI-Gateways/Go/internal/gateway/credits.go` and the approval fields in
`node_approval.go`. Needs [node reputation](node-reputation.md) and [node approval](node-approval.md). The
enrollment limits that were built with it are in [open-enrollment.md](open-enrollment.md) section 2.1.

## 1. Overview

People who run nodes for a public network should be able to use it. The owner decided on 2026-11-23: **credits, no
money**.

* An admin approves a node and names its **contributor**: an existing, non-admin API key.
* Tokens that node serves for users are counted in a **contribution ledger** for that key.
* They become **credits** after a holding period (default 7 days), and only if the node got no strike and was not
  quarantined in that time. A strike voids what is still pending.
* Credits are spendable only on tokens of this gateway. When the contributor's key reaches its monthly cap, the
  tokens over the cap are taken from its credits. With no credits left, the cap applies as usual (429).
* There is no payout, no price and no payment data.

The **contributor terms version** (`GATEWAY_CONTRIBUTOR_TERMS_VERSION`) records which terms a node's owner agreed to.
An approval must name the version in force. After the operator changes it, nodes approved under the old version get
no work until they are approved again.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as admin
  participant G as gateway
  participant N as approved node
  participant C as contributor key
  A->>G: POST /v1/admin/nodes/approve {peer_id, contributor_key, terms_version}
  Note over G: checks: key exists and is not admin, terms version is the one in force
  G->>N: user requests
  N-->>G: answers (token counts)
  Note over G: pending += min(node's counts, request's own bounds)
  Note over G: strike or quarantine of N: pending voided
  Note over G: after GATEWAY_CREDITS_HOLD_DAYS: pending -> balance
  C->>G: request past its monthly cap
  Note over G: overage taken from the balance, else 429
```

* **What counts.** For each completed request: the node's `eval_count`, at most the request's `num_predict` (2048
  when it sets none, never more than 32768), plus its `prompt_eval_count`, at most twice the gateway's own estimate
  of the prompt plus 64. Canaries and duplicates (checks) earn nothing.
* **Holding.** Work of one node within an hour is one pending entry; each entry waits the full holding period from
  its newest work.
* **Voiding.** Every strike (canary or duplicate mismatch) and every reputation quarantine of a node voids all
  pending credits that node earned, for any contributor. Earned credits are not taken back.
* **Spending.** The cap check runs before each request. When the key is at or over its cap, the overage this month
  that is not yet charged is taken from the balance. The request goes ahead only when the whole overage is covered
  and some balance is left. A key with no monthly cap never spends credits.
* **Seeing.** `GET /v1/usage` shows the caller's own `credits` (balance, pending, earned, spent, voided, served this
  month, hold days). `GET /v1/admin/usage` shows every key's. `GET /v1/admin/nodes/attached` shows each approval's
  `contributor_key` and `terms_version`, and `terms_outdated: true` for a node approved under old terms.
* **Which nodes.** Any approved node with a contributor earns, whatever its trust level. Only public-level nodes have
  reputation records and checks, so only their credits can be voided by a strike. A trusted node is trusted by the
  admin who set its level.
* **Exact amounts (OMS-N1).** Credits are whole tokens. A node's JSON count is read once, checked and cut to a whole
  number (`countOf`); after that no floating-point number takes part. The bonus percent is read as the decimal you typed.
  Tokens lost to rounding in a split go to the largest remainders, so the grants always add up to the pool. Tests:
  `exact_money_test.go` (20,000 random splits, a million ledger movements, and a check that no float enters the money
  files). Before 2026-12-26 a split could pay out a few tokens less than its pool.
* **Solved-run bonus (P11-8, opt-in, `GATEWAY_CREDITS_SOLVED_BONUS_PCT`, default 0 = off, 0..50).** Plain credits
  pay only for model tokens, so a tools-only node (sandbox, tests, files) earns nothing. With the bonus on, an agent
  run that ends `completed` with its **last** `run_tests` / `test_matrix` result passing adds a pool of that percent
  of the model tokens the run was credited (`run_bonus.go`). The pool is split 21 : 63 : 16 between "small" model
  contributors (every tier below the highest one that served the run), "top tier" model contributors and tools-node
  contributors. These are the Shapley shares from brainstorm pass 11. A role that is absent drops out and the others
  are scaled up. Inside a role the pool follows tokens (models) or successful tool calls (tools). Each grant is a
  normal pending credit: it waits out the hold and a strike against that node voids it. `bonus` in `/v1/usage` is
  the all-time amount granted, and it does not count as served work. Example: 7,500 small + 2,500 top-tier tokens
  and 10 tool calls, at 10 %, give 213, 625 and 162 tokens.
* **NEXUS-saved tokens (opt-in, `GATEWAY_CREDITS_NEXUS_SAVED`, default off; owner decision 2026-12-12).** A NEXUS
  node packs a long prompt before the model reads it, so it reports fewer `prompt_eval_count` tokens and earns less
  than an ordinary node for the same request, although the packing is the useful work. With the option on, the
  prompt tokens it reports as saved (`nexus_tokens.saved` in its answer, the same number the usage page and
  `GET /v1/usage` show as `nexus_tokens_saved`) are credited too, in the same pending entry as the served tokens.
  Bounds (`nexusSavedCredit` in `credits.go`): only a NEXUS node (`model_engine` `nexus-proxy`) or a native `nexus/`
  model counts; saved is at most the gateway's own estimate of the request's prompt plus 64; and prompt tokens plus
  saved tokens stay under the same ceiling as before (twice the estimate plus 64). So turning it on never lets one
  request earn more than the most it could already earn. `nexus_saved` in `/v1/usage` is the all-time amount
  credited this way; it does not count as served work. Example: a 400-token prompt packed to 120 (saved 280) and a
  100-token answer earns 120 + 100 = 220 with the option off and 220 + 280 = 500 with it on.

* **Benchmark credits (NBS-18 follow-up, opt-in, `GATEWAY_BENCH_CREDIT_TOKENS`, default 0 = off).** A provider key
  whose benchmark shard the gateway confirmed (another provider's re-run or a reference record agreed) earns that many
  tokens of pending credit, under the pseudo node `bench:<key id>`; a benchmark strike voids it. Shown as `bench` in
  `/v1/usage`. See [benchmark-queue.md](benchmark-queue.md#credits-for-checked-work-nbs-18-follow-up).

* **Training credits (LTS-6, with `GATEWAY_TRAIN_BOARD=on`).** A LoRA job on the [training board](training-board.md#credits)
  may name the most credits it spends; they are taken from the balance of the key that posts it. When the adapter is accepted
  the provider's price becomes pending credit of the provider's key, under the pseudo node `train:<first 48 characters of its
  signing key>`, and the rest goes back. Credits are only moved, never made. Shown as `train` in `/v1/usage`. The board writes
  the ledger file at once after each booking, so a crash cannot bring back credits that it holds.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A fake or short-lived node earns credits | holding period; a strike or quarantine voids pending credits; credits need reputation and approval (config check) | design 5 "no reward without a record" |
| A node inflates its token counts | counts capped by the request's own output budget and prompt size; non-numbers, negatives, NaN and infinity count 0 | CWE-20 |
| Credits raise an admin key's reach, or go to nobody | the contributor must be an existing non-admin key, allow-listed id | NIST AC-6, CWE-20 |
| Spending the same balance on two replicas | with `GATEWAY_REDIS_URL` the ledger lives in Redis and each change is one optimistic transaction (`credits_shared.go`, PRC-B-32, built 2026-12-12; [contributor-accounts.md](contributor-accounts.md) section 2.4) | CWE-362 |
| The ledger grows without bound | at most 10000 contributor records, 1000 pending entries each, 12 months of served work, 3 months of charges; file read at most 16 MiB | CWE-400, CWE-770 |
| A damaged ledger silently resets balances | an invalid ledger file stops start-up; written atomically and owner-only | CWE-636, CWE-367, CWE-732 |
| One key reads another's earnings | a key sees only its own credits; admins see all | CWE-359 |
| A node keeps working after the terms changed | an approval under another terms version does not count; the node is unrouted at its next sync | NIST AC-3 |
| A node farms the solved-run bonus | "solved" is only the gateway-validated `is_error` of a test result plus a completed run; the pool is at most 50 % of tokens the run already earned within the usual bounds; grants wait out the hold and a strike voids them; per-run tallies are bounded (64 parties, 4,096 runs, 48 h) | CWE-345, CWE-20, CWE-770, CWE-190 |
| A node claims huge savings to earn credits (opt-in NEXUS-saved credit) | off by default; only NEXUS nodes or native `nexus/` models; saved must be a whole number no larger than the reported original; capped at the request's own prompt estimate plus 64 and by the existing prompt ceiling, so the option never raises what one request can earn; held and voidable like all credit | CWE-20, CWE-345, NIST CM-7 |
| Approval audit | approvals log the admin key id, contributor key id and terms version (no tokens or prompts) | NIST AU-2, CWE-532 |

No money moves, so there is no payment data and no payout path to attack.

## 4. How to use it

```bash
export GATEWAY_NODE_REQUIRE_APPROVAL=true        # required
export GATEWAY_REPUTATION=on                     # required
export GATEWAY_CANARY_FILE=/data/canaries.json   # recommended: checks are what can void credits
export GATEWAY_CREDITS=on
export GATEWAY_CREDITS_HOLD_DAYS=7
export GATEWAY_CREDITS_FILE=/data/credits.json
export GATEWAY_CONTRIBUTOR_TERMS_VERSION=2026-11 # optional
```

1. Create the contributor's key with a monthly cap: `POST /v1/admin/keys {"name": "alice", "monthly_token_cap": 200000}`.
   Note its `id`.
2. When the contributor's node attaches, approve it for them:
   `POST /v1/admin/nodes/approve {"peer_id": "<40 hex>", "trust": "public", "contributor_key": "<id>", "terms_version": "2026-11"}`.
3. The contributor checks their credits with `GET /v1/usage` and their own key.
4. To publish new terms, change `GATEWAY_CONTRIBUTOR_TERMS_VERSION` and restart; approve each node again with the new
   version once its owner agreed.

| Setting | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `GATEWAY_CREDITS` | bool | `false` | true words | Turns the ledger and credits on. Needs reputation and approval. With `GATEWAY_REDIS_URL` the ledger is shared in Redis. |
| `GATEWAY_CREDITS_HOLD_DAYS` | number | `7` | 0.01 to 90 | How long served tokens wait before they can be spent. Longer gives checks more time to catch a bad node. |
| `GATEWAY_CREDITS_FILE` | path | empty (memory only) | a writable path | Owner-only ledger file, saved by the maintenance loop. Needs `GATEWAY_CREDITS`. Not with `GATEWAY_REDIS_URL`. |
| `GATEWAY_CREDITS_NEXUS_SAVED` | bool | `false` | `1`, `true`, `yes`, `on` (any case); anything else is off | Also credit prompt tokens a NEXUS node saved by packing, within the bounds in section 2. Needs `GATEWAY_CREDITS`. Secure value: `false` unless you want to reward packing; the bounds keep the per-request ceiling unchanged either way. |
| `GATEWAY_CONTRIBUTOR_TERMS_VERSION` | string | empty (off) | 1 to 32 of `A-Z a-z 0-9 . _ -` | Terms version approvals must record. Needs approval. |

Approval body fields (admin only): `contributor_key` (optional, id of an existing non-admin key) and `terms_version`
(required and equal to the version in force when one is set).

### Ledger file (`GATEWAY_CREDITS_FILE`)

JSON, version 1: `{"version": 1, "records": {"<key id>": {"months": {...}, "pending": [{"node", "tokens", "at"}],
"balance", "earned", "spent", "voided", "bonus", "nexus_saved", "bench", "train", "charged": {...}}}}` (`bonus`,
`nexus_saved`, `bench` and `train` are left out while 0). Written by the gateway only; do not edit it by hand
(an invalid value stops start-up). Back it up with the approvals file. Who may change it: nobody but the gateway.

## 5. Dependencies

None new: Go standard library only.

## 6. Limitations and known risks

* Relayed jobs (fixed 2026-12-12 after PC check PC-RS-4): a chat that enters at a replica which does not hold the node (`GATEWAY_REPLICA_RELAY`, or home-less with `GATEWAY_NODE_SESSIONS=failover`) earns the node's contributor on that replica, exactly once: the node's own replica runs a relayed job without booking it. Before the fix such chats earned nothing, so behind a round-robin balancer contributors lost about half their credits. Test: `credits_relay_test.go`, [run](../../HistoryTest/runs/2026-12-12_190238Z_gateway_4c6370c/RUN.md).
* Replicas: since 2026-12-12 (PRC-B-32) the ledger is shared in Redis with `GATEWAY_REDIS_URL`; `GATEWAY_CREDITS_FILE`
  is then refused. An existing file ledger is not moved into Redis automatically.
* Token counts are bounded, not proven: within the bounds a node can claim more tokens than it really produced. The
  bounds and the checks keep the gain small; keep the holding period long enough for checks to run.
* The contributor key is chosen by the admin unless the node is bound to a contributor account with MFA: then the
  account's key is used and the admin cannot name another (built 2026-12-12, [contributor-accounts.md](contributor-accounts.md)).
* A deleted contributor key keeps its ledger record; it can no longer spend it.
* Trusted and private nodes' credits are not voided by checks (they have none).
* NEXUS-saved credit: the saved number is the node's own report (bounded, not proven). Within the bounds a NEXUS node
  can over-claim up to the prompt ceiling, which an ordinary node could already do with `prompt_eval_count`; the
  holding period and checks apply as for all credit.
* Solved-run bonus: the 21 : 63 : 16 split comes from a model, not from measured runs. A project whose tests are
  trivial makes "solved" cheap. Raise the bonus only after reviewing a month of runs (P11-8 test plan in arena
  chapter 09). Only tools nodes reached through the attach channel (`runHostTool`) are counted. Calls run in the
  gateway itself, and the operator's own local tools peer, have no contributor and earn nothing.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `GATEWAY_CREDITS needs GATEWAY_REPUTATION=on and GATEWAY_NODE_REQUIRE_APPROVAL=true` | credits without auditing or approval | set both |
| `GATEWAY_CREDITS_FILE cannot be combined with GATEWAY_REDIS_URL` | file ledger and replicas | remove the file setting; the shared ledger lives in Redis |
| Start-up fails with `credits (GATEWAY_CREDITS_FILE)` | ledger file damaged | restore it from a backup |
| Approve returns `contributor_key must be the id of an existing non-admin key` | wrong id, or an admin key | use the `id` from `POST /v1/admin/keys` of a user key |
| Approve returns `terms_version must be the contributor terms in force` | missing or old version | send the current `GATEWAY_CONTRIBUTOR_TERMS_VERSION` |
| A node gets no work after a restart | `terms_outdated` in the node list | approve it again with the new version |
| `GATEWAY_CREDITS_SOLVED_BONUS_PCT needs GATEWAY_CREDITS=on` | bonus without credits | turn credits on, or set the bonus to 0 |
| `GATEWAY_CREDITS_NEXUS_SAVED needs GATEWAY_CREDITS=on` | NEXUS-saved credit without credits | turn credits on, or remove the setting |
| `nexus_saved` stays 0 with the option on | the node is not a NEXUS node (`model_engine` is not `nexus-proxy`) and the model is not `nexus/`, the node sent no valid `nexus_tokens`, its prompt count already reached the ceiling, or it has no contributor key | check the node's `model_engine` in `GET /v1/admin/nodes/attached` and the job's `nexus` field |
| `bonus` stays 0 after runs | runs did not end completed with a passing last test, the nodes have no contributor key, or the bonus is 0 | check the run's last `run_tests` result and the approvals |
| Credits stay pending | the holding period is not over, or a strike voided them (`voided` grows) | wait; check the node's `reputation` in `GET /v1/status` |

## 8. Test evidence

* Cloud sanity: `go test ./internal/gateway/` (`credits_test.go`), and `-race` on the credit, approval and enrollment
  tests.
* NEXUS-saved credit (2026-12-12, cloud): whole gateway module 21 of 21 packages
  ([HistoryTest/runs/2026-12-12_181952Z_gateway_2f15e83](../../HistoryTest/runs/2026-12-12_181952Z_gateway_2f15e83/RUN.md))
  and the credit tests under `-race`, 20 of 20
  ([HistoryTest/runs/2026-12-12_182259Z_gateway-race_2f15e83](../../HistoryTest/runs/2026-12-12_182259Z_gateway-race_2f15e83/RUN.md));
  `credits_nexus_saved_test.go`.
* PC, Windows: [HistoryTest/runs/2026-11-23_080511Z_reach-gateway_4a6d41d](../../HistoryTest/runs/2026-11-23_080511Z_reach-gateway_4a6d41d/RUN.md): the whole gateway package passed and the selected tests 23 of 23, all 7 credits and terms
  tests included. (The run's verdict is fail only because of reach harness failures on reserved Windows UDP ports,
  unrelated to this feature.)
