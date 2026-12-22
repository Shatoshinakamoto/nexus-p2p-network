# Minimum-score routing and own-model scoring (NBS-45, NBS-46)

Status: built 2026-12-22, opt-in on the gateway (`GATEWAY_BENCH_HOSTS=on`) and on each node (`bench_host_cards`).
Plan: nexus-engine `docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md` section 8.9 (rows NBS-43..46). The rule is the
same as in nexus-engine `crates/nexus-bench/src/host.rs`; both pass the same 28 test cases.

## 1. Overview

The same model can score differently on different machines: another quantization, another engine, another context
size. With this feature an owner can show the benchmark scores of their own models **on their own hardware**, and a
request can say: "only a peer whose copy of this model scored at least 70 % on GSM8K". An operator can set the same
kind of floor for a whole tier.

## 2. How it works

```mermaid
flowchart LR
  R[signed result records] --> B[p2pbench host-card]
  K[owner's benchmark key] --> B
  B -->|bundle file| N[node: bench_host_cards]
  N -->|capability bench_hosts| G[gateway: verify once]
  Q[request: requirements.min_score] --> F{floor met?}
  T[GATEWAY_BENCH_TIER_FLOORS] --> F
  G --> F
  F -->|yes| J[node may get the job]
  F -->|no node left| X[503 min_score_not_met with counted reasons]
```

1. The owner has signed result records of their model (from `nexus-bench`, for example a `p2pbench --keep-dir`).
2. [`p2pbench host-card`](../commands/p2pbench.md#host-card-nbs-45) signs a card over them and binds it to one node id
   and one model tag. Format: [bench-host-bundle](../files/bench-host-bundle.md).
3. The node verifies the file and sends it with its capabilities. It reads the file again when it changes (checked once
   a minute), so new scores need no restart.
4. The gateway verifies card, results and proof on arrival. For each request with a floor it keeps only the nodes that
   meet it. All other rules (trust, licence, approval, capability requirements) apply as before.

**Which result counts.** The node's *newest* known result for that benchmark on that hardware. If the gateway knows a
newer result by the same key that the card does not list, the node is refused, so a bad later run can't be hidden. The
gateway looks at results sent by attached nodes, results shared by its federation and one-shard results of its own queue.

**Confirmation.** A signed score proves who said it, not that it is true. `confirm: N` asks for N *other* keys from
`GATEWAY_BENCH_HOST_KEYS` that ran the very same test and got the same answers (at least 95 % of the items equal).
Nodes in the `public` trust class always need one confirmation, whatever the request says.

## 3. How to use it

Gateway: `GATEWAY_BENCH_HOSTS=on`. Optional: `GATEWAY_BENCH_HOST_KEYS`, `GATEWAY_BENCH_TIER_FLOORS`
([settings](../configuration/nexus-fabric.md)).

Provider:

```bash
p2pbench host-card --model qwen2.5:0.5b --node-id "$(p2pnode --keygen node.key)" \
  --key bench-ed25519.pk8 --result gsm8k.json --out qwen-score.json
```

and in the node's config: `"bench_host_cards": {"qwen2.5:0.5b": "qwen-score.json"}`.

**Automatic scoring.** [`p2pbench own`](../commands/p2pbench.md#own-nbs-46) does both steps for you: it scores your model
while the machine is idle, stops when a user's job arrives, scores again when the model changes, and keeps the bundle
file up to date.

Request:

```json
{"model": "qwen2.5:0.5b", "messages": [{"role": "user", "content": "..."}],
 "requirements": {"min_score": {"benchmark": "gsm8k", "min": 0.4}}}
```

| `min_score` key | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `benchmark` | string | (required) | an id of the [benchmark registry](../files/bench-host-bundle.md#benchmark-registry-copy) | Which benchmark |
| `min` / `max` | number | (one is required) | -1000000 to 1000000 | Smallest accepted score; `max` for error metrics where lower is better (word error rate, FID). The wrong one is an error |
| `min_items` | whole number | 100 | 1 to 10000000 | Fewest questions the result must cover |
| `max_age_days` | whole number | 30 | 1 to 30 | Oldest accepted result |
| `confident` | bool | false | | Judge the lower end of the 95 % interval, not the measured share (0/1 scored benchmarks only) |
| `confirm` | whole number | 0 | 0 to 64 | How many admitted keys must confirm |
| `model_cid` | string | none | a CID | Accept only this exact model behind the tag |

Tier floors: `GATEWAY_BENCH_TIER_FLOORS="large=gsm8k:0.7,small=gsm8k:0.4:50"` (tier = benchmark : limit [: items]).
A request must meet its own floor and the tier's floor.

**Answers.** No node left: HTTP 503, code `min_score_not_met`, with counts per reason and no node names.

| Reason | Meaning |
|---|---|
| `no_card` | The node showed no valid card for this model |
| `other_model` | The card is for another model than `model_cid` |
| `card_not_live` | The card has expired, or its date is in the future |
| `no_result` | No result for this benchmark |
| `newest_result_not_listed` | A newer result exists that the card leaves out |
| `result_too_old`, `too_few_items`, `below_minimum` | As named |
| `no_interval` | `confident` needs 0/1 item scores, which this result does not have |
| `not_confirmed` | Not enough admitted keys agree |

Admins see the reason and the score per node in `POST /v1/admin/scheduler/explain` with `min_score`.

**Where it works.** `/v1/chat/completions`, `/api/chat` and `/api/generate`. Sandbox runs, the model list filter, the
Anthropic and Responses style routes and tool runs refuse `min_score` with 400. They never ignore it. With the feature off the answer is 400 `min_score_off`.

## 4. How it is secure

| Threat | Control |
|---|---|
| Showing another node's card | Proof signed by the card's key over node id, tag and card CID; the node id is the hash of the key used to attach (CWE-345, CWE-294) |
| Edited card or result | Ed25519 (or Ed25519 + ML-DSA-65) over the canonical record (CWE-347, NIST SI-7) |
| Hiding a worse run | The newest known result decides and must be listed (CWE-345) |
| Invented scores | `confirm` with keys the operator admitted; always required for public nodes (NIST AC-3) |
| Old scores | Results at most 30 days old, cards at most 30 days valid (CWE-613) |
| A floor that is silently skipped | Every doubt refuses the node; routes that cannot check refuse the request (CWE-636, NIST SC-24) |
| Scoring slows down users' jobs | `own` runs only when the node is idle, looks every 3 s and ends the runner with its child processes (CWE-400) |
| Flooding | 8 cards per node, 8 results per card, 1 MiB per node, checked before any signature work (CWE-400, CWE-770) |
| Learning who has which score | Users see counts only; names are for admins (CWE-200) |

## 5. Dependencies

None added. Go standard library and this repository's `sharepkg` package. No CVE lookup was needed.

## 6. Limitations and known risks

* The gateway can't see that the served tag really is the model behind the card's CID. Use `model_cid`, trusted
  nodes and `confirm` where this matters.
* A node can serve the good model during the benchmark and another one later. Verification re-runs
  ([benchmark queue](benchmark-queue.md)) reduce this, they don't remove it.
* Nodes behind a federation member don't pass their cards on yet, so a floor excludes them.
* Bundles are made from Ed25519 keys. Hybrid result records verify, but `host-card` signs v1 cards only.
* Python nodes don't send cards.
* A model behind `nexus-runtime serve` used as `ollama_url` has no digest, so the node can't route it at all; use the
  [native lane](nexus-native-lane.md).
* `own` has not been run on Windows or macOS yet.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| 503 with `no_card` | Is `GATEWAY_BENCH_HOSTS=on`, is the tag served and spelled the same, and does the node log "is not used"? |
| Node logs `bad_proof` | The bundle was made for another `--node-id` or tag |
| `too_few_items` | Lower `min_items` or run more questions |
| `newest_result_not_listed` | Make a new bundle that includes the newest result |

## 8. Test evidence

* Real gateway, two nodes, real model: [2026-12-22_090414Z_bench_4a1bc9a](../../HistoryTest/runs/2026-12-22_090414Z_bench_4a1bc9a/RUN.md)
* All gateway and node tests, race detector, fuzz run: [2026-12-22_090624Z_bench_4a1bc9a](../../HistoryTest/runs/2026-12-22_090624Z_bench_4a1bc9a/RUN.md)
