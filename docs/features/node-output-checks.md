# Output checks of public nodes: known-answer canaries and duplicates

Rank 9b of the roadmap, built 2026-11-23 in the Go gateway. Design: [public-network.md](../public-network.md)
section 3. Code: `P2P-AI-Gateways/Go/internal/gateway/output_checks.go`. Needs reputation
([node-reputation.md](node-reputation.md)).

## 1. Overview

Reputation sees whether a public node answers at all. These checks look at what it answers:

* **Canary (known answer).** Now and then, after a request a public node completed, the gateway sends the same node
  a short prompt from your own pool with a known answer (temperature 0). An answer that holds none of the expected
  texts is a strike (`canary_mismatch`, weight 20).
* **Duplicate.** For a share of the non-streamed temperature-0 requests a public node answered, the gateway runs the
  same request on one trusted or private node and compares the words of the two answers. Below the threshold it is a
  strike (`duplicate_mismatch`, weight 10). The user only ever gets the original answer.

A strike goes into the node's record, so repeated mismatches quarantine it until an admin clears it.

## 2. How it works

```mermaid
sequenceDiagram
  participant U as user
  participant G as gateway
  participant P as public node
  participant T as trusted node
  U->>G: chat (temperature 0)
  G->>P: request
  P-->>G: answer
  G-->>U: answer (unchanged)
  Note over G: chance 1 in GATEWAY_CANARY_EVERY
  G->>P: canary prompt from the pool
  P-->>G: answer: contains an expected text?
  Note over G: chance GATEWAY_DUPLICATE_SHARE
  G->>T: same request, temperature 0, seed 1
  T-->>G: reference answer: word overlap >= threshold?
  Note over G: mismatch: Strike(node) in reputation.go
```

* Checks run in the background, at most 2 at a time (a check that would exceed that is skipped) and 60 s each.
* A check's own answer is never checked again. A node that does not answer a check at all is already counted as a
  failure by the normal call path.
* Which request is checked, and which canary is sent, come from `crypto/rand`, so a node cannot tell a check from
  ordinary work by its order or timing.
* Canary prompts look like ordinary short questions. Use a pool the nodes cannot see, and rotate it.
* Checks are not billed to any key.

### Split models (2026-12-26, PRC-F-37)

The answer of a split model comes from several machines. Code: `shard_checks.go`, `shard_drift.go`.

* **Drift check.** Every answer, streamed or not, is scanned once: empty, control characters, a word or character that
  repeats without end. A bad answer is logged and counted. A public head node also gets a strike.
* **Redundant sample.** For `GATEWAY_SHARD_SAMPLE_SHARE` of the answers the gateway runs the request a second time with a
  new plan on the pipeline's `check_stages` and compares the words of both texts. One sample runs at a time, after the
  user has the answer. A mismatch shows that one of two pipelines is wrong, not which one, so nobody gets a strike: the
  log names both, and the operator looks at the machines. Requests with files, a workspace, tools or a response format
  are never sampled.

### Canary pool file (`GATEWAY_CANARY_FILE`)

```json
{
  "version": 1,
  "canaries": [
    {"prompt": "What is 17 + 25? Answer with the number only.", "expect": ["42"]},
    {"prompt": "What is the capital of France? One word.", "expect": ["paris"]},
    {"prompt": "Spell the word cat backwards.", "expect": ["tac"], "models": ["llama3.2:1b", "qwen2.5:7b"]}
  ]
}
```

| Field | Type | Rules |
|---|---|---|
| `version` | integer | must be 1 |
| `canaries` | list | 1 to 1000 entries |
| `prompt` | string | 1 to 2000 bytes, not blank |
| `expect` | list of strings | 1 to 8 texts of 1 to 200 bytes; the answer must contain one (case and spacing ignored) |
| `models` | list of strings | optional, up to 16 model names (the canary is only sent for these); empty = any model |

The file is read once at start, at most 1 MiB; anything invalid stops start-up. Who should edit it: the gateway
operator. Choose answers that any working model gets right at temperature 0 (simple arithmetic, fixed facts,
copying). A canary that a good model can fail turns into strikes against honest nodes.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A public node returns wrong or made-up text | canaries and duplicates are strikes; repeated mismatches quarantine it | NIST SI-7, SI-10 |
| The duplicate leaks a prompt to someone new | it runs only on trusted or private nodes (a higher level than the public node that already had it); requests with files, a workspace, tools or a response format are never duplicated | CWE-200, design 3.2 |
| A node spots checks and answers only those well | crypto/rand chooses requests and canaries | CWE-330 |
| Checks overload the gateway or trusted nodes | at most 2 at a time, 60 s each, skip when busy; duplicate share at most 0.5 | CWE-400, CWE-770 |
| A damaged pool silently turns checks off | an invalid or missing pool file stops start-up | CWE-636 |
| Prompts or answers end up in logs | log lines name the node, the model and a number only | CWE-532 |

No proof of correct inference: a careful node that answers checks well and misbehaves rarely is not always caught
(design 3.4). Language-model output differs across hardware, so a mismatch is a strike, not proof.

## 4. How to use it

```bash
export GATEWAY_REPUTATION=on                   # required
export GATEWAY_CANARY_FILE=/data/canaries.json
export GATEWAY_CANARY_EVERY=50                 # about 2 % of public requests are followed by a canary
export GATEWAY_DUPLICATE_SHARE=0.02            # 2 % of temperature-0 answers are re-run on a trusted node
export GATEWAY_DUPLICATE_MIN_SIMILARITY=0.5
```

| Setting | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `GATEWAY_CANARY_FILE` | path | empty (off) | a readable file | The pool of known-answer prompts. Needs `GATEWAY_REPUTATION=on`. |
| `GATEWAY_CANARY_EVERY` | integer | `50` | 2 to 10000 | Chance 1 in N that a completed public request is followed by a canary. Lower checks more and costs the node more work. |
| `GATEWAY_DUPLICATE_SHARE` | number | `0` (off) | 0 to 0.5 | Share of eligible answers re-run on a trusted or private node. Uses that node's capacity. Needs reputation. |
| `GATEWAY_SHARD_DRIFT` | boolean | `true` | `true`, `false` | Drift check of split-model answers. Costs one linear scan. |
| `GATEWAY_SHARD_SAMPLE_SHARE` | number | `0` (off) | 0 to 0.5 | Share of split-model answers computed a second time. Needs `check_stages` in the [pipelines file](../configuration/gateway-sharded-pipelines.md). The sampled prompt is seen by those machines too. |
| `GATEWAY_DUPLICATE_MIN_SIMILARITY` | number | `0.5` | 0.05 to 1 | Word overlap (Jaccard) below which two answers are a mismatch. Higher is stricter and gives more false strikes. |

Metrics: `p2p_gateway_output_checks_total{kind="canary|duplicate",result="sent|mismatch"}`. A node's strikes and last
reason are in its `reputation` entry in `GET /v1/status`. Split models:
`p2p_gateway_shard_checks_total{kind="drift|sample",result="checked|bad|done|identical|mismatch|skipped"}`.

## 5. Dependencies

None new: Go standard library only.

## 6. Limitations and known risks

* Streamed requests are not duplicated (the whole answer is not kept); canaries follow streamed requests too.
* The word overlap is a rough measure. Tune `GATEWAY_DUPLICATE_MIN_SIMILARITY` per model before relying on it, and
  keep the duplicate share small.
* Two honest machines with different GPUs may pick another word where two are almost equally likely. A single sample
  mismatch is a hint, repeated ones are a reason to look.
* Without any trusted or private node for the model, duplicates are skipped (no reference).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Start-up fails with `canaries (GATEWAY_CANARY_FILE)` | the pool file is missing or invalid | fix the file (section 2 rules) |
| `GATEWAY_CANARY_FILE and GATEWAY_DUPLICATE_SHARE need GATEWAY_REPUTATION=on` | checks without reputation would change nothing | set `GATEWAY_REPUTATION=on` |
| Honest nodes get `canary_mismatch` strikes | a canary a good model can fail | make the expected texts looser, or remove the canary |
| `duplicate_mismatch` strikes on long answers | the threshold is too strict for that model | lower `GATEWAY_DUPLICATE_MIN_SIMILARITY` |

## 8. Test evidence

* Split models: `shard_checks_test.go`, `shard_drift_test.go`, and with real programs [run](../../HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678/RUN.md) (a sample on a spare machine gave the same text).
* Cloud sanity: `go test ./internal/gateway/` (`output_checks_test.go`).
* PC, Windows: [HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d](../../HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d/RUN.md): the whole gateway package passed, output checks included (partial only because of an
  unrelated reach unit test).
