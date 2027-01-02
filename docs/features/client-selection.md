# Client selection: tiers, combos, peers, "auto" and what answered

Rows NSR-9 to NSR-14 of the [network selection plan](network-selection-and-9router-plan.md). Code:
`P2P-AI-Gateways/Go/internal/gateway/client_selection.go`.

## 1. Overview

A client can now find out what the network offers, say where a chat request should run, and see what answered it.

| Want | Use |
|---|---|
| Which tiers are there, and is anyone on them? | `GET /v1/tiers` |
| Which combos did the owner set up? | `GET /v1/combos` |
| Run on one tier | header `X-P2P-Cluster: mid` |
| Run on one peer | header `X-P2P-Peer: peer-...` (the operator must allow it) |
| Exclude peers (consumer block-list, `NXR-05`) | header `X-P2P-Exclude-Peers: peer-...,peer-...` (up to 64 public `peer_id` values) |
| Let the gateway pick the model | `"model": "auto"` |
| What answered? | `served` in the answer, headers `X-P2P-Served-Model` and `X-P2P-Served-Tier` |

The headers and `auto` work on `/v1/chat/completions`, `/v1/completions`, `/v1/messages`, `/v1/responses`, `/api/chat` and
`/api/generate`. Embeddings, tool runs (`p2p` in the body) and agent runs do not read them.

## 2. How it works

**Tier or peer.** The gateway plans the request as always: trust level, licence, requirements, minimum score, free memory.
Then it keeps only the nodes of the chosen tier or the chosen peer. This also holds for the drafts of tiered mode and when a
node fails and the gateway plans again. If nothing is left, the request fails with 503 `tier_not_available` or
`peer_not_available`. It never runs somewhere else instead. `X-P2P-Cluster: distributed` still means the split-model cluster.

**`auto`.** The gateway goes through the models your key may use that a node can serve now, with your headers applied. For each
one it predicts the time to answer from the node's speed: measured by the gateway if it has enough samples, otherwise from the
node's fit card. It takes the **largest model that should answer in time**: 30 seconds for a light task, 90 for a normal one,
180 for a heavy one (long prompt, many tools). If none is fast enough it takes the fastest. A model without a known speed
counts as fast enough, or it would never be tried. "Largest" means the memory the model needs, because that is the only size
every model has. The answer's `model` field holds the real name.

`auto` leaves out cloud models, because they send the prompt to another company, and models whose name says that they make
embeddings or rerank. A model that is really called `auto` is used as it is.

**What answered.** Every final answer, and the last chunk of a stream, has:

```json
"served": {"model": "good:8b", "tier": "mid", "engine": "ollama", "paid": false, "cost_micro_usd": 0}
```

`cost_micro_usd` is what this request was charged: price plus gateway fee, in millionths of a US dollar. The older field
`served_model_engine` stays. On a stream, the headers go out with the first piece of text. If the job moves to another node
after that, only `served` in the last chunk is right.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Reaching a node the key may not use | The choice is a filter on the allowed nodes and never adds one | NIST SP 800-53 AC-4, AC-6; CWE-863 |
| The prompt silently goes elsewhere | No match, an unknown tier or peer choice turned off is an error | CWE-636 |
| Strangers steer work to one machine | `GATEWAY_PEER_PICK` is off by default. Private nodes, nodes that joined without a token and federation members can never be picked | NIST AC-3, CWE-1188 |
| Finding out which peers exist | Unknown, private, busy and offline peers get the same answer | CWE-204 |
| Leaking node identity | The lists hold counts. `peer_id` is a one-way hash of the internal id. Answers never name a node | CWE-200 |
| Seeing combos or models of others | Both follow the key's model list and trust level | CWE-639 |
| Header tricks | Exact allow-lists, one value per header, nothing echoed or logged | CWE-20, CWE-113, CWE-117 |
| Paying for one model and getting another | A paid request with `auto` is refused | |

## 4. How to use it

```bash
curl -s "$GW/v1/tiers"  -H "Authorization: Bearer $KEY"
curl -s "$GW/v1/combos" -H "Authorization: Bearer $KEY"

# one tier, and the gateway picks the model
curl -s "$GW/v1/chat/completions" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -H "X-P2P-Cluster: mid" -d '{"model": "auto", "messages": [{"role": "user", "content": "Hello"}]}'
```

To pick a peer, the operator sets `GATEWAY_PEER_PICK=trusted` (or `all`,
[settings](../configuration/nexus-fabric.md)). Peers you may pick then have a `peer_id` in `GET /v1/peers/capabilities`; send
it as `X-P2P-Peer`.

## 5. Dependencies

None added. Go standard library only.

## 6. Limits

- `X-P2P-Cluster` with a tier name used to be ignored. It now narrows the request, and an unknown name is refused.
- `auto` judges a model by its size, not by test scores, and cannot tell whether a model is good at tools.
- Fit cards are claims of the node. The gateway corrects them with its own measurements after a few answers.
- If the operator re-runs a sample of public answers on a second node (output checks), that also happens for a request with a
  chosen public peer. A client cannot switch this check off.
- `peer_id` of an attached peer stays the same when it reconnects. A node that registers over HTTP gets a new one when it
  registers again. Someone who already knows a peer's internal id can compute its `peer_id`.
- `X-P2P-Exclude-Peers` (`NXR-05`) accepts up to 64 comma-separated `peer-[0-9a-f]{24}` public `peer_id` values and
  works even when `GATEWAY_PEER_PICK=off` (narrowing only, uniform 503 `no_eligible_peer` when all candidates are
  excluded). Fresh `peer_id` discovery in `GET /v1/peers/capabilities` still requires `GATEWAY_PEER_PICK` enabled.
- A model with an approved split plan is not run by its split driver when a tier, peer or exclusion header is sent.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 400 `X-P2P-Cluster must be one tier name` | Take a name from `GET /v1/tiers` |
| 403 `peer_pick_off` | The operator has not allowed peer choice |
| 503 `tier_not_available`, `peer_not_available` | Nothing there can serve this model now. Try again, or choose less strictly |
| 503 `no_capacity` with `auto` | No chat model that your key may use can run now |

## 8. Test evidence

`client_selection_test.go` in the gateway package. Recorded run: [`HistoryTest/runs/2026-12-26_153031Z_gateway_b03f8c8`](../../HistoryTest/runs/2026-12-26_153031Z_gateway_b03f8c8/RUN.md).
