# Fit-card routing (NR-15)

Status: built 2026-12-07, opt-in (`GATEWAY_FIT_ROUTING=on`). Part of the NEXUS nodes restructure
([plan](../restructure/NEXUS-NODES-RESTRUCTURE.md) NR-15). Design: arena-nexus-engine
`P2P-AI/08-runtime-fit-routing-and-assembly-lines.md`. Fit predictor: nexus-engine `nexus-fit --json` (RTM-1..3,
RTM-19).

## 1. Overview

Engine labels ("Ollama" vs "NEXUS") say little about speed. Native NEXUS CPU decode measured about 21 % of the
memory-bandwidth ceiling on 2026-12-05, so a NEXUS node can be slower than llama.cpp today and faster later.

Fit-card routing orders nodes by the **predicted completion time of this request**. The prediction comes from rates
the node claims in a fit card and from rates the gateway measures itself. Predictions screen; measurements decide.

## 2. How it works

* **Card.** A node may add `"fit_card": {"models": [{"model", "decode_tps", "prefill_tps"?}]}` (at most 64 models)
  to its capabilities ([NODE-SPEC](../../P2P-AI-Nodes/spec/NODE-SPEC.md)).
* **Measurement.** Every finished job updates an EWMA of the decode rate for that (node, model) pair
  (`Registry.Release`).
* **Rate used:**
  * after 3 measured jobs, the gateway's own rate;
  * at once, the measured rate, when the first jobs undercut the card by more than 20 % (the card is "discounted");
  * otherwise the card;
  * otherwise the node's overall measured rate;
  * otherwise unknown.
* **Order.** With `GATEWAY_FIT_ROUTING=on`, each tier of the planned list is sorted stably by
  `T = prompt/prefill + out/decode + inflight × out/decode`.
  * `out` is the request's `num_predict`, or 256.
  * A node with no rate gets the tier's median `T`.
  * Tier order is never changed.
* **Host bandwidth budget** (`fit_host.go`, added 2026-12-07). Decode is memory-bound, so nodes on one machine (for
  example an Ollama node and a NEXUS node) share one bus. A card may carry `host`: 16-64 lower-case hex, an opaque
  machine id (Go node config `fit_host: auto` sends SHA-256 of a fixed prefix, the host name and the machine id; or
  an owner-chosen hex id). The gateway binds it to the address the node signed in from, and `inflight` in `T` becomes
  the jobs in flight on every node of that host. A claim can only slow the claimer; another address cannot join a
  host. No new switch: it acts only with `GATEWAY_FIT_ROUTING=on` and a card that names a host.
* **Signed measured cards** (`fit_signed.go`, added 2026-12-07; nexus-engine RTM-4 / RTM-19). A node may also send
  `"fit_signed": [{"model": "<tag>", "card": "<card file text>"}]` (at most 8), each a `nexus-fit-card-v1` measured
  card from `nexus-fit --card measured --sign` (format: nexus-engine `docs/files/fit-cards.md`). With
  `GATEWAY_FIT_CARD_KEYS` set to the signers the owner trusts, a card that verifies replaces the node's own claim for
  that model: decode = median over the card's runs of (tokens-1)/(total-ttft), the same integer maths as nexus-fit;
  prefill = prompt tokens / median TTFT. The admin view shows `source: signed` and `signed_by` (key id). The gateway's
  own measurements still discount or replace it. Go node: config `fit_signed_cards` (`{"<tag>": "card.json"}`).
  `GATEWAY_FIT_CARD_MODEL_MATCH` compares the card's `model_sha256` with the digest the node reports for that model:
  `report` (default) applies the card and shows `model_match` (`match`, `mismatch`, `unknown`) in the admin view;
  `require` applies only matching cards; `off` skips the check. Ollama reports its manifest digest, not the GGUF
  file's SHA-256, so its models show `mismatch`; the NEXUS native lane reports the file hash.
* **Placement in the pipeline.** It runs after engine routing, so an explicit engine policy still narrows first.
* **Admin view.** `GET /v1/admin/fit` lists per node and model: claimed rates, measured rate and samples, the rate
  used, its source (`measured`, `signed`, `card` or `node`), `signed_by` and `discounted`.
* **Replay.** `engine-replay` ([command](../commands/engine-replay.md)) reports a `fit` policy next to `off` and
  `auto`. It runs the same rule on a fleet's measured speeds, which is the P2P-AI/08 falsifier.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A node inflates its card to attract work | The card only reorders inside a tier after trust and licence filters; the first timed jobs discount an overstated claim at once, and three measurements replace it | NIST AC-4, AC-6, CWE-345 |
| A predicted rate is shown as measured | The admin view keeps `claimed_*` and `measured_*` apart and labels the source | P2P-AI/08 §1 rule 2 |
| Malformed or huge cards | Closed shape, at most 64 models, names of at most 200 bytes, decode in (0, 100000], prefill in (0, 10^7]; one bad entry drops the card | CWE-20, CWE-400 |
| Measurement state growth | At most 1,024 measured models per node | CWE-400 |
| Leaks | Card fields are never logged; the view is admin-only | CWE-532, NIST AC-3 |
| Forged or edited signed card | Ed25519 over `NEXUS-FIT-CARD-v1\0` + canonical JSON, only pinned keys (`GATEWAY_FIT_CARD_KEYS`), key id must match the key; integers only, identifier charset, closed key sets, runs 1-64 with 0 <= TTFT <= total <= 1 h, 64 KiB per card, 8 cards; only for models the node offers | NIST SI-7, SC-13, AC-3; CWE-345, CWE-347, CWE-20, CWE-400 |

The plain card is not signed separately. It travels on the node's authenticated attach session, which is the
node-key challenge over TLS, and it is treated as a claim. A signed measured card proves only that a pinned signer
measured those speeds for some model file on some machine; trusting the signer is the owner's choice, and timing
still decides.

## 4. How to use it

1. Set `GATEWAY_FIT_ROUTING=on` and restart the gateway.
2. Nodes that know their rates send a `fit_card`, for example from `nexus-fit --json --eta X` (`predicted_tok_s` as
   `decode_tps`). Nodes without a card are still measured from their jobs.
   **Go node** (since 2026-12-07): run `nexus-fit --eta 0.2 --json MODEL.gguf... > fit.json` on the node's machine.
   Then set the config keys `fit_report` (that file) and `fit_models` (report name, which is the GGUF file's base
   name, mapped to the tag the node serves). For example:
   `"fit_report": "fit.json", "fit_models": {"qwen2.5-0.5b-instruct-q4_k_m.gguf": "qwen2.5:0.5b"}`. Optional `"fit_host": "auto"` (or 16-64 lower-case hex) on every node of one machine turns on the host
   bandwidth budget; `""` (default) sends no host id; any other value stops the node at start.
   The node sends `fit_card` only for mapped models it may serve and has installed. Rows marked `does-not-fit` are
   left out. A mapped row without `predicted_tok_s` stops the start: the bare roofline is several times above real
   speed. A bad file, a bad mapping or a mapping with no row also stops the start (fail closed). Use about
   `--eta 0.2` until you have measured your own machine: native CPU decode measured about 0.17 to 0.20 of the
   roofline on 2026-12-05.
3. Optional, signed cards: on the node's machine run `nexus-runtime bench ... --json` a few times and
   `nexus-fit --card measured --model MODEL.gguf --bench b1.json ... --sign --out card.json`; set the node config
   `"fit_signed_cards": {"qwen2.5:0.5b": "card.json"}`, and on the gateway `GATEWAY_FIT_CARD_KEYS=<64-hex public key>`.
   The 64-hex public key is the `public_key` field inside the card's signature object (`card.json` → the `sig`
   block), which is the node's `.nxu` signing-key public key. Note: `nexus-fit --verify-card card.json` reports only
   the signer's **key id** — a 16-hex SHA-256 fingerprint of that public key (`signed by key <id>`), for confirming
   *which* key signed the card, not the full key to paste into `GATEWAY_FIT_CARD_KEYS`. A bad card file stops the
   node at start.
4. Watch `GET /v1/admin/fit`. Before switching it on, check the effect with `engine-replay` (the `fit` line).

## 5. Dependencies

Go standard library only. No new module.

## 6. Limitations and next steps

* Not built yet:
  * signed `machine` and `model` cards (only `measured` cards are used);
  * a model-hash match for Ollama models (Ollama's digest is its manifest's, so `require` refuses their cards);
  * power-of-two-choices inside large clusters.
* Prefill is never measured by the gateway (no per-job prompt timing); the card's prefill claim is scaled down with
  a discounted decode rate.
* Per-model measurement keys on the resident's name, so models without a resident entry (distributed nodes) use the
  node-level rate.

## 7. Troubleshooting

| Symptom | Meaning |
|---|---|
| `source: card` and no `measured_decode_tps` | No finished job yet for that model on that node |
| `discounted: true` | The node's claim was more than 25 % above what the gateway measured |
| Order unchanged with `GATEWAY_FIT_ROUTING=on` | Fewer than two candidates, or no rates known in the tier |

## 8. Test evidence

Model-hash match: `HistoryTest/runs/2026-12-07_230311Z_gateway_a68925e`.

Signed cards: `HistoryTest/runs/2026-12-07_225556Z_gateway_0016d9b` (`fit_signed_test.go` with the nexus-engine sample card, the Go node `TestLoadFitSignedCards`, full gateway and node suites).

Host budget: `HistoryTest/runs/2026-12-07_065451Z_gateway_311338f` (`fit_host_test.go`, the Go node `TestFitHostID`, full gateway and node suites).

`HistoryTest/runs/2026-12-07_035950Z_gateway_2c54223`. `fit_routing_test.go` covers:

* ten bad cards refused;
* card order with the median for unknown nodes, and tiers kept;
* immediate discount;
* three samples deciding;
* the in-flight wait term;
* off by default;
* the admin view keeping claimed and measured rates apart, and admin-only access.

`engine_shadow_test.go` covers the falsifier: with two Ollama and two slower NEXUS nodes, `fit` beats label routing
(`auto`) on p95. The same run includes the full gateway and syncfabric suites.

Go node card (2026-12-07): `HistoryTest/runs/2026-12-07_041341Z_node-go_4708935`. `fit_card_test.go` covers 14 hostile reports, 5 bad
mappings, an oversized file, served-only tags, the gateway size cap and a real `nexus-fit --eta 0.2 --json` report
(qwen2.5-0.5b q4_k_m, predicted 8.41 tok/s on a 4-core cloud box). The full node suite passed.
