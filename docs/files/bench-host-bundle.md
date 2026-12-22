# Benchmark host bundle and registry copy (NBS-45)

## Bundle file

One file says: "this node serves this model tag, and these are its owner's own benchmark results". Written by
`p2pbench host-card`, read by the node (`bench_host_cards`), checked again by the gateway. Code:
`P2P-AI-Nodes/Go/sharepkg/hostbundle.go`. Feature: [minimum-score routing](../features/minimum-score-routing.md).

```json
{"format": "nexus-bench-host-bundle-v1", "model": "qwen2.5:0.5b",
 "card": "<text of a nexus-bench-host-v1 card>", "results": ["<text of a nexus-bench-result-v1 record>"],
 "proof": "<128 hex>"}
```

| Key | Rule |
|---|---|
| `format` | Exactly `nexus-bench-host-bundle-v1` (file only; not sent to the gateway) |
| `model` | The tag as the node serves it |
| `card` | Signed by the benchmark key: node_key, model CID, hardware class, result CIDs, issue and expiry time (at most 30 days) |
| `results` | At most 8 records, the newest per benchmark, all signed by the same key |
| `proof` | Ed25519 by the card's key over `NEXUS-BENCH-HOST-PROOF-v1`, node id, tag and card CID, joined by line feeds |

Unknown keys are refused. Card and results together may hold 1 MiB. The node sends the same object without `format`
in the capability `bench_hosts` (a list of at most 8).

**Changing it.** Never edit a bundle by hand: a changed byte breaks a signature. Make a new one. Whoever holds the
benchmark key decides what is in it. **Risk:** the file is public information (scores, hashes, hardware class, public
key); don't put a machine or person name in the hardware class.

## Benchmark registry copy

`P2P-AI-Nodes/Go/sharepkg/data/bench-benchmarks-v1.json` is a byte-for-byte copy of nexus-engine
`crates/nexus-bench/data/benchmarks-v1.json` (added 2026-12-22 for NBS-45). The Go code reads the benchmark ids and
which ones are error metrics. A test pins its SHA-256, and `.gitattributes` keeps line endings unchanged. Every entry's
origin and reason is documented in nexus-engine. To update: copy the new file, update the pinned digest in
`benchhost_test.go`, and copy the new test vectors. **Risk:** an old copy refuses new benchmarks (400), it never accepts
a wrong one.
