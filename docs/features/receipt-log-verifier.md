# Receipt transparency log verifier (EMB-46)

Plan: [roadmap/EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Code: `P2P-AI-Nodes/Go/receiptlog`.
The log itself runs on the private master (`master/registry/src/receipt_log.ts`, `MASTER_RECEIPT_LOG=on`); this
public verifier is what nodes and people use so nobody has to take the master's word.

## 1. Overview

A NEXUS agent that acted for a person keeps a signed action receipt and appends only its SHA-256 to the log. With
this package anyone can check that a receipt is in the log (inclusion) and that the log only ever grew (consistency).

## 2. How it works

- `VerifySTH(doc, logKeys)`: Ed25519 by a pinned log key over `P2P-RECEIPT-LOG-STH-V1\n` +
  `{"kind":"receipt_log_sth","root":hex,"size":n,"timestamp":s,"v":1}`.
- `VerifyInclusion(digest, index, size, proof, root)`: RFC 9162 section 2.1.3.2 with RFC 6962 hashing
  (leaf = SHA-256(0x00 ‖ digest), node = SHA-256(0x01 ‖ l ‖ r)).
- `VerifyConsistency(first, second, proof, root1, root2)`: RFC 9162 section 2.1.4.2. Keep the last STH you saw and
  check each new one against it.
- The bytes are pinned by `testdata/receipt-log-vector.json`, written by the TypeScript log's own test.

## 3. How it is secure

Pinned keys only (CWE-345); domain-separated signatures (CWE-347); strict JSON with exact keys (CWE-20); proofs at
most 128 hashes (CWE-400); every check fails closed (CWE-636). Supports NIST AU-9/AU-10 for agent actions.

## 4. How to use it

```go
sth, err := receiptlog.VerifySTH(body, []string{pinnedLogKeyHex})
ok := receiptlog.VerifyInclusion(digest[:], idx, sth.Size, proof, sth.Root)
ok = receiptlog.VerifyConsistency(old.Size, sth.Size, cproof, old.Root, sth.Root)
```

The training ledger uses it through [`p2pwitness`](../commands/p2pwitness.md).

## 5. Dependencies

Go standard library only.

## 6. Limitations & known risks

No STH gossip yet (a master showing different heads to different clients is caught only when clients compare heads;
plan ENW-13). The log proves existence and order, not that an action was right.

## 7. Troubleshooting

`bad_sth`: wrong or unpinned key, changed field, or extra field. A false proof: wrong size/root pair, or a log fork.

## 8. Test evidence

[HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae](../../HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae/RUN.md)
(`receiptlog` tests on the shared vector); the TypeScript side is the private master repository run
`2026-12-12_120615Z_registry_dd6c67b` (91/91).
