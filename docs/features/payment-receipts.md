# Payment receipts page in P2P-AI Desktop (`P2P-NEXT-PAY-04`)

## 1. Overview

A read-only page for the signed usage receipts that this setup's gateway holds: who served whom (short key ids), how
many tokens, the credits and the recorded crypto amount. **Nothing is paid or charged from it.** Settlement on a
blockchain is off.

## 2. How it works

```mermaid
flowchart LR
  P[Payment receipts page] -->|gateway_payments| R[Rust core payments.rs]
  R -->|GET /v1/p2p/ledger/dual, admin key| G[gateway]
  R -->|checks both Ed25519 signatures| P
```

The page is shown where a gateway runs. It has four sums, a table (newest first, at most 500 rows) and a box that finds
a receipt by its id, a key, a chain or a transaction.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The gateway, or someone on the way, shows a changed amount | Each receipt's two signatures are checked again in Rust; one that does not hold is left out and counted | CWE-347 |
| The admin key reaches the web view | The call is made in Rust | CWE-522 |
| Hostile text in a receipt | Cut, control characters removed, shown as text only | CWE-20, CWE-79 |
| A huge answer | At most 500 rows; sums cannot overflow | CWE-190, CWE-400 |

## 4. How to use it

Open a setup folder that runs a gateway, then **Payment receipts** in the sidebar. **Refresh** reads again;
**Refresh every 5 s** is off by default.

## 5. Dependencies

No new one. The signature check uses `ring`, which the desktop core already has.

## 6. Limitations and known risks

- The gateway keeps receipts in memory, at most 2000: they are gone after a restart.
- A receipt is not yet tied to a request, so it proves only that two keys signed these numbers.
- Setting a price and earning money are not on this page: there is no settlement to use a price.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| "update the gateway" | The gateway is older than this route |
| "No receipt yet." | Nobody has sent the gateway a receipt since it started |
| "left out: a signature or field did not hold" | The gateway holds a receipt that this computer could not check |

## 8. Test evidence

[2026-12-26_223141Z_desktop_f7b2a61](../../HistoryTest/runs/2026-12-26_223141Z_desktop_f7b2a61/RUN.md) (`payments.rs` tests and the two browser checks in `ui-smoke.mjs`).
