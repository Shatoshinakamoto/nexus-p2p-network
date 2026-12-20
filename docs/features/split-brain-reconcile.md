# Split-brain reconcile (decentralized ↔ centralized discovery recovery)

## Overview

The mesh (decentralized) side and the central directory can run as separate partitions for a while —
a network split, or a gateway reachable on only one side. Each accumulates its own view of who is in
the network. When the partition heals, the two views must be merged back into one consistent view.

The 2026-12-19 audit flagged `P06 / E12 Split-Brain-Recovery` and `Split-Brain-Reconcile` as **MISSING**
— there was no code to detect that the two views had diverged, let alone merge them. This feature adds
a deterministic, fail-closed reconcile.

## How it works

`Reconcile(mesh, central []ReconcileRecord) ReconcileResult`
(`P2P-AI-Gateways/Go/internal/gateway/split_brain_reconcile.go`) is a **pure function** — no network,
no disk. A `ReconcileRecord` is the already-admitted projection of a signed advertisement: a gateway/
peer `ID`, the advertiser's Ed25519 `PubkeyHex` (may be empty if the view carries no keys), a monotonic
`Seq` (the advert's sequence number; higher = newer) and a `ContentHashHex` (a hash of the advertised
addresses/models/reach).

Per id, after de-duping each view to its latest record:

| Situation | Resolution |
|---|---|
| id on one side only | included in the merged view (union of disjoint entries) |
| both sides, same key, higher seq on one | the higher-seq (newer) record wins — the split is **healed** |
| both sides, same key, same seq, same content | agreed; kept once |
| both sides, same key, same seq, **different content** | **conflict** `same_seq_different_content` — excluded, reported |
| both sides, **different key** for the same id | **conflict** `public_key_mismatch` — excluded, reported |

```mermaid
flowchart TD
    A[mesh view] --> D[de-dupe each view to latest per id]
    B[central view] --> D
    D --> E{id on both sides?}
    E -- one side only --> M[merge: union]
    E -- both --> K{same public key?}
    K -- no --> C1[conflict: public_key_mismatch]
    K -- yes --> S{compare seq}
    S -- higher wins --> M2[merge: healed by newer seq]
    S -- equal, same content --> M3[merge: agreed]
    S -- equal, different content --> C2[conflict: same_seq_different_content]
```

The merged slice is **stably sorted by id**, so two gateways reconciling the same views reach byte-for-
byte the same merged view (reproducible recovery). The result also carries `Stats` (mesh-only, central-
only, agreed, healed, conflicts, dropped) for observability.

## How it is secure

Trust boundary: records are **already signature-verified** by the discovery-advert layer and/or the
mutual opt-in handshake before reconcile sees them. Reconcile resolves *divergence between views*; it
does not re-authenticate.

| Threat | Control | Standard |
|---|---|---|
| Impersonation across the split (same id, different key) | key-mismatch is a conflict, never merged | CWE-345; NIST AC-3 |
| Silently picking one side of a genuine divergence | same-version/different-content is a conflict (fail-closed), left to an operator | NIST AC-3; CISA Secure-by-Design |
| Malformed record from one side corrupting the merge | every field bounded + charset-checked; invalid record dropped (counted) | CWE-20 |
| Resource exhaustion | each view capped at 100,000 records; oversized view fails closed to an empty result | CWE-400, CWE-770 |
| Non-reproducible recovery | deterministic stable sort by id; no clock/RNG inside | — |
| Info leak | conflict reasons are fixed enums; no content/address echoed | CWE-200, CWE-532 |
| ReDoS | hex validation is a linear scan, no regex | CWE-1333 |

## How to use it

```go
merged := gateway.Reconcile(meshView, centralView)
// merged.Merged     -> the one authoritative view (sorted by id)
// merged.Conflicts  -> ids an operator must resolve (key mismatch / divergent same-version)
// merged.Stats      -> counts for logging/metrics
for _, c := range merged.Conflicts {
    // log c.ID + c.Reason; do NOT auto-pick a side
}
```

## Dependencies

- Go standard library only (`sort`, `strings`). **No new module dependency.** CVE status: no third-party
  package added; checked 2026-12-20.

## Limitations & known risks

- **Resolution layer, not transport.** Reconcile merges two views it is handed; collecting the mesh and
  central views and acting on the merged result (and surfacing conflicts to an operator) is the caller's
  job, a tracked follow-up.
- **Records must be signature-verified first.** Reconcile assumes the discovery-advert layer already
  rejected forged adverts; it adds the *cross-view* consistency check (including key-change detection),
  not per-record authentication.
- **Conflicts are not auto-resolved by design.** A same-version content divergence or a key mismatch is
  surfaced, not guessed — an operator or a higher-sequence re-advertisement resolves it.

## Troubleshooting

- *A record I expected is in `Conflicts`, not `Merged`*: the two sides disagree on its key, or on its
  content at the same sequence number. Re-advertise with a higher `Seq` to heal it, or resolve the key
  mismatch (one side has a stale or forged identity).
- *`Merged` is empty and `Stats.Dropped` is 0*: a view exceeded 100,000 records and reconcile failed
  closed; split the input or raise the cap deliberately.

## Test evidence

`go test -race` (go1.27.5), 11 tests in `split_brain_reconcile_test.go`: union of disjoint, heal-by-
newer-seq, agreed-kept-once, same-seq-different-content conflict, key-mismatch conflict, malformed-drop,
within-view dedupe, deterministic sorted order, oversized-view fail-closed, `SideOf`, and keyless-view
merge. See the HistoryTest run linked from [CHANGELOG](../CHANGELOG.md) and [SECURITY-LOG](../SECURITY-LOG.md).
