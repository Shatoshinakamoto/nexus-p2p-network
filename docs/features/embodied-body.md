# One owner, one body (ENW-9)

Row ENW-9 of [EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Part of remote hands
(`GATEWAY_EMBODIED_HANDS=on`).

## 1. Overview

One person's nodes (PC, laptop, phone, home server) act as one private body. An event on one node can trigger an
action on another, for example "when the build finishes on the PC, tell me on the phone". The gateway only relays
signed event words. The rules ("tell me on the phone") stay on the owner's own machines.

## 2. How it works

```mermaid
sequenceDiagram
  participant O as Owner key (offline)
  participant PC as PC node
  participant G as Gateway
  participant PH as Phone node
  O->>PC: body cert {nodes: [pc, phone]} signed
  O->>PH: same cert
  PC->>G: POST /v1/embodied/body/signals {cert, signal "build.finished" signed by PC node key}
  G->>G: verify cert + sender in cert + signature + freshness + nonce; queue for phone (per owner)
  PH->>G: POST /v1/embodied/hands/{hp}/signals {ts, sig (node key), owner}
  G-->>PH: queued signals
  PH->>PH: verify again, owner must be its own owner, run local rule
```

Node package `P2P-AI-Nodes/Go/embodiedbody` signs three things:

| Item | Signed by | Signing prefix |
|---|---|---|
| Cert `{v, owner, nodes, issued_at, not_after}` (1-16 nodes, at most 400 days) | owner key | `P2P-EMBODIED-BODY-V1\n` |
| Signal `{body, from, event, ref, ts, nonce}` | sender node key | `P2P-EMBODIED-SIGNAL-V1\n` |
| Pull proof `hp + "\n" + ts` | receiving node key | `P2P-EMBODIED-PULL-V1\n` |

Every signature is made over canonical JSON (keys sorted, no spaces). The pull proof is the exception: it signs a
plain string.

In the provider helper `embodiedhands` (`body.go`), set `Provider.Body = &Body{Cert, Key, OnSignal}`, then call
`SendSignal(ctx, "build.finished", ref)` and `PullSignals(ctx)`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Strangers joining a body | Only nodes in an owner-signed cert receive the body's signals. A receiver acts only on certs signed by its own owner | NIST AC-3, CWE-345 |
| Someone advertising the phone's node key | Pulling needs a fresh signature by the node key | CWE-287 |
| Forged or changed signals | Sender node signature over canonical text; the receiver checks it again | CWE-347 |
| Replays | 60 s freshness window and nonce de-duplication at the gateway and at the receiver | CWE-294 |
| Private details in transit | Event words `[a-z][a-z0-9_.-]{0,47}` and an optional 64-hex ref only. No free text. Logs carry counts, not event words | CWE-359, CWE-532 |
| Flooding | 60 sends per key per minute; 32 signals per (node, owner) queue for 10 minutes; 16 owner queues per node; 4,096 queues | CWE-400, CWE-770 |
| Public exposure | There is no route that lists bodies, and the body directory shows nothing about them | CWE-200 |

Not a compliance claim.

## 4. How to use it

1. Keep the owner key offline, for example on the PC in an owner-only file.
2. Sign a cert that lists your nodes, with `embodiedbody.SignCert`. Copy the cert, not the key, to each node.
3. On each node, set `Provider.Body` and register as usual.
4. On the PC, call `SendSignal("build.finished", "")`. On the phone, call `PullSignals` on a timer, with
   `OnSignal` set to show a notification.

## 5. Dependencies

Go standard library only. No new modules, so there are no new CVEs to check (2026-12-12).

## 6. Limitations and known risks

- Queues live in memory, are kept for 10 minutes, and are lost if the gateway restarts.
- A stranger can sign their own cert that lists someone's node and queue signals for it. The receiver drops them
  because the owner differs, and the per-owner queues keep them from crowding out the real owner's signals. Up to
  16 foreign owner queues can still take up slots for 10 minutes.
- Revoking a node means signing a new cert without it. The old cert stays valid until its `not_after`, so keep
  validity windows short.

## 7. Troubleshooting

| Error code | Meaning |
|---|---|
| `bad_cert` | The cert is not canonical, has expired or carries a wrong signature |
| `bad_signal` | The signal is stale, the sender is not in the cert, or the signature is wrong |
| `duplicate` | The nonce was already used |
| `bad_proof` (401) | The pull proof was not signed by this provider's node key |

## 8. Test evidence

[HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1](../../HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1/RUN.md) (pass).
