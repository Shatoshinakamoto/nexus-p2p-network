# One owner, one body (ENW-9, ENW-26)

Rows ENW-9 and ENW-26 of [EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Part of remote hands
(`GATEWAY_EMBODIED_HANDS=on`, off by default).

## 1. Overview

One person's machines (PC, laptop, phone, home server) act as one private body. An event on one of them can trigger
something on another, for example "when the build finishes on the PC, tell me on the laptop". The gateway only carries
signed event words. The rules ("tell me on the laptop") stay on the owner's own machines.

There are two ways to say which machines belong together:

| Way | Who says so | Use it when |
|---|---|---|
| **Device list** (ENW-26) | The person's signed device list, the [fleet log](fleet-membership-log.md) that `p2pnode --fleet-op` keeps | You have such a list, or more than two machines, or want a lost machine cut off at once. No second enrolment, no cert to copy or renew, no remote hands needed. From a terminal: `p2phands signal` and `p2phands listen` |
| **Owner cert** (ENW-9) | One long-lived cert signed with an owner key that stays offline | A hands provider written with the Go helper that has no fleet log |

Both travel over the same gateway queues and can be used side by side.

## 2. How it works

### 2.1 With the device list

```mermaid
sequenceDiagram
  participant PC as PC (own copy of the list)
  participant G as Gateway
  participant L as Laptop (own copy of the list)
  PC->>PC: read the list, sign a 15-minute cert that names the other machines
  PC->>G: POST /v1/embodied/body/signals {cert, signal "build.finished"}
  G->>G: verify cert, sender, signature, freshness, nonce, then queue for each machine named
  L->>G: POST /v1/embodied/body/pull {node, owners = the other machines, ts, sig}
  G->>G: verify the pull proof, remember what the laptop listens to
  G-->>L: waiting signals
  L->>L: verify again, take it only if the signer is on the laptop's own copy of the list
```

- Every machine is the owner of its own cert. The cert gives nobody a right: it only tells the gateway where the signal
  goes. The receiver decides, by its own verified copy of the list.
- So a machine that is removed from the list is cut off as soon as the other machines' copies hold the removal
  (`p2pnode --fleet-op keep` brings it, removals first). Nothing has to be renewed or revoked.
- The list is read again for every send and every pull, and once more after the gateway's answer.

### 2.2 With an owner cert

```mermaid
sequenceDiagram
  participant O as Owner key (offline)
  participant PC as PC node
  participant G as Gateway
  participant PH as Phone node
  O->>PC: body cert {nodes: [pc, phone]} signed
  O->>PH: same cert
  PC->>G: POST /v1/embodied/body/signals {cert, signal "build.finished" signed by PC node key}
  G->>G: verify cert, sender in cert, signature, freshness, nonce, then queue for the phone (per owner)
  PH->>G: POST /v1/embodied/hands/{hp}/signals {ts, sig (node key), owner}
  G-->>PH: queued signals
  PH->>PH: verify again, owner must be its own owner, run local rule
```

### 2.3 What is signed

Node package `P2P-AI-Nodes/Go/embodiedbody`:

| Item | Signed by | Signing prefix |
|---|---|---|
| Cert `{v, owner, nodes, issued_at, not_after}` (1-16 nodes, at most 400 days; 15 minutes with the device list) | owner key; with the device list the sending machine's own node key | `P2P-EMBODIED-BODY-V1\n` |
| Signal `{body, from, event, ref, ts, nonce}` | sender node key | `P2P-EMBODIED-SIGNAL-V1\n` |
| Pull proof of a provider: `hp + "\n" + ts` | receiving node key | `P2P-EMBODIED-PULL-V1\n` |
| Pull proof of any other machine: `"node\n" node "\n" audience "\n" ts "\n" owners` (sorted, joined by commas) | receiving node key | `P2P-EMBODIED-PULL-V1\n` |

Certs and signals are signed over canonical JSON (keys sorted, no spaces), the pull proofs over plain text. `audience`
is the SHA-256 (hex) of `P2P-EMBODIED-PULL-KEY-V1\n` and the API key of the call: both sides can work it out, it says
nothing about the key, and a proof made for one gateway account is worth nothing with another.

### 2.4 How long a signal lives

| Where | Rule |
|---|---|
| Gateway takes it | when it is at most 60 s away from the gateway's clock, and once |
| Gateway keeps it | 10 minutes, in memory, the newest 32 per receiver and body, and hands it out once |
| Receiver takes it | up to 12 minutes after it was sent (10, plus 2 for clocks that differ), once per running program |

`Signal.TS` (`sent` and `age_s` in `p2phands listen`) says how old it is, so a local rule can ignore an old one.

### 2.5 Who gets a place in the queues

Anyone can sign a cert that names someone else's machine, and the gateway cannot tell a stranger's body from the
machine's own. The machine can. Each pull names the bodies it wants, and for the next 10 minutes the gateway keeps
signals of those bodies for that machine and drops all others. A machine that has not pulled in the last 10 minutes has
16 places, first come, first served.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Strangers joining a body | Device list: the signer must be on the receiver's own verified copy of the list. Owner cert: a receiver acts only on certs signed by its own owner | NIST AC-3, CWE-345 |
| A lost or stolen machine | It is refused once the receiver's copy holds the removal. It also stops listening itself when its own copy says so | NIST AC-2, AC-3 |
| No list, a damaged list, another person's list | Nothing is sent and nothing is taken. `p2phands` demands the fleet id, so a swapped file is refused | CWE-636, CWE-345 |
| A member passing on someone else's signal as its own list's | With the device list the sender must be the machine that signed the cert | CWE-345 |
| Someone claiming the phone's node key | Pulling needs a fresh signature by the node key | CWE-287 |
| A gateway using a pull proof at another gateway | The proof of the device-list way names the API key of the call | CWE-346 |
| Forged or changed signals | Sender node signature over canonical text; the receiver checks it again | CWE-347 |
| Replays | At the gateway 60 s freshness and each nonce once. At the receiver the age limit of 2.4 and a memory that lasts longer than it | CWE-294 |
| Private details in transit | Event words `[a-z][a-z0-9_.-]{0,47}` and an optional 64-hex ref only. No free text. Logs carry key ids and counts, not event words | CWE-359, CWE-532 |
| Text that reaches a terminal or a script | `p2phands listen` prints one JSON line per signal, made only of event words, hex, allow-listed labels and times. It starts no program | CWE-117, CWE-150 |
| Finding out whether a machine listens | `queued_for` counts the machines the cert names, not the ones that had room | CWE-203 |
| Strangers filling a machine's queues | A listening machine's places are kept for the bodies it asked for (2.5) | CWE-770 |
| Flooding the gateway | The limits below, and everything runs out after 10 minutes | CWE-400, CWE-459, CWE-770 |
| Public exposure | There is no route that lists bodies, and the body directory shows nothing about them | CWE-200 |

Limits of the gateway (fixed in `embodied_body.go`):

| Limit | Value |
|---|---|
| Sends per API key | 60 a minute (429 `rate_limit_exceeded`) |
| Different receivers per API key, counted once per body | 512 within 10 minutes (429 `rate_limit_exceeded`) |
| Signals per receiver and body | the newest 32 |
| Bodies per machine that does not listen | 16 |
| Bodies the machines of one API key can listen to, added up | 512; above that a machine counts as one that does not listen |
| The same for all keys together | 32,768 |
| Queues in all | 8,192 |
| Signals in one answer | 128, then `more: true` |

Not a compliance claim.

## 4. How to use it

### 4.1 With the device list

1. Start a fleet and add your machines with [`p2pnode --fleet-op`](../commands/p2pnode-fleet.md). Leave
   `p2pnode --fleet-op keep` running on each, so that a removal arrives by itself.
2. On the gateway: `GATEWAY_EMBODIED_HANDS=on` (and `GATEWAY_FLEET_LOG=on` for step 1).
3. On the laptop: `p2phands listen --node-key identity.key --fleet-log fleet.json --fleet-id ID`.
4. On the PC, at the end of the build:
   `p2phands signal --node-key identity.key --fleet-log fleet.json --fleet-id ID --event build.finished`.

Every flag, the output format and a script that acts on an event: [commands/p2phands.md](../commands/p2phands.md#signal-and-listen).

From Go: `embodiedhands.Signals{Gateway, Key, NodeKey, Members}` with `Send(ctx, event, ref)` and `Pull(ctx)`.

### 4.2 With an owner cert

1. Keep the owner key offline, for example on the PC in an owner-only file.
2. Sign a cert that lists your nodes, with `embodiedbody.SignCert`. Copy the cert, not the key, to each node.
3. On each node, set `Provider.Body = &Body{Cert, Key, OnSignal}` and register as usual.
4. On the PC, call `SendSignal(ctx, "build.finished", "")`. On the phone, call `PullSignals(ctx)` on a timer, with
   `OnSignal` set to show a notification.

## 5. Dependencies

Go standard library only. No new modules, so there are no new CVEs to check (2026-12-22).

## 6. Limitations and known risks

- Signals are events, not messages that must arrive. They live in the gateway's memory, are handed out at most once,
  and are lost if the gateway restarts, if the answer is lost on the way, or if nobody fetches them for 10 minutes.
- All machines use the same gateway, and their clocks must be within 60 s of the gateway's.
- With the device list a machine hears a newly added one from its next pull after its own copy has the new entry.
- A removed machine is still heard by a machine whose own copy does not hold the removal yet. Keep `p2pnode --fleet-op
  keep` running.
- The memory against repeats ends with the program. After a restart (or with `listen --once`) a dishonest gateway could
  hand out a signal again for about 12 minutes. For a rule that must not run twice, remember the `id`.
- The gateway sees which node keys signal each other, when, and the event words. Do not put anything private in a word.
- One API key covers about 23 machines that all signal each other within 10 minutes (512 pairs). Give each machine a key
  of its own when you have more; the fleet log can still travel under one key.
- A machine that has not pulled for 10 minutes has 16 places that strangers can take before your own machines do. Leave
  `listen` running, or expect to miss signals sent while the machine was away for longer.
- Whoever holds 16 API keys can fill all 8,192 queues of a gateway for 10 minutes at a time. A machine that already has
  a queue waiting is not affected; others miss signals until it ends.
- Owner cert: revoking a node means signing a new cert without it. The old cert stays valid until its `not_after`, so
  keep validity windows short, or use the device list.

## 7. Troubleshooting

| Message or code | Meaning |
|---|---|
| `bad_cert` (400) | The cert is not canonical, has expired or carries a wrong signature. With the device list the cert is made at the moment of sending, so it means that this machine's clock is far off: more than 2 minutes ahead of the gateway's or 14 minutes behind |
| `bad_signal` (400) | The signal is stale (clocks differ by more than 60 s), the sender is not in the cert, or the signature is wrong |
| `duplicate` (409) | The nonce was already used |
| `bad_proof` (401) | The pull proof was not signed by this node key, names another API key, or is older than a minute (check the clock) |
| `rate_limit_exceeded` (429) | More than 60 sends a minute, or more than 512 receivers in 10 minutes, with one API key |
| 404 | Remote hands are off (`GATEWAY_EMBODIED_HANDS`), or the gateway is older than 2026-12-22 and has no `/v1/embodied/body/pull` |
| `this machine is not on the device list` | The key of `--node-key` is not a member: not added yet, removed, or the wrong key file |
| `no other machine on the device list` | The list has only this machine, or no other one with the label of `--fleet-label` |
| `the device list was refused: ...` | The words after the colon say why: the file does not verify, belongs to another fleet, or (Linux, macOS) other users can read it |
| A signal does not arrive | Look at the gateway's log: `embodied body: key ... sent a signal to 2 nodes, 1 kept`. Not kept: usually the receiver listens, but the sender is not on the receiver's copy of the list yet |

## 8. Test evidence

- [HistoryTest/runs/2026-12-22_152241Z_embodied-signals_64f0ae1](../../HistoryTest/runs/2026-12-22_152241Z_embodied-signals_64f0ae1/RUN.md): ENW-26 and the two relay fixes. Whole gateway package
  (1,734 tests, none failed), the body, fleet, hands and embodied tests and the node packages with the race detector (pass).
- [HistoryTest/runs/2026-12-22_152502Z_embodied-signals-smoke_64f0ae1](../../HistoryTest/runs/2026-12-22_152502Z_embodied-signals-smoke_64f0ae1/RUN.md):
  three machines, a stranger and a removed laptop with the real gateway, `p2pnode` and `p2phands` (pass).
- [HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1](../../HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1/RUN.md):
  ENW-9 as first built (pass). Its tests did not cover a receiver that fetches late or strangers that repeat; both failed
  until 2026-12-22 (see [SECURITY-LOG.md](../SECURITY-LOG.md)).
