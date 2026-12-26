# My fleet: a signed membership log (SHP-N1)

* **Status:** built 2026-12-22, **off by default** (`GATEWAY_FLEET_LOG=off`). Library, gateway carrier, the node
  signer and the node keeper (`p2pnode --fleet-op`: every Go node keeps its own verified copy, syncs it with the
  gateway, and can exchange it with another of your machines with no gateway) are done; the desktop and phone signers,
  the Python node and automatic LAN gossip are not (section 6). Row SHP-N1 of
  [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7.
* **Concept credit:** Sheprd (Apache-2.0), ideas only, no code copied (see `CREDITS.md`).
* **Code:** `P2P-AI-Gateways/Go/internal/fleet/fleet.go` (rules, verification, merge; standard library only),
  copied byte for byte to `P2P-AI-Nodes/Go/internal/fleet/` (plus `file.go` and the keeper `keeper.go`,
  `keeper_unix.go`, `keeper_windows.go`); `P2P-AI-Nodes/Go/internal/node/fleet_sign.go` (signer), `fleet_keep.go`
  (sync round), `fleet_peer.go` (loopback carrier) and `cmd/p2pnode/fleet.go` ([command page](../commands/p2pnode-fleet.md)); `P2P-AI-Gateways/Go/internal/gateway/fleet_log.go` (routes), tests next to both.
* **Builds on:** node identity keys (Ed25519; device id = first 40 hex of SHA-256 of the key, the node peer id rule),
  [contributor accounts with MFA](contributor-accounts.md), [node approval](node-approval.md).
* **Used by:** [relay dial allow-list](relay-dial-allow-list.md), [teleport a workspace](teleport-workspace.md) (SHP-N7: a
  machine takes a checkout from members of this log only), [fleet views](fleet-views.md) (SHP-N11, SHP-N12: layout, sessions
  and use, between members only).

## 1. Overview

A person runs several machines and phones. They need one list, kept by every one of those devices, that says which
devices are theirs, so that every fleet view (and later SHP-N2 relay dial lists, SHP-N11 fleet traces) agrees, and so
that a lost or stolen laptop can be cut off from everything at once, even while some of the other devices are off.

The list is an append-only **log of signed operations**:

| Op | Meaning |
|---|---|
| `add` | a new device joins, optionally with a label |
| `remove` | a device leaves for good (lost, stolen, retired); its key can never join again |
| `label` | a member's label changes; labels are an allow-list: `work`, `personal`, `home`, `lab`, `server`, `mobile`, `shared` (or none) |

Every op is signed by a device that is already a member, with its own Ed25519 key. Whoever carries the log (the
gateway, a relay, a LAN peer) can hold ops back, but cannot forge, change, reorder or splice them.

## 2. How it works

Op fields (wire format of `/v1/fleet/log`): `v` (1), `seq`, `prev` (SHA-256 hash of the parent op, 64 hex; 64 zeros
for genesis), `op`, `device` (subject public key, 64 hex), `label`, `issued_at` (Unix seconds), `signer` (public key),
`sig` (Ed25519, 128 hex). The signature covers
`"P2P-AI-FLEET-OP-v1" 0x00 v 0x00 seq 0x00 prev 0x00 op 0x00 device 0x00 label 0x00 issued_at 0x00 signer`; the op's
hash is SHA-256 of those bytes, 0x00 and `sig`. The **fleet id** is the hash of the genesis op (seq 0: the first
device adding itself).

```mermaid
flowchart LR
  G["seq 0 genesis<br/>phone adds itself"] --> A["seq 1<br/>phone adds laptop (work)"]
  A --> T1["seq 2 (thief, laptop)<br/>adds device X"]
  T1 --> T2["seq 3 (X)<br/>labels X home"]
  A --> R["seq 2 (phone)<br/>remove laptop"]
  R -. "removals win:<br/>laptop removed,<br/>T1 and T2 void" .-> S(("fleet view:<br/>phone only"))
```

Rules (exactly what `internal/fleet` does):

1. **Path-local validity.** An op is stored only when its parent is in the log and, replaying genesis..parent: the
   signer is a member; `add` names a device that is neither a member nor removed on that path (at most 256 members);
   `remove` names a member and leaves at least one other; `label` names a member. `seq` = parent's seq + 1.
2. **Forks are kept.** Two devices that were apart may both append at the same seq; both ops are kept (at most 64 open
   branches). The **main chain** is the deepest branch, ties broken by the smaller tip hash. Only main-chain `add` and
   `label` ops take effect; a device whose add or label lost the fork signs it again on the new head.
3. **Removals win.** Every `remove` on **any** branch counts the moment it is in the log. The removed device is out for
   good, and every op it signed that the remover had **not** seen (not an ancestor of the remove) is void, together
   with anything signed by a device that only a void op added. Ops the remover had seen keep their effect.
4. **Removals travel first.** A remove needs only its parent. Carriers try removes first in each batch, and the last 64
   op slots of a log (and of the gateway's op budget) take removes only.

`Merge(a, b)` re-checks every op of both logs in (seq, hash) order, so it is deterministic and commutative, and the
fleet view is a pure function of the set of ops: every replica with the same ops shows the same fleet.

### 2.1 Gateway carrier

| Route | What |
|---|---|
| `GET /v1/fleet/log` | the caller's copy: `{fleet_id, head, ops[], state}`, ops parents first (a device syncs from it) |
| `GET /v1/fleet/log?removes=1` | the same, but `ops[]` holds only the remove ops and the ops they stand on (their ancestors, from the genesis). It verifies on its own and already cuts the removed devices off; a device fetches and applies it first (rule 4). Any other query is refused (400) |
| `POST /v1/fleet/log` | body `{ops:[...]}`, 1..256 ops in any order -> per-op `accepted` / `duplicate` / `rejected` + reason, new state |
| `DELETE /v1/fleet/log` | drop this key's copy (for example after a locked fleet) |
| `GET /v1/fleet/devices?label=L` | live members (only label `L` when given), removed keys, `locked`, `head_seq` |

The log is selected by the caller's API key (a contributor account's gateway key when the caller signed in with an
account); there is no account id in any route. Reasons a POST may give per op: `bad_format`, `bad_label`, `bad_time`,
`bad_genesis`, `bad_signature`, `other_fleet`, `unknown_parent`, `bad_seq`, `not_member`, `already_member`,
`removed_device`, `not_a_member`, `last_member`, `too_many_branches`, `full`, `signer_removed`, `genesis_not_bound`,
`unavailable`, `batch_too_large`.

### 2.2 Node signer

`p2pnode --fleet-op` ([commands/p2pnode-fleet.md](../commands/p2pnode-fleet.md)) signs with the node identity key:

1. Load this device's own copy (`--fleet-log`) and fetch the gateway's; verify every op of both, from the genesis up,
   with the same rules file the gateway runs; merge. The carrier's own `head` and `state` are ignored.
2. Build the op on the merged head and check every rule before anything is signed.
3. Show the op, the member list and the exact signed text; sign only after `yes`.
4. Save the copy, then post the new op and any op the gateway lacks (so a restarted gateway gets its log back).

### 2.3 Node keeper: every machine keeps the log

`internal/fleet/keeper.go` is the device's own copy, one file (`--fleet-log`). It adds **no rule**; each guarantee
below is what the four rules above already say, applied to a file:

| Guarantee | Why it follows from the rules |
|---|---|
| **Verified before stored.** Every op offered from anywhere goes through `Keeper.Take`, which runs the library's `Add` on it (signature, chain, membership). The file is verified again on every load, so an edited file is refused, not believed | rule 1 |
| **Never rolled back.** The fleet view is a function of the *set* of ops, so "newer" means "more ops". The file only gains ops. A shorter, older or empty offer changes nothing (the carrier is *behind*, and gets the missing ops sent). A write that would lose an op is refused | `State` is a pure function of the ops |
| **The fork rule.** A verified op that names an older parent is **not** a rollback and is **not** refused: it is stored as a branch beside what the device holds, and nothing the device holds is dropped. The deepest branch decides which `add` and `label` ops count (ties: smaller tip hash); every `remove` on any branch counts. A carrier cannot make a branch, because every op on it needs a member's signature | rules 2 and 3 |
| **Removals first.** `Take` first stores every remove whose ancestors are in the offer or already in the file, and keeps them **even when the rest of the same offer is refused** | rule 4; a remove that verifies is authentic whoever carried it |
| **Refusals are whole, with one fixed word.** If any other op of an offer does not verify, none of its non-removal ops is stored | fail closed |
| **One fleet per file.** With `--fleet-id` only that fleet's genesis is ever stored. A file that holds a fleet is its own pin. An empty file without a pin takes a fleet only in a `sync` a person runs by hand (trust on first use, exactly as before; it prints `NOT PINNED`). The unattended `keep` refuses to start without a pin | the fleet id is the genesis hash |

Refusal words (the whole list; they are also what the audit line says):

| Word | Meaning |
|---|---|
| `forged` | a signature does not verify, or a signed field is outside its allow-list. This is also what a carrier gets when it **renumbers or re-parents** ops, because `seq` and `prev` are signed |
| `reordered` | an op's `seq` is not its parent's + 1 (only a member key can make such an op) |
| `truncated` | an op whose parent is neither in the offer nor in the file: a hole in the chain |
| `other_fleet` | a genesis that is not this file's fleet, or not the pinned one. Nothing of such an offer is stored, not even removals |
| `not_pinned` | an empty file, no pin, and nobody asked for trust on first use |
| `rule_broken` | signed, but against a membership rule on its own history (a stranger, a removed key coming back, ...) |
| `bad_time` | `issued_at` before 2024 or more than 10 minutes ahead of this machine's clock |
| `oversized` | more bytes (2 MiB) or ops (1024) than a log may have; nothing of it is read |
| `malformed` | not the wire format: cut JSON, an unknown field |

An offer that is fine but for which this log has no room (the 1024-op or 64-branch bound) is **skipped**, not refused.

The file: mode 0600, a regular file owned by this user, never opened through a link (POSIX); written through a
unique temporary file, fsync and rename; every load-change-save runs under an OS file lock (`<file>.lock`, `flock`
on POSIX, `LockFileEx` on Windows), so two programs writing the same file never lose each other's ops.

`p2pnode --fleet-op devices --fleet-log FILE [--fleet-label L]` prints the devices and labels of that file as this
machine verified them, removals applied; it uses no network and no key.

### 2.4 Sync with a carrier

One round (`p2pnode --fleet-op sync`, or `keep` for a round every `--fleet-interval`; `node.FleetSync`):

```mermaid
sequenceDiagram
  participant D as device (keeper file)
  participant C as carrier (gateway, or another machine)
  D->>C: GET /v1/fleet/log?removes=1
  C-->>D: removals + the ops they stand on
  Note over D: verify, store (removals are now applied)
  D->>C: GET /v1/fleet/log
  C-->>D: every op
  Note over D: verify, store all or nothing
  D->>C: POST the removals the carrier lacks (with their ancestors)
  D->>C: POST the other ops the carrier lacks
```

What a carrier can and cannot do to a device:

| Carrier does | Device |
|---|---|
| withholds ops, answers an older or empty log, restarts and forgets | loses nothing; reports `carrier_behind ops=N` and sends the missing ops. **This is a delay and is not detectable as an attack from one carrier alone** |
| withholds the remover's later ops but delivers the remove | the removed device is cut off at once (rule 3 needs only the remove and its ancestors) |
| changes, renumbers, re-parents or invents an op | `carrier_refused word=forged`; verified removals of that answer are kept; the carrier is sent removals only |
| drops an op in the middle | `carrier_refused word=truncated` |
| answers another (valid) fleet | `carrier_refused word=other_fleet`; nothing stored, nothing sent |
| answers more than a log may hold, or not the wire format | `carrier_refused word=oversized` / `malformed` |

Audit lines go to stderr, one per event, built only from fixed words, the first 12 hex of the fleet id, device ids and
counts: `fleet audit: fleet=<12 hex> carrier_refused word=<word>`, `device_removed device=<40 hex>`,
`carrier_behind ops=<n>`, `push_rejected ops=<n>`, `synced pulled=<n> pushed=<n>`, and on a serving machine
`offer_refused word=<word>`.

An older gateway that does not know `?removes=1` answers its whole log to it; the device still applies the removals
of that answer first.

### 2.5 Two of your machines, no gateway

`p2pnode --fleet-op serve --fleet-log FILE --fleet-listen 127.0.0.1:PORT` makes a machine a carrier of its own copy:
it answers the same `GET` (with `?removes=1`) and `POST /v1/fleet/log` from its keeper file, on a **loopback address
only**. The other machine reaches that port through the existing reach port forward
([reach-port-forward.md](reach-port-forward.md): mutual TLS 1.3 with both devices' keys, over a relay or a punched
path) and runs the ordinary `sync` or `keep` with `--fleet-gateway http://127.0.0.1:LOCALPORT`. No gateway takes
part, and nothing new listens on the network.

Callers present a shared token (the same owner-only file on both machines; `--fleet-api-key-file` or
`P2P_FLEET_API_KEY`). The token only keeps other local users from reading who is in the fleet. It gives **no power
over the log**: a `POST` goes through the same `Keeper.Take` as a gateway's answer, so a caller with the token can add
nothing a member did not sign and can remove nothing from the file.

### 2.6 Where another feature gets "the current verified device list"

| Where | Call | Gives |
|---|---|---|
| Gateway, Go | `g.fleetBook()` then, under `b.mu`, `b.logs[keyID].State()` (`internal/gateway/fleet_log.go`; the same lookup `fleet_dispatch.go` uses) | `fleet.State`: `Members` (public key, device id, label), `Removed` (public keys), `Locked`, `FleetID`, `HeadSeq`. Per API key; in memory; rules 2 and 3 applied |
| Gateway, HTTP | `GET /v1/fleet/devices[?label=L]` | the same view for the caller's key |
| Node, Go | `fleet.NewKeeper(path, fleetID)` then `(*Keeper).Load(now)` then `(*Log).State()`; `State.PublicKeys()` for the live keys; `(*Log).IsRemoved(key)` | the same `fleet.State`, from this machine's own verified file. Pass the fleet id: a list for a trust decision should always be pinned |
| Node, command | `p2pnode --fleet-op devices --fleet-log FILE [--fleet-id ID] [--fleet-label L]` | JSON: `devices[]` (`device`, `id`, `label`), `removed[]`, `locked`, `head_seq`, `fleet_id` |

A caller that keeps running should keep one `Log` and `Absorb` each newer load into it (as `p2preach serve
--dial-allow-fleet` does), or simply reload through the keeper: the keeper's file never loses a removal.

The gateway and the node are separate Go modules, so the rules file exists twice. The node module's
`TestNodeCopyIsIdentical` fails when the two differ, and both modules check
`P2P-AI-Gateways/Go/internal/fleet/testdata/fleet-log-vector.json` (signed bytes, signatures, hashes, states, refusals).

## 3. How it is secure

Threat model (STRIDE): a carrier or network attacker who edits, drops, reorders or replays ops (tampering, spoofing);
a thief holding one member's key (elevation, denial); another account reading or writing my log (information
disclosure, CWE-639); a client flooding the gateway (denial).

| Control | Where | Standard |
|---|---|---|
| Every op is verified with Ed25519 before it is stored; the signature is domain-separated (`P2P-AI-FLEET-OP-v1`) from every other node-key signature | `fleet.CheckForm` | CWE-347, NIST SC-13 (FIPS 186-5) |
| SHA-256 hash chain (prev + seq), hash covers the signature: no reorder, splice or cross-fleet replay; an identical op is a no-op | `fleet.Add` | CWE-345, CWE-924, CWE-294, NIST AU-10 |
| Only a member on the op's own history may sign; removed keys never return | rule 1 | NIST AC-2 |
| Removals win on any branch and void the removed device's unseen ops; the gateway also refuses new ops from a removed signer | rule 3, `fleet_log.go` | NIST AC-2(3) (disable accounts), fail closed (CWE-636) |
| Strict allow-lists: lowercase hex of exact lengths, op kinds, labels, version, seq range, `issued_at` between 2024 and now + 10 min; unknown JSON fields refused | `fleet.CheckForm`, `fleetPost` | CWE-20, OWASP ASVS V5.1 |
| Bounds: 1024 ops and 256 members per log, 64 branches, 256 ops per request, 256 KiB body, 4096 logs and 200 000 ops per gateway | both files | CWE-400, CWE-770 |
| A key sees and changes only its own log; no id in the route | `handleFleet` | NIST AC-3, CWE-639, OWASP API1 |
| `bound` mode: the genesis device must be a node bound to the caller's contributor account (MFA sign-in + proven Ed25519 possession); without contributor accounts, 503 | `fleetPost` | NIST IA-2(1), SP 800-63B AAL2 |
| Off by default; unknown `GATEWAY_FLEET_LOG` value stops start-up | `nexus_fabric_config.go` | CWE-1188 |
| Logs hold key ids, fleet id prefixes, counts and removed device ids only | `fleetPost` | NIST AU-2, CWE-532, CWE-117 |
| Keeper: every op verified before it is stored; add-only file, so no rollback; removals applied first and kept even from a refused answer; one fleet per file (pin, or the file itself); no trust on first use when unattended | `keeper.go` (`Take`, `Update`) | CWE-345, CWE-347, CWE-294, CWE-636, NIST AC-2(3), SI-7 |
| Keeper file: 0600, regular, owned by this user, no link followed; unique temporary file, fsync, rename; OS file lock around load-change-save with a bounded wait | `keeper_unix.go`, `keeper_windows.go`, `file.go` | CWE-732, CWE-59, CWE-362, CWE-367, CWE-377, CWE-400 |
| Sync: carrier answers bounded (2 MiB, 1024 ops) and decoded strictly; the carrier's own head, state and fleet id claims are never read; a refused carrier is sent removals only, another fleet's carrier nothing | `fleet_keep.go`, `file.go` (`DecodeOps`) | CWE-400, CWE-770, CWE-20, CWE-345 |
| Audit lines of fixed words, ids and counts; never the carrier's text, labels or keys | `fleet_keep.go`, `fleet_peer.go` | NIST AU-2, AU-3, CWE-117, CWE-532 |
| Machine-to-machine carrier: loopback listener only; `Host` must be a loopback literal (no DNS rebinding); bearer token compared in constant time; fixed routes and one fixed query; strict JSON; 256 KiB body, 8 requests in flight, timeouts | `fleet_peer.go` | CWE-668, CWE-350, CWE-306, CWE-208, CWE-20, CWE-770 |
| Signer: the log is verified locally, a pinned fleet id or the device's own copy refuses a swapped or shortened log, a removed device signs nothing | `fleet_sign.go`, `file.go` | CWE-345, CWE-347, CWE-294, NIST AC-2(3) |
| Signer: what you see is what you sign; no confirmation, no signature | `DescribeFleetOp`, `cmd/p2pnode/fleet.go` | NIST AU-10, CWE-636 |
| Signer: API key only from the environment or an owner-only file, only over verified TLS (or loopback), never printed | `ReadFleetAPIKey`, `NewFleetCarrier` | CWE-214, CWE-319, CWE-532, CWE-732 |
| Writes are rate limited per key | `g.enforce` | CWE-770 |

Writing this code does not make the gateway formally compliant with any of these standards; that needs an assessment.

## 4. How to use it

```bash
# gateway environment, then restart
export GATEWAY_FLEET_LOG=bound                 # or "on" (no contributor binding needed for the first device)
export GATEWAY_CONTRIBUTOR_ACCOUNTS=on         # needed for "bound"
```

1. On the first device: `p2pnode --config node.json --fleet-op genesis --fleet-log fleet.json --fleet-gateway https://gw`
   (API key in `P2P_FLEET_API_KEY` or `--fleet-api-key-file`). With `bound`, bind that node to your contributor
   account first ([contributor accounts](contributor-accounts.md)).
2. To add a device: it shows its public key (`--fleet-op key`); a member runs `--fleet-op add --fleet-device KEY`.
3. A lost laptop: any other member runs `--fleet-op remove --fleet-device KEY` and sends the op to **every** carrier it
   can reach. Read the member list it shows: devices the laptop added earlier stay until you remove them too.
4. Every other machine keeps its copy current, unattended (a service or a scheduled task):
   `p2pnode --config node.json --fleet-op keep --fleet-log fleet.json --fleet-id <fleet id> --fleet-gateway https://gw
   --fleet-api-key-file api-key` (a round every 5 minutes; `--fleet-interval` 30s to 24h).
5. Views: `GET /v1/fleet/devices?label=work` on the gateway, or `p2pnode --fleet-op devices --fleet-log fleet.json
   --fleet-label work` on any machine, with no network.
6. Two machines with no gateway: section 2.5, commands in [commands/p2pnode-fleet.md](../commands/p2pnode-fleet.md#examples).

```bash
curl -s -H "Authorization: Bearer $P2P_KEY" "$GW/v1/fleet/devices?label=work"
curl -s -H "Authorization: Bearer $P2P_KEY" -H 'Content-Type: application/json' \
     -d @ops.json "$GW/v1/fleet/log"      # ops.json = {"ops":[...signed ops...]}
```

In Go, `fleet.Sign(op, privateKey)` fills `signer` and `sig`; `fleet.New()`, `Add`, `AddBatch`, `State`, `Merge`
are the whole library.

## 5. Dependencies

| Name | Version | Purpose | CVE status |
|---|---|---|---|
| Go standard library (`crypto/ed25519`, `crypto/sha256`, `encoding/hex`, `encoding/json`) | Go 1.27.5 (CI toolchain) | signatures, hashes, wire format | no new modules added; `govulncheck` v1.9.0 found nothing in either module (2026-12-22); the toolchain is the one CI pins (see `go.mod` note). No new third-party dependency, so no new CVE lookup was needed (2026-12-22). |

## 6. Limitations and known risks

* **Desktop and phone signers are not built yet** (other repositories), and the **Python node** has neither signer nor
  keeper.
* **The keeper is a command, not part of the node's main loop.** `p2pnode --fleet-op keep` runs beside the node (a
  second service). The node process itself does not start it and has no `node.json` key for it yet.
* **No automatic LAN gossip.** Two machines exchange the log directly only when you set it up (section 2.5: `serve`
  on one, a reach port forward, `sync` or `keep` on the other). What is missing for machines to find each other and
  gossip on their own: (1) a LAN transport that proves both devices' Ed25519 keys (the LAN discovery code,
  `discovery_lan.go`, finds and verifies gateways only, not your other machines; reach's `Dialer` needs a relay or a
  rendezvous service), (2) a way to learn a fleet member's current address without a gateway or relay, and (3) a rule for who
  dials whom and how often. The relay itself does not store the log either: it only carries the bytes of the forward.
* **`serve` plus port forward is tested in two halves**: the exchange over a loopback port (unit tests and the built
  binaries), and the port forward itself (SHP-N15's own tests). The two together, through a real relay, were not run.
* **One carrier cannot be told from a slow one.** A carrier that withholds a removal looks the same as one that has
  not heard of it. Use more than one carrier (the gateway and another machine), and compare `head_seq`.
* **Trust on first use** exists in one place only: a `sync` run by hand with an empty log file and no `--fleet-id`.
  Whoever answers then decides which fleet the file holds (it could be a valid fleet of the attacker's that lists your
  key). The command prints `NOT PINNED`; compare the fleet id with another of your devices, or give `--fleet-id`.
* **Deleting the log file forgets everything it held**, including removals and the pin. Keep `--fleet-id` in the
  service's command line so that a deleted file cannot be replaced by another fleet; the removals come back with the
  next sync from any carrier that has them. A person with write access to the file's folder can do this.
* **Windows**: checked on a PC on 2026-12-26: a keeper and a listener shared one file for five minutes without an error. That
  check also found that the file took over the rights of its folder; on a second drive every signed-in account could change it.
  Since then the file is created for your account and SYSTEM only, a file that an older version left open is closed when it is
  opened, and one that another account owns is refused. A drive without file rights (FAT, exFAT) is refused too. Another account
  that may write to the folder can still hold the lock file, so that a sync gives up; it cannot change the list.
* **A longer branch signed by a member decides add and label ops** (rule 2). A thief holding a member key can so undo
  another member's `add` or `label` until the thief is removed; it cannot undo a removal.
* **The node port does not carry the fleet routes.** `gateway_url` in node.json usually names that port, so
  `--fleet-gateway` must name the gateway's API address.
* **A removal keeps what the removed device did before it, as far as the remover had seen it** (rule 3). A thief who
  added a device and synced it before you removed the laptop keeps that device: check the member list.
* **Any member key can remove any member.** A thief with a member key can remove the owner's other devices. If
  removals on two branches remove each other's signers, the fleet ends `locked` (no members): fail closed. The owner
  then deletes the copy (`DELETE /v1/fleet/log`) and starts a new fleet from a device they trust.
* **A carrier can delay.** It can withhold ops (including a remove). Send removes to every carrier; compare `head_seq`
  across carriers.
* **Gateway copy is in memory.** A restart forgets it; devices send their log again. The copy belongs to an API key:
  whoever holds that key can replace the gateway's copy (not the devices' copies).
* **Void ops are stored.** A device that only a void op added may still append on its own branch; those ops are kept
  (bounded) but never take effect.
* Clocks: `issued_at` is informational and bounded (not before 2024, at most 10 minutes ahead); order comes from the
  chain, never from time.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 404 on `/v1/fleet/...` | `GATEWAY_FLEET_LOG` is off; set `on` or `bound` and restart |
| 503 `GATEWAY_FLEET_LOG=bound needs ...` | turn on `GATEWAY_CONTRIBUTOR_ACCOUNTS`, or use `on` |
| `rejected: genesis_not_bound` | bind the first device's node key to your account first, with the same account key |
| `rejected: unknown_parent` | send the missing earlier ops in the same batch (order does not matter) |
| `rejected: bad_signature` | an op field changed after signing, or `signer` is not the key that signed |
| `rejected: not_member` / `signer_removed` | the signing device is not (or no longer) a member at that point |
| `rejected: removed_device` | a removed key cannot rejoin; create a new key for that device |
| `rejected: other_fleet` | this key already carries another fleet; `DELETE /v1/fleet/log` first if intended |
| `refused: forged` / `truncated` / `oversized` / `malformed` on sync | the carrier changed or cut the log. This machine's copy is unchanged (verified removals of that answer are kept). Sync with another carrier; tell the gateway's operator |
| `refused: other_fleet` | the carrier holds another fleet than this machine's file or `--fleet-id`: check whose API key is used |
| `keep needs a pinned fleet` | give `--fleet-id`, or run `sync` once by hand and compare the fleet id |
| `must not be accessible by group or others (chmod 600)` | the log file is open to other users: `chmod 600 fleet.json` |
| `the fleet log file is locked by another program` | another `p2pnode --fleet-op` held the file for more than 20 seconds; run it again |
| `p2pnode --fleet-op` errors | [commands/p2pnode-fleet.md](../commands/p2pnode-fleet.md#troubleshooting) |
| `state.locked: true` | every member was removed (mutual removals); start a new fleet |

## 8. Test evidence

* CI replay (Go 1.27.5: gofmt, vet, `go test -race ./...` 23 packages pass, 0 fail, build) of commit `e0d2c34`:
  [HistoryTest/runs/2026-12-22_074002Z_gateway_e0d2c34](../../HistoryTest/runs/2026-12-22_074002Z_gateway_e0d2c34/RUN.md).
* Same replay after rebasing onto `origin/main` (NBS-39), plus `check_api_docs.py` (542 routes, 0 missing) and
  `check_dco.py` (0 unsigned), on commit `e9812ab`: 23 packages pass, 0 fail:
  [HistoryTest/runs/2026-12-22_074911Z_gateway_e9812ab](../../HistoryTest/runs/2026-12-22_074911Z_gateway_e9812ab/RUN.md).
* Tests: `internal/fleet/fleet_test.go` (genesis and membership, forged / tampered / reordered / cross-fleet ops,
  allow-lists, removed keys, removals win across branches and void the thief's later ops, seen ops kept, mutual
  removal locks, order-free batches with removes first, commutative merge, op and branch bounds) and
  `internal/gateway/fleet_log_test.go` (off by default, own log only, label filter allow-list, strict body,
  `bound` genesis, config validation).
* Node signer (`internal/fleet`, `internal/node/fleet_sign.go`, `cmd/p2pnode/fleet_test.go`), both modules' full suites, 59 packages
  ok, 0 failed: [2026-12-22_081849Z_fleet_fa66789](../../HistoryTest/runs/2026-12-22_081849Z_fleet_fa66789/RUN.md).
* Live check of the built gateway and `p2pnode` over TLS (genesis, add, sync, remove after a gateway restart, two refusals):
  [2026-12-22_082516Z_fleet_fa66789](../../HistoryTest/runs/2026-12-22_082516Z_fleet_fa66789/RUN.md).
* Same replay after rebasing onto `origin/main` (CSH-14, NBS-39/41):
  [2026-12-22_082659Z_fleet_effb09a](../../HistoryTest/runs/2026-12-22_082659Z_fleet_effb09a/RUN.md).
* **Node keeper** (2026-12-22, tested as commit `995160a`, on main after the rebase as `ddf22c7`; `internal/fleet/keeper_test.go`, `internal/node/fleet_keep_test.go`,
  `cmd/p2pnode/fleet_keep_test.go`, gateway `fleet_log_test.go` and `fleet_test.go`; keys are made in the tests):
  catch-up after offline; a removed device cut off while the remover's later ops are withheld and while the thief's
  branch is longer; removals kept from an answer whose rest is forged; forged, renumbered, re-parented, cut, oversized,
  malformed and foreign answers refused with their fixed word; rollback (shorter, empty, restarted carrier; a write
  that would lose an op; an edited file); the fork rule; two fleets never mixing; 24 concurrent writers of one file;
  file mode, link and size rules; the loopback carrier's refusals; `devices`, `sync`, `keep`, `serve`.
  * Full replay (CI go job for both modules, `govulncheck`, API docs, DCO, SAST gate, Windows cross-build, built
    `p2pnode` two-machine check): **fail**, because one test of `internal/reach`, which this change does not touch,
    hit `bind: address already in use`. Node module 36 packages ok, 1 failed; gateway module 23 ok, 0 failed;
    `govulncheck` no vulnerabilities; API docs 548 routes, 0 missing; SAST gate 0 new findings; real-binary check ok:
    [2026-12-22_120832Z_fleet_995160a](../../HistoryTest/runs/2026-12-22_120832Z_fleet_995160a/RUN.md).
  * That test 20 times alone and the whole node module again on the same commit: **pass**, 37 packages ok, 0 failed
    (8 without tests): [2026-12-22_122608Z_fleet_995160a](../../HistoryTest/runs/2026-12-22_122608Z_fleet_995160a/RUN.md).
  * An earlier replay on the uncommitted tree: **fail**, one new test was wrong (two branches of equal depth); the
    test was corrected before the commit:
    [2026-12-22_123032Z_fleet_7a1f6fa](../../HistoryTest/runs/2026-12-22_123032Z_fleet_7a1f6fa/RUN.md).
  * After rebasing onto main (ENW-27, NBS-36 restore), full replay again: **fail**, because one test of
    `internal/lab`, which this change does not touch, picked up a `gitleaks` binary that was on `PATH` for that run
    only. Node module 36 packages ok, 1 failed; gateway module 23 ok, 0 failed; `govulncheck` no vulnerabilities;
    API docs 548 routes, 0 missing; DCO 2 commits, 0 unsigned; SAST gate 0 new findings; real-binary check ok:
    [2026-12-22_123639Z_fleet_60d51cc](../../HistoryTest/runs/2026-12-22_123639Z_fleet_60d51cc/RUN.md).
  * The whole node module again on that commit without `gitleaks` on `PATH`: **pass**, 37 packages ok, 0 failed
    (8 without tests): [2026-12-22_125058Z_fleet_60d51cc](../../HistoryTest/runs/2026-12-22_125058Z_fleet_60d51cc/RUN.md).
  * After a second rebase (main had gained site, docs and archive commits, no Go file): a short check, not a full
    replay: gofmt, vet, build of both modules, `go test -race` of the six packages the change touches, API docs, DCO:
    **pass**: [2026-12-22_125504Z_fleet_b305603](../../HistoryTest/runs/2026-12-22_125504Z_fleet_b305603/RUN.md).
  * No single run of the whole replay ended green: each of the two full replays had one failing test outside this
    change, and each was followed by a green run of the whole node module on the same commit.
  * Not run: anything on Windows or macOS; `serve` through a real relay port forward; a real gateway process with the
    real `p2pnode` for `?removes=1` (the gateway route and the node client are each tested in their own module).
