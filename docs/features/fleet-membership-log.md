# My fleet: a signed membership log (SHP-N1)

* **Status:** built 2026-12-22, **off by default** (`GATEWAY_FLEET_LOG=off`). Library and gateway carrier are done;
  the node and desktop signers are not built yet (section 6). Row SHP-N1 of
  [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7.
* **Concept credit:** Sheprd (Apache-2.0), ideas only, no code copied (see `CREDITS.md`).
* **Code:** `P2P-AI-Gateways/Go/internal/fleet/fleet.go` (rules, verification, merge; standard library only),
  `P2P-AI-Gateways/Go/internal/gateway/fleet_log.go` (routes), tests next to both.
* **Builds on:** node identity keys (Ed25519; device id = first 40 hex of SHA-256 of the key, the node peer id rule),
  [contributor accounts with MFA](contributor-accounts.md), [node approval](node-approval.md).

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
| `POST /v1/fleet/log` | body `{ops:[...]}`, 1..256 ops in any order -> per-op `accepted` / `duplicate` / `rejected` + reason, new state |
| `DELETE /v1/fleet/log` | drop this key's copy (for example after a locked fleet) |
| `GET /v1/fleet/devices?label=L` | live members (only label `L` when given), removed keys, `locked`, `head_seq` |

The log is selected by the caller's API key (a contributor account's gateway key when the caller signed in with an
account); there is no account id in any route. Reasons a POST may give per op: `bad_format`, `bad_label`, `bad_time`,
`bad_genesis`, `bad_signature`, `other_fleet`, `unknown_parent`, `bad_seq`, `not_member`, `already_member`,
`removed_device`, `not_a_member`, `last_member`, `too_many_branches`, `full`, `signer_removed`, `genesis_not_bound`,
`unavailable`, `batch_too_large`.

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
| Writes are rate limited per key | `g.enforce` | CWE-770 |

Writing this code does not make the gateway formally compliant with any of these standards; that needs an assessment.

## 4. How to use it

```bash
# gateway environment, then restart
export GATEWAY_FLEET_LOG=bound                 # or "on" (no contributor binding needed for the first device)
export GATEWAY_CONTRIBUTOR_ACCOUNTS=on         # needed for "bound"
```

1. On the first device, build the genesis op (seq 0, prev 64 zeros, `op: add`, `device` = its own public key), sign it
   with the device key, and `POST /v1/fleet/log {"ops":[genesis]}`. With `bound`, bind that node to your contributor
   account first ([contributor accounts](contributor-accounts.md)).
2. To add a phone: the phone shows its public key; a member signs `add` on the current head (`GET /v1/fleet/log` ->
   `head`, `head_seq`) and posts it.
3. A lost laptop: any other member signs `remove` on the head it has and posts it to **every** carrier it can reach;
   it needs nothing else.
4. Views: `GET /v1/fleet/devices?label=work`.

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
| Go standard library (`crypto/ed25519`, `crypto/sha256`, `encoding/hex`, `encoding/json`) | Go 1.27.5 (CI toolchain) | signatures, hashes, wire format | no new modules added; the toolchain is the one CI pins (see `go.mod` note). No new third-party dependency, so no new CVE lookup was needed (2026-12-22). |

## 6. Limitations and known risks

* **Signers on nodes and the desktop are not built yet.** Today an op is made with the Go library (`fleet.Sign`).
  Still to do: a `p2pnode --fleet-op` command that signs with the node identity key (like `--contributor-proof`), a
  phone/desktop key and UI, and devices that keep and gossip the log over LAN and relay (rule 4: push removes first).
  The node module cannot import the gateway's `internal/fleet`; it needs a copy of the message format (it is short
  and fixed by `Domain` and section 2).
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
