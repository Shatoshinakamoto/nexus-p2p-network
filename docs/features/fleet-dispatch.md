# Fleet dispatch: "where should this run?" (SHP-N6, read-only slice)

Built 2026-12-22. Plan row SHP-N6 in [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md). The
concept (rank a person's own machines for a job) comes from Sheprd (Apache-2.0, see `CREDITS.md`); no Sheprd code is
used.

## 1. Overview

A person has several machines in one fleet ([fleet-membership-log.md](fleet-membership-log.md), SHP-N1). Before a job
starts, a device of that fleet can ask the gateway: which of my machines is the best place for it right now?

The gateway answers with a ranked list of the fleet's machines and, for each machine that can't take the job, one
fixed reason. It uses only what it already holds. It does not start anything and it changes nothing.

`p2pnode --fleet-op dispatch` signs the question and prints the answer (since 2026-12-26). A local-CI check can go straight to
the first machine that fits ([fleet-ci-runners.md](fleet-ci-runners.md), SHP-N14). Starting other jobs or agents there and a
ranking by network path quality are not built (section 6).

## 2. How it works

```mermaid
sequenceDiagram
    participant D as Device (fleet member)
    participant G as Gateway
    D->>G: POST /v1/fleet/dispatch  {ask: signed question}  + API key
    G->>G: key -> this key's fleet log
    G->>G: ask format, time window, signature
    G->>G: signer is a live member of that log? fleet id matches?
    G->>G: nonce not seen before
    G->>G: candidates = nodes attached with a member's device key
    G-->>D: ranked[] , unavailable[] , not_known[]
```

Code: `P2P-AI-Gateways/Go/internal/fleet/ask.go` (the signed ask), `internal/gateway/fleet_dispatch.go` (candidates,
ranking, route). The client is `P2P-AI-Nodes/Go/internal/node/fleet_ask.go` and `cmd/p2pnode/dispatch.go`; its copy of
`ask.go` is held identical by a test. The route is registered next to the other fleet routes in `fleet_log.go` and is on only when
`GATEWAY_FLEET_LOG` is `on` or `bound`.

**Which machines are candidates.** A fleet member is a device public key. Its device id is the first 40 hex
characters of the SHA-256 of that key, which is also the peer id of a node that attaches to the gateway with the same
key, and the node proves that key when it attaches. So a machine of the fleet that runs a node on this gateway is
found by its id. Members without an attached node (a phone, a machine that is off) are listed as `offline`.

**The data used**, all already held by the gateway:

| Data | Where it comes from | Field in the answer |
|---|---|---|
| Free slots | the node's own job limit and its upstream report (the dev orchestrator's free slots), minus jobs in flight; the smaller counts | `free_slots` (`null` when the node reports neither) |
| Jobs in flight | the gateway's own count | `inflight` |
| Hardware | the node's claims: GPU memory, RAM, CPU cores | `vram_gb`, `ram_gb`, `cpu_cores` |
| Fit | the fit card or the rate the gateway measured for this node and model | `decode_tps`, `fit_source` |
| Model | the node's model list | `has_model` |
| Path | whether the node's session is on this gateway replica or another one | `path`: `attached` or `other_replica` |
| Service state | expired, quarantined, draining, standby | reason in `unavailable` |

**Ranking order** (the first difference decides):

1. A machine with a reported free slot, then an idle machine that reports no limit, then a machine that runs jobs and
   reports no limit.
2. Higher decode rate for the model (a machine without a rate comes after).
3. Session on this replica before a session on another replica.
4. Fewer jobs in flight.
5. More free slots.
6. More GPU memory, then more RAM, then more CPU cores.
7. Device id (so the order is always the same for the same data).

Each row has `why`: fixed words for the facts behind its place (`free_slot`, `idle_no_limit_reported`,
`running_no_limit_reported`, `fit_card` or another fit source, `no_fit_rate`, `via_other_replica`).

**Reasons a machine is not ranked:** `offline`, `out_of_service`, `standby`, `model_missing`, `vram_too_small`, `busy`.

**What the answer says it does not know** (`not_known`, always present): network path quality (no round-trip time, no
relay-or-direct, no LAN-or-internet), free GPU memory right now, machines not attached as nodes, and that hardware
values are claims, not verified.

## 3. How it is secure

Threats: someone with an API key asks about another person's fleet; a removed (stolen) device keeps asking; a captured
request is sent again; hostile input in the ask; the answer shows machines of other people on the same gateway.

| Control | How | Standard |
|---|---|---|
| Two proofs, both needed | The API key selects the fleet log (a key reaches only its own log). The ask must also be signed by a device that is a live member of that log, and must name that log's fleet id. | CWE-285, CWE-639, NIST AC-3 |
| Removed devices are out | Membership is read from the log at the time of the ask; a removed key gets the same refusal as a stranger. A locked fleet answers nobody. | CWE-613, NIST AC-2(3) |
| One refusal for all membership failures | No log, other fleet, unknown signer, removed signer, locked: the same 403 body, so the answer does not say which fleets or members exist. | CWE-203 |
| No machine of another fleet | Candidates are built from the caller's member list only: a node is looked at only when its proven peer id equals a member's device id. Other nodes are never read into the answer and can't change the order. HTTP-registered nodes and nodes of federated gateways are never candidates. | CWE-200, NIST AC-4 |
| Signature with its own domain | Ed25519 over `P2P-AI-FLEET-ASK-v1` and every field, joined by a zero byte. An op signature can't be used as an ask or the reverse. | CWE-347, NIST SC-13 |
| Replay protection | An ask is valid within 2 minutes of the gateway's clock and its nonce is accepted once. The nonce table holds at most 8192 entries; when full, asks are refused (fail closed) until entries expire. Nonces are stored only after the membership check, so strangers can't fill the table. | CWE-294, CWE-770 |
| Input allow-lists | Strict JSON, unknown fields refused, body at most 4 KiB; fleet, signer, nonce and signature are fixed-length lowercase hex; model is at most 128 characters of `[A-Za-z0-9._+:/-]`; label from the fleet label list; `min_vram_gb` 0 to 4096. Errors carry a fixed code and never repeat input. | CWE-20, CWE-116, CWE-400 |
| Rate limit | The same per-key limit as other routes, before any signature check. | CWE-770, NIST SC-5 |
| Read-only | The handler takes no job slot, writes no state except the nonce table, and the answer says `read_only: true`. | NIST AC-6 |
| The client trusts its own log | It shows only devices that are in this machine's own verified log, with the labels from there. The answer is read up to 1 MiB, and its words must be from the fixed lists. The same HTTPS rules and API key file rules as for `sync`. | CWE-345, CWE-150, CWE-319 |
| Audit | One log line per answered ask with key id, fleet id prefix and counts; no model name or other input text. | CWE-117, NIST AU-2 |

Ed25519 is not a FIPS 140-3 validated module here and is not post-quantum; this is the same key and the same limit as
the fleet log itself. Writing code to these standards does not make the system compliant; that needs an assessment.

## 4. How to use it

1. Turn fleet logs on at the gateway: `GATEWAY_FLEET_LOG=on` (or `bound`), see
   [fleet-membership-log.md](fleet-membership-log.md).
2. Have a fleet log on the gateway under your API key (`p2pnode --fleet-op`, see
   [commands/p2pnode-fleet.md](../commands/p2pnode-fleet.md)), and run nodes on your machines with the same identity
   keys that are in the log.
3. Ask:

```bash
p2pnode --fleet-op dispatch --config node.json --fleet-log fleet.json --fleet-gateway https://gw.example.org \
        --fleet-api-key-file api-key --fleet-model qwen2.5:7b --fleet-min-vram-gb 8
```

   It prints a table; with `--json` one JSON object. `--fleet-label work` looks at devices with that label only. All flags:
   [commands/p2pnode-fleet.md](../commands/p2pnode-fleet.md).

Another program signs the ask with a member device's Ed25519 key and sends it:

```
POST /v1/fleet/dispatch
Authorization: Bearer <your API key>
Content-Type: application/json

{"ask":{"v":1,"what":"dispatch","fleet":"<fleet id, 64 hex>","signer":"<device public key, 64 hex>",
        "model":"qwen2.5:7b","label":"work","min_vram_gb":8,
        "issued_at":<unix seconds now>,"nonce":"<32 random hex>","sig":"<128 hex>"}}
```

`model`, `label` and `min_vram_gb` are optional. The signed message is these strings joined by one zero byte, in this
order: `P2P-AI-FLEET-ASK-v1`, `v`, `what`, `fleet`, `signer`, `model` (or empty), `label` (or empty), `min_vram_gb`
(0 when absent), `issued_at`, `nonce`; numbers in decimal.

Answer (shortened):

```
{"object":"fleet.dispatch","fleet_id":"...","asked_by":"<device id>","read_only":true,
 "ranked":[{"rank":1,"device_id":"...","label":"home","node":"tower","free_slots":2,"inflight":0,
            "vram_gb":24,"ram_gb":32,"cpu_cores":8,"has_model":true,"decode_tps":60,"fit_source":"card",
            "path":"attached","why":["free_slot","fit_card"]}],
 "unavailable":[{"device_id":"...","label":"mobile","reason":"offline"}],
 "not_known":["network path quality: ...", "..."]}
```

In Go, `fleet.SignAsk` builds the ask.

Errors: `400 invalid_request` (malformed body, or `ask refused: bad_format | bad_label | bad_time | bad_signature`),
`401` (no key), `403 forbidden` (not a live member of this key's fleet), `404` (fleet logs off), `405`, `409
ask_replayed`, `429 rate_limit_exceeded`. A body over 4 KiB is refused with `400`.

## 5. Dependencies

No new module; `go.mod` and `go.sum` are unchanged. Go standard library only (`crypto/ed25519`, `encoding/json`).
`govulncheck` ran over the gateway module in the run below.

## 6. Limitations and known risks

Not built:

* **Starting any other job or an agent on the chosen machine.** The route only answers. Local-CI checks can be started
  ([fleet-ci-runners.md](fleet-ci-runners.md)).
* **A client on the phone or in the desktop app.** `p2pnode` has one.
* **Network path in the ranking.** The gateway holds no round-trip time, no relay-or-direct and no LAN-or-internet
  fact per node. The only path fact used is "session on this replica or another". The reach agents know more, but
  they do not report it to the gateway.
* **Free GPU memory right now.** `vram_gb` is the node's total claim.

Known limits:

* Only machines attached to this gateway as nodes with a fleet member's key can be ranked. All other members are
  `offline`, whether they are off or just not a node here.
* Hardware and fit-card values are the nodes' own claims. They are the person's own machines, so a wrong claim only
  misleads its owner.
* The answer is a snapshot. A slot that is free now can be taken before a job starts; nothing is reserved.
* The nonce table is per gateway process. With several replicas, one ask could be accepted once by each replica
  within its 2-minute window. The answer is read-only, so a replay shows a member's own fleet data again to whoever
  holds both the captured ask and the API key.
* Clocks: a device more than 2 minutes off the gateway's clock gets `bad_time`.
* Windows is not tested.

## 7. Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| `404` | Fleet logs are off | Set `GATEWAY_FLEET_LOG=on` or `bound` |
| `403 forbidden` | The key has no fleet log, the ask names another fleet, the signer is not a live member, or the fleet is locked | Check `GET /v1/fleet/devices` with the same key |
| `400 ... bad_time` | Device clock differs by more than 2 minutes | Set the clock |
| `400 ... bad_signature` | A field changed after signing, or the signed message is built in another order | See the order in section 4 |
| `409 ask_replayed` | The same ask was sent twice | Sign a new ask with a new nonce |
| A machine is `offline` though it is on | It is not attached to this gateway as a node, or attached with another key than the one in the fleet log | Attach the node with the identity key that the log lists |
| `free_slots` is `null` | The node reports no job limit and no upstream load | Nothing to fix; the machine is ranked after machines with a reported free slot |

## 8. Test evidence

[2026-12-22_110013Z_gateway_8f152d6](../../HistoryTest/runs/2026-12-22_110013Z_gateway_8f152d6/RUN.md): CI go job replayed for both Go modules (60 packages passed, 0 failed, 14 without tests), `govulncheck` (no vulnerabilities found), API docs check (548 routes, 0 missing), DCO, and the `sast` job (0 new findings). The tests of this feature are `internal/fleet/ask_test.go` and `internal/gateway/fleet_dispatch_test.go`. Windows not tested.

The client (2026-12-26): [2026-12-26_163844Z_fleet-ci_e2d27f8](../../HistoryTest/runs/2026-12-26_163844Z_fleet-ci_e2d27f8/RUN.md). Its tests, `cmd/p2pnode/dispatch_test.go`, use a gateway made for the test, not the real one.
