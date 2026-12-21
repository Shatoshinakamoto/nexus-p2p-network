# Mainline DHT (BEP-5) codec and routing table

## 1. Overview

The 2026-12-19 audit found that the "decentralized-first" tier-1 of the discovery
chain did not exist: the "8-transport chain" was a list filter and there was no
DHT, no Kademlia routing, and no bencode/KRPC implementation (audit P01/P06
items #1–#4, classed STUB/MISSING). This feature lands the **dependency-free,
transport-independent foundation** of a real Mainline DHT (BEP-5): the wire
codec, the node-distance maths, a bounded routing table, and the KRPC message
layer. It deliberately stops short of opening a UDP socket — the socket/transport
wiring is a follow-up pending the owner's decision on whether to reuse the
existing `nexus-swarm` transport (STUN/QUIC/LAN) or add a P2P dependency.

> **Follow-up done (2026-12-21):** that decision was to reuse the hardened layer
> with no new dependency; the UDP transport, bootstrap and iterative lookup now
> live alongside this foundation — see
> [features/dht-transport.md](dht-transport.md).

It introduces **no new third-party dependency** (standard library only), matching
how `mdns`/`tofu` discovery primitives were built in `nexus-swarm`.

## 2. How it works

New Go package `P2P-AI-Gateways/Go/internal/dht`:

```
bencode.go        Decode(buf)→value / Encode(value)→bytes   (bounded, fail-closed)
node.go           NodeID (160-bit), XOR distance, compact node/peer parse+encode
routing_table.go  RoutingTable: K-bucket (K=8) table, Add / Closest / Remove
krpc.go           ParseMessage(datagram)→Message; Build{Ping,FindNode,GetPeers}Query,
                  BuildFindNodeResponse, BuildErrorMessage
```

Data flow for an inbound datagram (when a transport is later wired):

```
UDP payload (untrusted)
  → Decode()        bounded bencode parse (size/depth/element caps)
  → ParseMessage()  strict KRPC shape + id/length validation
  → RoutingTable.Add(contact)   (contact is a HINT only; not dialed/trusted)
  → RoutingTable.Closest(target, K)  answers find_node / get_peers
```

Distance is XOR (Kademlia); a contact's bucket is the shared-prefix length with
the local id. `Closest` sorts known contacts by XOR distance to the target and
returns up to N.

## 3. How it is secure

Threat model: `Decode` and `ParseMessage` run on **arbitrary UDP datagrams from
unauthenticated peers** — the most hostile surface in the DHT. The codec is a
small, strict, allocation-bounded decoder rather than a general-purpose one.

| Control | Standard |
|---|---|
| Hard caps on input size (64 KiB), container depth (16) and element count (8192) before/during parse | CWE-400, CWE-770, CWE-674; NIST SC-5 |
| Every length/integer range- and overflow-checked before slicing or allocating; a string length must fit the remaining buffer | CWE-190, CWE-129, CWE-20 |
| Strict canonical form on decode (no leading-zero/`-0` integers, strictly increasing unique dict keys, no trailing bytes) so a smuggled or duplicate field is rejected | CWE-20 |
| KRPC shape validated strictly: `y`∈{q,r,e}, known query method, 20-byte ids, port in range, bounded transaction id/token | CWE-20, CWE-129, CWE-400 |
| Routing table bounded to K per bucket (K·160 total); a full bucket keeps proven contacts rather than evicting them for an unproven newcomer | CWE-400, CWE-770; eclipse-resistance |
| Node ids generated with `crypto/rand` | CWE-330 |
| A discovered contact is a **hint**: the codec never resolves DNS, opens a socket, or treats a contact as authoritative — identity stays with the signed-advert path | CWE-345, CWE-918 |
| Thread-safe routing table (`sync.RWMutex`) | CWE-362 |
| Error values carry no attacker-controlled bytes | CWE-209 |
| Encode emits canonical (sorted-key) bencode so a signed/hashed message is deterministic | BEP-5 |

Every parse path fails closed: on any cap breach, overflow, non-canonical form,
or shape deviation it returns `ErrBencode` / `ErrKRPC` / `ErrNodeInfo` and parses
nothing further.

## 4. How to use it

The package is a library used by a future DHT transport. Example (building and
parsing a query), as exercised by the tests:

```go
self, _ := dht.NewRandomNodeID()
target, _ := dht.NewRandomNodeID()

q, _ := dht.BuildFindNodeQuery([]byte("aa"), self, target)   // outbound datagram
m, err := dht.ParseMessage(q)                                 // inbound parse
// m.Kind == "q", m.Method == "find_node", m.Target == target

rt := dht.NewRoutingTable(self)
rt.Add(dht.Contact{ID: target, IP: net.IPv4(1,2,3,4), Port: 6881})
closest := rt.Closest(target, dht.K)                          // answer find_node
nodes, _ := dht.EncodeCompactNodes(closest)
resp, _ := dht.BuildFindNodeResponse(m.Txn, self, nodes)
```

## 5. Dependencies

Go standard library only (`bytes`, `crypto/rand`, `encoding/binary`,
`encoding/hex`, `errors`, `fmt`, `net`, `sort`, `strconv`, `sync`). No
third-party package is added, so there is no new SCA surface (checked
2026-12-21).

## 6. Limitations & known risks

- **No transport yet.** This is the codec + routing table only; no UDP socket,
  no bootstrap, no iterative lookup loop, no token/announce storage. Those are a
  follow-up, and the socket must reuse the hardened discovery path
  (non-public-source checks, rate limiting) that `nexus-swarm`/`discovery`
  already provide.
- **IPv4 only** for compact contacts (`nodes`); BEP-32 `nodes6` is out of scope.
- A contact is a hint, not an authenticated peer; the DHT must not be the sole
  trust anchor for dialing — the signed-advert path stays authoritative.

## 7. Troubleshooting

- `ErrBencode` on a datagram — it is malformed, over-size, over-deep, or
  non-canonical; this is expected hardening, not a bug.
- `ErrKRPC` — the bencode parsed but the KRPC shape is wrong (bad `y`, unknown
  query, non-20-byte id, out-of-range port).
- `RoutingTable.Add` returns `false` — the bucket is full of other contacts (by
  design) or the id is the local node.

## 8. Test evidence

`HistoryTest/runs/2026-12-21_084608Z_gateway_f1ccb8e/` — 14 unit tests
(`internal/dht/dht_test.go`): bencode round-trip, canonical key sorting,
hostile-input rejection, depth/size bounds; node XOR/closer, compact
round-trip and length bounds; routing-table self-exclusion, closest, bucket
bound (≤K), known-contact refresh; KRPC ping/find_node round-trips, malformed
rejection, announce_peer validation. `go build ./...`, `go vet` and
gofmt(go1.27.5) clean.
