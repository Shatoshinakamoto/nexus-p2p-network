# Mainline DHT (BEP-5) UDP transport, bootstrap and iterative lookup

## 1. Overview

[features/dht-bep5-codec.md](dht-bep5-codec.md) landed the dependency-free DHT
*foundation* (bencode codec, Kademlia node maths, k-bucket routing table, KRPC
message layer) but deliberately stopped before opening a socket, leaving the
transport "a follow-up pending the owner's decision on whether to reuse the
existing `nexus-swarm` transport or add a P2P dependency."

That decision was made (coordinator, 2026-12-21): **reuse the existing hardened
layer, add no P2P dependency** (libp2p / iroh rejected). This feature is that
follow-up — the **UDP transport and node engine** that turns the foundation into
a working node:

- a UDP socket with a transaction-matched request/response layer,
- **bootstrap** (seed the routing table from configured bootstrap nodes),
- **iterative Kademlia lookup** (`find_node` / `get_peers`, α-parallel, bounded),
- a **bounded, token-protected responder** so the node is a well-behaved DHT
  participant (answers `ping` / `find_node` / `get_peers` / `announce_peer`).

It introduces **no new third-party dependency** (Go standard library only).

## 2. How it works

New files in `P2P-AI-Gateways/Go/internal/dht` (alongside the #754 foundation):

```
server.go      Server: UDP socket, read loop, txn registry, outbound
               Ping/FindNode/GetPeers, Bootstrap, and the inbound responder
lookup.go      FindNodeIterative / GetPeersIterative — α-parallel, bounded
token.go       announce_peer token: rotating HMAC-SHA256 bound to the peer IP
peerstore.go   bounded, expiring info-hash → announced-peer store
```

Outbound query / response matching:

```
query(ctx, addr, build)
  → nextTxn()               2-byte id; table bounded by MaxConcurrentTxn
  → register {expect: addr, ch}
  → WriteToUDP(build(txn), addr)
  → wait: ctx | timeout | ch
inbound datagram from src
  → ParseMessage()          bounded KRPC parse (foundation)
  → routing_table.Add(sender)   (hint only)
  → response/error → deliver to pend[txn] IFF src == expect (CWE-345)
  → query → answer from routing table / peer store (bounded reply)
```

Iterative lookup (Kademlia), per BEP-5 / the Kademlia paper:

```mermaid
flowchart TD
  A[seed: K closest known to target] --> B{round < maxRounds<br/>and queries < maxQueries?}
  B -- no --> E[return K closest reachable]
  B -- yes --> C[query α closest UNQUERIED in parallel]
  C --> D[fold returned contacts into candidate set<br/>dedup by id AND address, capped]
  D --> F{a strictly-closer node learned?}
  F -- yes --> B
  F -- no --> G{nearest unqueried closer than best?}
  G -- yes --> B
  G -- no --> E
```

Bootstrap sends `find_node(self)` to each configured bootstrap node and folds
the contacts they return into the routing table; it is best-effort (tolerates
individual failures) and errors only if **no** bootstrap node was reachable.

## 3. How it is secure

Threat model: every inbound datagram is from an unauthenticated peer on the open
internet. Assets: the integrity of lookup results, the bound on local state and
work, and the node not being usable as a spoofing/amplification tool.

| Control | How | Standard |
|---|---|---|
| Fail-closed bind | `Config.BindAddr` is **required**; no default all-interface bind. Binding `0.0.0.0` is a deliberate, documented exposure. | NIST CM-7 (least functionality); STIG APSC-DV-001740 |
| Response spoof resistance | A response is delivered to its waiting caller only if its txn is live **and** its UDP source equals the exact address queried. Off-path injection needs the 2-byte txn **and** the source socket. | CWE-290/CWE-345; NIST SC-23 |
| Bounded transaction table | At most `MaxConcurrentTxn` (512) in-flight queries; a new query over the cap fails (`ErrTxnFull`). | CWE-400/CWE-770; NIST SC-5 |
| Bounded reads & parse | Fixed 2048-byte receive buffer; the bencode/KRPC parse is size/depth/element bounded (foundation). | CWE-400/CWE-20 |
| Bounded lookup | Hard caps on rounds (20), total queries (128) and candidate-set size (256), deduped by id **and** address; terminates when no closer node is learned (progress guarantee, no livelock). | CWE-400/CWE-770 |
| announce_peer anti-spoof | Accepted only with a valid token = HMAC-SHA256(rotating secret, peer IP), compared in constant time (`hmac.Equal`); bad token → BEP-5 error 203, nothing stored. | CWE-345/CWE-208; NIST SC-13; FIPS 198-1 (HMAC), FIPS 180-4 (SHA-256) |
| Bounded peer store | ≤1024 info-hashes × ≤64 peers, TTL-expired; a flood of fresh info-hashes cannot grow or flush the table. | CWE-400/CWE-770 |
| CSPRNG identifiers | Node id and token secret from `crypto/rand`; never `math/rand`. | CWE-330; NIST SC-13 |
| No trust of hints | Discovered contacts are address hints; this layer never dials them for identity — authority stays with the signed-advert path elsewhere. | CWE-345 |
| Prompt, bounded shutdown | Read loop uses a short read deadline; `Close` fails waiting queries with `ErrServerClosed`. | CWE-400 |

Known residual (documented, not a regression):

- **Amplification:** a `get_peers`/`find_node` reply (≤ `K`×26 B of nodes, plus a
  token) is larger than the query. The factor is small and BEP-5-standard, but a
  public node is still a minor reflector. `TODO(security)`: add per-source-IP
  response rate limiting before enabling a public bind in production. Until then
  the node is safe to run on loopback / a trusted LAN, and the bind is opt-in.
- This is transport + discovery only; it does **not** replace the authenticated
  signed-advert path. A discovered peer must still pass that path before use.

## 4. How to use it

```go
import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/dht"

s, err := dht.NewServer(dht.Config{
    BindAddr:       "0.0.0.0:6881",            // deliberate public bind
    BootstrapNodes: []string{"router.bittorrent.com:6881"},
})
if err != nil { /* handle */ }
ctx, cancel := context.WithCancel(context.Background())
go s.Serve(ctx)                                 // read loop
defer func() { cancel(); s.Close() }()

if err := s.Bootstrap(ctx); err != nil { /* no bootstrap node reachable */ }

// Find the K nodes closest to a target id:
closest := s.FindNodeIterative(ctx, target)

// Find peers for an info-hash:
peers, nodes := s.GetPeersIterative(ctx, infoHash)
```

For a local or test node, bind loopback with an ephemeral port: `BindAddr:
"127.0.0.1:0"`, then read `s.LocalAddr()`.

## 5. Dependencies

None added. Go standard library only (`context`, `crypto/hmac`, `crypto/rand`,
`crypto/sha256`, `encoding/binary`, `net`, `sync`, `time`). CVE status: no new
third-party dependency to scan; the standard library is covered by the pinned Go
toolchain (go1.27.5) — run `govulncheck ./...` as part of CI to catch stdlib
advisories. Checked 2026-12-21: no known applicable stdlib advisory for the
packages used.

## 6. Limitations & known risks

- IPv4 only (BEP-5 compact `nodes`/`values`); `nodes6` is out of scope.
- No disk persistence of the routing table across restarts (bootstrap re-seeds).
- Public-bind amplification residual (see §3) — keep the bind opt-in and add
  per-IP rate limiting before a production public deployment.
- The node does not yet participate in the swarm's signed-advert exchange; it is
  a discovery transport whose output feeds that path.

## 7. Troubleshooting

- `Config.BindAddr is required` — set `BindAddr` explicitly (by design).
- `no bootstrap node reachable` — the configured hosts did not answer
  `find_node` within the timeout; check connectivity / the host:port list.
- Lookups return few/no contacts on loopback — a single isolated node has an
  empty table; seed it (bootstrap or `Table().Add`) first.

## 8. Test evidence

- Unit + end-to-end (loopback, `-race`): `P2P-AI-Gateways/Go/internal/dht`
  (`server_test.go`, `token_peerstore_test.go`) — 29 tests, ping round-trip,
  find_node, get_peers token + announce (valid and rejected), bootstrap,
  iterative convergence, closed-server and wrong-source handling.
- HistoryTest run: see the dated folder linked from `docs/CHANGELOG.md` for this
  change.
