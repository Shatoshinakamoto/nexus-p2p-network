# LAN discovery: find and join a gateway on the same network (ADR-026, option B)

Added 2026-12-07, EXPERIMENTAL. Design: [nat-traversal-design.md](nat-traversal-design.md) (path 1 "LAN" and phase 7
"LAN mDNS"). Related: [node-discovery.md](node-discovery.md), [native-reach.md](native-reach.md),
[volunteer-relay.md](volunteer-relay.md). Pheonix chose it on 2026-12-07 ("Support A, B, and C, default to A").

## 1. Overview

Before, a node found gateways only through public directories. Two common cases did not work well:

- **A volunteer's own computers at home** with a public gateway: the advert names the public address, and many home
  routers cannot reach their own public address from inside (no hairpin NAT), so the probe failed.
- **A LAN-only gateway** (a lab, an office, a house) that publishes nowhere: nodes had to be given its address by hand.

With LAN discovery, a gateway answers one multicast DNS question on its network, and Go nodes that opt in find it,
check it by its signed advert and certificate pin, and join it directly at its LAN address.

| Side | Setting | Effect |
|---|---|---|
| Go gateway or hub | `GATEWAY_DISCOVERY_LAN=on` (+ `GATEWAY_DISCOVERY_TLS_PIN=auto`) | answers `_p2p-ai._tcp.local.` on UDP 5353 and serves its signed advert on the node port, `GET /v1/discovery/advert` |
| Go node | node.json `"discovery_lan": true` (discovery `suggest` or `auto`) | asks the LAN once per discovery round and adds the gateways that check out; `discovery_directories` may be empty |

## 2. How it works

```mermaid
sequenceDiagram
  participant N as Go node (discovery_lan)
  participant L as LAN (224.0.0.251:5353)
  participant G as Go gateway (GATEWAY_DISCOVERY_LAN=on)
  N->>L: DNS query PTR _p2p-ai._tcp.local. (QU: answer by unicast)
  G-->>N: unicast answer: PTR -> <id12>._p2p-ai._tcp.local., SRV port <node port>, TXT id=<gateway id>
  Note over N: address = the answer packet's source (must be private, link-local or loopback)
  N->>G: TLS to that address:port, GET /v1/discovery/advert (leaf certificate recorded)
  Note over N: verifyAdvert (Ed25519, shape, expiry); same id as the answer; signed tls_pin_sha256 == recorded leaf
  N->>G: signed latency probes on the node port, trusting the pin only
  N->>G: (auto mode) join at https://address:port with pin_only, open enrollment, trust public
```

- **Shared code:** `P2P-AI-Nodes/Go/lanfind` (public package of the node module, used by the gateway too). It builds and
  parses DNS messages with `golang.org/x/net/dns/dnsmessage`. It is a deliberately small subset of mDNS / DNS-SD
  (RFC 6762 / 6763): one question, unicast answers only, no announcements or name conflict handling. The gateway's socket
  is opened with address sharing (Go sets `SO_REUSEADDR`), so other mDNS responders on the same host (avahi, Bonjour)
  usually keep working.
- **Gateway:** `internal/gateway/discovery_lan.go`. With advertising on, LAN discovery serves the same advert the
  directories get. **LAN-only** (advertising off): no directory is contacted, and `GATEWAY_DISCOVERY_PUBLIC_URL` and
  `_ATTACH_URL` may be LAN addresses (the node uses the answering address anyway). The advert is signed at most once a
  minute for the route.
- **Node:** `internal/node/discovery_lan.go`. A LAN entry replaces the directory entry of the same gateway, so the node
  joins it on the LAN. Relays are cleared for LAN entries (the path is direct). Refusals are listed under `lan:<id>`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A device on the LAN answers as a gateway (spoofing) | The answer is a hint only. The node keeps a gateway only when its advert verifies under the advert's own key, names the same id (a hash of that key), and carries a signed pin equal to the certificate served on that connection | CWE-290, CWE-345, CWE-295 |
| A device intercepts the HTTPS fetch | The fetch records the served leaf; after the signature check it must equal the signed pin (constant time). The probes and the join then trust that pin alone | CWE-295, NIST SC-8, SC-23 |
| An answer steers the node to another host | The address is the answer packet's source, never a record's content; the HTTP client dials exactly that address and port, follows no redirects | CWE-918, CWE-601 |
| The gateway used as a UDP reflector | Answers only to loopback, private and link-local senders, by unicast, at most 20 per second in all, each small | CWE-406, NIST SC-5 |
| Floods and large answers | 1500-byte packets, at most 16 answers per round, a 1.5 s window, 4 KiB adverts, 5 s / 10 s timeouts, one signature per minute for the route | CWE-400 |
| Accidental exposure | Off by default on both sides; the advert route is 404 while off; the answer holds only the public gateway id and a port | NIST CM-7, CWE-200 |
| Joining a gateway you did not mean to | Same as directory auto mode: only `enrollment: open` gateways are auto-joined, at trust `public`, and the denylist, regions, terms and sandbox filters apply | NIST AC-6 |
| Settings mistakes | Pin required; LAN-only refuses directories, hub URL, reach relays and operator sign-in; the interface name is allow-listed; discovery `off` with `discovery_lan` is refused | CWE-1188, CWE-20 |

## 4. How to use it

**Gateway** (native Go gateway; needs TLS and the node port):

```bash
GATEWAY_DISCOVERY_LAN=on GATEWAY_DISCOVERY_TLS_PIN=auto \
GATEWAY_DISCOVERY_KEY_FILE=/var/lib/p2p-gateway/discovery.key \
GATEWAY_DISCOVERY_PUBLIC_URL=https://192.168.1.10:8080 GATEWAY_DISCOVERY_ATTACH_URL=https://192.168.1.10:8090 \
GATEWAY_DISCOVERY_ENROLLMENT=open GATEWAY_NODE_OPEN_ENROLLMENT=true ./gateway
# discovery lan: answering on the LAN (gateway_id=..., node port 8090)
```

| Setting | Type | Default | Allowed | Description and security |
|---|---|---|---|---|
| `GATEWAY_DISCOVERY_LAN` | enum | `off` | `off`, `on` | Answer LAN discovery and serve the advert on the node port. Needs `GATEWAY_DISCOVERY_TLS_PIN=auto`, the node port and `GATEWAY_DISCOVERY_KEY_FILE` |
| `GATEWAY_DISCOVERY_LAN_IFACE` | string | empty (system default) | interface name, letters, digits, `.`, `_`, `-`, at most 15 | The interface to listen on, for a computer with several networks |

With `GATEWAY_DISCOVERY_ADVERTISE=on`, all the usual discovery rules apply and the advert is the published one.

**Node** (Go node):

```json
{ "discovery": "auto", "discovery_lan": true, "discovery_directories": [], "discovery_probes": 3, "node_name": "laptop" }
```

`p2pnode --config node.json --discover` lists LAN gateways beside directory ones (their `attach` is the LAN address).

## 5. Dependencies

`golang.org/x/net` v0.62.0 (`dns/dnsmessage`), already in both modules' `go.sum` through quic-go; now a direct
requirement of the node module. OSV.dev query on 2026-12-07: no advisory for v0.62.0. Everything else is the Go
standard library. `govulncheck` must run on the PC (the cloud session cannot load the Go 1.27.4 standard library).

## 6. Limitations and known risks

- **Docker:** the volunteer stack's containers sit on bridge networks, where multicast does not reach the LAN, so the
  Docker setup does not offer LAN discovery. It is for native installs (and the desktop app's Built-in engine once it
  gains a discovery mode; today the Built-in engine joins with a join file).
- IPv4 only for the question (224.0.0.251); IPv6 (ff02::fb) is a follow-up.
- Only the Go node and Go gateway. Other nodes are deprecated (ADR-034) and get no new features.
- Only gateways with open enrollment are auto-joined; others are listed by `--discover` for an operator to join by hand.
- A gateway that renews its certificate is re-found on the next discovery round (the advert carries the new pin).
- Firewalls must allow UDP 5353 inbound to the gateway and the node port inbound from the LAN.
- The reach mode switch (2026-12-12, [reach-mode.md](reach-mode.md)) turns LAN discovery off on both sides in mode
  `off`; `public` keeps it. A link to a LAN gateway shows as **LAN** on the desktop Connectivity page when it was made by
  the reach dialer (`net=lan`).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `GATEWAY_DISCOVERY_LAN=on needs GATEWAY_DISCOVERY_TLS_PIN=auto` | Set the pin; LAN nodes trust the gateway by it |
| `cannot listen for multicast DNS on UDP 5353` | Another responder holds the port without sharing it, or the interface has no multicast; set `GATEWAY_DISCOVERY_LAN_IFACE` |
| The node lists `lan:<id>: lan: certificate does not match the signed pin` | Something between them serves another certificate (a proxy or an attacker), or the gateway's certificate changed after the advert was cached (wait a minute) |
| Nothing found | Node and gateway are on different subnets or VLANs (mDNS does not cross routers), or a firewall drops UDP 5353 |
| `lan: advert has no certificate pin` | The gateway runs without `GATEWAY_DISCOVERY_TLS_PIN=auto` (an older gateway) |

## 8. Test evidence

- Go `lanfind` package (round trip, rate limit, hostile answers, address rules), node `discovery_lan_test.go`
  (finds and joins over loopback; refuses a wrong pin, a missing pin, an answer for another id and a tampered advert)
  and gateway `discovery_lan_test.go` (settings, the advert route, the answer): `HistoryTest/runs/2026-12-07_081855Z_lan-discovery_c1fa68c` (pass).
