# `p2preach`: the connectivity agent

Status: **0.3.0, phases 0, 1 and 2 of ADR-026** (2026-11-17). This version has the NAT check, the STUN responder,
the relay path (`relay`, `serve`, `dial`) and hole punching with QUIC through both NATs, with the relay as signaling
channel and fallback. Rendezvous on directories and hubs, and hubs behind NAT, come in phase 3. Design:
[features/nat-traversal-design.md](../features/nat-traversal-design.md). Code: `P2P-AI-Nodes/Go/cmd/p2preach/`
and `P2P-AI-Nodes/Go/internal/reach/`.

## Synopsis

```
p2preach natcheck [--stun host:port,...] [--use-public-stun] [--ip both|4|6] [--port N] [--bind ADDR]
                  [--timeout 5s] [--allow-private-stun] [--json]
p2preach stun-serve [--listen :3478] [--per-source 10] [--global 2000]
p2preach relay --name HOST --cert FILE --key FILE [--listen :8443] [--allow-ids FILE] [--max-gateways 256]
               [--dials-per-min 120] [--stun=true|false]
               [--dial-allow-list off|on] [--max-per-source 16] [--route-bytes-per-sec 8388608]
p2preach serve [--relay URL] [--rendezvous URL[,...]] [--stun HOST:PORT[,...]] [--portmap off|auto|ROUTER] [--punch-tcp] --key-file FILE
               --forward PORT=HOST:PORT[,...] [--ca FILE] [--max-conns 64] [--allow-private-relay]
               [--connect HOST:PORT] [--punch=true|false] [--punch-bind :0] [--require-post-quantum on|off]
               [--dial-allow FILE | --dial-allow-fleet LOG --dial-allow-fleet-id ID]
               [--turn URL[,...] --turn-secret-file FILE [--turn-ttl 10m] [--turn-ca FILE] [--turn-lend]
                [--turn-lend-allow CIDR[,...]]] [--turn-peers] [--turn-peer-allow CIDR[,...]]
p2preach dial [--relay URL[,...]] [--rendezvous URL[,...]] [--stun HOST:PORT[,...]]
              --to ID.reach.p2p-ai.invalid:PORT [--listen 127.0.0.1:18090] [--ca FILE]
              [--allow-private-relay] [--punch=true|false] [--require-post-quantum on|off]
              [--turn URL[,...] --turn-secret-file FILE [--turn-ttl 10m]] [--turn-ca FILE] [--turn-borrow]
p2preach rendezvous --cert FILE --key FILE [--listen :8444] [--host NAME[:PORT]] [--max-gateways 1024]
                    [--connects-per-min 30]
p2preach stuns [--listen :3478] [--public-host NAME] [--public-port 3478] [--key-file FILE] [--create-key]
               [--registry URL] [--interval 300] [--ca FILE] [--allow-http] [--per-source 10] [--global 2000]
p2preach stuns-register --public-host NAME [--public-port 3478] --key-file FILE --registry URL [--ca FILE]
               [--create-key] [--allow-http]
p2preach keygen --out FILE
p2preach serve --relays-file FILE --relays-key KEY [--relays-seen FILE] --key-file FILE --forward PORT=HOST:PORT[,...]
               [--dial-allow FILE | --dial-allow-fleet LOG --dial-allow-fleet-id ID] [--max-conns 64] [--allow-private-relay]
p2preach dial --relays-file FILE --relays-key KEY [--relays-seen FILE] [--to-relays NAME[,...]]
              --to ID.reach.p2p-ai.invalid:PORT [--dialer-key-file FILE --to-key KEY] [--listen 127.0.0.1:18090]
              [--allow-private-relay]
p2preach serve ... --port-forward-ports PORT[,...] [--port-forward-keys FILE] [--port-forward-service 4700]
               [--port-forward-max 8] [--port-forward-max-per-device 0] [--port-forward-max-conns 16] [--port-forward-idle 10m] [--port-forward-admin SOCKET]
p2preach forward --to ID.reach.p2p-ai.invalid:4700 --remote-port PORT --device-key-file FILE --server-key KEY
                 [--listen 127.0.0.1:PORT] [--idle 10m] plus the relay flags of dial (and --require-post-quantum on|off)
p2preach forwards list --admin SOCKET [--json]
p2preach forwards close --admin SOCKET FORWARD_ID
p2preach relays keygen --out FILE
p2preach relays pin --cert FILE
p2preach relays sign --key-file FILE --in DRAFT --out FILE [--version N] [--valid 720h] [--allow-private-relay]
p2preach relays show --file FILE --publisher KEY [--seen FILE] [--allow-private-relay]
p2preach version
```

**Privileges:** an ordinary user. The agent refuses to run as root (exit 2) because it needs no privilege: it uses
ports above 1024 and ordinary UDP sockets, never raw sockets (CWE-250, NIST AC-6).

## `natcheck`: can others reach me?

The command sends STUN Binding requests (RFC 8489) from one UDP socket per IP family to every server. It then compares
the public address and port that each server saw.

| Result | Meaning | What the agent will do (phases 1 and 2) |
|---|---|---|
| `open` | The mapped address is one of this host's own addresses, so there is no address translation (typical for IPv6). A firewall may still drop unsolicited packets | Hole punching, which also opens stateful firewalls |
| `cone` | Every server saw the same address and port (endpoint-independent NAT) | Hole punching should work |
| `symmetric` | Servers saw different ports or addresses | Use the relay |
| `unknown` | Only one server answered | Add a second server to tell cone from symmetric |
| `no_udp` | No server answered: UDP is blocked or the servers are down | Use the relay (TCP) |

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--stun` | list | `$P2P_REACH_STUN_SERVERS` | 1 to 8 `host:port` entries (IPv6 in brackets), separated by commas or spaces | The servers to ask. Normally your hub's or rendezvous's own responder (`stun-serve`). A host name must resolve to a public address unless `--allow-private-stun` is given (CWE-918) |
| `--use-public-stun` | bool | off | | Also asks `stun.l.google.com:19302`, `stun1.l.google.com:19302` and `stun.cloudflare.com:3478`. **Those operators see this host's public address** (decision Q2: off by default) |
| `--ip` | string | `both` | `both`, `4`, `6` | Which IP families to check. With `both` the two checks run at the same time. A family the host lacks reports `no_udp` |
| `--port` | int | `0` (any) | 0 to 65535 | The local UDP port. Set it to the port that peers would punch towards |
| `--bind` | IP | all addresses | an IP literal | The local address (tests use `127.0.0.1`) |
| `--timeout` | duration | `5s` | `1s` to `30s` | Overall time limit. Each server gets 3 tries, 0.5 s, 1 s and 2 s apart |
| `--allow-private-stun` | bool | off | | Allows STUN servers on private and loopback addresses (a LAN responder, tests). Link-local, multicast and unspecified addresses stay refused |
| `--json` | bool | off | | Prints `{"ipv4": Report, "ipv6": Report}`, which the desktop app reads |

The report gives the NAT type, the local socket, the mapped (public) address, and each server's answer with its round
trip, or the reason it gave no answer (`no answer`, `address not allowed`, `name lookup failed`, `no IPv6 address`).

**Privacy:** the public address is personal data. It is printed only to the operator's own terminal and never logged.
Redact it before sharing output (CWE-359, CWE-532).

## `stun-serve`: a STUN responder

This is the responder that hubs and rendezvous services run, so agents can check their NAT without a third party
(decision Q2).

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--listen` | UDP address | `:3478` | `host:port` | Where to answer. 3478 is the standard STUN port and needs no privilege |
| `--per-source` | int | `10` | 1 to 1000 | Answers per second for each source /24 (IPv4) or /56 (IPv6), so changing ports or the last address bits does not escape the limit (CWE-770) |
| `--global` | int | `2000` | 1 to 100000 | Total answers per second (NIST SC-5) |

The responder answers only an exact 20-byte Binding request with no attributes. Each answer is 32 bytes (IPv4) or 44
bytes (IPv6), so a spoofed request gains at most 2.2 times its size, within the rate limits (CWE-406). Everything
else is dropped without a reply. It logs counts when it stops (answered, dropped, rate-limited), never addresses.

## The relay path: a gateway behind NAT with no port forwarding (phase 1)

```mermaid
sequenceDiagram
  participant N as node (via p2pegress or p2preach dial)
  participant R as relay (p2preach relay, public)
  participant A as gateway agent (p2preach serve, behind NAT)
  participant G as gateway node port
  A->>R: TLS, "TUNNEL", signed registration (gateway key, relay nonce and name)
  N->>R: TLS, "DIAL <gateway id> <port>"
  R->>A: control message connect {id, port}
  A->>G: TCP to the forwarded port (only ports in --forward)
  A->>R: TLS, "DATA <id>"
  R-->>N: "OK", then raw bytes both ways
  N->>G: the node's own TLS, CA, host name and pin checks, end to end
```

Every connection to the relay is TLS with the relay's certificate, verified by both agents. The relay sees the
gateway id, timing and byte counts only, never the node's traffic (design R2). Nodes reach the gateway at
`https://<gateway id>.reach.p2p-ai.invalid:<port>`; the gateway advertises that name with
`GATEWAY_DISCOVERY_REACH_RELAYS` ([features/discovery-advertise.md](../features/discovery-advertise.md)). A gateway
certificate checked by name must list that name, or the node uses a pin (`P2P_NODE_TLS_PIN_SHA256`).

### `relay`: forward dialers to registered gateways

An opt-in role of a public gateway or hub (decision Q5).

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--name` | host name | none, **required** | lower-case DNS name, not a relay name | The relay's public name. It must match the certificate, and it is part of every signed registration, so a registration cannot be replayed at another relay (CWE-294) |
| `--cert`, `--key` | PEM files | none, **required** unless `--self-signed` | a certificate chain and its key | The relay's TLS identity (TLS 1.2 minimum, NIST SC-8). Keep the key owner-only |
| `--self-signed` | folder | empty (off) | an owner-only folder (not group- or world-writable) | (2026-12-07, volunteer relays) Instead of `--cert`/`--key`: makes a P-256 self-signed certificate for `--name` once (`relay-key.pem`, `relay-cert.pem`, 0600, created with `O_EXCL`), reuses it on every start, refuses a stored certificate for another name, and logs `p2preach relay url=https://<name>[:port]/pin/<sha256 of the certificate>`. Gateways and dialers given that URL accept exactly that certificate (constant-time pin check, CWE-295). `--name` may then be an IP address. Never give both `--self-signed` and `--cert`/`--key` |
| `--public-port` | int | the `--listen` port | 1 to 65535 | (2026-12-07) The port gateways reach this relay on (a published or forwarded port), used only in the printed pinned URL |
| `--listen` | TCP address | `:8443` | `host:port` | Where gateways and dialers connect. No privilege needed |
| `--allow-ids` | file | empty (any gateway may register) | one 40-hex gateway id per line, `#` comments | An operator allow-list. Any other line stops the start (fail closed) |
| `--max-gateways` | int | `256` | 1 to 10000 | Registered gateways at once (CWE-770) |
| `--dials-per-min` | int | `120` | 1 to 6000 | Dials per minute from each source /24 (IPv4) or /56 (IPv6) (NIST SC-5). Punch requests count against the same budget |
| `--dial-allow-list` | text | `$P2P_REACH_RELAY_DIAL_ALLOWLIST`, else `off` | `off`, `on` | (SHP-N2, 2026-12-22) Dial allow-list mode ([features/relay-dial-allow-list.md](../features/relay-dial-allow-list.md)): a registered node is reachable only by the device keys it lists (`DIALK` with a signed proof); any other dialer, and any dial to an absent node, hears `ERR offline`; anonymous `DIAL` and `PUNCH` answer as for an absent gateway. Lists are in memory only. Any other value stops the start (fail closed, NIST CM-6). **Turning it on cuts off agents and nodes that use the anonymous `DIAL`** (p2pegress, the Python node) |
| `--max-per-source` | int | `16` | 1 to 1000 | (SHP-N2) Live allow-listed sessions per source /24 or /56 (CWE-770). Allow-list mode only |
| `--route-bytes-per-sec` | int | `8388608` (8 MiB/s) | 65536 to 1073741824 | (SHP-N2) Bytes per second of all streams of one node, both directions, as one token bucket (CWE-770, NIST SC-5). Allow-list mode only |
| `--stun` | bool | `true` | `--stun=false` to turn off | (0.3.0) Also answers STUN Binding requests over UDP on the `--listen` port, so agents learn their public address for hole punching. Only well-formed 20-byte requests, at most 2.2x their size, within per-source (10 per second per /24 or /56) and global (2000 per second) budgets (CWE-406, CWE-400). Open UDP on that port in the firewall |

**Relay URLs** (`--relay` of `serve` and `dial`, `reach.relays` in node.json, `GATEWAY_REACH_SERVE_RELAY`,
`setup.sh --relay`/`--gateway-relays`, adverts' `reach.relays`) are `https://host[:port]` (certificate checked with
the system roots or `--ca`) or, from 2026-12-07, a volunteer relay's pinned URL `https://host[:port]/pin/<64
lowercase hex>` (certificate checked by that pin only). Any other path, a query or a fragment is refused (CWE-20).
See [features/volunteer-relay.md](../features/volunteer-relay.md).

Fixed limits: 32 streams per gateway, 2048 connections in all, 10 s for the handshake and first line, 10 s for the
gateway to answer a dial, 5 min idle per stream, 60 s of control-channel silence. Logs carry gateway ids, outcomes
and byte counts, never addresses (CWE-532).

### `serve`: the gateway side

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--relay` | URL | none, **required** | `https://host[:port]/`, no user info, path or query | The relay to hold a tunnel to. A private IP needs `--allow-private-relay` (CWE-918) |
| `--key-file` | file | none, **required** | 64 hex characters (32-byte seed), mode 0600 | The gateway's discovery key (`GATEWAY_DISCOVERY_KEY_FILE`), so the relay name equals the advert's id. Read only, never created; a group- or world-readable file is refused (CWE-732) |
| `--forward` | list | none, **required** unless `--port-forward-ports` is given | 1 to 8 `PORT=HOST:PORT` entries | The only ports dialers may ask for, and where each goes (normally the gateway's node port). Any other port is ignored (CWE-441) |
| `--ca` | PEM file | system roots | at least one certificate | CAs for the relay. Verification is always on (CWE-295) |
| `--max-conns` | int | `64` | 1 to 1024 | Forwarded streams at once (CWE-770) |
| `--allow-private-relay` | bool | off | | Allows a relay on a private or loopback address (LAN, tests) |
| `--connect` | `HOST:PORT` | the URL's own | a host and port, same private-address rule as `--relay` | (0.2.2) Where to connect, when the relay's name does not resolve here (split DNS, tests). Only the address changes: the certificate is still checked for the URL's name and the signed registration still names it, so a wrong address fails closed (CWE-295, CWE-918) |
| `--punch` | bool | `true` | `--punch=false` to turn off | (0.3.0) Answers punch requests and accepts direct QUIC connections (phase 2, below). Off: dialers keep the relay path |
| `--punch-bind` | UDP address | `:0` | `host:port` | The one UDP socket for STUN, probes and QUIC. A fixed port helps only if you also forward it; it is not needed. With `--punch-tcp` the TCP listener uses the same host and port number |
| `--punch-tcp` | bool | off | `--punch-tcp` to turn on | (phase 4b, 2026-11-23) Also offers the direct path as TLS 1.3 over TCP on the punch socket's port number, for dialers whose network blocks UDP; with `--portmap` that TCP port is mapped on the router too. Needs `--punch`. See [features/reach-portmap.md](../features/reach-portmap.md#21-the-tcp-direct-path-phase-4b---punch-tcp) | Opt-in: one more listener (NIST CM-7). The same pinned certificate and `--forward` map as QUIC, a distinct ALPN `p2preach-tcp/1`, a 5 s handshake deadline and at most 64 TCP connections at once (CWE-295, CWE-400, CWE-770) |
| `--dial-allow` | file | empty (off) | one canonical base64 Ed25519 public key per line, `#` comments, at most 64 keys | (SHP-N2, 2026-12-22) The devices allowed to dial this agent through an allow-list relay. The agent registers only at relays that announce the mode (else `dial_allow_unsupported`, fail closed), turns `--punch` off, and refuses `--rendezvous`, `--turn`, `--turn-peers`, `--portmap` and `--punch-tcp` (paths that would bypass the list). `kill -HUP` re-reads the file; removed devices' sessions end at once; a file that does not parse leaves the list unchanged. Public keys only, so the file need not be secret |
| `--dial-allow-fleet` | file | empty (off) | a fleet log from `p2pnode --fleet-op sync` ([p2pnode-fleet.md](p2pnode-fleet.md)) | (SHP-N1, 2026-12-22) Instead of `--dial-allow`: the live members of this signed log may dial (at most 64). Every op is verified (CWE-347). `kill -HUP` re-reads it; removed devices' sessions end; an older, foreign or broken file never brings a device back or widens the list. The same paths are refused as with `--dial-allow` |
| `--dial-allow-fleet-id` | text | none, **required** with `--dial-allow-fleet` | 64 lowercase hex | The fleet the log must be, so nobody can swap in a valid log of their own (CWE-345) |
| `--require-post-quantum` | word | `off` | `on`, `off` | (SHP-N3, 2026-12-22, [features/reach-post-quantum.md](../features/reach-post-quantum.md)) `on` refuses every session with a dialing machine that has no post-quantum key exchange (X25519 with ML-KEM-768, FIPS 203): relayed, direct and port forwards. On a relayed path no byte passes before the check, so a program without TLS is refused as well. Both ends are told (CWE-757, NIST SC-8). `off`: such sessions work and the log names them (`key_exchange=`). Any other value stops the start |

It pings every 20 s, redials with backoff from 1 s up to 60 s with jitter, and waits 60 s after an allow-list refusal
(or a `dial_allow_unsupported` refusal).

### `dial`: the node side, as a local forwarder

Nodes in the volunteer stack do not need it: p2pegress in mode gateway carries relay names itself
(`P2P_EGRESS_REACH_RELAYS`, [commands/p2pegress.md](p2pegress.md)). `dial` is for a node or tool outside that stack.

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--relay` | URL list | none, **required** | 1 to 4 https URLs | The gateway's relays (from its signed advert), tried in order |
| `--to` | address | none, **required** | `<40 hex>.reach.p2p-ai.invalid:<port>` | The gateway and port |
| `--listen` | address | `127.0.0.1:18090` | a loopback address and port | Local connections are carried to the gateway. Loopback only, so it is not a relay for the LAN (CWE-441) |
| `--ca` | | | | As for `serve` |
| `--allow-private-relay` | bool | off | | Allows relays, rendezvous services and STUN servers on private or loopback addresses (LAN, tests). Without it the address that each name resolves to must be public, judged on every connection (since 2026-12-22; before, only an address written into the URL was checked). Cloud metadata and link-local addresses are refused with it too (CWE-918, CWE-367) |
| `--punch` | bool | `true` | `--punch=false` to turn off | (0.3.0) After the first relayed connection, tries a direct QUIC path in the background; new connections use it once it is up. Since phase 4b it tries TLS over TCP to the same signed candidates at the same time, so a gateway agent with `--punch-tcp` is reached directly even when UDP is blocked here. Each connection's log line says `path=relay`, `path=quic` or `path=tcp` |
| `--dialer-key-file` | file | empty (off) | 64 hex seed, mode 0600 (as `keygen` writes it) | (SHP-N2) This device's key, proved to an allow-list relay for each dial (`DIALK`). Needs `--to-key`; turns `--punch` off; refuses `--rendezvous`, `--turn` and `--turn-borrow`. A refused or absent node ends the local connection with `err="reach: target offline"` |
| `--to-key` | base64 | empty | a canonical base64 Ed25519 public key whose gateway id equals the id in `--to` | (SHP-N2) The node's public key; the relay route is its SHA-256. A key that does not match `--to` stops the start (CWE-345) |
| `--require-post-quantum` | word | `off` | `on`, `off` | (SHP-N3, 2026-12-22) As for `serve`: refuse a session with the gateway that has no post-quantum key exchange. The program behind the local port gets the TLS alert "insufficient security level" |

The client must still run TLS to the gateway with the relay name as the server name (or a pin).

Each local connection ends with one log line (phase 5b, 2026-11-23; read by the desktop Connectivity page's per-link
table):

```
p2preach dial outcome=ok path=quic|tcp|turn|relay rtt_ms=<n> bytes_up=<n> bytes_down=<n> ms=<n> gateway=<40 hex> net=lan|wan key_exchange="<words>"
p2preach dial outcome=failed err="<reason>" gateway=<40 hex>
```

`key_exchange=` (2026-12-22, SHP-N3, [features/reach-post-quantum.md](../features/reach-post-quantum.md)) is
`"post-quantum hybrid"`, `"classical"` or `"unknown"`. On a relayed path it is about the TLS session of the program that
uses the local port; `"unknown"` there means that no TLS was seen, so **the relay can read that connection**.

`rtt_ms` is the direct path's round trip when the connection ends: QUIC's smoothed RTT, or for `path=tcp` the TCP
connect time (about one round trip); `-1` for a relayed connection. `gateway=` is the id from `--to` (a hash of the
gateway's public key, never an address, CWE-532). The new fields come after `path=`, so readers of the older line
still match. The Python node's in-process dialer logs the same line without `rtt_ms`.

`net=` (2026-12-12, PRC-B-38, [reach-mode.md](../features/reach-mode.md)) is `lan` when the direct path goes to a
private, link-local or loopback address and `wan` otherwise (always `wan` for `relay` and `turn`). A fixed word, never
the address. The punch line `reach dial kind=punch ... outcome=ok path=<p> ms=<n>` gains the same `net=` field at its end.

## Hole punching: a direct path through both NATs (phase 2, 0.3.0)

```mermaid
sequenceDiagram
  participant N as node agent (dial or p2pegress)
  participant R as relay (also answers STUN over UDP)
  participant A as gateway agent (serve, behind NAT)
  N->>R: STUN over UDP: my public address
  N->>R: TLS, "PUNCH <gateway id>", offer {nonce, my candidates}
  R->>A: control message punch {id, nonce, the candidates from the dialer's own address}
  A->>R: STUN over UDP: my public address
  A->>R: punch_answer {its candidates, the QUIC certificate, signed with the gateway key}
  R-->>N: answer (the dialer checks key = gateway id, signature, certificate key)
  A-->>N: 1-byte probes (open NAT A towards N)
  N-->>A: probes and QUIC Initial (open NAT B towards A)
  N->>A: QUIC, TLS 1.3, ALPN p2preach/1, the pinned certificate as the only root
  N->>A: one stream per TCP connection: 2-byte port, then the node's own TLS end to end
```

* **Relay first, then upgrade.** The first connection to a gateway always goes through the relay, so nothing waits
  for the punch. The punch runs in the background (8 s at most); when it succeeds, new connections use QUIC; when
  it fails, the dialer tries again after 2 minutes. A QUIC path silent for 60 s is dropped (keepalive every 15 s).
* **One UDP socket per agent** carries STUN, probes and QUIC, so the address STUN reports is the one the peer punches
  through. The relay host is the STUN server (decision Q2: our own servers, no public STUN by default).
* **Signaling is the relay connection** (phase 2; since phase 3b an HTTPS rendezvous is a second path, see
  "Rendezvous" below). The relay is not trusted with it: the answer is signed by the gateway key over the dialer's nonce, the
  gateway id, both candidate lists and the hash of the QUIC certificate, and the QUIC handshake proves the same key
  again.
* **Candidates** (at most 8): the router-mapped and STUN-mapped addresses, up to 2 of the host's global IPv6 addresses
  (since 2026-11-23, when the UDP socket is dual-stack, as with the default `--punch-bind :0`), and up to 3 private
  IPv4 interface addresses. Never unspecified, multicast, link-local (cloud metadata), unique-local or loopback.
  Private (LAN) candidates are used only when both sides have the same public IPv4 address (the same NAT); IPv6 has
  no NAT, so its addresses are public candidates.
* **Against reflection** (design R4, CWE-406): the relay passes on only the dialer's public candidates whose address is
  the one its TLS connection came from; the gateway answers at most 30 punch requests a minute and only requests with
  at most one public address per family (IPv4, IPv6); probes are 1 byte, at most 12 per candidate over 3 s; QUIC's anti-amplification limit applies.
* **Limits**: 64 QUIC connections at once per gateway agent, 64 streams per connection, the shared `--max-conns`
  stream cap, a 10 s deadline for a stream's 2-byte port, the `--forward` map for every stream (CWE-441, CWE-770).

What works: two NATs that keep one public port per socket (most home routers, "cone" NATs) with the usual firewall
that drops unsolicited packets. What falls back to the relay: a symmetric NAT on either side (a new port per
destination; many mobile and carrier-grade NATs), UDP blocked, or a NAT that accepts unsolicited packets to itself
(it then remaps the punch; TTL-limited first probes would cover it and are a follow-up). Proof: the two-NAT container
test, [commands/punch-nat-e2e.md](punch-nat-e2e.md).

Log lines (never addresses): relay `reach relay kind=punch gateway=<id> outcome=ok|refused:<why>|failed:timeout`;
gateway agent `reach punch kind=answer outcome=ok cands=<n> targets=<n>`, `reach quic kind=conn via=quic|turn outcome=ok`,
`reach quic kind=stream port=<p> outcome=ok bytes_in=<n> bytes_out=<n> ms=<n>` or `outcome=refused:port|busy`;
dialer `reach dial kind=punch gateway=<id> outcome=ok ms=<n>` or `outcome=failed err=...`,
`reach dial kind=path gateway=<id> path=relay reason=quic_closed`. Since 2026-12-22 the lines about a session (`reach tunnel
kind=connect`, `reach quic|tcp kind=conn|stream`, `reach dial kind=punch ... outcome=ok`) end with `key_exchange="<words>"`,
and a session refused by `--require-post-quantum on` has `outcome=refused:post_quantum_required`, with ` by=dialer` when
the other side refused it.

## Operator-run TURN: `--turn*` (phase 7, 2026-12-07)

For networks that block UDP. Off by default; design, coturn example and every security control in
[features/turn-relay.md](../features/turn-relay.md). All need `--punch` (exit 2 otherwise).

| Command | Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|---|
| `serve`, `dial` | `--turn` | URL list | none (off) | 0-4 `turn:HOST[:PORT][?transport=udp\|tcp]` or `turns:HOST[:PORT]` | TURN servers this operator runs. `serve` keeps an allocation on each and offers it as a signed candidate; `dial` offers its own relayed address. Hosts must resolve to public IPv4 (CWE-918) |
| `serve`, `dial` | `--turn-secret-file` | path | none | file of 16-512 bytes, not writable by group/others | The TURN servers' shared secret (coturn `static-auth-secret`). Required with `--turn`. Only short-lived credentials made from it leave the host (CWE-798, CWE-732) |
| `serve`, `dial` | `--turn-ttl` | duration | `10m` | `2m`-`1h` | Credential lifetime; allocations are renewed at 80 % of it |
| `serve`, `dial` | `--turn-ca` | path | system roots | PEM bundle | CA for `turns:` servers (for `dial` also borrowed ones). Never disables verification (CWE-295) |
| `serve` | `--turn-lend` | bool | off | | Lend short-lived credentials to dialers that ask (rate-limited, 10/min). Also restrict peers on the TURN server |
| `serve` | `--turn-lend-allow` | CIDR list | any | 0-32 canonical prefixes, none broader than /8 or /16 | Lend only to dialers whose public address is inside |
| `serve` | `--turn-peers` | bool | off (on with `--turn`) | | Accept dialers' own TURN candidates without running TURN here |
| `serve` | `--turn-peer-allow` | CIDR list | any public | as above | Accept dialers' TURN candidates only inside these prefixes |
| `dial` | `--turn-borrow` | bool | off | | Ask the gateway for lent TURN access with every punch; the connection log then may say `path=turn` |

Log lines (never addresses or credentials): `reach turn kind=allocate transport=udp|tcp|tls outcome=ok|failed`,
`reach turn kind=lend outcome=ok|refused:allow_list|refused:rate`, `reach turn kind=borrow ...`,
`reach quic kind=conn via=quic|turn outcome=ok`, and the answer line gains `turn= turn_peer= lend=`.

## Rendezvous: punch signaling over HTTPS (phase 3b)

The relay carries the punch signaling, as above. A rendezvous is a second, independent path for the same signed swap
over plain HTTPS, for when the relay is down, refuses, or the gateway holds no relay tunnel at all (Pheonix,
2026-11-17: "Both so there is fallbacks here"). The specification, threat model and examples are on
[features/reach-rendezvous.md](../features/reach-rendezvous.md).

### `serve` and `dial`: `--rendezvous` and `--stun`

| Flag | Type | Default | Allowed values | What it does | Security |
|---|---|---|---|---|---|
| `--rendezvous` | URL list | empty | 0-4 `https://host[:port]/` URLs, comma or space separated; no user info, path, query or fragment; not a relay name | `serve` registers at each and long-polls for offers (outbound only). `dial` asks each in turn after the relays. With no `--relay`, the rendezvous is the only signaling. | TLS always verified (`--ca` or system roots), no redirects, no proxy, answers of at most 8 KiB (CWE-295, CWE-918). A private or loopback address needs `--allow-private-relay`; `dial` also judges the address a name resolves to. The answer is signed by the gateway key and checked as on the relay (CWE-345). |
| `--stun` | HOST:PORT list | empty | 0-4 servers, port 1-65535 | Extra STUN servers for the agent's public address. The relays answer STUN too, so this is needed only without `--relay`. | A STUN answer only ever becomes the agent's own candidate (CWE-20). |
| `--relay` | URL (serve) or list (dial) | empty | as before | Now optional when `--rendezvous` is given. | Without a relay there is no fallback path: `serve` logs a `SECURITY-WARNING`, and a symmetric NAT on either side means no connection. |

Rules (exit 2 otherwise): `--rendezvous` needs `--punch=true`; without `--relay`, at least one `--stun` server is
needed; `--connect` needs `--relay`. With rendezvous only, `dial` punches on the first connection and uses the QUIC
path for everything.

Log lines: gateway agent `reach rendezvous kind=register n=<i> outcome=ok gateway=<id>` or
`outcome=failed retry_s=<s>` (the rendezvous is numbered, never named, so no host appears in the log).

## `serve`: router port mapping, `--portmap` (phase 4)

| Flag | Type | Default | Allowed values | What it does | Security |
|---|---|---|---|---|---|
| `--portmap` | text | `off` | `off`, `auto`, or the router's private IPv4 address (canonical text, RFC 1918 or 100.64.0.0/10) | Maps the punch socket's UDP port on the home router with PCP (RFC 6887), falling back to NAT-PMP (RFC 6886), and offers the mapped address as the first punch candidate. `auto` reads the IPv4 default route from `/proc/net/route` (Linux). Lease 600 s, renewed at half-life, deleted on stop. | Opt-in (decision Q4a). Only the punch socket's own UDP port is ever mapped; never a public router; replies checked (nonce, sizes, port) on a connected socket (CWE-918, CWE-345). Needs the host's own network: inside a Docker bridge the mapping would point at the Docker host. |

Rules (exit 2 otherwise): `--portmap` other than `off` needs `--punch=true`; `--punch-tcp` needs `--punch=true`; a
public, loopback, IPv6 or non-canonical address is refused. With `--punch-tcp` the TCP listener's own port is mapped
as a second lease (PCP protocol 6 or NAT-PMP opcode 2). Log lines: `reach portmap kind=map transport=udp|tcp
outcome=ok proto=pcp|natpmp lifetime=<s>s`, `kind=map transport=... outcome=failed had_lease=<bool> err=...`,
`kind=delete transport=... outcome=ok|failed`, `reach tcp kind=listen outcome=ok|failed port=<n> mapped=<bool>`,
`reach tcp kind=stream port=<n> outcome=...` (never an address). Details and
threat model: [features/reach-portmap.md](../features/reach-portmap.md).

```bash
p2preach serve --relay https://relay.example.org/ --key-file /data/discovery-key --forward 8090=127.0.0.1:8090 --portmap auto
# Phase 4b: also a direct TCP path (mapped on the router) for dialers whose network blocks UDP.
p2preach serve --relay https://relay.example.org/ --key-file /data/discovery-key --forward 8090=127.0.0.1:8090 \
  --portmap auto --punch-tcp
```

### `rendezvous`: a standalone rendezvous service

Runs the `/v1/reach/*` protocol on HTTPS, the same as `GATEWAY_REACH_RENDEZVOUS=on` on a Go gateway or hub and
`DIRECTORY_REACH_RENDEZVOUS=on` on the discovery directory.

| Flag | Type | Default | Allowed values | What it does | Security |
|---|---|---|---|---|---|
| `--cert` | path | required | PEM chain | Certificate for this host. | TLS 1.2 or later only (NIST SC-8). |
| `--key` | path | required | PEM key | Its key. | Read once at start; never logged. |
| `--listen` | address | `:8444` | `host:port` | TCP address for HTTPS. | Header timeout 10 s, read 20 s, write 40 s (above the 25 s long poll), idle 90 s, 8 KiB headers (CWE-400). |
| `--host` | string | empty | lower-case host name, optional `:port`, not a relay name | The host registrations must sign. Empty: the request's `Host` header. | Binds a registration to this rendezvous (CWE-290). Set it when a proxy rewrites `Host`. |
| `--max-gateways` | integer | `1024` | 1-100000 | Registrations at once. | Bounded state (CWE-770). |
| `--connects-per-min` | integer | `30` | 1-600 | Connect requests per minute per source address. | Flood limit (CWE-400, NIST SC-5). |

Log lines (never addresses or tokens; TLS handshake errors are discarded because they carry client addresses):
`reach rendezvous kind=register gateway=<id> outcome=ok|refused:signature|refused:full`,
`reach rendezvous kind=inbox gateway=<id> offers=<n>`,
`reach rendezvous kind=connect gateway=<id> outcome=ok|refused:candidates|refused:no_gateway_or_busy|failed:timeout`.

## `stuns` and `stuns-register`: P2P-AI-Stuns (0.4.0)

`stuns` is the P2P-AI-Stuns server of ADR-032 phase 4 ([features/p2p-ai-stuns.md](../features/p2p-ai-stuns.md)). It
runs the `stun-serve` responder and, every `--interval` seconds, signs this server's registration and posts it to
the master registry's `/v1/stuns/register`. `stuns-register` posts one registration, prints `status <code> <error>`
and exits 0 only when the registry listed the server (HTTP 200). Each flag falls back to the environment variable
named in the table; the container image is set up through those variables.

| Flag | Variable | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--listen` (`stuns`) | `STUNS_LISTEN` | `:3478` | UDP `host:port` | Where to answer STUN |
| `--public-host` | `STUNS_PUBLIC_HOST` | empty | lower-case host name or IPv4 | The name that is registered and probed. It must be a DNS-only record. IPv6 literals are refused, as the registry refuses them |
| `--public-port` | `STUNS_PUBLIC_PORT` | `3478` | 1-65535 | The public UDP port |
| `--key-file` | `STUNS_KEY_FILE` | empty | a 64-hex seed file, mode 0600 | The server's Ed25519 key. It is never printed; only its public key is logged. Group or world-readable files are refused (CWE-732) |
| `--create-key` | `STUNS_CREATE_KEY=1` | off | | Creates the key file (0600, CSPRNG) when it does not exist |
| `--registry` | `STUNS_REGISTRY_URL` | empty until a release ships the master address | `https://` URL without credentials, query or fragment | Empty: `stuns` answers STUN only and logs that it is dormant; `stuns-register` needs it. Redirects are never followed (CWE-601) |
| `--ca` | `STUNS_CA_FILE` | system roots | PEM file | Trusts only these CAs for the registry (a private or test CA). TLS 1.2+ and verification always stay on |
| `--allow-http` | `STUNS_ALLOW_HTTP=1` | off | | **INSECURE, DEV ONLY**: allows a plain-http registry, for one on the same private Compose network. Logged when used (CWE-319) |
| `--interval` (`stuns`) | `STUNS_INTERVAL_S` | `300` | 60-600 | Seconds between sign-ups (each is valid 900 s). After a refusal the loop retries after 5, 10, 20 and 40 s |
| `--per-source`, `--global` (`stuns`) | | `10`, `2000` | as `stun-serve` | Responder rate limits |

Output: one line per sign-up on stderr (`listed`, `refused, status 422 probe_failed`, `registry not reachable`). Only
the status and an `[a-z_]` code from the registry's answer are printed (CWE-117). Exit codes are as for the other
commands: 2 for a bad setting, 1 when `stuns-register` was refused or the responder failed.

### `keygen`: the agent's own key (0.2.1)

`p2preach keygen --out FILE` creates a new key (32-byte seed as 64 hex, `O_EXCL`, mode 0600) when FILE does not
exist, or reads it when it does, and prints two lines: the gateway id and its relay name. With `--public-key`
(SHP-N2, 2026-12-22) it prints a third line, the base64 public key, which a node lists in its `--dial-allow` file. It never overwrites a key
(CWE-59) and prints only public values. `deploy/volunteer/setup.sh --relay` runs it in the reach image, whose empty
`/key` folder (owner 10008, mode 0700) gives a new named volume the right owner. Exit `1` when the file cannot be
made or read (for example a group-readable key), `2` without `--out`.

## `relays` and `--relays-*`: the signed relay directory (SHP-N4, 2026-12-22)

One signed file lists the relays; `serve` listens on all of them, `dial` tries the target's. How and why:
[features/relay-directory.md](../features/relay-directory.md); the file: [files/relays-json.md](../files/relays-json.md).

| Command | What it does |
|---|---|
| `relays keygen` | Makes a publisher key (`--out`, must be a new file, mode 0600) and prints the public key for `--relays-key` |
| `relays pin` | Prints the `spki_sha256` of the first certificate in a PEM file. `relay` logs the same value at start |
| `relays sign` | Checks a draft, signs it and replaces `--out` atomically |
| `relays show` | Verifies a list and prints version, times and relays. Changes nothing |

| Command | Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|---|
| `relays keygen` | `--out` | file | none, **required** | a path that does not exist | The private key. Never printed, never a flag value (CWE-214, CWE-532, CWE-732) |
| `relays pin` | `--cert` | PEM file | none, **required** | at least one certificate, 1 MiB | Only the public certificate is read |
| `relays sign` | `--key-file` | file | none, **required** | 64 hex seed, mode 0600 | The publisher's key |
| `relays sign` | `--in` | file | none, **required** | `{"relays":[...]}`, 16 KiB | The draft; unknown fields are refused (CWE-20) |
| `relays sign` | `--out` | file | none, **required** | a new file, or this publisher's list | Another publisher's list or another file is never replaced |
| `relays sign` | `--version` | int | the version in `--out` plus 1 | above the one in `--out` | **Required** when `--out` does not exist: use a number above the last list you published (CWE-294) |
| `relays sign` | `--valid` | duration | `720h` | `1h` to `8784h` (366 days) | After that everyone refuses the list. Longer means an old list can be passed off for longer |
| `relays show` | `--file`, `--publisher` | file, base64 key | none, **required** | | The key the list must be signed with |
| `relays show` | `--seen` | file | none | a seen file | Also refuse a list older than this machine has seen. Only read |
| `serve`, `dial` | `--relays-file` | file | empty (off) | a signed list | Use its relays instead of `--relay`, accepted by pin only (CWE-295). Read again every 30 s. Hole punching is off; `--relay`, `--ca`, `--connect`, `--rendezvous`, `--stun`, `--turn*`, `--portmap` and `--punch-tcp` are refused (CWE-636) |
| `serve`, `dial` | `--relays-key` | base64 | none, **required** with `--relays-file` | a canonical Ed25519 public key | The only publisher whose list counts (CWE-347) |
| `serve`, `dial` | `--relays-seen` | file | `--relays-file` plus `.seen` | a file only you can write | Highest version seen; an older list is refused (CWE-294). Must be writable |
| `dial` | `--to-relays` | names | all relays of the list | names in the list, comma separated | The relays the target listens on, when it is not on all of them |
| `relays sign`, `relays show`, `serve`, `dial` | `--allow-private-relay` | bool | off | | Allows relays on private or loopback addresses (LAN, tests). Without it every resolved address must be public (CWE-918) |

`relays` exit codes: `0` done or verified; `1` refused (bad list, version not above, file cannot be written); `2` bad
arguments, key or draft. `serve` and `dial` exit `2` when the first list does not verify.

Log lines: `reach relays kind=load outcome=ok version=<n> relays=<n> expires=<time>`, `kind=load outcome=failed err=...`
(once per new error; the list in use stays), `kind=stop relay=<name>`, `kind=use outcome=stopped err=...` (expired).
Tunnel lines gain ` relay=<name>` at the end. `relay` logs `p2preach relay spki_sha256=<64 hex>` at start.

```bash
# Basic: check a list someone sent you.
p2preach relays show --file relays.json --publisher <public key>
# Common: listen on every relay of the list, for your listed devices only.
p2preach serve --relays-file relays.json --relays-key <public key> --key-file /data/node-key --forward 8090=127.0.0.1:8090 --dial-allow /data/dial-allow
# Advanced: the target is only on two of the relays; the list is on a read-only mount.
p2preach dial --relays-file /ro/relays.json --relays-key <public key> --relays-seen ~/.p2p/relays.seen --to-relays relay1.example.org,relay2.example.org \
  --to <node id>.reach.p2p-ai.invalid:8090 --dialer-key-file ~/.p2p/device-key --to-key <node public key>
```

**Real check:** `scripts/real/relay_directory_e2e.sh BIN_DIR` (an ordinary user, bash and python3; `BIN_DIR` holds the
built `p2preach` and `p2pnode`). Loopback only, throw-away keys, prints `PASS`/`FAIL` lines, exit 1 on any failure.

## Port forwarding: `forward`, `forwards` and `serve --port-forward-*` (SHP-N15, 2026-12-22)

Forward a loopback port of a serving agent's machine (a remote dev server) to this machine. Design, threat model and
a walk-through: [features/reach-port-forward.md](../features/reach-port-forward.md). The two allow-lists:
[files/port-forward-lists.md](../files/port-forward-lists.md). **Off unless `--port-forward-ports` is given.**

### `serve`: the port-forward flags (serving side)

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--port-forward-ports` | list | empty (off) | 1 to 16 port numbers, commas or spaces, no duplicates | The loopback ports of this machine that listed devices may forward. Numbers only: a host or a name stops the start, so a forward can never leave this machine (CWE-918). With it, `--forward` may be left out |
| `--port-forward-keys` | file | the `--dial-allow` / `--dial-allow-fleet` list | one canonical base64 Ed25519 public key per line, `#` comments, at most 64 | The devices that may open forwards. Re-read on `kill -HUP`; a removed device's forwards close at once; a file that does not parse leaves the list unchanged. With no list at all the agent does not start (deny by default, NIST AC-3) |
| `--port-forward-service` | int | `4700` | 1 to 65535, not a `--forward` port | The tunnel port devices dial for the service (the port in the device's `--to`). It is not a port of this machine: the agent maps it to its own loopback listener |
| `--port-forward-max` | int | `8` | 1 to 64 | Forwards open at once (CWE-770) |
| `--port-forward-max-per-device` | int | `0` (automatic) | 0 to `--port-forward-max` | Forwards one device may have open. Automatic: all of them while one device is allowed, otherwise half of `--port-forward-max`, rounded up, so one device cannot use up everybody's (CWE-770) |
| `--port-forward-max-conns` | int | `16` | 1 to 256 | TCP connections per forward at once (CWE-770) |
| `--port-forward-idle` | duration | `10m` | 1m to 24h | A forward that carried no connection for this long is closed, and so is a connection silent this long (CWE-613) |
| `--port-forward-admin` | path | empty (off) | an absolute path of at most 100 characters in a directory closed to group and others | A Unix socket (mode 0600) for `forwards list` and `forwards close`. A directory others can enter, a relative path, an existing file or link, or a socket another agent answers on stops the start (CWE-732, CWE-59) |

`--port-forward-keys` or `--port-forward-admin` without `--port-forward-ports` stops the start (exit 2), so a typo
cannot leave you thinking something is limited that is not.

### `forward`: the device side

Opens one forward and listens on loopback until Ctrl-C or until the serving side closes the forward. It takes every
relay flag of [`dial`](#dial-the-node-side-as-a-local-forwarder) (`--relay`, `--ca`, `--allow-private-relay`,
`--punch`, `--rendezvous`, `--stun`, `--turn*`, `--dialer-key-file`, `--to-key`, `--relays-file`, `--relays-key`,
`--relays-seen`, `--to-relays`, `--require-post-quantum`) with the same rules, plus:

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--to` | text | none, **required** | `<agent id>.reach.p2p-ai.invalid:<service port>` | The serving agent and its `--port-forward-service` port (normally 4700) |
| `--remote-port` | int | none, **required** | 1 to 65535 | The loopback port on the serving machine. A number only; there is no way to name a host |
| `--device-key-file` | file | `--dialer-key-file` | 64 hex seed, mode 0600 (`p2preach keygen`) | This device's key. Its public half must be on the serving side's key list. A group- or world-readable file is refused (CWE-732) |
| `--server-key` | text | `--to-key` | canonical base64 Ed25519 public key | The serving agent's public key. The TLS session inside the tunnel is pinned to it, and it must match the id in `--to` (CWE-295, CWE-345). Required one way or the other |
| `--listen` | address | `127.0.0.1:<remote port>` | a literal loopback IP and port | Where local programs connect. **Loopback only:** `0.0.0.0`, `[::]`, a LAN address or a host name is refused (exit 2), so the dev server is never offered to the network (CWE-668). There is no flag to change this |
| `--idle` | duration | `10m` | 1m to 24h | Closes a connection silent this long |

Exit codes: `0` stopped by you; `1` refused, closed by the serving side, or the path failed (the reason is printed);
`2` bad arguments. A refusal prints a fixed word and a plain sentence, for example
`p2preach: forward refused (port_not_allowed): the serving machine does not expose this port (its --port-forward-ports list)`.
The words are listed in [features/reach-port-forward.md](../features/reach-port-forward.md#refusal-words).

### `forwards list` and `forwards close`: the serving side's view

| Flag / argument | Type | Default | Effect and security |
|---|---|---|---|
| `--admin` | path | none, **required** | The serving agent's `--port-forward-admin` socket. Access is by file permission: only the agent's user can open it |
| `--json` | bool | off | `list` only: a JSON array with `id`, `key_id` (who opened it), `port`, `opened` (UTC), `conns`, `conns_all`, `bytes_in`, `bytes_out`, `key_exchange` (since 2026-12-22: the weakest of the forward's streams). For a UI or a script |
| `FORWARD_ID` | text | | `close` only: the 32-hex id from `list`. Any other shape is refused before anything is sent |

`list` prints one line per forward: id, port, time opened (UTC), connections now, the key exchange, and the key id of the
device that opened it (the id `p2preach keygen` prints on that device). Use the same version of `p2preach` for the agent
and for this command: an older one answers `bad answer on the admin socket`. `close` prints `closed` (exit 0), or
`no such forward is open` (exit 1). A close is written to the agent's log as `reach portfwd kind=close reason=operator`.
Exit `1` also when no agent answers on the socket; `2` for bad arguments. Neither command contacts the network.

```bash
# Basic (serving machine): let my laptop reach the dev server on port 3000.
p2preach serve --relay https://relay.example.org/ --key-file ~/.p2preach/agent.key \
  --port-forward-ports 3000 --port-forward-keys ~/.p2preach/forward-keys
# Basic (laptop): http://127.0.0.1:3000 now reaches it.
p2preach forward --relay https://relay.example.org/ --to <agent id>.reach.p2p-ai.invalid:4700 \
  --server-key <agent public key> --device-key-file ~/.config/p2preach/device.key --remote-port 3000
# Common: two ports, an admin socket, a tighter cap; another local port on the laptop.
p2preach serve --relay https://relay.example.org/ --key-file ~/.p2preach/agent.key --port-forward-ports 3000,5173 \
  --port-forward-keys ~/.p2preach/forward-keys --port-forward-admin ~/.p2preach/forwards.sock --port-forward-max 4
p2preach forward ... --remote-port 5173 --listen 127.0.0.1:8080
p2preach forwards list --admin ~/.p2preach/forwards.sock
p2preach forwards close --admin ~/.p2preach/forwards.sock <forward id>
# Advanced: an allow-list relay and a signed relay list; one key list decides who may dial and who may forward.
p2preach serve --relays-file relays.json --relays-key <publisher key> --key-file ~/.p2preach/agent.key \
  --dial-allow ~/.p2preach/devices --port-forward-ports 3000 --port-forward-admin ~/.p2preach/forwards.sock
p2preach forward --relays-file relays.json --relays-key <publisher key> --to <agent id>.reach.p2p-ai.invalid:4700 \
  --dialer-key-file ~/.config/p2preach/device.key --to-key <agent public key> --remote-port 3000
```

## Environment, exit codes, output

| Variable | Used by | Meaning |
|---|---|---|
| `P2P_REACH_STUN_SERVERS` | `natcheck` | Server list when `--stun` is not given |
| `STUNS_*` | `stuns`, `stuns-register` | Defaults for their flags (table above) |
| `P2P_REACH_RELAY_DIAL_ALLOWLIST` | `relay` | `on` turns on the dial allow-list mode when `--dial-allow-list` is not given; default `off`; any other value stops the start (SHP-N2) |
| `P2P_REACH_TEST_ALLOW_ROOT` | tests only | `1` lets the test binary run as root in a CI container. Never set it in a deployment |

Exit codes: `0` success (for `natcheck`, the check ran, whatever the NAT type; for the servers, a clean stop on
SIGINT or SIGTERM); `1` runtime failure (no socket, or the listener failed); `2` invalid arguments or files, no STUN
server given, or running as root.

## Examples

```
# Basic: ask your hub's responder (two addresses, so cone and symmetric can be told apart).
p2preach natcheck --stun hub.example.org:3478,hub2.example.org:3478

# Common: no hub yet, use the public servers (they see your address).
p2preach natcheck --use-public-stun

# Advanced: the port a gateway will listen on, IPv4 only, JSON for a script.
p2preach natcheck --use-public-stun --ip 4 --port 47123 --json

# Run a responder on a public host (container or service, as an ordinary user).
p2preach stun-serve --listen :3478 --per-source 10 --global 2000

# A public gateway offers a relay.
p2preach relay --name relay.example.org --cert /certs/fullchain.pem --key /certs/key.pem

# SHP-N2: a relay in dial allow-list mode; a node reachable only by its listed devices; one device dialing it.
P2P_REACH_RELAY_DIAL_ALLOWLIST=on p2preach relay --name relay.example.org --cert /certs/fullchain.pem --key /certs/key.pem
p2preach serve --relay https://relay.example.org/ --key-file /data/node-key --forward 8090=127.0.0.1:8090 --dial-allow /data/dial-allow
p2preach dial --relay https://relay.example.org/ --to <node id>.reach.p2p-ai.invalid:8090 --dialer-key-file ~/.p2p/device-key --to-key <node public key>
# The same list taken from the owner's signed fleet log (SHP-N1).
p2preach serve --relay https://relay.example.org/ --key-file /data/node-key --forward 8090=127.0.0.1:8090 --dial-allow-fleet /data/fleet.json --dial-allow-fleet-id <fleet id>

# SHP-N3: only sessions with a post-quantum key exchange (set it on one end or on both).
p2preach serve --relay https://relay.example.org/ --key-file /data/node-key --forward 8090=127.0.0.1:8090 --require-post-quantum on

# A gateway behind NAT: tunnel to that relay, nodes may reach its node port 8090 only.
p2preach serve --relay https://relay.example.org:8443/ --key-file /data/discovery-key --forward 8090=gateway:8090

# Phase 3b: a standalone rendezvous on a public host.
p2preach rendezvous --cert /etc/p2p/rv.pem --key /etc/p2p/rv.key --listen :8444

# A gateway behind NAT with a relay and a rendezvous fallback.
p2preach serve --relay https://relay.example.org/ --rendezvous https://hub.example.org:8443/ --key-file /data/discovery-key --forward 8090=gateway:8090

# No relay at all: rendezvous signaling and STUN only (no fallback path).
p2preach dial --rendezvous https://hub.example.org:8443/ --stun stun.example.org:3478 --to <gateway id>.reach.p2p-ai.invalid:8090

# P2P-AI-Stuns on a public host: answer STUN and register with the master (key created on first start).
p2preach stuns --public-host stun1.example.org --key-file ~/.p2p-stuns.seed --create-key --registry https://registry.example.org

# Check one sign-up by hand (exit 0 when listed).
p2preach stuns-register --public-host stun1.example.org --key-file ~/.p2p-stuns.seed --registry https://registry.example.org

# Container image (non-root, UID 10008): docker build -f deploy/Dockerfile.egress --target reach -t p2p-ai/reach:dev .
# P2P-AI-Stuns image: docker build -f deploy/Dockerfile.stuns -t p2p-ai/stuns:dev .  (deploy/stuns/compose.yml)
```

## Build

`cd P2P-AI-Nodes/Go && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/p2preach`. Since 0.3.0 it
imports quic-go v0.65.0 (with golang.org/x/crypto v0.59.0, x/net v0.62.0, x/sys v0.50.0), downloaded by `go build`
and checked against `go.sum`. A Windows binary: add `GOOS=windows GOARCH=amd64`.

## Test evidence

- SHP-N3 post-quantum key exchange (2026-12-22): see
  [features/reach-post-quantum.md section 8](../features/reach-post-quantum.md#8-test-evidence).

- SHP-N15 port forwarding (2026-12-22): see
  [features/reach-port-forward.md section 8](../features/reach-port-forward.md#8-test-evidence).

- SHP-N4 signed relay directory (2026-12-22): see
  [features/relay-directory.md section 8](../features/relay-directory.md#8-test-evidence).

- SHP-N2 dial allow-list (2026-12-22), cloud: Nodes module CI replay with the allow-list unit and command tests, 35
  packages ok ([run](../../HistoryTest/runs/2026-12-22_073928Z_reach_e2915ab/RUN.md)); gateway module build and
  relay/reach tests, 40 passed ([run](../../HistoryTest/runs/2026-12-22_074141Z_gateway_e2915ab/RUN.md)).

- Phase 2 (0.3.0), Windows PC containers: two NATs, a direct QUIC path after the first relayed connection (punch in
  17 ms), and a clean relay fallback with a symmetric NAT, 22 of 22
  ([run](../../HistoryTest/runs/2026-11-17_054517Z_reach_404c2cc/RUN.md)); the diagnostic run before it, whose packet
  capture showed why test routers without a firewall miss the punch
  ([run](../../HistoryTest/runs/2026-11-17_054517Z_reach_a52477f/RUN.md)). Cloud: punch upgrade, fallback, forged
  answers, candidate rules, relay and gateway refusals, race detector, govulncheck clean
  ([run](../../HistoryTest/runs/2026-11-17_054636Z_reach_404c2cc/RUN.md); the run before it failed only in its own
  Python step, see its notes).

- Full node join (0.2.2), Windows PC: a real volunteer node set up by `setup.sh --gateway-url https://<relay name>:8090
  --gateway-relays ...` enrolls, is approved, serves a model and answers a chat through a relay and `serve --connect`,
  21 of 21 checks ([run](../../HistoryTest/runs/2026-11-17_051849Z_reach_2441246/RUN.md)).

- Phase 1, cloud: relay protocol, forged and replayed registrations, refused ports, rate limit, strict messages, the
  three subcommands end to end, the p2pegress hook, all pass with the race detector
  ([run](../../HistoryTest/runs/2026-11-16_164136Z_reach_a211f5d/RUN.md); its one failure is a data race in an
  unrelated node test, explained in the run's notes). govulncheck: none
  ([run](../../HistoryTest/runs/2026-11-16_164258Z_reach_a211f5d/RUN.md)).
- Setup integration (0.2.1), cloud: `setup.sh --relay` / `--gateway-relays` with refusals, the overlay render, join
  files with relays, keygen ([run](../../HistoryTest/runs/2026-11-16_222413Z_reach_1856a21/RUN.md)). Windows PC: a real
  volunteer gateway made by `setup.sh --role gateway --relay`, reached through a relay by its relay name with TLS
  verified against its own CA ([run](../../HistoryTest/runs/2026-11-16_222402Z_reach_1856a21/RUN.md)).
- Phase 1, Windows PC containers: egress, relay and gateway agent, TLS verified end to end, negatives refused
  ([run](../../HistoryTest/runs/2026-11-16_164130Z_reach_a211f5d/RUN.md)).

- Cloud: 17 tests and a 60 s fuzz of the STUN parser, pass
  ([run](../../HistoryTest/runs/2026-11-16_160124Z_reach_9f4b823/RUN.md)).
- govulncheck: no vulnerabilities found ([run](../../HistoryTest/runs/2026-11-16_160606Z_reach_64df4fa/RUN.md)).
- Windows PC, real network, pass: IPv4 cone NAT (punching should work), IPv6 without translation, 28 to 37 ms to the
  public servers ([run](../../HistoryTest/runs/2026-11-16_160252Z_reach_9f4b823/RUN.md)). The cloud container blocks
  UDP, so a check there reports `no_udp`, which is the correct answer.
