# Native reach: the connectivity agent inside the Go node and Go gateway (ADR-026 phase 6)

Added 2026-12-07. Design: [nat-traversal-design.md](nat-traversal-design.md) section 6, phase 6 ("link the agent
package into the Go gateway and Go node to save a hop"). Related: [reach-rendezvous.md](reach-rendezvous.md),
[reach-portmap.md](reach-portmap.md), [python-node-reach.md](python-node-reach.md) (the Python node did the same in
phase 2b), [commands/p2preach.md](../commands/p2preach.md).

## 1. Overview

Until now a node or gateway behind NAT needed the separate `p2preach` program beside it: `p2preach dial` (or the
`gateway_proxy` CONNECT helper) on the node side and `p2preach serve` on the gateway side. In Docker that is one more
container; on a computer without Docker (a native install, or the desktop app's **Built-in** engine, ADR-057) there was
no supported way at all, and the Built-in engine refused join files for gateways behind NAT.

Phase 6 links the same `internal/reach` package into both Go programs:

| Side | Setting | What it replaces |
|---|---|---|
| Go node | node.json `reach` block (`relays`, `rendezvous`, `stun`, `punch`, `ca_file`, `allow_private_relay`, the same keys as the Python node; Go only: `turn`, `dialer_key_file`, `gateway_public_key`, `require_post_quantum`) | `p2preach dial` + `gateway_proxy` |
| Go node, discovery | automatic: a gateway whose signed advert names its relay host is probed and joined through the advert's relays | nothing (before, such gateways always failed the probe) |
| Go gateway and hub | `GATEWAY_REACH_SERVE=on` and `GATEWAY_REACH_SERVE_*` | the `p2preach serve` container (`deploy/volunteer/compose.reach-gateway.yml`) |
| Both, one switch (2026-12-12) | `GATEWAY_REACH_MODE` / node.json `reach_mode` = `auto` \| `public` \| `off`, a ceiling over every setting above ([reach-mode.md](reach-mode.md)) | many separate settings |
| Desktop Built-in engine | join files with `reach_relays` now write node.json's `reach` block | "this gateway is reached through relays; use Docker" |

`p2preach` stays: other languages, the relay and rendezvous roles, the NAT check and the Docker overlays still use it.
Both paths run the very same code, so one fix covers both.

## 2. How it works

```mermaid
flowchart LR
  subgraph pc ["Volunteer computer (no Docker needed)"]
    N["p2pnode\nreach dialer in-process"]
  end
  subgraph home ["Home gateway, behind NAT"]
    G["Go gateway\nGATEWAY_REACH_SERVE=on\n(agent in-process)"]
  end
  N -- "1. TLS to relay, DIAL id 8090" --> R[("relay")]
  R -. "outbound tunnel held by the gateway" .-> G
  N == "2. later: direct QUIC / TCP path\n(hole punch, phase 2/4b)" ==> G
  N -- "node TLS + pin, end to end inside every path" --> G
```

**Node (`P2P-AI-Nodes/Go/internal/node/reach_client.go`).** When `reach` is set and `gateway_url` is
`https://<gateway id>.reach.p2p-ai.invalid:<port>`, the gateway client's transport dials through `reach.Dialer`:
first a relay, then (with `punch`, the default) a direct path in the background that new connections use once it is
up. The node's own TLS (CA or `pin_sha256`, optional client certificate) runs inside, checked for the relay name. Since
2026-12-22 it is TLS 1.3 only on these paths, with a post-quantum key exchange whenever the gateway has it; `GET /status`
shows which one (`gateway_key_exchange`, [reach-post-quantum.md](reach-post-quantum.md)).

**Discovery (`discovery.go relayProbeClient`).** A gateway behind NAT names its API, attach and probe URLs with its
relay host. A normal resolver cannot answer `.invalid` (RFC 6761), so before this change every such gateway failed the
probe. Now the probe goes through the advert's own signed relays (punching off: a probe is a few small requests), so
the measured latency honestly includes the relay hop (design section 4.7). In auto mode the picked advert's relays and
rendezvous fill `cfg.Reach`; a later pick of a normal gateway clears them.

**Gateway (`P2P-AI-Gateways/Go/internal/gateway/reach_serve.go`).** With `GATEWAY_REACH_SERVE=on`, `Serve` starts
`reach.RunTunnel` in a goroutine, stopped by `Close`. The key is `GATEWAY_REACH_SERVE_KEY_FILE`, by default the
discovery key, so the relay name is the advert's gateway id (nodes check that, `adEndpoint`). The forward map holds
the node port (`GATEWAY_NODE_LISTEN`) and, with `GATEWAY_REACH_SERVE_API=on`, the API port, each on 127.0.0.1 when the
listener is on every address. The gateway module reaches the package through the public re-export
`P2P-AI-Nodes/Go/reachagent` (Go forbids importing another module's `internal/`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A relay used to reach other hosts (open proxy) | Node: the dialer reaches only relay names, and only for the configured relay-name `gateway_url`; never together with `gateway_proxy` or in auto mode from the file. Gateway: fixed forward map of its own listener ports only | CWE-441, NIST SC-7 |
| A relay or directory reads or changes traffic | TLS end to end with the gateway's certificate (CA or advert pin) inside every path; the relay sees ciphertext | CWE-319, CWE-295 |
| Recorded traffic is decrypted years later | Post-quantum hybrid key exchange where both sides have it, shown in `/status` and the logs, and required with `reach.require_post_quantum` / `GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM` ([reach-post-quantum.md](reach-post-quantum.md)) | FIPS 203, NIST SC-8, CWE-757 |
| Forged relay list | Relays come from node.json (operator) or a verified signed advert (`adReach`); probes and joins use only those | CWE-345 |
| A relay with an unknown certificate | TLS to relays and rendezvous verified with the system roots, or `ca_file` / `GATEWAY_REACH_SERVE_CA_FILE` for a relay operator's private CA (the "relay private-CA option" follow-up) | CWE-295 |
| Private-network targets | Relay and rendezvous URLs must be public unless `allow_private_relay` / `GATEWAY_REACH_SERVE_ALLOW_PRIVATE=on` (LAN or tests). On the node, where these lists can come from an advert, the address a name resolves to is judged on every connection too (since 2026-12-22, STUN servers included). Cloud metadata and link-local addresses are never reached, on either side ([files/address-rule.md](../files/address-rule.md)) | CWE-918, CWE-367 |
| Plain HTTP through a relay | Gateway side needs `GATEWAY_TLS_CERT` and `_KEY`; node side needs an `https` relay-name URL | CWE-319 |
| Misconfiguration | Every key checked at start, fail closed; the dependent rules of `p2preach serve`/`dial` (punch-tcp, portmap and rendezvous need punch; no relay needs STUN) | NIST CM-6, CWE-20, CWE-1287 |
| Resource exhaustion | At most 4 relays / rendezvous / STUN servers; gateway forwarded connections 1-1024 (default 64); all timeouts of `internal/reach` | CWE-400, CWE-770 |
| Router opened too wide | Port mapping opt-in and only for the agent's own punch socket (risk R9) | NIST CM-7 |
| Addresses in logs | Log lines carry gateway ids and outcomes only | CWE-532 |

The in-process agent runs with the gateway's own privileges (non-root, as before); the separate container's extra
isolation (own UID, own network) is traded for one fewer hop and no Docker. Operators who want that isolation keep
using the `p2preach serve` overlay.

## 4. How to use it

**Node joining a gateway behind NAT (no Docker):**

```json
{
  "node_name": "my-node",
  "gateway_url": "https://<gateway id>.reach.p2p-ai.invalid:8090",
  "gateway_id": "gw-1",
  "gateway_public_key_hex": "<64 hex>",
  "tls": { "pin_sha256": "<64 hex>" },
  "reach": {
    "relays": ["https://relay.example.org"],
    "rendezvous": ["https://hub.example.org:8443"],
    "punch": true
  }
}
```

Optional keys: `stun` (0-4 `host:port`, required without relays), `ca_file` (the relays' CA bundle),
`allow_private_relay` (relays, rendezvous services and STUN servers on the LAN, given by address or by a name that leads there), `turn` (operator-run TURN for UDP-blocked networks, [turn-relay.md](turn-relay.md#43-node); the one key kept in auto mode), and, Go node only
since 2026-12-22, `dialer_key_file` with `gateway_public_key` (a device key for relays in dial allow-list mode; relays only,
no punching: [relay-dial-allow-list.md section 4.3](relay-dial-allow-list.md#43-several-relays-and-nodes-as-dialers-shp-n4-2026-12-22)) and
`require_post_quantum` (boolean, default `false`: refuse a gateway connection without a post-quantum key exchange, on every
path, also a direct one; [reach-post-quantum.md](reach-post-quantum.md)). Extra upstreams (ADR-039) take their own `reach` block; the main one is never
inherited. In `discovery: "auto"` mode leave the relays out: they are filled from each picked advert. `turn` and
`require_post_quantum` may stand there and are kept.

**Desktop Built-in engine:** import the join file of a gateway behind NAT as usual; node.json gets the `reach` block.

**Gateway behind NAT (no Docker):**

```sh
GATEWAY_TLS_CERT=/etc/p2p/tls/cert.pem GATEWAY_TLS_KEY=/etc/p2p/tls/key.pem \
GATEWAY_NODE_LISTEN=0.0.0.0:8090 GATEWAY_DISCOVERY_KEY_FILE=/var/lib/p2p/discovery.key \
GATEWAY_REACH_SERVE=on GATEWAY_REACH_SERVE_RELAY=https://relay.example.org \
GATEWAY_REACH_SERVE_RENDEZVOUS=https://hub.example.org:8443 \
GATEWAY_DISCOVERY_REACH_RELAYS=https://relay.example.org ./gateway
```

The log line `reach: serving gateway <id> through relay ... (nodes dial <id>.reach.p2p-ai.invalid)` names the relay
name for join files. The certificate must name that relay name (the desktop app's local CA does).

### Gateway settings

| Name | Type | Default | Allowed | Required | Description and security |
|---|---|---|---|---|---|
| `GATEWAY_REACH_SERVE` | enum | `off` | `off`, `on` | no | Run the agent in-process. Secure default `off` (NIST CM-7). Needs TLS and a key file |
| `GATEWAY_REACH_SERVE_RELAY` | URL | empty | one public `https` URL, not a relay name | one of relay / rendezvous | The relay holding the tunnel. Verified TLS (CWE-295) |
| `GATEWAY_REACH_SERVE_RENDEZVOUS` | list | empty | 0-4 `https` URLs | no | Punch signaling fallback; needs punch |
| `GATEWAY_REACH_SERVE_KEY_FILE` | path | `GATEWAY_DISCOVERY_KEY_FILE` | 0600 file, 64 hex | yes (either) | The relay name's key; created if missing (CSPRNG, 0600). Keep it secret (NIST SC-12) |
| `GATEWAY_REACH_SERVE_PUNCH` | enum | `on` | `on`, `off` | no | Direct QUIC path after the first relayed connection |
| `GATEWAY_REACH_SERVE_PUNCH_BIND` | host:port | `:0` | | no | UDP socket for STUN and QUIC |
| `GATEWAY_REACH_SERVE_PUNCH_TCP` | enum | `off` | `off`, `on` | no | TLS-over-TCP direct path (phase 4b); one more listener |
| `GATEWAY_REACH_SERVE_PORTMAP` | string | `off` | `off`, `auto`, private router IPv4 | no | PCP/NAT-PMP mapping of the punch socket only (R9); needs the host network |
| `GATEWAY_REACH_SERVE_STUN` | list | empty | 0-4 `host:port` | without a relay | Extra STUN servers; their operators see this gateway's address (CWE-359) |
| `GATEWAY_REACH_SERVE_CA_FILE` | path | empty | PEM bundle | no | Relay / rendezvous CA (private-CA relays). Empty = system roots |
| `GATEWAY_REACH_SERVE_API` | enum | `off` | `off`, `on` | no | Also forward the API port. Keep `off` unless clients must reach the API through the relay |
| `GATEWAY_REACH_SERVE_MAX_CONNS` | integer | `64` | 1-1024 | no | Forwarded connections at once (CWE-770) |
| `GATEWAY_REACH_SERVE_ALLOW_PRIVATE` | enum | `off` | `off`, `on` | no | **INSECURE outside a LAN or test:** allows private / loopback relays (CWE-918) |
| `GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE` | path | empty | device public keys, one per line, at most 64 | no | (SHP-N2, 2026-12-22) Only these devices reach this gateway, through a relay in dial allow-list mode; punching, rendezvous, TURN and port mapping must be off, else the start stops (NIST AC-3). Ordinary nodes can no longer dial it there. Details: [relay-dial-allow-list.md](relay-dial-allow-list.md#41-in-the-go-gateway) |
| `GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM` | enum | `off` | `off`, `on` | no | (SHP-N3, 2026-12-22) Refuse every session through the agent that has no post-quantum key exchange, on every path ([reach-post-quantum.md](reach-post-quantum.md)). Recommended `on` once every node shows `post-quantum hybrid` (NIST SC-8, CWE-757). The agent's log names the key exchange either way |
| `GATEWAY_REACH_SERVE_TURN`, `_TURN_SECRET_FILE`, `_TURN_TTL`, `_TURN_CA_FILE`, `_TURN_LEND`, `_TURN_LEND_ALLOW`, `_TURN_PEERS`, `_TURN_PEER_ALLOW` | | off | | no | Operator-run TURN (phase 7, 2026-12-07): every key, default and security note in [turn-relay.md](turn-relay.md#42-gateway) |

## 5. Dependencies

No new module in the node. The gateway module now links quic-go through the node module:

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `github.com/quic-go/quic-go` | v0.65.0 (indirect, new in the gateway) | direct QUIC path | OSV.dev query 2026-12-07: no advisory for v0.65.0 |
| `golang.org/x/crypto`, `golang.org/x/net` | v0.59.0, v0.62.0 (indirect, new in the gateway) | through quic-go | OSV.dev query 2026-12-07: no advisory for these versions |

govulncheck could not load the Go 1.27.4 standard library in this cloud session (tool built for an older Go), so it
was not run; run `govulncheck ./...` in both modules with Go 1.27.4 on the PC.

## 6. Limitations and known risks

* One relay per gateway agent (as `p2preach serve`); the advert may still list up to four for nodes.
* The in-process agent shares the gateway process's privileges; the container overlay gives stronger isolation.
* The volunteer Docker setup still uses the `p2preach serve` overlay (the gateway container has no route out except
  through Compose networks); `--portmap` still needs the host network.
* Rendezvous-only adverts (no relay) are accepted by the Go node since 2026-12-07 when they list STUN servers
  ([reach-rendezvous.md section 4.1](reach-rendezvous.md#41-rendezvous-only-adverts-no-relay)); the deprecated
  non-Go nodes still refuse them.
* LAN discovery is built ([lan-discovery.md](lan-discovery.md)); TURN (phase 7) is not built.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `reach needs gateway_url https://<gateway id>.reach.p2p-ai.invalid:PORT` | `reach` only works for a relay-name gateway URL; use the join file's URL |
| `reach and gateway_proxy both carry the gateway connection` | Remove `gateway_proxy` (or `reach`) |
| `discovery auto takes the relays from the advert` | Remove `reach` in auto mode |
| Gateway: `needs GATEWAY_TLS_CERT and GATEWAY_TLS_KEY` | The relay path carries the node's TLS; set the certificate |
| Nodes: `x509: certificate is valid for ..., not <id>.reach.p2p-ai.invalid` | The gateway certificate must name the relay name (desktop local CA, or `p2preach keygen`'s id) |
| Discovery rejects a relayed gateway with `probe failed` | Its relays are down or not public; check `p2preach natcheck` and the relay |
| `tls: refused gateway session ... reason=post_quantum_required`, `refused_by_gateway_side` or `no_tls13` | The key exchange, see [reach-post-quantum.md section 7](reach-post-quantum.md#7-troubleshooting) |

## 8. Test evidence

Cloud run of 2026-12-07 (Go node and gateway suites, desktop core `builtin` tests, the new end-to-end tests with a
real relay and tunnel on loopback): [HistoryTest/runs/2026-12-07_071715Z_reach-native_dc8f86f](../../HistoryTest/runs/2026-12-07_071715Z_reach-native_dc8f86f/RUN.md) and [HistoryTest/runs/2026-12-07_072303Z_reach-native_7a589f7](../../HistoryTest/runs/2026-12-07_072303Z_reach-native_7a589f7/RUN.md), also linked from
[CHANGELOG.md](../CHANGELOG.md). The two-NAT Docker test (`scripts/punch_nat_e2e.py`) covers the shared dialer and
agent code and runs on the PC in the next full pass.
