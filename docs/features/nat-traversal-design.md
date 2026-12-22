# NAT traversal: auto-connect without port forwarding (design)

Status: **accepted 2026-11-16; phases 0, 0b, 1 and 2 built, with setup and join-file integration; phase 3a (hubs behind NAT) and 3b (the HTTPS rendezvous on hubs, directories and `p2preach rendezvous`, beside the relay signaling) built (Pheonix, 2026-11-17: "Both so there is fallbacks")**. Built so far: phase 0a, `p2preach` 0.1.0 with the NAT
check and the STUN responder ([commands/p2preach.md](../commands/p2preach.md)). Phase 0b: the optional `reach` field in signed adverts, parsed with shared vectors by the reference library, the directory, the decentralized gateway, the five nodes and the Go gateway ([run](../../HistoryTest/runs/2026-11-16_162323Z_reach_130cf66/RUN.md)). Phase 1: `p2preach` 0.2.0 with `relay`, `serve` and `dial`, the p2pegress relay-name hook and the reach image ([unit](../../HistoryTest/runs/2026-11-16_164136Z_reach_a211f5d/RUN.md), [containers on the PC](../../HistoryTest/runs/2026-11-16_164130Z_reach_a211f5d/RUN.md)). Setup: `setup.sh --relay` (gateway) and `--gateway-relays` (node), join files carry the relays ([unit](../../HistoryTest/runs/2026-11-16_222413Z_reach_1856a21/RUN.md), [PC](../../HistoryTest/runs/2026-11-16_222402Z_reach_1856a21/RUN.md)). Pheonix answered the questions in section 10 with
"Go with recommendations" (2026-11-16). A full node join through a relay: enrollment, approval and a chat with a real volunteer stack ([PC](../../HistoryTest/runs/2026-11-17_051849Z_reach_2441246/RUN.md)). Phase 2: `p2preach` 0.3.0, hole punching with QUIC, relay first then upgrade ([unit](../../HistoryTest/runs/2026-11-17_054636Z_reach_404c2cc/RUN.md), [two NATs in containers on the PC](../../HistoryTest/runs/2026-11-17_054517Z_reach_404c2cc/RUN.md)). Decision record: [ADR-026](../DECISIONS.md#adr-026--nat-traversal-without-port-forwarding-one-connectivity-agent-at-the-edge).

Requested by Pheonix on 2026-11-16: "just how we done with tandemforge project and included Stun server support so no
one needs to port forward ... with the gateway of gateways, the gateways in all different languages, the nodes in all
different languages ... while also trying to retain our auto discovery design and auto connect design ... failsafe to
the backup if the gateway has portforwarding enabled ... by default we would be pushing the end users to utilize the
auto discovery and auto connect design."

This page supersedes section 3.1 ("Why not STUN") of [decentralized-network-design.md](decentralized-network-design.md).
That section assumed every gateway is a server with a public address. Since ADR-025 a gateway is often a volunteer's
home PC (role `gateway` or `both`), so that assumption no longer holds.

## 1. Overview

**Problem.** Today a gateway must be reachable from the internet on its API port (8080) and node attachment port (8090),
and a federation hub must be reachable by its members. For a volunteer at home that means port forwarding on the
router, a static address or dynamic DNS, and a certificate for that name. Most people cannot or will not do that, and
behind carrier-grade NAT (many mobile and some fibre providers) it is impossible.

**What already works without port forwarding.** Every link in the network is *dialled outbound by the smaller side*:

| Link | Who dials | Needs an open port on |
|---|---|---|
| node to gateway (NODE-SPEC, `:8090`) | node | gateway |
| member gateway to federation hub | member | hub |
| user or web app to gateway API (`:8080`) | user | gateway |
| gateway to discovery directory | gateway | directory |
| node latency probe of a discovered gateway | node | gateway |

So nodes and members never need port forwarding. **Only gateways and hubs do**, and the goal is to remove that need.

**Goal.** A gateway or hub behind any NAT is reachable by nodes, members and users with no router changes, by default,
in every language, with the same security as today. Port forwarding (or a public server) still works and is used
automatically when present, but nobody is asked to set it up.

**Non-goals.** No change to identities, enrollment, trust levels, signed commands or the federation allow-list.
Reachability never confers trust (the ADR-021 rule): a path found through traversal leads to the same TLS check, the
same enrollment token and the same Ed25519 challenge as a direct connection.

## 2. What TandemForge does, and what we take from it

TandemForge rooms (`docs/p2p-cluster-rooms.md` and `packages/python/src/tandemforge/rooms/` in that repository, read at
commit `690fb00`) connect desktop peers with:

1. **Signaling over public Nostr relays**: ephemeral events tagged with a hash of the room key, content sealed with
   ChaCha20-Poly1305 and signed with the member's Ed25519 key.
2. **STUN** (RFC 5389 Binding) from the one UDP socket that also carries peer traffic, against two public servers
   (Google, Cloudflare, Nextcloud). Two different mapped ports mean a symmetric NAT.
3. **UDP hole punching**: both sides fire authenticated probes at every candidate (LAN plus server-reflexive); the first
   probe that comes back wins. Keepalive every 15 s.
4. **Its own frame format**: X25519 ephemeral keys, HKDF, ChaCha20-Poly1305 per frame, a small reliable-delivery layer
   (1100-byte fragments, acknowledgements, retransmits).
5. **Relay fallback** through the Nostr relays after 6 s when no direct path answers (slow, fine for chat and tasks,
   not for bulk), while direct UDP keeps being retried and takes over when it works.

**Taken as is:** the candidate ladder; one UDP socket for STUN and traffic; NAT classification and a clear "needs a
relay" state instead of hanging; relay first, upgrade to direct in the background; several STUN servers that must agree;
keepalives; a manual fallback.

**Changed for P2P-AI, and why:**

| TandemForge | P2P-AI proposal | Reason |
|---|---|---|
| Own UDP frame format and reliability layer | QUIC (RFC 9000) with TLS 1.3 | Bulk transfer (workspaces, model files) needs real congestion control; TLS 1.3 reuses our certificates, pins and mTLS unchanged; no home-made protocol to port to five languages (CLAUDE.md section 3, "never roll your own crypto") |
| ChaCha20-Poly1305 only | TLS 1.3 suites, AES-GCM first | FIPS 140-3 contexts need AES-GCM (CLAUDE.md section 3; NIST SP 800-52r2). ChaCha20 stays allowed outside FIPS mode |
| Nostr relays for signaling | Rendezvous on our own directories and hubs; Nostr optional later (question Q3) | Gateways already have signed advertisements and a directory. Public Nostr relays can drop ephemeral events and rate-limit, and add a dependency (secp256k1 Schnorr) |
| Relay through the signaling relays | Relay through an opted-in public gateway or hub, TLS end to end | Inference streams and file sync need more than relay-speed chat |
| Python in-process | One Go agent at the edge, used by every language (section 4) | Five node and four gateway languages; nodes in the volunteer setup cannot send UDP at all (section 4.1) |

## 3. The connectivity ladder

Each side gathers **candidates**, the dialler tries them in parallel (Happy Eyeballs style, RFC 8305 spirit), and the
first path that completes the full TLS handshake with the **pinned** gateway identity wins. Better paths keep being
tried in the background and replace a worse one without dropping work.

| Rank | Path | When it exists | Transport |
|---|---|---|---|
| 1 | **LAN** | both on the same network (host candidates; LAN discovery over mDNS built 2026-12-07, [lan-discovery.md](lan-discovery.md)) | TCP+TLS as today |
| 2 | **Public / port-forwarded** | the gateway has a public address or a forwarded port (`reach.public`) | TCP+TLS as today |
| 3 | **Router-mapped** (opt-in, Q4) | the router accepts PCP or NAT-PMP (UPnP-IGD only if Pheonix wants it) | TCP+TLS as today |
| 4 | **Hole-punched** | STUN found a mapping and at least one side's NAT is not symmetric | QUIC over the punched UDP socket |
| 5 | **Relayed** | always (needs one reachable relay) | TCP+TLS tunnelled through a relay, still end to end |

"Default auto-connect, port forwarding as the fallback" (Pheonix's words) maps to this: the setup and the desktop app
never ask for port forwarding, `reach` is `auto` by default, and a forwarded port is simply one more candidate that
wins when it is there because it is the fastest. Section 10, Q1 asks whether Pheonix wants the forwarded port demoted
instead (only used when traversal fails); the recommendation is no, because it is faster and costs no relay.

**Expected outcome** (rough, from published NAT surveys and TandemForge's own note): direct or punched paths for about
80 to 90 % of pairs; the rest (symmetric NAT on both sides, carrier-grade NAT, UDP-blocked networks) need the relay.
That is why the relay is part of phase 1, not an afterthought.

## 4. Architecture: one connectivity agent at the edge

### 4.1 Why not five native implementations first

* **Nodes in the volunteer Docker setup cannot do it.** A node sits on internal networks only; its one way out is the
  gateway relay (`p2pegress` mode `gateway`, [egress-proxy.md](egress-proxy.md)), which accepts only HTTP `CONNECT` to
  the gateway's host and port. No UDP leaves the node container, by design (NIST SC-7). Hole punching from inside the
  node would mean opening that sandbox.
* **Gateways in four languages plus the decentralized TypeScript gateway** would each need STUN, QUIC, a relay client
  and the rendezvous protocol. QUIC support differs widely: mature in Go (quic-go) and Rust (quinn), usable in Python
  (aioquic), heavy in C++ (msquic or ngtcp2), and still experimental in Node.js's built-in `node:quic` (to be checked
  when that phase starts).
* Every copy is more code facing the internet to audit, fuzz and patch.

### 4.2 The agent

One Go program, called **`p2preach`** here (name open), built from the same module as `p2pegress` so it reuses its
address policy, rate limits and hardening. It has two modes:

```mermaid
flowchart LR
  subgraph Volunteer node host
    N["node (any of 5 languages)\nunchanged"] -- "CONNECT gw:8090\n(TLS inside)" --> RA["p2preach dial\n(was gateway-relay)"]
  end
  subgraph home ["Home gateway host, behind NAT"]
    RB["p2preach serve"] -- "TCP to 127.0.0.1:8090 / :8080" --> G["gateway (any language)\nunchanged"]
  end
  RA -- "1. LAN / public TCP" --> G
  RA == "2. QUIC over punched UDP" ==> RB
  RA -. "3. TCP via relay (TLS end to end)" .-> RL[("relay: public gateway or hub")]
  RL -. "outbound tunnel held by gateway" .-> RB
  RA -- "signed connect request" --> RZ[("rendezvous: directory or hub")]
  RB -- "long poll, outbound" --> RZ
  RA & RB -- "Binding" --> S[("STUN servers")]
```

* **`dial` mode** (node side, or any client): replaces the `gateway-relay` container's `gateway` mode. The node keeps
  sending `CONNECT <gateway>:8090` exactly as today; the agent picks the best path from the ladder and carries the TCP
  bytes over it. The node's own TLS (CA, `pin_sha256`, optional mTLS) runs end to end inside, so the agent never sees
  plaintext and never holds node or gateway secrets.
* **`serve` mode** (gateway or hub side): keeps an outbound session with one or more rendezvous services and relays,
  answers STUN-assisted connect requests, accepts QUIC streams and relay tunnels, and forwards each one as a plain TCP
  connection to the gateway's own listener on loopback (or on the Compose network). The gateway still terminates TLS.
* **Every language, no code change**: gateways and nodes in Go, Rust, Python, TypeScript and C++ keep their HTTPS
  clients and servers. The desktop app ships `p2preach` beside its Compose setup and for native (non-Docker) installs.
* **Native support later, where it pays**: the Go gateway and Go node (the defaults, ADR-025) may link the same
  package in-process to save a hop; other languages only if a measured need appears (phase 6).

### 4.3 Names and certificates through the agent

Nodes verify the gateway's certificate against its host name. Through the agent the node still dials the gateway's
configured name, so nothing changes for a gateway that has a name. For a gateway with no public name (the common case
at home), its address becomes a stable, key-derived name: `<gateway_id>.reach.p2p-ai.invalid` (`.invalid` never
resolves on the real internet, RFC 6761). The agent recognises the suffix and looks the gateway up by id; the desktop
app's local CA (ADR-025, point 4) adds that name to the gateway's certificate; the node's existing `pin_sha256` and the
gateway key pin from the join file still apply.

### 4.4 Rendezvous (signaling)

A **rendezvous** is a small HTTPS service that lets two agents swap candidates. It is a new endpoint on the existing
**discovery directory** and **federation hub** (so the gateway of gateways is the natural rendezvous for its members),
and any public gateway can offer one. It is listed in the gateway's signed advertisement, so a node learns where to
find the gateway the same way it learns the gateway's key.

1. `serve` registers: `POST /v1/reach/register` with a message signed by the gateway key (gateway id, nonce, expiry,
   relay it holds a tunnel with), then long-polls `GET /v1/reach/inbox` (outbound, so no open port).
2. `dial` sends `POST /v1/reach/connect`: target gateway id, its own candidates, a fresh nonce and expiry, signed by
   the node key (or an ephemeral key for anonymous public probes), capped in size.
3. The rendezvous queues it for that gateway. `serve` answers with its candidates in a message signed by the gateway
   key; the node checks that signature against the **pinned** gateway key before using any candidate.
4. Both sides punch (section 4.5). If nothing answers within about 3 s, the relay path (already being set up in
   parallel) carries the connection.

The rendezvous is not a trust anchor: it can drop or delay messages (denial of service, mitigated by listing several),
but it cannot forge candidates or redirect a node, because candidates are signed by the pinned key.

**As built (phase 2, 2026-11-17):** the gateway agent already holds an authenticated control channel to its relays
(phase 1), so the relay is the rendezvous: the dialer sends `PUNCH <gateway id>` and a signed-for offer over TLS to the
relay, the relay passes it on the control channel, and the gateway's signed answer comes back the same way
(`P2P-AI-Nodes/Go/internal/reach/punch.go`, [commands/p2preach.md](../commands/p2preach.md#hole-punching-a-direct-path-through-both-nats-phase-2-030)).
No new endpoint, no long poll and no new trust anchor: the dialer checks the answer against the gateway id it was asked
to reach (the hash of the key). The dialer's own offer is not signed (the node may be anonymous at that point); the
relay instead passes on only candidates from the address the offer came from. A `/v1/reach/*` rendezvous on
directories and hubs, for gateways that hold no relay tunnel, moves to phase 3 with hubs behind NAT.

**IPv6 direct path (rank 8, built 2026-11-23):** a host's own global IPv6 addresses (up to 2) are candidates on both
sides, next to the STUN and LAN ones, so two IPv6 hosts punch through their routers' stateful firewalls without NAT
(`interfaceCands` in `punch.go`). R4 is unchanged: the relay and the rendezvous still pass on only the dialer's public
candidate that its own connection came from, so the dialer's IPv6 address reaches the gateway only when it signals
over IPv6 (Go dials the first address of a dual-stack name first, usually IPv6). The gateway accepts at most one public
address per family, and "the same NAT" (which unlocks LAN candidates) looks at IPv4 only. Proof: the `ipv6` scenario
of the two-NAT test ([commands/punch-nat-e2e.md](../commands/punch-nat-e2e.md)). Limits: a dialer that reaches the
relay over IPv4 offers only IPv4 (its IPv6 address is dropped by R4); router mapping stays IPv4 (PCP over IPv6
pinholes is a possible follow-up).

**As built (phase 3b, 2026-11-17):** both paths exist, as Pheonix chose ("Both so there is fallbacks here"). The relay
still signals first; an HTTPS rendezvous is tried next, or alone when no relay is set. It runs as `p2preach
rendezvous`, on the Go gateway and hub (`GATEWAY_REACH_RENDEZVOUS=on`) and on the TypeScript directory
(`DIRECTORY_REACH_RENDEZVOUS=on`), all with one protocol and shared vectors. Differences from the plan above: the
registration is signed over the rendezvous host (not over a relay), so it cannot be replayed at another rendezvous; the
dialer's offer is not signed, as on the relay, and the rendezvous instead keeps only candidates from the dialer's own
address or private ones; the dialer waits up to 6 s. Specification and threat model:
[reach-rendezvous.md](reach-rendezvous.md). Proof with no relay at all, through two NATs, for both server
implementations: [PC run](../../HistoryTest/runs/2026-11-17_080321Z_reach_a773b6e/RUN.md).

### 4.5 STUN and hole punching

* One UDP socket per agent carries STUN and QUIC (quic-go's `Transport` can serve and dial on one socket), so the
  mapping STUN reports is the one peers punch through.
* STUN servers: the rendezvous and hub answer STUN Binding themselves (a few dozen lines; no extra service), plus an
  optional list of public servers. The default list is a question for Pheonix (Q2). At least two must agree on the
  mapped address; disagreement on the port means symmetric NAT and the agent goes straight to the relay.
* Punching: both sides send QUIC Initial packets (or small authenticated probe datagrams) to each candidate for up to
  5 s; the gateway's side is the QUIC server, the node's side the client. TLS 1.3 inside QUIC presents the gateway's
  certificate; with `GATEWAY_*` mTLS on, the node presents its client certificate as today.
* Keepalive every 15 s (QUIC PING), idle timeout 60 s, path migration off (a changed address reconnects through the
  ladder instead).
* **As built (phase 2):** the gateway agent's QUIC server presents a self-signed certificate made at start with the
  gateway's own Ed25519 key (the agent never holds the gateway's TLS key); the signed answer carries it and the dialer
  uses it as the only root with the relay name as server name, so verification stays on. Inside QUIC each stream
  carries one TCP connection, and the gateway's own TLS runs end to end in it, exactly as on the relay path. The
  relay hosts answer STUN on their own port (`p2preach relay --stun`, on by default). The dialer starts on the relay and
  upgrades in the background; it does not wait 3 s. Probes are 1-byte datagrams, not QUIC packets. Measured in the
  two-NAT container test: punch in 17 ms, symmetric NAT falls back cleanly. Found there: a NAT that accepts an early
  probe to itself keeps a connection-tracking entry for it and then remaps the punch (home routers drop such packets,
  so they are not affected); TTL-limited first probes would cover that case and are a follow-up.

### 4.6 Relay

A **relay** is a public host that forwards opaque bytes between a dialler and a gateway that holds an outbound tunnel
to it. It is a new opt-in role of `p2preach serve` on any gateway or hub with a public address
(`P2P_REACH_RELAY_OFFER`, off by default). This gives port forwarding a new value: a volunteer who forwards a port can
also help everyone behind NAT.

* The gateway keeps one outbound TLS control connection to each chosen relay. When a dialler arrives, the relay asks
  the gateway over the control connection to open a fresh outbound data connection, then splices the two TCP streams.
  No multiplexing library is needed (Go standard library).
* **As built (phase 1, 2026-11-16):** instead of reading the SNI of the node's ClientHello, every connection to the relay
  is TLS to the relay itself, and the dialler names the gateway in a first line inside it (`DIAL <gateway id> <port>`).
  The relay never parses the node's TLS, the gateway id and port are hidden from the path, and the gateway agent can
  map ports. Protocol and controls: `P2P-AI-Nodes/Go/internal/reach/relayproto.go`; usage:
  [commands/p2preach.md](../commands/p2preach.md). The registration key is the gateway's discovery key, so the relay
  name and the advert's id are the same (a delegated relay key is a TODO for gateways that keep that key offline).
* The relay reads only the gateway id. It cannot read or change the traffic (TLS end to end with pinned keys), and it forwards
  only to gateways that registered with a signed message, so it is not an open proxy (CWE-441).
* Quotas per gateway and per dialler address (connections, bytes per hour, idle time), a total cap, and an operator
  allow-list or deny-list of gateway ids.
* **Volunteer relays (built 2026-12-07):** `p2preach relay --self-signed` (and `GATEWAY_REACH_RELAY_OFFER=on` in the Go
  gateway, `setup.sh --offer-relay PORT` in Docker) need no public certificate: the relay prints a pinned URL
  `https://host:port/pin/<sha256 of its certificate>`, and every relay client accepts exactly that certificate.
  See [volunteer-relay.md](volunteer-relay.md).
* Optional standard TURN (RFC 8656, for example coturn) that an operator runs with credentials, for UDP-blocked
  networks where the relay's TCP 443 also fails. **Built 2026-12-07** (phase 7, Pheonix: "Both, lending first"):
  allocations are signed punch candidates, gateways may lend short-lived credentials to nodes, nodes may use their
  own TURN; see [turn-relay.md](turn-relay.md).

### 4.7 Auto-discovery and auto-connect stay the same

* The signed advertisement (ADR-021) gains an optional `reach` object: `mode` (`public`, `auto`), up to four rendezvous
  URLs, up to four relay URLs with their keys, and whether the gateway itself offers relay or rendezvous. Candidate
  addresses are **not** put in the advertisement (they change, and they reveal the home address to every reader).
* The node's latency probe (signed nonce) runs over whichever path the ladder picked, so a relayed gateway honestly
  ranks lower, and the existing hysteresis (20 ms and 25 %) keeps a node from flapping between paths.
* `discovery: auto` and open enrollment work unchanged; traversal only adds paths to the same gateway.
* **Rendezvous-only adverts (built 2026-12-07):** `reach` may list no relay when it lists rendezvous services and
  public STUN servers (`reach.stun`, new optional key); Go nodes then punch with no relay fallback. See
  [reach-rendezvous.md section 4.1](reach-rendezvous.md#41-rendezvous-only-adverts-no-relay).

### 4.8 The gateway of gateways (hub) and hubs behind NAT

* Members already dial the hub. A hub at home registers with relays like any gateway, so members and the site reach it
  through the ladder.
* Hubs are the default rendezvous and STUN responders for their members (the hub already knows its members' keys), and
  a public hub may offer relay. Nested hubs (ADR-024) each list their parent's rendezvous as a fallback.
* The decentralized TypeScript gateway and site sit behind `p2preach serve` like any gateway.

**As built (phase 3a, hubs behind NAT, 2026-11-17).** Members and the site always dial the hub, so a hub behind NAT
needs only two things:

* **At the hub:** `p2preach serve` next to it, with the hub's own reach key, forwarding the member port (8443) and
  nothing else. The hub's certificate also holds its relay name.
* **At each member:** a hub URL with the relay name, `https://<hub id>.reach.p2p-ai.invalid:8443`, plus a CONNECT
  proxy setting for the hub link only:
  * `GATEWAY_FEDERATION_PROXY` for Go members;
  * `DGW_FEDERATION_PROXY` for TypeScript members;
  * `DGW_HUB_PROXY` for the Federation Hub site's admin and pool calls.

  The proxy is the reach sidecar, `p2pegress` in gateway mode with the hub's relay name as its only target. The
  member's TLS to the hub runs inside the tunnel, verified as before (CA, pin, client certificate) for the relay name.
  The proxy and the relay see ciphertext only. After the first link the sidecar tries a hole punch, so later links
  may go directly over QUIC.

No new protocol was needed. A public hub that wants to be its members' relay runs `p2preach relay` beside it. Nested
hubs are members of their parent and use the same settings.

Test: `scripts/p2p.py docker-federation --via-reach` (`deploy/compose.federation-reach.yml`) puts the hub behind one
NAT and both members behind another. Approval, trust, routing, revocation and a hub restart all pass with every
member link going through the relay. In the first PC run the punch also succeeded (7 ms) and one link was carried
over QUIC.

### 4.9 What users and operators see (desktop app)

**Built 2026-11-17 (v1):** the "Can others reach me?" check (with public STUN opt-in and the address on click), the
setup's relays and rendezvous, and each agent's relay, rendezvous, punch and path state read from its log. See
[desktop-app.md](desktop-app.md) and [desktop-app-core.md](desktop-app-core.md). **Built 2026-11-23 (5b):** per
link (each gateway the node reached) the path, round trip, bytes, since when and last upgrade attempt, from the
dialer's `p2preach dial ... rtt_ms=<n> ... gateway=<id>` lines. "LAN" is told apart from "direct" since 2026-12-12
(`net=lan`, [reach-mode.md](reach-mode.md)).
**Built 2026-12-07 (5b operator statistics):** the "Relay you offer" panel adds quota hits (requests refused at a
rate, size or busy limit) and the 20 busiest gateways by bytes, from the `reach-relay` log; the new panel **Services
this gateway runs for others** reads `GET /v1/admin/reach/stats` (gateway `reach_stats.go`), the gateway's own counts
for its in-process relay (`GATEWAY_REACH_RELAY_OFFER`) and its rendezvous (`GATEWAY_REACH_RENDEZVOUS`): outcomes,
quota hits, bytes, live registrations and the busiest gateway ids. Counts and gateway ids only; no addresses. The
settings below already exist in other places: STUN choice and the offered relay on the Setup page (Connectivity
group), router mapping as `GATEWAY_REACH_SERVE_PORTMAP` on the Gateway settings page. **Built 2026-12-12 (PRC-B-38):**
the combined reach mode switch, `GATEWAY_REACH_MODE` and node.json `reach_mode` (auto, public, off; a ceiling that only
turns settings off), shown on the Connectivity page, and "LAN" told apart from "direct" in the per-link table (dialer
field `net=lan|wan`); see [reach-mode.md](reach-mode.md).

A **Connectivity** panel in both views of the desktop app (ties into the "what is going on in the background" ideas):

* "Can others reach me?": NAT type (open, cone, symmetric, no UDP), public address shown only on click, router mapping
  available or not.
* Per link: path in use (LAN, direct, punched, relayed via X), round trip, bytes, since when, last upgrade attempt.
* For relay and rendezvous operators: tunnels held, connections and bytes per gateway, quota hits.
* Settings: `reach` mode (Auto, recommended; Public address only; Off), opt-in router mapping, opt-in "help others:
  offer relay", extra STUN servers.

## 5. How it is secure

### 5.1 Threat model (STRIDE)

| # | Threat | Control | Standard |
|---|---|---|---|
| R1 | A rendezvous, relay or on-path attacker impersonates a gateway | TLS 1.3 end to end on every path with the node's existing CA, host name and `pin_sha256` checks; candidates accepted only when signed by the pinned gateway key; enrollment token and Ed25519 challenge unchanged | NIST IA-3, SC-8, SC-23; CWE-295, CWE-345 |
| R2 | A relay or rendezvous reads or changes traffic | It never holds a TLS key; it forwards ciphertext. Relay sees SNI (the gateway id), timing and sizes only | NIST SC-8, SC-28; CWE-319 |
| R3 | Traversal used to gain trust | Traversal is transport only; a node reached through any path is enrolled and trusted exactly as today (`public` when found by discovery) | ADR-021; NIST AC-6; CWE-807 |
| R4 | Forged or replayed connect requests make a gateway punch towards victims (UDP reflection) | Requests signed, nonce plus 60 s expiry, replay cache; at most 8 candidates, public or same-LAN addresses only (the `p2pegress` address policy: no loopback, link-local, metadata or multicast); punch packets capped (count, rate, 5 s); QUIC's own anti-amplification (3x until validated) | CWE-918, CWE-406, CWE-294; NIST SC-5 |
| R5 | Relay abused as an open proxy | Forwards only to gateways registered with a signed message; no destination chosen by the dialler; no plain-text CONNECT | CWE-441; NIST SC-7 |
| R6 | Relay or rendezvous exhausted (DoS) | Per-gateway and per-address quotas, total caps, bounded queues and long-poll counts, idle timeouts; QUIC Retry for address validation | CWE-400, CWE-770; NIST SC-5 |
| R7 | A lying STUN server | At most a failed or slower connection: candidates go only into signed messages and every path still ends in the pinned TLS check; two servers must agree; our own STUN responders preferred | CWE-345 |
| R8 | Privacy: home IP addresses exposed | Candidates go only to the rendezvous and the one peer that asked, never into advertisements or logs; public STUN servers see the IP (operators can use only project-run ones, Q2); relays hide the gateway's IP from nodes | NIST AC-21, AU-9; CWE-200, CWE-532 |
| R9 | Router mapping opens the home network | PCP or NAT-PMP only for the agent's own ports (the UDP punch socket and, with phase 4b `--punch-tcp`, the agent's own TLS-over-TCP listener on the same number; never a gateway port), short leases renewed and deleted on exit, opt-in; UPnP-IGD off unless chosen (many router UPnP stacks have had security flaws) | NIST CM-7, SC-7 |
| R10 | Attacks on the QUIC and STUN parsers | quic-go pinned and kept current (several past DoS and panic advisories, section 7); STUN codec bounded and fuzzed; the agent runs as its own UID with no capabilities, read-only root, memory and PID limits like `gateway-relay` today | CWE-20, CWE-120, CWE-400; CIS Docker 5.x; NIST SI-2, SI-10 |
| R11 | Sybil relays or rendezvous collect metadata | Operators choose relays (advertised list plus local allow-list); diallers prefer the gateway's own listed relays; metadata exposure documented | NIST SA-9 |
| R12 | Downgrade to a weaker path to strip protection | No path skips TLS; insecure HTTP stays refused off loopback (`GATEWAY_ALLOW_INSECURE_HTTP` is not honoured by the agent) | CWE-757, CWE-319 |

### 5.2 Other controls

* **FIPS**: QUIC uses Go's `crypto/tls`; in FIPS builds (`GOFIPS140`) the agent offers only TLS 1.3 AES-GCM suites and
  P-256/X25519 per the module's approved list. The signed rendezvous messages reuse Ed25519, which FIPS 186-5 allows.
  Note: TandemForge's ChaCha20-Poly1305 frames are not FIPS-approved; interop (section 9) goes through TLS 1.3.
* **Logging**: path changes, relay and rendezvous registrations and refusals are logged with gateway ids and reasons;
  IP addresses are truncated (/24 and /48) unless debug logging is on (CWE-532, NIST AU-3).
* **Post-quantum**: TLS 1.3 in Go already prefers the X25519MLKEM768 hybrid key exchange where both sides support it
  (FIPS 203). Corrected 2026-12-22 (SHP-N3): "where both sides support it" was not checked or shown anywhere, so this did
  not cover every path: a gateway or program built without the hybrid got a classical session and nobody saw it. Now each
  session names its key exchange and `--require-post-quantum on` refuses a classical one
  ([reach-post-quantum.md](reach-post-quantum.md)).
* **No new trust anchor**: no hard-coded rendezvous, relay or STUN server is required; a project default list would be
  an opt-in preset, as for directories (ADR-021, ADR-024 O4).

## 6. Phased rollout per language

Each phase is a small PR series with tests archived in `HistoryTest/`. Nothing starts before Pheonix approves.

| Phase | What | Go gateway | Go node | Other nodes (Rust, Python, TS, C++) | Other gateways (Python, Rust, TS, decentralized TS) | Hub |
|---|---|---|---|---|---|---|
| **0** Protocol | `reach` advert fields, rendezvous messages, test vectors in `protocol/` and `decentralized/protocol/vectors/`; NAT self-test (STUN client) in the agent and the desktop Connectivity panel (read-only) | advert fields | parse fields | parse fields (vectors) | parse fields where they advertise | - |
| **1** Relay | `p2preach` with `dial` (relay and direct TCP) and `serve` (relay tunnel); relay role; `.reach.p2p-ai.invalid` names in the local CA; volunteer and peer-node Compose use it instead of `gateway-relay` | via agent | via agent | **via agent, no code change** | **via agent, no code change** | via agent |
| **2** Rendezvous and hole punching (**built 2026-11-17**, signaling over the relay; the directory and hub endpoint moved to phase 3) | rendezvous endpoint on directory and hub; STUN responder; QUIC punching in the agent (adds quic-go) | via agent | via agent | via agent | via agent | rendezvous host |
| **3** Federation (**3a hubs behind NAT and 3b the rendezvous built 2026-11-17**: hub-link proxy settings, the two-NAT federation test, `/v1/reach/*` on `p2preach`, the Go hub and the directory, the no-relay two-NAT test) | the `/v1/reach/*` rendezvous on directories and hubs (from phase 2); member to hub over the ladder; hubs behind NAT; nested hubs use parent rendezvous; Compose test with two NATed gateways (Docker networks with masquerade) | yes | - | - | - | yes |
| **4** Router mapping (opt-in) (**built 2026-11-17**: `p2preach serve --portmap`, [reach-portmap.md](reach-portmap.md); the volunteer Docker setup waits for the native agent. **4b built 2026-11-23**: `--punch-tcp`, a TLS-over-TCP direct path on the agent's own port, mapped on the router too, for dialers whose network blocks UDP; it maps the agent's listener rather than the gateway's node port, so R9 holds and the dialer can verify the gateway key before forwarding, [reach-portmap.md section 2.1](reach-portmap.md#21-the-tcp-direct-path-phase-4b---punch-tcp)) | PCP and NAT-PMP in the agent; UPnP-IGD only if Q4 says so (Q4a: not built) | via agent | - | - | via agent | via agent |
| **5** Desktop app (**v1 built 2026-11-17**: the Connectivity page with the NAT check, this setup's relays and rendezvous, and the agents' state, [desktop-app.md](desktop-app.md); per-link stats, operator stats and the settings switch wait for the native agent) | full Connectivity panel, relay-offer switch, reach settings | - | - | - | - | - |
| **2b** Native Python dial (**built 2026-11-17**: the relay path in the Python node, `reach.relays`, and the direct QUIC path with aioquic, `reach.punch`, interop with the Go agent through two real NATs; [python-node-reach.md](python-node-reach.md)) | wanted by the TandemForge interop thread (Pheonix, D8 "both", 2026-11-16): a Python `dial` side in the Python node, reusing TandemForge's `rooms/stun.py` punching, with TLS over QUIC through aioquic; TandemForge ships `p2preach` until then | - | - | Python: yes | - | - |
| **6** Native (optional) (**built 2026-12-07** for the Go node, Go gateway and hub and the desktop Built-in engine: node.json `reach`, discovery probes through advert relays, `GATEWAY_REACH_SERVE`, [native-reach.md](native-reach.md)) | link the agent package into the Go gateway and Go node to save a hop; other languages only if a measured need appears (Rust: quinn; Python: aioquic; C++: msquic or ngtcp2; TS: when `node:quic` is stable) | in-process | in-process | optional | optional | in-process |
| **7** Optional TURN, LAN mDNS (both built 2026-12-07: [turn-relay.md](turn-relay.md), [lan-discovery.md](lan-discovery.md)) | operator-supplied TURN for UDP-blocked networks; mDNS for LAN discovery | via agent | via agent | via agent | via agent | via agent |
| **8** TandemForge interop | TandemForge embeds the Python node and uses the agent from phase 1; a native Python `dial` side right after phase 2 if wanted (section 9) | | | | | |

Phase 1 alone removes port forwarding for every gateway and hub in every language (at relay speed). Phase 2 makes most
connections direct.

## 7. Dependencies

The design PR added nothing; phase 2 (2026-11-17) added quic-go and, through it, three `golang.org/x` modules, raised
to their latest versions so that no known advisory applies (govulncheck had listed 11 in the versions quic-go asks
for, none reachable from our code):

| Name | Version | Purpose | Phase | CVE check |
|---|---|---|---|---|
| `github.com/quic-go/quic-go` | v0.65.0 (latest on proxy.golang.org, published 2026-11-03), **added 2026-11-17** | QUIC transport in the agent | 2 | Re-checked 2026-11-17: OSV.dev no advisory for v0.65.0, govulncheck clean, CISA KEV (catalog 2026.11.13) no entry. OSV.dev 2026-11-16: no advisory affects v0.65.0. Eight past advisories, all fixed in earlier versions, mostly DoS and panics (CVE-2023-46239, CVE-2023-49295, CVE-2024-22189, CVE-2024-53259, CVE-2025-29785, CVE-2025-59530, CVE-2025-64702, CVE-2026-40898, the last fixed in 0.59.1). Not in CISA KEV (catalog 2026.11.13). Re-check when the phase starts |
| `golang.org/x/crypto`, `x/net`, `x/sys` | v0.59.0, v0.62.0, v0.50.0, **added 2026-11-17** (indirect, through quic-go) | crypto helpers, UDP options | 2 | 2026-11-17: OSV.dev no advisory for these versions; govulncheck clean |
| STUN codec | standard library | Binding request and response, XOR-MAPPED-ADDRESS | 0 | none (own code, fuzzed; `pion/stun` is the fallback if Pheonix prefers a library) |
| PCP / NAT-PMP client | standard library (`internal/reach/portmap.go`, **built 2026-11-17**) | router mapping | 4 | none; the e2e test's miniupnpd 2.3.10-r0 (TEST ONLY) checked on OSV.dev and KEV, see [reach-portmap.md](reach-portmap.md#5-dependencies) |

Everything else (TLS, Ed25519, HTTP, JSON) is the Go standard library already used by `p2pegress`. The agent's HTTP/3
module (`quic-go/http3`) is **not** needed: the agent carries raw TCP streams over QUIC streams, so the QPACK-related
advisories above do not apply to it.

Evidence: [HistoryTest run](../../HistoryTest/runs/2026-11-16_151904Z_reach-design_66e7b44/RUN.md) (verdict pass; see section 8).

## 8. Test evidence and planned tests

Design only: the one run archived for this PR is the dependency lookup in section 7:
[2026-11-16_151904Z_reach-design_66e7b44](../../HistoryTest/runs/2026-11-16_151904Z_reach-design_66e7b44/RUN.md), pass.

Planned per phase: STUN and rendezvous codec vectors shared by all languages; fuzz tests for the STUN codec, rendezvous
messages and the relay SNI reader; a Compose test with two gateways and nodes behind masquerading Docker networks
(cone and symmetric NAT simulated with `iptables` in a test-only router container), checking that each pair connects,
which path it took, and that a forged candidate, a replayed request, an unregistered relay target and a wrong pin are
all refused; the existing node conformance suite run through the agent for all five nodes; a PC run between the
Windows PC and a cloud host.

## 9. Interoperability with TandemForge (later)

Pheonix also wants TandemForge to act as a node (and connect to gateways and hubs). The TandemForge interop thread plans
to embed the Python node (`p2pnode`) in TandemForge, so TandemForge uses whatever the Python node uses. This design fits
that plan:

* **The node HTTP API stays exactly as it is** (hello, auth, heartbeat, signed envelopes, events). Traversal only
  changes how the TCP bytes travel.
* **The Python node is covered through `p2preach dial`** plus the Python node's `gateway_dial` setting (added
  2026-11-16, NODE-SPEC section 10). `dial` is a plain loopback forwarder, not a CONNECT proxy, so the node points its
  gateway TCP at it and keeps TLS to the relay name. TandemForge ships the agent beside the app (built in TandemForge
  phase 3, [tandemforge-interop.md](tandemforge-interop.md)). *Corrected 2026-11-16: this line first said `dial` was a
  CONNECT proxy and that no node change was needed.*
* **If TandemForge should not ship an extra binary**, a native Python `dial` side moves forward from phase 6 to right
  after phase 2. It would reuse TandemForge's tested STUN classification, candidate gathering, keepalive and punching
  logic (`rooms/stun.py`, `rooms/transport.py`), and carry the node's TLS stream over QUIC with aioquic instead of
  TandemForge's own frame format, so the gateway side stays one implementation and FIPS-capable.
* TandemForge's own room traffic keeps its UDP protocol and Nostr signaling. The sandbox, command allow-list and file
  scope work Pheonix described for TandemForge is a separate design (the TandemForge interop thread).

## 10. Decisions for Pheonix

**Answered 2026-11-16: "Go with recommendations".** Every question below is decided on its option (a).

1. **Q1, order of paths.** (a, recommended) Race all paths and use the fastest, so a forwarded port wins when present
   but nobody is asked to set one up. (b) Use traversal first and the forwarded port only when traversal fails.
2. **Q2, STUN servers.** (a, recommended) Our rendezvous and hubs answer STUN themselves; public servers (Google,
   Cloudflare) are an optional, off-by-default list. (b) Use the public servers by default, as TandemForge does (works
   on day one with no project server, but those operators see every volunteer's IP address).
3. **Q3, signaling.** (a, recommended) Rendezvous on our directories and hubs. (b) Public Nostr relays like
   TandemForge (no server of ours, but free relays drop and throttle events, and a new crypto dependency).
4. **Q4, router mapping.** (a, recommended) PCP and NAT-PMP, opt-in, phase 4. (b) Also UPnP-IGD, opt-in. (c) None.
5. **Q5, relay hosts.** (a, recommended) Any public gateway or hub may opt in to relay, with quotas; operators choose
   which relays they use. (b) Only relays the project runs. (c) Also standard TURN servers now.
6. **Q6, where the code lives.** (a, recommended) One Go agent at the edge for every language, native support later
   only for Go. (b) Native implementations in every gateway and node language from the start (much more work and
   attack surface, and the sandboxed volunteer nodes would still need the agent).
7. **Q7, first phases.** (a, recommended) Phases 0 and 1 (relay: no port forwarding anywhere) first, then 2 (direct
   paths). (b) Phases 0 to 2 together.

## 11. Limitations and known risks

* A relay costs its operator bandwidth; volunteers offering relays need clear quotas and a usage view.
* Relays and rendezvous services learn who talks to whom and when (metadata), not what.
* Symmetric NAT on both sides, and networks that block UDP, always use the relay. Since phase 4 one symmetric side
  is fine when the gateway's router maps its port (`--portmap`), as the `portmap` test scenario shows.
* Hole punching depends on NAT behaviour that varies by router; the 80 to 90 % figure is still an estimate: the
  container test proves the mechanism (cone NATs punch, symmetric NATs fall back), not the share of real routers.
* A NAT that accepts unsolicited packets to itself can remap the punch (connection-tracking collision); such pairs
  stay on the relay until TTL-limited first probes are added.
* The `.invalid` name scheme needs the gateway certificate to carry that name; gateways using a public CA certificate
  without it are reachable only through their public name or with a node pin.
* Mobile (phone) nodes are out of scope here.

## 12. Troubleshooting (planned behaviour)

| Symptom | Meaning | Fix |
|---|---|---|
| Connectivity panel says "symmetric NAT" | punching will not work from this network | nothing to do: the relay is used automatically; or forward one port |
| "No relay reachable" | every listed relay refused or is down | add a relay in settings, or ask a public gateway operator to offer one |
| Node connects but stays "relayed" | punching failed for this pair | check that UDP is not blocked by a firewall; the agent keeps retrying every few minutes |
| "Candidate signature mismatch" | the gateway's key does not match the pinned key | the join file is stale or someone is impersonating the gateway: re-import the join file from the gateway's own app |
