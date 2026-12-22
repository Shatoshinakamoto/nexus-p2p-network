# Reach mode switch and LAN paths in link statistics (ADR-026 section 4.9, PRC-B-38)

Added 2026-12-12. Design: [nat-traversal-design.md](nat-traversal-design.md) section 4.9 ("Settings: `reach` mode
(Auto, recommended; Public address only; Off)" and "Per link: path in use (LAN, direct, punched, relayed via X)").
Roadmap row: PRC-B-38 in [PARTIAL-ROW-CLOSURE-2026-12-12-B.md](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md).
Related: [native-reach.md](native-reach.md), [lan-discovery.md](lan-discovery.md), [turn-relay.md](turn-relay.md),
[volunteer-relay.md](volunteer-relay.md), [desktop-app.md](desktop-app.md).

## 1. Overview

The NAT traversal work built every path of the connectivity ladder (LAN discovery over mDNS, router mapping, hole
punching, relays, operator-run TURN, the in-process agent and the operator statistics). Two pieces of the design's
section 4.9 were still missing:

1. **One reach mode switch.** The reach features were spread over about 30 `GATEWAY_REACH_*` and
   `GATEWAY_DISCOVERY_*` settings and the node's `reach` blocks. There was no single place to say "this gateway is
   reached at its own address only" or "no NAT traversal at all".
2. **"LAN" as its own path.** The per-link table showed "Direct (punched QUIC)" both for a punch across the internet
   and for a connection to a gateway in the same house.

| Side | Setting | Values |
|---|---|---|
| Go gateway or hub | `GATEWAY_REACH_MODE` (also on the gateway's admin settings page and the desktop **Gateway settings** page) | `auto` (default) \| `public` \| `off` |
| Go node | node.json `"reach_mode"` | `auto` (default, also when absent) \| `public` \| `off` |

| Mode | Gateway | Node |
|---|---|---|
| `auto` | every reach setting as configured (exactly the behaviour before this change) | the same |
| `public` | the in-process agent (`GATEWAY_REACH_SERVE`: relay tunnel, punching, TURN, router mapping) is off and the signed advert names no relays, rendezvous or STUN servers (`GATEWAY_DISCOVERY_REACH_*`). LAN discovery, the offered relay and the rendezvous keep their own switches | the `reach` blocks of the main gateway and every upstream are dropped; discovery skips gateways reachable only through a relay (a relay-name attach URL) unless found on the LAN; a relay-name `gateway_url` is refused at start |
| `off` | as `public`, and also `GATEWAY_DISCOVERY_LAN`, `GATEWAY_REACH_RELAY_OFFER` and `GATEWAY_REACH_RENDEZVOUS` off | as `public`, and also `discovery_lan` off |

The mode is a **ceiling**: it only turns settings off, never on. Turning it down is always the safe direction. One
key of the node's `reach` block stays in force under every mode: `require_post_quantum` (2026-12-22). It is a check of the
gateway connection, not a way to reach the gateway, so dropping it would weaken the node
([reach-post-quantum.md](reach-post-quantum.md)).

## 2. How it works

```mermaid
flowchart LR
  E[GATEWAY_* environment] --> P[parseEnv]
  P --> M{GATEWAY_REACH_MODE}
  M -- auto --> V[Validate, start]
  M -- public/off --> C[applyReachMode: clear settings, list their names] --> V
  V --> L[one start log line: reach mode X turned off A,B]
  V --> S[GET /v1/admin/reach/stats: mode, mode_off]
  S --> D[desktop Connectivity page: Reach mode row]
```

* **Gateway** (`P2P-AI-Gateways/Go/internal/gateway/reach_mode.go`): `parseReachMode` allow-lists the value;
  `applyReachMode` runs once in `parseEnv` right after the reach settings are read, so `Validate`, the admin config
  wizard (`/v1/admin/config/validate`) and every start function see only the effective settings. The names of the
  settings it cleared go to `Config.ReachModeOff`, one start log line, and `GET /v1/admin/reach/stats` (`mode`,
  `mode_off`). The setting is in the admin settings schema (`admin_ui.go`), so the desktop Gateway settings page
  offers it as a choice of three and checks it with the gateway's own rules before saving.
* **Node** (`P2P-AI-Nodes/Go/internal/node/reach_mode.go`): `applyReachMode` runs first in `ParseConfig`;
  `applyUpstreamReachMode` also runs on `upstreams_file`, which is read later. `Discover` rejects relay-only adverts
  with the reason `reached only through a relay (reach_mode public)`. `LoadConfig` logs the turned-off keys once.
* **LAN paths** (`P2P-AI-Nodes/Go/internal/reach/netscope.go`): `AddrScope` classifies the remote address of an
  established direct path: private (RFC 1918, RFC 4193), link-local or loopback is `lan`; everything else, carrier-grade
  NAT space (100.64.0.0/10), TURN paths and relayed connections is `wan`. The dialer appends `net=lan|wan` to its log
  lines:

  ```
  reach dial kind=punch gateway=<40 hex> outcome=ok path=quic|tcp|turn ms=<n> net=lan|wan
  p2preach dial outcome=ok path=quic|tcp|turn|relay rtt_ms=<n> bytes_up=<n> bytes_down=<n> ms=<n> gateway=<40 hex> net=lan|wan
  ```

  The new field comes last, so every older reader (the desktop before this change, `scripts/punch_nat_e2e.py`) still
  matches. The desktop core (`P2P-AI-Desktop/core/src/connectivity.rs`) sets `LinkStats.lan` only for the exact word
  `lan` on a direct line, and clears it on a relayed one; the page shows **LAN (direct, QUIC)** or **LAN (direct, TLS
  over TCP)**.

## 3. How it is secure

Threat model (STRIDE): a wrong or tampered setting that opens more than the operator wants (elevation, information
disclosure); a log or page that leaks addresses (information disclosure); hostile text in the admin answer (tampering).

| Control | Where | Standard |
|---|---|---|
| Allow-list of three words; any other value is a start error (a typo like `of` never means `auto`) | `parseReachMode`, node `applyReachMode` | NIST CM-6, CWE-20, CWE-1287 |
| The mode only clears settings; it can never open a port, start a tunnel or send a multicast question | both `applyReachMode` | NIST CM-7, SC-7 |
| `auto` is byte-for-byte the old behaviour, so upgrading changes nothing | tests `TestReachModeAutoKeepsEverything`, `TestReachModeNeverEnables` | CWE-1188 |
| The advert stops naming relays the gateway no longer holds a tunnel on | gateway `applyReachMode` | CWE-441 |
| A relay-name gateway URL under `public`/`off` is refused, not dialled some other way | node `applyReachMode` | CWE-636 |
| Turned-off settings are logged and shown by name, never by value | `logReachMode`, `/v1/admin/reach/stats` | NIST AU-12, CWE-200, CWE-532 |
| `net=` is a fixed word, never the address; LAN marking is display-only and changes no path choice or check | `netscope.go`, `relaycmds.go` | CWE-532 |
| The desktop keeps only `auto`/`public`/`off` and `GATEWAY_*` names; React renders them as text | `reach_ops.rs`, `Connectivity.tsx` | CWE-20, CWE-79 |
| The admin route stays admin-only (and `admin_observe` with scoped keys) | `admin_scopes.go` (unchanged) | NIST AC-3, AC-6 |

## 4. How to use it

Gateway, reached only at its own public address (a VPS with a public IP, or forwarded ports):

```bash
GATEWAY_REACH_MODE=public   # in deploy/volunteer/gateway-settings.env or the desktop Gateway settings page
```

The start log then says, for example, `gateway: reach mode public turned off GATEWAY_REACH_SERVE,GATEWAY_DISCOVERY_REACH_RELAYS`.
With advertising on, the advert now needs `GATEWAY_DISCOVERY_PUBLIC_URL` and `_ATTACH_URL` (the relay name is gone).

No NAT traversal at all (a lab, a locked-down host):

```bash
GATEWAY_REACH_MODE=off
```

Node, joining only gateways it can reach at their own address:

```json
{ "node_name": "n1", "discovery": "auto", "discovery_directories": ["https://dir.example.org"], "reach_mode": "public" }
```

Check the effect: desktop **Connectivity** page, panel **Services this gateway runs for others**, button **Read
statistics**: the **Reach mode** row and **Turned off by it**. Per-link LAN paths show in the node's **Links** table.

## 5. Dependencies

None added. Standard library only (Go `net/netip`, Rust `serde`, already used). CVE check: no dependency changed, so no
new lookup was needed (2026-12-12).

## 6. Limitations and known risks

* Go gateway and Go node only; the other nodes are deprecated (ADR-034) and get no new features.
* `public` on a gateway that really sits behind NAT makes it unreachable from outside its LAN: that is the meaning of
  the mode, and the start log names what it turned off.
* LAN classification is by address only: a VPN that hands out private addresses (for example a WireGuard mesh) shows as
  LAN. It is a label, not a security decision.
* `LinkStats.lan` reflects the latest direct connection only.
* Python node reach (`reach.py`) has no `reach_mode`; set its `reach` block empty instead.
* Two-machine check on a real LAN (a node joining a LAN gateway shows "LAN" on the Connectivity page) is a PC item:
  `PRC-B-38-PC` in [PARTIAL-ROW-CLOSURE-2026-12-12-B.md](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `GATEWAY_REACH_MODE must be auto, public or off` | typo; use one of the three words |
| `reach_mode public: gateway_url is a relay name ...` | the node points at `https://<id>.reach.p2p-ai.invalid`; use the gateway's own address or `reach_mode auto` |
| Discovery lists `reached only through a relay (reach_mode public)` | that gateway is behind NAT without a public address; use `auto` to join it |
| Advert validation fails after `public` | set `GATEWAY_DISCOVERY_PUBLIC_URL` and `_ATTACH_URL`: the relay name is no longer advertised |
| Links show "Direct" for a LAN gateway | the dialer is older than 2026-12-12 (no `net=`), or the connection was relayed |

## 8. Test evidence

See the HistoryTest runs linked from `docs/CHANGELOG.md` (2026-12-12, reach mode): gateway tests
`TestReachMode*` and the full `go test ./internal/gateway`, node `go test ./internal/node ./internal/reach ./cmd/p2preach`,
desktop `cargo test` (connectivity, reach_ops) and `ui-smoke.mjs`.
