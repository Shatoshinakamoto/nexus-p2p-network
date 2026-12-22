# Relay dial allow-list (SHP-N2)

Status: **built 2026-12-22** in the Go relay (`P2P-AI-Nodes/Go/internal/reach`, `p2preach relay|serve|dial|keygen`)
and in the Go gateway (volunteer relay and in-process agent, section 4.1).
Plan row SHP-N2 of [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7. Concept from
Sheprd's blind relay (Apache-2.0), ideas only, no code copied (credited in `CREDITS.md`). **Off by default.**

Related: [nat-traversal-design.md](nat-traversal-design.md) (the relay protocol, ADR-026),
[volunteer-relay.md](volunteer-relay.md), [turn-relay.md](turn-relay.md), [reach-rendezvous.md](reach-rendezvous.md),
[commands/p2preach.md](../commands/p2preach.md).

## 1. Overview

The relay lets a gateway or node behind NAT be reached without an open port. Until now any dialer that knew a
gateway's id could ask the relay for a stream to it; the gateway's own TLS and approval rules then decided. For a
personal fleet ("my machines") that is too much: a stranger can learn that the machine is online and can load it with
connection attempts.

With the dial allow-list mode a relay becomes a **blind, closed door**:

* A node registers under the **SHA-256 of its Ed25519 public key** (its *route*) and gives the relay the public keys
  of the devices allowed to dial it (at most 64).
* A dialer proves it holds its key by signing a relay-issued nonce. A key that is not on the list hears **"offline"**,
  exactly as if the node were not registered at all.
* Removing a device from the list **ends its live sessions at once**.
* The relay keeps **no accounts and no files**: every list lives in memory and goes away with the node's control channel.
* Caps per source address, per route, on bandwidth and on idle time; counters with **no address, key, route or payload**.

## 2. How it works

```mermaid
sequenceDiagram
  participant G as Node / gateway agent (serve --dial-allow)
  participant R as Relay (--dial-allow-list on)
  participant D as Listed device (dial --dialer-key-file)
  participant X as Unlisted dialer
  G->>R: TUNNEL, R: challenge {nonce, relay, dial_allow: true}
  G->>R: register {gateway_id, public_key, sig(nonce, relay, id)}
  R-->>G: ok   (route = SHA-256(public_key), allow-list empty = nobody)
  G->>R: allow {keys: [device keys, at most 64]}
  D->>R: DIALK <route> <port>, R: challenge {nonce, relay}
  D->>R: dial {public_key, sig(nonce, relay, route, port)}
  R->>G: connect {id, port}   (only for a listed key)
  G->>R: DATA <id>
  R-->>D: OK, then the device's own TLS end to end to the node
  X->>R: DIALK <route> <port>, dial {its key, valid sig}
  R-->>X: ERR offline   (same answer as for an absent route, the node never hears of it)
  G->>R: allow {keys without D}
  R--xD: live stream closed at once
```

1. **Mode.** `p2preach relay --dial-allow-list on` (or `P2P_REACH_RELAY_DIAL_ALLOWLIST=on`). The relay's registration
   challenge then carries `"dial_allow": true`.
2. **Registration.** Unchanged (Ed25519 signature over the relay's nonce and name, `relayproto.go`). The relay derives
   the route `hex(SHA-256(public key))` (64 hex) and starts with an **empty list** (deny by default).
3. **List.** The agent sends `{"t":"allow","keys":[...]}` on its control channel right after registering and again on
   every change (`serve --dial-allow FILE`, re-read on `SIGHUP`; library: `DialAllowList.Set`). Keys are canonical
   base64 of 32 bytes; at most 64; a bad list ends the registration (fail closed).
4. **Dial.** `DIALK <route> <port>`; the relay answers with a fresh 256-bit nonce challenge; the dialer signs
   `P2PREACH-DIAL-V1\n<nonce>\n<relay name>\n<route>\n<port>`. The relay checks the proof first, then makes **one
   lookup** under one lock: route present **and** key listed. Anything else is `ERR offline`.
5. **Splice.** For a listed key the relay sends `connect` to the node, waits for its `DATA` connection and splices the
   two streams through the route's bandwidth budget. The relay sees ciphertext only.
6. **Revocation.** A new list is compared with the live sessions of the route; sessions of removed keys are closed
   (both sides) before the relay reads the next control message. A route whose control channel ends (and is not
   replaced by the same key registering again) drops its list and closes every live session.
7. **Anonymous verbs.** In this mode `DIAL` answers `ERR no_gateway` and `PUNCH` answers `no_gateway` for every id,
   registered or not, so neither can be used to get around the list or to learn whether a node is online.

Code: `internal/reach/relayallow.go` (mode, proof, list, caps, metrics, `Dialer.DialDevice`),
`relayserver.go` (registration, routing, refusals), `relayproto.go` (messages), `tunnel.go` (`TunnelConfig.DialAllow`),
`cmd/p2preach/relaycmds.go` (flags).

## 3. How it is secure

Threat model (STRIDE): an internet attacker who knows or guesses a node's route or id (information disclosure:
"is it online?"; denial of service: load the node with dials), a dialer replaying another device's proof
(spoofing), a device that was removed (elevation: keeps access), a semi-trusted relay operator (information
disclosure from logs and counters), a gateway agent talking to an older or misconfigured relay (tampering by
downgrade).

| Threat | Control | Standard |
|---|---|---|
| Stranger learns whether the node is online | Absent route and unlisted key both answer `ERR offline` after the same steps (rate check, nonce, proof check, one map lookup under the same lock); `busy`/`timeout` exist only for listed keys; the node never hears of unlisted dials; anonymous `DIAL`/`PUNCH` answer as for an absent gateway | CWE-203, CWE-204, CWE-208, CWE-200 |
| Forged or replayed dial proof | Ed25519 (stdlib) signature over a fresh 256-bit `crypto/rand` nonce, the relay's own name, the route and the port; strict message shape | CWE-287, CWE-290, CWE-294, CWE-347, CWE-330 |
| Removed device keeps its session | List change closes that key's live streams at once; a route that leaves closes all of its streams | CWE-613, NIST AC-2(3), AC-12 |
| Gateway registers at a relay that would let anyone dial | Agent with a list requires `dial_allow: true` in the challenge, else refuses to register (`dial_allow_unsupported`); library and CLI refuse a list together with punch, rendezvous, TURN or port mapping (paths that bypass the relay's check) | NIST AC-3, CWE-636 (fail closed) |
| Flooding / resource exhaustion | Dials per minute per source /24 or /56 (default 120), live sessions per source (16), sessions per route (32), bytes per second per route (8 MiB/s token bucket), idle timeout (5 min), handshake deadline, list size 64, allow message 4 KiB | CWE-400, CWE-770, NIST SC-5 |
| Malformed input | 64-hex routes, canonical ports, canonical base64 keys of exactly 32 bytes, strict JSON (unknown fields refused), bounded lines | CWE-20, CWE-180 |
| Relay logs or counters leak who talks to whom | `dialk` log lines carry outcome and byte counts only; counters (`DialAllowMetrics`) are counts only and do not separate "absent" from "not listed" | CWE-532, CWE-200, NIST AU-3 |
| Lists persisted or stolen at rest | Memory only: no field of this mode is written to disk; a restarted relay knows nothing | CWE-312, NIST SC-28 (no data at rest) |
| Relay reads traffic | Unchanged: the dialer's TLS runs end to end to the node inside the stream; TLS 1.2+ to the relay | NIST SC-8, CWE-319 |

Notes:

* Allow-list lookups compare **public** keys, so a hash-map lookup is fine; there is no secret to compare in constant
  time here. The relay nonce, connection ids and the node's own key material are unchanged from the base protocol.
* Writing code that follows these standards does not by itself make a deployment compliant; formal compliance needs
  an assessment.

## 4. How to use it

1. **Each device makes its key once** and prints its public key (third line):

   ```
   p2preach keygen --out ~/.p2p/device-key --public-key
   ```

2. **The node lists its devices** in a file (one base64 key per line, `#` comments; public values, mode 0644 is fine):

   ```
   # my devices (SHP-N2 dial allow-list)
   <44-character base64 public key from keygen>   # laptop
   ```

3. **The relay operator turns the mode on** (environment or flag):

   ```
   P2P_REACH_RELAY_DIAL_ALLOWLIST=on p2preach relay --name relay.example.org --cert fullchain.pem --key key.pem \
       --max-per-source 16 --route-bytes-per-sec 8388608
   ```

4. **The node holds its tunnel with the list** (punch, rendezvous, TURN and port mapping are refused with it):

   ```
   p2preach serve --relay https://relay.example.org/ --key-file /data/node-key --forward 8090=127.0.0.1:8090 \
       --dial-allow /data/dial-allow
   ```

   It logs its route (`route <64 hex>`) and the number of keys. Edit the file and send `kill -HUP <pid>` to apply a
   change; a file that does not parse leaves the current list in place.

5. **A device dials** with its key and the node's public key (`--to-key` must match the id in `--to`):

   ```
   p2preach dial --relay https://relay.example.org/ --to <node id>.reach.p2p-ai.invalid:8090 \
       --dialer-key-file ~/.p2p/device-key --to-key <node public key, base64>
   ```

### 4.1 In the Go gateway

| Setting | Type | Default | Allowed | Description and security |
|---|---|---|---|---|
| `GATEWAY_REACH_RELAY_DIAL_ALLOWLIST` | enum | `off` | `off`, `on` | The volunteer relay (`GATEWAY_REACH_RELAY_OFFER=on`) runs in dial allow-list mode. Any other value stops the start (NIST CM-6). **`on` cuts off nodes that dial through this relay without a device key** |
| `GATEWAY_REACH_RELAY_MAX_PER_SOURCE` | int | `16` | 1-1000 | Live allow-listed sessions per source /24 or /56 (CWE-770). Used only in this mode |
| `GATEWAY_REACH_RELAY_ROUTE_BYTES_PER_SEC` | int | `8388608` | 65536-1073741824 | Bytes per second of all sessions of one node (NIST SC-5). Used only in this mode |
| `GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE` | path | empty (off) | list file as in step 2 | The in-process agent (`GATEWAY_REACH_SERVE=on`) gives its relay this list. It registers only at a relay that enforces lists, turns punching off, and refuses to start with `_PUNCH=on`, `_PUNCH_TCP`, `_RENDEZVOUS`, `_TURN`, `_TURN_PEERS`, `_PORTMAP` or no relay (NIST AC-3, CWE-636). The file is looked at every 5 s: a removed key loses its sessions; a file that does not parse changes nothing |

```bash
# A gateway that offers the closed door to others:
GATEWAY_REACH_RELAY_OFFER=on GATEWAY_REACH_RELAY_NAME=relay.example.org \
GATEWAY_REACH_RELAY_STATE_DIR=/var/lib/p2p-gateway/relay GATEWAY_REACH_RELAY_DIAL_ALLOWLIST=on ./gateway
# A gateway behind NAT that only its owner's devices can reach through it (plus its TLS, key and node port settings):
GATEWAY_REACH_SERVE=on GATEWAY_REACH_SERVE_RELAY=https://relay.example.org:8444/pin/<64 hex> \
GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE=/etc/p2p/dial-allow ./gateway
```

### 4.2 The list from your fleet log (SHP-N1)

Instead of a hand-kept file, `serve` can allow the live members of your signed
[fleet log](fleet-membership-log.md):

```
p2pnode --config node.json --fleet-op sync --fleet-log /data/fleet.json --fleet-gateway https://gw.example.org
p2preach serve --relay https://relay.example.org/ --key-file /data/node-key --forward 8090=127.0.0.1:8090 \
    --dial-allow-fleet /data/fleet.json --dial-allow-fleet-id <fleet id>
```

Every op is verified again, and the log must be the pinned fleet (CWE-345, CWE-347). After a new `sync`, send
`kill -HUP <pid>`: a removed device's sessions end. While the agent runs, ops are only ever added, so an older file
cannot bring a removed device back; a restart starts from the file alone. A fleet of more than 64 members is refused,
not cut short. Devices dial with their node identity key as `--dialer-key-file` (the same 64-hex format).

### 4.3 Several relays, and nodes as dialers (SHP-N4, 2026-12-22)

* **Several relays:** with `--relays-file` ([relay-directory.md](relay-directory.md)) the list goes to every relay, and a
  removal ends that device's sessions on each of them.
* **Go node:** the node's own dialer can prove a device key, so a node can attach to a gateway behind a closed relay.
  In node.json, with `gateway_url` `https://<gateway id>.reach.p2p-ai.invalid:PORT`:

  ```json
  "reach": {"relays": ["https://relay.example.org:8443/pin/<64 hex>"],
            "dialer_key_file": "node.key", "gateway_public_key": "<gateway public key, base64>"}
  ```

  `dialer_key_file` may be the node's own `identity_key_file`; that is the key a fleet log lists.
* **p2pegress:** `P2P_EGRESS_REACH_DIALER_KEY_FILE` and `P2P_EGRESS_REACH_GATEWAY_KEY`
  ([commands/p2pegress.md](../commands/p2pegress.md)).

Both use the relays only: hole punching is off, and rendezvous, STUN and TURN are refused with a device key. There is no
fallback to an anonymous dial.

Library use (Go): `reach.RelayConfig{DialAllowList: true, MaxPerSource: …, RouteBytesPerSec: …}`,
`reach.NewDialAllowList(keys)` in `TunnelConfig.DialAllow` (call `Set` to change it), and
`(&reach.Dialer{Relays: …, DialerKey: key}).DialDevice(ctx, nodePub, port)`, which returns `reach.ErrOffline` for an
absent or refusing node. `(*Relay).DialAllowMetrics()` returns the counters.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library (`crypto/ed25519`, `crypto/sha256`, `crypto/rand`, `crypto/tls`) | Go 1.27.5 | Proofs, route ids, nonces, TLS | No new module added; the module's existing `govulncheck` CI job covers the toolchain. No live lookup was needed for this change (2026-12-22) |

## 6. Limitations and known risks

* **Relay path only.** In this mode there is no hole punching, rendezvous or TURN for the listed devices: those paths
  do not check the list, so they are refused (fail closed). A direct path that checks the same list is a follow-up
  (with SHP-N3, the end-to-end tunnel).
* **Old agents.** A gateway agent from before this change rejects the challenge's new `dial_allow` field and cannot
  register at a relay in this mode; agents without a list register but nobody can dial them (deny by default).
  The anonymous `DIAL` used by p2pegress and the Python node is refused in this mode.
* **Who can dial with a device key:** `p2preach dial`, the Go node and p2pegress (section 4.3, since SHP-N4). The Python
  node, p2pegress's `P2P_EGRESS_REACH_EXTRA` gateways, discovery probes and the volunteer Compose files still dial
  anonymously, so they cannot get through a relay in this mode. The gateway itself dials nothing through relays.
* **The gateway's in-process agent reads a key file, not a fleet log**; only `p2preach serve` takes the log. Neither
  fetches the log by itself: a removal reaches the relay after `sync` and `SIGHUP` (which Windows does not have; restart
  the agent there).
* **The gateway relay's counters** (`GET /v1/admin/reach/stats`) show `dialk` outcomes as counts, without node ids.
* **Timing.** Absent and unlisted dials take the same steps; tiny differences in one map lookup remain, far below
  network jitter. Rate limits apply equally to both.
* **A relay restart** drops all lists; agents send theirs again when they re-register (seconds).
* **The relay still sees** that a source talks to some route and how many bytes flow (not what). SHP-N3 (end-to-end
  tunnel) and SHP-N4 (pinned relay directory) narrow what a relay can do.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `serve` logs `relay refused registration: dial_allow_unsupported` and retries every minute | The relay does not run with `--dial-allow-list on`; turn it on, or drop `--dial-allow` |
| Listed device gets `reach: target offline` | The node is not registered at this relay, its list does not hold this device's key (check `keygen --public-key` output), or `--to-key` names another node |
| `p2preach: --to-key does not match the gateway id in --to` | `--to` and `--to-key` name different nodes |
| `ERR rate_limited` | Too many dials per minute or live sessions from your /24 or /56; wait or raise `--dials-per-min` / `--max-per-source` |
| `ERR busy` | The node already has 32 live sessions through this relay |
| Streams are slow | The route's bandwidth cap (`--route-bytes-per-sec`, default 8 MiB/s) is shared by all its streams |
| `dial-allow kind=reload outcome=failed (list unchanged)` | The file has a line that is not a base64 Ed25519 key, or more than 64 keys |
| `GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE needs ...` at start | Turn off the listed paths; they reach the gateway around the list |
| `p2preach: --dial-allow: the log is not the fleet of --dial-allow-fleet-id` | Wrong file or id; print both with `p2pnode --fleet-op show --fleet-log FILE` |
| `relay_dial_allow_list_empty` in an agent's log | The relay enforces lists and this agent sent none, so nobody can dial it there |

## 8. Test evidence

* Several relays, device keys in the node and p2pegress, and `--dial-allow-fleet` with the real binaries (SHP-N4):
  [relay-directory.md section 8](relay-directory.md#8-test-evidence).
* Cloud CI replay of `P2P-AI-Nodes/Go` (gofmt, vet, `go test -race ./...`, build) with the new tests
  (`internal/reach/relayallow_test.go`: allow/deny, identical offline answer for absent and unlisted, revocation of a
  live session, per-source / per-route / rate / bandwidth / idle caps, bad and replayed proofs, memory-only state, a
  listed gateway refusing an open relay; `cmd/p2preach/relaycmds_allow_test.go`: the flags end to end), plus
  `check_api_docs.py` (0 missing) and `check_dco.py`: 35 packages ok, 0 failed —
  [2026-12-22_073928Z_reach_e2915ab](../../HistoryTest/runs/2026-12-22_073928Z_reach_e2915ab/RUN.md).
* The Go gateway module (which compiles the changed package): gofmt, vet, build and its relay/reach tests with the race
  detector, 40 passed, 0 failed — [2026-12-22_074141Z_gateway_e2915ab](../../HistoryTest/runs/2026-12-22_074141Z_gateway_e2915ab/RUN.md).
* Gateway relay and agent (`internal/gateway/reach_dial_allow_test.go`) and the fleet log as the list
  (`cmd/p2preach/fleetallow_test.go`), both modules' full suites, 59 packages ok, 0 failed:
  [2026-12-22_081849Z_fleet_fa66789](../../HistoryTest/runs/2026-12-22_081849Z_fleet_fa66789/RUN.md).
* Same replay after rebasing onto `origin/main` (CSH-14, NBS-39/41):
  [2026-12-22_082659Z_fleet_effb09a](../../HistoryTest/runs/2026-12-22_082659Z_fleet_effb09a/RUN.md).
