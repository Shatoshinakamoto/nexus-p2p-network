# Volunteer relays: carry other gateways behind NAT (ADR-026, option A)

Added 2026-12-07, EXPERIMENTAL. Design: [nat-traversal-design.md](nat-traversal-design.md) section 4.6 ("a new opt-in
role ... on any gateway or hub with a public address"). Related: [native-reach.md](native-reach.md),
[commands/p2preach.md](../commands/p2preach.md), [configuration/volunteer-compose.md](../configuration/volunteer-compose.md).
Pheonix chose this as the default next reach item on 2026-12-07 ("Support A, B, and C, default to A").

## 1. Overview

A gateway behind NAT needs a relay: a public host that holds its outbound tunnel and hands it the nodes that dial its
relay name. Until now a relay needed a public TLS certificate (`p2preach relay --cert --key`), so in practice only the
project or a hub operator with a domain could run one. Volunteers with a public address or a single forwarded port had
no way to help.

Volunteer relays remove the certificate requirement:

| Piece | What it does |
|---|---|
| `p2preach relay --self-signed DIR` | Makes a P-256 self-signed certificate for `--name` once, keeps it in `DIR`, and logs the relay's **pinned URL** `https://<name>[:port]/pin/<sha256 of the certificate>` |
| Pinned relay URLs | Everywhere a relay URL is accepted (gateway agent, node dialer, Go node `reach`, gateway `GATEWAY_REACH_SERVE_RELAY`, adverts, join files, setup.sh), a `/pin/<64 hex>` path means "accept exactly this certificate" instead of checking a CA |
| `setup.sh --offer-relay PORT` | Runs the relay as the `reach-relay` container (`compose.reach-relay.yml`) beside the volunteer's own gateway and prints the pinned URL |
| Go gateway `GATEWAY_REACH_RELAY_OFFER=on` | The same relay inside the Go gateway or hub (native installs, no Docker) |
| Desktop Connectivity page | "Relay you offer": the pinned URL to hand out, gateways registered now, connections carried/refused/failed, bytes, punch help, quota hits, the 20 busiest gateways (2026-12-07, 5b), last problem. "Services this gateway runs for others" shows the in-process relay's counts from `GET /v1/admin/reach/stats` |

No advert or protocol change was needed: adverts and directories already allow a path in relay URLs, so a pinned URL
travels in signed adverts and join files as it is.

## 2. How it works

```mermaid
sequenceDiagram
  participant V as volunteer relay (p2preach relay --self-signed)
  participant G as gateway behind NAT (agent)
  participant N as node
  V->>V: first start: P-256 key + self-signed cert for --name (0600, O_EXCL)
  V-->>V: log "p2preach relay url=https://name:port/pin/<sha256>"
  Note over G: operator sets --relay / GATEWAY_REACH_SERVE_RELAY to the pinned URL
  G->>V: TLS, certificate accepted only if SHA-256(leaf) == pin, signed registration
  N->>V: TLS (same pin check, from the advert / join file), DIAL <gateway id> 8090
  V->>G: connect request over the tunnel
  N->>G: the node's own TLS, CA/pin and token checks, end to end through the relay
```

- `ParseRelayURL` (`P2P-AI-Nodes/Go/internal/reach/dial.go`) accepts no path, `/`, or exactly `/pin/<64 lowercase hex>`
  (optionally `/`); anything else, a query, a fragment, an escaped path or a URL over 512 bytes is refused.
- With a pin, `relayTLS` (`tunnel.go`) turns off name and chain checks and adds `VerifyConnection`, which compares the
  SHA-256 of the leaf certificate to the pin in constant time. TLS 1.2 is still the minimum and the server name is still
  sent. Without a pin, nothing changes (system roots or `--ca`).
- `LoadOrCreateRelayCert` (`relaycert.go`) refuses a state folder that is group- or world-writable or a symlink, creates
  `relay-key.pem` and `relay-cert.pem` with `O_EXCL` and mode 0600, reads them back capped at 16 KiB, and refuses a stored
  certificate that does not name `--name` (so a changed name never silently reuses an old pin). The certificate is valid
  for 10 years; the pin, not the expiry, is what gateways trust.
- The relay itself is the unchanged phase 1-3 relay: signed registrations, per-source dial budget, `--max-gateways`,
  optional allow-list, STUN answers on the same port over UDP.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Someone impersonates the relay | The pin is the SHA-256 of the relay's own certificate, compared in constant time; any other certificate fails the handshake. The pin comes from the operator, a signed advert or a join file | CWE-295, NIST SC-8, SC-23 |
| The relay reads or changes traffic | It never can: node and gateway run their own TLS end to end inside the relay stream, with their own CA/pin and token checks | CWE-319, NIST SC-8 |
| The relay becomes an open proxy | Only gateways that register with a message signed by their own key are reachable, and only on the ports their agent forwards | CWE-441 |
| Floods and exhaustion | `--max-gateways` (64 in the overlay), dials and punch requests per minute per /24 or /56 (120), STUN budgets, fixed stream/connection caps, 128 MiB / 128 pids in the container | CWE-400, CWE-770, NIST SC-5 |
| Key theft or swap | Key made with crypto/rand (P-256), 0600, `O_EXCL`, owner-only folder, its own volume mounted only into `reach-relay` | CWE-338, CWE-732, NIST SC-12 |
| Path or URL tricks in the relay URL | Exact allow-list in Go (`ParseRelayURL`), setup.sh (`relay_url_re`), the desktop (`relay_url`, `url_re`) | CWE-20, CWE-918 |
| The printed URL is spoofed through the log | setup.sh and the desktop only show a URL that matches the exact pinned form | CWE-117 |
| Offering a relay by accident | Off by default; needs `--offer-relay PORT` (or `GATEWAY_REACH_RELAY_OFFER=on`) and a public `--public-host` | NIST CM-7 |
| Privacy of carried gateways | The relay logs gateway ids (hashes of public keys), outcomes and byte counts only, never addresses | CWE-532, NIST AU-9 |
| Container escape impact | Non-root UID 10008, no capabilities, `no-new-privileges`, read-only root, its own bridge with no route to the gateway, node or Ollama | CIS Docker 5.3, 5.10, 5.12, 5.25, 5.28; NIST SC-7 |

Accepted risk: the volunteer sees which gateway ids are busy and how much traffic they move, as any relay does
(design R2). Gateways that care can list several relays (1-4) or run their own.

## 4. How to use it

**Docker volunteer** (own gateway, public address or one forwarded port, TCP and UDP):

```bash
./setup.sh --role gateway --public-host relay.example.org --offer-relay 9443
# ...
# Volunteer relay: port 9443 (TCP and UDP) must be reachable from the internet.
#   Gateways behind NAT use: ./setup.sh ... --gateway-relays https://relay.example.org:9443/pin/<64 hex>
```

Give the printed URL to gateway operators. A gateway behind NAT then uses it like any relay:

```bash
./setup.sh --role gateway --relay https://relay.example.org:9443/pin/<64 hex>
```

**Standalone** (any host):

```bash
p2preach relay --listen :9443 --name 203.0.113.7 --self-signed /var/lib/p2p-relay
# p2preach relay url=https://203.0.113.7:9443/pin/<64 hex>
```

Behind a port forward where the outside port differs, add `--public-port <outside port>` so the printed URL is right.

**Go gateway, no Docker**:

```bash
GATEWAY_REACH_RELAY_OFFER=on GATEWAY_REACH_RELAY_NAME=relay.example.org \
GATEWAY_REACH_RELAY_STATE_DIR=/var/lib/p2p-gateway/relay ./gateway
```

| Setting | Type | Default | Allowed | Description and security |
|---|---|---|---|---|
| `GATEWAY_REACH_RELAY_OFFER` | enum | `off` | `off`, `on` | Run the relay in-process. Secure default `off` (NIST CM-7) |
| `GATEWAY_REACH_RELAY_LISTEN` | host:port | `:8444` | a port other than the API, node and hub ports | TCP for the relay, UDP for STUN |
| `GATEWAY_REACH_RELAY_NAME` | host or IP | none, required | a DNS name or a public IP (private only with `GATEWAY_REACH_SERVE_ALLOW_PRIVATE=on`) | In the certificate, the URL and every signed registration (CWE-294) |
| `GATEWAY_REACH_RELAY_STATE_DIR` | path | none, required | owner-only folder | Certificate and key (0600). Back it up to keep the same pin |
| `GATEWAY_REACH_RELAY_PUBLIC_PORT` | int | the listen port | 0-65535 | Only for the printed URL |
| `GATEWAY_REACH_RELAY_STUN` | enum | `on` | `on`, `off` | STUN Binding answers on the same port (UDP) |
| `GATEWAY_REACH_RELAY_MAX_GATEWAYS` | int | `64` | 1-10000 | CWE-770 |
| `GATEWAY_REACH_RELAY_DIALS_PER_MIN` | int | `120` | 1-6000 | Per source /24 or /56 (NIST SC-5) |
| `GATEWAY_REACH_RELAY_ALLOW_IDS_FILE` | path | empty (any gateway) | 40-hex ids, one per line, `#` comments | Operator allow-list; any other line stops the start (fail closed) |
| `GATEWAY_REACH_RELAY_DIAL_ALLOWLIST` | enum | `off` | `off`, `on` | (SHP-N2, 2026-12-22) Registered nodes are reachable only by the device keys they list; everyone else hears "offline" ([relay-dial-allow-list.md](relay-dial-allow-list.md#41-in-the-go-gateway)). `on` cuts off ordinary nodes that dial through this relay |
| `GATEWAY_REACH_RELAY_MAX_PER_SOURCE` | int | `16` | 1-1000 | Allow-list mode only: live sessions per source /24 or /56 (CWE-770) |
| `GATEWAY_REACH_RELAY_ROUTE_BYTES_PER_SEC` | int | `8388608` | 65536-1073741824 | Allow-list mode only: bytes per second of one node's sessions (NIST SC-5) |

The gateway logs `reach relay offer: serving on <addr>; relay url=<pinned URL>`. Docker settings:
[configuration/volunteer-compose.md](../configuration/volunteer-compose.md#volunteer-relay-offer-composereach-relayyml-setupsh---offer-relay-port-added-2026-12-07-experimental).

## 5. Dependencies

No new dependency. The relay, the pin check and the certificate code use the Go standard library (`crypto/ecdsa`,
`crypto/x509`, `crypto/tls`, `crypto/subtle`, `crypto/sha256`). The gateway reaches them through the existing public
`P2P-AI-Nodes/Go/reachagent` package (quic-go v0.65.0, x/crypto v0.59.0, x/net v0.62.0 as before; OSV checked
2026-12-07, no advisories; `govulncheck` must run on the PC because the cloud cannot load the Go 1.27.4 stdlib).

## 6. Limitations and known risks

- **Changing the certificate changes the URL.** Deleting the volume or state folder, or changing `--name`, gives a new
  pin; every gateway that uses the relay must be given the new URL. Keep the volume (setup.sh keeps it across `--force`).
- No automatic discovery of volunteer relays yet: the URL is handed over by hand (or through a gateway's signed advert).
  Listing them in the master registry is a later step (ADR-032).
- The relay needs a reachable TCP and UDP port. A relay behind CGNAT cannot be offered.
- The pinned certificate has no revocation; if the relay's key leaks, gateways must switch to another relay URL.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `--offer-relay needs a public --public-host` | Give the public DNS name or IP that other gateways reach (not a LAN address) |
| `the relay state folder must be a folder not writable by others` | The folder is group- or world-writable or not a real folder (a symlink); use an owner-only folder (0700) |
| `the stored relay certificate is for another name` | `--name` changed. Use the old name, or move the folder away to make a new certificate (and hand out the new URL) |
| Gateways log a TLS failure to the relay | Their URL's pin is stale or mistyped; copy the URL from the relay's `p2preach relay url=` line again |
| Gateways register but nodes cannot connect | Open the port for TCP in the firewall/router; for direct paths also UDP |
| The URL is not printed at the end of setup | The relay was still starting; run `docker compose logs reach-relay` and look for `p2preach relay url=` |

## 8. Test evidence

- Operator statistics (2026-12-07, ADR-026 5b): gateway suite [2026-12-07_203653Z_gateway_2b4d86a](../../HistoryTest/runs/2026-12-07_203653Z_gateway_2b4d86a/RUN.md), desktop core/clippy/tsc [2026-12-07_203659Z_desktop_2b4d86a](../../HistoryTest/runs/2026-12-07_203659Z_desktop_2b4d86a/RUN.md), UI smoke 80/80 [2026-12-07_203735Z_desktop-ui_0d317bb](../../HistoryTest/runs/2026-12-07_203735Z_desktop-ui_0d317bb/RUN.md).

- `go test ./internal/reach/` (TestParsePinnedRelayURL, TestRelayCertPersistsAndChecksName, TestPinnedRelayEndToEnd)
  and the gateway's TestRelayOfferConfigValidation, TestRelayOfferCarriesAnotherGateway: `HistoryTest/runs/2026-12-07_080815Z_reach-relay_3ec5974`
  (pass).
- Desktop: `cargo test --test join_file`, `cargo test --lib connectivity`, and the Connectivity step of
  `tests/ui-smoke.mjs` (78/78), same run.
