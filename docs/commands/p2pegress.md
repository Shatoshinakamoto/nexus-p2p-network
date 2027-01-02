# `p2pegress` and `p2pegress-probe`

The egress proxy of a volunteer node's internet tools and its test client
([features/egress-proxy.md](../features/egress-proxy.md)). Source: `P2P-AI-Nodes/Go/cmd/p2pegress/`,
`P2P-AI-Nodes/Go/cmd/p2pegress-probe/`. Images: `deploy/Dockerfile.egress` (default target and `--target probe`).

## `p2pegress`

**Purpose:** an HTTP proxy that lets the web runner reach the public internet on ports 80 and 443 and refuses the
volunteer's LAN, the host, other containers and cloud metadata addresses. In mode `gateway` (added 2026-11-12) it
is instead the **gateway relay** of the all-in-one stack's remote mode and of the separate peer node
(`deploy/peer-node/compose.yml` service `gateway-relay`, since the evening of 2026-11-12): a CONNECT-only relay that lets the node
reach its remote gateway's `host:port` and nothing else ([features/egress-proxy.md](../features/egress-proxy.md)
section 2.1). In mode `socket` (added 2026-11-12, Windows VM release part 3a) it is the **socket bridge**: it
listens on a Unix socket only and carries every connection to one private `host:port`, the Windows runner in the VM
(section 2.2 of the feature page).

**Synopsis:** `p2pegress [--check] [--healthcheck] [--version]`

**Privileges:** none. It listens above port 1024 (mode `socket`: on a Unix socket only), needs no capability and
**refuses to run as root** (exit 2). In the image it runs as UID 10003; the Windows release's `windows-bridge` runs it
as `10008:10001` (its own UID, the node's group).

### Flags

| Flag | Argument | Default | What it does | Security |
|---|---|---|---|---|
| `--check` | none | off | Reads the configuration, reports it and exits 0, or 2 when a setting is wrong. Opens no socket. | Use it before starting a changed configuration. |
| `--healthcheck` | none | off | Asks the running proxy on `127.0.0.1:<port>` for `/healthz`; exit 0 or 1. For the compose healthcheck (the image has no shell). Mode `socket`: checks that the socket exists, without connecting. | Connects to loopback only; mode `socket` opens no connection at all (none to the VM). |
| `--version` | none | off | Prints `p2pegress <version>` and exits. | none |

There are no flags that weaken a control: no "any port", no "skip checks". The one switch that opens private
addresses, `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE`, exists only in mode `gateway` and only for the configured targets.

### Environment variables

| Variable | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `P2P_EGRESS_MODE` | word | none, **required** | `docs`, `open`, `gateway`, `socket` | `docs`: only allow-listed hosts. `open`: every public host except blocked ones. `gateway`: the gateway relay. `socket`: the socket bridge (tables below). | No default on purpose: the volunteer chooses. `docs` is the recommended value for web tools (NIST CM-7). |
| `P2P_EGRESS_LISTEN` | `host:port` | `:3128` | any listen address | Where the proxy listens. | Never publish this port on the host: it would lend the volunteer's connection to others. |
| `P2P_EGRESS_ALLOW_HOSTS` | host list | empty | host names, comma or space separated; `.example.org` also covers names below it | Mode `docs`: added to the built-in list. | Every entry widens what a model can read. Avoid sites with arbitrary user content. |
| `P2P_EGRESS_ALLOW_DEFAULTS` | `0`/`1` | `1` | `0`, `1` | Mode `docs`: `0` drops the built-in list ([files/egress-docs-allowlist.md](../files/egress-docs-allowlist.md)). | `0` with an empty `ALLOW_HOSTS` stops the start (nothing would be allowed). |
| `P2P_EGRESS_BLOCK_HOSTS` | host list | empty | as above | Both modes: always refused; wins over the allow-list. | A typo is an error at start, never a silently missing block. |
| `P2P_EGRESS_RATE_PER_MIN` | integer | `60` | 1-6000 | New requests and tunnels per minute. | CWE-400; protects the volunteer's line and the sites. |
| `P2P_EGRESS_MAX_MB_PER_DAY` | integer | `500` | 1-102400 | Megabytes in both directions per UTC day. | CWE-770. |
| `P2P_EGRESS_MAX_CONNS` | integer | `32` | 1-256 | Requests and tunnels at the same time. | CWE-770. |
| `P2P_EGRESS_MAX_CONN_S` | integer | `120` | 5-14400 | Seconds one request or tunnel may live. The ceiling was 900 until 2026-11-12; it is 14400 (4 hours) so the Windows VM's one-time download of a 5 to 8 GB ISO through `windows-egress` can finish on a slow line ([features/volunteer-windows-vm.md](../features/volunteer-windows-vm.md)). Keep the default for web tools. | CWE-400: a long tunnel holds one of `MAX_CONNS` slots and stays under the daily budget. |

No variable holds a secret. A value out of range is an error (exit 2), never clamped.

**Mode `gateway` (the gateway relay).** Only these variables and `P2P_EGRESS_LISTEN` apply; the allow and block
lists, the daily budget and `MAX_CONN_S` do not (a node's gateway connection is long-lived and its size is the
work it does).

| Variable | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `P2P_EGRESS_GATEWAY_TARGETS` | `host:port` list | none, **required** | 1-8 entries, comma or space separated; a DNS name, an IPv4 address or `[IPv6]`, and a port 1-65535 | The only addresses a CONNECT may name, matched exactly (name and port). | Every entry is a way out of the stack. List the gateway's node address only. |
| `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE` | `0`/`1` | `0` | `0`, `1` | `1` lets a target resolve to a private address: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7 (a gateway on the LAN, a VPN or this host's Docker bridge). Since 2026-12-22 the same switch decides for the relays, rendezvous services and STUN servers below, also when they are given by name. | Off by default (CWE-918). Loopback, link-local and cloud metadata addresses stay refused for a target even with `1` ([files/address-rule.md](../files/address-rule.md)). Any other value stops the start. |
| `P2P_EGRESS_RATE_PER_MIN` | integer | `120` | 1-6000 | New tunnels per minute. | CWE-400. The node keeps its connection open, so it needs few. |
| `P2P_EGRESS_REACH_RELAYS` | URL list | empty (off) | 1-4 `https://host[:port]/` URLs, comma or space separated; no user info, path, query or fragment; a private IP literal only with `ALLOW_PRIVATE=1` | Added 2026-11-16 (ADR-026 phase 1). A target named `<gateway id>.reach.p2p-ai.invalid:<port>` is carried through these relays to a gateway behind NAT instead of DNS. Without this setting such a target fails with `resolve_failed`. | The target must still be listed in `P2P_EGRESS_GATEWAY_TARGETS` (exact targets). The relay hop is TLS 1.2+ with full certificate checks, which cannot be turned off (CWE-295). The node's own TLS and pin run inside it, so the relay sees only ciphertext. A bad value stops the start. |
| `P2P_EGRESS_REACH_CA` | file path | empty (system roots, the image's CA bundle) | a PEM file with at least one certificate, at most 1 MiB | CAs for the relays, for a relay with a private CA. | Only adds trust for the relay hop, never for the gateway. |
| `P2P_EGRESS_REACH_PUNCH` | `0` or `1` | `1` (on, when relays are set) | `0`, `1` | Added 2026-11-17 (ADR-026 phase 2). After the first relayed connection to a gateway, try a direct QUIC path through both NATs in the background; new connections use it once it is up ([commands/p2preach.md](p2preach.md), "Hole punching"). `0` keeps every connection on the relay (for example where UDP is blocked). | The path is verified against the gateway's key (its id is the hash of the key) and the node's own TLS runs inside it; candidates and probes are bounded (CWE-406). Needs outbound UDP. Any other value stops the start. |
| `P2P_EGRESS_REACH_RENDEZVOUS` | URL list | empty | 0-4 `https://host[:port]/` URLs | Added 2026-11-17 (ADR-026 phase 3b). Rendezvous services for the punch signaling, tried after the relays ([features/reach-rendezvous.md](../features/reach-rendezvous.md)). Set alone (no relays) they are the only signaling and the punched QUIC path is the only path; then `P2P_EGRESS_REACH_STUN` is required. Needs `P2P_EGRESS_REACH_PUNCH=1`. | TLS always verified with `P2P_EGRESS_REACH_CA` or the system roots; private addresses only with `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE=1` (CWE-918). The rendezvous cannot forge a path: the answer is signed by the gateway key. Any bad value stops the start. |
| `P2P_EGRESS_REACH_STUN` | HOST:PORT list | empty | 0-4 servers, port 1-65535 | Added 2026-11-17 (phase 3b). Extra STUN servers; required when no relay is set (relays answer STUN themselves). Shared by every relayed gateway, `P2P_EGRESS_REACH_EXTRA` included. | Only ever this proxy's own candidate (CWE-20). |
| `P2P_EGRESS_REACH_DIALER_KEY_FILE` | file path | empty (off) | 64 hex Ed25519 seed, mode 0600, readable by the proxy's user | Added 2026-12-22 (SHP-N2/N4, [features/relay-dial-allow-list.md](../features/relay-dial-allow-list.md) 4.3). This device's key, proved to relays in dial allow-list mode. Needs `P2P_EGRESS_REACH_GATEWAY_KEY` and `P2P_EGRESS_REACH_RELAYS`. Relays only: punching is off for this gateway and `P2P_EGRESS_REACH_RENDEZVOUS` is refused. Not used for `P2P_EGRESS_REACH_EXTRA` gateways. | A half-set pair stops the start; there is no fallback to an anonymous dial (CWE-636). Keep the file secret (CWE-732). |
| `P2P_EGRESS_REACH_GATEWAY_KEY` | base64 | empty | the gateway's canonical Ed25519 public key | Added 2026-12-22. The one gateway the device key is for; the relay route is its SHA-256. | Every other relay name (without its own `_EXTRA` entry) is refused (CWE-441). Public value. |
| `P2P_EGRESS_REACH_EXTRA` | text | empty | 0-7 entries `GATEWAY_ID|RELAYS|RENDEZVOUS` separated by `;`; GATEWAY_ID 40 lowercase hex, listed once; RELAYS and RENDEZVOUS comma-separated https URLs as above (0-4 each, not both empty) | Added 2026-12-07 (ADR-039 follow-up, [features/dev-orchestrator.md](../features/dev-orchestrator.md) 2.10). More gateways behind NAT, each with its own relays and rendezvous: a target `<GATEWAY_ID>.reach.p2p-ai.invalid:PORT` uses its entry, any other relay name the `P2P_EGRESS_REACH_RELAYS` / `_RENDEZVOUS` dialer; a relay name with neither is refused. CA, STUN and punch settings are shared; an entry without relays needs `P2P_EGRESS_REACH_STUN`. | One gateway's relays never carry another listed gateway (CWE-441); same URL rules as the main lists (CWE-918); a malformed entry, a repeated id or more than 7 stop the start (fail closed, CWE-20, CWE-770). The target must still be in `P2P_EGRESS_GATEWAY_TARGETS`. |
| `P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM` | `0`/`1` | `0` | `0`, `1` | Added 2026-12-22 (SHP-N3, [features/reach-post-quantum.md](../features/reach-post-quantum.md)). `1` refuses a session with a gateway reached by relay name when its key exchange is not the post-quantum hybrid (X25519 with ML-KEM-768). Not about targets with an ordinary host name: those are plain TCP tunnels here. | CWE-757, NIST SC-8. The node gets the TLS alert "insufficient security level". Any other value, or `1` without `P2P_EGRESS_REACH_RELAYS`, `_RENDEZVOUS` or `_EXTRA`, stops the start (NIST CM-6). |
| `P2P_EGRESS_MAX_CONNS` | integer | `16` | 1-256 | Tunnels open at the same time. | CWE-770. |
| `P2P_EGRESS_IDLE_S` | integer | `300` | 30-3600 | A tunnel with no bytes in either direction for this long is closed. | CWE-400. Held heartbeats last at most 10 s, so an attached node is never idle that long. |

The relay accepts clients on private and loopback addresses only, answers `GET /healthz`, and refuses every other
method (`405`). An IP-literal target that the address rule refuses stops the start, so a wrong `.env` fails at
once rather than at the first connection.

**Mode `socket` (the socket bridge).** Only these variables apply; `P2P_EGRESS_LISTEN`, the lists and the budget do
not (there is no TCP listener and no request to read).

| Variable | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `P2P_EGRESS_SOCKET` | path | none, **required** | an absolute, clean path of at most 100 bytes, characters `A-Z a-z 0-9 . _ / -`, no `..` | The Unix socket to create (mode 0660). Its folder must exist and be a real folder, not a link. A socket already there (left by the last start) is replaced; anything else there stops the start. | CWE-22, CWE-59, CWE-732. In the stack: `/run/p2p-windows/sandbox.sock` in the `windows_sock` volume. |
| `P2P_EGRESS_SOCKET_TARGET` | `host:port` | none, **required** | one entry; a DNS name, an IPv4 address or `[IPv6]`, and a port 1-65535; an IP must be private | Where every connection goes. | The one way out. At connect time every answer for the name must be private (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7); public, loopback, link-local and metadata answers are refused whatever the setting (CWE-918). In the stack: `windows:7400`. |
| `P2P_EGRESS_RATE_PER_MIN` | integer | `120` | 1-6000 | New connections per minute. | CWE-400. The node asks for the runner's info every 30 s and opens one connection per job. |
| `P2P_EGRESS_MAX_CONNS` | integer | `8` | 1-64 | Connections at the same time. | CWE-770. |
| `P2P_EGRESS_IDLE_S` | integer | `3900` | 60-7200 | A connection with no bytes in either direction for this long is closed. | CWE-400. Longer than the runner's longest job (3600 s): the node waits silently for a job's answer. |

**Limits file:** this program follows the computer's [limits file](../configuration/lend-limits.md) (`P2P_LEND_LIMITS`), row DSV-72. Modes `docs` and `open` answer 503 `not_lending` while
web reading is not lent. The modes `gateway` and `socket` do not read it. With an invalid file it does not start.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean stop (SIGINT, SIGTERM), `--check` ok, `--healthcheck` ok, `--version`. |
| 1 | Runtime failure (cannot listen; mode `socket`: the socket's folder is missing or a link, or something that is not a socket is at the path), or `--healthcheck` found the proxy unhealthy (mode `socket`: no socket at the path). |
| 2 | Invalid configuration, or started as root. |

### Output

Standard error, one line per request:

```
2026/11/11 09:20:19 egress kind=connect host=docs.python.org outcome=ok bytes_up=797 bytes_down=4121 ms=104
2026/11/11 09:20:19 egress kind=connect host=- outcome=refused:ip_literal bytes_up=0 bytes_down=0 ms=0
```

`host` is `-` when the name did not pass the grammar. The line never holds a path, query, header or body.

Mode `gateway` logs one line per tunnel; `target` is `-` when the request named no configured target:

```
2026/11/12 12:40:02 egress kind=relay target=gw.example.org:8090 outcome=ok bytes_up=18211 bytes_down=40960 ms=301442
2026/11/12 12:40:05 egress kind=relay target=- outcome=refused:host_not_listed bytes_up=0 bytes_down=0 ms=0
```

For a gateway reached by relay name the line ends with the key exchange of the node's session (since 2026-12-22):
`"post-quantum hybrid"`, `"classical"`, or `"unknown"` when no TLS was seen.

```
2026/12/22 16:02:11 egress kind=relay target=<id>.reach.p2p-ai.invalid:8090 outcome=ok bytes_up=18211 bytes_down=40960 ms=301442 key_exchange="post-quantum hybrid"
2026/12/22 16:02:15 egress kind=relay target=<id>.reach.p2p-ai.invalid:8090 outcome=refused:post_quantum_required bytes_up=1525 bytes_down=0 ms=41 key_exchange="classical"
```

` by=gateway` after `refused:post_quantum_required` means that the gateway's side refused it.

Mode `socket` logs one line per connection; `target` is always the configured one:

```
2026/11/12 18:55:16 p2pegress 0.1.0: listening on /run/p2p-windows/sandbox.sock, mode socket, target windows:7400, 8 connections at most
2026/11/12 18:55:21 egress kind=bridge target=windows:7400 outcome=ok bytes_up=122 bytes_down=500 ms=2
2026/11/12 18:57:20 egress kind=bridge target=windows:7400 outcome=refused:resolve_failed bytes_up=0 bytes_down=0 ms=0
```

Its refusal codes: `busy`, `rate_limited`, `resolve_failed` (the VM container is not running),
`address_not_allowed`, `connect_failed` (nothing answers on the port yet). A refused connection is closed without a
byte.

### Examples

```sh
# Basic: validate a configuration.
P2P_EGRESS_MODE=docs p2pegress --check

# Common: documentation sites plus one more host and its subdomains.
P2P_EGRESS_MODE=docs P2P_EGRESS_ALLOW_HOSTS=".readthedocs.io" p2pegress

# Advanced: open mode with a block list and tighter limits.
P2P_EGRESS_MODE=open P2P_EGRESS_BLOCK_HOSTS=".example-tracker.com" \
  P2P_EGRESS_RATE_PER_MIN=30 P2P_EGRESS_MAX_MB_PER_DAY=200 p2pegress

# Gateway relay: a public gateway (deploy/volunteer/compose.remote-gateway.yml sets this from .env).
P2P_EGRESS_MODE=gateway P2P_EGRESS_GATEWAY_TARGETS=gw.example.org:8090 p2pegress --check

# Gateway relay for a gateway behind NAT, only with a post-quantum key exchange.
P2P_EGRESS_MODE=gateway P2P_EGRESS_GATEWAY_TARGETS=<gateway id>.reach.p2p-ai.invalid:8090 \
  P2P_EGRESS_REACH_RELAYS=https://relay.example.org/ P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM=1 p2pegress --check

# Gateway relay for a gateway on the volunteer's LAN (setup.sh --gateway-on-lan).
P2P_EGRESS_MODE=gateway P2P_EGRESS_GATEWAY_TARGETS=192.168.1.20:8090 P2P_EGRESS_GATEWAY_ALLOW_PRIVATE=1 p2pegress

# Socket bridge: validate the Windows release's settings (deploy/volunteer/compose.windows.yml, windows-bridge).
P2P_EGRESS_MODE=socket P2P_EGRESS_SOCKET=/run/p2p-windows/sandbox.sock P2P_EGRESS_SOCKET_TARGET=windows:7400 p2pegress --check

# Socket bridge with tighter limits: 2 connections at once, idle connections closed after 20 minutes.
P2P_EGRESS_MODE=socket P2P_EGRESS_SOCKET=/run/bridge/runner.sock P2P_EGRESS_SOCKET_TARGET=runner:7400 \
  P2P_EGRESS_MAX_CONNS=2 P2P_EGRESS_IDLE_S=1200 p2pegress
```

## `p2pegress-probe`

**Purpose:** a test client. From a container attached only to the internal network it tries what a hostile job would
try and reports whether the proxy and the network held. TEST ONLY.

**Synopsis:** `p2pegress-probe` (no flags). **Privileges:** none (UID 10004 in the image).

| Variable | Default | What it does |
|---|---|---|
| `P2P_EGRESS_PROBE_PROXY` | `egress:3128` | Address of the proxy. |
| `P2P_EGRESS_PROBE_ALLOWED` | `docs.python.org` | A host that must get a tunnel on port 443. `-` skips the check (no internet). |
| `P2P_EGRESS_PROBE_UNLISTED` | `example.com` | A public host mode `docs` must refuse. `-` skips the check (mode `open`). |
| `P2P_EGRESS_PROBE_PRIVATE` | empty | Optional public DNS name that resolves to a private address; must be refused. |

Checks: direct connections to public addresses are impossible; the internal network does not resolve outside names
(`warn` on older Docker engines that forward DNS); the proxy refuses private, loopback and metadata addresses, `host.docker.internal`,
`localhost`, the proxy's own service name and ports 22, 3389 and 8080; an unlisted host is refused; an allowed host
gets a tunnel.

**Output:** `ok`, `FAIL` or `warn`, the check, and what was seen. **Exit codes:** 0 no check failed, 1 otherwise.

## `docker compose` flags used with `deploy/compose.egress.yml`

| Flag | What it does here | Security |
|---|---|---|
| `-f deploy/compose.egress.yml` | Selects this stack (project name `p2p-egress`). | none |
| `up --build` | Builds both images from the checkout before starting. | Without it an older image may run. |
| `--abort-on-container-exit` | Stops the proxy when the check container ends. | none |
| `--exit-code-from egress-check` | The command's exit code is the check's. | none |
| `down` | Removes the containers and both networks. | Leaves nothing running. |

Never add `-p`/`ports:` to publish 3128, and never attach other containers to `net-out`. Full reference:
<https://docs.docker.com/reference/cli/docker/compose/>.
