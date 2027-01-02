# The egress proxy: internet for a node's tools, without the volunteer's LAN

Status: **experimental, off by default** (`p2pegress` 0.1.0, 2026-11-11). Step 2 of
[node-net-compose-desktop-design.md](node-net-compose-desktop-design.md), requested by Pheonix on 2026-11-11
("public internet access only", "separate from the volunteer's LAN network"). Its first user is the web runner
([web-fetch.md](web-fetch.md), step 3, node half); the gateway's `web_fetch` tool (`net_tools.go`) uses it too. Code: `P2P-AI-Nodes/Go/internal/egress/`, `cmd/p2pegress/`, `cmd/p2pegress-probe/`;
image `deploy/Dockerfile.egress`; stack `deploy/compose.egress.yml`.

Since 2026-11-12 the same binary has a third mode, `gateway`: the **gateway relay** of the all-in-one stack's
remote mode (section 2.1, code `internal/egress/relay.go`, overlay `deploy/volunteer/compose.remote-gateway.yml`).
Later the same day the separate peer node got the same relay as its one way out (`deploy/peer-node/compose.yml`
service `gateway-relay`, [configuration/peer-node-compose.md](../configuration/peer-node-compose.md)).

Since 2026-11-12 (Windows VM release, part 3a) it has a fourth mode, `socket`: the **socket bridge** between the
Windows node and the Windows runner in the VM (section 2.2, code `internal/egress/bridge.go`,
`cmd/p2pegress/socket.go`, service `windows-bridge` in `deploy/volunteer/compose.windows.yml`).

## 1. Overview

A model that can browse from a volunteer's machine must not be able to open the volunteer's router page, NAS, printer,
other PCs, other containers, the Docker host or a cloud metadata address. A web page the model reads can tell it to try
(prompt injection), so the rule cannot depend on the model behaving.

The egress proxy is that rule as a program. The web runner sits on a Docker network with no route to anywhere. Its only
neighbour with a way out is the proxy, and the proxy connects only to public addresses on ports 80 and 443.

## 2. How it works

```mermaid
flowchart LR
  W["web runner (step 3)\nonly on net-internal"] -- "CONNECT host:443\nGET http://host/" --> P[p2pegress]
  P --> C{name well-formed?\nmode allows the host?\nlimits left?}
  C -- no --> R[403/429 with X-Egress-Refused]
  C -- yes --> D[resolve once, judge every address]
  D -- "any address not public" --> R
  D -- "all public" --> T["connect to the judged address\n(dialer checks it again)"]
  T --> I((public internet))
  W -. "no route (internal: true)" .-> L[(LAN, host, internet)]
```

1. **Two networks** (`deploy/compose.egress.yml`). `net-internal` is `internal: true`: containers on it have no route
   out and, on current Docker engines, no outside DNS. `net-out` is an ordinary bridge with only the proxy on it.
2. **The request.** The proxy accepts `CONNECT host:443` (a tunnel for HTTPS) and `GET`/`HEAD http://host/...` on port
   80. Anything else is refused: other ports, other methods on plain HTTP, a request body, a URL over 2048 bytes,
   userinfo in the URL.
3. **The name.** One strict grammar: lower-case letters, digits and hyphens, at least two labels. IP literals are
   refused in every spelling (`192.168.1.1`, `[::1]`, `127.1`, `2130706433`, `0x7f.0.0.1`), as are single-label names
   and local-only suffixes (`localhost`, `.local`, `.lan`, `.internal`, `.home.arpa`, ...). So `host.docker.internal`
   and `router` are refused before any lookup.
4. **The mode.** `docs`: only hosts on the allow-list ([files/egress-docs-allowlist.md](../files/egress-docs-allowlist.md)
   plus the volunteer's own). `open`: every public host. A block list applies in both modes and wins. A host the mode
   refuses is not even resolved.
5. **The address.** The proxy resolves the name once and judges every answer with `IsPublic`. One answer that is not
   public refuses the whole name. Then it connects to the address it judged, not to the name, so a second DNS answer
   cannot differ from the first (DNS rebinding). The dialer's `Control` hook judges the address once more right before
   the connection is made.
6. **Not public** means: loopback, private (10/8, 172.16/12, 192.168/16), link-local (169.254/16, with the metadata
   address), carrier NAT (100.64/10), `0.0.0.0/8`, multicast, reserved, documentation and benchmarking ranges, the
   Azure wire server address, and for IPv6 everything outside global unicast (`2000::/3`) plus Teredo, 6to4 and
   documentation ranges. IPv4 addresses inside IPv6 (mapped, NAT64) are judged as the IPv4 address that is reached. Since
   2026-12-22 this is the list the whole project shares: [files/address-rule.md](../files/address-rule.md).
7. **Limits of the volunteer.** Requests per minute, megabytes per UTC day (both directions), connections at once,
   seconds per connection. A transfer that crosses the day's volume is cut.
8. **The log.** One line per request for the volunteer: kind, host, outcome, bytes, milliseconds. Never a path, query,
   header or body.

### 2.1 Mode `gateway`: the gateway relay

A node of the all-in-one stack that works for a gateway on another machine needs one way out. Until 2026-11-12 the
node itself joined an ordinary bridge (`gateway_egress`) for that, so the node container, which handles model output
and job results, could open a connection to the volunteer's router, LAN and host. The comparison runs showed it
(`gateway_egress NOT_ISOLATED`, [volunteer-all-in-one.md](volunteer-all-in-one.md) section 8). Mode `gateway` closes
that gap the same way the web proxy does for the web runner:

```mermaid
flowchart LR
  N["p2p-node\nbackend, gw_internal, relay_internal\n(all internal)"] -- "CONNECT gw.example.org:8090\n(then TLS end to end)" --> R["gateway-relay\np2pegress mode gateway"]
  R --> C{exact configured\nhost:port? limits left?}
  C -- no --> X[403/429/503 + X-Egress-Refused]
  C -- yes --> D[resolve once, judge every address\npublic only, or private with ALLOW_PRIVATE]
  D -- refused --> X
  D -- ok --> G((remote gateway))
  N -. "no route" .-> L[(LAN, host, internet)]
```

1. **Networks.** The node joins `relay_internal` (internal, no host address on its bridge). The relay is the only
   container on `gateway_egress`. The node has no default route, so the relay is its only way to the gateway.
2. **The request.** Only `CONNECT host:port`, and only when `host:port` equals one of
   `P2P_EGRESS_GATEWAY_TARGETS` exactly (the name as written, and the port). Anything else gets `host_not_listed`,
   `GET /healthz` answers the healthcheck, every other method gets `405`.
3. **The address.** As in the other modes: resolved once, every answer judged, the connection made to the judged
   literal, the dialer's `Control` hook judging it again together with the port. By default only public addresses
   pass. `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE=1` (setup.sh `--gateway-on-lan`) also lets 10/8, 172.16/12, 192.168/16,
   100.64/10 and fc00::/7 through, for a gateway on the LAN, a VPN or this host's Docker bridge. Loopback,
   link-local, `0.0.0.0/8`, 169.254.169.254, 100.100.100.200 and 168.63.129.16 stay refused even then.
4. **The tunnel.** The node's TLS session runs through it end to end; the relay sees only encrypted bytes, never the
   enrollment token or a prompt. A tunnel with no bytes for `P2P_EGRESS_IDLE_S` (default 300 s) is closed. Tunnels
   per minute (120) and open at once (16) are limited.
5. **The node side.** The Go node's `gateway_proxy` setting (`P2P_NODE_GATEWAY_PROXY=http://gateway-relay:3128`)
   sends its gateway connection through the relay. It needs an https `gateway_url` and a fixed gateway (not
   discovery `auto`), and the node never takes a proxy from `HTTP(S)_PROXY`
   ([node-entrypoint.md](../commands/node-entrypoint.md), NODE-SPEC section 10). Other node languages do not have
   the setting yet; the entrypoint refuses it for them.
6. **The log.** One line per tunnel: target (or `-`), outcome, bytes each way, milliseconds.

### 2.2 Mode `socket`: the socket bridge

The "with Windows" release runs the Windows sandbox runner inside a VM ([volunteer-windows-vm.md](volunteer-windows-vm.md)).
The VM sits on `win_internal`, an internal network with no route out. A node must send it jobs, but the node must not
join `win_internal`: once jobs run in the VM, the guest is untrusted, and a node on its network could be reached
from it. Mode `socket` is the one container on `win_internal` that the node can use:

```mermaid
flowchart LR
  N["p2p-node-windows
gw_internal only"] -- "HTTP over the Unix socket
/run/p2p-windows/sandbox.sock" --> B["windows-bridge
p2pegress mode socket
win_internal only"]
  B --> C{limits left?
every answer for 'windows'
a private address?}
  C -- no --> X[connection closed, log line refused:code]
  C -- yes --> V["windows:7400
the runner in the VM"]
  V -. "no route, no listener
on the bridge" .-> B
```

1. **In.** The bridge listens on a Unix socket in the `windows_sock` volume (tmpfs, owner 10008, group 10001,
   mode 0750); the socket is mode 0660, so the bridge's user and the node's group (10001) can connect and nobody
   else. The node mounts the volume read-only and talks HTTP over the socket, as it does with the Linux runner.
2. **Out.** Every connection goes to the one configured `host:port`, `P2P_EGRESS_SOCKET_TARGET` (`windows:7400`).
   The client cannot choose another one. There is no request to parse: the bytes are carried both ways unchanged.
3. **The address.** The target is resolved once per connection and every answer is judged: only private addresses
   pass (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7). Public, loopback, link-local, multicast, unspecified and
   metadata addresses are refused whatever the setting, so a wrong setting cannot turn the bridge into a way to the
   internet or the host. The connection goes to the judged literal and the dialer's `Control` hook judges the
   address and the port once more.
4. **Nothing listens on the network.** The bridge has no TCP or UDP listener at all, so the VM, the only other
   container on `win_internal`, cannot connect to it (checked: no port in 1-65535 answers,
   section 8).
5. **Limits.** Connections per minute (120), at once (8, the node runs one job at a time plus its checks) and an
   idle timeout per connection of 3900 s, longer than the runner's longest job (3600 s), because the node waits
   silently for the job's answer.
6. **Health.** `p2pegress --healthcheck` in mode `socket` only checks that the socket exists. It does not connect, so
   a health check never opens a connection to the VM and never adds a log line.
7. **The log.** One line per connection: `egress kind=bridge target=windows:7400 outcome=ok|refused:<code>
   bytes_up=N bytes_down=N ms=N`. Never a byte of the traffic.

The runner checks the gateway's Ed25519 signature on every command itself, so the bridge carries no secret and a
connection that is not signed by the gateway does nothing in the VM. The node bounds the runner's answers, and the
gateway validates them again (the sandbox record, the platform record).

Answers of the proxy when it refuses: the HTTP status and the header `X-Egress-Refused` with a fixed code.

| Code | Status | Meaning |
|---|---|---|
| `ip_literal` | 403 | The target is an IP address, in any spelling. |
| `local_name` | 403 | A single-label name or a local-only suffix. |
| `port_not_allowed` | 403 | Not 443 (CONNECT) or 80 (plain HTTP). |
| `host_not_listed` | 403 | Mode `docs`: the host is not on the allow-list. |
| `host_blocked` | 403 | The host is on the volunteer's block list. |
| `private_address` | 403 | The name resolves to an address that is not public. |
| `client_not_allowed` | 403 | The caller is not on a private or loopback address. |
| `invalid_target` | 400 | Not a host name, userinfo in the URL, or not a proxy request. |
| `body_not_allowed` | 400 | A plain-HTTP request with a body. |
| `method_not_allowed` | 405 | Plain HTTP with a method other than GET and HEAD. |
| `url_too_long` | 414 | A plain-HTTP URL over 2048 bytes. |
| `rate_limited`, `budget_exhausted` | 429 | The volunteer's limit per minute or per day is used up. |
| `busy` | 503 | Too many connections at once. |
| `not_lending` | 503 | Modes `docs` and `open`: the computer's [limits file](../configuration/lend-limits.md) says not now (paused, hours, `web` off, or unreadable). |
| `resolve_failed`, `connect_failed` | 502 | The name does not resolve, or no judged address answered. |
| `post_quantum_required` | implemented (502, or the log line only) | Mode `gateway` with `P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM=1`: the session with a gateway reached by relay name has no post-quantum key exchange ([reach-post-quantum.md](reach-post-quantum.md)). Once the tunnel is open the node gets a TLS alert instead of a status. |
| `address_not_allowed` | implemented (log only) | Mode `socket`: the target resolved to an address outside the bridge's rule (not private, or loopback, link-local, metadata). The bridge answers no HTTP: it closes the connection and logs the code. |

In mode `socket` the bridge sends no answer of its own: a refused connection is closed without a byte and the code
appears only in its log line (`refused:busy`, `refused:rate_limited`, `refused:resolve_failed`,
`refused:address_not_allowed`, `refused:connect_failed`).

## 3. How it is secure

Threat model: the caller is a job steered by a model, and the model may be steered by text it read on the web. The
attacker also controls DNS for names they own. Assets: every device and service on the volunteer's network, the Docker
host, other containers, cloud metadata credentials, the volunteer's bandwidth and reputation, and project data that
could be sent out.

| Control | Where | Standard |
|---|---|---|
| The web runner's network has no route out; only the proxy has one | `compose.egress.yml` (`internal: true`) | NIST SC-7, AC-4; CIS Docker 5.x network segmentation |
| Addresses are allowed by class after resolving; every answer must be public | `IsPublic`, `Proxy.dial` | CWE-918; OWASP SSRF prevention |
| The connection goes to the judged address literal; the name is resolved once | `Proxy.dial` | CWE-367 (DNS rebinding) |
| The dialer checks the address and port again right before `connect(2)` | `PublicControl` | defence in depth, NIST SC-7 |
| IP literals, single-label and local-only names refused before any lookup | `NormalizeHost` | CWE-20 |
| Ports 443 and 80 only; plain HTTP is GET/HEAD without a body, URL of at most 2048 bytes | `target`, `serveHTTP` | NIST CM-7; design exfiltration rule |
| Redirects are passed back, never followed by the proxy | `transport.RoundTrip` | CWE-601, CWE-918 |
| Deny by default: no mode, no start; unknown mode refuses everything; a bad list entry stops the start | `New`, `loadConfig`, `ParseHostList` | NIST AC-3, CM-6 |
| Requests per minute, bytes per day, connections, seconds per connection | `admit`, `spend`, deadlines | CWE-400, CWE-770; NIST SC-5 |
| Callers must be on a private or loopback address; the port is not published | `clientAllowed`, compose | CWE-441 (open proxy) |
| Not root (image and a start-up check), no capabilities, read-only root filesystem, `scratch` image | `Dockerfile.egress`, compose, `main.go` | CWE-250; CIS Docker 4.1, 5.3, 5.12, 5.25 |
| Refusals are fixed codes; logs hold a validated host name only | `deny`, `logLine` | CWE-117, CWE-532; OWASP LLM01 |
| The process ignores `HTTP_PROXY` and similar variables | `http.Transport{Proxy: nil}` | CWE-15 |
| Mode `gateway`: exact `host:port` targets only, private ranges only with an explicit switch, loopback, link-local and metadata never | `Relay.serveConnect`, `RelayAddrOK`, `NewRelay` | CWE-918, CWE-441; NIST SC-7, AC-4 |
| Mode `gateway`: the remote-mode node has no route out; the relay is the only container on the outbound bridge | `compose.remote-gateway.yml` | NIST SC-7; CIS Docker 5.x network segmentation |
| Mode `gateway`: TLS end to end through the tunnel; the node requires https and checks the certificate | node `gateway_proxy`, `P2P_NODE_REQUIRE_HTTPS=1` | CWE-319, CWE-295; NIST SC-8 |
| Mode `gateway`: idle tunnels closed, tunnels per minute and at once limited | `idleCopy`, `admit` | CWE-400, CWE-770 |
| Mode `socket`: one fixed target; the client cannot choose where its bytes go | `Bridge.dial`, `ParseBridgeTarget` | NIST AC-4, CM-7 |
| Mode `socket`: private addresses only, every answer judged, the judged literal dialled and checked again in `Control` | `BridgeAddrOK`, `NewBridge` | CWE-918, CWE-367; NIST SC-7 |
| Mode `socket`: no network listener; the Windows node never joins `win_internal`, the bridge is the only container there besides the VM | `listenSocket`, `compose.windows.yml` | NIST SC-7; CIS Docker 5.x network segmentation |
| Mode `socket`: socket 0660 in a 0750 tmpfs folder, owner 10008 and the node's group only; a stale socket is replaced, nothing else at that path is followed or removed; the folder must not be a link | `listenSocket`, `windows_sock` volume | CWE-732, CWE-59 |
| Mode `socket`: connections per minute and at once limited, idle connections closed | `admit`, `idleCopy` | CWE-400, CWE-770 |
| Mode `socket`: every setting validated (absolute clean path of at most 100 bytes, one `host:port`, ranges), root refused | `loadBridgeConfig`, `runSocket` | CWE-20, CWE-22, CWE-250; NIST CM-6 |

This follows the project's standards; it is not a compliance claim. Formal compliance needs an assessment.

## 4. How to use it

Check the proxy on a machine (the last check needs internet):

```sh
docker compose -f deploy/compose.egress.yml up --build --abort-on-container-exit --exit-code-from egress-check
docker compose -f deploy/compose.egress.yml down
```

The check container sits only on the internal network and tries a direct connection, the LAN, the host, metadata
addresses and other ports. It prints one line per check and exits 0 when the proxy held.

Mode `open`, with a public name that points at a private address (any such name works):

```sh
P2P_EGRESS_MODE=open P2P_EGRESS_PROBE_UNLISTED=- P2P_EGRESS_PROBE_PRIVATE=192.168.1.1.nip.io \
  docker compose -f deploy/compose.egress.yml up --build --abort-on-container-exit --exit-code-from egress-check
```

Every setting, flag and exit code: [commands/p2pegress.md](../commands/p2pegress.md). The compose file's keys:
[configuration/compose-egress.md](../configuration/compose-egress.md).

Mode `socket` is started by `deploy/volunteer/setup.sh --windows` with the rest of the Windows VM release; there is
nothing to set. Check a configuration by hand (as any user but root):

```sh
P2P_EGRESS_MODE=socket P2P_EGRESS_SOCKET=/run/p2p-windows/sandbox.sock P2P_EGRESS_SOCKET_TARGET=windows:7400 \
  ./p2pegress --check
# p2pegress: configuration ok (mode socket, socket /run/p2p-windows/sandbox.sock, target windows:7400)
```

In the running stack: `docker compose logs windows-bridge` shows one line per connection, and
`docker compose ps windows-bridge` its health. The settings of the two services:
[configuration/volunteer-compose.md](../configuration/volunteer-compose.md) ("The Windows node and its bridge").

## 5. Dependencies

None new. Go standard library only (`net/http`, `net/netip`). The image is `scratch` plus one static binary, built
with the Go toolchain image the node already pins by digest. No third-party package was added, so there is nothing to
check for CVEs in this change; `govulncheck` for the Go node module covers the standard library (PC batch).

Since 2026-11-11 that build image is `golang:1.27.4-alpine`
(`@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf`, Go 1.27.4). The image before it held
Go 1.27.3, where `govulncheck` reports GO-2026-6859 / CVE-2026-97054 (an HTTP/1 server can crash through a race in
`net/http` `MaxBytesReader`; the proxy is an HTTP/1 server). On Go 1.27.4 the scan finds nothing, in the source and
in the built `p2pegress` binary (section 8; [SECURITY-LOG.md](../SECURITY-LOG.md), "Go 1.27.4 in every Go build
image").

## 6. Limitations and known risks

- **Inside a tunnel the proxy sees nothing.** HTTPS is ciphertext to it: it cannot see the URL, the method or a request
  body, so it cannot stop a POST over HTTPS. The "no request body" rule for HTTPS is enforced by the web runner's
  fetcher (GET only, no body, [web-fetch.md](web-fetch.md)); the gateway asks for an approval before a new host. The proxy guarantees *where* traffic can go, not
  *what* is sent there.
- **A tunnel is checked by name and address, not by certificate.** A client could ask for an allowed host and speak to
  another site on the same address (shared hosting, CDNs). Mode `docs` is therefore a strong filter, not a perfect one.
- **Older Docker engines may forward DNS from internal networks.** Docker 29 (tested) does not resolve outside names
  on an internal network; older engines did. That does not open the LAN, but DNS queries are a slow side channel past
  the proxy. The check prints `warn` when it sees this; update Docker. The exact version of the change was not verified.
- **Windows and macOS (Docker Desktop):** there is no firewall hook, so the proxy and the internal network are the
  whole control. On Linux a `DOCKER-USER` rule that drops private destinations from `net-out` can be added as a second
  layer (design, section A.3; not built).
- **Mode `open` is the volunteer's connection.** Sites see the volunteer's address. The limits and the log are the
  mitigations; `docs` is the safer mode.
- **IP literals are always refused**, also public ones. A page that links to a bare address cannot be fetched.
- **Limits are per proxy, not per job.** One job can use the minute's or the day's allowance.
- **Tested:** unit tests with a fake resolver and dialer, and a real Docker run of the check in the cloud (Linux,
  Docker 29, both modes); see section 8. Docker Desktop on Windows is in the PC queue.
- **Mode `gateway` trusts the target the volunteer configured.** Whoever controls that gateway name (its DNS or its
  address) is who the node talks to; the node's certificate check and the gateway's Ed25519 job signatures are
  what make that safe, not the relay. With `--gateway-on-lan` the relay can reach one LAN address and port; the
  node still reaches nothing else there.
- **Mode `gateway` is Go-node only for now.** `P2P_NODE_GATEWAY_PROXY` is refused for the other node languages, so
  their remote mode would have no way out at all; the all-in-one stack uses the Go node.
- **Mode `gateway` with discovery:** a node that picks gateways from adverts (`discovery auto`) has no fixed target
  and cannot use the relay; it is refused at start.
- **Mode `gateway` on Windows:** remote mode on Docker Desktop is not yet in a PC batch.
- **Mode `socket` carries what the node sends.** It cannot tell a job from anything else; the runner's signature
  check is what stops an unsigned command. A process in the node container that runs as the node's group can use
  the socket like the node does (the node runs no jobs itself).
- **Mode `socket` and the VM's address.** The bridge accepts any private address for `windows`; Docker's resolver on
  `win_internal` answers with the VM container's address. Someone who can change the stack's Compose files can
  point it elsewhere, but only to a private address, and only on the networks the bridge is on (`win_internal`).
- **Mode `socket` is tested with a stand-in for the VM** in the cloud (no KVM there); the real VM in a PC batch
  waits for KVM in Docker Desktop on the test PC ([volunteer-windows-vm.md](volunteer-windows-vm.md)).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The proxy exits with code 2 at start | A setting is wrong: no `P2P_EGRESS_MODE`, a host entry that is not a host name, a limit out of range, or it runs as root. The log line names the setting. |
| `host_not_listed` | Mode `docs` and the host is not on the list. Add it to `P2P_EGRESS_ALLOW_HOSTS` (`.example.org` covers subdomains). |
| `private_address` for a site that should work | The name resolves to a private or special address from this machine (split DNS, a VPN, a filtering resolver). The proxy will not connect there. |
| `ip_literal` | The target is an address. Use the site's name. |
| `resolve_failed` | The proxy cannot resolve names: check that it is attached to `net-out` and that the machine has DNS. |
| `rate_limited` or `budget_exhausted` | The volunteer's limit. Raise `P2P_EGRESS_RATE_PER_MIN` or `P2P_EGRESS_MAX_MB_PER_DAY`, or wait (minute, UTC day). |
| `not_lending` | Lending is paused or outside your hours. `p2phost limits` says why. In a container, mount the file and set `P2P_LEND_LIMITS`. |
| The check prints `FAIL direct connection ... is impossible` | The check container has a route out: it must be attached only to the `internal: true` network. |
| The check prints `warn the internal network resolves public names` | An older Docker engine forwards DNS from internal networks. Update Docker. |
| Mode `gateway` exits with code 2 at start | No `P2P_EGRESS_GATEWAY_TARGETS`, an entry without a port, an IP target that the address rule refuses (a private address without `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE=1`, or loopback, link-local, metadata), or `ALLOW_PRIVATE` not `0` or `1`. |
| Mode `gateway` logs `refused:private_address` | The gateway name resolves to a private address. If the gateway really is on your LAN, re-run setup with `--gateway-on-lan`. |
| Mode `gateway` logs `target=- outcome=refused:host_not_listed` | Something asked for a tunnel to an address other than the gateway. For the node this means a wrong `gateway_url`; from anything else it is the relay doing its job. |
| The node logs heartbeat errors through the relay | `docker compose logs gateway-relay`: a `connect_failed` means the gateway is down or the port is wrong; `resolve_failed` means the name does not resolve from this machine. |
| Mode `socket` exits with code 2 at start | `P2P_EGRESS_SOCKET` is not a clean absolute path of at most 100 bytes, `P2P_EGRESS_SOCKET_TARGET` is not one `host:port` (an IP must be private), a limit is out of range, or it runs as root. |
| Mode `socket` exits with code 1: `the folder of P2P_EGRESS_SOCKET must exist and be a folder` or `exists and is not a socket` | The `windows_sock` volume is missing or something else is at the socket path. `docker compose down` and up again (the volume is tmpfs). |
| `windows-bridge` logs `refused:resolve_failed` | The VM container (`windows`) is not running: `docker compose ps windows`. |
| `windows-bridge` logs `refused:connect_failed` | The VM runs but its runner does not answer on 7400 yet (Windows still booting, or the runner's checks failed: `C:\p2p\config\config.log` in the VM, [files/windows-vm-oem.md](../files/windows-vm-oem.md)). |
| `windows-bridge` logs `refused:address_not_allowed` | `windows` resolved to an address that is not private. Check that nothing but the VM uses that name on `win_internal`. |

## 8. Test evidence

Recorded in [HistoryTest](../../HistoryTest/README.md) (cloud, Linux, Docker 29; commit `622c3a8` of the work branch):

| Run | What | Result |
|---|---|---|
| [2026-11-11_134506Z_egress_622c3a8](../../HistoryTest/runs/2026-11-11_134506Z_egress_622c3a8/RUN.md) | `go vet` (linux, windows) and `go test -race` of `internal/egress` | pass, 14 tests |
| [2026-11-11_134530Z_node-go_622c3a8](../../HistoryTest/runs/2026-11-11_134530Z_node-go_622c3a8/RUN.md) | `go vet` and all tests of the Go node module | pass |
| [2026-11-11_134613Z_egress_622c3a8](../../HistoryTest/runs/2026-11-11_134613Z_egress_622c3a8/RUN.md) | Real Docker run, mode `docs`: the probe on the internal network | pass, 23 checks |
| [2026-11-11_134640Z_egress_622c3a8](../../HistoryTest/runs/2026-11-11_134640Z_egress_622c3a8/RUN.md) | Real Docker run, mode `open`, with a public name that resolves to a private address | pass, 23 checks |
| [2026-11-11_141048Z_egress_c61c989](../../HistoryTest/runs/2026-11-11_141048Z_egress_c61c989/RUN.md) | Test PC, Docker Desktop for Windows, main `c61c989`: mode `docs` and mode `open` (with the private-address name), and the Go tests of `internal/egress` on Windows | pass, both modes exit 0 |
| [2026-11-11_141037Z_security-scan_c61c989](../../HistoryTest/runs/2026-11-11_141037Z_security-scan_c61c989/RUN.md) | Test PC: `govulncheck` of the node and gateway modules on Go 1.27.3 | partial: one finding, GO-2026-6859 (`net/http`), fixed in Go 1.27.4; the pinned Go image is updated in a separate change |
| [2026-11-11_193348Z_security-scan_c9b6587](../../HistoryTest/runs/2026-11-11_193348Z_security-scan_c9b6587/RUN.md) | After the build image moved to Go 1.27.4 (commit `c9b6587`): the Go stage of `deploy/Dockerfile.egress` built from an empty cache; `p2pegress` and `p2pegress-probe` report `go1.27.4`; `govulncheck -mode binary` on both | pass, no vulnerabilities found |
| [2026-11-11_193250Z_egress_c9b6587](../../HistoryTest/runs/2026-11-11_193250Z_egress_c9b6587/RUN.md) | Real Docker run, mode `docs`, image rebuilt with the Go 1.27.4 pin | pass, 23 checks |
| [2026-11-11_192547Z_node-go_c9b6587](../../HistoryTest/runs/2026-11-11_192547Z_node-go_c9b6587/RUN.md) | `govulncheck` of the node module on Go 1.27.4 | pass, no vulnerabilities found |

Gateway relay (mode `gateway`, 2026-11-12, cloud Linux):

| Run | What | Result |
|---|---|---|
| [2026-11-12_122823Z_gateway-relay_444e64c](../../HistoryTest/runs/2026-11-12_122823Z_gateway-relay_444e64c/RUN.md) | Go node module with `-race` (relay tests: targets, address rule, tunnel to a TLS server, refusals, private targets, idle close, rate and connection limits, healthz; node `gateway_proxy` tests), govulncheck, `p2pegress --check` (12 settings), node entrypoint (6 values), setup.sh remote-mode checks (10 cases) | pass |
| [2026-11-12_124046Z_volunteer-compare_63c7b65](../../HistoryTest/runs/2026-11-12_124046Z_volunteer-compare_63c7b65/RUN.md) | Real Docker run: the all-in-one stack in remote mode behind the relay (layout B of the comparison). Every node network isolated; through the relay the gateway opened and the host's other ports, a public address, metadata and an unlisted name were refused | pass |

Socket bridge (mode `socket`, 2026-11-12, cloud Linux, Docker 29):

| Run | What | Result |
|---|---|---|
| [2026-11-12_190352Z_egress-socket-bridge_3b170d2](../../HistoryTest/runs/2026-11-12_190352Z_egress-socket-bridge_3b170d2/RUN.md) | On the tree merged with main: gofmt, vet (linux, windows, darwin), every node-module test with `-race` (bridge: address rule, targets, the judged address, public, mixed, loopback, metadata and rebinding answers, resolve failure, busy, rate and idle limits; socket: settings, mode 0660, stale socket, link and file never replaced), govulncheck, `p2pegress --check` (14 cases) | pass, no vulnerabilities found |
| [2026-11-12_190449Z_windows-bridge-stack_3b170d2](../../HistoryTest/runs/2026-11-12_190449Z_windows-bridge-stack_3b170d2/RUN.md) | The stack run below again on the merged tree, images rebuilt | pass, 18/18 |
| [2026-11-12_185800Z_egress-socket-bridge_3af3362](../../HistoryTest/runs/2026-11-12_185800Z_egress-socket-bridge_3af3362/RUN.md) | The same Go checks before the bridge got its own refusal code `address_not_allowed` (it logged `private_address` for a refused answer) and before the main merge | pass |
| [2026-11-12_185640Z_windows-bridge-stack_3af3362](../../HistoryTest/runs/2026-11-12_185640Z_windows-bridge-stack_3af3362/RUN.md) | Compose (own and remote gateway), static and running hardening checks, setup.sh, and a real stack with a stand-in for the VM's runner: node to socket to bridge to `windows:7400`, the gateway lists the Windows node with a Windows sandbox, `win_internal` isolated (no other name, no bridge port) | pass, 18/18 |
| [2026-11-12_185511Z_windows-bridge-stack_3af3362](../../HistoryTest/runs/2026-11-12_185511Z_windows-bridge-stack_3af3362/RUN.md) | The first run of the same harness | fail, 14/17: harness faults (node names carry an id suffix; the stand-in's own health check counted), see its notes |

Not covered yet: Docker Desktop on macOS. The recorder blanks private addresses in the stored logs, so some probe
lines read `[REDACTED:private-ip]`.

Related gateway guardrails (`2027-01-01`): `P2P-AI-Gateways/Go/internal/egressguard` (`egressguard_test.go`) provides pure-code TLS 1.3 `X25519MLKEM768` post-quantum enforcement (`post_quantum_required`), strict IP/CIDR blocking (`address_not_allowed`), and MFA step-up authorization contracts; live wiring into the gateway relay remains pending.
