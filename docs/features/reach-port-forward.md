# Forward a port of a remote dev server to my machine (SHP-N15)

Status: **built 2026-12-22** in the Go connectivity agent (`P2P-AI-Nodes/Go/internal/reach/portforward.go`,
`portforwardadmin.go`; `p2preach serve --port-forward-*`, `p2preach forward`, `p2preach forwards list|close`).
Plan row SHP-N15 of [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7. Concept from
Sheprd (Apache-2.0), ideas only, no code copied (credited in `CREDITS.md`). **Off unless configured:** an agent
exposes no port until its operator lists one.

Related: [commands/p2preach.md](../commands/p2preach.md#port-forwarding-forward-forwards-and-serve---port-forward--shp-n15-2026-12-22)
(every flag), [files/port-forward-lists.md](../files/port-forward-lists.md) (the two allow-lists),
[relay-dial-allow-list.md](relay-dial-allow-list.md) (SHP-N2), [relay-directory.md](relay-directory.md) (SHP-N4),
[reach-mode.md](reach-mode.md), [teleport-workspace.md](teleport-workspace.md) (SHP-N7: a git checkout moves through a forward).

Not to be confused with [reach-portmap.md](reach-portmap.md): that page is about asking a home router to open a port
(PCP, NAT-PMP). This page is about reaching a dev server on another machine.

## 1. Overview

An agent on another machine of yours starts a dev server, say on port 3000. You want to open it in the browser of
the machine you sit at. Both machines are behind NAT and the dev server listens on loopback only, as it should.

With this feature the remote machine's operator lists port 3000 and your device's key. On your machine you run
`p2preach forward`, and `http://127.0.0.1:3000` on your machine now reaches `127.0.0.1:3000` on the remote one,
through the reach tunnel that already exists (relay, allow-list relay, relay list or punch).

It solves three problems of the plain `serve --forward` / `dial` pair when used for this:

* `--forward` is set once by the operator and takes any `HOST:PORT`. Here a device asks for a port at run time, and
  the answer can only ever be a listed port on loopback.
* The serving side did not know **who** was connected. Here every forward is tied to the device key that opened it,
  listed with the time, and can be closed.
* `dial` carries bytes as they are and expects the caller to run its own TLS. A dev server speaks plain HTTP. Here the
  two agents encrypt the stream themselves, so a relay sees ciphertext only.

## 2. How it works

```mermaid
sequenceDiagram
  participant B as browser (my machine)
  participant F as p2preach forward (my machine, 127.0.0.1:3000)
  participant R as relay (or direct path)
  participant S as p2preach serve (remote machine)
  participant D as dev server (remote, 127.0.0.1:3000)
  F->>R: dial the agent's service port (4700), as any reach dial
  R->>S: stream (existing tunnel and forward map)
  F->>S: TLS 1.3 inside the stream, both sides prove their Ed25519 key
  F->>S: {"t":"open","port":3000}
  Note over S: key on the key list? port on the port list? under the cap?
  S-->>F: {"t":"ok","forward":"<32 hex id>"} (this stream stays open, ping every 20 s)
  B->>F: TCP connection to 127.0.0.1:3000
  F->>S: new stream, TLS 1.3, {"t":"conn","forward":"<id>"}
  S->>D: connect to 127.0.0.1:3000 (then [::1]:3000)
  S-->>F: {"t":"ok"}, then raw bytes both ways
```

* **One more entry in the forward map.** `serve` opens a listener on `127.0.0.1` with a port the kernel picks and
  adds `4700=<that listener>` to its forward map (the number can be changed with `--port-forward-service`). Nothing
  else in the tunnel, the relay or the dialer changed. Every reach path and its caps apply as before.
* **The control stream is the forward.** The stream that carried `open` stays open. When it ends (the device stops,
  the path breaks, the operator closes it), the forward and all its connections end. The device pings every 20 s; a
  forward whose device is silent for 60 s is closed.
* **One stream per TCP connection.** Each connection your browser opens becomes its own stream with its own TLS
  session and a `conn` request that names the forward id.
* **The target is built on the serving side.** The request holds a port number and nothing else. The serving agent
  connects to `127.0.0.1:<port>`, and to `[::1]:<port>` when nothing answers on IPv4 (some dev servers bind IPv6
  loopback only).
* **Listing and closing.** With `--port-forward-admin PATH` the serving agent opens a Unix socket. `p2preach forwards
  list` and `forwards close` use it. A UI can read the same JSON.

Code: `internal/reach/portforward.go` (protocol, server, client), `internal/reach/portforwardadmin.go` (admin socket),
`cmd/p2preach/forwardcmds.go` (flags and commands). `cmd/p2preach/relaycmds.go` now shares the dial flags between
`dial` and `forward` (`parseDialSetup`).

### Audit lines

The serving agent writes one line for every decision. They contain fixed words, ids and numbers only.

```
reach portfwd kind=open outcome=ok forward=<32 hex> key=<40 hex> port=3000
reach portfwd kind=open outcome=refused reason=port_not_allowed key=<40 hex> port=22
reach portfwd kind=open outcome=refused reason=unknown_key key=<40 hex> port=0
reach portfwd kind=conn outcome=refused reason=too_many_conns key=<40 hex> port=3000
reach portfwd kind=stream outcome=refused reason=handshake
reach portfwd kind=close reason=operator forward=<32 hex> key=<40 hex> port=3000 conns=4 bytes_in=912 bytes_out=20480 s=75
```

`key` is the key id of the device: the first 20 bytes of the SHA-256 of its public key, in hex. It is the same id
`p2preach keygen` prints. `reason` after `kind=close` is one of `client`, `operator`, `idle`, `revoked`, `shutdown`.

### Refusal words

| Word | Meaning | What to do |
|---|---|---|
| `unknown_key` | The device's key is not on the serving side's key list | Add the device's public key to the list, then `kill -HUP` the agent |
| `port_not_allowed` | The port is not on `--port-forward-ports` | The operator adds the port and restarts the agent |
| `too_many_forwards` | `--port-forward-max` forwards are open, or this device has its share open (`--port-forward-max-per-device`) | Close one (`forwards close`) or raise the cap |
| `too_many_conns` | The forward has `--port-forward-max-conns` connections open | Wait, or raise the cap |
| `unknown_forward` | The forward was closed, or the id belongs to another key | Start `p2preach forward` again |
| `target_down` | Nothing listens on that loopback port right now | Start the dev server |
| `bad_request` | A message of the wrong shape | Use the same version on both sides |
| `post_quantum_required` | One side has `--require-post-quantum on` and the session has no post-quantum key exchange | Update `p2preach` on the other machine, or set the switch to `off` |

## 3. How it is secure

Trust boundaries: the service listener gets bytes from relays, from any device that can dial the agent, and from
local processes. Nothing is trusted before the TLS handshake proved a key that is on the list. The relay is
semi-trusted and carries ciphertext. The admin socket is a local boundary guarded by file permissions.

| Threat | Control | Standard |
|---|---|---|
| A forward is pointed at another host or an internal service (SSRF) | The protocol has no host field. The serving agent builds the address from a fixed loopback literal and a port that is on the operator's list, and checks again that the connected address is loopback. No name is resolved. The port list accepts numbers only | CWE-918, CWE-441, OWASP A10:2021, NIST AC-4 |
| Something is exposed that nobody chose to expose | Off by default. The port list is empty by default and an agent with an empty list does not start the service. Port-forward flags without a port list stop the start | NIST CM-7, AC-3, CM-6 |
| A stranger opens a forward | Mutual TLS 1.3 inside the stream. The device's certificate carries its Ed25519 key and the handshake proves the private key. The key must be on the key list. An empty list allows nobody | CWE-306, CWE-287, NIST IA-3 |
| A relay (or anyone on the path) reads or changes dev-server traffic, or stands in for the agent | The device pins the serving agent's public key; the TLS session runs end to end between the two agents | CWE-295, CWE-300, NIST SC-8, SC-23 |
| The local listener is reachable from the LAN | `forward` accepts a literal loopback address only. `0.0.0.0`, `[::]`, a LAN address or a host name is refused, three times over: when the flag is read, when the listener is opened, and on the bound address before anything is dialled | CWE-668, CWE-441 |
| One listed device uses another device's forward | A forward can be used only by the key that opened it. Another listed key gets `unknown_forward`, the same word as for an id that does not exist | CWE-639, CWE-203 |
| A removed device keeps its access | A key removed from the list (file re-read on SIGHUP) loses its open forwards and their connections at once | CWE-613, NIST AC-2(3) |
| Nobody knows what is open | Every forward is listed with the key id, port and time, and every open, refusal and close is logged | NIST AU-2, AU-3, AU-12 |
| Forgotten forwards stay open | Closed after `--port-forward-idle` without a connection, after 60 s without a ping, and when the agent stops | CWE-613, NIST AC-12, SC-10 |
| Resource exhaustion | Caps on forwards (8), connections per forward (16), streams in handshake, message size (256 bytes), handshake time (10 s) and idle time. The tunnel's own `--max-conns` still bounds everything from the network | CWE-400, CWE-770, NIST SC-5 |
| Hostile messages | Strict JSON, unknown fields refused, one value per line, ids of exact shape | CWE-20 |
| Log injection, leaks in logs | Audit lines hold fixed words, hex ids and numbers. No address, payload or key material. A refusal from the peer is never echoed: unknown words are shown as `unknown` | CWE-117, CWE-532 |
| Another local user lists or closes forwards | The admin socket's directory must be closed to group and others, the socket is mode 0600, and there is no TCP admin port. Only a dead socket is replaced; a file, a link or a live socket is never removed | CWE-732, CWE-276, CWE-59, NIST AC-6 |

Cryptography: TLS 1.3 from the Go standard library with Ed25519 certificates made from the agents' own keys (the same
helper as the QUIC direct path). No own cryptography. In FIPS mode on RHEL check that your Go build's module accepts
Ed25519 (FIPS 186-5) before relying on this. The key exchange is the post-quantum hybrid X25519MLKEM768 when both
machines have it. Since 2026-12-22 (SHP-N3) it is shown for every forward (`forwards list`, the `open` lines), and
`--require-post-quantum on` refuses a forward without it on either side: [reach-post-quantum.md](reach-post-quantum.md).

Writing this code does not make a deployment compliant with any of the standards named. That needs an assessment.

## 4. How to use it

On both machines the agent runs as an ordinary user (it refuses root).

1. **Device (the machine you sit at): make a key, once.**
   ```
   p2preach keygen --public-key --out ~/.config/p2preach/device.key
   ```
   Line 3 of the output is the device's public key. Give it to the serving machine.
2. **Serving machine: list the device and the port, start the agent.**
   ```
   mkdir -m 700 -p ~/.p2preach
   echo "<device public key>   # my laptop" > ~/.p2preach/forward-keys
   p2preach serve --relay https://relay.example.org/ --key-file ~/.p2preach/agent.key \
     --port-forward-ports 3000 --port-forward-keys ~/.p2preach/forward-keys \
     --port-forward-admin ~/.p2preach/forwards.sock
   ```
   `p2preach keygen --public-key --out ~/.p2preach/agent.key` prints the agent's id (line 1) and public key (line 3);
   the device needs both.
3. **Device: open the forward.**
   ```
   p2preach forward --relay https://relay.example.org/ \
     --to <agent id>.reach.p2p-ai.invalid:4700 --server-key <agent public key> \
     --device-key-file ~/.config/p2preach/device.key --remote-port 3000
   ```
   Open `http://127.0.0.1:3000`. Use `--listen 127.0.0.1:8080` for another local port. Ctrl-C ends the forward.
4. **Serving machine: see and close forwards.**
   ```
   p2preach forwards list --admin ~/.p2preach/forwards.sock
   p2preach forwards close --admin ~/.p2preach/forwards.sock <forward id>
   ```
5. **Remove a device:** delete its line from the key file and run `kill -HUP <pid of p2preach serve>`. Its forwards
   close at once.

With an allow-list relay (SHP-N2) one list can do both jobs: start `serve` with `--dial-allow FILE` (or
`--dial-allow-fleet`) and leave `--port-forward-keys` out. The devices that may dial are then the devices that may
open forwards. The device adds `--dialer-key-file` and `--to-key`; `--device-key-file` and `--server-key` default to
them.

## 5. Dependencies

No new dependency. Go standard library only (`crypto/tls`, `crypto/ed25519`, `net`). The module's pinned versions are
unchanged (Go 1.27.5 toolchain; `go.mod` not touched). `govulncheck` v1.9.0 ran over both Go modules on 2026-12-22
as part of the run in section 8.

## 6. Limitations and known risks

* **Go agent only.** The gateway's in-process agent, the Python node and p2pegress do not offer or use the service
  yet. No UI shows the list yet; `forwards list --json` is the data a UI would read.
* **TCP only.** No UDP, so no HTTP/3 to the dev server.
* **The port list needs a restart to change.** Only the key list is re-read on SIGHUP.
* **Fair share of forwards.** Since 2026-12-26 one device can use half of `--port-forward-max` when more than one device is
  allowed (`--port-forward-max-per-device` sets another number). Two devices together can still use all of them; raise
  `--port-forward-max` if needed.
* **Local processes can reach the service listener** on the serving machine (it is on loopback). They still need a
  listed key, but they can hold handshake slots for up to 10 s each. Mitigation: the stream cap; do not run the agent
  on a machine shared with users you do not trust.
* **Whoever may use your local port may use the forward.** The listener on your machine is on loopback; every local
  process and user of your machine can connect to it. A dev server without a login is then open to them.
* **A listed port is whatever listens there.** If the dev server stops and another program takes the port, the
  forward reaches that program. List only ports you control.
* **Browser origin.** The page is served from `127.0.0.1:<local port>`. A dev server that checks the `Host` header
  or allowed origins may need that origin added; pick the same local port as the remote one to avoid most of it.
* **The admin socket is POSIX only for now.** On Windows the directory check is skipped and the socket was not
  tested; see PC check SHP-PC-N15 in the plan. Keep the socket in your user profile.
* **Key ids in logs** let anyone who reads the serving agent's log see which device opened what. That is the purpose
  of the audit lines; protect the log like other audit data (NIST AU-9).

## 7. Troubleshooting

| What you see | Cause and fix |
|---|---|
| `forward refused (unknown_key)` | The device's public key is not in the key file, or the agent was not told (`kill -HUP`) |
| `forward refused (port_not_allowed)` | The port is not in `--port-forward-ports` on the serving side |
| `--listen must be a loopback address and port` | Give `127.0.0.1:PORT` or `[::1]:PORT`. Other addresses are refused on purpose |
| `--server-key does not match the gateway id in --to` | The id in `--to` and the key belong to different agents |
| `the serving agent is offline at its relays, or this device's key is not on its dial allow-list` | An allow-list relay answered "offline". Check that the agent runs and that the device is on its dial list |
| `forward failed: ... the serving agent's key does not match` | Wrong `--server-key`, or something on the path answered in the agent's place. Do not work around it |
| `forward failed: reach: relay refused the dial: no_gateway` | The agent is not registered at that relay (yet) |
| The browser shows "connection reset" | `target_down`: the dev server is not running. The device's log has `kind=conn outcome=failed reason=target_down` |
| `the serving side closed the forward` | Closed by the operator, by the idle timer, by a key removal, or the agent stopped. Start `forward` again |
| `--port-forward-admin: ... must not be accessible by group or others` | `chmod 700` the socket's directory |
| `--port-forward-service is already a --forward port` | Pick another number with `--port-forward-service` and use it in `--to` |

## 8. Test evidence

Cloud container, Linux, Go 1.27.5, 2026-12-22. Windows and macOS were **not** tested.

- [2026-12-22_100151Z_reach_11c69fb](../../HistoryTest/runs/2026-12-22_100151Z_reach_11c69fb/RUN.md): verdict **pass**. CI replay of both Go
  modules (gofmt, vet, `go test -race -count=1 ./...`, build, `govulncheck` v1.9.0: no vulnerabilities found), API-docs
  and DCO checks: 60 packages passed, 0 failed, 14 without tests. Then the real binaries as an unprivileged user:
  three `p2preach` processes (relay, serve, forward) and a tiny HTTP server: 14 of 14 checks passed (fetch through the
  forward, loopback-only bind, `forwards list` with the opener's key id, port not listed, unknown key, `0.0.0.0` bind,
  a host in the port list, operator close, audit lines, no payload in the relay log, socket mode and removal).

- [2026-12-22_101544Z_reach_164e880](../../HistoryTest/runs/2026-12-22_101544Z_reach_164e880/RUN.md): verdict **pass**. The same replay and
  real-binary check again after rebasing onto newer Go changes on main: 60 packages passed, 0 failed; 14 of 14.

- [2026-12-22_102502Z_reach_5f03266](../../HistoryTest/runs/2026-12-22_102502Z_reach_5f03266/RUN.md): verdict **fail**.
  The replay after a second rebase. The Nodes module (where this feature lives), gofmt, vet, build, `govulncheck` and
  the 14 real-binary checks passed. One gateway test failed, `TestInjectRelayRestartNeedsOwnerOptIn`, on a 3 s wait.
  This feature changes no gateway file, and that test alone failed about 1 time in 8 here, so it is a timing fault
  that was there before; it is not fixed by this change.
- [2026-12-22_103549Z_gateway_5f03266](../../HistoryTest/runs/2026-12-22_103549Z_gateway_5f03266/RUN.md): verdict
  **pass**. The gateway module's tests again on the same commit.

What the Go tests cover (`internal/reach/portforward_test.go`, `cmd/p2preach/forwardcmds_test.go`):

| Test | What it shows |
|---|---|
| `TestPortForwardFetchListAndClose` | HTTP fetch through a forward; listing with key id, port and time; an operator close cuts a live connection and ends the device side |
| `TestPortForwardRefusals` | port not allowed, unknown key, wrong pinned server key, too many forwards, too many connections, target down, another key using a forward id, malformed and oversized requests, a request with a `host` field, no client certificate, a non-Ed25519 certificate, wrong ALPN, TLS 1.2, plain bytes |
| `TestPortForwardLoopbackOnly` | `0.0.0.0`, `[::]`, LAN addresses and host names refused on the device; a wildcard listener refused on both sides before anything is dialled |
| `TestPortForwardConfigFailsClosed` | empty port list, missing key list, bad ports and caps refused; an empty key list allows nobody |
| `TestPortForwardRevocationAndIdle` | removing a key closes its forward at once and keeps the others; the idle timer closes an unused forward |
| `TestPortForwardDeviceStopAndServerShutdown` | close reasons `client` and `shutdown` |
| `TestPortForwardThroughRelay` | the whole path through the relay, with the open protocol and with an allow-list relay and one shared key list; a stranger is refused on both |
| `TestPortForwardAdminSocket` | list and close over the socket, mode 0600, hostile requests, a live socket, a file, a link and an open directory refused, a stale socket replaced |
| `FuzzReadFwdMsg` | the message parser (seed corpus in CI; 15 s of fuzzing by hand found nothing, not archived) |
| `TestPortForwardCommandsEndToEnd`, `TestPortForwardArgumentsFailClosed` | the commands in-process end to end, and 43 argument sets that must exit 2 |

Not tested: Windows and macOS; the direct QUIC and TCP paths with a forward (they use the same forward map, but no
test drives a forward over them); long-running forwards under load; a real browser.
