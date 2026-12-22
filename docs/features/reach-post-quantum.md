# Post-quantum key exchange between my machines (SHP-N3)

Status: **built 2026-12-22** in Go: `P2P-AI-Nodes/Go/internal/reach` (`keyexchange.go`, `tlshello.go`, `watchconn.go`),
used by `p2preach`, the Go node, `p2pegress` and the Go gateway's built-in agent. Plan row SHP-N3 of
[roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7. Concept from Sheprd (Apache-2.0),
ideas only, no code copied (credited in `CREDITS.md`).

Related: [commands/p2preach.md](../commands/p2preach.md), [commands/p2pegress.md](../commands/p2pegress.md),
[native-reach.md](native-reach.md), [reach-port-forward.md](reach-port-forward.md),
[relay-dial-allow-list.md](relay-dial-allow-list.md), [nat-traversal-design.md](nat-traversal-design.md).

## 1. Overview

Two machines of yours talk through a relay. The relay sees only ciphertext, but whoever runs it (or breaks into it)
can **record** that ciphertext today and try to decrypt it in ten or twenty years. If an elliptic curve alone protects
the keys, a large quantum computer could do that. A hybrid key exchange protects against it: X25519 and ML-KEM-768
(FIPS 203) together, so the recorded traffic stays secret as long as one of the two holds.

Go's TLS library has offered this hybrid by default since Go 1.24, so most sessions already had it. But nothing in this
repository named it, checked it, showed it or failed when it was missing, and no test proved that a relay sees
ciphertext only. This row adds:

* **one place** that sets the key exchange of every session between two machines (`reach.SessionTLS`);
* **the name of it** wherever a person looks: `post-quantum hybrid`, `classical` or `unknown`;
* **a switch** `--require-post-quantum on|off` (default `off`) that refuses a session without it, with a clear message on
  both ends;
* **a proof**: tests with a relay whose operator writes down every byte.

**The switch is off by default** because a machine with an older program would lose its connection. Turn it on when all
your machines show `post-quantum hybrid`.

## 2. How it works

```mermaid
flowchart LR
  P["program, e.g. the node<br/>(TLS client)"] --> D["p2preach dial, node or p2pegress<br/>reads the two hellos"]
  D -- "TLS to the relay" --> R[("relay<br/>sees ciphertext and the hellos")]
  R -- "TLS to the relay" --> S["p2preach serve or gateway agent<br/>reads the two hellos"]
  S --> G["gateway<br/>(TLS server)"]
  P == "one TLS 1.3 session, X25519MLKEM768, end to end" ==> G
```

### Which sessions this is about

A **session between two machines** is TLS 1.3 whose two ends are the two machines:

| Path | Who has the TLS session | How the key exchange is set |
|---|---|---|
| Relay | the program behind `dial` (or the node itself) and the gateway behind `serve` | The Go node uses `SessionTLS`. A program behind `p2preach dial` brings its own TLS; reach reads what the two agreed on |
| Direct: QUIC, TLS over TCP, QUIC through a TURN server | the two agents; the program's own TLS runs inside it as well | `SessionTLS` on both ends |
| Port forward (SHP-N15) | the two agents, on every path | `SessionTLS` on both ends |

The TLS **to** a relay, a rendezvous or a TURN server is not one of them. The relay is the other end of it, so it hides
the signaling from third parties only.

### The one place

`SessionTLS` allows TLS 1.3 only and lists four groups: X25519MLKEM768, then X25519, P-256 and P-384 for a peer that
lacks the hybrid. Go chooses the order itself and always takes the hybrid when both ends have it. Naming the groups in
code also means that the environment setting `GODEBUG=tlsmlkem=0` cannot switch the hybrid off unnoticed. Certificate,
name and pin checks are not touched.

### Where the name comes from

* On sessions that this code opens itself, from the finished handshake (`tls.ConnectionState`).
* On a relayed path the TLS belongs to the two programs. Both agents read the two hello messages as they pass
  (`tlshello.go`): what the client offers and what the server picks. They change, delay and hold back nothing.

`classical` means an elliptic curve alone, or TLS 1.2 and older. `unknown` means that no TLS handshake was seen, or a
group this code does not know. **On a relayed path `unknown` usually means that the program uses no TLS at all, and then
the relay can read everything.** reach adds no encryption of its own there.

### Where you see it

| Where | What it looks like |
|---|---|
| `p2preach dial`, one line per connection | `p2preach dial outcome=ok path=relay ... key_exchange="post-quantum hybrid"` |
| `p2preach serve` and the gateway's agent | `reach tunnel kind=connect port=8090 outcome=ok ... key_exchange="..."`, the same on `reach quic` and `reach tcp` lines |
| A new direct path | `reach dial kind=punch ... outcome=ok path=quic ... key_exchange="..."` |
| `p2preach forward` | `forward <id> open: ... key exchange: post-quantum hybrid` |
| `p2preach forwards list` | a KEY EXCHANGE column, and `key_exchange` in `--json`. A forward with several streams shows the weakest one |
| Go node, `GET /status` on the loopback listener | `gateway_key_exchange`, and `key_exchange` for every entry of `upstreams` |
| Go node log | `node: gateway connection host=... key_exchange="..."`, when it changes |
| `p2pegress` log | `egress kind=relay target=... outcome=ok ... key_exchange="..."` for gateways reached by relay name |

Only these fixed words are shown: never a key, a certificate or an address.

### The switch

| Program | Setting | Default |
|---|---|---|
| `p2preach serve`, `dial`, `forward` | `--require-post-quantum on\|off` | `off` |
| Go node | node.json `"reach": {"require_post_quantum": true}` | `false` |
| `p2pegress`, mode `gateway` | `P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM=1` | `0` |
| Go gateway, built-in agent | `GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM=on` | `off` |

With it on, a session without the hybrid is refused, whichever end it is set on and whichever path is used. On a
relayed path the agent holds the first bytes of each direction until it has read the hello, so a program without TLS
gets **no byte** across. The refusal is told to both ends:

* A TLS program gets the standard TLS alert `insufficient_security`. A Go program shows it as
  `remote error: tls: insufficient security level`.
* The agent that refused logs `outcome=refused:post_quantum_required`; the other one logs the same with `by=dialer` or
  `by=gateway`, or a sentence that says that the other side refused.
* `p2preach forward` prints `forward refused (post_quantum_required): ...` with what to do.
* The Go node writes `tls: refused gateway session host=... reason=post_quantum_required hint="..."` (at most once in
  five minutes for the same reason) and shows `refused` in `/status`.

In the **node** the setting is about the gateway connection as such, so it also counts for a gateway that is reached
directly, without a relay, and for `gateway_proxy`. It needs an `https` `gateway_url`. It stays in force in
`discovery: "auto"` (a gateway without the hybrid fails the probe and is never picked) and under `reach_mode`
`public` and `off`.

## 3. How it is secure

Trust boundaries: every byte from a relay, a peer and a local program is untrusted. The relay is **not** trusted with
content, and it cannot weaken the key exchange.

| Threat | Control | Standard |
|---|---|---|
| Recorded traffic is decrypted years later | X25519MLKEM768 whenever both ends have it; the switch refuses a session without it | FIPS 203, NIST SC-8, SC-12, SC-13, CWE-326 |
| Nobody notices that a session is only classical | Every session is named in logs, lists and `/status`; what is not recognised is `unknown`, never `post-quantum hybrid` | NIST AU-3, CWE-636 |
| A relay removes the hybrid from a hello, so that both ends settle for X25519 | Both TLS ends sign over the hellos as each of them saw them, so the handshake fails, with the switch off as well (`TestRelayCannotWeakenTheKeyExchange`) | CWE-757, NIST SC-8(1) |
| A relay reads the traffic | It never holds a key of the inner session. `TestRelaySeesOnlyCiphertext` records every byte at the relay's place and looks for a known text | CWE-319, NIST SC-8 |
| A program without TLS sends plain text through the relay | The log says `unknown`; with the switch on nothing is forwarded | CWE-319, CWE-636 |
| The check is passed with a fake or cut-up hello | A bounded parser, one hello per direction, exact lengths. Data before the check, early data, a hello after an alert and trailing bytes are refused | CWE-20, CWE-125, CWE-757 |
| Exhaustion through the parser | One hello of at most 16 KiB and one record are kept per direction, bytes are kept only as they arrive (never by a length field alone), and work is linear in them; waiting for a refusal to arrive is bounded in time and bytes | CWE-400, CWE-770, CWE-835 |
| A certificate or pin check gets lost | `SessionTLS` sets versions and groups only. The node's extra check runs after the certificate checks and cannot replace them (`TestKeyExchangeCheckKeepsCertificateChecks`) | CWE-295 |
| A typo leaves the switch off unnoticed | Only `on` and `off` (or `0` and `1`, or a strict boolean) are accepted; anything else stops the start | NIST CM-6, CWE-20 |
| Leaks in logs | Fixed words only, no key material and no address | CWE-532, CWE-117 |

**No cryptography of our own.** The key exchange is Go's `crypto/tls`. This code sets which groups may be used and reads
which one was used.

### What a relay still learns

Encryption between the two ends hides **what** is said. It does not hide **who** talks to whom, when and how much. The
operator of a relay (or whoever breaks into it) can see:

* the public key of the serving machine (it registers with it), and for every connection the gateway id or route id that
  is dialed (a hash of that key) and the port;
* the IP address of the serving machine and of every machine that dials it;
* when each connection starts and ends, how many bytes go each way, and the sizes and times of the packets, which can
  give away what kind of traffic it is;
* the first message of each side, which TLS sends in the clear: the server name (it holds the gateway id), the
  protocol names (ALPN) and the key exchange groups on offer;
* on a relay in dial allow-list mode: the public key of the dialing device, and the serving machine's list of the
  devices that may dial it;
* when a direct path is tried: the addresses both sides offer for it, public ones and those of the local network;
* **everything**, when a program uses no TLS on a relayed path (`key_exchange="unknown"`).

The relay does not see the gateway's certificate (TLS 1.3 encrypts it) and not a byte of the content.
`TestWhatARelayStillLearns` keeps the main lines of this list honest.

### What the hybrid does not do

* **It does not protect identities.** The machines still prove who they are with Ed25519 or ECDSA keys. Somebody with a
  large quantum computer *at the time of the connection* could forge those. Recorded traffic stays safe; a live attack of
  that kind does not exist today. Post-quantum signatures (FIPS 204, FIPS 205) are a later step.
* **It does not hide the list above.**

In FIPS mode Go allows the hybrid, P-256, P-384 and P-521 for the key exchange, and not X25519 alone. Following these
standards does not make a deployment certified or compliant; that needs an assessment.

### The Python node

The Python node is deprecated (ADR-034), so it got no new hardening. What its TLS can do was measured against the Go
side on 2026-12-22:

| Path of the Python node | Library | Key exchange |
|---|---|---|
| Relay: its own TLS from Python's `ssl` | OpenSSL 3.5.9 | `post-quantum hybrid` |
| Relay: the same Python 3.13.18 | OpenSSL 3.0.13 (for example the `python3` of Ubuntu 24.04) | `classical` |
| Direct QUIC | aioquic 1.9.2 with cryptography 50.0.2 | `post-quantum hybrid` |

OpenSSL has ML-KEM since version 3.5. The pinned image of the Python node (`python:3.13-slim`, Debian 13) contains
OpenSSL 3.5.10, so it should have the hybrid; this was read from the image's files, the image itself was not run.

Python's `ssl` module cannot say which group a session has, so the Python node cannot show it and cannot require it. A
node.json with `require_post_quantum` stops its start instead of being ignored (CWE-636). The Go side of the connection
does name it, and can refuse it.

## 4. How to use it

**See what your sessions have.** Nothing to set up. Connect and look at the log line of `p2preach dial`, or on a Go node:

```
curl -s http://127.0.0.1:8081/status | python3 -c 'import json,sys; print(json.load(sys.stdin)["gateway_key_exchange"])'
```

**Require it**, when every machine shows `post-quantum hybrid`:

```
# Serving machine
p2preach serve --relay https://relay.example.org/ --key-file ~/.p2preach/agent.key \
  --forward 8090=127.0.0.1:8090 --require-post-quantum on
# Dialing machine
p2preach dial --relay https://relay.example.org/ --to <agent id>.reach.p2p-ai.invalid:8090 --require-post-quantum on
# A port forward
p2preach forward ... --remote-port 3000 --require-post-quantum on
```

Go node, in node.json:

```json
{ "reach": { "relays": ["https://relay.example.org/"], "require_post_quantum": true } }
```

Go gateway with the built-in agent: `GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM=on`. Volunteer stack:
`P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM=1` for `p2pegress`.

It is enough to set it on one of the two ends. Setting it on both also covers a session with a machine that has other
settings.

## 5. Dependencies

No new dependency. Go standard library (`crypto/tls`, Go 1.27.5 toolchain; X25519MLKEM768 has been in it since Go 1.24)
and quic-go v0.65.0, which was used before and takes its TLS from Go. `govulncheck` v1.9.0 ran over the Go modules as
part of the runs in section 8.

## 6. Limitations and known risks

* **Off by default.** Until you turn it on, a classical session works and is only named.
* **TLS 1.3 is now needed on every reach path.** A gateway that speaks TLS 1.2 only no longer works through a relay
  or a punched path with the Go node (log: `reason=no_tls13`). Direct `https` gateways keep TLS 1.2 as before.
* **On a relayed path the agents read the hellos only.** A program that starts a handshake on purpose and then sends
  something else is not caught. Both programs belong to the person who turned the switch on.
* **The word is about the hellos, also when the handshake fails afterwards.** The log line of a session that never came
  about may still name one.
* **A refusal can be forged.** The alert is not signed. Somebody on the path, the relay for example, can end a session
  with it and put a wrong reason in a log. It can end the session anyway, and can never get one through.
* **An older `p2preach forwards` command cannot read the list of a newer agent**, because the list got a new field. Use the
  same version for both.
* **The desktop app does not show the word yet.** Its Connectivity page still reads the log lines.
* **Not covered:** the TLS to relays, rendezvous and TURN servers has no switch (Go offers the hybrid there too), nor
  has traffic outside reach, such as the hub links.
* **On Windows only the Go tests ran**, on GitHub's machine; nobody has tried the programs there yet (PC check SHP-PC-N3 in the
  plan). For macOS the code is only compiled.

## 7. Troubleshooting

| What you see | Cause and fix |
|---|---|
| `key_exchange="classical"` | One of the two programs has no hybrid. Go: build with Go 1.24 or newer. OpenSSL: 3.5 or newer |
| `key_exchange="unknown"` on a relayed path | The program sends no TLS: the relay can read it. Use `https`, or a port forward, which encrypts by itself |
| `reach: refused: this side requires a post-quantum key exchange and this session has none` | The switch is on here. Update the other machine, or set it to `off` |
| `refused by the other side as not secure enough` | The switch is on at the other machine. Update the program that lacks the hybrid |
| A program says `tls: insufficient security level` | The same, told to the program with the standard TLS alert |
| Node log `reason=no_tls13` | The gateway speaks no TLS 1.3. Turn it on there |
| `/status` shows `"gateway_key_exchange": "refused"` | The newest connection was refused; the node's log has the reason and a hint |
| Discovery rejects a gateway with `no post-quantum key exchange (reach.require_post_quantum)` | That gateway has no hybrid; it would be refused after joining as well |
| `reach.require_post_quantum works in the Go node only` | You run the Python node. Use the Go node, or remove the key and require it on the gateway side |
| `forwards list` says `bad answer on the admin socket` | The `p2preach` that asks is older than the agent. Use the same version for both |

## 8. Test evidence

| Run | Verdict | What it holds |
|---|---|---|
| [`2026-12-22_153801Z_reach_4b682df`](../../HistoryTest/runs/2026-12-22_153801Z_reach_4b682df/RUN.md) | pass | The workflow's Go, Python, scripts, DCO, secret scan and SAST jobs replayed locally on commit `4b682df`; the pushed commits hold the same code, they were only rebased over changes to the website and the documentation (69 Go package results `ok` with the race detector where the workflow uses it, 1082 + 12 Python tests passed and 11 skipped, govulncheck without a finding, SAST gate `new: 0`), the row's own tests repeated, the hello parser fuzzed for a minute (613,371 inputs) and the measurement of the Python node |
| [`2026-12-22_151440Z_reach_ad10588`](../../HistoryTest/runs/2026-12-22_151440Z_reach_ad10588/RUN.md) | fail | The first full replay. Two steps failed: two new integer conversion findings of gosec in the hello parser, corrected since, and a test of another area that only failed because the recorder had put gitleaks on the PATH. Its note says more |
| [`2026-12-22_170841Z_ci-reach-windows_fef9381`](../../HistoryTest/runs/2026-12-22_170841Z_ci-reach-windows_fef9381/RUN.md) | partial | GitHub's own CI on a pull request of another area that holds all of this feature. The Go tests ran on Windows Server 2025 and none of this feature's is named as failed; the job is red because of a test of another area. Its Go, Python, SAST and scan jobs on Linux passed |

What the tests cover:

| Test | What it shows |
|---|---|
| `TestRelaySeesOnlyCiphertext` | A recorder at the relay's place writes down every byte while sessions carry a known random text, through the plain relay and the allow-list relay, with the switch off and on: the text never appears, every hello offers the hybrid and every answer picks it |
| `TestRelaySeesOnlyCiphertextOfAPortForward` | The same for a web page through a port forward: not the page, the path, the headers, the port or the forward's own messages |
| `TestRelayEyesAreOpen` | The control: without TLS the same recorder does find the text, the word is `unknown`, and the switch on either side stops it before the relay sees any of it |
| `TestRelayedPeerWithoutHybrid` | A program, and a gateway, that has X25519 only: works and is named while the switch is off, refused at either end while it is on |
| `TestRelayCannotWeakenTheKeyExchange` | A relay that strikes the hybrid out of the hello gets no session, switch off or on |
| `TestWhatARelayStillLearns` | The list in section 3 |
| `TestDirectPaths...`, `TestPortForward...` | The word and the refusal on QUIC, TLS over TCP, TURN and port forwards, for both ends |
| `TestHelloScan...`, `FuzzHelloScan`, `TestWatchedConn...` | Hostile hellos: cut, too long, repeated extensions, wrong lengths, an alert before a hello, early data, a hello byte by byte |
| `TestNodeKeyExchangeWithItsGateway` and the other tests in `key_exchange_test.go` | The Go node with a hybrid, a classical and a TLS 1.2 gateway, through a relay and directly; status, log, discovery and `reach_mode` |
| `TestRequirePostQuantumEndToEnd` | The `p2preach` commands with real flags |
| `TestGatewayModeKeyExchange` | `p2pegress`: log line, refusal code, and the alert the node gets |
| `TestOnePlaceSetsTheGroups` | No other file of the Go node module sets key exchange groups |
| `TestPythonDialerInterop`, `TestPythonSSLKeyExchange` | The measurements of the Python node; they run only when a Python is named in `P2P_PY_DIALER` |

Not tested: the programs by hand on Windows; macOS; a real relay on the internet; the Python node's container image; FIPS mode.
