# Python node: built-in relay dial and direct QUIC path (ADR-026 phase 2b)

Status: **built 2026-11-17**. Part 1 is the relay path (PR 579). Part 2 is the direct QUIC path through both NATs.
Design: [nat-traversal-design.md](nat-traversal-design.md), sections 4.4 to 4.6 and 9, phase 2b. Asked for by the
TandemForge interop thread (Pheonix, D8 "both": ship `p2preach` first, then a native Python dial side).

## 1. Overview

A gateway behind NAT is reached at `https://<gateway id>.reach.p2p-ai.invalid:PORT`. The Python node used to need a
separate `p2preach dial` process for that, with `gateway_dial` pointing at it, so TandemForge (which embeds the Python
node) had to ship and start that binary. With the `reach` block in `node.json`, the Python node does it itself:

* **Relay path (part 1):** each gateway connection goes through one of the gateway's relays. It uses only the
  standard library and always works when a relay does.
* **Direct path (part 2):** after the first relayed connection, the node punches a UDP path through both NATs in the
  background and carries new connections as QUIC streams. This is the Go agent's protocol, byte for byte. It needs
  the optional `aioquic` package. Without it, or when the punch fails (for example behind a symmetric NAT), the relay
  carries everything.
* **Rendezvous only:** with no relay, the node signals through HTTPS rendezvous services and every connection uses
  the direct path.

## 2. How it works

```mermaid
sequenceDiagram
    participant H as Node HTTP client (httpx.Http)
    participant F as RelayForwarder (127.0.0.1)
    participant P as PunchDialer (asyncio thread, one UDP socket)
    participant R as Relay (p2preach relay)
    participant G as Gateway agent (p2preach serve)
    H->>F: connection 1
    F->>R: TLS, DIAL <id> <port>, OK
    H->>G: the node's own TLS through F and R
    F->>P: maybe_punch()
    P->>R: STUN (UDP, same socket)
    P->>R: TLS, PUNCH <id>, offer {nonce, cands}
    R->>G: punch
    G-->>P: signed answer {peer, cands, cert, public_key, sig} (via R)
    P->>G: 1-byte probes, then QUIC (TLS 1.3, ALPN p2preach/1)
    H->>F: connection 2
    F->>P: splice(): a new QUIC stream, 2-byte port
    H->>G: the node's own TLS inside the QUIC stream
```

* `p2pnode/reach.py`: `RelayForwarder` listens on `127.0.0.1` (a port the system picks). The node's HTTP client sends
  the gateway connection there, as with `gateway_dial`. For each connection it uses the QUIC path when one is up, and
  otherwise the relays in order: verified TLS, `DIAL <id> <port>`, the answer read byte by byte, then a two-way copy.
* `p2pnode/reach_quic.py`: `PunchDialer` runs an asyncio loop in one thread with one UDP socket, which carries STUN,
  probes and every QUIC connection. The mapping STUN reports is therefore the one the gateway punches through.
  1. Candidates: the STUN-mapped address, then the address of the default route (for a gateway behind the same NAT).
  2. Signaling: the relays first (`PUNCH`), then the rendezvous services (`POST /v1/reach/connect`).
  3. `check_answer` verifies everything (section 3).
  4. Probes go out, and QUIC is opened to every allowed gateway candidate at once. The first handshake that
     completes and presents the signed certificate wins.
  5. A keepalive every 15 s holds both NAT mappings open. When the path closes, connections go back to the relay.
     A failed punch is retried after 2 minutes.
* Wire format: `P2P-AI-Nodes/Go/internal/reach/relayproto.go` and `punch.go`. Log lines use the Go agent's shape
  (`p2preach dial outcome=ok path=relay|quic ...`, `reach dial kind=punch gateway=<id> outcome=ok|failed ...`), so the
  desktop Connectivity page reads both alike.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A config or advert points the node at an internal service | Relay and rendezvous URLs: `https` only, no userinfo, path, query or fragment; a literal address must be public unless `allow_private_relay`; never unspecified, multicast, link-local (cloud metadata) or reserved; never a relay name. STUN entries: `host:port` from an allow-list of characters, public literals only | CWE-918, CWE-20 |
| A relay, rendezvous or attacker impersonates the gateway on the direct path | The answer must be signed by the key whose SHA-256 is the gateway id, over this node's fresh nonce, the gateway id, both candidate lists and the hash of the QUIC certificate. The certificate must hold that key; it is the only trusted root in QUIC's TLS 1.3 handshake, with the relay name as server name, and after the handshake the node checks the peer sent exactly that certificate. Base64 must be canonical | CWE-290, CWE-345, CWE-347, CWE-295 |
| The relay or the path reads traffic | TLS 1.2+ to the relay, fully verified; inside, the node's own TLS (CA, relay name, pins) runs end to end on both paths and is unchanged | CWE-319, NIST SC-8 |
| The punch is used as a reflection weapon | At most 8 candidates, canonical text, never unspecified, multicast, link-local or loopback; private candidates only when both sides show the same single public address; 12 one-byte probes per candidate over 3 s; a failed punch waits 2 minutes; the relay also keeps only the node's own public candidates | CWE-406, CWE-918 |
| Forged STUN answers | Only an answer to our own CSPRNG transaction id counts; bounded parse (1280 bytes, 16 attributes, nothing past the end) | CWE-345, CWE-330, CWE-125 |
| The forwarder becomes an open relay for the LAN | Binds 127.0.0.1 only; the gateway id and port are fixed at start | CWE-441, NIST SC-7 |
| Exhaustion | 15 s relay deadline, 8 s for a whole punch, 2048-byte answer line, 8 KiB rendezvous answer, 64 local connections, 5-minute idle close, at most 1 MiB queued per QUIC stream before reading pauses, QUIC idle timeout 60 s | CWE-400, CWE-770 |
| Relay text or addresses in logs | Only allow-listed error codes or error class names, never an address (the PC run checks the logs for the test addresses) | CWE-117, CWE-532 |
| A wrong type turns a switch on | Strict booleans; relays only for a relay-name `gateway_url`, never with `gateway_dial` or `discovery: "auto"` | CWE-1287, CWE-441 |
| A failure falls back to something weaker | Fail safe: a failed punch or a missing aioquic leaves the relay path in use; nothing is ever sent unencrypted or unverified | NIST SC-24 |

Other local programs can also connect to the loopback port. They get only what `p2preach dial` already gives: a TCP
path to the gateway's allowed port, where they still need the node's TLS, token and keys. FIPS note: TLS 1.3 in QUIC
with AES-GCM; Ed25519 is allowed by FIPS 186-5; aioquic's cryptography is the `cryptography` package (OpenSSL), and
FIPS mode depends on how that OpenSSL is built. This follows the project's standards; it is not a compliance claim.

## 4. How to use it

Install the direct path (optional): `pip install -r P2P-AI-Nodes/Python/requirements-punch.txt`, or with hashes,
`pip install --require-hashes -r deploy/requirements/node-punch.txt`.

In `node.json` (the gateway operator's join file gives these values):

```json
{
  "gateway_url": "https://<40 hex gateway id>.reach.p2p-ai.invalid:8090",
  "tls": {"ca_file": "gateway-ca.pem", "pin_sha256": "<64 hex>"},
  "reach": {
    "relays": ["https://relay.example.org/"],
    "rendezvous": [],
    "stun": [],
    "punch": true,
    "ca_file": "",
    "allow_private_relay": false
  }
}
```

| Key | Type | Default | Allowed | Security impact |
|---|---|---|---|---|
| `reach.relays` | list of strings | `[]` | 0 to 4 distinct `https://host[:port][/]` URLs; needs a relay-name `gateway_url` | Where the encrypted gateway traffic goes when no direct path is up; also the STUN servers and the first signaling path; public hosts only by default |
| `reach.punch` | boolean | `true` | `true`, `false` | Try the direct path (needs aioquic). `false` keeps everything on the relay |
| `reach.rendezvous` | list of strings | `[]` | 0 to 4 https URLs, the same rules as `relays` | Signaling for the punch after the relays; with no relay, the only one |
| `reach.stun` | list of strings | `[]` | 0 to 4 `host:port`, public literals only | Extra STUN servers; required when there is no relay |
| `reach.ca_file` | string | `""` (system roots) | a PEM bundle path | Which CAs may sign the relays' and rendezvous' certificates; keep it to their operator's CA |
| `reach.allow_private_relay` | boolean | `false` | `true`, `false` | Allows private or loopback relay and rendezvous addresses (LAN, tests). Leave it off on the internet |

Rendezvous only (no relay): `"relays": [], "rendezvous": ["https://rv.example.org/"], "stun": ["stun.example.org:3478"]`.
Leave `gateway_dial` empty when `reach` lists a relay or rendezvous; the two are refused together.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Python standard library | 3.13 | relay path (socket, ssl, threading), asyncio for the direct path | n/a |
| aioquic (optional) | 1.8.0 (latest on PyPI) | QUIC and TLS 1.3 for the direct path (RFC 9000/9001), so no QUIC or TLS code is written here | 2026-11-17: OSV.dev, no advisory ever published for aioquic; CISA KEV 2026.11.13, none |
| aioquic's tree | pylsqpack 1.1.1, pyOpenSSL 26.4.0, service-identity 26.1.0, certifi 2026.10.23, attrs 26.1.0, cryptography 50.0.2, cffi 2.1.1, pycparser 3.12 | QPACK, certificate chain and host name checks, CA bundle | 2026-11-17: OSV.dev, no advisory for these versions; KEV none |

Hash-pinned lock: `deploy/requirements/node-punch.txt` ([deploy-requirements.md](../files/deploy-requirements.md)).

## 6. Limitations and known risks

* IPv4 only on the direct path (the UDP socket is IPv4); IPv6 gateway candidates are skipped, and the relay still works.
* Router port mapping (phase 4, `--portmap`) is not in the Python dialer, and on purpose not in the Go dialer either
  (decided 2026-11-23). The gateway side's mapping already gives a dialer behind a symmetric NAT a direct path
  (`punch_nat_e2e.py --scenario portmap` and `python-symmetric`). A dialer-side mapping would only add the rare case
  where both sides are symmetric and only the dialer's router speaks PCP or NAT-PMP. Nodes also mostly run in Docker,
  where a mapping would point at the Docker host, not the dialer (the reason the volunteer setup does not offer
  `--portmap` on the gateway either). It would also mean a PCP and NAT-PMP client in Python, which is more code that
  talks to the router. The relay fallback covers that rare case. Revisit with the native agent (phase 6), which runs
  on the host.
* aioquic does not limit how much a stream writer queues; the dialer pauses reading the local side above 1 MiB, using
  an aioquic internal (`_streams[...].sender._buffer`). If a later aioquic renames it, the pause stops working (it
  never blocks), so re-check this on every aioquic update. `TODO(security)`: replace with a public API when aioquic has one.
* `discovery: "auto"` still joins only gateways without a relay; relay-name gateways found by discovery are a follow-up.
* TandemForge's vendored copy of `p2pnode` gets both modules with its next `scripts/sync_p2pnode.py`; it then needs
  aioquic in its own lock for the direct path.
* **Post-quantum key exchange (measured 2026-12-22, SHP-N3):** the node gets the hybrid X25519MLKEM768 with OpenSSL 3.5 or
  newer (relay path) and with aioquic 1.9.2 and cryptography 50.0.2 (direct path). With OpenSSL 3.0 the relay path is
  classical. Python's `ssl` module cannot say which one a session has, so this node cannot show it, and
  `reach.require_post_quantum: true` stops the start. The Go agent on the other side names it and can refuse it:
  [reach-post-quantum.md](reach-post-quantum.md#the-python-node).

## 7. Troubleshooting

| Error or log line | Meaning and fix |
|---|---|
| `reach.relays needs gateway_url https://<gateway id>.reach.p2p-ai.invalid:PORT` | Relays apply only to a gateway behind a relay; copy `gateway_url` from the join file |
| `use reach.relays or gateway_dial, not both` | Remove `gateway_dial` (and stop the separate `p2preach dial`) |
| `without reach.relays, reach.punch and at least one reach.stun server are needed` | Rendezvous only needs the direct path; add a STUN server |
| `reach without relays needs the punch, and aioquic is not installed` | Install `requirements-punch.txt`, or add a relay |
| log `reach: aioquic is not installed, so no direct path is tried` | Everything uses the relay; install aioquic for direct connections |
| log `reach dial kind=punch ... outcome=failed err=TimeoutError` | No direct path (often a symmetric NAT on one side); the relay keeps working; the next try is in 2 minutes |
| log `p2preach dial outcome=failed err=no_gateway` | The gateway agent is not registered at the relay: start the gateway's `p2preach serve` |
| log `err=SSLCertVerificationError` | The relay's certificate is not trusted: check `reach.ca_file` |
| `reach.require_post_quantum works in the Go node only: this node cannot tell a session's key exchange` | Use the Go node, or remove the key and require it on the gateway side |

## 8. Test evidence

* Part 1: `tests/test_reach.py`, 27 of 27, including interop with `p2preach relay` and `p2preach serve`; the whole
  Python node suite, 952 passed ([run](../../HistoryTest/runs/2026-11-17_124717Z_node-python_8703dd3/RUN.md)); after
  merging main, 969 passed ([run](../../HistoryTest/runs/2026-11-17_125153Z_node-python_ddcfc2b/RUN.md)).
* Part 2, cloud: the Go test `TestPythonDialerInterop` (the real Go relay and gateway agent, the Python dialer as a
  subprocess: relay first, then 3 of 3 over QUIC), the Go reach package with `-race`, the Python reach tests with
  aioquic (37 of 37) and the whole Python node suite without aioquic (978 passed), plus the dependency check
  ([run](../../HistoryTest/runs/2026-11-17_130817Z_reach_dc65c3c/RUN.md)).
* Part 2, Windows PC, two real NATs in Docker: all seven scenarios of `scripts/punch_nat_e2e.py`, 93 of 93. Python
  behind a cone NAT punched and moved the download to QUIC; behind a symmetric NAT it failed cleanly and kept the relay
  ([run](../../HistoryTest/runs/2026-11-17_131246Z_reach_dc65c3c/RUN.md)). The first try failed on a harness timing
  issue, kept as evidence ([run](../../HistoryTest/runs/2026-11-17_130756Z_reach_31c6d19/RUN.md)).
