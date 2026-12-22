# Reach rendezvous: hole-punch signaling over HTTPS (ADR-026 phase 3b)

Status: built 2026-11-17. Pheonix chose on 2026-11-17 to build both signaling paths: "Both so there is fallbacks here". Relays keep carrying the punch signaling, and an HTTPS rendezvous on hubs, directories, public gateways or a standalone `p2preach rendezvous` is a second, independent path. Design context: [nat-traversal-design.md section 4.4](nat-traversal-design.md#44-rendezvous-signaling).

## 1. Overview

A hole punch needs a way for the two agents to swap candidates (the addresses and ports their NATs map them to) before either can reach the other. Phase 2 sends that swap over the relay tunnel the gateway already holds. That stops working when the relay is down, when it refuses the dialer, or when the gateway holds no relay tunnel at all.

The rendezvous is a small HTTPS service that carries the same signed swap with no tunnel:

* A gateway agent registers with a signed message, then long-polls for offers. Both are outbound HTTPS, so no port is opened.
* A dialer posts its candidates for a gateway id and waits a few seconds for the gateway's signed answer.
* Both sides then punch and open QUIC exactly as in phase 2.

It runs in four places, with one protocol and one set of test vectors:

| Where | Code | Switch |
|---|---|---|
| Standalone agent | `P2P-AI-Nodes/Go/internal/reach/rendezvous.go`, `p2preach rendezvous` | the command |
| Go gateway and federation hub | `P2P-AI-Gateways/Go/internal/gateway/reach_rendezvous.go`, on the API listener and the hub member listener | `GATEWAY_REACH_RENDEZVOUS=on` |
| TypeScript discovery directory | `decentralized/directory/src/rendezvous.ts` | `DIRECTORY_REACH_RENDEZVOUS=on` |
| Client side, both agents | `rendezvous.go` (`runRendezvous`, `signalRendezvous`) | `--rendezvous` on `p2preach serve` and `dial`, `P2P_EGRESS_REACH_RENDEZVOUS` |

## 2. How it works

```mermaid
sequenceDiagram
  participant G as gateway agent (behind NAT A)
  participant R as rendezvous (HTTPS)
  participant D as dialer agent (behind NAT B)
  G->>R: POST /v1/reach/register (signed by the gateway key, for this host)
  R-->>G: token (10 min), poll_s 25
  G->>R: GET /v1/reach/inbox (Bearer token, long poll)
  D->>R: POST /v1/reach/connect {gateway_id, nonce, cands}
  R-->>G: offers [{offer_id, nonce, cands (filtered)}]
  G->>R: POST /v1/reach/answer {offer_id, answer signed by the gateway key}
  R-->>D: 200 {answer}
  D->>D: checkAnswer: signature, gateway id = hash of key, peer list subset of offer
  G-->>D: probes both ways, then QUIC verified against the gateway key
```

Order of signaling at the dialer: every relay first, then every rendezvous. With no relay configured, the rendezvous is the only signaling and the punched QUIC path is the only path, so the first connection already goes over QUIC.

### 2.1 Protocol `P2PREACH-RV-V1`

JSON over HTTPS. Request bodies are at most 4 KiB and must be `application/json`; unknown fields are refused. Error replies are `{"error": "<code>"}`.

**`POST /v1/reach/register`**

| Field | Type | Rule |
|---|---|---|
| `v` | integer | `1` |
| `gateway_id` | string | 40 lower-case hex; must equal the first 20 bytes of SHA-256 of `public_key` |
| `public_key` | string | standard base64 of the 32-byte Ed25519 key, canonical padding |
| `nonce` | string | 64 lower-case hex, fresh; a seen nonce is a replay until it expires |
| `expires_at` | integer | Unix seconds, in the future and at most 120 s ahead |
| `sig` | string | base64 Ed25519 signature over the payload below |

Signed payload, UTF-8, joined by `\n`: `P2PREACH-RV-REG-V1`, `gateway_id`, `nonce`, `expires_at` in decimal, and the host. The host is the rendezvous URL's `host[:port]` in lower case, the way the agent addressed it. The server checks it against its configured host (`--host`, `GATEWAY_REACH_RENDEZVOUS_HOST`, `DIRECTORY_REACH_RENDEZVOUS_HOST`) or, when none is set, the request's `Host` header.

Reply `200 {"token": 64 hex, "expires_in": 600, "poll_s": 25}`. Errors: `400 bad_request`, `400 bad_expiry`, `401 bad_signature`, `409 replay`, `503 full`. A new registration for the same id replaces the old token and ends the old long poll; queued offers are kept.

**`GET /v1/reach/inbox`** with `Authorization: Bearer <token>`: a long poll of up to 25 s. Reply `200 {"offers": [{"offer_id": 32 hex, "nonce": 64 hex, "cands": ["ip:port", ...]}]}` (up to 8 offers), `204` when nothing arrived, `401 unknown_token`. A new poll ends the previous one.

**`POST /v1/reach/answer`** (Bearer): `{"offer_id", "answer"}`. `answer` is the gateway's signed punch answer object, exactly as on the relay (`peer`, `cands`, `cert`, `public_key`, `sig`), at most 3072 bytes. Reply `204`; `404 unknown_offer` for an offer that is unknown, expired or made to another gateway; `409 answered`.

**`POST /v1/reach/connect`**: `{"v": 1, "gateway_id", "nonce": 64 hex, "cands": [1 to 8 canonical "ip:port"]}`, plus the optional TURN fields `turn_cands` (0 to 2 canonical, public `ip:port`; private, loopback, link-local and multicast refused) and `turn_lend` (boolean) from [turn-relay.md](turn-relay.md). Both are passed to the gateway in its inbox offer and left out of the offer when unused. Any other field is refused. The server keeps only candidates whose address is the request's own source address, or a private (RFC 1918, CGNAT, unique local) non-loopback address. It waits up to 6 s for the answer. Reply `200 {"answer": {...}}`; errors `400 bad_request`, `400 bad_candidates` (nothing left after the filter), `404 no_gateway`, `429 rate_limited` (30 per minute per source address), `503 busy`, `504 timeout`.

Candidates must be in canonical text, the form Go's `netip.AddrPort.String` prints: no leading zeros, no port 0, IPv6 in brackets and RFC 5952 form. IPv4-mapped IPv6, zones, unspecified, multicast and link-local addresses are refused, and loopback only in tests.

### 2.2 Test vectors

`decentralized/protocol/vectors/reach-rendezvous.json` holds registration vectors (TEST ONLY seeds): seed, id, public key, nonce, expiry, host, the exact payload and the signature. The Go agent (`TestRendezvousVectors`), the Go gateway (`TestReachRendezvousVectors`) and the TypeScript directory (`shared vectors` test) each rebuild the payload and signature. The two servers also accept the vector as a real registration at the vector's host and time, refuse it again as a replay, and refuse it at another host.

## 3. How it is secure

The rendezvous is not a trust anchor. It can drop or delay messages, which a second rendezvous or a relay covers. It cannot forge a path: the answer is signed by the gateway key and checked by the dialer against the id it was asked to reach, and QUIC is then verified against the same key.

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Spoofing a gateway's registration | Signature by the gateway key; the id must be the key's hash | CWE-290, NIST IA-3 |
| Replaying a captured registration, here or at another rendezvous | Fresh nonce kept until expiry; expiry at most 120 s ahead; the signed host names this rendezvous | CWE-294, CWE-345 |
| Guessing or timing a token | 256-bit random token, constant-time compare, 10 min life | CWE-208, CWE-330 |
| A gateway answering another's offers | Offers are bound to the gateway id of the token | CWE-639 |
| Using the rendezvous to aim probes at a third party | Dialer candidates kept only when they are its own source address or private | CWE-406, CWE-918 |
| Flooding | 4 KiB bodies, bounded registrations (default 1024), 8 offers per gateway, one long poll per gateway, 30 connects per minute per source (an IPv4 address or an IPv6 /64; the budget map holds at most 10,000 sources, drops idle ones first and then the least recently used one, never all at once: 2026-12-03, P7-S3), fixed waits, stale state swept; the gateway's and directory's per-IP limiters run first | CWE-400, CWE-770, NIST SC-5 |
| Malformed input | Strict types, patterns and sizes; unknown fields refused; canonical candidate text | CWE-20, CWE-347 |
| Eavesdropping on tokens | HTTPS only: TLS 1.2 or later; the gateway and directory refuse to switch it on without TLS (the directory also allows a TLS proxy in front) | CWE-319, NIST SC-8 |
| Information in logs | Log lines carry gateway ids and outcomes, never addresses or tokens; `p2preach rendezvous` discards TLS handshake error lines, which hold client addresses | CWE-532 |

The agents' HTTPS client to a rendezvous always verifies the certificate (system roots or `--ca`), follows no redirects, uses no proxy, and reads answers of at most 8 KiB. A rendezvous given as a private or loopback IP address is refused unless `--allow-private-relay` is set (LAN and tests). The dialing side also judges the address that a name resolves to, on every connection; cloud metadata and link-local addresses are never reached ([files/address-rule.md](../files/address-rule.md)).

## 4. How to use it

**Standalone, on a public host:**

```bash
p2preach rendezvous --cert /etc/p2p/rv.pem --key /etc/p2p/rv.key --listen :8444
```

**On a public Go gateway or hub** (`GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY` must be set):

```bash
GATEWAY_REACH_RENDEZVOUS=on            # off by default
GATEWAY_REACH_RENDEZVOUS_HOST=hub.example.org:8443   # optional; default: the request's Host header
GATEWAY_REACH_RENDEZVOUS_MAX=1024      # registrations at once, 1-100000
```

It answers on the API listener and, on a hub, on the member listener too.

**On the discovery directory:**

```bash
DIRECTORY_REACH_RENDEZVOUS=on DIRECTORY_TLS_CERT=/tls/dir.pem DIRECTORY_TLS_KEY=/tls/dir.key node dist/directory/src/main.js
```

**Gateway agent behind NAT, relay plus rendezvous fallback:**

```bash
p2preach serve --relay https://relay.example.org/ --rendezvous https://hub.example.org:8443/ \
  --key-file /data/discovery-key --forward 8090=gateway:8090
```

**Rendezvous only, no relay** (logs a SECURITY-WARNING: there is no fallback path):

```bash
p2preach serve --rendezvous https://hub.example.org:8443/ --stun stun.example.org:3478 \
  --key-file /data/discovery-key --forward 8090=gateway:8090
p2preach dial --rendezvous https://hub.example.org:8443/ --stun stun.example.org:3478 \
  --to <gateway id>.reach.p2p-ai.invalid:8090
```

The reach sidecar does the same with `P2P_EGRESS_REACH_RENDEZVOUS` and `P2P_EGRESS_REACH_STUN` ([p2pegress.md](../commands/p2pegress.md)).

**Volunteer setup** ([volunteer-setup.md](../commands/volunteer-setup.md)): a gateway behind NAT adds `--rendezvous URL[,URL...]` to `--relay`, and its nodes get `--gateway-rendezvous` (join files carry `reach_rendezvous`). Setup always keeps the relay: a rendezvous without a relay is refused there.

### 4.1 Rendezvous-only adverts (no relay)

A gateway with no relay at all can still be found through discovery, as long as nodes can punch to it:

```
GATEWAY_DISCOVERY_ADVERTISE=on
GATEWAY_DISCOVERY_PUBLIC_URL=            # empty: the advert names <gateway id>.reach.p2p-ai.invalid
GATEWAY_DISCOVERY_ATTACH_URL=
GATEWAY_DISCOVERY_REACH_RENDEZVOUS=https://hub.example.org/
GATEWAY_DISCOVERY_REACH_STUN=stun.example.org:3478,203.0.113.9:3478
GATEWAY_REACH_SERVE_RENDEZVOUS=https://hub.example.org/   # the in-process agent registers there
```

The advert's `reach` object is then `{"relays": [], "rendezvous": [...], "stun": [...]}`. Rules, the same in the gateway,
the Go node and the TypeScript protocol library: 0-4 entries each, distinct, public only (STUN `host:port` with a port
1-65535; never localhost, `.local`, private, link-local or metadata addresses), and either at least one relay or at
least one rendezvous service and one STUN server. A Go node in `discovery: "auto"` that picks such a gateway probes and
connects by punching (`reach.punch` on, no relay); if both sides sit behind symmetric NATs, the probe fails and the node
picks another gateway.

### 4.2 Rendezvous-only gateways with the volunteer setup

```bash
# Gateway at home, no relay, no port forwarding (STUN: the public set by default):
./setup.sh --role gateway --rendezvous https://hub.example.org
# Its node operators (setup prints this line):
./setup.sh --gateway-url https://<id>.reach.p2p-ai.invalid:8090 --gateway-rendezvous https://hub.example.org \
  --gateway-id volunteer-gw --pubkey-file gateway_public_key_hex --ca-file ca.pem --pin <pin> --token-stdin < enroll_token
```

The gateway's connectivity agent (`compose.reach-gateway.yml`) then runs `p2preach serve` with an empty `--relay`,
the rendezvous list and the STUN servers; the node's gateway relay sidecar punches with its own STUN servers. Both
sides refuse `--stun off` here, because neither could learn its public address. The desktop app issues and imports
join files for such gateways (`reach_rendezvous` without `reach_relays`), and its Built-in engine joins them with the
Go node's own punch dialer. `--join auto` picks them only when this computer has STUN servers (`p2pnode --join-pick
--join-pick-punch`). Hole punching from inside a Docker bridge adds Docker's own NAT; it usually keeps the UDP port,
but if punching fails, run the native gateway (`GATEWAY_REACH_SERVE_*`) or keep a relay.

## 5. Dependencies

Standard libraries only: Go `net/http`, `crypto/ed25519`, `crypto/tls`; Node `node:crypto`, `node:http`, `node:net`. The QUIC path after the punch uses the existing `github.com/quic-go/quic-go` pin of the reach agent (unchanged; see [nat-traversal-design.md section 7](nat-traversal-design.md#7-dependencies)). No dependency was added, so there is no new CVE exposure.

## 6. Limitations and known risks

* With no relay, a symmetric NAT on either side means no connection at all. Use a relay as well wherever you can.
* The rendezvous holds state in memory only. A restart drops registrations, and the agents register again after their backoff.
* Rendezvous-only adverts (2026-12-07): a gateway may advertise `GATEWAY_DISCOVERY_REACH_RENDEZVOUS` with no relay when it also lists public STUN servers in `GATEWAY_DISCOVERY_REACH_STUN` (see section 4.1). Go nodes from 2026-12-07 accept such adverts and punch; older nodes and the deprecated non-Go nodes refuse them (`bad_shape`) and keep using relayed gateways. The volunteer setup builds them with `--rendezvous` alone (no `--relay`; needs STUN servers) and its nodes join them with `--gateway-rendezvous` alone or `--join auto` (setup 2026-12-07, section 4.2).
* Behind a TLS-terminating proxy, the directory takes the source address from `X-Forwarded-For` (`DIRECTORY_TRUST_PROXY=1`). Run it only behind a proxy that overwrites that header, or the candidate filter can be fooled.
* The dialer's offer is not signed (the node may be anonymous), as on the relay. The candidate filter keeps a forged offer from aiming probes anywhere but the forger's own address.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `register ... outcome=refused:signature` | The host the agent signed differs from what the server checks. Use the same `host[:port]` in the URL as the server's `--host`, or leave `--host` empty. |
| `bad_expiry` | The agent's clock is more than about 2 minutes off. Fix the clock (NTP). |
| `connect ... refused:candidates` | The dialer sent only addresses that are neither its source nor private. Give it a STUN server (`--stun`) on the same network path as the rendezvous. |
| `504 timeout` | The gateway is registered but did not answer within 6 s. Check its logs for `reach punch kind=answer`. |
| Directory exits with `DIRECTORY_REACH_RENDEZVOUS=on needs ...` | Set `DIRECTORY_TLS_CERT`/`KEY`, or `DIRECTORY_TRUST_PROXY=1` behind a TLS proxy. |

### 4.3 Operator statistics (2026-12-07)

`GET /v1/admin/reach/stats` (admin or `admin_observe`) returns the rendezvous's counts since start: outcomes by
`kind:outcome` (for example `connect:ok`, `connect:failed:timeout`, `connect:refused:rate`), quota hits, live
registrations against `GATEWAY_REACH_RENDEZVOUS_MAX`, and the busiest gateway ids. The desktop's Connectivity page
shows it under **Services this gateway runs for others**. Counts and gateway ids only; the rendezvous never keeps
addresses in them (CWE-200, CWE-532). Rate-limited connects are now logged as `connect outcome=refused:rate`.

## 8. Test evidence

* Unit and integration suites: Go reach and command packages, Go gateway, TypeScript directory (see the HistoryTest runs linked from [CHANGELOG.md](../CHANGELOG.md)).
* Rendezvous-only adverts (2026-12-07): `HistoryTest/runs/2026-12-07_083353Z_reach-rendezvous-only_838db46` (TS protocol 18/18, TS directory 34/34, Go node and gateway packages).
* Two NATs with no relay, on the PC: `scripts/punch_nat_e2e.py --scenario all` ([punch-nat-e2e.md](../commands/punch-nat-e2e.md)).
