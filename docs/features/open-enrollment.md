# Open enrollment (gateway side)

Phase 3a of the decentralized network ([ADR-021](../DECISIONS.md), [design](decentralized-network-design.md)).

## 1. Overview
By default a node needs the gateway enrollment token (`GATEWAY_ENROLL_TOKEN`) to attach. With open enrollment a node may attach
**without** the token. This is what lets a node that found a gateway through discovery attach with no shared secret. It is off by
default and bounded.

## 2. How it works
`GATEWAY_NODE_OPEN_ENROLLMENT=true` makes `POST /v1/node/hello` accept a missing or wrong token. The rest of the handshake
(Ed25519 proof of key possession) is unchanged. Such a peer is marked `open`. Since 2026-12-26 a gateway that only takes such nodes may leave `GATEWAY_ENROLL_TOKEN` empty; then no
request can present a token, and HTTP registration stays closed:
- It is always routed at trust level `public`, whatever `GATEWAY_NODE_TRUST` or an approval says. Since 2026-12-26 the approval
  answer (`effective_trust`), the audit line, credits and the contributor-account rule use that level as well.
- At most `GATEWAY_NODE_OPEN_MAX` (default 20, 1..1000) open peers exist at once, counting unfinished hellos. Past that, hello returns 503 `registry_full`.
- A peer that attached with the token cannot be replaced by a tokenless hello for the same key (no downgrade or hijack of its session slot).
- `GATEWAY_NODE_REQUIRE_APPROVAL` still applies if on.
- Token holders are not limited by the open cap.

### 2.1 Enrollment limits (rank 9c, added 2026-11-23)
The open cap alone lets one party fill every open slot with fresh keys. So each source address and each address
range may bring only a few **new** node keys a day (`enroll_limits.go`):

| Scope | Prefix | Setting | Default | Allowed |
|---|---|---|---|---|
| address | IPv4 /32, IPv6 /64 | `GATEWAY_NODE_OPEN_PER_ADDRESS_DAY` | 3 | 1..1000 |
| range | IPv4 /24, IPv6 /56 | `GATEWAY_NODE_OPEN_PER_RANGE_DAY` | 10 | the address limit..10000 |

- A key already counted in the window (a node reconnecting) never counts again.
- Each window lasts 24 hours from its first key.
- Past a limit, hello returns 429 `rate_limited` with `Retry-After: 3600`, and the log names the scope.
- The source address is the connection's, or behind a trusted proxy the one the client-IP rule accepted.
- At most 20000 windows are kept; when the table is full of live windows a new address is refused (fail closed).
- Token holders are not limited.

`GATEWAY_DISCOVERY_ENROLLMENT=open` and `GATEWAY_NODE_OPEN_ENROLLMENT=true` must be set together, so an advertisement never
describes a different door than the real one.

## 3. How it is secure
- Opt-in, default off, fail closed: wrong config (no node port, with `GATEWAY_NODE_ALLOWED_PEERS`, bad cap) stops start-up (CWE-636).
- Public trust only: a stranger never gets `trusted` work or the ability to read private prompts (CWE-269, CWE-306; see [trust levels](gateway-trust-levels.md)).
- Sybil cost (design 5, CWE-770, NIST SC-5): new keys per address and per range per day are bounded; the limiter's
  own table is bounded and fails closed when full (CWE-400); an address that does not parse is refused (CWE-20).
- Bounded (CWE-770, NIST SC-5); failed hellos still feed the per-IP failure limiter only for token failures when open is off.
- No downgrade of token sessions (CWE-287).
- Advertised enrollment matches reality (CWE-451).

## 4. How to use it
```
GATEWAY_NODE_LISTEN=0.0.0.0:8090            # with TLS
GATEWAY_NODE_OPEN_ENROLLMENT=true
GATEWAY_NODE_OPEN_MAX=20
GATEWAY_NODE_OPEN_PER_ADDRESS_DAY=3         # new keys a day per address
GATEWAY_NODE_OPEN_PER_RANGE_DAY=10          # new keys a day per /24 or /56
GATEWAY_DISCOVERY_ENROLLMENT=open           # only when advertising
```
Open nodes appear in the admin node list with trust `public`. Only requests whose key allows `min_trust: public` reach them.

**Volunteer stack (ADR-037 P4, added 2026-12-01):** `setup.sh --role gateway --public-host gw.example.org
--open-enrollment --advertise-to https://dir.example.org` (desktop app: "Let nodes from the public network join")
sets the settings above plus advertising with `GATEWAY_DISCOVERY_TLS_PIN=auto`, and keeps approval on. A node joins it
with `setup.sh --role node --join auto --directories https://dir.example.org` (no token; it checks the gateway's
certificate against the pin in the signed advert). See
[desktop-config-gateway-sandbox.md](desktop-config-gateway-sandbox.md) section 2.5.

## 5. Dependencies
None new. CVE check: not applicable (no new package).

## 6. Limitations and known risks
- An attacker with many addresses or ranges is slowed, not stopped. Turn on [reputation](node-reputation.md) so new
  nodes get little traffic, and approval for credits ([contributor-credits.md](contributor-credits.md)).
- Anyone can attach up to the cap and occupy slots (availability only); raise the cap or turn on approval to manage this.
- Open nodes are untrusted: they can return wrong answers. Do not rely on them for anything needing integrity.
- The Go node finds and joins open gateways by itself with `discovery: auto` and no token ([node-discovery.md](node-discovery.md)). The other four nodes need a gateway address in their configuration.

## 7. Troubleshooting
- 401 on hello: open enrollment is off, or the key already has a token session.
- 429 on hello with open enrollment: this address or range brought its new keys for the day; it resets 24 hours after
  the first, or raise `GATEWAY_NODE_OPEN_PER_ADDRESS_DAY` / `GATEWAY_NODE_OPEN_PER_RANGE_DAY`.
- 503 `registry_full`: the open cap is reached; wait or raise `GATEWAY_NODE_OPEN_MAX`.
- Start-up error about allow-list: remove `GATEWAY_NODE_ALLOWED_PEERS` or turn open enrollment off.

## 8. Test evidence
- Enrollment limits (2026-11-23): PC, Windows: [HistoryTest/runs/2026-11-23_080511Z_reach-gateway_4a6d41d](../../HistoryTest/runs/2026-11-23_080511Z_reach-gateway_4a6d41d/RUN.md) (both tests pass). Cloud sanity: `go test ./internal/gateway/` (`TestOpenEnrollmentPerAddressLimit`, `TestEnrollLimiterRanges`). PC, Windows: [HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d](../../HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d/RUN.md): the whole gateway package passed, these tests included.
