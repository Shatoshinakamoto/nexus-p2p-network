# Node discovery (suggest mode) and `serve_public_network` — phase 1d, Go node

* **Status:** built 2026-11-09. `discovery` (suggest) is in all five nodes. The TypeScript node carries a copy of `decentralized/protocol/src` in `src/protocol`. `serve_public_network` is in all five nodes. Both settings default off. Design: [decentralized-network-design.md](decentralized-network-design.md), [ADR-021](../DECISIONS.md). Spec: NODE-SPEC sections 3.5 and 10.

## 1. Overview
* **`discovery: "suggest"`** lets the operator run `p2pnode --discover` to see gateways that advertised themselves in the directories they trust, ranked by round-trip time the node measured. It never connects anything.
* **`serve_public_network`** (default `false`) makes the node refuse every command marked `origin: "public_network"`. Nothing sends that origin yet (the public network comes in phase 3), so today it only guarantees the node will refuse such work until its operator opts in.

## 2. How it works
```mermaid
sequenceDiagram
  participant O as Operator
  participant N as p2pnode --discover
  participant D as Directory
  participant G as Gateway
  O->>N: run (discovery=suggest)
  N->>D: GET /v1/adverts
  D-->>N: signed advertisements
  N->>N: verify, filter (denylist, region, terms, enrollment)
  loop discovery_probes times
    N->>G: GET /v1/probe?nonce
    G-->>N: signed nonce
  end
  N-->>O: ranked JSON list (median_ms measured by the node)
```
The refusal gate sits in `HandleEnvelope`, right after the signed envelope verifies and before any handler, so inference, loads, workspace commands and sandbox jobs all pass through it.

Each list entry also carries `node_gateway_id` and `node_public_key`, the values to put in `gateway_id` and `gateway_public_key_hex` to attach.
The Python node's entries also carry `relays` (added 2026-11-16): the advert's relay URLs when its attach address is a relay
name (`<id>.reach.p2p-ai.invalid`, ADR-026), else an empty list. A caller such as TandemForge starts `p2preach dial`
with them and sets `gateway_dial` (NODE-SPEC section 10).

**Only gateways with a sandbox (ADR-037 P4, Go node, added 2026-12-01).** With `"discovery_want_sandbox": true` the
Go node keeps only gateways whose signed advert carries `offers: {"sandbox": true}` (the gateway runs tools itself,
ADR-037 P3c); the others are listed under `rejected` as `no sandbox offered`. A models-only node uses it to join a
gateway where its users can still run toolkits. The field is part of the signed advert, so a directory cannot add it
(CWE-345). Refused with `discovery: "off"`, where it could not apply. Entries carry `offers_sandbox`.

**Gateways with their own CA, and setup's one-shot pick (ADR-037 P4, Go node, added 2026-12-01).** An advert may carry
the signed `tls_pin_sha256` (the gateway's TLS leaf, `GATEWAY_DISCOVERY_TLS_PIN=auto`). The Go node probes such a
gateway trusting that leaf alone, and in auto mode joins it with `tls.pin_sha256` and `tls.pin_only` taken from the
advert (an operator pin is refused in auto mode); when the advertised pin of the gateway in use changes, the next check
rejoins with the new one. Go entries carry `tls_pin_sha256` and `relays`. `p2pnode --join-pick` runs one auto-mode pick
and prints it as `key=value` lines (with `rendezvous` since 2026-12-07; rendezvous-only gateways only with
`--join-pick-punch`); the volunteer setup's `--join auto` uses it once and locks the node's relay to
that gateway ([desktop-config-gateway-sandbox.md](desktop-config-gateway-sandbox.md) section 2.5).
`p2pnode --join-pick-orch` (Go node, ADR-039 M5) does the same for Dev-Orchestrators: it needs
`help_dev_orchestrators: "auto"`, keeps only hubs the directory lists in `operator_verified` (the answer's advert ids
published by a signed-in person) with an open place for the node's role, and adds `role=dev-orchestrator`
([dev-orchestrator.md](dev-orchestrator.md) section 2.7). Plain `Discover` and `--join-pick` still skip Dev-Orchestrators.

**Gateways on this LAN (ADR-026 option B, Go node, added 2026-12-07).** With `"discovery_lan": true` the Go node also
asks the local network once over multicast DNS which gateways are here (`_p2p-ai._tcp.local.`), fetches each one's
signed advert from it, and keeps it only when the advert verifies, names the same gateway id and carries a pin that
matches the certificate served on that connection. Such an entry's `attach` is the LAN address, so a node joins a
gateway in the same building directly; `discovery_directories` may then be empty. Details:
[lan-discovery.md](lan-discovery.md).

**Selection rule for auto mode.** `selectGateway` keeps the gateway in use unless it left the verified list or the best one is at least 20 ms and 25 % faster, so a node does not flap between close gateways. `discovery: "auto"` (Go node) uses this rule at start and, every 15 minutes while running (all five nodes): see section 6.

**Reputation (re-selection).** Latency alone let a new or flapping gateway win with one lucky fast answer. Each node now remembers, in memory only, the probe outcome of the last 4 discovery rounds per gateway (`1` answered, `0` probe failed; at most 256 gateways, the one touched longest ago is forgotten first). When re-selecting, a node switches only to a gateway that answered in at least the last 2 rounds and failed none of the last 4; the current gateway always stays a candidate, and the 20 ms / 25 % hysteresis then applies as before. When the current gateway left the list, the node picks among the proven gateways, or among all open ones when none is proven yet. On first start nothing is proven, so the fastest open gateway is chosen as before. In practice a newly listed gateway can win at the earliest on the second 15-minute check, and a gateway that failed a probe must answer 4 checks in a row first. The outcomes are this node's own measurements, never taken from an advert (CWE-345). Same rule in all five nodes (`switch_candidates` / `switchCandidates`, `record_round` / `recordRound` / `GatewayHistory`).

## 3. How it is secure
| Control | Reference |
|---|---|
| Records verified (signature, id from key, seq, expiry, unknown fields, duplicate keys, floats) before use; same bytes as the TypeScript library (shared vectors test) | CWE-345, CWE-290, CWE-694, CWE-294 |
| Latency measured by the node; probe must echo a fresh nonce and verify under the advertised key | CWE-294, CWE-807 |
| Dialer refuses private, loopback, link-local and metadata addresses after resolution (DNS rebinding), no redirects, size and time caps, TLS verification on. Since 2026-12-22 this holds for the connection to the picked gateway and its relays as well, not only for directories and probes; a gateway found on the LAN is reached at the address that answered | CWE-918, CWE-295, CWE-400 |
| Directories and endpoints must be public https; denylist, region and terms filters; closed gateways dropped | NIST SC-7, CM-7 |
| `discovery_want_sandbox` trusts only the signed `offers.sandbox`; a filter that cannot apply (discovery off) is refused | CWE-345, CWE-1188 |
| Never connects and never receives a token in this slice | CWE-798 |
| Public-network origin refused by default for every command type, one gate before all handlers | CWE-636, NIST AC-6 |
| A pinned gateway is trusted by the signed leaf pin alone (`pin_only` needs a pin, refuses `ca_file`); the probe checks the same pin; `--join-pick` prints only values matching exact patterns | CWE-295, CWE-345, CWE-93 |
| `auto` requires `node_name` and forbids `gateway_url`, `gateway_id`, `gateway_public_key_hex` and `enroll_token_file`, so no token can reach a discovered gateway | CWE-522, CWE-1188 |

## 4. How to use it
```json
{ "discovery": "suggest",
  "discovery_directories": ["https://directory.example.org"],
  "discovery_denylist": [],
  "discovery_allow_regions": ["eu"],
  "discovery_require_terms": false,
  "discovery_want_sandbox": false,
  "discovery_probes": 5,
  "serve_public_network": false }
```
```
p2pnode --config node.json --discover
```
Exit code 2 when discovery is off or the config is invalid. The list is advice: to join a gateway the operator still sets `gateway_url`, `gateway_id`, `gateway_public_key_hex` and an enrollment token by hand (the entry shows `api`, `attach`, `public_key`).

## 5. Dependencies
Go standard library only.

## 6. Limitations and known risks
* Adverts may now carry a `reach` object and relay-name endpoints (ADR-026 phase 0b). All five nodes parse and check them against the shared vectors (`advert_reach`, `advert_reach_refused`), but a node reaches such a gateway only through the connectivity agent (phase 1). Without it, the probe fails and the gateway is listed as rejected with `probe failed`.
Auto mode (all five nodes; the C++ node needs a TLS build): the node resolves the fastest verified gateway whose advert says `enrollment: open`, attaches without a token at `public` trust, and retries with backoff (5 s to 5 min) until one qualifies. The gateway is chosen at start. All five nodes also check the directories every 15 minutes and, when a clearly better open gateway exists (at least 20 ms and 25 % faster) or the current one left the verified list, stop cleanly (the normal shutdown: running jobs are answered `unavailable` so the gateway can retry them elsewhere) and join the better one; a failed discovery never switches. Earlier limitation, now lifted for open gateways: auto-connect needed a credential path: the Go gateway's node port requires an enrollment token on `hello`, and open (tokenless) enrollment is phase 3. Sending one shared token to every discovered gateway would leak it, so auto mode waits for phase 3; `open` enrollment is not offered by any gateway yet; a hostile directory can hide records (list several); the node trusts a gateway to label `origin` honestly (the gateway is already trusted with prompts); only the Go node has `discovery`, so a config file that sets `discovery` is for the Go node until the others get it.

## 7. Troubleshooting
| Symptom | Cause |
|---|---|
| `discovery is off` | set `"discovery": "suggest"` and directories |
| `rejected` shows `probe failed` | no answer, wrong key, stale or replayed answer, or the gateway has discovery off |
| `rejected` shows `address not allowed` or `request failed` | the name resolves to a private address, TLS verification failed, or no answer within 10 s |
| `rejected` shows `no post-quantum key exchange (reach.require_post_quantum)` | the node is set to refuse such a gateway ([reach-post-quantum.md](reach-post-quantum.md)); update the gateway, or take the setting out |
| `rejected` shows `probe failed` for a gateway that pins its certificate | the gateway serves another certificate than the one its advert pins (it renewed and has not re-published yet); try again after its next advert |
| `--join-pick` exits 1 | no open gateway qualified; run `--discover` with the same config to see each reason |
| `advert from <dir>: bad_signature` | a record was altered or is not from the key it names |
