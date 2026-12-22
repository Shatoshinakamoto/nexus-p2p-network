# Signed relay directory with pinned certificates (SHP-N4)

Status: **built 2026-12-22** in the Go connectivity agent (`P2P-AI-Nodes/Go/internal/reach`, `p2preach relays|serve|dial`).
Plan row SHP-N4 of [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7. Concept from
Sheprd's public relays (Apache-2.0), ideas only, no code copied (credited in `CREDITS.md`). **Off unless configured.**
The project ships no list and no publisher key.

Related: [files/relays-json.md](../files/relays-json.md) (the file), [commands/p2preach.md](../commands/p2preach.md)
(every flag), [relay-dial-allow-list.md](relay-dial-allow-list.md) (SHP-N2), [volunteer-relay.md](volunteer-relay.md)
(relays without a domain or public CA), [fleet-membership-log.md](fleet-membership-log.md) (SHP-N1).

## 1. Overview

With one relay, that relay is a single point of failure, and each new relay means changing settings on every machine.
The relay directory is **one signed file, `relays.json`**, that lists relays with their address and the hash of their
public key:

* A node (`serve`) listens on **every** relay of the list. One that is down does not stop the others.
* A dialer (`dial`) tries the relays the **target** listens on, one after another. Relays never talk to each other.
* A relay whose certificate does not match its pin is refused. There is no fallback to an unpinned connection.
* You choose whose list counts. To use your own relays, sign your own list.

## 2. How it works

```mermaid
flowchart LR
  P["Publisher\np2preach relays sign"] -->|relays.json, any channel| N
  P -->|relays.json| D
  N["Node: serve\n--relays-file"] ===|tunnel, pin 1| R1[Relay 1]
  N ===|tunnel, pin 2| R2[Relay 2]
  N -. "down: own backoff" .-> R3[Relay 3]
  D["Device: dial\n--relays-file"] -->|"tries 1, then 2, ..."| R1
  D -.-> R2
```

1. **Sign.** The publisher writes a draft with `name`, `address` and `spki_sha256` of each relay and signs it with
   `p2preach relays sign`. The list has a version that must rise and an expiry time (default 30 days, at most 366).
2. **Carry.** The file is public and can travel any way: scp, a sync folder, a web page. p2preach does not fetch it.
3. **Verify.** `serve` and `dial` check size, strict JSON, every entry, the signature with the key you configured,
   the times, and that the version is not lower than the highest one ever seen (kept in `relays.json.seen`).
4. **Listen.** `serve` runs one tunnel per relay, each with its own reconnect backoff (1 s to 60 s, with jitter), all
   sharing `--max-conns`. The [dial allow-list](relay-dial-allow-list.md) is sent to every relay, and every change too.
5. **Dial.** `dial` tries the relays in list order, at most 5 s to connect to each, and starts with the one that worked
   last. A target that is not at one relay ("offline") may be at the next.
6. **Update.** Both read the file again every 30 s; `serve` also on `SIGHUP`. New relays are joined, dropped ones are
   left and their live streams closed. A bad file changes nothing. When the list in use expires, all its tunnels end.

**How a dialer learns the target's relays.** The node listens on every relay of *its* list, so the target's relays are
that list. The dialer uses a copy of the same list, and can narrow it by name with `--to-relays`. If a friend's node uses
another list, get their `relays.json` and publisher key and dial with those. A separate statement signed by each node was
considered and left out: it needs a new signed format and a way to deliver it, and gains nothing in safety, because a
wrong relay only ever answers "offline" (the node's TLS and the relay's allow-list check decide who gets in).

**The pin** is the SHA-256 of the relay certificate's public key (SPKI). The older pinned URL of volunteer relays,
`/pin/<sha256>`, hashes the whole certificate and keeps working unchanged. A signed list uses the key instead, so a relay
that renews its certificate with the same key does not need a new list. Both use the same check in `relayTLS`.

Code: `internal/reach/relaylist.go` (format, signature, use), `relayseen.go` (rollback), `relaymulti.go` (many tunnels),
`dial.go` (`Dialer.RelaySource`, `Target`), `cmd/p2preach/relaylistcmds.go` (commands).

## 3. How it is secure

Threat model (STRIDE): someone who can change the file on the way (tampering), offer an old list with a relay that was
since removed (replay), hold back updates (denial of service), run a server at a listed address or hijack its DNS
(spoofing), or publish an address inside your network (SSRF); and a relay operator who turned bad.

| Threat | Control | Standard |
|---|---|---|
| Forged or changed list | Ed25519 over a text with its own prefix `P2P-AI-RELAY-LIST-V1`, rebuilt from the parsed values, checked with the configured key only | CWE-347, CWE-345, NIST SC-13 |
| Older list | Rising version against the highest seen, on disk per publisher and in memory; two different lists of one version are refused | CWE-294 |
| Updates held back | Expiry time, also enforced while running | CWE-613, CWE-672 |
| False relay at a listed address | Pin of the public key, compared in constant time on every connection; an empty or malformed pin fails | CWE-295, NIST SC-8 |
| Falling back to something weaker | With a list, `--relay`, `--ca`, rendezvous, STUN, TURN, port mapping and hole punching are refused or off; an expired list means no relay | CWE-636 |
| List points into your network | Public addresses only: literals when the list is read, every resolved address right before connecting | CWE-918, CWE-367 |
| Removed device keeps a session on some relay | Each allow-list change goes to all relays; each ends that device's sessions | NIST AC-2(3), CWE-613 |
| One relay replays a registration at another | Names are unique in a list, and registrations and dial proofs are signed for the relay's name | CWE-294 |
| Ambiguous input | Unknown fields, trailing data, duplicates, upper case, `127.1`, zones and non-canonical ports are refused | CWE-20 |
| Resource exhaustion | 16 KiB, 16 relays, one stream budget over all relays, bounded backoff | CWE-400, CWE-770 |
| Publisher key leaks | Owner-only file made with `O_EXCL`; never a flag value, never printed | CWE-732, CWE-214, CWE-532 |

A relay still sees only ciphertext, sizes and times. Following these standards does not make a deployment certified;
that needs an assessment.

## 4. How to use it

**Your own relays** (the same steps make a list for others):

```bash
# 1. On each relay: a self-made certificate; it logs spki_sha256=...
p2preach relay --name relay1.example.org --self-signed /var/lib/p2preach/relay --listen :8443 --dial-allow-list on
p2preach relays pin --cert /var/lib/p2preach/relay/relay-cert.pem      # prints the same value

# 2. On the machine that signs: a key once, then a draft and a list.
p2preach relays keygen --out ~/.p2p/relay-publisher.key                # prints the public key
cat > draft.json <<'JSON'
{"relays": [
  {"name": "relay1.example.org", "address": "relay1.example.org:8443", "spki_sha256": "<64 hex>"},
  {"name": "relay2.example.org", "address": "203.0.113.7:8443", "spki_sha256": "<64 hex>"}
]}
JSON
p2preach relays sign --key-file ~/.p2p/relay-publisher.key --in draft.json --out relays.json --version 1
p2preach relays show --file relays.json --publisher <public key>

# 3. The node listens on all of them; only the devices of your fleet may dial it.
p2preach serve --relays-file relays.json --relays-key <public key> --key-file /data/node-key \
  --forward 8090=127.0.0.1:8090 --dial-allow-fleet /data/fleet.json --dial-allow-fleet-id <fleet id>

# 4. A device dials it.
p2preach dial --relays-file relays.json --relays-key <public key> --to <node id>.reach.p2p-ai.invalid:8090 \
  --dialer-key-file ~/.p2p/device-key --to-key <node public key>
```

* **Change the list:** edit the draft, run `relays sign` again (the version goes up by itself), copy the file over.
* **Renew before it expires**, also when nothing changed. `serve` logs `expires=` whenever it loads a list.
* **Replace someone's public list with your own:** point `--relays-file` and `--relays-key` at yours. Versions are
  remembered per publisher, so your version 1 is fine.
* **Leave the directory:** drop the two flags and use `--relay URL` as before.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library (`crypto/ed25519`, `crypto/sha256`, `crypto/tls`, `encoding/json`) | Go 1.27.5 | Signature, pin, TLS, parsing | No new module. `govulncheck` v1.9.0 on both Go modules, 2026-12-22: result in section 8 |

## 6. Limitations and known risks

* **An expired list cuts the node off** from its relays until a new one arrives. That is on purpose; choose `--valid` to
  fit how often you sign.
* **The first list is trusted as it comes** (if signed and not expired): a new machine cannot know that a higher version
  exists. The expiry time limits that. Deleting `relays.json.seen` while the agent is stopped has the same effect, so
  keep it where only the agent's user can write.
* **A stolen publisher key** can send your node to other relays. They still cannot read traffic or pass the node's own
  TLS, but they can refuse service and see who connects. There is no revocation list: change `--relays-key` everywhere.
* **Relay path only.** Hole punching, rendezvous and TURN are off with a list.
* **Not fetched over the network.** Copy the file with a tool you trust.
* **Only `p2preach` uses the list.** The Go gateway's in-process agent, the node's `reach` block and p2pegress still take
  relay URLs (up to 4, volunteer relays with `/pin/`).
* **Every relay of the list sees** that a node with this route is online. List only relays you accept for that.
* **A dead relay at the front** costs a new dialer up to 5 s once; after that it starts with the relay that worked.
* A node's connection errors in its own log can hold a relay's address (public, from the list); relay logs hold none.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `relay list is not signed by the configured publisher` | Changed file, or `--relays-key` is another publisher's |
| `relay list is older than one already seen` | An old copy. Get the newest; if you lost it, sign one with a higher `--version` |
| `relay list differs from another one seen with the same version` | Two lists were signed with one version. Sign a higher one |
| `relay list has expired` | Sign it again and copy it over; the running agent picks it up within 30 s |
| `relay list is issued in the future` | This computer's clock is wrong |
| `relay certificate does not match its pin` | The relay has a new key (`relays pin` on the relay, sign a new list), or it is not the relay |
| `address is not public` / `relay address not allowed` / `destination address not allowed` | A LAN relay: add `--allow-private-relay` to sign, serve and dial |
| `the seen file ...` | Not writable, damaged, a link, or writable by others. Fix it, or name another place with `--relays-seen` |
| `reach: bad challenge from relay` | `name` in the list is not the relay's `--name` |
| `dial_allow_unsupported ... relay=X` | Relay X does not run with `--dial-allow-list on`; the others keep working |

## 8. Test evidence

* `internal/reach/relaylist_test.go`: every field under the signature, strict entries, rollback and conflicts across
  restarts, damaged seen files, several real TLS relays with one down and one wrongly pinned, revocation on all relays,
  list changes, expiry while running, no forwarding between relays, public-address rule.
* `cmd/p2preach/relaylistcmds_test.go`: the commands and flags end to end, refusals, exit codes.
* `scripts/real/relay_directory_e2e.sh BIN_DIR`: the real `p2preach` and `p2pnode` binaries as separate processes, with
  the fleet log as the allow-list.
* Runs: CI replay with Go 1.27.5 of both Go modules [2026-12-22_085331Z_reach_ba5f99f](../../HistoryTest/runs/2026-12-22_085331Z_reach_ba5f99f/RUN.md) (58 of 59 packages ok under `-race`, govulncheck v1.9.0: no
  vulnerabilities found; the one failure was a data race in the gateway's agent guardrail that was already on main), fixed and
  passed in [2026-12-22_091010Z_gateway_548337d](../../HistoryTest/runs/2026-12-22_091010Z_gateway_548337d/RUN.md); the whole replay on newest main: 59 of 59
  packages, no vulnerabilities found, [2026-12-22_091734Z_reach_dea5875](../../HistoryTest/runs/2026-12-22_091734Z_reach_dea5875/RUN.md); real binaries [2026-12-22_091515Z_reach_548337d](../../HistoryTest/runs/2026-12-22_091515Z_reach_548337d/RUN.md) (22 checks passed, 0 failed).
