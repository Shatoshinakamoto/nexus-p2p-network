# The way between my machines opens by itself (SHP-N15, N6, N7, N10, N11, N12, N14)

Status: built 2026-12-26 in the Go node (`--relays-file` of `p2pnode`). Used only when you name a relay list.
Code: `P2P-AI-Nodes/Go/internal/fleetway`, `cmd/p2pnode/way.go`, one hook in `internal/reach/tunnel.go`.
Related: [relay directory](relay-directory.md) (`relays.json`), [who may dial](relay-dial-allow-list.md),
[port forward](reach-port-forward.md) (the way by hand).

## 1. Overview

`--view-op`, `--ci-op`, `--teleport-op` and `--host-op` talk to another machine of the fleet. Until now a person started `p2preach serve` on one
machine and `p2preach forward` on the other one first. When both machines use the same signed list of relays, `p2pnode` now does this itself.

## 2. How it works

* **The machine that serves** connects out to every relay of the list with its device key and tells it who may dial: the members of its
  fleet log. Every service has a fixed number inside the tunnel (`view` 4711, `ci` 4712, `teleport` 4713, `host` 4714, `box` 4715). These are no ports on the network.
* **The machine that asks** dials the device key and the number through a relay and proves its own key.
* Inside, the service's own TLS session with both device keys runs as before. The relay sees ciphertext. It also learns which of the
  five services is used, from the service number and from the protocol name in the first TLS message, and both device keys, times and sizes.
* **Several services on one machine** share one connection to the relays, because a relay keeps one for each key. The first program keeps it. When that
  one ends, another takes over within a few seconds. They find each other through `FLEET_LOG.way`, next to the fleet log.

## 3. How it is secure

**Who may connect does not grow.** It is the same rule as with a hand-made forward, at the relay and again in the service.

| Threat | Control | Standard |
|---|---|---|
| A relay lets strangers through | Only relays that keep a list of allowed keys are used; the service checks key, fleet log and its own switches again | CWE-863, NIST AC-3 |
| A removed device | The fleet log is read every two seconds; the relays get the new list and cut open streams. An older copy of the log brings nobody back | CWE-613, CWE-294, NIST AC-2(3) |
| Another program behind the number | A number leads to a port only while the program that offered it lives and holds its lock; loopback addresses only | CWE-441, CWE-668 |
| A false relay | The list is signed, has a version that only rises and pins every relay's key | CWE-295, CWE-347, CWE-494 |
| Recorded today, read later | Post-quantum key exchange, always | CWE-757, FIPS 203 |
| Open by accident | Nothing connects to a relay without `--relays-file` and `--relays-key` | CWE-1188, NIST CM-7 |

**A relay learns** the device keys of both machines, the members' keys, addresses, times and sizes.

## 4. How to use it

Every relay of the list must run with `--dial-allow-list on`. Then, for example:

```bash
RELAYS="--relays-file relays.json --relays-key PUBLISHER_KEY"
# one machine
p2pnode --view-op serve --config node.json --fleet-log fleet.json --view-share layout $RELAYS
p2pnode --ci-op offer --config node.json --fleet-log fleet.json --ci-accept on --ci-checks checks.json $RELAYS
p2pnode --teleport-op accept --config node.json --fleet-log fleet.json --teleport-accept on --teleport-into ~/work $RELAYS
# the other machine
p2pnode --view-op layout-show --config node.json --fleet-log fleet.json --view-to DEVICE_ID $RELAYS
p2pnode --ci-op run --config node.json --fleet-log fleet.json --ci-from . --ci-check go --ci-to DEVICE_ID $RELAYS
p2pnode --teleport-op send --config node.json --fleet-log fleet.json --teleport-from . --teleport-to DEVICE_ID $RELAYS
```

`--*-listen` and `--*-peer` are not needed then. They still work, and `--*-peer` wins over the relays.

| Argument | Type | Default | Meaning |
|---|---|---|---|
| `--relays-file` | file | none | The signed list. Its highest version seen is kept in `FILE.seen` |
| `--relays-key` | text | none | Public key (base64) of the publisher whose list counts |
| `--allow-private-relay` | switch | off | Relays on private or loopback addresses, for a LAN or tests (CWE-918) |

## 5. Dependencies

Go standard library only. No new package.

## 6. Limitations and known risks

* **`p2preach serve` with the same key at the same relay** and this way push each other out, because a relay keeps the newest one. Use one of them.
* The programs of one device must use the same fleet log file. The list of the program that keeps the connection counts for all.
* Everything goes over a relay; there is no direct connection between the machines on this way.
* At most 64 members; relays take no longer list.
* When a service is not offered, the answer takes about ten seconds: that is how long a relay waits.
* **Windows and macOS are not tested** (PC check SHP-PC-N10 in the plan).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `the relays of the list do not know a way to that device` | Is a service running there with a list that has the same relay? Is this device in its fleet log (`p2pnode --fleet-op sync` there)? |
| `the device is there, but the service is not offered` | Start `serve`, `offer` or `accept` there |
| `another p2pnode of this device keeps the way` | Nothing: both are reached |
| `dial_allow_unsupported` in the lines on stderr | That relay runs without `--dial-allow-list on` |
| `the relay list has expired` | Get the publisher's new list |

## 8. Test evidence

Archived runs: [2026-12-26_191633Z_fleet_020dea0](../../HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0/RUN.md) (the whole workflow; two tests and the scanner step failed there) and
[2026-12-26_202336Z_fleet_3d14fe2](../../HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2/RUN.md) (the failed steps after the repairs and after joining main: pass).
