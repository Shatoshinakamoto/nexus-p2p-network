# Borrow a sandbox box on another of my machines (SHP-N8)

Built 2027-01-02. Plan row SHP-N8 in
[roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md). The concept comes from Sheprd (Apache-2.0, see
`CREDITS.md`); no Sheprd code is used. Commands: [commands/p2pnode-box.md](../commands/p2pnode-box.md). The owner's file:
[configuration/fleet-box-rules.md](../configuration/fleet-box-rules.md).

> **Read this before you lend.** A borrower runs commands on your machine with the programs you list. With `sh`, `bash`,
> `python` or a build tool in the list that is any code. With `"sandbox": "writes"` such code can read every file and key of
> the lending account, also the node's identity key, and use the network, including services on 127.0.0.1. Use `"native"`,
> or a separate account that owns nothing else.

## 1. Overview

A **box** is a working folder inside a sandbox that you claim, run commands in, and release. The folder keeps its files from
one command to the next. A machine has a fixed number of places for boxes. When yours are taken, the same `claim` command
borrows a box on another machine of your fleet, and `run`, `release` and `list` work on it as on a local one.

Before this there was no claim command for a local sandbox in this repository, so both halves are new. What existed and is
reused: the step supervisor, sandboxes and limits of [fleet CI runners](fleet-ci-runners.md), the device-key TLS session,
the [fleet log](fleet-membership-log.md), the [port forward](reach-port-forward.md) and the [fleet way](fleet-way.md). The
gateway's [sandbox sessions](sandbox-sessions.md) are a different thing (a gateway places a model's processes on a sandbox
container); they are not changed and do not use boxes.

**Not built: virtual machines.** A box is a sandbox (processes), not a VM. Nothing here starts, borrows or stops a VM.

## 2. How it works

```mermaid
sequenceDiagram
    participant A as My laptop
    participant B as My desktop (--box-op lend)
    A->>A: claim: is a place free here (--box-rules)? yes: done
    A->>B: no: device TLS (relay list or port forward): claim
    B->>B: live member of my fleet AND listed in "borrowers"? a place free?
    B-->>A: box id, end of the lease
    A->>B: run: program, arguments, input
    B->>B: program listed? run it in the sandbox under the limits
    B-->>A: state, exit code, end of the output
    A->>B: release
```

* A machine's own boxes and the boxes it lends share its places. Both are records under `--box-dir`, claimed under one file
  lock, so a running `lend` and a command on the same machine count the same.
* A command is a list: the program, then its arguments. No shell is added. Input is at most 1 MiB (`--box-stdin`); that is
  also the way to bring a file in (`--box-arg sh --box-arg -c --box-arg "cat > main.go"`). Output is the last 32 KiB, both
  streams together, with keys in known shapes blacked out; binary files do not come back whole.
* One command at a time per box. The environment is built from nothing, as for a CI step.
* A box ends on `release`, at the end of its lease, when the lender stops (lent boxes only), and when the borrower is
  removed from the fleet. A command whose connection is cut is ended; the box stays until release or the end of the lease.

Code: `P2P-AI-Nodes/Go/internal/fleetci/box.go` (places, rules, run), `boxnet.go` (lender and borrower),
`cmd/p2pnode/box.go` (the command); `supervise.go` and `exec.go` got the input file.

## 3. How it is secure

Threats: a stranger, a removed device or an unlisted member asks for a box; a borrower runs what the owner did not allow, reads
another device's box, takes all places, fills the disk or never stops; a lender sends harmful output back.

| Control | How | Standard |
|---|---|---|
| Off by default | Lends only with `--box-op lend`, `--box-accept on` and a rules file that names borrowers and programs. Empty lists allow nothing. | CWE-1188, NIST CM-7, AC-3 |
| Members of one fleet, listed | Mutual TLS 1.3 with both device keys, post-quantum hybrid always. Before a request is read: live member of the lender's fleet log, and in `borrowers` (key or id, never a label). Checked again every 2 s; a removed device's command ends and its box is deleted. | CWE-306, CWE-863, CWE-613, NIST IA-3, AC-2(3) |
| The owner's programs only | `argv[0]` must be a listed name, looked for in the owner's folders only. Argument list, no shell of our own. | CWE-78, CWE-426 |
| Always a sandbox | `native` or `writes`; `none` is refused; a sandbox that does not work stops the start. Lending with `writes` needs the extra key `borrowers_may_read_this_account`. | CWE-693, CWE-636, NIST AC-6 |
| Limits | Places (total and per device), lease, time per command, output, disk, processes, size of one file, memory (`native`), input 1 MiB, request size, 64 connections, 16 per device. | CWE-400, CWE-770, NIST SC-5 |
| Boxes are private | Another device's box and a box that never was give the same answer. The record of a box lies outside what its commands can write. | CWE-639, CWE-203, NIST SC-4 |
| Output is untrusted | Control characters are removed on both sides; states come from a fixed list. | CWE-117, CWE-150 |
| Traces | One audit line per claim, run, release, recall and refusal on the lender's stderr: short device id, box id, program name. No arguments, no output. | NIST AU-2, AU-3, CWE-532 |

The host access server ([fleet-host-access.md](fleet-host-access.md)) gives the rules file, the box folder and the listed
program folders to no other machine. This assessment covers controls only; it does not make a system compliant.

## 4. How to use it

Both machines need `p2pnode`, their identity key in the same fleet and a fresh fleet log. The lender needs Linux.

On the desktop, write `box.json` (mode 0600):

```json
{"schema": "nexus-box-rules/1", "sandbox": "native", "sandbox_helper": "/opt/p2p/p2p-nativebox",
 "path": ["/usr/bin", "/bin"], "programs": ["sh", "cat", "make"],
 "borrowers": ["LAPTOP_DEVICE_ID"], "slots": 2}
```

```bash
RELAYS="--relays-file relays.json --relays-key PUBLISHER_KEY"
# desktop
p2pnode --box-op lend --box-accept on --box-rules box.json --fleet-key identity.key --fleet-log fleet.json $RELAYS
# laptop: takes a box of its own first, borrows when that is taken
p2pnode --box-op claim --box-rules my-box.json --box-to DESKTOP_DEVICE_ID --fleet-key identity.key --fleet-log fleet.json $RELAYS
p2pnode --box-op run --box-id ID --box-arg sh --box-arg -c --box-arg "uname -a" --fleet-key identity.key --fleet-log fleet.json $RELAYS
p2pnode --box-op release --box-id ID --fleet-key identity.key --fleet-log fleet.json $RELAYS
```

For a box of your own machine give `--box-rules` to `run` and `release` too. Without a relay list, use
`--box-listen 127.0.0.1:7960` on the lender, a [port forward](reach-port-forward.md), and `--box-peer` on the borrower.

## 5. Dependencies

No new module; `go.mod` and `go.sum` are unchanged. Go standard library, what the module already uses, and for `native`
this repository's `p2p-nativebox`. No dependency was added or updated, so no new CVE lookup was made for one.

## 6. Limitations and known risks

* Lending and local boxes need Linux (`native` or Landlock). Windows and macOS can borrow; **that is compiled and vetted,
  not run** (PC check SHP-PC-N8).
* No virtual machines, no container engine, no choosing a machine by itself: you name it with `--box-to`.
* No terminal and no long-running process: one command runs to its end. No lease renewal: claim a new box.
* The places are counted with the `slots` of the rules file of the program that claims. Use one file on one machine.
* With `writes`, commands of different boxes of one account can read each other's files and signal each other's processes.
* Disk is measured, not reserved; memory is limited with `native` only.
* Not run: two physical machines; a relay over a real network.

## 7. Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| `not_a_borrower` | This device is not in `borrowers` there | Add its id and restart `lend` |
| `no_free_box` | All places, or your share, are taken | `release` a box, or name another machine |
| `program_not_allowed` | The program is not listed | Add it to `programs` there |
| `no_such_box` | Released, expired, recalled or another device's | `claim` again |
| `the sandbox does not work on this machine` | No Landlock or namespaces, or a wrong helper | [native-sandbox.md](native-sandbox.md) |

## 8. Test evidence

[2027-01-02_121952Z_fleet_9871470](../../HistoryTest/runs/2027-01-02_121952Z_fleet_9871470/RUN.md): 432 tests passed, 0 failed, 7 skipped (they need other helpers or a non-root user), race
detector on, with the real `p2p-nativebox`, a borrowed box through a real relay with the real programs, `go vet` for Linux,
Windows and macOS, SAST gate passed. One machine: both ends ran on it.
