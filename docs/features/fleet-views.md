# What my machines show each other: layout, sessions and use (SHP-N12, SHP-N11)

Status: **built 2026-12-26** in Go: `P2P-AI-Nodes/Go/internal/fleetview`, `internal/node/fleet_usage.go` and the command
`p2pnode --view-op` (`cmd/p2pnode/view.go`). Plan rows SHP-N11 and SHP-N12 of
[roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7. Concept from Sheprd (Apache-2.0), ideas only,
no code copied (credited in `CREDITS.md`).

Related: [commands/p2pnode-view.md](../commands/p2pnode-view.md) (every argument),
[fleet-membership-log.md](fleet-membership-log.md) (which machines are mine), [reach-port-forward.md](reach-port-forward.md) (the
way between two machines), [teleport-workspace.md](teleport-workspace.md) (the same kind of session),
[foreman-run-grants.md](foreman-run-grants.md) (the agent loops of a node).

## 1. Overview

You work on more than one machine. Two questions come up all the time:

* **What is open over there?** Every machine has one small document, its **layout**: which workspaces it has and which agent
  tabs are in each, by id, short title and state. Every client of that machine reads the same document, so they all show the same.
* **What did my machines do?** Every node can keep an **index**: model jobs and tokens per day and model, and the agent loops
  that ran on it. Your machines exchange these numbers, and any of them can show the sum for all, for one label, one day or one
  model.

Neither holds a prompt, an answer, a goal, a file name or a path.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as Laptop, p2pnode --view-op ...
  participant R as Relay
  participant B as Desktop, p2pnode --view-op serve
  A->>B: TLS 1.3 session, both machines prove their keys
  Note over R: sees ciphertext, sizes and times
  B->>B: Is this key in my fleet log now?
  B->>A: ready: what is shared, and which of your records I have
  A->>B: one question: read the layout, change it, or exchange use
  B->>B: Check it, ask the fleet log again, change the file under its lock
  B->>A: one answer, or one fixed word why not
```

### The exchange

Both views use one small exchange, on the session that teleport uses (`reach.DeviceServerTLS`, `DeviceClientTLS`): both sides
prove their device key, always with the post-quantum key exchange. `serve` answers on a loopback port. Another machine reaches it
through `p2preach serve` and `p2preach forward`, so nothing new listens on the network. One session is one question and one
answer, one line of JSON each, at most 2 MiB.

### The layout

```json
{ "v": 1, "rev": 12, "updated": 1798286400,
  "workspaces": [ { "id": "shop", "title": "Shop", "state": "open",
    "tabs": [ { "id": "t1", "title": "Fix login", "state": "working" } ] } ] }
```

| Field | Rule |
|---|---|
| `id` | 1 to 40 of `a-z 0-9 - _`, starts with a letter or digit; once per layout, and once per workspace for tabs |
| `title` | 1 to 80 characters that can be shown. A slash only right after a letter or digit (`feat/login`), never a backslash: a path of this machine does not pass |
| `state` | Workspace: `open`, `closed`, `moved`. Tab: `idle`, `working`, `waiting`, `done`, `failed` |
| counts | 64 workspaces, 32 tabs in each, 256 KiB together |
| `rev`, `updated` | Set by the machine it belongs to. Whoever changes the layout cannot choose them |

**Two clients at once.** Every version has a **tag**. A change names the tag it was made for. If the layout is another one by
then, the change is refused (`changed_meanwhile`) and nothing is lost. `layout-set` and `layout-remove` change one item: they
read the newest layout and make the change again when somebody was faster, so both changes stay. `layout-put` replaces everything
and is never repeated by itself.

### The index

With `fleet_usage_file` in its config the node adds one record per day and model (`use`: jobs, jobs without an answer, tokens in
and out) and one per agent loop (`session`: model, start, end, state, steps, tokens). It writes every three seconds at most.

**Whose record is it?** A record has no field for that. A machine sends only its own records, and the other one files them under
the key that was proven in the session. A machine that sends a record with a name in it gets `malformed`. So no machine can
write, change or hide the numbers of another one, and numbers never arrive second-hand: each pair of machines exchanges its own.

**Merging.** A record is known by its id and has a version number. The higher version stays; of two with the same number, the one
that sorts last. The result is the same in any order and after any number of repeats, so an old answer that is played back
changes nothing. One exchange works in both directions, and when nothing changed only two digests travel.

**A removed machine.** Its records stay in the list, marked `removed`, and are kept out of the totals. New ones are refused, and
nothing is sent to it.

## 3. How it is secure

Trust boundaries: the relay, every program on a loopback port and everything another machine says are untrusted. A member of the
fleet may read what you share and say things about **itself**, nothing more. A stolen laptop is a member until you remove it.

| Threat | Control | Standard |
|---|---|---|
| Somebody else reads or changes | Both keys proven in TLS 1.3; the key must be in this machine's own verified fleet log | CWE-287, CWE-306, CWE-863, NIST AC-3, IA-3 |
| A removed machine | The log is read for every session, and again under the file lock right before a change. Also refused in a session that was open already | CWE-367, NIST AC-2(3) |
| A member claims to be another machine | The owner of a record is the proven key; a record with a device or host name is refused | CWE-290, CWE-345 |
| Old answers played back | TLS, and a merge that never goes back to an older version; a layout change needs the present tag | CWE-294 |
| Sharing by accident | `serve` starts only with `--view-share` naming the views; changing needs `--view-changes` as well | CWE-1188, NIST AC-6, CM-7 |
| Paths, prompts or accounts leak | No field for them; titles and model names that look like a path are refused or shown as `other`; a grant id is stored as a keyed hash | CWE-200, CWE-532 |
| Text that changes a terminal or a window | No control, invisible or direction-changing characters, no broken UTF-8, on both sides | CWE-150, CWE-451, CWE-176 |
| Huge or endless input | 2 MiB per message, 4,000 records per machine, 32 other machines, 60 seconds and 16 sessions at once, 2 per machine; bounded numbers | CWE-400, CWE-770, CWE-190 |
| Two programs write at the same moment | OS file lock around load, change and save; unique temporary file, fsync, rename; tag comparison under the lock | CWE-362 |
| A damaged file | Refused and left as it is, never replaced by an empty one | CWE-636 |
| A relay reads along | Device-to-device session inside the forward; tested with a recorder in the relay's place | CWE-319, NIST SC-8, FIPS 203 |
| Leaks in messages and logs | The other side hears one fixed word; audit lines hold time, fixed words, short ids and counts | CWE-209, CWE-117, NIST AU-3 |

Following these standards does not make a deployment certified or compliant; that needs an assessment.

## 4. How to use it

Both machines are in one fleet and each has its copy of the fleet log ([fleet-membership-log.md](fleet-membership-log.md)). The
examples keep the identity key and the log in `~/.p2pnode`.

**This machine's layout:**

```bash
p2pnode --view-op layout-set --fleet-log ~/.p2pnode/fleet.json --view-workspace shop --view-title "Shop"
p2pnode --view-op layout-set --fleet-log ~/.p2pnode/fleet.json --view-workspace shop --view-tab t1 \
  --view-title "Fix login" --view-state working
p2pnode --view-op layout-watch --fleet-log ~/.p2pnode/fleet.json
```

**Count what a node does:** add `"fleet_usage_file": "/home/you/.p2pnode/fleet-usage.json"` to its `node.json` and restart it.

**Desktop, the machine that shows something.** One window for the answers, one for the way to them:

```bash
p2pnode --view-op serve --view-share layout,usage --view-listen 127.0.0.1:7949 \
  --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

p2preach serve --relay https://relay.example.org/ --key-file ~/.p2pnode/identity.key \
  --dial-allow-fleet ~/.p2pnode/fleet.json --dial-allow-fleet-id <fleet id> \
  --port-forward-ports 7949 --require-post-quantum on
```

Add `--view-changes` if the other machines may change the layout too.

**Laptop:**

```bash
p2preach forward --relay https://relay.example.org/ --to <desktop device id>.reach.p2p-ai.invalid:4700 \
  --dialer-key-file ~/.p2pnode/identity.key --to-key <desktop public key, base64> \
  --remote-port 7949 --listen 127.0.0.1:7950 --require-post-quantum on

ME="--fleet-key $HOME/.p2pnode/identity.key --fleet-log $HOME/.p2pnode/fleet.json"   # no spaces in these paths
p2pnode --view-op layout-show $ME --view-to <desktop device id> --view-peer 127.0.0.1:7950
p2pnode --view-op usage-sync  $ME --view-to <desktop device id> --view-peer 127.0.0.1:7950 --view-interval 10m
p2pnode --view-op usage-show  $ME --view-label home --view-day 2026-12-01..2026-12-31
```

## 5. Dependencies

No package was added. Go standard library (1.27.5 toolchain) and `golang.org/x/sys`, as before, for the file lock. There was
therefore no new advisory to look up.

## 6. Limitations and known risks

* **No credits.** A node does not know what a job earned: the gateway books credits. The index has jobs and tokens;
  `p2pnode --contributor status` shows the credits. Credits in the index are open work.
* **Counted:** model jobs through the node's executor and agent loops under a run grant (`foreman`). **Not counted:** embedding
  and media jobs, sandbox sessions, and what other programs do with the same model server. Only the Go node counts.
* **The numbers are each machine's word about itself.** A machine that was broken into can report anything about itself. This is
  no base for payment; receipts are ([receipt-log-verifier.md](receipt-log-verifier.md)).
* **An agent loop's tokens are listed with the session, not in the totals.** The machine that ran the model has them in its own
  numbers; adding both would count twice.
* **The layout is what clients write into it.** Nothing fills it by itself, and the desktop app and the IDE do not read it yet.
* **Every pair of machines has to meet once.** Numbers of a third machine do not travel through the second one.
* The way to another machine opens by itself with `--relays-file` ([fleet way](fleet-way.md)), else you set it up by hand (`p2preach serve` and `forward`). `layout-watch` on another machine asks again
  every few seconds; there is no push.
* **The oldest records go** after 4,000 for a machine. A machine whose index file was deleted starts a new one; the others keep the
  old numbers and add the new ones. If an old copy of the file is put back, the others ignore its use records until their version
  numbers have caught up.
* **A loop that was running when its node was killed** says `running` and is shown as `lost` after twelve hours. Up to three seconds
  of numbers are lost when a node is killed.
* The files are readable by this account only, but not encrypted. Titles are your words: do not put secrets into them.
* **Windows and macOS are not tested** (PC check SHP-PC-N11 in the plan); the code compiles for both.

## 7. Troubleshooting

| Word | Meaning and what to do |
|---|---|
| `changed_meanwhile` | Somebody changed the layout. Read it again (`layout-show`) and make the change for the new tag |
| `not_member`, `this_device_not_member` | A machine is missing in a copy of the fleet log. Run `p2pnode --fleet-op sync` there |
| `removed_device` | That machine was removed from the fleet |
| `not_shared`, `changes_not_allowed` | The other machine did not name this view in `--view-share`, or runs without `--view-changes` |
| `no_session` | Nothing answered: is `serve` running there and the forward open here? Or another machine answered than the one you named |
| `busy` | More than two sessions of this machine at once |
| `malformed` | A title, id or state outside the rules; the sentence says which. From another machine: are both programs the same version? |
| `too_large` | Over one of the limits above |
| `failed` | A file is in use, damaged, or open to others (`chmod 600`). A damaged file is never overwritten: move it away yourself |
| Numbers stay at zero | Is `fleet_usage_file` set, and is it the file `usage-show` reads? Give `--config node.json` instead of `--fleet-key` |

## 8. Test evidence

[`2026-12-26_161429Z_fleet-views_3c4e4c2`](../../HistoryTest/runs/2026-12-26_161429Z_fleet-views_3c4e4c2/RUN.md): build, vet, the tests of the changed packages with the race detector (553 passed, 0 failed, 4
skipped), the new package ten times, and gosec. Linux only.
