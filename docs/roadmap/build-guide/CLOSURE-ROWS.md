# Build steps: open closure rows (`PRC`, `PC-RS`)

Written 2027-01-02 from `main` (`bc8642147`). Row text and history are in the `PARTIAL-ROW-CLOSURE-2026-12-12-*.md`
files in [docs/roadmap](..). Rules: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1. Rows held by pull request 823 are
listed there; do not build them.

## 1. Rows that still need code

### `PRC-F-28a` to `F-28d` split the gateway package
Many leaf files are already out (`internal/registry`, `sched`, `attach`, `api`, `agent`, `federation`, `master`). Left, in
this order, because each waits for the one before:
1. Make `SharedState` a package with no import back into `gateway`.
2. `F-28c`: move `KeyStore`. 3. `F-28a`: move `Registry`, `Node`, `Config`, `routeSnapshot` behind accessors.
4. `F-28b`: heartbeat and stream handlers and peer session state. 5. `F-28d`: the rest of agent runs, federation, master.

One move per commit, no behaviour change. Check after each: `go build ./...`, `go test -race ./...`, no import cycle, and
the HTTP tests unchanged. Do not start while another branch edits the same files.

### `PRC-F-20` swarm and expert slices
Grants, verifier, planner and `internal/advertslice` exist; the running gateway does not call `advertslice`.
1. Call `VerifyP2PAdvert` at node join and `CheckMoEAssignments` before a plan is sent, behind an off setting.
2. Check: a forged role, too little memory or two owners of one expert is refused through the real join route.
3. Then the multi-node run (PC or hardware).

### `PRC-F-18` re-slicing between sessions
1. Design first: when a plan changes (only between sessions), and what happens to a session in flight.
2. Extend placement to more than two stages, reusing the stage lease and checkpoint packages
   ([PACKAGES.md](PACKAGES.md) group 3).
3. Check with three local processes: a peer leaves between sessions and the next session uses a new plan with the same
   answer. Then two real machines.

### `PRC-G-01` node packages for macOS
Linux is built and verified. The macOS scripts exist and need an Apple Silicon Mac to build (`PRC-B-28`). Do not mark it
from the Linux run.

### `PRC-G-32` parity fixes
The fixes are engine work tracked in the engine's NXLLM roadmap. Run `scripts/p2p-runtime-parity-gate.py` after them.

### `PRC-H-16` the ADE and IDE app part of the Develop tab
No code exists. Design is in [brainstorm 10](../../brainstorm/10-develop-tab.md) section 3. It is built in
`nexus-p2p-ide`: ask the owner which option (separate app or a layer in the IDE) before writing code.

## 2. Rows that only need a run

Nothing to write unless the run fails. Use the script, archive with `scripts/history_test.py`, name computer, versions and
commit, and put the result in the row. Do the rows that share a setup together. GPU runs need the owner's yes and the
display rules.

| Setup | Rows | What passes |
|---|---|---|
| Docker on the owner's PC | `A-03`, `A-04`, `B-07`, `B-10`, `B-12`, `B-42`, `C-10`, `E-01` (GPU), `F-00a`, `F-36` | the route works in the stack; scan has no high finding |
| Linux Docker Engine host | `A-13`, `C-09`, `E-23`, `G-27` | port and isolation assertions pass |
| Two computers, LAN then WAN | `A-07`, `A-12`, `B-38`, `B-53`, `C-08`, `E-07`, `E-15`, `E-27`, `G-13`, `H-03`, `PC-RS-1a` | same output as one computer; TLS verified; killed node's work moves once |
| Long and load runs | `A-05`, `A-17`, `A-18`, `B-46` to `B-48`, `B-50`, `F-03`, `F-04`, `H-09` | 24 hours with no leak; accounting matches |
| Real gateway and apps | `A-01`, `B-08`, `B-27`, `B-29`, `B-35`, `C-13` to `C-16`, `F-17a`, `G-18` to `G-21`, `G-28b`, `H-04`, `H-14`, `H-15` | a person's action works end to end, with screenshots |
| Measurements that decide a default | `B-45`, `E-22`, `E-24`, `G-07`, `G-22`, `G-23`, `G-25`, `G-29d`, `G-31` | off and on, cold and warm; change a default only on a measured gain |
| Hardware the project does not have | `A-08`, `A-10`, `A-20`, `A-24`, `B-15`, `B-20`, `B-28`, `B-43`, `B-44`, `B-54`, `B-55`, `B-59`, `C-02`, `E-05`, `E-06`, `F-25a`, `F-26` | stays open until the hardware exists |

## 3. Owner decisions (ask, do not build)

`A-09`, `A-11`, `A-23`, `B-14`, `B-23`, `B-26`, `B-34`, `B-37`, `B-40`, `B-58`, `D-08` (rotate the committed secrets; ask
first), `D-09`, `E-18`, `E-20`, `E-21`, `F-19`, `F-22`, `G-14`, `G-30`.
