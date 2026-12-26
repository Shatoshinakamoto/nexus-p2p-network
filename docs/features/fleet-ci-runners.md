# My fleet as local CI runners (SHP-N14)

Built 2026-12-26. Plan row SHP-N14 in [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md). The concept comes
from Sheprd (Apache-2.0, see `CREDITS.md`); no Sheprd code is used. Commands:
[commands/p2pnode-ci.md](../commands/p2pnode-ci.md). The runner's file:
[configuration/fleet-ci-checks.md](../configuration/fleet-ci-checks.md).

> **Read this before you switch a runner on.** A check runs the code of whatever commit another of your devices sends. With
> `"sandbox": "none"` that code has every right of the account the runner runs as: it can read, change and send away that
> account's files and keys, also this node's identity key. With `"writes"` it can no longer change them, but it can still
> read them and use the network. Only `"native"` keeps it away from both. Use `"native"`, or a separate account that owns
> nothing else.

## 1. Overview

A laptop is busy, the desktop at home is not. With this, the laptop hands a commit to the desktop, the desktop runs a check on
it, and the laptop gets an answer that the desktop signed: this commit, this check, passed or not, and the end of the log.

Only machines of one fleet ([fleet-membership-log.md](fleet-membership-log.md)) can do this for each other, and a machine does
it only after its owner switched it on and wrote down what may run.

## 2. How it works

```mermaid
sequenceDiagram
    participant L as Laptop (asks)
    participant D as Desktop (runs, --ci-op offer)
    L->>D: device TLS through a p2preach forward
    D->>D: is this key a live member of my fleet log?
    L->>D: offer?
    D-->>L: names of checks, places, commits it has
    L->>L: pack the commit, scan for secrets, write the ask down
    L->>D: run {job id, check name} + signed pack
    D->>D: verify, unpack into a fresh folder, queue
    D->>D: member still? run the steps, watch the limits
    D->>D: end every process, remove the folder, sign the result
    D-->>L: result
    L->>L: signature right? answers my ask, field by field?
```

* **The job** is a commit and the name of a check. The message has no field for a command, an argument or a variable. What a
  name means is only in the runner's own file.
* **The source** travels as a teleport pack ([teleport-workspace.md](teleport-workspace.md)) of the commit alone. Uncommitted
  changes stay behind. The pack's random id is the job id; the pack is signed for one runner and works once.
* **A job on the runner** gets a new folder with `src` (the checkout), `home` and `tmp`. It waits in a queue, runs under a
  small supervisor process, and the folder is removed at the end. The runner keeps the log and the result of the last 40 jobs.
* **States:** `queued`, `running`, then one of `passed`, `failed`, `timeout`, `output_limit`, `disk_limit`,
  `process_limit`, `canceled`, `not_started`, `interrupted` (the runner stopped), `refused` (the device was removed).
* **The result** holds the ask (job, fleet, both devices, check, commit, SHA-256 over the tree, SHA-256 of the pack), what the
  check meant there (`check_digest`), sandbox, system, state, step, exit code, three times, size and SHA-256 of the whole log,
  and at most 32 KiB of its end.
* **Which machine:** a device you name, or `--ci-to best`: the gateway's ranking ([fleet-dispatch.md](fleet-dispatch.md)),
  signed ask included; the first machine that you have a forward to, that has the check and has room takes the job.
* **A cut connection** does not end a job. `--ci-op fetch` gets its result later.

Code: `P2P-AI-Nodes/Go/internal/fleetci/` (`config.go`, `runner.go`, `exec.go`, `supervise.go`, `serve.go`, `client.go`,
`result.go`, `store.go`), `internal/sandbox/jobtree*.go`, `cmd/p2pnode/ci.go`.

## 3. How it is secure

Threats: a stranger or a removed (stolen) device asks for a run; a device asks for something the owner did not allow; the code of
a commit attacks the runner; a job never ends or fills the machine; a result is forged, changed, or an old one is shown again.

| Control | How | Standard |
|---|---|---|
| Off by default | Runs only with `--ci-accept on` and a checks file. There is no default sandbox: the owner has to choose one. | CWE-1188, NIST CM-7 |
| Members only | Mutual TLS 1.3 with both device keys, post-quantum hybrid always. The runner reads its own copy of the fleet log when a device connects, right before each job starts, and every 5 seconds while jobs wait or run. A removed device's jobs end. | CWE-306, CWE-863, CWE-613, NIST AC-3, IA-3 |
| The owner's checks only | Unknown names are refused. Steps are lists of arguments, no shell is added; programs come from absolute folders, never from the checkout. The file must be this account's own, mode 0600, no link; unknown keys are refused. | CWE-78, CWE-88, CWE-426, CWE-732 |
| Nothing of the runner in the job | The environment is built from nothing. Variables whose names look like secrets are refused in the file. `offer` does not start while `P2P_FLEET_API_KEY` is set. | CWE-526, CWE-200 |
| Confinement | `native`: `p2p-nativebox` ([native-sandbox.md](native-sandbox.md)). `writes`: Landlock. When the chosen one does not work, nothing runs. | CWE-693, CWE-636, NIST AC-6 |
| Limits | Time, output, disk, processes, size of one file, jobs at once, queue, queue per device, free disk, size of a pack. | CWE-400, CWE-770, NIST SC-5 |
| Nothing survives a job | The supervisor owns every process of the step (Linux: also those that leave the group, the session or their parent; Windows: job object). It ends them when the step ends, at a limit, on cancel, and when the runner itself is killed. | CWE-404, NIST SC-4 |
| Signed results | Ed25519 over `nexus-ci-result-v1` and every field. The asker compares each field with the ask it wrote down before sending. An old result, one for another commit, check, asker or fleet, or a second, different one is refused. | CWE-347, CWE-345, CWE-294, NIST AU-10 |
| Jobs are private to a device | A device lists, follows and ends its own jobs. For another device's job the answer is the same as for one that never was. | CWE-639, CWE-203 |
| Logs | Keys in known shapes, control characters and the runner's folder names are taken out of the part that leaves. Audit lines hold fixed words, names of the owner's checks and short ids. | CWE-532, CWE-117, CWE-150, NIST AU-3 |

**What each sandbox does**

| | reads your files and keys | changes your files | network |
|---|---|---|---|
| `native` (Linux) | no, only the folders in `read` | no | no |
| `writes` (Linux) | **yes** | no | **yes** |
| `none` | **yes** | **yes** | **yes** |

**What a container would add:** a file system of its own, so that even the readable system folders are not the host's; a user and
process namespace of its own; and hard limits on memory, processor and disk that the kernel holds, where this runner looks at the
disk once in a while and limits memory only with `native` or on Windows. There is no container mode here. You can run the runner
itself in a rootless container or a virtual machine, which gives you both. A separate account that owns nothing is the simple
step in between.

**What a result proves:** that the runner's key signed it for this ask. It does not prove that the code is good: a commit
decides what its own tests do, and with `"none"` it could disturb the runner's process. The machine and the commit are yours.

Ed25519 here is not a FIPS 140-3 validated module and is not post-quantum. Following these standards does not make a system
compliant; that needs an assessment.

## 4. How to use it

Both machines need: `p2pnode`, git 2.32 or newer, their identity key in the same fleet, and a fresh copy of the log
(`p2pnode --fleet-op sync`, or `keep` as a service).

**On the machine that runs checks** write `checks.json` (mode 0600; every key is in
[configuration/fleet-ci-checks.md](../configuration/fleet-ci-checks.md)):

```json
{"schema": "nexus-ci-checks/1", "sandbox": "native", "sandbox_helper": "/opt/p2p/p2p-nativebox",
 "path": ["/usr/local/go/bin", "/usr/bin", "/bin"],
 "checks": {"go-vet": {"steps": [["go", "vet", "./..."]], "dir": "server", "timeout_s": 900}}}
```

`native` has no network, so a check cannot download modules or packages: vendor them.

With a signed relay list the way opens by itself: add `--relays-file relays.json --relays-key PUBLISHER_KEY` on both machines and leave out
`--ci-listen` and `--ci-peer` ([fleet way](fleet-way.md)). By hand:

```bash
chmod 600 checks.json
p2pnode --ci-op offer --ci-accept on --ci-checks checks.json --ci-listen 127.0.0.1:7950 --fleet-key identity.key --fleet-log fleet.json
# in a second window: let the fleet reach that port through your relay (docs/features/reach-port-forward.md)
p2preach serve --key-file identity.key --dial-allow-fleet fleet.json --dial-allow-fleet-id FLEET_ID --port-forward-ports 7950 --relay https://relay.example.org/
```

**On the machine that asks:**

```bash
p2preach forward --to RELAY_NAME_OF_THE_RUNNER --to-key ITS_KEY_BASE64 --dialer-key-file identity.key --remote-port 7950 --listen 127.0.0.1:7951 --relay https://relay.example.org/
p2pnode --ci-op run --ci-from . --ci-check go-vet --ci-to DEVICE_ID --ci-peer 127.0.0.1:7951 --fleet-key identity.key --fleet-log fleet.json
```

It shows the commit, the machine, its sandbox and the size, and sends after you type `yes`. Exit code 0 means passed, 3 means
there is a valid result and it is something else.

## 5. Dependencies

No new module; `go.mod` and `go.sum` are unchanged. Go standard library, `golang.org/x/sys` (already in use), git, and for
`native` this repository's `p2p-nativebox`. No live CVE lookup was made for this change, because no dependency was added or updated.

## 6. Limitations and known risks

* The code of a commit runs as the runner's account. See the box at the top and the table in section 3.
* **Disk** is measured every second to 30 seconds, not reserved: a fast job can write more than its share between two looks. One
  file is held to the limit by the system on Linux and macOS.
* **Memory** has a limit with `native` and on Windows only.
* **Processes on macOS:** only the process group is ended, and the number of processes is not limited. On Linux, processes that
  leave the tree are found by a mark in their environment; one that also clears its environment is still found through the
  supervisor, unless it killed the supervisor first (possible with `none` and `writes`).
* **The whole log stays on the runner without redaction** (0600, last 40 jobs). A password in plain words is not recognized in
  the part that is sent.
* **"Idle" means a free place in the queue and low priority**, not that nobody sits at the machine. Checks run while `offer` runs.
* The checks file is read at the start. Restart `offer` after a change. The queue does not survive a restart: those jobs end as
  `interrupted`.
* The checkout must be on a branch, and what teleport refuses is refused here: symbolic links, submodules, LFS, SHA-256 repositories.
* One removed device can still have a job running for up to about 5 seconds after its removal reached the runner's log.
* A device has no share of the 40 stored jobs of its own: many short jobs of one device push out older results of another.
* Not built: the merge-queue groups of SHP-24, a button in the app, a link to `scripts/local_ci.py` or commit statuses, a
  container mode, choosing a machine without a forward that is already open.
* **Windows and macOS:** compiled and vetted, not run (check SHP-PC-N14). `native` and `writes` do not exist there.

## 7. Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| `this machine runs no checks for others: --ci-accept is off` | The switch | `--ci-accept on` |
| `"sandbox" must be ...` | You have to choose one | See the table in section 3 |
| `the sandbox does not work on this machine` | No Landlock or namespaces, or a wrong `sandbox_helper` | [native-sandbox.md](native-sandbox.md) |
| `nothing that runs checks answered there` | `offer` or the forward is not running | Start them; compare the ports |
| `another device answered than the one you named` | The forward leads to another machine | Check `--ci-peer` and `--ci-to` |
| `unknown_check` | The runner's file has no such name | Add it there and restart `offer` |
| `not_member`, `removed_device` | One log is old, or the device was removed | `p2pnode --fleet-op sync` on both |
| `queue_full` | Too many jobs, or too many of yours | Wait, or raise `queue` there |
| `not_started` | A program is missing, or `dir` is not in this commit | See the end of the log |
| `secret` | The scan found a key in a commit that no remote has | Change the key and rewrite the commit |

## 8. Test evidence

Run that checked the next paragraph: [2026-12-26_205858Z_fleet_709f06d](../../HistoryTest/runs/2026-12-26_205858Z_fleet_709f06d/RUN.md).

What `offer` uses (checks file, jobs folder, programs) is written into `<fleet log>.control`, so that
[the host access](fleet-host-access.md) gives none of it to another machine. `offer` does not start when that file cannot be written.

[2026-12-26_163844Z_fleet-ci_e2d27f8](../../HistoryTest/runs/2026-12-26_163844Z_fleet-ci_e2d27f8/RUN.md): the six changed Go packages with the race detector, 610 tests passed, 0 failed, 8
skipped (opt-in tests that need other programs), `go vet` for Linux, Windows and macOS, gosec with 0 new findings. Among them:
strangers and removed devices, unknown checks and commands hidden in names, packs used twice, changed, old and foreign results,
every limit, processes that try to survive, two askers at once, the real `p2p-nativebox`, and the real programs through a relay
with a runner that is killed in the middle. Not run: a second physical machine, Windows, macOS, a real gateway for `best` (the
test answers in its place).
