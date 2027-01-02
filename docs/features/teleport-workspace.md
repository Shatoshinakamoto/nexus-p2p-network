# Teleport a workspace to another of my machines (SHP-N7)

Status: **built 2026-12-22** in Go: `P2P-AI-Nodes/Go/internal/teleport`, the command `p2pnode --teleport-op`
(`cmd/p2pnode/teleport.go`) and `internal/reach/devicetls.go`. Plan row SHP-N7 of
[roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) section 4.7. Concept from Sheprd (Apache-2.0), ideas
only, no code copied (credited in `CREDITS.md`).

Related: [commands/p2pnode-teleport.md](../commands/p2pnode-teleport.md) (every argument),
[fleet-membership-log.md](fleet-membership-log.md) (which machines are mine),
[reach-port-forward.md](reach-port-forward.md) and [relay-dial-allow-list.md](relay-dial-allow-list.md) (the way between two
machines), [reach-post-quantum.md](reach-post-quantum.md) (what a relay can see).

## 1. Overview

You work on a git checkout on your laptop: two commits that you did not push, three changed files, one new one. Now you
want to go on at the desktop. Pushing half-done work to a server only to fetch it again is one way. Teleport is the
other one: it moves **the checkout as it is** to another machine of your fleet.

* **What travels:** the commits the other machine lacks, the changed and new files that are not committed yet, which files
  were deleted, the branch name, and the address of `origin` if it is an https or ssh address without a password.
* **What you see first:** the receiver, the size and the list of files. Nothing leaves before you type "yes".
* **What is looked for first:** keys and passwords. If the scan finds one, nothing leaves.
* **What the other machine makes of it:** one new folder, never over an existing one, and only when every byte is right.
* **What happens to the old copy:** it is marked as moved, if nothing changed in it meanwhile. **It is never deleted.**

There are two ways: straight to the other machine, through a relay that sees only ciphertext, or as a file that you carry
yourself.

## 2. How it works

```mermaid
sequenceDiagram
  participant L as Laptop, p2pnode send
  participant R as Relay
  participant D as Desktop, p2pnode accept
  L->>D: TLS 1.3 session, both machines prove their keys
  Note over R: sees ciphertext, sizes and times
  D->>D: Is this device in my fleet log?
  D->>L: ready, with the commits that are here already
  L->>L: Pack, scan for secrets, ask the person
  L->>D: Signed description of the pack
  D->>D: Signature, receiver, fleet, dates, sizes, names
  D->>L: go
  L->>D: Git bundle and files
  D->>D: Build in a private folder, compare, give it its name
  D->>L: Signed receipt
  L->>L: Look at the checkout again, mark it as moved
```

### The pack

A pack is one stream of bytes, the same over the network and in a file:

| Part | Content |
|---|---|
| Beginning | A fixed word, the sender's device key and its signature over the manifest |
| Manifest | JSON: pack id, fleet id, sender, receiver, dates, repository and branch name, the last commit, the commits it builds on, every uncommitted file with state, size and SHA-256, and one SHA-256 over the whole committed tree |
| Bundle | A git bundle with the commits the other machine lacks. Its SHA-256 is in the manifest |
| Files | The changed and new files, one after the other |

The uncommitted files travel as whole files, not as a patch, so nothing has to "apply". A pack is made for **one** device,
can be used **once**, and runs out after 24 hours.

**How much history travels.** With `send`, the desktop says which commits its clones hold (`--teleport-clone`), and only the
rest travels. With `pack` you can name what the other machine has (`--teleport-base origin/main`). Without either the whole
history of the branch travels, which always works.

### Making a pack

1. The checkout has to be an ordinary one: the top folder, on a branch, no merge or rebase half done, no shallow or partial
   clone. git runs with settings of its own: no hooks, no filters, none of your personal settings that could start a program.
2. Links, submodules, repositories inside the repository, Git LFS files and names that Windows or macOS cannot hold are
   refused with the name of the file. They are refused on Linux too, because a pack may go to any of your machines.
3. Every uncommitted file, and every file and message of a commit that no remote has, goes through the secret scan.
4. You see the list and answer.

### The secret scan

Two kinds of rules, with the same names the NEXUS IDE uses for its checkpoints:

* **Names** that usually hold a secret: `.env`, `.npmrc`, `.netrc`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, everything in
  `.ssh/`, `.aws/`, `secrets/` and others. If the file is harmless, say so with `--teleport-name-ok`.
* **Content** that has the shape of a key: private keys, tokens of GitHub, GitLab, Slack, Google, AWS, AI services, package
  registries and payment services, this network's own tokens and identity keys, signed login tokens, addresses with a
  password in them, and lines such as `password = "..."` with a random value.

A found key has no "send anyway". Leave the file out (`--teleport-leave-out`) or take the key out of it. In a commit, leaving
out does not help: the commit has to be rewritten, and the key should be changed. The scan prints the file, the line and the
kind, never the key.

**It is a safety net, not a promise.** It knows known shapes only. A password in plain words passes.

### Unpacking

1. Before the content is read: signature, sender in the fleet, receiver, fleet, dates, sizes, names, whether this pack was
   used before, whether the commits it builds on are here.
2. Everything is built in a private folder (mode 0700) inside the target folder. The bundle's one ref and its base commits
   must be the ones in the manifest; `git index-pack --strict` checks every object.
3. The committed names and types are checked **before** git writes one of them. The changes are written by this program, never
   by git, and cannot leave the folder.
4. The finished checkout is read again and compared with the manifest: branch, commit, every file.
5. The fleet log is asked once more, the pack id is entered as used, and the folder gets its name in one step. If the name is
   taken, the folder is called `name-<8 characters of the pack id>`.

If anything fails, the private folder is removed and nothing else was touched.

### The old copy

The receipt is signed by the desktop. The laptop checks it, looks at its checkout **again** and compares it with what it
packed:

| What it finds | What it does |
|---|---|
| Nothing changed | Writes a note next to the checkout (`shop.MOVED.txt`) and marks the entry in its log as moved |
| Something changed, another branch, a merge under way | Says so and marks nothing. The other machine has the version from when it was packed |

It never deletes or changes the checkout itself.

## 3. How it is secure

Trust boundaries: the relay, the pack, the receipt and everything the other machine says are untrusted, and so is the
content of the checkout. A member of the fleet is trusted to *offer* a workspace, not more: a stolen laptop is a member until
you remove it.

| Threat | Control | Standard |
|---|---|---|
| Somebody else sends me a workspace | Off by default: `accept` needs `--teleport-accept on` and a target folder, and listens on loopback only. The sender must prove its key in TLS 1.3 and be in this machine's own verified copy of the fleet log | CWE-306, CWE-863, CWE-1188, CWE-668, NIST AC-3, IA-3, CM-7 |
| A stolen machine that I removed | The log is read again for every connection, and once more right before the folder appears. The answer is `removed_device`, also when the forward is still open | CWE-367, CWE-863 |
| A relay reads the work | The session runs from device to device, always with the post-quantum key exchange, inside the port forward's own session. A test records every byte at the relay's place: no text, name, commit id or protocol word appears | CWE-319, NIST SC-8, SC-13, FIPS 203 |
| A relay changes or cuts bytes | TLS notices; besides, the manifest is signed and every part has its SHA-256. Nothing appears, and the sender does not count the workspace as arrived | CWE-345, CWE-353, CWE-354, NIST SI-7 |
| A forged or altered manifest | Ed25519 signature with its own domain text, checked before the JSON is read; strict JSON in exactly the form this program writes | CWE-347, CWE-20, FIPS 186-5 |
| A pack that was made for another machine, or in another fleet | Receiver and fleet are in the signed manifest | CWE-345 |
| The same pack twice | The pack id is entered in the receiver's log, under a file lock, before the folder appears | CWE-294, CWE-362 |
| File names that lead out of the folder ("zip slip"), device names, two names that differ only by case | One rule for every path on both sides, refused before anything is written, and all writes go through `os.Root` | CWE-22, CWE-178, CWE-66, CWE-59 |
| A repository that runs something when it is checked out | No hooks, no filters, no templates, no settings from the pack; the bundle never reaches a command that takes refs from it; `.git` is refused in every spelling that Windows or macOS takes for it; links and submodules are refused | CWE-829, CWE-78, CWE-641 |
| A bundle with extra refs, other commits or bytes behind the end | Header read here and compared with the manifest; object check by git from the file itself; the commits are counted | CWE-20, CWE-354 |
| Huge sizes, archive bombs | Every length has a limit before anything is read or stored; the size of the written-out tree is computed before git writes a file; git may ask for at most 256 MiB at once while it reads the objects of a pack, and a listing that gets too long is ended; one workspace at a time; time limits | CWE-400, CWE-409, CWE-770, CWE-789 |
| Keys leave the machine by accident | The secret scan on files, commits and messages; no "send anyway" for a found key; an `origin` address with a login is not carried | CWE-312, CWE-522, CWE-200 |
| The wrong workspace is marked as moved | Signed receipt that must fit the entry in the log, and a second look at the checkout after it arrived | CWE-345, CWE-367 |
| Work is lost | Nothing is deleted, on either machine; never over an existing folder; a stopped run leaves nothing behind | CWE-459, CWE-73 |
| Two programs at the same moment (a listening `accept` and a command I type) | The log is read and written under one file lock. A private folder is marked only after its run has the lock in it, and the cleaning up after killed runs takes only marked folders of this account whose lock is free | CWE-362, CWE-283 |
| Leaks in logs and on the wire | Audit lines hold the time, fixed words and short ids; the other machine hears one fixed word, never a path or a reason | CWE-532, CWE-209, CWE-117, NIST AU-3, AU-8 |

The cryptography is Go's standard library: TLS 1.3, Ed25519, SHA-256. git names its objects with SHA-1. Teleport does not
rely on that: the committed tree is compared by a SHA-256 over all its files.

**What a relay still learns:** that these two machines talk, when, and how much. The size gives away how big the workspace is.
See [the list](reach-post-quantum.md#what-a-relay-still-learns).

Following these standards does not make a deployment certified or compliant; that needs an assessment.

## 4. How to use it

You need git 2.32 or newer on both machines, both machines in one fleet, and a copy of the fleet log on each
([fleet-membership-log.md](fleet-membership-log.md)). The examples keep the identity key and the log in `~/.p2pnode`. Run
everything as your ordinary user.

`p2pnode --fleet-op key --fleet-key ~/.p2pnode/identity.key` on the desktop prints its `device_id` (40 characters) and its
`public_key_base64`. The laptop needs both.

### Straight to the other machine

With a signed relay list the way opens by itself: add `--relays-file relays.json --relays-key PUBLISHER_KEY` on both machines and leave out
`--teleport-listen` and `--teleport-peer` ([fleet way](fleet-way.md)). By hand:

**Desktop, the machine that receives.** One window for the inbox, one for the way to it:

```bash
p2pnode --teleport-op accept --teleport-accept on --teleport-into ~/workspaces \
  --teleport-listen 127.0.0.1:7947 --teleport-clone ~/src/shop \
  --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

p2preach serve --relay https://relay.example.org/ --key-file ~/.p2pnode/identity.key \
  --dial-allow-fleet ~/.p2pnode/fleet.json --dial-allow-fleet-id <fleet id> \
  --port-forward-ports 7947 --require-post-quantum on
```

`--teleport-clone` is optional: a clone of the same repository on the desktop, so that less has to travel. The relay runs with
`--dial-allow-list on`. With another relay use `--port-forward-keys` instead of the two `--dial-allow` arguments, see
[reach-port-forward.md](reach-port-forward.md#4-how-to-use-it). The inbox reads the fleet log for every workspace;
`p2preach serve` reads it again after `kill -HUP <its process id>`.

**Laptop, the machine that sends:**

```bash
p2preach forward --relay https://relay.example.org/ --to <desktop device id>.reach.p2p-ai.invalid:4700 \
  --dialer-key-file ~/.p2pnode/identity.key --to-key <desktop public key, base64> \
  --remote-port 7947 --require-post-quantum on

p2pnode --teleport-op send --teleport-from ~/src/shop --teleport-to <desktop device id> \
  --teleport-peer 127.0.0.1:7947 \
  --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json
```

You see this, and nothing has left yet:

```
Workspace "shop", branch "basket", commit ce2a23ae2748
  goes to:       device f2419dc58c19 (home)
  history:       1 commit(s) that the other machine lacks, 390 bytes
  not committed: 1 changed, 1 new, 0 deleted, 19 bytes
                 changed  app.py
                 new      notes.txt
  valid until:   2026-12-23T16:33:30Z
  stays here:    files that git ignores
Send it? Type "yes":
```

After "yes" the desktop has `~/workspaces/shop`, on the same branch, with the same uncommitted changes, and the laptop has the
note `~/src/shop.MOVED.txt`. Ctrl-C ends the inbox; `--teleport-once` ends it after one workspace.

### As a file

```bash
# Laptop
p2pnode --teleport-op pack --teleport-from ~/src/shop --teleport-to <desktop device id> --teleport-base origin/main \
  --teleport-file /media/usb/shop.teleport --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json
# Desktop
p2pnode --teleport-op unpack --teleport-file /media/usb/shop.teleport --teleport-into ~/workspaces \
  --teleport-clone ~/src/shop --teleport-receipt /media/usb/receipt.json \
  --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json
# Laptop again
p2pnode --teleport-op confirm --teleport-receipt /media/usb/receipt.json \
  --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json
```

**A pack file is signed, but not encrypted.** Whoever gets hold of it can read your work. Use an encrypted disk, and delete the
file afterwards.

### What was sent and received

```bash
p2pnode --teleport-op status --fleet-log ~/.p2pnode/fleet.json
```

## 5. Dependencies

| What | Version | Why | Advisories |
|---|---|---|---|
| Go standard library | 1.27.5 toolchain | TLS, signatures, hashes, files | `govulncheck` v1.9.0 in the run of section 8 |
| `golang.org/x/sys` | as before in `go.mod` | Giving the finished folder its name without replacing one (Unix), the system folder (Windows) | the same |
| git, the program on your machine | 2.32 or newer | Reading and building the history | Looked up on 2026-12-22 (OSV, CISA KEV), see below |

No package was added. git is not shipped with P2P-AI; teleport uses the one that is installed. Two advisories describe
repositories that run code when they are checked out: CVE-2024-32002 (fixed in 2.39.4, 2.43.4, 2.45.1 and others) and
CVE-2025-48384 (fixed in 2.43.7, 2.50.1 and others; it is on CISA's list of faults that are used in attacks). Both need a
submodule. Teleport never clones and refuses submodules and links before git writes a file. **Keep git up to date anyway**:
everything else on your machine uses it too. The tests ran on Linux with git 2.34.1, 2.43.0 and 2.55.0.

## 6. Limitations and known risks

* **Line ends.** The receiving side writes tracked files as the last commit stores them, without the Windows line ends that
  Git for Windows adds at checkout (`core.autocrlf`). A changed text file that had Windows line ends on a sender with
  `core.autocrlf` on travels with plain ones. A batch file (`.bat`, `.cmd`) is the exception: it arrives byte for byte as
  it is on disk, also when you did not change it, because `cmd.exe` can fail without Windows line ends. `git status` there
  can then list an unchanged batch file although `git diff` shows nothing; `git add <file>` clears the mark. To keep them everywhere, put `*.bat text eol=crlf` and `*.cmd text eol=crlf` into `.gitattributes`.
**What does not travel**

* Files that git ignores (build results, `.env` in `.gitignore`), stashes, other branches, tags, hooks and the repository's
  settings. The question before sending names them.
* What was staged: the file on disk travels, not the version in the index. New files that were added with `git add` arrive as
  "added". File times and rights other than "may be run".
* Checkouts with links, submodules, Git LFS or other filters, shallow and partial clones, a detached HEAD, a merge or rebase
  half done, and repositories with SHA-256 ids are refused.
* Names that Windows cannot hold are refused, also between two Linux machines.
* A history that `git fsck --strict` objects to (some very old repositories) is refused as a whole. A clone on the other
  machine helps, because then only the new commits travel.

**Limits:** 10,000 uncommitted files; 200,000 files and 8 GiB in the committed tree; 100 MiB per file; 512 MiB per pack, up to
4 GiB with `--teleport-max-mb`; about four million objects of history in one pack (with a clone on the other machine only the new
ones count). A relay in allow-list mode carries 8 MiB per second and machine by default. The secret scan
reads about 5 to 7 MB of source text per second (`BenchmarkScan` on the cloud machine that ran the tests).

**Risks**

* **A pack file is not encrypted** (above). Sealed pack files are open work.
* **The secret scan knows known shapes only.** Look at the list before you type "yes". `--teleport-yes` skips that look: use it in
  your own scripts only.
* **A workspace can hold bad code.** Teleport runs nothing from it, but you will. If the sending machine was broken into, so is
  what it sends. Remove a lost machine from the fleet first.
* **`accept` makes folders without asking you each time.** Whoever holds a machine of your fleet can fill the target folder, or
  keep the inbox busy, until you remove that machine. Run it when you need it (`--teleport-once`), not all the time.
* **A cut line starts from the beginning.** There is no resume. If the answer got lost after the last byte, the workspace may have
  arrived: the command says so and how to find out.
* **A killed program** (power loss, `kill -9`) leaves its private folder `.teleport-<number>` behind; the next run removes it.
  Killed in the first moment, before it held anything, an empty one can stay: delete it yourself. On Windows the folder also
  stays until the next run when another program, such as a virus scanner, keeps a file in it open for more than three seconds.
* **Two copies stay two copies.** Teleport moves, it does not keep machines in step. What you change in both has to be brought
  together by hand.

**Not built:** a screen in the desktop app or the IDE, the Python node, several workspaces at once, picking the machine by
itself. **Windows and macOS are not tested** (PC check SHP-PC-N7 in the plan); the code compiles for both.

## 7. Troubleshooting

The refusal words, on both sides and in the JSON:

| Word | Meaning and what to do |
|---|---|
| `secret` | The scan found something. The files are listed. Leave them out, take the key out, or allow a harmless name |
| `not_member`, `this_device_not_member` | The other or this machine is not in the fleet log here. Run `p2pnode --fleet-op sync` |
| `removed_device` | That machine was removed from the fleet. Its key can never come back |
| `other_receiver`, `other_fleet` | The pack was made for another machine or in another fleet |
| `expired` | Older than 24 hours, or a clock is wrong by more than five minutes |
| `used_before` | A pack is unpacked once. Make a new one |
| `base_missing` | The pack builds on commits that are not here. Name a clone with `--teleport-clone`, or pack without `--teleport-base` |
| `bad_state` | Merge or rebase under way, no branch, a shallow clone, a filter, or not a checkout. The sentence says which |
| `symlink`, `submodule`, `lfs`, `bad_name`, `case_clash` | The named file cannot be carried. If it is not committed, leave it out |
| `too_large` | Over a limit. Name commits the other machine has, or raise `--teleport-max-mb` on both sides |
| `cut`, `forged`, `malformed`, `mismatch`, `bad_bundle` | The pack was damaged or changed on the way. Nothing was made. Send it again |
| `folder_exists` | The name you gave with `--teleport-name` is taken, or the pack file exists |
| `busy` | Another workspace is arriving. Wait a moment |
| `failed` | This machine could not do it. The sentence says why: no git, disk full, a program holds a file open |

| What you see | Cause and fix |
|---|---|
| `nothing answers at 127.0.0.1:7947: is p2preach forward running there?` | Start the forward, or give its `--listen` address |
| `nothing that takes workspaces answered there` | `accept` is not running there, or the forward ends at another port |
| `another device answered than the one you named` | `--teleport-to` names another machine than the one behind the forward |
| `it has no post-quantum key exchange; is an old program answering there?` | Update P2P-AI on the other machine. Teleport has no classical mode |
| `the whole pack was sent, but no answer came back` | Look on the other machine with `--teleport-op status`. If it is there, write its receipt to a file and give it to `confirm` here |
| `This checkout is NOT marked as moved: files were changed after the workspace was packed` | You (or a program such as an editor or a formatter) changed something meanwhile. Compare both copies by hand |

## 8. Test evidence

| Run | Verdict | What it holds |
|---|---|---|
| [`2026-12-22_175108Z_teleport_cd28461`](../../HistoryTest/runs/2026-12-22_175108Z_teleport_cd28461/RUN.md) | pass | The workflow's Go, Python, scripts, DCO, secret scan and SAST jobs replayed locally on commit `cd28461`; the pushed commits hold the same code, they were only rebased over changes to the TypeScript gateway and the documentation (64 of 64 Go packages with the race detector, 1082 + 12 Python tests passed and 11 skipped, govulncheck without a finding, SAST gate `new: 0`); this row's tests repeated two to ten times, the three readers of foreign data fuzzed for 40 seconds each (1,784,352 inputs), the speed of the scan, and the real program with `--fleet-yes no` |
| [`2026-12-22_172022Z_teleport_6f0a523`](../../HistoryTest/runs/2026-12-22_172022Z_teleport_6f0a523/RUN.md) | fail | The first full replay. One step failed: a data race between starting and stopping the gateway, in a package this row does not touch, corrected since. Its notes say more |

What the tests cover:

| Test | What it shows |
|---|---|
| `TestTeleportThroughARelay` | The real programs, each a process of its own, with the commands of section 4: a recorder in the relay's place finds no text, file name, branch, commit id, fleet id or protocol word, although it reads the relay's own words and as many bytes as the pack has; a changed byte and a cut line leave no folder; a removed machine is refused while its forward is still open |
| `TestTeleportThroughFiles`, `TestTeleportSendAndAccept` | Both ways at the command line: the question, "yes" and everything that is no "yes", exit codes, JSON, receipt, note, status |
| `TestRoundTrip` and its neighbours | Changed, new, deleted, added and executable files, odd names, line ends, a file that became a folder, a linked worktree: the copy has the same content (line ends: section 6) |
| `TestObjectsSlowReader`, `TestStoppedBeforeStart`, `TestBatchFilesKeepLineEnds`, `TestStoppedNamesNoOtherReason`, `TestStoppedTreeCountEnds` | A slow reader of git's answer loses nothing; a stopped run says so; batch files keep their line ends |
| `TestHostileManifest`, `TestChangedAndCutPacks` | 140 forged or altered manifests: a wrong receiver, another fleet, dates, sizes up to 4 EiB, names, options in place of ids. A pack changed or cut at more than 50 places |
| `TestHostileBundle`, `TestHostileTree`, `TestCompressedGiants`, `TestOldHistory` | Extra refs, other commits, missing objects, bytes behind the end; names such as `../x`, `.git/hooks/...`, `C:\x`, `nul`, links, submodules, two names that differ by case; small objects that become huge; objects that `git fsck --strict` objects to |
| `TestMemoryBombs`, `TestTreeBomb`, `TestCapWriter` | A few bytes that ask git for a terabyte of memory, and eleven small folders that stand for ten thousand million files: refused at once as `too_large` |
| `TestNothingIsRun`, `TestGitVersion`, `TestReceiverWithAnotherDefault`, `TestDefaultExcludes` | Hooks, filters, templates, an own `git` in the workspace: none of them starts. A git that is too old or missing is named, and one that makes SHA-256 repositories by itself still takes in a pack. The person's list of ignored files is found where git looks for it |
| `TestReplay`, `TestLogTwoProcesses`, `TestLogTurns`, `TestSettleAtOnce` | A pack works once, also with several programs at the same moment; they take turns on the log |
| `TestStoppedRunLeavesNothing`, `TestKilledRunIsCleanedUp`, `TestRunsLeaveEachOtherAlone`, `TestEndOfARunWaitsForReaders` | A stopped run leaves nothing, a killed one is cleaned up by the next, 2,400 runs side by side take nothing from each other, and a file that somebody has open at the end does not keep the folder |
| `TestSecretContent`, `TestSecretNames`, `TestSecretsStopThePack` | What the scan finds, what it lets through, and that a found key has no way out |
| `TestSettle` | Moved, changed, another branch, a forged or old receipt, an existing note |
| `TestInboxRefuses`, `TestCarrierCutsAndChanges`, `TestHostileInbox` | Strangers, other programs, a wire that is cut or changed at many places, an inbox that lies |
| `TestDeviceSession...` | The TLS session between two devices: wrong key, no certificate, another protocol, no hybrid, TLS 1.2 |
| `FuzzReadHead`, `FuzzBundleHeader`, `FuzzReceiptAndMessage` | Random bytes for every reader of foreign data |

Not tested: Windows and macOS; a real relay on the internet; a workspace near the size limits over a real line; git 2.32 and
2.33, the oldest that are let in (the version check is tested with stand-ins).
