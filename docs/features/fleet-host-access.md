# Chats, files and a terminal of my machine without SSH (SHP-N10)

Status: built 2026-12-26 in the Go node (`p2pnode --host-op`). Off until you write an access file **and** start the server.
Code: `P2P-AI-Nodes/Go/internal/hostapi`, `cmd/p2pnode/host.go`, `cmd/p2pnode/rawterm_*.go`.
Related: [commands/p2pnode-host.md](../commands/p2pnode-host.md) (every argument),
[configuration/host-access.md](../configuration/host-access.md) (the access file), [the way over the relays](fleet-way.md),
[fleet membership log](fleet-membership-log.md), [session sharing](session-sharing.md) (the same cleaning of conversations).

## 1. Overview

Some machines have SSH turned off. Their owner still wants to read an agent's conversation there, get or put a file, or open a
shell. This gives exactly these abilities to devices of the same fleet, each one by itself.

**Treat it as SSH.** A device with `terminal` can do everything the account can do. A device that may write files into a project can
change what somebody starts there later.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as my laptop (p2pnode)
  participant R as relay
  participant B as my server (p2pnode --host-op serve)
  A->>R: dials the device key of B, proves its own key
  R->>B: stream to B's loopback port (only members of the fleet log get here)
  A->>B: TLS 1.3 with both device keys, post-quantum key exchange
  Note over B: member of the fleet log? line in the access file? switches on?
  B->>A: ready: what A may do, names of the folders
  A->>B: one question: ls, get, put, chats, chat or terminal
  Note over B: the session is in the list, checked again twice a second
  B->>A: answer
```

* **One session, one question.** The other machine names a folder by the short name of the access file and never sees its path.
* **Files.** `get` and `ls` need `files_read`. `put` needs `files_write` and a folder with `"write": true`. A new file never replaces an old one.
  To replace one, name the SHA-256 of what you saw (`--host-expect`); if it is another file by then, nothing happens. The file appears whole or not at all.
* **Chats** are the conversation files in the `chats` folders. They come without system text, tool output and known kinds of keys.
* **Terminal** starts the shell of the access file on a terminal of its own (Linux).
* **SSH first:** with `--host-ssh HOST` the terminal tries your own `ssh` and uses this way only when that cannot connect.

## 3. How it is secure

Trust boundaries: relay, loopback programs and the other machine are untrusted. A stolen laptop is a member until you remove it, and
can do until then what its line allows.

| Threat | Control | Standard |
|---|---|---|
| Open by accident | No default access file; `--host-accept on`; for a shell also `--host-terminal on` and the device's own line | CWE-1188, NIST AC-6, AC-17, CM-7 |
| Somebody else gets in | Both keys proven in TLS 1.3; member of the verified fleet log; line in the access file, by key and never by label | CWE-287, CWE-290, CWE-863, NIST IA-3 |
| A removed device, a line taken away | Read again for every session, twice a second while one is open, and right before a file takes its place | CWE-613, CWE-367, NIST AC-2(3), AC-12 |
| Somebody is in and nobody knows | List of open sessions, `end` closes them at once; a session that cannot be listed does not start | CWE-778, NIST AC-12, AU-2 |
| Paths out of the folder | Names are judged, then every step goes through the operating system's own confinement (`os.Root`); no link is followed | CWE-22, CWE-59 |
| Keys and passwords | Files whose name by custom holds a secret are neither given nor taken; folders with this program's key, log or access file are refused | CWE-200, CWE-552 |
| A device decides what this machine runs | No folder that holds, or lies in, what the [CI runner](fleet-ci-runners.md) uses (checks file, jobs folder): `offer` writes both down next to the fleet log, and the server reads that with the access file. Not found through links or second names of a folder either. Programs that the runner, the terminal or this program start lie in no folder for writing. A file with the content of a checks file, a node's config or an access file is never replaced | CWE-94, CWE-426, CWE-59, NIST CM-5 |
| Writing turns into running | The home folder and the disk cannot be written to as a whole; nothing goes into a `.git` folder or a bare repository (`name.git`) | CWE-94 |
| Two writers | New files never replace; replacing needs the hash of the old content; both under one lock | CWE-362, CWE-367 |
| A shell that stays | The shell and all programs of its session end when the caller leaves, is removed, or is ended | CWE-404, NIST AC-12 |
| Keys in the program's environment | The shell gets ten named variables, not the environment | CWE-526 |
| Commands hidden in a message | The shell comes from the access file only; `--host-ssh` takes a host name and nothing else | CWE-78, CWE-88 |
| Endless or huge input | 32 KiB per piece, size limit of a file, 16 sessions, 4 for each device, one minute for each step, idle and total time | CWE-400, CWE-770 |

**Audit lines** on stderr name the time, the device's short key, the ability, the folder's short name, sizes and one fixed word. They hold no path,
no command and no content (CWE-532). Keep them with your service manager's log if you want a history (NIST AU-9).

## 4. How to use it

On the machine that is reached, write `host-access.json` ([every key](../configuration/host-access.md)):

```json
{"v": 1,
 "devices": [{"device": "KEY_OR_ID_OF_MY_LAPTOP", "chats": true, "files_read": true, "files_write": true}],
 "folders": [{"name": "work", "path": "/srv/work", "write": true}],
 "chats": [{"name": "agent", "path": "/srv/agent/sessions"}]}
```

```bash
chmod 600 host-access.json
p2pnode --host-op serve --fleet-key identity.key --fleet-log fleet.json --host-access host-access.json --host-accept on \
  --relays-file relays.json --relays-key PUBLISHER_KEY
p2pnode --host-op sessions --fleet-log fleet.json            # another window: who is in
p2pnode --host-op end --fleet-log fleet.json --host-id all   # throw everybody out
```

On the laptop:

```bash
export WHERE="--fleet-key identity.key --fleet-log fleet.json --relays-file relays.json --relays-key PUBLISHER_KEY --host-to ID_OF_THE_SERVER"
p2pnode --host-op can $WHERE
p2pnode --host-op get $WHERE --host-path work/notes.txt --host-out notes.txt
p2pnode --host-op chat $WHERE --host-path agent/session.jsonl
```

Without a relay list, start the way by hand and give `--host-listen` and `--host-peer` ([port forward](reach-port-forward.md)).

## 5. Dependencies

Go standard library and `golang.org/x/sys`, which the module had already. No new package, so there was no new package to check for known
vulnerabilities.

## 6. Limitations and known risks

* **A terminal opens on Linux only.** On Windows and macOS `serve` gives files and chats and answers `no_terminal_here` for a shell.
* **Messages cannot be sent to an agent** this way; conversations are read. With `terminal` you can use the agent's own program.
* The list of runners belongs to one copy of the fleet log. Start `offer` and `serve` with the same `--fleet-log`; with two copies only the look at the
  content of a file protects the checks file.
* Other programs that start what lies in a folder (cron, a service manager, your own scripts) are not known here. Give `"write": true` only to
  folders from which nothing is started by itself.
* There is no delete, rename or new folder. Use the terminal.
* A program that is started with `setsid` goes on after the session, as after an SSH login. Look for `P2P_HOST_SESSION` in its environment.
* "At once" is within about one second.
* A name list finds files such as `.env` or `id_ed25519`. It does not look into other files: share folders that hold no secrets.
* What a shell prints reaches your window as it is, as with SSH.
* Another program **on the reached machine** that writes the same file in the moment between check and rename can lose its change.
* New files have mode 0600; a replaced file keeps its own.
* **Windows** was tested with the Go tests of the node program on a Windows 11 PC (2026-12-26, PC check SHP-PC-N10 in the plan).
  `TestHostKeepsTheRunnersFiles` is skipped there, because its checks file names Unix programs: the protection of the runner's
  own files has no Windows proof. Short 8.3 folder names are checked only on a drive that makes them.
* **macOS is not tested.**

## 7. Troubleshooting

| Word | Meaning and what to do |
|---|---|
| `not_allowed` | No line for this device, the ability is off, the folder is read-only, or `--host-terminal` is off |
| `not_member`, `this_device_not_member` | Run `p2pnode --fleet-op sync` on the machine whose copy of the log is old |
| `removed_device` | That device was removed from the fleet |
| `protected` | A link, a special file, a name for secrets, `.git`, or a file that decides what runs there |
| `folder NAME holds ...` (at `serve`) | The folder holds the runner's files or a program that runs there. Move these, or share a folder beside them |
| `exists_already`, `changed_meanwhile` | Get the file again and give its `sha256` as `--host-expect` |
| `busy` | Four sessions of this device are open |
| `ended`, `idle` | Ended there, or over `idle_minutes` or `max_minutes` |
| `no_session` | Is `serve` running there, and is the way open? |
| `failed` | Look at the other machine's window: the access file is damaged or open to others (`chmod 600`), or the shell cannot be started |

## 8. Test evidence

Archived runs: [2026-12-26_191633Z_fleet_020dea0](../../HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0/RUN.md) (the whole workflow; two tests and the scanner step failed there) and
[2026-12-26_202336Z_fleet_3d14fe2](../../HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2/RUN.md) (the failed steps after the repairs and after joining main: pass).
