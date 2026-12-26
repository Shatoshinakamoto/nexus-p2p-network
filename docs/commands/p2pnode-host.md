# `p2pnode --host-op`: chats, files and a terminal of my machine without SSH

Status: built 2026-12-26 (SHP-N10). Feature page: [features/fleet-host-access.md](../features/fleet-host-access.md).
Code: `P2P-AI-Nodes/Go/cmd/p2pnode/host.go`, `internal/hostapi/`.

## Synopsis

```
p2pnode --host-op serve    FLEET --host-access FILE --host-accept on (--host-listen 127.0.0.1:PORT | RELAYS)
                           [--host-terminal on] [--host-sessions FILE]
p2pnode --host-op sessions (--fleet-log FILE | --host-sessions FILE)
p2pnode --host-op end      (--fleet-log FILE | --host-sessions FILE) --host-id ID|all

p2pnode --host-op can      THERE
p2pnode --host-op ls       THERE --host-path FOLDER[/SUB]
p2pnode --host-op get      THERE --host-path FOLDER/FILE --host-out FILE|-
p2pnode --host-op put      THERE --host-path FOLDER/FILE --host-in FILE [--host-expect SHA256]
p2pnode --host-op chats    THERE
p2pnode --host-op chat     THERE --host-path NAME/FILE [--host-json]
p2pnode --host-op terminal THERE [--host-ssh [USER@]HOST]

FLEET:  (--fleet-key FILE | --config node.json) --fleet-log FILE [--fleet-id ID]
THERE:  FLEET --host-to DEVICE (--host-peer 127.0.0.1:PORT | RELAYS)
RELAYS: --relays-file relays.json --relays-key KEY [--allow-private-relay]
```

**Privileges:** an ordinary user. Never root: with `terminal`, whoever gets in is this user.

## Arguments

An argument that does not belong to the action ends the program with 2 and does nothing (CWE-20).

| Argument | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--host-op` | text | none | the actions above | |
| `--host-access` | file | none | mode 0600 | Who may do what: [configuration/host-access.md](../configuration/host-access.md). Read again for every session |
| `--host-accept` | text | off | `on`, `off` | `serve` starts only with `on` (CWE-1188) |
| `--host-terminal` | text | `off` | `on`, `off` | **`on` lets devices whose line has `terminal` open a shell of this account** (NIST AC-17) |
| `--host-listen` | address | with a relay list any free port | loopback IP literal with a port | Nothing listens on the network (CWE-668) |
| `--host-sessions` | file | `host-sessions.json` next to `--fleet-log` | | The open sessions |
| `--host-id` | text | none | 4 or more characters of a session, key or device id, or `all` | |
| `--host-to` | text | none | device key (64 hex) or id (40 hex) | Never a label (CWE-290) |
| `--host-peer` | address | none | loopback IP literal with a port | Where `p2preach forward` listens here |
| `--host-path` | text | none | `FOLDER/SUB/FILE`, slashes on every system | No `.`, `..`, `\`, `:` or invisible characters (CWE-22) |
| `--host-out` | file | none | must not exist; `-` for standard output | Appears under its name only when it is whole |
| `--host-in` | file | none | a plain file | |
| `--host-expect` | text | none | 64 hex characters | Replaces the file only if it still has this content |
| `--host-json` | switch | off | | The conversation as JSON |
| `--host-ssh` | text | none | `HOST` or `USER@HOST` | Tries `ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes` first. An unknown host key counts as "cannot connect" |
| `--relays-file`, `--relays-key`, `--allow-private-relay` | | none | | [features/fleet-way.md](../features/fleet-way.md) |
| `--fleet-key`, `--config`, `--fleet-log`, `--fleet-id` | | | | As for [`--view-op`](p2pnode-view.md#arguments) |

**Environment:** `terminal` hands on `TERM` as a name. `serve` gives a shell only `HOME`, `USER`, `LOGNAME`, `PATH`, `LANG`, `LANGUAGE`, `LC_ALL`,
`LC_CTYPE`, `TZ`, `TMPDIR`, and sets `TERM`, `SHELL` and `P2P_HOST_SESSION`.

**Exit codes:** `0` done; `1` refused, unreachable; `2` bad arguments, key, config or log. `terminal` ends with the code of the shell.

**Output:** JSON on stdout (`terminal`, `get` to `-` and `chat` without `--host-json`: the thing itself), words and audit lines on stderr. The words of a
refusal are on the [feature page](../features/fleet-host-access.md#7-troubleshooting).

**Keys in `terminal`:** every key goes to the other machine, also Ctrl-C. **Ctrl-]** ends the session from here.

## Examples

```bash
# Basic: what may I do there, and one file
p2pnode --host-op can --fleet-key identity.key --fleet-log fleet.json --host-to DEVICE_ID --host-peer 127.0.0.1:7953
p2pnode --host-op get --fleet-key identity.key --fleet-log fleet.json --host-to DEVICE_ID --host-peer 127.0.0.1:7953 \
  --host-path work/report.md --host-out report.md

# Common: change that file and put it back, only if nobody else changed it
p2pnode --host-op put ... --host-path work/report.md --host-in report.md --host-expect SHA256_THAT_GET_PRINTED

# Advanced: a shell, SSH first, over the relays
p2pnode --host-op terminal --config node.json --fleet-log fleet.json --relays-file relays.json --relays-key PUBLISHER_KEY \
  --host-to DEVICE_ID --host-ssh server
```
