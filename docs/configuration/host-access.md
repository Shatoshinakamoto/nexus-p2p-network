# The access file of `p2pnode --host-op serve`

Status: 2026-12-26 (SHP-N10). Read by `P2P-AI-Nodes/Go/internal/hostapi/access.go`. Feature page: [features/fleet-host-access.md](../features/fleet-host-access.md).

* **Location:** any; name it with `--host-access`. There is no default place.
* **Format:** JSON. An unknown word, a missing folder or a broken line makes the whole file invalid, and then nobody gets in (CWE-636).
* **Rights:** owned by you, readable by you only (`chmod 600`), no link (CWE-732).
* **Reload:** by itself. It is read for every session and twice a second while one is open; taking out a line ends what it allowed.
  Save with an editor that writes a new file and renames it, or a session can end because it met half a file.

| Key | Type | Default | Allowed | Needed | Meaning and security |
|---|---|---|---|---|---|
| `v` | number | | `1` | yes | Version |
| `devices` | list | | up to 64 | yes | One line for each device; a device without a line may do nothing (NIST AC-3) |
| `devices[].device` | text | | key (64 hex) or id (40 hex) from `p2pnode --fleet-op devices` | yes | Never a label: any member can give one (CWE-290) |
| `devices[].chats` | yes/no | `false` | | no | Read conversations |
| `devices[].files_read` | yes/no | `false` | | no | List and get files in every folder of `folders` |
| `devices[].files_write` | yes/no | `false` | | no | Put files into folders with `write`. **Can become "run anything"** when somebody starts what lies there |
| `devices[].terminal` | yes/no | `false` | | no | **A login to this account.** Needs `--host-terminal on` as well (NIST AC-6, AC-17) |
| `folders` | list | none | up to 32 | no | |
| `folders[].name` | text | | 1 to 40 of `a-z 0-9 - _` | yes | What other machines see |
| `folders[].path` | text | | full path of an existing folder | yes | Not the whole disk; not a folder that holds this program's key, config, fleet log, relay list, sessions or access file, or that holds or lies in the files of the CI runner (`--ci-checks`, `--ci-dir`) or this program's configuration folder (CWE-552, CWE-94) |
| `folders[].write` | yes/no | `false` | | no | Not for a folder that holds your home folder, or that holds or lies in a program the CI runner or the terminal starts (also the folders of `path` in the checks file), and not inside `.git` |
| `chats` | list | none | up to 32, `name` and `path` as above, never `write` | no | Folders with `.json` and `.jsonl` conversations |
| `terminal.shell` | list | `$SHELL`, else `/bin/sh` | program with full path, then its arguments | no | Never chosen by the other machine (CWE-78, CWE-426) |
| `terminal.folder` | text | home folder | full path | no | Where the shell starts. **No limit:** the shell can go anywhere |
| `max_file_mib` | number | `64` | 1 to 1024 | no | Largest file, both ways (CWE-770) |
| `idle_minutes` | number | `15` | 1 to 240 | no | A shell in which nothing happens is ended (NIST AC-12) |
| `max_minutes` | number | `240` | 1 to 1440 | no | Longest shell session |

The file holds no secret. Example with every key:

```json
{
  "v": 1,
  "devices": [
    {"device": "0000000000000000000000000000000000000000", "chats": true, "files_read": true, "files_write": true, "terminal": false}
  ],
  "folders": [
    {"name": "work", "path": "/srv/work", "write": true},
    {"name": "logs", "path": "/srv/logs"}
  ],
  "chats": [{"name": "agent", "path": "/srv/agent/sessions"}],
  "terminal": {"shell": ["/bin/bash", "-l"], "folder": "/srv/work"},
  "max_file_mib": 64,
  "idle_minutes": 15,
  "max_minutes": 240
}
```
