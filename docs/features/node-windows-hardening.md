# Nodes on Windows: real CPU utilisation and an owner-only identity key

## 1. Overview

Two Windows gaps made a Windows node less safe than a Linux one:

1. **CPU utilisation always read 0.** Go, Rust and C++ returned a fixed 0 on Windows, and Python and TypeScript
   used the load average, which Windows does not have (also 0). The local `overloaded` policy
   (`max_cpu_util_pct`) therefore never refused work, so a gateway could overcommit a busy Windows machine, and the
   gateway's view of the node's load was wrong.
2. **The C++ identity key file had no ACL.** On Windows the C++ node wrote its Ed25519 seed with `std::ofstream`,
   so the file inherited the directory's permissions (often readable by every local user), and it followed
   symlinks and junctions. Anyone who could read it could sign as the node.

Both are fixed. The CPU part is specified in [NODE-SPEC section 8.1](../../P2P-AI-Nodes/spec/NODE-SPEC.md) and
tested with 8 shared vectors (`spec/vectors.json`, key `cpu_util_windows`).

## 2. How it works

### CPU utilisation

```mermaid
sequenceDiagram
  participant N as Node start
  participant S as Sampler (mutex)
  participant W as GetSystemTimes / os.cpus()
  N->>S: prime: first sample
  loop each heartbeat / policy check
    S->>S: < 1 s since last sample? return last value
    S->>W: idle, kernel (incl. idle), user ticks
    S->>S: busy = 100 x (1 - d_idle / (d_kernel + d_user))
    S->>S: invalid pair (no time, counter backwards, idle > total)? keep last value
  end
```

| Language | Windows source | File |
|---|---|---|
| Go | `kernel32!GetSystemTimes` via `syscall` | `internal/node/sys_windows.go`, `cpu_sampler.go` |
| Rust | `GetSystemTimes` via `extern "system"` (no new crate) | `src/models.rs` |
| C++ | `GetSystemTimes` (`<windows.h>`) | `src/models.cpp` |
| Python | `GetSystemTimes` via `ctypes` | `p2pnode/hardware.py` |
| TypeScript | `os.cpus()` times (kernel = sys + irq + idle, user = user + nice) | `src/models.ts` |

Linux and macOS keep the load-average proxy. Before the second sample the value is 0, which means unknown and never
blocks; the first sample is taken at start, so the first heartbeat (5 s later) already has a reading.

### C++ identity key ACL

- **Create:** `CreateFileW(..., CREATE_NEW)` with a security descriptor `D:P(A;;FA;;;<user SID>)(A;;FA;;;SY)`:
  a *protected* DACL (nothing inherited) giving full control to the account the node runs as and to SYSTEM only.
  `CREATE_NEW` fails if anything, including a planted link, is already at the path. The file is written with
  write-through and flushed before use.
- **Load:** `CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT)` opens the path itself, never a link target. The handle
  must be a disk file that is not a directory or reparse point, at most 256 bytes, holding 64 hex characters.
  Its DACL is read from the same handle. Every allow entry must name the node's account, SYSTEM or
  Administrators (the rule OpenSSH uses for private keys). If not, a file owned by this account (or by
  Administrators, the default owner for elevated processes) is tightened to the owner-only DACL with a warning
  telling the operator to rotate the key if others could have read it. A file owned by anyone else is refused.
- The seed and the text are wiped from memory after use, as on POSIX.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Gateway overcommits a busy Windows node | real CPU reading feeds `max_cpu_util_pct` | CWE-770, NODE-SPEC 4/8.1 |
| Counter reset or bad data reports a fake 0 % | invalid sample pairs never produce a reading | CWE-20 |
| Concurrent heartbeat and job threads corrupt sampler state | mutex around the sampler (Go, Rust, C++, Python) | CWE-362 |
| Local user reads the node's signing seed | protected owner-only DACL at creation; unsafe DACL tightened or refused at load | CWE-732, CWE-522, NIST SP 800-57, AC-6 |
| Planted symlink/junction redirects the key | `CREATE_NEW`; `FILE_FLAG_OPEN_REPARSE_POINT` + reparse attribute check | CWE-59 |
| File swapped between check and read | checks and read use one handle | CWE-367 |
| Seed left in memory | `crypto_wipe` of text, seed and signing key | CWE-226 |

This follows the standards above; it is not by itself an assessment or certification against them.

## 4. How to use it

Nothing to configure. On Windows, `GET /status` and heartbeats now show a real `cpu_util_pct`, and a node above
`max_cpu_util_pct` answers `overloaded`. An existing C++ `node.key` is tightened on the next start; if the warning
appears and other accounts could log on to the machine, delete `node.key` and approve the new peer id on the gateway.

Check a key's ACL:

```powershell
icacls .\node.key
# expected: only your account and NT AUTHORITY\SYSTEM, "(F)", no "(I)" inherited entries
```

## 5. Dependencies

None added. Windows APIs: `kernel32` (`GetSystemTimes`, `CreateFileW`), `advapi32` (`GetSecurityInfo`,
`SetSecurityInfo`, SDDL conversion), now linked explicitly in `CPP/CMakeLists.txt`.

## 6. Limitations and known risks

- Go, Rust, Python and TypeScript used to create their key files with `0600`, which Windows ignores. They now follow
  the same rules as the C++ node (NODE-SPEC 2.1); see [node-key-file.md](node-key-file.md).
- The Python and TypeScript live checks read lower than Go/Rust/C++ (30 % and 24 % with every core busy on the test
  PC) because the measurement window includes starting the worker processes. The math is the same and checked by
  the shared vectors.
- `max_cpu_util_pct` compares a whole-machine figure; other programs on the PC count too (intended).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `identity key file is readable by other accounts and owned by another user` | take ownership (`takeown /f node.key`) or delete the file to create a new identity |
| `cannot restrict identity key file permissions` | run the node as the file's owner, or fix the ACL with the commands below the table |
| `identity key file is not a regular file` | `identity_key_file` points at a directory, link or device |
| `cpu_util_pct` stays 0 on Windows | it needs two samples 1 s apart; check after the second heartbeat |

To fix the ACL of `node.key`. Command Prompt:

```bat
icacls node.key /reset
icacls node.key /inheritance:r /grant:r "%USERNAME%:F" "*S-1-5-18:F"
icacls node.key
```

PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

```powershell
icacls node.key /reset
icacls node.key /inheritance:r /grant:r "${env:USERNAME}:F" "*S-1-5-18:F"
icacls node.key
```

The last command may list only your account and `NT AUTHORITY\SYSTEM`. For a new secret, create the file empty, set the rights, then put the secret in: after `/reset` the file has the folder's entries until the second command.
