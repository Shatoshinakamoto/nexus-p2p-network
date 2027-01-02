# Nodes: owner-only identity key file (NODE-SPEC 2.1)

## 1. Overview

Every node keeps its Ed25519 signing seed in `identity_key_file` (default `node.key`). The seed is the node's
identity: whoever reads it can register as that node, take its jobs and answer them. Before this change only the C++
node protected the file properly. The Go, Rust, Python and TypeScript nodes had these gaps:

- **Windows:** they created the file with a POSIX mode (`0600`), which Windows ignores. The file inherited its
  folder's ACL, which is often readable by every local user (for example under `C:\ProgramData` or a shared folder).
- **Rust on POSIX:** the file was written first and `chmod`ed to `0600` afterwards, so it was briefly readable with
  the default mode.
- **All four:** an existing file was read without checking its type or permissions. A key file left readable by an
  older version, or by a copy, stayed readable. A planted symlink at the path was followed. Go created a missing file
  with `O_TRUNC` and no `O_EXCL`.

NODE-SPEC section 2.1 now describes one rule set, taken from the C++ node, and all five nodes follow it:

| Step | POSIX (Linux, macOS) | Windows |
|---|---|---|
| Create (nothing at the path) | `open(O_CREAT\|O_EXCL\|O_NOFOLLOW, 0600)`, fsync | `CreateFileW(CREATE_NEW)` with the protected DACL `D:P(A;;FA;;;<user SID>)(A;;FA;;;SY)`, write-through, flush |
| Load | one fd: `fstat` (regular file), mode check, `read` | one handle opened with `FILE_FLAG_OPEN_REPARSE_POINT`: disk file, not a directory or reparse point, DACL check, read |
| Unsafe permissions | group/other bits set: `fchmod 0600` with a warning if this user owns the file, refused otherwise | an allow ACE for anyone but this user, SYSTEM or Administrators: DACL replaced with a warning if this user (or Administrators) owns the file, refused otherwise |
| Content | 64 hex characters, trailing whitespace ignored, at most 256 bytes | same |

| Language | Module | Windows mechanism |
|---|---|---|
| C++ | `src/crypto.cpp` (unchanged; the reference) | `<windows.h>`, `<aclapi.h>` |
| Go | `internal/node/keyfile.go`, `keyfile_unix.go`, `keyfile_windows.go` | `syscall` plus `advapi32` procs (no `golang.org/x/sys`) |
| Rust | `src/keyfile.rs` | direct `kernel32` / `advapi32` imports (like `mem.rs`); `libc` on Unix |
| Python | `p2pnode/keyfile.py` | `ctypes` (`kernel32`, `advapi32`) |
| TypeScript | `src/keyfile.ts` | built-in Windows PowerShell 5.1 with fixed scripts and .NET `FileSecurity` (Node.js has no Win32 security API) |

## 2. How it works

```mermaid
flowchart TD
  S[node start] --> O{open identity_key_file}
  O -- not found --> C[create: O_EXCL / CREATE_NEW<br/>owner-only mode or DACL at creation<br/>seed from the OS CSPRNG, fsync]
  O -- other error --> X[stop: exit 2]
  O -- opened --> T{regular file?<br/>not a link or reparse point}
  T -- no --> X
  T -- yes --> P{owner-only?}
  P -- yes --> R[read at most 256 bytes<br/>64 hex characters]
  P -- no --> W{owned by this account?}
  W -- no --> X
  W -- yes --> F[tighten: 0600 or owner-only DACL<br/>warn: rotate if others could read it] --> R
  R -- bad content --> X
  R -- ok --> K[seed -> Ed25519 key; buffers zeroed]
  C --> K
```

1. **Open.** The node opens the path once. All checks and the read use that one fd or handle, so a file swapped in
   between can't be the one that is read (CWE-367). On POSIX the open uses `O_NONBLOCK`, so a FIFO at the path can't
   block the start. On Windows, `FILE_FLAG_OPEN_REPARSE_POINT` opens a symlink or junction itself instead of its
   target, and the attribute check then refuses it.
2. **Not there: create.** POSIX `O_EXCL` and Windows `CREATE_NEW` fail when anything is at the path. That includes a
   dangling symlink, so the node never writes its key to a place an attacker chose (CWE-59). The mode or DACL is set
   in the same call that creates the file, so the file is never readable by others, even briefly (CWE-732). The text
   is the 64 hex characters and a newline. It is flushed to disk before the key is used, and the file is deleted again
   if writing fails.
3. **Permissions.**
   - **POSIX:** any group or other bit is unsafe.
   - **Windows:** every allow ACE must name the node's account, SYSTEM or Administrators. This is the rule OpenSSH
     uses for private keys. Deny ACEs are fine. A NULL DACL, or an object, callback or conditional ACE, is unsafe.
   - An unsafe file owned by the node's account is tightened. On Windows that also covers Administrators, the owner
     of files created by elevated processes. Older versions created exactly these files, so upgrades keep working.
     The node logs a warning telling the operator to rotate the key if other accounts could have read it.
   - An unsafe file owned by anyone else is refused (deny by default).
4. **Content.** At most 256 bytes. It must be exactly 64 hex characters, optionally followed by whitespace.
   Everything else is refused: a short key, spaces between the pairs, a leading space or non-hex characters. Error
   messages never echo the content.
5. **Failure.** Every key file error stops the node at start with exit code 2, the same code as a bad config. The
   Python and TypeScript nodes print `config error: identity key file ...`, the Go and Rust nodes
   `init error: identity key file ...`, and the C++ node `config error: ...`.

**TypeScript on Windows.** Node.js can't read or set a DACL itself, so the TypeScript node runs
`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -EncodedCommand <fixed script>`:

- **Check:** prints this account's SID, the owner SID and each ACE type and SID, using `Get-Acl` and
  `RawSecurityDescriptor`. The node parses the lines and applies the rule above. An unknown line fails closed.
- **Tighten:** `[System.IO.File]::SetAccessControl` with a `FileSecurity` holding only the owner-only DACL.
- **Create:** `FileStream(CreateNew, FileShare.None, FileOptions.WriteThrough, FileSecurity)`, which is
  `CreateFileW(CREATE_NEW)` with the DACL at creation. The seed text arrives on stdin and is checked against
  `^[0-9a-f]{64}$`. The node then loads the new file through the normal checks.
- **Links:** `lstat` refuses a symlink or junction, and the fd that is read must have the same file id as the
  `lstat` result.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Another local account reads the seed and impersonates the node | Owner-only mode or protected DACL at creation; unsafe files tightened or refused at load | CWE-732, CWE-522; NIST SP 800-57 Part 1 (key protection); NIST SP 800-53 AC-6, SC-12 |
| A planted symlink or junction makes the node write its key elsewhere, or read someone else's file | `O_EXCL\|O_NOFOLLOW` / `CREATE_NEW`; load refuses non-regular files and reparse points | CWE-59 |
| The file is swapped between the check and the read | One fd or handle for every check and the read (TypeScript on Windows: file id compared) | CWE-367 |
| A key file another user created is silently accepted | Refused unless this account (or Administrators on Windows) owns it | deny by default |
| A malformed or huge file is half-parsed into a weak key | Strict 64-hex grammar, 256-byte cap, the whole file must match | CWE-20, CWE-1287 |
| A FIFO or device at the path blocks the start | `O_NONBLOCK` and the regular-file check | CWE-400 |
| A predictable seed | OS CSPRNG (`os.urandom`, `crypto/rand`, `OsRng`, `randomBytes`) | CWE-330, CWE-338 |
| The seed stays in memory | Buffers holding the seed or its text are zeroed after use (Rust uses volatile writes) | CWE-226 |
| PowerShell command injection through the path (TypeScript) | Fixed script passed as `-EncodedCommand`; the path is only in an environment variable used with `-LiteralPath`; the seed is only on stdin | CWE-78, CWE-214 |
| A fake `powershell.exe` or DLL planted on the search path | Full System32 path for PowerShell; `advapi32.dll` and `kernel32.dll` are KnownDLLs, always loaded from System32 | CWE-427 |
| The check can't run (PowerShell blocked) and an unsafe file is used anyway | Fail closed: the TypeScript node doesn't start | fail closed |

Following these references does not by itself make the project compliant; that needs a formal assessment.

## 4. How to use it

Nothing to configure. On the first start the node creates `identity_key_file` owner-only. On later starts it checks
the file and tightens one written by an older version. If the warning below appears, and other accounts could log on
to the machine or read the folder, delete the key file and approve the node's new peer id on the gateway:

```text
warning: identity key file node.key was readable by other accounts; its ACL is now owner-only. If other users could read it, rotate the key (this changes the node's peer id).
```

Check a key file by hand:

```bash
ls -l node.key            # expected: -rw------- and your user
```

```powershell
icacls .\node.key         # expected: only your account and NT AUTHORITY\SYSTEM with (F), no (I) inherited entries
```

Fix one by hand (the node also does this itself when you own the file):

```bash
chmod 600 node.key
```

Command Prompt:

```bat
icacls .\node.key /reset
icacls .\node.key /inheritance:r /grant:r "%USERNAME%:F" "*S-1-5-18:F"
icacls .\node.key
```

PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

```powershell
icacls .\node.key /reset
icacls .\node.key /inheritance:r /grant:r "${env:USERNAME}:F" "*S-1-5-18:F"
icacls .\node.key
```

The last command may list only your account and `NT AUTHORITY\SYSTEM`. For a new secret, create the file empty, set the rights, then put the secret in: after `/reset` the file has the folder's entries until the second command.

## 5. Dependencies

| Language | Added | Why | CVE check |
|---|---|---|---|
| Rust | `libc` 0.2.191 as a direct Unix dependency | `O_NONBLOCK`, `O_NOFOLLOW` and `geteuid` have different values on different Unix platforms. Already in `Cargo.lock` through `ring` and `getrandom`, so nothing new is built | RustSec database 2026-11-06 (commit 309392b): no advisory for `libc` |
| Go, Python, TypeScript, C++ | none | standard library only (`syscall`, `ctypes`, `node:child_process`) | n/a |

The TypeScript node uses Windows PowerShell 5.1 and .NET Framework 4.x on Windows. Both are part of Windows 10, 11
and Server 2016 and later.

## 6. Limitations and known risks

- **The Windows code paths are tested on one Windows 11 machine only.** On 2026-11-08 the owner's PC (Windows 11,
  build 26300, an ordinary user account) ran the native Windows tests of PR #44 head `3ed78e9`. The three Windows
  key file tests (owner-only ACL on create, tightening of an inherited or open ACL, refusal of bad files) passed in
  Go, Rust, Python and TypeScript. The C++ code they copy was tested there before (39/39 MinGW). Domain accounts,
  Windows Server, ReFS and network drives were not tested.
- **TypeScript on Windows starts PowerShell once per node start** (about 0.3-1 s). Under AppLocker or PowerShell
  Constrained Language Mode the check may fail, and the node then refuses to start (fail closed). Run the node where
  Windows PowerShell may load `System.Security.AccessControl` types, or use another node language.
- **TypeScript on Windows checks the ACL by path, not by handle.** Node.js has no handle-based API. The file id
  check catches a swapped file, but an ACL changed between the check and the read is not seen. Changing it needs
  write access to the file's ACL, which the owner-only DACL denies to other accounts.
- **Python and TypeScript can't wipe every copy of the seed.** Their `bytes` objects and strings are immutable and
  may be copied by the runtime. In TypeScript on Windows the seed text also passes through PowerShell's managed
  memory once, at creation.
- **Administrators and SYSTEM can always read the key.** This is the OpenSSH rule as well. A node on a shared
  machine trusts that machine's administrators.
- **Tightening doesn't make a key secret again.** If other accounts could read it before, they may have a copy. The
  warning says to rotate. The node can't know whether anyone read the file.
- **Long paths (over 260 characters) on Windows** are not given the `\\?\` prefix. Such a path fails to open, and
  the node stops at start.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `identity key file is accessible by group or others and owned by another user (chmod 600 it)` | The key belongs to another account and others can read it | Run the node as the file's owner, or delete the file to create a new identity |
| `identity key file is readable by other accounts and owned by another user (fix its ACL)` | Windows: the same, for the DACL | `takeown /f node.key`, or delete the file to create a new identity |
| `identity key file must hold 64 hex characters` | The file was edited, cut off or is not a key | Restore it from a backup, or delete it to create a new identity (approve the new peer id on the gateway) |
| `identity key file is not a regular file` | `identity_key_file` points at a directory, a symlink, a junction, a FIFO or a device | Point it at a plain file; links are refused on purpose |
| `identity key file cannot be created` | The folder doesn't exist or isn't writable, or something (a dangling link) is already at the path | Create the folder; remove whatever is at the path |
| `identity key file permissions can't be checked (PowerShell failed)` | TypeScript on Windows: PowerShell is missing or blocked | Allow `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, or use the Go, Rust, Python or C++ node |
| The warning about rotating the key | An older version left the file readable by others | If other accounts could read it, delete the file and approve the new peer id |
