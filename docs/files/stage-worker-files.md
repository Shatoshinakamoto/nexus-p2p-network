# Stage worker files: identity seed, trust file, plan ledger

`p2p_stage_worker` ([command reference](../commands/p2p-stage-worker.md)) needs three files besides its TLS certificate, key, CA and model. This page describes each one: what it is, its format, how to create and change it, and what goes wrong if it is misconfigured. The worker reads all three at start-up. The ledger is also written while the worker runs.

Suggested layout, owned by the service user `p2p-worker`:

| Path | Owner | Mode | Contents |
|---|---|---|---|
| `/etc/p2p/node-b.seed` | `p2p-worker` | `0600` (or `0400`) | identity seed (secret) |
| `/etc/p2p/trust.txt` | `root` | `0644` | trust file (public keys) |
| `/var/lib/p2p-worker/` | `p2p-worker` | `0700` | directory for the ledger |
| `/var/lib/p2p-worker/ledger` | `p2p-worker` | `0600` (set by the worker) | plan ledger |

## Identity seed
**What it is.** The node's Ed25519 signing key, stored as its 32-byte seed. The worker signs every protocol message with it, and heads verify those signatures against the public key in their own trust file. Read by `load_identity_seed()` (`runtime/src/stage_worker.cpp`) through `--identity-seed`, and by `--print-public-key`.

**Format.** Exactly 64 hexadecimal characters (upper or lower case), optionally followed by one `\n` or `\r\n`. Nothing else: no comments, no spaces, no key header.
```
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```
(Example value only. Never use a seed that has appeared in documentation or tests.)

**Rules the worker enforces.**
* It must be a regular file (a FIFO, directory or device is refused). A symlink is followed and the target is checked, so Kubernetes Secret mounts work.
* It must not be readable, writable or executable by group or others. Mode `0600` or `0400` (CWE-732, NIST AC-6). For a Kubernetes Secret, set `defaultMode: 0400`, because the default `0644` is refused.
* At most 256 bytes.
* The file is opened once and checked with `fstat` on the opened descriptor, so the checks cover the file that is read (CWE-367). Both the hex text and the decoded seed are wiped from memory afterwards (CWE-226).

**Create it.**
```
umask 077
openssl rand -hex 32 > /etc/p2p/node-b.seed
chown p2p-worker: /etc/p2p/node-b.seed
p2p_stage_worker --print-public-key /etc/p2p/node-b.seed   # give this value to the peers' operators
```
`openssl rand` uses the OpenSSL CSPRNG. Do not generate seeds with shell `$RANDOM`, `date`, or any non-cryptographic source.

**Rotate it.** Generate a new seed, publish the new public key to every head's trust file, then restart the worker with the new seed. Sessions signed with the old key fail with `BadSignature` until the trust files are updated. Store the seed in your secrets manager (Vault, Kubernetes or OpenShift Secret with encryption at rest), never in git. A bare hex string may not match any secret-scanner rule, so do not rely on gitleaks to catch a committed seed.

**Risk if misconfigured.** Anyone who reads the seed can impersonate this node at the protocol layer. They would also need a CA-issued certificate with this node's CN to get past mTLS, so protect both.

## Trust file
**What it is.** The pinned public keys this worker trusts: the gateways that sign plans and the heads that sign protocol messages. Read by `load_trust_file()` through `--trust`. Only keys listed here can verify anything. A gateway must also be named with `--trusted-gateway` before its plans are accepted.

**Format.** UTF-8 or ASCII text, one entry per line (the keys below are made-up examples):
```
# signer_id   ed25519_public_key_hex
gateway-1     3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29
node-a        8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c
```
* `signer_id` matches `[A-Za-z0-9._:-]{1,128}`. For a head it is the node id used in plans and in its certificate's SPIFFE ID (`spiffe://<trust-domain>/peer/<id>`, so no `:`). For a gateway it is the plan's `gateway_id`.
* The key is 64 hex characters (32 bytes), as printed by `--print-public-key` for a node. For a Go gateway, `GET /v1/admin/plans/key` returns its plan key and a ready line (`trust_line`); see [features/gateway-plan-signing.md](../features/gateway-plan-signing.md). It is not the gateway's node-command key.
* Fields are separated by spaces or tabs. Blank lines and lines whose first non-blank character is `#` are ignored. Windows line endings are accepted.

**Rules the worker enforces.**
* A regular file, at most 1 MiB, at most 4096 entries, lines of at most 512 bytes.
* Not writable by group or others (mode `0644` or stricter). Anyone who can edit it could add their own gateway key and issue plans (CWE-732).
* A signer id listed twice is an error, so an ambiguous trust store fails closed instead of picking one of the keys.
* An empty trust file (only comments) is an error.
* Every `--trusted-gateway` must have an entry, otherwise the worker exits 2.

**Why each entry is there.** Every line must have a known owner. Keep a comment above each entry naming the node or gateway, who asked for it, and the date it was added:
```
# gateway-1: production gateway, requested by the platform team, added 2026-11-02
gateway-1  3b6a27bc...59da29
```
This repository ships no trust file. Each deployment writes its own.

**Change it.** Edit the file through your configuration management with review by a second person, then restart the worker. To remove a compromised node, delete its line, restart every worker that trusts it, and revoke its certificate in the CRL (`--crl`). Removing only the trust entry still lets the node finish the TLS handshake, though it can no longer open sessions.

**Risk if misconfigured.** An extra gateway entry plus `--trusted-gateway` lets that gateway run any allowed model on this node. A wrong head key makes every session from that head fail with `BadSignature`.

## Plan ledger
**What it is.** The record of plans this worker has already served, so that a captured plan cannot be replayed after a restart (CWE-294). Written by `PlanLedger` (`runtime/src/stage_protocol.cpp`) at the path given by `--ledger`. The worker creates it.

**Format.** One line per consumed plan: `<gateway_id>/<plan_id>/<nonce_hex> <expires_at_unix_seconds>`.
```
gateway-1/600/5f1c0e...b2 1793612345
```

**Behaviour.**
* Loaded when the first connection arrives, then kept in memory. An unparsable line makes the worker refuse every session (`session_rejected code=InvalidArgument`) until the file is fixed, because silently skipping entries would re-open a replay window.
* Every accepted plan is appended and flushed before any compute runs. If the write fails, the session is refused (fail closed, CWE-755).
* Entries whose plan has expired are dropped on load and whenever a new plan is added, and the file is then rewritten atomically (temporary file plus rename). An expired plan is already refused by the expiry check, so forgetting it is safe. This keeps the file bounded on a long-running worker.
* At most 4096 unexpired entries. When full, new plans are refused with `ResourceExhausted` until older ones expire. With the default maximum plan lifetime of one hour, that is about 1.1 sessions per second sustained.
* The worker creates the file, and every rewrite of it, with mode `0600`.

**Change it.** Do not edit it by hand. Deleting it re-opens a replay window for every plan that has not expired yet (up to the maximum plan lifetime, one hour by default). If you must reset it, stop the worker and wait for the maximum plan lifetime before starting it with an empty ledger.

**Risk if misconfigured.** A ledger on a shared or world-writable directory lets another local user erase entries and replay plans. A ledger on `tmpfs` is lost at reboot, which has the same effect. Keep it on persistent storage in a `0700` directory owned by the service user. Two workers must never share one ledger file.

## Windows

Added 2026-11-23 with the native Windows stage programs (`runtime/src/secure_file.cpp`). Windows has no mode bits, so the same rules are checked on the file's DACL, through the handle that is then read (CWE-367):

| File | Rule on Windows |
|---|---|
| Identity seed | Every allow entry must name the account the stage runs as, SYSTEM or Administrators. A NULL DACL, any other allowed account (even read-only) and any ACE type other than plain allow/deny are refused (the OpenSSH private-key rule, CWE-732). |
| Trust file | Other accounts may hold read rights only. Write data, append, write attributes, write DAC/owner, delete, generic write/all, or a NULL DACL are refused. |

**OWNER RIGHTS** (`S-1-3-4`, added 2026-11-23): this entry stands for whoever owns the file. It counts as allowed only when the file's owner is the stage's account, SYSTEM or Administrators. Python 3.13 and later give temporary folders exactly that ACL (SYSTEM, Administrators, OWNER RIGHTS), which is owner-only. The maintainer PC found the earlier refusal. When a file is refused, the message names the `icacls` fix on Windows and the `chmod` fix on POSIX.

Files under your profile (for example `%USERPROFILE%` or `%TEMP%`) inherit an owner-only DACL. Files on another drive often inherit "Authenticated Users: Modify" and "Users: Read" and are refused. To make a seed owner-only. Command Prompt:

```bat
icacls D:\p2p\node-b.seed /reset
icacls D:\p2p\node-b.seed /inheritance:r /grant:r "%USERNAME%:F"
icacls D:\p2p\node-b.seed
```

PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

```powershell
icacls D:\p2p\node-b.seed /reset
icacls D:\p2p\node-b.seed /inheritance:r /grant:r "${env:USERNAME}:F"
icacls D:\p2p\node-b.seed
```

The last command may list only your account. For a new secret, create the file empty, set the rights, then put the secret in: after `/reset` the file has the folder's entries until the second command.

To keep a trust file readable but writable only by you. Command Prompt:

```bat
icacls D:\p2p\trust.txt /reset
icacls D:\p2p\trust.txt /inheritance:r /grant:r "%USERNAME%:F" /grant "*S-1-5-32-545:R"
icacls D:\p2p\trust.txt
```

PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

```powershell
icacls D:\p2p\trust.txt /reset
icacls D:\p2p\trust.txt /inheritance:r /grant:r "${env:USERNAME}:F" /grant "*S-1-5-32-545:R"
icacls D:\p2p\trust.txt
```

The last command may list only your account and `BUILTIN\Users` with `(R)`.
(`S-1-5-32-545` is the built-in Users group.) Symlinks are followed like on POSIX; FIFOs do not exist on Windows. The plan ledger's owner-only mode is applied with `std::filesystem` permissions, which on Windows only clears the read-only flag. Keep the ledger directory under the stage account's profile, or give it an owner-only DACL.
