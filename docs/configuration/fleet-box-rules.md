# The box rules of a machine (`--box-rules`)

Read by `p2pnode --box-op` ([commands/p2pnode-box.md](../commands/p2pnode-box.md)). It is the allow-list of who may borrow and
what a box may run ([features/fleet-borrow-box.md](../features/fleet-borrow-box.md)).

* JSON, at most 256 KiB, one object, no comments, unknown keys refused. A UTF-8 byte-order mark is accepted.
* A regular file of this account with mode 0600, not a link (CWE-732, CWE-59).
* Read once per command and once when `lend` starts. Restart `lend` after a change.
* No secrets belong here. Only the owner of the machine changes it.

| Key | Type | Default | Allowed | Required | Description | Security impact and recommendation |
|---|---|---|---|---|---|---|
| `schema` | text | | `nexus-box-rules/1` | yes | version | |
| `sandbox` | text | | `native`, `writes` (Linux) | yes | what commands run in | **`native`**. `writes` can read your keys and use the network (NIST AC-6) |
| `sandbox_helper` | text | | full path of `p2p-nativebox` | with `native` | sandbox program | writable by root or you only |
| `read` | list | system programs, libraries, CA files | up to 31 folders, not `/` | no | `native`: what may be read | leave it out; never your home folder |
| `path` | list | | 1 to 64 absolute folders | yes | where programs are looked for | folders others cannot write (CWE-426) |
| `programs` | list of names | none | 1 to 64 names without folders | yes | what a command may start with | a shell or interpreter means any code |
| `borrowers` | list | empty: nobody | up to 64 device keys (64 hex) or ids (40 hex) | no | other devices that may claim | deny by default; list only machines you use |
| `borrowers_may_read_this_account` | true/false | false | | with `writes` and borrowers | a second yes | leave false and use `native` |
| `env` | object | empty | as for CI checks; no name that looks like a secret | no | extra variables | every command can read them |
| `slots` | number | 1 | 1 to 16 | no | boxes at once, own and lent | CWE-770 |
| `per_device` | number | 1 | 1 to 16 | no | boxes of one device | keeps one device from taking all |
| `max_lease_s` | number | 3600 | 1 to 86400 | no | longest life of a box | shorter is safer |
| `timeout_s` | number | 600 | 1 to 21600 | no | longest command | CWE-400 |
| `max_output_mb` | number | 16 | 1 to 1024 | no | output before the command is ended (32 KiB are returned) | CWE-400 |
| `max_disk_mb` | number | 4096 | 1 to 1048576 | no | size of one box | CWE-400 |
| `max_procs` | number | 512 | 1 to 65536 | no | processes of a command | CWE-770 |
| `memory_mb` | number | 0 (no limit) | 0 to 1048576 | no | memory, `native` only | set it when you lend |
| `min_free_mb` | number | 2048 | 1 to 16777216 | no | free disk below which no box is given or a command is ended | CWE-400 |

Annotated example (comments are not allowed in the file itself):

```text
{"schema": "nexus-box-rules/1",
 "sandbox": "native",                       // files and network of this account are closed
 "sandbox_helper": "/opt/p2p/p2p-nativebox",
 "path": ["/usr/bin", "/bin"],
 "programs": ["sh", "make"],                // sh: any code inside the sandbox
 "borrowers": ["0123456789abcdef0123456789abcdef01234567"],   // placeholder device id
 "slots": 2, "per_device": 1,
 "max_lease_s": 3600, "timeout_s": 600,
 "max_disk_mb": 2048, "memory_mb": 4096}
```
