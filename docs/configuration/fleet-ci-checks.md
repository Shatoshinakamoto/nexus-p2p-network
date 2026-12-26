# The checks file of a fleet CI runner

Read by `p2pnode --ci-op offer --ci-checks FILE` ([commands/p2pnode-ci.md](../commands/p2pnode-ci.md)). It is the allow-list of
what other devices of your fleet may run on this machine ([features/fleet-ci-runners.md](../features/fleet-ci-runners.md)).

## Location, format, loading

* Any path. JSON, at most 256 KiB, without comments. No other source overrides it.
* It must be a regular file of this account with mode 0600, not a link (CWE-732, CWE-59). Windows does not check the mode: set an
  owner-only ACL.
* Read once when `offer` starts. Restart `offer` after a change.
* Unknown keys are refused, so a misspelled limit is an error and not a missing limit.
* **No secrets belong here.** The code of every commit can read `env`, and names that look like secrets are refused.
* Only the owner of the machine changes it. Each check you add is code of your devices' commits that you allow to run here.

## Top-level keys

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `schema` | text | | `nexus-ci-checks/1` | yes | version | |
| `sandbox` | text | | `native`, `writes` (Linux), `none` | yes | what a check runs in | **`native` recommended.** `writes`: can read your keys and use the network. `none`: every right of this account (NIST AC-6) |
| `sandbox_helper` | text | | full path of `p2p-nativebox` | with `native` | the sandbox program | whoever can change it controls the sandbox: keep it writable by root or you only |
| `read` | list | system programs and libraries, CA files, a few harmless files of `/etc` | up to 31 absolute folders, not `/` | no | with `native`: what a check may read | leave it out when you can; never list your home folder or all of `/etc` |
| `path` | list | | 1 to 64 absolute folders | yes | where programs are looked for; also the `PATH` of a check | only folders that others cannot write to (CWE-426) |
| `clones` | list | | up to 32 absolute folders | no | clones here, so that less has to travel | members can find out which commits they hold |
| `parallel` | number | 1 | 1 to 16 | no | jobs at once | CWE-770 |
| `queue` | number | 8 | 1 to 100 | no | jobs waiting | CWE-770 |
| `queue_per_device` | number | 4, or `queue` if less | 1 to 100 | no | waiting and running jobs of one device | keeps one device from taking every place |
| `min_free_mb` | number | 2048 | 1 to 16777216 | no | below this much free disk jobs are refused or ended | CWE-400 |
| `max_pack_mb` | number | 512 | 1 to 4096 | no | largest pack | CWE-400 |
| `checks` | object | | 1 to 64; names of `a-z 0-9 . _ -`, up to 48 | yes | name to check | the allow-list itself |

## Keys of a check

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `steps` | list of lists | | 1 to 32 commands | yes | run one after the other until one fails | no shell is added; the first word is a program in `path` or a full path, never a file of the checkout (CWE-78). `["bash", "scripts/test.sh"]` runs a script of the commit: that is your decision |
| `dir` | text | top folder | a folder of the checkout | no | where the steps run | must stay in the checkout (CWE-22) |
| `env` | object | | up to 64 | no | added variables | refused: `PATH`, `HOME`, `TMP*`, `CI`, `LD_*`, `DYLD_*`, names that look like secrets (CWE-526) |
| `timeout_s` | number | 1800 | 1 to 21600 | no | for all steps together | CWE-400 |
| `max_output_mb` | number | 16 | 1 to 1024 | no | output of all steps | CWE-400 |
| `max_disk_mb` | number | 4096 | 1 to 1048576 | no | checkout, home and temporary files | looked at every 1 to 30 seconds |
| `max_procs` | number | 512 | 1 to 65536 | no | processes at once | not on macOS |
| `memory_mb` | number | 0 (none) | 0 to 1048576 | no | memory | with `native`, and on Windows |

A check gets these variables and no others: `PATH`, `HOME`, `TMPDIR`, `TMP`, `TEMP` (folders of the job), `CI=true`, `LANG`,
`NEXUS_CI_JOB`, what Windows needs, and `env`.

## Complete example

```json
{
  "schema": "nexus-ci-checks/1",
  "sandbox": "native",
  "sandbox_helper": "/opt/p2p/p2p-nativebox",
  "path": ["/usr/local/go/bin", "/usr/bin", "/bin"],
  "clones": ["/srv/ci/project"],
  "parallel": 1,
  "queue": 8,
  "queue_per_device": 4,
  "min_free_mb": 4096,
  "max_pack_mb": 256,
  "checks": {
    "go-test": {
      "steps": [["go", "vet", "./..."], ["go", "test", "./..."]],
      "dir": "server",
      "env": {"CGO_ENABLED": "0", "GOFLAGS": "-mod=vendor"},
      "timeout_s": 1800, "max_output_mb": 16, "max_disk_mb": 4096, "max_procs": 512, "memory_mb": 4096
    }
  }
}
```

`native` has no network, so the example uses vendored modules. A result carries the SHA-256 of the check and the sandbox
(`check_digest`): when you change a check, its digest changes.
