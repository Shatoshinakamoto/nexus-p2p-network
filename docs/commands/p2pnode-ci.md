# `p2pnode --ci-op`: run checks on the other machines of your fleet

Status: built 2026-12-26 (SHP-N14). Feature page, with what you allow when you switch a runner on:
[features/fleet-ci-runners.md](../features/fleet-ci-runners.md). Code: `P2P-AI-Nodes/Go/cmd/p2pnode/ci.go`, `internal/fleetci/`.

## Purpose

Has a commit checked on another of your machines and brings back a signed result, or offers this machine for that.

## Synopsis

```
p2pnode --ci-op offer  --ci-accept on --ci-checks FILE --ci-listen 127.0.0.1:PORT  FLEET [--ci-dir DIR]
p2pnode --ci-op run    --ci-from DIR --ci-check NAME --ci-to DEVICE --ci-peer 127.0.0.1:PORT  FLEET
                       [--ci-result FILE] [--ci-name-ok PATH]... [--ci-max-mb N] [--ci-dir DIR] [--ci-yes]
p2pnode --ci-op run    --ci-from DIR --ci-check NAME --ci-to best --ci-peer DEVICE=127.0.0.1:PORT...
                       --config node.json --fleet-log FILE [--fleet-gateway URL] [--fleet-api-key-file FILE]
                       [--fleet-model M] [--fleet-label L] [--fleet-min-vram-gb N] [...as above]
p2pnode --ci-op list   FLEET [--ci-to DEVICE --ci-peer 127.0.0.1:PORT] [--ci-dir DIR]
p2pnode --ci-op fetch  --ci-job ID --ci-peer 127.0.0.1:PORT  FLEET [--ci-result FILE] [--ci-dir DIR]
p2pnode --ci-op cancel --ci-job ID [--ci-peer 127.0.0.1:PORT]  FLEET [--ci-dir DIR]
p2pnode --ci-op verify --ci-result FILE  FLEET [--ci-dir DIR]

FLEET:  (--fleet-key FILE | --config node.json) --fleet-log FILE [--fleet-id ID]
```

**Privileges:** an ordinary user, never root. For `offer` best an account that owns nothing else.

## Actions

| Action | What it does |
|---|---|
| `offer` | Runs checks for the other devices of the fleet until it is stopped (Ctrl+C). Prints `{"listening": ...}`. Running jobs end as `interrupted` when it stops |
| `run` | Shows what goes where, asks, sends the commit the checkout is at, prints the states and then the result |
| `list` | The jobs on this machine and the ones it asked for. With `--ci-to` and `--ci-peer`: this device's jobs on that machine |
| `fetch` | Waits for the result of a job that `run` sent, for example after a cut connection |
| `cancel` | With `--ci-peer`: ends a job of this device on another machine. Without: ends any job on this machine |
| `verify` | Checks a result file: signature, that it answers an ask of **this** machine, and that the runner is still in the fleet |

## Flags

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--ci-op` | text | none | the actions above | anything else exits 2 |
| `--ci-accept` | text | off | `on`, `off` | `offer` starts only with `on`. **Lets your other devices run code here** |
| `--ci-checks` | file | none | [checks file](../configuration/fleet-ci-checks.md), 0600 | the only place a command can come from |
| `--ci-listen` | address | none | loopback with a port, `:0` picks one | another address is refused (CWE-668) |
| `--ci-dir` | folder | `ci` next to `--fleet-log` | | `runner/` holds jobs, logs and checkouts, `asks/` what this machine asked for. `verify` and `fetch` need the folder that `run` used |
| `--ci-from` | folder | none | top folder of a git checkout on a branch | its commit is checked; uncommitted changes stay here |
| `--ci-check` | text | none | `a-z 0-9 . _ -`, 48 at most | a name from the other machine's file |
| `--ci-to` | text | none | device key (64 hex), device id (40 hex), `best` | labels are not accepted, because any member can set them |
| `--ci-peer` | address | none | loopback address; `DEVICE=ADDRESS`, repeated, with `best` | the `--listen` address of a `p2preach forward`. The device key is checked, so a wrong forward is noticed |
| `--relays-file`, `--relays-key`, `--allow-private-relay` | | none | | The way over the relays of a signed list instead of `--ci-listen` and `--ci-peer`: [features/fleet-way.md](../features/fleet-way.md) |
| `--ci-job` | text | none | 8 to 32 hex | the beginning of the id is enough |
| `--ci-result` | file | none | `run`, `fetch`: a new file (0600); `verify`: the file to check | an existing file is never replaced |
| `--ci-name-ok` | path | none | repeatable | a file whose **name** looks like a secret but is none. What is in the files is scanned all the same |
| `--ci-max-mb` | number | 512 | 1 to 4096 | largest pack |
| `--ci-yes` | switch | off | takes no value | does not ask. **For your own scripts only** |

The `--fleet-*` flags are explained in [p2pnode-fleet.md](p2pnode-fleet.md).

| Environment | Meaning |
|---|---|
| `P2P_FLEET_API_KEY` | the gateway key for `--ci-to best`. `offer` refuses to start while it is set |

## Output and exit codes

One JSON object on stdout; questions, states, the end of a failed log and audit lines (`offer`, with the time) on stderr.

`0` done; for `run`, `fetch` and `verify`: the check passed. `1` refused, unreachable or not confirmed (`word` has the reason).
`2` bad arguments, key, log or checks file. `3` there is a valid result and it is not `passed` (`state` says what).

## Examples

```bash
# Basic: check this commit on the desktop.
p2pnode --ci-op run --ci-from . --ci-check go-vet --ci-to DEVICE_ID --ci-peer 127.0.0.1:7951 --fleet-key identity.key --fleet-log fleet.json

# Common: in a script; the exit code says whether it passed, the result is kept.
p2pnode --ci-op run --ci-from . --ci-check go-vet --ci-to DEVICE_ID --ci-peer 127.0.0.1:7951 --ci-yes --ci-result result.json \
        --fleet-key identity.key --fleet-log fleet.json
p2pnode --ci-op verify --ci-result result.json --fleet-key identity.key --fleet-log fleet.json

# Advanced: the first machine of the gateway's ranking that has the check and room.
p2pnode --ci-op run --ci-from . --ci-check go-vet --ci-to best --ci-peer DESKTOP_ID=127.0.0.1:7951 --ci-peer SERVER_ID=127.0.0.1:7952 \
        --config node.json --fleet-log fleet.json --fleet-gateway https://gw.example.org --fleet-api-key-file api-key

# On the runner: what is going on, and end a job.
p2pnode --ci-op list --fleet-key identity.key --fleet-log fleet.json
p2pnode --ci-op cancel --ci-job 1a2b3c4d --fleet-key identity.key --fleet-log fleet.json
```

Messages and what to do: [features/fleet-ci-runners.md, section 7](../features/fleet-ci-runners.md#7-troubleshooting).
