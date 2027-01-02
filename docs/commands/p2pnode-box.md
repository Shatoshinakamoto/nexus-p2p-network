# `p2pnode --box-op`: claim or borrow a sandbox box

Purpose: a sandboxed working folder on this machine, or borrowed on another machine of the fleet. Feature:
[features/fleet-borrow-box.md](../features/fleet-borrow-box.md). Source: `P2P-AI-Nodes/Go/cmd/p2pnode/box.go`.

```
p2pnode --box-op claim|run|release|list|lend (--config FILE | --fleet-key FILE) --fleet-log FILE [options]
```

Privileges: an ordinary account, no root. Anyone who can run commands as this account can use its boxes.

| Action | Needs | Takes also |
|---|---|---|
| `claim` | `--box-rules` or `--box-to` (or both: own box first) | `--box-peer`, `--box-lease`, `--box-dir` |
| `run` | `--box-id`, `--box-arg` | `--box-rules` (own box), `--box-stdin`, `--box-peer`, `--box-dir` |
| `release` | `--box-id` | `--box-rules` (own box), `--box-peer`, `--box-dir` |
| `list` | | `--box-rules`, `--box-to`, `--box-peer`, `--box-dir` |
| `lend` | `--box-accept on`, `--box-rules`, `--box-listen` (not with a relay list) | `--box-dir` |

## Options

| Option | Argument | Default | What it does, and its security effect |
|---|---|---|---|
| `--box-op` | action | none | `claim`, `run`, `release`, `list`, `lend` |
| `--box-rules` | file | none | [The owner's rules](../configuration/fleet-box-rules.md): sandbox, programs, borrowers, limits |
| `--box-accept` | `on`, `off` | off | `lend` starts only with `on`. It opens this machine to the listed devices |
| `--box-listen` | loopback `address:port` | none | Where `lend` answers. Other addresses are refused |
| `--box-to` | device key or id | none | A machine to borrow from; repeat for more, tried in order. With `list`: ask that machine |
| `--box-peer` | loopback `address:port`, or `ID=ADDRESS` with several `--box-to` | none | The end of a `p2preach forward` to that machine. Not needed with `--relays-file` |
| `--box-lease` | seconds | the rules' `max_lease_s` | How long the box is wanted; the lender caps it |
| `--box-id` | 8 to 32 characters | none | The box from `claim` |
| `--box-arg` | text, repeated | none | Program, then one per argument. It is visible in this machine's process list: no secrets |
| `--box-stdin` | file, at most 1 MiB | none | Standard input of the command. The file goes to the machine of the box |
| `--box-dir` | folder | `box` next to the fleet log | Boxes, and notes of borrowed ones. Keep it private to this account |
| `--fleet-key`, `--config`, `--fleet-log`, `--fleet-id` | | | As for the other fleet commands ([p2pnode-fleet.md](p2pnode-fleet.md)) |
| `--relays-file`, `--relays-key`, `--allow-private-relay` | | | [Fleet way](../features/fleet-way.md): reach the other machine over relays. `--allow-private-relay` permits LAN relays |

Environment: `lend` does not start while `P2P_FLEET_API_KEY` is set. Commands in a box get none of your variables.

Output: one JSON object on stdout (`action`, `ok`, then `box`, `on`, `expires`; or `state`, `exit_code`, `output_bytes`,
`output`; or `boxes`; on refusal `message` and `word`); words for a person and audit lines on stderr.

Exit codes: 0 done (`run`: the command passed), 1 refused or unreachable, 2 wrong arguments, key, log or rules, 3 the command
did not pass (see `state` and `exit_code`).

## Examples

```bash
ID="--fleet-key identity.key --fleet-log fleet.json"
p2pnode --box-op claim --box-rules box.json $ID                                   # a box of this machine
p2pnode --box-op claim --box-to DEVICE_ID --box-peer 127.0.0.1:7961 $ID           # borrow through a forward
p2pnode --box-op run --box-id 3f2a9c10 --box-arg sh --box-arg -c --box-arg "cat > a.txt" --box-stdin a.txt --box-peer 127.0.0.1:7961 $ID
p2pnode --box-op list --box-to DEVICE_ID --box-peer 127.0.0.1:7961 $ID
```
