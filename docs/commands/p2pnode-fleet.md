# `p2pnode --fleet-op`: keep and sign your fleet's membership log

Status: built 2026-12-22 (SHP-N1). Feature page: [features/fleet-membership-log.md](../features/fleet-membership-log.md).
Code: `P2P-AI-Nodes/Go/cmd/p2pnode/fleet.go`, `internal/node/fleet_sign.go`, `fleet_keep.go`, `fleet_peer.go`,
`internal/fleet/` (rules `fleet.go`, this machine's copy `keeper.go`).

## Purpose

Starts your fleet and adds, removes or labels its devices, signed with this node's identity key. It checks the whole log
on this machine before it signs on top of it, and shows you exactly what will be signed.

It also **keeps** the log: `--fleet-log` is this machine's own verified copy. `sync` and `keep` bring it up to date
from a carrier (removals first) and give the carrier what it lacks; `devices` reads it; `serve` lets another of your
machines sync against it with no gateway.

## Synopsis

```
p2pnode --fleet-op key     --fleet-key FILE
p2pnode --fleet-op show    (--fleet-log FILE | --config node.json) [--fleet-id ID]
p2pnode --fleet-op devices --fleet-log FILE [--fleet-id ID] [--fleet-label L]
p2pnode --fleet-op sync    --config node.json --fleet-log FILE [--fleet-id ID] [--fleet-gateway URL]
p2pnode --fleet-op keep    --config node.json --fleet-log FILE (--fleet-id ID | a FILE that holds the fleet)
                           [--fleet-interval 5m] [--fleet-gateway URL]
p2pnode --fleet-op serve   --fleet-log FILE --fleet-listen 127.0.0.1:PORT [--fleet-id ID] [--fleet-api-key-file FILE]
p2pnode --fleet-op dispatch --config node.json --fleet-log FILE [--fleet-id ID] [--fleet-gateway URL] [--fleet-api-key-file FILE]
                           [--fleet-model M] [--fleet-label L] [--fleet-min-vram-gb N] [--json]
p2pnode --fleet-op genesis [--fleet-label L]                      SOURCE [--fleet-yes]
p2pnode --fleet-op add     --fleet-device KEY [--fleet-label L]   SOURCE [--fleet-id ID] [--fleet-yes]
p2pnode --fleet-op remove  --fleet-device KEY                     SOURCE [--fleet-id ID] [--fleet-yes]
p2pnode --fleet-op label   --fleet-device KEY [--fleet-label L]   SOURCE [--fleet-id ID] [--fleet-yes]

SOURCE offline:  --fleet-key FILE --fleet-log FILE
SOURCE gateway:  --config node.json [--fleet-log FILE] [--fleet-gateway URL] [--fleet-api-key-file FILE]
```

**Privileges:** the ordinary user that owns the identity key file. Never root.

## Actions

| Action | What it does |
|---|---|
| `key` | Prints this node's public key: `public_key_hex` (for `--fleet-device` on another member), `public_key_base64` (for `p2preach --dial-allow` files) and `device_id` |
| `show` | Verifies the log and prints its state and every op. Signs and writes nothing |
| `devices` | Prints the devices and labels of `--fleet-log` as this machine verified them, removals applied: `devices[]` (`device`, `id`, `label`), `removed[]`, `locked`, `head_seq`, `fleet_id`. `--fleet-label` shows one label only. No network, no key |
| `sync` | One round with a carrier: fetch and store its removals first, then the rest (all or nothing), then send it the removals and then the other ops it lacks. Signs nothing. With an empty file and no `--fleet-id` it takes the carrier's fleet on trust and prints `NOT PINNED` |
| `keep` | `sync` again every `--fleet-interval` until stopped (SIGINT, SIGTERM). One JSON line per round on stdout. A failed or refused round is reported and the next one still runs. **Never takes a fleet on trust**: needs `--fleet-id` or a file that already holds the fleet |
| `serve` | Answers `GET` and `POST /v1/fleet/log` from `--fleet-log` on a loopback address, so another of your machines can `sync` against this one through a reach port forward. Prints `{"listening": "127.0.0.1:PORT"}`. Needs the shared token; takes no `--config` |
| `dispatch` | Asks the gateway which machine of the fleet is the best place for a job now, with an ask this node signs, and prints the ranking and why the others cannot take it ([fleet-dispatch.md](../features/fleet-dispatch.md), SHP-N6). Starts nothing, changes nothing. Devices that are not in `--fleet-log` are not shown |
| `genesis` | Starts a new fleet with this node as its first device. Refused when there is a log already |
| `add` | Adds a device by its public key |
| `remove` | Removes a device for good; its key can never join again |
| `label` | Changes a member's label; an empty label clears it |

## Flags

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--fleet-op` | text | none | the actions above | Any other value exits 2 |
| `--config` | file | none | node.json | Talk to a gateway with this node's identity key, TLS (CA, pin, mTLS), `gateway_proxy` and `reach` settings. Without it nothing goes on the network |
| `--fleet-key` | file | none | an existing identity key file | Offline only. Never created here, so a typo cannot make a new device; the node's own file checks apply (CWE-732) |
| `--fleet-device` | text | none | 64 lowercase hex | The device's public key, from `--fleet-op key` **on that device**. Compare it out of band: whoever holds this key becomes a member |
| `--fleet-label` | text | empty | `work`, `personal`, `home`, `lab`, `server`, `mobile`, `shared`, empty | Not with `remove`. With `devices` it is a filter |
| `--fleet-model` | text | empty | up to 128 of `A-Z a-z 0-9 . _ + : / -` | `dispatch` only: the machine must have this model |
| `--fleet-min-vram-gb` | number | 0 | 0 to 4096 | `dispatch` only: least GPU memory. The value is the machine's own claim |
| `--json` | switch | off | | `dispatch` only: one JSON object in place of the table |
| `--fleet-interval` | duration | `5m` | `30s` to `24h` | `keep` only: time between rounds. Shorter means a removal arrives sooner; the lower bound keeps a mistake from flooding the gateway (CWE-400) |
| `--fleet-listen` | address | none | a loopback IP literal with a port, for example `127.0.0.1:7946` (`:0` picks a free port) | `serve` only. A name, a wildcard (`0.0.0.0`, `[::]`) or any routable address is refused before anything listens (CWE-668) |
| `--fleet-log` | file | none | `{"ops":[...]}` | This device's own copy. It pins the fleet and remembers removals, so a gateway that hides ops or offers another fleet is caught. **Recommended always.** Every action but `show` requires it to be a regular file of this user with mode 0600, not a link (`show` only reads and takes any readable file). It only ever gains ops; it is written through a unique temporary file and a rename, under a lock file `FILE.lock` (leave that file in place), so two commands at once lose nothing |
| `--fleet-id` | text | none | 64 lowercase hex | The log must be this fleet. Use it when the device has no copy yet, and **always in a service** (`keep`, `serve`): then a deleted or swapped file can never become another fleet |
| `--fleet-gateway` | URL | `gateway_url` | `https://host[:port]`; `http` to loopback only | The carrier: the gateway's **API** address, or `http://127.0.0.1:PORT` of a reach port forward to another machine's `serve`. `gateway_url` usually names the node port, which does not serve the fleet routes. The same TLS settings apply (CWE-319, CWE-295) |
| `--fleet-api-key-file` | file | none | one key of 16-4096 visible characters, file mode 0600 | The gateway API key; with `serve`, and with `sync`/`keep` against a `serve`, the shared token of your two machines. Alternative to the environment variable; both at once are refused. On Windows set an owner-only ACL, the mode is not checked there |
| `--fleet-yes` | bool | off | | Signs without asking. The op is still printed. **For your own scripts only**: nobody looks at what is signed. It takes no value: leave it out if you want to be asked |

There is no flag that takes the API key itself: command lines are visible to other users (CWE-214).

A word that belongs to no flag ends the command with 2 before anything is signed or sent (CWE-20, since 2026-12-22). Before
that, `--fleet-yes no` meant yes, and everything after the `no` was ignored.

| Environment | Meaning |
|---|---|
| `P2P_FLEET_API_KEY` | The gateway API key (or the shared token for `serve`), when `--fleet-api-key-file` is not given |

## What `sync` and `keep` print

Stdout, JSON: `ok`, `fleet_id`, `pulled`, `pushed`, `push_rejected`, `carrier_behind` (ops the carrier lacked),
`skipped` (ops left out because this log is at a bound), `removed_now` (device ids removed in this round), `refused`
(empty, or one fixed word), `members`, `removed`, `locked`; `sync` adds `state`.

Stderr, one audit line per event, built only from fixed words, the first 12 hex of the fleet id, device ids and
counts (never the carrier's text):

| Line | Meaning |
|---|---|
| `fleet audit: fleet=<id> device_removed device=<device id>` | a removal was stored on this machine |
| `fleet audit: fleet=<id> carrier_refused word=<word>` | the carrier's answer was refused. Words: `forged`, `reordered`, `truncated`, `other_fleet`, `not_pinned`, `rule_broken`, `bad_time`, `oversized`, `malformed` ([what each means](../features/fleet-membership-log.md#23-node-keeper-every-machine-keeps-the-log)). Verified removals of that answer are still stored; that carrier is sent removals only |
| `fleet audit: fleet=<id> carrier_behind ops=<n>` | the carrier lacked ops this machine holds (a delay: it restarted, or it withholds). They are sent |
| `fleet audit: fleet=<id> push_rejected ops=<n>` | the carrier rejected ops this machine verified |
| `fleet audit: fleet=<id> synced pulled=<n> pushed=<n>` | the round ended |
| `fleet audit: fleet=<id> offer_refused word=<word>` | `serve` only: a `POST` to this machine was refused |

## What you see before signing

```
This node's identity key is about to sign this fleet operation:
  operation    ADD a device to the fleet
  device       52d4...a0df
               device id 534170d4c3b48e9fdc78dbe82750c7dec72c9bbf
  label        work
  signed by    1ebf...055b
               device id 20ba14bb2bcf3e26655146098880154e3419aaad (this node)
  fleet        2956...dc84
  position     seq 1, after 2956...dc84
  fleet now    1 member(s), 0 removed
               20ba14bb2bcf3e26655146098880154e3419aaad mobile
  time         2026-12-22T08:09:45Z
  signed text  P2P-AI-FLEET-OP-v1|1|1|2956...dc84|add|52d4...a0df|work|1797926985|1ebf...055b
Type "yes" to sign:
```

(Keys are shortened here; the command prints them whole.) `signed text` is the exact message, with `|` for the 0x00
separators. Anything but `yes` signs nothing. `NOT PINNED` means the fleet id came from the gateway alone: compare it
with another of your devices.

**Before you remove a stolen device, read the member list.** Devices it added before your removal, and that this log
already holds, stay members; remove those too if you do not know them.

## Output and exit codes

JSON on stdout, the prompt and errors on stderr. Offline: `{"ops":[op]}`, the body for `POST /v1/fleet/log`. With a
gateway: `ok`, `fleet_id`, `state`, `op`, `result` and counts; a refusal gives `ok:false`, `message`, and the signed
`op`, so you can send it to another carrier. The API key and the identity key are never printed (CWE-532).

`0` done (`keep` and `serve`: stopped); `1` refused, unreachable or not confirmed; `2` bad arguments, key, config or log.

## Examples

```bash
# Basic: each device shows its key.
p2pnode --fleet-op key --fleet-key /var/lib/p2pnode/identity.key

# Common: start a fleet, add a laptop (API key in a 0600 file).
p2pnode --config node.json --fleet-op genesis --fleet-label home \
        --fleet-log fleet.json --fleet-gateway https://gw.example.org --fleet-api-key-file api-key
p2pnode --config node.json --fleet-op add --fleet-device <laptop public_key_hex> --fleet-label work \
        --fleet-log fleet.json --fleet-gateway https://gw.example.org --fleet-api-key-file api-key

# The laptop is stolen: remove it, then feed the log to the relay agent (docs/features/relay-dial-allow-list.md).
p2pnode --config node.json --fleet-op remove --fleet-device <laptop public_key_hex> --fleet-log fleet.json \
        --fleet-gateway https://gw.example.org --fleet-api-key-file api-key
kill -HUP <p2preach pid>

# Every other machine keeps its copy, unattended (run it as a service; the fleet id is printed by genesis).
p2pnode --config node.json --fleet-op keep --fleet-log fleet.json --fleet-id <fleet id> \
        --fleet-gateway https://gw.example.org --fleet-api-key-file api-key

# What does this machine believe? No network.
p2pnode --fleet-op devices --fleet-log fleet.json --fleet-label work

# Where should a job with this model run?
p2pnode --config node.json --fleet-op dispatch --fleet-log fleet.json --fleet-model qwen2.5:7b \
        --fleet-gateway https://gw.example.org --fleet-api-key-file api-key

# Two machines, no gateway. On the desktop (it also runs `p2preach serve --port-forward-ports 7946 ...`,
# see docs/features/reach-port-forward.md); token-file is the same 0600 file on both machines:
p2pnode --fleet-op serve --fleet-log fleet.json --fleet-id <fleet id> --fleet-listen 127.0.0.1:7946 \
        --fleet-api-key-file token-file
# On the laptop: forward the port (p2preach forward ... to 127.0.0.1:7946), then
p2pnode --config node.json --fleet-op sync --fleet-log fleet.json --fleet-id <fleet id> \
        --fleet-gateway http://127.0.0.1:7946 --fleet-api-key-file token-file

# Advanced: sign with no network, carry the op over yourself.
p2pnode --fleet-op remove --fleet-key identity.key --fleet-log fleet.json --fleet-device <key> > op.json
curl -s -H "Authorization: Bearer $P2P_KEY" -H 'Content-Type: application/json' -d @op.json https://gw.example.org/v1/fleet/log
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `HTTP 404 ... fleet logs are off there, or this is the node port` | Set `GATEWAY_FLEET_LOG` on the gateway, or give its API address with `--fleet-gateway` |
| `this log belongs to another fleet` / `other_fleet` | The gateway holds a different fleet than your file or `--fleet-id`. Do not sign; check whose API key you use |
| `does not verify at seq N` | The file or the gateway's answer was changed or cut. Get the log from another of your devices |
| `signer_removed`, `not_member` | This node was removed from, or never joined, this fleet |
| `genesis_not_bound` | `GATEWAY_FLEET_LOG=bound`: bind this node to your account first ([contributor accounts](../features/contributor-accounts.md)) |
| `refused` is `forged`, `truncated`, `oversized` or `malformed` | The carrier changed or cut the log. Your copy is unchanged apart from verified removals. Sync with another carrier |
| `keep needs a pinned fleet` | Give `--fleet-id`, or run `sync` once by hand and compare the fleet id with another device |
| `must not be accessible by group or others (chmod 600)` / `not owned by this user` / `a link is not followed` | The log file must be your own regular 0600 file |
| `belongs to another account` / `this account may not use the fleet log file` (Windows) | Another account made the file. Delete it if you did not expect that, and `sync` again with `--fleet-id` |
| `lost entries that it had before (an older copy, or deleted)` | From `p2phands serve`, `signal` or `listen`: the file is older than the one this program read before. `sync` again; the program goes on by itself |
| `"no" belongs to no argument, so nothing was done` | A switch such as `--fleet-yes` takes no value, or a path with a space needs quotes |
| `the fleet log file is locked by another program` | Another `p2pnode --fleet-op` held the file for 20 seconds; run it again |
| `the fleet listener must be a loopback address` | `serve` listens on `127.0.0.1` or `::1` only; use a reach port forward to reach it from another machine |
| `the gateway did not answer` after signing | The op is in `--fleet-log`; run `sync` later or post it elsewhere |
