# `p2pnode --view-op`: what your machines show each other

Status: built 2026-12-26 (SHP-N11, SHP-N12). Feature page: [features/fleet-views.md](../features/fleet-views.md).
Code: `P2P-AI-Nodes/Go/cmd/p2pnode/view.go`, `internal/fleetview/`, `internal/node/fleet_usage.go`.

## Purpose

Shows, changes and watches the layout of a machine (its workspaces and agent tabs), and shows and exchanges the index of agent
sessions and token use of your machines.

## Synopsis

```
p2pnode --view-op layout-show    WHERE
p2pnode --view-op layout-watch   WHERE [--view-interval 5s]
p2pnode --view-op layout-set     WHERE --view-workspace ID [--view-tab ID] [--view-title TEXT] [--view-state STATE] [--view-expect TAG]
p2pnode --view-op layout-remove  WHERE --view-workspace ID [--view-tab ID] [--view-expect TAG]
p2pnode --view-op layout-put     WHERE --view-in FILE --view-expect TAG
p2pnode --view-op usage-show     FLEET [--view-usage FILE] [--view-label LABEL] [--view-day DAY[..DAY]] [--view-model NAME]
p2pnode --view-op usage-sync     FLEET --view-to DEVICE --view-peer 127.0.0.1:PORT [--view-usage FILE] [--view-interval 10m]
p2pnode --view-op serve          FLEET --view-share layout|usage|layout,usage --view-listen 127.0.0.1:PORT
                                 [--view-changes] [--view-layout FILE] [--view-usage FILE]

WHERE:  --fleet-log FILE | --view-layout FILE                      this machine
        FLEET --view-to DEVICE --view-peer 127.0.0.1:PORT          another machine of the fleet
FLEET:  (--fleet-key FILE | --config node.json) --fleet-log FILE [--fleet-id ID]
```

**Privileges:** the ordinary user who owns the files and the identity key. Never root.

## Actions

| Action | What it does |
|---|---|
| `layout-show` | Prints the layout and its tag |
| `layout-watch` | Prints the layout now and after every change, one line of JSON each, until stopped (Ctrl-C) |
| `layout-set` | Adds a workspace or tab, or changes title or state of one that is there. A new one needs a title |
| `layout-remove` | Takes out a workspace with its tabs, or one tab. Touches no files |
| `layout-put` | Replaces the whole layout with a file, if it still has the tag you name (`none` when there is no layout yet) |
| `usage-show` | Adds up what this machine knows. Uses no network |
| `usage-sync` | Exchanges own records with one other machine, in both directions; once, or again and again |
| `serve` | Answers the other machines of the fleet until stopped (Ctrl-C) |

## Arguments

An argument that does not belong to the action is an error, and so is a word that belongs to no argument: the program ends with 2
and does nothing (CWE-20).

| Argument | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--view-op` | text | none | the actions above | Any other value ends with 2 |
| `--view-layout` | file | `fleet-layout.json` next to `--fleet-log` | | This machine's layout. Mode 0600, under a lock file `FILE.lock` (leave that one in place) |
| `--view-usage` | file | `fleet_usage_file` of `--config`, else `fleet-usage.json` next to `--fleet-log` | | The index. Same file rules |
| `--view-to` | text | this machine | device key (64 hex characters) or device id (40), from `p2pnode --fleet-op devices` | The other machine. **Never a label**: any member can give any device any label (CWE-290). Needs `--view-peer` |
| `--view-peer` | address | none | a loopback IP literal with a port | Where `p2preach forward` listens on this machine. Names and other addresses are refused (CWE-668, CWE-918) |
| `--relays-file`, `--relays-key`, `--allow-private-relay` | | none | | The way over the relays of a signed list instead of `--view-listen` and `--view-peer`: [features/fleet-way.md](../features/fleet-way.md) |
| `--view-listen` | address | none | a loopback IP literal with a port; `:0` picks a free one | Where `serve` answers. Nothing listens on the network |
| `--view-share` | text | none, needed | `layout`, `usage`, `layout,usage` | What **every** member of the fleet can read here (CWE-1188) |
| `--view-changes` | switch | off | | **Every** member of the fleet can change this machine's layout. Without it they only read (NIST AC-6). Takes no value |
| `--view-workspace`, `--view-tab` | text | none | 1 to 40 of `a-z 0-9 - _` | The item to change |
| `--view-title` | text | as it is | 1 to 80 characters, no path, nothing invisible | The members you share the layout with can read it |
| `--view-state` | text | `open` or `idle` for a new one | workspace: `open`, `closed`, `moved`; tab: `idle`, `working`, `waiting`, `done`, `failed` | |
| `--view-expect` | text | the newest version | a tag from `layout-show`, or `none` | The change happens only if the layout still has this tag |
| `--view-in` | file | none | JSON, the `layout` value that `layout-show` prints | `rev` and `updated` in it are ignored |
| `--view-label` | text | all | `work`, `personal`, `home`, `lab`, `server`, `mobile`, `shared`, or empty | Members with this label in the fleet log |
| `--view-day` | text | all | `2026-12-26` or `2026-12-01..2026-12-26` | Days in UTC, both included |
| `--view-model` | text | all | one model name, or `other` | |
| `--view-interval` | time | `5s` to watch, once to sync | watch `1s` to `1h`, sync `30s` to `24h` | A round that fails is reported and tried again, unless a machine is no longer in the fleet |
| `--fleet-key` | file | none | an identity key file that exists | This machine's key. Never made here (CWE-732) |
| `--config` | file | none | node.json | Instead of `--fleet-key`: `identity_key_file` and `fleet_usage_file` are used |
| `--fleet-log` | file | none | this machine's copy of the fleet log | Decides who is a member. `serve` reads it again for every session |
| `--fleet-id` | text | none | 64 hex characters | The log must be this fleet. Use it in a service |

**Environment:** none of its own (`P2P_NODE_CONFIG` is not used here).

**Exit codes:** `0` done; `1` refused, unreachable or changed meanwhile; `2` bad arguments, key, config or log.

**Output:** JSON of public values on stdout, words for a person and audit lines on stderr. A refusal is
`{"ok": false, "word": "...", "message": "..."}`; the words are listed in
[features/fleet-views.md](../features/fleet-views.md#7-troubleshooting). `usage-show` prints `machines` (with `standing`:
`member`, `removed` or `not_member`), `days`, `models`, `total`, `not_members` (numbers that are **not** in the totals) and the newest
200 `sessions` with `session_count`.

## Examples

```bash
# Basic: this machine
p2pnode --view-op layout-set --fleet-log fleet.json --view-workspace shop --view-title Shop
p2pnode --view-op layout-show --fleet-log fleet.json

# Common: what did all my machines at home do in December
p2pnode --view-op usage-show --config node.json --fleet-log fleet.json --view-label home --view-day 2026-12-01..2026-12-31

# Advanced: edit the layout of another machine as a whole (jq is a separate program)
FLEET=(--fleet-key identity.key --fleet-log fleet.json --view-to DEVICE_ID --view-peer 127.0.0.1:7950)
p2pnode --view-op layout-show "${FLEET[@]}" > now.json
jq '.layout | .workspaces |= sort_by(.title)' now.json > new.json
p2pnode --view-op layout-put "${FLEET[@]}" --view-in new.json --view-expect "$(jq -r .tag now.json)"
```
