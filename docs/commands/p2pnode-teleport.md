# `p2pnode --teleport-op`: move a git checkout to another of your machines

Status: built 2026-12-22 (SHP-N7). Feature page: [features/teleport-workspace.md](../features/teleport-workspace.md).
Code: `P2P-AI-Nodes/Go/cmd/p2pnode/teleport.go`, `internal/teleport/`, `internal/reach/devicetls.go`.

## Purpose

Moves the checkout you are working in, with its unpushed commits and its uncommitted changes, to another machine of your
fleet. You see the receiver, the size and the files first, and nothing leaves before you type `yes`. The other machine makes
one new folder of it, or nothing. The old copy is never deleted.

## Synopsis

```
p2pnode --teleport-op pack    --teleport-from DIR --teleport-to DEVICE --teleport-file FILE  FLEET
                              [--teleport-base REV]... [--teleport-leave-out PATH]... [--teleport-name-ok PATH]...
                              [--teleport-max-mb N] [--teleport-log FILE] [--teleport-yes]
p2pnode --teleport-op send    --teleport-from DIR --teleport-to DEVICE --teleport-peer 127.0.0.1:PORT  FLEET
                              [--teleport-leave-out PATH]... [--teleport-name-ok PATH]...
                              [--teleport-max-mb N] [--teleport-log FILE] [--teleport-yes]
p2pnode --teleport-op accept  --teleport-accept on --teleport-into DIR --teleport-listen 127.0.0.1:PORT  FLEET
                              [--teleport-clone DIR]... [--teleport-max-mb N] [--teleport-log FILE] [--teleport-once]
p2pnode --teleport-op unpack  --teleport-file FILE --teleport-into DIR  FLEET
                              [--teleport-name NAME] [--teleport-clone DIR]... [--teleport-max-mb N]
                              [--teleport-log FILE] [--teleport-receipt FILE] [--teleport-yes]
p2pnode --teleport-op confirm --teleport-receipt FILE  KEY (--fleet-log FILE | --teleport-log FILE)
p2pnode --teleport-op status  (--fleet-log FILE | --teleport-log FILE) [--teleport-pack ID [--teleport-receipt FILE]]

KEY:    --fleet-key FILE | --config node.json
FLEET:  KEY --fleet-log FILE [--fleet-id ID]
```

**Privileges:** the ordinary user who owns the checkout and the identity key file. Never root. **Needs** git 2.32 or newer.

## Actions

| Action | What it does |
|---|---|
| `pack` | Makes a pack for one device and writes it to a **new** file. For a USB stick, or when there is no relay |
| `send` | Asks the other machine what it has, makes a pack and hands it over through a `p2preach forward`. When the receipt is back, it looks at the checkout again and marks it as moved, or says why not |
| `accept` | The inbox: takes workspaces from devices of your fleet on a loopback port until it is stopped (Ctrl-C). Every one becomes a new folder. One at a time; others hear `busy` |
| `unpack` | Makes a workspace from a pack file, after you typed `yes` |
| `confirm` | Reads the receipt of the other machine and marks the old copy as moved, if nothing changed in it since. Needed after `pack`, or when the answer to `send` got lost |
| `status` | What this machine sent and received, from its teleport log. Uses no key and no network |

## Arguments

An argument that does not belong to the action is an error, and so is a word that belongs to no argument
(`--teleport-yes no`): the program ends with 2 and does nothing (CWE-20).

| Argument | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--teleport-op` | text | none | the actions above | Any other value ends with 2 |
| `--teleport-from` | folder | none | the top folder of a git checkout | What travels. A linked worktree works too |
| `--teleport-to` | text | none | device key (64 hex characters) or device id (40), from `p2pnode --fleet-op devices` | The receiver. Only this device can use the pack. **Never a label**: any member of the fleet can give any device any label |
| `--teleport-file` | file | none | with `pack` a name that does not exist yet, outside the checkout | The pack. Written with mode 0600. **It is signed, not encrypted** (CWE-311): keep it on an encrypted disk and delete it afterwards |
| `--teleport-base` | commit | the whole history | a branch, tag or commit id, for example `origin/main`; repeatable | What the other machine has already. If it does not have it, `unpack` says `base_missing` and nothing is made |
| `--teleport-leave-out` | path | none | a changed or new file as the list shows it, or a folder with a `/` at the end; repeatable | Stays here. The receiver sees its name. A name that is not in the list is an error |
| `--teleport-name-ok` | path | none | one file; repeatable | Says that a file is harmless although its **name** looks like a secret. Its content is scanned all the same, and a key in it still stops the pack |
| `--teleport-peer` | address | none | a loopback IP literal with a port | Where `p2preach forward` listens on this machine. Names and other addresses are refused (CWE-668, CWE-918) |
| `--relays-file`, `--relays-key`, `--allow-private-relay` | | none | | The way over the relays of a signed list instead of `--teleport-listen` and `--teleport-peer`: [features/fleet-way.md](../features/fleet-way.md) |
| `--teleport-accept` | text | off | `on`, `off` | The inbox starts only with `on`. A second decision on purpose (CWE-1188) |
| `--teleport-listen` | address | none | a loopback IP literal with a port; `:0` picks a free one | Where the inbox answers. Nothing listens on the network; other machines come through `p2preach serve --port-forward-ports` |
| `--teleport-into` | folder | none | a folder that exists | Every workspace becomes a new folder in it |
| `--teleport-name` | text | the name it had | one folder name | `unpack` only. If the name is taken, the answer is `folder_exists`. Without this argument another name is chosen |
| `--teleport-clone` | folder | none | a clone or checkout of the same repository on this machine; repeatable | Its commits do not have to travel. It is only read. Only its commit ids go to devices of your fleet |
| `--teleport-max-mb` | number | `512` | `1` to `4096` | Largest pack, on both sides. The smaller of the two counts (CWE-400) |
| `--teleport-once` | switch | off | | `accept` ends after one workspace has arrived. Takes no value |
| `--teleport-receipt` | file | none | `unpack`, `status`: a name that does not exist yet; `confirm`: the receipt | The signed proof that the workspace is there. Holds ids and the folder name, no content |
| `--teleport-pack` | text | none | 8 to 32 characters of a pack id | `status` only: this workspace only. Needed to write its receipt again |
| `--teleport-log` | file | `teleport-log.json` next to `--fleet-log` | outside the checkout | What was sent and received. Mode 0600, under a lock file (leave that one in place). It is why a pack works only once: **do not delete it** |
| `--teleport-yes` | switch | off | | Does not ask. The list is still printed. **For your own scripts only**: nobody looks at what leaves. Takes no value |
| `--fleet-key` | file | none | an identity key file that exists | This machine's key. Never made here. The node's own file checks apply (CWE-732) |
| `--config` | file | none | node.json | Instead of `--fleet-key`: its `identity_key_file` is used, nothing else of it |
| `--fleet-log` | file | none | this machine's copy of the fleet log | Decides who is a member. `accept` reads it again for every workspace, so a removal counts at once ([p2pnode-fleet.md](p2pnode-fleet.md)) |
| `--fleet-id` | text | none | 64 hex characters | The log must be this fleet. Use it in a service |

There is no switch that sends a file with a detected key, none that writes into an existing folder, and none that deletes the
old copy.

| Environment | Meaning |
|---|---|
| `PATH` | Where git is looked for. Relative folders and folders inside the workspace are skipped (CWE-427) |
| `TMPDIR` (Windows: `TMP`, `TEMP`) | Where the private folder with the copies of your changes is made. It is removed at the end |
| `HOME`, `XDG_CONFIG_HOME` | Your own list of ignored files (`git/ignore`) and your git settings are **read** to know what git would ignore and how it writes line ends. No program named there is started |

`GIT_*` variables are not used.

## What you see

Before a workspace leaves:

```
Workspace "shop", branch "basket", commit 3723145f12d5
  goes to:       device 8a31c9c5202a (home)
  history:       1 commit(s) that the other machine lacks, 389 bytes
  not committed: 1 changed, 1 new, 0 deleted, 32 bytes
                 changed  app.py
                 new      notes.txt
  valid until:   2026-12-23T16:39:40Z
  stays here:    files that git ignores
Send it? Type "yes":
```

`stays here` also counts your stashes, commits on other branches that no remote has, and files that are staged in another version
than the one on disk. Up to 40 names of a kind are listed, the rest is counted. Anything but `yes` ends with 1 and
`not confirmed: nothing was done`.

When the scan finds something:

```
teleport: these files look like they hold secrets, so no pack was made:
  .env: a name that usually holds a secret
  config.txt, line 1: a password or key with its value
teleport: leave a file out with --teleport-leave-out PATH, or take the secret out of it
teleport: when only the name looks like a secret and the content is harmless: --teleport-name-ok PATH
```

## Output and exit codes

Words for you on stderr, JSON on stdout. Every object has `action` and `ok`.

| Action | Fields |
|---|---|
| `pack`, `send` | `pack_id`, `to`, `to_label`, `repo`, `branch`, `head`, `base[]`, `commits`, `files`, `left_out[]`, `stays` (`stashes`, `other_commits`, `staged_differs`, `line_ends`, `hidden[]`), `remote_kept` (whether the address of `origin` travels), `bytes`, `expires`; `pack` adds `file`; `send` adds `receipt` and the fields of `confirm` |
| `accept` | First `listening`, the address. Then one object for every workspace, as for `unpack` |
| `unpack` | `folder`, `pack_id`, `from`, `from_label`, `repo`, `branch`, `head`, `files`, `left_out[]`, `receipt`; with `--teleport-receipt` also `receipt_file` (empty when it could not be written) |
| `confirm` | `pack_id`, `state` (`moved` or `changed`), `folder` (the old copy), `note` (the file that says where it went), `why` |
| `status` | `workspaces[]`: `pack_id`, `way` (`out`, `in`), `state`, `peer`, `folder`, `branch`, `head`, `made`, `expires`, `note`, `receipt` and two checksums |
| refused | `ok: false`, `message`, `word` ([what each word means](../features/teleport-workspace.md#7-troubleshooting)); `findings[]` (`path`, `line`, `kind`, `commit`, `name`) with `secret`. The key itself is never printed (CWE-532) |

The states: `packed` (left here, no receipt yet), `moved`, `changed` (it arrived, but something changed here meanwhile, so the old
copy is not marked), `unpacking`, `unpacked`.

| Exit code | Meaning |
|---|---|
| `0` | Done. Also when the workspace arrived and the old copy changed meanwhile (`"state": "changed"`), and when `accept` was stopped |
| `1` | Refused, unreachable, or not confirmed. No workspace was made. After a lost answer to `send` it may be there all the same; the message says so |
| `2` | A bad argument, key, config or log. Nothing was done |

`accept` writes one audit line per decision to stderr: the time, the beginning of the device key, and fixed words.

| Line | Meaning |
|---|---|
| `2026-12-22T16:19:33Z teleport audit: from=<12 hex> arrived pack=<8 hex>` | A workspace is in its folder |
| `<time> teleport audit: from=<12 hex> refused word=<word> pack=<8 hex>` | It was refused; without `pack=` when it was refused before the pack was read |
| `<time> teleport audit: from=unknown refused word=no_session` | Something connected that proved no device key: another program, a port scan, an old version |

## Examples

The examples keep the identity key and the fleet log in `~/.p2pnode`.

```bash
# Basic: what did I send and receive?
p2pnode --teleport-op status --fleet-log ~/.p2pnode/fleet.json

# Common, desktop: take one workspace, then stop. Next to it runs
#   p2preach serve ... --port-forward-ports 7947   (docs/features/teleport-workspace.md, section 4)
p2pnode --teleport-op accept --teleport-accept on --teleport-into ~/workspaces --teleport-listen 127.0.0.1:7947 \
        --teleport-clone ~/src/shop --teleport-once \
        --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

# Common, laptop: send it. Next to it runs p2preach forward ... --remote-port 7947
p2pnode --teleport-op send --teleport-from ~/src/shop --teleport-to <desktop device id> --teleport-peer 127.0.0.1:7947 \
        --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

# As a file: write it, leave the notes and the build folder here.
p2pnode --teleport-op pack --teleport-from ~/src/shop --teleport-to <desktop device id> --teleport-base origin/main \
        --teleport-leave-out notes.txt --teleport-leave-out build/ --teleport-file /media/usb/shop.teleport \
        --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

# On the desktop: make it, under another name, and write the receipt.
p2pnode --teleport-op unpack --teleport-file /media/usb/shop.teleport --teleport-into ~/workspaces --teleport-name shop-laptop \
        --teleport-clone ~/src/shop --teleport-receipt /media/usb/receipt.json \
        --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

# Back on the laptop: mark the old copy as moved.
p2pnode --teleport-op confirm --teleport-receipt /media/usb/receipt.json \
        --fleet-key ~/.p2pnode/identity.key --fleet-log ~/.p2pnode/fleet.json

# Advanced: the answer to "send" got lost. On the desktop, write the receipt again; then confirm on the laptop.
p2pnode --teleport-op status --teleport-pack 14cdf16d --teleport-receipt receipt.json --fleet-log ~/.p2pnode/fleet.json
```

## Troubleshooting

[The refusal words](../features/teleport-workspace.md#7-troubleshooting) are on the feature page. Messages about the arguments:

| Message | Cause and fix |
|---|---|
| `"no" belongs to no argument` | A switch such as `--teleport-yes` takes no value: leave it out if you want to be asked |
| `send takes no --teleport-base` | The other machine says itself what it has: name its clone there with `--teleport-clone` |
| `this machine takes no workspaces: --teleport-accept is off` | Start the inbox with `--teleport-accept on` |
| `--teleport-to is no device of this fleet` | Copy the id from `p2pnode --fleet-op devices`. A label is not enough. If the machine is new, run `p2pnode --fleet-op sync` first |
| `the --fleet-log file does not exist: run p2pnode --fleet-op sync first` | This machine has no copy of the fleet log yet |
| `the identity key file does not exist` | Check the path. This command never makes a key |
| `--teleport-listen must be a free loopback address` | Another program has the port, or the address is not `127.0.0.1` or `::1` |
| `the receipt file could not be created (it must not exist yet)` | The workspace is there all the same. Write the receipt again with `status` |
| `git 2.25 is too old: 2.32 or newer is needed` | Update git |
