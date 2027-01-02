# p2phands

Remote hands from a terminal: create keys, run a provider (a body that offers a capability), or act as a requester
(sign a scope, submit it, send heartbeats). Also signals between your own machines (`signal`, `listen`), which need no
provider. Rows EMB-43, ENW-6 and ENW-26 of [EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md); feature pages
[embodied-hands.md](../features/embodied-hands.md) and [embodied-body.md](../features/embodied-body.md) (signals).
Source: `P2P-AI-Nodes/Go/cmd/p2phands/main.go`, `signals.go`.

## Synopsis

```
p2phands keygen  --out FILE
p2phands node-id --node-key FILE
p2phands serve   --node-key FILE --apps LIST [--capability C] [--sandboxes LIST] [--os LABEL] [--requesters LIST]
                 [--fleet-log FILE --fleet-id ID [--fleet-label L]]
                 [--executor dry --steps FILE [--dry-step-s N] | --executor exec --exec PROGRAM [--exec-arg A]...]
                 [--once] [--offer-s N] [--allow-http]
                 [--yield-idle-s N] [--presence-file PATH] [--yield-wait-s N] [--executor-score FILE]
                 [--revocations URL|FILE --revocations-key HEX[,HEX] [--revocations-max-age-s N]]
p2phands request --requester-key FILE --provider hp_... --node HEX --apps LIST [--capability C] [--intents LIST]
                 [--max-reversibility undoable|compensable] [--sandbox S] [--max-steps N] [--lease S] [--valid MIN]
                 [--pack pk_... --skill NAME] [--beat S] [--stop-beats-after S] [--allow-http]
                 [--min-score BENCHMARK:LIMIT]
p2phands signal  --node-key FILE --fleet-log FILE --fleet-id ID [--fleet-label L] --event WORD [--ref HEX64]
                 [--allow-http]
p2phands listen  --node-key FILE --fleet-log FILE --fleet-id ID [--fleet-label L] [--every S] [--once]
                 [--allow-http]
```

Privileges: an ordinary user. Never run it as root or Administrator: the executor program runs with the same rights.

## Environment

| Variable | Meaning |
|---|---|
| `P2P_HANDS_GATEWAY` | gateway base URL; `https://` (plain `http://` only with `--allow-http`) |
| `P2P_HANDS_KEY_FILE` | file with the gateway API key; refused when group/other can read it (not checked on Windows) |

**Limits file:** this program follows the computer's [limits file](../configuration/lend-limits.md) (`P2P_LEND_LIMITS`), row DSV-72. `serve` gives way as if you sat at the computer: new tasks
are refused and a running one stops before its next step. The kind is `sandbox`.

## keygen

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--out` | path | required | new file for a random Ed25519 seed (64 hex, mode 0600); an existing file is never overwritten. Prints the public key. |

## serve (provider)

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--node-key` | path | required | node seed file (keygen); its public key is the node key scopes must name |
| `--capability` | word | `desktop.app` | one capability from the `embodiedscope` menu |
| `--apps` | list | required | app ids the owner allows (comma-separated) |
| `--sandboxes` | list | `vm` | sandbox kinds this machine provides (`vm`, `overlay`, `container`, `device_envelope`) |
| `--os` | label | `windows` | OS label for the directory, e.g. `windows:11` |
| `--requesters` | list | empty | when set, only these requester public keys are admitted |
| `--fleet-log` | path | none | take tasks only from the machines on this device list (ENW-37): this machine's own copy, kept by `p2pnode --fleet-op keep --fleet-log`. Needs `--fleet-id`. Security: recommended when only your own machines should use this one. Read again for every task and every step, so a removed machine is refused or stopped; an unusable list allows nobody. `--node-key` must be this machine's identity key |
| `--fleet-id` | 64 hex | none | the fleet the list must belong to. Security: required with `--fleet-log`, so a swapped or deleted file never becomes another list |
| `--fleet-label` | word | none | with `--fleet-log`: only machines with this label (`work`, `personal`, `home`, `lab`, `server`, `mobile`, `shared`) |
| `--executor` | word | `dry` | `dry`: gate the steps in `--steps` and do nothing else; `exec`: run `--exec` per task |
| `--steps` | path | empty | dry: JSON list of `{intent, app, reversibility, handles}` |
| `--dry-step-s` | whole number | 1 | dry: seconds to wait after each allowed step, 0 to 600. Nothing is done in that time; a long wait makes a slow task for tests (one that can be interrupted by hand, or that outlasts a lease). The wait ends when `serve` is stopped. No security effect: the dry executor never touches the machine |
| `--exec` | path | none | exec: absolute path of the executor program (no shell) |
| `--exec-arg` | string | none | exec: one argument (repeat the flag for more) |
| `--once` | bool | false | handle the tasks of one poll (25 s), stop the registration and exit |
| `--offer-s` | whole number | 7200 | how long the body is offered, 60 to 28800 seconds (8 hours). `serve` ends with exit code 0 and the line "the offer has ended" when the time is over; run it again to offer the body again. Security: an offer always has an end its owner chose, and nothing extends it (not a reconnect either) |
| `--yield-idle-s` | whole number | 0 (off) | people first (ENW-20): 5 to 3600. While the last keyboard or mouse input is newer than this many seconds, refuse and stop remote tasks with `owner_present`. Windows only (refused at start elsewhere). Reads a tick count, never what was typed. If the reading fails mid-run the person counts as present |
| `--yield-wait-s` | whole number | 0 (off) | yield and resume (ENW-31): 5 to 600. A running task pauses up to this many seconds in total while the person is there, then resumes after the executor re-reads the screen; 0 stops at once. Needs `--yield-idle-s` or `--presence-file`. Security: after a pause every gate check runs again, so a pause never extends the requester's lease or scope |
| `--executor-score` | path | empty (off) | ENW-22: a benchmark host bundle (`p2pbench host-card --node-id $(p2phands node-id ...)`) for the model the executor falls back to. Verified for this node before it is sent; refused at start if it was made for another node id. Holds signed public records only. The gateway needs `GATEWAY_BENCH_HOSTS=on` |
| `--presence-file` | absolute path | empty (off) | people first: while this file exists, refuse and stop remote tasks. Only its existence is tested; it is never read. Any OS. Either switch being true is enough |
| `--revocations` | https URL or absolute file path | empty (off) | the master's signed list of withdrawn scopes and requester keys. The private master gateway serves it at `/v1/embodied/revocations` when its operator turns that on. No program in this repository writes or serves such a list, so ask your master's operator for the address and the key, or build your own with [`embodiedscope.SignRevocations`](../features/embodied-remote-hands-scope.md). With it every task needs a fresh list: `serve` does not start without a first one, reads it again twelve times per `--revocations-max-age-s`, refuses an older list than the one it has (CWE-294) and answers `revocations_stale` when no fresh one can be had (fail closed, CWE-636). Without it a note on stderr says that a withdrawn key or scope stays valid until it expires. **Recommended** |
| `--revocations-key` | hex list | required with `--revocations` | the master's Ed25519 public keys; a list signed by any other key is refused (CWE-347) |
| `--revocations-max-age-s` | whole number | 3600 | 60 to 86400: how old the newest list may be |
| `--allow-http` | bool | false | **INSECURE, DEV ONLY**: allow a plain-http gateway (loopback tests) |

Executor line protocol (`--executor exec`): the program reads one line `{"task_id", "pack", "skill", "scope"}`; for
each step it is about to take it writes `{"step": {"intent": ..., "app": ..., "reversibility": "undoable|compensable",
"handles": [...]}}` and waits for `{"ok": true}` or `{"ok": false, "error": "<word>"}`; it ends with
`{"done": true, "receipt_digest": "<64 hex>"}`. It must act only after `{"ok": true}` and stop on any refusal, with one exception when
`--yield-wait-s` is set: `{"ok": false, "error": "resync", "resync": true}` means the task was paused while the
person used the machine and the step was not admitted. The program re-reads the screen and sends its next step
line (the same step or another), or exits; exiting is reported as `stopped` / `owner_present`.
The `receipt_digest` must be the digest of the receipt written for this run. A gateway lets one receipt count for one
task only: when the program hands back a digest that already counts for another task, the done report is refused and
the task is closed as `stopped` / `receipt_reused` (ENW-27, [embodied-trust.md](../features/embodied-trust.md)).

### Long tasks, pauses and reconnects

While a task runs, `serve` reads it from the gateway between the steps as well (every third of the lease, 30 s at
most). That read is the provider's sign of life, keeps the lease following the requester's heartbeats through a
slow step or a pause, and ends a paused task at once when the requester cancels, goes silent or the scope ends.
Before 2026-12-22 a task longer than 90 s was lost as `provider_gone` and a pause longer than the lease ended as
`lease_lapsed` (PC check ENW-PC-5).

A gateway drops a provider that showed no sign of life for 90 s (the machine slept, the network was down) and
forgets every provider when it restarts. `serve` then registers again after a second, for the rest of `--offer-s`,
and prints `registered again as hp_...`. The provider id has changed: requesters find the new one with
`GET /v1/embodied/bodies`.

`serve` ends when the offer is over (by its own clock, between two tasks), on Ctrl-C and on the stop signal of a
service manager (SIGTERM; on Windows also when its console window is closed, at logoff and at shutdown). Each time
it removes its registration, so the body leaves the directory at once. A `serve` that is killed outright stays
listed until the gateway drops it after 90 s, and until then counts against the two providers a key may have.

## request (requester)

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--requester-key` | path | required | requester seed file (keygen); signs the scope |
| `--provider` | id | required | `hp_...` from `GET /v1/embodied/bodies` |
| `--node` | hex | required | the provider's node public key |
| `--apps` | list | required | apps the task may touch |
| `--intents` | list | `navigate,click,read` | intents from the menu (there is no pay/send/delete intent) |
| `--max-reversibility` | word | `undoable` | `undoable` or `compensable` |
| `--sandbox` | word | `vm` | sandbox kind |
| `--max-steps` | int | 20 | step budget 1-200 |
| `--lease` | int | 60 | lease seconds 10-600 |
| `--valid` | int | 10 | scope validity, minutes 1-30 |
| `--pack`, `--skill` | ids | empty | optional commons skill to run (`pk_<32 hex>`, `a-z0-9_.-`) |
| `--beat` | int | 15 | seconds between heartbeats and status reads (keep it at or under a third of `--lease`: the provider reads the newest heartbeat every third of the lease) |
| `--stop-beats-after` | int | 0 | dead-man test: stop heartbeats after this many seconds |
| `--min-score` | `BENCHMARK:LIMIT` | empty | ENW-22: only accept a body whose executor model has a confirmed score, e.g. `gsm8k:0.7` (a maximum for benchmarks where lower is better). 409 `score_not_met` otherwise |
| `--allow-http` | bool | false | **INSECURE, DEV ONLY** |

`p2phands node-id --node-key FILE` prints the 40-hex id a benchmark host bundle names for this hands node (the
first 20 bytes of SHA-256 of the node's public key). Only public values are printed.

## signal and listen

An event on one of your machines reaches the others: "when the build finishes on the PC, tell me on the laptop". Which
machines are yours is said by your signed device list, the file that [`p2pnode --fleet-op`](p2pnode-fleet.md) keeps on
each machine. Nothing else has to be set up: no provider, no cert, no second enrolment. The gateway needs
`GATEWAY_EMBODIED_HANDS=on`. How it works and its limits: [embodied-body.md](../features/embodied-body.md).

Flags of both:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--node-key` | path | required | this machine's identity key file, the key the device list names: the `identity_key_file` of `node.json`. Same format as `keygen` writes. It signs and never leaves the machine |
| `--fleet-log` | path | required | this machine's own copy of the device list (`p2pnode --fleet-op keep --fleet-log`). Only read here, never written. Every op in it is verified each time it is read |
| `--fleet-id` | 64 hex | required | the id of your fleet (`p2pnode --fleet-op devices` prints it). Security: with it a deleted or swapped file can never become another person's list |
| `--fleet-label` | word | empty | only machines with this label: `work`, `personal`, `home`, `lab`, `server`, `mobile`, `shared` |
| `--allow-http` | bool | false | **INSECURE, DEV ONLY**: allow a plain-http gateway (loopback tests) |

`signal` only:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--event` | word | required | lowercase letters, digits, `_`, `.`, `-`, starting with a letter, at most 48 characters. The gateway can read it, so put nothing private in it |
| `--ref` | 64 hex | empty | what the event is about, for example the SHA-256 of a file |

`listen` only:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--every` | whole number | 15 | seconds between two looks at the gateway, 5 to 300 |
| `--once` | bool | false | look once, print what waits and exit. For a timer. Security: a program that ended has forgotten which signals it took; see `id` below |

`signal` prints `build.finished sent to 2 machine(s); the gateway keeps it for 10 minutes`. There is no notice of
delivery. `listen` prints one line of JSON for each signal, oldest first:

```
{"event":"build.finished","ref":"9f86...0a08","from":"534170d4c3b48e9fdc78dbe82750c7dec72c9bbf","label":"home","sent":"2026-12-22T15:04:05Z","age_s":4,"id":"5f0c...91d2"}
```

| Field | Meaning |
|---|---|
| `event`, `ref` | as sent; `ref` is left out when there is none |
| `from`, `label` | the device id and label of the sender, from this machine's own list; `label` is left out when it has none |
| `sent`, `age_s` | when it was sent by the sender's clock, and how many seconds ago that is by this machine's clock. Up to 12 minutes |
| `id` | one per signal. For a rule that must not run twice, remember it across restarts |

The fields hold only words, hex, labels and times from fixed lists, never text of the gateway or of another machine, so
a line cannot carry control characters or commands. `listen` starts no program: what happens on an event is your script.
Compare `event` with the words you expect and do not build a command from it.

If a look fails, `listen` says so once on stderr, tries again and says when it works again. It ends by itself only when
this machine is not on the list (exit 1), because a removed machine never comes back under the same key.

Both need the device list to be current. A machine that was removed is refused by the others once their own copies hold
the removal, so leave `p2pnode --fleet-op keep` running beside `listen`.

## Exit codes and output

0 done (for `serve` also: stopped with Ctrl-C or a stop signal, or the offer of `--offer-s` has ended; for `listen`:
stopped with Ctrl-C or a stop signal); 1 runtime failure or the task ended other than `done`; for `signal` and `listen`
also a device list that was refused, or without this machine or any other; 2 bad usage or configuration. Output is plain
lines (provider id, task id, status lines, "registered again as hp_..." after a reconnect) and the JSON lines of
`listen`; keys and seeds are never printed.

## Examples

```sh
p2phands keygen --out ~/.p2p/node.seed            # prints the node public key
P2P_HANDS_GATEWAY=https://gw.example.org P2P_HANDS_KEY_FILE=~/.p2p/gw.key \
  p2phands serve --node-key ~/.p2p/node.seed --apps notepad --sandboxes vm --os windows:11 --executor dry --steps steps.json
P2P_HANDS_GATEWAY=https://gw.example.org P2P_HANDS_KEY_FILE=~/.p2p/req.key \
  p2phands request --requester-key ~/.p2p/req.seed --provider hp_0123456789abcdef --node <node hex> --apps notepad --intents navigate,click
# Offer the body for a working day, give way to the person at the machine, and pause up to 5 minutes for them:
P2P_HANDS_GATEWAY=https://gw.example.org P2P_HANDS_KEY_FILE=~/.p2p/gw.key \
  p2phands serve --node-key ~/.p2p/node.seed --apps notepad --os windows:11 --executor exec --exec C:\\nexus\\uia-exec.exe \
    --offer-s 28800 --yield-idle-s 30 --yield-wait-s 300
```

Offer the desktop only to your own machines (ENW-37), and ask from another one of them:

```sh
p2phands serve --node-key ~/.p2p/identity.key --apps notepad --os linux --fleet-log ~/.p2p/fleet.json --fleet-id "$FLEET"
p2phands request --requester-key ~/.p2p/identity.key ...     # the key this machine has on the list, not a new one
```

Signals between your own machines. Each machine uses its own key file and its own copy of the list:

```sh
export P2P_HANDS_GATEWAY=https://gw.example.org P2P_HANDS_KEY_FILE=~/.p2p/gw.key
mine() { c="$1"; shift; p2phands "$c" --node-key ~/.p2p/identity.key --fleet-log ~/.p2p/fleet.json --fleet-id "$FLEET" "$@"; }
FLEET=<fleet id>
mine listen                                       # on the laptop
make all && mine signal --event build.finished    # on the PC
# Only your servers hear it, with the digest of the file it is about:
mine signal --fleet-label server --event backup.ready --ref "$(sha256sum backup.tar | cut -c1-64)"
# Act on an event. The script decides, not the sender; events older than a minute are ignored (jq reads the lines):
mine listen | while read -r line; do
  if [ "$(printf '%s' "$line" | jq -r 'select(.age_s < 60) | .event')" = build.finished ]; then notify-send "The build has finished"; fi
done
```

The same rule in PowerShell:

```powershell
p2phands listen --node-key identity.key --fleet-log fleet.json --fleet-id $Fleet | ForEach-Object {
  $s = $_ | ConvertFrom-Json
  if ($s.event -ceq 'build.finished' -and $s.age_s -lt 60) { Write-Host 'The build has finished' }
}
```

## Smoke tests

The scripts build the gateway and `p2phands` (the third also `p2pnode`), start a gateway on `127.0.0.1` and run the real
programs against it. They need `go`, `curl` and `python3`, no privileges, and run on Linux or macOS developer machines and in CI.
All keys are random per run, live in a `mktemp` folder (umask 077) that is removed on exit, and are never printed.
The gateway is reached over plain HTTP on the loopback address only (**INSECURE, DEV ONLY**).

| Script | What it proves | Time | Environment |
|---|---|---|---|
| `bash scripts/embodied_hands_smoke.sh` | a dry run to `done`; an exec run stopped by the dead-man lease | about 20 s | `EMBODIED_SMOKE_PORT` (default 18931) |
| `bash scripts/embodied_hands_long_smoke.sh` | ENW-PC-5: a 100 s task with steps 20 s apart and a 10 s lease ends `done`; a 25 s pause for the person resumes; a silent requester ends a paused task with `lease_lapsed`; after a gateway restart the provider registers again and runs a task; a 60 s offer ends by itself | about 4 min | `EMBODIED_SMOKE_PORT` (default 18932) |
| `bash scripts/embodied_signals_smoke.sh` | ENW-26: three machines on one device list. `listen` and `signal` between them; each signal once; a stranger with a list of its own that names one of them is not heard; another fleet's id is refused; a removed machine is neither heard nor hears; Ctrl-C ends `listen` with exit code 0. ENW-37: `serve` with the device list runs a task of the laptop and refuses a stranger's, and the laptop's after its removal | about 15 s | `EMBODIED_SIGNALS_PORT` (default 18933) |

Exit code 0 when every case behaved as expected, 1 when one did not (the transcript says which).
