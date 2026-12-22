# p2phands

Remote hands from a terminal: create keys, run a provider (a body that offers a capability), or act as a requester
(sign a scope, submit it, send heartbeats). Rows EMB-43 and ENW-6 of
[EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md); feature page
[embodied-hands.md](../features/embodied-hands.md). Source: `P2P-AI-Nodes/Go/cmd/p2phands/main.go`.

## Synopsis

```
p2phands keygen  --out FILE
p2phands node-id --node-key FILE
p2phands serve   --node-key FILE --apps LIST [--capability C] [--sandboxes LIST] [--os LABEL] [--requesters LIST]
                 [--executor dry --steps FILE | --executor exec --exec PROGRAM [--exec-arg A]...] [--once] [--allow-http]
                 [--yield-idle-s N] [--presence-file PATH] [--yield-wait-s N] [--executor-score FILE]
p2phands request --requester-key FILE --provider hp_... --node HEX --apps LIST [--capability C] [--intents LIST]
                 [--max-reversibility undoable|compensable] [--sandbox S] [--max-steps N] [--lease S] [--valid MIN]
                 [--pack pk_... --skill NAME] [--beat S] [--stop-beats-after S] [--allow-http]
                 [--min-score BENCHMARK:LIMIT]
```

Privileges: an ordinary user. Never run it as root or Administrator: the executor program runs with the same rights.

## Environment

| Variable | Meaning |
|---|---|
| `P2P_HANDS_GATEWAY` | gateway base URL; `https://` (plain `http://` only with `--allow-http`) |
| `P2P_HANDS_KEY_FILE` | file with the gateway API key; refused when group/other can read it (not checked on Windows) |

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
| `--executor` | word | `dry` | `dry`: gate the steps in `--steps` and do nothing else; `exec`: run `--exec` per task |
| `--steps` | path | empty | dry: JSON list of `{intent, app, reversibility, handles}` |
| `--exec` | path | none | exec: absolute path of the executor program (no shell) |
| `--exec-arg` | string | none | exec: one argument (repeat the flag for more) |
| `--once` | bool | false | handle the tasks of one poll (25 s), stop the registration and exit |
| `--yield-idle-s` | whole number | 0 (off) | people first (ENW-20): 5 to 3600. While the last keyboard or mouse input is newer than this many seconds, refuse and stop remote tasks with `owner_present`. Windows only (refused at start elsewhere). Reads a tick count, never what was typed. If the reading fails mid-run the person counts as present |
| `--yield-wait-s` | whole number | 0 (off) | yield and resume (ENW-31): 5 to 600. A running task pauses up to this many seconds in total while the person is there, then resumes after the executor re-reads the screen; 0 stops at once. Needs `--yield-idle-s` or `--presence-file`. Security: after a pause every gate check runs again, so a pause never extends the requester's lease or scope |
| `--executor-score` | path | empty (off) | ENW-22: a benchmark host bundle (`p2pbench host-card --node-id $(p2phands node-id ...)`) for the model the executor falls back to. Verified for this node before it is sent; refused at start if it was made for another node id. Holds signed public records only. The gateway needs `GATEWAY_BENCH_HOSTS=on` |
| `--presence-file` | absolute path | empty (off) | people first: while this file exists, refuse and stop remote tasks. Only its existence is tested; it is never read. Any OS. Either switch being true is enough |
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
| `--beat` | int | 15 | seconds between heartbeats and status reads (keep it well under `--lease`) |
| `--stop-beats-after` | int | 0 | dead-man test: stop heartbeats after this many seconds |
| `--min-score` | `BENCHMARK:LIMIT` | empty | ENW-22: only accept a body whose executor model has a confirmed score, e.g. `gsm8k:0.7` (a maximum for benchmarks where lower is better). 409 `score_not_met` otherwise |
| `--allow-http` | bool | false | **INSECURE, DEV ONLY** |

`p2phands node-id --node-key FILE` prints the 40-hex id a benchmark host bundle names for this hands node (the
first 20 bytes of SHA-256 of the node's public key). Only public values are printed.

## Exit codes and output

0 done; 1 runtime failure or the task ended other than `done`; 2 bad usage or configuration. Output is plain lines
(provider id, task id, status lines); keys and seeds are never printed.

## Examples

```sh
p2phands keygen --out ~/.p2p/node.seed            # prints the node public key
P2P_HANDS_GATEWAY=https://gw.example.org P2P_HANDS_KEY_FILE=~/.p2p/gw.key \
  p2phands serve --node-key ~/.p2p/node.seed --apps notepad --sandboxes vm --os windows:11 --executor dry --steps steps.json
P2P_HANDS_GATEWAY=https://gw.example.org P2P_HANDS_KEY_FILE=~/.p2p/req.key \
  p2phands request --requester-key ~/.p2p/req.seed --provider hp_0123456789abcdef --node <node hex> --apps notepad --intents navigate,click
```

Smoke test on a developer machine: `bash scripts/embodied_hands_smoke.sh` (local gateway, dry run to done, exec run
stopped by the dead-man lease).
