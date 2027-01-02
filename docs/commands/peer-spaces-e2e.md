# `scripts/peer_spaces_e2e.py` — end-to-end check of workspaces

## Purpose and privileges

Starts a real gateway, node and compose broker on this machine and then acts as a caller who knows only the gateway
([features/peer-spaces.md](../features/peer-spaces.md)). It needs access to a Linux Docker engine's socket, which is
root-equivalent, so run it on a test machine. TEST ONLY; not shipped.

## Synopsis

```text
python3 scripts/peer_spaces_e2e.py [--image IMAGE] [--vm-image IMAGE] [--isolation container|gvisor|vm] [--bin-dir FOLDER] [--docker-socket PATH] [--web] [--keep]
```

## Options

| Option | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `--image` | image name | `node:22-alpine` | Image with Node.js for the test project; pulled when missing | Pulled from its registry |
| `--vm-image` | local image | empty | Also boots a kernel in a virtual machine (`docker build -t p2p-space-vm:1 -f deploy/vm/Dockerfile deploy/vm`). Empty: this check is left out and says so | None |
| `--isolation` | `container`, `gvisor`, `vm` | `container` | Runs every workspace under this isolation. `gvisor` needs the runtime `runsc` in the engine, registered with `--overlay2=none` | None |
| `--bin-dir` | folder | builds them | Folder with `gateway`, `p2pnode` and `p2pcompose` | Use only binaries you built |
| `--docker-socket` | path | `/var/run/docker.sock` | The engine's socket | Root-equivalent |
| `--web` | none | off | Also starts the website and uses its Workspaces page in Chromium (`tests/live/spaces.spec.ts`). First run `npm ci` and `npm run build` in `P2P-AI-Web/TypeScript` | On loopback only |
| `--keep` | none | off | Keeps the work folder with the logs and prints its path | Holds the run's random keys; delete it afterwards |
| `-h`, `--help` | none | | Prints the help | None |

## What it checks

Offers; refusal without a key and for another person's workspace; opening; upload of a project; commands, exit codes and
time limits; no network and no path of the host inside; a preview through its ticket, the ticket's second use, cookies;
freezing; a saved copy and a workspace made from it; joined workspaces; a Compose project; clean-up, so that nothing with
the broker's label is left; and that the gateway's log holds no command and no key.

## Environment variables, exit codes, output

Reads `PATH`; with `--web` also `PW_CHROMIUM_PATH` (a Chromium that is already installed). One line per check (`ok`,
`FAIL`), then a count. Exit 0: all passed; 1: one failed; 2: it could not run.

## Examples

```bash
python3 scripts/peer_spaces_e2e.py
python3 scripts/peer_spaces_e2e.py --vm-image p2p-space-vm:1 --keep
PW_CHROMIUM_PATH=/opt/pw-browsers/chromium python3 scripts/peer_spaces_e2e.py --web
```
