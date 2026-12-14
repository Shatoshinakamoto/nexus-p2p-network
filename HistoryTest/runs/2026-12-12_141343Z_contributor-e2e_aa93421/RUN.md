# 2026-12-12_141343Z_contributor-e2e_aa93421 — Desktop contributor path with real account service, gateway and p2pnode

- **Date (UTC) / duration:** 2026-12-12T14:13:43Z / 17.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aa934210b70cfb4604a1ad4a8169eeee77667429 / not recorded
- **Area / components under test:** contributor-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

PRC-B-31 desktop contributor screen: TOTP sign-in with contribute, p2pnode --contributor bind/status/unbind against the gateway node port, refusals, no secrets in logs

## How it was run

python3 scripts/contributor_desktop_e2e.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/contributor_desktop_e2e.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141343Z_contributor-e2e_aa93421`
