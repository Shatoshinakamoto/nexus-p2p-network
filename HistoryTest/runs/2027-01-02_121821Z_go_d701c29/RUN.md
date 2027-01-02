# 2027-01-02_121821Z_go_d701c29 — PR 821 after a merge of main on 2027-01-02: Go vet and tests of nodes, gateway, clients; desktop format

- **Date (UTC) / duration:** 2027-01-02T12:18:21Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d701c299709d057856c26a0b160f211e237e5b12 / 821
- **Area / components under test:** go (integration test)
- **Machine:** cloud container

## What was tested and why

The merge of main into the audits branch. Conflicts were only in the changelog, security log and test history, all kept both sides.

## How it was run

go vet and go test (no race detector this time) in the three Go modules; cargo fmt --check in the desktop app; setup_bundle.py check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 171, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All packages listed ok, every module exit 0, format check exit 0.

## How to reproduce

Check out commit `d701c299709d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net.out`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_121821Z_go_d701c29`
