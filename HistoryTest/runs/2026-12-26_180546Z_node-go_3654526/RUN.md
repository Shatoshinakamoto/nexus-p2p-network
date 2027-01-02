# 2026-12-26_180546Z_node-go_3654526 — Offline lab with main's coverage report and the audit catalogue together

- **Date (UTC) / duration:** 2026-12-26T18:05:46Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3654526e665afe5ab47d362114cf0b57ab9d0bd7 / PR-821
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Node module on the merged state; the lab's conflicting changes were joined by hand.

## How it was run

go vet, go test -race ./...

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All packages with tests pass.

passed 41, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `3654526e665a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/m-Nodes.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180546Z_node-go_3654526`
