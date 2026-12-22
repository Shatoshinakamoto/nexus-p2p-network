# 2026-12-22_091734Z_reach_dea5875 — SHP-N4 signed relay directory: CI replay of both Go modules on newest main

- **Date (UTC) / duration:** 2026-12-22T09:17:34Z / 523.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dea58752c088f4e0de19669ec982c04903069a50 / not recorded
- **Area / components under test:** reach (integration test)
- **Machine:** cloud container

## What was tested and why

SHP-N4 and the agent guardrail race fix after rebasing onto newer Go changes on main.

## How it was run

gofmt, vet, go test -race -count=1 ./..., build and govulncheck v1.9.0 with Go 1.27.5 in both Go modules, then the API-docs and DCO checks. Commits named in the notes of runs 2026-12-22_085331Z and 091010Z are the same changes before this rebase.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 15 (packages); exit code 0; duration 523.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash artifacts/replay.sh from the repository root

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091734Z_reach_dea5875`
