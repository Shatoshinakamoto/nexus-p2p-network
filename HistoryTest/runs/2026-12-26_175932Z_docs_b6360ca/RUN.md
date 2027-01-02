# 2026-12-26_175932Z_docs_b6360ca — Script checks of the workflow, and the Go nodes build

- **Date (UTC) / duration:** 2026-12-26T17:59:32Z / 12.2 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** b6360caec402c73433eedf04641ff1efee1bd05a / claude/project-thread-1v2ag8
- **Area / components under test:** docs (other test)
- **Machine:** cloud container

## What was tested and why

CSH-37, 51, 53; run 175223Z compared with an outdated nexus-engine checkout

## How it was run

commands of ci-cd.yml

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 0 (tests); exit code 0; duration 12.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see .github/workflows/ci-cd.yml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_175932Z_docs_b6360ca`
