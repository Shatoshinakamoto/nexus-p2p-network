# 2027-01-02_133228Z_dsv14-35_b99f050 — Own domains (DSV-14) and canvas PNG (DSV-35)

- **Date (UTC) / duration:** 2027-01-02T13:32:28Z / 78.6 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b99f050cd7b437cdd2062317288787db634894d9 / claude/project-thread-teq3go
- **Area / components under test:** dsv14-35 (unit test)
- **Machine:** cloud container

## What was tested and why

All Go node packages (vet, test) and the desktop app unit tests and core pages tests

## How it was run

go vet/test ./... in P2P-AI-Nodes/Go; npm test in P2P-AI-Desktop/app; cargo test pages in core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 162, failed 0, skipped 11 (packages); exit code 0; duration 78.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b99f050cd7b4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_133228Z_dsv14-35_b99f050`
