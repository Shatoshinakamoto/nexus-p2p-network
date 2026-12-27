# 2026-12-26_165518Z_gateway_74c250e — Context pool vectors after a passing read error, and the lab's gosec test

- **Date (UTC) / duration:** 2026-12-26T16:55:18Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 74c250eb3 / PR 829
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

TestContextPoolEmbeddings was red once on Windows (main bbb5b7801) and TestRealToolsOffline is red where gosec is installed.

## How it was run

Each fault was shown with a failing test first; then the whole gateway package with -race, the lab package and the SAST gate.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See summary.

passed 2132, failed 0, skipped 18.

## Failures and analysis

None after the change. The Windows failure itself was not repeated here: the cause was found in the code (a read error of vectors.json was kept as 'no vectors' until the next build) and gives the same answer as the red run. That commit also lacked the Windows file handling of pull request 773.

## Verdict: pass

Both tests fail without the change and pass with it.

## How to reproduce

go test -race ./internal/gateway in P2P-AI-Gateways/Go; go test -race ./internal/lab in P2P-AI-Nodes/Go with gosec on PATH.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_165518Z_gateway_74c250e`
