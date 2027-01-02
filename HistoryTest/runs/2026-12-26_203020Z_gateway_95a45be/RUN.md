# 2026-12-26_203020Z_gateway_95a45be — Check commands of a project, settings check, node messages, lab report

- **Date (UTC) / duration:** 2026-12-26T20:30:20Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 95a45be7a / third fault branch
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Changes to who may edit a project's check commands, the settings check, Go node messages, p2preach text and the p2plab report.

## How it was run

Gateway and Go node suites with -race, desktop core, script job, SAST gate locally.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gateway 2146 and 486, Go node 1894, desktop core 235. See summary.

passed 4761, failed 0, skipped 37.

## Failures and analysis

None.

## Verdict: pass

All pass on Linux. No Windows run for this commit yet; go vet for Windows is clean.

## How to reproduce

go test -race ./... in P2P-AI-Gateways/Go and P2P-AI-Nodes/Go

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast.log`: log of the run
- `logs/scripts.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_203020Z_gateway_95a45be`
