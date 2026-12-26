# 2026-12-26_143933Z_gateway_9e07525 — Gateway and Go client race tests: sections B to E of the fault list

- **Date (UTC) / duration:** 2026-12-26T14:39:33Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 9e07525fa1f649aff0e7cf3e42d991cdd3e25009 / claude/project-thread-asvsel
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Fixes for wrong or surprising behaviour, owner limits, licence rules and shared task boards.

## How it was run

go test -race, the gateway package in three parts side by side; go vet for Linux and Windows. The later commits up to the pull request change one test in the Go node's lab package, the Python node's copy of a tool file, and documents.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gateway 2,602 passed and 20 skipped; Go client 26 passed; 0 failed.

passed 2628, failed 0, skipped 20.

## Failures and analysis

None.

## Verdict: pass

All passed.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./...; cd P2P-AI-Clients/Go && go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/clients-go-tests.txt`: result file
- `results/gateway-go-tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143933Z_gateway_9e07525`
