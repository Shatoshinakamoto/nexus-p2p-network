# 2026-12-22_124240Z_node_d8df32e — Whole node module at main d8df32e3, with the restored benchmark work (NBS-36) and the row-by-row answer gate (DST-14)

- **Date (UTC) / duration:** 2026-12-22T12:42:40Z / 85.2 s
- **Requested by / task or thread:** distillation thread, asked by the coordinator
- **Commit / branch / PR:** d8df32e3806486e2e5aed68fc969a9a74aca1cb6 / main
- **Area / components under test:** node (unit test)
- **Machine:** cloud container

## What was tested and why

The whole-module runs before pull request 762 merged were made while main lacked the benchmark work that pull request 761 had removed by mistake (restored by pull request 763). This run repeats go vet and the race tests of every package of the node module at a main that holds both.

## How it was run

go vet ./... and then go test -race -count=1 ./... in P2P-AI-Nodes/Go, Go 1.27.5, stop on first error.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 37, failed 0, skipped 8 (packages); exit code 0; duration 85.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go vet ./... && go test -race -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_124240Z_node_d8df32e`
