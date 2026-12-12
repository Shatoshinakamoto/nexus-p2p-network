# 2026-12-12_141817Z_gateway_08d93c5 — Post-merge gateway contributor + node attach tests

- **Date (UTC) / duration:** 2026-12-12T14:18:17Z / 39.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 08d93c539ba636ca2817cc68f77adc9450744158 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

after merging main (PRC-B-01a failover): TestContributor*, TestNodeAttach*, go vet

## How it was run

go vet ./internal/gateway && go test ./internal/gateway -run TestContributor|TestNodeAttach

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 39.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `08d93c539ba6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141817Z_gateway_08d93c5`
