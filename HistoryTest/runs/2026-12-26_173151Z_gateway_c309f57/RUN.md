# 2026-12-26_173151Z_gateway_c309f57 — Hub accepts collections; packs take no votes

- **Date (UTC) / duration:** 2026-12-26T17:31:51Z / 27.6 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** c309f57a5276466fa3159368260f6fe0ef22f763 / claude/project-thread-1v2ag8
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

sharepkg and the gateway hub after the merge with main (CSH-37, CSH-53)

## How it was run

go vet and go test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 195, failed 0, skipped 0 (tests); exit code 0; duration 27.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

go test ./sharepkg; go test ./internal/gateway -run 'Hub|Sweep|Commons|Embodied'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173151Z_gateway_c309f57`
