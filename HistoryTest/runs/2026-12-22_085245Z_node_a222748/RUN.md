# 2026-12-22_085245Z_node_a222748 — sharepkg with the race detector after the test was shortened (DST-10a)

- **Date (UTC) / duration:** 2026-12-22T08:52:45Z / 8.2 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** a2227486c3e2384a1553318bd42505c3fcbb538d / not recorded
- **Area / components under test:** node (unit test)
- **Machine:** cloud container

## What was tested and why

Rust-signed distillation records verify in Go; edited, replayed, downgraded and rule-breaking records are refused. Same tests as the run before, race detector on

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 8.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a2227486c3e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_085245Z_node_a222748`
