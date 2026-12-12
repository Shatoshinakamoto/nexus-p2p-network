# 2026-12-12_125851Z_gateway_032ccd4 — PC: go test, Go gateway, after PR 721

- **Date (UTC) / duration:** 2026-12-12T12:58:51Z / 216.1 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 032ccd464c69b4b447aa27680e3afe8d55eaa31a / claude/project-thread-3srx2a
- **Area / components under test:** gateway (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Full Go gateway suite on Windows at main after the Windows test fixes

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 216.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `032ccd464c69` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_125851Z_gateway_032ccd4`
