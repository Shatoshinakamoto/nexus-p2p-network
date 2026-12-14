# 2026-12-12_124356Z_node_b2e46d6 — PC: rerun of the two failed Go node tests, 5 times each

- **Date (UTC) / duration:** 2026-12-12T12:43:56Z / 10.3 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** b2e46d62e282cdd8910283c94bd2b7192a3e3bc1 / claude/project-thread-3srx2a
- **Area / components under test:** node (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Are TestPunchTCPPathWhenUDPBlocked and TestRunWritesReport (failed in 2026-12-12_124227Z_node_b2e46d6) repeatable on Windows?

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 5, skipped 0 (tests); exit code 1; duration 10.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `b2e46d62e282` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124356Z_node_b2e46d6`
