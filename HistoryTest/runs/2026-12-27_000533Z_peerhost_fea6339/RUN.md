# 2026-12-27_000533Z_peerhost_fea6339 — Shared page leak check run 30 times

- **Date (UTC) / duration:** 2026-12-27T00:05:33Z / 7.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** fea6339401cb6eabe104ee385ac336029356bb8e / claude/project-thread-teq3go
- **Area / components under test:** peerhost (unit test)
- **Machine:** cloud container

## What was tested and why

The check that providers hold no readable text, after it stopped counting chance matches inside base64

## How it was run

go test -count=30

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 7.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fea6339401cb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_000533Z_peerhost_fea6339`
