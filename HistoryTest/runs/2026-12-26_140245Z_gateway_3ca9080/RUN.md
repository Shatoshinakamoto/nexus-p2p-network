# 2026-12-26_140245Z_gateway_3ca9080 — Bucket routes of the gateway with the race detector

- **Date (UTC) / duration:** 2026-12-26T14:02:45Z / 45.3 s
- **Requested by / task or thread:** A-10-decentralized-services
- **Commit / branch / PR:** 3ca9080fc4f2d001b349938169a83875caeead40 / 815
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

DSV-04, 06: ownership, active content, links, tus uploads, admin, settings

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 112, failed 0, skipped 0 (tests); exit code 0; duration 45.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3ca9080fc4f2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140245Z_gateway_3ca9080`
