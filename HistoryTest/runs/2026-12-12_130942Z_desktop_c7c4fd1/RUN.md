# 2026-12-12_130942Z_desktop_c7c4fd1 — Desktop ui-smoke: Connectivity LAN badge and reach mode row (PRC-B-38)

- **Date (UTC) / duration:** 2026-12-12T13:09:42Z / 37.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c7c4fd17 / not recorded
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

npm run build, then node tests/ui-smoke.mjs against the mocked IPC: whole smoke, incl. the new checks for 'LAN (direct, QUIC)', 'Public address only' and the turned-off setting names

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 37.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c7c4fd17` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130942Z_desktop_c7c4fd1`
