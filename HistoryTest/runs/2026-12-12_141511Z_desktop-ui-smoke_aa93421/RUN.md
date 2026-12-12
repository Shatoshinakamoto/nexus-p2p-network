# 2026-12-12_141511Z_desktop-ui-smoke_aa93421 — Desktop UI smoke with contributor panel

- **Date (UTC) / duration:** 2026-12-12T14:15:11Z / 39.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aa934210b70cfb4604a1ad4a8169eeee77667429 / not recorded
- **Area / components under test:** desktop-ui-smoke (e2e test)
- **Machine:** cloud container

## What was tested and why

app/tests/ui-smoke.mjs incl. new Contribute this computer panel checks (mocked IPC)

## How it was run

npm run build; SMOKE_TIMEOUT_MS=5000 node tests/ui-smoke.mjs /tmp/smoke-shots

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 39.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aa934210b70c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141511Z_desktop-ui-smoke_aa93421`
