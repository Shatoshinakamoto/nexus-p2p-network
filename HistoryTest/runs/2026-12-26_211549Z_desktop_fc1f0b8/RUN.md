# 2026-12-26_211549Z_desktop_fc1f0b8 — Desktop browser check with the keyboard walk (UIX-27)

- **Date (UTC) / duration:** 2026-12-26T21:15:49Z / 68.3 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** fc1f0b8535e2c1dee1e8b5f8da9fe0aa38f14134 / not recorded
- **Area / components under test:** desktop (other test)
- **Machine:** cloud container

## What was tested and why

every page of both roles with the Tab key, and the other browser checks, light and dark

## How it was run

npm run build, then ui-smoke

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 68.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fc1f0b8535e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_211549Z_desktop_fc1f0b8`
