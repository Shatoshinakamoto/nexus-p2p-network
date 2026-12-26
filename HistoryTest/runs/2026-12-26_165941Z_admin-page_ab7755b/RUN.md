# 2026-12-26_165941Z_admin-page_ab7755b — Gateway admin pages used by picking and by typing

- **Date (UTC) / duration:** 2026-12-26T16:59:41Z / 8.9 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** ab7755b005effcc3972d8ed58c9a503923b8ff27 / not recorded
- **Area / components under test:** admin-page (other test)
- **Machine:** cloud container

## What was tested and why

Both real gateways, /admin in headless Chromium, light at 1280 px and dark at 390 px

## How it was run

scripts/admin_pickers_check.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ab7755b005ef` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_165941Z_admin-page_ab7755b`
