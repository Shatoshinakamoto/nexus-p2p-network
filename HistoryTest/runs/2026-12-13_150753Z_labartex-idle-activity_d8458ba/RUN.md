# 2026-12-13_150753Z_labartex-idle-activity_d8458ba — ARTEX idle-settle keyed on real model-call activity (regression fix)

- **Date (UTC) / duration:** 2026-12-13T15:07:53Z / 0.5 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** d8458bad2ba91ee93b7c46065bc99bebc06795d9 / 720
- **Area / components under test:** labartex-idle-activity (unit test)
- **Machine:** cloud container

## What was tested and why

Cloud unit verification of the idle-settle regression fix: the idle timer measures bridge model-call activity (not ARTEX status text) and never settles while a call is in flight or queued; idle-settle is disabled without an activity probe. Also the end-to-end P2P_LAB_ARTEX_IDLE_GRACE_S knob.

## How it was run

go test for the changed packages in the nodes Go module; cloud container, no GPU. Full container e2e with gpt-oss:20b is the merge gate and runs on the PC.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d8458bad2ba9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_150753Z_labartex-idle-activity_d8458ba`
