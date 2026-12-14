# 2026-12-12_204056Z_scripts_50b1e7e — p2p.py --no-pull manifests-v2 lookup + smoke unknown-model check

- **Date (UTC) / duration:** 2026-12-12T20:40:56Z / 0.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 50b1e7e1bd196135a396df20f9c034e09e00ca5d / not recorded
- **Area / components under test:** scripts (unit test)
- **Machine:** cloud container

## What was tested and why

test_p2p_runner.py (NoPullSeedTests incl. manifests-v2 layout) + test_compose_smoke.py + py_compile deploy/smoke.py

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 87, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `50b1e7e1bd19` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_204056Z_scripts_50b1e7e`
