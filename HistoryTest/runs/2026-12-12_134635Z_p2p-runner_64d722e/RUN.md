# 2026-12-12_134635Z_p2p-runner_64d722e — p2p.py --backend gpu compose override (docker faked), PRC-A-14

- **Date (UTC) / duration:** 2026-12-12T13:46:35Z / 0.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 64d722efc36dad10cf36b3cd3f220354c48bff89 (plus uncommitted changes) / not recorded
- **Area / components under test:** p2p-runner (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of scripts/p2p.py docker-p2p --backend gpu: generated Compose reservation, bounds, refusals, cleanup; docker is faked, no GPU touched

## How it was run

python3 -m unittest scripts.test_p2p_runner

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 62, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `64d722efc36d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134635Z_p2p-runner_64d722e`
