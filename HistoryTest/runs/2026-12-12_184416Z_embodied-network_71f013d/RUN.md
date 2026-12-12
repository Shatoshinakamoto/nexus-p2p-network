# 2026-12-12_184416Z_embodied-network_71f013d — Embodied network final cloud run (clean tree): EMB-43/44/47, ENW-1/2/4/6/7/8/12

- **Date (UTC) / duration:** 2026-12-12T18:44:16Z / 170.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 71f013d / not recorded
- **Area / components under test:** embodied-network (unit test)
- **Machine:** cloud container

## What was tested and why

go vet + full Go gateway suite; verbose TestEmbodiedFed/TestEmbodiedGaps/TestHands/TestCommons; node packages embodiedhands, embodiedpack (incl. ENW-12), embodiedscope (incl. master revocation vector), receiptlog

## How it was run

cloud Linux box, clean working tree at 71f013df, no edits during the run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 45, failed 0, skipped 0 (tests); exit code 0; duration 170.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `71f013d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_184416Z_embodied-network_71f013d`
