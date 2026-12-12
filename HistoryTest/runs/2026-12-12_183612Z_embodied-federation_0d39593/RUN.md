# 2026-12-12_183612Z_embodied-federation_0d39593 — ENW-1 commons federation: full gateway suite + embodied node packages

- **Date (UTC) / duration:** 2026-12-12T18:36:12Z / 193.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0d39593 / not recorded
- **Area / components under test:** embodied-federation (unit test)
- **Machine:** cloud container

## What was tested and why

Full Go gateway suite including TestEmbodiedFed* (end to end through a real hub with three members), TestHands*, TestCommons*, federation and experience tests; node packages embodiedhands, embodiedpack, embodiedscope, receiptlog

## How it was run

go vet + go test -count=1 on a cloud Linux box

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 193.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0d39593` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_183612Z_embodied-federation_0d39593`
