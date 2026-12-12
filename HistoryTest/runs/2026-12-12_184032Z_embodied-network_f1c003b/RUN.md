# 2026-12-12_184032Z_embodied-network_f1c003b — Embodied network final cloud run: ENW-1, ENW-2, ENW-6, ENW-12, EMB-43, EMB-47 (gateway + node packages)

- **Date (UTC) / duration:** 2026-12-12T18:40:32Z / 189.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f1c003b / not recorded
- **Area / components under test:** embodied-network (unit test)
- **Machine:** cloud container

## What was tested and why

Full Go gateway suite plus verbose TestEmbodiedFed/TestHands/TestCommons, and node packages embodiedhands, embodiedpack (incl. ENW-12 IrreversibleSkills), embodiedscope, receiptlog

## How it was run

go vet + go test -count=1 on a cloud Linux box, clean working tree at f1c003be

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (tests); exit code 0; duration 189.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f1c003b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_184032Z_embodied-network_f1c003b`
