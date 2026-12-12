# 2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1 — Pack v2 reader + commons checks, consensus (ENW-3/EMB-45), owner bodies (ENW-9); full gateway suite

- **Date (UTC) / duration:** 2026-12-12T19:27:53Z / 191.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 213e3e1fab1c501183e16992290e10d3c66d4864 / not recorded
- **Area / components under test:** embodied-v2-consensus-body (unit test)
- **Machine:** cloud container

## What was tested and why

Go pack-v2 reader against the Rust vector, consent and recipe value checks, fp filter, consensus endpoint, body signals e2e; whole gateway for regressions

## How it was run

bash /tmp/enwv2.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 118, failed 0, skipped 0 (tests); exit code 0; duration 191.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `213e3e1fab1c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1`
