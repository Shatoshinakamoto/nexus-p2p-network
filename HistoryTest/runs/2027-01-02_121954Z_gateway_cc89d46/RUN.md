# 2027-01-02_121954Z_gateway_cc89d46 — SHP-N9 gateway Go tests (whole module)

- **Date (UTC) / duration:** 2027-01-02T12:19:54Z / 268.7 s
- **Requested by / task or thread:** SHP-N9
- **Commit / branch / PR:** cc89d466957292c3e251d0a0906cf211e816dff0 / claude/shp-n9
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Remote control tests incl. hostile input, plus the whole gateway module for regressions.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 121, failed 0, skipped 5 (packages); exit code 0; duration 268.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cc89d4669572` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_121954Z_gateway_cc89d46`
