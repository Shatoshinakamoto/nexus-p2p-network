# 2026-12-16_050726Z_capacity-model_3081b0d — PRC-G-24: D6 eta probe in capacity_model.py (eta, error, budget, table, CLI)

- **Date (UTC) / duration:** 2026-12-16T05:07:26Z / 4.8 s
- **Requested by / task or thread:** PRC-G-24
- **Commit / branch / PR:** 3081b0d4e / not recorded (test harness at 3081b0d4e)
- **Area / components under test:** capacity-model (other test)
- **Machine:** cloud container

## What was tested and why

PRC-G-24 (BUILD, G-02): add the D6 eta probe to scripts/capacity_model.py - eta = measured/roofline, signed prediction error for a second model with the +/-20% acceptance, and the 60 s probe budget check (fail-closed). Unit tests added to scripts/test_capacity_model.py.

## How it was run

python -I -m unittest discover -s scripts -p 'test_capacity_model.py' -v (58 tests, no network, no subprocess, from repo root)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Ran 58 tests: OK (4.771s)

passed 58, failed 0, skipped 0; exit code 0; duration 4.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd <repo> && python -I -m unittest discover -s scripts -p 'test_capacity_model.py' -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-16_050726Z_capacity-model_3081b0d`
