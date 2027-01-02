# 2027-01-02_122731Z_ci-checks_d807108 — Script checks, API docs, licence mirrors and secret scan with p2pwitness on new main

- **Date (UTC) / duration:** 2027-01-02T12:27:31Z / 2.1 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** d807108f3683e8eb841448c01c8f73fe5cf0eb75 / not recorded
- **Area / components under test:** ci-checks (other test)
- **Machine:** cloud container

## What was tested and why

The light jobs of CI on the merged state.

## How it was run

Same commands as in .github/workflows/ci-cd.yml; gitleaks over the commits of this branch

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 32, failed 1, skipped 0 (tests); exit code 1; duration 2.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `d807108f3683` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122731Z_ci-checks_d807108`
