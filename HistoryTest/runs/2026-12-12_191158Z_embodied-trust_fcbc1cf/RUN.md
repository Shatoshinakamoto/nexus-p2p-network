# 2026-12-12_191158Z_embodied-trust_fcbc1cf — ENW-13/5/15 trust signals: gateway full suite + node packages

- **Date (UTC) / duration:** 2026-12-12T19:11:58Z / 177.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fcbc1cff1f127a35425ed6c496e47db539fab202 / not recorded
- **Area / components under test:** embodied-trust (unit test)
- **Machine:** cloud container

## What was tested and why

Receipt-backed reputation, signed witnesses (with SSRF guard), physical rehearsal; full gateway suite for regressions

## How it was run

bash /tmp/enwtrust.sh (go vet + go test)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 105, failed 0, skipped 0 (tests); exit code 0; duration 177.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fcbc1cff1f12` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_191158Z_embodied-trust_fcbc1cf`
