# 2026-12-21_035108Z_gateway_8be47e1 — Scripts/docs CI job checks + gateway conformance (A2A-1)

- **Date (UTC) / duration:** 2026-12-21T03:51:08Z / 8.1 s
- **Requested by / task or thread:** Evaluate A2A protocol support thread (A2A-1)
- **Commit / branch / PR:** 8be47e1cae10e5009613b7103b831ea7e0832011 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Replays the CI scripts job checks that read docs and source (API docs coverage incl. the new /a2a routes, docs bundle, licence mirror, NEXUS profile contract, bash parse) and the test-all gateway conformance step against the Go gateway.

## How it was run

bash script running each step; exits non-zero if any fails. PowerShell parse and compose checks not touched by this change are not part of this run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 1 (tests); exit code 0; duration 8.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8be47e1cae10` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_035108Z_gateway_8be47e1`
