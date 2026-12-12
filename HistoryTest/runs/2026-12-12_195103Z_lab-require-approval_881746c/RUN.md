# 2026-12-12_195103Z_lab-require-approval_881746c — Lab: operator-required per-run approval (nodes: lab selector, runner, attestation, replica)

- **Date (UTC) / duration:** 2026-12-12T19:51:03Z / 13.0 s
- **Requested by / task or thread:** tool-integrations thread
- **Commit / branch / PR:** 881746c55ac6f23d4b2321b84794978fb27277aa / PR 725
- **Area / components under test:** lab-require-approval (unit test)
- **Machine:** cloud container

## What was tested and why

GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL path on the node side: p2plab selector treats listed tools as per-run (rea default runs unapproved; required -> skipped with reason; approved -> runs; never lifts a catalogue per-run gate), P2P_LAB_REQUIRE_APPROVAL env reading, runner lab spec require_approval validation (bounded, pattern, no repeats), runner overrides job env and signs require_approval into the attestation. Plus the whole internal/lab, internal/sandbox, labattest and labreplica packages as regression.

## How it was run

go test -count=1 -v on the four packages; Go from the container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 96, failed 0, skipped 5 (tests); exit code 0; duration 13.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 -v ./internal/lab/ ./internal/sandbox/ ./labattest/ ./internal/labreplica/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_195103Z_lab-require-approval_881746c`
