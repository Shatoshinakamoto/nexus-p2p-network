# 2027-01-02_183629Z_licence_dceabc9 — LTX licence ids: mirror check and licence tests

- **Date (UTC) / duration:** 2027-01-02T18:36:29Z / 289.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** dceabc94d6b68eb8df9960cebc52ccb25c60998f / not recorded
- **Area / components under test:** licence (unit test)
- **Machine:** cloud container

## What was tested and why

Licence registry and mirrors with the two LTX ids

## How it was run

bash script running the mirror check against engine main and the Go, desktop and web tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 116, failed 0, skipped 0 (packages); exit code 0; duration 289.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the mirror check, then go test of internal/licence, internal/gateway, cmd/p2pai and npm test in desktop app and web

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_183629Z_licence_dceabc9`
