# 2026-12-22_045023Z_hub_3c2383d — CSH-14 community hub routes + Go nexus-share reader

- **Date (UTC) / duration:** 2026-12-22T04:50:23Z / 5.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3c2383da90132d3aefffc0bcbf1d711d33d9d1ee / not recorded
- **Area / components under test:** hub (integration test)
- **Machine:** cloud container

## What was tested and why

sharepkg verifies Rust-signed Ed25519 and hybrid manifests/leases and refuses tampered, downgraded, non-canonical and badly-formed records; hub routes list/search/serve/sync/lease/delete, refuse equivocation and replayed leases, hide mature by default, stop start-up on a changed stored manifest, queue Quick benchmarks for models

## How it was run

bash csh14_check.sh (also full go test -race ./... in P2P-AI-Gateways/Go: all ok, internal/gateway 267 s)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 5.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh14_check.sh from the repo root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/csh14_check.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_045023Z_hub_3c2383d`
