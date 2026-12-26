# 2026-12-26_153031Z_gateway_b03f8c8 — Client selection: tiers, combos, peers, auto and the served record

- **Date (UTC) / duration:** 2026-12-26T15:30:31Z / not recorded
- **Requested by / task or thread:** thread Audit and finish all roadmaps
- **Commit / branch / PR:** b03f8c8aad6aaed846f072f3243e6a5c95fa5f2e / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The gateway module and the code security scan, after rows NSR-9 to NSR-14 were built. The numbers count Go packages, not single tests.

## How it was run

go vet and go test ./... in P2P-AI-Gateways/Go on the committed code (packages without a change come from Go's test cache); the new tests once more with names; the scan and gate steps of the CI job sast with their own text.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 28 packages with tests pass. SAST gate: 228 known findings, 0 new.

passed 28, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the commands in command.txt on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net3-go.log`: log of the run
- `logs/net3-sast.log`: log of the run
- `logs/net3-selection.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_153031Z_gateway_b03f8c8`
