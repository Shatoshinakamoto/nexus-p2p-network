# 2026-12-15_215553Z_gateway_52a2fe4 — PRC-A-22 placement, lease and re-placement tests

- **Date (UTC) / duration:** 2026-12-15T21:55:53Z / 2.1 s
- **Requested by / task or thread:** Claude (this pass)
- **Commit / branch / PR:** 52a2fe413 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

PRC-E-14: archive the three PRC-A-22 gateway tests TestPlacementFiltersByTrust, TestExpiredLeaseIsReplaced and TestReplacementWaitsForEligiblePeer.

## How it was run

go test ./internal/gateway -run 'TestPlacementFiltersByTrust|TestExpiredLeaseIsReplaced|TestReplacementWaitsForEligiblePeer' -count=1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

ok github.com/p2p-network-gpu/p2p-ai-gateway/internal/gateway 0.232s

passed 3, failed 0, skipped 0; exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

go test ./internal/gateway -run 'TestPlacementFiltersByTrust|TestExpiredLeaseIsReplaced|TestReplacementWaitsForEligiblePeer' -count=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-15_215553Z_gateway_52a2fe4`
