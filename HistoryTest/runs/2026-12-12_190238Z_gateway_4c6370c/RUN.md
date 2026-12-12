# 2026-12-12_190238Z_gateway_4c6370c — Relayed jobs earn contributor credits exactly once (PC-RS-4 finding): whole gateway module

- **Date (UTC) / duration:** 2026-12-12T19:02:38Z / 213.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4c6370cdeb184daf722d0ba5f922b8335c8f8803 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

fix: contributorOf no longer skips relayed nodes; new credits_relay_test.go (local relay and failover mode: local, relayed, streamed relayed chat each booked once); plus every gateway package

## How it was run

go vet then go test, cloud container; the new test failed before the fix (pending 3, want 6)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 213.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go vet ./... && go test -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_190238Z_gateway_4c6370c`
