# 2026-12-22_152241Z_embodied-signals_64f0ae1 — ENW-26 signals between the machines on one device list, and two relay faults fixed

- **Date (UTC) / duration:** 2026-12-22T15:22:41Z / 141.1 s
- **Requested by / task or thread:** embodied network thread (ENW-26)
- **Commit / branch / PR:** 64f0ae1db2ac1b09615733ccb7df5003f90c3f33 / not recorded
- **Area / components under test:** embodied-signals (integration test)
- **Machine:** cloud container

## What was tested and why

ENW-26: event words between a person's own machines, judged by their signed device list (fleet log): embodiedhands.Signals, p2phands signal and listen, and the gateway route POST /v1/embodied/body/pull. Also the two faults of the ENW-9 relay fixed with it: a signal fetched later than a minute was thrown away, and queues nobody fetched never ran out, so strangers could block a machine (TestBodySignalOutlivesAMinute and TestBodyQueuesOfStrangersGoAway fail on the code before the fix). Whole gateway package, so that nothing else changed.

## How it was run

Whole gateway package in four processes (scripts/go_test_parts.py), then the body, fleet signal, hands and embodied tests of the gateway with the race detector, then the node packages embodiedbody, embodiedhands, embodiedscope, internal/fleet and cmd/p2phands with the race detector. TestFleetSignalsE2E uses real signed device lists.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 141.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/go_test_parts.py; python3 scripts/go_test_parts.py --race --parts 2 --run 'TestBody|TestFleet|TestHands|TestEmbodied'; (cd P2P-AI-Nodes/Go && go test -race -count=1 ./embodiedbody ./embodiedhands ./embodiedscope ./internal/fleet ./cmd/p2phands)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_152241Z_embodied-signals_64f0ae1`
