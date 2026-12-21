# 2026-12-21_112027Z_gateway_a3b52ec — NBS-15 benchmark queue tests (race) + Go job replay

- **Date (UTC) / duration:** 2026-12-21T11:20:27Z / 5.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a3b52ecb / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Durable FIFO benchmark queue (bench_queue.go): strict bodies, idempotent signed receipts, owner-only, FIFO, own-job refusal, resource fit, original place after release/expiry, caps, cancel, restart replay, tampered/foreign-key logs fail closed; catalog posting time order

## How it was run

go test -race ./internal/gateway -run TestBench -count=1 -v (Go 1.27.5); separately the CI Go job steps gofmt -l, go vet, go test -race ./... (log attached)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7/7 TestBench pass with -race. Full go test -race ./...: every package ok except one failure in TestInjectRelayRestartNeedsOwnerOptIn (3 s stream timeout while the machine ran a CPU benchmark); it passed 3/3 when re-run alone. gofmt and vet clean.

passed 7, failed 0, skipped 0; exit code 0; duration 5.0 s.

## Failures and analysis

TestInjectRelayRestartNeedsOwnerOptIn timed out once under CPU load (pre-existing timing test, not touched by this change); passed 3/3 alone

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=auto go test -race ./internal/gateway -run TestBench -count=1 -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nbs15-full-go-race.txt`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_112027Z_gateway_a3b52ec`
