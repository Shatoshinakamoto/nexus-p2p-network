# 2026-12-22_133139Z_embodied-long-tasks_0ab6358 — ENW-PC-5 fix: remote-hands tasks longer than 90 s and pauses longer than the lease; reconnect inside the offer

- **Date (UTC) / duration:** 2026-12-22T13:31:39Z / 213.1 s
- **Requested by / task or thread:** embodied network thread (ENW-PC-5 fix)
- **Commit / branch / PR:** 0ab635818e27ae20b1806d6bfaf912cb5c5be387 / not recorded
- **Area / components under test:** embodied-long-tasks (integration test)
- **Machine:** cloud container

## What was tested and why

The Windows PC check ENW-PC-5 found that a task longer than 90 s was lost as provider_gone and that a pause longer than the lease ended as lease_lapsed. The fix lets the provider read its running task between the steps (a watch): the read is its sign of life at the gateway and renews the lease from each new heartbeat; a paused task ends at once when the requester cancels, goes silent or the scope ends; a dropped provider registers again for the rest of its offer. This run covers the whole gateway package (with the new tests TestHandsE2ELongStep, TestHandsE2ELongPause, TestHandsE2EPauseEnds, TestHandsE2EComesBack, TestTrustE2ELongRehearsal, TestHandsWorkingProviderStaysLive) and the node packages with the race detector (watch_test.go, serve_test.go, TestSessionAlive, TestServeOfferRange, TestDryExecWaits).

## How it was run

Whole gateway package without the race detector (as in earlier runs of this thread), then the node packages embodiedhands, embodiedscope, embodiedpack, embodiedwitness, embodiedbody and cmd/p2phands with the race detector. Go standard library only. The tests move the provider's and the gateway's clocks instead of waiting, so a 150 s gap and a 120 s pause take about a second.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (packages); exit code 0; duration 213.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

(cd P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway) && (cd P2P-AI-Nodes/Go && go test -race -count=1 ./embodiedhands ./embodiedscope ./embodiedpack ./embodiedwitness ./embodiedbody ./cmd/p2phands)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133139Z_embodied-long-tasks_0ab6358`
