# 2026-12-22_103549Z_gateway_5f03266 — Gateway Go module again after one timing failure in run 2026-12-22_102502Z_reach_5f03266

- **Date (UTC) / duration:** 2026-12-22T10:35:49Z / 298.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5f032664458a4d444bdd6ba44d8feb8469724a0e / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Run 2026-12-22_102502Z_reach_5f03266 failed in one gateway test, TestInjectRelayRestartNeedsOwnerOptIn (routing_inject_test.go:148, 'timed out: stream ends after the node's wait', a 3 s wait). SHP-N15 changes no file of the gateway module. Alone the test failed about 1 time in 8 with the race detector on this machine, so it is a timing fault of that test that was there before. This run repeats the whole gateway module test job.

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go with Go 1.27.5 (GOFLAGS=-p=2). Everything else of the replay (Nodes module, gofmt, vet, build, govulncheck, API docs, DCO, 14 real-binary checks) passed in run 2026-12-22_102502Z_reach_5f03266 on this same commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 6 (packages); exit code 0; duration 298.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2 go test -race -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_103549Z_gateway_5f03266`
