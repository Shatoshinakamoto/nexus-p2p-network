# 2026-12-22_160619Z_bench_aae0403 — p2pbench waits when Hugging Face answers too many requests: Go tests of the provider with the race detector

- **Date (UTC) / duration:** 2026-12-22T16:06:19Z / 17.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aae0403c0f41d4191f1227c09776037838230c2f (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

After HTTP 429 the provider now pauses as long as Hugging Face says (at most 5 minutes, twice) and asks again, instead of giving the shard back at once. TestHFTooManyRequests: Retry-After, RateLimit header, no figure, a hostile figure, two pauses at most, a stop during the pause

## How it was run

go test -race -count=1 -v of internal/benchprov and cmd/p2pbench, go vet, gofmt; test servers on loopback, no real waiting

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 113, failed 0, skipped 1 (tests); exit code 0; duration 17.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race -count=1 -v ./internal/benchprov/ ./cmd/p2pbench/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_160619Z_bench_aae0403`
