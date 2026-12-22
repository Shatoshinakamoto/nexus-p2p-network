# 2026-12-22_073514Z_gateway_7bddb2c — NBS-39 developer benchmark API for Hugging Face models (gateway bench tests)

- **Date (UTC) / duration:** 2026-12-22T07:35:14Z / 60.9 s
- **Requested by / task or thread:** NBS-39 developer benchmark API
- **Commit / branch / PR:** 7bddb2c4365f65e525fb2d48b59fdfc5f5a6e588 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

bench_hf.go: POST /v1/bench/hf and GET /v1/bench/hf/{job} (nexus-bench-api-v1) on top of the gateway benchmark queue, plus every existing TestBench* queue test to show no regression. Uncommitted working tree on top of the HEAD commit recorded here; the feature commit follows.

## How it was run

GOTOOLCHAIN=auto go test -race -count=1 ./internal/gateway -run 'TestBenchHF|TestBench' -v. A fake Hugging Face server (httptest) replaces huggingface.co through the unexported base field; no network calls. The live Hugging Face API shape was checked separately with curl on 2026-12-22 (documented in docs/files/nexus-bench-api-v1.md).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 1 (tests); exit code 0; duration 60.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7bddb2c4365f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_073514Z_gateway_7bddb2c`
