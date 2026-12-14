# 2026-12-12_124859Z_labartex_0b0d196 — ARTEX engine increment 2: driver/client/converter/env unit tests

- **Date (UTC) / duration:** 2026-12-12T12:48:59Z / 13.1 s
- **Requested by / task or thread:** thread: Plan sandbox-only local pentest runs (ADR-063 ARTEX engine inc.2)
- **Commit / branch / PR:** 0b0d1962038863893df56c5785cbbbff3ed4d870 / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

Verify ARTEX lab driver code (increment 2): the ARTEX HTTP API client, finding converter, orchestration driver, env hardening and setup-token parser, plus the broker->OpenAI bridge, against fakes. The ARTEX image build and live e2e are NOT in scope and are not claimed working.

## How it was run

go test -count=1 over the three affected packages in the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

internal/labartex ok, internal/lab ok, internal/sandbox ok. go vet clean and cross-OS build (linux/windows/darwin) all OK were run separately; logs attached.

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 13.1 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./internal/labartex/ ./internal/lab/ ./internal/sandbox/ && go vet ./internal/labartex/ ./internal/lab/ ./cmd/p2plab-artex/ && for os in linux windows darwin; do GOOS=$os go build ./...; done

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dockerfile-pins.log`: log of the run
- `logs/gobuild.log`: log of the run
- `logs/govet.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124859Z_labartex_0b0d196`
