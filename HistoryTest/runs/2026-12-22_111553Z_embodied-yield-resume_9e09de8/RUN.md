# 2026-12-22_111553Z_embodied-yield-resume_9e09de8 — Remote hands yield and resume (ENW-31)

- **Date (UTC) / duration:** 2026-12-22T11:15:53Z / 211.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9e09de8e6fba7766e77132e5a5c47ba7fd565a96 / not recorded
- **Area / components under test:** embodied-yield-resume (integration test)
- **Machine:** cloud container

## What was tested and why

Pause at the step gate while the person is there, resync answer, resume, budget run-out, executor without resume, cancel during the pause; p2phands line protocol resync; full gateway package for regressions

## How it was run

go vet (linux + GOOS=windows), go test -race on the node packages, go test on the gateway package

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 211.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race ./cmd/p2phands ./embodiedhands ./embodiedscope; cd ../../P2P-AI-Gateways/Go && go test ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_111553Z_embodied-yield-resume_9e09de8`
