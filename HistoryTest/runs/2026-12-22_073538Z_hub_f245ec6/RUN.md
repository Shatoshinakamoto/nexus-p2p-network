# 2026-12-22_073538Z_hub_f245ec6 — CSH-14 hub mirrors: slow uploads, full gateway suite after merge

- **Date (UTC) / duration:** 2026-12-22T07:35:38Z / 418.8 s
- **Requested by / task or thread:** community sharing hub thread
- **Commit / branch / PR:** f245ec6b057d04d01aa41037b89ae9ae2b756301 / not recorded
- **Area / components under test:** hub (integration test)
- **Machine:** cloud container

## What was tested and why

Mirror uploads slower than the server read timeout, cleanup of crashed uploads, and the whole gateway module after merging main.

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go, the CSH-14 checks, and check_api_docs.py. With the new read deadline removed, TestHubMirrorSlowUpload fails (400 truncated).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 170, failed 0, skipped 3 (tests); exit code 0; duration 418.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run go test -race -count=1 ./... in P2P-AI-Gateways/Go at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_073538Z_hub_f245ec6`
