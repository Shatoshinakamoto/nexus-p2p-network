# 2026-12-14_045011Z_merge-check_ca01420 — After merging main with ARTEX PR 720, with the report wording fix: nodes lab packages + gateway

- **Date (UTC) / duration:** 2026-12-14T04:50:11Z / 203.9 s
- **Requested by / task or thread:** tool-integrations thread
- **Commit / branch / PR:** ca014204cdf72d6ccfa021d46fbc89b2ef2220fb / PR 725
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

Rerun after the post-merge failure in 2026-12-14_044934Z_merge-check_e47f38d (TestIncompleteReportNeverReadsClean expected PR 720's complete-run wording; both wordings now appear). Same packages: nodes internal/lab, internal/sandbox, internal/labartex, labattest, internal/labreplica; gateway internal/gateway.

## How it was run

go test -count=1 -v on the node packages, then the gateway package

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1798, failed 0, skipped 19 (tests); exit code 0; duration 203.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./internal/lab/ ./internal/sandbox/ ./internal/labartex/ ./labattest/ ./internal/labreplica/ && cd ../../P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_045011Z_merge-check_ca01420`
