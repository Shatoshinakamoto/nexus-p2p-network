# 2026-12-14_044934Z_merge-check_e47f38d — After merging main with ARTEX PR 720 (0a35079e): nodes lab/sandbox/labartex/labattest/labreplica + gateway package

- **Date (UTC) / duration:** 2026-12-14T04:49:34Z / 14.3 s
- **Requested by / task or thread:** tool-integrations thread
- **Commit / branch / PR:** e47f38de97d615c50737b058464f3c0f827171f5 / PR 725
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

Merge of main (incl. PR 720 ARTEX engine) into PR 725. Shared edits resolved keeping both sides: sandbox/lab.go runLab (approval env + ARTEX env), lab/lab.go Report (tool_plan/tool_errors + incomplete/ScansFileTree), lab/report.go (WriteReport export; empty-findings text: incomplete warning else tool-plan note), gateway labs.go imports.

## How it was run

go test -count=1 -v on the node packages, then the gateway package

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 153, failed 1, skipped 5 (tests); exit code 1; duration 14.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./internal/lab/ ./internal/sandbox/ ./internal/labartex/ ./labattest/ ./internal/labreplica/ && cd ../../P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_044934Z_merge-check_e47f38d`
