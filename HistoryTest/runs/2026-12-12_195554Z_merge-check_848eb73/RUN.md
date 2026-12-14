# 2026-12-12_195554Z_merge-check_848eb73 — After merging main 5db63ea6 (incl. PR 727): nodes lab packages, gateway package, desktop check+tests

- **Date (UTC) / duration:** 2026-12-12T19:55:54Z / 198.1 s
- **Requested by / task or thread:** tool-integrations thread
- **Commit / branch / PR:** 848eb73080db2478c306a6dd084d81e82ae6b1cd / PR 725
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

Post-merge regression after main brought PR 727 (Windows local-ci fixes, same LocalBoards fix as ours; main's version kept) and the ENW-10 study script: nodes internal/lab, internal/sandbox, labattest, internal/labreplica; gateway internal/gateway; desktop npm run check + npm test.

## How it was run

bash -c with the three commands in sequence; stops at the first failure

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1738, failed 0, skipped 19 (tests); exit code 0; duration 198.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./internal/lab/ ./internal/sandbox/ ./labattest/ ./internal/labreplica/ && cd ../../P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway/ && cd ../../P2P-AI-Desktop/app && npm run check && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_195554Z_merge-check_848eb73`
