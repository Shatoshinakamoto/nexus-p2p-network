# 2026-12-22_110920Z_embodied-hands-benchmark_46a42c1 — ENW-23 hands benchmark measurement (217 items, Qwen2.5 1.5B and 3B)

- **Date (UTC) / duration:** 2026-12-22T11:09:20Z / 0.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 46a42c1fef7beacc237cafd7b68dd0855b66da37 / not recorded
- **Area / components under test:** embodied-hands-benchmark (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a hands score from renamed-control items separates executor models, against a no-model name-similarity baseline. The two model reports were produced at commit 6c4bd0321 by the same harness run_item code (about 20 minutes, nexus-runtime serve on loopback, 4 CPU cores); this run re-checks the item set and scores those reports.

## How it was run

enw23_hands_benchmark.py --selfcheck, then --compare on the two reports; Qwen2.5-1.5B and 3B Instruct GGUF Q4_K_M, greedy decoding

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see docs/research/enw23-hands-benchmark-measurement.md, section Reproduce

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/qwen1.5b.log`: log of the run
- `logs/qwen3b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/qwen1.5b.json`: result file
- `results/qwen3b.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_110920Z_embodied-hands-benchmark_46a42c1`
