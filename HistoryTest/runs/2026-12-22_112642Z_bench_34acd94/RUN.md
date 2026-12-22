# 2026-12-22_112642Z_bench_34acd94 — p2pbench swarm-work against a real nexus-runtime and a real model (NBS-36)

- **Date (UTC) / duration:** 2026-12-22T11:26:42Z / 51.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 34acd9435fc16438c51d976b23c0f4262d69d8ee (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

A provider takes benchmark jobs from a real nexus-runtime that shares benchmark records, with no gateway: jobs and rival claims are signed by the real nexus-bench; the provider leaves a job to a rival that the Rust rule ranks ahead, wins one against a rival ranked behind, answers 4 real GSM8K questions with Qwen2.5-0.5B (Q4_K_M) on the native runtime (CPU) and publishes the signed result; nexus-bench then verifies the witnesses, claim and result and names the same queue order and winners.

## How it was run

scripts/real/nbs_swarm_work_e2e.sh as an unprivileged user (p2pbench refuses root)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 51.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `34acd9435fc1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_112642Z_bench_34acd94`
