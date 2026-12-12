# 2026-12-12_194540Z_enw10-small-model_93958c4 — ENW-10: Qwen2.5 1.5B and 3B (Q4_K_M) on the native NEXUS runtime, alone vs commons skills, 24 simulated app tasks

- **Date (UTC) / duration:** 2026-12-12T19:45:40Z / 1591.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 93958c49ee9befebd0e264b9f27c554607757eb1 / not recorded
- **Area / components under test:** enw10-small-model (eval test)
- **Machine:** cloud container

## What was tested and why

How much commons skills help a small local model drive apps: success rate and seconds per task, with and without app-update drift

## How it was run

nexus-runtime serve (direct GGUF) on 127.0.0.1:11435; bash /tmp/enw10run.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1591.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `93958c49ee9b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/enw10out/enw10-qwen1.5b.json`: result file
- `results/enw10out/enw10-qwen3b.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_194540Z_enw10-small-model_93958c4`
