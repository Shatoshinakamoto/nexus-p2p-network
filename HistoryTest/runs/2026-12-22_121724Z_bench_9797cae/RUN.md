# 2026-12-22_121724Z_bench_9797cae — NBS-36 swarm-work real end-to-end check after its restore on main (9797caee6)

- **Date (UTC) / duration:** 2026-12-22T12:17:24Z / 50.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9797caee66b8eefe7785bf558cd685be960c3dbf / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

The restored p2pbench swarm-work, built from main at 9797caee6, against a real nexus-runtime with share_bench on and the real Qwen2.5-0.5B Q4_K_M model: a job claimed by a better-ranked rival is left alone (no claim signed, nothing run); a second job is claimed, won, answered with real GSM8K questions and published; the real nexus-bench verifies witnesses, claim and result and names the same order and winners; another pass runs nothing and leaves no files; a job for another model is skipped.

## How it was run

As the unprivileged user nbsprov (p2pbench refuses root): scripts/real/nbs_swarm_work_e2e.sh with NEXUS_RUNTIME_BIN and NBS_ENGINE from the nexus-engine checkout (nexus-bench built from engine main with NBS-33), the gsm8k pack, the model file, a nexus-runtime serve on loopback port 11520, NBS_LIMIT default 4, P2PBENCH_BIN built from this commit. CPU only, loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 50.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9797caee66b8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121724Z_bench_9797cae`
