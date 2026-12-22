# 2026-12-22_133134Z_bench_db2b6cc — p2pbench swarm-work against a real runtime and a real model, and no runtime left behind (NBS-36 fix)

- **Date (UTC) / duration:** 2026-12-22T13:31:34Z / 42.5 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** db2b6cc0d289620b1126a3c7f499eb05fcad1ad7 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_swarm_work_e2e.sh after the fix that starts nexus-runtime as a plain background command (before, its cleanup stopped only a subshell and every run left one runtime running with benchmark sharing on). The run shows that the check still passes with the real Qwen2.5-0.5B model (witness, claim, run as winner among admitted keys, publish) and that the list of nexus-runtime serve processes is the same before and after.

## How it was run

As the unprivileged user nbsprov through runuser (p2pbench refuses root). NEXUS_RUNTIME_BIN is a debug build of nexus-engine; p2pbench was built from this commit; the model server on port 11520 is this thread's own nexus-runtime serving qwen2.5-0.5b-instruct-q4_k_m.gguf (the one process listed before and after). A scratch wrapper outside the repository prints its own text, lists the nexus-runtime serve processes before and after, and fails when the lists differ. Loopback only, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 42.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

See docs/commands/nbs-swarm-work-e2e.md; then pgrep -af 'nexus-runtime serve' must show no process with a --models-dir under the temporary folder

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133134Z_bench_db2b6cc`
