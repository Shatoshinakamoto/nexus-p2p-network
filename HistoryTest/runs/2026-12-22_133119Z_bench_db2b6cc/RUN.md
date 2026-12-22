# 2026-12-22_133119Z_bench_db2b6cc — Benchmark swarm relay against a real runtime, and no runtime left behind (NBS-35 fix)

- **Date (UTC) / duration:** 2026-12-22T13:31:19Z / 5.3 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** db2b6cc0d289620b1126a3c7f499eb05fcad1ad7 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_swarm_relay_e2e.sh after the fix that starts nexus-runtime as a plain background command. Before the fix the script remembered the process id of a subshell, so its cleanup never stopped the runtime and every run left one runtime listening on a loopback port with benchmark sharing on. The run shows that the check still passes (the gateway's record reaches the runtime byte for byte, the runtime's record reaches the gateway with origin swarm, the job side with nexus-bench) and that the list of nexus-runtime serve processes is the same before and after.

## How it was run

As root in the cloud container with NBS_PROVIDER_USER set to an unprivileged user for the p2pbench step; NEXUS_RUNTIME_BIN and NEXUS_BENCH_BIN are debug builds of nexus-engine. A scratch wrapper outside the repository prints its own text, lists the nexus-runtime serve processes before and after, and fails when the lists differ. Loopback only. The one process listed before and after is this thread's own model server, which the check does not use.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_RUNTIME_BIN=/path/to/nexus-runtime NEXUS_BENCH_BIN=/path/to/nexus-bench bash scripts/real/nbs_swarm_relay_e2e.sh; then pgrep -af 'nexus-runtime serve' must show no process with a --models-dir under the temporary folder

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133119Z_bench_db2b6cc`
