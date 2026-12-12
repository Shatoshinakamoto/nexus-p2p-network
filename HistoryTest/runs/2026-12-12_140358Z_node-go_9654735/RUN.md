# 2026-12-12_140358Z_node-go_9654735 — PRC-G-12 zstd codec, PRC-G-02 pull_on_assign, PRC-E-11 job-log fields (Go node)

- **Date (UTC) / duration:** 2026-12-12T14:03:58Z / 0.6 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 965473537bedf5e32c190d4fa87a1a2c0729160b (plus uncommitted changes) / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

zcodec bounded gzip/zstd, zstd prompt/file decode, pull-on-assign with fake Ollama, JSON job log fields

## How it was run

go test of zcodec and internal/node, cmd/p2pnode

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `965473537bed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_140358Z_node-go_9654735`
