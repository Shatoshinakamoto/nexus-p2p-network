# 2026-12-22_121658Z_bench_9797cae — NBS-36 swarm-work after its restore on main (9797caee6): race tests of the three packages and Windows vet

- **Date (UTC) / duration:** 2026-12-22T12:16:58Z / 12.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9797caee66b8eefe7785bf558cd685be960c3dbf / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

PR 761's squash had removed the NBS-36 files from main by accident; PR 763 restored them. This run checks the restored tree: the claim rules and Rust vectors in sharepkg, the swarm-work provider in internal/benchprov and the p2pbench command, with the race detector, plus go vet for Windows on the same packages.

## How it was run

On main at 9797caee6 (clean tree) in the cloud container: go test -race -count=1 on ./sharepkg/ ./internal/benchprov/ ./cmd/p2pbench/, then GOOS=windows go vet on the same three packages. Go toolchain as pinned by go.mod (GOTOOLCHAIN=auto).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 12.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121658Z_bench_9797cae`
