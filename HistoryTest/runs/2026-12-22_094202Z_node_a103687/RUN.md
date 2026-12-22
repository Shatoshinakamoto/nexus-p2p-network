# 2026-12-22_094202Z_node_a103687 — Go node module on the merged code: vet and all tests with the race detector

- **Date (UTC) / duration:** 2026-12-22T09:42:02Z / 84.5 s
- **Requested by / task or thread:** DST-10a
- **Commit / branch / PR:** a103687ee5254e9d9d8e535db70df38eb94883ac / claude/project-thread-tt1cxu
- **Area / components under test:** node (unit test)
- **Machine:** cloud container

## What was tested and why

The distillation record reader (sharepkg) together with everything main gained since the first run, before the pull request is merged.

## How it was run

go test -race -count=1 ./... in P2P-AI-Nodes/Go on 4 cloud cores, go vet ./... before it (exit 0).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 9 (packages); exit code 0; duration 84.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a103687ee525` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_094202Z_node_a103687`
