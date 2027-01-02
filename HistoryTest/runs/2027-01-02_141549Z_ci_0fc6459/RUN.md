# 2027-01-02_141549Z_ci_0fc6459 — Windows test-all on PR 841: one priority test failed

- **Date (UTC) / duration:** 2027-01-02T14:15:49Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0fc6459a / 841
- **Area / components under test:** ci (unit test)
- **Machine:** CI runner

## What was tested and why

GitHub job scripts/test-all (windows-latest), job 165076195505

## How it was run

GitHub Actions; excerpt of the job log

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

go: 129 passed, then the script stopped at the first failing module

passed 129, failed 1, skipped not counted.

## Failures and analysis

TestRunnerJobAndPriority expected a normal-priority child; the hosted runner runs steps below normal and the child inherits it. Test fault, repaired in the next commit (verified by go vet for windows and gofmt only, until GitHub runs it).

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `0fc6459a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/win841-excerpt.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_141549Z_ci_0fc6459`
